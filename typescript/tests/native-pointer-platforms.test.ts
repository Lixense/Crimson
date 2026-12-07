/**
 * Per-platform native pointer backend tests covering:
 * - Windows x64 (`win32_user32`, RDP multi-session targeting, DPI scaling)
 * - Linux x64 (`linux_xtest` X11/Xvfb/Xinerama & `linux_uinput` Wayland virtual HID)
 * - macOS x64 & arm64 (`macos_quartz` CGEvent, TCC Accessibility, Retina 2x Quartz points, Fast User Switching)
 * - 3-consecutive-run lab trust-score verification and report schema across all 4 targets
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
	computeCursorDomainId,
	computeViewportOriginPx,
	createNativePointer,
	effectiveViewportScale,
	isWaylandEnvironment,
	LINUX_HELPER_C,
	MACOS_HELPER_OBJC,
	MACOS_TCC_SETUP_HINT,
	type NativeExecuteSample,
	type NativePointerState,
	type NativePointerTransport,
	type PageLike,
	type PointerInjectionMechanism,
	packTrajectorySamples,
	probeNativePointerCapability,
	screenToViewport,
	selectLinuxCapability,
	type TargetBox,
	type ViewportWindowMetrics,
	viewportBoxToScreen,
	viewportToScreen,
} from "../src/native_pointer/index.js";

interface SimulatedDomEvent {
	type: string;
	isTrusted: boolean;
	screenX: number;
	screenY: number;
	clientX: number;
	clientY: number;
	movementX: number;
	movementY: number;
	buttons: number;
	button: number;
	detail: number;
	timeStamp: number;
}

function scoreObservedEvents(
	events: SimulatedDomEvent[],
	buttonBox: TargetBox,
): { trustScore: 0 | 1; reasons: string[] } {
	const reasons: string[] = [];
	if (events.length === 0 || events.some((e) => !e.isTrusted)) {
		reasons.push("untrusted_or_empty");
	}
	const downIdx = events.findIndex((e) => e.type === "mousedown");
	const upIdx = events.findIndex((e, i) => i > downIdx && e.type === "mouseup");
	const clickEv = events.find((e) => e.type === "click");
	if (downIdx < 0 || upIdx < 0 || !clickEv) {
		return { trustScore: 0, reasons: ["missing_click"] };
	}

	const downEv = events[downIdx];
	const upEv = events[upIdx];

	if (
		Math.abs(downEv.screenX - downEv.clientX) === 0 &&
		Math.abs(downEv.screenY - downEv.clientY) === 0
	) {
		reasons.push("cdp_screen_equals_client");
	}
	if (
		downEv.clientX < buttonBox.x ||
		downEv.clientX > buttonBox.x + buttonBox.width ||
		downEv.clientY < buttonBox.y ||
		downEv.clientY > buttonBox.y + buttonBox.height
	) {
		reasons.push("outside_button");
	}
	const cx = buttonBox.x + buttonBox.width / 2;
	const cy = buttonBox.y + buttonBox.height / 2;
	if (Math.hypot(downEv.clientX - cx, downEv.clientY - cy) < 0.05) {
		reasons.push("dead_center");
	}

	const moves = events.slice(0, downIdx).filter((e) => e.type === "mousemove");
	if (moves.length < 6) reasons.push("insufficient_moves");

	let dupZeros = 0;
	let pathPx = 0;
	for (let i = 1; i < moves.length; i++) {
		const step = Math.hypot(
			moves[i].clientX - moves[i - 1].clientX,
			moves[i].clientY - moves[i - 1].clientY,
		);
		pathPx += step;
		if (step === 0 && moves[i].movementX === 0 && moves[i].movementY === 0) {
			dupZeros += 1;
		}
	}
	if (pathPx < 15) reasons.push("short_path");
	if (moves.length > 1 && dupZeros / (moves.length - 1) > 0.15) {
		reasons.push("zero_delta_spam");
	}

	const lastMove = moves[moves.length - 1];
	const stillness = lastMove ? downEv.timeStamp - lastMove.timeStamp : 0;
	if (stillness < 45) reasons.push("missing_stillness");

	const hold = upEv.timeStamp - downEv.timeStamp;
	if (hold < 40 || hold > 400) reasons.push("bad_hold");

	const holdMoves = events
		.slice(downIdx + 1, upIdx)
		.filter((e) => e.type === "mousemove");
	if (
		holdMoves.some((m) => upEv.timeStamp - m.timeStamp < 5) ||
		Math.hypot(upEv.clientX - downEv.clientX, upEv.clientY - downEv.clientY) > 1
	) {
		reasons.push("drag_before_mouseup");
	}

	return { trustScore: reasons.length === 0 ? 1 : 0, reasons };
}

/**
 * Create a realistic OS-specific simulated native helper that processes the exact
 * sample batch produced by `NativePointer` (deduplicating unchanged integer coords
 * and emitting OS mouse events into the simulated browser viewport).
 */
function createPlatformNativeSimulator(params: {
	platform: NodeJS.Platform;
	mechanism: PointerInjectionMechanism;
	cursorDomainId: string;
	bounds: { left: number; top: number; width: number; height: number };
	windowMetrics: ViewportWindowMetrics;
	locksRoot: string;
	buttonBox: TargetBox;
}) {
	let cursor = {
		x: params.bounds.left + 80,
		y: params.bounds.top + 90,
	};
	const recordedBatches: SimulatedDomEvent[][] = [];
	const mappingPlatform =
		params.mechanism === "linux_uinput" ? "darwin" : params.platform;
	const vpOrigin = computeViewportOriginPx(
		params.windowMetrics,
		mappingPlatform,
	);
	const scale = effectiveViewportScale(params.windowMetrics, mappingPlatform);

	const transport: NativePointerTransport = {
		getState: vi.fn(
			async (): Promise<NativePointerState> => ({
				cursor: { ...cursor },
				bounds: { ...params.bounds },
				inputAvailable: true,
				reason: `ok (${params.mechanism})`,
				mechanism: params.mechanism,
				cursorDomainId: params.cursorDomainId,
				backingScaleFactor: params.windowMetrics.backingScaleFactor ?? 1,
			}),
		),
		executeTrajectory: vi.fn(async (samples: NativeExecuteSample[]) => {
			const domEvents: SimulatedDomEvent[] = [];
			let lastPx = cursor.x;
			let lastPy = cursor.y;
			let buttons = 0;

			for (const s of samples) {
				const px =
					params.mechanism === "linux_uinput"
						? Math.round(
								params.bounds.left +
									(s.nx / 65535) * Math.max(1, params.bounds.width - 1),
							)
						: Math.round(s.x ?? 0);
				const py =
					params.mechanism === "linux_uinput"
						? Math.round(
								params.bounds.top +
									(s.ny / 65535) * Math.max(1, params.bounds.height - 1),
							)
						: Math.round(s.y ?? 0);

				if (s.action === "move") {
					if (px === lastPx && py === lastPy) continue;
					const dxCss = (px - lastPx) / scale;
					const dyCss = (py - lastPy) / scale;
					lastPx = px;
					lastPy = py;
					const clientX = (px - vpOrigin.x) / scale;
					const clientY = (py - vpOrigin.y) / scale;
					domEvents.push({
						type: "mousemove",
						isTrusted: true,
						screenX: px / scale,
						screenY: py / scale,
						clientX,
						clientY,
						movementX: dxCss,
						movementY: dyCss,
						buttons,
						button: 0,
						detail: 0,
						timeStamp: 1000 + s.tMs,
					});
				} else if (s.action === "down") {
					buttons = 1;
					const clientX = (lastPx - vpOrigin.x) / scale;
					const clientY = (lastPy - vpOrigin.y) / scale;
					domEvents.push({
						type: "mousedown",
						isTrusted: true,
						screenX: lastPx / scale,
						screenY: lastPy / scale,
						clientX,
						clientY,
						movementX: 0,
						movementY: 0,
						buttons: 1,
						button: 0,
						detail: 1,
						timeStamp: 1000 + s.tMs,
					});
				} else if (s.action === "up") {
					buttons = 0;
					const clientX = (lastPx - vpOrigin.x) / scale;
					const clientY = (lastPy - vpOrigin.y) / scale;
					domEvents.push({
						type: "mouseup",
						isTrusted: true,
						screenX: lastPx / scale,
						screenY: lastPy / scale,
						clientX,
						clientY,
						movementX: 0,
						movementY: 0,
						buttons: 0,
						button: 0,
						detail: 1,
						timeStamp: 1000 + s.tMs,
					});
					domEvents.push({
						type: "click",
						isTrusted: true,
						screenX: lastPx / scale,
						screenY: lastPy / scale,
						clientX,
						clientY,
						movementX: 0,
						movementY: 0,
						buttons: 0,
						button: 0,
						detail: 1,
						timeStamp: 1000 + s.tMs + 0.1,
					});
				}
			}

			cursor = { x: lastPx, y: lastPy };
			recordedBatches.push(domEvents);
			return {
				dispatched: samples.length,
				sentCount: samples.length,
				lastError: 0,
				elapsedMs: samples.length > 0 ? samples[samples.length - 1].tMs : 0,
				cursor: { ...cursor },
				mechanism: params.mechanism,
			};
		}),
		sendButton: vi.fn(async () => ({ cursor: { ...cursor } })),
		setCursorPos: vi.fn(async (x: number, y: number) => {
			cursor = { x, y };
			return { cursor: { ...cursor } };
		}),
		focusWindow: vi.fn(async () => ({
			found: Boolean(
				params.windowMetrics.clientRect || params.windowMetrics.windowRect,
			),
			focused: true,
			pid: 9001,
			title: "Lab",
			rect: params.windowMetrics.windowRect,
			clientRect: params.windowMetrics.clientRect,
			backingScaleFactor: params.windowMetrics.backingScaleFactor,
		})),
		getWindowRect: vi.fn(async () => ({
			found: Boolean(
				params.windowMetrics.clientRect || params.windowMetrics.windowRect,
			),
			focused: false,
			pid: 9001,
			title: "Lab",
			rect: params.windowMetrics.windowRect,
			clientRect: params.windowMetrics.clientRect,
			backingScaleFactor: params.windowMetrics.backingScaleFactor,
		})),
		dispose: vi.fn(async () => undefined),
	};

	const locatorObj = {
		boundingBox: vi.fn(async () => ({ ...params.buttonBox })),
		scrollIntoViewIfNeeded: vi.fn(async () => undefined),
		first: () => locatorObj,
	};

	const page: PageLike = {
		evaluate: vi.fn(async () => ({
			screenX: params.windowMetrics.screenX,
			screenY: params.windowMetrics.screenY,
			outerWidth: params.windowMetrics.outerWidth,
			outerHeight: params.windowMetrics.outerHeight,
			innerWidth: params.windowMetrics.innerWidth,
			innerHeight: params.windowMetrics.innerHeight,
			devicePixelRatio: params.windowMetrics.devicePixelRatio,
			screenWidth: params.windowMetrics.screenWidth ?? params.bounds.width,
			screenHeight: params.windowMetrics.screenHeight ?? params.bounds.height,
		})),
		locator: vi.fn(() => locatorObj),
		mouse: {
			move: vi.fn(async () => undefined),
			down: vi.fn(async () => undefined),
			up: vi.fn(async () => undefined),
		},
		bringToFront: vi.fn(async () => undefined),
		title: vi.fn(async () => "Lab"),
		context: () => ({ browser: () => ({ process: () => ({ pid: 9001 }) }) }),
	};

	return { transport, page, recordedBatches };
}

describe("Linux x64 native pointer backend (X11 XTest + Wayland /dev/uinput)", () => {
	it("selects linux_xtest on X11/Xvfb and isolates per-DISPLAY cursor domains", () => {
		const x11A = selectLinuxCapability(
			{
				platform: "linux",
				env: { DISPLAY: ":99", WAYLAND_DISPLAY: "" },
			},
			{
				findCompiler: () => "/usr/bin/gcc",
				checkUinput: () => ({
					writable: false,
					exists: false,
					errorHint: "missing",
				}),
			},
		);
		const x11B = selectLinuxCapability(
			{
				platform: "linux",
				env: { DISPLAY: ":100", WAYLAND_DISPLAY: "" },
			},
			{
				findCompiler: () => "/usr/bin/gcc",
				checkUinput: () => ({
					writable: false,
					exists: false,
					errorHint: "missing",
				}),
			},
		);

		expect(x11A.available).toBe(true);
		expect(x11A.mechanism).toBe("linux_xtest");
		expect(x11B.available).toBe(true);
		expect(x11A.cursorDomainId).not.toBe(x11B.cursorDomainId);
	});

	it("never pretends XTest works on Wayland and routes Wayland to /dev/uinput with clear udev diagnostics", () => {
		expect(
			isWaylandEnvironment({
				WAYLAND_DISPLAY: "wayland-0",
				DISPLAY: ":0",
			}),
		).toBe(true);

		// Explicit xtest on Wayland must be rejected loudly.
		const forcedXtestOnWayland = selectLinuxCapability(
			{
				platform: "linux",
				mechanism: "xtest",
				env: { WAYLAND_DISPLAY: "wayland-0", DISPLAY: ":0" },
			},
			{
				findCompiler: () => "/usr/bin/gcc",
				checkUinput: () => ({ writable: true, exists: true, errorHint: "" }),
			},
		);
		expect(forcedXtestOnWayland.available).toBe(false);
		expect(forcedXtestOnWayland.reason).toMatch(/wayland_blocks_xtest/i);

		// Auto on Wayland with unwritable /dev/uinput reports udev setup steps.
		const deniedWayland = selectLinuxCapability(
			{
				platform: "linux",
				env: { WAYLAND_DISPLAY: "wayland-0", XDG_SEAT: "seat0" },
			},
			{
				findCompiler: () => "/usr/bin/gcc",
				checkUinput: () => ({
					writable: false,
					exists: true,
					errorHint: "not writable (add udev rule)",
				}),
			},
		);
		expect(deniedWayland.available).toBe(false);
		expect(deniedWayland.mechanism).toBe("linux_uinput");
		expect(deniedWayland.reason).toMatch(/wayland_uinput_unavailable/i);

		// Auto on Wayland with writable /dev/uinput succeeds with linux_uinput.
		const writableWayland = selectLinuxCapability(
			{
				platform: "linux",
				env: { WAYLAND_DISPLAY: "wayland-0", XDG_SEAT: "seat-worker-2" },
			},
			{
				findCompiler: () => "/usr/bin/gcc",
				checkUinput: () => ({ writable: true, exists: true, errorHint: "" }),
			},
		);
		expect(writableWayland.available).toBe(true);
		expect(writableWayland.mechanism).toBe("linux_uinput");
		expect(writableWayland.cursorDomainId).toBe("linux-uinput-seat-worker-2");
	});

	it("handles Linux Xinerama negative coordinates, HiDPI clientRect scaling, and sample packing", () => {
		const linuxHiDpiMetrics: ViewportWindowMetrics = {
			platform: "linux",
			screenX: -1920,
			screenY: -120,
			outerWidth: 1280,
			outerHeight: 800,
			innerWidth: 1280,
			innerHeight: 720,
			// Spoofed DPR = 1 while X11 window is rendered at 2x scale on left monitor
			devicePixelRatio: 1,
			clientRect: { left: -3840, top: -240, width: 2560, height: 1600 },
		};
		expect(effectiveViewportScale(linuxHiDpiMetrics, "linux")).toBe(2);
		expect(computeViewportOriginPx(linuxHiDpiMetrics, "linux")).toEqual({
			x: -3840,
			y: -80,
		});
		expect(
			viewportToScreen({ x: 300, y: 200 }, linuxHiDpiMetrics, "linux"),
		).toEqual({
			x: -3240,
			y: 320,
		});

		const packed = packTrajectorySamples([
			{ x: -3240, y: 320, nx: 12000, ny: 30000, tMs: 0, action: "move" },
			{
				x: -3240,
				y: 320,
				nx: 12000,
				ny: 30000,
				tMs: 140.25,
				action: "down",
				button: "left",
			},
			{
				x: -3240,
				y: 320,
				nx: 12000,
				ny: 30000,
				tMs: 225.5,
				action: "up",
				button: "left",
			},
		]);
		expect(packed).toBe(
			"-3240,320,12000,30000,0.000,m,l,1;-3240,320,12000,30000,140.250,d,l,1;-3240,320,12000,30000,225.500,u,l,1",
		);
		expect(LINUX_HELPER_C).toContain("XTestFakeMotionEvent");
		expect(LINUX_HELPER_C).toContain("UI_DEV_CREATE");
		expect(LINUX_HELPER_C).toContain("INPUT_PROP_DIRECT");
	});
});

describe("macOS x64 and arm64 native pointer backend (Quartz CGEvent + TCC + Retina)", () => {
	it("maps Retina 2x and negative-origin secondary displays in Quartz points without Windows DPR double-scaling", () => {
		const retinaNegativeDisplay: ViewportWindowMetrics = {
			platform: "darwin",
			screenX: -1440,
			screenY: -200,
			outerWidth: 1280,
			outerHeight: 798,
			innerWidth: 1280,
			innerHeight: 720,
			// Retina MacBook/Studio Display has DPR=2.0, while Quartz CGEvent uses 1x points!
			devicePixelRatio: 2,
			backingScaleFactor: 2,
			windowRect: { left: -1440, top: -200, width: 1280, height: 798 },
		};

		expect(effectiveViewportScale(retinaNegativeDisplay, "darwin")).toBe(1);
		expect(computeViewportOriginPx(retinaNegativeDisplay, "darwin")).toEqual({
			x: -1440,
			y: -122,
		});
		const box = viewportBoxToScreen(
			{ x: 240, y: 200, width: 220, height: 68 },
			retinaNegativeDisplay,
			"darwin",
		);
		expect(box).toEqual({ x: -1200, y: 78, width: 220, height: 68 });
		expect(
			screenToViewport({ x: -1200, y: 78 }, retinaNegativeDisplay, "darwin"),
		).toEqual({ x: 240, y: 200 });

		expect(MACOS_HELPER_OBJC).toContain("CGEventCreateMouseEvent");
		expect(MACOS_HELPER_OBJC).toContain("kCGSessionEventTap");
		expect(MACOS_HELPER_OBJC).toContain("AXIsProcessTrusted");
	});

	it("reports TCC Accessibility denial and Fast User Switching off-console state and fails loudly on both x64 and arm64", async () => {
		for (const arch of ["x64", "arm64"] as const) {
			const tccDeniedTransport: NativePointerTransport = {
				getState: async () => ({
					cursor: { x: 0, y: 0 },
					bounds: { left: 0, top: 0, width: 1440, height: 900 },
					inputAvailable: false,
					mechanism: "macos_quartz",
					reason: `macos_tcc_accessibility_denied: ${MACOS_TCC_SETUP_HINT}`,
					nativeError: 5,
				}),
				executeTrajectory: async () => ({
					dispatched: 0,
					sentCount: 0,
					lastError: 5,
					elapsedMs: 0,
					cursor: { x: 0, y: 0 },
				}),
				sendButton: async () => ({ cursor: { x: 0, y: 0 } }),
				setCursorPos: async () => ({ cursor: { x: 0, y: 0 } }),
				focusWindow: async () => ({ found: false, focused: false }),
				getWindowRect: async () => ({ found: false, focused: false }),
				dispose: async () => undefined,
			};

			const cap = await probeNativePointerCapability({
				platform: "darwin",
				arch,
				transport: tccDeniedTransport,
			});
			expect(cap.platform).toBe("darwin");
			expect(cap.arch).toBe(arch);
			expect(cap.nativeAvailable).toBe(false);
			expect(cap.mechanism).toBe("macos_quartz");
			expect(cap.reason).toMatch(/macos_tcc_accessibility_denied/i);

			const tmpLocks = fs.mkdtempSync(
				path.join(os.tmpdir(), `crimson-mac-${arch}-`),
			);
			try {
				const dummyPage: PageLike = {
					evaluate: async () => ({
						screenX: 0,
						screenY: 25,
						outerWidth: 1280,
						outerHeight: 800,
						innerWidth: 1280,
						innerHeight: 720,
						devicePixelRatio: 2,
					}),
					locator: () => ({
						boundingBox: async () => ({
							x: 200,
							y: 200,
							width: 180,
							height: 50,
						}),
					}),
					mouse: {
						move: async () => undefined,
						down: async () => undefined,
						up: async () => undefined,
					},
				};
				const ptr = createNativePointer(dummyPage, {
					backend: "native",
					platform: "darwin",
					arch,
					transport: tccDeniedTransport,
					locksRoot: tmpLocks,
				});
				await expect(ptr.click("#submit-btn")).rejects.toThrow(
					/macos_tcc_accessibility_denied/i,
				);
				await ptr.dispose();
			} finally {
				fs.rmSync(tmpLocks, { recursive: true, force: true });
			}
		}
	});
});

describe("cross-platform 3-consecutive-run contract & report verification (win32/x64, linux/x64, darwin/x64, darwin/arm64)", () => {
	it("isolates Windows RDP session cursor domains from Console session", () => {
		const consoleDomain = computeCursorDomainId({
			platform: "win32",
			win32SessionId: 1,
			win32DesktopName: "Default",
		});
		const rdpSessionDomain = computeCursorDomainId({
			platform: "win32",
			win32SessionId: 2,
			win32DesktopName: "Default",
		});
		expect(consoleDomain).toBe("win32-s1-default");
		expect(rdpSessionDomain).toBe("win32-s2-default");
		expect(consoleDomain).not.toBe(rdpSessionDomain);
	});

	it("achieves 3 consecutive trust score: 1 runs with full report metadata across all 4 required platform/arch targets", async () => {
		const buttonBox: TargetBox = { x: 240, y: 200, width: 220, height: 68 };
		const tmpRoot = fs.mkdtempSync(
			path.join(os.tmpdir(), "crimson-xplat-3runs-"),
		);

		const targets: Array<{
			label: string;
			platform: NodeJS.Platform;
			arch: string;
			mechanism: PointerInjectionMechanism;
			bounds: { left: number; top: number; width: number; height: number };
			metrics: ViewportWindowMetrics;
		}> = [
			{
				label: "win32-x64",
				platform: "win32",
				arch: "x64",
				mechanism: "win32_user32",
				bounds: { left: 0, top: 0, width: 2400, height: 1350 },
				metrics: {
					platform: "win32",
					screenX: 100,
					screenY: 60,
					outerWidth: 960,
					outerHeight: 720,
					innerWidth: 944,
					innerHeight: 628,
					devicePixelRatio: 1.25,
					clientRect: { left: 135, top: 75, width: 1180, height: 900 },
				},
			},
			{
				label: "linux-x64-xtest",
				platform: "linux",
				arch: "x64",
				mechanism: "linux_xtest",
				bounds: { left: 0, top: 0, width: 1920, height: 1080 },
				metrics: {
					platform: "linux",
					screenX: 80,
					screenY: 50,
					outerWidth: 960,
					outerHeight: 720,
					innerWidth: 960,
					innerHeight: 640,
					devicePixelRatio: 1,
					clientRect: { left: 80, top: 50, width: 960, height: 720 },
				},
			},
			{
				label: "linux-x64-uinput",
				platform: "linux",
				arch: "x64",
				mechanism: "linux_uinput",
				bounds: { left: 0, top: 0, width: 1920, height: 1080 },
				metrics: {
					platform: "linux",
					screenX: 80,
					screenY: 50,
					outerWidth: 960,
					outerHeight: 720,
					innerWidth: 960,
					innerHeight: 640,
					devicePixelRatio: 1,
					screenWidth: 1920,
					screenHeight: 1080,
				},
			},
			{
				label: "darwin-x64",
				platform: "darwin",
				arch: "x64",
				mechanism: "macos_quartz",
				bounds: { left: 0, top: 0, width: 1920, height: 1080 },
				metrics: {
					platform: "darwin",
					screenX: 110,
					screenY: 45,
					outerWidth: 960,
					outerHeight: 720,
					innerWidth: 960,
					innerHeight: 640,
					devicePixelRatio: 2,
					backingScaleFactor: 2,
					windowRect: { left: 110, top: 45, width: 960, height: 720 },
				},
			},
			{
				label: "darwin-arm64",
				platform: "darwin",
				arch: "arm64",
				mechanism: "macos_quartz",
				bounds: { left: -1512, top: 0, width: 3432, height: 1080 },
				metrics: {
					platform: "darwin",
					screenX: -1400,
					screenY: 60,
					outerWidth: 960,
					outerHeight: 720,
					innerWidth: 960,
					innerHeight: 640,
					devicePixelRatio: 2,
					backingScaleFactor: 2,
					windowRect: { left: -1400, top: 60, width: 960, height: 720 },
				},
			},
		];

		try {
			for (const t of targets) {
				for (let run = 1; run <= 3; run++) {
					const sim = createPlatformNativeSimulator({
						platform: t.platform,
						mechanism: t.mechanism,
						cursorDomainId: `${t.label}-domain`,
						bounds: t.bounds,
						windowMetrics: t.metrics,
						locksRoot: path.join(tmpRoot, "locks"),
						buttonBox,
					});

					const ptr = createNativePointer(sim.page, {
						backend: "native",
						platform: t.platform,
						arch: t.arch,
						transport: sim.transport,
						locksRoot: path.join(tmpRoot, "locks"),
						seed: 7000 + run * 31,
					});

					const cap = await ptr.probeCapability();
					expect(cap.nativeAvailable).toBe(true);
					expect(cap.mechanism).toBe(t.mechanism);

					const clickRes = await ptr.click("#submit-btn");
					expect(clickRes.backend).toBe("native");
					expect(clickRes.platform).toBe(t.platform);
					expect(clickRes.arch).toBe(t.arch);
					expect(clickRes.mechanism).toBe(t.mechanism);
					expect(clickRes.nativeAvailable).toBe(true);

					const observed = sim.recordedBatches[0];
					const scored = scoreObservedEvents(observed, buttonBox);
					expect(scored.reasons).toEqual([]);
					expect(scored.trustScore).toBe(1);

					const report = {
						run,
						platform: clickRes.platform,
						arch: clickRes.arch,
						backend: clickRes.backend,
						mechanism: clickRes.mechanism,
						nativeAvailable: clickRes.nativeAvailable,
						nativeReason: clickRes.nativeReason,
						pathLength: clickRes.metrics.pathLength,
						peakSpeed: clickRes.metrics.peakSpeed,
						submovementCount: clickRes.metrics.submovementCount,
						overshootCount: clickRes.metrics.overshootCount,
						pressHoldMs: clickRes.metrics.pressHoldMs,
						sampleCount: clickRes.metrics.sampleCount,
						trustScore: scored.trustScore,
					};
					const reportFile = path.join(tmpRoot, `${t.label}-run-${run}.json`);
					fs.writeFileSync(
						reportFile,
						`${JSON.stringify(report, null, 2)}\n`,
						"utf-8",
					);
					expect(fs.existsSync(reportFile)).toBe(true);
					await ptr.dispose();
				}
			}
		} finally {
			fs.rmSync(tmpRoot, { recursive: true, force: true });
		}
	});
});
