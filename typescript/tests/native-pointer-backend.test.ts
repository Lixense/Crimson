import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
	computeViewportOriginPx,
	createNativePointer,
	effectiveViewportScale,
	ensureWin32HelperBinary,
	isWin32HelperAvailable,
	type NativePointerTransport,
	type PageLike,
	POINTER_BACKEND_ENV,
	parsePointerBackendSetting,
	resolvePointerBackend,
	screenToViewport,
	type ViewportWindowMetrics,
	viewportBoxToScreen,
	viewportToScreen,
	type Win32ExecuteSample,
	Win32PointerHelper,
} from "../src/native_pointer/index.js";

function createMockTransport(options?: {
	cursor?: { x: number; y: number };
	bounds?: { left: number; top: number; width: number; height: number };
	clientRect?: { left: number; top: number; width: number; height: number };
}) {
	let cursor = { ...(options?.cursor ?? { x: 100, y: 120 }) };
	const bounds = options?.bounds ?? {
		left: 0,
		top: 0,
		width: 1920,
		height: 1080,
	};
	const executeCalls: Win32ExecuteSample[][] = [];
	const setCursorCalls: Array<{
		x: number;
		y: number;
		nx?: number;
		ny?: number;
	}> = [];
	const buttonCalls: Array<{ action: "down" | "up"; button: string }> = [];
	const focusCalls: Array<{ pid?: number; title?: string }> = [];
	let disposed = false;

	const transport: NativePointerTransport = {
		getState: vi.fn(async () => ({
			cursor: { ...cursor },
			bounds: { ...bounds },
		})),
		executeTrajectory: vi.fn(async (samples: Win32ExecuteSample[]) => {
			executeCalls.push(samples);
			if (samples.length > 0) {
				const last = samples[samples.length - 1];
				cursor = {
					x: Math.round(
						bounds.left + (last.nx / 65535) * Math.max(1, bounds.width - 1),
					),
					y: Math.round(
						bounds.top + (last.ny / 65535) * Math.max(1, bounds.height - 1),
					),
				};
			}
			return {
				dispatched: samples.length,
				elapsedMs: samples.length > 0 ? samples[samples.length - 1].tMs : 0,
				cursor: { ...cursor },
			};
		}),
		sendButton: vi.fn(async (action, button) => {
			buttonCalls.push({ action, button });
			return { cursor: { ...cursor } };
		}),
		setCursorPos: vi.fn(async (x, y, normalized) => {
			setCursorCalls.push({
				x,
				y,
				nx: normalized?.nx,
				ny: normalized?.ny,
			});
			cursor = { x, y };
			return { cursor: { ...cursor } };
		}),
		focusWindow: vi.fn(async (query) => {
			focusCalls.push(query);
			return {
				found: Boolean(options?.clientRect),
				focused: Boolean(options?.clientRect),
				pid: query.pid,
				title: query.title,
				clientRect: options?.clientRect,
			};
		}),
		getWindowRect: vi.fn(async (query) => ({
			found: Boolean(options?.clientRect),
			focused: false,
			pid: query.pid,
			title: query.title,
			clientRect: options?.clientRect,
		})),
		dispose: vi.fn(async () => {
			disposed = true;
		}),
	};

	return {
		transport,
		executeCalls,
		setCursorCalls,
		buttonCalls,
		focusCalls,
		getCursor: () => ({ ...cursor }),
		isDisposed: () => disposed,
	};
}

function createMockPage(
	metrics: ViewportWindowMetrics = {
		screenX: 100,
		screenY: 50,
		outerWidth: 1296,
		outerHeight: 820,
		innerWidth: 1280,
		innerHeight: 720,
		devicePixelRatio: 1,
	},
	targetBox = { x: 300, y: 200, width: 120, height: 44 },
) {
	const mouseMoves: Array<{ x: number; y: number }> = [];
	const mouseDowns: Array<{ button?: string; clickCount?: number }> = [];
	const mouseUps: Array<{ button?: string; clickCount?: number }> = [];
	const closeListeners: Array<() => void> = [];
	let broughtToFront = 0;

	const locatorObj = {
		scrollIntoViewIfNeeded: vi.fn(async () => undefined),
		boundingBox: vi.fn(async () => ({ ...targetBox })),
		first: () => locatorObj,
	};

	const page: PageLike = {
		evaluate: vi.fn(async () => ({ ...metrics })),
		locator: vi.fn(() => locatorObj),
		mouse: {
			move: vi.fn(async (x: number, y: number) => {
				mouseMoves.push({ x, y });
			}),
			down: vi.fn(async (opts) => {
				mouseDowns.push(opts ?? {});
			}),
			up: vi.fn(async (opts) => {
				mouseUps.push(opts ?? {});
			}),
		},
		bringToFront: vi.fn(async () => {
			broughtToFront += 1;
		}),
		title: vi.fn(async () => "Crimson Test Page"),
		once: vi.fn((event: string, listener: () => void) => {
			if (event === "close") closeListeners.push(listener);
		}),
		context: () => ({
			browser: () => ({
				process: () => ({ pid: 4242 }),
			}),
		}),
	};

	return {
		page,
		locatorObj,
		mouseMoves,
		mouseDowns,
		mouseUps,
		getBroughtToFront: () => broughtToFront,
		emitClose: () => {
			for (const fn of closeListeners) fn();
		},
	};
}

describe("resolvePointerBackend and CRIMSON_POINTER_BACKEND env var", () => {
	it("parses CRIMSON_POINTER_BACKEND case-insensitively and rejects unknown values", () => {
		expect(parsePointerBackendSetting("native")).toBe("native");
		expect(parsePointerBackendSetting("  DRIVER ")).toBe("driver");
		expect(parsePointerBackendSetting("Auto")).toBe("auto");
		expect(parsePointerBackendSetting("")).toBeUndefined();
		expect(parsePointerBackendSetting("unknown")).toBeUndefined();
	});

	it("defaults to driver when env var is unset", () => {
		expect(
			resolvePointerBackend({
				env: {},
				platform: "win32",
				nativeAvailable: true,
			}),
		).toBe("driver");
	});

	it("selects native when env is native or auto and native is available", () => {
		expect(
			resolvePointerBackend({
				env: { [POINTER_BACKEND_ENV]: "native" },
				platform: "win32",
				nativeAvailable: true,
			}),
		).toBe("native");
		expect(
			resolvePointerBackend({
				env: { [POINTER_BACKEND_ENV]: "auto" },
				platform: "win32",
				nativeAvailable: true,
			}),
		).toBe("native");
	});

	it("falls back to driver when native is requested/auto but unavailable", () => {
		expect(
			resolvePointerBackend({
				env: { [POINTER_BACKEND_ENV]: "native" },
				platform: "linux",
				nativeAvailable: false,
			}),
		).toBe("driver");
		expect(
			resolvePointerBackend({
				env: { [POINTER_BACKEND_ENV]: "auto" },
				platform: "darwin",
				nativeAvailable: false,
			}),
		).toBe("driver");
	});

	it("honors explicit driver override even when native is available", () => {
		expect(
			resolvePointerBackend({
				env: { [POINTER_BACKEND_ENV]: "driver" },
				platform: "win32",
				nativeAvailable: true,
			}),
		).toBe("driver");
		expect(
			resolvePointerBackend({
				backend: "driver",
				env: { [POINTER_BACKEND_ENV]: "native" },
				platform: "win32",
				nativeAvailable: true,
			}),
		).toBe("driver");
	});
});

describe("viewport-to-screen DPI and multi-monitor coordinate mapping", () => {
	it("maps standard 1.0 DPR window coordinates including frame and chrome offsets", () => {
		const metrics: ViewportWindowMetrics = {
			screenX: 100,
			screenY: 40,
			outerWidth: 1296,
			outerHeight: 820,
			innerWidth: 1280,
			innerHeight: 720,
			devicePixelRatio: 1,
		};
		// borderX = (1296 - 1280) / 2 = 8; chromeHeight = 820 - 720 - 8 = 92
		expect(computeViewportOriginPx(metrics)).toEqual({ x: 108, y: 132 });
		expect(viewportToScreen({ x: 200, y: 150 }, metrics)).toEqual({
			x: 308,
			y: 282,
		});
		expect(screenToViewport({ x: 308, y: 282 }, metrics)).toEqual({
			x: 200,
			y: 150,
		});
	});

	it("scales coordinates accurately under 1.25 and 1.5 DPI scaling", () => {
		const metrics125: ViewportWindowMetrics = {
			screenX: 80,
			screenY: 60,
			outerWidth: 1016,
			outerHeight: 700,
			innerWidth: 1000,
			innerHeight: 600,
			devicePixelRatio: 1.25,
		};
		// borderX = 8, chromeHeight = 92 -> originDip = (88, 152) -> originPx = (110, 190)
		expect(computeViewportOriginPx(metrics125)).toEqual({ x: 110, y: 190 });
		const box = viewportBoxToScreen(
			{ x: 100, y: 40, width: 120, height: 32 },
			metrics125,
		);
		expect(box).toEqual({ x: 235, y: 240, width: 150, height: 40 });
	});

	it("handles negative multi-monitor coordinates cleanly", () => {
		const leftMonitorMetrics: ViewportWindowMetrics = {
			screenX: -1920,
			screenY: -200,
			outerWidth: 1280,
			outerHeight: 800,
			innerWidth: 1280,
			innerHeight: 720,
			devicePixelRatio: 1.5,
		};
		// borderX = 0, chromeHeight = 80
		const pt = viewportToScreen({ x: 100, y: 50 }, leftMonitorMetrics);
		expect(pt).toEqual({
			x: (-1920 + 100) * 1.5,
			y: (-200 + 80 + 50) * 1.5,
		});
		const roundTrip = screenToViewport(pt, leftMonitorMetrics);
		expect(roundTrip.x).toBeCloseTo(100, 6);
		expect(roundTrip.y).toBeCloseTo(50, 6);
	});

	it("uses Win32 physical clientRect calibration when available and matching", () => {
		const metrics: ViewportWindowMetrics = {
			screenX: -1280,
			screenY: 0,
			outerWidth: 1296,
			outerHeight: 820,
			innerWidth: 1280,
			innerHeight: 720,
			devicePixelRatio: 1.5,
			// Physical client area on left monitor: 1920px wide (= 1280 * 1.5), 1200px tall (120px chrome + 1080px viewport)
			clientRect: { left: -1920, top: 0, width: 1920, height: 1200 },
		};
		expect(computeViewportOriginPx(metrics)).toEqual({ x: -1920, y: 120 });
		expect(viewportToScreen({ x: 400, y: 200 }, metrics)).toEqual({
			x: -1320,
			y: 420,
		});
	});

	it("derives physical monitor DPI from Win32 clientRect even when devicePixelRatio is spoofed", () => {
		const spoofedDprMetrics: ViewportWindowMetrics = {
			screenX: 0,
			screenY: 0,
			outerWidth: 1296,
			outerHeight: 820,
			innerWidth: 1280,
			innerHeight: 720,
			// Spoofed DPR = 1.0, while real Windows monitor is scaled at 125% (1600x900 viewport + 115px top chrome)
			devicePixelRatio: 1,
			clientRect: { left: 150, top: 100, width: 1600, height: 1015 },
		};
		expect(effectiveViewportScale(spoofedDprMetrics)).toBeCloseTo(1.25, 6);
		expect(computeViewportOriginPx(spoofedDprMetrics)).toEqual({
			x: 150,
			y: 215,
		});
		expect(viewportToScreen({ x: 400, y: 200 }, spoofedDprMetrics)).toEqual({
			x: 650,
			y: 465,
		});
	});
});

describe("NativePointer batch dispatch, fallback, and cursor restoration", () => {
	it("dispatches an entire precomputed move or click trajectory in ONE native call", async () => {
		const mock = createMockTransport({
			cursor: { x: 60, y: 80 },
			bounds: { left: -1920, top: 0, width: 3840, height: 1080 },
		});
		const { page, getBroughtToFront } = createMockPage();
		const ptr = createNativePointer(page, {
			backend: "native",
			transport: mock.transport,
			seed: 1337,
		});

		expect(ptr.backend).toBe("native");

		const moveRes = await ptr.move(500, 350);
		expect(moveRes.backend).toBe("native");
		expect(mock.executeCalls.length).toBe(1);
		expect(mock.executeCalls[0].length).toBeGreaterThan(10);
		expect(moveRes.dispatchedSamples).toBe(mock.executeCalls[0].length);
		expect(getBroughtToFront()).toBe(1);
		expect(mock.focusCalls.length).toBe(1);
		expect(mock.focusCalls[0]).toEqual({
			pid: 4242,
			title: "Crimson Test Page",
		});

		// Both physical pixels (for SetCursorPos) and normalized virtual-desktop coords stay valid.
		for (const sample of mock.executeCalls[0]) {
			expect(Number.isInteger(sample.x)).toBe(true);
			expect(Number.isInteger(sample.y)).toBe(true);
			expect(sample.nx).toBeGreaterThanOrEqual(0);
			expect(sample.nx).toBeLessThanOrEqual(65535);
			expect(sample.ny).toBeGreaterThanOrEqual(0);
			expect(sample.ny).toBeLessThanOrEqual(65535);
		}

		const clickRes = await ptr.click("#submit-btn");
		expect(clickRes.backend).toBe("native");
		// Exactly ONE more native call for the entire move + stillness + down + hold + up click!
		expect(mock.executeCalls.length).toBe(2);
		const clickBatch = mock.executeCalls[1];
		expect(clickBatch.some((s) => s.action === "down")).toBe(true);
		expect(clickBatch.some((s) => s.action === "up")).toBe(true);
		expect(clickRes.metrics.pressHoldMs).toBeGreaterThanOrEqual(55);
		expect(clickRes.metrics.pressHoldMs).toBeLessThanOrEqual(160);
		expect(clickRes.metrics.submovementCount).toBeGreaterThanOrEqual(1);
		expect(clickRes.metrics.submovementCount).toBeLessThanOrEqual(5);
		expect(ptr.getLastMetrics()).toEqual(clickRes.metrics);

		await ptr.down("right");
		await ptr.up("right");
		expect(mock.buttonCalls).toEqual([
			{ action: "down", button: "right" },
			{ action: "up", button: "right" },
		]);

		await ptr.dispose();
		expect(mock.isDisposed()).toBe(true);
	});

	it("enforces cursor restoration policies: none, restore_after_action, restore_on_close", async () => {
		// Policy: none
		const mockNone = createMockTransport({ cursor: { x: 25, y: 35 } });
		const pageNone = createMockPage().page;
		const ptrNone = createNativePointer(pageNone, {
			backend: "native",
			cursorRestore: "none",
			transport: mockNone.transport,
			seed: 7,
		});
		await ptrNone.move(400, 300);
		expect(mockNone.setCursorCalls.length).toBe(0);
		await ptrNone.dispose();
		expect(mockNone.setCursorCalls.length).toBe(0);

		// Policy: restore_after_action
		const mockAfter = createMockTransport({ cursor: { x: 42, y: 84 } });
		const pageAfter = createMockPage().page;
		const ptrAfter = createNativePointer(pageAfter, {
			backend: "native",
			cursorRestore: "restore_after_action",
			transport: mockAfter.transport,
			seed: 8,
		});
		await ptrAfter.move(400, 300);
		expect(mockAfter.setCursorCalls.length).toBe(1);
		expect(mockAfter.setCursorCalls[0].x).toBe(42);
		expect(mockAfter.setCursorCalls[0].y).toBe(84);
		expect(mockAfter.getCursor()).toEqual({ x: 42, y: 84 });
		await ptrAfter.dispose();

		// Policy: restore_on_close
		const mockClose = createMockTransport({ cursor: { x: 99, y: 111 } });
		const pageClose = createMockPage();
		const ptrClose = createNativePointer(pageClose.page, {
			backend: "native",
			cursorRestore: "restore_on_close",
			transport: mockClose.transport,
			seed: 9,
		});
		await ptrClose.move(300, 250);
		await ptrClose.click({ x: 450, y: 320 });
		expect(mockClose.setCursorCalls.length).toBe(0);
		await ptrClose.dispose();
		expect(mockClose.setCursorCalls.length).toBe(1);
		expect(mockClose.setCursorCalls[0].x).toBe(99);
		expect(mockClose.setCursorCalls[0].y).toBe(111);
	});

	it("falls back cleanly to driver-side Playwright mouse input when configured or unavailable", async () => {
		const { page, mouseMoves, mouseDowns, mouseUps } = createMockPage();
		const ptr = createNativePointer(page, {
			backend: "driver",
			seed: 42,
			sleep: async () => undefined,
		});

		expect(ptr.backend).toBe("driver");

		const res = await ptr.click("#go");
		expect(res.backend).toBe("driver");
		expect(res.screenEndpoint).toBeNull();
		expect(mouseMoves.length).toBeGreaterThan(10);
		expect(mouseDowns.length).toBe(1);
		expect(mouseUps.length).toBe(1);
		expect(await ptr.getCursorPos()).toEqual(res.endpoint);

		await ptr.down("left");
		await ptr.up("left");
		expect(mouseDowns.length).toBe(2);
		expect(mouseUps.length).toBe(2);
		expect(await ptr.restoreCursor()).toBeNull();
		await ptr.dispose();
	});

	it("auto-selects driver fallback when native backend is unavailable on host", async () => {
		const { page, mouseMoves } = createMockPage();
		const ptr = createNativePointer(page, {
			backend: "auto",
			platform: "linux",
			nativeAvailable: false,
			seed: 101,
			sleep: async () => undefined,
		});
		expect(ptr.backend).toBe("driver");
		await ptr.move(250, 180);
		expect(mouseMoves.length).toBeGreaterThan(5);
		await ptr.dispose();
	});

	it("falls back to driver in auto mode when Win32 input desktop is blocked (inputAvailable: false)", async () => {
		const mock = createMockTransport();
		(mock.transport.getState as ReturnType<typeof vi.fn>).mockResolvedValue({
			cursor: { x: 0, y: 0 },
			bounds: { left: 0, top: 0, width: 1920, height: 1080 },
			inputAvailable: false,
			win32Error: 5,
		});
		const { page, mouseMoves, mouseDowns, mouseUps } = createMockPage();
		const ptr = createNativePointer(page, {
			backend: "auto",
			transport: mock.transport,
			seed: 55,
			sleep: async () => undefined,
		});
		const res = await ptr.click("#submit");
		expect(res.backend).toBe("driver");
		expect(mock.executeCalls.length).toBe(0);
		expect(mouseMoves.length).toBeGreaterThan(10);
		expect(mouseDowns.length).toBe(1);
		expect(mouseUps.length).toBe(1);
		await ptr.dispose();
	});

	it("fails loudly with zero driver fallback masking when backend: 'native' is denied or unavailable", async () => {
		const { page: linuxPage } = createMockPage();
		expect(() =>
			createNativePointer(linuxPage, {
				backend: "native",
				platform: "linux",
				nativeAvailable: false,
			}),
		).toThrow(/backend "native" requested/i);

		const deniedMock = createMockTransport();
		(
			deniedMock.transport.getState as ReturnType<typeof vi.fn>
		).mockResolvedValue({
			cursor: { x: 0, y: 0 },
			bounds: { left: 0, top: 0, width: 1920, height: 1080 },
			inputAvailable: false,
			win32Error: 5,
		});
		const { page, mouseMoves, mouseDowns, mouseUps } = createMockPage();
		const ptr = createNativePointer(page, {
			backend: "native",
			transport: deniedMock.transport,
			seed: 77,
		});
		await expect(ptr.click("#submit")).rejects.toThrow(
			/denied OS cursor access/i,
		);
		await expect(ptr.move(200, 150)).rejects.toThrow(
			/denied OS cursor access/i,
		);
		await expect(ptr.down()).rejects.toThrow(/denied OS cursor access/i);
		await expect(ptr.up()).rejects.toThrow(/denied OS cursor access/i);
		expect(mouseMoves).toHaveLength(0);
		expect(mouseDowns).toHaveLength(0);
		expect(mouseUps).toHaveLength(0);
		await ptr.dispose();

		const failedExecMock = createMockTransport();
		(
			failedExecMock.transport.executeTrajectory as ReturnType<typeof vi.fn>
		).mockResolvedValue({
			dispatched: 25,
			sentCount: 0,
			lastError: 5,
			elapsedMs: 1,
			cursor: { x: 100, y: 120 },
		});
		const ptrExecFail = createNativePointer(page, {
			backend: "native",
			transport: failedExecMock.transport,
			seed: 88,
		});
		await expect(ptrExecFail.click("#submit")).rejects.toThrow(
			/native dispatch failed/i,
		);
		expect(mouseMoves).toHaveLength(0);
		await ptrExecFail.dispose();
	});

	it("skips scrollIntoViewIfNeeded when target is already in viewport and passes humanConfig: false when off-screen", async () => {
		const inViewMock = createMockTransport();
		const inViewPage = createMockPage(undefined, {
			x: 360,
			y: 260,
			width: 240,
			height: 72,
		});
		const ptrInView = createNativePointer(inViewPage.page, {
			backend: "native",
			transport: inViewMock.transport,
			seed: 12,
			sleep: async () => undefined,
		});
		await ptrInView.click("#submit-btn");
		expect(inViewPage.locatorObj.scrollIntoViewIfNeeded).not.toHaveBeenCalled();
		await ptrInView.dispose();

		const offScreenMock = createMockTransport();
		const offScreenPage = createMockPage(undefined, {
			x: 360,
			y: 1200,
			width: 240,
			height: 72,
		});
		const ptrOffScreen = createNativePointer(offScreenPage.page, {
			backend: "native",
			transport: offScreenMock.transport,
			seed: 13,
			sleep: async () => undefined,
		});
		await ptrOffScreen.click("#below-fold");
		expect(
			offScreenPage.locatorObj.scrollIntoViewIfNeeded,
		).toHaveBeenCalledWith({
			humanConfig: false,
		});
		await ptrOffScreen.dispose();
	});

	it("honors realMouse boolean toggle (true => native OS cursor, false => in-page driver even when env is native)", async () => {
		const mock = createMockTransport();
		const { page, mouseMoves } = createMockPage();

		const realPtr = createNativePointer(page, {
			realMouse: true,
			transport: mock.transport,
			seed: 31,
		});
		expect(realPtr.backend).toBe("native");
		await realPtr.move(260, 180);
		expect(mock.executeCalls.length).toBe(1);
		expect(mouseMoves).toHaveLength(0);
		await realPtr.dispose();

		const virtualPtr = createNativePointer(page, {
			realMouse: false,
			env: { [POINTER_BACKEND_ENV]: "native" },
			transport: mock.transport,
			seed: 32,
			sleep: async () => undefined,
		});
		expect(virtualPtr.backend).toBe("driver");
		await virtualPtr.move(260, 180);
		expect(mock.executeCalls.length).toBe(1);
		expect(mouseMoves.length).toBeGreaterThan(5);
		await virtualPtr.dispose();

		// Explicit backend takes precedence over realMouse when both are passed.
		const overridePtr = createNativePointer(page, {
			backend: "driver",
			realMouse: true,
			transport: mock.transport,
			sleep: async () => undefined,
		});
		expect(overridePtr.backend).toBe("driver");
		await overridePtr.dispose();
	});

	it("enforces post-move stillness and press-hold floors on back-to-back move/down/up calls", async () => {
		const mock = createMockTransport();
		const { page } = createMockPage();
		const sleeps: number[] = [];
		const ptr = createNativePointer(page, {
			backend: "native",
			transport: mock.transport,
			seed: 21,
			sleep: async (ms: number) => {
				sleeps.push(ms);
			},
		});

		await ptr.move(320, 240);
		await ptr.down("left");
		await ptr.up("left");

		expect(sleeps.length).toBe(2);
		expect(sleeps[0]).toBeGreaterThanOrEqual(10);
		expect(sleeps[1]).toBeGreaterThanOrEqual(15);
		expect(mock.buttonCalls).toEqual([
			{ action: "down", button: "left" },
			{ action: "up", button: "left" },
		]);
		await ptr.dispose();
	});
});

describe("Win32PointerHelper persistent compilation and single-process reuse", () => {
	it.skipIf(!isWin32HelperAvailable())(
		"compiles once into os.tmpdir() and reuses a single persistent helper process",
		async () => {
			const exePath = ensureWin32HelperBinary();
			const tmpRoot = path.resolve(os.tmpdir()).toLowerCase();
			expect(path.resolve(exePath).toLowerCase().startsWith(tmpRoot)).toBe(
				true,
			);
			expect(fs.existsSync(exePath)).toBe(true);

			const helper = new Win32PointerHelper();
			try {
				expect(await helper.ping()).toBe(true);
				const state1 = await helper.getState();
				const state2 = await helper.getState();
				expect(state1.bounds.width).toBeGreaterThan(0);
				expect(state1.bounds.height).toBeGreaterThan(0);
				expect(typeof state2.cursor.x).toBe("number");
				expect(typeof state2.cursor.y).toBe("number");
				// Persistent process: spawned exactly once across all calls.
				expect(helper.getSpawnCount()).toBe(1);
			} finally {
				await helper.dispose();
			}
		},
	);
});
