import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as path from "node:path";
import { chromium } from "playwright-core";
import { describe, expect, it } from "vitest";
import {
	b64urlEncode,
	ed25519Sign,
	machineFingerprint,
	writeLeaseFileAtomic,
} from "../src/licensing.js";
import {
	createNativePointer,
	disposeAllSharedNativeHelpers,
	generatePointerTrajectory,
	isNativePointerPlatformSupported,
	type NativePointer,
	type PointerInjectionMechanism,
	probeNativePointerCapability,
	type ResolvedPointerBackend,
	resolveUserSessionIdentity,
	type TargetBox,
} from "../src/native_pointer/index.js";

interface RecordedDomPointerEvent {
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

interface LabTrustEvaluation {
	trustScore: 0 | 1;
	moveCount: number;
	duplicateZeroMoveRatio: number;
	prePressStillnessMs: number;
	pressHoldMs: number;
	dragMovesDuringHold: number;
	maxDragDistancePx: number;
	reasons: string[];
}

interface NativePointerRunReport {
	run: number;
	workerId?: number;
	platform: NodeJS.Platform;
	arch: string;
	backend: ResolvedPointerBackend;
	mechanism: PointerInjectionMechanism;
	nativeAvailable: boolean;
	nativeReason: string;
	pathLength: number;
	peakSpeed: number;
	submovementCount: number;
	overshootCount: number;
	pressHoldMs: number;
	sampleCount: number;
	trustScore: number;
}

/**
 * In-page pointer telemetry quality evaluator shared across all platforms
 * (`win32`, `linux`, `darwin` `x64` & `arm64`) on the local 127.0.0.1 lab page.
 */
function evaluateLabPointerTelemetry(
	events: RecordedDomPointerEvent[],
	buttonBox: TargetBox,
	expectScreenChromeOffset: boolean,
): LabTrustEvaluation {
	const reasons: string[] = [];
	if (events.length === 0) {
		return {
			trustScore: 0,
			moveCount: 0,
			duplicateZeroMoveRatio: 1,
			prePressStillnessMs: 0,
			pressHoldMs: 0,
			dragMovesDuringHold: 0,
			maxDragDistancePx: 0,
			reasons: ["no_events"],
		};
	}

	if (events.some((e) => !e.isTrusted)) {
		reasons.push("untrusted_event");
	}
	if (events.some((e) => e.type === "wheel")) {
		reasons.push("unexpected_wheel_event");
	}

	const downIdx = events.findIndex((e) => e.type === "mousedown");
	const upIdx = events.findIndex(
		(e, idx) => idx > downIdx && e.type === "mouseup",
	);
	const clickEvent = events.find((e) => e.type === "click");

	if (downIdx < 0 || upIdx < 0 || !clickEvent) {
		reasons.push("missing_click_lifecycle");
		return {
			trustScore: 0,
			moveCount: 0,
			duplicateZeroMoveRatio: 0,
			prePressStillnessMs: 0,
			pressHoldMs: 0,
			dragMovesDuringHold: 0,
			maxDragDistancePx: 0,
			reasons,
		};
	}

	const downEv = events[downIdx];
	const upEv = events[upIdx];

	// Real OS pointer injection carries desktop screenX/screenY offset from clientX/clientY
	// whenever the window has chrome or a non-(0,0) desktop origin; raw CDP sets screen===client.
	if (expectScreenChromeOffset) {
		const hasOffset =
			Math.abs(downEv.screenX - downEv.clientX) > 0 ||
			Math.abs(downEv.screenY - downEv.clientY) > 0;
		if (!hasOffset) {
			reasons.push("cdp_screen_equals_client");
		}
	}

	const cx = buttonBox.x + buttonBox.width / 2;
	const cy = buttonBox.y + buttonBox.height / 2;
	const insideButton =
		downEv.clientX >= buttonBox.x &&
		downEv.clientX <= buttonBox.x + buttonBox.width &&
		downEv.clientY >= buttonBox.y &&
		downEv.clientY <= buttonBox.y + buttonBox.height;
	if (!insideButton) {
		reasons.push("outside_button");
	}
	if (Math.hypot(downEv.clientX - cx, downEv.clientY - cy) < 0.05) {
		reasons.push("dead_center_hit");
	}

	const movesBeforeDown = events
		.slice(0, downIdx)
		.filter((e) => e.type === "mousemove");
	if (movesBeforeDown.length < 6) {
		reasons.push("insufficient_approach_moves");
	}

	let pathPx = 0;
	let duplicateZeroMoves = 0;
	for (let i = 1; i < movesBeforeDown.length; i++) {
		const prev = movesBeforeDown[i - 1];
		const curr = movesBeforeDown[i];
		const step = Math.hypot(
			curr.clientX - prev.clientX,
			curr.clientY - prev.clientY,
		);
		pathPx += step;
		if (
			step === 0 &&
			curr.movementX === 0 &&
			curr.movementY === 0 &&
			curr.buttons === 0
		) {
			duplicateZeroMoves += 1;
		}
	}
	if (pathPx < 15) {
		reasons.push("approach_path_too_short");
	}

	const duplicateZeroMoveRatio =
		movesBeforeDown.length > 1
			? duplicateZeroMoves / (movesBeforeDown.length - 1)
			: 0;
	if (duplicateZeroMoveRatio > 0.15) {
		reasons.push("synthetic_zero_delta_move_spam");
	}

	const lastMoveBeforeDown = movesBeforeDown[movesBeforeDown.length - 1];
	const prePressStillnessMs = lastMoveBeforeDown
		? Number((downEv.timeStamp - lastMoveBeforeDown.timeStamp).toFixed(3))
		: 0;
	if (prePressStillnessMs < 45) {
		reasons.push("missing_pre_press_stillness");
	}

	const pressHoldMs = Number((upEv.timeStamp - downEv.timeStamp).toFixed(3));
	if (pressHoldMs < 40 || pressHoldMs > 400) {
		reasons.push("unnatural_press_hold_duration");
	}

	const movesDuringHold = events
		.slice(downIdx + 1, upIdx)
		.filter((e) => e.type === "mousemove");
	let maxDragDistancePx = 0;
	for (const mv of movesDuringHold) {
		const d = Math.hypot(
			mv.clientX - downEv.clientX,
			mv.clientY - downEv.clientY,
		);
		if (d > maxDragDistancePx) maxDragDistancePx = d;
		if (upEv.timeStamp - mv.timeStamp < 5) {
			reasons.push("synthetic_move_before_mouseup");
		}
	}
	if (
		Math.hypot(upEv.clientX - downEv.clientX, upEv.clientY - downEv.clientY) >
			1 ||
		maxDragDistancePx > 1
	) {
		reasons.push("drag_displacement_during_click");
	}

	return {
		trustScore: reasons.length === 0 ? 1 : 0,
		moveCount: movesBeforeDown.length,
		duplicateZeroMoveRatio: Number(duplicateZeroMoveRatio.toFixed(4)),
		prePressStillnessMs,
		pressHoldMs,
		dragMovesDuringHold: movesDuringHold.length,
		maxDragDistancePx: Number(maxDragDistancePx.toFixed(3)),
		reasons,
	};
}

function findSmokeBrowserExecutable(): string | null {
	const explicit = process.env.CRIMSON_BINARY?.trim();
	if (explicit && fs.existsSync(explicit)) return explicit;

	try {
		const pwExe = chromium.executablePath();
		if (pwExe && fs.existsSync(pwExe)) return pwExe;
	} catch {
		// Playwright browser not installed.
	}

	if (process.platform === "win32") {
		const candidates = [
			path.join(
				process.env.ProgramFiles || "C:\\Program Files",
				"Google",
				"Chrome",
				"Application",
				"chrome.exe",
			),
			path.join(
				process.env["ProgramFiles(x86)"] || "C:\\Program Files (x86)",
				"Microsoft",
				"Edge",
				"Application",
				"msedge.exe",
			),
			path.join(
				process.env.ProgramFiles || "C:\\Program Files",
				"Microsoft",
				"Edge",
				"Application",
				"msedge.exe",
			),
		];
		for (const candidate of candidates) {
			if (fs.existsSync(candidate)) return candidate;
		}
	} else if (process.platform === "darwin") {
		const candidates = [
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		];
		for (const candidate of candidates) {
			if (fs.existsSync(candidate)) return candidate;
		}
	} else if (process.platform === "linux") {
		const candidates = [
			"/usr/bin/google-chrome",
			"/usr/bin/google-chrome-stable",
			"/usr/bin/chromium",
			"/usr/bin/chromium-browser",
		];
		for (const candidate of candidates) {
			if (fs.existsSync(candidate)) return candidate;
		}
	}

	return null;
}

function buildOptionalCrimsonLeaseEnv(
	tmpDir: string,
): Record<string, string> | undefined {
	const keypairPath = process.env.CRIMSON_KEYPAIR?.trim();
	if (!keypairPath || !fs.existsSync(keypairPath)) return undefined;

	const raw = JSON.parse(
		fs.readFileSync(keypairPath, "utf-8").replace(/^\uFEFF/, ""),
	) as Record<string, string>;
	const priv =
		raw.pkcs8Base64 ??
		raw.private_key_pkcs8_b64 ??
		raw.privateKeyBase64 ??
		raw.private_key ??
		"";
	if (!priv) return undefined;

	const now = Math.floor(Date.now() / 1000);
	const payload = {
		v: 1,
		sub: "native-pointer-smoke",
		tier: "pro",
		iat: now,
		exp: now + 600,
		grace: 300,
		nonce: randomBytes(32).toString("hex"),
		machine: machineFingerprint(),
		seats: 8,
		sealed_key: randomBytes(32).toString("hex"),
	};
	const payloadBytes = Buffer.from(JSON.stringify(payload), "utf-8");
	const sig = ed25519Sign(Buffer.from(priv, "base64"), payloadBytes);
	const lease = `${b64urlEncode(payloadBytes)}.${b64urlEncode(sig)}`;
	const leaseFile = path.join(tmpDir, "smoke.lease");
	writeLeaseFileAtomic(leaseFile, lease);

	return {
		CRIMSON_LEASE: lease,
		CRIMSON_LEASE_FILE: leaseFile,
	};
}

function startLocalLabServer(defaultTitle: string): Promise<{
	server: http.Server;
	url: string;
}> {
	const evaluatorSource = evaluateLabPointerTelemetry.toString();
	const renderHtml = (title: string) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>${title}</title>
<style>
  html, body {
    margin: 0;
    padding: 0;
    width: 100%;
    height: 100%;
    background: #10141c;
    color: #f3f6fb;
    font-family: system-ui, sans-serif;
  }
  .stage {
    position: relative;
    width: 100%;
    height: 100%;
  }
  #submit-btn {
    position: absolute;
    left: 240px;
    top: 200px;
    width: 220px;
    height: 68px;
    font-size: 20px;
    font-weight: 600;
    border: 2px solid #ff4d6d;
    border-radius: 10px;
    background: #1f2937;
    color: #ffffff;
    cursor: pointer;
  }
  #result {
    position: absolute;
    left: 240px;
    top: 292px;
    font-family: ui-monospace, monospace;
    font-size: 18px;
  }
</style>
</head>
<body>
  <div class="stage">
    <button id="submit-btn" type="button">Verify Pointer</button>
    <div id="result"></div>
  </div>
  <script>
    const evaluateLabPointerTelemetry = ${evaluatorSource};
    window.__labEvents = [];
    window.__labEvaluation = null;
    window.__labReset = () => {
      window.__labEvents = [];
      window.__labEvaluation = null;
      document.getElementById("result").textContent = "";
    };

    function recordEvent(e) {
      window.__labEvents.push({
        type: e.type,
        isTrusted: Boolean(e.isTrusted),
        screenX: Number(e.screenX) || 0,
        screenY: Number(e.screenY) || 0,
        clientX: Number(e.clientX) || 0,
        clientY: Number(e.clientY) || 0,
        movementX: Number(e.movementX) || 0,
        movementY: Number(e.movementY) || 0,
        buttons: Number(e.buttons) || 0,
        button: Number(e.button) || 0,
        detail: Number(e.detail) || 0,
        timeStamp: Number(e.timeStamp) || performance.now()
      });
    }

    for (const type of ["pointermove", "mousemove", "pointerdown", "mousedown", "pointerup", "mouseup", "wheel"]) {
      window.addEventListener(type, recordEvent, { capture: true, passive: true });
    }

    const btn = document.getElementById("submit-btn");
    const resultEl = document.getElementById("result");
    btn.addEventListener("click", (e) => {
      recordEvent(e);
      const rect = btn.getBoundingClientRect();
      const expectOffset =
        (window.outerHeight - window.innerHeight) > 8 ||
        window.screenX !== 0 ||
        window.screenY !== 0;
      const evaluation = evaluateLabPointerTelemetry(
        window.__labEvents,
        { x: rect.left, y: rect.top, width: rect.width, height: rect.height },
        expectOffset
      );
      window.__labEvaluation = evaluation;
      resultEl.textContent = "trust score: " + evaluation.trustScore;
      // Clear accumulated buffer after scoring so repeated clicks on the same page
      // each measure their own clean approach + stillness + hold lifecycle.
      window.__labEvents = [];
    });
  </script>
</body>
</html>`;

	return new Promise((resolve, reject) => {
		const server = http.createServer((req, res) => {
			const parsed = new URL(req.url ?? "/", "http://127.0.0.1");
			const customTitle = parsed.searchParams.get("title") || defaultTitle;
			res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
			res.end(renderHtml(customTitle));
		});
		server.once("error", reject);
		server.listen(0, "127.0.0.1", () => {
			const addr = server.address();
			if (!addr || typeof addr === "string") {
				reject(new Error("Failed to bind local lab server on 127.0.0.1"));
				return;
			}
			resolve({ server, url: `http://127.0.0.1:${addr.port}/` });
		});
	});
}

function simulateFixedNativeDomStream(
	seed: number,
	buttonViewportBox: TargetBox,
	viewportOriginScreen: { x: number; y: number },
): RecordedDomPointerEvent[] {
	const screenBox: TargetBox = {
		x: viewportOriginScreen.x + buttonViewportBox.x,
		y: viewportOriginScreen.y + buttonViewportBox.y,
		width: buttonViewportBox.width,
		height: buttonViewportBox.height,
	};
	const traj = generatePointerTrajectory({
		start: { x: viewportOriginScreen.x + 60, y: viewportOriginScreen.y + 70 },
		target: screenBox,
		click: true,
		button: "left",
		seed,
	});

	const events: RecordedDomPointerEvent[] = [];
	let lastPx = Math.round(traj.samples[0].x) - 1;
	let lastPy = Math.round(traj.samples[0].y) - 1;
	let buttons = 0;

	for (const s of traj.samples) {
		const px = Math.round(s.x);
		const py = Math.round(s.y);
		const clientX = px - viewportOriginScreen.x;
		const clientY = py - viewportOriginScreen.y;

		if (s.action === "move") {
			if (px === lastPx && py === lastPy) continue;
			const movementX = events.length === 0 ? 0 : px - lastPx;
			const movementY = events.length === 0 ? 0 : py - lastPy;
			lastPx = px;
			lastPy = py;
			events.push({
				type: "mousemove",
				isTrusted: true,
				screenX: px,
				screenY: py,
				clientX,
				clientY,
				movementX,
				movementY,
				buttons,
				button: 0,
				detail: 0,
				timeStamp: 100 + s.tMs,
			});
		} else if (s.action === "down") {
			buttons = 1;
			events.push({
				type: "mousedown",
				isTrusted: true,
				screenX: lastPx,
				screenY: lastPy,
				clientX: lastPx - viewportOriginScreen.x,
				clientY: lastPy - viewportOriginScreen.y,
				movementX: 0,
				movementY: 0,
				buttons: 1,
				button: 0,
				detail: 1,
				timeStamp: 100 + s.tMs,
			});
		} else if (s.action === "up") {
			buttons = 0;
			events.push({
				type: "mouseup",
				isTrusted: true,
				screenX: lastPx,
				screenY: lastPy,
				clientX: lastPx - viewportOriginScreen.x,
				clientY: lastPy - viewportOriginScreen.y,
				movementX: 0,
				movementY: 0,
				buttons: 0,
				button: 0,
				detail: 1,
				timeStamp: 100 + s.tMs,
			});
			events.push({
				type: "click",
				isTrusted: true,
				screenX: lastPx,
				screenY: lastPy,
				clientX: lastPx - viewportOriginScreen.x,
				clientY: lastPy - viewportOriginScreen.y,
				movementX: 0,
				movementY: 0,
				buttons: 0,
				button: 0,
				detail: 1,
				timeStamp: 100 + s.tMs + 0.1,
			});
		}
	}

	return events;
}

describe("lab pointer telemetry scorer (event-stream diff regression)", () => {
	const buttonBox: TargetBox = { x: 240, y: 200, width: 220, height: 68 };
	const viewportOrigin = { x: 128, y: 172 };

	it("scores 0 on the pre-fix action path defects (0ms move before down/up + CDP fallback)", () => {
		const clean = simulateFixedNativeDomStream(101, buttonBox, viewportOrigin);
		const downIdx = clean.findIndex((e) => e.type === "mousedown");
		const downEv = clean[downIdx];

		const withZeroMsPreDownMove = [
			...clean.slice(0, downIdx),
			{
				...downEv,
				type: "mousemove",
				buttons: 0,
				detail: 0,
				timeStamp: downEv.timeStamp - 0.02,
			},
			...clean.slice(downIdx),
		];
		const eval1 = evaluateLabPointerTelemetry(
			withZeroMsPreDownMove,
			buttonBox,
			true,
		);
		expect(eval1.trustScore).toBe(0);
		expect(eval1.reasons).toContain("missing_pre_press_stillness");

		const upIdx = clean.findIndex((e) => e.type === "mouseup");
		const upEv = clean[upIdx];
		const withPreUpDragMove = [
			...clean.slice(0, upIdx),
			{
				...upEv,
				type: "mousemove",
				clientX: upEv.clientX + 2,
				screenX: upEv.screenX + 2,
				movementX: 2,
				buttons: 1,
				detail: 0,
				timeStamp: upEv.timeStamp - 0.02,
			},
			...clean.slice(upIdx),
		];
		const eval2 = evaluateLabPointerTelemetry(
			withPreUpDragMove,
			buttonBox,
			true,
		);
		expect(eval2.trustScore).toBe(0);
		expect(eval2.reasons).toContain("synthetic_move_before_mouseup");

		const cdpEvents = clean.map((e) => ({
			...e,
			screenX: e.clientX,
			screenY: e.clientY,
		}));
		const eval3 = evaluateLabPointerTelemetry(cdpEvents, buttonBox, true);
		expect(eval3.trustScore).toBe(0);
		expect(eval3.reasons).toContain("cdp_screen_equals_client");
	});

	it("scores trust score: 1 across consecutive seeded native trajectories", () => {
		for (const seed of [20261201, 20261202, 20261203]) {
			const stream = simulateFixedNativeDomStream(
				seed,
				buttonBox,
				viewportOrigin,
			);
			const res = evaluateLabPointerTelemetry(stream, buttonBox, true);
			expect(res.reasons).toEqual([]);
			expect(res.trustScore).toBe(1);
			expect(res.duplicateZeroMoveRatio).toBe(0);
			expect(res.prePressStillnessMs).toBeGreaterThanOrEqual(80);
			expect(res.pressHoldMs).toBeGreaterThanOrEqual(55);
			expect(res.dragMovesDuringHold).toBe(0);
		}
	});
});

const SMOKE_EXECUTABLE = findSmokeBrowserExecutable();
const CAN_RUN_LIVE_NATIVE_SMOKE =
	isNativePointerPlatformSupported() &&
	SMOKE_EXECUTABLE !== null &&
	(!process.env.CI || process.env.CRIMSON_NATIVE_SMOKE === "1");

describe("cross-platform live native pointer local lab smoke suite", () => {
	it.skipIf(!CAN_RUN_LIVE_NATIVE_SMOKE)(
		"achieves trust score: 1 with backend === 'native' across 3 consecutive runs and fails loudly if injection is denied",
		async () => {
			const session = resolveUserSessionIdentity();
			const batchId = `${Date.now()}-${randomBytes(3).toString("hex")}`;
			const reportDir = path.join(session.reportsDir, `single-${batchId}`);
			fs.mkdirSync(reportDir, { recursive: true });

			const capability = await probeNativePointerCapability();
			if (!capability.nativeAvailable) {
				await disposeAllSharedNativeHelpers().catch(() => undefined);
				throw new Error(
					`Native pointer smoke test aborted loudly on ${capability.platform}/${capability.arch} (${capability.mechanism}): ${capability.reason}. Driver fallback is never accepted as a native pass.`,
				);
			}

			const reports: NativePointerRunReport[] = [];

			try {
				for (let run = 1; run <= 3; run++) {
					const runTag = `${batchId}-r${run}`;
					const pageTitle = `Crimson Native Pointer Lab ${runTag}`;
					const tmpDir = fs.mkdtempSync(
						path.join(session.sessionRoot, `lab-r${run}-`),
					);
					const profileDir = path.join(tmpDir, "profile");
					fs.mkdirSync(profileDir, { recursive: true });

					const { server, url } = await startLocalLabServer(pageTitle);
					let context: Awaited<
						ReturnType<typeof chromium.launchPersistentContext>
					> | null = null;
					let nativePointer: NativePointer | null = null;

					try {
						const leaseEnv = buildOptionalCrimsonLeaseEnv(tmpDir);
						const launchEnv = leaseEnv
							? { ...process.env, ...leaseEnv }
							: undefined;

						context = await chromium.launchPersistentContext(profileDir, {
							executablePath: SMOKE_EXECUTABLE as string,
							headless: false,
							viewport: null,
							args: [
								"--window-position=120,80",
								"--window-size=800,600",
								"--no-first-run",
								"--no-default-browser-check",
								...(process.platform === "linux" &&
								capability.mechanism === "linux_xtest"
									? ["--ozone-platform=x11"]
									: []),
							],
							...(launchEnv ? { env: launchEnv } : {}),
						});

						const page = context.pages()[0] ?? (await context.newPage());
						await page.goto(`${url}?title=${encodeURIComponent(pageTitle)}`, {
							waitUntil: "domcontentloaded",
						});
						await page.waitForSelector("#submit-btn", { state: "visible" });

						nativePointer = createNativePointer(page, {
							backend: "native",
							cursorRestore: "restore_on_close",
							windowTitle: pageTitle,
						});

						const clickResult = await nativePointer.click("#submit-btn");
						expect(clickResult.backend).toBe("native");
						expect(clickResult.win32Error ?? 0).toBe(0);
						expect(clickResult.sentSamples).toBe(clickResult.dispatchedSamples);

						const domResultText = (
							(await page.locator("#result").textContent()) ?? ""
						).trim();
						const match = /^trust score:\s*(\d+)$/i.exec(domResultText);
						const trustScore = match ? Number(match[1]) : -1;

						const report: NativePointerRunReport = {
							run,
							platform: clickResult.platform,
							arch: clickResult.arch,
							backend: clickResult.backend,
							mechanism: clickResult.mechanism,
							nativeAvailable: clickResult.nativeAvailable,
							nativeReason: clickResult.nativeReason,
							pathLength: clickResult.metrics.pathLength,
							peakSpeed: clickResult.metrics.peakSpeed,
							submovementCount: clickResult.metrics.submovementCount,
							overshootCount: clickResult.metrics.overshootCount,
							pressHoldMs: clickResult.metrics.pressHoldMs,
							sampleCount: clickResult.metrics.sampleCount,
							trustScore,
						};

						const reportPath = path.join(reportDir, `run-${run}.json`);
						fs.writeFileSync(
							reportPath,
							`${JSON.stringify(report, null, 2)}\n`,
							"utf-8",
						);
						reports.push(report);

						console.log(
							`[native-pointer-lab ${report.platform}/${report.arch} run ${run}/3] ${domResultText} -> ${reportPath}`,
							JSON.stringify(report),
						);

						expect(domResultText).toBe("trust score: 1");
						expect(report.backend).toBe("native");
						expect(report.nativeAvailable).toBe(true);
						expect(report.trustScore).toBe(1);
					} finally {
						await nativePointer?.dispose().catch(() => undefined);
						await context?.close().catch(() => undefined);
						await new Promise<void>((resolve) => server.close(() => resolve()));
						fs.rmSync(tmpDir, { recursive: true, force: true });
					}
				}

				fs.writeFileSync(
					path.join(reportDir, "summary.json"),
					`${JSON.stringify(reports, null, 2)}\n`,
					"utf-8",
				);
				expect(reports).toHaveLength(3);
				expect(reports.every((r) => r.trustScore === 1)).toBe(true);
			} finally {
				await disposeAllSharedNativeHelpers().catch(() => undefined);
			}
		},
		90_000,
	);

	it.skipIf(!CAN_RUN_LIVE_NATIVE_SMOKE)(
		"serializes 4 concurrent workers across 20 total live clicks with every run achieving trust score: 1",
		async () => {
			const session = resolveUserSessionIdentity();
			const batchId = `${Date.now()}-${randomBytes(3).toString("hex")}`;
			const reportDir = path.join(session.reportsDir, `multi-${batchId}`);
			fs.mkdirSync(reportDir, { recursive: true });

			const capability = await probeNativePointerCapability();
			if (!capability.nativeAvailable) {
				await disposeAllSharedNativeHelpers().catch(() => undefined);
				throw new Error(
					`Multi-worker native smoke test aborted loudly on ${capability.platform}/${capability.arch}: ${capability.reason}.`,
				);
			}

			const { server, url } = await startLocalLabServer("Crimson Multi Lab");
			const workerCount = 4;
			const clicksPerWorker = 5;
			const tmpRoot = fs.mkdtempSync(
				path.join(session.sessionRoot, "multi-workers-"),
			);
			const leaseEnv = buildOptionalCrimsonLeaseEnv(tmpRoot);
			const launchEnv = leaseEnv ? { ...process.env, ...leaseEnv } : undefined;

			const contexts: Array<
				Awaited<ReturnType<typeof chromium.launchPersistentContext>>
			> = [];
			const pointers: NativePointer[] = [];

			try {
				const workerTasks = Array.from({ length: workerCount }, (_, idx) => {
					const workerId = idx + 1;
					const winX = 60 + (idx % 2) * 320;
					const winY = 50 + Math.floor(idx / 2) * 180;
					const pageTitle = `Crimson Worker ${workerId} ${batchId}`;
					const profileDir = path.join(tmpRoot, `worker-${workerId}`);
					fs.mkdirSync(profileDir, { recursive: true });

					return async (): Promise<NativePointerRunReport[]> => {
						const ctx = await chromium.launchPersistentContext(profileDir, {
							executablePath: SMOKE_EXECUTABLE as string,
							headless: false,
							viewport: null,
							args: [
								`--window-position=${winX},${winY}`,
								"--window-size=720,540",
								"--no-first-run",
								"--no-default-browser-check",
								...(process.platform === "linux" &&
								capability.mechanism === "linux_xtest"
									? ["--ozone-platform=x11"]
									: []),
							],
							...(launchEnv ? { env: launchEnv } : {}),
						});
						contexts.push(ctx);

						const page = ctx.pages()[0] ?? (await ctx.newPage());
						await page.goto(`${url}?title=${encodeURIComponent(pageTitle)}`, {
							waitUntil: "domcontentloaded",
						});
						await page.waitForSelector("#submit-btn", { state: "visible" });

						const ptr = createNativePointer(page, {
							backend: "native",
							windowTitle: pageTitle,
							lockTimeoutMs: 60_000,
						});
						pointers.push(ptr);

						const workerReports: NativePointerRunReport[] = [];
						for (let clickIdx = 1; clickIdx <= clicksPerWorker; clickIdx++) {
							const res = await ptr.click("#submit-btn");
							expect(res.backend).toBe("native");

							const domText = (
								(await page.locator("#result").textContent()) ?? ""
							).trim();
							const match = /^trust score:\s*(\d+)$/i.exec(domText);
							const trustScore = match ? Number(match[1]) : -1;

							const rep: NativePointerRunReport = {
								run: (workerId - 1) * clicksPerWorker + clickIdx,
								workerId,
								platform: res.platform,
								arch: res.arch,
								backend: res.backend,
								mechanism: res.mechanism,
								nativeAvailable: res.nativeAvailable,
								nativeReason: res.nativeReason,
								pathLength: res.metrics.pathLength,
								peakSpeed: res.metrics.peakSpeed,
								submovementCount: res.metrics.submovementCount,
								overshootCount: res.metrics.overshootCount,
								pressHoldMs: res.metrics.pressHoldMs,
								sampleCount: res.metrics.sampleCount,
								trustScore,
							};

							fs.writeFileSync(
								path.join(
									reportDir,
									`worker-${workerId}-click-${clickIdx}.json`,
								),
								`${JSON.stringify(rep, null, 2)}\n`,
								"utf-8",
							);
							expect(domText).toBe("trust score: 1");
							expect(rep.trustScore).toBe(1);
							workerReports.push(rep);
						}
						return workerReports;
					};
				});

				const nested = await Promise.all(workerTasks.map((fn) => fn()));
				const allReports = nested.flat();
				fs.writeFileSync(
					path.join(reportDir, "multi-worker-summary.json"),
					`${JSON.stringify(allReports, null, 2)}\n`,
					"utf-8",
				);

				expect(allReports).toHaveLength(20);
				expect(allReports.every((r) => r.backend === "native")).toBe(true);
				expect(allReports.every((r) => r.trustScore === 1)).toBe(true);
			} finally {
				await Promise.all(
					pointers.map((p) => p.dispose().catch(() => undefined)),
				);
				await Promise.all(
					contexts.map((c) => c.close().catch(() => undefined)),
				);
				await disposeAllSharedNativeHelpers().catch(() => undefined);
				await new Promise<void>((resolve) => server.close(() => resolve()));
				fs.rmSync(tmpRoot, { recursive: true, force: true });
			}
		},
		180_000,
	);
});
