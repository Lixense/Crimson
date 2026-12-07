/**
 * Multi-user / multi-session / multi-process native pointer concurrency tests:
 * - Per-user, per-session isolated state directories in os.tmpdir()
 * - 4 concurrent OS child processes x 5 clicks = 20 clicks sharing ONE cursor
 *   domain: proves zero interleaved trajectories, zero lost clicks, 20/20
 *   trust score: 1, and complete per-run JSON reports
 * - Parallel non-blocking execution when cursor domains differ (multi-session / Xvfb)
 * - Lock timeout (`PointerLockTimeoutError`) proven
 * - Crashed worker (`SIGKILL` while holding lock) stale-lock recovery & orphan helper sweep proven
 */

import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
	CrossProcessCursorLock,
	PointerLockTimeoutError,
	registerHelperProcess,
	resolveUserSessionIdentity,
	sweepOrphanedHelpers,
} from "../src/native_pointer/index.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DIST_INDEX_URL = new URL("../dist/index.js", import.meta.url).href;

describe("multi-user & multi-session state isolation, lock timeout, crash recovery, and 4-worker 20-click concurrency", () => {
	it("isolates binaries, helpers, reports, and locks across OS users and display/RDP sessions", () => {
		const tmpBase = fs.mkdtempSync(
			path.join(os.tmpdir(), "crimson-session-iso-"),
		);
		try {
			const winRdp1 = resolveUserSessionIdentity({
				baseTmpDir: tmpBase,
				platform: "win32",
				env: { USERNAME: "alice", SESSIONNAME: "RDP-Tcp#1" },
				win32SessionId: 2,
			});
			const winRdp2 = resolveUserSessionIdentity({
				baseTmpDir: tmpBase,
				platform: "win32",
				env: { USERNAME: "bob", SESSIONNAME: "RDP-Tcp#2" },
				win32SessionId: 3,
			});
			expect(winRdp1.binDir).not.toBe(winRdp2.binDir);
			expect(winRdp1.helpersDir).not.toBe(winRdp2.helpersDir);
			expect(winRdp1.reportsDir).not.toBe(winRdp2.reportsDir);
			expect(winRdp1.locksRoot).not.toBe(winRdp2.locksRoot);

			const linuxXvfb99 = resolveUserSessionIdentity({
				baseTmpDir: tmpBase,
				platform: "linux",
				env: { USER: "svc", DISPLAY: ":99" },
			});
			const linuxXvfb100 = resolveUserSessionIdentity({
				baseTmpDir: tmpBase,
				platform: "linux",
				env: { USER: "svc", DISPLAY: ":100" },
			});
			expect(linuxXvfb99.sessionRoot).not.toBe(linuxXvfb100.sessionRoot);
			expect(linuxXvfb99.binDir).not.toBe(linuxXvfb100.binDir);
			expect(linuxXvfb99.reportsDir).not.toBe(linuxXvfb100.reportsDir);
		} finally {
			fs.rmSync(tmpBase, { recursive: true, force: true });
		}
	});

	it("throws PointerLockTimeoutError when a shared cursor domain stays busy past lockTimeoutMs, then recovers cleanly", async () => {
		const locksRoot = fs.mkdtempSync(
			path.join(os.tmpdir(), "crimson-lock-timeout-"),
		);
		try {
			const lockA = new CrossProcessCursorLock({
				cursorDomainId: "shared-desktop-0",
				locksRoot,
			});
			const lockB = new CrossProcessCursorLock({
				cursorDomainId: "shared-desktop-0",
				locksRoot,
			});

			const leaseA = await lockA.acquire({ timeoutMs: 2_000 });
			try {
				await expect(
					lockB.acquire({ timeoutMs: 110, pollIntervalMs: 10 }),
				).rejects.toThrow(PointerLockTimeoutError);
			} finally {
				await leaseA.release();
			}

			// Subsequent contender acquires immediately once leaseA releases.
			const leaseAfter = await lockB.acquire({ timeoutMs: 1_000 });
			expect(leaseAfter.cursorDomainId).toBe("shared-desktop-0");
			await leaseAfter.release();
		} finally {
			fs.rmSync(locksRoot, { recursive: true, force: true });
		}
	});

	it("runs independent cursor domains concurrently with zero cross-domain blocking", async () => {
		const locksRoot = fs.mkdtempSync(
			path.join(os.tmpdir(), "crimson-lock-parallel-"),
		);
		try {
			const domains = [
				"linux-x11-_101",
				"linux-x11-_102",
				"linux-x11-_103",
				"linux-x11-_104",
			];
			const intervals: Array<{ start: number; end: number }> = [];

			await Promise.all(
				domains.map(async (domain) => {
					const lock = new CrossProcessCursorLock({
						cursorDomainId: domain,
						locksRoot,
					});
					await lock.withLock(async () => {
						const start = performance.now();
						await new Promise((r) => setTimeout(r, 80));
						intervals.push({ start, end: performance.now() });
					});
				}),
			);

			expect(intervals).toHaveLength(4);
			const maxStart = Math.max(...intervals.map((i) => i.start));
			const minEnd = Math.min(...intervals.map((i) => i.end));
			// All 4 domains held their locks simultaneously (overlapping window > 0).
			expect(minEnd).toBeGreaterThan(maxStart);
		} finally {
			fs.rmSync(locksRoot, { recursive: true, force: true });
		}
	});

	it("recovers automatically when a lock-holding worker process crashes (SIGKILL) and sweeps orphaned helpers", async () => {
		const tmpDir = fs.mkdtempSync(
			path.join(os.tmpdir(), "crimson-crash-recovery-"),
		);
		const locksRoot = path.join(tmpDir, "locks");
		const helpersDir = path.join(tmpDir, "helpers");
		fs.mkdirSync(locksRoot, { recursive: true });
		fs.mkdirSync(helpersDir, { recursive: true });

		try {
			// 1. Spawn a real child process that acquires the cursor lock and never releases it.
			const crasherScript = path.join(tmpDir, "crasher.mjs");
			fs.writeFileSync(
				crasherScript,
				`import { CrossProcessCursorLock } from ${JSON.stringify(DIST_INDEX_URL)};
const lock = new CrossProcessCursorLock({
  cursorDomainId: "crash-domain",
  locksRoot: ${JSON.stringify(locksRoot)},
});
const lease = await lock.acquire({ timeoutMs: 5000 });
process.stdout.write("LOCKED:" + lease.token + "\\n");
setInterval(() => {}, 10000);
`,
				"utf-8",
			);

			const crasher = spawn(process.execPath, [crasherScript], {
				cwd: HERE,
				stdio: ["ignore", "pipe", "pipe"],
				windowsHide: true,
			});

			await new Promise<void>((resolve, reject) => {
				let buf = "";
				crasher.stdout.setEncoding("utf-8");
				crasher.stdout.on("data", (chunk: string) => {
					buf += chunk;
					if (buf.includes("LOCKED:")) resolve();
				});
				crasher.once("error", reject);
				crasher.once("exit", (code) => {
					if (!buf.includes("LOCKED:")) {
						reject(new Error(`Crasher exited early with code ${code}`));
					}
				});
			});

			// Hard-kill the holder so its finally/release handler NEVER executes!
			const exitPromise = new Promise<void>((resolve) => {
				crasher.once("exit", () => resolve());
			});
			crasher.kill("SIGKILL");
			await exitPromise;

			// 2. Verify a new worker detects the dead PID, evicts the stale lock, and acquires cleanly.
			const survivor = new CrossProcessCursorLock({
				cursorDomainId: "crash-domain",
				locksRoot,
			});
			const recoveredLease = await survivor.acquire({
				timeoutMs: 3_000,
				pollIntervalMs: 10,
			});
			expect(recoveredLease.staleRecovered).toBe(true);
			await recoveredLease.release();

			// 3. Verify orphaned helper sweeping terminates an orphaned child whose ownerPid is dead.
			const orphanChild = spawn(
				process.execPath,
				["-e", "setInterval(() => {}, 10000);"],
				{ stdio: "ignore", windowsHide: true },
			);
			const orphanPid = orphanChild.pid as number;
			expect(orphanPid).toBeGreaterThan(0);

			try {
				registerHelperProcess({
					helpersDir,
					helperPid: orphanPid,
					helperName: "test-orphan-helper",
					exePath: process.execPath,
					ownerPid: 999_999_991, // Guaranteed non-existent dead owner PID
				});

				const swept = sweepOrphanedHelpers(
					helpersDir,
					(pid) => pid === orphanPid,
				);
				expect(swept).toBe(1);
			} finally {
				try {
					orphanChild.kill("SIGKILL");
				} catch {
					// Already killed by sweepOrphanedHelpers.
				}
			}
		} finally {
			fs.rmSync(tmpDir, { recursive: true, force: true });
		}
	}, 20_000);

	it("serializes 4 concurrent OS worker processes across 20 clicks with 0 interleaved trajectories and 20/20 trust score: 1", async () => {
		const tmpDir = fs.mkdtempSync(
			path.join(os.tmpdir(), "crimson-4workers-20clicks-"),
		);
		const locksRoot = path.join(tmpDir, "locks");
		const reportsDir = path.join(tmpDir, "reports");
		const sharedCursorFile = path.join(tmpDir, "shared-cursor.json");
		fs.mkdirSync(locksRoot, { recursive: true });
		fs.mkdirSync(reportsDir, { recursive: true });
		fs.writeFileSync(
			sharedCursorFile,
			JSON.stringify({ x: 80, y: 90, activeWorker: null }),
			"utf-8",
		);

		const workerScript = path.join(tmpDir, "worker.mjs");
		fs.writeFileSync(
			workerScript,
			`import * as fs from "node:fs";
import * as path from "node:path";
import { createNativePointer } from ${JSON.stringify(DIST_INDEX_URL)};

const workerId = Number(process.argv[2]);
const clicksPerWorker = Number(process.argv[3]);
const locksRoot = process.argv[4];
const reportsDir = process.argv[5];
const sharedCursorFile = process.argv[6];

const winX = 80 + (workerId % 2) * 320;
const winY = 60 + Math.floor((workerId - 1) / 2) * 200;
const topChrome = 80;
const vpOriginX = winX;
const vpOriginY = winY + topChrome;
const buttonBox = { x: 200, y: 150, width: 200, height: 64 };

function readSharedCursor() {
  return JSON.parse(fs.readFileSync(sharedCursorFile, "utf-8"));
}
function writeSharedCursor(data) {
  const tmp = sharedCursorFile + ".tmp-" + process.pid + "-" + Math.random().toString(36).slice(2);
  fs.writeFileSync(tmp, JSON.stringify(data), "utf-8");
  fs.renameSync(tmp, sharedCursorFile);
}

const intervals = [];
const observedRuns = [];

const transport = {
  async getState() {
    const cur = readSharedCursor();
    return {
      cursor: { x: cur.x, y: cur.y },
      bounds: { left: 0, top: 0, width: 1920, height: 1080 },
      inputAvailable: true,
      mechanism: "win32_user32",
      reason: "ok (shared desktop)",
      cursorDomainId: "shared-physical-cursor-0",
    };
  },
  async executeTrajectory(samples) {
    const enterEpochMs = Date.now();
    const curStart = readSharedCursor();
    // Detect ANY concurrent worker intrusion on the shared physical cursor!
    let interleaved = curStart.activeWorker !== null && curStart.activeWorker !== workerId;
    writeSharedCursor({ x: curStart.x, y: curStart.y, activeWorker: workerId });

    let lastPx = curStart.x;
    let lastPy = curStart.y;
    const domEvents = [];
    let buttons = 0;

    // Hold the shared cursor briefly across samples so unsynchronized workers would collide 100% of the time.
    await new Promise((r) => setTimeout(r, 18));

    const checkMid = readSharedCursor();
    if (checkMid.activeWorker !== workerId) {
      interleaved = true;
    }

    for (const s of samples) {
      const px = Math.round(s.x ?? 0);
      const py = Math.round(s.y ?? 0);
      if (s.action === "move") {
        if (px === lastPx && py === lastPy) continue;
        const dx = px - lastPx;
        const dy = py - lastPy;
        lastPx = px;
        lastPy = py;
        domEvents.push({
          type: "mousemove",
          isTrusted: true,
          screenX: px,
          screenY: py,
          clientX: px - vpOriginX,
          clientY: py - vpOriginY,
          movementX: dx,
          movementY: dy,
          buttons,
          timeStamp: 1000 + s.tMs,
        });
      } else if (s.action === "down") {
        buttons = 1;
        domEvents.push({
          type: "mousedown",
          isTrusted: true,
          screenX: lastPx,
          screenY: lastPy,
          clientX: lastPx - vpOriginX,
          clientY: lastPy - vpOriginY,
          movementX: 0,
          movementY: 0,
          buttons: 1,
          timeStamp: 1000 + s.tMs,
        });
      } else if (s.action === "up") {
        buttons = 0;
        domEvents.push({
          type: "mouseup",
          isTrusted: true,
          screenX: lastPx,
          screenY: lastPy,
          clientX: lastPx - vpOriginX,
          clientY: lastPy - vpOriginY,
          movementX: 0,
          movementY: 0,
          buttons: 0,
          timeStamp: 1000 + s.tMs,
        });
        domEvents.push({
          type: "click",
          isTrusted: true,
          screenX: lastPx,
          screenY: lastPy,
          clientX: lastPx - vpOriginX,
          clientY: lastPy - vpOriginY,
          movementX: 0,
          movementY: 0,
          buttons: 0,
          timeStamp: 1000 + s.tMs + 0.1,
        });
      }
    }

    const checkEnd = readSharedCursor();
    if (checkEnd.activeWorker !== workerId) {
      interleaved = true;
    }
    writeSharedCursor({ x: lastPx, y: lastPy, activeWorker: null });
    const exitEpochMs = Date.now();

    intervals.push({ workerId, enterEpochMs, exitEpochMs, interleaved });
    observedRuns.push({ interleaved, domEvents });

    return {
      dispatched: samples.length,
      sentCount: samples.length,
      lastError: 0,
      elapsedMs: exitEpochMs - enterEpochMs,
      cursor: { x: lastPx, y: lastPy },
      mechanism: "win32_user32",
    };
  },
  async sendButton() { return { cursor: { x: 0, y: 0 } }; },
  async setCursorPos(x, y) {
    writeSharedCursor({ x, y, activeWorker: null });
    return { cursor: { x, y } };
  },
  async focusWindow() {
    return {
      found: true,
      focused: true,
      pid: process.pid,
      title: "Worker " + workerId,
      clientRect: { left: winX, top: winY, width: 800, height: 600 + topChrome },
    };
  },
  async getWindowRect() {
    return {
      found: true,
      focused: false,
      pid: process.pid,
      title: "Worker " + workerId,
      clientRect: { left: winX, top: winY, width: 800, height: 600 + topChrome },
    };
  },
  async dispose() {},
};

const page = {
  async evaluate() {
    return {
      screenX: winX,
      screenY: winY,
      outerWidth: 800,
      outerHeight: 600 + topChrome,
      innerWidth: 800,
      innerHeight: 600,
      devicePixelRatio: 1,
    };
  },
  locator() {
    const loc = {
      async boundingBox() { return { ...buttonBox }; },
      async scrollIntoViewIfNeeded() {},
      first() { return loc; },
    };
    return loc;
  },
  mouse: { async move() {}, async down() {}, async up() {} },
  async bringToFront() {},
  async title() { return "Worker " + workerId; },
};

function scoreEvents(interleaved, events) {
  if (interleaved) return 0;
  const downIdx = events.findIndex((e) => e.type === "mousedown");
  const upIdx = events.findIndex((e, i) => i > downIdx && e.type === "mouseup");
  const clickEv = events.find((e) => e.type === "click");
  if (downIdx < 0 || upIdx < 0 || !clickEv) return 0;
  const down = events[downIdx];
  const up = events[upIdx];
  if (down.clientX < buttonBox.x || down.clientX > buttonBox.x + buttonBox.width) return 0;
  if (down.clientY < buttonBox.y || down.clientY > buttonBox.y + buttonBox.height) return 0;
  const moves = events.slice(0, downIdx).filter((e) => e.type === "mousemove");
  if (moves.length < 6) return 0;
  const stillness = down.timeStamp - moves[moves.length - 1].timeStamp;
  const hold = up.timeStamp - down.timeStamp;
  const holdMoves = events.slice(downIdx + 1, upIdx).filter((e) => e.type === "mousemove");
  if (stillness < 45 || hold < 40 || hold > 400 || holdMoves.length > 0) return 0;
  return 1;
}

const ptr = createNativePointer(page, {
  backend: "native",
  platform: "win32",
  arch: "x64",
  transport,
  locksRoot,
  lockTimeoutMs: 30000,
});

for (let c = 1; c <= clicksPerWorker; c++) {
  const res = await ptr.click("#submit-btn", { seed: workerId * 1000 + c });
  const runData = observedRuns[observedRuns.length - 1];
  const trustScore = scoreEvents(runData.interleaved, runData.domEvents);
  const report = {
    workerId,
    click: c,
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
    path.join(reportsDir, "worker-" + workerId + "-click-" + c + ".json"),
    JSON.stringify(report, null, 2) + "\\n",
    "utf-8",
  );
}

await ptr.dispose();
process.stdout.write(JSON.stringify({ workerId, intervals }) + "\\n");
`,
			"utf-8",
		);

		try {
			const workerCount = 4;
			const clicksPerWorker = 5;

			// Launch all 4 OS processes simultaneously!
			const workerOutputs = await Promise.all(
				Array.from({ length: workerCount }, (_, idx) => {
					const workerId = idx + 1;
					return new Promise<{
						workerId: number;
						intervals: Array<{
							workerId: number;
							enterEpochMs: number;
							exitEpochMs: number;
							interleaved: boolean;
						}>;
					}>((resolve, reject) => {
						const child = spawn(
							process.execPath,
							[
								workerScript,
								String(workerId),
								String(clicksPerWorker),
								locksRoot,
								reportsDir,
								sharedCursorFile,
							],
							{
								cwd: HERE,
								stdio: ["ignore", "pipe", "pipe"],
								windowsHide: true,
							},
						);
						let stdout = "";
						let stderr = "";
						child.stdout.setEncoding("utf-8");
						child.stderr.setEncoding("utf-8");
						child.stdout.on("data", (d: string) => {
							stdout += d;
						});
						child.stderr.on("data", (d: string) => {
							stderr += d;
						});
						child.once("error", reject);
						child.once("exit", (code) => {
							if (code !== 0) {
								reject(
									new Error(
										`Worker ${workerId} exited with code ${code}: ${stderr}`,
									),
								);
								return;
							}
							resolve(JSON.parse(stdout.trim()));
						});
					});
				}),
			);

			const allIntervals = workerOutputs
				.flatMap((w) => w.intervals)
				.sort((a, b) => a.enterEpochMs - b.enterEpochMs);
			expect(allIntervals).toHaveLength(20);
			expect(allIntervals.every((i) => !i.interleaved)).toBe(true);

			// Prove strict non-overlap across all 20 critical sections across the 4 processes.
			for (let i = 1; i < allIntervals.length; i++) {
				expect(allIntervals[i].enterEpochMs).toBeGreaterThanOrEqual(
					allIntervals[i - 1].exitEpochMs,
				);
			}

			// Verify all 20 JSON report files exist and every single click achieved trustScore === 1.
			const reportFiles = fs
				.readdirSync(reportsDir)
				.filter((f) => f.endsWith(".json"));
			expect(reportFiles).toHaveLength(20);

			for (const file of reportFiles) {
				const rep = JSON.parse(
					fs.readFileSync(path.join(reportsDir, file), "utf-8"),
				);
				expect(rep.backend).toBe("native");
				expect(rep.nativeAvailable).toBe(true);
				expect(rep.trustScore).toBe(1);
				expect(rep.pathLength).toBeGreaterThan(0);
				expect(rep.peakSpeed).toBeGreaterThan(0);
				expect(rep.submovementCount).toBeGreaterThanOrEqual(1);
				expect(rep.submovementCount).toBeLessThanOrEqual(5);
				expect(rep.pressHoldMs).toBeGreaterThanOrEqual(55);
				expect(rep.sampleCount).toBeGreaterThan(8);
			}
		} finally {
			fs.rmSync(tmpDir, { recursive: true, force: true });
		}
	}, 30_000);
});
