/**
 * Offline unit tests for the native OS pointer neuromotor trajectory generator.
 */

import { describe, expect, it } from "vitest";
import {
	computeTrajectoryMetrics,
	generatePointerTrajectory,
	normalizeVirtualDesktopCoord,
	sampleTargetPoint,
	type TargetBox,
	type VirtualDesktopBounds,
} from "../src/native_pointer/trajectory.js";
import { NeuromotorSession } from "../src/neuromotor.js";

function createTestRng(seed: number): () => number {
	let s = seed | 0;
	return () => {
		s = (s + 0x6d2b79f5) | 0;
		let t = Math.imul(s ^ (s >>> 15), 1 | s);
		t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
}

describe("native_pointer/trajectory", () => {
	it("produces strictly monotonic timestamps with integer HID pixels, zero duplicates, and OS-safe >= 4 ms VSync/HID intervals", () => {
		let fastHidCount = 0;
		let vsyncCount = 0;
		let pauseCount = 0;
		const uniqueDts = new Set<number>();

		for (let seed = 1; seed <= 30; seed++) {
			const traj = generatePointerTrajectory({
				start: { x: 40, y: 80 },
				target: { x: 760, y: 460 },
				click: false,
				seed,
			});

			expect(traj.samples.length).toBeGreaterThanOrEqual(8);
			expect(traj.samples[0].tMs).toBe(0);
			// Leading static-friction stall trimmed so samples[1] breaks <= 26 ms.
			expect(traj.samples[1].tMs).toBeGreaterThanOrEqual(4);
			expect(traj.samples[1].tMs).toBeLessThanOrEqual(26);

			for (let i = 0; i < traj.samples.length; i++) {
				expect(Number.isInteger(traj.samples[i].x)).toBe(true);
				expect(Number.isInteger(traj.samples[i].y)).toBe(true);
			}

			for (let i = 1; i < traj.samples.length; i++) {
				const prev = traj.samples[i - 1];
				const curr = traj.samples[i];
				// Zero duplicate consecutive integer move pixels.
				expect(curr.x === prev.x && curr.y === prev.y).toBe(false);
				const dt = Number((curr.tMs - prev.tMs).toFixed(3));
				expect(curr.tMs).toBeGreaterThan(prev.tMs);
				expect(dt).toBeGreaterThanOrEqual(4);
				uniqueDts.add(dt);

				if (dt >= 4 && dt <= 12) fastHidCount++;
				else if (dt > 12 && dt <= 24) vsyncCount++;
				else if (dt > 24) pauseCount++;
			}
		}

		expect(fastHidCount).toBeGreaterThan(400);
		expect(vsyncCount + pauseCount).toBeGreaterThan(20);
		expect(uniqueDts.size).toBeGreaterThan(15);
	});

	it("clamps all coordinates strictly inside virtual desktop bounds including negative monitors", () => {
		const bounds: VirtualDesktopBounds = {
			left: -1920,
			top: -1080,
			width: 3840,
			height: 2160,
		};
		const maxX = bounds.left + bounds.width - 1;
		const maxY = bounds.top + bounds.height - 1;

		for (let seed = 1; seed <= 25; seed++) {
			const traj = generatePointerTrajectory({
				start: { x: -1918, y: -1075 },
				target: { x: 1915, y: 1074 },
				click: true,
				overshootProb: 1,
				bounds,
				seed,
			});

			for (const sample of traj.samples) {
				expect(sample.x).toBeGreaterThanOrEqual(bounds.left);
				expect(sample.x).toBeLessThanOrEqual(maxX);
				expect(sample.y).toBeGreaterThanOrEqual(bounds.top);
				expect(sample.y).toBeLessThanOrEqual(maxY);
			}
			expect(traj.endpoint.x).toBeGreaterThanOrEqual(bounds.left);
			expect(traj.endpoint.x).toBeLessThanOrEqual(maxX);
			expect(traj.endpoint.y).toBeGreaterThanOrEqual(bounds.top);
			expect(traj.endpoint.y).toBeLessThanOrEqual(maxY);
		}
	});

	it("follows an asymmetric Sigma-Lognormal velocity profile with ballistic peak and homing deceleration", () => {
		let peakFracSum = 0;
		let endRatioSum = 0;
		const runs = 20;
		for (let seed = 1; seed <= runs; seed++) {
			const traj = generatePointerTrajectory({
				start: { x: 100, y: 200 },
				target: { x: 700, y: 200 },
				click: false,
				overshootProb: 0,
				seed,
			});

			const speeds: number[] = [];
			for (let i = 1; i < traj.samples.length; i++) {
				const prev = traj.samples[i - 1];
				const curr = traj.samples[i];
				const dtSec = (curr.tMs - prev.tMs) / 1000;
				speeds.push(Math.hypot(curr.x - prev.x, curr.y - prev.y) / dtSec);
			}

			const peak = Math.max(...speeds);
			const peakIdx = speeds.indexOf(peak);
			const peakFrac = peakIdx / speeds.length;

			expect(peak).toBeGreaterThan(200);
			peakFracSum += peakFrac;
			endRatioSum += speeds[speeds.length - 1] / peak;
		}
		expect(peakFracSum / runs).toBeGreaterThan(0.12);
		expect(peakFracSum / runs).toBeLessThan(0.6);
		expect(endRatioSum / runs).toBeLessThan(0.45);
	});

	it("records composite submovement counts in [1, 5] across reaches", () => {
		const observed = new Set<number>();
		for (let seed = 1; seed <= 80; seed++) {
			const traj = generatePointerTrajectory({
				start: { x: 50, y: 50 },
				target: { x: 550, y: 380 },
				seed,
			});
			expect(traj.metrics.submovementCount).toBeGreaterThanOrEqual(1);
			expect(traj.metrics.submovementCount).toBeLessThanOrEqual(5);
			observed.add(traj.metrics.submovementCount);
		}
		expect(observed.has(1)).toBe(true);
		expect(observed.has(2)).toBe(true);
		expect(observed.has(3)).toBe(true);
		expect(observed.has(4)).toBe(true);
	});

	it("varies arc curvature sign, straightness diversity, peak position, and multi-bend inflections across reaches", () => {
		let positiveArcs = 0;
		let negativeArcs = 0;
		let directReaches = 0;
		let wideArcs = 0;
		let multiBend = 0;
		let earlyPeak = 0;
		let latePeak = 0;

		for (let seed = 1; seed <= 60; seed++) {
			const traj = generatePointerTrajectory({
				start: { x: 100, y: 300 },
				target: { x: 600, y: 300 },
				overshootProb: 0,
				click: false,
				seed,
			});
			const offsets = traj.samples.map((s) => s.y - 300);
			const maxPos = Math.max(...offsets);
			const minNeg = Math.min(...offsets);
			const peakSigned = Math.abs(maxPos) >= Math.abs(minNeg) ? maxPos : minNeg;
			const peakIdx = offsets.indexOf(peakSigned);
			const peakFrac = (traj.samples[peakIdx].x - 100) / 500;

			if (peakSigned > 0) positiveArcs++;
			else if (peakSigned < 0) negativeArcs++;
			let latFlips = 0;
			let prevLatDir = 0;
			for (let i = 1; i < offsets.length; i++) {
				const dy = offsets[i] - offsets[i - 1];
				if (dy !== 0) {
					const dir = dy > 0 ? 1 : -1;
					if (prevLatDir !== 0 && dir !== prevLatDir) latFlips++;
					prevLatDir = dir;
				}
			}
			if (latFlips >= 2) multiBend++;
			if (peakFrac < 0.4) earlyPeak++;
			if (peakFrac > 0.58) latePeak++;

			const straightness = traj.metrics.pathLength / 500;
			if (straightness < 1.05) directReaches++;
			if (straightness > 1.1) wideArcs++;
		}
		expect(positiveArcs).toBeGreaterThan(10);
		expect(negativeArcs).toBeGreaterThan(10);
		expect(directReaches).toBeGreaterThanOrEqual(5);
		expect(wideArcs).toBeGreaterThanOrEqual(5);
		expect(multiBend).toBeGreaterThanOrEqual(3);
		expect(earlyPeak).toBeGreaterThanOrEqual(5);
		expect(latePeak).toBeGreaterThanOrEqual(5);
	});

	it("produces smooth correlated perturbation rather than uncorrelated white-noise jitter", () => {
		// Compare step-to-step lateral acceleration / lag-1 autocorrelation of lateral increments.
		const traj = generatePointerTrajectory({
			start: { x: 0, y: 0 },
			target: { x: 500, y: 0 },
			overshootProb: 0,
			click: false,
			seed: 42,
		});
		const dySeries: number[] = [];
		for (let i = 1; i < traj.samples.length; i++) {
			dySeries.push(traj.samples[i].y - traj.samples[i - 1].y);
		}
		const mean = dySeries.reduce((a, b) => a + b, 0) / dySeries.length;
		let num = 0;
		let den = 0;
		for (let i = 1; i < dySeries.length; i++) {
			num += (dySeries[i] - mean) * (dySeries[i - 1] - mean);
		}
		for (const v of dySeries) {
			den += (v - mean) ** 2;
		}
		const lag1Corr = den > 0 ? num / den : 0;
		// Smooth arc + correlated OU drift + 8-12 Hz tremor produces strong positive lag-1 correlation.
		expect(lag1Corr).toBeGreaterThan(0.5);
	});

	it("scales reach duration with distance and target size per Fitts's Law", () => {
		const runs = 40;
		let shortWideSum = 0;
		let longWideSum = 0;
		let longNarrowSum = 0;

		for (let seed = 1; seed <= runs; seed++) {
			shortWideSum += generatePointerTrajectory({
				start: { x: 100, y: 100 },
				target: { x: 180, y: 100, width: 120, height: 60 },
				overshootProb: 0,
				click: false,
				seed,
			}).metrics.durationMs;

			longWideSum += generatePointerTrajectory({
				start: { x: 100, y: 100 },
				target: { x: 900, y: 100, width: 120, height: 60 },
				overshootProb: 0,
				click: false,
				seed,
			}).metrics.durationMs;

			longNarrowSum += generatePointerTrajectory({
				start: { x: 100, y: 100 },
				target: { x: 900, y: 100, width: 12, height: 12 },
				overshootProb: 0,
				click: false,
				seed,
			}).metrics.durationMs;
		}

		expect(longWideSum / runs).toBeGreaterThan((shortWideSum / runs) * 1.4);
		expect(longNarrowSum / runs).toBeGreaterThan(longWideSum / runs);
	});

	it("overshoots at ~10-25% rate across 200 seeded runs and settles back inside target", () => {
		const targetBox: TargetBox = { x: 520, y: 260, width: 64, height: 36 };
		let overshootRuns = 0;
		const totalRuns = 200;

		for (let seed = 1; seed <= totalRuns; seed++) {
			const traj = generatePointerTrajectory({
				start: { x: 60, y: 278 },
				target: targetBox,
				click: true,
				seed,
			});

			// Final landing endpoint is always strictly inside the target box.
			expect(traj.endpoint.x).toBeGreaterThan(targetBox.x);
			expect(traj.endpoint.x).toBeLessThan(targetBox.x + targetBox.width);
			expect(traj.endpoint.y).toBeGreaterThan(targetBox.y);
			expect(traj.endpoint.y).toBeLessThan(targetBox.y + targetBox.height);

			if (traj.metrics.overshootCount > 0) {
				overshootRuns++;
				expect(traj.metrics.overshootCount).toBe(1);
				// Verify trajectory actually moved past endpoint along +x and returned.
				const maxX = Math.max(...traj.samples.map((s) => s.x));
				expect(maxX).toBeGreaterThan(traj.endpoint.x + 3);
			}
		}

		const rate = overshootRuns / totalRuns;
		expect(rate).toBeGreaterThanOrEqual(0.1);
		expect(rate).toBeLessThanOrEqual(0.4);
	});

	it("honors explicit overshootProb=0 and overshootProb=1", () => {
		for (let seed = 1; seed <= 20; seed++) {
			const noOver = generatePointerTrajectory({
				start: { x: 0, y: 0 },
				target: { x: 400, y: 0 },
				overshootProb: 0,
				seed,
			});
			expect(noOver.metrics.overshootCount).toBe(0);

			const alwaysOver = generatePointerTrajectory({
				start: { x: 0, y: 0 },
				target: { x: 400, y: 0 },
				overshootProb: 1,
				seed,
			});
			expect(alwaysOver.metrics.overshootCount).toBe(1);
			const maxX = Math.max(...alwaysOver.samples.map((s) => s.x));
			expect(maxX).toBeGreaterThan(404);
			expect(alwaysOver.endpoint.x).toBe(400);
		}
	});

	it("emits 80-250 ms quiet pre-press stillness and 55-160 ms in-place press hold", () => {
		const box: TargetBox = { x: 400, y: 300, width: 90, height: 42 };

		for (let seed = 1; seed <= 50; seed++) {
			const traj = generatePointerTrajectory({
				start: { x: 80, y: 120 },
				target: box,
				click: true,
				button: "left",
				seed,
			});

			expect(traj.metrics.stillnessMs).toBeGreaterThanOrEqual(80);
			expect(traj.metrics.stillnessMs).toBeLessThanOrEqual(250);
			expect(traj.metrics.pressHoldMs).toBeGreaterThanOrEqual(55);
			expect(traj.metrics.pressHoldMs).toBeLessThanOrEqual(160);

			const downIdx = traj.samples.findIndex((s) => s.action === "down");
			const upIdx = traj.samples.findIndex((s) => s.action === "up");
			expect(downIdx).toBeGreaterThan(2);
			expect(upIdx).toBe(downIdx + 1);
			expect(traj.samples[downIdx].button).toBe("left");
			expect(traj.samples[upIdx].button).toBe("left");

			const downSample = traj.samples[downIdx];
			const upSample = traj.samples[upIdx];
			const actualHold = Number((upSample.tMs - downSample.tMs).toFixed(3));
			expect(actualHold).toBeCloseTo(traj.metrics.pressHoldMs, 2);

			// True quiet stillness gap before `down`: zero move samples inside (lastMove.tMs, downSample.tMs).
			const movesBeforeDown = traj.samples
				.slice(0, downIdx)
				.filter((s) => s.action === "move");
			const lastMove = movesBeforeDown[movesBeforeDown.length - 1];
			expect(lastMove.x).toBe(downSample.x);
			expect(lastMove.y).toBe(downSample.y);
			expect(downSample.tMs - lastMove.tMs).toBeCloseTo(
				traj.metrics.stillnessMs,
				2,
			);

			// Release occurs strictly in place (no synthetic drag move before `up`).
			expect(upSample.x).toBe(downSample.x);
			expect(upSample.y).toBe(downSample.y);
		}
	});

	it("supports multi-click (clickCount=2) and custom mouse buttons", () => {
		const traj = generatePointerTrajectory({
			start: { x: 100, y: 100 },
			target: { x: 350, y: 240, width: 60, height: 30 },
			click: true,
			button: "right",
			clickCount: 2,
			seed: 77,
		});

		const downs = traj.samples.filter((s) => s.action === "down");
		const ups = traj.samples.filter((s) => s.action === "up");
		expect(downs).toHaveLength(2);
		expect(ups).toHaveLength(2);
		for (const ev of [...downs, ...ups]) {
			expect(ev.button).toBe("right");
		}
		for (let i = 1; i < traj.samples.length; i++) {
			expect(traj.samples[i].tMs).toBeGreaterThan(traj.samples[i - 1].tMs);
		}
		expect(traj.metrics.pressHoldMs).toBeGreaterThanOrEqual(55);
		expect(traj.metrics.pressHoldMs).toBeLessThanOrEqual(160);
	});

	it("samples target endpoints strictly inside the target box and never dead center", () => {
		const boxes: TargetBox[] = [
			{ x: 100, y: 200, width: 80, height: 40 },
			{ x: -1200, y: -400, width: 140, height: 36 },
			{ x: 10, y: 10, width: 4, height: 4 },
			{ x: 50, y: 50, width: 0.8, height: 0.8 },
		];
		const rng = createTestRng(12345);

		for (const box of boxes) {
			const cx = box.x + box.width / 2;
			const cy = box.y + box.height / 2;
			for (let i = 0; i < 100; i++) {
				const pt = sampleTargetPoint(box, rng);
				expect(pt.x).toBeGreaterThan(box.x);
				expect(pt.x).toBeLessThan(box.x + box.width);
				expect(pt.y).toBeGreaterThan(box.y);
				expect(pt.y).toBeLessThan(box.y + box.height);
				const distFromCenter = Math.hypot(pt.x - cx, pt.y - cy);
				expect(distFromCenter).toBeGreaterThan(0);
			}
		}
	});

	it("normalizes single-monitor, negative-origin, and multi-monitor virtual desktop coordinates into 0..65535", () => {
		// Left secondary monitor (-1920..0) + primary monitor (0..1920), top offset -200.
		const multiMonitor: VirtualDesktopBounds = {
			left: -1920,
			top: -200,
			width: 3840,
			height: 1280,
		};

		// Top-left corner of negative monitor -> (0, 0).
		expect(normalizeVirtualDesktopCoord(-1920, -200, multiMonitor)).toEqual({
			nx: 0,
			ny: 0,
		});

		// Bottom-right pixel -> (65535, 65535).
		expect(normalizeVirtualDesktopCoord(1919, 1079, multiMonitor)).toEqual({
			nx: 65535,
			ny: 65535,
		});

		// Seam at x=0 sits near midpoint (~32776).
		const seam = normalizeVirtualDesktopCoord(0, 440, multiMonitor);
		expect(Number.isInteger(seam.nx)).toBe(true);
		expect(Number.isInteger(seam.ny)).toBe(true);
		expect(seam.nx).toBeGreaterThan(32700);
		expect(seam.nx).toBeLessThan(32850);
		expect(seam.ny).toBeGreaterThan(32700);
		expect(seam.ny).toBeLessThan(32850);

		// Out-of-bounds inputs clamp cleanly into [0, 65535].
		expect(normalizeVirtualDesktopCoord(-5000, -5000, multiMonitor)).toEqual({
			nx: 0,
			ny: 0,
		});
		expect(normalizeVirtualDesktopCoord(9999, 9999, multiMonitor)).toEqual({
			nx: 65535,
			ny: 65535,
		});
	});

	it("computes trajectory metrics accurately and deterministically from seed", () => {
		const a = generatePointerTrajectory({
			start: { x: 20, y: 30 },
			target: { x: 420, y: 230, width: 80, height: 32 },
			click: true,
			seed: 999,
		});
		const b = generatePointerTrajectory({
			start: { x: 20, y: 30 },
			target: { x: 420, y: 230, width: 80, height: 32 },
			click: true,
			seed: 999,
		});
		expect(a).toEqual(b);

		const recomputed = computeTrajectoryMetrics(a.samples, {
			submovementCount: a.metrics.submovementCount,
			overshootCount: a.metrics.overshootCount,
			stillnessMs: a.metrics.stillnessMs,
			pressHoldMs: a.metrics.pressHoldMs,
		});
		expect(recomputed).toEqual(a.metrics);
		expect(a.metrics.sampleCount).toBe(a.samples.length);
		expect(a.metrics.pathLength).toBeGreaterThan(
			Math.hypot(a.endpoint.x - 20, a.endpoint.y - 30),
		);
		expect(a.metrics.durationMs).toBeCloseTo(
			a.samples[a.samples.length - 1].tMs,
			2,
		);
	});

	it("eliminates artificial zigzag tremor, narrowband 8-12 Hz oscillation, and exhibits asymmetric positive-skew velocity", () => {
		const sampleRateHz = 125;
		const dtGridMs = 1000 / sampleRateHz;

		// Measure narrowband 8-12 Hz RMS amplitude on a 125 Hz uniform grid via DFT.
		const band8to12Rms = (signal: number[]): number => {
			const n = signal.length;
			const mean = signal.reduce((a, b) => a + b, 0) / n;
			const centered = signal.map((v) => v - mean);
			const kMin = Math.max(1, Math.floor((8 * n) / sampleRateHz));
			const kMax = Math.min(
				Math.floor(n / 2) - 1,
				Math.ceil((12 * n) / sampleRateHz),
			);
			let bandPower = 0;
			for (let k = kMin; k <= kMax; k++) {
				let re = 0;
				let im = 0;
				for (let t = 0; t < n; t++) {
					const angle = (2 * Math.PI * k * t) / n;
					re += centered[t] * Math.cos(angle);
					im -= centered[t] * Math.sin(angle);
				}
				bandPower += (2 * (re * re + im * im)) / (n * n);
			}
			return Math.sqrt(bandPower);
		};

		// Control: a synthetic 1 px 10 Hz sine wave has RMS ~0.707 px in 8-12 Hz.
		const nCtrl = 128;
		const pureSine = Array.from({ length: nCtrl }, (_, i) =>
			Math.sin(2 * Math.PI * 10 * (i / sampleRateHz)),
		);
		expect(band8to12Rms(pureSine)).toBeGreaterThan(0.65);

		let bandRmsSum = 0;
		let flipSum = 0;
		let tPeakSum = 0;
		let skewSum = 0;
		const runs = 20;

		for (let seed = 1; seed <= runs; seed++) {
			const traj = generatePointerTrajectory({
				start: { x: 40, y: 300 },
				target: { x: 1140, y: 300 },
				overshootProb: 0,
				click: false,
				seed,
			});

			// Strict integer coords and zero duplicate consecutive moves.
			for (let i = 0; i < traj.samples.length; i++) {
				expect(Number.isInteger(traj.samples[i].x)).toBe(true);
				expect(Number.isInteger(traj.samples[i].y)).toBe(true);
				if (i > 0) {
					expect(
						traj.samples[i].x === traj.samples[i - 1].x &&
							traj.samples[i].y === traj.samples[i - 1].y,
					).toBe(false);
				}
			}

			// Resample y(t) onto 125 Hz grid and high-pass via 2nd difference.
			const maxT = traj.samples[traj.samples.length - 1].tMs;
			const gridLen = Math.floor(maxT / dtGridMs);
			const yGrid: number[] = [];
			let j = 0;
			for (let g = 0; g < gridLen; g++) {
				const t = g * dtGridMs;
				while (j + 1 < traj.samples.length - 1 && traj.samples[j + 1].tMs < t) {
					j++;
				}
				const a = traj.samples[j];
				const b = traj.samples[j + 1];
				const frac = b.tMs > a.tMs ? (t - a.tMs) / (b.tMs - a.tMs) : 0;
				yGrid.push(a.y + (b.y - a.y) * frac);
			}
			const highFreq: number[] = [];
			for (let i = 1; i < yGrid.length - 1; i++) {
				highFreq.push(yGrid[i + 1] - 2 * yGrid[i] + yGrid[i - 1]);
			}
			bandRmsSum += band8to12Rms(highFreq);

			// 3-pt smoothed curvature sign flips at 60Hz VSync frame cadence (matching
			// Chromium's mousemove coalescing; filters 1px integer Bresenham stairs).
			const vsyncPts = [traj.samples[0]];
			let lastVsyncT = 0;
			for (let i = 1; i < traj.samples.length; i++) {
				if (
					traj.samples[i].tMs - lastVsyncT >= 15 ||
					i === traj.samples.length - 1
				) {
					vsyncPts.push(traj.samples[i]);
					lastVsyncT = traj.samples[i].tMs;
				}
			}
			const smooth = vsyncPts.map((p, idx) => {
				if (idx === 0 || idx === vsyncPts.length - 1) return p;
				return {
					x: (vsyncPts[idx - 1].x + p.x + vsyncPts[idx + 1].x) / 3,
					y: (vsyncPts[idx - 1].y + p.y + vsyncPts[idx + 1].y) / 3,
				};
			});
			let prevSign = 0;
			let flips = 0;
			for (let i = 1; i < smooth.length - 1; i++) {
				const dx1 = smooth[i].x - smooth[i - 1].x;
				const dy1 = smooth[i].y - smooth[i - 1].y;
				const dx2 = smooth[i + 1].x - smooth[i].x;
				const dy2 = smooth[i + 1].y - smooth[i].y;
				const ang = Math.atan2(dx1 * dy2 - dy1 * dx2, dx1 * dx2 + dy1 * dy2);
				if (Math.abs(ang) > 0.02) {
					const sgn = ang > 0 ? 1 : -1;
					if (prevSign !== 0 && sgn !== prevSign) flips++;
					prevSign = sgn;
				}
			}
			flipSum += flips;

			// Asymmetric velocity profile (fast rise in first ~20-48%, positive skew).
			const vels: Array<{ tMid: number; v: number }> = [];
			for (let i = 1; i < traj.samples.length; i++) {
				const dt = traj.samples[i].tMs - traj.samples[i - 1].tMs;
				const d = Math.hypot(
					traj.samples[i].x - traj.samples[i - 1].x,
					traj.samples[i].y - traj.samples[i - 1].y,
				);
				vels.push({
					tMid: (0.5 * (traj.samples[i].tMs + traj.samples[i - 1].tMs)) / maxT,
					v: d / dt,
				});
			}
			let bestV = -1;
			let bestT = 0.5;
			let vSum = 0;
			for (const e of vels) {
				vSum += e.v;
				if (e.v > bestV) {
					bestV = e.v;
					bestT = e.tMid;
				}
			}
			tPeakSum += bestT;
			const tMean =
				vels.reduce((acc, e) => acc + e.tMid * e.v, 0) / Math.max(1e-9, vSum);
			const tVar =
				vels.reduce((acc, e) => acc + (e.tMid - tMean) ** 2 * e.v, 0) /
				Math.max(1e-9, vSum);
			const tStd = Math.sqrt(Math.max(1e-9, tVar));
			skewSum +=
				vels.reduce((acc, e) => acc + ((e.tMid - tMean) / tStd) ** 3 * e.v, 0) /
				Math.max(1e-9, vSum);
		}

		expect(bandRmsSum / runs).toBeLessThan(1.25);
		expect(flipSum / runs).toBeLessThan(7.5);
		expect(tPeakSum / runs).toBeGreaterThanOrEqual(0.2);
		expect(tPeakSum / runs).toBeLessThanOrEqual(0.48);
		expect(skewSum / runs).toBeGreaterThan(0.35);
	});

	it("supports a shared NeuromotorSession with consistent cadence and zero OS-level bursts or duplicate pixels on high-Hz reaches", () => {
		// Locate a high-Hz session (cadenceTier === 1) to stress-test long strokes.
		let hiSession: NeuromotorSession | null = null;
		for (let seed = 1; seed <= 100; seed++) {
			const cand = new NeuromotorSession({ seed });
			if (cand.cadenceTier === 1) {
				hiSession = cand;
				break;
			}
		}
		expect(hiSession).not.toBeNull();
		const session = hiSession as NeuromotorSession;

		const medianDts: number[] = [];
		for (let k = 0; k < 10; k++) {
			const traj = generatePointerTrajectory({
				start: { x: 40, y: 60 },
				target: { x: 1640, y: 860 },
				click: true,
				session,
			});
			expect(traj.samples[0]).toEqual({ x: 40, y: 60, tMs: 0, action: "move" });
			const moveSamples = traj.samples.filter((s) => s.action === "move");
			const dts: number[] = [];
			for (let i = 1; i < moveSamples.length; i++) {
				const prev = moveSamples[i - 1];
				const curr = moveSamples[i];
				expect(curr.x === prev.x && curr.y === prev.y).toBe(false);
				const dt = curr.tMs - prev.tMs;
				expect(dt).toBeGreaterThanOrEqual(4);
				dts.push(dt);
			}
			// No high-Hz truncation teleport on the final move frame.
			const last = moveSamples[moveSamples.length - 1];
			const prev = moveSamples[moveSamples.length - 2];
			expect(Math.hypot(last.x - prev.x, last.y - prev.y)).toBeLessThan(200);
			dts.sort((a, b) => a - b);
			medianDts.push(dts[Math.floor(dts.length / 2)]);
		}
		// Session-locked cadence remains tightly clustered across consecutive reaches.
		const spread = Math.max(...medianDts) - Math.min(...medianDts);
		expect(spread).toBeLessThanOrEqual(8);
	});
});
