/**
 * ML-resistant neuromotor cursor trajectory generator.
 * TypeScript twin of python/src/camouwolf/neuromotor.py.
 *
 * Implements a Sigma-Lognormal kinematic model (Plamondon) combined with:
 * - Fitts's Law duration scaling
 * - Asymmetric ballistic impulse + optional corrective sub-movement (overshoot)
 * - Band-limited 8-12 Hz physiological hand micro-tremor
 * - Variable ~125 Hz (7-11 ms) USB polling cadence with OS scheduling jitter
 * - Truncated 2D Gaussian target landing and lognormal click dwell timing
 */

export interface TrajectoryStep {
	x: number;
	y: number;
	dtMs: number;
}

export interface BoundingBoxLike {
	x: number;
	y: number;
	width: number;
	height: number;
}

export interface TrajectoryOptions {
	targetWidth?: number;
	rng?: () => number;
	overshootProb?: number;
	tremorAmp?: number;
}

function gauss(u: () => number, mean = 0, std = 1): number {
	const u1 = Math.max(1e-12, Math.min(1 - 1e-12, u()));
	const u2 = u();
	const z = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
	return mean + std * z;
}

function lognormalPdf(
	t: number,
	t0: number,
	mu: number,
	sigma: number,
): number {
	const tau = t - t0;
	if (tau <= 1e-9) return 0;
	const z = (Math.log(tau) - mu) / sigma;
	return Math.exp(-0.5 * z * z) / (tau * sigma * Math.sqrt(2 * Math.PI));
}

export function fittsDurationMs(
	distance: number,
	targetWidth = 40,
	rng: () => number = Math.random,
): number {
	if (distance < 1) return Math.max(35, 55 + gauss(rng, 0, 10));
	const id = Math.log2(distance / Math.max(4, targetWidth) + 1);
	const base = 115 + 125 * id;
	const noisy = base * (1 + gauss(rng, 0, 0.11));
	return Math.max(85, Math.min(1450, noisy));
}

export function sampleTargetPoint(
	box: BoundingBoxLike,
	rng: () => number = Math.random,
): { x: number; y: number } {
	const w = Math.max(1, box.width);
	const h = Math.max(1, box.height);
	let rx = Math.max(0.15, Math.min(0.85, gauss(rng, 0.5, 0.16)));
	const ry = Math.max(0.15, Math.min(0.85, gauss(rng, 0.5, 0.16)));
	if (Math.abs(rx - 0.5) < 0.015 && Math.abs(ry - 0.5) < 0.015) {
		rx = Math.min(0.85, rx + (rng() < 0.5 ? 0.04 : -0.04));
	}
	return { x: box.x + w * rx, y: box.y + h * ry };
}

export function sampleClickTimings(rng: () => number = Math.random): {
	settleMs: number;
	holdMs: number;
} {
	const settleMs = Math.max(
		25,
		Math.min(180, Math.exp(gauss(rng, Math.log(62), 0.28))),
	);
	const holdMs = Math.max(
		38,
		Math.min(190, Math.exp(gauss(rng, Math.log(84), 0.24))),
	);
	return { settleMs, holdMs };
}

export function generateTrajectory(
	start: readonly [number, number],
	end: readonly [number, number],
	options: TrajectoryOptions = {},
): TrajectoryStep[] {
	const u = options.rng ?? Math.random;
	const targetWidth = options.targetWidth ?? 40;
	const overshootProb = options.overshootProb ?? 0.24;
	const tremorAmp = options.tremorAmp ?? 0.65;

	const [x0, y0] = start;
	const [x1, y1] = end;
	const dx = x1 - x0;
	const dy = y1 - y0;
	const dist = Math.hypot(dx, dy);

	if (dist < 1.5) {
		return [{ x: x1, y: y1, dtMs: Number((8 + 4 * u()).toFixed(2)) }];
	}

	const durationMs = fittsDurationMs(dist, targetWidth, u);
	const durationS = durationMs / 1000;
	const ux = dx / dist;
	const uy = dy / dist;
	const px = -uy;
	const py = ux;

	const doOvershoot = dist > 90 && u() < overshootProb;
	const overshootPx = doOvershoot ? 3.5 + 8.5 * u() : 0;
	const arcSign = u() < 0.5 ? 1 : -1;
	const arcAmp = arcSign * Math.min(55, dist * (0.04 + 0.09 * u()));

	const mu1 = doOvershoot
		? Math.log(durationS * (0.28 + 0.08 * u()))
		: Math.log(durationS * (0.36 + 0.1 * u()));
	const sigma1 = 0.34 + 0.14 * u();

	const t0_2 = durationS * (0.66 + 0.1 * u());
	const mu2 = Math.log(Math.max(0.02, durationS * (0.14 + 0.05 * u())));
	const sigma2 = 0.26 + 0.08 * u();

	const tremorFreq = 8 + 4 * u();
	const tremorPhase = 2 * Math.PI * u();

	const timestamps: number[] = [];
	const dts: number[] = [];
	let tMs = 0;
	while (tMs < durationMs) {
		let dt = Math.max(5.5, Math.min(14.5, 8 + gauss(u, 0, 1.35)));
		tMs += dt;
		if (tMs > durationMs) {
			dt -= tMs - durationMs;
			tMs = durationMs;
		}
		if (dt > 0.5) {
			timestamps.push(tMs / 1000);
			dts.push(dt);
		}
	}

	if (!timestamps.length) {
		return [{ x: x1, y: y1, dtMs: 8 }];
	}

	const v1Vals = timestamps.map((t) => lognormalPdf(t, 0, mu1, sigma1));
	const cum1: number[] = [];
	let acc1 = 0;
	for (let i = 0; i < timestamps.length; i++) {
		acc1 += v1Vals[i] * (dts[i] / 1000);
		cum1.push(acc1);
	}
	const total1 = cum1[cum1.length - 1] > 1e-9 ? cum1[cum1.length - 1] : 1;
	const s1 = cum1.map((c) => c / total1);

	let s2: number[];
	if (doOvershoot) {
		const v2Vals = timestamps.map((t) => lognormalPdf(t, t0_2, mu2, sigma2));
		const cum2: number[] = [];
		let acc2 = 0;
		for (let i = 0; i < timestamps.length; i++) {
			acc2 += v2Vals[i] * (dts[i] / 1000);
			cum2.push(acc2);
		}
		const total2 = cum2[cum2.length - 1] > 1e-9 ? cum2[cum2.length - 1] : 1;
		s2 = cum2.map((c) => c / total2);
	} else {
		s2 = new Array<number>(timestamps.length).fill(0);
	}

	const v1Max = Math.max(...v1Vals, 1e-9);
	const steps: TrajectoryStep[] = [];
	for (let i = 0; i < timestamps.length; i++) {
		const dt = dts[i];
		if (i === timestamps.length - 1) {
			steps.push({ x: x1, y: y1, dtMs: Number(dt.toFixed(2)) });
			break;
		}
		const along = (dist + overshootPx) * s1[i] - overshootPx * s2[i];
		const pNorm = s1[i];
		const lateralArc = arcAmp * Math.sin(Math.PI * pNorm ** 0.85);
		const speedRatio = v1Vals[i] / v1Max;
		const tremorEnv = (1 - 0.65 * speedRatio) * Math.sin(Math.PI * pNorm);
		const tremor =
			tremorAmp *
			tremorEnv *
			Math.sin(2 * Math.PI * tremorFreq * timestamps[i] + tremorPhase);
		const x = x0 + ux * along + px * (lateralArc + tremor);
		const y = y0 + uy * along + py * (lateralArc + tremor);
		steps.push({
			x: Number(x.toFixed(2)),
			y: Number(y.toFixed(2)),
			dtMs: Number(dt.toFixed(2)),
		});
	}
	return steps;
}
