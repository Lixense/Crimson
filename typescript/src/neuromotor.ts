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
	durationScale?: number;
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
	durationScale = 1,
): number {
	const scale = Math.max(0.1, durationScale);
	if (distance < 1) return Math.max(35, (55 + gauss(rng, 0, 10)) * scale);
	const id = Math.log2(distance / Math.max(4, targetWidth) + 1);
	const base = 115 + 125 * id;
	const noisy = base * (1 + gauss(rng, 0, 0.11)) * scale;
	return Math.max(
		85 * Math.min(1, scale),
		Math.min(1450 * Math.max(1, scale), noisy),
	);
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
	const durationScale = options.durationScale ?? 1;

	const [x0, y0] = start;
	const [x1, y1] = end;
	const dx = x1 - x0;
	const dy = y1 - y0;
	const dist = Math.hypot(dx, dy);

	if (dist < 1.5) {
		return [
			{
				x: Math.round(x1),
				y: Math.round(y1),
				dtMs: Number((8 + 4 * u()).toFixed(2)),
			},
		];
	}

	const durationMs = fittsDurationMs(dist, targetWidth, u, durationScale);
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
		return [{ x: Math.round(x1), y: Math.round(y1), dtMs: 8 }];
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
	let ouLat = 0;
	let ouLong = 0;
	let prevIx = Math.round(x0);
	let prevIy = Math.round(y0);
	let pendingDt = 0;
	const endIx = Math.round(x1);
	const endIy = Math.round(y1);
	for (let i = 0; i < timestamps.length; i++) {
		pendingDt += dts[i];
		if (i === timestamps.length - 1) {
			steps.push({ x: endIx, y: endIy, dtMs: Number(pendingDt.toFixed(2)) });
			break;
		}
		const along = (dist + overshootPx) * s1[i] - overshootPx * s2[i];
		const pNorm = s1[i];
		const lateralArc = arcAmp * Math.sin(Math.PI * pNorm ** 0.85);
		const speedRatio = v1Vals[i] / v1Max;
		const tremorEnv = (1 - 0.65 * speedRatio) * Math.sin(Math.PI * pNorm);
		ouLat = 0.72 * ouLat + gauss(u, 0, 0.45);
		ouLong = 0.72 * ouLong + gauss(u, 0, 0.25);
		const tremorLat = tremorAmp * tremorEnv * ouLat;
		const tremorLong = tremorAmp * tremorEnv * ouLong;
		const x = x0 + ux * (along + tremorLong) + px * (lateralArc + tremorLat);
		const y = y0 + uy * (along + tremorLong) + py * (lateralArc + tremorLat);
		const ix = Math.round(x);
		const iy = Math.round(y);
		if (ix === prevIx && iy === prevIy) {
			continue;
		}
		prevIx = ix;
		prevIy = iy;
		steps.push({
			x: ix,
			y: iy,
			dtMs: Number(pendingDt.toFixed(2)),
		});
		pendingDt = 0;
	}
	return steps;
}

export interface TypingStep {
	char: string;
	flightMs: number;
	holdMs: number;
	isBackspace: boolean;
}

export interface ScrollStep {
	dx: number;
	dy: number;
	dtMs: number;
}

const LEFT_HAND = new Set("qwertasdfgzxcvb12345`~!@#$%".split(""));
const RIGHT_HAND = new Set(
	"yuiophjklnm67890-=[]\\;',./^&*()_+{}|:\"<>?".split(""),
);
const ADJACENT_KEYS: Readonly<Record<string, string>> = {
	a: "sqw",
	b: "vgn",
	c: "xdfv",
	d: "serfcx",
	e: "wrsd",
	f: "drtgvc",
	g: "ftyhbv",
	h: "gyujnb",
	i: "ujko",
	j: "huikmn",
	k: "jiolm",
	l: "kop",
	m: "njk",
	n: "bhjm",
	o: "iklp",
	p: "ol",
	q: "wa",
	r: "etdf",
	s: "awedxz",
	t: "ryfg",
	u: "yhji",
	v: "cfgb",
	w: "qeas",
	x: "zsdc",
	y: "tugh",
	z: "asx",
};

export function sampleClickDrift(rng: () => number = Math.random): {
	dx: number;
	dy: number;
} {
	const angle = 2 * Math.PI * rng();
	const mag = Math.min(1.5, Math.abs(gauss(rng, 0, 0.55)));
	return {
		dx: Number((Math.cos(angle) * mag).toFixed(2)),
		dy: Number((Math.sin(angle) * mag).toFixed(2)),
	};
}

export function generateIdleDrift(
	pos: readonly [number, number],
	durationMs = 450,
	amplitude = 2.5,
	rng: () => number = Math.random,
): TrajectoryStep[] {
	const [x, y] = pos;
	const steps: TrajectoryStep[] = [];
	let elapsed = 0;
	let ouX = 0;
	let ouY = 0;
	let prevIx = Math.round(x);
	let prevIy = Math.round(y);
	let pendingDt = 0;
	const sigma = Math.max(0.35, amplitude * 0.35);
	while (elapsed < durationMs) {
		const dt = Math.max(25, Math.min(95, 52 + gauss(rng, 0, 14)));
		elapsed += dt;
		pendingDt += dt;
		ouX = Math.max(
			-amplitude,
			Math.min(amplitude, 0.78 * ouX + gauss(rng, 0, sigma)),
		);
		ouY = Math.max(
			-amplitude,
			Math.min(amplitude, 0.78 * ouY + gauss(rng, 0, sigma)),
		);
		const ix = Math.round(x + ouX);
		const iy = Math.round(y + ouY);
		if (ix === prevIx && iy === prevIy && elapsed < durationMs) {
			continue;
		}
		prevIx = ix;
		prevIy = iy;
		steps.push({
			x: ix,
			y: iy,
			dtMs: Number(pendingDt.toFixed(2)),
		});
		pendingDt = 0;
	}
	return steps;
}

export function generateTypingPlan(
	text: string,
	wpm = 68,
	typoProb = 0.015,
	rng: () => number = Math.random,
): TypingStep[] {
	const baseFlight = 60000 / Math.max(20, wpm * 5);
	const plan: TypingStep[] = [];
	let prev = "";

	for (const ch of text) {
		const low = ch.toLowerCase();
		let mult = 1;
		if (prev) {
			const pLow = prev.toLowerCase();
			const sameLeft = LEFT_HAND.has(pLow) && LEFT_HAND.has(low);
			const sameRight = RIGHT_HAND.has(pLow) && RIGHT_HAND.has(low);
			const altHand =
				(LEFT_HAND.has(pLow) && RIGHT_HAND.has(low)) ||
				(RIGHT_HAND.has(pLow) && LEFT_HAND.has(low));
			if (altHand) mult *= 0.82;
			else if (sameLeft || sameRight) mult *= 1.16;
			if (prev === " ") mult *= 1.22;
		}
		if (ch !== low || '!@#$%^&*()_+{}|:"<>?~'.includes(ch)) {
			mult *= 1.24;
		}

		let flight = Math.max(
			28,
			Math.min(520, Math.exp(gauss(rng, Math.log(baseFlight * mult), 0.26))),
		);
		const hold = Math.max(
			35,
			Math.min(165, Math.exp(gauss(rng, Math.log(78), 0.22))),
		);

		const neighbors = ADJACENT_KEYS[low];
		if (neighbors && rng() < typoProb) {
			let wrong = neighbors[Math.floor(rng() * neighbors.length)];
			if (ch !== low) wrong = wrong.toUpperCase();
			plan.push({
				char: wrong,
				flightMs: Number(flight.toFixed(2)),
				holdMs: Number(hold.toFixed(2)),
				isBackspace: false,
			});
			const noticeMs = Math.max(90, Math.min(320, 165 + gauss(rng, 0, 42)));
			const bsHold = Math.max(40, Math.min(140, 74 + gauss(rng, 0, 16)));
			plan.push({
				char: "Backspace",
				flightMs: Number(noticeMs.toFixed(2)),
				holdMs: Number(bsHold.toFixed(2)),
				isBackspace: true,
			});
			flight = Math.max(45, Math.min(260, 105 + gauss(rng, 0, 24)));
		}

		plan.push({
			char: ch,
			flightMs: Number(flight.toFixed(2)),
			holdMs: Number(hold.toFixed(2)),
			isBackspace: false,
		});
		prev = ch;
	}
	return plan;
}

export function generateScrollSteps(
	dx: number,
	dy: number,
	rng: () => number = Math.random,
	durationScale = 1,
): ScrollStep[] {
	const scale = Math.max(0.1, durationScale);
	const total = Math.hypot(dx, dy);
	if (total < 1) {
		return [
			{
				dx: Number(dx.toFixed(2)),
				dy: Number(dy.toFixed(2)),
				dtMs: Number((16 * scale).toFixed(2)),
			},
		];
	}
	const nTicks = Math.max(
		3,
		Math.min(28, Math.round(total / (55 + 30 * rng())) + 2),
	);
	const weights = Array.from(
		{ length: nTicks },
		(_, i) => Math.sin((Math.PI * (i + 0.5)) / nTicks) ** 1.3 + 0.15,
	);
	const wSum = weights.reduce((a, b) => a + b, 0);
	const burstLen = Math.max(3, Math.floor(3 + 4 * rng()));
	const steps: ScrollStep[] = [];
	let accX = 0;
	let accY = 0;

	for (let i = 0; i < nTicks; i++) {
		let sx: number;
		let sy: number;
		if (i === nTicks - 1) {
			sx = Number((dx - accX).toFixed(2));
			sy = Number((dy - accY).toFixed(2));
		} else {
			const frac = weights[i] / wSum;
			sx = Number((dx * frac).toFixed(2));
			sy = Number((dy * frac).toFixed(2));
			accX += sx;
			accY += sy;
		}
		const dt =
			(i > 0 && i % burstLen === 0
				? Math.max(120, Math.min(420, 210 + gauss(rng, 0, 55)))
				: Math.max(14, Math.min(68, 28 + gauss(rng, 0, 9)))) * scale;
		steps.push({ dx: sx, dy: sy, dtMs: Number(dt.toFixed(2)) });
	}
	return steps;
}
