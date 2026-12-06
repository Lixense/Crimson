/**
 * ML-resistant neuromotor cursor, keyboard, scroll, and drag generator.
 * TypeScript twin of python/src/crimson/neuromotor.py.
 *
 * Implements:
 * - Plamondon Sigma-Lognormal primary impulse + 1-3 overlapping corrective
 *   Flash & Hogan minimum-jerk submovements
 * - Directional Fitts's Law width `1 / hypot(ux/w, uy/h)` and duration scaling
 * - Band-limited Ornstein-Uhlenbeck (AR(1)) colored micro-tremor (zero FFT peak)
 * - Variable VSync/HID-polled cadence (~6-17 ms) with pixel coalescing
 * - Truncated 2D Gaussian target landing, click settle/hold/drift, drag timings
 * - Next-gen keyboard biometrics: 8-finger digraphs, same-finger/row-jump
 *   penalties, double-letter & common-digraph speedups, AR(1) tempo drift,
 *   cognitive thinking & punctuation pauses, delayed & transposition typos,
 *   N-key rollover (negative IKD), and continuous Shift-hold
 * - Non-periodic reading scroll cadence with randomized bursts, reading pauses,
 *   and rare 1-notch reverse overshoot correction on long scrolls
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
	targetBox?: BoundingBoxLike | null;
	rng?: () => number;
	overshootProb?: number;
	tremorAmp?: number;
	durationScale?: number;
	viewport?: readonly [number, number] | null;
}

export interface DragTimings {
	preDownMs: number;
	preUpMs: number;
	durationScale: number;
	overshootProb: number;
}

export interface TypingStep {
	char: string;
	flightMs: number;
	holdMs: number;
	isBackspace: boolean;
	overlapMs?: number;
	isPause?: boolean;
}

export interface KeyEvent {
	action: "down" | "up" | "text";
	key: string;
	tMs: number;
}

export interface TypingOptions {
	wpm?: number;
	typoProb?: number;
	rng?: () => number;
	layout?: string | null;
	rollover?: boolean;
	thinkingPauseProb?: number;
}

export interface ScrollStep {
	dx: number;
	dy: number;
	dtMs: number;
}

export interface ScrollOptions {
	overshootProb?: number;
	readingPauseProb?: number;
}

function clamp(value: number, min: number, max: number): number {
	return Math.max(min, Math.min(max, value));
}

function round3(value: number): number {
	return Number(value.toFixed(3));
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

/**
 * Flash & Hogan minimum-jerk cumulative displacement profile:
 * `s(u) = 10u^3 - 15u^4 + 6u^5` for `u` in `[0, 1]`.
 */
export function minimumJerk(u: number): number {
	const c = clamp(u, 0, 1);
	const c2 = c * c;
	const c3 = c2 * c;
	return c3 * (10 + c * (-15 + 6 * c));
}

/**
 * Effective target width along unit approach direction `(ux, uy)` for Fitts's Law:
 * `1 / hypot(ux / width, uy / height)` clamped to at least 4 px.
 */
export function directionalTargetWidth(
	box: BoundingBoxLike,
	ux: number,
	uy: number,
): number {
	const w = Math.max(1, box.width);
	const h = Math.max(1, box.height);
	const denom = Math.hypot(ux / w, uy / h);
	return Math.max(4, denom > 1e-9 ? 1 / denom : Math.min(w, h));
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
	const padX = w > 4 ? Math.max(1, w * 0.15) : w * 0.15;
	const padY = h > 4 ? Math.max(1, h * 0.15) : h * 0.15;
	const maxDx = Math.max(0, w * 0.5 - padX);
	const maxDy = Math.max(0, h * 0.5 - padY);
	const sigmaX = Math.min(w * 0.18, 28);
	const sigmaY = Math.min(h * 0.18, 14);
	let dx = clamp(gauss(rng, 0, sigmaX), -maxDx, maxDx);
	let dy = clamp(gauss(rng, 0, sigmaY), -maxDy, maxDy);
	const minX = Math.max(0.75, w * 0.015);
	const minY = Math.max(0.75, h * 0.015);
	if (Math.abs(dx) < minX && Math.abs(dy) < minY) {
		if (rng() < 0.5 && maxDx >= 1) {
			const sign = dx > 0 ? 1 : dx < 0 ? -1 : rng() < 0.5 ? 1 : -1;
			dx =
				sign *
				Math.min(
					maxDx,
					Math.max(Math.abs(dx) + Math.max(1, w * 0.04), minX + 0.5),
				);
		} else if (maxDy >= 1) {
			const sign = dy > 0 ? 1 : dy < 0 ? -1 : rng() < 0.5 ? 1 : -1;
			dy =
				sign *
				Math.min(
					maxDy,
					Math.max(Math.abs(dy) + Math.max(1, h * 0.04), minY + 0.5),
				);
		} else if (maxDx > 0) {
			dx = rng() < 0.5 ? maxDx : -maxDx;
		}
	}
	return { x: box.x + w * 0.5 + dx, y: box.y + h * 0.5 + dy };
}

export const pickTargetPoint = sampleTargetPoint;

export function sampleClickTimings(rng: () => number = Math.random): {
	settleMs: number;
	holdMs: number;
} {
	const settle = clamp(Math.exp(gauss(rng, Math.log(76), 0.28)), 35, 175);
	const hold = clamp(Math.exp(gauss(rng, Math.log(82), 0.22)), 42, 175);
	return {
		settleMs: round3(settle),
		holdMs: round3(hold),
	};
}

/**
 * Sample human drag kinematics under button tension: slower movement (~1.3x),
 * minimal overshoot (<= 0.04), and lognormal pre-down/pre-up settle pauses.
 */
export function sampleDragTimings(
	rng: () => number = Math.random,
): DragTimings {
	const preDownMs = clamp(Math.exp(gauss(rng, Math.log(68), 0.28)), 38, 145);
	const preUpMs = clamp(Math.exp(gauss(rng, Math.log(84), 0.28)), 48, 175);
	const durationScale = clamp(1.3 + gauss(rng, 0, 0.055), 1.2, 1.42);
	const overshootProb = clamp(0.02 + 0.02 * rng(), 0, 0.04);
	return {
		preDownMs: round3(preDownMs),
		preUpMs: round3(preUpMs),
		durationScale: round3(durationScale),
		overshootProb: round3(overshootProb),
	};
}

/**
 * Sample a plausible initial cursor rest/entry coordinate inside the viewport
 * (never `(0, 0)`).
 */
export function sampleRestPosition(
	viewport?: readonly [number, number] | null,
	rng: () => number = Math.random,
): [number, number] {
	const [vw, vh] = viewport ?? [1280, 720];
	const w = Math.max(160, vw);
	const h = Math.max(120, vh);
	const rx = clamp(gauss(rng, 0.48, 0.18), 0.14, 0.84);
	const ry = clamp(gauss(rng, 0.36, 0.16), 0.1, 0.74);
	return [Math.max(16, Math.round(w * rx)), Math.max(16, Math.round(h * ry))];
}

/**
 * Sample a viewport-edge entry coordinate for a fresh session's first move
 * (65% top address-bar edge, 35% side edges), strictly avoiding `(0, 0)`.
 */
export function sampleEdgeEntryPosition(
	viewport?: readonly [number, number] | null,
	rng: () => number = Math.random,
): [number, number] {
	const [vw, vh] = viewport ?? [1280, 720];
	const w = Math.max(160, vw);
	const h = Math.max(120, vh);
	const edge = rng();
	if (edge < 0.65) {
		const rx = clamp(gauss(rng, 0.48, 0.18), 0.16, 0.84);
		return [clamp(Math.round(w * rx), 16, w - 16), 1 + Math.floor(rng() * 3)];
	}
	if (edge < 0.825) {
		const ry = clamp(gauss(rng, 0.42, 0.18), 0.14, 0.8);
		return [1 + Math.floor(rng() * 3), clamp(Math.round(h * ry), 16, h - 16)];
	}
	const ry = clamp(gauss(rng, 0.42, 0.18), 0.14, 0.8);
	return [
		Math.max(16, Math.round(w - 2 - Math.floor(rng() * 3))),
		clamp(Math.round(h * ry), 16, h - 16),
	];
}

/**
 * Sample one VSync-coalesced / HID-polled inter-frame interval (~6-17 ms)
 * with lognormal/Gaussian jitter and occasional 1-2 ms USB/compositor variance.
 */
export function sampleFrameCadenceMs(
	rng: () => number = Math.random,
	baseMs?: number,
	phaseState = 0,
): { dtMs: number; nextPhase: number } {
	const anchor =
		baseMs ?? (rng() < 0.58 ? 7.5 + 2.1 * rng() : 12.4 + 3.6 * rng());
	const nextPhase = 0.54 * phaseState + gauss(rng, 0, 0.95);
	const lognormScale = Math.exp(gauss(rng, 0, 0.075));
	// Occasional 1-2 ms USB polling / compositor scheduling jitter.
	const usbJitter = rng() < 0.22 ? 1 + rng() : 0;
	const coalesceBump = rng() < 0.12 ? 1.8 + 2.2 * rng() : 0;
	const subMs = (rng() - 0.5) * 0.48;
	const rawDt =
		anchor * lognormScale + nextPhase + usbJitter + coalesceBump + subMs;
	return {
		dtMs: round3(clamp(rawDt, 6, 17.2)),
		nextPhase,
	};
}

interface CorrectiveSubmovement {
	startS: number;
	durationS: number;
	dx: number;
	dy: number;
}

function pickCorrectiveSubmovementCount(
	dist: number,
	doOvershoot: boolean,
	u: () => number,
): number {
	if (dist < 30) return 1;
	const r = u();
	if (doOvershoot) {
		if (r < 0.45) return 1;
		if (r < 0.84) return 2;
		return 3;
	}
	if (dist > 320) {
		if (r < 0.35) return 1;
		if (r < 0.78) return 2;
		return 3;
	}
	if (r < 0.5) return 1;
	if (r < 0.85) return 2;
	return 3;
}

export function generateTrajectory(
	start: readonly [number, number],
	end: readonly [number, number],
	options: TrajectoryOptions = {},
): TrajectoryStep[] {
	const u = options.rng ?? Math.random;
	const overshootProb = options.overshootProb ?? 0.24;
	const tremorAmp = options.tremorAmp ?? 0.65;
	const durationScale = options.durationScale ?? 1;
	const vp = options.viewport;
	const clampPoint = (px: number, py: number): [number, number] => {
		const ix = Math.round(px);
		const iy = Math.round(py);
		if (!vp || vp[0] <= 0 || vp[1] <= 0) return [ix, iy];
		return [
			clamp(ix, 0, Math.max(0, Math.floor(vp[0]) - 1)),
			clamp(iy, 0, Math.max(0, Math.floor(vp[1]) - 1)),
		];
	};

	const [x0, y0] = start;
	const [x1, y1] = end;
	const [endIx, endIy] = clampPoint(x1, y1);
	const dx = x1 - x0;
	const dy = y1 - y0;
	const dist = Math.hypot(dx, dy);

	if (dist < 1.5) {
		const shortDt = clamp(
			Math.exp(gauss(u, Math.log(9.5), 0.18)) + (u() < 0.2 ? 1 + u() : 0),
			6,
			17.2,
		);
		return [
			{
				x: endIx,
				y: endIy,
				dtMs: round3(shortDt),
			},
		];
	}

	const ux = dx / dist;
	const uy = dy / dist;
	const px = -uy;
	const py = ux;

	const targetWidth =
		options.targetWidth !== undefined
			? options.targetWidth
			: options.targetBox
				? directionalTargetWidth(options.targetBox, ux, uy)
				: 40;

	const durationMs = fittsDurationMs(dist, targetWidth, u, durationScale);
	const durationS = durationMs / 1000;

	const doOvershoot = dist > 90 && u() < overshootProb;
	const correctiveCount = pickCorrectiveSubmovementCount(dist, doOvershoot, u);
	const arcSign = u() < 0.5 ? 1 : -1;
	const arcAmp = arcSign * Math.min(55, dist * (0.04 + 0.09 * u()));

	let primaryDx: number;
	let primaryDy: number;
	let primaryEndS: number;
	let mu1: number;
	let sigma1: number;
	let corrBaseStartS: number;

	if (doOvershoot) {
		const overshootPx = clamp(dist * (0.025 + 0.035 * u()), 5.5, 28);
		const overshootLat = (u() < 0.5 ? 1 : -1) * Math.min(6, dist * 0.012 * u());
		primaryDx = dx + ux * overshootPx + px * overshootLat;
		primaryDy = dy + uy * overshootPx + py * overshootLat;
		primaryEndS = durationS * (0.62 + 0.08 * u());
		mu1 = Math.log(Math.max(0.02, primaryEndS * (0.36 + 0.08 * u())));
		sigma1 = 0.3 + 0.1 * u();
		const pauseS = clamp(durationS * (0.03 + 0.04 * u()), 0.012, 0.055);
		corrBaseStartS = Math.min(durationS * 0.78, primaryEndS + pauseS);
	} else {
		const primaryFrac = 0.85 + 0.09 * u();
		const latErr = (u() - 0.5) * Math.min(12, dist * 0.04);
		primaryDx = dx * primaryFrac + px * latErr;
		primaryDy = dy * primaryFrac + py * latErr;
		primaryEndS = durationS;
		mu1 = Math.log(Math.max(0.02, durationS * (0.35 + 0.1 * u())));
		sigma1 = 0.34 + 0.14 * u();
		corrBaseStartS = durationS * (0.52 + 0.1 * u());
	}

	const correctives: CorrectiveSubmovement[] = [];
	let remDx = dx - primaryDx;
	let remDy = dy - primaryDy;
	const corrSpanS = Math.max(0.018, durationS - corrBaseStartS);
	for (let k = 0; k < correctiveCount; k++) {
		const isLast = k === correctiveCount - 1;
		const frac = isLast ? 1 : 0.62 + 0.2 * u();
		const latNudge = isLast
			? 0
			: (u() - 0.5) * Math.min(3, Math.hypot(remDx, remDy) * 0.15);
		const stepDx = isLast ? remDx : remDx * frac + px * latNudge;
		const stepDy = isLast ? remDy : remDy * frac + py * latNudge;
		remDx -= stepDx;
		remDy -= stepDy;
		const offsetFrac = k === 0 ? 0 : (k / correctiveCount) * 0.45;
		const subStartS = corrBaseStartS + corrSpanS * offsetFrac;
		const subEndS = isLast
			? durationS
			: corrBaseStartS +
				corrSpanS * Math.min(0.95, offsetFrac + 0.65 + 0.18 * u());
		correctives.push({
			startS: subStartS,
			durationS: Math.max(0.012, subEndS - subStartS),
			dx: stepDx,
			dy: stepDy,
		});
	}

	const timestamps: number[] = [];
	const dts: number[] = [];
	let tMs = 0;
	const baseCadence = u() < 0.6 ? 7.4 + 2.2 * u() : 11.8 + 3.4 * u();
	let phaseState = 0;
	while (tMs < durationMs) {
		const cadence = sampleFrameCadenceMs(u, baseCadence, phaseState);
		let dt = cadence.dtMs;
		phaseState = cadence.nextPhase;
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
		return [
			{
				x: endIx,
				y: endIy,
				dtMs: round3(7.5 + 3.2 * u()),
			},
		];
	}

	// Integrate primary Plamondon Sigma-Lognormal impulse over [0, primaryEndS].
	const v1Vals = timestamps.map((t) =>
		t <= primaryEndS ? lognormalPdf(t, 0, mu1, sigma1) : 0,
	);
	const cum1: number[] = [];
	let acc1 = 0;
	for (let i = 0; i < timestamps.length; i++) {
		acc1 += v1Vals[i] * (dts[i] / 1000);
		cum1.push(acc1);
	}
	const total1 = cum1[cum1.length - 1] > 1e-9 ? cum1[cum1.length - 1] : 1;
	const s1 = cum1.map((c) => Math.min(1, c / total1));

	const v1Max = Math.max(...v1Vals, 1e-9);
	const steps: TrajectoryStep[] = [];
	let ouLat = 0;
	let ouLong = 0;
	let [prevIx, prevIy] = clampPoint(x0, y0);
	let pendingDt = 0;
	for (let i = 0; i < timestamps.length; i++) {
		pendingDt += dts[i];
		if (i === timestamps.length - 1) {
			steps.push({ x: endIx, y: endIy, dtMs: round3(pendingDt) });
			break;
		}
		const t = timestamps[i];
		let baseX = x0 + primaryDx * s1[i];
		let baseY = y0 + primaryDy * s1[i];
		for (const sub of correctives) {
			if (t <= sub.startS) continue;
			const sCorr = minimumJerk((t - sub.startS) / sub.durationS);
			baseX += sub.dx * sCorr;
			baseY += sub.dy * sCorr;
		}
		const pNorm = s1[i];
		const lateralArc = arcAmp * Math.sin(Math.PI * pNorm ** 0.85);
		const speedRatio = v1Vals[i] / v1Max;
		const overallU = clamp(t / durationS, 0, 1);
		const tremorEnv = (1 - 0.65 * speedRatio) * Math.sin(Math.PI * overallU);
		ouLat = 0.72 * ouLat + gauss(u, 0, 0.45);
		ouLong = 0.72 * ouLong + gauss(u, 0, 0.25);
		const tremorLat = tremorAmp * tremorEnv * ouLat;
		const tremorLong = tremorAmp * tremorEnv * ouLong;
		const x = baseX + ux * tremorLong + px * (lateralArc + tremorLat);
		const y = baseY + uy * tremorLong + py * (lateralArc + tremorLat);
		const [ix, iy] = clampPoint(x, y);
		if (ix === prevIx && iy === prevIy) {
			continue;
		}
		prevIx = ix;
		prevIy = iy;
		steps.push({
			x: ix,
			y: iy,
			dtMs: round3(pendingDt),
		});
		pendingDt = 0;
	}
	return steps;
}

const LEFT_HAND = new Set("qwertasdfgzxcvb12345`~!@#$%".split(""));
const RIGHT_HAND = new Set(
	"yuiophjklnm67890-=[]\\;',./^&*()_+{}|:\"<>?".split(""),
);
const SHIFTED_SYMBOLS = '~!@#$%^&*()_+{}|:"<>?';

// 8-finger touch-typing assignment (0..3 left pinky..index, 4..7 right index..pinky).
const QWERTY_FINGERS: Readonly<Record<string, number>> = {
	"`": 0,
	"~": 0,
	"1": 0,
	"!": 0,
	q: 0,
	a: 0,
	z: 0,
	"2": 1,
	"@": 1,
	w: 1,
	s: 1,
	x: 1,
	"3": 2,
	"#": 2,
	e: 2,
	d: 2,
	c: 2,
	"4": 3,
	$: 3,
	"5": 3,
	"%": 3,
	r: 3,
	f: 3,
	v: 3,
	t: 3,
	g: 3,
	b: 3,
	"6": 4,
	"^": 4,
	"7": 4,
	"&": 4,
	y: 4,
	h: 4,
	n: 4,
	u: 4,
	j: 4,
	m: 4,
	"8": 5,
	"*": 5,
	i: 5,
	k: 5,
	",": 5,
	"<": 5,
	"9": 6,
	"(": 6,
	o: 6,
	l: 6,
	".": 6,
	">": 6,
	"0": 7,
	")": 7,
	p: 7,
	";": 7,
	":": 7,
	"/": 7,
	"?": 7,
	"-": 7,
	_: 7,
	"=": 7,
	"+": 7,
	"[": 7,
	"{": 7,
	"]": 7,
	"}": 7,
	"\\": 7,
	"|": 7,
	"'": 7,
	'"': 7,
};

// Keyboard row index: 0 = number/symbol, 1 = top alpha, 2 = home, 3 = bottom.
const QWERTY_ROWS: Readonly<Record<string, number>> = {
	...Object.fromEntries(
		"`1234567890-=~!@#$%^&*()_+".split("").map((c) => [c, 0]),
	),
	...Object.fromEntries("qwertyuiop[]\\{}|".split("").map((c) => [c, 1])),
	...Object.fromEntries("asdfghjkl;':\"".split("").map((c) => [c, 2])),
	...Object.fromEntries("zxcvbnm,./<>?".split("").map((c) => [c, 3])),
};

// High-frequency muscle-memory digraphs (strictly excluding same-finger pairs).
const COMMON_DIGRAPHS = new Set([
	"th",
	"he",
	"in",
	"er",
	"an",
	"re",
	"on",
	"at",
	"en",
	"nd",
	"ti",
	"es",
	"or",
	"te",
	"of",
	"is",
	"it",
	"al",
	"ar",
	"st",
	"to",
	"nt",
	"ng",
	"se",
	"ha",
	"as",
	"ou",
	"io",
	"le",
	"ve",
	"co",
	"me",
	"hi",
	"ri",
	"ro",
	"ic",
	"ne",
	"ea",
	"ra",
]);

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

interface LayoutPatch {
	left: Set<string>;
	right: Set<string>;
	adjacent: Readonly<Record<string, string>>;
	fingers: Readonly<Record<string, number>>;
	rows: Readonly<Record<string, number>>;
}

const LAYOUT_PATCHES: Readonly<Record<string, LayoutPatch>> = {
	qwertz: {
		left: new Set("qwertasdfgyxcvb12345".split("")),
		right: new Set("zuiophjklnm67890".split("")),
		adjacent: {
			y: "asx",
			z: "tugh",
			a: "sqwy",
			s: "awedxy",
			x: "ysdc",
			t: "rzfg",
			u: "zhji",
		},
		fingers: { y: 0, z: 4 },
		rows: { y: 3, z: 1 },
	},
	azerty: {
		left: new Set("azertqsdfgwxcvb12345".split("")),
		right: new Set("yuiophjklnm67890".split("")),
		adjacent: { a: "zq", z: "aeqs", q: "asw", w: "qsx", m: "lkp" },
		fingers: { a: 0, q: 0, z: 1, w: 1, m: 7 },
		rows: { a: 1, q: 2, z: 1, w: 3, m: 2 },
	},
};

export function resolveKeyboardLayout(
	layout?: string | null,
): "qwerty" | "qwertz" | "azerty" {
	const norm = (layout ?? "qwerty").trim().toLowerCase();
	if (norm === "qwertz" || norm === "azerty" || norm === "qwerty") return norm;
	const lang = norm.split(/[-_]/)[0];
	if (["de", "cs", "sk", "hu", "hr", "sl", "sr"].includes(lang))
		return "qwertz";
	if (lang === "fr") return "azerty";
	return "qwerty";
}

function isShiftedChar(ch: string): boolean {
	if (ch.length !== 1) return false;
	const code = ch.charCodeAt(0);
	return (code >= 65 && code <= 90) || SHIFTED_SYMBOLS.includes(ch);
}

function isAsciiLetter(ch: string): boolean {
	if (ch.length !== 1) return false;
	const code = ch.charCodeAt(0);
	return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isPrintableAscii(ch: string): boolean {
	if (ch.length !== 1) return false;
	const code = ch.charCodeAt(0);
	return code >= 32 && code <= 126;
}

export function sampleClickDrift(rng: () => number = Math.random): {
	dx: number;
	dy: number;
} {
	if (rng() < 0.64) {
		return { dx: 0, dy: 0 };
	}
	const angle = 2 * Math.PI * rng();
	const mag = Math.min(1, 0.52 + Math.abs(gauss(rng, 0, 0.24)));
	return {
		dx: round3(Math.cos(angle) * mag),
		dy: round3(Math.sin(angle) * mag),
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
	const shortWindow = durationMs < 120;
	const sigma = Math.max(0.35, amplitude * (shortWindow ? 0.55 : 0.35));
	while (elapsed < durationMs) {
		const dt = shortWindow
			? clamp(24 + gauss(rng, 0, 6), 14, 42)
			: clamp(52 + gauss(rng, 0, 14), 25, 95);
		elapsed += dt;
		pendingDt += dt;
		ouX = clamp(0.78 * ouX + gauss(rng, 0, sigma), -amplitude, amplitude);
		ouY = clamp(0.78 * ouY + gauss(rng, 0, sigma), -amplitude, amplitude);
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
	layout?: string | null,
	options?: { thinkingPauseProb?: number; rollover?: boolean },
): TypingStep[] {
	const resolvedLayout = resolveKeyboardLayout(layout);
	const patch = LAYOUT_PATCHES[resolvedLayout];
	const leftHand = patch ? patch.left : LEFT_HAND;
	const rightHand = patch ? patch.right : RIGHT_HAND;
	const adjacent = patch
		? { ...ADJACENT_KEYS, ...patch.adjacent }
		: ADJACENT_KEYS;
	const fingers = patch
		? { ...QWERTY_FINGERS, ...patch.fingers }
		: QWERTY_FINGERS;
	const rows = patch ? { ...QWERTY_ROWS, ...patch.rows } : QWERTY_ROWS;

	const thinkingPauseProb = clamp(options?.thinkingPauseProb ?? 0.035, 0, 1);
	const allowRollover = options?.rollover !== false && wpm >= 45;
	const rolloverProb = allowRollover
		? clamp(0.2 + (wpm - 45) * 0.0025, 0.2, 0.32)
		: 0;
	const baseFlight = 60000 / Math.max(20, wpm * 5);
	const plan: TypingStep[] = [];
	let prev = "";
	let tempoState = 0;
	let charCount = 0;

	const sampleHold = () =>
		clamp(Math.exp(gauss(rng, Math.log(78), 0.22)), 35, 165);

	const computeFlightAndOverlap = (
		ch: string,
		prevCh: string,
		allowCognitivePause: boolean,
	): { flightMs: number; overlapMs: number; isPause: boolean } => {
		const low = ch.toLowerCase();
		const pLow = prevCh.toLowerCase();
		let mult = 1;
		let altHand = false;
		let sameFinger = false;

		if (prevCh) {
			const isDouble = pLow === low && /[a-z0-9]/.test(low);
			if (isDouble) {
				mult *= 0.78 + 0.07 * rng();
			} else {
				const fPrev = fingers[pLow];
				const fCurr = fingers[low];
				sameFinger =
					fPrev !== undefined && fCurr !== undefined && fPrev === fCurr;
				const sameLeft = leftHand.has(pLow) && leftHand.has(low);
				const sameRight = rightHand.has(pLow) && rightHand.has(low);
				altHand =
					(leftHand.has(pLow) && rightHand.has(low)) ||
					(rightHand.has(pLow) && leftHand.has(low));
				if (sameFinger) {
					mult *= 1.35 + 0.2 * rng();
				} else if (altHand) {
					mult *= 0.82;
				} else if (sameLeft || sameRight) {
					mult *= 1.12;
				}
				if (!sameFinger && COMMON_DIGRAPHS.has(pLow + low)) {
					mult *= 0.76 + 0.1 * rng();
				}
			}

			const rPrev = rows[pLow] ?? rows[prevCh];
			const rCurr = rows[low] ?? rows[ch];
			if (rPrev !== undefined && rCurr !== undefined) {
				const rowDiff = Math.abs(rPrev - rCurr);
				if (rowDiff >= 3) {
					mult *= 1.3 + 0.1 * rng();
				} else if (rowDiff === 2) {
					mult *= 1.25 + 0.13 * rng();
				}
			}
			if (prevCh === " ") mult *= 1.15;
		}

		// Shift acquisition cost applies on entering a shifted run, not mid-run.
		if (isShiftedChar(ch) && !isShiftedChar(prevCh)) {
			mult *= 1.22;
		}

		// Slow AR(1) burst/fatigue tempo drift across multi-word inputs.
		tempoState = clamp(0.92 * tempoState + gauss(rng, 0, 0.055), -0.25, 0.28);
		const fatigue = Math.min(0.1, charCount * 0.0004);
		charCount += 1;
		mult *= Math.exp(tempoState + fatigue);

		let flight = clamp(
			Math.exp(gauss(rng, Math.log(baseFlight * mult), 0.24)),
			28,
			520,
		);
		let isPause = false;

		if (allowCognitivePause) {
			if (prevCh === " " && ch !== " " && rng() < thinkingPauseProb) {
				flight += clamp(Math.exp(gauss(rng, Math.log(460), 0.34)), 250, 900);
				isPause = true;
			} else if (
				prevCh &&
				".!?\n\r@".includes(prevCh) &&
				ch !== prevCh &&
				(prevCh === "\n" || prevCh === "\r" || rng() < 0.82)
			) {
				flight += clamp(Math.exp(gauss(rng, Math.log(235), 0.3)), 120, 420);
				isPause = true;
			} else if (
				prevCh &&
				",;:".includes(prevCh) &&
				ch !== prevCh &&
				rng() < 0.65
			) {
				flight += clamp(Math.exp(gauss(rng, Math.log(195), 0.28)), 120, 360);
				isPause = true;
			} else if (ch === "\n" || ch === "\r") {
				flight += clamp(Math.exp(gauss(rng, Math.log(180), 0.26)), 120, 320);
				isPause = true;
			}
		}

		let overlapMs = 0;
		const prevStep = plan[plan.length - 1];
		if (
			allowRollover &&
			!isPause &&
			altHand &&
			prevStep &&
			!prevStep.isBackspace &&
			isPrintableAscii(prevStep.char) &&
			isPrintableAscii(ch) &&
			prevStep.char !== " " &&
			ch !== " " &&
			isShiftedChar(prevStep.char) === isShiftedChar(ch) &&
			rng() < rolloverProb
		) {
			const maxOverlap = Math.min(35, prevStep.holdMs - 14);
			if (maxOverlap >= 10) {
				overlapMs = round3(clamp(10 + 25 * rng(), 10, maxOverlap));
			}
		}

		return { flightMs: round3(flight), overlapMs, isPause };
	};

	const pushBackspace = (first: boolean, delayed: boolean) => {
		const flight = first
			? delayed
				? clamp(210 + gauss(rng, 0, 52), 130, 380)
				: clamp(165 + gauss(rng, 0, 42), 90, 320)
			: clamp(82 + gauss(rng, 0, 18), 45, 145);
		const bsHold = clamp(74 + gauss(rng, 0, 16), 40, 140);
		plan.push({
			char: "Backspace",
			flightMs: round3(flight),
			holdMs: round3(bsHold),
			isBackspace: true,
			overlapMs: 0,
			isPause: first,
		});
	};

	let i = 0;
	while (i < text.length) {
		const ch = text[i];
		const low = ch.toLowerCase();
		const { flightMs, overlapMs, isPause } = computeFlightAndOverlap(
			ch,
			prev,
			true,
		);
		const holdMs = round3(sampleHold());
		const neighbors = adjacent[low];

		if (neighbors && typoProb > 0 && rng() < typoProb) {
			const nextCh = i + 1 < text.length ? text[i + 1] : "";
			const canTranspose =
				nextCh !== "" &&
				isAsciiLetter(ch) &&
				isAsciiLetter(nextCh) &&
				nextCh.toLowerCase() !== low &&
				(ch === low) === (nextCh === nextCh.toLowerCase());
			const canDelayed =
				nextCh !== "" &&
				isPrintableAscii(nextCh) &&
				nextCh.toLowerCase() !== low;
			const subtype = rng();

			if (canTranspose && subtype < 0.22) {
				// Adjacent transposition: e.g. "teh" -> 2x Backspace -> "he".
				plan.push({
					char: nextCh,
					flightMs,
					holdMs,
					isBackspace: false,
					overlapMs: 0,
					isPause,
				});
				const transFlight = round3(
					clamp(baseFlight * (0.55 + 0.3 * rng()), 28, 220),
				);
				plan.push({
					char: ch,
					flightMs: transFlight,
					holdMs: round3(sampleHold()),
					isBackspace: false,
					overlapMs: 0,
					isPause: false,
				});
				pushBackspace(true, true);
				pushBackspace(false, true);
				const retypeFlight = round3(clamp(105 + gauss(rng, 0, 24), 45, 240));
				plan.push({
					char: ch,
					flightMs: retypeFlight,
					holdMs: round3(sampleHold()),
					isBackspace: false,
					overlapMs: 0,
					isPause: false,
				});
				const secondTiming = computeFlightAndOverlap(nextCh, ch, false);
				plan.push({
					char: nextCh,
					flightMs: secondTiming.flightMs,
					holdMs: round3(sampleHold()),
					isBackspace: false,
					overlapMs: secondTiming.overlapMs,
					isPause: false,
				});
				prev = nextCh;
				i += 2;
				continue;
			}

			if (canDelayed && subtype < 0.48) {
				// Delayed-detection typo: wrong char + 1-2 extra chars -> pause -> 2-3 Backspaces -> retype.
				let wrong = neighbors[Math.floor(rng() * neighbors.length)];
				if (ch !== low) wrong = wrong.toUpperCase();
				const canTwo =
					i + 2 < text.length && isPrintableAscii(text[i + 2]) && rng() < 0.45;
				const extraCount = canTwo ? 2 : 1;
				plan.push({
					char: wrong,
					flightMs,
					holdMs,
					isBackspace: false,
					overlapMs: 0,
					isPause,
				});
				let lastExtra = wrong;
				for (let k = 1; k <= extraCount; k++) {
					const extraCh = text[i + k];
					const extraTiming = computeFlightAndOverlap(
						extraCh,
						lastExtra,
						false,
					);
					plan.push({
						char: extraCh,
						flightMs: extraTiming.flightMs,
						holdMs: round3(sampleHold()),
						isBackspace: false,
						overlapMs: 0,
						isPause: false,
					});
					lastExtra = extraCh;
				}
				for (let b = 0; b < extraCount + 1; b++) {
					pushBackspace(b === 0, true);
				}
				const retypeFirst = round3(clamp(105 + gauss(rng, 0, 24), 45, 240));
				plan.push({
					char: ch,
					flightMs: retypeFirst,
					holdMs: round3(sampleHold()),
					isBackspace: false,
					overlapMs: 0,
					isPause: false,
				});
				let lastRetyped = ch;
				for (let k = 1; k <= extraCount; k++) {
					const reCh = text[i + k];
					const reTiming = computeFlightAndOverlap(reCh, lastRetyped, false);
					plan.push({
						char: reCh,
						flightMs: reTiming.flightMs,
						holdMs: round3(sampleHold()),
						isBackspace: false,
						overlapMs: reTiming.overlapMs,
						isPause: false,
					});
					lastRetyped = reCh;
				}
				prev = lastRetyped;
				i += 1 + extraCount;
				continue;
			}

			// Immediate single-char adjacent typo + Backspace + correct char.
			let wrong = neighbors[Math.floor(rng() * neighbors.length)];
			if (ch !== low) wrong = wrong.toUpperCase();
			plan.push({
				char: wrong,
				flightMs,
				holdMs,
				isBackspace: false,
				overlapMs: 0,
				isPause,
			});
			pushBackspace(true, false);
			const retryFlight = round3(clamp(105 + gauss(rng, 0, 24), 45, 260));
			plan.push({
				char: ch,
				flightMs: retryFlight,
				holdMs: round3(sampleHold()),
				isBackspace: false,
				overlapMs: 0,
				isPause: false,
			});
			prev = ch;
			i += 1;
			continue;
		}

		plan.push({
			char: ch,
			flightMs,
			holdMs,
			isBackspace: false,
			overlapMs,
			isPause,
		});
		prev = ch;
		i += 1;
	}
	return plan;
}

/**
 * Compile `text` into an ordered `(action, key, tMs)` timeline featuring:
 * - N-key rollover (15-35% negative IKD on alternating-hand bigrams at WPM >= 45)
 * - Continuous `Shift` hold across consecutive shifted ASCII runs
 * - Safe same-key release separation (never double-pressing an active key)
 */
export function generateTypingEvents(
	text: string,
	options: TypingOptions = {},
): KeyEvent[] {
	const u = options.rng ?? Math.random;
	const wpm = options.wpm ?? 68;
	const typoProb = options.typoProb ?? 0.015;
	const plan = generateTypingPlan(text, wpm, typoProb, u, options.layout, {
		thinkingPauseProb: options.thinkingPauseProb,
		rollover: options.rollover,
	});

	interface ScheduledEvent extends KeyEvent {
		seq: number;
	}
	const rawEvents: ScheduledEvent[] = [];
	let seq = 0;
	const emit = (action: "down" | "up" | "text", key: string, tMs: number) => {
		rawEvents.push({ action, key, tMs, seq: seq++ });
	};

	let shiftHeld = false;
	let lastShiftedUp = 0;
	let lastKeyDown = -Infinity;
	let lastKeyUp = 0;
	let lastCursorT = 0;
	const keyReleaseAt = new Map<string, number>();

	const releaseShift = () => {
		if (!shiftHeld) return;
		const trail = 12 + 28 * u();
		const shiftUpT = Math.max(lastShiftedUp + trail, lastCursorT + 2);
		emit("up", "Shift", shiftUpT);
		shiftHeld = false;
		lastCursorT = shiftUpT;
		lastKeyUp = Math.max(lastKeyUp, shiftUpT);
	};

	for (const st of plan) {
		const ch = st.char;
		const keyName =
			ch === "\n" || ch === "\r" ? "Enter" : ch === "\t" ? "Tab" : ch;
		const isKeyEvent =
			st.isBackspace ||
			keyName === "Enter" ||
			keyName === "Tab" ||
			isPrintableAscii(keyName);

		if (!isKeyEvent) {
			releaseShift();
			const textT = Math.max(lastKeyUp, lastCursorT) + st.flightMs;
			emit("text", ch, textT);
			lastKeyDown = textT;
			lastKeyUp = textT + st.holdMs;
			lastCursorT = lastKeyUp;
			continue;
		}

		const needsShift = !st.isBackspace && isShiftedChar(keyName);
		let keyDownT: number;

		if (needsShift && !shiftHeld) {
			const lead = 22 + 38 * u();
			const shiftDownT = Math.max(lastKeyUp, lastCursorT) + st.flightMs;
			emit("down", "Shift", shiftDownT);
			shiftHeld = true;
			lastCursorT = shiftDownT;
			keyDownT = shiftDownT + lead;
		} else if (!needsShift && shiftHeld) {
			releaseShift();
			keyDownT = Math.max(lastKeyUp, lastCursorT) + st.flightMs;
		} else {
			const physicalKey = keyName.toLowerCase();
			const prevSameRelease = keyReleaseAt.get(physicalKey) ?? -Infinity;
			const overlap = st.overlapMs ?? 0;
			const candidateOverlapT = lastKeyUp - overlap;
			const canApplyOverlap =
				overlap > 0 &&
				lastKeyDown >= 0 &&
				candidateOverlapT >= lastKeyDown + 14 &&
				candidateOverlapT >= prevSameRelease + 12 &&
				candidateOverlapT >= lastCursorT + 1;
			if (canApplyOverlap) {
				keyDownT = candidateOverlapT;
			} else {
				keyDownT = Math.max(
					Math.max(lastKeyUp, lastCursorT) + st.flightMs,
					prevSameRelease + 12,
				);
			}
		}

		const keyUpT = keyDownT + st.holdMs;
		emit("down", keyName, keyDownT);
		emit("up", keyName, keyUpT);

		const physicalKey = keyName.toLowerCase();
		keyReleaseAt.set(physicalKey, keyUpT);
		lastKeyDown = keyDownT;
		lastKeyUp = Math.max(lastKeyUp, keyUpT);
		lastCursorT = Math.max(lastCursorT, keyDownT);
		if (needsShift) {
			lastShiftedUp = Math.max(lastShiftedUp, keyUpT);
		}
	}

	releaseShift();

	rawEvents.sort((a, b) => (a.tMs !== b.tMs ? a.tMs - b.tMs : a.seq - b.seq));
	const ordered: KeyEvent[] = [];
	let prevT = 0;
	for (const ev of rawEvents) {
		const t = Math.max(prevT, round3(ev.tMs));
		prevT = t;
		ordered.push({ action: ev.action, key: ev.key, tMs: t });
	}
	return ordered;
}

const SPECIAL_HOLD_KEYS = new Set([
	"Enter",
	"Tab",
	"Escape",
	"Backspace",
	"Space",
	"Delete",
]);

/**
 * Generate a humanized key-press or chord timeline (`Enter`, `Tab`, `Escape`,
 * `Control+a`, `Meta+Shift+z`, `Control++`) with lognormal modifier stagger and hold.
 */
export function generateKeyPressEvents(
	key: string,
	rng: () => number = Math.random,
): KeyEvent[] {
	const parts = key.split("+");
	let main: string;
	let modifiers: string[];
	if (key === "+") {
		main = "+";
		modifiers = [];
	} else if (key.endsWith("+")) {
		main = "+";
		modifiers = parts.slice(0, -2).filter(Boolean);
	} else {
		main = parts.pop() ?? key;
		modifiers = parts.filter(Boolean);
	}
	if (isShiftedChar(main) && !modifiers.includes("Shift")) {
		modifiers.push("Shift");
	}

	const events: KeyEvent[] = [];
	let t = 0;
	for (const mod of modifiers) {
		events.push({ action: "down", key: mod, tMs: round3(t) });
		t += clamp(Math.exp(gauss(rng, Math.log(30), 0.25)), 18, 56);
	}

	events.push({ action: "down", key: main, tMs: round3(t) });
	const medianHold = SPECIAL_HOLD_KEYS.has(main) ? 92 : 76;
	const holdMs = clamp(
		Math.exp(gauss(rng, Math.log(medianHold), 0.24)),
		38,
		175,
	);
	t += holdMs;
	events.push({ action: "up", key: main, tMs: round3(t) });

	for (let i = modifiers.length - 1; i >= 0; i--) {
		t += clamp(Math.exp(gauss(rng, Math.log(24), 0.26)), 14, 48);
		events.push({ action: "up", key: modifiers[i], tMs: round3(t) });
	}
	return events;
}

export function scrollNotchPx(os?: string): number {
	const norm = (os ?? "windows").toLowerCase();
	if (norm === "macos" || norm === "darwin") return 40;
	if (norm === "linux") return 120;
	return 100;
}

function distributeNotches(
	totalNotches: number,
	nTicks: number,
	weights: number[],
): number[] {
	const counts = new Array<number>(nTicks).fill(1);
	const extra = totalNotches - nTicks;
	if (extra <= 0) return counts;
	const wSum = weights.reduce((a, b) => a + b, 0);
	const raw = weights.map((w) => (extra * w) / wSum);
	const floors = raw.map((v) => Math.floor(v));
	let assigned = 0;
	for (let i = 0; i < nTicks; i++) {
		counts[i] += floors[i];
		assigned += floors[i];
	}
	const rem = extra - assigned;
	if (rem > 0) {
		const order = raw
			.map((v, i) => ({ i, frac: v - floors[i] }))
			.sort((a, b) => b.frac - a.frac);
		for (let k = 0; k < rem; k++) counts[order[k].i] += 1;
	}
	return counts;
}

export function generateScrollSteps(
	dx: number,
	dy: number,
	rng: () => number = Math.random,
	durationScale = 1,
	os?: string,
	options?: ScrollOptions,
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
	const notch = scrollNotchPx(os);
	const baseNotchesX =
		Math.abs(dx) >= 1 ? Math.max(1, Math.round(Math.abs(dx) / notch)) : 0;
	const baseNotchesY =
		Math.abs(dy) >= 1 ? Math.max(1, Math.round(Math.abs(dy) / notch)) : 0;
	const signX = Math.sign(dx);
	const signY = Math.sign(dy);

	const overshootProb = clamp(options?.overshootProb ?? 0.18, 0, 1);
	const readingPauseProb = clamp(options?.readingPauseProb ?? 0.24, 0, 1);
	const reverseAxis: "y" | "x" | null =
		Math.abs(dy) >= 900 &&
		baseNotchesY >= 8 &&
		Math.abs(dx) < 1 &&
		rng() < overshootProb
			? "y"
			: Math.abs(dx) >= 900 &&
					baseNotchesX >= 8 &&
					Math.abs(dy) < 1 &&
					rng() < overshootProb
				? "x"
				: null;

	const notchesX = baseNotchesX + (reverseAxis === "x" ? 1 : 0);
	const notchesY = baseNotchesY + (reverseAxis === "y" ? 1 : 0);
	const primaryNotches = Math.max(notchesX, notchesY);
	const nTicks =
		primaryNotches <= 6
			? primaryNotches
			: clamp(
					Math.min(
						primaryNotches,
						Math.round(primaryNotches * (0.55 + 0.35 * rng())),
					),
					3,
					28,
				);
	const weights = Array.from(
		{ length: nTicks },
		(_, i) => Math.sin((Math.PI * (i + 0.5)) / nTicks) ** 1.3 + 0.15,
	);
	const countsX =
		notchesX > 0
			? distributeNotches(
					notchesX,
					Math.min(nTicks, notchesX),
					weights.slice(0, Math.min(nTicks, notchesX)),
				)
			: [];
	const countsY =
		notchesY > 0
			? distributeNotches(
					notchesY,
					Math.min(nTicks, notchesY),
					weights.slice(0, Math.min(nTicks, notchesY)),
				)
			: [];

	const steps: ScrollStep[] = [];
	let burstRemaining = 2 + Math.floor(rng() * 5); // Non-periodic 2-6 ticks per burst

	for (let i = 0; i < nTicks; i++) {
		const sx = i < countsX.length ? signX * countsX[i] * notch : 0;
		const sy = i < countsY.length ? signY * countsY[i] * notch : 0;
		let dt: number;
		if (i > 0 && burstRemaining <= 0) {
			burstRemaining = 2 + Math.floor(rng() * 5);
			if (nTicks >= 6 && rng() < readingPauseProb) {
				dt =
					clamp(Math.exp(gauss(rng, Math.log(720), 0.34)), 400, 1400) * scale;
			} else {
				dt = clamp(Math.exp(gauss(rng, Math.log(205), 0.28)), 115, 390) * scale;
			}
		} else {
			dt = clamp(Math.exp(gauss(rng, Math.log(32), 0.3)), 14, 78) * scale;
		}
		burstRemaining -= 1;
		steps.push({ dx: sx, dy: sy, dtMs: round3(dt) });
	}

	if (reverseAxis !== null) {
		const corrDt =
			clamp(Math.exp(gauss(rng, Math.log(260), 0.25)), 160, 440) * scale;
		steps.push({
			dx: reverseAxis === "x" ? -signX * notch : 0,
			dy: reverseAxis === "y" ? -signY * notch : 0,
			dtMs: round3(corrDt),
		});
	}

	return steps;
}
