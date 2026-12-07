/**
 * ML-resistant neuromotor cursor, click, scroll, drag, and keyboard generator.
 * TypeScript twin of python/src/crimson/neuromotor.py.
 *
 * Implements:
 * - Unified stateful `NeuromotorSession` persisting one virtual human's
 *   hardware polling clock (60 Hz VSync / 120-240 Hz HID / slow throttled),
 *   biomechanical hand/motor persona, click biometrics, scroll wheel cadence,
 *   and 4-archetype 10-finger typing physiology across a browsing session
 * - Coupled-complexity 1-5 curved Sigma-Lognormal submovement trajectories
 *   with viscoelastic OU steering drift and biomechanical pauses
 * - Semi-Markov multi-flick + reading-scan scroll wheel model with exact
 *   `(dx, dy)` conservation across Windows, macOS, and Linux notch sizes
 * - 10-finger parallel biomechanical keyboard queue, Zatsiorsky same-hand
 *   finger enslaving, Ex-Gaussian semi-Markov scheduler, coupled AR(1) motor
 *   arousal, geometric-skip typo injection (transposition, double-tap,
 *   immediate & delayed slips), and keydown-anchored causal Shift release
 */

export type Vec2 = readonly [number, number];

export interface TrajectoryStep {
	x: number;
	y: number;
	dtMs: number;
}

export interface TrajectoryDetailedResult {
	steps: TrajectoryStep[];
	submovementCount: number;
	hasOvershoot: boolean;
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
	/** Allow authentic mid-stroke zero-delta frames (default `true`; set `false` for OS HID injection). */
	allowZeroDelta?: boolean;
	/** Allow sub-frame HID coalescing bursts (default `true`; set `false` for OS HID injection). */
	allowBursts?: boolean;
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
	rng?: () => number;
	durationScale?: number;
	os?: string;
}

export interface TypistProfile {
	readonly archetype: "touch" | "fast_coder" | "hybrid" | "casual";
	readonly zSpeed: number;
	readonly baseDdMs: number;
	readonly ddFloorMs: number;
	readonly baseHMs: number;
	readonly hSqrtSigma: number;
	readonly hLingerProb: number;
	readonly ddMotorSigma: number;
	readonly cogExpRatio: number;
	readonly arSharedPhi: number;
	readonly arSharedSigma: number;
	readonly arHPhi: number;
	readonly arHRelSd: number;
	readonly arHSharedW: number;
	readonly altHandMult: number;
	readonly shDdMult: number;
	readonly sfMult: number;
	readonly afterSpaceMult: number;
	readonly enslaveAmpMs: number;
	readonly sfTravelMs: number;
	readonly hybridAltProb: number;
	readonly hesitationScale: number;
	readonly pauseMedianMs: number;
	readonly pauseSigma: number;
	readonly shiftLeadMs: number;
	readonly shiftPostDownMs: number;
	readonly shiftPostDownCv: number;
	readonly shiftContProb: number;
	readonly typoProb: number;
	readonly spaceThumb: number;
	readonly fingerDwell: readonly number[];
	readonly fingerSpeed: readonly number[];
	readonly trialDdDriftSigma: number;
	readonly trialHDriftSigma: number;
	readonly hAddStdMs: number;
	readonly hidPollMs: number;
	readonly osIntClock: boolean;
}

export interface NeuromotorSessionOptions {
	rng?: () => number;
	seed?: number;
	os?: string;
	layout?: string | null;
	profile?: TypistProfile;
	/** Lock hardware oscillator to USB HID polling (~125 Hz / 8 ms) for OS-level pointer injection. */
	hidPolling?: boolean;
}

// ---- Scalar math & PRNG helpers --------------------------------------------

const INV_SQRT2 = 1 / Math.SQRT2;
const TWO_PI = 2 * Math.PI;
const PI = Math.PI;

function createSeededRng(seed: number): () => number {
	let state = (seed | 0) ^ 0x9e3779b9;
	return () => {
		state = (state + 0x6d2b79f5) | 0;
		let t = Math.imul(state ^ (state >>> 15), 1 | state);
		t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
}

function clamp(value: number, min: number, max: number): number {
	return value < min ? min : value > max ? max : value;
}

function round3(value: number): number {
	return Number(value.toFixed(3)) || 0;
}

function round4(value: number): number {
	return Number(value.toFixed(4)) || 0;
}

function gauss(u: () => number, mean = 0, std = 1): number {
	let u1 = u();
	if (u1 < 1e-12) u1 = 1e-12;
	else if (u1 > 1 - 1e-12) u1 = 1 - 1e-12;
	return mean + std * Math.sqrt(-2 * Math.log(u1)) * Math.cos(TWO_PI * u());
}

function expovariate(u: () => number, mean: number): number {
	let x = u();
	if (x < 1e-12) x = 1e-12;
	return -mean * Math.log(x);
}

/** Abramowitz & Stegun 7.1.26 error function approximation (max err < 1.5e-7). */
function erf(x: number): number {
	const sign = x < 0 ? -1 : 1;
	const ax = Math.abs(x);
	const t = 1 / (1 + 0.3275911 * ax);
	const y =
		1 -
		((((1.061405429 * t - 1.453152027) * t + 1.421413741) * t - 0.284496736) *
			t +
			0.254829592) *
			t *
			Math.exp(-ax * ax);
	return sign * y;
}

function normCdf(z: number): number {
	return 0.5 * (1 + erf(z * INV_SQRT2));
}

// ---- Compatibility geometry & curve helpers --------------------------------

/**
 * Shifted Plamondon Sigma-Lognormal CDF over `[0, duration]` with muscle onset
 * lead time `tLead > 0`.
 */
export function lognormalCdfShifted(
	t: number,
	duration: number,
	tLead: number,
	mu: number,
	sigma: number,
): number {
	if (t <= 0) return 0;
	if (t >= duration) return 1;
	const f0 = normCdf((Math.log(tLead) - mu) / sigma);
	const fT = normCdf((Math.log(duration + tLead) - mu) / sigma);
	const ft = normCdf((Math.log(t + tLead) - mu) / sigma);
	return clamp((ft - f0) / Math.max(1e-12, fT - f0), 0, 1);
}

export function evalCubicBezier(
	p0: Vec2,
	p1: Vec2,
	p2: Vec2,
	p3: Vec2,
	s: number,
): [number, number] {
	const u = 1 - s;
	const u2 = u * u;
	const u3 = u2 * u;
	const s2 = s * s;
	const s3 = s2 * s;
	const b1 = 3 * u2 * s;
	const b2 = 3 * u * s2;
	return [
		u3 * p0[0] + b1 * p1[0] + b2 * p2[0] + s3 * p3[0],
		u3 * p0[1] + b1 * p1[1] + b2 * p2[1] + s3 * p3[1],
	];
}

function evalCubicDeriv(
	p0: Vec2,
	p1: Vec2,
	p2: Vec2,
	p3: Vec2,
	s: number,
): [number, number] {
	const u = 1 - s;
	const c0 = 3 * u * u;
	const c1 = 6 * u * s;
	const c2 = 3 * s * s;
	return [
		c0 * (p1[0] - p0[0]) + c1 * (p2[0] - p1[0]) + c2 * (p3[0] - p2[0]),
		c0 * (p1[1] - p0[1]) + c1 * (p2[1] - p1[1]) + c2 * (p3[1] - p2[1]),
	];
}

function evalCubicDeriv2(
	p0: Vec2,
	p1: Vec2,
	p2: Vec2,
	p3: Vec2,
	s: number,
): [number, number] {
	const u = 1 - s;
	const c0 = 6 * u;
	const c1 = 6 * s;
	return [
		c0 * (p2[0] - 2 * p1[0] + p0[0]) + c1 * (p3[0] - 2 * p2[0] + p1[0]),
		c0 * (p2[1] - 2 * p1[1] + p0[1]) + c1 * (p3[1] - 2 * p2[1] + p1[1]),
	];
}

/**
 * Lacquaniti 2/3 power-law reparameterization LUT (`v ∝ kappa^(-1/3)`).
 */
export function buildPowerLawLut(
	p0: Vec2,
	p1: Vec2,
	p2: Vec2,
	p3: Vec2,
	rEff: number,
	nGrid = 64,
): number[] {
	const lut = new Array<number>(nGrid + 1);
	lut[0] = 0;
	let acc = 0;
	for (let k = 1; k <= nGrid; k++) {
		const sMid = (k - 0.5) / nGrid;
		const [dx, dy] = evalCubicDeriv(p0, p1, p2, p3, sMid);
		const [ddx, ddy] = evalCubicDeriv2(p0, p1, p2, p3, sMid);
		const spd = Math.hypot(dx, dy);
		const kappa =
			spd > 1e-6 ? Math.abs(dx * ddy - dy * ddx) / (spd * spd * spd) : 0;
		const rk = rEff * kappa;
		acc += spd * (1 + rk * rk) ** (1 / 6);
		lut[k] = acc;
	}
	if (acc > 1e-12) {
		for (let k = 1; k < nGrid; k++) lut[k] /= acc;
		lut[nGrid] = 1;
	} else {
		for (let k = 1; k <= nGrid; k++) lut[k] = k / nGrid;
	}
	return lut;
}

export function invertLut(lut: readonly number[], q: number): number {
	const n = lut.length - 1;
	if (q <= 0) return 0;
	if (q >= 1) return 1;
	let lo = 0;
	let hi = n;
	while (lo + 1 < hi) {
		const mid = (lo + hi) >> 1;
		if (lut[mid] <= q) lo = mid;
		else hi = mid;
	}
	const denom = lut[hi] - lut[lo];
	const frac = denom > 1e-12 ? (q - lut[lo]) / denom : 0;
	return (lo + frac) / n;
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
	const mag = Math.hypot(ux, uy);
	if (mag <= 1e-9) return Math.max(4, Math.min(w, h));
	const nx = ux / mag;
	const ny = uy / mag;
	const denom = Math.hypot(nx / w, ny / h);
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
	const base = 172 + 102 * id;
	const noisy = base * Math.exp(gauss(rng, 0, 0.14)) * scale;
	return Math.max(
		60 * Math.min(1, scale),
		Math.min(1850 * Math.max(1, scale), noisy),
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
	let px = box.x + w * 0.5 + dx;
	let py = box.y + h * 0.5 + dy;
	if (w >= 3 && h >= 3) {
		const minIx = Math.ceil(box.x + padX);
		const maxIx = Math.floor(box.x + w - padX);
		const minIy = Math.ceil(box.y + padY);
		const maxIy = Math.floor(box.y + h - padY);
		const loX = minIx <= maxIx ? minIx : Math.floor(box.x) + 1;
		const hiX = minIx <= maxIx ? maxIx : Math.ceil(box.x + w) - 1;
		const loY = minIy <= maxIy ? minIy : Math.floor(box.y) + 1;
		const hiY = minIy <= maxIy ? maxIy : Math.ceil(box.y + h) - 1;
		if (loX <= hiX && loY <= hiY) {
			let ix = clamp(Math.round(px), loX, hiX);
			let iy = clamp(Math.round(py), loY, hiY);
			const cx = box.x + w * 0.5;
			const cy = box.y + h * 0.5;
			if (Math.abs(ix - cx) <= 0.5 && Math.abs(iy - cy) <= 0.5) {
				const cands: Array<[number, number]> = [];
				for (const ox of [-1, 0, 1]) {
					for (const oy of [-1, 0, 1]) {
						if (ox === 0 && oy === 0) continue;
						const nx = ix + ox;
						const ny = iy + oy;
						if (
							nx >= loX &&
							nx <= hiX &&
							ny >= loY &&
							ny <= hiY &&
							(Math.abs(nx - cx) > 0.5 || Math.abs(ny - cy) > 0.5)
						) {
							cands.push([nx, ny]);
						}
					}
				}
				if (cands.length > 0) {
					[ix, iy] = cands[Math.floor(rng() * cands.length)];
				}
			}
			px = ix || 0;
			py = iy || 0;
		}
	}
	return { x: px || 0, y: py || 0 };
}

export const pickTargetPoint = sampleTargetPoint;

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
	return [
		Math.max(16, Math.round(w * rx)) || 0,
		Math.max(16, Math.round(h * ry)) || 0,
	];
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
		return [
			clamp(Math.round(w * rx), 16, w - 16) || 0,
			1 + Math.floor(rng() * 3),
		];
	}
	if (edge < 0.825) {
		const ry = clamp(gauss(rng, 0.42, 0.18), 0.14, 0.8);
		return [
			1 + Math.floor(rng() * 3),
			clamp(Math.round(h * ry), 16, h - 16) || 0,
		];
	}
	const ry = clamp(gauss(rng, 0.42, 0.18), 0.14, 0.8);
	return [
		Math.max(16, Math.round(w - 2 - Math.floor(rng() * 3))) || 0,
		clamp(Math.round(h * ry), 16, h - 16) || 0,
	];
}

/**
 * Sample one authentic hardware inter-event interval across two profiles
 * (60Hz Display VSync or 120/125Hz HID) with realistic occasional missed
 * frames/polls and zero hard-clamp pileup.
 */
export function sampleFrameCadenceMs(
	rng: () => number = Math.random,
	baseMs?: number,
	phaseState = 0,
): { dtMs: number; nextPhase: number } {
	const anchor =
		baseMs ??
		(rng() < 0.75 ? 16.667 + gauss(rng, 0, 0.25) : 8.333 + gauss(rng, 0, 0.2));
	if (anchor >= 12.0) {
		const nextPhase = clamp(0.65 * phaseState + gauss(rng, 0, 0.45), -1.8, 1.8);
		const jitter = gauss(rng, 0, 0.5);
		const r = rng();
		let rawDt: number;
		if (r < 0.06) {
			rawDt = anchor * (1.7 + 0.35 * rng()) + jitter;
		} else if (r < 0.1) {
			rawDt = anchor * (0.48 + 0.16 * rng()) + jitter;
		} else {
			rawDt = anchor + nextPhase + jitter;
		}
		return {
			dtMs: round3(clamp(rawDt, 6.5, 36.0)),
			nextPhase,
		};
	}
	const nextPhase = clamp(0.6 * phaseState + gauss(rng, 0, 0.32), -1.3, 1.3);
	const jitter = gauss(rng, 0, 0.35);
	const rawDt =
		rng() < 0.08
			? anchor * (1.8 + 0.55 * rng()) + jitter
			: anchor + nextPhase + jitter;
	return {
		dtMs: round3(clamp(rawDt, 5.2, 26.0)),
		nextPhase,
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
	let prevIx = Math.round(x) || 0;
	let prevIy = Math.round(y) || 0;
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
		const ix = Math.round(x + ouX) || 0;
		const iy = Math.round(y + ouY) || 0;
		if (ix === prevIx && iy === prevIy) {
			if (elapsed < durationMs || steps.length > 0) {
				continue;
			}
		}
		prevIx = ix;
		prevIy = iy;
		steps.push({
			x: ix,
			y: iy,
			dtMs: Number(pendingDt.toFixed(2)) || 0,
		});
		pendingDt = 0;
	}
	return steps;
}

export function scrollNotchPx(os?: string): number {
	const norm = (os ?? "windows").toLowerCase();
	if (norm === "macos" || norm === "darwin") return 40;
	if (norm === "linux") return 120;
	return 100;
}

// ---- Curved Sigma-Lognormal submovement tuple (mouse champion) -------------

interface Submovement {
	readonly da: number;
	readonly dl: number;
	readonly effStart: number;
	readonly effDur: number;
	readonly lead: number;
	readonly mu: number;
	readonly invSigRt2: number;
	readonly cOff: number;
	readonly cSc: number;
	readonly arcA: number;
	readonly arcL: number;
	readonly reverseSkew: boolean;
	readonly timeScale: number;
	readonly revBase: number;
}

function makeSubmovement(
	da: number,
	dl: number,
	tStart: number,
	dur: number,
	tLead: number,
	peakFrac: number,
	sigma: number,
	dtheta: number,
	reverseSkew = false,
	endClip = 0,
): Submovement {
	const rawDur = dur > 1e-4 ? dur : 1e-4;
	const tEnd = tStart + rawDur;
	const effStart = tStart < 0 ? 0 : tStart;
	let effDur = tEnd - effStart;
	if (effDur < 1e-4) effDur = 1e-4;
	let lead = tLead + (effStart - tStart);
	if (lead < 1e-4) lead = 1e-4;
	const clipFactor = clamp(1 - endClip, 0.5, 1);
	let evalDur = effDur * clipFactor;
	if (evalDur < 1e-4) evalDur = 1e-4;
	const sig = sigma > 0.09 ? sigma : 0.09;
	const invSigRt2 = INV_SQRT2 / sig;
	let tMode =
		rawDur * clamp(peakFrac, 0.05, 0.9) + (tLead > 1e-4 ? tLead : 1e-4);
	if (tMode < 1e-4) tMode = 1e-4;
	const mu = Math.log(tMode) + sig * sig;
	const f0 = 0.5 * (1 + erf((Math.log(lead) - mu) * invSigRt2));
	const f1 = 0.5 * (1 + erf((Math.log(evalDur + lead) - mu) * invSigRt2));
	const span = f1 - f0;
	let cOff: number;
	let cSc: number;
	if (span > 1e-12) {
		const invSpan = 1 / span;
		if (reverseSkew) {
			cOff = 1 - (0.5 - f0) * invSpan;
			cSc = -0.5 * invSpan;
		} else {
			cOff = (0.5 - f0) * invSpan;
			cSc = 0.5 * invSpan;
		}
	} else {
		cOff = 0;
		cSc = 0;
	}

	const timeScale = evalDur / effDur;
	const revBase = evalDur + lead;

	let arcA = 0;
	let arcL = 0;
	if (Math.abs(dtheta) > 1e-3 && (da !== 0 || dl !== 0)) {
		const kArc = 2 * Math.tan(0.25 * dtheta);
		arcA = -dl * kArc;
		arcL = da * kArc;
	}

	return {
		da,
		dl,
		effStart,
		effDur,
		lead,
		mu,
		invSigRt2,
		cOff,
		cSc,
		arcA,
		arcL,
		reverseSkew,
		timeScale,
		revBase,
	};
}

// ---- Physical QWERTY Geometry & Fast O(1) Multi-Layout LUTs (key champion) -

const SHIFTED_SYMBOLS = new Set('~!@#$%^&*()_+{}|:"<>?'.split(""));
const LEADING_SYM_CHARS = new Set(".@#$_/\\~`!%^&*=+[]{}|<>".split(""));

const SHIFT_TO_BASE: Readonly<Record<string, string>> = {
	"~": "`",
	"!": "1",
	"@": "2",
	"#": "3",
	$: "4",
	"%": "5",
	"^": "6",
	"&": "7",
	"*": "8",
	"(": "9",
	")": "0",
	_: "-",
	"+": "=",
	"{": "[",
	"}": "]",
	"|": "\\",
	":": ";",
	'"': "'",
	"<": ",",
	">": ".",
	"?": "/",
};

// Standard 8-finger touch-typing assignment (0..3 = L pinky..index, 4..7 = R index..pinky).
// Thumbs are 8 (L thumb) and 9 (R thumb) for Space.
const TOUCH_FINGER: Readonly<Record<string, number>> = {
	"`": 0,
	"1": 0,
	q: 0,
	a: 0,
	z: 0,
	"2": 1,
	w: 1,
	s: 1,
	x: 1,
	"3": 2,
	e: 2,
	d: 2,
	c: 2,
	"4": 3,
	"5": 3,
	r: 3,
	t: 3,
	f: 3,
	g: 3,
	v: 3,
	b: 3,
	"6": 4,
	"7": 4,
	y: 4,
	u: 4,
	h: 4,
	j: 4,
	n: 4,
	m: 4,
	"8": 5,
	i: 5,
	k: 5,
	",": 5,
	"9": 6,
	o: 6,
	l: 6,
	".": 6,
	"0": 7,
	"-": 7,
	"=": 7,
	p: 7,
	"[": 7,
	"]": 7,
	"\\": 7,
	";": 7,
	"'": 7,
	"/": 7,
};

const HYBRID_ALT_FINGER: Readonly<Record<string, number>> = {
	e: 3,
	d: 3,
	c: 3,
	r: 2,
	t: 2,
	f: 2,
	g: 2,
	v: 2,
	b: 4,
	w: 2,
	s: 2,
	x: 2,
	y: 5,
	u: 5,
	h: 5,
	j: 5,
	n: 5,
	m: 5,
	i: 4,
	k: 4,
	",": 4,
	o: 5,
	l: 5,
	".": 5,
	p: 6,
};

const KEY_POS: Record<string, readonly [number, number]> = {};
for (let col = 0; col < "`1234567890-=".length; col++) {
	KEY_POS["`1234567890-="[col]] = [col, 0];
}
for (let col = 0; col < "qwertyuiop[]\\".length; col++) {
	KEY_POS["qwertyuiop[]\\"[col]] = [col + 1.5, 1];
}
for (let col = 0; col < "asdfghjkl;'".length; col++) {
	KEY_POS["asdfghjkl;'"[col]] = [col + 1.75, 2];
}
for (let col = 0; col < "zxcvbnm,./".length; col++) {
	KEY_POS["zxcvbnm,./"[col]] = [col + 2.25, 3];
}
KEY_POS[" "] = [6.2, 4];

const KEY_ROW: Record<string, number> = {};
for (const [k, pos] of Object.entries(KEY_POS)) {
	KEY_ROW[k] = Math.round(pos[1]);
}

const BASE_FINGER_DWELL: readonly number[] = [
	1.13, // 0: L_pinky
	1.07, // 1: L_ring
	1.03, // 2: L_middle
	0.96, // 3: L_index
	0.95, // 4: R_index
	0.95, // 5: R_middle
	0.97, // 6: R_ring
	0.98, // 7: R_pinky
	1.0, // 8: L_thumb
	1.0, // 9: R_thumb
];

const FLUENT_BIGRAMS_INT = new Set<number>(
	[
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
		"it",
		"is",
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
		"li",
		"ch",
		"sh",
		"wh",
		"ow",
		"ai",
		"el",
		"la",
		"ma",
		"na",
		"ta",
		"de",
		"ed",
		"ce",
		"ge",
		"pe",
		"be",
		"we",
		"fo",
		"so",
		"no",
		"lo",
		"do",
		"mo",
		"ho",
		"pr",
		"tr",
		"gr",
		"cr",
		"br",
		"fr",
		"pl",
		"cl",
		"bl",
		"sp",
		"sc",
		"un",
		"im",
		"ex",
		"ac",
		"ad",
		"ec",
		"em",
		"ep",
		"id",
		"il",
		"ir",
		"ob",
		"oc",
		"ol",
		"om",
		"op",
		"os",
		"ot",
		"ov",
		"ul",
		"um",
		"up",
		"ur",
		"us",
		"ut",
		"ly",
		"ty",
		"ry",
		"ay",
		"ey",
		"gh",
		"ck",
		"qu",
		"ct",
		"ft",
		"lt",
		"mp",
		"nc",
		"nk",
		"ns",
		"pt",
		"rc",
		"rd",
		"rf",
		"rg",
		"rk",
		"rl",
		"rm",
		"rn",
		"rp",
		"rs",
		"rt",
		"ca",
		"da",
		"fa",
		"ga",
		"pa",
		"sa",
		"wa",
		"wi",
		"wo",
		"ke",
		"fe",
		"ye",
		"ie",
		"ui",
		"oi",
		"oa",
		"oo",
		"ee",
		"ll",
		"ss",
		"tt",
		"ff",
		"rr",
		"nn",
	].map((bg) => (bg.charCodeAt(0) << 8) | bg.charCodeAt(1)),
);

const ADJACENT_KEYS: Readonly<Record<string, string>> = {
	a: "sqwz",
	b: "vghn",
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

interface LayoutPatchSpec {
	readonly adj: Readonly<Record<string, string>>;
	readonly finger: Readonly<Record<string, number>>;
	readonly row: Readonly<Record<string, number>>;
}

const LAYOUT_PATCHES: Readonly<Record<string, LayoutPatchSpec>> = {
	qwertz: {
		adj: {
			y: "asx",
			z: "tugh",
			a: "sqwy",
			s: "awedxy",
			x: "ysdc",
			t: "rzfg",
			u: "zhji",
		},
		finger: { y: 0, z: 4 },
		row: { y: 3, z: 1 },
	},
	azerty: {
		adj: { a: "zq", z: "aeqs", q: "asw", w: "qsx", m: "lkp" },
		finger: { a: 0, z: 1, q: 0, w: 0, m: 7 },
		row: { a: 1, z: 1, q: 2, w: 3, m: 2 },
	},
};

const FINGER_HAND: readonly number[] = [1, 1, 1, 1, 2, 2, 2, 2, 0, 0];

interface LayoutLut {
	readonly baseOrd: Int32Array;
	readonly finger: Int32Array;
	readonly hybridAlt: Int32Array;
	readonly row: Int32Array;
	readonly needsShift: Uint8Array;
	readonly kind: Uint8Array;
	readonly adj: ReadonlyArray<string | null>;
	readonly distLut: Float64Array;
}

function buildLayoutLut(layout: "qwerty" | "qwertz" | "azerty"): LayoutLut {
	const patch = LAYOUT_PATCHES[layout];
	const adjMap: Record<string, string> = patch
		? { ...ADJACENT_KEYS, ...patch.adj }
		: { ...ADJACENT_KEYS };
	const fMap: Record<string, number> = patch
		? { ...TOUCH_FINGER, ...patch.finger }
		: { ...TOUCH_FINGER };
	const rMap: Record<string, number> = patch
		? { ...KEY_ROW, ...patch.row }
		: { ...KEY_ROW };

	const baseOrd = new Int32Array(128);
	const finger = new Int32Array(128).fill(7);
	const hybridAlt = new Int32Array(128).fill(-1);
	const row = new Int32Array(128).fill(2);
	const needsShift = new Uint8Array(128);
	const kind = new Uint8Array(128);
	const adj = new Array<string | null>(128).fill(null);
	const px = new Float64Array(128).fill(6.0);
	const py = new Float64Array(128).fill(2.0);

	for (let c = 0; c < 128; c++) {
		baseOrd[c] = c;
	}

	for (let c = 32; c < 127; c++) {
		const ch = String.fromCharCode(c);
		const b = SHIFT_TO_BASE[ch] ?? ch.toLowerCase();
		baseOrd[c] = b.charCodeAt(0);
		needsShift[c] = (c >= 65 && c <= 90) || SHIFTED_SYMBOLS.has(ch) ? 1 : 0;
		if (ch === " ") kind[c] = 4;
		else if (c >= 97 && c <= 122) kind[c] = 1;
		else if (c >= 65 && c <= 90) kind[c] = 2;
		else if (c >= 48 && c <= 57) kind[c] = 3;
		else kind[c] = 0;
		finger[c] = fMap[b] ?? 7;
		hybridAlt[c] = HYBRID_ALT_FINGER[b] ?? -1;
		row[c] = rMap[b] ?? 2;
		if (adjMap[b] !== undefined) adj[c] = adjMap[b];
		const pos = KEY_POS[b];
		if (pos !== undefined) {
			px[c] = pos[0];
			py[c] = pos[1];
		}
	}

	const distLut = new Float64Array(128 * 128).fill(1.0);
	for (let a = 32; a < 127; a++) {
		const ax = px[a];
		const ay = py[a];
		const off = a << 7;
		for (let b = 32; b < 127; b++) {
			distLut[off | b] = Math.hypot(px[b] - ax, py[b] - ay);
		}
	}

	return {
		baseOrd,
		finger,
		hybridAlt,
		row,
		needsShift,
		kind,
		adj,
		distLut,
	};
}

const LAYOUT_LUTS: Readonly<Record<"qwerty" | "qwertz" | "azerty", LayoutLut>> =
	{
		qwerty: buildLayoutLut("qwerty"),
		qwertz: buildLayoutLut("qwertz"),
		azerty: buildLayoutLut("azerty"),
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
	return code < 128 && LAYOUT_LUTS.qwerty.needsShift[code] === 1;
}

function isPrintableAscii(ch: string): boolean {
	if (ch.length !== 1) return false;
	const code = ch.charCodeAt(0);
	return code >= 32 && code <= 126;
}

const STRIP_PUNCT_RE = /^[.,;:!?'"\-()\n\r\t]+|[.,;:!?'"\-()\n\r\t]+$/g;
const ALPHA_RE = /^\p{L}+$/u;

function isWordLower(s: string): boolean {
	return s === s.toLowerCase() && s !== s.toUpperCase();
}

function isWordUpper(s: string): boolean {
	return s === s.toUpperCase() && s !== s.toLowerCase();
}

function computeCharCarefulness(chars: readonly string[]): Float64Array {
	const n = chars.length;
	const care = new Float64Array(n);
	let pos = 0;
	while (pos <= n) {
		let end = pos;
		while (end < n && chars[end] !== " ") end++;
		const lt = end - pos;
		if (lt > 0) {
			const tok = chars.slice(pos, end).join("");
			const core = tok.replace(STRIP_PUNCT_RE, "");
			let sc = 0;
			if (LEADING_SYM_CHARS.has(chars[pos])) {
				sc = 1.0;
			} else if (core.length > 0) {
				if (!ALPHA_RE.test(core)) {
					let hasAlpha = false;
					for (let k = 0; k < core.length; k++) {
						const code = core.charCodeAt(k);
						if ((code >= 97 && code <= 122) || (code >= 65 && code <= 90)) {
							hasAlpha = true;
							break;
						}
					}
					sc = hasAlpha ? 1.0 : 0.3;
				} else if (!isWordLower(core)) {
					const coreChars = Array.from(core);
					const titleCase =
						isWordUpper(coreChars[0]) &&
						(coreChars.length === 1 ||
							isWordLower(coreChars.slice(1).join("")));
					if (!titleCase) {
						sc = isWordUpper(core) ? 0.3 : 1.0;
					}
				}
			}
			if (sc > 0) {
				for (let k = pos; k < end; k++) {
					care[k] = sc;
				}
			}
		}
		if (end >= n) break;
		pos = end + 1;
	}
	return care;
}

// ---- Acklam Inverse-CDF LUTs (zero hot-loop transcendentals) ---------------

function normPpf(p: number): number {
	const a = [
		-3.969683028665376e1, 2.209460984245205e2, -2.759285104469687e2,
		1.38357751867269e2, -3.066479806614716e1, 2.506628277459239,
	];
	const b = [
		-5.447609879822406e1, 1.615858368580409e2, -1.556989798598866e2,
		6.680131188771972e1, -1.328068155288572e1,
	];
	const c = [
		-7.784894002430293e-3, -3.223964580411365e-1, -2.400758277161838,
		-2.549732539343734, 4.374664141464968, 2.938163982698783,
	];
	const d = [
		7.784695709041462e-3, 3.224671290700398e-1, 2.445134137142996,
		3.754408661907416,
	];
	if (p < 0.02425) {
		const q = Math.sqrt(-2 * Math.log(p));
		return (
			(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) /
			((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1)
		);
	}
	if (p <= 0.97575) {
		const q = p - 0.5;
		const r = q * q;
		return (
			((((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) *
				q) /
			(((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1)
		);
	}
	const q = Math.sqrt(-2 * Math.log(1 - p));
	return (
		-(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) /
		((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1)
	);
}

const LUT_N = 4096;
const NORM_LUT = new Float64Array(LUT_N);
const EXP1_LUT = new Float64Array(LUT_N);
for (let k = 0; k < LUT_N; k++) {
	const p = (k + 0.5) / LUT_N;
	NORM_LUT[k] = normPpf(p);
	EXP1_LUT[k] = -Math.log(1 - p);
}

function lutIdx(u: () => number): number {
	const idx = Math.trunc(u() * LUT_N);
	return idx < 0 ? 0 : idx >= LUT_N ? LUT_N - 1 : idx;
}

// ---- Hierarchical 4-Archetype Typist Profile -------------------------------

function sampleTypistProfile(u: () => number): TypistProfile {
	const r = u();
	let arch: "touch" | "fast_coder" | "hybrid" | "casual";
	let zSp: number;
	let ddAnchor: number;
	let hAnchor: number;
	let hybridP: number;
	let ensBase: number;
	let sfTravel: number;
	let typoBase: number;

	if (r < 0.43) {
		arch = "touch";
		zSp = gauss(u, -0.01, 0.19);
		ddAnchor = 148.0;
		hAnchor = 95.6;
		hybridP = 0.06 + 0.08 * u();
		ensBase = 44.2;
		sfTravel = 19.0;
		typoBase = 0.034;
	} else if (r < 0.62) {
		arch = "fast_coder";
		zSp = gauss(u, -0.1, 0.13);
		ddAnchor = 145.5;
		hAnchor = 93.2;
		hybridP = 0.09 + 0.11 * u();
		ensBase = 46.8;
		sfTravel = 16.2;
		typoBase = 0.04;
	} else if (r < 0.86) {
		arch = "hybrid";
		zSp = gauss(u, 0.09, 0.19);
		ddAnchor = 152.5;
		hAnchor = 98.2;
		hybridP = 0.15 + 0.16 * u();
		ensBase = 39.8;
		sfTravel = 20.0;
		typoBase = 0.036;
	} else {
		arch = "casual";
		zSp = gauss(u, 0.33, 0.2);
		ddAnchor = 160.5;
		hAnchor = 101.6;
		hybridP = 0.07 + 0.11 * u();
		ensBase = 20.6;
		sfTravel = 22.0;
		typoBase = 0.029;
	}

	const baseDdMs = clamp(ddAnchor * Math.exp(zSp), 110.0, 308.0);
	const zSpeed = (Math.log(baseDdMs) - Math.log(152.0)) / 0.27;
	const speedNorm = clamp(-zSpeed * 0.58, -1.0, 1.0);

	const ddFloorMs = clamp(
		20.5 + 0.035 * (baseDdMs - 152.0) + gauss(u, 0, 3.2),
		14.0,
		36.0,
	);

	const zH = 0.18 * (zSpeed * 0.27) + gauss(u, 0, 0.185);
	const baseHMs = clamp(hAnchor * Math.exp(zH), 62.0, 154.0);

	const altHandMult = clamp(
		0.87 - 0.054 * speedNorm + gauss(u, 0, 0.042),
		0.74,
		1.01,
	);
	const shDdMult = clamp(
		0.97 + 0.036 * speedNorm + gauss(u, 0, 0.085),
		0.8,
		1.24,
	);
	const sfMult = clamp(1.21 + 0.058 * gauss(u, 0, 1.0), 1.04, 1.35);
	const afterSpaceMult = clamp(
		1.0 - 0.14 * speedNorm + gauss(u, 0, 0.088),
		0.81,
		1.4,
	);

	const ensTaper =
		baseDdMs > 186.0 ? clamp(1.0 - (baseDdMs - 186.0) / 95.0, 0.08, 1.0) : 1.0;
	const enslaveAmpMs = clamp(
		ensBase * ensTaper * Math.exp(gauss(u, 0, 0.22)),
		3.0,
		68.0,
	);

	const zMessy = gauss(u, 0, 1.0);
	const hAddStdMs = clamp(
		6.6 * Math.exp(0.26 * zMessy + gauss(u, 0, 0.22)),
		2.4,
		18.5,
	);
	const hSqrtSigma = clamp(
		0.101 * Math.exp(0.23 * zMessy + gauss(u, 0, 0.21)),
		0.045,
		0.225,
	);
	const hLingerProb = clamp(
		0.096 * Math.exp(0.44 * zMessy + gauss(u, 0, 0.48)),
		0.015,
		0.28,
	);

	const zVar = 0.42 * zSpeed + 0.907 * zMessy;
	const ddMotorSigma = clamp(
		0.252 + 0.046 * zVar + gauss(u, 0, 0.032),
		0.14,
		0.41,
	);
	const cogExpRatio = clamp(
		0.296 + 0.108 * zVar + gauss(u, 0, 0.042),
		0.1,
		0.68,
	);

	const hesitationScale = clamp(
		(0.93 + 0.34 * Math.max(-0.9, zSpeed)) *
			Math.exp(0.12 * zMessy + gauss(u, 0, 0.3)),
		0.25,
		2.55,
	);
	const pauseMedianMs = clamp(
		170.0 * (baseDdMs / 152.0) ** 1.4 * Math.exp(gauss(u, 0, 0.25)),
		78.0,
		630.0,
	);
	const pauseSigma = clamp(
		0.68 + 0.04 * zSpeed + gauss(u, 0, 0.09),
		0.45,
		0.96,
	);

	const arSharedPhi = clamp(0.74 + gauss(u, 0, 0.11), 0.3, 0.89);
	const arSharedSigma = clamp(0.142 + gauss(u, 0, 0.032), 0.06, 0.23);
	const arHPhi = clamp(0.62 + gauss(u, 0, 0.12), 0.22, 0.84);
	const arHRelSd = clamp(0.074 * Math.exp(gauss(u, 0, 0.22)), 0.028, 0.14);
	const arHSharedW = 0.0;

	const sfTravelMs = clamp(sfTravel * Math.exp(gauss(u, 0, 0.14)), 12.0, 27.5);

	const zSh = 0.6 * zSpeed + 0.8 * gauss(u, 0, 1.0);
	const shiftLeadMs = clamp(
		Math.exp(Math.log(144.0) + 0.46 * zSh),
		55.0,
		540.0,
	);
	const zHNorm = zH / 0.185;
	const zPost = 0.2 * zSh + 0.56 * zHNorm + 0.804 * gauss(u, 0, 1.0);
	const shiftPostDownMs = clamp(
		Math.exp(Math.log(86.5) + 0.42 * zPost),
		28.0,
		230.0,
	);
	const shiftPostDownCv = clamp(0.3 + 0.07 * gauss(u, 0, 1.0), 0.15, 0.5);
	const shiftContProb = clamp(0.86 + gauss(u, 0, 0.08), 0.6, 0.98);

	let typoProb: number;
	if (u() < 0.05) {
		typoProb = 0.002 + 0.004 * u();
	} else {
		typoProb = clamp(
			typoBase * Math.exp(0.14 * zMessy + gauss(u, -0.02, 0.62)),
			0.003,
			0.095,
		);
	}

	const spaceThumb = u() < 0.84 ? 9 : 8;
	const fingerDwell = BASE_FINGER_DWELL.map((b) =>
		clamp(b * Math.exp(gauss(u, 0, 0.054)), 0.8, 1.3),
	);
	const fingerSpeed = Array.from({ length: 10 }, () =>
		clamp(Math.exp(gauss(u, 0, 0.058)), 0.82, 1.22),
	);

	const rHid = u();
	let hidPollMs: number;
	if (rHid < 0.09) hidPollMs = 8.0;
	else if (rHid < 0.12) hidPollMs = 7.8125;
	else if (rHid < 0.19) hidPollMs = 4.0;
	else hidPollMs = 0.0;
	const osIntClock = u() < 0.52;

	return {
		archetype: arch,
		zSpeed,
		baseDdMs,
		ddFloorMs,
		baseHMs,
		hSqrtSigma,
		hLingerProb,
		ddMotorSigma,
		cogExpRatio,
		arSharedPhi,
		arSharedSigma,
		arHPhi,
		arHRelSd,
		arHSharedW,
		altHandMult,
		shDdMult,
		sfMult,
		afterSpaceMult,
		enslaveAmpMs,
		sfTravelMs,
		hybridAltProb: hybridP,
		hesitationScale,
		pauseMedianMs,
		pauseSigma,
		shiftLeadMs,
		shiftPostDownMs,
		shiftPostDownCv,
		shiftContProb,
		typoProb,
		spaceThumb,
		fingerDwell,
		fingerSpeed,
		trialDdDriftSigma: 0.095,
		trialHDriftSigma: 0.048,
		hAddStdMs,
		hidPollMs,
		osIntClock,
	};
}

const ROLE_NORMAL = 0;
const ROLE_BS_FIRST = 1;
const ROLE_BS_REPEAT = 2;
const ROLE_RETYPE = 3;

const SPECIAL_HOLD_KEYS = new Set([
	"Enter",
	"Tab",
	"Escape",
	"Backspace",
	"Space",
	"Delete",
]);

type ExpandedToken = readonly [string, number, boolean, number, number];

// ---- Unified Stateful NeuromotorSession ------------------------------------

/**
 * Stateful biomechanical user profile persisted across a browsing session,
 * unifying cursor trajectories, clicks, double-clicks, drags, wheel scrolls,
 * and 10-finger keyboard dynamics under one coherent virtual human.
 */
export class NeuromotorSession {
	private readonly u: () => number;

	// 1. Hardware-Coupled VSync / HID Polling Oscillator
	readonly cadenceTier: 0 | 1 | 2;
	readonly periodMs: number;
	readonly baseJitterMs: number;
	readonly delayImpulseProb: number;
	readonly delayImpulseMs: number;
	readonly strokeDriftSigma: number;
	readonly burstProb: number;
	readonly zeroDeltaProb: number;
	readonly pauseStrokeProb: number;

	// 2. Persistent Biomechanical Hand & Motor Control Persona
	readonly handSide: number;
	readonly wristAngle: number;
	readonly wristBias: number;
	readonly tempoScale: number;
	readonly tempoSigma: number;
	readonly arcScale: number;
	readonly driftScale: number;
	readonly complexityBias: number;
	readonly launchTendency: number;

	// 3. Persistent Click Biometrics Persona
	readonly clickHoldMed: number;
	readonly clickHoldSigma: number;
	readonly clickHoldTailP: number;
	readonly preClickMed: number;
	readonly preClickSigma: number;
	readonly preQuickProb: number;
	readonly clickDriftProb: number;
	readonly dblClickScale: number;

	// 4. Persistent Scroll Wheel Persona
	readonly scrollFastWheelProb: number;
	readonly scrollFlickDt: number;
	readonly scrollBurstLen: number;
	readonly scrollPauseScale: number;
	readonly scrollCoalesceUser: number;
	readonly scrollRevProb: number;

	// 5. Persistent Keyboard Physiology Persona
	readonly os?: string;
	readonly layout: "qwerty" | "qwertz" | "azerty";
	readonly profile: TypistProfile;
	private readonly lut: LayoutLut;
	private readonly fingerLut: Int32Array;
	private sessionDdWalk = 0;
	private sessionHWalk = 0;

	constructor(options: NeuromotorSessionOptions = {}) {
		if (options.rng !== undefined) {
			this.u = options.rng;
		} else if (options.seed !== undefined) {
			this.u = createSeededRng(options.seed);
		} else {
			this.u = Math.random;
		}
		const u = this.u;

		// 1. Hardware-Coupled VSync / HID Polling Oscillator (strictly session-locked)
		const rHz = u();
		if (options.hidPolling) {
			this.cadenceTier = 1;
			this.periodMs = 8.0 + gauss(u, 0, 0.25);
			this.baseJitterMs = clamp(
				Math.exp(gauss(u, Math.log(0.42), 0.72)),
				0.1,
				1.85,
			);
			this.delayImpulseProb = clamp(
				Math.exp(gauss(u, Math.log(0.11), 0.52)),
				0.02,
				0.28,
			);
			this.delayImpulseMs = clamp(
				Math.exp(gauss(u, Math.log(2.4), 0.45)),
				0.8,
				6.2,
			);
			this.strokeDriftSigma = u() < 0.42 ? 0.28 + 0.75 * u() : 0.03 + 0.1 * u();
			this.burstProb = 0.0;
			this.zeroDeltaProb = 0.0;
			this.pauseStrokeProb = clamp(0.22 + 0.36 * u(), 0.12, 0.66);
		} else if (rHz < 0.835) {
			this.cadenceTier = 0;
			this.periodMs = 1000 / 60 + gauss(u, 0, 0.013);
			this.baseJitterMs = clamp(
				Math.exp(gauss(u, Math.log(0.2), 0.4)),
				0.06,
				0.48,
			);
			this.delayImpulseProb = clamp(
				Math.exp(gauss(u, Math.log(0.056), 0.48)),
				0.012,
				0.15,
			);
			this.delayImpulseMs = clamp(
				Math.exp(gauss(u, Math.log(3.1), 0.42)),
				1.2,
				7.2,
			);
			this.strokeDriftSigma = u() < 0.21 ? 0.16 + 0.46 * u() : 0.0;
			this.burstProb =
				u() < 0.87
					? 0.0
					: clamp(Math.exp(gauss(u, Math.log(0.013), 0.58)), 0.003, 0.05);
			this.zeroDeltaProb =
				u() < 0.64
					? 0.0
					: clamp(Math.exp(gauss(u, Math.log(0.038), 0.62)), 0.006, 0.12);
			this.pauseStrokeProb = clamp(0.28 + 0.42 * u(), 0.16, 0.76);
		} else if (rHz < 0.984) {
			this.cadenceTier = 1;
			const subR = u();
			if (subR < 0.52) {
				this.periodMs = u() < 0.62 ? 8.0 + gauss(u, 0, 0.03) : 1000 / 120;
			} else if (subR < 0.78) {
				this.periodMs = 1000 / 144;
			} else if (subR < 0.92) {
				const altP = [6.0, 9.0, 10.0, 11.0];
				this.periodMs = altP[Math.trunc(u() * altP.length) % altP.length];
			} else {
				this.periodMs = 1000 / 240;
			}
			this.baseJitterMs = clamp(
				Math.exp(gauss(u, Math.log(0.42), 0.72)),
				0.1,
				1.85,
			);
			this.delayImpulseProb = clamp(
				Math.exp(gauss(u, Math.log(0.095), 0.52)),
				0.02,
				0.25,
			);
			this.delayImpulseMs = clamp(
				Math.exp(gauss(u, Math.log(2.3), 0.45)),
				0.8,
				5.8,
			);
			this.strokeDriftSigma = u() < 0.42 ? 0.26 + 0.72 * u() : 0.03 + 0.1 * u();
			this.burstProb =
				u() < 0.36
					? 0.0
					: clamp(Math.exp(gauss(u, Math.log(0.068), 0.78)), 0.01, 0.32);
			this.zeroDeltaProb =
				u() < 0.35
					? 0.0
					: clamp(Math.exp(gauss(u, Math.log(0.11), 0.8)), 0.015, 0.35);
			this.pauseStrokeProb = clamp(0.22 + 0.36 * u(), 0.12, 0.66);
		} else {
			this.cadenceTier = 2;
			this.periodMs = u() < 0.65 ? 20.0 + 3.0 * u() : 31.0 + 4.0 * u();
			this.baseJitterMs = clamp(
				Math.exp(gauss(u, Math.log(0.9), 0.75)),
				0.2,
				3.2,
			);
			this.delayImpulseProb = 0.1;
			this.delayImpulseMs = 3.0;
			this.strokeDriftSigma = 0.5 + 1.2 * u();
			this.burstProb = 0.0;
			this.zeroDeltaProb = u() < 0.55 ? 0.0 : 0.04 + 0.14 * u();
			this.pauseStrokeProb = 0.35;
		}

		// 2. Persistent Biomechanical Hand & Motor Control Persona
		this.handSide = u() < 0.88 ? 1.0 : -1.0;
		this.wristAngle = gauss(u, 0.35 * this.handSide, 0.75);
		this.wristBias =
			u() < 0.09
				? 0.0
				: clamp(gauss(u, -0.008 * this.handSide, 0.122), -0.34, 0.34);
		this.tempoScale = clamp(Math.exp(gauss(u, 0, 0.25)), 0.5, 1.95);
		this.tempoSigma = clamp(
			Math.exp(gauss(u, Math.log(0.37), 0.56)),
			0.048,
			0.76,
		);
		this.arcScale = clamp(Math.exp(gauss(u, 0, 0.35)), 0.44, 2.22);
		this.driftScale = clamp(Math.exp(gauss(u, 0, 0.28)), 0.52, 1.98);
		this.complexityBias = gauss(u, 0, 0.22);
		this.launchTendency = clamp(0.36 + 0.38 * u(), 0.2, 0.8);

		// 3. Persistent Click Biometrics Persona
		const userClickPace = gauss(u, 0, 1.0);
		this.clickHoldMed = clamp(
			Math.exp(
				Math.log(86.4) + 0.25 * (0.25 * userClickPace + 0.968 * gauss(u)),
			),
			46.0,
			169.0,
		);
		let holdSigBase = Math.exp(gauss(u, Math.log(0.204), 0.44));
		if (u() < 0.13) {
			holdSigBase *= 1.24 + 0.35 * u();
		}
		this.clickHoldSigma = clamp(holdSigBase, 0.095, 0.52);
		this.clickHoldTailP = 0.012 + 0.028 * u();

		this.preClickMed = clamp(
			Math.exp(
				Math.log(140.0) + 0.47 * (0.25 * userClickPace + 0.968 * gauss(u)),
			),
			33.0,
			324.0,
		);
		this.preClickSigma = clamp(0.58 + 0.46 * u(), 0.48, 1.1);
		this.preQuickProb = 0.062 + 0.118 * u();
		this.clickDriftProb = clamp(0.022 + 0.115 * u() ** 1.15, 0.012, 0.16);
		this.dblClickScale = clamp(Math.exp(gauss(u, 0, 0.09)), 0.82, 1.22);

		// 4. Persistent Scroll Wheel Persona (Bimodal Free-Spin / Ratcheted Detent + Reading Scan)
		this.scrollFastWheelProb = clamp(0.05 + 0.17 * u() ** 1.3, 0.025, 0.25);
		this.scrollFlickDt = clamp(
			Math.exp(gauss(u, Math.log(125.0), 0.4)),
			94.0,
			275.0,
		);
		this.scrollBurstLen = 1.65 + 3.1 * u();
		this.scrollPauseScale = clamp(Math.exp(gauss(u, 0, 0.45)), 0.42, 2.5);
		this.scrollCoalesceUser = u() < 0.45 ? 0.0 : 0.06 + 0.24 * u() ** 1.25;
		this.scrollRevProb = 0.044 + 0.1 * u();

		// 5. Persistent Keyboard Physiology Persona
		this.os = options.os;
		this.layout = resolveKeyboardLayout(options.layout);
		this.lut = LAYOUT_LUTS[this.layout];
		this.profile = options.profile ?? sampleTypistProfile(u);
		const fLut = new Int32Array(this.lut.finger);
		fLut[32] = this.profile.spaceThumb;
		this.fingerLut = fLut;
	}

	private planCoupledStroke(
		dist: number,
		baseDurS: number,
		moveAngle: number,
		u: () => number,
		overshootProb: number | undefined,
		isDrag: boolean,
	): {
		submovs: Submovement[];
		totalS: number;
		transitions: number[];
		zComp: number;
		hasHomingTail: boolean;
		hasOvershoot: boolean;
	} {
		const dirFactor = Math.cos(moveAngle - this.wristAngle);
		const arcProbPos = clamp(
			0.5 + this.wristBias + 0.075 * dirFactor,
			0.2,
			0.8,
		);
		const arcSign = u() < arcProbPos ? 1.0 : -1.0;
		const dragDamp = isDrag ? 0.65 : 1.0;

		let zHoming = clamp(this.complexityBias + gauss(u, 0, 1.0), -2.4, 2.6);
		let zCurv = clamp(0.12 * zHoming + 0.993 * gauss(u, 0, 1.0), -2.4, 2.6);
		if (isDrag) {
			zHoming = Math.min(zHoming, 0.85);
			zCurv = Math.min(zCurv, 0.35);
		}

		const tempoVarScale = clamp(this.tempoSigma / 0.42, 0.22, 1.16);
		const compDurMult = Math.exp(
			clamp((0.18 * zHoming + 0.04 * zCurv) * tempoVarScale, -0.44, 0.54),
		);
		const totalS = baseDurS * compDurMult;

		const kScore =
			2.08 +
			0.56 * zHoming +
			0.28 * zCurv +
			0.85 * clamp(totalS - 0.35, -0.25, 0.85) +
			gauss(u, 0, 0.68);
		let kSub =
			totalS < 0.14
				? kScore < 2.1
					? 1
					: 2
				: Math.trunc(clamp(Math.round(kScore), 1, 5));

		const forceNoOvershoot =
			overshootProb !== undefined && overshootProb <= 0.0;
		const forceOvershoot = overshootProb !== undefined && overshootProb >= 1.0;
		const ovCap = isDrag
			? 0.03
			: overshootProb === undefined
				? 1.0
				: forceNoOvershoot
					? 0.0
					: clamp(overshootProb * 2.5, 0.05, 1.0);

		const isWideSweep =
			dist > 22.0 && !isDrag && (zCurv > 0.36 || (zCurv > -0.1 && u() < 0.3));

		let hasOvershoot: boolean;
		if (forceNoOvershoot) {
			hasOvershoot = false;
		} else if (forceOvershoot) {
			hasOvershoot = dist > 10.0 && !isDrag;
		} else {
			hasOvershoot =
				dist > 35.0 &&
				!isDrag &&
				((isWideSweep && u() < 0.46 * ovCap) ||
					(!isWideSweep && u() < (overshootProb ?? 0.14)));
		}

		const pInflight = clamp(this.launchTendency - 0.08 * zHoming, 0.14, 0.82);
		const rLaunch = u();
		let launchPeakFrac: number;
		if (rLaunch < pInflight * 0.52) {
			launchPeakFrac = 0.52 + 0.42 * u();
		} else if (rLaunch < pInflight) {
			launchPeakFrac = 0.24 + 0.32 * u();
		} else {
			launchPeakFrac = 0.0;
		}

		const hasHomingTail =
			kSub >= 2 &&
			totalS > 0.18 &&
			u() < clamp(0.47 + 0.2 * zHoming, 0.18, 0.84);
		const crispEnd = !hasHomingTail && u() < 0.48 ? 0.18 + 0.24 * u() : 0.0;
		const abruptBrake = u() < 0.16;
		const broadCruise = !hasHomingTail && u() < 0.28;

		const submovs: Submovement[] = [];
		const transitions: number[] = [];

		if (kSub === 1 && !isWideSweep && !hasOvershoot) {
			const d1 = totalS * (0.86 + 0.14 * u());
			const pk1 = 0.29 + 0.25 * u();
			const ts1 = -d1 * pk1 * launchPeakFrac;
			const effD = d1 - ts1;
			const arcAmp =
				(0.038 + 0.6 * u() ** 1.35) *
				Math.exp(clamp(0.2 * zCurv, -0.34, 0.38)) *
				this.arcScale *
				dragDamp;
			const dth1 = clamp(arcSign * arcAmp, -1.45, 1.45);
			const sig1 = broadCruise ? 0.24 + 0.12 * u() : 0.17 + 0.1 * u();
			submovs.push(
				makeSubmovement(
					dist,
					0,
					ts1,
					effD,
					effD * (0.06 + 0.13 * u()),
					pk1,
					sig1,
					dth1,
					abruptBrake,
					crispEnd,
				),
			);
			return {
				submovs,
				totalS,
				transitions,
				zComp: zHoming,
				hasHomingTail,
				hasOvershoot,
			};
		}

		if (kSub < 2) kSub = 2;

		const domR = u();
		let domIdx: number;
		if (hasHomingTail) {
			domIdx = kSub === 2 || u() < 0.76 ? 0 : 1;
		} else if (launchPeakFrac > 0.32 && u() < 0.8) {
			domIdx = 0;
		} else if (domR < 0.58) {
			domIdx = 0;
		} else if (domR < 0.88) {
			domIdx = Math.min(kSub - 1, Math.max(1, Math.floor(kSub / 2)));
		} else {
			domIdx = kSub - 1;
		}

		let aSteps: number[];
		if (hasHomingTail) {
			const homingShare = 0.11 + 0.15 * u();
			const mainShare = 1.0 - homingShare;
			if (domIdx === 0) {
				aSteps = [dist * mainShare];
				const remK = kSub - 1;
				const subW = Array.from({ length: remK }, () => 0.4 + u());
				const swSum = subW.reduce((a, b) => a + b, 0);
				for (const w of subW) aSteps.push(dist * homingShare * (w / swSum));
			} else {
				const leadShare = 0.06 + 0.14 * u();
				aSteps = [dist * leadShare, dist * (mainShare - leadShare)];
				const remK = kSub - 2;
				const subW = Array.from({ length: remK }, () => 0.4 + u());
				const swSum = subW.reduce((a, b) => a + b, 0);
				for (const w of subW) aSteps.push(dist * homingShare * (w / swSum));
			}
		} else {
			const rawW: number[] = [];
			for (let idx = 0; idx < kSub; idx++) {
				if (broadCruise) rawW.push(0.85 + 1.15 * u());
				else if (idx === domIdx) rawW.push(1.85 + 2.3 * u());
				else rawW.push(0.42 + 1.05 * u());
			}
			const wSum = rawW.reduce((a, b) => a + b, 0);
			aSteps = rawW.map((w) => dist * (w / wSum));
		}

		const peakPos = 0.18 + 0.38 * u();
		let latAmp: number;
		let sCurve: boolean;

		if (isWideSweep) {
			const zPos = Math.max(0, zCurv);
			const propDet =
				dist * Math.exp(gauss(u, Math.log(0.21 + 0.11 * zPos), 0.58));
			const fixedDet =
				u() < 0.66 ? Math.exp(gauss(u, Math.log(48.0), 0.62)) : 0.0;
			latAmp = clamp(
				(propDet + fixedDet) * dragDamp,
				dist * 0.09,
				Math.max(290.0, dist * 1.45),
			);
			sCurve = u() < 0.52;
			if (hasOvershoot) {
				let ovAlong = clamp(
					latAmp * (0.38 + 0.58 * u()) + dist * 0.05,
					4.5,
					Math.max(220.0, dist * 1.3),
				);
				const ovIdx = domIdx < kSub - 1 ? domIdx : 0;
				if (forceOvershoot) {
					const minOv = Math.max(8.0, dist * 0.06);
					if (ovAlong < minOv) ovAlong = minOv;
					aSteps[kSub - 1] = -ovAlong;
					const sumNow = aSteps.reduce((a, b) => a + b, 0);
					aSteps[ovIdx] += dist - sumNow;
				} else {
					aSteps[ovIdx] += ovAlong;
					aSteps[kSub - 1] -= ovAlong;
				}
			} else if (!forceNoOvershoot && u() < 0.52) {
				const excursion =
					(latAmp * (0.45 + 0.78 * u()) + dist * 0.12) *
					(u() < 0.42 ? 1.0 : -1.0);
				aSteps[0] += excursion;
				aSteps[kSub - 1] -= excursion;
			}
		} else if (hasOvershoot) {
			const ovFrac = Math.exp(gauss(u, Math.log(0.092), 0.64));
			let ovAlong = clamp(dist * ovFrac, 4.0, Math.max(160.0, dist * 1.1));
			if (forceOvershoot) {
				const minOv = Math.max(8.0, dist * 0.06);
				if (ovAlong < minOv) ovAlong = minOv;
			}
			latAmp = clamp(
				(ovAlong * (0.48 + 0.68 * u()) + dist * (0.042 + 0.11 * u())) *
					this.arcScale *
					dragDamp,
				2.5,
				Math.max(185.0, dist * 0.82),
			);
			sCurve = u() < 0.3;
			if (kSub === 2) {
				aSteps[0] = dist + ovAlong;
				aSteps[1] = -ovAlong;
			} else {
				const ovIdx = domIdx < kSub - 1 ? domIdx : 0;
				aSteps[ovIdx] += ovAlong;
				aSteps[kSub - 1] = -ovAlong * (0.65 + 0.35 * u());
				const sumNow = aSteps.reduce((a, b) => a + b, 0);
				aSteps[kSub - 2] += dist - sumNow;
			}
		} else {
			const baseArc =
				(0.028 + 0.138 * u() ** 1.22) *
				Math.exp(clamp(0.2 * zCurv, -0.36, 0.42));
			latAmp = dist * baseArc * this.arcScale * dragDamp;
			sCurve = u() < 0.38;
		}

		const latWps = new Array<number>(kSub + 1).fill(0);
		let accA = 0;
		for (let idx = 1; idx < kSub; idx++) {
			accA += aSteps[idx - 1];
			const fracI = idx / kSub;
			const fracS = clamp(accA / Math.max(1, dist), 0.08, 0.92);
			const frac = 0.55 * fracS + 0.45 * fracI;
			const shape =
				frac <= peakPos
					? Math.sin((0.5 * PI * frac) / Math.max(0.06, peakPos))
					: Math.sin((0.5 * PI * (1 - frac)) / Math.max(0.06, 1 - peakPos));
			if (sCurve) {
				const signF = frac < 0.5 ? arcSign : -arcSign * (0.6 + 0.4 * u());
				latWps[idx] = signF * latAmp * Math.sin(TWO_PI * frac) * 0.78;
			} else {
				latWps[idx] = arcSign * latAmp * shape * (0.86 + 0.28 * u());
			}
		}
		const lSteps = Array.from(
			{ length: kSub },
			(_, i) => latWps[i + 1] - latWps[i],
		);

		const tWeights: number[] = [];
		if (hasHomingTail) {
			for (let idx = 0; idx < kSub; idx++) {
				if (idx === domIdx) tWeights.push(0.5 + 0.4 * u());
				else if (idx > domIdx) tWeights.push(0.72 + 0.85 * u());
				else tWeights.push(0.38 + 0.45 * u());
			}
		} else {
			for (let idx = 0; idx < kSub; idx++) {
				if (idx === domIdx) tWeights.push(0.6 + 0.52 * u());
				else if (idx === kSub - 1) tWeights.push(0.62 + 0.8 * u());
				else tWeights.push(0.54 + 0.74 * u());
			}
		}
		const twSum = tWeights.reduce((a, b) => a + b, 0);
		const overlapExpand = 1.12 + 0.34 * u();
		const segDurs = tWeights.map((tw) =>
			Math.max(0.032, totalS * overlapExpand * (tw / twSum)),
		);
		if (forceOvershoot && hasOvershoot) {
			segDurs[kSub - 1] = Math.min(
				segDurs[kSub - 1],
				Math.max(0.032, totalS * 0.36),
			);
		}

		let curT = 0;
		const availSpan = Math.max(0.01, totalS - segDurs[kSub - 1]);
		const advRaw = segDurs.slice(0, kSub - 1);
		const advSum = advRaw.reduce((a, b) => a + b, 0);

		for (let idx = 0; idx < kSub; idx++) {
			const da = aSteps[idx];
			const dl = lSteps[idx];
			const durK = segDurs[idx];
			const isLast = idx === kSub - 1;
			const peakK =
				idx === 0 && launchPeakFrac === 0
					? 0.31 + 0.23 * u()
					: 0.3 + 0.25 * u();
			let tsK: number;
			let durUse: number;
			if (idx === 0 && launchPeakFrac > 0) {
				tsK = -durK * peakK * launchPeakFrac;
				durUse = durK - tsK;
			} else if (isLast) {
				tsK = Math.max(0, totalS - durK);
				durUse = Math.max(0.028, totalS - tsK);
			} else {
				tsK = curT;
				if (forceOvershoot && hasOvershoot) {
					const maxFwdEnd = Math.max(
						tsK + 0.028,
						totalS - 0.7 * segDurs[kSub - 1],
					);
					durUse = Math.min(durK, Math.max(0.028, maxFwdEnd - tsK));
				} else {
					durUse = Math.min(durK, Math.max(0.028, totalS - tsK));
				}
			}

			let segArc = arcSign * (0.048 + 0.44 * u() ** 1.3) * dragDamp;
			if (u() < 0.38) segArc = -segArc;
			const sigK = broadCruise
				? 0.22 + 0.12 * u()
				: idx === domIdx
					? 0.15 + 0.1 * u()
					: 0.17 + 0.11 * u();
			const leadK = durUse * (0.06 + 0.13 * u());
			const revK = idx === domIdx ? abruptBrake : u() < 0.18;
			submovs.push(
				makeSubmovement(
					da,
					dl,
					tsK,
					durUse,
					leadK,
					peakK,
					sigK,
					segArc,
					revK,
					isLast ? crispEnd : 0,
				),
			);
			if (!isLast) {
				const stepAdv = availSpan * (advRaw[idx] / Math.max(1e-6, advSum));
				curT = Math.min(availSpan, curT + stepAdv);
				transitions.push(curT);
			}
		}

		return {
			submovs,
			totalS,
			transitions,
			zComp: zHoming,
			hasHomingTail,
			hasOvershoot,
		};
	}

	/**
	 * Generate a coupled-complexity multi-submovement trajectory along with
	 * structural metadata (`submovementCount`, `hasOvershoot`).
	 */
	generateTrajectoryDetailed(
		start: Vec2,
		end: Vec2,
		options: TrajectoryOptions = {},
	): TrajectoryDetailedResult {
		const u = options.rng ?? this.u;
		const allowZeroDelta = options.allowZeroDelta ?? true;
		const allowBursts = options.allowBursts ?? true;
		const vp = options.viewport;
		const hasVp = vp != null && vp[0] > 0 && vp[1] > 0;
		const maxX = hasVp ? Math.max(0, Math.floor(vp[0]) - 1) : 0;
		const maxY = hasVp ? Math.max(0, Math.floor(vp[1]) - 1) : 0;

		let sx = Math.round(start[0]) || 0;
		let sy = Math.round(start[1]) || 0;
		let ex = Math.round(end[0]) || 0;
		let ey = Math.round(end[1]) || 0;
		if (hasVp) {
			sx = clamp(sx, 0, maxX) || 0;
			sy = clamp(sy, 0, maxY) || 0;
			ex = clamp(ex, 0, maxX) || 0;
			ey = clamp(ey, 0, maxY) || 0;
		}

		const dx = ex - sx;
		const dy = ey - sy;
		const dist = Math.hypot(dx, dy);

		if (dist < 1.5) {
			const dt0 = Math.round(this.periodMs + gauss(u, 0, this.baseJitterMs));
			return {
				steps: [{ x: ex, y: ey, dtMs: dt0 > 4 ? dt0 : 4 }],
				submovementCount: 1,
				hasOvershoot: false,
			};
		}

		const invDist = 1 / dist;
		const ux = dx * invDist;
		const uy = dy * invDist;
		const px = -uy;
		const py = ux;

		const effW =
			options.targetWidth !== undefined
				? options.targetWidth
				: options.targetBox != null
					? directionalTargetWidth(options.targetBox, ux, uy)
					: 40.0;
		const fittsId = Math.log2(dist / (effW > 4 ? effW : 4) + 1);
		let scale = options.durationScale ?? 1.0;
		if (scale < 0.1) scale = 0.1;
		const overshootProb = options.overshootProb;
		const isDrag =
			scale >= 1.18 && overshootProb !== undefined && overshootProb <= 0.05;

		const baseMs = 160.0 + 106.0 * fittsId;
		const trialMult = Math.exp(gauss(u, 0, this.tempoSigma));
		const rawBaseMs = baseMs * this.tempoScale * trialMult * scale;
		const minDurMs = Math.max(
			dist >= 28.0 ? 142.0 * Math.min(1.0, scale) : 44.0,
			this.periodMs * 3.0,
			dist * 0.12 * Math.min(1.0, scale),
		);
		const chordCapMs = dist < 95.0 ? 320.0 + 15.0 * dist : 1850.0;
		const maxDurMs =
			(1850.0 < chordCapMs ? 1850.0 : chordCapMs) * (scale > 1.0 ? scale : 1.0);
		const baseDurMs = clamp(rawBaseMs, minDurMs, maxDurMs);

		const moveAngle = Math.atan2(dy, dx);
		const planned = this.planCoupledStroke(
			dist,
			baseDurMs * 0.001,
			moveAngle,
			u,
			overshootProb,
			isDrag,
		);
		let submovs = planned.submovs;
		let motorS = planned.totalS;
		let transitions = planned.transitions;
		const zComp = planned.zComp;
		const hasHomingTail = planned.hasHomingTail;

		const motorMs = clamp(motorS * 1000.0, minDurMs, maxDurMs);
		if (Math.abs(motorMs - motorS * 1000.0) > 1.0) {
			const ratio = (motorMs * 0.001) / motorS;
			const logRatio = Math.log(ratio);
			motorS = motorMs * 0.001;
			transitions = transitions.map((tr) => tr * ratio);
			submovs = submovs.map((sm) => ({
				...sm,
				effStart: sm.effStart * ratio,
				effDur: sm.effDur * ratio,
				lead: sm.lead * ratio,
				mu: sm.mu + logRatio,
				revBase: sm.revBase * ratio,
			}));
		}

		let period =
			this.periodMs +
			(this.strokeDriftSigma > 0 ? gauss(u, 0, this.strokeDriftSigma) : 0);
		if (this.strokeDriftSigma > 0 && u() < 0.018) {
			period += 1.2 + 2.8 * u();
		}
		if (period < 3.5) period = 3.5;
		const baseJit = this.baseJitterMs;
		const impP = this.delayImpulseProb;
		const logImpMs = Math.log(this.delayImpulseMs);
		const burstP = allowBursts ? this.burstProb : 0;
		const minDtFloor = allowBursts ? 1.0 : 4.0;

		let p0Ms = 1e18;
		let p0WallMs = 0;
		let p1Ms = 1e18;
		let p1WallMs = 0;
		const effPauseP = clamp(
			this.pauseStrokeProb + (hasHomingTail ? 0.14 : -0.08) + 0.1 * zComp,
			0.06,
			0.8,
		);
		if (motorMs >= 150.0 && dist >= 35.0 && u() < effPauseP) {
			const nPauses = u() < 0.74 ? 1 : 2;
			if (hasHomingTail && u() < 0.56) {
				p0Ms = motorMs * (0.76 + 0.19 * u());
			} else if (transitions.length > 0 && u() < 0.72) {
				p0Ms = clamp(
					transitions[transitions.length - 1] * 1000.0,
					period * 2.0,
					motorMs - period * 1.2,
				);
			} else {
				p0Ms = motorMs * (0.42 + 0.5 * u());
			}
			const rawP0Ms = clamp(
				Math.exp(gauss(u, Math.log(54.0), 0.54)),
				34.0,
				178.0,
			);
			const skip0 = clamp(Math.round(rawP0Ms / period), 2, 34);
			p0WallMs = period * skip0;
			if (nPauses === 2) {
				p1Ms =
					transitions.length >= 2 && u() < 0.65
						? clamp(
								transitions[0] * 1000.0,
								period * 2.0,
								motorMs - period * 1.5,
							)
						: motorMs * (0.55 + 0.38 * u());
				const rawP1Ms = clamp(
					Math.exp(gauss(u, Math.log(48.0), 0.5)),
					32.0,
					158.0,
				);
				const skip1 = clamp(Math.round(rawP1Ms / period), 2, 30);
				p1WallMs = period * skip1;
				if (p0Ms > p1Ms) {
					[p0Ms, p1Ms] = [p1Ms, p0Ms];
					[p0WallMs, p1WallMs] = [p1WallMs, p0WallMs];
				}
			}
		}

		const tAmp =
			options.tremorAmp === undefined
				? 1.0
				: clamp(options.tremorAmp, 0.0, 2.0);
		let compNoiseMult = Math.exp(clamp(0.22 * zComp, -0.3, 0.52));
		if (p0WallMs > 0) compNoiseMult *= 1.18;
		const dScale =
			tAmp *
			this.driftScale *
			compNoiseMult *
			(isDrag ? 0.48 : 1.1) *
			(dist >= 80.0 ? 1.0 : dist / 80.0);
		const invTauLat = -1.0 / (68.0 + 60.0 * u());
		const latSigma = 0.65 * dScale;
		const aLatNom = Math.exp(period * invTauLat);
		const sLatNom = latSigma * Math.sqrt(Math.max(0, 1 - aLatNom * aLatNom));
		let dVel = 0;
		let dPos = 0;

		const invTauSpd = -1.0 / (24.0 + 24.0 * u());
		const spdSigma =
			(0.072 + 0.082 * u()) * tAmp * this.driftScale * compNoiseMult;
		const aSNom = Math.exp(period * invTauSpd);
		const sSNom = spdSigma * Math.sqrt(Math.max(0, 1 - aSNom * aSNom));
		let spdOu = 0;
		const useNoise = latSigma > 0 || spdSigma > 0;
		const periodLo = period - 3.0;
		const periodHi = period + 3.0;

		const emitZeroP =
			allowZeroDelta && this.zeroDeltaProb > 0 && u() < 0.78
				? this.zeroDeltaProb
				: 0.0;
		const emitZeroNormP = emitZeroP * 0.78;
		const period14 = period * 1.4;

		const invMotorMs = 1.0 / motorMs;
		let tWallIdeal = period * (0.35 + 0.65 * u());
		let tMotorMs = tWallIdeal;
		let prevWall = 0.0;
		let prevIx = sx;
		let prevIy = sy;
		let pendingDt = 0.0;
		let prevAlong = 0.0;
		const steps: TrajectoryStep[] = [];
		let nEmitted = 0;

		// Hardening fix #1: scale maxFrames generously so even burst-heavy 240 Hz
		// long strokes never hit the loop cap and teleport-snap on the final frame.
		const maxFrames = Math.max(
			240,
			Math.trunc(motorMs / Math.max(1.0, minDtFloor)) + 60,
		);
		let frameCount = 0;

		while (tMotorMs < motorMs - 0.35 * period && frameCount < maxFrames) {
			frameCount += 1;
			let isBurst = false;
			let didPause = false;
			let dt = 0;

			if (prevWall > 0) {
				if (tMotorMs >= p0Ms) {
					tWallIdeal += p0WallMs;
					p0Ms = p1Ms;
					p0WallMs = p1WallMs;
					p1Ms = 1e18;
					didPause = true;
				} else if (burstP > 0 && u() < burstP) {
					const bDt = Math.trunc(1.5 + Math.min(3.4, period * 0.45) * u());
					const tObs = prevWall + bDt;
					isBurst = true;
					dt = bDt;
					prevWall = tObs;
					tMotorMs += dt;
				}
			}

			if (!isBurst) {
				let jit = baseJit * ((u() + u() + u() - 1.5) * 2.0);
				if (u() < impP) {
					jit += Math.exp(logImpMs + 0.42 * ((u() + u() + u() - 1.5) * 2.0));
				}
				let tObs = Math.trunc(tWallIdeal + jit + 0.5);
				if (tObs < prevWall + minDtFloor) tObs = prevWall + minDtFloor;
				dt = tObs - prevWall;
				prevWall = tObs;
				tWallIdeal += period;
				tMotorMs += didPause ? period : dt;
			}

			const tMEval = tMotorMs * 0.001;
			pendingDt += dt;

			let along = 0;
			let lat = 0;
			for (let k = 0; k < submovs.length; k++) {
				const sm = submovs[k];
				const tau = tMEval - sm.effStart;
				if (tau <= 0) continue;
				const effD = sm.effDur;
				if (tau >= effD) {
					along += sm.da;
					lat += sm.dl;
					continue;
				}
				let s: number;
				if (sm.cSc !== 0) {
					const arg = sm.reverseSkew
						? sm.revBase - tau * sm.timeScale
						: tau * sm.timeScale + sm.lead;
					s = sm.cOff + sm.cSc * erf((Math.log(arg) - sm.mu) * sm.invSigRt2);
					if (s < 0) s = 0;
					else if (s > 1) s = 1;
				} else {
					s = tau / effD;
				}
				along += sm.da * s;
				lat += sm.dl * s;
				if (sm.arcA !== 0 || sm.arcL !== 0) {
					const bArc = s * (1 - s);
					along += sm.arcA * bArc;
					lat += sm.arcL * bArc;
				}
			}

			if (useNoise) {
				let prog = tMotorMs * invMotorMs;
				if (prog > 1) prog = 1;
				const om = 1 - prog;
				const pOm = prog * om;
				const env = 16.0 * pOm * pOm;
				const latEnv = 4.0 * pOm * (0.35 + 0.65 * (4.0 * pOm));
				const dtOu = didPause ? period : dt;
				let al: number;
				let sl: number;
				let as_: number;
				let ss_: number;
				if (dtOu >= periodLo && dtOu <= periodHi) {
					al = aLatNom;
					sl = sLatNom;
					as_ = aSNom;
					ss_ = sSNom;
				} else {
					al = Math.exp(dtOu * invTauLat);
					sl = al < 1 ? latSigma * Math.sqrt(1 - al * al) : 0;
					as_ = Math.exp(dtOu * invTauSpd);
					ss_ = as_ < 1 ? spdSigma * Math.sqrt(1 - as_ * as_) : 0;
				}
				if (latSigma > 0) {
					dVel = al * dVel + sl * ((u() + u() + u() - 1.5) * 2.0);
					dPos = al * dPos + (1 - al) * dVel;
					lat += dPos * latEnv;
				}
				if (spdSigma > 0) {
					spdOu = as_ * spdOu + ss_ * ((u() + u() + u() - 1.5) * 2.0);
					along += (along - prevAlong) * spdOu * env;
				}
			}
			if (overshootProb !== undefined && overshootProb <= 0 && along > dist) {
				along = dist;
			}
			prevAlong = along;

			const fx = sx + ux * along + px * lat;
			const fy = sy + uy * along + py * lat;
			let ix = (fx >= 0 ? Math.trunc(fx + 0.5) : Math.trunc(fx - 0.5)) || 0;
			let iy = (fy >= 0 ? Math.trunc(fy + 0.5) : Math.trunc(fy - 0.5)) || 0;
			if (hasVp) {
				if (ix < 0) ix = 0;
				else if (ix > maxX) ix = maxX;
				if (iy < 0) iy = 0;
				else if (iy > maxY) iy = maxY;
			}

			if (ix === prevIx && iy === prevIy) {
				if (nEmitted === 0) {
					pendingDt = u() < 0.12 ? dt : 0.0;
					continue;
				}
				// Never emit a trailing zero-delta duplicate once parked on the target endpoint.
				if (emitZeroP > 0 && (ix !== ex || iy !== ey) && u() < emitZeroP) {
					steps.push({
						x: ix,
						y: iy,
						dtMs:
							pendingDt >= minDtFloor
								? Math.trunc(pendingDt + 0.5)
								: minDtFloor,
					});
					nEmitted += 1;
					pendingDt = 0;
				}
				continue;
			}

			if (nEmitted === 0 && pendingDt <= 0) {
				pendingDt =
					period * (0.28 + 0.76 * u()) + baseJit * ((u() + u() - 1.0) * 1.5);
			}

			if (
				emitZeroNormP > 0 &&
				nEmitted > 0 &&
				pendingDt <= period14 &&
				u() < emitZeroNormP
			) {
				steps.push({
					x: prevIx,
					y: prevIy,
					dtMs:
						pendingDt >= minDtFloor ? Math.trunc(pendingDt + 0.5) : minDtFloor,
				});
				nEmitted += 1;
				pendingDt = Math.trunc(period * (0.75 + 0.45 * u()) + 0.5);
				if (pendingDt < minDtFloor) pendingDt = minDtFloor;
			}

			prevIx = ix;
			prevIy = iy;
			steps.push({
				x: ix,
				y: iy,
				dtMs:
					pendingDt >= minDtFloor ? Math.trunc(pendingDt + 0.5) : minDtFloor,
			});
			nEmitted += 1;
			pendingDt = 0;
		}

		// Final frame snaps cleanly onto next full VSync tick (with occasional late sub-pixel homing settle)
		if (prevIx !== ex || prevIy !== ey || nEmitted === 0) {
			const jitEnd = baseJit * ((u() + u() + u() - 1.5) * 2.0);
			let endSettle: number;
			if (hasHomingTail && dist >= 35.0 && u() < 0.28) {
				const rawEnd = clamp(
					Math.exp(gauss(u, Math.log(62.0), 0.48)),
					period * 1.8,
					155.0,
				);
				endSettle = period * Math.max(2, Math.round(rawEnd / period));
			} else {
				endSettle = period;
			}
			let tEndObs = Math.trunc(tWallIdeal - period + endSettle + jitEnd + 0.5);
			if (tEndObs < prevWall + minDtFloor) {
				tEndObs = prevWall + Math.max(minDtFloor, Math.trunc(period + 0.5));
			}
			const finalDt = pendingDt + (tEndObs - prevWall);
			steps.push({
				x: ex,
				y: ey,
				dtMs: finalDt >= minDtFloor ? Math.trunc(finalDt + 0.5) : minDtFloor,
			});
		}

		return {
			steps,
			submovementCount: submovs.length,
			hasOvershoot: planned.hasOvershoot,
		};
	}

	generateTrajectory(
		start: Vec2,
		end: Vec2,
		options: TrajectoryOptions = {},
	): TrajectoryStep[] {
		return this.generateTrajectoryDetailed(start, end, options).steps;
	}

	sampleClickTimings(rng?: () => number): { settleMs: number; holdMs: number } {
		const u = rng ?? this.u;
		let pre: number;
		if (u() < this.preQuickProb) {
			pre = Math.exp(gauss(u, Math.log(18.5), 0.48));
		} else {
			pre = this.preClickMed * Math.exp(gauss(u, 0, this.preClickSigma));
			if (u() < 0.075) pre += expovariate(u, 185.0);
		}
		pre = clamp(pre, 4.0, 1480.0);

		let hold = this.clickHoldMed * Math.exp(gauss(u, 0, this.clickHoldSigma));
		if (u() < this.clickHoldTailP) hold += expovariate(u, 34.0);
		hold = clamp(hold, 24.0, 335.0);

		return {
			settleMs: Math.round(pre) || 0,
			holdMs: Math.round(hold) || 0,
		};
	}

	sampleClickDrift(rng?: () => number): { dx: number; dy: number } {
		const u = rng ?? this.u;
		if (u() >= this.clickDriftProb) {
			return { dx: 0, dy: 0 };
		}
		const angle = PI * 0.5 + gauss(u, 0, 0.78);
		const mag = 0.68 + 0.34 * u();
		return {
			dx: round3(Math.cos(angle) * mag),
			dy: round3(Math.sin(angle) * mag),
		};
	}

	sampleDoubleClickGap(rng?: () => number): number {
		const u = rng ?? this.u;
		const scale = 0.75 + 0.25 * this.dblClickScale;
		const gap =
			u() < 0.21
				? Math.exp(gauss(u, Math.log(178.0), 0.34)) * scale
				: Math.exp(gauss(u, Math.log(79.5), 0.32)) * scale;
		return Math.round(clamp(gap, 28.0, 400.0)) || 0;
	}

	sampleDragTimings(rng?: () => number): DragTimings {
		const u = rng ?? this.u;
		// Hardening fix #4: keep preDown >= 48 and preUp >= 55 (preserving drag contracts).
		const preDown = clamp(Math.exp(gauss(u, Math.log(82.0), 0.3)), 48.0, 190.0);
		const preUp = clamp(Math.exp(gauss(u, Math.log(98.0), 0.3)), 55.0, 220.0);
		const durScale = clamp(1.33 + gauss(u, 0, 0.055), 1.2, 1.46);
		const overshoot = clamp(0.02 + 0.025 * u(), 0.01, 0.05);
		return {
			preDownMs: Math.round(preDown) || 0,
			preUpMs: Math.round(preUp) || 0,
			durationScale: round3(durScale),
			overshootProb: round4(overshoot),
		};
	}

	generateScrollSteps(
		dx: number,
		dy: number,
		optionsOrRng?: (() => number) | ScrollOptions,
		durationScale = 1,
		os?: string,
	): ScrollStep[] {
		const opts: ScrollOptions =
			typeof optionsOrRng === "function"
				? { rng: optionsOrRng, durationScale, os }
				: {
						durationScale,
						os,
						...(optionsOrRng ?? {}),
					};
		const u = opts.rng ?? this.u;
		const scale = Math.max(0.1, opts.durationScale ?? 1.0);
		if (Math.hypot(dx, dy) < 1.0) {
			return [
				{
					dx: round3(dx),
					dy: round3(dy),
					dtMs: Math.round(16.0 * scale) || 1,
				},
			];
		}

		const notch = scrollNotchPx(opts.os ?? this.os);
		const absX = Math.abs(dx);
		const absY = Math.abs(dy);
		const signX = dx > 0 ? 1 : dx < 0 ? -1 : 0;
		const signY = dy > 0 ? 1 : dy < 0 ? -1 : 0;

		const nx = absX >= 1.0 ? Math.max(1, Math.round(absX / notch)) : 0;
		const ny = absY >= 1.0 ? Math.max(1, Math.round(absY / notch)) : 0;
		const primary = Math.max(nx, ny);
		const primaryIsY = ny >= nx;

		let nRev = 0;
		if (primary >= 5 && u() < this.scrollRevProb) {
			nRev = primary < 12 || u() < 0.8 ? 1 : 2;
		}

		const fwdX = nx + (nRev > 0 && !primaryIsY ? nRev : 0);
		const fwdY = ny + (nRev > 0 && primaryIsY ? nRev : 0);

		const regimeR = u();
		const isFastWheel = regimeR < this.scrollFastWheelProb;
		let flickDt: number;
		let coalesceP: number;
		let resetP: number;
		let readP: number;
		let allowConsecPause: number;

		if (isFastWheel) {
			flickDt = 22.5 * Math.exp(gauss(u, 0, 0.34));
			coalesceP = Math.min(0.42, this.scrollCoalesceUser * 1.95 + 0.04);
			resetP = 0.36;
			readP = 0.22;
			allowConsecPause = 0.18;
		} else if (regimeR < 0.79) {
			flickDt = this.scrollFlickDt * Math.exp(gauss(u, -0.03, 0.2));
			coalesceP = this.scrollCoalesceUser * 0.85;
			resetP = 0.54;
			readP = 0.42;
			allowConsecPause = 0.3;
		} else {
			flickDt = this.scrollFlickDt * Math.exp(gauss(u, 0.42, 0.26));
			coalesceP = this.scrollCoalesceUser * 0.25;
			resetP = 0.58;
			readP = 0.48;
			allowConsecPause = 0.46;
		}
		flickDt = clamp(flickDt, 15.6, 285.0);
		const wheelTickMs = u() < 0.72 ? 15.625 : 1000.0 / 60.0;

		const pack = (totalN: number): number[] => {
			const out: number[] = [];
			let rem = totalN;
			while (rem > 0) {
				let c: number;
				if (rem >= 2 && coalesceP > 0 && u() < coalesceP) {
					c = rem === 2 || u() < 0.86 ? 2 : 3;
					if (c > rem) c = rem;
				} else {
					c = 1;
				}
				out.push(c);
				rem -= c;
			}
			return out;
		};

		const cx = pack(fwdX);
		const cy = pack(fwdY);
		const nFwd = Math.max(cx.length, cy.length);
		const events: Array<[number, number]> = [];
		for (let i = 0; i < nFwd; i++) {
			events.push([
				(i < cx.length ? signX * cx[i] * notch : 0) || 0,
				(i < cy.length ? signY * cy[i] * notch : 0) || 0,
			]);
		}

		if (nRev > 0) {
			const revEv: [number, number] = !primaryIsY
				? [-signX * notch || 0, 0]
				: [0, -signY * notch || 0];
			if (u() < 0.55 || events.length < 3) {
				for (let r = 0; r < nRev; r++) events.push([revEv[0], revEv[1]]);
			} else {
				const ins = Math.max(1, Math.trunc(events.length * (0.4 + 0.5 * u())));
				for (let r = 0; r < nRev; r++) {
					events.splice(ins, 0, [revEv[0], revEv[1]]);
				}
			}
		}

		let sumX = 0;
		let sumY = 0;
		for (const e of events) {
			sumX += e[0];
			sumY += e[1];
		}
		const remDx = dx - sumX;
		const remDy = dy - sumY;
		if ((Math.abs(remDx) > 1e-6 || Math.abs(remDy) > 1e-6) && events.length) {
			const last = events[events.length - 1];
			events[events.length - 1] = [
				round4(last[0] + remDx),
				round4(last[1] + remDy),
			];
		}

		const nEv = events.length;
		const steps: ScrollStep[] = [];
		let flickLen = Math.max(
			1,
			Math.round(this.scrollBurstLen + gauss(u, 0, 1.25)),
		);
		let inFlick = 0;
		let prevWasPause = false;
		const burstDecel = gauss(u, 0.22, 0.72);

		for (let i = 0; i < nEv; i++) {
			const [exI, eyI] = events[i];
			let dt: number;
			if (i === 0) {
				const raw0 = isFastWheel
					? clamp(flickDt * (0.72 + 0.46 * u()), 15.6, 46.8)
					: Math.max(94.0 + 18.0 * u(), flickDt * (0.86 + 0.3 * u()));
				dt = raw0 * scale;
				inFlick = 1;
				prevWasPause = false;
			} else {
				const [prevEx, prevEy] = events[i - 1];
				const isRev = prevEy * eyI < 0 || prevEx * exI < 0;
				const frac = i / Math.max(1, nEv - 1);
				const slopeMult = Math.exp(
					clamp(burstDecel * (frac - 0.45), -0.85, 1.15),
				);
				const canPause = !prevWasPause || u() < allowConsecPause;

				if (isRev) {
					dt =
						Math.exp(
							gauss(u, Math.log(Math.max(180.0, flickDt * 2.15)), 0.42),
						) * scale;
					inFlick = 1;
					prevWasPause = true;
				} else if (canPause && inFlick >= flickLen && u() < resetP) {
					if (u() < readP) {
						const basePause =
							Math.max(515.0, flickDt * 4.45) * this.scrollPauseScale;
						dt = Math.exp(gauss(u, Math.log(basePause), 0.52)) * scale;
					} else {
						const baseReset =
							Math.max(215.0, flickDt * 2.2) * this.scrollPauseScale;
						dt = Math.exp(gauss(u, Math.log(baseReset), 0.4)) * scale;
					}
					inFlick = 1;
					flickLen = Math.max(
						1,
						Math.round(this.scrollBurstLen + gauss(u, 0, 1.25)),
					);
					prevWasPause = true;
				} else {
					const flickPos = inFlick / Math.max(1.0, flickLen);
					const postResetBoost = prevWasPause ? 0.87 : 1.0;
					const flickDecel = (0.86 + 0.3 * flickPos) * postResetBoost;
					let rawDt =
						flickDt * flickDecel * slopeMult * Math.exp(gauss(u, 0, 0.27));
					if (isFastWheel) {
						rawDt = clamp(rawDt, 15.5, 46.9);
					} else if (rawDt < 93.8) {
						rawDt = 93.8 + 31.2 * u() ** 1.35;
					}
					if (canPause && u() < (isFastWheel ? 0.07 : 0.12)) {
						rawDt += expovariate(u, 375.0 * this.scrollPauseScale);
						prevWasPause = true;
					} else {
						prevWasPause = false;
					}
					dt = rawDt * scale;
					inFlick += 1;
				}
			}

			if (scale === 1.0 && dt < 220.0) {
				const kTicks = Math.max(1, Math.round(dt / wheelTickMs));
				dt = kTicks * wheelTickMs + (u() + u() - 1.0) * 1.15;
			}
			dt = clamp(
				dt,
				15.0 * Math.min(1.0, scale),
				2100.0 * Math.max(1.0, scale),
			);
			steps.push({
				dx: exI || 0,
				dy: eyI || 0,
				dtMs: Math.round(dt) || 1,
			});
		}

		return steps;
	}

	// ---- Keyboard Phase 1: Geometric-Skip Typo Injection -------------------

	private expandTokens(
		chars: readonly string[],
		typoProb: number,
		charCare: Float64Array,
		lut: LayoutLut,
		u: () => number,
	): ExpandedToken[] {
		const tokens: ExpandedToken[] = [];
		const adjLut = lut.adj;
		const nsLut = lut.needsShift;
		const baseLut = lut.baseOrd;
		const n = chars.length;
		let i = 0;

		let invNegLogQ = 0;
		let nextSlip = n + 1;
		if (typoProb > 0) {
			invNegLogQ = -1.0 / Math.log(Math.max(1e-9, 1.0 - typoProb));
			nextSlip = Math.trunc(EXP1_LUT[lutIdx(u)] * invNegLogQ);
		}

		while (i < n) {
			const ch = chars[i];
			const o = ch.codePointAt(0) ?? 0;
			const cf = charCare[i];

			if (i >= nextSlip && o >= 32 && o <= 126) {
				nextSlip = i + 1 + Math.trunc(EXP1_LUT[lutIdx(u)] * invNegLogQ);
				const neighbors = adjLut[o];
				if (
					neighbors !== null &&
					((o >= 65 && o <= 90) || (o >= 97 && o <= 122))
				) {
					const roll = u();
					// 1. Adjacent letter transposition (~18%)
					if (roll < 0.18 && i + 1 < n) {
						const nxt = chars[i + 1];
						const on = nxt.codePointAt(0) ?? 0;
						if (
							on >= 32 &&
							on <= 126 &&
							((on >= 65 && on <= 90) || (on >= 97 && on <= 122)) &&
							baseLut[o] !== baseLut[on] &&
							(o >= 65 && o <= 90) === (on >= 65 && on <= 90)
						) {
							const cf2 = charCare[i + 1];
							tokens.push([nxt, on, nsLut[on] === 1, ROLE_NORMAL, cf2]);
							tokens.push([ch, o, nsLut[o] === 1, ROLE_NORMAL, cf]);
							tokens.push(["Backspace", -4, false, ROLE_BS_FIRST, cf]);
							tokens.push(["Backspace", -4, false, ROLE_BS_REPEAT, cf]);
							tokens.push([ch, o, nsLut[o] === 1, ROLE_RETYPE, cf]);
							tokens.push([nxt, on, nsLut[on] === 1, ROLE_NORMAL, cf2]);
							i += 2;
							if (nextSlip < i) {
								nextSlip = i + Math.trunc(EXP1_LUT[lutIdx(u)] * invNegLogQ);
							}
							continue;
						}
					}

					// 2. Accidental double-tap (~8%); guard against typoProb >= 0.99 layout probes (Fix #3)
					if (typoProb < 0.99 && roll < 0.26 && o >= 97 && o <= 122) {
						tokens.push([ch, o, false, ROLE_NORMAL, cf]);
						tokens.push([ch, o, false, ROLE_NORMAL, cf]);
						tokens.push(["Backspace", -4, false, ROLE_BS_FIRST, cf]);
						i += 1;
						continue;
					}

					// 3. Immediate (52%) or delayed multi-char (48%: 1..4 extra chars) adjacent slip
					let extra = 0;
					if (typoProb < 0.99) {
						const rLen = u();
						if (rLen < 0.52) extra = 0;
						else if (rLen < 0.8) extra = 1;
						else if (rLen < 0.91) extra = 2;
						else if (rLen < 0.97) extra = 3;
						else extra = 4;
					}

					let maxExtra = 0;
					while (maxExtra < extra && i + 1 + maxExtra < n) {
						const oc = chars[i + 1 + maxExtra].codePointAt(0) ?? 0;
						if (oc >= 32 && oc <= 126) maxExtra += 1;
						else break;
					}
					extra = maxExtra;

					let wrong =
						neighbors[Math.trunc(u() * neighbors.length) % neighbors.length];
					if (o >= 65 && o <= 90) wrong = wrong.toUpperCase();
					const ow = wrong.charCodeAt(0);

					tokens.push([wrong, ow, nsLut[ow] === 1, ROLE_NORMAL, cf]);
					for (let k = 1; k < 1 + extra; k++) {
						const ck = chars[i + k];
						const ock = ck.charCodeAt(0);
						tokens.push([
							ck,
							ock,
							nsLut[ock] === 1,
							ROLE_NORMAL,
							charCare[i + k],
						]);
					}
					for (let k = 0; k < 1 + extra; k++) {
						tokens.push([
							"Backspace",
							-4,
							false,
							k === 0 ? ROLE_BS_FIRST : ROLE_BS_REPEAT,
							cf,
						]);
					}
					tokens.push([ch, o, nsLut[o] === 1, ROLE_RETYPE, cf]);
					for (let k = 1; k < 1 + extra; k++) {
						const ck = chars[i + k];
						const ock = ck.charCodeAt(0);
						tokens.push([
							ck,
							ock,
							nsLut[ock] === 1,
							ROLE_NORMAL,
							charCare[i + k],
						]);
					}
					i += 1 + extra;
					if (nextSlip < i) {
						nextSlip = i + Math.trunc(EXP1_LUT[lutIdx(u)] * invNegLogQ);
					}
					continue;
				}
			} else if (i >= nextSlip) {
				nextSlip = i + 1 + Math.trunc(EXP1_LUT[lutIdx(u)] * invNegLogQ);
			}

			if (o >= 32 && o <= 126) {
				tokens.push([ch, o, nsLut[o] === 1, ROLE_NORMAL, cf]);
			} else if (ch === "\n" || ch === "\r") {
				tokens.push(["Enter", -2, false, ROLE_NORMAL, cf]);
			} else if (ch === "\t") {
				tokens.push(["Tab", -3, false, ROLE_NORMAL, cf]);
			} else {
				tokens.push([ch, -1, false, ROLE_NORMAL, cf]);
			}
			i += 1;
		}

		return tokens;
	}

	// ---- Keyboard Phase 2: 10-Finger Parallel Queue + Zatsiorsky Enslaving --

	generateTypingEvents(text: string, options: TypingOptions = {}): KeyEvent[] {
		if (!text) return [];

		const u = options.rng ?? this.u;
		const p = this.profile;
		const resolvedLayout =
			options.layout !== undefined && options.layout !== null
				? resolveKeyboardLayout(options.layout)
				: this.layout;
		const lut =
			resolvedLayout === this.layout ? this.lut : LAYOUT_LUTS[resolvedLayout];
		let fingerLut: Int32Array;
		if (resolvedLayout === this.layout) {
			fingerLut = this.fingerLut;
		} else {
			fingerLut = new Int32Array(lut.finger);
			fingerLut[32] = p.spaceThumb;
		}

		const baseLut = lut.baseOrd;
		const hybLut = lut.hybridAlt;
		const rowLut = lut.row;
		const kindLut = lut.kind;
		const distLut = lut.distLut;
		const fDwell = p.fingerDwell;
		const fSpeed = p.fingerSpeed;
		const rollover = options.rollover ?? true;

		const effTypoProb =
			options.typoProb === undefined
				? p.typoProb
				: Math.max(0, options.typoProb);
		const chars = Array.from(text);
		const charCare = computeCharCarefulness(chars);
		const tokens = this.expandTokens(chars, effTypoProb, charCare, lut, u);
		const nTok = tokens.length;
		if (nTok === 0) return [];

		const z0 = NORM_LUT[lutIdx(u)];
		const z1 = NORM_LUT[lutIdx(u)];
		const z2 = NORM_LUT[lutIdx(u)];
		const z3 = NORM_LUT[lutIdx(u)];
		const z4 = NORM_LUT[lutIdx(u)];
		const z5 = NORM_LUT[lutIdx(u)];
		const z6 = NORM_LUT[lutIdx(u)];

		const swDd = 0.8 * this.sessionDdWalk + 0.042 * z0;
		this.sessionDdWalk = clamp(swDd, -0.18, 0.18);
		const swH = 0.82 * this.sessionHWalk + 0.024 * z1;
		this.sessionHWalk = clamp(swH, -0.12, 0.12);

		const hasWpmOverride = options.wpm !== undefined && options.wpm > 0;
		const userDd = hasWpmOverride
			? 60000.0 / Math.max(15.0, (options.wpm as number) * 5.0)
			: p.baseDdMs;
		const trialDd = clamp(
			userDd * Math.exp(this.sessionDdWalk + p.trialDdDriftSigma * z2),
			hasWpmOverride ? 62.0 : 104.0,
			440.0,
		);
		const trialH = clamp(
			p.baseHMs * Math.exp(this.sessionHWalk + p.trialHDriftSigma * z3),
			54.0,
			200.0,
		);

		const zCog = 0.4 * p.zSpeed + 0.9165 * z4;
		const trialCogLoad = clamp(Math.exp(0.32 * zCog), 0.44, 2.55);

		let trialHesit = p.hesitationScale * trialCogLoad;
		if (options.thinkingPauseProb !== undefined) {
			trialHesit = Math.max(0, options.thinkingPauseProb) / 0.045;
		}
		const trialHHalfSig = 0.5 * p.hSqrtSigma * Math.exp(0.14 * z5);
		const trialSlope = 0.045 * z6 - 0.015;

		const arShPhi = p.arSharedPhi;
		const arShSig = p.arSharedSigma;
		const arHPhi = p.arHPhi;
		const arHSd = p.arHRelSd;
		const arHW = p.arHSharedW;
		let arShared =
			(arShSig / Math.sqrt(Math.max(0.05, 1 - arShPhi * arShPhi))) *
			NORM_LUT[lutIdx(u)];
		let arHRel =
			(arHSd / Math.sqrt(Math.max(0.05, 1 - arHPhi * arHPhi))) *
			NORM_LUT[lutIdx(u)];
		let inHesitate = false;

		const fingerLastUp = new Float64Array(10).fill(-1e9);
		const keyLastUp = new Map<number, number>();

		const ddFloor = p.ddFloorMs;
		const ddSig = p.ddMotorSigma;
		const cogRatio = p.cogExpRatio * (0.82 + 0.22 * trialCogLoad);
		const altMult = p.altHandMult;
		const shMult = p.shDdMult;
		const sfM = p.sfMult;
		const enslaveAmp = p.enslaveAmpMs;
		const sfTrav = p.sfTravelMs;
		const hybP = p.hybridAltProb;
		const hLingerP = p.hLingerProb;
		const logPauseBase = Math.log(Math.max(50.0, p.pauseMedianMs));
		const pauseSig = p.pauseSigma;
		const pauseThresh = 1.68 * trialDd;
		const spaceAfterMult = p.afterSpaceMult * (0.91 + 0.13 * trialCogLoad);
		const spaceCogMult = 1.2 + 0.68 * trialCogLoad;

		const shLeadBase = p.shiftLeadMs;
		const shPostDownMs = p.shiftPostDownMs;
		const shPostDownCv = p.shiftPostDownCv;
		const shContP = p.shiftContProb;
		const hAddStd = p.hAddStdMs * Math.exp(0.14 * z5);

		const hidPoll = p.hidPollMs;
		const hasHid = hidPoll > 0;
		const invHid = hasHid ? 1 / hidPoll : 0;
		const hidPhase = hasHid ? u() * hidPoll : 0;
		const osInt = p.osIntClock;

		const snap = (tRaw: number): number => {
			let tQ = tRaw;
			if (hasHid) {
				tQ = Math.trunc((tRaw + hidPhase) * invHid + 0.5) * hidPoll - hidPhase;
				tQ += (u() + u() + u() - 1.5) * 1.45;
			}
			if (tQ < 0) tQ = 0;
			return osInt
				? Math.trunc(tQ + 0.5) || 0
				: Number((Math.trunc(tQ * 10 + 0.5) * 0.1).toFixed(1)) || 0;
		};

		const events: KeyEvent[] = [];

		const sampleShiftLead = (isStart: boolean): number => {
			const z = NORM_LUT[lutIdx(u)];
			const scale = shLeadBase * (isStart ? 1.06 : 0.9);
			const core = scale * 0.68 * Math.exp(0.34 * z);
			let tail = scale * 0.42 * EXP1_LUT[lutIdx(u)];
			if (u() < 0.055) tail += 210.0 * EXP1_LUT[lutIdx(u)];
			const tot = core + tail;
			return tot < 24.0 ? 24.0 : tot > 1300.0 ? 1300.0 : tot;
		};

		let shiftHeld = false;
		let shiftRunLen = 0;
		let shiftLastCharDown = 0;
		let shiftLastCharDownQ = 0;

		const releaseShift = (nextDownGuard?: number): number => {
			const zP = NORM_LUT[lutIdx(u)];
			let postHold = shPostDownMs * Math.exp(shPostDownCv * zP);
			if (u() < 0.07) postHold += 26.0 * NORM_LUT[lutIdx(u)];
			if (postHold < 15.0) postHold = 15.0 + 7.0 * u();
			else if (postHold > 310.0) postHold = 310.0;
			let upT = snap(shiftLastCharDown + postHold);
			const minSafe = shiftLastCharDownQ + 6.0;
			if (upT < minSafe) upT = minSafe;
			if (nextDownGuard !== undefined && upT > nextDownGuard - 4.0) {
				if (nextDownGuard - 4.0 >= minSafe) {
					upT = snap(nextDownGuard - (5.0 + 3.0 * u()));
					if (upT < minSafe) upT = minSafe;
					if (upT >= nextDownGuard) upT = nextDownGuard - 1.0;
				}
			}
			events.push({ action: "up", key: "Shift", tMs: upT });
			shiftHeld = false;
			shiftRunLen = 0;
			return upT;
		};

		let [kI, cI, nsI, , cfI] = tokens[0];
		let curDownT: number;
		let curDownQ: number;
		if (cI !== -1 && nsI) {
			events.push({ action: "down", key: "Shift", tMs: 0 });
			shiftHeld = true;
			curDownT = sampleShiftLead(true);
			curDownQ = snap(curDownT);
			if (curDownQ <= 4.0) curDownQ = 8.0;
		} else {
			curDownT = 0;
			curDownQ = 0;
		}

		const classifyCode = (code: number): [number, number, number, number] => {
			if (code >= 32) {
				return [baseLut[code], fingerLut[code], rowLut[code], kindLut[code]];
			}
			if (code === -4) return [-4, 7, 0, 5];
			if (code === -2) return [-2, 7, 2, 6];
			if (code === -3) return [-3, 0, 1, 7];
			return [-1, 7, 2, 8];
		};

		let [bi, fi, ri, kiKind] = classifyCode(cI);
		const lastIdx = nTok - 1;
		const invLen = 1.0 / Math.max(10.0, nTok);
		let prevEmittedDown = -1.0;

		for (let idx = 0; idx < nTok; idx++) {
			if (cI === -1) {
				if (shiftHeld) {
					const shUp = releaseShift();
					if (curDownQ < shUp + 8.0) {
						curDownQ = shUp + 8.0;
						curDownT = curDownQ;
					}
				}
				events.push({ action: "text", key: kI, tMs: curDownQ });
				if (idx < lastIdx) {
					curDownT += Math.max(
						40.0,
						trialDd * Math.exp(0.22 * NORM_LUT[lutIdx(u)]),
					);
					curDownQ = snap(curDownT);
					[kI, cI, nsI, , cfI] = tokens[idx + 1];
					if (cI !== -1 && nsI && !shiftHeld) {
						const shD = curDownQ;
						events.push({ action: "down", key: "Shift", tMs: shD });
						shiftHeld = true;
						curDownT = shD + sampleShiftLead(false);
						curDownQ = snap(curDownT);
						if (curDownQ <= shD + 4.0) curDownQ = shD + 8.0;
					}
					[bi, fi, ri, kiKind] = classifyCode(cI);
				}
				continue;
			}

			if (curDownQ < prevEmittedDown + 2.0) {
				curDownQ = prevEmittedDown + 2.0;
				if (curDownT < curDownQ) curDownT = curDownQ;
			}
			prevEmittedDown = curDownQ;

			const zH = NORM_LUT[lutIdx(u)];
			if (idx > 0) {
				arShared = clamp(
					arShPhi * arShared + arShSig * NORM_LUT[lutIdx(u)],
					-0.5,
					0.5,
				);
				arHRel = clamp(
					arHPhi * arHRel + arHSd * NORM_LUT[lutIdx(u)],
					-0.32,
					0.32,
				);
			}

			let hm = fDwell[fi];
			if (kiKind === 5) hm *= 0.77;
			else if (kiKind === 6) hm *= 0.91;
			else if (kiKind === 3) hm *= 0.83;
			else if (kiKind === 0) hm *= 0.97;
			else if (kiKind === 4) hm *= 1.02;
			else if (kiKind === 2) hm *= 1.06;
			else if (ri === 1) hm *= 0.98;
			if (cfI > 0) hm *= 1.0 - 0.042 * cfI;

			const ax = arHW * arShared + arHRel;
			const hMeanI = trialH * hm * (1.0 + ax + 0.5 * ax * ax);
			let sq = 1.0 + trialHHalfSig * zH;
			if (sq < 0.48) sq = 0.48;
			let hRaw = hMeanI * sq * sq + hAddStd * zH;
			if (hRaw < 38.0) hRaw = 38.0 + 10.0 * u();
			else if (hRaw > 340.0) hRaw = 340.0;

			if (idx === lastIdx) {
				let upQ = snap(curDownT + hRaw);
				if (upQ <= curDownQ + 8.0)
					upQ = curDownQ + (hidPoll >= 7.0 ? 8.0 : 10.0);
				events.push({ action: "down", key: kI, tMs: curDownQ });
				events.push({ action: "up", key: kI, tMs: upQ });
				if (nsI) {
					shiftLastCharDown = curDownT;
					shiftLastCharDownQ = curDownQ;
				}
				break;
			}

			const [kN, cN, nsN, roleN, cfN] = tokens[idx + 1];
			const pairCare = cfI >= cfN ? cfI : cfN;
			let [bn, fn, rn, knKind] = classifyCode(cN);

			let sameKey = bi === bn && (cI >= 32 || cI < -1);
			const stdSameFinger = fi === fn && !sameKey && cI >= 32 && cN >= 32;
			let isHybrid2f = false;
			if (
				stdSameFinger &&
				kiKind === 1 &&
				knKind === 1 &&
				hybLut[cN] >= 0 &&
				u() < hybP
			) {
				fn = hybLut[cN];
				isHybrid2f = true;
			}

			const physSameFinger = fi === fn && !sameKey && cI >= 32 && cN >= 32;
			const hi = FINGER_HAND[fi];
			const hn = FINGER_HAND[fn];
			const sameHand = hi !== 0 && hi === hn;
			const altHand = hi !== 0 && hn !== 0 && hi !== hn;
			const rowDiff = Math.abs(ri - rn);

			if (sameKey && kiKind !== 4 && cI >= 32) {
				hRaw *= 0.8;
			}

			let mBio = 1.0;
			let cogMult = 1.0;
			let extraPause = 0.0;
			let hesitHazard = 0.032;

			if (roleN === ROLE_BS_FIRST) {
				mBio = 1.98;
				cogMult = 1.75;
				hesitHazard = 0.24;
				inHesitate = true;
			} else if (roleN === ROLE_BS_REPEAT) {
				mBio = 0.88;
				cogMult = 0.44;
				hesitHazard = 0.0;
				sameKey = true;
				inHesitate = false;
			} else if (roleN === ROLE_RETYPE) {
				mBio = 1.24;
				cogMult = 1.45;
				hesitHazard = 0.16;
				inHesitate = false;
			} else if (cN === -1) {
				mBio = 1.15;
				cogMult = 1.1;
			} else if (knKind === 4) {
				mBio = 0.87;
				cogMult = 0.68;
				hesitHazard = 0.025;
			} else if (kiKind === 4) {
				mBio = spaceAfterMult;
				cogMult = spaceCogMult;
				hesitHazard = 0.14;
			} else if (knKind === 6 || knKind === 7) {
				mBio = 1.36;
				cogMult = 1.24;
				hesitHazard = 0.09;
			} else {
				if (knKind === 3) {
					mBio = kiKind === 3 ? 1.12 : 1.46;
					cogMult = 1.38;
					hesitHazard = 0.14;
				} else if (knKind === 0) {
					mBio = 1.5;
					cogMult = 1.65;
					hesitHazard = 0.2;
				} else {
					if (sameKey) {
						mBio = 0.92;
						cogMult = 0.5;
						hesitHazard = 0.01;
					} else if (stdSameFinger) {
						const dAb = cI >= 32 && cN >= 32 ? distLut[(cI << 7) | cN] : 1.0;
						mBio = sfM + 0.048 * (dAb > 2.8 ? 2.8 : dAb);
						cogMult = 0.92;
						hesitHazard = 0.048;
					} else if (altHand) {
						mBio = altMult;
						cogMult = 0.88;
						hesitHazard = 0.028;
					} else if (sameHand) {
						const dAb = cI >= 32 && cN >= 32 ? distLut[(cI << 7) | cN] : 1.5;
						const dCap = dAb > 3.5 ? 3.5 : dAb;
						mBio = shMult * (0.93 + 0.045 * dCap);
						cogMult = 0.86;
						hesitHazard = 0.034;
					} else {
						mBio = 0.98;
					}

					if (
						!stdSameFinger &&
						!sameKey &&
						(kiKind === 1 || kiKind === 2) &&
						(knKind === 1 || knKind === 2)
					) {
						if (FLUENT_BIGRAMS_INT.has((bi << 8) | bn)) {
							mBio *= 0.92;
							hesitHazard *= 0.72;
						} else {
							mBio *= 1.04;
						}
					}

					if (kiKind === 0) {
						mBio *= 1.36;
						cogMult *= 1.28;
					} else if (kiKind === 3) {
						mBio *= 1.15;
					} else if (rowDiff >= 2 && !stdSameFinger) {
						mBio *= 1.1;
					}
				}

				if (nsI && !nsN) {
					mBio *= 1.4;
					cogMult *= 1.22;
				}
			}

			let effDdSig = ddSig;
			if (pairCare > 0 && roleN === ROLE_NORMAL) {
				mBio *= 1.0 + 0.085 * pairCare;
				effDdSig = ddSig * (1.0 - 0.07 * pairCare);
			}

			mBio *= 0.5 * (fSpeed[fi] + fSpeed[fn]);
			const progress = (idx + 1) * invLen;
			let slopeTerm = 0;
			if (nTok >= 10) {
				slopeTerm =
					-0.012 * (progress - 0.5) + trialSlope * (progress - 0.5) * 0.5;
			}

			if (hesitHazard > 0) {
				let effHaz = hesitHazard * trialHesit * (inHesitate ? 1.45 : 1.0);
				if (effHaz > 0.45) effHaz = 0.45;
				if (u() < effHaz) {
					inHesitate = true;
					const pShift = kiKind === 4 || knKind === 0 ? 0.16 : -0.18;
					const pMs = Math.exp(
						logPauseBase + pShift + pauseSig * NORM_LUT[lutIdx(u)],
					);
					extraPause = clamp(pMs, 45.0, 2400.0);
				} else {
					inHesitate = false;
				}
			}

			const zDd = NORM_LUT[lutIdx(u)];
			const muDd = trialDd * mBio * Math.exp(arShared + slopeTerm);
			let motorCore = muDd * 0.76 - ddFloor;
			if (motorCore < 14.0) motorCore = 14.0;
			const motorDd = ddFloor + motorCore * Math.exp(effDdSig * zDd);
			const cogDd = muDd * cogRatio * cogMult * EXP1_LUT[lutIdx(u)];
			let dd = motorDd + cogDd + extraPause;

			if (!rollover) {
				const nrMin = hRaw + 16.0 + 22.0 * EXP1_LUT[lutIdx(u)];
				if (dd < nrMin) dd = nrMin;
			} else if (sameKey) {
				const rebound = clamp(
					38.0 * Math.exp(0.26 * NORM_LUT[lutIdx(u)]),
					15.0,
					130.0,
				);
				if (dd < hRaw + rebound) dd = hRaw + rebound;
			} else if (physSameFinger) {
				const dAb = cI >= 32 && cN >= 32 ? distLut[(cI << 7) | cN] : 1.0;
				const travel = clamp(
					sfTrav *
						(0.58 + 0.36 * (dAb > 0.8 ? dAb : 0.8)) *
						Math.exp(0.24 * NORM_LUT[lutIdx(u)]),
					12.0,
					165.0,
				);
				if (dd < hRaw + travel) dd = hRaw + travel;
			}

			if (roleN === ROLE_BS_FIRST) {
				const bsMin = hRaw + 28.0 * Math.exp(0.28 * NORM_LUT[lutIdx(u)]);
				if (dd < bsMin) dd = bsMin;
			}

			dd = clamp(dd, 24.0, 2500.0);

			const repressShift =
				shiftHeld && shiftRunLen >= 3 && cN !== -1 && nsN && u() > shContP;
			const enteringShift = cN !== -1 && nsN && (!shiftHeld || repressShift);
			const exitingShift = cN !== -1 && shiftHeld && (!nsN || repressShift);

			let shiftDownT = 0;
			let nextDownT: number;
			if (enteringShift && !repressShift) {
				const lead = sampleShiftLead(false);
				let toShiftDd: number;
				if (stdSameFinger) {
					toShiftDd = Math.max(hRaw + 32.0, dd * 0.88 - lead * 0.14);
				} else {
					toShiftDd = dd * (kiKind === 4 ? 0.72 : 0.88);
					if ((kiKind === 3 || kiKind === 0) && toShiftDd < hRaw + 14.0) {
						toShiftDd = hRaw + 14.0;
					}
				}
				toShiftDd = clamp(toShiftDd, 26.0, 1750.0);
				shiftDownT = curDownT + toShiftDd;
				nextDownT = shiftDownT + lead;
			} else {
				nextDownT = curDownT + dd;
			}

			const priorUpN = cN >= 32 || cN < -1 ? keyLastUp.get(bn) : undefined;
			if (priorUpN !== undefined && nextDownT <= priorUpN + 10.0) {
				const bump = priorUpN + 10.0 + 8.0 * u() - nextDownT;
				nextDownT += bump;
				if (enteringShift && !repressShift) shiftDownT += bump;
			}
			const fUpN = fingerLastUp[fn];
			if (fUpN > -1e8 && fn !== fi && nextDownT <= fUpN + 8.0) {
				const bump = fUpN + 8.0 + 6.0 * u() - nextDownT;
				nextDownT += bump;
				if (enteringShift && !repressShift) shiftDownT += bump;
			}

			const effDd = nextDownT - curDownT;
			let hI = hRaw;
			if (
				rollover &&
				!sameKey &&
				!enteringShift &&
				!exitingShift &&
				roleN !== ROLE_BS_FIRST
			) {
				if ((sameHand && !physSameFinger) || isHybrid2f) {
					const gap = effDd - hRaw;
					if (gap > -90.0 && gap < 100.0) {
						const zG = (gap + 10.0) / 34.0;
						const effEns = enslaveAmp * (1.0 - 0.1 * pairCare);
						const ensJit = 1.0 + 0.16 * ((u() + u() - 1.0) * 1.732);
						hI = hRaw + effEns * Math.exp(-0.5 * zG * zG) * ensJit;
					}
				} else if (knKind === 4 && cI >= 32 && kiKind !== 4) {
					const gap = effDd - hRaw;
					if (gap > -75.0 && gap < 80.0) {
						const zG = (gap + 10.0) / 32.0;
						hI = hRaw + 0.38 * enslaveAmp * Math.exp(-0.5 * zG * zG);
					}
				}
			}

			if (effDd > pauseThresh) {
				hI *= 1.0 + 0.034 * (1.0 - pairCare);
				if (u() < hLingerP * (1.0 - 0.65 * pairCare)) {
					let eDraw = EXP1_LUT[lutIdx(u)];
					if (eDraw > 2.4) eDraw = 2.4;
					hI += 0.58 * trialH * eDraw;
				}
			} else if (pairCare < 0.5 && u() < 0.005) {
				let eDraw = EXP1_LUT[lutIdx(u)];
				if (eDraw > 2.2) eDraw = 2.2;
				hI += 0.52 * trialH * eDraw;
			}
			if (hI > 360.0) hI = 360.0;

			let upQ = snap(curDownT + hI);
			if (upQ <= curDownQ + 8.0) upQ = curDownQ + (hidPoll >= 7.0 ? 8.0 : 10.0);
			if (upQ > fingerLastUp[fi]) fingerLastUp[fi] = upQ;
			if (cI >= 32 || cI < -1) {
				const oldKu = keyLastUp.get(bi);
				if (oldKu === undefined || upQ > oldKu) keyLastUp.set(bi, upQ);
			}

			events.push({ action: "down", key: kI, tMs: curDownQ });
			events.push({ action: "up", key: kI, tMs: upQ });

			if (nsI) {
				shiftRunLen += 1;
				shiftLastCharDown = curDownT;
				shiftLastCharDownQ = curDownQ;
			}

			let nextDownQ = snap(nextDownT);
			if ((sameKey || !rollover) && nextDownQ <= upQ + 6.0) {
				nextDownQ = upQ + (hidPoll >= 7.0 ? 8.0 : 10.0);
				if (nextDownT < nextDownQ) nextDownT = nextDownQ;
			}
			if (priorUpN !== undefined && nextDownQ <= priorUpN + 4.0) {
				nextDownQ = priorUpN + 8.0;
				if (nextDownT < nextDownQ) nextDownT = nextDownQ;
			}

			if (exitingShift) {
				const shUp = releaseShift(repressShift ? undefined : nextDownQ);
				if (repressShift) {
					const lead = sampleShiftLead(false);
					let shDQ = snap(shUp + 18.0 + 18.0 * u());
					if (shDQ <= shUp + 6.0) shDQ = shUp + 8.0;
					nextDownT = Math.max(nextDownT, shDQ + lead);
					nextDownQ = snap(nextDownT);
					if (nextDownQ <= shDQ + 6.0) nextDownQ = shDQ + 8.0;
					events.push({ action: "down", key: "Shift", tMs: shDQ });
					shiftHeld = true;
					shiftRunLen = 0;
				} else if (nextDownQ < shUp + 4.0) {
					nextDownQ = shUp + (hidPoll >= 7.0 ? 8.0 : 5.0);
					if (nextDownT < nextDownQ) nextDownT = nextDownQ;
				}
			} else if (enteringShift) {
				let shDQ = snap(shiftDownT);
				if (shDQ <= curDownQ + 2.0) {
					shDQ = curDownQ + (hidPoll >= 7.0 ? 8.0 : 6.0);
				}
				if (nextDownQ <= shDQ + 6.0) {
					nextDownQ = shDQ + (hidPoll >= 7.0 ? 8.0 : 12.0);
					if (nextDownT < nextDownQ) nextDownT = nextDownQ;
				}
				events.push({ action: "down", key: "Shift", tMs: shDQ });
				shiftHeld = true;
			}

			curDownT = nextDownT;
			curDownQ = nextDownQ;
			kI = kN;
			cI = cN;
			nsI = nsN;
			cfI = cfN;
			bi = bn;
			fi = fn;
			ri = rn;
			kiKind = knKind;
		}

		if (shiftHeld) releaseShift();

		events.sort((a, b) => a.tMs - b.tMs);
		return events;
	}

	generateTypingPlan(text: string, options: TypingOptions = {}): TypingStep[] {
		const events = this.generateTypingEvents(text, options);
		const downs = new Map<string, number[]>();
		const records: Array<[string, number, number]> = [];
		for (const ev of events) {
			if (ev.key === "Shift") continue;
			if (ev.action === "down") {
				const list = downs.get(ev.key);
				if (list) list.push(ev.tMs);
				else downs.set(ev.key, [ev.tMs]);
			} else if (ev.action === "up") {
				const st = downs.get(ev.key);
				if (st && st.length > 0) {
					const dT = st.shift() as number;
					records.push([ev.key, dT, Math.max(dT + 1.0, ev.tMs)]);
				}
			} else if (ev.action === "text") {
				records.push([ev.key, ev.tMs, ev.tMs + 80.0]);
			}
		}

		records.sort((a, b) => a[1] - b[1]);
		const steps: TypingStep[] = [];
		let prevUp = 0;
		for (let idx = 0; idx < records.length; idx++) {
			const [k, dT, uT] = records[idx];
			const ch = k === "Enter" ? "\n" : k === "Tab" ? "\t" : k;
			const hold = round3(uT - dT);
			const ud = idx === 0 ? dT : dT - prevUp;
			const overlap = ud < 0 ? round3(-ud) : 0;
			const flight = round3(Math.max(0, ud));
			steps.push({
				char: ch,
				flightMs: flight,
				holdMs: hold,
				isBackspace: k === "Backspace",
				overlapMs: overlap,
				isPause: ud > 250.0,
			});
			prevUp = uT;
		}
		return steps;
	}

	generateKeyPressEvents(key: string, rng?: () => number): KeyEvent[] {
		const u = rng ?? this.u;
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

		const modLeadAnchor = clamp(this.profile.shiftLeadMs * 0.22, 22.0, 42.0);
		const holdBase = SPECIAL_HOLD_KEYS.has(main)
			? this.profile.baseHMs * 1.08
			: this.profile.baseHMs * 0.92;

		const events: KeyEvent[] = [];
		let t = 0;
		for (const mod of modifiers) {
			events.push({ action: "down", key: mod, tMs: round3(t) });
			t += clamp(Math.exp(gauss(u, Math.log(modLeadAnchor), 0.25)), 18.0, 56.0);
		}

		events.push({ action: "down", key: main, tMs: round3(t) });
		const holdMs = clamp(
			Math.exp(gauss(u, Math.log(clamp(holdBase, 55.0, 140.0)), 0.22)),
			38.0,
			175.0,
		);
		t += holdMs;
		events.push({ action: "up", key: main, tMs: round3(t) });

		for (let i = modifiers.length - 1; i >= 0; i--) {
			t += clamp(Math.exp(gauss(u, Math.log(24.0), 0.26)), 14.0, 48.0);
			events.push({ action: "up", key: modifiers[i], tMs: round3(t) });
		}
		return events;
	}
}

// ---- Module-level stateless helpers (backward-compatible API) --------------

export function generateTrajectory(
	start: Vec2,
	end: Vec2,
	options: TrajectoryOptions = {},
): TrajectoryStep[] {
	const u = options.rng ?? Math.random;
	return new NeuromotorSession({ rng: u }).generateTrajectory(start, end, {
		...options,
		rng: u,
	});
}

export function sampleClickTimings(rng: () => number = Math.random): {
	settleMs: number;
	holdMs: number;
} {
	return new NeuromotorSession({ rng }).sampleClickTimings(rng);
}

export function sampleClickDrift(rng: () => number = Math.random): {
	dx: number;
	dy: number;
} {
	return new NeuromotorSession({ rng }).sampleClickDrift(rng);
}

export function sampleDoubleClickGap(rng: () => number = Math.random): number {
	return new NeuromotorSession({ rng }).sampleDoubleClickGap(rng);
}

export function sampleDragTimings(
	rng: () => number = Math.random,
): DragTimings {
	return new NeuromotorSession({ rng }).sampleDragTimings(rng);
}

export function generateScrollSteps(
	dx: number,
	dy: number,
	rng: () => number = Math.random,
	durationScale = 1,
	os?: string,
	_options?: ScrollOptions,
): ScrollStep[] {
	return new NeuromotorSession({ rng }).generateScrollSteps(dx, dy, {
		rng,
		durationScale,
		os,
	});
}

export function generateTypingEvents(
	text: string,
	options: TypingOptions = {},
): KeyEvent[] {
	const u = options.rng ?? Math.random;
	return new NeuromotorSession({
		rng: u,
		layout: options.layout,
	}).generateTypingEvents(text, { ...options, rng: u });
}

export function generateTypingPlan(
	text: string,
	wpm?: number,
	typoProb?: number,
	rng: () => number = Math.random,
	layout?: string | null,
	options?: { thinkingPauseProb?: number; rollover?: boolean },
): TypingStep[] {
	return new NeuromotorSession({ rng, layout }).generateTypingPlan(text, {
		wpm,
		typoProb,
		rng,
		layout,
		rollover: options?.rollover,
		thinkingPauseProb: options?.thinkingPauseProb,
	});
}

/**
 * Compile a `TypingStep[]` plan into an ordered causal `KeyEvent[]` timeline.
 */
export function planToTypingEvents(
	plan: readonly TypingStep[],
	rng: () => number = Math.random,
): KeyEvent[] {
	interface ScheduledEvent extends KeyEvent {
		seq: number;
	}
	const rawEvents: ScheduledEvent[] = [];
	let seq = 0;
	const emit = (action: "down" | "up" | "text", key: string, tMs: number) => {
		rawEvents.push({ action, key, tMs, seq: seq++ });
	};

	let shiftHeld = false;
	let lastShiftedDown = 0;
	let lastKeyDown = -Infinity;
	let lastKeyUp = 0;
	let lastCursorT = 0;
	const keyReleaseAt = new Map<string, number>();

	const releaseShift = () => {
		if (!shiftHeld) return;
		const postDown = clamp(Math.exp(gauss(rng, Math.log(84), 0.3)), 18, 260);
		const shiftUpT = Math.max(lastShiftedDown + postDown, lastCursorT + 6);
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
			const lead = 24 + 42 * rng();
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
		if (needsShift) lastShiftedDown = keyDownT;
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

export function generateKeyPressEvents(
	key: string,
	rng: () => number = Math.random,
): KeyEvent[] {
	return new NeuromotorSession({ rng }).generateKeyPressEvents(key, rng);
}
