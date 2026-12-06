/**
 * Pure-TypeScript neuromotor motion generator for Crimson's native OS pointer backend.
 *
 * Synthesizes composite human aiming reaches using Flash & Hogan minimum-jerk
 * submovements (1 primary ballistic + 1-3 corrective), shallow arc curvature,
 * band-limited AR(1)/OU colored physiological tremor, slow correlated OU drift,
 * Fitts's Law timing, optional overshoot with corrective return, variable
 * HID-like cadence, pre-press stillness, press hold durations, and
 * multi-monitor virtual desktop math.
 */

import {
	directionalTargetWidth,
	fittsDurationMs,
	minimumJerk,
	sampleTargetPoint as neuromotorSampleTargetPoint,
} from "../neuromotor.js";

export interface Point2D {
	x: number;
	y: number;
}

export interface TargetBox {
	x: number;
	y: number;
	width: number;
	height: number;
}

export interface VirtualDesktopBounds {
	left: number;
	top: number;
	width: number;
	height: number;
}

export type PointerActionKind = "move" | "down" | "up";

export type MouseButton = "left" | "right" | "middle";

export interface TrajectorySample {
	x: number;
	y: number;
	tMs: number;
	action: PointerActionKind;
	button?: MouseButton;
}

export interface TrajectoryMetrics {
	pathLength: number;
	peakSpeed: number;
	durationMs: number;
	submovementCount: number;
	overshootCount: number;
	stillnessMs: number;
	pressHoldMs: number;
	sampleCount: number;
}

export interface TrajectoryOptions {
	start: Point2D;
	target: Point2D | TargetBox;
	click?: boolean;
	button?: MouseButton;
	clickCount?: number;
	overshootProb?: number;
	seed?: number;
	bounds?: VirtualDesktopBounds;
}

export interface GeneratedTrajectory {
	samples: TrajectorySample[];
	endpoint: Point2D;
	metrics: TrajectoryMetrics;
}

interface SubmovementSpec {
	startMs: number;
	durationMs: number;
	dx: number;
	dy: number;
}

const DEFAULT_OVERSHOOT_PROB = 0.18;
const NORMAL_DT_MIN_MS = 4;
const NORMAL_DT_MAX_MS = 12;
const GAP_DT_MIN_MS = 14;
const GAP_DT_MAX_MS = 26;
const STILLNESS_MIN_MS = 80;
const STILLNESS_MAX_MS = 250;
const PRESS_HOLD_MIN_MS = 55;
const PRESS_HOLD_MAX_MS = 160;

/**
 * SplitMix32 deterministic PRNG so sequential integer seeds produce uncorrelated streams.
 */
function createSeededRng(seed: number): () => number {
	let state = (seed | 0) ^ 0x9e3779b9;
	return () => {
		state = (state + 0x6d2b79f5) | 0;
		let t = Math.imul(state ^ (state >>> 15), 1 | state);
		t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
}

function gaussian(rng: () => number, mean = 0, std = 1): number {
	const u1 = Math.max(1e-12, Math.min(1 - 1e-12, rng()));
	const u2 = rng();
	const z = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
	return mean + std * z;
}

function clamp(value: number, min: number, max: number): number {
	return Math.max(min, Math.min(max, value));
}

function round3(value: number): number {
	return Number(value.toFixed(3));
}

function isTargetBox(target: Point2D | TargetBox): target is TargetBox {
	return (
		"width" in target &&
		"height" in target &&
		typeof target.width === "number" &&
		typeof target.height === "number"
	);
}

function clampToBounds(point: Point2D, bounds?: VirtualDesktopBounds): Point2D {
	if (!bounds || bounds.width <= 0 || bounds.height <= 0) {
		return { x: round3(point.x), y: round3(point.y) };
	}
	const maxX = bounds.left + Math.max(0, bounds.width - 1);
	const maxY = bounds.top + Math.max(0, bounds.height - 1);
	return {
		x: round3(clamp(point.x, bounds.left, maxX)),
		y: round3(clamp(point.y, bounds.top, maxY)),
	};
}

function clampToBoxInterior(point: Point2D, box: TargetBox): Point2D {
	if (box.width <= 0 || box.height <= 0) {
		return { x: round3(box.x), y: round3(box.y) };
	}
	const padX = Math.min(box.width * 0.1, 2);
	const padY = Math.min(box.height * 0.1, 2);
	const minX = box.x + padX;
	const maxX = box.x + box.width - padX;
	const minY = box.y + padY;
	const maxY = box.y + box.height - padY;
	return {
		x: round3(
			minX <= maxX ? clamp(point.x, minX, maxX) : box.x + box.width / 2,
		),
		y: round3(
			minY <= maxY ? clamp(point.y, minY, maxY) : box.y + box.height / 2,
		),
	};
}

/**
 * Sample an interior landing coordinate inside `box` using a truncated Gaussian
 * with interior margin, strictly avoiding the exact geometric center.
 * Delegates to the shared neuromotor implementation for standard targets.
 */
export function sampleTargetPoint(
	box: TargetBox,
	rng: () => number = Math.random,
): Point2D {
	if (box.width <= 0 || box.height <= 0) {
		return { x: round3(box.x), y: round3(box.y) };
	}
	if (box.width >= 1 && box.height >= 1) {
		const pt = neuromotorSampleTargetPoint(box, rng);
		return { x: round3(pt.x), y: round3(pt.y) };
	}
	// Sub-pixel box fallback: keep strictly inside (box.x, box.x + width) and off center.
	const maxDx = box.width * 0.35;
	const maxDy = box.height * 0.35;
	const signX = rng() < 0.5 ? -1 : 1;
	const signY = rng() < 0.5 ? -1 : 1;
	const dx = signX * maxDx * (0.35 + 0.65 * rng());
	const dy = signY * maxDy * (0.35 + 0.65 * rng());
	return {
		x: round3(box.x + box.width * 0.5 + dx),
		y: round3(box.y + box.height * 0.5 + dy),
	};
}

/**
 * Map a physical virtual-desktop pixel coordinate (supporting negative multi-monitor
 * origins) into Win32 `SendInput` `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK`
 * integer space `[0, 65535]`.
 */
export function normalizeVirtualDesktopCoord(
	x: number,
	y: number,
	bounds: VirtualDesktopBounds,
): { nx: number; ny: number } {
	const spanX = Math.max(0, bounds.width - 1);
	const spanY = Math.max(0, bounds.height - 1);
	const clampedX = clamp(x, bounds.left, bounds.left + spanX);
	const clampedY = clamp(y, bounds.top, bounds.top + spanY);

	const nx =
		spanX > 0
			? clamp(Math.round(((clampedX - bounds.left) * 65535) / spanX), 0, 65535)
			: 0;
	const ny =
		spanY > 0
			? clamp(Math.round(((clampedY - bounds.top) * 65535) / spanY), 0, 65535)
			: 0;

	return { nx, ny };
}

/**
 * Compute kinematic summary metrics from a generated sample sequence.
 * `peakSpeed` is reported in pixels per second (`px/s`).
 */
export function computeTrajectoryMetrics(
	samples: TrajectorySample[],
	meta: {
		submovementCount: number;
		overshootCount: number;
		stillnessMs: number;
		pressHoldMs: number;
	},
): TrajectoryMetrics {
	let pathLength = 0;
	let peakSpeed = 0;

	for (let i = 1; i < samples.length; i++) {
		const prev = samples[i - 1];
		const curr = samples[i];
		const segDist = Math.hypot(curr.x - prev.x, curr.y - prev.y);
		pathLength += segDist;
		const dtSec = (curr.tMs - prev.tMs) / 1000;
		if (dtSec > 0) {
			const speed = segDist / dtSec;
			if (speed > peakSpeed) {
				peakSpeed = speed;
			}
		}
	}

	const durationMs =
		samples.length >= 2 ? samples[samples.length - 1].tMs - samples[0].tMs : 0;

	return {
		pathLength: round3(pathLength),
		peakSpeed: round3(peakSpeed),
		durationMs: round3(durationMs),
		submovementCount: meta.submovementCount,
		overshootCount: meta.overshootCount,
		stillnessMs: round3(meta.stillnessMs),
		pressHoldMs: round3(meta.pressHoldMs),
		sampleCount: samples.length,
	};
}

interface CadenceState {
	baseMs: number;
	phase: number;
	stepsSinceGap: number;
}

function nextCadenceIntervalMs(
	rng: () => number,
	state: CadenceState,
	allowGap: boolean,
): number {
	if (
		allowGap &&
		state.stepsSinceGap >= 6 &&
		(rng() < 0.1 || state.stepsSinceGap >= 18)
	) {
		state.stepsSinceGap = 0;
		const gap =
			GAP_DT_MIN_MS +
			(GAP_DT_MAX_MS - GAP_DT_MIN_MS) * (0.35 * rng() + 0.65 * rng());
		return round3(clamp(gap, GAP_DT_MIN_MS, GAP_DT_MAX_MS));
	}

	state.stepsSinceGap += 1;
	state.phase = 0.55 * state.phase + gaussian(rng, 0, 0.72);
	const jitter = (rng() - 0.5) * 1.4;
	const dt = clamp(
		state.baseMs + state.phase + jitter,
		NORMAL_DT_MIN_MS,
		NORMAL_DT_MAX_MS,
	);
	return round3(dt);
}

function buildMoveTimestamps(
	targetDurationMs: number,
	rng: () => number,
	cadence: CadenceState,
): number[] {
	const timestamps: number[] = [0];
	let tMs = 0;
	const minTarget = Math.max(24, targetDurationMs);

	while (tMs < minTarget) {
		const dt = nextCadenceIntervalMs(rng, cadence, true);
		tMs = round3(tMs + dt);
		timestamps.push(tMs);
	}

	return timestamps;
}

function pickCorrectiveCount(
	dist: number,
	willOvershoot: boolean,
	rng: () => number,
): number {
	const r = rng();
	if (willOvershoot) {
		if (r < 0.48) return 1;
		if (r < 0.85) return 2;
		return 3;
	}
	if (dist > 350) {
		if (r < 0.35) return 1;
		if (r < 0.78) return 2;
		return 3;
	}
	if (r < 0.52) return 1;
	if (r < 0.86) return 2;
	return 3;
}

function buildSubmovements(
	dx: number,
	dy: number,
	dist: number,
	ux: number,
	uy: number,
	nx: number,
	ny: number,
	totalMoveMs: number,
	willOvershoot: boolean,
	correctiveCount: number,
	targetBox: TargetBox | null,
	rng: () => number,
): { submovements: SubmovementSpec[]; primaryDurationMs: number } {
	const submovements: SubmovementSpec[] = [];

	if (willOvershoot) {
		// Primary ballistic stroke shoots past endpoint, followed by a brief pause
		// and 1-3 corrective submovements homing back into the target.
		const primaryDurationMs = totalMoveMs * (0.56 + 0.08 * rng());
		const pauseMs = clamp(24 + 34 * rng(), 20, totalMoveMs * 0.14);
		const returnStartMs = Math.min(
			totalMoveMs * 0.76,
			primaryDurationMs + pauseMs,
		);
		const returnWindowMs = Math.max(24, totalMoveMs - returnStartMs);

		let overshootAlong = clamp(dist * (0.045 + 0.065 * rng()), 6, 38);
		if (targetBox) {
			// Ensure overshoot reaches past typical button edges along the approach axis.
			const halfExtent =
				0.5 *
				(Math.abs(ux) * targetBox.width + Math.abs(uy) * targetBox.height);
			if (halfExtent < 28) {
				overshootAlong = Math.min(
					44,
					Math.max(overshootAlong, halfExtent + 3 + 5 * rng()),
				);
			}
		}
		const lateralSign = rng() < 0.5 ? -1 : 1;
		const overshootLat = lateralSign * clamp(dist * 0.012 * rng(), 1, 7);

		const primaryDx = dx + ux * overshootAlong + nx * overshootLat;
		const primaryDy = dy + uy * overshootAlong + ny * overshootLat;
		submovements.push({
			startMs: 0,
			durationMs: primaryDurationMs,
			dx: primaryDx,
			dy: primaryDy,
		});

		let remDx = dx - primaryDx;
		let remDy = dy - primaryDy;

		for (let i = 0; i < correctiveCount; i++) {
			const isLast = i === correctiveCount - 1;
			const frac = isLast ? 1 : 0.66 + 0.18 * rng();
			const latNudge = isLast
				? 0
				: (rng() - 0.5) * Math.min(3, Math.hypot(remDx, remDy) * 0.15);
			const stepDx = isLast ? remDx : remDx * frac + nx * latNudge;
			const stepDy = isLast ? remDy : remDy * frac + ny * latNudge;
			remDx -= stepDx;
			remDy -= stepDy;

			const offsetFrac = i === 0 ? 0 : (i / correctiveCount) * 0.45;
			const startMs = returnStartMs + returnWindowMs * offsetFrac;
			const endMs = isLast
				? totalMoveMs
				: returnStartMs +
					returnWindowMs * Math.min(0.95, offsetFrac + 0.65 + 0.2 * rng());

			submovements.push({
				startMs,
				durationMs: Math.max(12, endMs - startMs),
				dx: stepDx,
				dy: stepDy,
			});
		}

		return { submovements, primaryDurationMs };
	}

	// Non-overshoot composite reach: primary ballistic submovement carries 85-94%
	// of the reach; 1-3 overlapping corrective minimum-jerk submovements close the rest.
	const primaryDurationMs = totalMoveMs * (0.68 + 0.1 * rng());
	const primaryFrac = dist >= 1 ? 0.85 + 0.09 * rng() : 0.7;
	const latError = dist >= 1 ? (rng() - 0.5) * Math.min(12, dist * 0.04) : 0;

	const primaryDx = dx * primaryFrac + nx * latError;
	const primaryDy = dy * primaryFrac + ny * latError;
	submovements.push({
		startMs: 0,
		durationMs: primaryDurationMs,
		dx: primaryDx,
		dy: primaryDy,
	});

	let remDx = dx - primaryDx;
	let remDy = dy - primaryDy;

	const corrBaseStart = totalMoveMs * (0.52 + 0.1 * rng());
	const corrSpan = Math.max(18, totalMoveMs - corrBaseStart);

	for (let i = 0; i < correctiveCount; i++) {
		const isLast = i === correctiveCount - 1;
		const frac = isLast ? 1 : 0.62 + 0.2 * rng();
		const stepDx = isLast ? remDx : remDx * frac;
		const stepDy = isLast ? remDy : remDy * frac;
		remDx -= stepDx;
		remDy -= stepDy;

		const startFrac = (i / correctiveCount) * 0.45;
		const startMs = corrBaseStart + corrSpan * startFrac;
		const endMs = isLast
			? totalMoveMs
			: corrBaseStart + corrSpan * Math.min(0.94, startFrac + 0.65);

		submovements.push({
			startMs,
			durationMs: Math.max(12, endMs - startMs),
			dx: stepDx,
			dy: stepDy,
		});
	}

	return { submovements, primaryDurationMs };
}

function sampleStillnessDurationMs(rng: () => number): number {
	const raw = Math.exp(gaussian(rng, Math.log(135), 0.26));
	return round3(clamp(raw, STILLNESS_MIN_MS + 6, STILLNESS_MAX_MS - 12));
}

function samplePressHoldMs(rng: () => number): number {
	const raw = Math.exp(gaussian(rng, Math.log(92), 0.24));
	return round3(clamp(raw, PRESS_HOLD_MIN_MS, PRESS_HOLD_MAX_MS));
}

/**
 * Generate a complete neuromotor pointer trajectory from `start` to `target`,
 * optionally ending with pre-press stillness and one or more mouse clicks.
 */
export function generatePointerTrajectory(
	options: TrajectoryOptions,
): GeneratedTrajectory {
	const rng =
		options.seed !== undefined ? createSeededRng(options.seed) : Math.random;
	const bounds = options.bounds;
	const start = clampToBounds(options.start, bounds);
	const targetBox = isTargetBox(options.target) ? options.target : null;

	const rawEndpoint = targetBox
		? sampleTargetPoint(targetBox, rng)
		: { x: options.target.x, y: options.target.y };
	let endpoint = clampToBounds(rawEndpoint, bounds);

	const dx = endpoint.x - start.x;
	const dy = endpoint.y - start.y;
	const dist = Math.hypot(dx, dy);
	const ux = dist > 1e-6 ? dx / dist : 1;
	const uy = dist > 1e-6 ? dy / dist : 0;
	const nx = -uy;
	const ny = ux;

	// Effective target width along approach direction for Fitts's Law.
	const targetWidth = targetBox
		? directionalTargetWidth(targetBox, ux, uy)
		: 36;

	const overshootProb = clamp(
		options.overshootProb ?? DEFAULT_OVERSHOOT_PROB,
		0,
		1,
	);
	const willOvershoot = dist > 10 && rng() < overshootProb;
	const overshootCount = willOvershoot ? 1 : 0;
	const correctiveCount = pickCorrectiveCount(dist, willOvershoot, rng);
	const submovementCount = 1 + correctiveCount;

	// Fitts's Law total reach duration (overshoot adds brief pause + return overhead).
	const baseFittsMs = fittsDurationMs(dist, targetWidth, rng);
	const plannedMoveMs = willOvershoot
		? baseFittsMs * (1.16 + 0.1 * rng())
		: baseFittsMs;

	const cadence: CadenceState = {
		baseMs: 6.4 + 2.8 * rng(),
		phase: 0,
		stepsSinceGap: 0,
	};
	const moveTimestamps = buildMoveTimestamps(plannedMoveMs, rng, cadence);
	const totalMoveMs = moveTimestamps[moveTimestamps.length - 1];

	const { submovements, primaryDurationMs } = buildSubmovements(
		dx,
		dy,
		dist,
		ux,
		uy,
		nx,
		ny,
		totalMoveMs,
		willOvershoot,
		correctiveCount,
		targetBox,
		rng,
	);

	// Shallow arc curvature parameters (perpendicular smooth bell envelope).
	const arcSign = rng() < 0.5 ? 1 : -1;
	const arcAmp =
		dist > 4 ? arcSign * Math.min(48, dist * (0.025 + 0.075 * rng())) : 0;
	const arcSkew = 0.85 + 0.3 * rng();

	// Band-limited AR(1)/OU colored physiological tremor (zero narrowband FFT
	// spectral peak) paired with slow correlated OU drift.
	const tremorScale = clamp(dist / 80, 0.2, 1);
	const tremorTauMs = 24 + 16 * rng();
	const tremorSigmaX = (0.24 + 0.3 * rng()) * tremorScale;
	const tremorSigmaY = (0.24 + 0.3 * rng()) * tremorScale;
	let tremorX = 0;
	let tremorY = 0;

	const ouTauMs = 150 + 90 * rng();
	const ouSigma = (0.65 + 0.55 * rng()) * tremorScale;
	let ouX = 0;
	let ouY = 0;

	const samples: TrajectorySample[] = [];

	for (let i = 0; i < moveTimestamps.length; i++) {
		const tMs = moveTimestamps[i];
		const dtMs = i > 0 ? tMs - moveTimestamps[i - 1] : 0;

		if (i === 0) {
			samples.push({
				x: start.x,
				y: start.y,
				tMs: 0,
				action: "move",
			});
			continue;
		}

		if (i === moveTimestamps.length - 1) {
			samples.push({
				x: endpoint.x,
				y: endpoint.y,
				tMs,
				action: "move",
			});
			continue;
		}

		let px = start.x;
		let py = start.y;
		for (const sub of submovements) {
			if (tMs <= sub.startMs) continue;
			const u = (tMs - sub.startMs) / sub.durationMs;
			const s = minimumJerk(u);
			px += sub.dx * s;
			py += sub.dy * s;
		}

		// Smooth perpendicular arc over the primary ballistic phase.
		const primaryProgress = minimumJerk(tMs / primaryDurationMs);
		const arcEnv = Math.sin(Math.PI * primaryProgress ** arcSkew);
		px += nx * arcAmp * arcEnv;
		py += ny * arcAmp * arcEnv;

		// Smoothly tapered band-limited OU physiological tremor + slow OU drift.
		const alphaSlow = Math.exp(-dtMs / ouTauMs);
		const innovSlow =
			ouSigma * Math.sqrt(Math.max(0, 1 - alphaSlow * alphaSlow));
		ouX = alphaSlow * ouX + gaussian(rng, 0, innovSlow);
		ouY = alphaSlow * ouY + gaussian(rng, 0, innovSlow);

		const alphaFast = Math.exp(-dtMs / tremorTauMs);
		const fastFactor = Math.sqrt(Math.max(0, 1 - alphaFast * alphaFast));
		tremorX = alphaFast * tremorX + gaussian(rng, 0, tremorSigmaX * fastFactor);
		tremorY = alphaFast * tremorY + gaussian(rng, 0, tremorSigmaY * fastFactor);

		const overallU = tMs / totalMoveMs;
		const noiseEnv = Math.sin(Math.PI * overallU) ** 1.25;

		const pt = clampToBounds(
			{
				x: px + (ouX + tremorX) * noiseEnv,
				y: py + (ouY + tremorY) * noiseEnv,
			},
			bounds,
		);

		samples.push({
			x: pt.x,
			y: pt.y,
			tMs,
			action: "move",
		});
	}

	const shouldClick =
		options.click === true ||
		(options.click !== false && (options.clickCount ?? 0) > 0);
	const button: MouseButton = options.button ?? "left";
	const clickCount = shouldClick
		? Math.max(1, Math.floor(options.clickCount ?? 1))
		: 0;

	let stillnessMs = 0;
	let pressHoldMs = 0;

	if (shouldClick) {
		// Brief optional post-arrival micro-settle (1-2 subtle samples over 16-32 ms),
		// followed by a true 80-250 ms stillness dwell with ZERO move events before `down`
		// and ZERO coordinate jump during `down` -> `up` hold (matching real HID physics).
		let settleOffsetMs = 0;
		const currentPoint = endpoint;
		if (dist > 6 && rng() < 0.65) {
			const settleDt1 = nextCadenceIntervalMs(rng, cadence, false);
			const settleSignX = rng() < 0.5 ? -1 : 1;
			const settleSignY = rng() < 0.5 ? -1 : 1;
			let nudgePt: Point2D = {
				x: endpoint.x + settleSignX * (0.6 + 0.6 * rng()),
				y: endpoint.y + settleSignY * (0.4 + 0.5 * rng()),
			};
			if (targetBox) {
				nudgePt = clampToBoxInterior(nudgePt, targetBox);
			}
			nudgePt = clampToBounds(nudgePt, bounds);
			settleOffsetMs = round3(settleOffsetMs + settleDt1);
			samples.push({
				x: nudgePt.x,
				y: nudgePt.y,
				tMs: round3(totalMoveMs + settleOffsetMs),
				action: "move",
			});

			const settleDt2 = nextCadenceIntervalMs(rng, cadence, false);
			settleOffsetMs = round3(settleOffsetMs + settleDt2);
			samples.push({
				x: currentPoint.x,
				y: currentPoint.y,
				tMs: round3(totalMoveMs + settleOffsetMs),
				action: "move",
			});
		}

		stillnessMs = sampleStillnessDurationMs(rng);
		let cursorTMs = round3(totalMoveMs + settleOffsetMs + stillnessMs);

		const holdDurations: number[] = [];
		for (let c = 0; c < clickCount; c++) {
			if (c > 0) {
				// Inter-click release gap for multi-click actions (e.g. double-click).
				const interClickMs = round3(clamp(75 + gaussian(rng, 0, 18), 45, 130));
				cursorTMs = round3(cursorTMs + interClickMs);
			}

			samples.push({
				x: currentPoint.x,
				y: currentPoint.y,
				tMs: cursorTMs,
				action: "down",
				button,
			});

			const holdMs = samplePressHoldMs(rng);
			holdDurations.push(holdMs);
			cursorTMs = round3(cursorTMs + holdMs);

			samples.push({
				x: currentPoint.x,
				y: currentPoint.y,
				tMs: cursorTMs,
				action: "up",
				button,
			});
		}

		pressHoldMs = round3(
			holdDurations.reduce((acc, v) => acc + v, 0) / holdDurations.length,
		);
		endpoint = currentPoint;
	}

	const metrics = computeTrajectoryMetrics(samples, {
		submovementCount,
		overshootCount,
		stillnessMs,
		pressHoldMs,
	});

	return {
		samples,
		endpoint,
		metrics,
	};
}
