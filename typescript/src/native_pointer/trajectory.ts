/**
 * Pure-TypeScript neuromotor motion generator for Crimson's native OS pointer backend.
 *
 * Backed by the unified `NeuromotorSession` coupled-complexity Sigma-Lognormal
 * trajectory engine with OS-safe HID constraints:
 * - `allowZeroDelta: false, allowBursts: false` plus post-clamp integer pixel
 *   deduplication and `dt >= 4 ms` floor so zero duplicate pixels or sub-4 ms
 *   HID bursts reach SendInput / CGEvent / XTest / uinput
 * - Multi-monitor virtual desktop clamping (supporting negative monitor origins)
 * - Clean quiet pre-press stillness (80-250 ms) and in-place press holds
 *   (55-160 ms) with zero moves at `dt=0` before `down` or `up`
 */

import {
	NeuromotorSession,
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
	/** Optional persistent `NeuromotorSession` shared across native actions. */
	session?: NeuromotorSession;
}

export interface GeneratedTrajectory {
	samples: TrajectorySample[];
	endpoint: Point2D;
	metrics: TrajectoryMetrics;
}

const MIN_OS_DT_MS = 4;
const MAX_FIRST_MOVE_DT_MS = 26;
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

function clamp(value: number, min: number, max: number): number {
	return Math.max(min, Math.min(max, value));
}

function round3(value: number): number {
	return Number(value.toFixed(3)) || 0;
}

function isTargetBox(target: Point2D | TargetBox): target is TargetBox {
	return (
		"width" in target &&
		"height" in target &&
		typeof target.width === "number" &&
		typeof target.height === "number"
	);
}

function clampIntToBounds(
	point: Point2D,
	bounds?: VirtualDesktopBounds,
): Point2D {
	const ix = Math.round(point.x) || 0;
	const iy = Math.round(point.y) || 0;
	if (!bounds || bounds.width <= 0 || bounds.height <= 0) {
		return { x: ix, y: iy };
	}
	const maxX = bounds.left + Math.max(0, bounds.width - 1);
	const maxY = bounds.top + Math.max(0, bounds.height - 1);
	return {
		x: clamp(ix, bounds.left, maxX) || 0,
		y: clamp(iy, bounds.top, maxY) || 0,
	};
}

/**
 * Sample an interior landing coordinate inside `box` using a truncated Gaussian
 * with interior margin, strictly avoiding the exact geometric center.
 * Returns integer pixels for standard targets (`>= 3x3`) and sub-pixel floats
 * only for tiny synthetic boxes.
 */
export function sampleTargetPoint(
	box: TargetBox,
	rng: () => number = Math.random,
): Point2D {
	if (box.width <= 0 || box.height <= 0) {
		return { x: round3(box.x), y: round3(box.y) };
	}
	if (box.width >= 3 && box.height >= 3) {
		const pt = neuromotorSampleTargetPoint(box, rng);
		return { x: Math.round(pt.x) || 0, y: Math.round(pt.y) || 0 };
	}
	if (box.width >= 1 && box.height >= 1) {
		const pt = neuromotorSampleTargetPoint(box, rng);
		return { x: round3(pt.x), y: round3(pt.y) };
	}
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

/**
 * Generate a complete neuromotor pointer trajectory from `start` to `target`,
 * optionally ending with quiet pre-press stillness and one or more in-place clicks.
 */
export function generatePointerTrajectory(
	options: TrajectoryOptions,
): GeneratedTrajectory {
	const rng =
		options.seed !== undefined ? createSeededRng(options.seed) : Math.random;
	const session =
		options.session ?? new NeuromotorSession({ rng, hidPolling: true });
	const bounds = options.bounds;
	const start = clampIntToBounds(options.start, bounds);
	const targetBox = isTargetBox(options.target) ? options.target : null;

	const rawEndpoint = targetBox
		? sampleTargetPoint(targetBox, rng)
		: { x: options.target.x, y: options.target.y };
	const endpoint = clampIntToBounds(rawEndpoint, bounds);

	const dx = endpoint.x - start.x;
	const dy = endpoint.y - start.y;
	const dist = Math.hypot(dx, dy);
	const ux = dist > 1e-6 ? dx / dist : 1;
	const uy = dist > 1e-6 ? dy / dist : 0;

	const samples: TrajectorySample[] = [
		{
			x: start.x,
			y: start.y,
			tMs: 0,
			action: "move",
		},
	];

	let submovementCount = 1;
	let overshootCount = 0;

	if (dist >= 1) {
		const overshootProb =
			options.overshootProb !== undefined
				? clamp(options.overshootProb, 0, 1)
				: undefined;
		const detailed = session.generateTrajectoryDetailed(
			[start.x, start.y],
			[endpoint.x, endpoint.y],
			{
				...(targetBox ? { targetBox } : { targetWidth: 36 }),
				rng,
				overshootProb,
				viewport: null,
				allowZeroDelta: false,
				allowBursts: false,
			},
		);
		submovementCount = detailed.submovementCount;

		let prevX = start.x;
		let prevY = start.y;
		let curT = 0;
		let pendingDt = 0;

		for (const step of detailed.steps) {
			const pt = clampIntToBounds({ x: step.x, y: step.y }, bounds);
			pendingDt += step.dtMs;
			if (pt.x === prevX && pt.y === prevY) {
				continue;
			}
			const stepDt =
				samples.length === 1
					? clamp(pendingDt, MIN_OS_DT_MS, MAX_FIRST_MOVE_DT_MS)
					: Math.max(MIN_OS_DT_MS, pendingDt);
			curT = round3(curT + stepDt);
			samples.push({
				x: pt.x,
				y: pt.y,
				tMs: curT,
				action: "move",
			});
			prevX = pt.x;
			prevY = pt.y;
			pendingDt = 0;
		}

		if (prevX !== endpoint.x || prevY !== endpoint.y) {
			const fallbackDt =
				pendingDt > 0 ? pendingDt : Math.round(session.periodMs);
			const stepDt =
				samples.length === 1
					? clamp(fallbackDt, MIN_OS_DT_MS, MAX_FIRST_MOVE_DT_MS)
					: Math.max(MIN_OS_DT_MS, fallbackDt);
			curT = round3(curT + stepDt);
			samples.push({
				x: endpoint.x,
				y: endpoint.y,
				tMs: curT,
				action: "move",
			});
		}

		if (!(overshootProb !== undefined && overshootProb <= 0)) {
			let maxAlong = 0;
			let maxDomPast = 0;
			const domX = Math.abs(dx) >= Math.abs(dy);
			const dirSign = domX ? Math.sign(dx) : Math.sign(dy);
			for (let i = 1; i < samples.length; i++) {
				const along =
					(samples[i].x - start.x) * ux + (samples[i].y - start.y) * uy;
				if (along > maxAlong) maxAlong = along;
				const domPast = domX
					? dirSign * (samples[i].x - endpoint.x)
					: dirSign * (samples[i].y - endpoint.y);
				if (domPast > maxDomPast) maxDomPast = domPast;
			}
			if (maxAlong > dist + 3 && maxDomPast > 3) {
				overshootCount = 1;
			}
		}
	}

	const finalMoveTMs = samples[samples.length - 1].tMs;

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
		// Clean 80-250 ms quiet pre-press stillness and 55-160 ms in-place press hold
		// with zero duplicate moves or coordinate jump before `down` / `up`.
		const firstTimings = session.sampleClickTimings(rng);
		stillnessMs = round3(
			clamp(firstTimings.settleMs, STILLNESS_MIN_MS, STILLNESS_MAX_MS),
		);
		let cursorTMs = round3(finalMoveTMs + stillnessMs);

		const holdDurations: number[] = [];
		for (let c = 0; c < clickCount; c++) {
			if (c > 0) {
				const interClickMs = round3(
					Math.max(MIN_OS_DT_MS, session.sampleDoubleClickGap(rng)),
				);
				cursorTMs = round3(cursorTMs + interClickMs);
			}

			samples.push({
				x: endpoint.x,
				y: endpoint.y,
				tMs: cursorTMs,
				action: "down",
				button,
			});

			const rawHold =
				c === 0 ? firstTimings.holdMs : session.sampleClickTimings(rng).holdMs;
			const holdMs = round3(
				clamp(rawHold, PRESS_HOLD_MIN_MS, PRESS_HOLD_MAX_MS),
			);
			holdDurations.push(holdMs);
			cursorTMs = round3(cursorTMs + holdMs);

			samples.push({
				x: endpoint.x,
				y: endpoint.y,
				tMs: cursorTMs,
				action: "up",
				button,
			});
		}

		pressHoldMs = round3(
			holdDurations.reduce((acc, v) => acc + v, 0) / holdDurations.length,
		);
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
