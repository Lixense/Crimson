/**
 * Per-channel humanized input, run by the driver, never by the browser.
 * The TypeScript twin of python/src/crimson/humanize.py.
 *
 *     import { Crimson, myuri, neuromotor, neuromotorAll, raw } from "crimsonbrowser";
 *
 *     await Crimson({ humanize: true });          // Neuromotor v3 (neuromotorAll()) on every channel
 *     await Crimson({
 *       humanize: {
 *         mouse: myuri({ move: myMove }),
 *         keyboard: myuri({ wpm: 70 }),
 *         scroll: raw(),
 *         seed: 1234,
 *       },
 *     });
 *
 * The browser has no humanization of its own: each Playwright input call
 * reaches the page as the one native-looking event it asks for, when it is
 * sent (docs/input-dispatch.md). A channel (mouse, keyboard, scroll) defaults
 * to Neuromotor v3 (`neuromotor()` / `neuromotorKeyboard()` / `neuromotorScroll()`),
 * or may be explicitly set to:
 *
 *     neuromotor*() Calibrated multi-dataset Neuromotor v3 motor-control engine
 *                   (default for `humanize: true` and omitted object channels)
 *     myuri()       myuri's smart actions (https://github.com/JWriter20/Myuri):
 *                   paths, clicks, typing and wheel turns as the people it was
 *                   fitted to make them on the identity's OS, and the decisions
 *                   around a click (scroll into view, the point, whether it lands)
 *     raw()         Playwright's own calls, unchanged
 *
 * cursory() is another name for myuri(), which runs cursory's paths.
 *
 * `myuri(parts)` replaces any of myuri's parts on its channel with a function
 * of yours; the rest stay myuri's (_humanize_playwright.ts). `humanize` may be
 * null / false (every channel raw), true (Neuromotor v3 `neuromotorAll()` on
 * every channel), or an object per channel plus an optional `seed`; an omitted
 * channel defaults to its Neuromotor v3 engine. Nothing about it reaches the
 * browser's config.
 */

import type { BoundingBox, PartContext, Vector } from "@jwriter20/myuri";
import {
	generateIdleDrift,
	NeuromotorSession,
	sampleEdgeEntryPosition,
	sampleRestPosition,
	sampleTargetPoint,
	scrollNotchPx,
} from "./neuromotor.js";
import { pyRepr, ValueError } from "./pycompat.js";

export const CHANNELS = ["mouse", "keyboard", "scroll"] as const;
export type Channel = (typeof CHANNELS)[number];

/** The myuri parts each channel's myuri() may replace (myuri's PARTS). */
export const CHANNEL_PARTS: Record<Channel, readonly string[]> = {
	mouse: ["move", "press", "point", "reaches"],
	keyboard: ["type", "key"],
	scroll: ["intoView", "wheel"],
};

/**
 * What myuri() takes: functions that replace myuri's parts, each called with
 * the page, the part's arguments and `{ default, rng, play }`, and `wpm` for
 * the keyboard.
 */
export interface MyuriOptions {
	move?: (page: any, x: number, y: number, ctx: PartContext<void>) => unknown;
	press?: (
		page: any,
		button: "left" | "right" | "middle",
		clickCount: number,
		ctx: PartContext<void>,
	) => unknown;
	point?: (
		page: any,
		box: BoundingBox,
		attempt: number,
		ctx: PartContext<Vector>,
	) => Vector | Promise<Vector>;
	reaches?: (
		page: any,
		locator: any,
		x: number,
		y: number,
		pressing: boolean,
		ctx: PartContext<string | null>,
	) => string | null | Promise<string | null>;
	intoView?: (page: any, locator: any, ctx: PartContext<void>) => unknown;
	wheel?: (
		page: any,
		dx: number,
		dy: number,
		ctx: PartContext<void>,
	) => unknown;
	type?: (page: any, text: string, ctx: PartContext<void>) => unknown;
	key?: (page: any, key: string, ctx: PartContext<void>) => unknown;
	wpm?: number;
}

export interface Engine {
	engine: "raw" | "myuri";
	options: MyuriOptions;
}

export type HumanizeSetting =
	| boolean
	| Record<string, unknown>
	| null
	| undefined;

/** Per-call humanization override passed via `{ humanConfig }` / `{ human_config }`. */
export interface HumanConfigObject {
	overshootProb?: number;
	overshoot_prob?: number;
	tremorAmp?: number;
	tremor_amp?: number;
	targetWidth?: number;
	target_width?: number;
	durationScale?: number;
	duration_scale?: number;
	settleMs?: number;
	settle_ms?: number;
	microDrift?: boolean;
	micro_drift?: boolean;
	edgeEntry?: boolean;
	edge_entry?: boolean;
	wpm?: number;
	typoProb?: number;
	typo_prob?: number;
	layout?: string;
	rollover?: boolean;
	thinkingPauseProb?: number;
	thinking_pause_prob?: number;
	actionability?: boolean;
	stabilityMs?: number;
	stability_ms?: number;
	mouse?: Engine;
	keyboard?: Engine;
	scroll?: Engine;
	seed?: number;
}

export type HumanConfig = boolean | HumanConfigObject | null | undefined;

export interface NormalizedHumanConfig {
	overshootProb?: number;
	tremorAmp?: number;
	targetWidth?: number;
	durationScale?: number;
	settleMs?: number;
	microDrift?: boolean;
	edgeEntry?: boolean;
	wpm?: number;
	typoProb?: number;
	layout?: string;
	rollover?: boolean;
	thinkingPauseProb?: number;
	actionability?: boolean;
	stabilityMs?: number;
	mouse?: Engine;
	keyboard?: Engine;
	scroll?: Engine;
	seed?: number;
}

const HUMAN_CONFIG_ALIAS: Readonly<
	Record<string, keyof NormalizedHumanConfig>
> = {
	overshootProb: "overshootProb",
	overshoot_prob: "overshootProb",
	tremorAmp: "tremorAmp",
	tremor_amp: "tremorAmp",
	targetWidth: "targetWidth",
	target_width: "targetWidth",
	durationScale: "durationScale",
	duration_scale: "durationScale",
	settleMs: "settleMs",
	settle_ms: "settleMs",
	microDrift: "microDrift",
	micro_drift: "microDrift",
	edgeEntry: "edgeEntry",
	edge_entry: "edgeEntry",
	wpm: "wpm",
	typoProb: "typoProb",
	typo_prob: "typoProb",
	layout: "layout",
	rollover: "rollover",
	thinkingPauseProb: "thinkingPauseProb",
	thinking_pause_prob: "thinkingPauseProb",
	actionability: "actionability",
	stabilityMs: "stabilityMs",
	stability_ms: "stabilityMs",
	mouse: "mouse",
	keyboard: "keyboard",
	scroll: "scroll",
	seed: "seed",
};

const SETUP_SYM = Symbol.for("crimson.humanize");
const ACTIONS_SYM = Symbol.for("crimson.humanize-actions");
const MIN_DISPATCH_GAP_MS = 4.5;

let humanConfigReader: () => NormalizedHumanConfig | undefined = () =>
	undefined;
let pageCursorReader: (page: unknown) => readonly [number, number] | undefined =
	() => undefined;
let pageOsReader: (page: unknown) => string | undefined = () => undefined;
let sleepImpl: (ms: number) => Promise<void> = (ms) =>
	new Promise((resolve) => setTimeout(resolve, ms));
let nowImpl: () => number = () => performance.now();
let customNowSet = false;
let clockNowLoaded = false;
const pendingClickCounts = new WeakMap<object, number[]>();
const neuromotorSessions = new WeakMap<object, NeuromotorSession>();

/**
 * Return the persistent `NeuromotorSession` shared across mouse, keyboard,
 * scroll, and helper actions for `page` (keyed by its attached humanize setup
 * so all pages in a browser share one coherent virtual human).
 */
export function getNeuromotorSession(
	page: unknown,
	rng?: () => number,
): NeuromotorSession {
	const key =
		page && typeof page === "object"
			? (((page as Record<PropertyKey, unknown>)[SETUP_SYM] as
					| object
					| undefined) ?? page)
			: null;
	if (key && typeof key === "object") {
		const existing = neuromotorSessions.get(key);
		if (existing) return existing;
		const created = new NeuromotorSession({ rng });
		neuromotorSessions.set(key, created);
		return created;
	}
	return new NeuromotorSession({ rng });
}

/** @internal Registered by `_humanize_playwright.ts` using AsyncLocalStorage. */
export function setHumanConfigReader(
	reader: () => NormalizedHumanConfig | undefined,
): void {
	humanConfigReader = reader;
}

/** @internal Registered by `_humanize_playwright.ts` to read `Actions.cursor`. */
export function setPageCursorReader(
	reader: (page: unknown) => readonly [number, number] | undefined,
): void {
	pageCursorReader = reader;
}

/** @internal Registered by `_humanize_playwright.ts` to read the launch identity OS. */
export function setPageOsReader(
	reader: (page: unknown) => string | undefined,
): void {
	pageOsReader = reader;
}

/** @internal Registered by `_humanize_playwright.ts` to share `clock.sleep`. */
export function setSleepImpl(fn: (ms: number) => Promise<void>): void {
	sleepImpl = fn;
}

/** @internal Override the monotonic wall-clock reader (ms) for deadline playback. */
export function setNowImpl(fn: () => number): void {
	nowImpl = fn;
	customNowSet = true;
}

async function resolveNow(page?: unknown): Promise<() => number> {
	const hostNow = (page as any)?.[ACTIONS_SYM]?.host?.now;
	if (typeof hostNow === "function") return () => hostNow();
	if (!customNowSet && !clockNowLoaded) {
		clockNowLoaded = true;
		try {
			const mod = await import("./_humanize_playwright.js");
			if (mod?.clock && typeof mod.clock.now === "function") {
				nowImpl = () => mod.clock.now();
			}
		} catch {
			// Fall back to performance.now() if playwright-core is unavailable.
		}
	}
	return nowImpl;
}

/**
 * Deadline-compensated move timeline player that skips fallen-behind
 * intermediate samples and enforces a minimum inter-dispatch gap so OS timer
 * tick granularity (e.g. 15.625 ms on Windows) and IPC latency never produce
 * synthetic bursts or cumulative wall-clock lag.
 */
async function playMoveTimelineWithDeadlines(
	timeline: ReadonlyArray<readonly [number, number, number]>,
	hostNow: () => number,
	hostSleep: (ms: number) => Promise<void>,
	dispatchMove: (x: number, y: number) => Promise<unknown>,
): Promise<void> {
	const n = timeline.length;
	if (n === 0) return;
	const startWall = hostNow();
	let lastEmit = -1e9;
	let i = 0;
	while (i < n) {
		const now = hostNow();
		while (
			i < n - 1 &&
			(startWall + timeline[i + 1][2] <= now ||
				(lastEmit > -1e8 &&
					startWall + timeline[i][2] - lastEmit < MIN_DISPATCH_GAP_MS))
		) {
			i += 1;
		}
		let targetWall = startWall + timeline[i][2];
		if (lastEmit > -1e8 && targetWall < lastEmit + MIN_DISPATCH_GAP_MS) {
			targetWall = lastEmit + MIN_DISPATCH_GAP_MS;
		}
		const rem = targetWall - hostNow();
		if (rem > 1.0) {
			await hostSleep(rem);
			const nowAfter = hostNow();
			while (i < n - 1 && startWall + timeline[i + 1][2] <= nowAfter) {
				i += 1;
			}
		}
		await dispatchMove(timeline[i][0], timeline[i][1]);
		lastEmit = hostNow();
		i += 1;
	}
}

/** @internal Queue per-click `clickCount` values for `host.down`/`host.up`. */
export function setPendingClickCounts(page: unknown, counts: number[]): void {
	if (page && typeof page === "object") pendingClickCounts.set(page, counts);
}

/** @internal Pop the next queued `clickCount` for `page`, if any. */
export function consumePendingClickCount(page: unknown): number | undefined {
	if (!page || typeof page !== "object") return undefined;
	const queue = pendingClickCounts.get(page);
	if (!queue || queue.length === 0) return undefined;
	const next = queue.shift();
	if (queue.length === 0) pendingClickCounts.delete(page);
	return next;
}

/** @internal Clear any queued `clickCount` values for `page`. */
export function clearPendingClickCounts(page: unknown): void {
	if (page && typeof page === "object") pendingClickCounts.delete(page);
}

/** The per-call `humanConfig` active for the current humanized action, if any. */
export function currentHumanConfig(): NormalizedHumanConfig | undefined {
	return humanConfigReader();
}

/** Validate and normalize a per-call `humanConfig` / `human_config` override. */
export function validateHumanConfig(
	humanConfig: HumanConfig,
): NormalizedHumanConfig | undefined {
	if (
		humanConfig === undefined ||
		humanConfig === null ||
		humanConfig === true ||
		humanConfig === false
	) {
		return undefined;
	}
	if (typeof humanConfig !== "object" || Array.isArray(humanConfig)) {
		throw new ValueError(
			`humanConfig must be a boolean or object, got ${pyRepr(humanConfig)}`,
		);
	}
	const out: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(humanConfig)) {
		const canonical = HUMAN_CONFIG_ALIAS[key];
		if (!canonical) {
			throw new ValueError(
				`humanConfig has unknown key '${key}'; supported keys: ${Object.keys(HUMAN_CONFIG_ALIAS).sort().join(", ")}`,
			);
		}
		if (value !== undefined) out[canonical] = value;
	}
	const seed = out.seed;
	if (
		seed !== undefined &&
		seed !== null &&
		(typeof seed !== "number" ||
			!Number.isInteger(seed) ||
			seed < 0 ||
			seed >= 2 ** 32)
	) {
		throw new ValueError(
			`humanConfig.seed must be an integer in [0, 2**32), got ${String(seed)}`,
		);
	}
	return out as NormalizedHumanConfig;
}

/** Playwright's own dispatch, byte for byte. */
export function raw(): Engine {
	return { engine: "raw", options: {} };
}

/**
 * myuri's smart actions on the channel. Each key names a part to replace with
 * your function, called as `fn(page, ...args, { default, rng, play })`:
 *
 *     mouse     move(x, y)  press(button, clickCount)  point(box, attempt)
 *               reaches(locator, x, y, pressing)
 *     keyboard  type(text)  key(key)
 *     scroll    intoView(locator)  wheel(dx, dy)
 *
 * `default(...args)` runs myuri's part (with the same arguments when given
 * none), `rng()` draws from the humanize seed's stream, and `play(steps)`
 * plays a timeline of input. `wpm` (keyboard) sets myuri's typing speed.
 */
export function myuri(options: MyuriOptions = {}): Engine {
	const parts = Object.values(CHANNEL_PARTS).flat();
	const unknown = Object.keys(options)
		.filter((key) => key !== "wpm" && !parts.includes(key))
		.sort();
	if (unknown.length)
		throw new ValueError(
			`myuri() has no part '${unknown[0]}'; the parts are ${JSON.stringify(CHANNEL_PARTS)}, and wpm`,
		);
	for (const [name, fn] of Object.entries(options))
		if (name !== "wpm" && typeof fn !== "function")
			throw new ValueError(
				`myuri({ ${name} }) takes the function that replaces the part, got ${pyRepr(fn)}`,
			);
	return { engine: "myuri", options: { ...options } };
}

export const cursory = myuri;

export interface NeuromotorOptions {
	overshootProb?: number;
	tremorAmp?: number;
	targetWidth?: number;
	microDrift?: boolean;
	edgeEntry?: boolean;
}

/**
 * ML-resistant neuromotor mouse engine (4-archetype Cubic Bézier + Lacquaniti
 * 2/3 power-law curvature-speed coupling + shifted Sigma-Lognormal + Fitts's
 * Law + deadline-compensated playback + Gaussian integer target landing).
 */
export function neuromotor(options: NeuromotorOptions = {}): Engine {
	const lastPos = new WeakMap<object, readonly [number, number]>();
	const lastTargetBox = new WeakMap<
		object,
		{ box: BoundingBox; x: number; y: number }
	>();
	const {
		overshootProb,
		tremorAmp,
		targetWidth = 40,
		microDrift = false,
		edgeEntry = true,
	} = options;
	const explicitOptionWidth = options.targetWidth;

	const viewportHint = (page: unknown): [number, number] | null => {
		if (!page || typeof page !== "object") return null;
		const fn = (page as any).viewportSize;
		if (typeof fn === "function") {
			try {
				const vp = fn.call(page);
				if (
					vp &&
					typeof vp.width === "number" &&
					typeof vp.height === "number"
				) {
					return [vp.width, vp.height];
				}
			} catch {
				return null;
			}
		}
		return null;
	};

	const getStart = async (
		page: unknown,
		rng: () => number,
		target?: readonly [number, number],
	): Promise<readonly [number, number]> => {
		const synced = pageCursorReader(page);
		if (synced) {
			if (page && typeof page === "object") lastPos.set(page, synced);
			return synced;
		}
		const existing =
			page && typeof page === "object" ? lastPos.get(page) : undefined;
		if (existing) return existing;
		const vp = viewportHint(page);
		const override = currentHumanConfig();
		const useEdge = override?.edgeEntry ?? edgeEntry;
		let init: readonly [number, number] = useEdge
			? sampleEdgeEntryPosition(vp, rng)
			: sampleRestPosition(vp, rng);
		if (target && Math.hypot(init[0] - target[0], init[1] - target[1]) < 75) {
			const [vw, vh] = vp ?? [1280, 720];
			const altX =
				target[0] < vw * 0.5 ? Math.round(vw * 0.76) : Math.round(vw * 0.22);
			if (useEdge) {
				init = [Math.max(16, altX), 1 + Math.floor(rng() * 3)];
			} else {
				const altY =
					target[1] < vh * 0.5 ? Math.round(vh * 0.64) : Math.round(vh * 0.2);
				init = [Math.max(16, altX), Math.max(16, altY)];
			}
		}
		if (page && typeof page === "object") lastPos.set(page, init);
		return init;
	};

	return myuri({
		move: async (page, x, y, { rng, play }) => {
			const target: readonly [number, number] = [Math.round(x), Math.round(y)];
			const start = await getStart(page, rng, target);
			const override = currentHumanConfig();
			const session = getNeuromotorSession(page, rng);
			const vp = viewportHint(page);
			const cachedTarget =
				page && typeof page === "object" ? lastTargetBox.get(page) : undefined;
			if (cachedTarget && page && typeof page === "object") {
				lastTargetBox.delete(page);
			}
			const matchedBox =
				cachedTarget &&
				cachedTarget.x === target[0] &&
				cachedTarget.y === target[1]
					? cachedTarget.box
					: undefined;
			const explicitWidth = override?.targetWidth ?? explicitOptionWidth;
			const steps = session.generateTrajectory(start, target, {
				...(explicitWidth !== undefined
					? { targetWidth: explicitWidth }
					: matchedBox
						? { targetBox: matchedBox }
						: { targetWidth }),
				rng,
				overshootProb: override?.overshootProb ?? overshootProb,
				tremorAmp: override?.tremorAmp ?? tremorAmp,
				durationScale: override?.durationScale ?? 1,
				viewport: vp,
			});
			const finalStep = steps[steps.length - 1];
			let t = 0;
			const timeline: Array<readonly [number, number, number]> = steps.map(
				(s) => {
					t += s.dtMs;
					return [s.x, s.y, Number(t.toFixed(3))] as const;
				},
			);
			const attachedActions =
				page && typeof page === "object"
					? (page as any)[ACTIONS_SYM]
					: undefined;
			const attachedHost = attachedActions?.host;
			let result: unknown;
			if (
				attachedHost &&
				typeof attachedHost.now === "function" &&
				typeof attachedHost.sleep === "function" &&
				typeof attachedHost.move === "function"
			) {
				// Dispatch each surviving sample via `play([["move", x, y, 0]])` so
				// the active Actions instance (including per-call scoped overrides)
				// updates `cursor`/`placed`/`movedAt` cleanly with zero extra sleep.
				await playMoveTimelineWithDeadlines(
					timeline,
					() => attachedHost.now(),
					(ms) => attachedHost.sleep(ms),
					(mx, my) => play([["move", mx, my, 0] as any]),
				);
			} else {
				result = await play(
					timeline.map(([mx, my, mt]) => ["move", mx, my, mt] as any),
				);
			}
			if (page && typeof page === "object") {
				lastPos.set(page, finalStep ? [finalStep.x, finalStep.y] : target);
			}
			return result;
		},
		point: async (page, box, _attempt, { rng }) => {
			const pt = sampleTargetPoint(box, rng);
			const rx = Math.round(pt.x);
			const ry = Math.round(pt.y);
			if (page && typeof page === "object") {
				lastTargetBox.set(page, { box, x: rx, y: ry });
			}
			return { x: rx, y: ry };
		},
		press: async (page, button, clickCount, { rng, play }) => {
			const session = getNeuromotorSession(page, rng);
			const override = currentHumanConfig();
			let [cx, cy] = await getStart(page, rng);
			let { settleMs, holdMs } = session.sampleClickTimings(rng);
			if (override?.settleMs !== undefined) {
				settleMs = Math.max(0, override.settleMs);
			}
			const effTremor = override?.tremorAmp ?? tremorAmp ?? 0.65;
			const useMicroDrift = override?.microDrift ?? microDrift;
			const steps: any[] = [];
			// Clean quiet visual-confirmation stillness by default (`microDrift=false`).
			// When explicitly opted in on long hovers (`>= 200 ms`), emit at most 2
			// gentle deduplicated moves while reserving >= 80 ms stillness before `down`.
			const quietStillnessMs = 80;
			if (useMicroDrift && settleMs >= 200 && effTremor > 0) {
				const vp = viewportHint(page);
				const driftWindow = settleMs - quietStillnessMs;
				const driftSteps = generateIdleDrift(
					[cx, cy],
					driftWindow,
					Math.min(1.5, Math.max(0.8, effTremor * 1.2)),
					rng,
				);
				let driftT = 0;
				let emitted = 0;
				for (const ds of driftSteps) {
					if (emitted >= 2 || driftT + ds.dtMs > driftWindow + 1e-6) break;
					driftT += ds.dtMs;
					let dxPos = Math.round(ds.x);
					let dyPos = Math.round(ds.y);
					if (vp && vp[0] > 0 && vp[1] > 0) {
						dxPos = Math.min(
							Math.max(dxPos, 0),
							Math.max(0, Math.floor(vp[0]) - 1),
						);
						dyPos = Math.min(
							Math.max(dyPos, 0),
							Math.max(0, Math.floor(vp[1]) - 1),
						);
					}
					if (dxPos === cx && dyPos === cy) continue;
					steps.push(["move", dxPos, dyPos, Number(driftT.toFixed(3))]);
					cx = dxPos;
					cy = dyPos;
					emitted += 1;
				}
			}
			let t = settleMs;
			const totalClicks = Math.max(1, clickCount);
			for (let i = 0; i < totalClicks; i++) {
				if (i > 0) {
					t += session.sampleDoubleClickGap(rng);
					({ holdMs } = session.sampleClickTimings(rng));
				}
				steps.push(["down", button, Number(t.toFixed(3))]);
				let nx = cx;
				let ny = cy;
				if (totalClicks === 1) {
					const { dx, dy } = session.sampleClickDrift(rng);
					let sx = 0;
					let sy = 0;
					if (Math.abs(dy) >= Math.abs(dx)) {
						sy = Math.max(-1, Math.min(1, Math.round(dy)));
					} else {
						sx = Math.max(-1, Math.min(1, Math.round(dx)));
					}
					nx = Math.max(1, Math.round(cx + sx));
					ny = Math.max(1, Math.round(cy + sy));
				}
				if ((nx !== cx || ny !== cy) && holdMs >= 30) {
					// Emit mid-hold 1px slip cleanly separated (>= 15 ms) from `up`.
					const slipDt = Math.min(holdMs * (0.38 + 0.24 * rng()), holdMs - 15);
					t += slipDt;
					steps.push(["move", nx, ny, Number(t.toFixed(3))]);
					t += holdMs - slipDt;
					steps.push(["up", button, Number(t.toFixed(3))]);
					cx = nx;
					cy = ny;
				} else {
					t += holdMs;
					steps.push(["up", button, Number(t.toFixed(3))]);
				}
			}
			if (totalClicks > 1) {
				setPendingClickCounts(
					page,
					Array.from({ length: totalClicks }, (_, idx) => idx + 1),
				);
			} else {
				clearPendingClickCounts(page);
			}
			try {
				const result = await play(steps);
				if (page && typeof page === "object") lastPos.set(page, [cx, cy]);
				return result;
			} finally {
				clearPendingClickCounts(page);
			}
		},
	});
}

export function neuromotorKeyboard(
	wpm?: number,
	typoProb?: number,
	layout?: string,
): Engine {
	return myuri({
		type: async (page, text, { rng, play }) => {
			const override = currentHumanConfig();
			const session = getNeuromotorSession(page, rng);
			const events = session.generateTypingEvents(text, {
				wpm: override?.wpm ?? wpm,
				typoProb: override?.typoProb ?? typoProb,
				rng,
				layout: override?.layout ?? layout,
				rollover: override?.rollover,
				thinkingPauseProb: override?.thinkingPauseProb,
			});
			return play(
				events.map((ev) =>
					ev.action === "text"
						? (["text", ev.key, ev.tMs] as any)
						: (["key", ev.key, ev.action, ev.tMs] as any),
				),
			);
		},
		key: async (page, key, { rng, play }) => {
			const session = getNeuromotorSession(page, rng);
			const events = session.generateKeyPressEvents(key, rng);
			return play(
				events.map((ev) => ["key", ev.key, ev.action, ev.tMs] as any),
			);
		},
	});
}

export function neuromotorScroll(os?: string): Engine {
	return myuri({
		wheel: async (page, dx, dy, { rng, play }) => {
			const override = currentHumanConfig();
			const session = getNeuromotorSession(page, rng);
			const ticks = session.generateScrollSteps(dx, dy, {
				rng,
				durationScale: override?.durationScale ?? 1,
				os: os ?? pageOsReader(page),
			});
			let t = 0;
			return play(
				ticks.map((tick) => {
					t += tick.dtMs;
					return ["wheel", tick.dx, tick.dy, Number(t.toFixed(3))] as any;
				}),
			);
		},
	});
}

export function neuromotorAll(options?: {
	wpm?: number;
	typoProb?: number;
	overshootProb?: number;
	tremorAmp?: number;
	seed?: number;
}): Record<string, unknown> {
	const cfg: Record<string, unknown> = {
		mouse: neuromotor({
			overshootProb: options?.overshootProb,
			tremorAmp: options?.tremorAmp,
		}),
		keyboard: neuromotorKeyboard(options?.wpm, options?.typoProb),
		scroll: neuromotorScroll(),
	};
	if (options?.seed !== undefined) cfg.seed = options.seed;
	return cfg;
}

const IN_BROWSER =
	"the browser does not humanize input: each Playwright call is one event. " +
	"Pass True, or myuri() or raw() per channel (crimson.humanize)";

export function asEngine(channel: Channel, value: unknown): Engine {
	const entry = value as Partial<Engine> | null;
	if (
		typeof entry !== "object" ||
		!["myuri", "cursory", "raw"].includes(entry?.engine as string)
	)
		throw new ValueError(
			`humanize["${channel}"]=${pyRepr(value)} is not an engine; ${IN_BROWSER}`,
		);
	const options = entry?.options ?? {};
	if (entry?.engine === "raw") {
		if (Object.keys(options).length)
			throw new ValueError(`humanize["${channel}"]: raw() takes no options`);
		return raw();
	}
	const engine = myuri(options);
	const allowed = [
		...CHANNEL_PARTS[channel],
		...(channel === "keyboard" ? ["wpm"] : []),
	];
	const misplaced = Object.keys(options)
		.filter((key) => !allowed.includes(key))
		.sort();
	if (misplaced.length)
		throw new ValueError(
			`humanize["${channel}"]: myuri({ ${misplaced[0]} }) is not a ${channel} part; ` +
				`the ${channel} parts are ${allowed.join(", ")}`,
		);
	return engine;
}

function defaultChannelEngine(channel: Channel): Engine {
	if (channel === "mouse") return neuromotor();
	if (channel === "keyboard") return neuromotorKeyboard();
	return neuromotorScroll();
}

/** The engine per channel of a `humanize` setting, and the seed if given. */
export function normalize(humanize: unknown): {
	engines: Record<Channel, Engine>;
	seed?: number;
} {
	const every = (engine: (channel: Channel) => Engine) => ({
		engines: Object.fromEntries(CHANNELS.map((c) => [c, engine(c)])) as Record<
			Channel,
			Engine
		>,
	});
	if (humanize === null || humanize === undefined || humanize === false)
		return every(() => raw());
	if (humanize === true) return every(defaultChannelEngine);
	if (typeof humanize !== "object" || Array.isArray(humanize))
		throw new ValueError(`humanize=${pyRepr(humanize)}: ${IN_BROWSER}`);
	const setting = humanize as Record<string, unknown>;
	const unknown = Object.keys(setting).filter(
		(key) => !(CHANNELS as readonly string[]).includes(key) && key !== "seed",
	);
	if (unknown.length)
		throw new ValueError(
			`humanize has no channel ${JSON.stringify(unknown)}; the channels are ${CHANNELS.join(", ")} and "seed"`,
		);
	const seed = (setting.seed ?? undefined) as number | undefined;
	if (
		seed !== undefined &&
		(!Number.isInteger(seed) || seed < 0 || seed >= 2 ** 32)
	)
		throw new ValueError(
			`humanize.seed must be an integer in [0, 2**32), got ${String(seed)}`,
		);
	const engines = Object.fromEntries(
		CHANNELS.map((c) => [
			c,
			asEngine(
				c,
				setting[c] === undefined ? defaultChannelEngine(c) : setting[c],
			),
		]),
	) as Record<Channel, Engine>;
	return { engines, seed };
}

/** The channels of a `humanize` setting that an engine in this process drives. */
export function drivenChannels(humanize: unknown): Channel[] {
	const { engines } = normalize(humanize);
	return CHANNELS.filter((c) => engines[c].engine !== "raw");
}

function makeHelperRng(seed?: number, rng?: () => number): () => number {
	if (rng) return rng;
	if (seed === undefined) return Math.random;
	let state = (seed | 0) ^ 0x9e3779b9;
	return () => {
		state = (state + 0x6d2b79f5) | 0;
		let t = Math.imul(state ^ (state >>> 15), 1 | state);
		t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
}

function helperViewport(page: unknown): [number, number] | null {
	if (!page || typeof page !== "object") return null;
	const fn = (page as any).viewportSize;
	if (typeof fn === "function") {
		try {
			const vp = fn.call(page);
			if (vp && typeof vp.width === "number" && typeof vp.height === "number") {
				return [vp.width, vp.height];
			}
		} catch {
			return null;
		}
	}
	return null;
}

export interface HumanIdleOptions {
	durationMs?: number;
	minMs?: number;
	maxMs?: number;
	amplitude?: number;
	moves?: boolean;
	seed?: number;
	rng?: () => number;
}

/**
 * Simulate realistic human reading/thinking dwell on `page`, optionally
 * punctuated by subtle OU cursor micro-wander clamped inside the viewport.
 */
export async function humanIdle(
	page: any,
	options: HumanIdleOptions = {},
): Promise<void> {
	const u = makeHelperRng(options.seed, options.rng);
	const minMs = Math.max(0, options.minMs ?? 800);
	const maxMs = Math.max(minMs, options.maxMs ?? 2500);
	const totalMs =
		options.durationMs !== undefined
			? Math.max(0, options.durationMs)
			: minMs + (maxMs - minMs) * (0.4 * u() + 0.6 * u());
	if (totalMs <= 0) return;

	if (options.moves === false || typeof page?.mouse?.move !== "function") {
		await sleepImpl(totalMs);
		return;
	}

	const vp = helperViewport(page);
	const [vw, vh] = vp ?? [1280, 720];
	const amplitude = Math.max(0.5, options.amplitude ?? 3.5);
	const startPos = pageCursorReader(page) ?? sampleRestPosition(vp, u);
	let [cx, cy] = startPos;

	const nowFn = await resolveNow(page);
	const startWall = nowFn();
	const endWall = startWall + totalMs;

	const episodes = totalMs < 400 ? 1 : 1 + Math.floor(u() * 2);
	let plannedMs = 0;
	let lastIdleEmit = -1e9;

	for (let ep = 0; ep < episodes && plannedMs < totalMs; ep++) {
		const remaining = totalMs - plannedMs;
		const leadDwell = Math.min(
			remaining * 0.45,
			remaining * (0.15 + 0.25 * u()),
		);
		if (leadDwell > 1) {
			plannedMs += leadDwell;
			const rem = startWall + plannedMs - nowFn();
			if (rem > 1.0) {
				await sleepImpl(rem);
			}
		}
		const driftBudget = Math.min(
			totalMs - plannedMs,
			Math.max(80, Math.min(480, (totalMs - plannedMs) * (0.35 + 0.25 * u()))),
		);
		if (driftBudget < 30) break;

		const driftSteps = generateIdleDrift([cx, cy], driftBudget, amplitude, u);
		const driftQueue: Array<readonly [number, number, number]> = [];
		for (const step of driftSteps) {
			if (plannedMs + step.dtMs > totalMs) break;
			plannedMs += step.dtMs;
			const ix = Math.min(Math.max(Math.round(step.x), 0), Math.max(0, vw - 1));
			const iy = Math.min(Math.max(Math.round(step.y), 0), Math.max(0, vh - 1));
			if (ix !== cx || iy !== cy) {
				driftQueue.push([ix, iy, plannedMs]);
				cx = ix;
				cy = iy;
			}
		}

		let idx = 0;
		while (idx < driftQueue.length) {
			const now = nowFn();
			while (
				idx < driftQueue.length - 1 &&
				(startWall + driftQueue[idx + 1][2] <= now ||
					(lastIdleEmit > -1e8 &&
						startWall + driftQueue[idx][2] - lastIdleEmit <
							MIN_DISPATCH_GAP_MS))
			) {
				idx += 1;
			}
			let targetWall = startWall + driftQueue[idx][2];
			if (
				lastIdleEmit > -1e8 &&
				targetWall < lastIdleEmit + MIN_DISPATCH_GAP_MS
			) {
				targetWall = lastIdleEmit + MIN_DISPATCH_GAP_MS;
			}
			const rem = targetWall - nowFn();
			if (rem > 1.0) {
				await sleepImpl(rem);
				const nowAfter = nowFn();
				while (
					idx < driftQueue.length - 1 &&
					startWall + driftQueue[idx + 1][2] <= nowAfter
				) {
					idx += 1;
				}
			}
			await page.mouse.move(driftQueue[idx][0], driftQueue[idx][1], {
				humanConfig: false,
			});
			lastIdleEmit = nowFn();
			idx += 1;
		}
	}

	const tailRem = endWall - nowFn();
	if (tailRem > 0.25) {
		await sleepImpl(tailRem);
	}
}

export interface HumanReadScrollOptions {
	distance?: number;
	durationScale?: number;
	pauseProb?: number;
	minPauseMs?: number;
	maxPauseMs?: number;
	os?: string;
	seed?: number;
	rng?: () => number;
}

/**
 * Scroll `page` vertically in non-periodic human reading bursts interspersed
 * with natural reading pauses.
 */
export async function humanReadScroll(
	page: any,
	options: HumanReadScrollOptions = {},
): Promise<void> {
	const distance = options.distance ?? 600;
	if (Math.abs(distance) < 1) return;
	const u = makeHelperRng(options.seed, options.rng);
	const durationScale = Math.max(0.1, options.durationScale ?? 1);
	const pauseProb = Math.max(0, Math.min(1, options.pauseProb ?? 0.35));
	const minPauseMs = Math.max(0, options.minPauseMs ?? 450);
	const maxPauseMs = Math.max(minPauseMs, options.maxPauseMs ?? 1600);
	const resolvedOs = options.os ?? pageOsReader(page);
	const session = getNeuromotorSession(page, u);

	const notch = scrollNotchPx(resolvedOs);
	const sign = Math.sign(distance);
	const totalNotches = Math.max(1, Math.round(Math.abs(distance) / notch));
	const chunkCount =
		totalNotches >= 10
			? Math.min(4, 2 + Math.floor(u() * 3))
			: totalNotches >= 5
				? 2
				: 1;

	const chunks: number[] = [];
	let rem = totalNotches;
	for (let c = 0; c < chunkCount; c++) {
		const isLast = c === chunkCount - 1;
		const minTake = 1;
		const maxTake = Math.max(1, rem - (chunkCount - 1 - c));
		const take = isLast
			? rem
			: Math.min(
					maxTake,
					Math.max(
						minTake,
						Math.round((rem / (chunkCount - c)) * (0.7 + 0.6 * u())),
					),
				);
		chunks.push(sign * take * notch);
		rem -= take;
	}

	const nowFn = await resolveNow(page);
	const startWall = nowFn();
	let cumMs = 0;
	for (let c = 0; c < chunks.length; c++) {
		const ticks = session.generateScrollSteps(0, chunks[c], {
			rng: u,
			durationScale,
			os: resolvedOs,
		});
		for (const tick of ticks) {
			cumMs += tick.dtMs;
			const rem = startWall + cumMs - nowFn();
			if (rem > 1.0) {
				await sleepImpl(rem);
			}
			await page.mouse.wheel(tick.dx, tick.dy, { humanConfig: false });
		}
		if (c < chunks.length - 1 || u() < pauseProb) {
			const pauseMs =
				(minPauseMs + (maxPauseMs - minPauseMs) * (0.35 * u() + 0.65 * u())) *
				durationScale;
			if (pauseMs > 0) {
				cumMs += pauseMs;
				const rem = startWall + cumMs - nowFn();
				if (rem > 1.0) {
					await sleepImpl(rem);
				}
			}
		}
	}
}

export interface HumanPasteOrTypeOptions {
	pasteThreshold?: number;
	pasteProb?: number;
	mode?: "auto" | "type" | "paste";
	wpm?: number;
	typoProb?: number;
	layout?: string;
	os?: string;
	seed?: number;
	rng?: () => number;
}

function looksPasteLike(text: string): boolean {
	if (/^https?:\/\/\S+$/i.test(text)) return true;
	if (
		text.length >= 24 &&
		!/\s/.test(text) &&
		/^[A-Za-z0-9._:/+=?&%-]+$/.test(text)
	) {
		return true;
	}
	return false;
}

/**
 * Enter `text` into the currently focused element on `page`, choosing between
 * human-paced paste (`insertText` after a realistic reaction pause) for long
 * strings / URLs / tokens and full neuromotor keystroke typing otherwise.
 */
export async function humanPasteOrType(
	page: any,
	text: string,
	options: HumanPasteOrTypeOptions = {},
): Promise<"paste" | "type"> {
	const u = makeHelperRng(options.seed, options.rng);
	const mode = options.mode ?? "auto";
	const threshold = options.pasteThreshold ?? 80;
	const pasteProb = Math.max(0, Math.min(1, options.pasteProb ?? 0.7));

	const choosePaste =
		mode === "paste"
			? true
			: mode === "type"
				? false
				: text.length > 0 &&
					(text.length >= threshold || looksPasteLike(text)) &&
					u() < pasteProb;

	if (choosePaste) {
		// Pre-paste reaction pause (80-260 ms) + trusted insertText + brief settle.
		const reactMs = 80 + 180 * (0.4 * u() + 0.6 * u());
		await sleepImpl(reactMs);
		await page.keyboard.insertText(text);
		await sleepImpl(45 + 95 * u());
		return "paste";
	}

	if (text.length === 0) return "type";

	const session = getNeuromotorSession(page, u);
	const events = session.generateTypingEvents(text, {
		wpm: options.wpm,
		typoProb: options.typoProb,
		layout: options.layout,
		rng: u,
	});
	const nowFn = await resolveNow(page);
	const startWall = nowFn();
	for (const ev of events) {
		const rem = startWall + ev.tMs - nowFn();
		if (rem > 1.0) await sleepImpl(rem);
		if (ev.action === "text") {
			await page.keyboard.insertText(ev.key);
		} else if (ev.action === "down") {
			await page.keyboard.down(ev.key);
		} else {
			await page.keyboard.up(ev.key);
		}
	}
	return "type";
}
