/**
 * Per-channel humanized input, run by the driver, never by the browser.
 * The TypeScript twin of python/src/crimson/humanize.py.
 *
 *     import { Crimson, myuri, raw } from "crimson";
 *
 *     await Crimson({ humanize: true });          // myuri on every channel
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
 * sent (docs/input-dispatch.md). A channel (mouse, keyboard, scroll) is one of
 *
 *     myuri()     myuri's smart actions (https://github.com/JWriter20/Myuri):
 *                 paths, clicks, typing and wheel turns as the people it was
 *                 fitted to make them on the identity's OS, and the decisions
 *                 around a click (scroll into view, the point, whether it lands)
 *     raw()       Playwright's own calls, unchanged
 *
 * cursory() is another name for myuri(), which runs cursory's paths.
 *
 * `myuri(parts)` replaces any of myuri's parts on its channel with a function
 * of yours; the rest stay myuri's (_humanize_playwright.ts). `humanize` may be
 * null / false (every channel raw), true (every channel myuri), or an object
 * per channel plus an optional `seed`; an omitted channel is myuri. Nothing
 * about it reaches the browser's config.
 */

import type { BoundingBox, PartContext, Vector } from "@jwriter20/myuri";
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
	actionability: "actionability",
	stabilityMs: "stabilityMs",
	stability_ms: "stabilityMs",
	mouse: "mouse",
	keyboard: "keyboard",
	scroll: "scroll",
	seed: "seed",
};

let humanConfigReader: () => NormalizedHumanConfig | undefined = () =>
	undefined;
let pageCursorReader: (page: unknown) => readonly [number, number] | undefined =
	() => undefined;
let pageOsReader: (page: unknown) => string | undefined = () => undefined;
const pendingClickCounts = new WeakMap<object, number[]>();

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
 * ML-resistant neuromotor mouse engine (Sigma-Lognormal + Fitts's Law +
 * 8-12 Hz physiological tremor + Gaussian target landing).
 */
export function neuromotor(options: NeuromotorOptions = {}): Engine {
	const lastPos = new WeakMap<object, readonly [number, number]>();
	const {
		overshootProb = 0.24,
		tremorAmp = 0.65,
		targetWidth = 40,
		microDrift = true,
		edgeEntry = true,
	} = options;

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
		const { sampleEdgeEntryPosition, sampleRestPosition } = await import(
			"./neuromotor.js"
		);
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
			const { generateTrajectory } = await import("./neuromotor.js");
			const vp = viewportHint(page);
			const steps = generateTrajectory(start, target, {
				targetWidth: override?.targetWidth ?? targetWidth,
				rng,
				overshootProb: override?.overshootProb ?? overshootProb,
				tremorAmp: override?.tremorAmp ?? tremorAmp,
				durationScale: override?.durationScale ?? 1,
				viewport: vp,
			});
			const finalStep = steps[steps.length - 1];
			let t = 0;
			const result = await play(
				steps.map((s) => {
					t += s.dtMs;
					return ["move", s.x, s.y, Number(t.toFixed(3))] as any;
				}),
			);
			if (page && typeof page === "object") {
				lastPos.set(page, finalStep ? [finalStep.x, finalStep.y] : target);
			}
			return result;
		},
		point: async (_page, box, _attempt, { rng }) => {
			const { sampleTargetPoint } = await import("./neuromotor.js");
			const pt = sampleTargetPoint(box, rng);
			return { x: Math.round(pt.x), y: Math.round(pt.y) };
		},
		press: async (page, button, clickCount, { rng, play }) => {
			const { generateIdleDrift, sampleClickDrift, sampleClickTimings } =
				await import("./neuromotor.js");
			const override = currentHumanConfig();
			let [cx, cy] = await getStart(page, rng);
			let { settleMs, holdMs } = sampleClickTimings(rng);
			if (override?.settleMs !== undefined) {
				settleMs = Math.max(0, override.settleMs);
			}
			const effTremor = override?.tremorAmp ?? tremorAmp;
			const useMicroDrift = override?.microDrift ?? microDrift;
			const steps: any[] = [];
			if (useMicroDrift && settleMs > 120 && effTremor > 0) {
				const vp = viewportHint(page);
				const driftSteps = generateIdleDrift(
					[cx, cy],
					settleMs - 25,
					Math.min(2, Math.max(0.8, effTremor * 1.5)),
					rng,
				);
				let driftT = 0;
				for (const ds of driftSteps) {
					if (driftT + ds.dtMs >= settleMs - 5) break;
					driftT += ds.dtMs;
					let dxPos = ds.x;
					let dyPos = ds.y;
					if (vp && vp[0] > 0 && vp[1] > 0) {
						dxPos = Math.min(
							Math.max(Math.round(dxPos), 0),
							Math.max(0, Math.floor(vp[0]) - 1),
						);
						dyPos = Math.min(
							Math.max(Math.round(dyPos), 0),
							Math.max(0, Math.floor(vp[1]) - 1),
						);
					}
					steps.push(["move", dxPos, dyPos, Number(driftT.toFixed(3))]);
					cx = dxPos;
					cy = dyPos;
				}
			}
			let t = settleMs;
			const totalClicks = Math.max(1, clickCount);
			for (let i = 0; i < totalClicks; i++) {
				if (i > 0) {
					t += 65 + 78 * rng();
					({ holdMs } = sampleClickTimings(rng));
				}
				steps.push(["down", button, Number(t.toFixed(3))]);
				let nx = cx;
				let ny = cy;
				if (totalClicks === 1) {
					const { dx, dy } = sampleClickDrift(rng);
					const sx = Math.max(-1, Math.min(1, Math.round(dx)));
					const sy = sx !== 0 ? 0 : Math.max(-1, Math.min(1, Math.round(dy)));
					nx = Math.max(1, Math.round(cx + sx));
					ny = Math.max(1, Math.round(cy + sy));
				}
				if (nx !== cx || ny !== cy) {
					const split = 0.28 + 0.44 * rng();
					t += holdMs * split;
					steps.push(["move", nx, ny, Number(t.toFixed(3))]);
					t += holdMs * (1 - split);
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

const SHIFTED_SYMBOLS = '~!@#$%^&*()_+{}|:"<>?';

export function neuromotorKeyboard(
	wpm = 68,
	typoProb = 0.015,
	layout?: string,
): Engine {
	return myuri({
		type: async (_page, text, { rng, play }) => {
			const override = currentHumanConfig();
			const { generateTypingPlan } = await import("./neuromotor.js");
			const plan = generateTypingPlan(
				text,
				override?.wpm ?? wpm,
				override?.typoProb ?? typoProb,
				rng,
				override?.layout ?? layout,
			);
			let t = 0;
			const steps: any[] = [];
			for (const st of plan) {
				t += st.flightMs;
				const ch = st.char;
				const keyName =
					ch === "\n" || ch === "\r" ? "Enter" : ch === "\t" ? "Tab" : ch;
				const code = keyName.length === 1 ? keyName.charCodeAt(0) : -1;
				if (
					st.isBackspace ||
					keyName === "Enter" ||
					keyName === "Tab" ||
					(code >= 32 && code <= 126)
				) {
					const needsShift =
						!st.isBackspace &&
						keyName.length === 1 &&
						((code >= 65 && code <= 90) || SHIFTED_SYMBOLS.includes(keyName));
					if (needsShift) {
						steps.push(["key", "Shift", "down", Number(t.toFixed(3))]);
						t += 22 + 38 * rng();
					}
					steps.push(["key", keyName, "down", Number(t.toFixed(3))]);
					t += st.holdMs;
					steps.push(["key", keyName, "up", Number(t.toFixed(3))]);
					if (needsShift) {
						t += 12 + 28 * rng();
						steps.push(["key", "Shift", "up", Number(t.toFixed(3))]);
					}
				} else {
					steps.push(["text", ch, Number(t.toFixed(3))]);
					t += st.holdMs;
				}
			}
			return play(steps);
		},
	});
}

export function neuromotorScroll(os?: string): Engine {
	return myuri({
		wheel: async (page, dx, dy, { rng, play }) => {
			const override = currentHumanConfig();
			const { generateScrollSteps } = await import("./neuromotor.js");
			const ticks = generateScrollSteps(
				dx,
				dy,
				rng,
				override?.durationScale ?? 1,
				os ?? pageOsReader(page),
			);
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

/** The engine per channel of a `humanize` setting, and the seed if given. */
export function normalize(humanize: unknown): {
	engines: Record<Channel, Engine>;
	seed?: number;
} {
	const every = (engine: () => Engine) => ({
		engines: Object.fromEntries(CHANNELS.map((c) => [c, engine()])) as Record<
			Channel,
			Engine
		>,
	});
	if (humanize === null || humanize === undefined || humanize === false)
		return every(raw);
	if (humanize === true) return every(myuri);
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
			asEngine(c, setting[c] === undefined ? myuri() : setting[c]),
		]),
	) as Record<Channel, Engine>;
	return { engines, seed };
}

/** The channels of a `humanize` setting that an engine in this process drives. */
export function drivenChannels(humanize: unknown): Channel[] {
	const { engines } = normalize(humanize);
	return CHANNELS.filter((c) => engines[c].engine !== "raw");
}
