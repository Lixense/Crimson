/**
 * myuri's smart actions on Playwright pages. The TypeScript twin of
 * python/src/crimson/_humanize_playwright.py; both are held to the sequence
 * in browser/tests/humanize/sequence.json.
 *
 * Each page of the browser (or persistent context) a humanize setting is
 * attached to gets one myuri `Actions`. It owns the timing and motion of the
 * page's input and the decisions around a click: scroll the element into
 * view, choose the point, check that a press there lands, and try again when
 * it does not. The host below sends each event through Playwright's own input
 * methods, so the page sees the same trusted events as from any Playwright
 * call, and the browser runs every channel raw.
 *
 * A raw() channel's parts are Playwright's: its moves are one event, its
 * scroll into view is Playwright's. A part passed to myuri() is called with
 * the page in place of the host. Inside it, Playwright calls are Playwright's
 * own, so page.mouse.move in a move part moves the mouse once.
 *
 * What is wrapped, per page, and the channel that drives it:
 *
 *     mouse     Mouse.move / click / dblclick; Page/Frame/Locator click,
 *               dblclick, hover, check, uncheck, setChecked, dragAndDrop /
 *               dragTo, and the click that focuses a field before fill / type /
 *               clear
 *     keyboard  Keyboard.type / press; Page/Frame/Locator fill, type, press,
 *               Locator.clear, and Locator.pressSequentially
 *     scroll    Mouse.wheel; Locator.scrollIntoViewIfNeeded, top-page scroll
 *               for below-the-fold cross-origin iframes, and the scroll into
 *               view before pointer, drag, clear, fill, type or
 *               pressSequentially
 *
 * ElementHandle methods and tap are Playwright's own. An ElementHandle cannot
 * be measured and moved to as a Locator can.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { randomBytes } from "node:crypto";
import {
	Actions,
	HIT_TEST_JS,
	type Host,
	Missed,
	makeRng,
	type Parts,
	SCROLL_PLAN_JS,
} from "@jwriter20/myuri";
import { errors } from "playwright-core";
import {
	FILL_NEEDS_CLICK,
	pageFunction,
	patchFrameFill,
} from "./driver_defaults.js";
import { OS_NAMES } from "./fingerprints.js";
import {
	asEngine,
	CHANNELS,
	type Channel,
	clearPendingClickCounts,
	consumePendingClickCount,
	type Engine,
	type HumanConfig,
	type HumanizeSetting,
	type NormalizedHumanConfig,
	normalize,
	setHumanConfigReader,
	setPageCursorReader,
	setPageOsReader,
	setSleepImpl,
	validateHumanConfig,
} from "./humanize.js";
import {
	type CursorRestorePolicy,
	createNativePointer,
	type NativePointer,
	POINTER_BACKEND_ENV,
	type PointerBackendSetting,
	parsePointerBackendSetting,
	resolvePointerBackend,
} from "./native_pointer/backend.js";
import { sampleDragTimings } from "./neuromotor.js";
import { launchOptionsOf, launchOs, type OsName, utilsDeps } from "./utils.js";
import { LeakWarning, loadWarnings } from "./warnings.js";

/**
 * `inPart`: a part of the caller's is running; its Playwright calls are
 * Playwright's.
 *
 * `inPlaywright`: inside one of Playwright's own methods. In Python the
 * client's methods call an inner layer no wrapper sits on. In the JS client
 * they call each other's public methods (Locator.click calls Frame.click,
 * Mouse.dblclick calls Mouse.click), so those calls must reach Playwright too.
 *
 * `timeout`: the action's, for the host's page reads.
 * `humanConfig`: per-call override active for the current humanized action.
 */
interface Scope {
	inPart: boolean;
	inPlaywright: boolean;
	timeout?: number;
	humanConfig?: NormalizedHumanConfig;
}
const scope = new AsyncLocalStorage<Scope>();
setHumanConfigReader(() => scope.getStore()?.humanConfig);
const within = <R>(change: Partial<Scope>, fn: () => R): R =>
	scope.run(
		{ inPart: false, inPlaywright: false, ...scope.getStore(), ...change },
		fn,
	);

const SETUP = Symbol.for("crimson.humanize");
const ACTIONS = Symbol.for("crimson.humanize-actions");
const ROUTED_FRAMES = Symbol.for("crimson.humanize-routed");
const DISPATCH_ISOLATED = Symbol.for("crimson.humanize-dispatch");
const NATIVE_POINTER = Symbol.for("crimson.native-pointer");

function resolveSetupPointerSetting(setup: Setup): PointerBackendSetting {
	return (
		setup.pointerBackend ??
		parsePointerBackendSetting(process.env[POINTER_BACKEND_ENV]) ??
		"driver"
	);
}

function useNativePointerBackend(setup: Setup): boolean {
	const setting = resolveSetupPointerSetting(setup);
	if (setting === "driver") return false;
	if (setting === "native") return true;
	return resolvePointerBackend({ backend: "auto" }) === "native";
}

function nativePointerFor(page: any, setup: Setup): NativePointer {
	if (!page[NATIVE_POINTER]) {
		const setting = resolveSetupPointerSetting(setup);
		const ptr = createNativePointer(page, {
			backend: setting === "native" ? "native" : "auto",
			...(setup.cursorRestore ? { cursorRestore: setup.cursorRestore } : {}),
		});
		page[NATIVE_POINTER] = ptr;
		if (typeof page.once === "function") {
			page.once("close", () => {
				void ptr.dispose().catch(() => undefined);
			});
		}
	}
	return page[NATIVE_POINTER] as NativePointer;
}

setPageCursorReader((page: unknown) => {
	const actions = (page as any)?.[ACTIONS] as any;
	if (actions?.placed && actions.cursor) {
		return [actions.cursor.x, actions.cursor.y];
	}
	return undefined;
});
setPageOsReader((page: unknown) => (page as any)?.[SETUP]?.os);
setSleepImpl((ms: number) => clock.sleep(ms) as Promise<void>);

// Byte-identical to the Python constants (tests/package-parity.test.ts).
export const VIEWPORT = "() => [innerWidth, innerHeight]";
// The element's client origin in its frame, or null in the top window, whose
// viewport is the page's.
export const FRAME_ORIGIN =
	"e => { if (window === window.top) return null; const r = e.getBoundingClientRect(); return [r.x, r.y]; }";
// CSS containing-block clip check used only when SCROLL_PLAN_JS clips a visible
// position:fixed or position:absolute element against a non-containing-block
// scroll container (CloakBrowser #593). Byte-identical to Python.
export const CONTAINING_BLOCK_CLIP_JS = `(el, arg) => {
  const none = (v) => !v || v === 'none';
  const fixedCB = (s) =>
    !none(s.transform) || !none(s.translate) || !none(s.rotate) || !none(s.scale) ||
    !none(s.perspective) || !none(s.filter) || !none(s.backdropFilter) ||
    /layout|paint|strict|content/.test(s.contain || '') ||
    /transform|perspective|filter/.test(s.willChange || '') ||
    /size/.test(s.containerType || '');
  const styleOf = (n) => ((n.ownerDocument && n.ownerDocument.defaultView) || window).getComputedStyle(n);
  const stepUp = (n) => {
    if (n.parentElement) return n.parentElement;
    const r = n.getRootNode();
    return r && r.host ? r.host : null;
  };
  const elStyle = styleOf(el);
  const r = el.getBoundingClientRect();
  if (!(r.width > 0 && r.height > 0) || elStyle.visibility === 'hidden') return null;
  const vw = window.innerWidth || document.documentElement.clientWidth;
  const vh = window.innerHeight || document.documentElement.clientHeight;
  const edge = (arg && arg.edge) || 0;
  let clipLeft = edge, clipRight = vw - edge, clipTop = edge, clipBottom = vh - edge;
  let pos = elStyle.position;
  let bypassedScroller = false;
  let cur = stepUp(el);
  let depth = 0;
  while (cur && depth < 60 && cur !== document.documentElement && cur !== document.body) {
    const st = styleOf(cur);
    const scrollable =
      (cur.scrollHeight > cur.clientHeight + 1 && (st.overflowY === 'scroll' || st.overflowY === 'auto')) ||
      (cur.scrollWidth > cur.clientWidth + 1 && (st.overflowX === 'scroll' || st.overflowX === 'auto'));
    if (pos === 'fixed' && !fixedCB(st)) {
      if (scrollable) bypassedScroller = true;
      cur = stepUp(cur);
      depth++;
      continue;
    }
    if (pos === 'absolute' && st.position === 'static' && !fixedCB(st)) {
      if (scrollable) bypassedScroller = true;
      cur = stepUp(cur);
      depth++;
      continue;
    }
    pos = st.position;
    if (
      scrollable ||
      st.overflow === 'hidden' || st.overflow === 'clip' ||
      st.overflowY === 'hidden' || st.overflowY === 'clip' ||
      st.overflowX === 'hidden' || st.overflowX === 'clip'
    ) {
      const cr = cur.getBoundingClientRect();
      clipLeft = Math.max(clipLeft, cr.left);
      clipRight = Math.min(clipRight, cr.right);
      clipTop = Math.max(clipTop, cr.top);
      clipBottom = Math.min(clipBottom, cr.bottom);
    }
    cur = stepUp(cur);
    depth++;
  }
  if (!bypassedScroller) return { escaped: false };
  const left = Math.max(r.left, clipLeft);
  const top = Math.max(r.top, clipTop);
  const right = Math.min(r.right, clipRight);
  const bottom = Math.min(r.bottom, clipBottom);
  const region = right - left >= 6 && bottom - top >= 6
    ? { x: left, y: top, width: right - left, height: bottom - top }
    : null;
  return {
    escaped: true,
    region,
    inView: region !== null && r.top >= clipTop && r.bottom <= clipBottom && r.left >= clipLeft && r.right <= clipRight,
  };
}`;

type Original = (...args: any[]) => Promise<any>;
type Options = Record<string, any>;
type Flow = (
	setup: Setup,
	actions: Actions<any>,
	locator: any,
	original: Original,
	args: any[],
	humanCfg?: NormalizedHumanConfig,
) => Promise<any> | null;

/** The clock myuri's waits are on. */
export const clock = {
	now: () => performance.now(),
	sleep: (ms: number) => new Promise((resolve) => setTimeout(resolve, ms)),
};

/** `fn` as Playwright's own: a call it makes on a wrapped method passes through. */
function direct<F extends Original>(fn: F): F {
	return ((...args: any[]) =>
		within({ inPlaywright: true }, () => fn(...args))) as F;
}

async function raceTimeout<T>(
	promise: Promise<T>,
	timeoutMs: number | undefined,
	label: string,
): Promise<T> {
	if (!timeoutMs || timeoutMs <= 0) return promise;
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		return await Promise.race([
			promise,
			new Promise<never>((_, reject) => {
				timer = setTimeout(
					() =>
						reject(
							new errors.TimeoutError(
								`Timeout ${timeoutMs}ms exceeded: ${label}`,
							),
						),
					timeoutMs,
				);
			}),
		]);
	} finally {
		if (timer !== undefined) clearTimeout(timer);
	}
}

/** myuri's host on one page: every event is a Playwright input call. */
function host(page: any): Host<any> {
	const { mouse, keyboard } = page;
	const down = direct(mouse.down.bind(mouse));
	const up = direct(mouse.up.bind(mouse));
	const timeout = () => scope.getStore()?.timeout;
	let activeClickCount: number | undefined;
	const readViewport = (): Promise<[number, number]> =>
		raceTimeout<[number, number]>(
			page.evaluate(pageFunction(VIEWPORT)),
			timeout(),
			"viewport evaluation timed out",
		);
	return {
		move: direct(mouse.move.bind(mouse)),
		click: async (button, clickCount, holdMs) => {
			await down({ button, clickCount });
			await clock.sleep(holdMs);
			await up({ button, clickCount });
		},
		down: (button) => {
			const clickCount = consumePendingClickCount(page);
			activeClickCount = clickCount;
			return clickCount !== undefined
				? down({ button, clickCount })
				: down({ button });
		},
		up: (button) => {
			const clickCount = activeClickCount;
			activeClickCount = undefined;
			return clickCount !== undefined
				? up({ button, clickCount })
				: up({ button });
		},
		wheel: direct(mouse.wheel.bind(mouse)),
		keyDown: direct(keyboard.down.bind(keyboard)),
		keyUp: direct(keyboard.up.bind(keyboard)),
		insertText: direct(keyboard.insertText.bind(keyboard)),
		evaluate: async (target, fn, arg) => {
			const t = timeout();
			const result = await target.evaluate(fn, arg, { timeout: t });
			if (
				(fn as unknown) === (SCROLL_PLAN_JS as unknown) &&
				result &&
				typeof result === "object" &&
				result.box &&
				(result.region == null || (!result.inView && result.isPage === false))
			) {
				const vp = await readViewport();
				if (Array.isArray(vp) && vp.length >= 2) {
					const [vw, vh] = vp;
					const b = result.box;
					const overlapsVp =
						b.x + b.width > 0 && b.x < vw && b.y + b.height > 0 && b.y < vh;
					if (overlapsVp) {
						const edge =
							arg && typeof arg === "object"
								? ((arg as Record<string, unknown>).edge ?? 0)
								: 0;
						const repaired = await target.evaluate(
							pageFunction(CONTAINING_BLOCK_CLIP_JS),
							{ edge },
							{ timeout: t },
						);
						if (repaired?.escaped && repaired.region) {
							return {
								...result,
								region: repaired.region,
								inView: Boolean(repaired.inView ?? true),
								deltaY: 0,
							};
						}
					}
				}
			}
			return result;
		},
		offset: async (target) => {
			const origin = await target.evaluate(
				pageFunction(FRAME_ORIGIN),
				undefined,
				{ timeout: timeout() },
			);
			if (origin === null) return [0, 0];
			const box = await target.boundingBox({ timeout: timeout() });
			return box ? [box.x - origin[0], box.y - origin[1]] : null;
		},
		viewport: readViewport,
		now: () => clock.now(),
		sleep: (ms) => clock.sleep(ms),
	};
}

// ---- parts -----------------------------------------------------------------

const LOCATOR_ORIGINALS = new WeakMap<object, Record<string, Original>>();

function locatorOriginal(locator: any, name: string): Original {
	return (
		LOCATOR_ORIGINALS.get(locator.constructor) as Record<string, Original>
	)[name];
}

// What myuri calls for a raw() channel: the parts its other channels' flows use.
const RAW_PARTS: Record<Channel, Parts<any>> = {
	mouse: { move: (_host, x, y, { play }) => play([["move", x, y, 0]]) },
	keyboard: {},
	scroll: {
		intoView: (_host, locator) =>
			locatorOriginal(locator, "scrollIntoViewIfNeeded")(locator, {
				timeout: scope.getStore()?.timeout,
			}),
	},
};

function syncCursor(from: Actions<any>, to: Actions<any>): void {
	if (from === to) return;
	const src = from as any;
	const dst = to as any;
	dst.cursor = src.cursor ? { ...src.cursor } : null;
	dst.placed = src.placed;
	dst.movedAt = src.movedAt;
	dst.releasedAt = src.releasedAt;
}

async function withCursorSync<R>(
	activeActions: Actions<any>,
	baseActions: Actions<any>,
	run: () => Promise<R>,
): Promise<R> {
	if (activeActions === baseActions) return run();
	try {
		return await run();
	} finally {
		syncCursor(activeActions, baseActions);
	}
}

/** After myuri's vertical scroll-into-view, scroll horizontally if the element
 * still sits outside `[0, vw]` (CloakBrowser #521). */
async function scrollHorizontalIfNeeded(
	actions: Actions<any>,
	target: any,
): Promise<void> {
	const vp = await actions.host.viewport();
	if (!vp || vp.length < 2 || vp[0] <= 0 || vp[1] <= 0) return;
	const vw = vp[0];
	for (let pass = 0; pass < 3; pass++) {
		const plan = await actions.measure(target);
		if (!plan?.box) return;
		const box = plan.box;
		if (box.x >= 0 && box.x + box.width <= vw) return;
		const deltaX = box.x + box.width / 2 - vw * 0.5;
		if (Math.abs(deltaX) < 1) return;
		const prevX = box.x;
		await actions.move(plan.hoverX, plan.hoverY);
		await actions.wheel(deltaX, 0);
		await (actions as any).landed(target);
		const after = await actions.measure(target);
		if (!after?.box || Math.abs(after.box.x - prevX) < 0.5) return;
	}
}

class Setup {
	// One stream for every page, so two pages never replay the same draws.
	readonly rng: () => number;

	constructor(
		readonly engines: Record<Channel, Engine>,
		seed: number,
		readonly os: OsName,
		rng?: () => number,
		readonly pointerBackend?: PointerBackendSetting,
		readonly cursorRestore?: CursorRestorePolicy,
	) {
		this.rng = rng ?? makeRng(seed);
	}

	/** Whether myuri drives the channel for the call being made. */
	drives(channel: Channel): boolean {
		const current = scope.getStore();
		return (
			this.engines[channel].engine === "myuri" &&
			!current?.inPart &&
			!current?.inPlaywright
		);
	}

	/** Return a per-call [Setup, Actions] when `humanCfg` overrides channels,
	 * seed, or myuri's wpm; otherwise reuse the page's existing setup & actions. */
	override(
		page: any,
		baseActions: Actions<any>,
		humanCfg?: NormalizedHumanConfig,
	): [Setup, Actions<any>] {
		if (!humanCfg) return [this, baseActions];
		const hasChannel = CHANNELS.some((ch) => humanCfg[ch] !== undefined);
		const hasSeed = humanCfg.seed !== undefined;
		const resolvedKb =
			humanCfg.keyboard !== undefined
				? asEngine("keyboard", humanCfg.keyboard)
				: this.engines.keyboard;
		const hasMyuriWpm =
			humanCfg.wpm !== undefined &&
			resolvedKb.engine === "myuri" &&
			resolvedKb.options.type === undefined;
		if (!(hasChannel || hasSeed || hasMyuriWpm)) return [this, baseActions];

		const engines = Object.fromEntries(
			CHANNELS.map((ch) => [
				ch,
				ch === "keyboard"
					? { ...resolvedKb, options: { ...resolvedKb.options } }
					: humanCfg[ch] !== undefined
						? asEngine(ch, humanCfg[ch])
						: { ...this.engines[ch], options: { ...this.engines[ch].options } },
			]),
		) as Record<Channel, Engine>;
		if (hasMyuriWpm && engines.keyboard.engine === "myuri") {
			engines.keyboard = {
				engine: "myuri",
				options: { ...engines.keyboard.options, wpm: humanCfg.wpm },
			};
		}
		const rng = hasSeed ? makeRng(humanCfg.seed as number) : this.rng;
		const scoped = new Setup(
			engines,
			0,
			this.os,
			rng,
			this.pointerBackend,
			this.cursorRestore,
		);
		const scopedActions = scoped.actions(page);
		syncCursor(baseActions, scopedActions);
		return [scoped, scopedActions];
	}

	actions(page: any): Actions<any> {
		const parts: Record<string, unknown> = {};
		for (const channel of CHANNELS) {
			const { engine, options } = this.engines[channel];
			if (engine === "raw") Object.assign(parts, RAW_PARTS[channel]);
			else
				for (const [name, fn] of Object.entries(options))
					if (name !== "wpm")
						// A part of the caller's, called with the page in place of the host;
						// one that throws rejects, as Playwright's methods do.
						parts[name] = async (_host: unknown, ...args: unknown[]) =>
							within({ inPart: true }, () =>
								(fn as (...a: unknown[]) => unknown)(page, ...args),
							);
		}
		let act!: Actions<any>;
		if (
			this.engines.scroll.engine === "myuri" &&
			parts.intoView === undefined
		) {
			parts.intoView = async (
				_host: unknown,
				target: unknown,
				ctx: { default: () => Promise<void> },
			) => {
				await ctx.default();
				await scrollHorizontalIfNeeded(act, target);
			};
		}
		act = new Actions(host(page), this.rng, {
			os: this.os,
			// Crimson identities point with a mouse, whose wheel turns in notches.
			device: "mouse",
			wpm: this.engines.keyboard.options.wpm,
			parts,
		});
		return act;
	}
}

// ---- flows -----------------------------------------------------------------

const timed = <R>(
	timeout: number | undefined,
	fn: () => Promise<R>,
	humanConfig?: NormalizedHumanConfig,
) =>
	within(
		humanConfig !== undefined ? { timeout, humanConfig } : { timeout },
		fn,
	);

function extractHumanConfig(options: Options | undefined): {
	humanConfig: HumanConfig;
	cleanOptions: Options;
} {
	if (!options || typeof options !== "object") {
		return { humanConfig: undefined, cleanOptions: options ?? {} };
	}
	if (!("humanConfig" in options) && !("human_config" in options)) {
		return { humanConfig: undefined, cleanOptions: options };
	}
	const { humanConfig, human_config, ...rest } = options;
	return {
		humanConfig: (humanConfig ?? human_config) as HumanConfig,
		cleanOptions: rest,
	};
}

function boxesStable(
	a: { x: number; y: number; width: number; height: number },
	b: { x: number; y: number; width: number; height: number },
): boolean {
	return (
		Math.abs(a.x - b.x) <= 0.5 &&
		Math.abs(a.y - b.y) <= 0.5 &&
		Math.abs(a.width - b.width) <= 0.5 &&
		Math.abs(a.height - b.height) <= 0.5
	);
}

/**
 * Auto-wait for `locator` to be visible, enabled (when required), and
 * layout-stable before humanized pointer/type/scroll actions.
 *
 * Skipped when `force: true` or `humanConfig: { actionability: false }`.
 */
async function waitForActionable(
	locator: any,
	name: string,
	options: Options,
	timeout: number | undefined,
	requireEnabled: boolean,
	humanCfg?: NormalizedHumanConfig,
): Promise<void> {
	if (options.force || humanCfg?.actionability === false) return;
	if (typeof locator.waitFor !== "function") return;

	const effectiveTimeout = timeout ?? timeoutOf(locator, options);
	const deadline =
		effectiveTimeout && effectiveTimeout > 0
			? clock.now() + effectiveTimeout
			: null;
	const remaining = () =>
		deadline === null ? 0 : Math.max(1, deadline - clock.now());
	const checkDeadline = (reason: string) => {
		if (deadline !== null && clock.now() >= deadline) {
			throw new errors.TimeoutError(
				`Timeout ${effectiveTimeout}ms exceeded: ${name} ${reason}`,
			);
		}
	};

	// 1. Visible
	await locator.waitFor({ state: "visible", timeout: remaining() });

	// 2. Enabled (for interactive click/check/fill/type actions)
	if (requireEnabled && typeof locator.isEnabled === "function") {
		while (!(await locator.isEnabled({ timeout: remaining() }))) {
			checkDeadline("element is not enabled");
			const waitMs =
				deadline === null
					? 25
					: Math.min(25, Math.max(1, deadline - clock.now()));
			await clock.sleep(waitMs);
		}
	}

	// 3. Stable bounding box across two consecutive samples
	const stabilityMs = humanCfg?.stabilityMs ?? 50;
	if (stabilityMs > 0 && typeof locator.boundingBox === "function") {
		let prev = await locator.boundingBox({ timeout: remaining() });
		for (;;) {
			checkDeadline("element is not stable");
			const waitMs =
				deadline === null
					? stabilityMs
					: Math.min(stabilityMs, Math.max(1, deadline - clock.now()));
			await clock.sleep(waitMs);
			const curr = await locator.boundingBox({ timeout: remaining() });
			if (prev && curr && boxesStable(prev, curr)) break;
			prev = curr;
		}
	}
}

function timeoutOf(locator: any, options: Options): number {
	return options.timeout ?? locator.page()._timeoutSettings.timeout({}).timeout;
}

function locatorFrame(locator: any): any {
	if (!locator || typeof locator !== "object") return null;
	if (typeof locator.frame === "function") {
		try {
			return locator.frame();
		} catch {
			return null;
		}
	}
	if (locator.frame && typeof locator.frame === "object") return locator.frame;
	return locator._frame ?? null;
}

function topChildFrame(frame: any, mainFrame: any): any {
	let cur = frame;
	const seen = new Set<any>();
	while (cur && !seen.has(cur)) {
		seen.add(cur);
		let parent: any = null;
		if (typeof cur.parentFrame === "function") {
			try {
				parent = cur.parentFrame();
			} catch {
				parent = null;
			}
		} else if (cur.parentFrame && typeof cur.parentFrame === "object") {
			parent = cur.parentFrame;
		}
		if (!parent || parent === mainFrame) return cur;
		cur = parent;
	}
	return frame;
}

function hasEnterFrameSelector(locator: any): boolean {
	const sel = locator?._selector;
	return (
		typeof sel === "string" && sel.includes("internal:control=enter-frame")
	);
}

function boxOutsideViewport(
	box:
		| { x: number; y: number; width: number; height: number }
		| null
		| undefined,
	vw: number,
	vh: number,
): boolean {
	if (!box) return false;
	return (
		box.y < 0 || box.y + box.height > vh || box.x < 0 || box.x + box.width > vw
	);
}

function safeTopPagePoint(
	vw: number,
	vh: number,
	frameBox:
		| { x: number; y: number; width: number; height: number }
		| null
		| undefined,
): [number, number] {
	const hx = vw * 0.5;
	const hy = vh * 0.5;
	if (!frameBox) return [hx, hy];
	const { x: fx, y: fy, width: fw, height: fh } = frameBox;
	if (!(fx <= hx && hx <= fx + fw && fy <= hy && hy <= fy + fh)) {
		return [hx, hy];
	}
	if (fx > 16) return [Math.max(8, Math.min(vw - 8, fx * 0.5)), hy];
	if (fy > 16) return [hx, Math.max(8, Math.min(vh - 8, fy * 0.5))];
	if (fx + fw < vw - 16)
		return [Math.min(vw - 8, fx + fw + (vw - (fx + fw)) * 0.5), hy];
	if (fy + fh < vh - 16)
		return [hx, Math.min(vh - 8, fy + fh + (vh - (fy + fh)) * 0.5)];
	return [Math.max(8, vw * 0.04), Math.max(8, vh * 0.04)];
}

/**
 * When `locator` lives inside a child iframe (including cross-origin iframes
 * below the fold), scroll the top page with humanized wheel steps first so
 * `myuri` / `neuromotor` never clamps to the top viewport edge.
 */
async function ensureIframeInView(
	setup: Setup,
	actions: Actions<any>,
	locator: any,
	timeout: number | undefined,
): Promise<void> {
	const page = typeof locator.page === "function" ? locator.page() : null;
	if (!page) return;
	const frame = locatorFrame(locator);
	const mainFrame =
		typeof page.mainFrame === "function" ? page.mainFrame() : null;
	const isChildFrame = Boolean(frame && mainFrame && frame !== mainFrame);
	const hasEnterFrame = hasEnterFrameSelector(locator);
	if (!isChildFrame && !hasEnterFrame) return;

	const vp = await actions.host.viewport();
	if (!vp || vp.length < 2 || vp[0] <= 0 || vp[1] <= 0) return;
	const [vw, vh] = vp;

	let frameEl: any = null;
	if (isChildFrame) {
		const topChild = topChildFrame(frame, mainFrame);
		if (typeof topChild?.frameElement === "function") {
			frameEl = await topChild.frameElement();
		}
	}

	const effTimeout = timeout ?? timeoutOf(locator, {});
	const finishPos = Number((actions as any).finishPosition ?? 0.5) || 0.5;

	for (let pass = 0; pass < 3; pass++) {
		const frameBox =
			frameEl && typeof frameEl.boundingBox === "function"
				? await frameEl.boundingBox()
				: null;
		const targetBox =
			typeof locator.boundingBox === "function"
				? await locator.boundingBox({ timeout: effTimeout })
				: null;

		const activeBox = boxOutsideViewport(targetBox, vw, vh)
			? targetBox
			: boxOutsideViewport(frameBox, vw, vh)
				? frameBox
				: null;
		if (!activeBox) return;

		const deltaY =
			activeBox.y < 0 || activeBox.y + activeBox.height > vh
				? activeBox.y + activeBox.height / 2 - vh * finishPos
				: 0;
		const deltaX =
			activeBox.x < 0 || activeBox.x + activeBox.width > vw
				? activeBox.x + activeBox.width / 2 - vw * 0.5
				: 0;
		if (Math.abs(deltaY) < 1 && Math.abs(deltaX) < 1) return;

		if (setup.drives("scroll")) {
			const [hx, hy] = safeTopPagePoint(vw, vh, frameBox);
			await actions.move(hx, hy);
			await actions.wheel(deltaX, deltaY);
			await actions.host.sleep(50);
		} else {
			if (frameEl && typeof frameEl.scrollIntoViewIfNeeded === "function") {
				await frameEl.scrollIntoViewIfNeeded({ timeout: effTimeout });
			} else {
				await actions.host.wheel(deltaX, deltaY);
			}
			return;
		}
	}
}

async function scrollIntoView(
	setup: Setup,
	actions: Actions<any>,
	locator: any,
	timeout?: number,
): Promise<void> {
	await ensureIframeInView(setup, actions, locator, timeout);
	await actions.intoView(locator);
}

function selectAllChord(setup: Setup): string {
	return setup.os === "macos" ? "Meta+a" : "Control+a";
}

/** myuri's click (or, for hover, its move) onto the locator, failing as
 * Playwright's action does: a timeout naming why the point was never reached. */
async function reach(
	setup: Setup,
	actions: Actions<any>,
	locator: any,
	name: string,
	options: Options,
	timeout: number,
): Promise<void> {
	await ensureIframeInView(setup, actions, locator, timeout);
	if (
		useNativePointerBackend(setup) &&
		(!options.modifiers || options.modifiers.length === 0) &&
		!options.position
	) {
		const page = typeof locator.page === "function" ? locator.page() : null;
		if (page) {
			const ptr = nativePointerFor(page, setup);
			if (name === "hover") {
				const box = await locator.boundingBox({ timeout });
				if (box) {
					const res = await ptr.move(
						box.x + box.width / 2,
						box.y + box.height / 2,
					);
					actions.moved(res.endpoint.x, res.endpoint.y);
					return;
				}
			} else {
				const res = await ptr.click(locator, {
					button: options.button ?? "left",
					clickCount: options.clickCount ?? (name === "dblclick" ? 2 : 1),
					timeout,
				});
				actions.moved(res.endpoint.x, res.endpoint.y);
				return;
			}
		}
	}
	try {
		await actions.click(locator, {
			button: options.button ?? "left",
			clickCount: options.clickCount ?? (name === "dblclick" ? 2 : 1),
			modifiers: options.modifiers ?? [],
			position: options.position,
			force: Boolean(options.force),
			press: name !== "hover",
			// 0 is no timeout, as in Playwright.
			timeout,
		});
	} catch (error) {
		if (!(error instanceof Missed)) throw error;
		throw new errors.TimeoutError(
			`Timeout ${timeout}ms exceeded: ${name} ${error.message}`,
		);
	}
}

/** click / dblclick / hover / check / uncheck. */
function pointer(name: string): Flow {
	return (setup, actions, locator, original, [options = {}], humanCfg) => {
		if (options.trial || !(setup.drives("mouse") || setup.drives("scroll")))
			return null;
		const timeout = timeoutOf(locator, options);
		const mouse = setup.drives("mouse");
		const requireEnabled = name !== "hover";
		return timed(
			timeout,
			async () => {
				await waitForActionable(
					locator,
					name,
					options,
					timeout,
					requireEnabled,
					humanCfg,
				);
				if (!mouse) {
					await scrollIntoView(setup, actions, locator, timeout);
					return original(locator, options);
				}
				const checkbox = name === "check" || name === "uncheck";
				if (
					checkbox &&
					(await locator.isChecked({ timeout })) === (name === "check")
				)
					return;
				await reach(setup, actions, locator, name, options, timeout);
				if (
					checkbox &&
					(await locator.isChecked({ timeout })) !== (name === "check")
				)
					throw new Error(
						`Clicking the checkbox did not change its state (${name})`,
					);
			},
			humanCfg,
		);
	};
}

/** setChecked(checked, options): inspect isChecked() and humanized-click only when toggling. */
const setCheckedFlow: Flow = (
	setup,
	actions,
	locator,
	original,
	[checkedArg, options = {}],
	humanCfg,
) => {
	if (options.trial || !(setup.drives("mouse") || setup.drives("scroll")))
		return null;
	const checked = Boolean(checkedArg);
	const actionName = checked ? "check" : "uncheck";
	const timeout = timeoutOf(locator, options);
	const mouse = setup.drives("mouse");
	return timed(
		timeout,
		async () => {
			await waitForActionable(
				locator,
				"setChecked",
				options,
				timeout,
				true,
				humanCfg,
			);
			if (!mouse) {
				await scrollIntoView(setup, actions, locator, timeout);
				return original(locator, checked, options);
			}
			if (Boolean(await locator.isChecked({ timeout })) === checked) return;
			await reach(setup, actions, locator, actionName, options, timeout);
			if (Boolean(await locator.isChecked({ timeout })) !== checked) {
				throw new Error(
					`Clicking the checkbox did not change its state (setChecked(${checked}))`,
				);
			}
		},
		humanCfg,
	);
};

/** The click before a fill/type/clear (driver_defaults), with myuri's move
 * when it drives the mouse. Returns `false` when an overlay prevented clicking
 * so the caller can still DOM-focus before typing. */
async function clickToFocus(
	setup: Setup,
	actions: Actions<any>,
	locator: any,
	options: Options,
): Promise<boolean> {
	const timeout = timeoutOf(locator, options);
	if (
		!(await locator.evaluate(pageFunction(FILL_NEEDS_CLICK), undefined, {
			timeout,
		}))
	)
		return true;
	await scrollIntoView(setup, actions, locator, timeout);
	if ((await locator.evaluate(HIT_TEST_JS, null, { timeout })) !== null)
		return false;
	if (setup.drives("mouse"))
		await reach(
			setup,
			actions,
			locator,
			"click",
			{ force: options.force },
			timeout,
		);
	else
		await locatorOriginal(locator, "click")(locator, {
			timeout,
			force: options.force,
		});
	return true;
}

/** clear(): clickToFocus -> humanized Control+a / Meta+a -> Backspace. */
const clearFlow: Flow = (
	setup,
	actions,
	locator,
	original,
	[options = {}],
	humanCfg,
) => {
	const keyboard = setup.drives("keyboard");
	const mouse = setup.drives("mouse");
	const scroll = setup.drives("scroll");
	if (!(keyboard || mouse || scroll)) return null;
	return timed(
		options.timeout,
		async () => {
			const timeout = timeoutOf(locator, options);
			await waitForActionable(
				locator,
				"clear",
				options,
				options.timeout,
				true,
				humanCfg,
			);
			if (scroll) await scrollIntoView(setup, actions, locator, timeout);
			const focusedByClick = await clickToFocus(
				setup,
				actions,
				locator,
				options,
			);
			if (!keyboard) return original(locator, options);
			if (!focusedByClick && typeof locator.focus === "function")
				await locator.focus({ timeout });
			await actions.key(selectAllChord(setup));
			await actions.key("Backspace");
		},
		humanCfg,
	);
};

/** fill / type / pressSequentially / press on a locator. */
function keys(kind: "fill" | "type" | "press"): Flow {
	return (
		setup,
		actions,
		locator,
		original,
		[text, options = {}],
		humanCfg,
	) => {
		const keyboard = setup.drives("keyboard");
		const scroll = kind !== "press" && setup.drives("scroll");
		const mouse = (kind === "fill" || kind === "type") && setup.drives("mouse");
		if (!(keyboard || mouse || scroll)) return null;
		return timed(
			options.timeout,
			async () => {
				const timeout = timeoutOf(locator, options);
				await waitForActionable(
					locator,
					kind,
					options,
					options.timeout,
					kind !== "press",
					humanCfg,
				);
				if (scroll) await scrollIntoView(setup, actions, locator, timeout);
				let focusedByClick = true;
				if (kind === "fill" || kind === "type")
					focusedByClick = await clickToFocus(setup, actions, locator, options);
				if (!keyboard || (kind !== "fill" && text === ""))
					return original(locator, text, options);
				if (kind === "fill") {
					if (!focusedByClick && typeof locator.focus === "function")
						await locator.focus({ timeout });
					// Select-all + Backspace replaces the field via real trusted key events.
					await actions.key(selectAllChord(setup));
					await actions.key("Backspace");
					if (text === "") return;
					return actions.type(text);
				}
				if (kind === "type") {
					if (!focusedByClick && typeof locator.focus === "function")
						await locator.focus({ timeout });
					return actions.type(text);
				}
				await locator.focus({ timeout });
				return actions.key(text);
			},
			humanCfg,
		);
	};
}

async function dragPoint(
	actions: Actions<any>,
	plan: any,
	position?: { x: number; y: number },
): Promise<[number, number]> {
	if (position) {
		const [left, top] = plan.borders;
		return [plan.box.x + left + position.x, plan.box.y + top + position.y];
	}
	const region = plan.region ?? plan.box;
	const pt = (await (actions as any).part("point", [region, 0])) as {
		x: number;
		y: number;
	};
	return [pt.x, pt.y];
}

/** dragTo(target, options): humanized move to source -> pause -> down -> curved move to target -> settle -> up. */
const dragToFlow: Flow = (
	setup,
	actions,
	locator,
	original,
	[target, options = {}],
	humanCfg,
) => {
	if (options.trial || !(setup.drives("mouse") || setup.drives("scroll")))
		return null;
	const timeout = timeoutOf(locator, options);
	const mouse = setup.drives("mouse");
	return timed(
		timeout,
		async () => {
			await waitForActionable(
				locator,
				"dragTo",
				options,
				timeout,
				false,
				humanCfg,
			);
			await waitForActionable(
				target,
				"dragTo",
				options,
				timeout,
				false,
				humanCfg,
			);
			if (!mouse) {
				await scrollIntoView(setup, actions, locator, timeout);
				return original(locator, target, options);
			}

			await scrollIntoView(setup, actions, locator, timeout);
			const srcPlan = await actions.measure(locator);
			if (!srcPlan) {
				throw new errors.TimeoutError(
					`Timeout ${timeout}ms exceeded: dragTo source element is not visible`,
				);
			}
			const [sx, sy] = await dragPoint(
				actions,
				srcPlan,
				options.sourcePosition,
			);
			const dragTiming = sampleDragTimings(actions.rng);
			await actions.move(sx, sy);
			await actions.host.sleep(dragTiming.preDownMs);

			clearPendingClickCounts(locator.page());
			await actions.host.down("left");
			try {
				await scrollIntoView(setup, actions, target, timeout);
				const dstPlan = await actions.measure(target);
				if (!dstPlan) {
					throw new errors.TimeoutError(
						`Timeout ${timeout}ms exceeded: dragTo target element is not visible`,
					);
				}
				const [tx, ty] = await dragPoint(
					actions,
					dstPlan,
					options.targetPosition,
				);
				const dragHumanCfg: NormalizedHumanConfig = {
					...(humanCfg ?? {}),
					durationScale:
						(humanCfg?.durationScale ?? 1) * dragTiming.durationScale,
					overshootProb:
						humanCfg?.overshootProb !== undefined
							? Math.min(humanCfg.overshootProb, 0.04)
							: dragTiming.overshootProb,
				};
				await within({ humanConfig: dragHumanCfg }, () => actions.move(tx, ty));
				await actions.host.sleep(dragTiming.preUpMs);
			} finally {
				await actions.host.up("left");
				(actions as any).releasedAt = actions.host.now();
			}
		},
		humanCfg,
	);
};

/** selectOption(): humanized scroll + hover approach with strict timeout
 * deadline enforcement, delegating option selection to Playwright natively
 * (immune to X11 popup highlight bugs, arrow-walk timeouts, and post-nav stale reads). */
const selectOptionFlow: Flow = (
	setup,
	actions,
	locator,
	original,
	[values, options = {}],
	humanCfg,
) => {
	if (!(setup.drives("mouse") || setup.drives("scroll"))) return null;
	const timeout = timeoutOf(locator, options);
	const mouse = setup.drives("mouse");
	return timed(
		timeout,
		async () => {
			const deadline =
				timeout && timeout > 0 ? actions.host.now() + timeout : null;
			const remaining = () =>
				deadline === null ? 0 : Math.max(1, deadline - actions.host.now());
			const checkDeadline = () => {
				if (deadline !== null && actions.host.now() >= deadline) {
					throw new errors.TimeoutError(
						`Timeout ${timeout}ms exceeded: selectOption`,
					);
				}
			};
			await waitForActionable(
				locator,
				"selectOption",
				options,
				remaining(),
				true,
				humanCfg,
			);
			checkDeadline();
			if (mouse) {
				await reach(
					setup,
					actions,
					locator,
					"hover",
					{ force: options.force },
					remaining(),
				);
			} else {
				await scrollIntoView(setup, actions, locator, remaining());
			}
			checkDeadline();
			const callOptions =
				deadline !== null ? { ...options, timeout: remaining() } : options;
			return original(locator, values, callOptions);
		},
		humanCfg,
	);
};

const scrollLocator: Flow = (
	setup,
	actions,
	locator,
	_original,
	[options = {}],
	humanCfg,
) =>
	setup.drives("scroll")
		? timed(
				options.timeout,
				async () => {
					await waitForActionable(
						locator,
						"scrollIntoViewIfNeeded",
						options,
						options.timeout,
						false,
						humanCfg,
					);
					return scrollIntoView(setup, actions, locator, options.timeout);
				},
				humanCfg,
			)
		: null;

const LOCATOR_FLOWS: Record<string, Flow> = {
	click: pointer("click"),
	dblclick: pointer("dblclick"),
	hover: pointer("hover"),
	check: pointer("check"),
	uncheck: pointer("uncheck"),
	setChecked: setCheckedFlow,
	clear: clearFlow,
	fill: keys("fill"),
	type: keys("type"),
	pressSequentially: keys("type"),
	press: keys("press"),
	dragTo: dragToFlow,
	selectOption: selectOptionFlow,
	scrollIntoViewIfNeeded: scrollLocator,
};

const LOCATOR_OPTION_INDEX: Record<string, number> = {
	click: 0,
	dblclick: 0,
	hover: 0,
	check: 0,
	uncheck: 0,
	setChecked: 1,
	clear: 0,
	fill: 1,
	type: 1,
	pressSequentially: 1,
	press: 1,
	dragTo: 1,
	selectOption: 1,
	scrollIntoViewIfNeeded: 0,
};

/** Route a Locator class's input methods through myuri on the locator's page.
 * A page with no humanize setting (any other browser) gets the original. */
function patchLocatorClass(cls: any): void {
	if (LOCATOR_ORIGINALS.has(cls)) return;
	const originals: Record<string, Original> = {};
	LOCATOR_ORIGINALS.set(cls, originals);
	for (const [name, flow] of Object.entries(LOCATOR_FLOWS)) {
		const original = cls.prototype[name];
		if (typeof original !== "function") continue;
		originals[name] = direct((locator: any, ...args: any[]) =>
			original.apply(locator, args),
		);
		const optIdx = LOCATOR_OPTION_INDEX[name] ?? 0;
		cls.prototype[name] = function (...args: any[]) {
			const page = this.page();
			const setup: Setup | undefined = page?.[SETUP];
			const rawOpt = args[optIdx];
			const { humanConfig, cleanOptions } = extractHumanConfig(rawOpt);
			const cleanArgs =
				rawOpt !== undefined
					? args.map((a, i) => (i === optIdx ? cleanOptions : a))
					: args;
			if (!setup || humanConfig === false)
				return original.apply(this, cleanArgs);
			const humanCfg = validateHumanConfig(humanConfig);
			const baseActions: Actions<any> = page[ACTIONS];
			const [activeSetup, activeActions] = setup.override(
				page,
				baseActions,
				humanCfg,
			);
			const result = flow(
				activeSetup,
				activeActions,
				this,
				originals[name],
				cleanArgs,
				humanCfg,
			);
			if (result === null) return originals[name](this, ...cleanArgs);
			return withCursorSync(activeActions, baseActions, () => result);
		};
	}
}

// Page and Frame methods that take a selector, always routed to Locator when
// setup is attached so per-call humanConfig overrides work even when base
// channels are raw().
const PAGE_ROUTES: Record<string, Channel[]> = {
	click: ["mouse", "scroll"],
	dblclick: ["mouse", "scroll"],
	hover: ["mouse", "scroll"],
	check: ["mouse", "scroll"],
	uncheck: ["mouse", "scroll"],
	setChecked: ["mouse", "scroll"],
	fill: ["mouse", "keyboard", "scroll"],
	type: ["mouse", "keyboard", "scroll"],
	press: ["keyboard"],
	dragAndDrop: ["mouse", "scroll"],
	selectOption: ["mouse", "scroll"],
};
const ROUTES_WITH_ARG = ["fill", "type", "press", "setChecked", "selectOption"];

function routed(owner: any, name: string): Original {
	if (name === "dragAndDrop") {
		return (source: string, target: string, rawOptions?: Options) => {
			const { strict, ...options } = rawOptions ?? {};
			const src = owner.locator(source);
			const dst = owner.locator(target);
			return (strict ? src : src.first()).dragTo(
				strict ? dst : dst.first(),
				options,
			);
		};
	}
	const argCount = ROUTES_WITH_ARG.includes(name) ? 1 : 0;
	return (selector: string, ...rest: any[]) => {
		const { strict, ...options } = rest[argCount] ?? {};
		const locator = owner.locator(selector);
		// Without strict, Page and Frame methods act on the first match.
		return (strict ? locator : locator.first())[name](
			...rest.slice(0, argCount),
			options,
		);
	};
}

function attachPage(page: any, setup: Setup): void {
	if (page[SETUP]) return;
	const actions = setup.actions(page);
	page[ACTIONS] = actions;
	page[SETUP] = setup;
	patchLocatorClass(page.locator("html").constructor);
	const { mouse, keyboard } = page;
	const o = {
		move: direct(mouse.move.bind(mouse)),
		click: direct(mouse.click.bind(mouse)),
		dblclick: direct(mouse.dblclick.bind(mouse)),
		wheel: direct(mouse.wheel.bind(mouse)),
		type: direct(keyboard.type.bind(keyboard)),
		press: direct(keyboard.press.bind(keyboard)),
	};

	mouse.move = (x: number, y: number, options?: Options) => {
		const { humanConfig, cleanOptions } = extractHumanConfig(options);
		if (humanConfig === false) {
			actions.moved(x, y);
			return o.move(x, y, options ? cleanOptions : undefined);
		}
		const humanCfg = validateHumanConfig(humanConfig);
		const [activeSetup, activeActions] = setup.override(
			page,
			actions,
			humanCfg,
		);
		if (activeSetup.drives("mouse")) {
			if (useNativePointerBackend(activeSetup)) {
				return nativePointerFor(page, activeSetup)
					.move(x, y)
					.then((res) => {
						actions.moved(res.endpoint.x, res.endpoint.y);
					});
			}
			return withCursorSync(activeActions, actions, () =>
				within(humanCfg ? { humanConfig: humanCfg } : {}, () =>
					activeActions.move(x, y),
				),
			);
		}
		actions.moved(x, y);
		return o.move(x, y, options ? cleanOptions : undefined);
	};
	const clicking =
		(original: Original, double: boolean): Original =>
		(x: number, y: number, options: Options = {}) => {
			const { humanConfig, cleanOptions } = extractHumanConfig(options);
			if (humanConfig === false) {
				actions.moved(x, y);
				return original(x, y, cleanOptions);
			}
			const humanCfg = validateHumanConfig(humanConfig);
			const [activeSetup, activeActions] = setup.override(
				page,
				actions,
				humanCfg,
			);
			if (!activeSetup.drives("mouse")) {
				actions.moved(x, y);
				return original(x, y, cleanOptions);
			}
			const count = double ? 2 : (cleanOptions.clickCount ?? 1);
			if (useNativePointerBackend(activeSetup)) {
				return nativePointerFor(page, activeSetup)
					.click(
						{ x, y },
						{
							button: cleanOptions.button ?? "left",
							clickCount: count,
						},
					)
					.then((res) => {
						actions.moved(res.endpoint.x, res.endpoint.y);
					});
			}
			return withCursorSync(activeActions, actions, () =>
				within(humanCfg ? { humanConfig: humanCfg } : {}, () =>
					activeActions.clickAt(x, y, cleanOptions.button ?? "left", count),
				),
			);
		};
	mouse.click = clicking(o.click, false);
	mouse.dblclick = clicking(o.dblclick, true);
	// A delay is myuri's to plan.
	mouse.wheel = (dx: number, dy: number, options?: Options) => {
		const { humanConfig } = extractHumanConfig(options);
		if (humanConfig === false) return o.wheel(dx, dy);
		const humanCfg = validateHumanConfig(humanConfig);
		const [activeSetup, activeActions] = setup.override(
			page,
			actions,
			humanCfg,
		);
		return activeSetup.drives("scroll")
			? withCursorSync(activeActions, actions, () =>
					within(humanCfg ? { humanConfig: humanCfg } : {}, () =>
						activeActions.wheel(dx, dy),
					),
				)
			: o.wheel(dx, dy);
	};
	keyboard.type = (text: string, options?: Options) => {
		const { humanConfig, cleanOptions } = extractHumanConfig(options);
		if (humanConfig === false)
			return o.type(text, options ? cleanOptions : undefined);
		const humanCfg = validateHumanConfig(humanConfig);
		const [activeSetup, activeActions] = setup.override(
			page,
			actions,
			humanCfg,
		);
		return activeSetup.drives("keyboard")
			? withCursorSync(activeActions, actions, () =>
					within(humanCfg ? { humanConfig: humanCfg } : {}, () =>
						activeActions.type(text),
					),
				)
			: o.type(text, options ? cleanOptions : undefined);
	};
	keyboard.press = (key: string, options?: Options) => {
		const { humanConfig, cleanOptions } = extractHumanConfig(options);
		if (humanConfig === false)
			return o.press(key, options ? cleanOptions : undefined);
		const humanCfg = validateHumanConfig(humanConfig);
		const [activeSetup, activeActions] = setup.override(
			page,
			actions,
			humanCfg,
		);
		return activeSetup.drives("keyboard")
			? withCursorSync(activeActions, actions, () =>
					within(humanCfg ? { humanConfig: humanCfg } : {}, () =>
						activeActions.key(key),
					),
				)
			: o.press(key, options ? cleanOptions : undefined);
	};

	// page.click(selector) and friends: always route through Locator when setup
	// is attached so per-call humanConfig overrides work even on raw() channels.
	for (const name of Object.keys(PAGE_ROUTES)) page[name] = routed(page, name);
	patchFrameClass(Object.getPrototypeOf(page.mainFrame()));
}

/** Route a Frame class's input methods as a page's are, for frames of any page
 * where humanize setup is attached. */
function patchFrameClass(prototype: any): void {
	if (Object.hasOwn(prototype, ROUTED_FRAMES)) return;
	prototype[ROUTED_FRAMES] = true;
	// Fill's click-first hook stays inside this routing, whichever came first,
	// so myuri plans a fill's click once.
	patchFrameFill(prototype);
	for (const name of Object.keys(PAGE_ROUTES)) {
		const original = prototype[name];
		if (typeof original !== "function") continue;
		prototype[name] = function (...args: any[]) {
			if (scope.getStore()?.inPlaywright || !this.page()?.[SETUP])
				return original.apply(this, args);
			return routed(this, name)(...args);
		};
	}
}

function attachContext(context: any, setup: Setup): void {
	if (context[SETUP]) return;
	context[SETUP] = setup;
	context.on("page", (page: any) => attachPage(page, setup));
	for (const page of context.pages()) attachPage(page, setup);
}

/**
 * In process, Playwright's server answers inside the caller's async context, so
 * an event handler (a popup's, say) would inherit the scope of whichever wrapped
 * call was in flight.
 */
function isolateDispatch(connection: any): void {
	if (!connection || connection[DISPATCH_ISOLATED]) return;
	connection[DISPATCH_ISOLATED] = true;
	const { dispatch } = connection;
	connection.dispatch = function (...args: any[]) {
		return scope.exit(() => dispatch.apply(this, args));
	};
}

/**
 * Run myuri on every page of `target`, a Browser or BrowserContext, including
 * pages and contexts opened later, as the `humanize` setting says. Other
 * browsers in this process are untouched. `os` ("macos", "windows" or
 * "linux") is the launch identity's, whose people myuri plans for.
 * Crimson()/NewBrowser() call this themselves; for one from `connect()`,
 * launch it without humanize.
 *
 * Every draw comes from one stream, of `humanize.seed` or a random seed.
 */
export function attach<T>(
	target: T,
	humanize: HumanizeSetting,
	os: OsName,
	iKnowWhatImDoing?: boolean,
	pointerOptions?: {
		pointerBackend?: PointerBackendSetting;
		realMouse?: boolean;
		cursorRestore?: CursorRestorePolicy;
	},
): T {
	const { engines, seed } = normalize(humanize);
	if (humanize === null || humanize === undefined || humanize === false)
		return target;
	const owner = target as any;
	if (owner[SETUP])
		throw new Error("humanize is already attached to this browser");
	if (owner._connection?.isRemote())
		LeakWarning.warn(loadWarnings().humanize_remote, iKnowWhatImDoing);
	isolateDispatch(owner._connection);

	const effectivePointerBackend: PointerBackendSetting | undefined =
		pointerOptions?.pointerBackend ??
		(pointerOptions?.realMouse !== undefined
			? pointerOptions.realMouse
				? "native"
				: "driver"
			: undefined);
	const setup = new Setup(
		engines,
		seed ?? randomBytes(4).readUInt32BE(),
		os,
		undefined,
		effectivePointerBackend,
		pointerOptions?.cursorRestore,
	);

	if (typeof owner.newContext !== "function") {
		// A BrowserContext (a persistent context).
		attachContext(owner, setup);
		return target;
	}

	owner[SETUP] = setup;
	for (const context of owner.contexts()) attachContext(context, setup);
	const then: Record<string, (made: any) => any> = {
		newContext: (context) => {
			attachContext(context, setup);
			return context;
		},
		newPage: (page) => {
			attachContext(page.context(), setup);
			attachPage(page, setup);
			return page;
		},
	};
	for (const [name, attachFn] of Object.entries(then)) {
		const original = owner[name];
		owner[name] = async (...args: any[]) =>
			attachFn(await original.apply(owner, args));
	}
	return target;
}

export interface HumanizeBrowserOptions {
	humanize?: HumanizeSetting;
	os?: OsName;
	iKnowWhatImDoing?: boolean;
	i_know_what_im_doing?: boolean;
	/** Choose `"native"` (real OS mouse), `"driver"` (in-page Playwright mouse), or `"auto"`. */
	pointerBackend?: PointerBackendSetting;
	/** Shorthand boolean for `pointerBackend`: `true` = real OS mouse (`"native"`), `false` = in-page mouse (`"driver"`). */
	realMouse?: boolean;
	/** Cursor restoration policy when `realMouse: true` / `pointerBackend: "native"`. */
	cursorRestore?: CursorRestorePolicy;
}

/**
 * Composable helper that attaches humanized input (actionability-aware myuri
 * or neuromotor engines) to any Playwright `Browser` or `BrowserContext`.
 *
 * Automatically detects the identity OS when `target` was launched by Crimson /
 * Crimson; otherwise uses `os` or the host OS.
 */
export function humanizeBrowser<T>(
	target: T,
	options: HumanizeSetting | HumanizeBrowserOptions = true,
	os?: OsName,
): T {
	let setting: HumanizeSetting = true;
	let targetOs = os;
	let iKnow: boolean | undefined;
	let pointerOptions:
		| {
				pointerBackend?: PointerBackendSetting;
				realMouse?: boolean;
				cursorRestore?: CursorRestorePolicy;
		  }
		| undefined;

	if (
		options &&
		typeof options === "object" &&
		!Array.isArray(options) &&
		("humanize" in options ||
			"os" in options ||
			"iKnowWhatImDoing" in options ||
			"i_know_what_im_doing" in options ||
			"pointerBackend" in options ||
			"realMouse" in options ||
			"cursorRestore" in options)
	) {
		const opts = options as HumanizeBrowserOptions;
		setting = opts.humanize ?? true;
		targetOs ??= opts.os;
		iKnow = opts.iKnowWhatImDoing ?? opts.i_know_what_im_doing;
		if (
			opts.pointerBackend !== undefined ||
			opts.realMouse !== undefined ||
			opts.cursorRestore !== undefined
		) {
			pointerOptions = {
				pointerBackend: opts.pointerBackend,
				realMouse: opts.realMouse,
				cursorRestore: opts.cursorRestore,
			};
		}
	} else {
		setting = options as HumanizeSetting;
	}

	if (!targetOs) {
		try {
			targetOs = launchOs(launchOptionsOf(target));
		} catch {
			targetOs = OS_NAMES[utilsDeps.osName()] as OsName;
		}
	}
	return attach(target, setting, targetOs, iKnow, pointerOptions);
}
