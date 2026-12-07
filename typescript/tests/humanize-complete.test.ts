/**
 * Comprehensive tests for all Humanization & Behavioral ML upgrades (TS twin of
 * python/tests/test_humanize_complete.py):
 * - locator.setChecked / page.setChecked / frame.setChecked
 * - locator.clear (Control+a / Meta+a on macOS -> Backspace)
 * - upgraded fill() (Control+a / Meta+a -> Backspace -> typing; empty "" stops after Backspace)
 * - locator.dragTo / page.dragAndDrop / frame.dragAndDrop (curved trajectory + pauses + finally mouse.up)
 * - always-wrapped PAGE_ROUTES (per-call humanConfig on raw() base channels)
 * - cross-origin iframe below-the-fold top-page wheel scroll
 * - explicit Puppeteer humanize guard (buildPuppeteerLaunchOptions, launchPuppeteer)
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { HIT_TEST_JS, SCROLL_PLAN_JS } from "@jwriter20/myuri";
import { errors } from "playwright-core";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	attach,
	CONTAINING_BLOCK_CLIP_JS,
	clock,
	FRAME_ORIGIN,
	VIEWPORT,
} from "../src/_humanize_playwright.js";
import { FILL_NEEDS_CLICK } from "../src/driver_defaults.js";
import { ValueError } from "../src/exceptions.js";
import {
	CHANNELS,
	myuri,
	neuromotor,
	neuromotorAll,
	raw,
} from "../src/humanize.js";
import {
	buildPuppeteerLaunchOptions,
	launchPuppeteer,
} from "../src/puppeteer.js";
import type { OsName } from "../src/utils.js";
import { BUNDLE_EXE, restoreDeps, stubHost } from "./launch-host.js";

const SIZE = [1000, 700] as const;

type Box = { x: number; y: number; width: number; height: number };

const LAYOUT: Record<string, Box> = {
	"#near": { x: 500, y: 300, width: 80, height: 32 },
	"#src": { x: 120, y: 200, width: 100, height: 60 },
	"#dst": { x: 680, y: 420, width: 120, height: 70 },
	"#name": { x: 40, y: 120, width: 220, height: 28 },
	"#cb": { x: 200, y: 260, width: 24, height: 24 },
	"#fixed-in-scroller": { x: 310, y: 146, width: 44, height: 44 },
	"#truly-clipped": { x: 310, y: 146, width: 44, height: 44 },
	"#wide-right": { x: 1400, y: 300, width: 120, height: 36 },
	"#country": { x: 180, y: 220, width: 180, height: 30 },
};

function makeFakeBrowser(nowRef: { now: number }) {
	const events: any[][] = [];
	const log = (...ev: any[]) => {
		events.push([...ev, nowRef.now]);
	};

	class FakeFrameElement {
		constructor(
			readonly page: FakePage,
			readonly docBox: Box,
		) {}
		async boundingBox(): Promise<Box> {
			return {
				x: this.docBox.x - this.page.scrollX,
				y: this.docBox.y - this.page.scrollY,
				width: this.docBox.width,
				height: this.docBox.height,
			};
		}
		async scrollIntoViewIfNeeded() {
			const box = await this.boundingBox();
			if (box.y < 0 || box.y + box.height > SIZE[1]) {
				this.page.scrollY += box.y + box.height / 2 - SIZE[1] / 2;
			}
			log("frameElement.scrollIntoViewIfNeeded");
		}
	}

	class FakeLocator {
		readonly _frame: FakeFrame;
		constructor(
			readonly owner: FakePage,
			readonly selector: string,
			frame?: FakeFrame,
		) {
			this._frame = frame ?? owner.mainFrame();
		}
		page() {
			return this.owner;
		}
		first() {
			return new FakeLocator(this.owner, this.selector, this._frame);
		}
		private boxInFrame(): Box | null {
			if (this.selector === "#missing") return null;
			if (this._frame !== this.owner.mainFrame()) {
				return { ...this._frame.elements[this.selector] };
			}
			const b = { ...LAYOUT[this.selector] };
			b.x -= this.owner.scrollX;
			b.y -= this.owner.scrollY;
			return b;
		}
		private boxInPage(): Box | null {
			const b = this.boxInFrame();
			if (!b) return null;
			if (this._frame !== this.owner.mainFrame()) {
				const fbox = this._frame.topDocBox();
				b.x += fbox.x - this.owner.scrollX;
				b.y += fbox.y - this.owner.scrollY;
			}
			return b;
		}
		async click(o: any = {}) {
			if (!o.trial) {
				this.owner.toggle(this.selector);
				this.owner.focused = this.selector;
			}
			log("locator.click", this.selector, o.position ?? null);
		}
		async dblclick(o: any = {}) {
			log("locator.dblclick", this.selector, o.position ?? null);
		}
		async hover(o: any = {}) {
			log("locator.hover", this.selector, o.position ?? null);
		}
		async check(o: any = {}) {
			log("locator.check", this.selector, o.position ?? null);
		}
		async uncheck(o: any = {}) {
			log("locator.uncheck", this.selector, o.position ?? null);
		}
		async setChecked(checked: boolean, o: any = {}) {
			log("locator.setChecked", this.selector, checked, o.position ?? null);
		}
		async clear() {
			log("locator.clear", this.selector);
		}
		async fill(v: string) {
			log("locator.fill", this.selector, v);
		}
		async type(t: string) {
			log("locator.type", this.selector, t);
		}
		async pressSequentially(t: string) {
			log("locator.pressSequentially", this.selector, t);
		}
		async press(k: string) {
			log("locator.press", this.selector, k);
		}
		async dragTo(target: FakeLocator) {
			log("locator.dragTo", this.selector, target.selector);
		}
		async selectOption(values: any, o: any = {}) {
			log("locator.selectOption", this.selector, values, o?.timeout ?? null);
			return Array.isArray(values) ? values : [String(values)];
		}
		async scrollIntoViewIfNeeded() {
			log("locator.scrollIntoViewIfNeeded", this.selector);
		}
		async selectText() {
			log("locator.selectText", this.selector);
		}
		async focus() {
			this.owner.focused = this.selector;
			log("locator.focus", this.selector);
		}
		async isChecked() {
			return this.owner.checked.has(this.selector);
		}
		async boundingBox() {
			return this.boxInPage();
		}
		async evaluate(fn: any, arg?: any) {
			const page = this.owner;
			if (String(fn) === FRAME_ORIGIN) {
				if (this._frame === page.mainFrame()) return null;
				const fbox = this.boxInFrame();
				return fbox ? [fbox.x, fbox.y] : null;
			}
			if (fn === SCROLL_PLAN_JS) {
				const box = this.boxInFrame();
				if (!box) return null;
				if (
					this.selector === "#fixed-in-scroller" ||
					this.selector === "#truly-clipped"
				) {
					return {
						inView: false,
						deltaY: 0,
						hoverX: SIZE[0] / 2,
						hoverY: SIZE[1] / 2,
						isPage: false,
						region: null,
						box: { ...box },
						borders: [0, 0],
					};
				}
				if (this._frame !== page.mainFrame()) {
					// Cross-origin iframe sees its own element as inView=true locally.
					return {
						inView: true,
						deltaY: 0,
						hoverX: box.x + box.width / 2,
						hoverY: box.y + box.height / 2,
						isPage: true,
						region: { ...box },
						box: { ...box },
						borders: [0, 0],
					};
				}
				const top = Math.max(box.y, 0);
				const bottom = Math.min(box.y + box.height, SIZE[1]);
				const left = Math.max(box.x, 0);
				const right = Math.min(box.x + box.width, SIZE[0]);
				const region =
					bottom <= top || right <= left
						? null
						: { x: left, y: top, width: right - left, height: bottom - top };
				return {
					inView:
						region !== null && box.y >= 0 && box.y + box.height <= SIZE[1],
					deltaY:
						box.y < 0 || box.y + box.height > SIZE[1]
							? box.y + box.height / 2 - SIZE[1] * arg.finishPosition
							: 0,
					hoverX: SIZE[0] / 2,
					hoverY: SIZE[1] / 2,
					isPage: true,
					region,
					box: { ...box },
					borders: [2, 3],
				};
			}
			if (String(fn) === CONTAINING_BLOCK_CLIP_JS) {
				const box = this.boxInFrame();
				if (this.selector === "#fixed-in-scroller" && box) {
					return { escaped: true, region: { ...box }, inView: true };
				}
				return { escaped: false };
			}
			if (fn === HIT_TEST_JS) {
				page.aimed = this.selector;
				return null;
			}
			if (String(fn) === FILL_NEEDS_CLICK) {
				return page.focused !== this.selector;
			}
			throw new Error(`unexpected evaluate: ${String(fn).slice(0, 40)}`);
		}
	}

	class SelectorMethods {
		protected call(_name: string, _selector: string, ..._args: unknown[]) {}
		async click(selector: string, _o?: any) {
			this.call("click", selector);
		}
		async dblclick(selector: string, _o?: any) {
			this.call("dblclick", selector);
		}
		async hover(selector: string, _o?: any) {
			this.call("hover", selector);
		}
		async check(selector: string, _o?: any) {
			this.call("check", selector);
		}
		async uncheck(selector: string, _o?: any) {
			this.call("uncheck", selector);
		}
		async setChecked(selector: string, checked: boolean, _o?: any) {
			this.call("setChecked", selector, checked);
		}
		async fill(selector: string, value: string, _o?: any) {
			this.call("fill", selector, value);
		}
		async type(selector: string, text: string, _o?: any) {
			this.call("type", selector, text);
		}
		async press(selector: string, key: string, _o?: any) {
			this.call("press", selector, key);
		}
		async dragAndDrop(source: string, target: string, _o?: any) {
			this.call("dragAndDrop", source, target);
		}
		async selectOption(selector: string, values: any, _o?: any) {
			this.call("selectOption", selector, values);
		}
	}

	class FakeFrame extends SelectorMethods {
		readonly elements: Record<string, Box>;
		constructor(
			readonly owner: FakePage,
			readonly parent: FakeFrame | null = null,
			readonly docBox: Box | null = null,
			elements: Record<string, Box> = {},
		) {
			super();
			this.elements = { ...elements };
		}
		page() {
			return this.owner;
		}
		parentFrame() {
			return this.parent;
		}
		topDocBox(): Box {
			let cur: FakeFrame = this;
			while (cur.parent && cur.parent !== this.owner.mainFrame()) {
				cur = cur.parent;
			}
			return cur.docBox as Box;
		}
		async frameElement() {
			if (!this.docBox) return null;
			return new FakeFrameElement(this.owner, this.docBox);
		}
		locator(selector: string) {
			return new FakeLocator(this.owner, selector, this);
		}
		protected call(name: string, selector: string, ...args: unknown[]) {
			log(`frame.${name}`, selector, ...args);
		}
	}

	class FakePage extends SelectorMethods {
		checked = new Set<string>();
		aimed: string | null = null;
		focused: string | null = null;
		lastMouse: [number, number] | null = null;
		scrollX = 0;
		scrollY = 0;
		_timeoutSettings = { timeout: () => ({ timeout: 5000 }) };
		private readonly _mainFrame = new FakeFrame(this);
		readonly mouse = {
			move: async (x: number, y: number) => {
				this.lastMouse = [x, y];
				log("mouse.move", x, y);
			},
			down: async (o: any = {}) =>
				log("mouse.down", o.button ?? "left", o.clickCount ?? 1),
			up: async (o: any = {}) => {
				let target = this.aimed;
				if (!target && this.lastMouse) {
					const [mx, my] = this.lastMouse;
					for (const [sel, b] of Object.entries(LAYOUT)) {
						const bx = b.x - this.scrollX;
						const by = b.y - this.scrollY;
						if (
							bx <= mx &&
							mx <= bx + b.width &&
							by <= my &&
							my <= by + b.height
						) {
							target = sel;
							break;
						}
					}
				}
				if (target) {
					this.toggle(target);
					this.focused = target;
				}
				this.aimed = null;
				log("mouse.up", o.button ?? "left", o.clickCount ?? 1);
			},
			wheel: async (dx: number, dy: number) => {
				this.scrollX += dx;
				this.scrollY += dy;
				log("mouse.wheel", dx, dy);
			},
			click: async (x: number, y: number) => log("mouse.click", x, y),
			dblclick: async (x: number, y: number) => log("mouse.dblclick", x, y),
		};
		readonly keyboard = {
			down: async (k: string) => log("keyboard.down", k),
			up: async (k: string) => log("keyboard.up", k),
			insertText: async (t: string) => log("keyboard.insertText", t),
			type: async (t: string) => log("keyboard.type", t),
			press: async (k: string) => log("keyboard.press", k),
		};
		viewportSize() {
			return { width: SIZE[0], height: SIZE[1] };
		}
		mainFrame() {
			return this._mainFrame;
		}
		addChildFrame(
			docBox: Box,
			elements: Record<string, Box>,
			parent?: FakeFrame,
		) {
			return new FakeFrame(this, parent ?? this._mainFrame, docBox, elements);
		}
		locator(selector: string) {
			return new FakeLocator(this, selector, this._mainFrame);
		}
		toggle(selector: string) {
			if (!this.checked.delete(selector)) this.checked.add(selector);
		}
		async evaluate(fn: any) {
			expect(String(fn)).toBe(VIEWPORT);
			return [...SIZE];
		}
		protected call(name: string, selector: string, ...args: unknown[]) {
			log(`page.${name}`, selector, ...args);
		}
	}

	const page = new FakePage();
	const ctx: any = { pages: () => [page], on: () => {} };
	const browser: any = {
		contexts: () => [ctx],
		newContext: async () => ctx,
		newPage: async () => page,
	};
	return { browser, page, events };
}

describe("complete humanization & behavioral anti-detection upgrades", () => {
	const realClock = { ...clock };
	const nowRef = { now: 0 };

	beforeEach(() => {
		nowRef.now = 0;
		clock.now = () => nowRef.now;
		clock.sleep = async (ms) => {
			nowRef.now += ms;
		};
	});

	afterEach(() => {
		Object.assign(clock, realClock);
	});

	it("setChecked toggles only when state differs and respects position/force/trial", async () => {
		const { browser, page, events } = makeFakeBrowser(nowRef);
		attach(browser, neuromotorAll({ seed: 7 }), "linux");

		await page.locator("#cb").setChecked(true, {
			position: { x: 6, y: 7 },
			force: true,
			timeout: 2000,
		});
		expect(page.checked.has("#cb")).toBe(true);
		expect(events.filter((e) => e[0] === "mouse.down")).toHaveLength(1);
		const moves = events.filter((e) => e[0] === "mouse.move");
		expect(moves.some((m) => m[1] === 208 && m[2] === 270)).toBe(true);
		expect(
			Math.hypot(
				(moves.at(-1)?.[1] ?? 0) - 208,
				(moves.at(-1)?.[2] ?? 0) - 270,
			),
		).toBeLessThanOrEqual(2);

		// Already checked -> no-op.
		const before = events.length;
		await page.locator("#cb").setChecked(true);
		expect(events.length).toBe(before);

		// Toggle off via page.setChecked.
		await page.setChecked("#cb", false);
		expect(page.checked.has("#cb")).toBe(false);
		expect(events.filter((e) => e[0] === "mouse.down")).toHaveLength(2);

		// trial: true passes through.
		await page.locator("#cb").setChecked(true, { trial: true });
		expect(events.some((e) => e[0] === "locator.setChecked")).toBe(true);
	});

	it.each([
		["linux", "Control"],
		["windows", "Control"],
		["macos", "Meta"],
	] as [
		OsName,
		string,
	][])("clear() and fill() use trusted %s select-all (%s+a) + Backspace", async (osName, expectedMod) => {
		const { browser, page, events } = makeFakeBrowser(nowRef);
		attach(browser, neuromotorAll({ seed: 11, typoProb: 0 }), osName);

		await page.locator("#name").clear();
		const kinds = events.map((e) => e[0]);
		expect(kinds).not.toContain("locator.clear");
		expect(kinds).toContain("mouse.down");
		const modIdx = events.findIndex(
			(e) => e[0] === "keyboard.down" && e[1] === expectedMod,
		);
		const aIdx = events.findIndex(
			(e) => e[0] === "keyboard.down" && e[1] === "a",
		);
		const bsIdx = events.findIndex(
			(e) => e[0] === "keyboard.down" && e[1] === "Backspace",
		);
		expect(kinds.indexOf("mouse.up")).toBeLessThan(modIdx);
		expect(modIdx).toBeLessThan(aIdx);
		expect(aIdx).toBeLessThan(bsIdx);

		// Non-empty fill() replaces via select-all + Backspace + typing (no selectText).
		events.length = 0;
		page.focused = null;
		await page.fill("#name", "ab");
		expect(events.some((e) => e[0] === "locator.selectText")).toBe(false);
		expect(events.some((e) => e[0] === "locator.fill")).toBe(false);
		const bs2 = events.findIndex(
			(e) => e[0] === "keyboard.down" && e[1] === "Backspace",
		);
		const typed = events
			.slice(bs2 + 1)
			.filter((e) => e[0] === "keyboard.down")
			.map((e) => e[1]);
		expect(typed).toEqual(["a", "b"]);

		// Empty fill("") stops after Backspace and never falls back to raw locator.fill("").
		events.length = 0;
		await page.mainFrame().fill("#name", "");
		expect(events.some((e) => e[0] === "locator.fill")).toBe(false);
		expect(
			events.some((e) => e[0] === "keyboard.down" && e[1] === expectedMod),
		).toBe(true);
		expect(
			events.some((e) => e[0] === "keyboard.down" && e[1] === "Backspace"),
		).toBe(true);
	});

	it("dragTo and dragAndDrop perform curved trajectories with pauses and release mouse.up on failure", async () => {
		const { browser, page, events } = makeFakeBrowser(nowRef);
		attach(browser, neuromotorAll({ seed: 19 }), "linux");

		await page.dragAndDrop("#src", "#dst");
		const downIdx = events.findIndex((e) => e[0] === "mouse.down");
		const upIdx = events.findIndex((e) => e[0] === "mouse.up");
		const beforeMoves = events
			.slice(0, downIdx)
			.filter((e) => e[0] === "mouse.move");
		const dragMoves = events
			.slice(downIdx + 1, upIdx)
			.filter((e) => e[0] === "mouse.move");

		const [sx, sy] = [beforeMoves.at(-1)?.[1], beforeMoves.at(-1)?.[2]];
		const [tx, ty] = [dragMoves.at(-1)?.[1], dragMoves.at(-1)?.[2]];
		const srcBox = LAYOUT["#src"];
		const dstBox = LAYOUT["#dst"];
		expect(sx).toBeGreaterThanOrEqual(srcBox.x);
		expect(sx).toBeLessThanOrEqual(srcBox.x + srcBox.width);
		expect(sy).toBeGreaterThanOrEqual(srcBox.y);
		expect(sy).toBeLessThanOrEqual(srcBox.y + srcBox.height);
		expect(
			sx === srcBox.x + srcBox.width / 2 && sy === srcBox.y + srcBox.height / 2,
		).toBe(false);
		expect(tx).toBeGreaterThanOrEqual(dstBox.x);
		expect(tx).toBeLessThanOrEqual(dstBox.x + dstBox.width);
		expect(ty).toBeGreaterThanOrEqual(dstBox.y);
		expect(ty).toBeLessThanOrEqual(dstBox.y + dstBox.height);
		expect(
			tx === dstBox.x + dstBox.width / 2 && ty === dstBox.y + dstBox.height / 2,
		).toBe(false);

		expect(
			events[downIdx].at(-1) - beforeMoves.at(-1)?.at(-1),
		).toBeGreaterThanOrEqual(35);
		expect(dragMoves.length).toBeGreaterThanOrEqual(10);
		expect(
			events[upIdx].at(-1) - dragMoves.at(-1)?.at(-1),
		).toBeGreaterThanOrEqual(45);

		// Drag move under button tension is slower (~1.3x) than an equivalent free move
		// to the same target box (averaged across seeds to absorb Fitts Gaussian noise).
		let dragSum = 0;
		let freeSum = 0;
		for (let s = 1; s <= 12; s++) {
			const dCtx = makeFakeBrowser(nowRef);
			attach(dCtx.browser, neuromotorAll({ seed: s }), "linux");
			await dCtx.page.dragAndDrop("#src", "#dst");
			const dDown = dCtx.events.findIndex((e) => e[0] === "mouse.down");
			const dUp = dCtx.events.findIndex((e) => e[0] === "mouse.up");
			const dMoves = dCtx.events
				.slice(dDown + 1, dUp)
				.filter((e) => e[0] === "mouse.move");
			dragSum += dMoves.at(-1)?.at(-1) - dCtx.events[dDown].at(-1);

			const fCtx = makeFakeBrowser(nowRef);
			attach(fCtx.browser, neuromotorAll({ seed: s }), "linux");
			await fCtx.page.mouse.move(170, 230, { humanConfig: false });
			const fStart = nowRef.now;
			await fCtx.page.locator("#dst").hover();
			freeSum += nowRef.now - fStart;
		}
		expect(dragSum / 12).toBeGreaterThan((freeSum / 12) * 1.15);

		// Even if target vanishes mid-drag, mouse.up is guaranteed via finally.
		events.length = 0;
		await expect(
			page.locator("#src").dragTo(page.locator("#missing")),
		).rejects.toThrow(errors.TimeoutError);
		expect(events.filter((e) => e[0] === "mouse.down")).toHaveLength(1);
		expect(events.filter((e) => e[0] === "mouse.up")).toHaveLength(1);
	});

	it("always wraps PAGE_ROUTES when setup is attached so per-call humanConfig works on raw() base", async () => {
		const { browser, page, events } = makeFakeBrowser(nowRef);
		const allRaw = Object.fromEntries(CHANNELS.map((c) => [c, raw()]));
		attach(browser, allRaw, "linux");

		await page.click("#near");
		expect(events.some((e) => e[0] === "locator.click")).toBe(true);
		expect(events.some((e) => e[0] === "mouse.move")).toBe(false);

		events.length = 0;
		await page.click("#near", {
			humanConfig: { mouse: neuromotor(), seed: 5 },
		});
		expect(
			events.filter((e) => e[0] === "mouse.move").length,
		).toBeGreaterThanOrEqual(5);
		expect(events.some((e) => e[0] === "mouse.down")).toBe(true);
		expect(events.some((e) => e[0] === "locator.click")).toBe(false);

		events.length = 0;
		await page.mainFrame().dragAndDrop("#src", "#dst", {
			humanConfig: { mouse: neuromotor(), seed: 9 },
		});
		expect(events.filter((e) => e[0] === "mouse.down")).toHaveLength(1);
		expect(events.filter((e) => e[0] === "mouse.up")).toHaveLength(1);
		expect(
			events.filter((e) => e[0] === "mouse.move").length,
		).toBeGreaterThanOrEqual(10);
	});

	it("scrolls top page with humanized wheel steps before clicking a below-the-fold cross-origin iframe", async () => {
		const { browser, page, events } = makeFakeBrowser(nowRef);
		attach(browser, neuromotorAll({ seed: 33 }), "linux");

		const iframe = page.addChildFrame(
			{ x: 120, y: 1500, width: 320, height: 100 },
			{ "#turnstile": { x: 20, y: 25, width: 48, height: 36 } },
		);

		await iframe.locator("#turnstile").click();

		const wheels = events.filter((e) => e[0] === "mouse.wheel");
		const downIdx = events.findIndex((e) => e[0] === "mouse.down");
		const firstWheelIdx = events.findIndex((e) => e[0] === "mouse.wheel");

		expect(wheels.length).toBeGreaterThanOrEqual(3);
		expect(firstWheelIdx).toBeLessThan(downIdx);
		expect(page.scrollY).toBeGreaterThan(800);

		const movesBeforeDown = events
			.slice(0, downIdx)
			.filter((e) => e[0] === "mouse.move");
		const [clickX, clickY] = [
			movesBeforeDown.at(-1)?.[1],
			movesBeforeDown.at(-1)?.[2],
		];
		const expectedYMin = 1500 + 25 - page.scrollY;
		expect(clickX).toBeGreaterThanOrEqual(140);
		expect(clickX).toBeLessThanOrEqual(188);
		expect(clickY).toBeGreaterThanOrEqual(expectedYMin);
		expect(clickY).toBeLessThanOrEqual(expectedYMin + 36);
		expect(clickY).toBeLessThan(SIZE[1] - 50);
	});

	it("does not scroll top page when a child iframe is already inside the viewport", async () => {
		const { browser, page, events } = makeFakeBrowser(nowRef);
		attach(browser, neuromotorAll({ seed: 44 }), "linux");

		const iframe = page.addChildFrame(
			{ x: 100, y: 150, width: 300, height: 120 },
			{ "#btn": { x: 20, y: 20, width: 60, height: 30 } },
		);
		await iframe.locator("#btn").click();
		expect(events.some((e) => e[0] === "mouse.wheel")).toBe(false);
		expect(page.scrollY).toBe(0);
	});

	it("clicks position:fixed element inside scroll container without timing out (#593)", async () => {
		const { browser, page, events } = makeFakeBrowser(nowRef);
		attach(browser, neuromotorAll({ seed: 59 }), "linux");

		await page.locator("#fixed-in-scroller").click({ timeout: 1500 });
		const downIdx = events.findIndex((e) => e[0] === "mouse.down");
		const lastMove = events
			.slice(0, downIdx)
			.filter((e) => e[0] === "mouse.move")
			.at(-1);
		expect(lastMove?.[1]).toBeGreaterThanOrEqual(310);
		expect(lastMove?.[1]).toBeLessThanOrEqual(354);
		expect(lastMove?.[2]).toBeGreaterThanOrEqual(146);
		expect(lastMove?.[2]).toBeLessThanOrEqual(190);

		await expect(
			page.locator("#truly-clipped").click({ timeout: 200 }),
		).rejects.toThrow(errors.TimeoutError);
	});

	it("scrolls horizontally on the X axis before clicking off-right elements (#521)", async () => {
		const { browser, page, events } = makeFakeBrowser(nowRef);
		attach(browser, neuromotorAll({ seed: 52 }), "linux");

		await page.locator("#wide-right").click();
		const xWheels = events.filter(
			(e) => e[0] === "mouse.wheel" && e[1] > 0 && e[2] === 0,
		);
		const downIdx = events.findIndex((e) => e[0] === "mouse.down");
		const firstXWheel = events.findIndex(
			(e) => e[0] === "mouse.wheel" && e[1] > 0,
		);
		expect(xWheels.length).toBeGreaterThanOrEqual(2);
		expect(firstXWheel).toBeLessThan(downIdx);
		expect(page.scrollX).toBeGreaterThan(400);
		const lastMove = events
			.slice(0, downIdx)
			.filter((e) => e[0] === "mouse.move")
			.at(-1);
		expect(lastMove?.[1]).toBeGreaterThanOrEqual(1400 - page.scrollX);
		expect(lastMove?.[1]).toBeLessThanOrEqual(1520 - page.scrollX);
		expect(lastMove?.[2]).toBeGreaterThanOrEqual(300);
		expect(lastMove?.[2]).toBeLessThanOrEqual(336);
	});

	it("selectOption hovers humanized, enforces timeout, and avoids X11 popup traps (#619, #580-#601)", async () => {
		const { browser, page, events } = makeFakeBrowser(nowRef);
		attach(browser, neuromotorAll({ seed: 61 }), "linux");

		const chosen = await page.selectOption("#country", "US", { timeout: 2500 });
		expect(chosen).toEqual(["US"]);
		expect(events.some((e) => e[0] === "mouse.move")).toBe(true);
		expect(events.some((e) => e[0] === "mouse.down")).toBe(false);
		expect(events.some((e) => e[0] === "keyboard.down")).toBe(false);
		const selEvent = events.find((e) => e[0] === "locator.selectOption");
		expect(selEvent?.[1]).toBe("#country");
		expect(selEvent?.[2]).toBe("US");
		expect(selEvent?.[3]).toBeGreaterThan(0);
		expect(selEvent?.[3]).toBeLessThanOrEqual(2500);
	});

	it("times out cleanly when page.evaluate(VIEWPORT) hangs on a frozen page (#619)", async () => {
		const { browser, page } = makeFakeBrowser(nowRef);
		attach(browser, neuromotorAll({ seed: 62 }), "linux");
		page.evaluate = () => new Promise(() => {});
		await expect(page.locator("#near").click({ timeout: 50 })).rejects.toThrow(
			errors.TimeoutError,
		);
	});

	it("emits zero duplicate moves on dragAndDrop and keeps scoped humanConfig cursor synced under deadline playback", async () => {
		const { browser, page, events } = makeFakeBrowser(nowRef);
		attach(browser, neuromotorAll({ seed: 88 }), "linux");

		await page.dragAndDrop("#src", "#dst");
		const downIdx = events.findIndex((e) => e[0] === "mouse.down");
		const upIdx = events.findIndex((e) => e[0] === "mouse.up");
		const beforeMoves = events
			.slice(0, downIdx)
			.filter((e) => e[0] === "mouse.move");
		const dragMoves = events
			.slice(downIdx + 1, upIdx)
			.filter((e) => e[0] === "mouse.move");

		for (const group of [beforeMoves, dragMoves]) {
			expect(group.length).toBeGreaterThanOrEqual(8);
			let dupMoves = 0;
			for (let i = 0; i < group.length; i++) {
				expect(Number.isInteger(group[i][1])).toBe(true);
				expect(Number.isInteger(group[i][2])).toBe(true);
				if (
					i > 0 &&
					group[i][1] === group[i - 1][1] &&
					group[i][2] === group[i - 1][2]
				) {
					dupMoves += 1;
				}
			}
			// Never spam zero-delta duplicates and never duplicate the final endpoint.
			expect(dupMoves / Math.max(1, group.length - 1)).toBeLessThan(0.2);
			const last = group[group.length - 1];
			const prev = group[group.length - 2];
			expect(last[1] === prev[1] && last[2] === prev[2]).toBe(false);
		}
		expect(
			events[downIdx].at(-1) - beforeMoves.at(-1)?.at(-1),
		).toBeGreaterThanOrEqual(48);
		expect(
			events[upIdx].at(-1) - dragMoves.at(-1)?.at(-1),
		).toBeGreaterThanOrEqual(55);

		// Scoped per-call humanConfig on raw() base syncs cursor across consecutive clicks.
		const scopedCtx = makeFakeBrowser(nowRef);
		const allRaw = Object.fromEntries(CHANNELS.map((c) => [c, raw()]));
		attach(scopedCtx.browser, allRaw, "linux");
		await scopedCtx.page.click("#src", {
			humanConfig: { mouse: neuromotor(), seed: 11 },
		});
		const firstLastMove = scopedCtx.events
			.filter((e) => e[0] === "mouse.move")
			.at(-1);
		scopedCtx.events.length = 0;
		await scopedCtx.page.click("#dst", {
			humanConfig: { mouse: neuromotor(), seed: 12 },
		});
		const secondMoves = scopedCtx.events.filter((e) => e[0] === "mouse.move");
		expect(secondMoves.length).toBeGreaterThanOrEqual(8);
		// Second reach begins near first reach's landing point on #src (not reset to viewport edge!).
		expect(
			Math.hypot(
				secondMoves[0][1] - firstLastMove?.[1],
				secondMoves[0][2] - firstLastMove?.[2],
			),
		).toBeLessThan(80);
	});
});

describe("Puppeteer explicit humanize guard", () => {
	beforeEach(() => {
		fs.mkdirSync(path.dirname(BUNDLE_EXE), { recursive: true });
		if (!fs.existsSync(BUNDLE_EXE)) {
			fs.writeFileSync(BUNDLE_EXE, "#!/bin/sh\nexit 0\n");
		}
		stubHost("lin", false, {
			host_cpu_count: 8,
			display: null,
			host_arch: "x64",
		});
	});

	afterEach(() => {
		restoreDeps();
	});

	it.each([
		true,
		{},
		neuromotorAll(),
		{ mouse: myuri() },
		{ keyboard: myuri({ wpm: 70 }) },
	])("rejects truthy humanize (%o) explicitly instead of silently running raw input", async (badHumanize) => {
		await expect(
			buildPuppeteerLaunchOptions({ humanize: badHumanize }),
		).rejects.toThrow(ValueError);
		await expect(
			buildPuppeteerLaunchOptions({ humanize: badHumanize }),
		).rejects.toThrow(/Playwright/);

		const launch = vi.fn();
		await expect(
			launchPuppeteer({ launch }, { humanize: badHumanize }),
		).rejects.toThrow(/Playwright/);
		expect(launch).not.toHaveBeenCalled();
	});

	it("allows false, null, and explicit all-raw humanize settings", async () => {
		const allRaw = Object.fromEntries(CHANNELS.map((c) => [c, raw()]));
		for (const ok of [false, null, undefined, allRaw]) {
			const opts = await buildPuppeteerLaunchOptions({
				executablePath: BUNDLE_EXE,
				excludeAddons: ["UBO"],
				os: "linux",
				headless: true,
				env: { HOME: "/tmp", PATH: "/usr/bin" },
				humanize: ok,
			});
			expect(opts.executablePath).toBe(path.resolve(BUNDLE_EXE));
		}
	});
});
