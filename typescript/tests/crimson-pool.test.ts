/**
 * Tests for first-class Crimson exports (`Crimson`, `AsyncCrimson`,
 * `launchCrimson`, `NewContext`, `ContextPool`), `ContextPool` rotation &
 * concurrency bounds, and covered-input DOM focus before humanized typing.
 */
import { HIT_TEST_JS, SCROLL_PLAN_JS } from "@jwriter20/myuri";
import { describe, expect, it } from "vitest";
import { attach, clock, FRAME_ORIGIN } from "../src/_humanize_playwright.js";
import { FILL_NEEDS_CLICK } from "../src/driver_defaults.js";
import { ValueError } from "../src/exceptions.js";
import * as pkg from "../src/index.js";

describe("Crimson first-class exports", () => {
	it("exports Crimson, AsyncCrimson, launchCrimson, NewContext, and ContextPool from index.ts", () => {
		expect(typeof pkg.Crimson).toBe("function");
		expect(typeof pkg.AsyncCrimson).toBe("function");
		expect(typeof pkg.launchCrimson).toBe("function");
		expect(typeof pkg.NewContext).toBe("function");
		expect(typeof pkg.ContextPool).toBe("function");
		expect(pkg.Crimson).toBe(pkg.Crimson);
		expect(pkg.AsyncCrimson).toBe(pkg.AsyncCrimson);
		expect(pkg.launchCrimson).toBe(pkg.Crimson);
	});
});

interface FakePage {
	closed: boolean;
	close(): Promise<void>;
}

interface FakeCtx {
	idx: number;
	options: Record<string, any>;
	openPages: FakePage[];
	cookiesCleared: number;
	_closed: boolean;
	pages(): FakePage[];
	openTab(): FakePage;
	clearCookies(): Promise<void>;
	close(): Promise<void>;
}

function makeFakeContextFactory() {
	const created: FakeCtx[] = [];
	const failNext = { value: false };

	const create = async (_browser: any, opts: Record<string, any> = {}) => {
		await new Promise((r) => setTimeout(r, 4));
		if (failNext.value) {
			failNext.value = false;
			throw new Error("transient proxy failure");
		}
		const ctx: FakeCtx = {
			idx: created.length,
			options: { ...opts },
			openPages: [],
			cookiesCleared: 0,
			_closed: false,
			pages() {
				return this.openPages;
			},
			openTab() {
				const p: FakePage = {
					closed: false,
					close: async () => {
						p.closed = true;
						ctx.openPages = ctx.openPages.filter((x) => x !== p);
					},
				};
				this.openPages.push(p);
				return p;
			},
			async clearCookies() {
				this.cookiesCleared += 1;
			},
			async close() {
				this._closed = true;
			},
		};
		created.push(ctx);
		return ctx as any;
	};

	return { created, failNext, create };
}

describe("ContextPool", () => {
	it("reuses warm contexts, closes open pages, and rotates on maxUses and maxAgeSeconds", async () => {
		let now = 100;
		const { created, create } = makeFakeContextFactory();
		const pool = new pkg.ContextPool({} as any, {
			maxSize: 2,
			maxUses: 2,
			maxAgeSeconds: 30,
			clearCookiesOnRelease: true,
			contextOptions: { locale: "en-US" },
			newContext: create,
			clock: () => now,
		});

		let tab0!: FakePage;
		await pool.use(async (ctx: any) => {
			tab0 = ctx.openTab();
			expect(ctx.idx).toBe(0);
			expect(ctx.options).toEqual({ locale: "en-US" });
			expect(pool.inUseCount).toBe(1);
		});
		expect(tab0.closed).toBe(true);
		expect(created[0].cookiesCleared).toBe(1);
		expect(pool.idleCount).toBe(1);
		expect(pool.totalRotated).toBe(0);

		// Second use hits maxUses=2 -> rotated on release.
		await pool.withContext(async (ctx: any) => {
			expect(ctx).toBe(created[0]);
		});
		expect(created[0]._closed).toBe(true);
		expect(pool.idleCount).toBe(0);
		expect(pool.totalRotated).toBe(1);

		// Third lease creates ctx 1; advance clock past maxAgeSeconds while idle.
		await pool.use(async (ctx: any) => {
			expect(ctx.idx).toBe(1);
		});
		expect(pool.idleCount).toBe(1);

		now += 35;
		await pool.use(async (ctx: any) => {
			expect(created[1]._closed).toBe(true);
			expect(ctx.idx).toBe(2);
			expect(pool.totalRotated).toBe(2);
		});

		await pool.close();
		expect(pool.closed).toBe(true);
		expect(created[2]._closed).toBe(true);
		await expect(pool.acquire()).rejects.toThrow("ContextPool is closed");
	});

	it("enforces maxSize concurrency, handles overrides/invalidation, and recovers from errors", async () => {
		const { created, failNext, create } = makeFakeContextFactory();
		const pool = new pkg.ContextPool({} as any, {
			maxSize: 3,
			maxUses: 3,
			newContext: create,
		});

		failNext.value = true;
		await expect(pool.use(async () => {})).rejects.toThrow(
			"transient proxy failure",
		);
		expect(pool.size).toBe(0);

		let active = 0;
		let peak = 0;
		await Promise.all(
			Array.from({ length: 9 }, () =>
				pool.use(async (ctx: any) => {
					active += 1;
					peak = Math.max(peak, active);
					expect(pool.inUseCount).toBeLessThanOrEqual(3);
					expect(pool.size).toBeLessThanOrEqual(3);
					ctx.openTab();
					await new Promise((r) => setTimeout(r, 8));
					active -= 1;
				}),
			),
		);
		expect(peak).toBe(3);
		expect(pool.totalCreated).toBe(3);
		expect(pool.totalRotated).toBe(3);

		// Dedicated per-lease override retires on release; invalidate() retires on release.
		const dedicatedLease = await pool.acquire({ locale: "fr-FR" });
		const dedicatedCtx = dedicatedLease.context as unknown as FakeCtx;
		expect(dedicatedCtx.options).toEqual({ locale: "fr-FR" });
		await dedicatedLease.release();
		expect(dedicatedCtx._closed).toBe(true);

		await pool.use(async (ctx) => {
			pool.invalidate(ctx);
		});
		expect(pool.idleCount).toBe(0);
		await pool.close();
		expect(created.every((c) => c._closed)).toBe(true);
	});

	it("validates pool options eagerly", () => {
		expect(() => new pkg.ContextPool({} as any, { maxSize: 0 })).toThrow(
			ValueError,
		);
		expect(() => new pkg.ContextPool({} as any, { maxUses: 0 })).toThrow(
			ValueError,
		);
		expect(() => new pkg.ContextPool({} as any, { maxAgeSeconds: -1 })).toThrow(
			ValueError,
		);
	});
});

describe("Covered input focus guarantee", () => {
	it("calls locator.focus() before select-all + Backspace + typing when an overlay prevents clickToFocus", async () => {
		const realSleep = clock.sleep;
		clock.sleep = async () => {};
		try {
			const events: string[] = [];
			class CoveredLocator {
				constructor(
					readonly owner: any,
					readonly selector: string,
				) {}
				page() {
					return this.owner;
				}
				first() {
					return this;
				}
				async click() {}
				async dblclick() {}
				async hover() {}
				async check() {}
				async uncheck() {}
				async fill() {}
				async type() {}
				async pressSequentially() {}
				async press() {}
				async scrollIntoViewIfNeeded() {}
				async focus() {
					events.push("focus");
				}
				async selectText() {
					events.push("selectText");
				}
				async evaluate(fn: any) {
					if (String(fn) === FILL_NEEDS_CLICK) return true;
					if (fn === HIT_TEST_JS) return "<label> intercepts pointer events";
					if (String(fn) === FRAME_ORIGIN) return null;
					if (fn === SCROLL_PLAN_JS) {
						const box = { x: 20, y: 20, width: 120, height: 28 };
						return {
							inView: true,
							deltaY: 0,
							hoverX: 80,
							hoverY: 34,
							isPage: true,
							region: box,
							box,
							borders: [0, 0],
						};
					}
					return null;
				}
			}

			const frameProto = {
				page() {
					return (this as any)._page;
				},
				locator(sel: string) {
					return (this as any)._page.locator(sel);
				},
				click: async () => {},
				dblclick: async () => {},
				hover: async () => {},
				check: async () => {},
				uncheck: async () => {},
				fill: async () => {},
				type: async () => {},
				press: async () => {},
			};
			const frame = Object.create(frameProto);
			const page: any = {
				_timeoutSettings: { timeout: () => ({ timeout: 5000 }) },
				mouse: {
					move: async () => {},
					down: async () => {},
					up: async () => {},
					wheel: async () => {},
					click: async () => {},
					dblclick: async () => {},
				},
				keyboard: {
					down: async (key: string) => events.push(`keyDown:${key}`),
					up: async (key: string) => events.push(`keyUp:${key}`),
					insertText: async () => events.push("insertText"),
					type: async () => {},
					press: async () => {},
				},
				locator: (sel: string) => new CoveredLocator(page, sel),
				mainFrame: () => frame,
				evaluate: async () => [1000, 700],
				context: () => ({}),
			};
			frame._page = page;
			attach(
				{ on: () => {}, pages: () => [page] },
				pkg.neuromotorAll({ seed: 11, typoProb: 0 }),
				"linux",
			);

			await page.locator("#email").fill("ok");
			expect(events).not.toContain("selectText");
			const focusIdx = events.indexOf("focus");
			const ctrlIdx = events.indexOf("keyDown:Control");
			const bsIdx = events.indexOf("keyDown:Backspace");
			const oIdx = events.indexOf("keyDown:o");
			expect(focusIdx).toBeGreaterThanOrEqual(0);
			expect(focusIdx).toBeLessThan(ctrlIdx);
			expect(ctrlIdx).toBeLessThan(bsIdx);
			expect(bsIdx).toBeLessThan(oIdx);
		} finally {
			clock.sleep = realSleep;
		}
	});
});
