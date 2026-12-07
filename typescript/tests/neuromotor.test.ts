/**
 * Tests for the ML-resistant neuromotor cursor trajectory generator.
 * Twin of python/tests/test_neuromotor.py.
 */
import * as random from "python-random";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { clock } from "../src/_humanize_playwright.js";
import {
	getNeuromotorSession,
	humanIdle,
	humanPasteOrType,
	humanReadScroll,
	neuromotor,
	neuromotorAll,
	neuromotorKeyboard,
	neuromotorScroll,
	normalize,
} from "../src/humanize.js";
import * as publicIndex from "../src/index.js";
import {
	directionalTargetWidth,
	fittsDurationMs,
	generateIdleDrift,
	generateKeyPressEvents,
	generateScrollSteps,
	generateTrajectory,
	generateTypingEvents,
	generateTypingPlan,
	type KeyEvent,
	minimumJerk,
	NeuromotorSession,
	planToTypingEvents,
	resolveKeyboardLayout,
	sampleClickDrift,
	sampleClickTimings,
	sampleDoubleClickGap,
	sampleDragTimings,
	sampleEdgeEntryPosition,
	sampleFrameCadenceMs,
	sampleRestPosition,
	sampleTargetPoint,
} from "../src/neuromotor.js";

function seededRng(seed: number): () => number {
	random.seed(seed);
	return () => random.random();
}

describe("neuromotor", () => {
	it("starts near origin and lands on exact integer target", () => {
		const steps = generateTrajectory([10, 20], [510, 320], {
			rng: seededRng(42),
		});
		expect(steps.length).toBeGreaterThanOrEqual(15);
		expect(steps[steps.length - 1].x).toBe(510);
		expect(steps[steps.length - 1].y).toBe(320);
		for (const s of steps) {
			expect(s.dtMs).toBeGreaterThan(0);
			expect(Number.isInteger(s.x)).toBe(true);
			expect(Number.isInteger(s.y)).toBe(true);
		}
	});

	it("produces a nonlinear path with variable cadence", () => {
		const steps = generateTrajectory([0, 0], [600, 0], { rng: seededRng(7) });
		const maxLateral = Math.max(
			...steps.slice(0, -1).map((s) => Math.abs(s.y)),
		);
		expect(maxLateral).toBeGreaterThan(5);
		const dts = new Set(steps.slice(0, -1).map((s) => s.dtMs));
		expect(dts.size).toBeGreaterThan(3);
	});

	it("scales Fitts duration with distance", () => {
		let shortSum = 0;
		let longSum = 0;
		for (let i = 0; i < 20; i++) {
			shortSum += fittsDurationMs(40, 40, seededRng(i));
			longSum += fittsDurationMs(800, 40, seededRng(i));
		}
		expect(longSum / 20).toBeGreaterThan((shortSum / 20) * 1.5);
	});

	it("overshoots when overshootProb is 1.0", () => {
		const steps = generateTrajectory([0, 0], [500, 0], {
			rng: seededRng(9),
			overshootProb: 1.0,
		});
		expect(Math.max(...steps.map((s) => s.x))).toBeGreaterThan(500);
		expect(steps[steps.length - 1].x).toBe(500);
	});

	it("keeps target points inside box and away from exact center", () => {
		const box = { x: 100, y: 200, width: 80, height: 40 };
		const rng = seededRng(123);
		for (let i = 0; i < 50; i++) {
			const pt = sampleTargetPoint(box, rng);
			expect(pt.x).toBeGreaterThanOrEqual(100);
			expect(pt.x).toBeLessThanOrEqual(180);
			expect(pt.y).toBeGreaterThanOrEqual(200);
			expect(pt.y).toBeLessThanOrEqual(240);
			expect(Math.abs(pt.x - 140) <= 0.5 && Math.abs(pt.y - 220) <= 0.5).toBe(
				false,
			);
		}
	});

	it("keeps click timings and drift in human bounds", () => {
		const rng = seededRng(99);
		let slipCount = 0;
		for (let i = 0; i < 80; i++) {
			const { settleMs, holdMs } = sampleClickTimings(rng);
			expect(settleMs).toBeGreaterThanOrEqual(4);
			expect(settleMs).toBeLessThanOrEqual(1480);
			expect(holdMs).toBeGreaterThanOrEqual(24);
			expect(holdMs).toBeLessThanOrEqual(335);
			const { dx, dy } = sampleClickDrift(rng);
			expect(Math.hypot(dx, dy)).toBeLessThanOrEqual(1.05);
			if (dx !== 0 || dy !== 0) slipCount++;
		}
		// Desktop optical mice stay motionless on most clicks (<= 30% slip rate).
		expect(slipCount).toBeLessThanOrEqual(24);
		const drift = generateIdleDrift([100.3, 200.7], 400, 2.5, seededRng(55));
		expect(drift.length).toBeGreaterThanOrEqual(1);
		for (const s of drift) {
			expect(Number.isInteger(s.x)).toBe(true);
			expect(Number.isInteger(s.y)).toBe(true);
			expect(Math.abs(s.x - 100)).toBeLessThanOrEqual(5);
			expect(Math.abs(s.y - 201)).toBeLessThanOrEqual(5);
		}
		const shortMove = generateTrajectory([100.2, 100.3], [100.6, 100.9], {
			rng: seededRng(3),
		});
		expect(shortMove).toHaveLength(1);
		expect(shortMove[0].x).toBe(101);
		expect(shortMove[0].y).toBe(101);
	});

	it("emits inter-click gap and distinct holds on double-click", async () => {
		const eng = neuromotor();
		let sawDistinctHolds = false;
		for (let seed = 7; seed < 12; seed++) {
			const recorded: any[] = [];
			const page = {};
			await eng.options.press?.(page, "left", 2, {
				default: async () => {},
				rng: seededRng(seed),
				play: async (steps: any[]) => {
					recorded.push(...steps);
				},
			} as any);
			const downs = recorded.filter((s) => s[0] === "down").map((s) => s[2]);
			const ups = recorded.filter((s) => s[0] === "up").map((s) => s[2]);
			expect(downs).toHaveLength(2);
			expect(ups).toHaveLength(2);
			expect(downs[0]).toBeGreaterThanOrEqual(4);
			expect(downs[0]).toBeLessThanOrEqual(1480);
			const gap = downs[1] - ups[0];
			expect(gap).toBeGreaterThanOrEqual(28);
			expect(gap).toBeLessThanOrEqual(400);
			if (ups[0] - downs[0] !== ups[1] - downs[1]) {
				sawDistinctHolds = true;
			}
		}
		expect(sawDistinctHolds).toBe(true);
	});

	it("handles digraphs, typos, and scroll totals", () => {
		const plan = generateTypingPlan("Hello World!", 70, 0.5, seededRng(11));
		expect(plan.some((s) => s.isBackspace)).toBe(true);
		for (const s of plan) {
			expect(s.flightMs).toBeGreaterThanOrEqual(0);
			expect(s.holdMs).toBeGreaterThanOrEqual(8);
		}
		const ticks = generateScrollSteps(0, 600, seededRng(21));
		expect(ticks.length).toBeGreaterThanOrEqual(3);
		const total = ticks.reduce((acc, t) => acc + t.dy, 0);
		expect(Math.abs(total - 600)).toBeLessThanOrEqual(0.1);
		for (const t of ticks) expect(t.dtMs).toBeGreaterThanOrEqual(14);
	});

	it("normalizes neuromotorAll cleanly and avoids (0, 0) start", async () => {
		const { engines, seed } = normalize(neuromotorAll({ seed: 42 }));
		expect(seed).toBe(42);
		expect(engines.mouse.engine).toBe("myuri");
		expect(typeof engines.mouse.options.move).toBe("function");
		expect(typeof engines.keyboard.options.type).toBe("function");
		expect(typeof engines.scroll.options.wheel).toBe("function");

		const eng = neuromotor();
		const recorded: any[] = [];
		const page = {};
		await eng.options.move?.(page, 420.4, 310.7, {
			default: async () => {},
			rng: seededRng(42),
			play: async (steps: any[]) => {
				recorded.push(...steps);
			},
		} as any);
		expect(recorded.length).toBeGreaterThan(0);
		expect(recorded[0][1]).toBeGreaterThan(0);
		expect(recorded[0][2]).toBeGreaterThan(0);
		expect(recorded[recorded.length - 1][1]).toBe(420);
		expect(recorded[recorded.length - 1][2]).toBe(311);
	});

	it("emits authentic VSync/HID cadence without 17.2ms clamp spike, quiet default pre-click stillness, low-rate 0-1px hold slip, and Unicode typing", async () => {
		const rng = seededRng(2026);
		let phase = 0;
		const cadences: number[] = [];
		for (let i = 0; i < 80; i++) {
			const c = sampleFrameCadenceMs(rng, undefined, phase);
			phase = c.nextPhase;
			expect(c.dtMs).toBeGreaterThanOrEqual(5.2);
			expect(c.dtMs).toBeLessThanOrEqual(36.0);
			cadences.push(c.dtMs);
		}
		expect(new Set(cadences).size).toBeGreaterThan(40);
		expect(
			cadences.some((dt) => Number(dt.toFixed(2)) !== Number(dt.toFixed(3))),
		).toBe(true);
		// Zero hard-clamp pileup at the old 17.2 ms ceiling.
		expect(cadences.filter((dt) => dt === 17.2)).toHaveLength(0);

		for (let i = 0; i < 30; i++) {
			const [rx, ry] = sampleRestPosition([1440, 900], rng);
			expect(rx).toBeGreaterThanOrEqual(16);
			expect(ry).toBeGreaterThanOrEqual(16);
			expect(rx).toBeLessThanOrEqual(1440);
			expect(ry).toBeLessThanOrEqual(900);
		}

		const eng = neuromotor();
		const page = { viewportSize: () => ({ width: 1440, height: 900 }) };
		let curX = 300;
		let curY = 220;
		await eng.options.move?.(page, curX, curY, {
			default: async () => {},
			rng: seededRng(17),
			play: async () => {},
		} as any);

		let holdSlipCount = 0;
		for (let seed = 0; seed < 40; seed++) {
			const steps: any[] = [];
			await eng.options.press?.(page, "left", 1, {
				default: async () => {},
				rng: seededRng(100 + seed),
				play: async (s: any[]) => steps.push(...s),
			} as any);
			const downIdx = steps.findIndex((s) => s[0] === "down");
			const upIdx = steps.findIndex((s) => s[0] === "up");
			const down = steps[downIdx];
			const up = steps[upIdx];
			expect(down[2]).toBeGreaterThanOrEqual(4);
			expect(down[2]).toBeLessThanOrEqual(1480);

			// Default `microDrift=false`: clean quiet pre-click stillness (0 pre-down moves).
			const preMoves = steps.slice(0, downIdx).filter((s) => s[0] === "move");
			expect(preMoves).toHaveLength(0);

			const holdMoves = steps
				.slice(downIdx + 1, upIdx)
				.filter((s) => s[0] === "move");
			expect(holdMoves.length).toBeLessThanOrEqual(1);
			if (holdMoves.length === 1) {
				holdSlipCount++;
				const [, mx, my, mt] = holdMoves[0];
				expect(Math.abs(mx - curX) + Math.abs(my - curY)).toBeLessThanOrEqual(
					1,
				);
				// Never within 15 ms of `up`.
				expect(up[2] - mt).toBeGreaterThanOrEqual(15);
				curX = mx;
				curY = my;
			}
		}
		expect(holdSlipCount).toBeLessThanOrEqual(16);

		const kb = neuromotorKeyboard(80, 0);
		const typed: any[] = [];
		await kb.options.type?.(page, "Aé\n\t", {
			default: async () => {},
			rng: seededRng(5),
			play: async (s: any[]) => typed.push(...s),
		} as any);
		const eTextIdx = typed.findIndex((s) => s[0] === "text" && s[1] === "é");
		expect(eTextIdx).toBeGreaterThan(0);
		expect(
			typed.some((s) => s[0] === "key" && s[1] === "Enter" && s[2] === "down"),
		).toBe(true);
		expect(
			typed.some((s) => s[0] === "key" && s[1] === "Tab" && s[2] === "down"),
		).toBe(true);
		const shiftDownIdx = typed.findIndex(
			(s) => s[0] === "key" && s[1] === "Shift" && s[2] === "down",
		);
		const aDownIdx = typed.findIndex(
			(s) => s[0] === "key" && s[1] === "A" && s[2] === "down",
		);
		const aUpIdx = typed.findIndex(
			(s) => s[0] === "key" && s[1] === "A" && s[2] === "up",
		);
		const shiftUpIdx = typed.findIndex(
			(s) => s[0] === "key" && s[1] === "Shift" && s[2] === "up",
		);
		expect(shiftDownIdx).toBeGreaterThanOrEqual(0);
		expect(shiftDownIdx).toBeLessThan(aDownIdx);
		expect(aDownIdx).toBeLessThan(aUpIdx);
		// Causal Shift: held across `A` keydown, released strictly after `A` keydown
		// and before unshifted IME `é` text (early release before `A` keyup is authentic).
		expect(aDownIdx).toBeLessThan(shiftUpIdx);
		expect(shiftUpIdx).toBeLessThan(eTextIdx);
	});

	it("clamps trajectory coordinates to viewport bounds and snaps scroll ticks to OS notches", () => {
		const steps = generateTrajectory([5, 5], [2, 2], {
			rng: seededRng(9),
			overshootProb: 1.0,
			viewport: [800, 600],
		});
		for (const s of steps) {
			expect(s.x).toBeGreaterThanOrEqual(0);
			expect(s.x).toBeLessThan(800);
			expect(s.y).toBeGreaterThanOrEqual(0);
			expect(s.y).toBeLessThan(600);
		}
		const edgeSteps = generateTrajectory([10, 10], [799, 2], {
			rng: seededRng(13),
			overshootProb: 1.0,
			viewport: [800, 600],
		});
		for (const s of edgeSteps) {
			expect(s.x).toBeGreaterThanOrEqual(0);
			expect(s.x).toBeLessThan(800);
			expect(s.y).toBeGreaterThanOrEqual(0);
			expect(s.y).toBeLessThan(600);
		}

		for (const [os, notch] of [
			["windows", 100],
			["linux", 120],
			["macos", 40],
		] as const) {
			const ticks = generateScrollSteps(0, 600, seededRng(21), 1, os);
			expect(ticks.length).toBeGreaterThanOrEqual(3);
			for (const tick of ticks) {
				expect(tick.dx).toBe(0);
				expect(Number.isInteger(tick.dy)).toBe(true);
				expect(Math.abs(tick.dy) % notch).toBe(0);
				expect(tick.dy).not.toBe(0);
			}
			expect(ticks.reduce((a, t) => a + t.dy, 0)).toBe(600);
		}
	});

	it("scales vertical target spread naturally with tall element height inside safe padding", () => {
		const tallBox = { x: 50, y: 100, width: 200, height: 160 };
		const centerY = 180;
		const rng = seededRng(2026);
		const dys: number[] = [];
		for (let i = 0; i < 120; i++) {
			const pt = sampleTargetPoint(tallBox, rng);
			expect(pt.x).toBeGreaterThanOrEqual(50 + 30);
			expect(pt.x).toBeLessThanOrEqual(250 - 30);
			expect(pt.y).toBeGreaterThanOrEqual(100 + 24);
			expect(pt.y).toBeLessThanOrEqual(260 - 24);
			dys.push(pt.y - centerY);
		}
		const outside4px = dys.filter((dy) => Math.abs(dy) > 4).length;
		expect(outside4px).toBeGreaterThan(75);
		expect(Math.max(...dys.map((dy) => Math.abs(dy)))).toBeGreaterThan(15);
	});

	it("emits realistic integer-ms VSync/HID polling cadence with jitter and pauses", () => {
		const steps = generateTrajectory([20, 40], [680, 390], {
			rng: seededRng(77),
		});
		const dts = steps.slice(0, -1).map((s) => s.dtMs);
		expect(dts.length).toBeGreaterThanOrEqual(12);
		for (const dt of dts) {
			expect(Number.isInteger(dt)).toBe(true);
			expect(dt).toBeGreaterThanOrEqual(1);
		}
		expect(new Set(dts).size).toBeGreaterThanOrEqual(3);
		expect(dts.every((d) => d === 16)).toBe(false);
		expect(dts.every((d) => d === 17)).toBe(false);
	});

	it("keeps pre-click stillness quiet by default and allows opt-in microDrift on long settles >= 200ms", async () => {
		const { setHumanConfigReader } = await import("../src/humanize.js");
		const eng = neuromotor({ tremorAmp: 0.8 });
		const page = { viewportSize: () => ({ width: 1280, height: 720 }) };
		await eng.options.move?.(page, 400, 300, {
			default: async () => {},
			rng: seededRng(1),
			play: async () => {},
		} as any);

		let activeCfg: any = { settleMs: 280, microDrift: true };
		setHumanConfigReader(() => activeCfg);
		try {
			let emittedAny = false;
			for (let s = 1; s <= 15; s++) {
				const stepsLong: any[] = [];
				await eng.options.press?.(page, "left", 1, {
					default: async () => {},
					rng: seededRng(40 + s),
					play: async (st: any[]) => stepsLong.push(...st),
				} as any);
				const downIdx = stepsLong.findIndex((st) => st[0] === "down");
				expect(stepsLong[downIdx][2]).toBe(280);
				const preMoves = stepsLong
					.slice(0, downIdx)
					.filter((st) => st[0] === "move");
				expect(preMoves.length).toBeLessThanOrEqual(2);
				if (preMoves.length > 0) {
					emittedAny = true;
					const lastPre = preMoves[preMoves.length - 1];
					// Reserves >= 80 ms of quiet pre-press stillness before `down`.
					expect(stepsLong[downIdx][2] - lastPre[3]).toBeGreaterThanOrEqual(
						79.9,
					);
				}
			}
			expect(emittedAny).toBe(true);

			for (const cfg of [
				{ settleMs: 280 },
				{ settleMs: 280, microDrift: false },
				{ settleMs: 280, microDrift: true, tremorAmp: 0 },
				{ settleMs: 140, microDrift: true },
			]) {
				activeCfg = cfg;
				const stepsOff: any[] = [];
				await eng.options.press?.(page, "left", 1, {
					default: async () => {},
					rng: seededRng(42),
					play: async (s: any[]) => stepsOff.push(...s),
				} as any);
				const offDownIdx = stepsOff.findIndex((s) => s[0] === "down");
				const offPreMoves = stepsOff
					.slice(0, offDownIdx)
					.filter((s) => s[0] === "move");
				expect(offPreMoves).toHaveLength(0);
			}
		} finally {
			setHumanConfigReader(() => undefined);
		}
	});

	it("starts fresh sessions from a viewport edge when edgeEntry is enabled (#660)", async () => {
		const rng = seededRng(660);
		for (let i = 0; i < 60; i++) {
			const [x, y] = sampleEdgeEntryPosition([1280, 720], rng);
			expect(x).toBeGreaterThanOrEqual(1);
			expect(y).toBeGreaterThanOrEqual(1);
			const onEdge = y <= 3 || x <= 3 || x >= 1276;
			expect(onEdge).toBe(true);
		}
		const eng = neuromotor({ edgeEntry: true });
		const page = { viewportSize: () => ({ width: 1280, height: 720 }) };
		const recorded: any[] = [];
		await eng.options.move?.(page, 640, 360, {
			default: async () => {},
			rng: seededRng(10),
			play: async (s: any[]) => recorded.push(...s),
		} as any);
		expect(recorded.length).toBeGreaterThanOrEqual(10);
		const [, fx, fy] = recorded[0];
		expect(fx).toBeGreaterThan(0);
		expect(fy).toBeGreaterThan(0);
		expect(fy < 60 || fx < 60 || fx > 1220).toBe(true);
	});

	it("supports QWERTZ and AZERTY keyboard layout neighbors (#661)", () => {
		expect(resolveKeyboardLayout("de-DE")).toBe("qwertz");
		expect(resolveKeyboardLayout("fr-FR")).toBe("azerty");
		expect(resolveKeyboardLayout("en-US")).toBe("qwerty");

		const qwertz = generateTypingPlan("yyyyyy", 70, 1, seededRng(1), "de-DE");
		const qTypos = qwertz
			.filter((_, i) => i + 1 < qwertz.length && qwertz[i + 1].isBackspace)
			.map((s) => s.char);
		expect(qTypos.length).toBeGreaterThan(0);
		expect(qTypos.every((c) => "asx".includes(c))).toBe(true);

		const azerty = generateTypingPlan("aaaaaa", 70, 1, seededRng(2), "fr-FR");
		const aTypos = azerty
			.filter((_, i) => i + 1 < azerty.length && azerty[i + 1].isBackspace)
			.map((s) => s.char);
		expect(aTypos.length).toBeGreaterThan(0);
		expect(aTypos.every((c) => "zq".includes(c))).toBe(true);
	});

	it("computes directional Fitts width and scales duration by approach axis + corrective submovements", () => {
		const wideButton = { x: 400, y: 300, width: 200, height: 16 };
		expect(directionalTargetWidth(wideButton, 1, 0)).toBeCloseTo(200, 4);
		expect(directionalTargetWidth(wideButton, 0, 1)).toBeCloseTo(16, 4);
		const diag = directionalTargetWidth(wideButton, Math.SQRT1_2, Math.SQRT1_2);
		expect(diag).toBeGreaterThan(16);
		expect(diag).toBeLessThan(200);

		expect(minimumJerk(0)).toBe(0);
		expect(minimumJerk(0.5)).toBeCloseTo(0.5, 6);
		expect(minimumJerk(1)).toBe(1);

		let horizDur = 0;
		let vertDur = 0;
		const runs = 30;
		for (let s = 1; s <= runs; s++) {
			const hSteps = generateTrajectory([100, 308], [500, 308], {
				targetBox: wideButton,
				overshootProb: 0,
				rng: seededRng(s),
			});
			const vSteps = generateTrajectory([500, -92], [500, 308], {
				targetBox: wideButton,
				overshootProb: 0,
				rng: seededRng(s),
			});
			horizDur += hSteps.reduce((a, st) => a + st.dtMs, 0);
			vertDur += vSteps.reduce((a, st) => a + st.dtMs, 0);
		}
		// Approaching narrow 16px vertical axis takes meaningfully longer than wide 200px horizontal axis.
		expect(vertDur / runs).toBeGreaterThan((horizDur / runs) * 1.25);

		// Overshoot reliably passes target and returns across many seeds.
		for (let s = 1; s <= 25; s++) {
			const over = generateTrajectory([0, 0], [450, 0], {
				overshootProb: 1,
				rng: seededRng(500 + s),
			});
			expect(Math.max(...over.map((st) => st.x))).toBeGreaterThan(450);
			expect(over[over.length - 1].x).toBe(450);
			expect(over[over.length - 1].y).toBe(0);
		}
	});

	it("produces continuous negative IKD rollover on alternating-hand bigrams and 0% when rollover=false", () => {
		// Pure alternating-hand lowercase string (left <-> right on every bigram).
		const altText = "thfjdkslaurkeiwoskdjfhthfjdkslaurkeiwoskdjfh".repeat(4);
		const events = generateTypingEvents(altText, {
			wpm: 72,
			typoProb: 0,
			thinkingPauseProb: 0,
			rng: seededRng(2027),
		});

		// Verify timestamps are monotonic and keydown order matches text exactly.
		for (let i = 1; i < events.length; i++) {
			expect(events[i].tMs).toBeGreaterThanOrEqual(events[i - 1].tMs);
		}
		const downs = events.filter((e) => e.action === "down");
		expect(downs.map((e) => e.key).join("")).toBe(altText);

		// Pair each keydown with its matching keyup to measure IKD = nextDown - prevUp.
		const spans: Array<{ key: string; down: number; up: number }> = [];
		const open = new Map<string, number>();
		for (const ev of events) {
			if (ev.action === "down") {
				// Never press an already-held physical key before it releases.
				expect(open.has(ev.key.toLowerCase())).toBe(false);
				open.set(ev.key.toLowerCase(), ev.tMs);
			} else if (ev.action === "up") {
				const downT = open.get(ev.key.toLowerCase());
				expect(downT).toBeDefined();
				open.delete(ev.key.toLowerCase());
				spans.push({ key: ev.key, down: downT as number, up: ev.tMs });
			}
		}
		expect(open.size).toBe(0);
		spans.sort((a, b) => a.down - b.down);

		let negativeIkd = 0;
		for (let i = 1; i < spans.length; i++) {
			const ikd = spans[i].down - spans[i - 1].up;
			if (ikd < 0) {
				negativeIkd++;
				expect(spans[i].down - spans[i - 1].down).toBeGreaterThanOrEqual(2);
			}
		}
		const ratio = negativeIkd / (spans.length - 1);
		expect(ratio).toBeGreaterThan(0.05);
		expect(ratio).toBeLessThan(0.9);

		// With rollover=false, zero negative IKD overlap occurs.
		const noRolloverEvents = generateTypingEvents(altText, {
			wpm: 72,
			typoProb: 0,
			rollover: false,
			rng: seededRng(2027),
		});
		const held = new Set<string>();
		for (const ev of noRolloverEvents) {
			if (ev.action === "down") {
				expect(held.size).toBe(0);
				held.add(ev.key);
			} else if (ev.action === "up") {
				held.delete(ev.key);
			}
		}
	});

	it("holds Shift causally across consecutive shifted runs like USA, API_KEY, and !?", () => {
		for (const sample of ["USA", "API_KEY", "!?"]) {
			const events = generateTypingEvents(sample, {
				wpm: 70,
				typoProb: 0,
				rng: seededRng(88),
			});
			const shiftDowns = events.filter(
				(e) => e.key === "Shift" && e.action === "down",
			);
			const shiftUps = events.filter(
				(e) => e.key === "Shift" && e.action === "up",
			);
			expect(shiftDowns.length).toBeGreaterThanOrEqual(1);
			expect(shiftUps).toHaveLength(shiftDowns.length);
			const charDowns = events.filter(
				(e) => e.key !== "Shift" && e.action === "down",
			);
			expect(charDowns.map((e) => e.key).join("")).toBe(sample);
			// Causal invariant: Shift is held at every shifted character's keydown,
			// and released strictly after the last shifted keydown (early release before keyup is allowed).
			let shiftActive = false;
			for (const ev of events) {
				if (ev.key === "Shift") {
					shiftActive = ev.action === "down";
				} else if (ev.action === "down") {
					expect(shiftActive).toBe(true);
				}
			}
			expect(shiftActive).toBe(false);
			expect(shiftDowns[0].tMs).toBeLessThan(charDowns[0].tMs);
			expect(shiftUps[shiftUps.length - 1].tMs).toBeGreaterThan(
				charDowns[charDowns.length - 1].tMs,
			);
		}

		// Mixed text "Hello WORLD! ok" holds Shift only during shifted keydowns.
		const mixed = generateTypingEvents("Hello WORLD! ok", {
			wpm: 70,
			typoProb: 0,
			rng: seededRng(89),
		});
		let shiftActive = false;
		for (const ev of mixed) {
			if (ev.key === "Shift") {
				shiftActive = ev.action === "down";
			} else if (ev.action === "down") {
				const needsShift = /^[A-Z!]$/.test(ev.key);
				expect(shiftActive).toBe(needsShift);
			}
		}
		expect(shiftActive).toBe(false);
	});

	it("models same-finger penalties, double-letter & common-digraph speedups, row jumps, cognitive pauses, and AR(1) tempo drift", () => {
		const avgPairFlight = (pairs: string[], seeds = 30) => {
			let sum = 0;
			let count = 0;
			for (let s = 1; s <= seeds; s++) {
				for (const pair of pairs) {
					const plan = generateTypingPlan(
						pair,
						68,
						0,
						seededRng(s * 31),
						"qwerty",
						{
							thinkingPauseProb: 0,
						},
					);
					sum += plan[1].flightMs;
					count++;
				}
			}
			return sum / count;
		};

		const sameFinger = avgPairFlight(["ed", "de", "ju", "ik", "fr"]);
		const commonDigraph = avgPairFlight([
			"th",
			"he",
			"in",
			"er",
			"an",
			"re",
			"on",
		]);
		const doubleLetter = avgPairFlight(["tt", "ee", "ss"]);
		const rowJump = avgPairFlight(["a1", "s2", "d3", "f4", "j7", "k8"]);
		const homeRowAlt = avgPairFlight(["fj", "jf", "dk", "kd", "sl", "ls"]);

		expect(sameFinger).toBeGreaterThan(commonDigraph * 1.5);
		expect(sameFinger).toBeGreaterThan(doubleLetter * 1.45);
		expect(rowJump).toBeGreaterThan(homeRowAlt * 1.25);

		// Word-boundary thinking pauses (250-900 ms) occur on ~2-5% of spaces.
		const prose = "word ".repeat(300).trim();
		const prosePlan = generateTypingPlan(prose, 70, 0, seededRng(314));
		let spaceStarts = 0;
		let thinkingPauses = 0;
		for (let i = 1; i < prosePlan.length; i++) {
			if (prosePlan[i - 1].char === " ") {
				spaceStarts++;
				if (prosePlan[i].isPause && prosePlan[i].flightMs >= 280) {
					thinkingPauses++;
				}
			}
		}
		expect(thinkingPauses).toBeGreaterThanOrEqual(3);
		expect(thinkingPauses / spaceStarts).toBeGreaterThan(0.01);
		expect(thinkingPauses / spaceStarts).toBeLessThan(0.45);

		// Punctuation / delimiter / newline pauses elevate post-delimiter flight.
		const delimText = "alice@example.com, hello.\nNext line!";
		const delimPlan = generateTypingPlan(
			delimText,
			70,
			0,
			seededRng(404),
			"qwerty",
			{
				thinkingPauseProb: 0,
			},
		);
		const pauseFlights = delimPlan
			.filter((s) => s.isPause)
			.map((s) => s.flightMs);
		const normalFlights = delimPlan
			.filter((s) => !s.isPause)
			.map((s) => s.flightMs);
		expect(pauseFlights.length).toBeGreaterThanOrEqual(2);
		const avgPause =
			pauseFlights.reduce((a, b) => a + b, 0) / pauseFlights.length;
		const avgNormal =
			normalFlights.reduce((a, b) => a + b, 0) / normalFlights.length;
		expect(avgPause).toBeGreaterThan(avgNormal * 1.6);

		// Slow AR(1) tempo drift produces positive lag-1 autocorrelation across a long homogeneous run.
		const longUniform = "fj".repeat(160);
		const driftEvents = generateTypingEvents(longUniform, {
			wpm: 68,
			typoProb: 0,
			rng: seededRng(909),
			layout: "qwerty",
			thinkingPauseProb: 0,
		});
		const downTimes = driftEvents
			.filter((e) => e.action === "down")
			.map((e) => e.tMs);
		const logDds: number[] = [];
		for (let i = 1; i < downTimes.length; i++) {
			logDds.push(Math.log(Math.max(1, downTimes[i] - downTimes[i - 1])));
		}
		const mean = logDds.reduce((a, b) => a + b, 0) / logDds.length;
		let num = 0;
		let den = 0;
		for (let i = 1; i < logDds.length; i++) {
			num += (logDds[i] - mean) * (logDds[i - 1] - mean);
		}
		for (const v of logDds) den += (v - mean) ** 2;
		expect(num / den).toBeGreaterThan(0.1);
	});

	it("generates single-char, delayed-detection, and transposition typos that always reconstruct exact text", () => {
		const replayEvents = (events: KeyEvent[]): string => {
			let out = "";
			for (const ev of events) {
				if (ev.action === "text") out += ev.key;
				else if (ev.action === "down") {
					if (ev.key === "Shift") continue;
					if (ev.key === "Backspace") out = out.slice(0, -1);
					else if (ev.key === "Enter") out += "\n";
					else if (ev.key === "Tab") out += "\t";
					else out += ev.key;
				}
			}
			return out;
		};

		const sentence =
			"The quick brown fox jumps over the lazy dog and sends API_KEY!";
		let sawSingleBs = false;
		let sawDoubleBs = false;
		let sawTripleBs = false;
		let sawTransposition = false;

		for (let seed = 1; seed <= 30; seed++) {
			const plan = generateTypingPlan(sentence, 70, 0.2, seededRng(seed));
			// Count consecutive Backspace runs to distinguish 1x, 2x, 3x corrections.
			let run = 0;
			for (let i = 0; i < plan.length; i++) {
				if (plan[i].isBackspace) {
					run++;
				} else {
					if (run === 1) sawSingleBs = true;
					if (run === 2) {
						sawDoubleBs = true;
						// Check for transposition pattern: [b, a, BS, BS, a, b].
						if (
							i >= 4 &&
							i + 1 < plan.length &&
							plan[i - 4].char === plan[i + 1].char &&
							plan[i - 3].char === plan[i].char &&
							plan[i].char !== plan[i + 1].char
						) {
							sawTransposition = true;
						}
					}
					if (run >= 3) sawTripleBs = true;
					run = 0;
				}
			}

			const events = generateTypingEvents(sentence, {
				wpm: 70,
				typoProb: 0.2,
				rng: seededRng(seed),
			});
			expect(replayEvents(events)).toBe(sentence);
		}

		expect(sawSingleBs).toBe(true);
		expect(sawDoubleBs).toBe(true);
		expect(sawTripleBs).toBe(true);
		expect(sawTransposition).toBe(true);
	});

	it("overrides keyboard.press (key part) with lognormal holds and chord modifier order", async () => {
		const kb = neuromotorKeyboard();
		expect(typeof kb.options.key).toBe("function");

		const singleEvents = generateKeyPressEvents("Enter", seededRng(12));
		expect(singleEvents).toHaveLength(2);
		expect(singleEvents[0]).toMatchObject({ action: "down", key: "Enter" });
		expect(singleEvents[1]).toMatchObject({ action: "up", key: "Enter" });
		const hold = singleEvents[1].tMs - singleEvents[0].tMs;
		expect(hold).toBeGreaterThanOrEqual(38);
		expect(hold).toBeLessThanOrEqual(175);

		const chordEvents = generateKeyPressEvents(
			"Control+Shift+z",
			seededRng(13),
		);
		expect(chordEvents.map((e) => [e.action, e.key])).toEqual([
			["down", "Control"],
			["down", "Shift"],
			["down", "z"],
			["up", "z"],
			["up", "Shift"],
			["up", "Control"],
		]);
		for (let i = 1; i < chordEvents.length; i++) {
			expect(chordEvents[i].tMs).toBeGreaterThan(chordEvents[i - 1].tMs);
		}

		// Trailing '+' chord ("Control++") resolves main key to '+'.
		const plusChord = generateKeyPressEvents("Control++", seededRng(14));
		expect(plusChord.map((e) => [e.action, e.key])).toEqual([
			["down", "Control"],
			["down", "Shift"],
			["down", "+"],
			["up", "+"],
			["up", "Shift"],
			["up", "Control"],
		]);

		const played: any[] = [];
		await kb.options.key?.({}, "Tab", {
			default: async () => {},
			rng: seededRng(15),
			play: async (s: any[]) => played.push(...s),
		} as any);
		expect(played.map((s) => [s[0], s[1], s[2]])).toEqual([
			["key", "Tab", "down"],
			["key", "Tab", "up"],
		]);
	});

	it("generates non-periodic scroll bursts, reading pauses, and rare reverse overshoot on long scrolls", () => {
		const burstLengths = new Set<number>();
		let sawReadingPause = false;
		let sawReverseCorrection = false;

		for (let seed = 1; seed <= 40; seed++) {
			const ticks = generateScrollSteps(0, 2400, seededRng(seed), 1, "windows");
			// Net delta always equals exact target despite optional reverse overshoot!
			expect(ticks.reduce((a, t) => a + t.dy, 0)).toBe(2400);
			for (const tick of ticks) {
				expect(tick.dx).toBe(0);
				expect(Math.abs(tick.dy) % 100).toBe(0);
				expect(tick.dtMs).toBeGreaterThanOrEqual(14);
			}

			// Measure inter-pause burst lengths inside the forward portion.
			const forwardTicks = ticks.filter((t) => t.dy > 0);
			let run = 0;
			for (let i = 0; i < forwardTicks.length; i++) {
				if (i > 0 && forwardTicks[i].dtMs >= 200) {
					burstLengths.add(run);
					if (forwardTicks[i].dtMs >= 400) {
						sawReadingPause = true;
					}
					run = 1;
				} else {
					run++;
				}
			}

			// Reverse correction tick can occur mid-scroll or at the end.
			if (ticks.some((t) => t.dy < 0)) {
				sawReverseCorrection = true;
			}
		}

		// Non-periodic: multiple distinct flick burst lengths observed.
		expect(burstLengths.size).toBeGreaterThanOrEqual(3);
		expect(sawReadingPause).toBe(true);
		expect(sawReverseCorrection).toBe(true);
	});

	it("samples human drag kinematics under button tension", () => {
		const rng = seededRng(707);
		let scaleSum = 0;
		const n = 50;
		for (let i = 0; i < n; i++) {
			const d = sampleDragTimings(rng);
			expect(d.preDownMs).toBeGreaterThanOrEqual(48);
			expect(d.preDownMs).toBeLessThanOrEqual(190);
			expect(d.preUpMs).toBeGreaterThanOrEqual(55);
			expect(d.preUpMs).toBeLessThanOrEqual(220);
			expect(d.overshootProb).toBeGreaterThanOrEqual(0.01);
			expect(d.overshootProb).toBeLessThanOrEqual(0.05);
			expect(d.durationScale).toBeGreaterThanOrEqual(1.18);
			expect(d.durationScale).toBeLessThanOrEqual(1.46);
			scaleSum += d.durationScale;
		}
		expect(scaleSum / n).toBeGreaterThan(1.24);
		expect(scaleSum / n).toBeLessThan(1.36);
	});

	it("emits zero duplicate steps when allowZeroDelta=false, diverse path archetypes, low curvature flips, and positive velocity skew", () => {
		const scenarios: Array<{
			start: [number, number];
			end: [number, number];
			opts?: { durationScale?: number; overshootProb?: number };
		}> = [
			{ start: [100, 100], end: [170, 140] },
			{ start: [80, 120], end: [410, 240] },
			{ start: [40, 60], end: [820, 410] },
			{
				start: [100, 200],
				end: [620, 420],
				opts: { durationScale: 1.3, overshootProb: 0.03 },
			},
		];

		for (const sc of scenarios) {
			for (let s = 1; s <= 25; s++) {
				const steps = generateTrajectory(sc.start, sc.end, {
					...sc.opts,
					allowZeroDelta: false,
					allowBursts: false,
					rng: seededRng(3000 + s),
				});
				let prevX = Math.round(sc.start[0]);
				let prevY = Math.round(sc.start[1]);
				for (const st of steps) {
					expect(Number.isInteger(st.x)).toBe(true);
					expect(Number.isInteger(st.y)).toBe(true);
					expect(Object.is(st.x, -0)).toBe(false);
					expect(Object.is(st.y, -0)).toBe(false);
					// Strict zero duplicate zero-delta moves when allowZeroDelta=false.
					expect(st.x === prevX && st.y === prevY).toBe(false);
					prevX = st.x;
					prevY = st.y;
				}
				expect(prevX).toBe(Math.round(sc.end[0]));
				expect(prevY).toBe(Math.round(sc.end[1]));
			}
		}

		// Measure straightness diversity, arc peak diversity, S-curves, 3-pt curvature flips,
		// and velocity temporal asymmetry over 60 medium diagonal reaches.
		let straightDirect = 0;
		let wideArc = 0;
		let posArc = 0;
		let negArc = 0;
		let earlyPeak = 0;
		let latePeak = 0;
		let vsyncFlipSum = 0;
		let vsyncRuns = 0;
		let tPeakSum = 0;
		let skewSum = 0;

		const runs = 60;
		const sx = 100;
		const sy = 150;
		const ex = 480;
		const ey = 320;
		const straight = Math.hypot(ex - sx, ey - sy);
		const ux = (ex - sx) / straight;
		const uy = (ey - sy) / straight;
		const px = -uy;
		const py = ux;

		for (let seed = 1; seed <= runs; seed++) {
			const steps = generateTrajectory([sx, sy], [ex, ey], {
				overshootProb: 0,
				allowZeroDelta: false,
				rng: seededRng(5000 + seed),
			});
			const pts: Array<{ x: number; y: number; t: number }> = [
				{ x: sx, y: sy, t: 0 },
			];
			let t = 0;
			let pathLen = 0;
			for (const st of steps) {
				t += st.dtMs;
				const prev = pts[pts.length - 1];
				pathLen += Math.hypot(st.x - prev.x, st.y - prev.y);
				pts.push({ x: st.x, y: st.y, t });
			}
			const ratio = pathLen / straight;
			if (ratio < 1.03) straightDirect++;
			if (ratio > 1.08) wideArc++;

			let maxPos = 0;
			let minNeg = 0;
			let maxAbs = 0;
			let peakAlongFrac = 0.5;
			for (const p of pts) {
				const rx = p.x - sx;
				const ry = p.y - sy;
				const lat = rx * px + ry * py;
				const along = rx * ux + ry * uy;
				if (lat > maxPos) maxPos = lat;
				if (lat < minNeg) minNeg = lat;
				if (Math.abs(lat) > maxAbs) {
					maxAbs = Math.abs(lat);
					peakAlongFrac = along / straight;
				}
			}
			if (maxPos >= -minNeg && maxPos > 0) posArc++;
			else if (-minNeg > maxPos && minNeg < 0) negArc++;
			if (peakAlongFrac < 0.4) earlyPeak++;
			if (peakAlongFrac > 0.58) latePeak++;

			// 3-pt smoothed signed curvature sign flips (> 0.02 rad) on 60Hz VSync
			// reaches (excludes 1px Bresenham integer staircasing on 125Hz reaches).
			const smooth = pts.map((p, i) => {
				if (i === 0 || i === pts.length - 1) return p;
				return {
					x: (pts[i - 1].x + p.x + pts[i + 1].x) / 3,
					y: (pts[i - 1].y + p.y + pts[i + 1].y) / 3,
					t: p.t,
				};
			});
			let prevSign = 0;
			let flips = 0;
			for (let i = 1; i < smooth.length - 1; i++) {
				const dx1 = smooth[i].x - smooth[i - 1].x;
				const dy1 = smooth[i].y - smooth[i - 1].y;
				const dx2 = smooth[i + 1].x - smooth[i].x;
				const dy2 = smooth[i + 1].y - smooth[i].y;
				const ang = Math.atan2(dx1 * dy2 - dy1 * dx2, dx1 * dx2 + dy1 * dy2);
				if (Math.abs(ang) > 0.02) {
					const sgn = ang > 0 ? 1 : -1;
					if (prevSign !== 0 && sgn !== prevSign) flips++;
					prevSign = sgn;
				}
			}
			const avgDt = t / Math.max(1, steps.length);
			if (avgDt > 12) {
				vsyncFlipSum += flips;
				vsyncRuns++;
			}

			// Velocity temporal skewness and t_peak.
			const totalT = pts[pts.length - 1].t;
			const vels: Array<{ tMid: number; v: number }> = [];
			for (let i = 1; i < pts.length; i++) {
				const dt = pts[i].t - pts[i - 1].t;
				if (dt > 0) {
					const d = Math.hypot(
						pts[i].x - pts[i - 1].x,
						pts[i].y - pts[i - 1].y,
					);
					vels.push({
						tMid: (0.5 * (pts[i].t + pts[i - 1].t)) / totalT,
						v: d / dt,
					});
				}
			}
			let bestV = -1;
			let bestT = 0.5;
			let vSum = 0;
			for (const entry of vels) {
				vSum += entry.v;
				if (entry.v > bestV) {
					bestV = entry.v;
					bestT = entry.tMid;
				}
			}
			tPeakSum += bestT;
			const tMean =
				vels.reduce((acc, e) => acc + e.tMid * e.v, 0) / Math.max(1e-9, vSum);
			const tVar =
				vels.reduce((acc, e) => acc + (e.tMid - tMean) ** 2 * e.v, 0) /
				Math.max(1e-9, vSum);
			const tStd = Math.sqrt(Math.max(1e-9, tVar));
			const tSkew =
				vels.reduce((acc, e) => acc + ((e.tMid - tMean) / tStd) ** 3 * e.v, 0) /
				Math.max(1e-9, vSum);
			skewSum += tSkew;
		}

		expect(straightDirect).toBeGreaterThanOrEqual(3);
		expect(wideArc).toBeGreaterThanOrEqual(5);
		expect(posArc).toBeGreaterThanOrEqual(10);
		expect(negArc).toBeGreaterThanOrEqual(10);
		expect(earlyPeak).toBeGreaterThanOrEqual(5);
		expect(latePeak).toBeGreaterThanOrEqual(5);
		expect(vsyncRuns).toBeGreaterThanOrEqual(20);
		expect(vsyncFlipSum / vsyncRuns).toBeLessThan(7.5);
		expect(tPeakSum / runs).toBeGreaterThan(0.18);
		expect(tPeakSum / runs).toBeLessThan(0.5);
		expect(skewSum / runs).toBeGreaterThan(0.2);
	});

	it("eliminates back-to-back bursts and duration inflation under simulated 15.625ms Windows timer ticks", async () => {
		const { attach } = await import("../src/_humanize_playwright.js");
		let wallMs = 0;
		const tick = 15.625;
		const ipcMs = 2.0;
		const realClock = { ...clock };
		clock.now = () => wallMs;
		clock.sleep = async (ms: number) => {
			if (ms <= 0) return;
			const target = wallMs + ms;
			const snapped = Math.ceil(target / tick) * tick;
			wallMs = Math.max(wallMs + tick, snapped);
		};

		try {
			const moveTimes: number[] = [];
			const moveCoords: Array<[number, number]> = [];
			const page: any = {
				_timeoutSettings: { timeout: () => ({ timeout: 5000 }) },
				viewportSize: () => ({ width: 1280, height: 720 }),
				evaluate: async () => [1280, 720],
				locator: () => ({ constructor: class {} }),
				mainFrame: () => ({}),
				mouse: {
					move: async (x: number, y: number) => {
						wallMs += ipcMs;
						moveTimes.push(wallMs);
						moveCoords.push([x, y]);
					},
					down: async () => {},
					up: async () => {},
					click: async () => {},
					dblclick: async () => {},
					wheel: async () => {},
				},
				keyboard: {
					down: async () => {},
					up: async () => {},
					insertText: async () => {},
					type: async () => {},
					press: async () => {},
				},
			};
			const ctx: any = { pages: () => [page], on: () => {} };
			const browser: any = {
				contexts: () => [ctx],
				newContext: async () => ctx,
				newPage: async () => page,
			};

			attach(browser, neuromotorAll({ seed: 101 }), "windows");
			await page.mouse.move(120, 140, { humanConfig: false });
			moveTimes.length = 0;
			moveCoords.length = 0;
			const startT = wallMs;
			await page.mouse.move(680, 420);
			const elapsed = wallMs - startT;

			expect(moveCoords.length).toBeGreaterThanOrEqual(10);
			expect(moveCoords[moveCoords.length - 1]).toEqual([680, 420]);
			let burstCount = 0;
			for (let i = 1; i < moveTimes.length; i++) {
				const dt = moveTimes[i] - moveTimes[i - 1];
				if (dt <= 3.0) burstCount++;
			}
			// Zero back-to-back <= 3 ms bursts despite 15.625 ms Windows timer + 2 ms IPC!
			expect(burstCount).toBe(0);
			// No 1.64x cumulative duration inflation (typical 600px reach is ~500-800 ms).
			expect(elapsed).toBeGreaterThan(250);
			expect(elapsed).toBeLessThan(1100);
		} finally {
			Object.assign(clock, realClock);
		}
	});
});

describe("behavioral helpers (humanIdle, humanReadScroll, humanPasteOrType)", () => {
	const realClock = { ...clock };
	let now = 0;

	beforeEach(() => {
		now = 0;
		clock.now = () => now;
		clock.sleep = async (ms) => {
			now += ms;
		};
	});

	afterEach(() => {
		Object.assign(clock, realClock);
	});

	function makeHelperPage() {
		const events: any[][] = [];
		const page: any = {
			viewportSize: () => ({ width: 1280, height: 720 }),
			mouse: {
				move: async (x: number, y: number) => events.push(["move", x, y, now]),
				wheel: async (dx: number, dy: number) =>
					events.push(["wheel", dx, dy, now]),
			},
			keyboard: {
				down: async (key: string) => events.push(["down", key, now]),
				up: async (key: string) => events.push(["up", key, now]),
				insertText: async (text: string) => events.push(["text", text, now]),
			},
		};
		return { page, events };
	}

	it("humanIdle performs subtle bounded OU micro-wander and respects moves=false", async () => {
		const { page, events } = makeHelperPage();
		await humanIdle(page, { durationMs: 700, amplitude: 3, seed: 42 });
		expect(now).toBeCloseTo(700, 0);
		const moves = events.filter((e) => e[0] === "move");
		expect(moves.length).toBeGreaterThanOrEqual(1);
		for (const [, x, y] of moves) {
			expect(x).toBeGreaterThanOrEqual(0);
			expect(x).toBeLessThan(1280);
			expect(y).toBeGreaterThanOrEqual(0);
			expect(y).toBeLessThan(720);
		}

		events.length = 0;
		now = 0;
		await humanIdle(page, { durationMs: 500, moves: false, seed: 42 });
		expect(now).toBeCloseTo(500, 0);
		expect(events).toHaveLength(0);
	});

	it("humanReadScroll scrolls requested distance in OS notches with reading pauses", async () => {
		const { page, events } = makeHelperPage();
		await humanReadScroll(page, {
			distance: 1200,
			os: "windows",
			pauseProb: 1,
			minPauseMs: 450,
			maxPauseMs: 900,
			seed: 99,
		});
		const wheels = events.filter((e) => e[0] === "wheel");
		expect(wheels.length).toBeGreaterThanOrEqual(4);
		expect(wheels.reduce((acc, e) => acc + e[2], 0)).toBe(1200);
		for (const [, dx, dy] of wheels) {
			expect(dx).toBe(0);
			expect(dy % 100).toBe(0);
		}
		expect(now).toBeGreaterThanOrEqual(450);
	});

	it("humanPasteOrType types short strings with neuromotor events and pastes long tokens/URLs", async () => {
		const { page, events } = makeHelperPage();
		const shortMode = await humanPasteOrType(page, "Hello!", {
			typoProb: 0,
			seed: 10,
		});
		expect(shortMode).toBe("type");
		expect(events.some((e) => e[0] === "down" && e[1] === "H")).toBe(true);
		expect(events.some((e) => e[0] === "text")).toBe(false);

		events.length = 0;
		now = 0;
		const url = "https://example.com/oauth/callback?code=abcdef1234567890";
		const pasteMode = await humanPasteOrType(page, url, {
			pasteProb: 1,
			seed: 11,
		});
		expect(pasteMode).toBe("paste");
		const textEv = events.find((e) => e[0] === "text");
		expect(textEv?.[1]).toBe(url);
		expect(textEv?.[2]).toBeGreaterThanOrEqual(80);
		expect(textEv?.[2]).toBeLessThanOrEqual(260);

		events.length = 0;
		expect(
			await humanPasteOrType(page, url, {
				mode: "type",
				typoProb: 0,
				seed: 12,
			}),
		).toBe("type");
		expect(events.some((e) => e[0] === "down")).toBe(true);

		events.length = 0;
		expect(
			await humanPasteOrType(page, "hi", { mode: "paste", seed: 13 }),
		).toBe("paste");
		expect(events.some((e) => e[0] === "text" && e[1] === "hi")).toBe(true);
	});
});

describe("NeuromotorSession Wave 3 hardening & biometric invariants", () => {
	it("re-exports NeuromotorSession, getNeuromotorSession, and sampleDoubleClickGap from index.ts", () => {
		expect(publicIndex.NeuromotorSession).toBe(NeuromotorSession);
		expect(publicIndex.getNeuromotorSession).toBe(getNeuromotorSession);
		expect(publicIndex.sampleDoubleClickGap).toBe(sampleDoubleClickGap);
	});

	it("shares one persistent NeuromotorSession per page/setup with session-locked polling cadence", async () => {
		const sharedSetup = { id: "setup-1" };
		const pageA = { [Symbol.for("crimson.humanize")]: sharedSetup };
		const pageB = { [Symbol.for("crimson.humanize")]: sharedSetup };
		const pageOther = {};

		const sessA = getNeuromotorSession(pageA, seededRng(101));
		const sessB = getNeuromotorSession(pageB, seededRng(999));
		const sessOther = getNeuromotorSession(pageOther, seededRng(202));
		expect(sessA).toBe(sessB);
		expect(sessA).not.toBe(sessOther);

		// Consecutive strokes on one session maintain consistent median polling period.
		const session = new NeuromotorSession({ seed: 42 });
		const medians: number[] = [];
		for (let i = 0; i < 12; i++) {
			const steps = session.generateTrajectory([50, 80], [750, 420]);
			const dts = steps
				.slice(0, -1)
				.map((s) => s.dtMs)
				.sort((a, b) => a - b);
			medians.push(dts[Math.floor(dts.length / 2)]);
		}
		expect(Math.max(...medians) - Math.min(...medians)).toBeLessThanOrEqual(4);

		// Default neuromotorScroll + neuromotorKeyboard share the page session and
		// use hierarchical user priors rather than flat 68 WPM clamps.
		const scrollEng = neuromotorScroll("windows");
		const scrollRec: any[] = [];
		await scrollEng.options.wheel?.(pageA, 0, 500, {
			default: async () => {},
			rng: seededRng(33),
			play: async (s: any[]) => scrollRec.push(...s),
		} as any);
		expect(scrollRec.reduce((acc, s) => acc + s[2], 0)).toBe(500);

		const kb = neuromotorKeyboard();
		const meanDds: number[] = [];
		for (let seed = 1; seed <= 12; seed++) {
			const p = {};
			const evs: any[] = [];
			await kb.options.type?.(
				p,
				"the quick brown fox jumps over the lazy dog",
				{
					default: async () => {},
					rng: seededRng(seed * 17),
					play: async (s: any[]) => evs.push(...s),
				} as any,
			);
			const downs = evs.filter(
				(e) => e[0] === "key" && e[2] === "down" && e[1] !== "Shift",
			);
			const dds: number[] = [];
			for (let i = 1; i < downs.length; i++) {
				dds.push(downs[i][3] - downs[i - 1][3]);
			}
			meanDds.push(dds.reduce((a, b) => a + b, 0) / dds.length);
		}
		// Distinct sessions naturally span heterogeneous typing tempos.
		expect(Math.max(...meanDds) - Math.min(...meanDds)).toBeGreaterThan(35);
	});

	it("eliminates high-Hz long-stroke truncation teleports (Fix #1)", () => {
		let checkedHighHz = 0;
		for (let seed = 1; seed <= 80 && checkedHighHz < 8; seed++) {
			const session = new NeuromotorSession({ seed });
			if (session.cadenceTier !== 1) continue;
			checkedHighHz += 1;
			for (let trial = 0; trial < 5; trial++) {
				const steps = session.generateTrajectory([20, 40], [2120, 940], {
					durationScale: 1.5,
				});
				expect(steps[steps.length - 1].x).toBe(2120);
				expect(steps[steps.length - 1].y).toBe(940);
				// Final frame must never teleport 300+ px due to premature maxFrames cap.
				const prev = steps[steps.length - 2];
				const last = steps[steps.length - 1];
				expect(Math.hypot(last.x - prev.x, last.y - prev.y)).toBeLessThan(250);
			}
		}
		expect(checkedHighHz).toBeGreaterThanOrEqual(4);
	});

	it("strictly enforces explicit overshootProb=0 and overshootProb=1 across wide sweeps (Fix #2)", () => {
		for (let seed = 1; seed <= 50; seed++) {
			const session = new NeuromotorSession({ seed });
			const noOv = session.generateTrajectory([0, 0], [450, 0], {
				overshootProb: 0,
			});
			expect(Math.max(...noOv.map((s) => s.x))).toBeLessThanOrEqual(450);
			expect(noOv[noOv.length - 1].x).toBe(450);

			const alwaysOv = session.generateTrajectory([0, 0], [450, 0], {
				overshootProb: 1,
			});
			expect(Math.max(...alwaysOv.map((s) => s.x))).toBeGreaterThan(453);
			expect(alwaysOv[alwaysOv.length - 1].x).toBe(450);
		}
	});

	it("exhibits authentic negative dwell-flight correlation in fluent typing", () => {
		const sentence =
			"the quick brown fox jumps over the lazy dog and types naturally while reading every morning";
		const corrs: number[] = [];
		for (let seed = 1; seed <= 12; seed++) {
			const session = new NeuromotorSession({ seed });
			const events = session.generateTypingEvents(sentence, { typoProb: 0 });
			const downs = new Map<string, number[]>();
			const spans: Array<[number, number]> = [];
			for (const ev of events) {
				if (ev.key === "Shift") continue;
				if (ev.action === "down") {
					const list = downs.get(ev.key);
					if (list) list.push(ev.tMs);
					else downs.set(ev.key, [ev.tMs]);
				} else if (ev.action === "up") {
					const d = downs.get(ev.key)?.shift();
					if (d !== undefined) spans.push([d, ev.tMs]);
				}
			}
			spans.sort((a, b) => a[0] - b[0]);
			const hs: number[] = [];
			const uds: number[] = [];
			for (let i = 0; i < spans.length - 1; i++) {
				hs.push(spans[i][1] - spans[i][0]);
				uds.push(spans[i + 1][0] - spans[i][1]);
			}
			const mh = hs.reduce((a, b) => a + b, 0) / hs.length;
			const mu = uds.reduce((a, b) => a + b, 0) / uds.length;
			let num = 0;
			let dh = 0;
			let du = 0;
			for (let i = 0; i < hs.length; i++) {
				num += (hs[i] - mh) * (uds[i] - mu);
				dh += (hs[i] - mh) ** 2;
				du += (uds[i] - mu) ** 2;
			}
			if (dh > 0 && du > 0) corrs.push(num / Math.sqrt(dh * du));
		}
		const meanCorr = corrs.reduce((a, b) => a + b, 0) / corrs.length;
		expect(meanCorr).toBeLessThan(-0.1);
	});

	it("guarantees causal Shift (including natural early release before keyup) and exact text reconstruction across torture inputs", () => {
		const replay = (events: readonly KeyEvent[]): string => {
			let out = "";
			let shiftHeld = false;
			const heldKeys = new Set<string>();
			for (let i = 0; i < events.length; i++) {
				const ev = events[i];
				if (i > 0) expect(ev.tMs).toBeGreaterThanOrEqual(events[i - 1].tMs);
				if (ev.action === "text") {
					expect(shiftHeld).toBe(false);
					out += ev.key;
				} else if (ev.action === "down") {
					if (ev.key === "Shift") {
						expect(shiftHeld).toBe(false);
						shiftHeld = true;
					} else {
						const phys = ev.key.toLowerCase();
						expect(heldKeys.has(phys)).toBe(false);
						heldKeys.add(phys);
						if (ev.key === "Backspace") {
							expect(shiftHeld).toBe(false);
							out = out.slice(0, -1);
						} else if (ev.key === "Enter") {
							expect(shiftHeld).toBe(false);
							out += "\n";
						} else if (ev.key === "Tab") {
							expect(shiftHeld).toBe(false);
							out += "\t";
						} else {
							const needsShift = /^[A-Z~!@#$%^&*()_+{}|:"<>?]$/.test(ev.key);
							expect(shiftHeld).toBe(needsShift);
							out += ev.key;
						}
					}
				} else if (ev.action === "up") {
					if (ev.key === "Shift") {
						expect(shiftHeld).toBe(true);
						shiftHeld = false;
					} else {
						const phys = ev.key.toLowerCase();
						expect(heldKeys.has(phys)).toBe(true);
						heldKeys.delete(phys);
					}
				}
			}
			expect(shiftHeld).toBe(false);
			expect(heldKeys.size).toBe(0);
			return out;
		};

		const torture = [
			"",
			"a",
			"A",
			"ALLCAPS",
			"aAaA!1",
			'~!@#$%^&*()_+{}|:"<>?',
			"Line 1\nLine 2\tTab\nEnd",
			"مرحبا café 日本語 🚀",
			"A🚀B!é?C",
			"Hello WORLD! Checking typos & Backspace recovery 123.",
		];

		let earlyShiftReleases = 0;
		let totalShiftReleases = 0;

		for (const layout of ["qwerty", "qwertz", "azerty"] as const) {
			for (let seed = 1; seed <= 8; seed++) {
				const session = new NeuromotorSession({ seed, layout });
				for (const text of torture) {
					for (const rollover of [true, false]) {
						const events = session.generateTypingEvents(text, {
							typoProb: 0.2,
							rollover,
						});
						expect(replay(events)).toBe(text);

						// Track early Shift releases (shift_up before last shifted char_up).
						let lastShiftedKey: string | null = null;
						const openChars = new Set<string>();
						for (const ev of events) {
							if (ev.key === "Shift") {
								if (ev.action === "up" && lastShiftedKey !== null) {
									totalShiftReleases += 1;
									if (openChars.has(lastShiftedKey)) earlyShiftReleases += 1;
									lastShiftedKey = null;
								}
							} else if (ev.action === "down") {
								openChars.add(ev.key);
								if (/^[A-Z~!@#$%^&*()_+{}|:"<>?]$/.test(ev.key)) {
									lastShiftedKey = ev.key;
								}
							} else if (ev.action === "up") {
								openChars.delete(ev.key);
							}
						}
					}
				}
			}
		}

		expect(totalShiftReleases).toBeGreaterThan(50);
		expect(earlyShiftReleases / totalShiftReleases).toBeGreaterThan(0.15);

		// Compatibility planToTypingEvents also produces causal timelines.
		const plan = generateTypingPlan("Hello World!", 70, 0.1, seededRng(55));
		const compiled = planToTypingEvents(plan, seededRng(56));
		expect(replay(compiled)).toBe("Hello World!");
	});

	it("conserves exact scroll (dx, dy) across OSes, signs, diagonals, and non-notch deltas", () => {
		const cases: ReadonlyArray<[number, number, string | undefined]> = [
			[0, 0, "windows"],
			[0, 600, "windows"],
			[0, -1200, "macos"],
			[0, 2400, "linux"],
			[0, 800, "darwin"],
			[0, 500, undefined],
			[400, -900, "windows"],
			[333, -175, "macos"],
			[-250, 1450, "linux"],
		];
		for (let seed = 1; seed <= 10; seed++) {
			const session = new NeuromotorSession({ seed });
			for (const [dx, dy, os] of cases) {
				const ticks = session.generateScrollSteps(dx, dy, { os });
				expect(ticks.length).toBeGreaterThanOrEqual(1);
				const sumX = ticks.reduce((a, t) => a + t.dx, 0);
				const sumY = ticks.reduce((a, t) => a + t.dy, 0);
				expect(Math.abs(sumX - dx)).toBeLessThan(1e-3);
				expect(Math.abs(sumY - dy)).toBeLessThan(1e-3);
				for (const t of ticks) {
					expect(t.dtMs).toBeGreaterThanOrEqual(15);
				}
			}
		}
	});

	it("produces bimodal wheel scroll regimes and 0.1ms/1ms browser-coarsened keyboard timestamps (Round 3)", () => {
		const p10s: number[] = [];
		for (let seed = 1; seed <= 60; seed++) {
			const session = new NeuromotorSession({
				seed: 3000 + seed,
				os: "windows",
			});
			for (let k = 0; k < 3; k++) {
				const ticks = session.generateScrollSteps(0, 900);
				const dts = ticks.map((t) => t.dtMs).sort((a, b) => a - b);
				expect(dts[0]).toBeGreaterThanOrEqual(15);
				p10s.push(dts[Math.floor(0.1 * (dts.length - 1))]);
			}
		}
		expect(p10s.some((d) => d <= 47)).toBe(true);
		expect(p10s.some((d) => d >= 93)).toBe(true);

		const sfDds: number[] = [];
		const dfDds: number[] = [];
		for (let seed = 1; seed <= 24; seed++) {
			const session = new NeuromotorSession({ seed: 4000 + seed });
			const evs = session.generateTypingEvents("dededede fjdkfjdk .tie5Roanl", {
				typoProb: 0,
			});
			for (const ev of evs) {
				expect(Math.abs(ev.tMs * 10 - Math.round(ev.tMs * 10))).toBeLessThan(
					1e-6,
				);
			}
			const downs = evs.filter((e) => e.action === "down" && e.key !== "Shift");
			for (let i = 1; i < downs.length; i++) {
				const pair = [
					downs[i - 1].key.toLowerCase(),
					downs[i].key.toLowerCase(),
				]
					.sort()
					.join("");
				const dd = downs[i].tMs - downs[i - 1].tMs;
				if (pair === "de") sfDds.push(dd);
				else if (pair === "fj" || pair === "dk") dfDds.push(dd);
			}
		}
		const meanSf = sfDds.reduce((a, b) => a + b, 0) / sfDds.length;
		const meanDf = dfDds.reduce((a, b) => a + b, 0) / dfDds.length;
		expect(meanSf).toBeGreaterThan(meanDf * 1.25);
	});
});
