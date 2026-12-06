/**
 * Tests for the ML-resistant neuromotor cursor trajectory generator.
 * Twin of python/tests/test_neuromotor.py.
 */
import * as random from "python-random";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { clock } from "../src/_humanize_playwright.js";
import {
	humanIdle,
	humanPasteOrType,
	humanReadScroll,
	neuromotor,
	neuromotorAll,
	neuromotorKeyboard,
	normalize,
} from "../src/humanize.js";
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
	resolveKeyboardLayout,
	sampleClickDrift,
	sampleClickTimings,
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
		for (let i = 0; i < 80; i++) {
			const { settleMs, holdMs } = sampleClickTimings(rng);
			expect(settleMs).toBeGreaterThanOrEqual(35);
			expect(settleMs).toBeLessThanOrEqual(175);
			expect(holdMs).toBeGreaterThanOrEqual(42);
			expect(holdMs).toBeLessThanOrEqual(175);
			const { dx, dy } = sampleClickDrift(rng);
			expect(Math.hypot(dx, dy)).toBeLessThanOrEqual(1.01);
		}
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
		const recorded: any[] = [];
		const page = {};
		await eng.options.press?.(page, "left", 2, {
			default: async () => {},
			rng: seededRng(7),
			play: async (steps: any[]) => {
				recorded.push(...steps);
			},
		} as any);
		const downs = recorded.filter((s) => s[0] === "down").map((s) => s[2]);
		const ups = recorded.filter((s) => s[0] === "up").map((s) => s[2]);
		expect(downs).toHaveLength(2);
		expect(ups).toHaveLength(2);
		expect(downs[0]).toBeGreaterThanOrEqual(25);
		expect(downs[0]).toBeLessThanOrEqual(180);
		const gap = downs[1] - ups[0];
		expect(gap).toBeGreaterThanOrEqual(65);
		expect(gap).toBeLessThanOrEqual(145);
		expect(ups[0] - downs[0]).not.toBe(ups[1] - downs[1]);
	});

	it("handles digraphs, typos, and scroll totals", () => {
		const plan = generateTypingPlan("Hello World!", 70, 0.5, seededRng(11));
		expect(plan.some((s) => s.isBackspace)).toBe(true);
		for (const s of plan) {
			expect(s.flightMs).toBeGreaterThanOrEqual(28);
			expect(s.holdMs).toBeGreaterThanOrEqual(35);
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

	it("emits VSync-coalesced sub-ms cadence, 35-175ms settle dwell, pre-click micro-drift with quiet stillness, 0-1px stabilization, and Unicode typing", async () => {
		const rng = seededRng(2026);
		let phase = 0;
		const cadences: number[] = [];
		for (let i = 0; i < 80; i++) {
			const c = sampleFrameCadenceMs(rng, undefined, phase);
			phase = c.nextPhase;
			expect(c.dtMs).toBeGreaterThanOrEqual(6);
			expect(c.dtMs).toBeLessThanOrEqual(17.2);
			cadences.push(c.dtMs);
		}
		expect(new Set(cadences).size).toBeGreaterThan(40);
		expect(
			cadences.some((dt) => Number(dt.toFixed(2)) !== Number(dt.toFixed(3))),
		).toBe(true);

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

		let preDriftFires = 0;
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
			expect(down[2]).toBeGreaterThanOrEqual(35);
			expect(down[2]).toBeLessThanOrEqual(175);

			const preMoves = steps.slice(0, downIdx).filter((s) => s[0] === "move");
			if (preMoves.length > 0) {
				preDriftFires++;
				const lastPre = preMoves[preMoves.length - 1];
				// Quiet stillness gap >= 48 ms before mousedown (preserves trust score: 1).
				expect(down[2] - lastPre[3]).toBeGreaterThanOrEqual(47.9);
				expect(
					Math.hypot(lastPre[1] - curX, lastPre[2] - curY),
				).toBeLessThanOrEqual(3);
				curX = lastPre[1];
				curY = lastPre[2];
			}

			const holdMoves = steps
				.slice(downIdx + 1, upIdx)
				.filter((s) => s[0] === "move");
			expect(holdMoves.length).toBeLessThanOrEqual(1);
			if (holdMoves.length === 1) {
				const [, mx, my] = holdMoves[0];
				expect(Math.abs(mx - curX) + Math.abs(my - curY)).toBeLessThanOrEqual(
					1,
				);
				curX = mx;
				curY = my;
			}
		}
		// Pre-click micro_drift must actually trigger under default settings (not dead code).
		expect(preDriftFires).toBeGreaterThan(0);

		const kb = neuromotorKeyboard(80, 0);
		const typed: any[] = [];
		await kb.options.type?.(page, "Aé\n\t", {
			default: async () => {},
			rng: seededRng(5),
			play: async (s: any[]) => typed.push(...s),
		} as any);
		expect(typed.some((s) => s[0] === "text" && s[1] === "é")).toBe(true);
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
		expect(aUpIdx).toBeLessThan(shiftUpIdx);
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
				expect(tick.dy % notch).toBe(0);
				expect(tick.dy).toBeGreaterThan(0);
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

	it("emits non-constant polling jitter instead of robotic 16.7ms cadence", () => {
		const steps = generateTrajectory([20, 40], [680, 390], {
			rng: seededRng(77),
		});
		const dts = steps.slice(0, -1).map((s) => s.dtMs);
		expect(dts.length).toBeGreaterThanOrEqual(15);
		expect(new Set(dts).size).toBeGreaterThan(dts.length * 0.6);
		const mean = dts.reduce((a, b) => a + b, 0) / dts.length;
		const std = Math.sqrt(
			dts.reduce((a, b) => a + (b - mean) ** 2, 0) / dts.length,
		);
		expect(std).toBeGreaterThan(0.75);
		expect(dts.every((d) => Math.abs(d - 16.7) < 0.25)).toBe(false);
	});

	it("wires generateIdleDrift into pre-click settle > 120ms when tremorAmp > 0", async () => {
		const { setHumanConfigReader } = await import("../src/humanize.js");
		const eng = neuromotor({ tremorAmp: 0.8 });
		const page = { viewportSize: () => ({ width: 1280, height: 720 }) };
		await eng.options.move?.(page, 400, 300, {
			default: async () => {},
			rng: seededRng(1),
			play: async () => {},
		} as any);

		let activeCfg: any = { settleMs: 280 };
		setHumanConfigReader(() => activeCfg);
		try {
			const stepsLong: any[] = [];
			await eng.options.press?.(page, "left", 1, {
				default: async () => {},
				rng: seededRng(42),
				play: async (s: any[]) => stepsLong.push(...s),
			} as any);
			const downIdx = stepsLong.findIndex((s) => s[0] === "down");
			expect(downIdx).toBeGreaterThan(0);
			const preMoves = stepsLong
				.slice(0, downIdx)
				.filter((s) => s[0] === "move");
			expect(preMoves.length).toBeGreaterThanOrEqual(1);
			expect(stepsLong[downIdx][2]).toBe(280);

			for (const cfg of [
				{ settleMs: 280, microDrift: false },
				{ settleMs: 280, tremorAmp: 0 },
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

	it("produces 15-35% negative IKD rollover on alternating-hand bigrams at WPM >= 45 and 0% below 45", () => {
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
				expect(ikd).toBeGreaterThanOrEqual(-35.01);
				expect(ikd).toBeLessThanOrEqual(-9.99);
				expect(spans[i].down - spans[i - 1].down).toBeGreaterThanOrEqual(13.99);
			}
		}
		const ratio = negativeIkd / (spans.length - 1);
		expect(ratio).toBeGreaterThanOrEqual(0.15);
		expect(ratio).toBeLessThanOrEqual(0.35);

		// Below 45 WPM (or rollover=false), zero negative IKD overlap occurs.
		for (const opts of [
			{ wpm: 35, typoProb: 0, rng: seededRng(2027) },
			{ wpm: 72, typoProb: 0, rollover: false, rng: seededRng(2027) },
		]) {
			const slowEvents = generateTypingEvents(altText, opts);
			const held = new Set<string>();
			for (const ev of slowEvents) {
				if (ev.action === "down") {
					expect(held.size).toBe(0);
					held.add(ev.key);
				} else if (ev.action === "up") {
					held.delete(ev.key);
				}
			}
		}
	});

	it("holds Shift continuously across consecutive shifted runs like USA, API_KEY, and !?", () => {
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
			expect(shiftDowns).toHaveLength(1);
			expect(shiftUps).toHaveLength(1);
			const charDowns = events.filter(
				(e) => e.key !== "Shift" && e.action === "down",
			);
			const charUps = events.filter(
				(e) => e.key !== "Shift" && e.action === "up",
			);
			expect(charDowns.map((e) => e.key).join("")).toBe(sample);
			expect(shiftDowns[0].tMs).toBeLessThan(charDowns[0].tMs);
			expect(shiftUps[0].tMs).toBeGreaterThan(charUps[charUps.length - 1].tMs);
		}

		// Mixed text "Hello WORLD! ok" uses two Shift runs ("H" and "WORLD!").
		const mixed = generateTypingEvents("Hello WORLD! ok", {
			wpm: 70,
			typoProb: 0,
			rng: seededRng(89),
		});
		expect(
			mixed.filter((e) => e.key === "Shift" && e.action === "down"),
		).toHaveLength(2);
		expect(
			mixed.filter((e) => e.key === "Shift" && e.action === "up"),
		).toHaveLength(2);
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
		expect(thinkingPauses / spaceStarts).toBeLessThan(0.1);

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
		expect(pauseFlights.length).toBeGreaterThanOrEqual(3);
		const avgPause =
			pauseFlights.reduce((a, b) => a + b, 0) / pauseFlights.length;
		const avgNormal =
			normalFlights.reduce((a, b) => a + b, 0) / normalFlights.length;
		expect(avgPause).toBeGreaterThan(avgNormal * 1.6);

		// Slow AR(1) tempo drift produces positive lag-1 autocorrelation across a long homogeneous run.
		const longUniform = "fj".repeat(160);
		const driftPlan = generateTypingPlan(
			longUniform,
			68,
			0,
			seededRng(909),
			"qwerty",
			{
				thinkingPauseProb: 0,
			},
		);
		const flights = driftPlan.slice(1).map((s) => Math.log(s.flightMs));
		const mean = flights.reduce((a, b) => a + b, 0) / flights.length;
		let num = 0;
		let den = 0;
		for (let i = 1; i < flights.length; i++) {
			num += (flights[i] - mean) * (flights[i - 1] - mean);
		}
		for (const v of flights) den += (v - mean) ** 2;
		expect(num / den).toBeGreaterThan(0.15);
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

	it("generates non-periodic scroll bursts, reading pauses, and rare 1-notch reverse overshoot on long scrolls", () => {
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
				if (i > 0 && forwardTicks[i].dtMs >= 115) {
					burstLengths.add(run);
					if (forwardTicks[i].dtMs >= 400 && forwardTicks[i].dtMs <= 1400) {
						sawReadingPause = true;
					}
					run = 1;
				} else {
					run++;
				}
			}

			const last = ticks[ticks.length - 1];
			if (last.dy === -100) {
				sawReverseCorrection = true;
			}
		}

		// Non-periodic: multiple distinct burst lengths observed inside [2, 6].
		expect(burstLengths.size).toBeGreaterThanOrEqual(3);
		for (const len of burstLengths) {
			expect(len).toBeGreaterThanOrEqual(2);
			expect(len).toBeLessThanOrEqual(6);
		}
		expect(sawReadingPause).toBe(true);
		expect(sawReverseCorrection).toBe(true);
	});

	it("samples human drag kinematics under button tension", () => {
		const rng = seededRng(707);
		let scaleSum = 0;
		const n = 50;
		for (let i = 0; i < n; i++) {
			const d = sampleDragTimings(rng);
			expect(d.preDownMs).toBeGreaterThanOrEqual(38);
			expect(d.preDownMs).toBeLessThanOrEqual(145);
			expect(d.preUpMs).toBeGreaterThanOrEqual(48);
			expect(d.preUpMs).toBeLessThanOrEqual(175);
			expect(d.overshootProb).toBeGreaterThanOrEqual(0);
			expect(d.overshootProb).toBeLessThanOrEqual(0.04);
			scaleSum += d.durationScale;
		}
		expect(scaleSum / n).toBeGreaterThan(1.22);
		expect(scaleSum / n).toBeLessThan(1.38);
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
