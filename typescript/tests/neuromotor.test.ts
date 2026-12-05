/**
 * Tests for the ML-resistant neuromotor cursor trajectory generator.
 * Twin of python/tests/test_neuromotor.py.
 */
import * as random from "python-random";
import { describe, expect, it } from "vitest";
import {
	neuromotor,
	neuromotorAll,
	neuromotorKeyboard,
	normalize,
} from "../src/humanize.js";
import {
	fittsDurationMs,
	generateIdleDrift,
	generateScrollSteps,
	generateTrajectory,
	generateTypingPlan,
	resolveKeyboardLayout,
	sampleClickDrift,
	sampleClickTimings,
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
			expect(settleMs).toBeLessThanOrEqual(115);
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

	it("emits VSync-coalesced sub-ms cadence, 35-115ms settle dwell, 0-1px stabilization, and Unicode typing", async () => {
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

		for (let seed = 0; seed < 20; seed++) {
			const steps: any[] = [];
			await eng.options.press?.(page, "left", 1, {
				default: async () => {},
				rng: seededRng(100 + seed),
				play: async (s: any[]) => steps.push(...s),
			} as any);
			const down = steps.find((s) => s[0] === "down");
			expect(down[2]).toBeGreaterThanOrEqual(35);
			expect(down[2]).toBeLessThanOrEqual(115);
			const moveSteps = steps.filter((s) => s[0] === "move");
			expect(moveSteps.length).toBeLessThanOrEqual(1);
			if (moveSteps.length === 1) {
				const [, mx, my] = moveSteps[0];
				expect(Math.abs(mx - curX) + Math.abs(my - curY)).toBeLessThanOrEqual(
					1,
				);
				curX = mx;
				curY = my;
			}
		}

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
});
