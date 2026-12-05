/**
 * ML-resistant neuromotor cursor trajectory generator.
 * TypeScript twin of python/src/crimson/neuromotor.py.
 *
 * Implements a Sigma-Lognormal kinematic model (Plamondon) combined with:
 * - Fitts's Law duration scaling
 * - Asymmetric ballistic impulse + optional corrective sub-movement (overshoot)
 * - Band-limited 8-12 Hz physiological hand micro-tremor
 * - Variable ~125 Hz (7-11 ms) USB polling cadence with OS scheduling jitter
 * - Truncated 2D Gaussian target landing and lognormal click dwell timing
 */

export interface TrajectoryStep {
	x: number;
	y: number;
	dtMs: number;
}

export interface BoundingBoxLike {
	x: number;
	y: number;
	width: number;
	height: number;
}

export interface TrajectoryOptions {
	targetWidth?: number;
	rng?: () => number;
	overshootProb?: number;
	tremorAmp?: number;
	durationScale?: number;
	viewport?: readonly [number, number] | null;
}

function gauss(u: () => number, mean = 0, std = 1): number {
	const u1 = Math.max(1e-12, Math.min(1 - 1e-12, u()));
	const u2 = u();
	const z = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
	return mean + std * z;
}

function lognormalPdf(
	t: number,
	t0: number,
	mu: number,
	sigma: number,
): number {
	const tau = t - t0;
	if (tau <= 1e-9) return 0;
	const z = (Math.log(tau) - mu) / sigma;
	return Math.exp(-0.5 * z * z) / (tau * sigma * Math.sqrt(2 * Math.PI));
}

export function fittsDurationMs(
	distance: number,
	targetWidth = 40,
	rng: () => number = Math.random,
	durationScale = 1,
): number {
	const scale = Math.max(0.1, durationScale);
	if (distance < 1) return Math.max(35, (55 + gauss(rng, 0, 10)) * scale);
	const id = Math.log2(distance / Math.max(4, targetWidth) + 1);
	const base = 115 + 125 * id;
	const noisy = base * (1 + gauss(rng, 0, 0.11)) * scale;
	return Math.max(
		85 * Math.min(1, scale),
		Math.min(1450 * Math.max(1, scale), noisy),
	);
}

export function sampleTargetPoint(
	box: BoundingBoxLike,
	rng: () => number = Math.random,
): { x: number; y: number } {
	const w = Math.max(1, box.width);
	const h = Math.max(1, box.height);
	const padX = w > 4 ? Math.max(1, w * 0.15) : w * 0.15;
	const padY = h > 4 ? Math.max(1, h * 0.15) : h * 0.15;
	const maxDx = Math.max(0, w * 0.5 - padX);
	const maxDy = Math.max(0, h * 0.5 - padY);
	const sigmaX = Math.min(w * 0.18, 28);
	const sigmaY = Math.min(h * 0.18, 14);
	let dx = Math.max(-maxDx, Math.min(maxDx, gauss(rng, 0, sigmaX)));
	let dy = Math.max(-maxDy, Math.min(maxDy, gauss(rng, 0, sigmaY)));
	const minX = Math.max(0.75, w * 0.015);
	const minY = Math.max(0.75, h * 0.015);
	if (Math.abs(dx) < minX && Math.abs(dy) < minY) {
		if (rng() < 0.5 && maxDx >= 1) {
			const sign = dx > 0 ? 1 : dx < 0 ? -1 : rng() < 0.5 ? 1 : -1;
			dx =
				sign *
				Math.min(
					maxDx,
					Math.max(Math.abs(dx) + Math.max(1, w * 0.04), minX + 0.5),
				);
		} else if (maxDy >= 1) {
			const sign = dy > 0 ? 1 : dy < 0 ? -1 : rng() < 0.5 ? 1 : -1;
			dy =
				sign *
				Math.min(
					maxDy,
					Math.max(Math.abs(dy) + Math.max(1, h * 0.04), minY + 0.5),
				);
		} else if (maxDx > 0) {
			dx = rng() < 0.5 ? maxDx : -maxDx;
		}
	}
	return { x: box.x + w * 0.5 + dx, y: box.y + h * 0.5 + dy };
}

export const pickTargetPoint = sampleTargetPoint;

export function sampleClickTimings(rng: () => number = Math.random): {
	settleMs: number;
	holdMs: number;
} {
	const settle = Math.max(
		35,
		Math.min(115, Math.exp(gauss(rng, Math.log(64), 0.22))),
	);
	const hold = Math.max(
		42,
		Math.min(175, Math.exp(gauss(rng, Math.log(82), 0.22))),
	);
	return {
		settleMs: Number(settle.toFixed(3)),
		holdMs: Number(hold.toFixed(3)),
	};
}

/**
 * Sample a plausible initial cursor rest/entry coordinate inside the viewport
 * (never `(0, 0)`).
 */
export function sampleRestPosition(
	viewport?: readonly [number, number] | null,
	rng: () => number = Math.random,
): [number, number] {
	const [vw, vh] = viewport ?? [1280, 720];
	const w = Math.max(160, vw);
	const h = Math.max(120, vh);
	const rx = Math.max(0.14, Math.min(0.84, gauss(rng, 0.48, 0.18)));
	const ry = Math.max(0.1, Math.min(0.74, gauss(rng, 0.36, 0.16)));
	return [Math.max(16, Math.round(w * rx)), Math.max(16, Math.round(h * ry))];
}

/**
 * Sample a viewport-edge entry coordinate for a fresh session's first move
 * (65% top address-bar edge, 35% side edges), strictly avoiding `(0, 0)`.
 */
export function sampleEdgeEntryPosition(
	viewport?: readonly [number, number] | null,
	rng: () => number = Math.random,
): [number, number] {
	const [vw, vh] = viewport ?? [1280, 720];
	const w = Math.max(160, vw);
	const h = Math.max(120, vh);
	const edge = rng();
	if (edge < 0.65) {
		const rx = Math.max(0.16, Math.min(0.84, gauss(rng, 0.48, 0.18)));
		return [
			Math.max(16, Math.min(w - 16, Math.round(w * rx))),
			1 + Math.floor(rng() * 3),
		];
	}
	if (edge < 0.825) {
		const ry = Math.max(0.14, Math.min(0.8, gauss(rng, 0.42, 0.18)));
		return [
			1 + Math.floor(rng() * 3),
			Math.max(16, Math.min(h - 16, Math.round(h * ry))),
		];
	}
	const ry = Math.max(0.14, Math.min(0.8, gauss(rng, 0.42, 0.18)));
	return [
		Math.max(16, Math.round(w - 2 - Math.floor(rng() * 3))),
		Math.max(16, Math.min(h - 16, Math.round(h * ry))),
	];
}

/**
 * Sample one VSync-coalesced / HID-polled inter-frame interval (~6-17 ms)
 * with lognormal/Gaussian jitter and occasional 1-2 ms USB/compositor variance.
 */
export function sampleFrameCadenceMs(
	rng: () => number = Math.random,
	baseMs?: number,
	phaseState = 0,
): { dtMs: number; nextPhase: number } {
	const anchor =
		baseMs ?? (rng() < 0.58 ? 7.5 + 2.1 * rng() : 12.4 + 3.6 * rng());
	const nextPhase = 0.54 * phaseState + gauss(rng, 0, 0.95);
	const lognormScale = Math.exp(gauss(rng, 0, 0.075));
	// Occasional 1-2 ms USB polling / compositor scheduling jitter.
	const usbJitter = rng() < 0.22 ? 1 + rng() : 0;
	const coalesceBump = rng() < 0.12 ? 1.8 + 2.2 * rng() : 0;
	const subMs = (rng() - 0.5) * 0.48;
	const rawDt =
		anchor * lognormScale + nextPhase + usbJitter + coalesceBump + subMs;
	return {
		dtMs: Number(Math.max(6, Math.min(17.2, rawDt)).toFixed(3)),
		nextPhase,
	};
}

export function generateTrajectory(
	start: readonly [number, number],
	end: readonly [number, number],
	options: TrajectoryOptions = {},
): TrajectoryStep[] {
	const u = options.rng ?? Math.random;
	const targetWidth = options.targetWidth ?? 40;
	const overshootProb = options.overshootProb ?? 0.24;
	const tremorAmp = options.tremorAmp ?? 0.65;
	const durationScale = options.durationScale ?? 1;
	const vp = options.viewport;
	const clampPoint = (px: number, py: number): [number, number] => {
		const ix = Math.round(px);
		const iy = Math.round(py);
		if (!vp || vp[0] <= 0 || vp[1] <= 0) return [ix, iy];
		return [
			Math.min(Math.max(ix, 0), Math.max(0, Math.floor(vp[0]) - 1)),
			Math.min(Math.max(iy, 0), Math.max(0, Math.floor(vp[1]) - 1)),
		];
	};

	const [x0, y0] = start;
	const [x1, y1] = end;
	const [endIx, endIy] = clampPoint(x1, y1);
	const dx = x1 - x0;
	const dy = y1 - y0;
	const dist = Math.hypot(dx, dy);

	if (dist < 1.5) {
		const shortDt = Math.max(
			6,
			Math.min(
				17.2,
				Math.exp(gauss(u, Math.log(9.5), 0.18)) + (u() < 0.2 ? 1 + u() : 0),
			),
		);
		return [
			{
				x: endIx,
				y: endIy,
				dtMs: Number(shortDt.toFixed(3)),
			},
		];
	}

	const durationMs = fittsDurationMs(dist, targetWidth, u, durationScale);
	const durationS = durationMs / 1000;
	const ux = dx / dist;
	const uy = dy / dist;
	const px = -uy;
	const py = ux;

	const doOvershoot = dist > 90 && u() < overshootProb;
	const overshootPx = doOvershoot ? 3.5 + 8.5 * u() : 0;
	const arcSign = u() < 0.5 ? 1 : -1;
	const arcAmp = arcSign * Math.min(55, dist * (0.04 + 0.09 * u()));

	const mu1 = doOvershoot
		? Math.log(durationS * (0.28 + 0.08 * u()))
		: Math.log(durationS * (0.36 + 0.1 * u()));
	const sigma1 = 0.34 + 0.14 * u();

	const t0_2 = durationS * (0.66 + 0.1 * u());
	const mu2 = Math.log(Math.max(0.02, durationS * (0.14 + 0.05 * u())));
	const sigma2 = 0.26 + 0.08 * u();

	const timestamps: number[] = [];
	const dts: number[] = [];
	let tMs = 0;
	const baseCadence = u() < 0.6 ? 7.4 + 2.2 * u() : 11.8 + 3.4 * u();
	let phaseState = 0;
	while (tMs < durationMs) {
		const cadence = sampleFrameCadenceMs(u, baseCadence, phaseState);
		let dt = cadence.dtMs;
		phaseState = cadence.nextPhase;
		tMs += dt;
		if (tMs > durationMs) {
			dt -= tMs - durationMs;
			tMs = durationMs;
		}
		if (dt > 0.5) {
			timestamps.push(tMs / 1000);
			dts.push(dt);
		}
	}

	if (!timestamps.length) {
		return [
			{
				x: endIx,
				y: endIy,
				dtMs: Number((7.5 + 3.2 * u()).toFixed(3)),
			},
		];
	}

	const v1Vals = timestamps.map((t) => lognormalPdf(t, 0, mu1, sigma1));
	const cum1: number[] = [];
	let acc1 = 0;
	for (let i = 0; i < timestamps.length; i++) {
		acc1 += v1Vals[i] * (dts[i] / 1000);
		cum1.push(acc1);
	}
	const total1 = cum1[cum1.length - 1] > 1e-9 ? cum1[cum1.length - 1] : 1;
	const s1 = cum1.map((c) => c / total1);

	let s2: number[];
	if (doOvershoot) {
		const v2Vals = timestamps.map((t) => lognormalPdf(t, t0_2, mu2, sigma2));
		const cum2: number[] = [];
		let acc2 = 0;
		for (let i = 0; i < timestamps.length; i++) {
			acc2 += v2Vals[i] * (dts[i] / 1000);
			cum2.push(acc2);
		}
		const total2 = cum2[cum2.length - 1] > 1e-9 ? cum2[cum2.length - 1] : 1;
		s2 = cum2.map((c) => c / total2);
	} else {
		s2 = new Array<number>(timestamps.length).fill(0);
	}

	const v1Max = Math.max(...v1Vals, 1e-9);
	const steps: TrajectoryStep[] = [];
	let ouLat = 0;
	let ouLong = 0;
	let [prevIx, prevIy] = clampPoint(x0, y0);
	let pendingDt = 0;
	for (let i = 0; i < timestamps.length; i++) {
		pendingDt += dts[i];
		if (i === timestamps.length - 1) {
			steps.push({ x: endIx, y: endIy, dtMs: Number(pendingDt.toFixed(3)) });
			break;
		}
		const along = (dist + overshootPx) * s1[i] - overshootPx * s2[i];
		const pNorm = s1[i];
		const lateralArc = arcAmp * Math.sin(Math.PI * pNorm ** 0.85);
		const speedRatio = v1Vals[i] / v1Max;
		const tremorEnv = (1 - 0.65 * speedRatio) * Math.sin(Math.PI * pNorm);
		ouLat = 0.72 * ouLat + gauss(u, 0, 0.45);
		ouLong = 0.72 * ouLong + gauss(u, 0, 0.25);
		const tremorLat = tremorAmp * tremorEnv * ouLat;
		const tremorLong = tremorAmp * tremorEnv * ouLong;
		const x = x0 + ux * (along + tremorLong) + px * (lateralArc + tremorLat);
		const y = y0 + uy * (along + tremorLong) + py * (lateralArc + tremorLat);
		const [ix, iy] = clampPoint(x, y);
		if (ix === prevIx && iy === prevIy) {
			continue;
		}
		prevIx = ix;
		prevIy = iy;
		steps.push({
			x: ix,
			y: iy,
			dtMs: Number(pendingDt.toFixed(3)),
		});
		pendingDt = 0;
	}
	return steps;
}

export interface TypingStep {
	char: string;
	flightMs: number;
	holdMs: number;
	isBackspace: boolean;
}

export interface ScrollStep {
	dx: number;
	dy: number;
	dtMs: number;
}

const LEFT_HAND = new Set("qwertasdfgzxcvb12345`~!@#$%".split(""));
const RIGHT_HAND = new Set(
	"yuiophjklnm67890-=[]\\;',./^&*()_+{}|:\"<>?".split(""),
);
const ADJACENT_KEYS: Readonly<Record<string, string>> = {
	a: "sqw",
	b: "vgn",
	c: "xdfv",
	d: "serfcx",
	e: "wrsd",
	f: "drtgvc",
	g: "ftyhbv",
	h: "gyujnb",
	i: "ujko",
	j: "huikmn",
	k: "jiolm",
	l: "kop",
	m: "njk",
	n: "bhjm",
	o: "iklp",
	p: "ol",
	q: "wa",
	r: "etdf",
	s: "awedxz",
	t: "ryfg",
	u: "yhji",
	v: "cfgb",
	w: "qeas",
	x: "zsdc",
	y: "tugh",
	z: "asx",
};

const LAYOUT_PATCHES: Readonly<
	Record<
		string,
		{
			left: Set<string>;
			right: Set<string>;
			adjacent: Readonly<Record<string, string>>;
		}
	>
> = {
	qwertz: {
		left: new Set("qwertasdfgyxcvb12345".split("")),
		right: new Set("zuiophjklnm67890".split("")),
		adjacent: {
			y: "asx",
			z: "tugh",
			a: "sqwy",
			s: "awedxy",
			x: "ysdc",
			t: "rzfg",
			u: "zhji",
		},
	},
	azerty: {
		left: new Set("azertqsdfgwxcvb12345".split("")),
		right: new Set("yuiophjklnm67890".split("")),
		adjacent: { a: "zq", z: "aeqs", q: "asw", w: "qsx", m: "lkp" },
	},
};

export function resolveKeyboardLayout(
	layout?: string | null,
): "qwerty" | "qwertz" | "azerty" {
	const norm = (layout ?? "qwerty").trim().toLowerCase();
	if (norm === "qwertz" || norm === "azerty" || norm === "qwerty") return norm;
	const lang = norm.split(/[-_]/)[0];
	if (["de", "cs", "sk", "hu", "hr", "sl", "sr"].includes(lang))
		return "qwertz";
	if (lang === "fr") return "azerty";
	return "qwerty";
}

export function sampleClickDrift(rng: () => number = Math.random): {
	dx: number;
	dy: number;
} {
	if (rng() < 0.64) {
		return { dx: 0, dy: 0 };
	}
	const angle = 2 * Math.PI * rng();
	const mag = Math.min(1, 0.52 + Math.abs(gauss(rng, 0, 0.24)));
	return {
		dx: Number((Math.cos(angle) * mag).toFixed(3)),
		dy: Number((Math.sin(angle) * mag).toFixed(3)),
	};
}

export function generateIdleDrift(
	pos: readonly [number, number],
	durationMs = 450,
	amplitude = 2.5,
	rng: () => number = Math.random,
): TrajectoryStep[] {
	const [x, y] = pos;
	const steps: TrajectoryStep[] = [];
	let elapsed = 0;
	let ouX = 0;
	let ouY = 0;
	let prevIx = Math.round(x);
	let prevIy = Math.round(y);
	let pendingDt = 0;
	const sigma = Math.max(0.35, amplitude * 0.35);
	while (elapsed < durationMs) {
		const dt = Math.max(25, Math.min(95, 52 + gauss(rng, 0, 14)));
		elapsed += dt;
		pendingDt += dt;
		ouX = Math.max(
			-amplitude,
			Math.min(amplitude, 0.78 * ouX + gauss(rng, 0, sigma)),
		);
		ouY = Math.max(
			-amplitude,
			Math.min(amplitude, 0.78 * ouY + gauss(rng, 0, sigma)),
		);
		const ix = Math.round(x + ouX);
		const iy = Math.round(y + ouY);
		if (ix === prevIx && iy === prevIy && elapsed < durationMs) {
			continue;
		}
		prevIx = ix;
		prevIy = iy;
		steps.push({
			x: ix,
			y: iy,
			dtMs: Number(pendingDt.toFixed(2)),
		});
		pendingDt = 0;
	}
	return steps;
}

export function generateTypingPlan(
	text: string,
	wpm = 68,
	typoProb = 0.015,
	rng: () => number = Math.random,
	layout?: string | null,
): TypingStep[] {
	const resolvedLayout = resolveKeyboardLayout(layout);
	const patch = LAYOUT_PATCHES[resolvedLayout];
	const leftHand = patch ? patch.left : LEFT_HAND;
	const rightHand = patch ? patch.right : RIGHT_HAND;
	const adjacent = patch
		? { ...ADJACENT_KEYS, ...patch.adjacent }
		: ADJACENT_KEYS;
	const baseFlight = 60000 / Math.max(20, wpm * 5);
	const plan: TypingStep[] = [];
	let prev = "";

	for (const ch of text) {
		const low = ch.toLowerCase();
		let mult = 1;
		if (prev) {
			const pLow = prev.toLowerCase();
			const sameLeft = leftHand.has(pLow) && leftHand.has(low);
			const sameRight = rightHand.has(pLow) && rightHand.has(low);
			const altHand =
				(leftHand.has(pLow) && rightHand.has(low)) ||
				(rightHand.has(pLow) && leftHand.has(low));
			if (altHand) mult *= 0.82;
			else if (sameLeft || sameRight) mult *= 1.16;
			if (prev === " ") mult *= 1.22;
		}
		if (ch !== low || '!@#$%^&*()_+{}|:"<>?~'.includes(ch)) {
			mult *= 1.24;
		}

		let flight = Math.max(
			28,
			Math.min(520, Math.exp(gauss(rng, Math.log(baseFlight * mult), 0.26))),
		);
		const hold = Math.max(
			35,
			Math.min(165, Math.exp(gauss(rng, Math.log(78), 0.22))),
		);

		const neighbors = adjacent[low];
		if (neighbors && rng() < typoProb) {
			let wrong = neighbors[Math.floor(rng() * neighbors.length)];
			if (ch !== low) wrong = wrong.toUpperCase();
			plan.push({
				char: wrong,
				flightMs: Number(flight.toFixed(3)),
				holdMs: Number(hold.toFixed(3)),
				isBackspace: false,
			});
			const noticeMs = Math.max(90, Math.min(320, 165 + gauss(rng, 0, 42)));
			const bsHold = Math.max(40, Math.min(140, 74 + gauss(rng, 0, 16)));
			plan.push({
				char: "Backspace",
				flightMs: Number(noticeMs.toFixed(3)),
				holdMs: Number(bsHold.toFixed(3)),
				isBackspace: true,
			});
			flight = Math.max(45, Math.min(260, 105 + gauss(rng, 0, 24)));
		}

		plan.push({
			char: ch,
			flightMs: Number(flight.toFixed(3)),
			holdMs: Number(hold.toFixed(3)),
			isBackspace: false,
		});
		prev = ch;
	}
	return plan;
}

export function scrollNotchPx(os?: string): number {
	const norm = (os ?? "windows").toLowerCase();
	if (norm === "macos" || norm === "darwin") return 40;
	if (norm === "linux") return 120;
	return 100;
}

function distributeNotches(
	totalNotches: number,
	nTicks: number,
	weights: number[],
): number[] {
	const counts = new Array<number>(nTicks).fill(1);
	const extra = totalNotches - nTicks;
	if (extra <= 0) return counts;
	const wSum = weights.reduce((a, b) => a + b, 0);
	const raw = weights.map((w) => (extra * w) / wSum);
	const floors = raw.map((v) => Math.floor(v));
	let assigned = 0;
	for (let i = 0; i < nTicks; i++) {
		counts[i] += floors[i];
		assigned += floors[i];
	}
	const rem = extra - assigned;
	if (rem > 0) {
		const order = raw
			.map((v, i) => ({ i, frac: v - floors[i] }))
			.sort((a, b) => b.frac - a.frac);
		for (let k = 0; k < rem; k++) counts[order[k].i] += 1;
	}
	return counts;
}

export function generateScrollSteps(
	dx: number,
	dy: number,
	rng: () => number = Math.random,
	durationScale = 1,
	os?: string,
): ScrollStep[] {
	const scale = Math.max(0.1, durationScale);
	const total = Math.hypot(dx, dy);
	if (total < 1) {
		return [
			{
				dx: Number(dx.toFixed(2)),
				dy: Number(dy.toFixed(2)),
				dtMs: Number((16 * scale).toFixed(2)),
			},
		];
	}
	const notch = scrollNotchPx(os);
	const notchesX =
		Math.abs(dx) >= 1 ? Math.max(1, Math.round(Math.abs(dx) / notch)) : 0;
	const notchesY =
		Math.abs(dy) >= 1 ? Math.max(1, Math.round(Math.abs(dy) / notch)) : 0;
	const signX = Math.sign(dx);
	const signY = Math.sign(dy);
	const primaryNotches = Math.max(notchesX, notchesY);
	const nTicks =
		primaryNotches <= 6
			? primaryNotches
			: Math.max(
					3,
					Math.min(
						28,
						Math.min(
							primaryNotches,
							Math.round(primaryNotches * (0.55 + 0.35 * rng())),
						),
					),
				);
	const weights = Array.from(
		{ length: nTicks },
		(_, i) => Math.sin((Math.PI * (i + 0.5)) / nTicks) ** 1.3 + 0.15,
	);
	const countsX =
		notchesX > 0
			? distributeNotches(
					notchesX,
					Math.min(nTicks, notchesX),
					weights.slice(0, Math.min(nTicks, notchesX)),
				)
			: [];
	const countsY =
		notchesY > 0
			? distributeNotches(
					notchesY,
					Math.min(nTicks, notchesY),
					weights.slice(0, Math.min(nTicks, notchesY)),
				)
			: [];
	const burstLen = Math.max(3, Math.floor(3 + 4 * rng()));
	const steps: ScrollStep[] = [];

	for (let i = 0; i < nTicks; i++) {
		const sx = i < countsX.length ? signX * countsX[i] * notch : 0;
		const sy = i < countsY.length ? signY * countsY[i] * notch : 0;
		const dt =
			(i > 0 && i % burstLen === 0
				? Math.max(120, Math.min(420, 210 + gauss(rng, 0, 55)))
				: Math.max(14, Math.min(68, 28 + gauss(rng, 0, 9)))) * scale;
		steps.push({ dx: sx, dy: sy, dtMs: Number(dt.toFixed(3)) });
	}
	return steps;
}
