/**
 * GPU Persona Adapter: select, filter, rotate, and apply coherent real-device
 * GPU identities strictly from Crimson's recorded fpgen Chrome distributions.
 *
 * Every persona is backed by a real Chrome record from `chromeGpuWeights()`
 * (webgl.ts) so passing `persona.webglConfig` into `Crimson()`, `NewContext()`,
 * or `ProfileManager.create()` keeps WebGL1/2 limits, WebGPU adapter info,
 * hardware codecs, and CPU architecture coherent.
 *
 * TypeScript twin of python/src/crimson/gpu_adapter.py.
 */
import { createHash } from "node:crypto";
import * as coherence from "./coherence.js";
import { ValueError } from "./exceptions.js";
import { OS_KEYS, OS_NAMES } from "./fingerprints.js";
import { OS_NAME } from "./paths.js";
import { comparePyStr } from "./pycompat.js";
import { checkValidOs, type OsName } from "./utils.js";
import { chromeGpus, chromeGpuWeights } from "./webgl.js";

export type GpuOs = OsName;
export type GpuVendorFamily =
	| "nvidia"
	| "amd"
	| "intel"
	| "apple"
	| "qualcomm"
	| "other";
export type GpuTier = "discrete" | "integrated";
export type GpuCpuArch = "x86" | "arm";

export interface GpuPersona {
	/** Target operating system for this recorded GPU ("windows" | "macos" | "linux"). */
	readonly os: GpuOs;
	/** Exact real WebGL UNMASKED_VENDOR_WEBGL string from fpgen. */
	readonly vendor: string;
	/** Exact real WebGL UNMASKED_RENDERER_WEBGL string from fpgen. */
	readonly renderer: string;
	/** Ready-to-pass [vendor, renderer] tuple for Crimson / NewContext / ProfileManager. */
	readonly webglConfig: readonly [string, string];
	/** Normalized GPU vendor family ("nvidia" | "amd" | "intel" | "apple" | "qualcomm" | "other"). */
	readonly vendorFamily: GpuVendorFamily;
	/** Hardware tier ("discrete" | "integrated"). */
	readonly tier: GpuTier;
	/** Normalized GPU product family (e.g. "geforce-rtx", "radeon-rx", "intel-iris", "apple-m"). */
	readonly family: string;
	/** CPU architecture paired with this GPU ("x86" | "arm"), from coherence.gpuCpu. */
	readonly cpuArch: GpuCpuArch;
	/** Raw recorded prevalence weight from fpgen's Chrome distribution. */
	readonly weight: number;
}

export interface GpuPersonaFilter {
	/** Target OS ("windows" | "macos" | "linux"). Defaults to the host OS. */
	os?: GpuOs | string;
	/** Vendor family ("nvidia" | "amd" | "intel" | "apple" | "qualcomm") or vendor substring. */
	vendor?: GpuVendorFamily | string;
	/** Hardware tier ("discrete" | "integrated"). */
	tier?: GpuTier;
	/** GPU product family or substring (e.g. "geforce-rtx", "rtx 40", "iris", "rx", "m3"). */
	family?: string;
	/** Case-insensitive renderer substring or RegExp. */
	renderer?: string | RegExp;
}

export interface SelectGpuPersonaOptions extends GpuPersonaFilter {
	/** Deterministic seed (number or string) for reproducible selection across TS & Python. */
	seed?: number | string;
}

const VALID_TIERS: ReadonlySet<string> = new Set<GpuTier>([
	"discrete",
	"integrated",
]);

const INTEL_DISCRETE_ARC_RE = /\barc(?:\s*\(tm\))?\s+(?:pro\s+)?[ab]\d{2,3}\b/i;
const AMD_INTEGRATED_PATTERNS: readonly RegExp[] = [
	/radeon(?:\s*\(tm\))?\s+graphics\b/i,
	/\bvega\b/i,
	/\b[678]\d0m\b/i,
	/\b(?:renoir|rembrandt|raven|phoenix)\b/i,
	/radeon(?:\s*\(tm\))?\s+r[245]\s+graphics\b/i,
];
const GEFORCE_GT_RE = /\bgt\s+\d|\bgeforce\s+gt\b/i;
const NVIDIA_WORKSTATION_RTX_RE = /\brtx\s+(?:a\d{3,4}|\d{4}\b)/i;

// 2**53: IEEE-754 double precision mantissa resolution, matching Python's (1 << 53).
const POW_2_53 = 9007199254740992;

const personaCache = new Map<GpuOs, readonly GpuPersona[]>();

/** Normalize the vendor family from real WebGL vendor and renderer strings. */
export function classifyGpuVendorFamily(
	vendor: string,
	renderer: string,
): GpuVendorFamily {
	const haystack = `${vendor} ${renderer}`.toLowerCase();
	if (/\bapple\b/.test(haystack)) return "apple";
	if (/\b(?:nvidia|geforce|quadro|tesla)\b/.test(haystack)) return "nvidia";
	if (/\b(?:amd|ati|radeon|renoir|rembrandt|navi\d+)\b/.test(haystack))
		return "amd";
	if (/\bintel\b/.test(haystack)) return "intel";
	if (/\b(?:qualcomm|adreno)\b/.test(haystack)) return "qualcomm";
	return "other";
}

/** Classify a real GPU renderer as discrete or integrated. */
export function classifyGpuTier(
	vendorFamily: GpuVendorFamily,
	renderer: string,
): GpuTier {
	switch (vendorFamily) {
		case "apple":
		case "qualcomm":
			return "integrated";
		case "nvidia":
			return "discrete";
		case "intel":
			return INTEL_DISCRETE_ARC_RE.test(renderer) ? "discrete" : "integrated";
		case "amd":
			return AMD_INTEGRATED_PATTERNS.some((re) => re.test(renderer))
				? "integrated"
				: "discrete";
		default:
			return "integrated";
	}
}

/** Classify a real GPU renderer into a normalized product family label. */
export function classifyGpuFamily(
	vendorFamily: GpuVendorFamily,
	renderer: string,
): string {
	const r = renderer.toLowerCase();
	switch (vendorFamily) {
		case "nvidia":
			if (
				/\bquadro\b/.test(r) ||
				(!r.includes("geforce") && NVIDIA_WORKSTATION_RTX_RE.test(r))
			)
				return "quadro";
			if (/\btesla\b/.test(r)) return "tesla";
			if (/\brtx\b/.test(r)) return "geforce-rtx";
			if (/\bgtx\b/.test(r)) return "geforce-gtx";
			if (/\bmx\d{2,3}\b/.test(r)) return "geforce-mx";
			if (GEFORCE_GT_RE.test(r)) return "geforce-gt";
			if (/\bnvidia\s+t\d{3,4}\b/.test(r)) return "nvidia-t";
			if (/\bgeforce\b/.test(r)) return "geforce";
			return "other";
		case "amd":
			if (/\bradeon\s+pro\b/.test(r)) return "radeon-pro";
			if (/\bvega\b/.test(r)) return "radeon-vega";
			if (/\bradeon(?:\s*\(tm\))?\s+rx\b/.test(r) || /\bnavi\d+\b/.test(r))
				return "radeon-rx";
			if (classifyGpuTier("amd", renderer) === "integrated")
				return "radeon-integrated";
			if (/\bradeon\b/.test(r)) return "radeon";
			return "other";
		case "intel":
			if (/\barc\b/.test(r)) return "intel-arc";
			if (/\biris\b/.test(r) || /\bxe\s+graphics\b/.test(r))
				return "intel-iris";
			if (/\buhd\b/.test(r)) return "intel-uhd";
			if (/\bhd\s+graphics\b/.test(r)) return "intel-hd";
			if (/\bintel\b/.test(r)) return "intel-graphics";
			return "other";
		case "apple":
			return /\bapple\s+m\d/.test(r) ? "apple-m" : "other";
		case "qualcomm":
			return /\badreno\b/.test(r) ? "adreno" : "other";
		default:
			return "other";
	}
}

function resolveTargetOs(targetOs?: string | null): GpuOs {
	if (targetOs === undefined || targetOs === null) {
		return OS_NAMES[OS_NAME] as GpuOs;
	}
	checkValidOs(targetOs);
	return targetOs as GpuOs;
}

function personasForOs(targetOs: GpuOs): readonly GpuPersona[] {
	const cached = personaCache.get(targetOs);
	if (cached) return cached;

	const osKey = OS_KEYS[targetOs];
	const built: GpuPersona[] = chromeGpuWeights(targetOs).map(
		([vendor, renderer, weight]) => {
			const vendorFamily = classifyGpuVendorFamily(vendor, renderer);
			const tier = classifyGpuTier(vendorFamily, renderer);
			const family = classifyGpuFamily(vendorFamily, renderer);
			const [arch] = coherence.gpuCpu(renderer, osKey);
			const cpuArch: GpuCpuArch = arch === "arm" ? "arm" : "x86";
			return Object.freeze({
				os: targetOs,
				vendor,
				renderer,
				webglConfig: Object.freeze([vendor, renderer] as const),
				vendorFamily,
				tier,
				family,
				cpuArch,
				weight,
			});
		},
	);

	// Highest real-world prevalence first, with deterministic ASCII tie-breaking.
	built.sort(
		(a, b) =>
			b.weight - a.weight ||
			comparePyStr(a.vendor, b.vendor) ||
			comparePyStr(a.renderer, b.renderer),
	);

	const frozen = Object.freeze(built);
	personaCache.set(targetOs, frozen);
	return frozen;
}

function matchesFilter(
	persona: GpuPersona,
	filter: {
		vendor?: string;
		tier?: GpuTier;
		family?: string;
		renderer?: string | RegExp;
	},
): boolean {
	if (filter.vendor !== undefined) {
		if (
			persona.vendorFamily !== filter.vendor &&
			!persona.vendor.toLowerCase().includes(filter.vendor)
		) {
			return false;
		}
	}
	if (filter.tier !== undefined && persona.tier !== filter.tier) {
		return false;
	}
	if (filter.family !== undefined) {
		const f = filter.family;
		if (
			persona.family !== f &&
			!persona.family.includes(f) &&
			!persona.renderer.toLowerCase().includes(f)
		) {
			return false;
		}
	}
	if (filter.renderer !== undefined) {
		if (filter.renderer instanceof RegExp) {
			if (filter.renderer.global || filter.renderer.sticky) {
				filter.renderer.lastIndex = 0;
			}
			if (!filter.renderer.test(persona.renderer)) return false;
		} else if (
			!persona.renderer.toLowerCase().includes(filter.renderer.toLowerCase())
		) {
			return false;
		}
	}
	return true;
}

function normalizeFilter(options: GpuPersonaFilter = {}): {
	os: GpuOs;
	vendor?: string;
	tier?: GpuTier;
	family?: string;
	renderer?: string | RegExp;
} {
	const targetOs = resolveTargetOs(options.os);
	let vendor: string | undefined;
	if (options.vendor !== undefined) {
		const v = options.vendor.trim().toLowerCase();
		if (!v) throw new ValueError("vendor filter must be a non-empty string");
		vendor = v;
	}
	let tier: GpuTier | undefined;
	if (options.tier !== undefined) {
		const normalizedTier = String(options.tier).trim().toLowerCase();
		if (!VALID_TIERS.has(normalizedTier)) {
			throw new ValueError(
				`tier must be 'discrete' or 'integrated', got ${JSON.stringify(options.tier)}`,
			);
		}
		tier = normalizedTier as GpuTier;
	}
	let family: string | undefined;
	if (options.family !== undefined) {
		const f = options.family.trim().toLowerCase();
		if (!f) throw new ValueError("family filter must be a non-empty string");
		family = f;
	}
	let renderer: string | RegExp | undefined;
	if (options.renderer !== undefined) {
		if (typeof options.renderer === "string") {
			if (!options.renderer.trim()) {
				throw new ValueError("renderer filter must be a non-empty string");
			}
			renderer = options.renderer;
		} else if (options.renderer instanceof RegExp) {
			renderer = options.renderer;
		} else {
			throw new ValueError("renderer filter must be a string or RegExp");
		}
	}
	return { os: targetOs, vendor, tier, family, renderer };
}

/** Deterministic uniform float in [0, 1) from SHA-256(str(seed)), bit-identical to Python. */
function seedUnitFloat(seed: number | string): number {
	const digest = createHash("sha256").update(String(seed), "utf8").digest();
	const bits53 = digest.readBigUInt64BE(0) >> 11n;
	return Number(bits53) / POW_2_53;
}

/**
 * List real recorded Chrome GPU personas matching the given filters, ordered by
 * recorded real-world prevalence (descending weight, then vendor/renderer).
 */
export function listGpuPersonas(options: GpuPersonaFilter = {}): GpuPersona[] {
	const filter = normalizeFilter(options);
	return personasForOs(filter.os).filter((persona) =>
		matchesFilter(persona, filter),
	);
}

/**
 * Select a single coherent real-device GPU persona weighted by fpgen's recorded
 * Chrome distribution. Passing `seed` produces the exact same pick across
 * TypeScript and Python.
 */
export function selectGpuPersona(
	options: SelectGpuPersonaOptions = {},
): GpuPersona {
	const filter = normalizeFilter(options);
	const matches = personasForOs(filter.os).filter((persona) =>
		matchesFilter(persona, filter),
	);
	if (!matches.length) {
		const availableVendors = [
			...new Set(personasForOs(filter.os).map((p) => p.vendorFamily)),
		].sort();
		throw new ValueError(
			`No recorded Chrome GPU persona matches filters on '${filter.os}' ` +
				`(vendor=${JSON.stringify(filter.vendor ?? null)}, ` +
				`tier=${JSON.stringify(filter.tier ?? null)}, ` +
				`family=${JSON.stringify(filter.family ?? null)}, ` +
				`renderer=${filter.renderer instanceof RegExp ? filter.renderer.toString() : JSON.stringify(filter.renderer ?? null)}). ` +
				`Available vendor families on '${filter.os}': ${availableVendors.join(", ")}`,
		);
	}

	// Sort deterministically by (vendor, renderer) so TS and Python share an identical draw order.
	const pool = [...matches].sort(
		(a, b) =>
			comparePyStr(a.vendor, b.vendor) || comparePyStr(a.renderer, b.renderer),
	);

	const u =
		options.seed !== undefined && options.seed !== null
			? seedUnitFloat(options.seed)
			: Math.random();

	const totalWeight = pool.reduce((sum, item) => sum + item.weight, 0);
	if (!(totalWeight > 0)) {
		return pool[Math.min(Math.floor(u * pool.length), pool.length - 1)];
	}

	const target = u * totalWeight;
	let cumulative = 0;
	for (const persona of pool) {
		cumulative += persona.weight;
		if (target < cumulative) return persona;
	}
	return pool[pool.length - 1];
}

/**
 * Return a shallow copy of launch, context, or profile options with `persona`
 * applied (`os` and `webglConfig`), validating against conflicting options and
 * CPU coherence before launch.
 */
export function applyGpuPersona<T extends Record<string, any>>(
	options: T,
	persona: GpuPersona,
): T & { os: GpuOs; webglConfig: [string, string] } {
	if (!persona || typeof persona !== "object") {
		throw new ValueError("persona must be a GpuPersona object");
	}
	checkValidOs(persona.os);
	const recorded = chromeGpus(persona.os);
	if (
		!recorded.some(
			([vendor, renderer]) =>
				vendor === persona.vendor && renderer === persona.renderer,
		)
	) {
		throw new ValueError(
			`GPU persona (${JSON.stringify(persona.vendor)}, ${JSON.stringify(persona.renderer)}) ` +
				`is not a recorded Chrome device on '${persona.os}'`,
		);
	}

	const out: Record<string, any> = { ...options };

	if (out.nativeGpu || out.native_gpu) {
		throw new ValueError(
			"applyGpuPersona cannot be combined with nativeGpu=true",
		);
	}
	if (out.blockWebgl || out.block_webgl) {
		throw new ValueError(
			"applyGpuPersona cannot be combined with blockWebgl=true",
		);
	}
	if (out.fingerprint !== undefined && out.fingerprint !== null) {
		throw new ValueError(
			"applyGpuPersona sets webglConfig and cannot be combined with a fixed fingerprint",
		);
	}

	if (out.os !== undefined && out.os !== null) {
		checkValidOs(out.os);
		const matchesOs =
			typeof out.os === "string"
				? out.os === persona.os
				: Array.isArray(out.os) && out.os.includes(persona.os);
		if (!matchesOs) {
			throw new ValueError(
				`GPU persona OS '${persona.os}' conflicts with options.os=${JSON.stringify(out.os)}`,
			);
		}
	}

	if (out.cpu !== undefined && out.cpu !== null) {
		const osKey = OS_KEYS[persona.os];
		const [arch, maker] = coherence.resolveCpu(out.cpu, osKey);
		const misfit = coherence.cpuMisfit(
			persona.renderer,
			null,
			osKey,
			arch,
			maker,
		);
		if (misfit) {
			throw new ValueError(
				`GPU persona '${persona.renderer}' conflicts with options.cpu=${JSON.stringify(out.cpu)}: ${misfit}`,
			);
		}
	}

	// Remove snake_case webgl_config so it cannot shadow webglConfig during launch normalization.
	delete out.webgl_config;
	out.os = persona.os;
	out.webglConfig = [persona.vendor, persona.renderer];
	return out as T & { os: GpuOs; webglConfig: [string, string] };
}
