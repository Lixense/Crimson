import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as coherence from "../src/coherence.js";
import { InvalidOS, ValueError } from "../src/exceptions.js";
import { isSoftwareRenderer, OS_KEYS, OS_NAMES } from "../src/fingerprints.js";
import {
	applyGpuPersona,
	classifyGpuFamily,
	classifyGpuTier,
	classifyGpuVendorFamily,
	type GpuOs,
	listGpuPersonas,
	selectGpuPersona,
} from "../src/gpu_adapter.js";
import * as publicApi from "../src/index.js";
import { OS_NAME } from "../src/paths.js";
import { ProfileManager } from "../src/profiles.js";
import {
	buildLaunchOptions,
	contextIdentity,
	launchConfig,
} from "../src/utils.js";
import { backendMatchesOs, chromeGpus, usableGpu } from "../src/webgl.js";
import { MODEL } from "./fpgen-setup.js";
import { BUNDLE_EXE, restoreDeps, stubHost } from "./launch-host.js";

const ALL_OS: readonly GpuOs[] = ["windows", "macos", "linux"];
const HOST_ENV = { HOME: "/tmp", PATH: "/usr/bin" };

describe.skipIf(!MODEL.ok)("GPU Persona Adapter (gpu_adapter.ts)", () => {
	it("re-exports GPU persona helpers from the public package entry point", () => {
		expect(publicApi.listGpuPersonas).toBe(listGpuPersonas);
		expect(publicApi.selectGpuPersona).toBe(selectGpuPersona);
		expect(publicApi.applyGpuPersona).toBe(applyGpuPersona);
	});

	it.each(
		ALL_OS,
	)("lists strictly real recorded fpgen Chrome GPUs on %s with zero invented strings", (targetOs) => {
		const recorded = new Set(
			chromeGpus(targetOs).map(([v, r]) => `${v}\0${r}`),
		);
		const personas = listGpuPersonas({ os: targetOs });

		expect(personas.length).toBe(recorded.size);
		expect(personas.length).toBeGreaterThan(0);

		let prevWeight = Number.POSITIVE_INFINITY;
		for (const p of personas) {
			expect(p.os).toBe(targetOs);
			expect(recorded.has(`${p.vendor}\0${p.renderer}`)).toBe(true);
			expect(p.webglConfig).toEqual([p.vendor, p.renderer]);
			expect(
				usableGpu({ vendor: p.vendor, renderer: p.renderer }, targetOs),
			).toBe(true);
			expect(backendMatchesOs(p.renderer, targetOs)).toBe(true);
			expect(isSoftwareRenderer(p.renderer)).toBe(false);
			expect(p.vendorFamily).not.toBe("other");
			expect(["discrete", "integrated"]).toContain(p.tier);
			expect(["x86", "arm"]).toContain(p.cpuArch);
			expect(p.weight).toBeGreaterThan(0);
			expect(p.weight).toBeLessThanOrEqual(prevWeight + 1e-15);
			prevWeight = p.weight;

			// Every persona's cpuArch must agree with coherence.gpuCpu().
			const [expectedArch] = coherence.gpuCpu(p.renderer, OS_KEYS[targetOs]);
			expect(p.cpuArch).toBe(expectedArch ?? "x86");
		}
	});

	it("defaults os to the host OS and rejects invalid or uppercase OS names", () => {
		const hostOs = OS_NAMES[OS_NAME] as GpuOs;
		const defaulted = listGpuPersonas();
		const explicit = listGpuPersonas({ os: hostOs });
		expect(defaulted).toEqual(explicit);

		expect(() => listGpuPersonas({ os: "Windows" })).toThrow(InvalidOS);
		expect(() => listGpuPersonas({ os: "ios" })).toThrow(InvalidOS);
		expect(() => selectGpuPersona({ os: "LINUX" })).toThrow(InvalidOS);
	});

	it("accurately classifies real GPU vendor families, tiers, and product families", () => {
		expect(
			classifyGpuVendorFamily(
				"Google Inc. (NVIDIA)",
				"ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 (0x00002882) Direct3D11 vs_5_0 ps_5_0, D3D11)",
			),
		).toBe("nvidia");
		expect(
			classifyGpuTier(
				"nvidia",
				"ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 (0x00002882) Direct3D11 vs_5_0 ps_5_0, D3D11)",
			),
		).toBe("discrete");
		expect(
			classifyGpuFamily(
				"nvidia",
				"ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 (0x00002882) Direct3D11 vs_5_0 ps_5_0, D3D11)",
			),
		).toBe("geforce-rtx");

		// NVIDIA workstation RTX (without "GeForce") vs GeForce legacy vs RTX
		expect(
			classifyGpuFamily(
				"nvidia",
				"ANGLE (NVIDIA, NVIDIA RTX 1000 Ada Generation Laptop GPU (0x000028B9) Direct3D11 vs_5_0 ps_5_0, D3D11)",
			),
		).toBe("quadro");
		expect(
			classifyGpuFamily(
				"nvidia",
				"ANGLE (NVIDIA, NVIDIA GeForce 210  (0x00000A65) Direct3D11 vs_4_1 ps_4_1, D3D11)",
			),
		).toBe("geforce");

		// Intel integrated vs discrete Arc cards + word-boundary arc family check
		expect(
			classifyGpuFamily(
				"intel",
				"ANGLE (Intel, Intel(R) Architecture Graphics, OpenGL 4.6)",
			),
		).toBe("intel-graphics");
		expect(
			classifyGpuTier(
				"intel",
				"ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x00009A49) Direct3D11 vs_5_0 ps_5_0, D3D11)",
			),
		).toBe("integrated");
		expect(
			classifyGpuTier(
				"intel",
				"ANGLE (Intel, Intel(R) Arc(TM) 140V GPU (16GB) (0x000064A0) Direct3D11 vs_5_0 ps_5_0, D3D11)",
			),
		).toBe("integrated");
		expect(
			classifyGpuTier(
				"intel",
				"ANGLE (Intel, Intel(R) Arc(TM) B580 Graphics (0x0000E20B) Direct3D11 vs_5_0 ps_5_0, D3D11)",
			),
		).toBe("discrete");
		expect(
			classifyGpuTier(
				"intel",
				"ANGLE (Intel, Intel(R) Arc(TM) A750 Graphics Direct3D11 vs_5_0 ps_5_0), or similar",
			),
		).toBe("discrete");

		// AMD integrated APUs vs discrete RX/Pro cards
		expect(
			classifyGpuTier(
				"amd",
				"ANGLE (AMD, AMD Radeon(TM) Graphics (0x0000164C) Direct3D11 vs_5_0 ps_5_0, D3D11)",
			),
		).toBe("integrated");
		expect(
			classifyGpuTier(
				"amd",
				"ANGLE (AMD, AMD Radeon 780M Graphics (0x00001900) Direct3D11 vs_5_0 ps_5_0, D3D11)",
			),
		).toBe("integrated");
		expect(
			classifyGpuTier(
				"amd",
				"ANGLE (AMD, RENOIR (renoir LLVM 15.0.7 DRM 3.61 6.14.0-37-generic), OpenGL 4.6)",
			),
		).toBe("integrated");
		expect(
			classifyGpuTier(
				"amd",
				"ANGLE (AMD, AMD Radeon RX 7900 XTX (0x0000744C) Direct3D11 vs_5_0 ps_5_0, D3D11)",
			),
		).toBe("discrete");
		expect(
			classifyGpuTier(
				"amd",
				"ANGLE (AMD, ANGLE Metal Renderer: AMD Radeon Pro 5500 XT, Unspecified Version)",
			),
		).toBe("discrete");
		// AMD Radeon Pro takes precedence over Vega in family classification.
		expect(
			classifyGpuFamily(
				"amd",
				"ANGLE (AMD, ANGLE Metal Renderer: AMD Radeon Pro Vega 20, Unspecified Version)",
			),
		).toBe("radeon-pro");

		// Apple Silicon & Qualcomm Adreno
		expect(
			classifyGpuTier(
				"apple",
				"ANGLE (Apple, ANGLE Metal Renderer: Apple M4, Unspecified Version)",
			),
		).toBe("integrated");
		expect(
			classifyGpuTier(
				"qualcomm",
				"ANGLE (Qualcomm, Qualcomm(R) Adreno(TM) 8cx Gen 3 GPU (0x36333630) Direct3D11 vs_5_0 ps_5_0, D3D11)",
			),
		).toBe("integrated");
	});

	it("filters by vendor, tier, family, and renderer substring or RegExp", () => {
		const winNvidia = listGpuPersonas({
			os: "windows",
			vendor: "nvidia",
			tier: " DISCRETE " as any,
		});
		expect(winNvidia.length).toBeGreaterThan(10);
		expect(winNvidia.every((p) => p.vendorFamily === "nvidia")).toBe(true);
		expect(winNvidia.every((p) => p.tier === "discrete")).toBe(true);

		const winRtx40 = listGpuPersonas({
			os: "windows",
			vendor: "nvidia",
			family: "rtx 40",
		});
		expect(winRtx40.length).toBeGreaterThan(0);
		expect(winRtx40.every((p) => /rtx 40/i.test(p.renderer))).toBe(true);

		// Global RegExp must not skip matches due to mutable lastIndex.
		const globalRe = /RTX\s+30\d0/gi;
		const winRtx30 = listGpuPersonas({ os: "windows", renderer: globalRe });
		expect(winRtx30.length).toBeGreaterThan(1);
		expect(winRtx30.every((p) => /RTX\s+30\d0/i.test(p.renderer))).toBe(true);

		const macApple = listGpuPersonas({ os: "macos", vendor: "apple" });
		expect(macApple.length).toBeGreaterThan(0);
		expect(macApple.every((p) => p.cpuArch === "arm")).toBe(true);
		expect(macApple.every((p) => p.tier === "integrated")).toBe(true);

		const linIntel = listGpuPersonas({
			os: "linux",
			vendor: "intel",
			tier: "integrated",
		});
		expect(linIntel.length).toBeGreaterThan(0);
		expect(linIntel.every((p) => p.vendorFamily === "intel")).toBe(true);
	});

	it("selects deterministically with numeric and string seeds and throws on empty/invalid filters", () => {
		const a1 = selectGpuPersona({
			os: "windows",
			vendor: "nvidia",
			seed: 42,
		});
		const a2 = selectGpuPersona({
			os: "windows",
			vendor: "nvidia",
			seed: 42,
		});
		const aStr = selectGpuPersona({
			os: "windows",
			vendor: "nvidia",
			seed: "42",
		});
		expect(a1).toEqual(a2);
		expect(a1).toEqual(aStr);

		// Different seeds should span multiple real GPUs.
		const picked = new Set<string>();
		for (let i = 0; i < 40; i += 1) {
			const p = selectGpuPersona({ os: "windows", seed: `worker-${i}` });
			picked.add(p.renderer);
		}
		expect(picked.size).toBeGreaterThan(5);

		// Unseeded draw also returns a valid real GPU.
		const randomPick = selectGpuPersona({ os: "linux", vendor: "amd" });
		expect(randomPick.os).toBe("linux");
		expect(randomPick.vendorFamily).toBe("amd");

		// Zero matches & invalid inputs throw ValueError.
		expect(() => selectGpuPersona({ os: "windows", vendor: "apple" })).toThrow(
			ValueError,
		);
		expect(() =>
			selectGpuPersona({ os: "windows", tier: "software" as any }),
		).toThrow(ValueError);
		expect(() => listGpuPersonas({ os: "windows", vendor: "   " })).toThrow(
			ValueError,
		);
		expect(() => listGpuPersonas({ os: "windows", family: "" })).toThrow(
			ValueError,
		);
		expect(() => listGpuPersonas({ os: "windows", renderer: "" })).toThrow(
			ValueError,
		);
	});

	it("applyGpuPersona merges cleanly without mutating input and validates conflicts", () => {
		const nvidiaWin = selectGpuPersona({
			os: "windows",
			vendor: "nvidia",
			seed: 7,
		});
		const input = {
			headless: true,
			webgl_config: ["stale", "stale"] as [string, string],
		};
		const applied = applyGpuPersona(input, nvidiaWin);

		// Input is not mutated; stale snake_case webgl_config is cleared.
		expect(input.webgl_config).toEqual(["stale", "stale"]);
		expect("webgl_config" in applied).toBe(false);
		expect(applied.os).toBe("windows");
		expect(applied.webglConfig).toEqual([nvidiaWin.vendor, nvidiaWin.renderer]);
		expect(applied.headless).toBe(true);

		// Valid CPU hint passes coherence.
		expect(
			applyGpuPersona({ cpu: { arch: "x86" } }, nvidiaWin).webglConfig,
		).toEqual(nvidiaWin.webglConfig);

		// Conflicting OS, nativeGpu, blockWebgl, CPU, or forged GPU all throw ValueError.
		expect(() => applyGpuPersona({ os: "linux" }, nvidiaWin)).toThrow(
			ValueError,
		);
		expect(() => applyGpuPersona({ nativeGpu: true }, nvidiaWin)).toThrow(
			ValueError,
		);
		expect(() => applyGpuPersona({ blockWebgl: true }, nvidiaWin)).toThrow(
			ValueError,
		);
		expect(() => applyGpuPersona({ fingerprint: {} }, nvidiaWin)).toThrow(
			ValueError,
		);
		expect(() => applyGpuPersona({ cpu: { arch: "arm" } }, nvidiaWin)).toThrow(
			ValueError,
		);

		const intelWin = selectGpuPersona({
			os: "windows",
			vendor: "intel",
			tier: "integrated",
			seed: 1,
		});
		expect(() =>
			applyGpuPersona({ cpu: { manufacturer: "amd" } }, intelWin),
		).toThrow(ValueError);

		const appleMac = selectGpuPersona({
			os: "macos",
			vendor: "apple",
			seed: 3,
		});
		expect(() => applyGpuPersona({ cpu: { arch: "x86" } }, appleMac)).toThrow(
			ValueError,
		);

		const forged = {
			...nvidiaWin,
			vendor: "FakeCorp",
			renderer: "ANGLE (FakeCorp, FakeRTX 9999 Direct3D11, D3D11)",
			webglConfig: [
				"FakeCorp",
				"ANGLE (FakeCorp, FakeRTX 9999 Direct3D11, D3D11)",
			] as const,
		};
		expect(() => applyGpuPersona({}, forged)).toThrow(ValueError);
	});

	describe("end-to-end coherence with buildLaunchOptions, contextIdentity, and ProfileManager", () => {
		let tmpDir: string;

		beforeEach(() => {
			tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cw-gpu-adapter-test-"));
			fs.mkdirSync(path.dirname(BUNDLE_EXE), { recursive: true });
			if (!fs.existsSync(BUNDLE_EXE)) {
				fs.writeFileSync(BUNDLE_EXE, "#!/bin/sh\nexit 0\n");
			}
			stubHost("lin", false);
		});

		afterEach(() => {
			restoreDeps();
			fs.rmSync(tmpDir, { recursive: true, force: true });
		});

		it("produces 100% coherent launch and context configs on Linux and Windows", async () => {
			const winPersona = selectGpuPersona({
				os: "windows",
				vendor: "nvidia",
				tier: "discrete",
				seed: 101,
			});
			const launch = await buildLaunchOptions(
				applyGpuPersona(
					{
						executablePath: BUNDLE_EXE,
						excludeAddons: ["UBO" as const],
						headless: true,
						locale: "en-US",
						iKnowWhatImDoing: true,
						env: { ...HOST_ENV },
					},
					winPersona,
				),
			);
			const cfg = launchConfig(launch);
			expect(cfg["webGl:vendor"]).toBe(winPersona.vendor);
			expect(cfg["webGl:renderer"]).toBe(winPersona.renderer);
			expect(coherence.validate(cfg, "win")).toEqual([]);

			// Per-context GPU persona on the same OS stays 100% coherent too.
			const ctxPersona = selectGpuPersona({
				os: "windows",
				vendor: "intel",
				tier: "integrated",
				seed: 202,
			});
			const { identity } = await contextIdentity(
				launch,
				applyGpuPersona({ iKnowWhatImDoing: true }, ctxPersona),
			);
			expect(identity["webGl:vendor"]).toBe(ctxPersona.vendor);
			expect(identity["webGl:renderer"]).toBe(ctxPersona.renderer);
			expect(coherence.validate(identity, "win")).toEqual([]);
		});

		it("integrates directly with ProfileManager.create()", async () => {
			const linPersona = selectGpuPersona({
				os: "linux",
				vendor: "intel",
				seed: 77,
			});
			const manager = new ProfileManager({ profilesDir: tmpDir });
			const profile = await manager.create(
				"gpu-profile",
				applyGpuPersona({}, linPersona),
			);
			expect(profile.os).toBe("linux");
			expect(profile.fingerprint?.gpu?.vendor).toBe(linPersona.vendor);
			expect(profile.fingerprint?.gpu?.renderer).toBe(linPersona.renderer);
		});
	});
});
