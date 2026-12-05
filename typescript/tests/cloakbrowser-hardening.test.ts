/**
 * Regression tests covering CloakHQ/CloakBrowser launcher, persona, proxy,
 * and GeoIP issues (#444, #629, #591, #658, #579, #609, #559, #538, #651).
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { Geolocation, Locale } from "camoucore/locales.js";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as coherence from "../src/coherence.js";
import {
	InvalidIP,
	InvalidLocale,
	UnknownTerritory,
	ValueError,
} from "../src/exceptions.js";
import { ProfileManager } from "../src/profiles.js";
import { auditSwitches } from "../src/switches.js";
import {
	attachSocks5RequestWarning,
	attachVirtualDisplay,
	buildLaunchOptions,
	isNonPublicIp,
	launchConfig,
	rejectNonPublicGeoip,
	utilsDeps,
} from "../src/utils.js";
import { BUNDLE_EXE, restoreDeps, stubHost, warnings } from "./launch-host.js";

const HOST_ENV = { HOME: "/tmp", PATH: "/usr/bin" };

function fakeFp(osName = "linux"): Record<string, any> {
	if (osName === "windows") {
		return {
			navigator: {
				userAgent:
					"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
				platform: "Win32",
				hardwareConcurrency: 8,
			},
			screen: {
				width: 1920,
				height: 1080,
				availWidth: 1920,
				availHeight: 1040,
				colorDepth: 24,
				devicePixelRatio: 1,
			},
			gpu: {
				vendor: "Google Inc. (NVIDIA)",
				renderer:
					"ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 Direct3D11 vs_5_0 ps_5_0, D3D11)",
			},
		};
	}
	return {
		navigator: {
			userAgent:
				"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
			platform: "Linux x86_64",
			hardwareConcurrency: 8,
		},
		screen: {
			width: 1920,
			height: 1080,
			availWidth: 1920,
			availHeight: 1040,
			colorDepth: 24,
			devicePixelRatio: 1,
		},
		gpu: {
			vendor: "Google Inc. (NVIDIA Corporation)",
			renderer:
				"ANGLE (NVIDIA Corporation, NVIDIA GeForce RTX 3060/PCIe/SSE2, OpenGL 4.5.0)",
		},
	};
}

describe("CloakBrowser competitive hardening", () => {
	let tmpDir: string;

	beforeEach(() => {
		tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-cb-hardening-"));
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
		fs.rmSync(tmpDir, { recursive: true, force: true });
	});

	const baseOpts = (extra: Record<string, any> = {}) => ({
		executablePath: BUNDLE_EXE,
		excludeAddons: ["UBO" as const],
		os: "linux",
		headless: true,
		fingerprint: fakeFp("linux"),
		iKnowWhatImDoing: true,
		env: { ...HOST_ENV },
		...extra,
	});

	// ---- #444 ----------------------------------------------------------------

	it("#444: repairs ARM architecture on Linux even without a GPU renderer", () => {
		const cfg: Record<string, any> = {
			"navigator.userAgent":
				"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
			"navigator.platform": "Linux x86_64",
			"userAgentData.platform": "Linux",
			"userAgentData.platformVersion": "6.12.0",
			"userAgentData.architecture": "arm",
			"userAgentData.bitness": "64",
			"userAgentData.uaFullVersion": "158.0.8127.36",
		};
		expect(
			coherence.validate(cfg, "lin").some((v) => v.rule === "architecture"),
		).toBe(true);
		const remaining = coherence.apply(cfg, "lin");
		expect(remaining.some((v) => v.rule === "architecture")).toBe(false);
		expect(cfg["userAgentData.architecture"]).toBe("x86");
	});

	// ---- #629 ----------------------------------------------------------------

	it.each([
		"127.0.0.1",
		"127.0.1.5",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.10",
		"169.254.1.1",
		"100.64.0.1",
		"100.127.255.254",
		"0.0.0.0",
		"::1",
		"::",
		"fe80::1",
		"fc00::1",
		"fd12:3456::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.5",
	])("#629: rejects non-public GeoIP address %s", (addr) => {
		expect(isNonPublicIp(addr)).toBe(true);
		expect(() => rejectNonPublicGeoip(addr, true)).toThrow(InvalidIP);
	});

	it.each([
		"1.1.1.1",
		"8.8.8.8",
		"198.51.100.42",
		"203.0.113.9",
		"2606:4700:4700::1111",
	])("#629: allows public and TEST-NET IP %s", (addr) => {
		expect(isNonPublicIp(addr)).toBe(false);
		expect(() => rejectNonPublicGeoip(addr, true)).not.toThrow();
	});

	it("#629: proxy egress returning 127.0.0.1 fails before GeoIP database lookup", async () => {
		utilsDeps.geoipAllowed = () => {};
		utilsDeps.publicIp = async () => "127.0.0.1";

		await expect(
			buildLaunchOptions(
				baseOpts({
					proxy: "http://127.0.0.1:8888",
					geoip: true,
				}),
			),
		).rejects.toThrow(/egress IP discovery.*non-public/);
	});

	// ---- #591 ----------------------------------------------------------------

	it("#591: unmapped GeoIP territory warns and falls back to en-US (or keeps explicit locale)", async () => {
		utilsDeps.geoipAllowed = () => {};
		utilsDeps.publicIp = async () => "198.51.100.77";
		utilsDeps.publicIpv6 = async () => null;
		utilsDeps.getGeolocation = async () => {
			throw new UnknownTerritory("Unknown territory: EU");
		};

		const run = await warnings.recordWarnings(() =>
			buildLaunchOptions(
				baseOpts({
					proxy: "http://user:pass@198.51.100.5:8080",
					geoip: true,
				}),
			),
		);
		expect(
			run.warnings.some(
				(w) =>
					w.category === "RuntimeWarning" &&
					w.message.includes("198.51.100.77"),
			),
		).toBe(true);
		expect(run.result.args).toContain("--lang=en-US");
		expect(launchConfig(run.result)["webrtc:ipv4"]).toBe("198.51.100.77");

		// Also handles InvalidLocale (e.g. Kosovo XK) and preserves caller locale.
		utilsDeps.getGeolocation = async () => {
			throw new InvalidLocale("Invalid locale: 'sr-XK'");
		};
		const runFr = await warnings.recordWarnings(() =>
			buildLaunchOptions(
				baseOpts({
					proxy: "http://user:pass@198.51.100.5:8080",
					geoip: true,
					locale: "fr-FR",
				}),
			),
		);
		expect(runFr.result.args).toContain("--lang=fr-FR");
	});

	// ---- #658 ----------------------------------------------------------------

	it("#658: geoip=true without a proxy resolves host public IP", async () => {
		const calls: Array<string | undefined> = [];
		utilsDeps.geoipAllowed = () => {};
		utilsDeps.publicIp = async (p?: string) => {
			calls.push(p);
			return "198.51.100.99";
		};
		utilsDeps.publicIpv6 = async () => null;
		utilsDeps.getGeolocation = async () =>
			new Geolocation(new Locale("de", "DE"), 13.4, 52.5, "Europe/Berlin");

		const opts = await buildLaunchOptions(baseOpts({ geoip: true }));
		expect(calls).toEqual([undefined]);
		expect(launchConfig(opts).timezone).toBe("Europe/Berlin");
		expect(opts.args).toContain("--lang=de-DE");
	});

	// ---- #579 ----------------------------------------------------------------

	it("#579: warns once on context.request / page.request when proxy:socks5Credentials is active", async () => {
		const page = {
			request: {
				get: async (url: string) => `page:${url}`,
			},
		};
		const ctx = {
			request: {
				get: async (url: string) => `ctx:${url}`,
			},
			pages: () => [page],
			on: () => {},
		};
		attachSocks5RequestWarning(ctx, {
			"proxy:socks5Credentials": {
				"203.0.113.5:1080": { username: "u", password: "p" },
			},
		});

		const run = await warnings.recordWarnings(async () => {
			expect(await ctx.request.get("https://example.com")).toBe(
				"ctx:https://example.com",
			);
			expect(await ctx.request.get("https://example.com/2")).toBe(
				"ctx:https://example.com/2",
			);
			expect(await page.request.get("https://example.com/3")).toBe(
				"page:https://example.com/3",
			);
		});

		const leaks = run.warnings.filter((w) => w.category === "LeakWarning");
		expect(leaks).toHaveLength(1);
		expect(leaks[0].message).toContain("proxy:socks5Credentials");
	});

	// ---- #609 ----------------------------------------------------------------

	it("#609: close({ reason }) forwards options and still tears down virtual display & profile lock", async () => {
		const seen: any[] = [];
		let killed = 0;
		const fakeVd: any = { kill: () => (killed += 1) };
		const browser: any = {
			close: async (opts?: any) => {
				seen.push(opts);
				if (opts?.reason === "boom") throw new Error("already gone");
			},
			on: () => {},
		};
		await attachVirtualDisplay(browser, fakeVd);
		await browser.close({ reason: "done" });
		expect(seen).toEqual([{ reason: "done" }]);
		expect(killed).toBe(1);

		await expect(browser.close({ reason: "boom" })).rejects.toThrow(
			"already gone",
		);
		expect(killed).toBe(2);

		// ProfileManager launch close({ reason }) also forwards options & releases lock.
		const mgr = new ProfileManager({
			profilesDir: path.join(tmpDir, "profiles"),
			fingerprintFn: () => fakeFp("linux"),
		});
		const profile = await mgr.create("close-reason", { os: "linux" });
		const profileCloseSeen: any[] = [];
		const ctx = await profile.launch({
			launcher: async () =>
				({
					close: async (opts?: any) => {
						profileCloseSeen.push(opts);
					},
					on: () => {},
				}) as any,
		});
		await ctx.close({ reason: "user-cancel" });
		expect(profileCloseSeen).toEqual([{ reason: "user-cancel" }]);
		expect(profile.isLocked()).toBe(false);
	});

	// ---- #559 ----------------------------------------------------------------

	it("#559: Linux persistent profile disables GTK Save-As download prompt by default", async () => {
		const mgr = new ProfileManager({
			profilesDir: path.join(tmpDir, "profiles"),
			fingerprintFn: () => fakeFp("linux"),
		});
		const profile = await mgr.create("lin-prof", { os: "linux" });
		const opts = profile.launchOptions();
		expect(opts.chromium_prefs?.["download.prompt_for_download"]).toBe(false);

		const custom = profile.launchOptions({
			chromium_prefs: { "download.prompt_for_download": true },
		});
		expect(custom.chromium_prefs?.["download.prompt_for_download"]).toBe(true);
	});

	// ---- #651 ----------------------------------------------------------------

	it.each([
		"--headless=false",
		"--headless=False",
		"--headless=new",
		"--headless",
	])("#651: %s is refused in strict mode and stripped otherwise", (flag) => {
		expect(() => auditSwitches([flag], true)).toThrow(ValueError);
		const audit = auditSwitches([flag, "--mute-audio"], false);
		expect(audit.args.every((a) => !a.startsWith("--headless"))).toBe(true);
		expect(audit.args).toContain("--mute-audio");
		expect(audit.dropped.some(([arg]) => arg === flag)).toBe(true);
	});
});
