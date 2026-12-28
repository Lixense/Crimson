/**
 * Tests for extensionPaths, inline SOCKS5/HTTP proxy auth, geoip zero-extra-call
 * WebRTC injection + webrtcIp="auto", nativeGpu, buildLaunchOptions,
 * humanizeBrowser, actionability auto-waiting, per-call humanConfig, and Puppeteer.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { HIT_TEST_JS, SCROLL_PLAN_JS } from "@jwriter20/myuri";
import { Geolocation, Locale } from "camoucore/locales.js";
import { errors } from "playwright-core";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	attach,
	clock,
	FRAME_ORIGIN,
	humanizeBrowser,
	VIEWPORT,
} from "../src/_humanize_playwright.js";
import { FILL_NEEDS_CLICK } from "../src/driver_defaults.js";
import { InvalidAddonPath, ValueError } from "../src/exceptions.js";
import { ed25519GenerateKeypair } from "../src/licensing.js";
import { makeSignedLease } from "./lease-fixture.js";
import {
	currentHumanConfig,
	myuri,
	neuromotorAll,
	neuromotorKeyboard,
	raw,
} from "../src/humanize.js";
import {
	attachPuppeteerProxyAuth,
	buildPuppeteerLaunchOptions,
	launchPuppeteer,
} from "../src/puppeteer.js";
import {
	attachContextDefaults,
	buildLaunchOptions,
	contextIdentity,
	launchConfig,
	newContextOptions,
	normalizeProxy,
	utilsDeps,
} from "../src/utils.js";
import { BUNDLE_EXE, restoreDeps, stubHost } from "./launch-host.js";

const HOST_ENV = {
	HOME: "/tmp",
	PATH: "/usr/bin",
};

function makeExt(root: string, name: string): string {
	const dir = path.join(root, name);
	fs.mkdirSync(dir, { recursive: true });
	fs.writeFileSync(
		path.join(dir, "manifest.json"),
		JSON.stringify({ manifest_version: 3, name, version: "1.0" }),
	);
	return dir;
}

describe("SDK enhancements (launcher, proxy, geoip, extensions, nativeGpu)", () => {
	let tmpDir: string;

	beforeEach(() => {
		tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cw-sdk-test-"));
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
		env: { ...HOST_ENV },
		...extra,
	});

	it("loads extensionPaths / extension_paths alongside addons with deduping", async () => {
		const a = makeExt(tmpDir, "a");
		const b = makeExt(tmpDir, "b");
		const c = makeExt(tmpDir, "c");

		const single = await buildLaunchOptions(baseOpts({ extensionPaths: a }));
		expect(single.args).toContain(`--load-extension=${path.resolve(a)}`);
		const disabled = (single.args as string[]).find((arg) =>
			arg.startsWith("--disable-features="),
		);
		expect(disabled).toContain("DisableLoadExtensionCommandLineSwitch");

		const combined = await buildLaunchOptions(
			baseOpts({ addons: [a], extensionPaths: [a, b], extension_paths: [c] }),
		);
		// extension_paths wins over extensionPaths when both passed; test combining addons + extensionPaths:
		expect(
			combined.args.some((x: string) => x.startsWith("--load-extension=")),
		).toBe(true);

		const merged = await buildLaunchOptions(
			baseOpts({ addons: [a], extensionPaths: [a, b, c] }),
		);
		expect(merged.args).toContain(
			`--load-extension=${path.resolve(a)},${path.resolve(b)},${path.resolve(c)}`,
		);
	});

	it("rejects invalid extensionPaths", async () => {
		const empty = path.join(tmpDir, "empty");
		fs.mkdirSync(empty);
		await expect(
			buildLaunchOptions(baseOpts({ extensionPaths: [empty] })),
		).rejects.toThrow(InvalidAddonPath);
	});

	it("normalizes inline SOCKS5, SOCKS5H, and HTTP proxy URL strings", async () => {
		expect(normalizeProxy("socks5://alice:p%40ss@203.0.113.5:1080")).toEqual({
			server: "socks5://203.0.113.5:1080",
			username: "alice",
			password: "p@ss",
		});
		expect(normalizeProxy("socks5h://bob:pw@[0:0::1]:9050")).toEqual({
			server: "socks5://[::1]:9050",
			username: "bob",
			password: "pw",
		});

		const socksLaunch = await buildLaunchOptions(
			baseOpts({
				proxy: "socks5://alice:p%40ss%20word@203.0.113.5:1080",
				iKnowWhatImDoing: true,
			}),
		);
		expect(socksLaunch.proxy).toEqual({ server: "socks5://203.0.113.5:1080" });
		expect(launchConfig(socksLaunch)["proxy:socks5Credentials"]).toEqual({
			"203.0.113.5:1080": { username: "alice", password: "p@ss word" },
		});
		expect((socksLaunch.args as string[]).some((a) => a.includes("p@ss"))).toBe(
			false,
		);

		const httpLaunch = await buildLaunchOptions(
			baseOpts({ proxy: "http://carol:s%40cret@127.0.0.1:3128" }),
		);
		expect(httpLaunch.proxy).toEqual({
			server: "http://127.0.0.1:3128",
			username: "carol",
			password: "s@cret",
		});
		expect(launchConfig(httpLaunch)["proxy:socks5Credentials"]).toBeUndefined();
	});

	it("geoip=true with proxy injects WebRTC exit IP with zero extra network calls", async () => {
		const calls: Array<string | undefined> = [];
		utilsDeps.geoipAllowed = () => {};
		utilsDeps.publicIp = async (p?: string) => {
			calls.push(p);
			return "198.51.100.42";
		};
		utilsDeps.publicIpv6 = async () => null;
		utilsDeps.getGeolocation = async () =>
			new Geolocation(new Locale("de", "DE"), 13.4, 52.5, "Europe/Berlin");

		const launch = await buildLaunchOptions(
			baseOpts({
				proxy: "socks5://u:p@203.0.113.9:1080",
				geoip: true,
			}),
		);
		expect(calls).toEqual(["socks5://u:p@203.0.113.9:1080"]);
		const cfg = launchConfig(launch);
		expect(cfg["webrtc:ipv4"]).toBe("198.51.100.42");
		expect(cfg.timezone).toBe("Europe/Berlin");
		expect(cfg["proxy:socks5Credentials"]).toEqual({
			"203.0.113.9:1080": { username: "u", password: "p" },
		});

		// Direct geoip + webrtcIp="auto" also uses only one publicIp call.
		const directAuto = await buildLaunchOptions(
			baseOpts({ geoip: true, webrtcIp: "auto" }),
		);
		expect(calls).toHaveLength(2);
		expect(launchConfig(directAuto)["webrtc:ipv4"]).toBe("198.51.100.42");

		// Explicit IPv6 webrtcIp requires zero publicIp calls.
		const explicitV6 = await buildLaunchOptions(
			baseOpts({ webrtcIp: "2001:db8::9" }),
		);
		expect(calls).toHaveLength(2);
		expect(launchConfig(explicitV6)["webrtc:ipv6"]).toBe("2001:db8::9");
	});

	it("supports inline SOCKS5 proxy string in contextIdentity and newContextOptions", async () => {
		utilsDeps.geoipAllowed = () => {};
		utilsDeps.publicIp = async () => "198.51.100.88";
		utilsDeps.getGeolocation = async () =>
			new Geolocation(new Locale("fr", "FR"), 2.3, 48.8, "Europe/Paris");

		const launch = await buildLaunchOptions(baseOpts({ locale: "en-US" }));
		const { identity, languages } = await contextIdentity(launch, {
			proxy: "socks5://ctxu:ctxp@203.0.113.10:1080",
		});
		expect(identity["webrtc:ipv4"]).toBe("198.51.100.88");
		expect(identity["proxy:socks5Credentials"]).toEqual({
			"203.0.113.10:1080": { username: "ctxu", password: "ctxp" },
		});
		expect(languages[0]).toBe("fr-FR");

		const ctxOpts = newContextOptions(
			{},
			identity,
			"socks5://ctxu:ctxp@203.0.113.10:1080",
		);
		expect(ctxOpts.proxy).toEqual({ server: "socks5://203.0.113.10:1080" });
	});

	it("supports native Windows GPU passthrough and licenseKey", async () => {
		stubHost("win", false, {
			host_cpu_count: 8,
			display: null,
			host_arch: "x64",
		});
		const probe = vi.fn();
		utilsDeps.hostGpu = probe;

		const { lease } = makeSignedLease(ed25519GenerateKeypair().seed);
		const launch = await buildLaunchOptions(
			baseOpts({ os: "windows", nativeGpu: true, licenseKey: "lic-abc", lease }),
		);
		expect(probe).not.toHaveBeenCalled();
		const cfg = launchConfig(launch);
		expect(
			Object.keys(cfg).some(
				(k) =>
					k.startsWith("webGl:") ||
					k.startsWith("webGl2:") ||
					k.startsWith("webGpu:"),
			),
		).toBe(false);
		expect(launch.env).not.toHaveProperty("CRIMSON_LICENSE_KEY");
		expect(launch.env.CRIMSON_LEASE).toBe(lease);
	});

	it("refuses nativeGpu on Linux without iKnowWhatImDoing", async () => {
		await expect(
			buildLaunchOptions(baseOpts({ nativeGpu: true })),
		).rejects.toThrow(ValueError);
	});

	it("applies networkProfile presets and piggybacked proxy GeoIP RTT coherence", async () => {
		const opt4g = await buildLaunchOptions(
			baseOpts({
				networkProfile: "4g",
			}),
		);
		const cfg4g = launchConfig(opt4g);
		expect(cfg4g["connection.rtt"]).toBe(110);
		expect(cfg4g["connection.downlink"]).toBe(8.5);
		expect(cfg4g["connection.effectiveType"]).toBe("4g");

		const opt3g = await buildLaunchOptions(
			baseOpts({
				networkProfile: "3g",
			}),
		);
		const cfg3g = launchConfig(opt3g);
		expect(cfg3g["connection.rtt"]).toBe(300);
		expect(cfg3g["connection.downlink"]).toBe(1.4);
		expect(cfg3g["connection.effectiveType"]).toBe("3g");

		await expect(
			buildLaunchOptions(
				baseOpts({
					networkProfile: "invalid-net",
				}),
			),
		).rejects.toThrow(/network_profile/);

		utilsDeps.geoipAllowed = () => {};
		let mockDelayMs = 80;
		utilsDeps.publicIp = async () => {
			await new Promise((r) => setTimeout(r, mockDelayMs));
			return "198.51.100.4";
		};
		utilsDeps.getGeolocation = async () =>
			new Geolocation(new Locale("en", "US"), -74.0, 40.7, "America/New_York");
		const optAuto = await buildLaunchOptions(
			baseOpts({
				geoip: true,
				proxy: "socks5://user:pass@198.51.100.1:1080",
			}),
		);
		const cfgAuto = launchConfig(optAuto);
		expect(cfgAuto["connection.rtt"]).toBeGreaterThanOrEqual(50);
		expect(cfgAuto["connection.downlink"]).toBe(10);
		expect(cfgAuto["connection.effectiveType"]).toBe("4g");

		// Even on high-latency cold proxy tunnels, desktop auto never sets 3g/2g/slow-2g
		const realPerfNow = performance.now.bind(performance);
		let fakePerfCalls = 0;
		performance.now = () => (fakePerfCalls++ % 2 === 0 ? 1000 : 2650); // 1650ms cold probe
		try {
			mockDelayMs = 1;
			utilsDeps.farblingToken = () => "11".repeat(16);
			const optSlow = await buildLaunchOptions(
				baseOpts({
					os: "windows",
					geoip: true,
					proxy: "http://user:pass@198.51.100.1:8080",
				}),
			);
			const cfgSlow = launchConfig(optSlow);
			expect(cfgSlow["connection.effectiveType"]).toBe("4g");
			expect(cfgSlow["connection.rtt"]).toBe(200);
			expect(cfgSlow["connection.downlink"]).toBe(5.5);
		} finally {
			performance.now = realPerfNow;
		}
	});

	it("supports rotateIdentity and webglConfig vendor/random presets", async () => {
		let tokSeq = 0;
		utilsDeps.farblingToken = () => (++tokSeq).toString(16).padStart(32, "0");
		utilsDeps.hostGpu = async () => {
			throw new Error("hostGpu should not be called when rotateIdentity=true");
		};
		const optRot = await buildLaunchOptions(
			baseOpts({
				rotateIdentity: true,
			}),
		);
		const cfgRot = launchConfig(optRot);
		expect(cfgRot["canvas:farblingToken"]).toMatch(/^[0-9a-f]{32}$/);
		expect(cfgRot["webGl:farblingToken"]).toMatch(/^[0-9a-f]{32}$/);
		expect(cfgRot["AudioContext:profileToken"]).toMatch(/^[0-9a-f]{32}$/);
		expect(cfgRot["fonts:metricToken"]).toMatch(/^[0-9a-f]{32}$/);
		expect(cfgRot["cpu:pinCores"]).toBe(true);

		const optNv = await buildLaunchOptions(
			baseOpts({
				webglConfig: "nvidia",
			}),
		);
		const cfgNv = launchConfig(optNv);
		expect(
			`${cfgNv["webGl:vendor"]} ${cfgNv["webGl:renderer"]}`.toLowerCase(),
		).toContain("nvidia");
		expect(cfgNv["webGl:farblingToken"]).toMatch(/^[0-9a-f]{32}$/);

		// canvasNoise: false with rotateIdentity: true keeps canvas/WebGL/TextMetrics unfarbled
		const optCleanRot = await buildLaunchOptions(
			baseOpts({
				os: "windows",
				webglConfig: "nvidia",
				rotateIdentity: true,
				canvasNoise: false,
				locale: "en-US",
			}),
		);
		const cfgCleanRot = launchConfig(optCleanRot);
		expect(cfgCleanRot["canvas:farblingToken"]).toBeUndefined();
		expect(cfgCleanRot["webGl:farblingToken"]).toBeUndefined();
		expect(cfgCleanRot["fonts:metricToken"]).toBeUndefined();
		expect(cfgCleanRot["AudioContext:profileToken"]).toMatch(/^[0-9a-f]{32}$/);
		expect(cfgCleanRot["cpu:pinCores"]).toBe(true);

		const { identity: ctxClean } = await contextIdentity(optCleanRot);
		expect(ctxClean["canvas:farblingToken"]).toBeUndefined();
		expect(ctxClean["webGl:farblingToken"]).toBeUndefined();
		expect(ctxClean["fonts:metricToken"]).toBeUndefined();

		// nativeGpu: true + rotateIdentity: true on Windows host omits perturbation tokens
		stubHost("win", false, {
			host_cpu_count: 8,
			display: null,
			host_arch: "x64",
		});
		const optNatRot = await buildLaunchOptions(
			baseOpts({
				os: "windows",
				nativeGpu: true,
				rotateIdentity: true,
			}),
		);
		const cfgNatRot = launchConfig(optNatRot);
		expect(cfgNatRot["canvas:farblingToken"]).toBeUndefined();
		expect(cfgNatRot["webGl:farblingToken"]).toBeUndefined();
		expect(cfgNatRot["fonts:metricToken"]).toBeUndefined();
		expect(cfgNatRot["AudioContext:profileToken"]).toBeUndefined();
		expect(cfgNatRot["cpu:pinCores"]).toBe(true);

		stubHost("lin", false, {
			host_cpu_count: 8,
			display: null,
			host_arch: "x64",
		});
		await expect(
			buildLaunchOptions(baseOpts({ webglConfig: "voodoo3dfx" })),
		).rejects.toThrow(/webgl_config/);
	});

	it("delegates pinCpuCores to per-renderer 0080 and keeps SpareRenderer enabled", async () => {
		const { LAUNCHER_DISABLED_FEATURES } = await import("../src/switches.js");
		expect(LAUNCHER_DISABLED_FEATURES).not.toContain(
			"SpareRendererForSitePerProcess",
		);
		stubHost("win", false, {
			host_cpu_count: 16,
			display: null,
			host_arch: "x64",
		});
		const optPinned = await buildLaunchOptions(
			baseOpts({
				os: "windows",
				nativeGpu: true,
				pinCpuCores: true,
			}),
		);
		expect(launchConfig(optPinned)["cpu:pinCores"]).toBe(true);
	});
});

describe("Puppeteer integration", () => {
	let tmpDir: string;

	beforeEach(() => {
		tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cw-pptr-test-"));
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

	it("buildPuppeteerLaunchOptions translates proxy, extensions, userDataDir, and defaultViewport", async () => {
		const ext = makeExt(tmpDir, "ext");
		const profile = path.join(tmpDir, "profile");
		const opts = await buildPuppeteerLaunchOptions({
			executablePath: BUNDLE_EXE,
			excludeAddons: ["UBO"],
			os: "linux",
			headless: true,
			env: { ...HOST_ENV },
			proxy: "socks5://user:secret@127.0.0.1:1080",
			extensionPaths: [ext],
			userDataDir: profile,
		});

		expect(opts.executablePath).toBe(path.resolve(BUNDLE_EXE));
		expect(opts.defaultViewport).toBeNull();
		expect(opts.userDataDir).toBe(profile);
		expect(opts.args).toContain("--proxy-server=socks5://127.0.0.1:1080");
		expect(opts.args).toContain(`--load-extension=${path.resolve(ext)}`);
		expect(opts.args.some((a) => a.includes("secret"))).toBe(false);
		expect(launchConfig(opts)["proxy:socks5Credentials"]).toEqual({
			"127.0.0.1:1080": { username: "user", password: "secret" },
		});
	});

	it("launchPuppeteer wires HTTP proxy authentication on existing and new pages", async () => {
		const authCalls: any[] = [];
		const listeners: Record<string, (t: any) => Promise<void>> = {};
		const existingPage = {
			authenticate: async (creds: any) => authCalls.push(["existing", creds]),
		};
		const newPage = {
			authenticate: async (creds: any) => authCalls.push(["new", creds]),
		};
		const fakeBrowser = {
			pages: async () => [existingPage],
			on: (event: string, fn: any) => {
				listeners[event] = fn;
			},
			close: async () => {},
		};
		const launch = vi.fn(async () => fakeBrowser);

		const browser = await launchPuppeteer(
			{ launch },
			{
				executablePath: BUNDLE_EXE,
				excludeAddons: ["UBO"],
				os: "linux",
				headless: true,
				env: { ...HOST_ENV },
				proxy: "http://alice:pw@127.0.0.1:3128",
			},
		);

		expect(browser).toBe(fakeBrowser);
		expect(launch).toHaveBeenCalledTimes(1);
		expect(authCalls).toEqual([
			["existing", { username: "alice", password: "pw" }],
		]);
		await listeners.targetcreated({ page: async () => newPage });
		expect(authCalls).toEqual([
			["existing", { username: "alice", password: "pw" }],
			["new", { username: "alice", password: "pw" }],
		]);

		// Standalone helper works too.
		const extraAuth: any[] = [];
		await attachPuppeteerProxyAuth(
			{
				pages: async () => [
					{ authenticate: async (c: any) => extraAuth.push(c) },
				],
			},
			{ username: "u2", password: "p2" },
		);
		expect(extraAuth).toEqual([{ username: "u2", password: "p2" }]);
	});
});

describe("humanizeBrowser, actionability auto-wait, and per-call humanConfig", () => {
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

	function makeActionableBrowser() {
		const log: unknown[][] = [];
		const enabledSeq: boolean[] = [];
		const boxSeq: Array<{
			x: number;
			y: number;
			width: number;
			height: number;
		}> = [];

		class ActionableLocator {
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
			async waitFor(o: any) {
				log.push(["waitFor", this.selector, o?.state]);
			}
			async isEnabled() {
				log.push(["isEnabled", this.selector]);
				return enabledSeq.length ? (enabledSeq.shift() as boolean) : true;
			}
			async boundingBox() {
				log.push(["boundingBox", this.selector]);
				return boxSeq.length
					? boxSeq.shift()
					: { x: 100, y: 100, width: 80, height: 30 };
			}
			async click() {
				log.push(["raw_click", this.selector]);
			}
			async dblclick() {
				log.push(["raw_dblclick", this.selector]);
			}
			async hover() {
				log.push(["raw_hover", this.selector]);
			}
			async check() {}
			async uncheck() {}
			async fill(v: string) {
				log.push(["raw_fill", this.selector, v]);
			}
			async type(t: string) {
				log.push(["raw_type", this.selector, t]);
			}
			async pressSequentially(t: string) {
				log.push(["raw_pressSequentially", this.selector, t]);
			}
			async press(k: string) {
				log.push(["raw_press", this.selector, k]);
			}
			async scrollIntoViewIfNeeded() {
				log.push(["raw_scroll", this.selector]);
			}
			async selectText() {}
			async focus() {}
			async isChecked() {
				return false;
			}
			async evaluate(fn: any) {
				if (String(fn) === FRAME_ORIGIN) return null;
				if (fn === HIT_TEST_JS) return null;
				if (String(fn) === FILL_NEEDS_CLICK) return false;
				if (fn === SCROLL_PLAN_JS) {
					const box = { x: 100, y: 100, width: 80, height: 30 };
					return {
						inView: true,
						deltaY: 0,
						hoverX: 500,
						hoverY: 350,
						isPage: true,
						region: box,
						box,
						borders: [0, 0],
					};
				}
				return null;
			}
		}

		class FakeFrame {
			constructor(readonly owner: any) {}
			page() {
				return this.owner;
			}
			locator(s: string) {
				return this.owner.locator(s);
			}
			async click() {}
			async dblclick() {}
			async hover() {}
			async check() {}
			async uncheck() {}
			async fill() {}
			async type() {}
			async press() {}
		}

		const page: any = {
			_timeoutSettings: { timeout: () => ({ timeout: 5000 }) },
			mouse: {
				move: async (x: number, y: number) => log.push(["mouse.move", x, y]),
				down: async () => log.push(["mouse.down"]),
				up: async () => log.push(["mouse.up"]),
				wheel: async (dx: number, dy: number) =>
					log.push(["mouse.wheel", dx, dy]),
				click: async (x: number, y: number) => log.push(["mouse.click", x, y]),
				dblclick: async (x: number, y: number) =>
					log.push(["mouse.dblclick", x, y]),
			},
			keyboard: {
				down: async (k: string) => log.push(["keyboard.down", k]),
				up: async (k: string) => log.push(["keyboard.up", k]),
				insertText: async (t: string) => log.push(["keyboard.insertText", t]),
				type: async (t: string) => log.push(["keyboard.type", t]),
				press: async (k: string) => log.push(["keyboard.press", k]),
			},
			locator: (selector: string) => new ActionableLocator(page, selector),
			evaluate: async (fn: any) => {
				expect(String(fn)).toBe(VIEWPORT);
				return [1000, 700];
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
		const frame = new FakeFrame(page);
		page.mainFrame = () => frame;
		const ctx: any = {
			pages: () => [page],
			on: () => {},
		};
		page.context = () => ctx;
		const browser: any = {
			contexts: () => [ctx],
			newContext: async () => ctx,
			newPage: async () => page,
		};
		return { browser, page, log, enabledSeq, boxSeq };
	}

	it("waits for visible, enabled, and stable before clicking", async () => {
		const { browser, page, log, enabledSeq, boxSeq } = makeActionableBrowser();
		attach(browser, neuromotorAll({ seed: 42 }), "linux");
		enabledSeq.push(false, false, true);
		boxSeq.push(
			{ x: 50, y: 100, width: 80, height: 30 },
			{ x: 100, y: 100, width: 80, height: 30 },
			{ x: 100, y: 100, width: 80, height: 30 },
		);

		await page.locator("#btn").click();
		const kinds = log.map((e) => e[0]);
		expect(kinds).toContain("waitFor");
		expect(kinds.filter((k) => k === "isEnabled")).toHaveLength(3);
		expect(kinds.filter((k) => k === "boundingBox")).toHaveLength(3);
		expect(kinds.indexOf("waitFor")).toBeLessThan(kinds.indexOf("isEnabled"));
		expect(kinds.indexOf("isEnabled")).toBeLessThan(
			kinds.indexOf("boundingBox"),
		);
		expect(kinds.indexOf("boundingBox")).toBeLessThan(
			kinds.indexOf("mouse.down"),
		);
	});

	it("times out if element stays disabled and skips actionability on force or actionability: false", async () => {
		const { browser, page, log, enabledSeq } = makeActionableBrowser();
		attach(browser, neuromotorAll({ seed: 42 }), "linux");
		enabledSeq.push(...Array(50).fill(false));

		await expect(page.locator("#btn").click({ timeout: 100 })).rejects.toThrow(
			errors.TimeoutError,
		);

		log.length = 0;
		await page.locator("#btn").click({ force: true });
		expect(log.some((e) => e[0] === "waitFor")).toBe(false);

		log.length = 0;
		await page.locator("#btn").click({ humanConfig: { actionability: false } });
		expect(log.some((e) => e[0] === "waitFor")).toBe(false);
	});

	it("applies per-call humanConfig overrides and resets afterwards", async () => {
		const seenConfigs: any[] = [];
		const { browser, page, log } = makeActionableBrowser();
		attach(
			browser,
			{
				mouse: myuri({
					move: (_p, x, y, { play }) => {
						seenConfigs.push({ ...(currentHumanConfig() ?? {}) });
						return play([["move", x, y, 1]]);
					},
				}),
				keyboard: neuromotorKeyboard(60, 0),
				scroll: raw(),
				seed: 7,
			},
			"linux",
		);

		await page.mouse.move(100, 200, {
			humanConfig: { overshootProb: 0, durationScale: 0.5 },
		});
		expect(seenConfigs).toEqual([{ overshootProb: 0, durationScale: 0.5 }]);
		expect(currentHumanConfig()).toBeUndefined();

		log.length = 0;
		await page.locator("#btn").click({ humanConfig: false });
		expect(log).toContainEqual(["raw_click", "#btn"]);

		log.length = 0;
		await page.mouse.move(10, 20, { humanConfig: { mouse: raw() } });
		expect(log).toEqual([["mouse.move", 10, 20]]);
		expect(seenConfigs).toHaveLength(1);

		await page.mouse.move(30, 40);
		expect(seenConfigs).toHaveLength(2);
		expect(seenConfigs[1]).toEqual({});

		expect(() =>
			page.mouse.move(30, 40, { humanConfig: { unknownKey: 1 } }),
		).toThrow(ValueError);
	});

	it("humanizeBrowser auto-detects OS from attached launch options", async () => {
		const { browser, page, log } = makeActionableBrowser();
		const fakeOpts = {
			env: {
				CRIMSON_CONFIG_1: JSON.stringify({
					"navigator.userAgent":
						"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36",
				}),
			},
		};
		attachContextDefaults(browser, fakeOpts);
		humanizeBrowser(browser, neuromotorAll({ seed: 99 }));

		await page.mouse.move(250, 250);
		expect(log.filter((e) => e[0] === "mouse.move").length).toBeGreaterThan(1);
	});
});
