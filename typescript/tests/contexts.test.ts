/**
 * Crimson()/NewBrowser()/NewContext() against a fake Playwright browser
 * type: what is launched, and the defaults every context gets. Twin of
 * python/tests/test_contexts.py and the launch-path tests of
 * test_launch_options.py that the goldens cannot hold.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	IncoherentIdentity,
	InvalidIP,
	NonChromeFingerprint,
	NotImplementedError,
	UnknownIPLocation,
	ValueError,
} from "../src/exceptions.js";
import { Screen } from "../src/fingerprints.js";
import { MODEL } from "./fpgen-setup.js";
import {
	BUNDLE_EXE,
	configOf,
	HOME,
	quietly,
	restoreDeps,
	stubHost,
	utils,
	warnings,
} from "./launch-host.js";

const { NewBrowser, NewContext } = await import("../src/sync_api.js");
const { VirtualDisplay } = await import("camoucore/virtdisplay.js");
const { PRODUCT } = await import("../src/product.js");

class FakeBrowser {
	closed = false;
	calls: Array<[string, any]> = [];
	identities: any[] = [];
	contexts() {
		return [];
	}
	on() {}
	async newContext(options?: any) {
		this.calls.push(["newContext", options]);
		return { pages: () => [], on() {} };
	}
	/** Lists a context per newContext() and records the identities set. */
	async newBrowserCDPSession() {
		return {
			send: async (method: string, params?: any) => {
				if (method === "Target.getBrowserContexts") {
					return {
						browserContextIds: this.calls
							.filter(([name]) => name === "newContext")
							.map((_, i) => `ctx${i}`),
					};
				}
				expect(method).toBe("Target.setBrowserContextIdentity");
				this.identities.push(params);
				return {};
			},
			detach: async () => undefined,
		};
	}
	async newPage(options?: any) {
		this.calls.push(["newPage", options]);
		return {};
	}
	async close() {
		this.closed = true;
	}
}

class FakeBrowserType {
	launches: any[] = [];
	persistent: Array<[string, any]> = [];
	browser = new FakeBrowser();
	fail: Error | null = null;
	async launch(options: any) {
		if (this.fail) throw this.fail;
		this.launches.push(options);
		return this.browser;
	}
	async launchPersistentContext(userDataDir: string, options: any) {
		this.persistent.push([userDataDir, options]);
		return { pages: () => [], on() {}, close: async () => undefined };
	}
}

const base = () => ({
	os: "linux",
	headless: true,
	executable_path: BUNDLE_EXE,
	exclude_addons: ["UBO" as const],
	env: { HOME },
});

beforeEach(() => {
	fs.mkdirSync(path.dirname(BUNDLE_EXE), { recursive: true });
	if (!fs.existsSync(BUNDLE_EXE))
		fs.writeFileSync(BUNDLE_EXE, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
	stubHost("lin");
});

afterEach(() => {
	restoreDeps();
	vi.restoreAllMocks();
});

describe.skipIf(!MODEL.ok)("NewBrowser", () => {
	it("launches Chromium with the launch options", async () => {
		const type = new FakeBrowserType();
		const browser = await NewBrowser(type as any, base());
		expect(browser).toBe(type.browser);
		const [launched] = type.launches;
		expect(launched.executablePath).toBe(BUNDLE_EXE);
		expect(launched.headless).toBe(true);
		expect(Object.keys(launched.env)).toContain("CRIMSON_CONFIG_1");
		expect(launched).not.toHaveProperty("firefoxUserPrefs");
	});

	it("accepts the Playwright object as Python does", async () => {
		const type = new FakeBrowserType();
		await NewBrowser({ chromium: type } as any, base());
		expect(type.launches).toHaveLength(1);
	});

	it("launches from_options as given", async () => {
		const type = new FakeBrowserType();
		const options = await utils.launchOptions(base());
		await NewBrowser(type as any, { from_options: options });
		expect(type.launches).toEqual([options]);
	});

	it("gives every context the real window and the host's media features", async () => {
		const type = new FakeBrowserType();
		const browser = await NewBrowser(type as any, base());
		await browser.newContext();
		await browser.newPage({ viewport: { width: 800, height: 600 } });
		await browser.newContext({ colorScheme: "dark" });
		const [[, first], [, second], [, third]] = type.browser.calls;
		expect(first).toEqual({ viewport: null, ...utils.STOCK_MEDIA_DEFAULTS });
		// A caller's viewport wins.
		expect(second.viewport).toEqual({ width: 800, height: 600 });
		expect(third.colorScheme).toBe("dark");
		expect(third.reducedMotion).toBeNull();
	});

	it("grants the launch's geolocation to every context", async () => {
		const type = new FakeBrowserType();
		const browser = await NewBrowser(type as any, {
			...base(),
			geoip: "198.51.100.4",
		});
		await browser.newContext({ permissions: ["notifications"] });
		const [[, options]] = type.browser.calls;
		expect(options.geolocation).toEqual({
			latitude: 52.5244,
			longitude: 13.4105,
			accuracy: 25.5,
		});
		expect(options.permissions).toEqual(["notifications", "geolocation"]);
	});

	it("puts the defaults in a persistent context's launch", async () => {
		const type = new FakeBrowserType();
		await NewBrowser(type as any, {
			...base(),
			persistent_context: true,
			user_data_dir: "/profile",
		});
		expect(type.launches).toEqual([]);
		const [[userDataDir, options]] = type.persistent;
		expect(userDataDir).toBe("/profile");
		expect(options.viewport).toBeNull();
		expect(options.colorScheme).toBeNull();
		expect(options).not.toHaveProperty("user_data_dir");
	});

	it("refuses user_data_dir without persistent_context, as Playwright-Python does", async () => {
		const type = new FakeBrowserType();
		await expect(
			NewBrowser(type as any, { ...base(), user_data_dir: "/profile" }),
		).rejects.toThrow(/unexpected keyword argument 'user_data_dir'/);
	});

	it("warns for a context option that changes the identity", async () => {
		const type = new FakeBrowserType();
		const browser = await NewBrowser(type as any, base());
		const { warnings: caught } = await warnings.recordWarnings(() =>
			browser.newContext({ userAgent: "x" }),
		);
		expect(caught.map((w) => w.category)).toEqual(["LeakWarning"]);
		expect(caught[0].message).toContain("userAgent= cannot be set per context");
	});

	it("warns that addons on a non-persistent launch will not run", async () => {
		const type = new FakeBrowserType();
		const addon = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-addon-"));
		fs.writeFileSync(path.join(addon, "manifest.json"), "{}");
		const { warnings: caught } = await warnings.recordWarnings(() =>
			NewBrowser(type as any, { ...base(), addons: [addon] }),
		);
		expect(
			caught.some(
				(w) =>
					w.category === "RuntimeWarning" &&
					w.message.includes("persistent_context=True"),
			),
		).toBe(true);
		expect(
			type.launches[0].args.some((arg: string) =>
				arg.startsWith(`--load-extension=${addon}`),
			),
		).toBe(true);
	});

	it("starts a display for headless='virtual', launches headed, and tears it down", async () => {
		const startedAt: [number, number][] = [];
		const get = vi
			.spyOn(VirtualDisplay.prototype, "get")
			.mockImplementation(async function (
				this: InstanceType<typeof VirtualDisplay>,
			) {
				startedAt.push(this.size);
				return ":88";
			});
		const kill = vi
			.spyOn(VirtualDisplay.prototype, "kill")
			.mockImplementation(() => undefined);
		const type = new FakeBrowserType();
		const browser = await NewBrowser(type as any, {
			...base(),
			headless: "virtual",
			env: { HOME, WAYLAND_DISPLAY: "wayland-0" },
		});
		expect(get).toHaveBeenCalledOnce();
		const [launched] = type.launches;
		expect(launched.headless).toBe(false);
		expect(launched.env.DISPLAY).toBe(":88");
		expect(launched.env).not.toHaveProperty("WAYLAND_DISPLAY");
		expect(launched.args[0]).not.toBe("--ozone-platform=x11");
		expect(launched.args).toContain("--ozone-platform=x11");
		// The window renders at the identity's ratio, so the display is the
		// claimed screen in device pixels.
		const config = configOf(launched);
		const dpr = config["window.devicePixelRatio"];
		expect(startedAt).toEqual([
			[
				Math.ceil(config["screen.width"] * dpr),
				Math.ceil(config["screen.height"] * dpr),
			],
		]);
		await browser.close();
		expect(kill).toHaveBeenCalled();
	});

	it("kills the display when the launch fails", async () => {
		vi.spyOn(VirtualDisplay.prototype, "get").mockResolvedValue(":88");
		const kill = vi
			.spyOn(VirtualDisplay.prototype, "kill")
			.mockImplementation(() => undefined);
		const type = new FakeBrowserType();
		type.fail = new Error("no browser");
		await expect(
			NewBrowser(type as any, { ...base(), headless: "virtual" }),
		).rejects.toThrow("no browser");
		expect(kill).toHaveBeenCalled();
		kill.mockClear();
		await expect(
			NewBrowser(type as any, { ...base(), headless: "virtual", os: "macos" }),
		).rejects.toThrow(/macos/);
		expect(kill).toHaveBeenCalled();
	});

	it("refuses gpu options without virtual-gpu", async () => {
		await expect(
			NewBrowser(new FakeBrowserType() as any, { ...base(), gpu: "0" }),
		).rejects.toThrow(ValueError);
	});
});

/** A browser launched with a Berlin identity. */
async function berlin(): Promise<FakeBrowser> {
	const type = new FakeBrowserType();
	vi.spyOn(warnings.LeakWarning, "warn").mockImplementation(() => {});
	await NewBrowser(type as any, {
		...base(),
		locale: "de-DE",
		config: { timezone: "Europe/Berlin" },
	});
	vi.restoreAllMocks();
	return type.browser;
}

const identityOf = (params: any) => JSON.parse(params.identity);

describe.skipIf(!MODEL.ok)("NewContext", () => {
	it.each([
		["userAgent", "x"],
		["screen", { width: 1, height: 1 }],
		["deviceScaleFactor", 2],
		["isMobile", true],
		["hasTouch", true],
	])("refuses %s, which its pages would contradict", async (option, value) => {
		const browser = await berlin();
		await expect(
			NewContext(browser as any, { [option]: value }),
		).rejects.toThrow(IncoherentIdentity);
		await expect(
			NewContext(browser as any, { [option]: value }),
		).rejects.toThrow(`${option}= cannot be set per context`);
		expect(browser.calls).toEqual([]);
	});

	it.each([
		"preset",
		"ff_version",
		"chrome_version",
	])("runs the browser's own build, so refuses %s", async (option) => {
		const error = await NewContext((await berlin()) as any, {
			[option]: "x",
		}).catch((e) => e);
		expect(error).toBeInstanceOf(NotImplementedError);
		expect(error.message).toContain(`NewContext(${option}=)`);
	});

	it("draws a machine of its own on the browser's screen", async () => {
		const browser = await berlin();
		const launch = utils.launchConfig(utils.launchOptionsOf(browser));
		// Each context's draws carry its own memory, so an identity copied from
		// the launch or another context shows. Comparing two draws would not:
		// pinned to the browser's screen, cores and GPU, fpgen may have one
		// machine to draw.
		const generate = utils.utilsDeps.generateFingerprint;
		const memory: number[] = [];
		utils.utilsDeps.generateFingerprint = ((options: any) => {
			const fingerprint = structuredClone(generate(options));
			fingerprint.navigator.deviceMemory = memory.at(-1);
			return fingerprint;
		}) as any;
		for (const each of [4, 8]) {
			memory.push(each);
			await NewContext(browser as any);
		}

		const [first, second] = browser.identities;
		expect([first.browserContextId, second.browserContextId]).toEqual([
			"ctx0",
			"ctx1",
		]);
		const identities = [identityOf(first), identityOf(second)];
		expect(identities.map((i) => i["navigator.deviceMemory"])).toEqual(memory);
		for (const identity of identities) {
			// One browser process has one window, screen and core count.
			for (const [key, value] of Object.entries(launch)) {
				if (
					key.startsWith("screen.") ||
					key.startsWith("window.") ||
					key === "navigator.hardwareConcurrency"
				)
					expect(identity[key]).toEqual(value);
			}
			// Unproxied, it leaves from the browser's address: the browser's place.
			expect(identity.timezone).toBe("Europe/Berlin");
			expect(identity).not.toHaveProperty("navigator.languages");
		}
		const languages = utils.launchLanguages(utils.launchOptionsOf(browser));
		expect(first.languages).toEqual(languages);
		expect(second.languages).toEqual(languages);
		expect(browser.calls[0][1].viewport).toBeNull();
	});

	it("takes a locale and timezone into its identity", async () => {
		const browser = await berlin();
		await NewContext(browser as any, {
			locale: "fr-FR",
			timezoneId: "Europe/Paris",
		});
		const [params] = browser.identities;
		expect(identityOf(params).timezone).toBe("Europe/Paris");
		expect(params.languages[0]).toBe("fr-FR");
		// Playwright's own emulation would answer in the page only, not its workers.
		expect(browser.calls[0][1]).not.toHaveProperty("locale");
		expect(browser.calls[0][1]).not.toHaveProperty("timezoneId");
	});

	it("keeps the browser's OS", async () => {
		const browser = await berlin();
		await expect(NewContext(browser as any, { os: "windows" })).rejects.toThrow(
			"launched as 'linux'",
		);
		expect(browser.calls).toEqual([]);
	});

	it("refuses localStorage it would write from a page", async () => {
		const browser = await berlin();
		const storageState = {
			cookies: [],
			origins: [{ origin: "https://example.com", localStorage: [] }],
		};
		await expect(NewContext(browser as any, { storageState })).rejects.toThrow(
			"localStorage",
		);
		expect(browser.calls).toEqual([]);
	});

	it("refuses to guess between two new contexts", () => {
		expect(() =>
			utils.createdContextId(
				{ browserContextIds: ["a"] },
				{ browserContextIds: ["a", "b", "c"] },
			),
		).toThrow("found 2");
	});

	it("needs a Crimson browser", async () => {
		await expect(NewContext(new FakeBrowser() as any)).rejects.toThrow(
			"NewBrowser",
		);
	});
});

describe.skipIf(!MODEL.ok)("NewContext behind a proxy", () => {
	const proxy = {
		server: "http://203.0.113.5:1",
		username: "u",
		password: "p",
	};
	let lookedUp: Array<string | undefined>;
	beforeEach(() => {
		lookedUp = [];
		utils.utilsDeps.geoipAllowed = () => undefined;
		utils.utilsDeps.publicIp = (async (p?: string) => {
			lookedUp.push(p);
			return "198.51.100.7";
		}) as any;
		utils.utilsDeps.getGeolocation = (async () => ({
			longitude: 139.7,
			latitude: 35.7,
			timezone: "Asia/Tokyo",
			asConfig: () => ({
				"geolocation:latitude": 35.7,
				"geolocation:longitude": 139.7,
				timezone: "Asia/Tokyo",
				"locale:language": "ja",
				"locale:region": "JP",
			}),
		})) as any;
	});

	it("is placed where the proxy exits", async () => {
		// Otherwise the context keeps the launch's place beside the proxy's IP.
		const browser = await berlin();
		await NewContext(browser as any, { proxy });
		await NewContext(browser as any, { proxy, timezoneId: "Asia/Osaka" });
		expect(lookedUp).toEqual(Array(2).fill("http://u:p@203.0.113.5:1"));
		const [tokyo, osaka] = browser.identities;
		for (const [params, timezone] of [
			[tokyo, "Asia/Tokyo"],
			[osaka, "Asia/Osaka"],
		]) {
			const identity = identityOf(params);
			expect(identity.timezone).toBe(timezone);
			expect(identity["webrtc:ipv4"]).toBe("198.51.100.7");
			expect(params.languages[0]).toBe("ja-JP");
		}
		for (const [, options] of browser.calls) {
			expect(options.proxy).toEqual(proxy);
			expect(options.geolocation).toEqual({ latitude: 35.7, longitude: 139.7 });
			expect(options.permissions).toContain("geolocation");
		}
	});

	it("throws when the exit lookup fails", async () => {
		utils.utilsDeps.publicIp = (async () => {
			throw new InvalidIP("Failed to get IP address");
		}) as any;
		const browser = await berlin();
		await expect(NewContext(browser as any, { proxy })).rejects.toThrow(
			InvalidIP,
		);
		expect(browser.calls).toEqual([]);
	});
});

describe.skipIf(!MODEL.ok)("launchOptions", () => {
	it("takes WebRTC off UDP only with block_webrtc", async () => {
		// A proxied context's UDP goes through the proxy already (0031); the
		// policy would leave a page no UDP at all, which a machine at the exit has.
		const policy = "--force-webrtc-ip-handling-policy=disable_non_proxied_udp";
		const proxy = { server: "http://127.0.0.1:8080" };
		expect(
			(await utils.launchOptions({ ...base(), proxy })).args,
		).not.toContain(policy);
		expect((await utils.launchOptions(base())).args).not.toContain(policy);
		expect(
			(await utils.launchOptions({ ...base(), proxy, block_webrtc: true }))
				.args,
		).toContain(policy);
	});

	it("does not write to the caller's objects", async () => {
		const config = { timezone: "Europe/Berlin" };
		const args = ["--foo"];
		const env = { HOME: "/tmp" };
		await utils.launchOptions({
			...base(),
			config,
			args,
			env,
			i_know_what_im_doing: true,
		});
		expect([config, args, env]).toEqual([
			{ timezone: "Europe/Berlin" },
			["--foo"],
			{ HOME: "/tmp" },
		]);
	});

	it("takes the binary from CRIMSON_EXECUTABLE_PATH", async () => {
		utils.utilsDeps.environ = () => ({
			CRIMSON_EXECUTABLE_PATH: ` ${BUNDLE_EXE} `,
		});
		const { executable_path: _path, ...options } = base();
		const launch = await utils.launchOptions(options);
		expect(launch.executablePath).toBe(BUNDLE_EXE);
		await expect(
			utils.launchOptions({ ...options, browser: "official/alpha.1" }),
		).rejects.toThrow(/CRIMSON_EXECUTABLE_PATH names a binary too/);
	});

	it("uses the installed browser when none is named, installing it first", async () => {
		const order: string[] = [];
		utils.utilsDeps.ensureCrimsonInstalled = (async () => {
			order.push("install");
		}) as any;
		utils.utilsDeps.launchPath = (() => {
			order.push("path");
			return BUNDLE_EXE;
		}) as any;
		const { executable_path: _path, ...options } = base();
		const launch = await utils.launchOptions(options);
		expect(order).toEqual(["install", "path"]);
		expect(launch.executablePath).toBe(BUNDLE_EXE);
	});

	it("keeps a fixed window when a zoomed ratio is repaired", async () => {
		// The repair rescales the record's CSS sizes to the display's scale; the
		// caller's window is not the record's and stays as asked.
		// A screen the asked window fits, as in the Python twin: a smaller one
		// rightly clamps it.
		const drawn = await utils.drawFingerprint(
			"windows",
			new Screen({ minWidth: 1920, minHeight: 1080 }),
			null,
			null,
		);
		const fingerprint = {
			...drawn,
			window: { ...drawn.window, devicePixelRatio: 1.1 },
		};
		const launch = await quietly(() =>
			utils.launchOptions({
				...base(),
				os: undefined,
				fingerprint,
				window: [1200, 800],
			}),
		);
		expect(configOf(launch)["window.devicePixelRatio"]).toBe(1);
		expect(launch.args).toContain("--window-size=1200,800");
	});

	it("always sends the voices, so the host's never show", async () => {
		// Patch 0012 shows the host's voices when the key is absent: a record
		// without voices, and a caller's user agent (no draw), must still send it.
		const fingerprint = {
			...(await utils.drawFingerprint("windows", null, null, null)),
			voices: [],
		};
		const drawn = await quietly(() =>
			utils.launchOptions({ ...base(), os: undefined, fingerprint }),
		);
		expect(configOf(drawn).voices).toEqual([]);
		const ua =
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36";
		const caller = await quietly(() =>
			utils.launchOptions({
				...base(),
				os: undefined,
				config: { "navigator.userAgent": ua },
			}),
		);
		expect(configOf(caller).voices).toEqual([]);
	});

	it("uses a passed fingerprint, and refuses one from another browser", async () => {
		// The launcher's own draw: a raw fpgen record may have a software GPU,
		// which a passed fingerprint is refused for.
		const fingerprint = await utils.drawFingerprint(
			"windows",
			null,
			null,
			null,
		);
		const launch = await quietly(() =>
			utils.launchOptions({ ...base(), os: undefined, fingerprint }),
		);
		const config = configOf(launch);
		expect(config["screen.width"]).toBeGreaterThan(0);
		expect(config["webGl:renderer"]).toBe(fingerprint.gpu.renderer);
		expect(utils.launchOs(launch)).toBe("windows");

		for (const badUa of [
			"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 GLS/100.10.9939.100",
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 YaBrowser/25.12.0.0 Safari/537.36",
		]) {
			const error = await utils
				.launchOptions({
					...base(),
					fingerprint: { navigator: { userAgent: badUa } },
				})
				.catch((e) => e);
			expect(error).toBeInstanceOf(NonChromeFingerprint);
		}
		await expect(
			utils.launchOptions({
				...base(),
				fingerprint,
				webgl_config: ["a", "b"],
			}),
		).rejects.toThrow(/cannot be combined with `fingerprint`/);
	});

	it("skips Chromium-fork draws like Avast GLS and refuses fork UAs in config", async () => {
		const real = await utils.drawFingerprint("windows", null, null, null);
		const avast = {
			...real,
			navigator: {
				...real.navigator,
				userAgent:
					"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 GLS/100.10.9939.100",
			},
		};
		const prevGen = utils.utilsDeps.generateFingerprint;
		let idx = 0;
		utils.utilsDeps.generateFingerprint = () => (idx++ === 0 ? avast : real);
		try {
			const drawn = await utils.drawFingerprint("windows", null, null, null);
			expect(drawn.navigator.userAgent).not.toContain("GLS/");
		} finally {
			utils.utilsDeps.generateFingerprint = prevGen;
		}
		const avastUa =
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36 GLS/100.10.9939.100";
		const err = await quietly(() =>
			utils.launchOptions({
				...base(),
				os: "windows",
				config: { "navigator.userAgent": avastUa },
			}),
		).catch((e) => e);
		expect(err).toBeInstanceOf(IncoherentIdentity);
		expect(err.message).toContain("GLS/100.10.9939.100");
	});

	it("reports the host's core count unless pinned", async () => {
		const cores = async (pin: boolean) =>
			configOf(await utils.launchOptions({ ...base(), pin_cpu_cores: pin }))[
				"navigator.hardwareConcurrency"
			];
		expect(await cores(false)).toBe(16);
		utils.utilsDeps.hostCpu = () => ({ cpuCount: 6, canPinHost: true });
		expect(await cores(false)).toBe(6);
		expect(await cores(true)).toBeLessThanOrEqual(6);
	});

	it("claims the host's GPU on the host's OS and does not farble", async () => {
		const gpu = utils.utilsDeps.chromeGpus("linux")[0];
		utils.utilsDeps.hostGpu = async () => gpu;
		const { result, warnings: caught } = await warnings.recordWarnings(() =>
			utils.launchOptions(base()),
		);
		const config = configOf(result as any);
		expect([config["webGl:vendor"], config["webGl:renderer"]]).toEqual(gpu);
		expect(config).not.toHaveProperty("canvas:farblingToken");
		expect(caught.filter((w) => w.message.includes("farbled"))).toEqual([]);

		const { identity } = await utils.contextIdentity(result as any, {
			locale: "en-US",
		});
		expect([identity["webGl:vendor"], identity["webGl:renderer"]]).toEqual(gpu);
		expect(identity).not.toHaveProperty("canvas:farblingToken");
		const other = utils.utilsDeps
			.chromeGpus("linux")
			.find(([v, r]) => v !== gpu[0] || r !== gpu[1]) as [string, string];
		const claimed = (
			await utils.contextIdentity(result as any, {
				locale: "en-US",
				webgl_config: other,
			})
		).identity;
		expect([claimed["webGl:vendor"], claimed["webGl:renderer"]]).toEqual(other);
		expect(claimed).not.toHaveProperty("canvas:farblingToken");
	});

	it("draws a context on a launch screen no recorded machine has", async () => {
		// A launch screen rescaled from a zoomed ratio is no record's.
		const launch = await quietly(() => utils.launchOptions(base()));
		const draw = utils.utilsDeps.generateFingerprint;
		utils.utilsDeps.generateFingerprint = (options: any) => {
			if (options.screen) throw new ValueError("impossible with constraint");
			return draw(options);
		};
		const { identity } = await utils.contextIdentity(launch as any, {
			locale: "en-US",
		});
		const launched = configOf(launch);
		for (const [key, value] of Object.entries(launched)) {
			if (key.startsWith("screen.") || key.startsWith("window."))
				expect(identity[key]).toEqual(value);
		}
	});

	it("draws an unfarbled browser's context when no machine has its GPU beside its screen", async () => {
		const launch = await quietly(() => utils.launchOptions(base()));
		const config = configOf(launch);
		const other = utils.utilsDeps
			.chromeGpus("linux")
			.find(
				([v, r]) =>
					v !== config["webGl:vendor"] || r !== config["webGl:renderer"],
			) as [string, string];
		const draw = utils.utilsDeps.generateFingerprint;
		utils.utilsDeps.generateFingerprint = (options: any) => {
			if (!options.gpu({ vendor: other[0], renderer: other[1] }))
				throw new ValueError("impossible with constraint");
			return draw(options);
		};
		const { identity } = await utils.contextIdentity(launch as any, {
			locale: "en-US",
		});
		expect(identity).not.toHaveProperty("canvas:farblingToken");
	});

	it("farbles another OS only, never the host's OS", async () => {
		utils.utilsDeps.farblingToken = () => "ab".repeat(16);
		const token = async (options: Record<string, any>) => {
			const { result, warnings: caught } = await warnings.recordWarnings(() =>
				utils.launchOptions({ ...base(), ...options }),
			);
			const value = configOf(result as any)["canvas:farblingToken"];
			expect(caught.some((w) => w.message.includes("farbled"))).toBe(
				value !== undefined,
			);
			return value;
		};
		utils.utilsDeps.hostGpu = async () =>
			utils.utilsDeps.chromeGpus("linux")[0];
		expect(await token({ os: "windows" })).toBe("ab".repeat(16));
		// A farbled canvas is caught client-side; a hash from another GPU needs a database.
		utils.utilsDeps.hostGpu = async () => [
			"Example",
			"ANGLE (Example, unrecorded GPU)",
		];
		expect(await token({})).toBeUndefined();
		const intel = utils.utilsDeps
			.chromeGpus("linux")
			.sort()
			.find(([, r]) => r.includes("Intel")) as [string, string];
		utils.utilsDeps.hostGpu = async () => intel;
		expect(await token({ cpu: { manufacturer: "amd" } })).toBeUndefined();
		utils.utilsDeps.hostGpu = async () => {
			throw new Error("probed before the display started");
		};
		const display = new VirtualDisplay(PRODUCT);
		display.get = async () => ":99";
		expect(
			await token({ headless: false, virtual_display: display }),
		).toBeUndefined();
	});

	it("canvas_noise forces farbling either way without a probe", async () => {
		utils.utilsDeps.hostGpu = async () => {
			throw new Error("probed the host GPU");
		};
		for (const canvas_noise of [true, false]) {
			const config = configOf(
				await quietly(() => utils.launchOptions({ ...base(), canvas_noise })),
			);
			expect("canvas:farblingToken" in config).toBe(canvas_noise);
		}
	});

	it("warns when an ARM host launches an x86 identity", async () => {
		for (const [arch, cpu, warns] of [
			["arm64", { manufacturer: "intel" }, true],
			["arm64", { arch: "arm" }, false],
			["x64", { manufacturer: "amd" }, false],
		] as const) {
			utils.utilsDeps.hostArch = () => arch;
			const warn = vi
				.spyOn(warnings.LeakWarning, "warn")
				.mockImplementation(() => {});
			await utils.launchOptions({ ...base(), os: "windows", cpu });
			expect(
				warn.mock.calls.some(
					([m]) => m === warnings.loadWarnings().x86_identity_on_arm,
				),
			).toBe(warns);
			warn.mockRestore();
		}
	});

	it("gives each context of a farbled browser its own token", async () => {
		let drawn = 0;
		utils.utilsDeps.farblingToken = () => String(drawn++).padStart(32, "0");
		const launch = await quietly(() =>
			utils.launchOptions({ ...base(), canvas_noise: true }),
		);
		const tokens = new Set<string>();
		for (let i = 0; i < 2; i++) {
			const { identity } = await quietly(() =>
				utils.contextIdentity(launch, { locale: "en-US" }),
			);
			tokens.add(identity["canvas:farblingToken"]);
		}
		expect(tokens.size).toBe(2);
		expect(tokens.has(configOf(launch)["canvas:farblingToken"])).toBe(false);
	});

	it("writes chromium_prefs into the profile", async () => {
		const profile = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-prefs-"));
		fs.mkdirSync(path.join(profile, "Default"));
		fs.writeFileSync(
			path.join(profile, "Default", "Preferences"),
			JSON.stringify({ profile: { name: "kept" }, other: 1 }),
		);
		const launch = await utils.launchOptions({
			...base(),
			user_data_dir: profile,
			chromium_prefs: {
				credentials_enable_service: false,
				"profile.default_content_setting_values.notifications": 2,
			},
		});
		expect(launch.user_data_dir).toBe(profile);
		expect(
			JSON.parse(
				fs.readFileSync(path.join(profile, "Default", "Preferences"), "utf-8"),
			),
		).toEqual({
			profile: {
				name: "kept",
				default_content_setting_values: { notifications: 2 },
			},
			other: 1,
			credentials_enable_service: false,
		});
	});
});

describe.skipIf(!MODEL.ok)("geoip without a proxy", () => {
	const BERLIN = { timezone: "Europe/Berlin", "locale:region": "DE" };
	const AMSTERDAM = { timezone: "Europe/Amsterdam", "locale:region": "NL" };
	let places: Record<string, Record<string, string>>;
	let ipv6: string | null;
	beforeEach(() => {
		places = { "203.0.113.5": BERLIN };
		ipv6 = null;
		utils.utilsDeps.geoipAllowed = () => undefined;
		utils.utilsDeps.publicIpv6 = async () => ipv6;
		utils.utilsDeps.getGeolocation = (async (ip: string) => {
			if (!(ip in places)) throw new UnknownIPLocation(ip);
			return {
				latitude: 52.5,
				longitude: 13.4,
				asConfig: () => ({ ...places[ip] }),
			};
		}) as any;
	});
	const launch = async (extra: Record<string, unknown> = {}) =>
		configOf(
			await utils.launchOptions({ ...base(), geoip: "203.0.113.5", ...extra }),
		);

	it("is an IPv4-only network on a host without IPv6", async () => {
		expect((await launch())["network:ipv4Only"]).toBe(true);
	});

	it("keeps IPv6 that geolocates with the identity", async () => {
		ipv6 = "2001:db8::5";
		places[ipv6] = BERLIN;
		expect(await launch()).not.toHaveProperty("network:ipv4Only");
	});

	it("turns off IPv6 that geolocates elsewhere, and warns", async () => {
		// An IPv4-only VPN: sites with an IPv6 address would see the host's own.
		ipv6 = "2001:db8::5";
		places[ipv6] = AMSTERDAM;
		const warn = vi.spyOn(warnings.LeakWarning, "warn");
		expect((await launch())["network:ipv4Only"]).toBe(true);
		expect(warn).toHaveBeenCalledWith(
			warnings.loadWarnings().ipv6_elsewhere,
			false,
		);
	});

	it("leaves IPv6 alone behind a proxy", async () => {
		utils.utilsDeps.publicIpv6 = async () => {
			throw new Error("looked up the host IPv6 behind a proxy");
		};
		vi.spyOn(warnings.LeakWarning, "warn").mockImplementation(() => {});
		const config = await launch({ proxy: { server: "http://203.0.113.9:1" } });
		expect(config).not.toHaveProperty("network:ipv4Only");
	});

	it("gives WebRTC the exit's address behind a proxy", async () => {
		// A machine at the exit: its one adapter has the exit's address (0031).
		const proxy = { server: "socks5://203.0.113.9:1" };
		vi.spyOn(warnings.LeakWarning, "warn").mockImplementation(() => {});
		expect((await launch({ proxy }))["webrtc:ipv4"]).toBe("203.0.113.5");
		expect(await launch()).not.toHaveProperty("webrtc:ipv4");
		expect(await launch({ proxy, block_webrtc: true })).not.toHaveProperty(
			"webrtc:ipv4",
		);
	});
});

describe.skipIf(!MODEL.ok)("drawFingerprint", () => {
	it("draws a Mac that Apple made", async () => {
		const real = await utils.drawFingerprint("macos", null, null, null);
		const apple =
			"ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)";
		const record = (cores: number) => ({
			...real,
			gpu: { ...real.gpu, renderer: apple },
			webgl: { ...real.webgl, renderer: apple },
			webgl2: { ...real.webgl2, renderer: apple },
			navigator: { ...real.navigator, hardwareConcurrency: cores },
		});
		const draws = [record(5), record(10)];
		utils.utilsDeps.generateFingerprint = (() => draws.shift()) as any;
		const drawn = await utils.drawFingerprint("macos", null, null, null);
		expect(drawn.navigator.hardwareConcurrency).toBe(10);
	});

	it("draws a GPU with its own WebGL readout", async () => {
		// Without one the identity has no device limits for its renderer, and
		// the page reads the host's.
		const real = await utils.drawFingerprint("windows", null, null, null);
		const draws = [{ ...real, webgl2: "unsupported" }, real];
		utils.utilsDeps.generateFingerprint = (() => draws.shift()) as any;
		expect(await utils.drawFingerprint("windows", null, null, null)).toBe(real);
	});

	it("draws no machine whose WebGL was not recorded", async () => {
		// fpgen keeps devices whose WebGL collection failed; an identity drawn
		// from one would claim a GPU with no limits behind it.
		const real = await utils.drawFingerprint("linux", null, null, null);
		const failed = {
			...real,
			webgl: "Failed Collecting: TypeError",
			webgl2: "Failed Collecting: TypeError",
		};
		const draws = [failed, real];
		utils.utilsDeps.generateFingerprint = (() => draws.shift()) as any;
		expect(await utils.drawFingerprint("linux", null, null, null)).toBe(real);
	});

	it("draws a machine in the identity's language", async () => {
		// A machine's voices and fonts follow the language its OS was installed in.
		const real = await utils.drawFingerprint("windows", null, null, null);
		const asked: unknown[] = [];
		utils.utilsDeps.generateFingerprint = ((conditions: any) => {
			asked.push(conditions.languages);
			return real;
		}) as any;
		await utils.launchOptions({ ...base(), os: "windows", locale: "de-DE" });
		const speaks = asked[0] as (value: unknown) => boolean;
		expect(speaks(["de-de", "de"])).toBe(true);
		expect(speaks(["en-us", "de"])).toBe(false);
	});

	it("draws another machine for a language fpgen never recorded", async () => {
		const real = await utils.drawFingerprint("windows", null, null, null);
		utils.utilsDeps.generateFingerprint = ((conditions: any) => {
			// fpgen's sampler, on a pairing it never recorded
			if ("languages" in conditions) throw new TypeError("length");
			return real;
		}) as any;
		expect(
			await utils.drawFingerprint("windows", null, null, null, "ja-JP"),
		).toBe(real);
	});
});
