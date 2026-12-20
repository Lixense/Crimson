/**
 * Drop-in Selenium WebDriver integration for Crimson (TypeScript twin of
 * `python/src/crimson/selenium.py`).
 *
 * Reuses `launchOptions()` so Selenium's `ChromeDriver` launches Crimson with
 * the full `CRIMSON_CONFIG_n` (or `CRIMSON_CONFIG_SEALED_n`) identity, native
 * SOCKS5 RFC 1929 auth, `geoip`, `extensionPaths`, Widevine provisioning, and
 * background Ed25519 lease heartbeats — with zero hard dependency on
 * `selenium-webdriver`.
 */

import type { ProxyConfig } from "camoucore/ip.js";
import type { VirtualDisplay } from "camoucore/virtdisplay.js";
import { drivenChannels } from "./humanize.js";
import {
	attachLeaseHeartbeat,
	discardLeaseHeartbeatPlan,
	type LeaseHeartbeatPlan,
	stopLeaseHeartbeat,
	takeLeaseHeartbeatPlan,
} from "./licensing.js";
import { ValueError } from "./pycompat.js";
import {
	type GpuDisplayOptions,
	type Headless,
	type LaunchOptions,
	launchOptions,
	startVirtualDisplay,
} from "./utils.js";
import { warn } from "./warnings.js";

/** ChromeDriver switches excluded so Selenium never injects automation flags. */
export const SELENIUM_EXCLUDE_SWITCHES = ["enable-automation"] as const;

export interface SeleniumLaunchSpec {
	binaryLocation: string;
	arguments: string[];
	env: Record<string, string>;
	excludeSwitches: string[];
	prefs: Record<string, unknown> | null;
	launchOptions: Record<string, any>;
}

export interface SeleniumOptions
	extends Omit<LaunchOptions, "headless">,
		GpuDisplayOptions {
	headless?: Headless;
	userDataDir?: string;
	user_data_dir?: string;
	chromiumPrefs?: Record<string, unknown>;
	chromium_prefs?: Record<string, unknown>;
	/** Optional pre-constructed `selenium-webdriver/chrome.Options` (or stub). */
	chromeOptions?: any;
	/** Optional pre-constructed `ServiceBuilder` or service object. */
	service?: any;
	/** Optional path to `chromedriver` executable. */
	chromedriverPath?: string;
	chromedriver_path?: string;
	/** Optional injectable factory `(chromeOptions, service) => Promise<driver> | driver`. */
	driverFactory?: (chromeOptions: any, service: any) => Promise<any> | any;
	/** Optional injectable `ServiceBuilder` constructor `(chromedriverPath?) => builder`. */
	serviceBuilderFactory?: (chromedriverPath?: string) => any;
}

function rejectSeleniumHumanize(humanize: unknown): void {
	if (humanize === undefined || humanize === null || humanize === false) {
		return;
	}
	if (typeof humanize === "object" && !Array.isArray(humanize)) {
		try {
			if (drivenChannels(humanize).length === 0) return;
		} catch {
			// Fall through and raise a clear Selenium humanization error.
		}
	}
	throw new ValueError(
		"Input humanization is not supported by the Selenium adapter " +
			"(buildSeleniumOptions / CrimsonWebDriver). Use the Playwright launcher " +
			"(Crimson / NewBrowser) for humanized input instead of silently running " +
			"raw unhumanized events.",
	);
}

async function importSeleniumChrome(): Promise<{
	Builder: any;
	ChromeOptions: any;
	ServiceBuilder: any;
}> {
	try {
		const seleniumPkg = "selenium-webdriver";
		const chromePkg = "selenium-webdriver/chrome.js";
		const webdriverMod = (await import(seleniumPkg)) as any;
		let chromeMod: any;
		try {
			chromeMod = await import(chromePkg);
		} catch {
			const fallbackPkg = "selenium-webdriver/chrome";
			chromeMod = await import(fallbackPkg);
		}
		return {
			Builder: webdriverMod.Builder ?? webdriverMod.default?.Builder,
			ChromeOptions: chromeMod.Options ?? chromeMod.default?.Options,
			ServiceBuilder:
				chromeMod.ServiceBuilder ?? chromeMod.default?.ServiceBuilder,
		};
	} catch (err) {
		throw new Error(
			"selenium-webdriver is required for CrimsonWebDriver / default buildSeleniumOptions(). " +
				`Install it with \`npm install selenium-webdriver\`. (${err instanceof Error ? err.message : String(err)})`,
		);
	}
}

/**
 * Build a framework-independent `SeleniumLaunchSpec` via `launchOptions()`.
 * Works without `selenium-webdriver` installed.
 */
export async function buildSeleniumSpec(
	options: Omit<SeleniumOptions, "headless"> & {
		headless?: boolean | null;
	} = {},
): Promise<SeleniumLaunchSpec> {
	rejectSeleniumHumanize(options.humanize);
	const userDataDir = options.userDataDir ?? options.user_data_dir;
	const chromiumPrefs = options.chromiumPrefs ?? options.chromium_prefs;
	const {
		chromeOptions: _co,
		service: _svc,
		chromedriverPath: _cdp,
		chromedriver_path: _cdpSnake,
		driverFactory: _df,
		serviceBuilderFactory: _sbf,
		...launchKwargs
	} = options;

	if (userDataDir !== undefined) {
		launchKwargs.user_data_dir = String(userDataDir);
	}
	if (chromiumPrefs !== undefined && userDataDir !== undefined) {
		launchKwargs.chromium_prefs = chromiumPrefs as Record<string, any>;
	} else {
		delete launchKwargs.chromium_prefs;
		delete launchKwargs.chromiumPrefs;
	}

	const built = await launchOptions(launchKwargs);
	const args = [...(built.args as string[])];

	if (
		built.headless === true &&
		!args.some((a) => a.startsWith("--headless"))
	) {
		args.push("--headless=new");
	}

	const proxy = built.proxy as ProxyConfig | undefined;
	if (proxy?.server) {
		args.push(`--proxy-server=${proxy.server}`);
		if (proxy.bypass) {
			args.push(`--proxy-bypass-list=${proxy.bypass}`);
		}
		if (
			(proxy.username || proxy.password) &&
			!String(proxy.server).toLowerCase().startsWith("socks5")
		) {
			warn(
				"HTTP(S) proxy credentials cannot be passed via --proxy-server in Selenium/Chromium " +
					"and will be dropped silently. Use a SOCKS5 proxy (which injects credentials via " +
					"CRIMSON_CONFIG) or a local forwarding proxy / proxy-auth extension.",
				"RuntimeWarning",
			);
		}
	}

	const resolvedUserDataDir = built.userDataDir ?? built.user_data_dir;
	if (
		resolvedUserDataDir &&
		!args.some((a) => a.startsWith("--user-data-dir="))
	) {
		args.push(`--user-data-dir=${String(resolvedUserDataDir)}`);
	}

	const rawEnv = (built.env ?? {}) as Record<string, unknown>;
	const env: Record<string, string> = {};
	for (const [k, v] of Object.entries(rawEnv)) {
		if (v !== undefined && v !== null) {
			env[k] = String(v);
		}
	}

	return {
		binaryLocation: String(built.executablePath),
		arguments: args,
		env,
		excludeSwitches: [...SELENIUM_EXCLUDE_SWITCHES],
		prefs: chromiumPrefs ? { ...chromiumPrefs } : null,
		launchOptions: built,
	};
}

/**
 * Populate a `selenium-webdriver/chrome.Options` object (or caller-supplied stub)
 * with Crimson's binary, arguments, excluded switches, and `.crimsonEnv` / `.crimsonSpec`.
 */
export async function buildSeleniumOptions(
	options: Omit<SeleniumOptions, "headless"> & {
		headless?: boolean | null;
	} = {},
): Promise<any> {
	const spec = await buildSeleniumSpec(options);
	let chromeOpts = options.chromeOptions;
	if (!chromeOpts) {
		const { ChromeOptions } = await importSeleniumChrome();
		chromeOpts = new ChromeOptions();
	}

	if (typeof chromeOpts.setChromeBinaryPath === "function") {
		chromeOpts.setChromeBinaryPath(spec.binaryLocation);
	} else {
		chromeOpts.binaryLocation = spec.binaryLocation;
	}

	if (typeof chromeOpts.addArguments === "function") {
		chromeOpts.addArguments(...spec.arguments);
	} else if (typeof chromeOpts.addArgument === "function") {
		for (const arg of spec.arguments) chromeOpts.addArgument(arg);
	}

	if (typeof chromeOpts.excludeSwitches === "function") {
		chromeOpts.excludeSwitches(...spec.excludeSwitches);
	}
	if (
		spec.prefs &&
		!(spec.launchOptions.userDataDir ?? spec.launchOptions.user_data_dir) &&
		typeof chromeOpts.setUserPreferences === "function"
	) {
		chromeOpts.setUserPreferences({ ...spec.prefs });
	}

	chromeOpts.crimsonEnv = { ...spec.env };
	chromeOpts.crimsonSpec = spec;
	return chromeOpts;
}

/**
 * Drop-in Selenium WebDriver launcher for Crimson (`CrimsonWebDriver` / `CrimsonChrome`).
 *
 * Configures `ChromeOptions` + `ServiceBuilder` environment (`CRIMSON_CONFIG_*` /
 * `CRIMSON_CONFIG_SEALED_*`), provisions Widevine CDM, attaches virtual display
 * teardown, and wires automatic Ed25519 lease heartbeats into `driver.quit()`.
 */
export async function CrimsonWebDriver<TDriver = any>(
	options: SeleniumOptions = {},
): Promise<TDriver> {
	rejectSeleniumHumanize(options.humanize);
	const { headless, debug, ...rest } = options;
	const [virtualDisplay, headlessBool]: [
		VirtualDisplay | null,
		boolean | undefined | null,
	] = await startVirtualDisplay(headless, debug, rest);

	let heartbeatPlan: LeaseHeartbeatPlan | null = null;
	let attachedHeartbeat = false;
	let driver: any = null;
	try {
		const chromeOpts = await buildSeleniumOptions({
			...rest,
			headless: headlessBool,
			debug,
		});
		const spec: SeleniumLaunchSpec = chromeOpts.crimsonSpec;
		const autoHeartbeatEnabled =
			(rest.auto_heartbeat ?? rest.autoHeartbeat) !== false;
		heartbeatPlan = autoHeartbeatEnabled
			? takeLeaseHeartbeatPlan(spec.launchOptions)
			: null;

		const { maybeEnsureWidevineForLaunch } = await import("./widevine.js");
		await maybeEnsureWidevineForLaunch(spec.binaryLocation, {
			userDataDir:
				spec.launchOptions.userDataDir ?? spec.launchOptions.user_data_dir,
			env: spec.env,
		});

		const chromedriverPath = rest.chromedriverPath ?? rest.chromedriver_path;
		let service = rest.service;
		if (!service) {
			if (rest.serviceBuilderFactory) {
				const builder = rest.serviceBuilderFactory(chromedriverPath);
				if (typeof builder?.setEnvironment === "function") {
					builder.setEnvironment(spec.env);
				}
				service =
					typeof builder?.build === "function" ? builder.build() : builder;
			} else if (!rest.driverFactory) {
				const { ServiceBuilder } = await importSeleniumChrome();
				const builder = new ServiceBuilder(chromedriverPath);
				if (typeof builder.setEnvironment === "function") {
					builder.setEnvironment(spec.env);
				}
				service =
					typeof builder.build === "function" ? builder.build() : builder;
			}
		} else if (typeof service.setEnvironment === "function") {
			service.setEnvironment(spec.env);
		} else if (service.env && typeof service.env === "object") {
			Object.assign(service.env, spec.env);
		}

		if (rest.driverFactory) {
			driver = await rest.driverFactory(chromeOpts, service);
		} else {
			const { Builder } = await importSeleniumChrome();
			const builder = new Builder()
				.forBrowser("chrome")
				.setChromeOptions(chromeOpts);
			if (typeof builder.setChromeService === "function" && service) {
				builder.setChromeService(service);
			}
			driver = await builder.build();
		}

		if (driver && typeof driver === "object") {
			driver.crimsonEnv = { ...spec.env };
			driver.crimsonSpec = spec;
			if (virtualDisplay && typeof driver.quit === "function") {
				const origQuit = driver.quit.bind(driver);
				driver.quit = async (...args: any[]) => {
					try {
						return await origQuit(...args);
					} finally {
						virtualDisplay.kill();
					}
				};
			}
		}

		await attachLeaseHeartbeat(driver, heartbeatPlan, "quit");
		attachedHeartbeat = true;
		return driver as TDriver;
	} catch (error) {
		if (attachedHeartbeat && driver) {
			stopLeaseHeartbeat(driver);
		} else {
			discardLeaseHeartbeatPlan(heartbeatPlan);
		}
		virtualDisplay?.kill();
		throw error;
	}
}

/** Alias of `CrimsonWebDriver` matching Python's `CrimsonChrome`. */
export const CrimsonChrome = CrimsonWebDriver;
