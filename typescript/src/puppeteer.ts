/**
 * Puppeteer integration for Crimson / Crimson.
 *
 * Reuses `launchOptions()` so Puppeteer launches receive the exact same
 * `CRIMSON_CONFIG_n` identity, native SOCKS5 RFC 1929 auth, `geoip`,
 * `extension_paths` / `extensionPaths`, and switch hygiene as Playwright — with
 * zero hard dependency on `puppeteer` or `puppeteer-core`.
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
	attachVirtualDisplay,
	type GpuDisplayOptions,
	type Headless,
	type LaunchOptions,
	launchOptions,
	normalizeProxy,
	startVirtualDisplay,
} from "./utils.js";

/** Structural interface matching `puppeteer` / `puppeteer-core`. */
export interface PuppeteerLike<TBrowser = any> {
	launch(options?: Record<string, any>): Promise<TBrowser>;
	connect?(options?: Record<string, any>): Promise<TBrowser>;
}

/** Options accepted by `connectPuppeteer()` when attaching to a running Crimson CDP endpoint. */
export interface PuppeteerConnectOptions extends Record<string, any> {
	/** WebSocket debugger URL (`ws://...` from `crimson server` or `--remote-debugging-port`). */
	browserWSEndpoint?: string;
	/** Snake_case alias of `browserWSEndpoint`. */
	browser_ws_endpoint?: string;
	/** HTTP debugger base URL (`http://127.0.0.1:9222`). */
	browserURL?: string;
	/** Snake_case alias of `browserURL`. */
	browser_url?: string;
	/** Optional proxy whose HTTP credentials are wired via `page.authenticate()`. */
	proxy?: LaunchOptions["proxy"];
	/** Defaults to `null` so Puppeteer preserves Crimson's window/screen dimensions. */
	defaultViewport?: Record<string, any> | null;
	/** Rejected loudly on Puppeteer; use Playwright `Crimson` for humanized input. */
	humanize?: unknown;
}

/** Puppeteer `launch()` options produced by `buildPuppeteerLaunchOptions()`. */
export interface PuppeteerLaunchOptions extends Record<string, any> {
	executablePath: string;
	args: string[];
	env: Record<string, string | undefined>;
	headless: boolean;
	ignoreDefaultArgs: true | string[];
	defaultViewport: null;
	userDataDir?: string;
}

export interface PuppeteerOptions
	extends Omit<LaunchOptions, "headless">,
		GpuDisplayOptions {
	/** True for Chromium headless. On Linux, `"virtual"` or `"virtual-gpu"`. */
	headless?: Headless;
	/** Persistent profile directory (Puppeteer's `userDataDir`). */
	userDataDir?: string;
	/** Snake_case alias of `userDataDir`. */
	user_data_dir?: string;
}

const HTTP_PROXY_AUTH = Symbol.for("crimson.puppeteerHttpProxyAuth");

function rejectHumanize(humanize: unknown): void {
	if (humanize === undefined || humanize === null || humanize === false) {
		return;
	}
	if (typeof humanize === "object" && !Array.isArray(humanize)) {
		try {
			if (drivenChannels(humanize).length === 0) return;
		} catch {
			// Fall through and raise a clear Puppeteer humanization error.
		}
	}
	throw new ValueError(
		"Input humanization is not supported by the Puppeteer adapter " +
			"(buildPuppeteerLaunchOptions / launchPuppeteer). Use the Playwright " +
			"launcher (Crimson / NewBrowser) for humanized input instead of " +
			"silently running raw unhumanized events.",
	);
}

function extractHttpProxyAuth(
	proxy: ProxyConfig | null,
): { username: string; password: string } | null {
	if (!proxy?.username) return null;
	const lower = String(proxy.server ?? "").toLowerCase();
	if (lower.startsWith("socks")) return null;
	return { username: proxy.username, password: proxy.password ?? "" };
}

/**
 * Build Puppeteer-compatible launch options from Crimson / Crimson options.
 *
 * - Sets `defaultViewport: null` so Puppeteer does not override the identity's
 *   window and screen dimensions with 800x600.
 * - Translates `proxy` to `--proxy-server=...` (and `--proxy-bypass-list=...`).
 *   SOCKS5 credentials travel inside `CRIMSON_CONFIG_n` (`proxy:socks5Credentials`);
 *   HTTP/HTTPS proxy credentials are attached automatically by `launchPuppeteer()`
 *   via `page.authenticate()` (or via `attachPuppeteerProxyAuth()`).
 */
export async function buildPuppeteerLaunchOptions(
	options: Omit<PuppeteerOptions, "headless"> & {
		headless?: boolean | null;
	} = {},
): Promise<PuppeteerLaunchOptions> {
	rejectHumanize(options.humanize);
	const rawProxy = normalizeProxy(options.proxy);
	const httpAuth = extractHttpProxyAuth(rawProxy);
	const built = await launchOptions(options);

	const args = [...(built.args as string[])];
	const proxy = built.proxy as ProxyConfig | undefined;
	if (proxy?.server) {
		args.push(`--proxy-server=${proxy.server}`);
		if (proxy.bypass) args.push(`--proxy-bypass-list=${proxy.bypass}`);
	}

	const userDataDir = built.userDataDir ?? built.user_data_dir;
	const {
		executablePath,
		env,
		headless,
		ignoreDefaultArgs,
		proxy: _proxy,
		user_data_dir: _udd,
		userDataDir: _uddCamel,
		...rest
	} = built;

	const result: PuppeteerLaunchOptions = {
		...rest,
		executablePath,
		args,
		env,
		headless: Boolean(headless),
		ignoreDefaultArgs,
		defaultViewport: null,
		...(userDataDir ? { userDataDir: String(userDataDir) } : {}),
	};
	if (httpAuth) {
		Object.defineProperty(result, HTTP_PROXY_AUTH, {
			value: httpAuth,
			enumerable: false,
		});
	}
	return result;
}

/**
 * Wire HTTP/HTTPS proxy credentials onto every existing and future page of a
 * Puppeteer `Browser` via `page.authenticate()`.
 *
 * SOCKS5 proxies do not need this: Crimson's C++ patch 0041 answers RFC 1929
 * challenges directly from `proxy:socks5Credentials` in `CRIMSON_CONFIG_n`.
 */
export async function attachPuppeteerProxyAuth<TBrowser = any>(
	browser: TBrowser,
	credentials: { username: string; password: string },
): Promise<TBrowser> {
	const target = browser as any;
	const auth = async (page: any) => {
		if (page && typeof page.authenticate === "function") {
			await page.authenticate({
				username: credentials.username,
				password: credentials.password,
			});
		}
	};
	if (typeof target.pages === "function") {
		const existing = await target.pages();
		await Promise.all(existing.map((p: any) => auth(p)));
	}
	if (typeof target.on === "function") {
		target.on("targetcreated", async (t: any) => {
			try {
				if (typeof t?.page === "function") {
					const p = await t.page();
					if (p) await auth(p);
				}
			} catch {
				// Ignore transient closed targets during navigation/shutdown.
			}
		});
	}
	return browser;
}

async function resolveDefaultPuppeteer(): Promise<PuppeteerLike> {
	for (const pkg of ["puppeteer-core", "puppeteer"]) {
		try {
			const mod = (await import(pkg)) as any;
			const resolved = mod?.default ?? mod;
			if (typeof resolved?.launch === "function") return resolved;
		} catch {
			// Try the next package name.
		}
	}
	throw new Error(
		"Neither 'puppeteer-core' nor 'puppeteer' is installed. Install one of them or pass a Puppeteer instance to launchPuppeteer(puppeteer, options).",
	);
}

function isPuppeteerInstance(value: unknown): value is PuppeteerLike {
	return (
		typeof value === "object" &&
		value !== null &&
		(typeof (value as any).launch === "function" ||
			typeof (value as any).connect === "function")
	);
}

/**
 * Launch Crimson / Crimson through Puppeteer with full stealth identity,
 * proxy auth, `geoip`, and `extensionPaths` support.
 *
 * Accepts either `launchPuppeteer(puppeteer, options)` or
 * `launchPuppeteer(options)` (which dynamically imports `puppeteer-core` or
 * `puppeteer`).
 */
export async function launchPuppeteer<TBrowser = any>(
	puppeteer: PuppeteerLike<TBrowser>,
	options?: PuppeteerOptions,
): Promise<TBrowser>;
export async function launchPuppeteer<TBrowser = any>(
	options?: PuppeteerOptions,
): Promise<TBrowser>;
export async function launchPuppeteer<TBrowser = any>(
	puppeteerOrOptions?: PuppeteerLike<TBrowser> | PuppeteerOptions,
	maybeOptions?: PuppeteerOptions,
): Promise<TBrowser> {
	const options: PuppeteerOptions = isPuppeteerInstance(puppeteerOrOptions)
		? { ...(maybeOptions ?? {}) }
		: { ...(puppeteerOrOptions ?? {}) };
	rejectHumanize(options.humanize);
	const puppeteer = isPuppeteerInstance(puppeteerOrOptions)
		? puppeteerOrOptions
		: await resolveDefaultPuppeteer();

	const { headless, debug, ...rest } = options;
	const [virtualDisplay, headlessBool]: [
		VirtualDisplay | null,
		boolean | undefined | null,
	] = await startVirtualDisplay(headless, debug, rest);

	let heartbeatPlan: LeaseHeartbeatPlan | null = null;
	let attachedHeartbeat = false;
	let launchedBrowser: TBrowser | null = null;
	try {
		const launchOpts = await buildPuppeteerLaunchOptions({
			...rest,
			headless: headlessBool,
			debug,
		});
		const autoHeartbeatEnabled =
			(rest.auto_heartbeat ?? rest.autoHeartbeat) !== false;
		heartbeatPlan = autoHeartbeatEnabled
			? takeLeaseHeartbeatPlan(launchOpts)
			: null;
		const { maybeEnsureWidevineForLaunch } = await import("./widevine.js");
		await maybeEnsureWidevineForLaunch(launchOpts.executablePath, {
			userDataDir: launchOpts.userDataDir,
			env: launchOpts.env,
		});
		const browser = await puppeteer.launch(launchOpts);
		launchedBrowser = browser;
		const httpAuth = (launchOpts as any)[HTTP_PROXY_AUTH] as
			| { username: string; password: string }
			| undefined;
		if (httpAuth) {
			await attachPuppeteerProxyAuth(browser, httpAuth);
		}
		const target = await attachVirtualDisplay(browser, virtualDisplay);
		await attachLeaseHeartbeat(target, heartbeatPlan);
		attachedHeartbeat = true;
		return target;
	} catch (error) {
		if (attachedHeartbeat && launchedBrowser) {
			stopLeaseHeartbeat(launchedBrowser);
		} else {
			await discardLeaseHeartbeatPlan(heartbeatPlan);
		}
		virtualDisplay?.kill();
		throw error;
	}
}

/**
 * Connect Puppeteer to an already-running Crimson CDP / WebSocket endpoint with
 * `defaultViewport: null` (preserving the identity's outer/inner geometry) and
 * automatic HTTP proxy `page.authenticate()` wiring when `proxy` credentials are provided.
 */
export async function connectPuppeteer<TBrowser = any>(
	puppeteer: PuppeteerLike<TBrowser>,
	options: PuppeteerConnectOptions,
): Promise<TBrowser>;
export async function connectPuppeteer<TBrowser = any>(
	options: PuppeteerConnectOptions,
): Promise<TBrowser>;
export async function connectPuppeteer<TBrowser = any>(
	puppeteerOrOptions: PuppeteerLike<TBrowser> | PuppeteerConnectOptions,
	maybeOptions?: PuppeteerConnectOptions,
): Promise<TBrowser> {
	const options: PuppeteerConnectOptions = isPuppeteerInstance(
		puppeteerOrOptions,
	)
		? { ...(maybeOptions ?? {}) }
		: { ...(puppeteerOrOptions ?? {}) };
	rejectHumanize(options.humanize);

	const browserWSEndpoint =
		options.browserWSEndpoint ?? options.browser_ws_endpoint;
	const browserURL = options.browserURL ?? options.browser_url;
	if (!browserWSEndpoint && !browserURL) {
		throw new ValueError(
			"connectPuppeteer requires `browserWSEndpoint` or `browserURL`.",
		);
	}

	const puppeteer = isPuppeteerInstance(puppeteerOrOptions)
		? puppeteerOrOptions
		: await resolveDefaultPuppeteer();
	if (typeof puppeteer.connect !== "function") {
		throw new Error(
			"Provided Puppeteer instance does not expose a `.connect()` method.",
		);
	}

	const rawProxy = normalizeProxy(options.proxy);
	const httpAuth = extractHttpProxyAuth(rawProxy);
	const {
		browser_ws_endpoint: _wsSnake,
		browser_url: _urlSnake,
		proxy: _proxy,
		humanize: _humanize,
		...rest
	} = options;

	const connectOpts: Record<string, any> = {
		...rest,
		defaultViewport:
			rest.defaultViewport === undefined ? null : rest.defaultViewport,
		...(browserWSEndpoint ? { browserWSEndpoint } : {}),
		...(browserURL ? { browserURL } : {}),
	};

	const browser = await puppeteer.connect(connectOpts);
	if (httpAuth) {
		await attachPuppeteerProxyAuth(browser, httpAuth);
	}
	return browser;
}
