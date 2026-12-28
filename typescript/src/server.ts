/**
 * Playwright server mode.
 *
 * TypeScript twin of python/src/crimson/server.py. Python has to shell out to
 * the Node runtime bundled with its Playwright driver (and hand it a base64
 * config frame over stdin, via launchServer.js) because there is no Python
 * binding for BrowserServer. Here we already are that runtime, so this calls
 * playwright-core's launchServer() directly with the same options Python
 * would send: launchOptions() with every top-level key camelCased.
 */

import { withUnpinnedLaunch } from "camoucore/cpu_affinity.js";
import { type BrowserServer, chromium } from "playwright-core";
import { ValueError } from "./exceptions.js";
import { GpuDisplay, proveGpu } from "./gpudisplay.js";
import { drivenChannels } from "./humanize.js";
import {
	attachLeaseHeartbeat,
	discardLeaseHeartbeatPlan,
	type LeaseHeartbeatPlan,
	stopLeaseHeartbeat,
	takeLeaseHeartbeatPlan,
} from "./licensing.js";
import { camelCase } from "./sync_api.js";
import {
	attachTunnel,
	discardTunnelPlan,
	stopTunnel,
	takeTunnelPlan,
	type WireGuardTunnel,
} from "./tunnels.js";
import {
	type GpuDisplayOptions,
	type Headless,
	type LaunchOptions,
	launchOptions,
	startVirtualDisplay,
} from "./utils.js";

export interface LaunchServerOptions
	extends Omit<LaunchOptions, "headless">,
		GpuDisplayOptions {
	/** Port to listen on. Defaults to a random free port. */
	port?: number;
	/** Path of the websocket endpoint. Defaults to a random path. */
	ws_path?: string;
	/** Whether to run the browser headless. `"virtual"` spawns an Xvfb display,
	 * `"virtual-gpu"` a headless Xorg server bound to one GPU. */
	headless?: Headless;
}

/**
 * Convert a dictionary's keys to camelCase (server.to_camel_case_dict). Keys
 * without an underscore are already JS names and are kept as they are.
 */
export function toCamelCaseDict(
	data: Record<string, any>,
): Record<string, any> {
	const out: Record<string, any> = {};
	for (const [key, value] of Object.entries(data)) {
		out[key.includes("_") ? camelCase(key) : key] = value;
	}
	return out;
}

/**
 * Launch a Playwright server. Takes the same options as `Crimson()`.
 *
 * Note: persistent contexts are not servable. Playwright's `launchServer`
 * routes through `BrowserType.launch()`, and its `PlaywrightServer` only
 * accepts a pre-launched Browser -- there is no way to expose a persistent
 * BrowserContext over a websocket endpoint. Reject those options up front
 * rather than accepting them and silently launching a throwaway profile.
 */
export async function launchServer({
	headless,
	...options
}: LaunchServerOptions = {}): Promise<BrowserServer> {
	for (const unsupported of ["persistent_context", "user_data_dir"] as const) {
		if (options[unsupported]) {
			throw new ValueError(
				`launch_server() does not support '${unsupported}': Playwright cannot ` +
					"serve a persistent context over a websocket endpoint. Use " +
					"Crimson(persistent_context=True, ...) in-process instead.",
			);
		}
		delete options[unsupported];
	}

	if (drivenChannels(options.humanize).length)
		throw new ValueError(
			"launch_server() cannot run humanize engines: they run in the process that drives " +
				"the page. Serve without humanize, and on the client call " +
				"attach(browser, humanize, os) on the connected browser.",
		);

	const [virtualDisplay, headlessBool] = await startVirtualDisplay(
		headless,
		options.debug,
		options,
	);

	let heartbeatPlan: LeaseHeartbeatPlan | null = null;
	let tunnelPlan: WireGuardTunnel | null = null;
	let attachedHeartbeat = false;
	let attachedTunnel = false;
	let launchedServer: BrowserServer | null = null;
	try {
		const config = await launchOptions({ ...options, headless: headlessBool });
		const autoHeartbeatEnabled =
			(options.auto_heartbeat ?? options.autoHeartbeat) !== false;
		heartbeatPlan = autoHeartbeatEnabled
			? takeLeaseHeartbeatPlan(config)
			: null;
		tunnelPlan = takeTunnelPlan(config);
		const { maybeEnsureWidevineForLaunch } = await import("./widevine.js");
		await maybeEnsureWidevineForLaunch(
			config.executablePath ?? config.executable_path,
			{ env: config.env },
		);
		// The server's browser is spawned from this process too, so it must not
		// start inside another launch's CPU pin.
		const server = await withUnpinnedLaunch(() =>
			chromium.launchServer(toCamelCaseDict(config)),
		);
		launchedServer = server;
		attachTunnel(server, tunnelPlan);
		attachedTunnel = true;
		await attachLeaseHeartbeat(server, heartbeatPlan);
		attachedHeartbeat = true;

		if (virtualDisplay) {
			// BrowserServer has no "disconnected" event; "close" fires on shutdown.
			const display = virtualDisplay;
			server.on("close", () => display.kill());
		}
		if (virtualDisplay instanceof GpuDisplay) {
			const browser = await chromium.connect(server.wsEndpoint());
			try {
				await proveGpu(browser, virtualDisplay);
			} catch (error) {
				await server.close();
				throw error;
			} finally {
				await browser.close();
			}
		}

		return server;
	} catch (error) {
		if (attachedTunnel && launchedServer) {
			await stopTunnel(launchedServer);
		} else {
			await discardTunnelPlan(tunnelPlan);
		}
		if (attachedHeartbeat && launchedServer) {
			stopLeaseHeartbeat(launchedServer);
		} else {
			await discardLeaseHeartbeatPlan(heartbeatPlan);
		}
		virtualDisplay?.kill();
		throw error;
	}
}
