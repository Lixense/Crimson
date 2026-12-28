/**
 * Tests for Crimson's Enterprise & Customer-Support SDK Suite:
 * 1. Redacted Customer-Support Diagnostic Bundle (`supportBundle` + CLI `doctor --support-bundle`)
 * 2. Replayable Hardware Persona Snapshot (`exportIdentity` & `importIdentity`)
 * 3. Encrypted Portable Session State with `NewContext` `localStorage` Hydration (`exportSession` / `importSession`)
 * 4. Pre-Flight Proxy & 4G Health Inspector (`preflightProxy`)
 */

import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as http from "node:http";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import * as vm from "node:vm";
import { Geolocation, Locale } from "camoucore/locales.js";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as crimson from "../src/index.js";
import {
	asyncExportSession,
	asyncImportSession,
	b64urlEncode,
	buildLaunchOptions,
	decryptSessionState,
	ENCRYPTED_SESSION_FORMAT,
	ed25519GenerateKeypair,
	ed25519Sign,
	exportIdentity,
	exportSession,
	formatSupportBundle,
	IDENTITY_SNAPSHOT_FORMAT,
	importIdentity,
	importSession,
	machineFingerprint,
	NewContext,
	preflightProxy,
	recommendNetworkProfile,
	redactSupportData,
	supportBundle,
	upgradeProxyScheme,
} from "../src/index.js";
import { pkgmanDeps } from "../src/pkgman.js";
import {
	attachContextDefaults,
	launchConfig,
	utilsDeps,
} from "../src/utils.js";
import { BUNDLE_EXE, restoreDeps, stubHost } from "./launch-host.js";

const HOST_ENV = {
	HOME: "/tmp",
	PATH: "/usr/bin",
};

function makeSignedLease(
	opts: {
		tier?: string;
		seats?: number;
		iat?: number;
		exp?: number;
		grace?: number;
		sub?: string;
	} = {},
) {
	const kp = ed25519GenerateKeypair();
	const payload = {
		v: 1,
		sub: opts.sub ?? "cus_secret_enterprise_org_77",
		tier: opts.tier ?? "enterprise",
		seats: opts.seats ?? 40,
		iat: opts.iat ?? 1_700_000_000,
		exp: opts.exp ?? 1_700_003_600,
		grace: opts.grace ?? 300,
		nonce: "1a".repeat(32),
		sealed_key: "2b".repeat(32),
		machine: machineFingerprint(),
	};
	const payloadBytes = Buffer.from(JSON.stringify(payload), "utf8");
	const sig = ed25519Sign(kp.seed, payloadBytes);
	const lease = `${b64urlEncode(payloadBytes)}.${b64urlEncode(sig)}`;
	return { lease, pubkeyHex: kp.pubkeyHex, payload };
}

describe("Premium Enterprise & Customer-Support SDK Suite", () => {
	let tmpDir: string;
	const savedInstallDir = pkgmanDeps.installDir;

	beforeEach(() => {
		tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cw-premium-sdk-"));
		fs.mkdirSync(path.dirname(BUNDLE_EXE), { recursive: true });
		if (!fs.existsSync(BUNDLE_EXE)) {
			fs.writeFileSync(BUNDLE_EXE, "#!/bin/sh\nexit 0\n");
		}
		stubHost("lin", false);
	});

	afterEach(() => {
		pkgmanDeps.installDir = savedInstallDir;
		restoreDeps();
		fs.rmSync(tmpDir, { recursive: true, force: true });
	});

	const baseOpts = (extra: Record<string, any> = {}) => ({
		executablePath: BUNDLE_EXE,
		excludeAddons: ["UBO" as const],
		os: "windows" as const,
		headless: true,
		env: { ...HOST_ENV },
		...extra,
	});

	it("exports all 4 enterprise & support APIs from top-level index", () => {
		for (const fnName of [
			"supportBundle",
			"formatSupportBundle",
			"printSupportBundle",
			"redactSupportText",
			"redactSupportData",
			"exportIdentity",
			"importIdentity",
			"exportSession",
			"asyncExportSession",
			"importSession",
			"asyncImportSession",
			"encryptSessionState",
			"decryptSessionState",
			"buildStorageHydrationScript",
			"preflightProxy",
			"recommendNetworkProfile",
			"redactProxyUrl",
			"upgradeProxyScheme",
		] as const) {
			expect(typeof (crimson as Record<string, unknown>)[fnName]).toBe(
				"function",
			);
		}
	});

	describe("1. supportBundle & doctor --support-bundle", () => {
		it("collects OS/arch, versions, Widevine, lease TTL, coherence, and proxy summary while redacting all secrets", async () => {
			const nowTs = 1_700_001_200;
			const { lease, pubkeyHex, payload } = makeSignedLease({
				tier: "enterprise",
				seats: 100,
				iat: 1_700_000_000,
				exp: 1_700_003_600,
				grace: 600,
				sub: "cus_ultra_secret_account",
			});

			const secretLicenseKey = "crm_live_ultra_secret_token_99887766";
			const secretProxyUser = "ent_proxy_user_secret";
			const secretProxyPass = "ent_proxy_pass_hunter99";
			const proxyUrl = `socks5://${secretProxyUser}:${secretProxyPass}@198.51.100.55:1080`;

			const launch = await buildLaunchOptions(
				baseOpts({
					licenseKey: secretLicenseKey,
					lease,
					sealConfig: true,
					proxy: proxyUrl,
					iKnowWhatImDoing: true,
				}),
			);
			const sealedChunkVal = String(launch.env.CRIMSON_CONFIG_SEALED_1);
			expect(sealedChunkVal.length).toBeGreaterThan(32);

			const preflight = await preflightProxy(proxyUrl, {
				probeFn: async () => "198.51.100.55",
			});

			const fakeHome = path.join(tmpDir, "Users", "secret_dev_alice");
			fs.mkdirSync(fakeHome, { recursive: true });

			const bundle = await supportBundle({
				executablePath: BUNDLE_EXE,
				proxy: preflight,
				launchOptions: launch,
				env: {
					...launch.env,
					CRIMSON_LICENSE_PUBKEY: pubkeyHex,
					HOME: fakeHome,
					USER: "secret_dev_alice",
				},
				now: nowTs,
			});

			expect(bundle.format).toBe("crimson-support-bundle-v1");
			expect(bundle.schema_version).toBe(1);
			expect(bundle.sdk.package).toBe("crimsonbrowser");
			expect(bundle.sdk.runtime).toBe("node");
			expect(bundle.lease.configured).toBe(true);
			expect(bundle.lease.status).toBe("active");
			expect(bundle.lease.tier).toBe("enterprise");
			expect(bundle.lease.seats).toBe(100);
			expect(bundle.lease.ttl_remaining_sec).toBe(2400);
			expect(bundle.lease.signature_verified).toBe(true);
			expect(bundle.lease.sealed_config_present).toBe(true);
			expect(bundle.lease.sealed_chunks_count).toBeGreaterThanOrEqual(1);
			expect(bundle.proxy_preflight?.ok).toBe(true);
			expect(bundle.proxy_preflight?.exit_ip).toBe("198.51.100.55");
			expect(bundle.coherence.status).toBe("ok");

			const serialized = `${JSON.stringify(bundle)}\n${formatSupportBundle(bundle)}`;
			for (const secret of [
				secretLicenseKey,
				secretLicenseKey.slice(0, 8),
				lease,
				payload.sealed_key,
				payload.nonce,
				payload.sub,
				sealedChunkVal,
				secretProxyUser,
				secretProxyPass,
				"secret_dev_alice",
			]) {
				expect(serialized).not.toContain(secret);
			}

			// Verify cross-OS path & credential redaction
			const scrubbed = redactSupportData({
				win: "C:\\Users\\bob_admin\\AppData\\Local\\crimson\\crimson.exe",
				mac: "/Users/bob_admin/Library/Caches/crimson",
				lin: "/home/bob_admin/.cache/crimson",
				url: "http://proxyu:proxypw@203.0.113.2:3128",
			});
			const scrubbedJson = JSON.stringify(scrubbed);
			expect(scrubbedJson).not.toContain("bob_admin");
			expect(scrubbedJson).not.toContain("proxyu");
			expect(scrubbedJson).not.toContain("proxypw");
		});

		it("detects grace-period and expired leases in supportBundle", async () => {
			const { lease, pubkeyHex } = makeSignedLease({
				iat: 1_700_000_000,
				exp: 1_700_001_000,
				grace: 300,
			});
			const env = {
				CRIMSON_LEASE: lease,
				CRIMSON_LICENSE_PUBKEY: pubkeyHex,
			};

			const inGrace = await supportBundle({
				env,
				skipFpgen: true,
				now: 1_700_001_100,
			});
			expect(inGrace.lease.status).toBe("grace");
			expect(inGrace.lease.in_grace).toBe(true);
			expect(inGrace.lease.expired).toBe(false);
			expect(inGrace.lease.grace_remaining_sec).toBe(200);

			const expired = await supportBundle({
				env,
				skipFpgen: true,
				now: 1_700_001_500,
			});
			expect(expired.lease.status).toBe("expired");
			expect(expired.lease.expired).toBe(true);
			expect(expired.ok).toBe(false);
		});

		it("supports CLI `crimson doctor --support-bundle` and `--support-bundle --json`", () => {
			const cliEntry = path.resolve(
				import.meta.dirname,
				"..",
				"dist",
				"__main__.js",
			);
			if (!fs.existsSync(cliEntry)) return;

			const secretKey = "crm_cli_secret_ts_token_123456789";
			const out = execFileSync(
				process.execPath,
				[cliEntry, "doctor", "--support-bundle", "--json"],
				{
					env: {
						...process.env,
						CRIMSON_LICENSE_KEY: secretKey,
					},
					encoding: "utf8",
				},
			);
			const parsed = JSON.parse(out);
			expect(parsed.format).toBe("crimson-support-bundle-v1");
			expect(parsed.lease.license_key_configured).toBe(true);
			expect(out).not.toContain(secretKey);
		});
	});

	describe("2. exportIdentity & importIdentity (Replayable Hardware Persona Snapshot)", () => {
		it("extracts rotated GPU + farbling tokens, strips proxy/geoip keys, verifies HMAC, and replays across restarts & NewContext", async () => {
			let ipCall = 0;
			const ips = ["198.51.100.11", "203.0.113.99"];
			const geos = [
				new Geolocation(
					new Locale("en", "US"),
					-74.0,
					40.7,
					"America/New_York",
				),
				new Geolocation(new Locale("de", "DE"), 13.4, 52.5, "Europe/Berlin"),
			];
			utilsDeps.geoipAllowed = () => {};
			utilsDeps.publicIp = async () => ips[ipCall] ?? "203.0.113.99";
			utilsDeps.getGeolocation = async () => {
				const g = geos[ipCall] ?? geos[1];
				ipCall++;
				return g;
			};

			const launch1 = await buildLaunchOptions(
				baseOpts({
					rotateIdentity: true,
					proxy: "socks5://acct42:pw_one@198.51.100.11:1080",
					geoip: true,
				}),
			);
			const cfg1 = launchConfig(launch1);
			expect(cfg1["webrtc:ipv4"]).toBe("198.51.100.11");
			expect(cfg1.timezone).toBe("America/New_York");
			expect(cfg1["proxy:socks5Credentials"]).toBeDefined();

			const snap = exportIdentity(launch1, { hmacKey: "acct-42-hmac-key" });
			expect(snap.format).toBe(IDENTITY_SNAPSHOT_FORMAT);
			expect(snap.schema_version).toBe(1);
			expect(snap.os).toBe("windows");
			expect(snap.rotate_identity).toBe(true);
			expect(snap.hmac_sha256).toMatch(/^[0-9a-f]{64}$/);

			const snapJson = JSON.stringify(snap);
			expect(snapJson).not.toContain("pw_one");
			expect(snapJson).not.toContain("198.51.100.11");
			expect(snapJson).not.toContain("America/New_York");
			for (const eph of [
				"proxy:socks5Credentials",
				"webrtc:ipv4",
				"geolocation:latitude",
				"timezone",
				"locale:intl",
				"connection.rtt",
			]) {
				expect(snap.config[eph]).toBeUndefined();
			}

			const pinnedKeys = [
				"webGl:vendor",
				"webGl:renderer",
				"canvas:farblingToken",
				"webGl:farblingToken",
				"AudioContext:profileToken",
				"fonts:metricToken",
				"navigator.userAgent",
				"navigator.platform",
				"navigator.hardwareConcurrency",
				"userAgentData.platform",
				"screen.width",
				"screen.height",
				"window.outerWidth",
				"window.outerHeight",
				"fonts",
				"voices",
			];
			for (const key of pinnedKeys) {
				expect(snap.config[key]).toEqual(cfg1[key]);
			}

			// Replay on restart with a new German proxy: hardware persona stays identical!
			const restored = importIdentity(snapJson, {
				hmacKey: "acct-42-hmac-key",
			});
			const launch2 = await buildLaunchOptions({
				...baseOpts(),
				...restored,
				proxy: "socks5://acct42_de:pw_two@203.0.113.99:1080",
				geoip: true,
			});
			const cfg2 = launchConfig(launch2);
			for (const key of pinnedKeys) {
				expect(cfg2[key]).toEqual(cfg1[key]);
			}
			expect(cfg2["webrtc:ipv4"]).toBe("203.0.113.99");
			expect(cfg2.timezone).toBe("Europe/Berlin");

			// Unseal support + HMAC tamper detection
			const { lease } = makeSignedLease();
			const sealedLaunch = await buildLaunchOptions(
				baseOpts({
					rotateIdentity: true,
					lease,
					sealConfig: true,
					iKnowWhatImDoing: true,
				}),
			);
			const unsealedSnap = exportIdentity(sealedLaunch, {
				hmacKey: "seal-hmac",
			});
			expect(unsealedSnap.config["webGl:farblingToken"]).toMatch(
				/^[0-9a-f]{32}$/,
			);

			expect(() => importIdentity(snap, { hmacKey: "wrong-hmac" })).toThrow(
				/HMAC verification failed/,
			);
			const tampered = structuredClone(snap);
			tampered.config["canvas:farblingToken"] = "f".repeat(32);
			expect(() =>
				importIdentity(tampered, { hmacKey: "acct-42-hmac-key" }),
			).toThrow(/HMAC verification failed/);

			// Replay into NewContext & export from Browser instance
			const cdpCalls: Array<[string, any]> = [];
			let ctxQueryCount = 0;
			const fakeBrowser: any = {
				newBrowserCDPSession: async () => ({
					send: async (method: string, params?: any) => {
						cdpCalls.push([method, params]);
						if (method === "Target.getBrowserContexts") {
							ctxQueryCount++;
							return {
								browserContextIds: ctxQueryCount === 1 ? [] : ["ctx-42"],
							};
						}
						return {};
					},
					detach: async () => {},
				}),
				newContext: async (opts: any) => ({ opts }),
			};
			const hostOpts = await buildLaunchOptions(
				baseOpts({ locale: "en-US", rotateIdentity: true }),
			);
			attachContextDefaults(fakeBrowser, hostOpts);

			const fromBrowser = exportIdentity(fakeBrowser);
			expect(fromBrowser.config["webGl:renderer"]).toBe(
				launchConfig(hostOpts)["webGl:renderer"],
			);

			await NewContext(
				fakeBrowser,
				importIdentity(snap, { hmacKey: "acct-42-hmac-key" }),
			);
			const setCall = cdpCalls.find(
				([m]) => m === "Target.setBrowserContextIdentity",
			);
			expect(setCall).toBeDefined();
			if (!setCall) throw new Error("missing Target.setBrowserContextIdentity");
			const ctxIdentity = JSON.parse(setCall[1].identity);
			for (const k of [
				"webGl:vendor",
				"webGl:renderer",
				"canvas:farblingToken",
				"webGl:farblingToken",
				"AudioContext:profileToken",
				"fonts:metricToken",
				"fonts",
				"voices",
			]) {
				expect(ctxIdentity[k]).toEqual(cfg1[k]);
			}
		});
	});

	describe("3. exportSession & importSession (Encrypted Portable Session State + NewContext Hydration)", () => {
		it("encrypts cookies + localStorage + sessionStorage with AES-256-GCM and hydrates NewContext after setBrowserContextIdentity", async () => {
			const fakeSourceCtx = {
				pages: () => [
					{
						evaluate: async () => ({
							origin: "https://dashboard.example.com",
							localStorage: [
								{ name: "access_token", value: "tok_live_secret_777" },
								{ name: "sidebar", value: "collapsed" },
							],
							sessionStorage: [{ name: "wizard_step", value: "2" }],
						}),
					},
				],
				storageState: async () => ({
					cookies: [
						{
							name: "session_id",
							value: "sid_secret_cookie_888",
							domain: ".example.com",
							path: "/",
							httpOnly: true,
							secure: true,
							sameSite: "Lax",
						},
					],
					origins: [
						{
							origin: "https://auth.example.com",
							localStorage: [{ name: "oauth_state", value: "verified" }],
						},
					],
				}),
			};

			const sessionFile = path.join(tmpDir, "acct42.session.enc.json");
			const encrypted = await asyncExportSession(fakeSourceCtx, {
				passphrase: "enterprise-vault-passphrase",
				path: sessionFile,
			});
			expect(encrypted.format).toBe(ENCRYPTED_SESSION_FORMAT);
			expect(encrypted.encrypted).toBe(true);

			const rawFile = fs.readFileSync(sessionFile, "utf8");
			expect(rawFile).not.toContain("tok_live_secret_777");
			expect(rawFile).not.toContain("sid_secret_cookie_888");
			expect(rawFile).not.toContain("oauth_state");

			await expect(importSession({}, sessionFile)).rejects.toThrow(/encrypted/);
			await expect(
				importSession({}, sessionFile, { passphrase: "wrong-password" }),
			).rejects.toThrow(/invalid passphrase or tampered/);

			const tampered = { ...encrypted };
			tampered.ciphertext = `${tampered.ciphertext.slice(0, -4)}${
				tampered.ciphertext.endsWith("AAAA") ? "BBBB" : "AAAA"
			}`;
			expect(() =>
				decryptSessionState(tampered, "enterprise-vault-passphrase"),
			).toThrow(/invalid passphrase or tampered/);

			// Hydrate onto NewContext AFTER Target.setBrowserContextIdentity
			const timeline: string[] = [];
			const hydratedCookies: any[] = [];
			const initScripts: string[] = [];
			let cdpCount = 0;

			const fakeBrowser: any = {
				newBrowserCDPSession: async () => ({
					send: async (method: string) => {
						timeline.push(method);
						if (method === "Target.getBrowserContexts") {
							cdpCount++;
							return {
								browserContextIds: cdpCount === 1 ? [] : ["ctx-session"],
							};
						}
						return {};
					},
					detach: async () => {
						timeline.push("detach");
					},
				}),
				newContext: async () => {
					timeline.push("newContext");
					return {
						pages: () => [],
						addCookies: async (cookies: any[]) => {
							timeline.push("addCookies");
							hydratedCookies.push(...cookies);
						},
						addInitScript: async (script: string) => {
							timeline.push("addInitScript");
							initScripts.push(script);
						},
					};
				},
			};

			attachContextDefaults(
				fakeBrowser,
				await buildLaunchOptions(baseOpts({ locale: "en-US" })),
			);
			const ctx = await NewContext(fakeBrowser);
			const res = await asyncImportSession(ctx, sessionFile, {
				passphrase: "enterprise-vault-passphrase",
			});

			expect(res.cookiesImported).toBe(1);
			expect(res.originsImported).toBe(2);
			expect(res.initScriptInstalled).toBe(true);
			expect(timeline.indexOf("Target.setBrowserContextIdentity")).toBeLessThan(
				timeline.indexOf("addCookies"),
			);
			expect(timeline.indexOf("addCookies")).toBeLessThan(
				timeline.indexOf("addInitScript"),
			);
			expect(hydratedCookies[0].value).toBe("sid_secret_cookie_888");
			expect(initScripts).toHaveLength(1);

			// Execute the hydration init script in isolated VM contexts per origin
			const makeStorage = (initial: Record<string, string> = {}) => {
				const store = new Map(Object.entries(initial));
				return {
					get length() {
						return store.size;
					},
					key: (i: number) => Array.from(store.keys())[i] ?? null,
					getItem: (k: string) => store.get(k) ?? null,
					setItem: (k: string, v: string) => store.set(String(k), String(v)),
					dump: () => Object.fromEntries(store),
				};
			};

			const evalOrigin = (
				origin: string,
				existingLocal: Record<string, string> = {},
			) => {
				const ls = makeStorage(existingLocal);
				const ss = makeStorage();
				const win: Record<string, any> = {
					location: { origin },
					localStorage: ls,
					sessionStorage: ss,
				};
				const initialKeys = Object.keys(win);
				vm.runInNewContext(initScripts[0], { window: win });
				const extraGlobals = Object.keys(win).filter(
					(k) => !initialKeys.includes(k),
				);
				return { local: ls.dump(), session: ss.dump(), extraGlobals };
			};

			const dash = evalOrigin("https://dashboard.example.com");
			expect(dash.local).toEqual({
				access_token: "tok_live_secret_777",
				sidebar: "collapsed",
			});
			expect(dash.session).toEqual({ wizard_step: "2" });
			expect(dash.extraGlobals).toEqual([]);

			// Subsequent navigation after token rotation does not overwrite mutated value
			const dashReload = evalOrigin("https://dashboard.example.com", {
				access_token: "rotated_new_token",
			});
			expect(dashReload.local).toEqual({
				access_token: "rotated_new_token",
				sidebar: "collapsed",
			});

			const auth = evalOrigin("https://auth.example.com");
			expect(auth.local).toEqual({ oauth_state: "verified" });

			const other = evalOrigin("https://unrelated.example.net");
			expect(other.local).toEqual({});
			expect(other.session).toEqual({});

			// Unencrypted export/import round-trip also works
			const plain = await exportSession(fakeSourceCtx);
			expect("encrypted" in plain).toBe(false);
		});
	});

	describe("4. preflightProxy (Pre-Flight Proxy & 4G Health Inspector)", () => {
		it("recommends networkProfile tiers, resolves GeoIP country/timezone, and catches CGNAT/private leaks", async () => {
			// Cold tunnel latency (~5 RTTs) on desktop never recommends 3g/2g
			expect(recommendNetworkProfile(80)).toBe("broadband");
			expect(recommendNetworkProfile(220)).toBe("5g");
			expect(recommendNetworkProfile(600)).toBe("4g");
			expect(recommendNetworkProfile(1400)).toBe("4g");
			expect(recommendNetworkProfile(2200)).toBe("4g");
			expect(recommendNetworkProfile(1800, { mobile: true })).toBe("3g");
			expect(recommendNetworkProfile(2500, { mobile: true })).toBe("2g");
			expect(
				recommendNetworkProfile(320, { mobile: true, coldTunnel: false }),
			).toBe("3g");
			expect(
				recommendNetworkProfile(600, { mobile: true, coldTunnel: false }),
			).toBe("2g");

			utilsDeps.getGeolocation = async () =>
				new Geolocation(new Locale("ja", "JP"), 139.69, 35.68, "Asia/Tokyo");

			const okRes = await preflightProxy(
				"socks5://jp_user:jp_secret@198.51.100.20:1080",
				{
					expectedCountry: "jp",
					probeFn: async () => {
						await new Promise((r) => setTimeout(r, 400));
						return "198.51.100.20";
					},
				},
			);
			expect(okRes.ok).toBe(true);
			expect(okRes.proxy).not.toContain("jp_user");
			expect(okRes.proxy).not.toContain("jp_secret");
			expect(okRes.exitIp).toBe("198.51.100.20");
			expect(okRes.country).toBe("JP");
			expect(okRes.timezone).toBe("Asia/Tokyo");
			expect(okRes.countryMatch).toBe(true);
			expect(okRes.networkProfile).toBe("4g");

			const launched = await buildLaunchOptions(
				baseOpts({ networkProfile: okRes.networkProfile ?? undefined }),
			);
			expect(launchConfig(launched)["connection.effectiveType"]).toBe("4g");

			// Country mismatch fails with actionable remediation
			const mismatch = await preflightProxy("http://198.51.100.20:8080", {
				expectedCountry: "US",
				probeFn: async () => "198.51.100.20",
			});
			expect(mismatch.ok).toBe(false);
			expect(mismatch.errorCode).toBe("country_mismatch");
			expect(mismatch.country).toBe("JP");
			expect(mismatch.countryMatch).toBe(false);

			// Non-public & CGNAT leak detection
			for (const badIp of [
				"100.64.99.1",
				"192.168.1.50",
				"127.0.0.1",
				"fc00::dead:beef",
			]) {
				const leak = await preflightProxy("http://198.51.100.20:8080", {
					probeFn: async () => badIp,
				});
				expect(leak.ok).toBe(false);
				expect(leak.nonPublicLeak).toBe(true);
				expect(leak.errorCode).toBe("non_public_ip");
			}
		});

		it("diagnoses real local HTTP 407 auth, HTTP 200 tunnel, SOCKS5 RFC 1929 auth failure, DNS, and timeout", async () => {
			const invalid = await preflightProxy("ftp://127.0.0.1:21");
			expect(invalid.ok).toBe(false);
			expect(invalid.errorCode).toBe("invalid_proxy");

			// Local HTTP proxy server testing 407 vs 200 Basic Auth
			const httpProxy = http.createServer((req, res) => {
				const expectedAuth = `Basic ${Buffer.from("alice:goodpw").toString("base64")}`;
				if (req.headers["proxy-authorization"] !== expectedAuth) {
					res.writeHead(407, { "Proxy-Authenticate": 'Basic realm="test"' });
					res.end();
					return;
				}
				res.writeHead(200, { "Content-Type": "text/plain" });
				res.end("203.0.113.44\n");
			});
			await new Promise<void>((resolve) =>
				httpProxy.listen(0, "127.0.0.1", resolve),
			);
			const httpPort = (httpProxy.address() as net.AddressInfo).port;

			try {
				const authFail = await preflightProxy(
					`http://alice:badpw@127.0.0.1:${httpPort}`,
					{
						probeUrl: "http://example.com/ip",
						timeout: 3.0,
					},
				);
				expect(authFail.ok).toBe(false);
				expect(authFail.errorCode).toBe("auth_failed");
				expect(JSON.stringify(authFail)).not.toContain("badpw");

				const authOk = await preflightProxy(
					`http://alice:goodpw@127.0.0.1:${httpPort}`,
					{
						probeUrl: "http://example.com/ip",
						timeout: 3.0,
					},
				);
				expect(authOk.ok).toBe(true);
				expect(authOk.exitIp).toBe("203.0.113.44");
				expect(JSON.stringify(authOk)).not.toContain("goodpw");
			} finally {
				httpProxy.close();
			}

			// Local SOCKS5 server rejecting RFC 1929 credentials
			const socksSrv = net.createServer((sock) => {
				let step = 0;
				sock.on("data", () => {
					if (step === 0) {
						step = 1;
						sock.write(Buffer.from([0x05, 0x02]));
					} else {
						sock.write(Buffer.from([0x01, 0x01]));
						sock.end();
					}
				});
			});
			await new Promise<void>((resolve) =>
				socksSrv.listen(0, "127.0.0.1", resolve),
			);
			const socksPort = (socksSrv.address() as net.AddressInfo).port;

			try {
				const socksFail = await preflightProxy(
					`socks5://bob:wrong@127.0.0.1:${socksPort}`,
					{
						probeUrl: "http://example.com/ip",
						timeout: 3.0,
					},
				);
				expect(socksFail.ok).toBe(false);
				expect(socksFail.errorCode).toBe("auth_failed");
			} finally {
				socksSrv.close();
			}

			// DNS & timeout classification
			const dnsErr = Object.assign(
				new Error("getaddrinfo ENOTFOUND bad.proxy"),
				{
					code: "ENOTFOUND",
				},
			);
			const dnsRes = await preflightProxy("http://bad.proxy:8080", {
				probeFn: async () => {
					throw dnsErr;
				},
			});
			expect(dnsRes.ok).toBe(false);
			expect(dnsRes.errorCode).toBe("dns_failed");

			const timeoutRes = await preflightProxy("http://198.51.100.1:8080", {
				probeFn: async () => {
					throw new Error("GET timed out after 1000 ms");
				},
			});
			expect(timeoutRes.ok).toBe(false);
			expect(timeoutRes.errorCode).toBe("timeout");

			// Dual-stack HTTP + SOCKS5 + RFC 1928 UDP ASSOCIATE detection & scheme upgrade
			expect(
				upgradeProxyScheme("http://alice:p%2520s%40cret@198.51.100.10:5010"),
			).toBe("socks5://alice:p%2520s%40cret@198.51.100.10:5010");
			expect(upgradeProxyScheme("http://alice:pw@198.51.100.10")).toBe(
				"socks5://alice:pw@198.51.100.10:80",
			);
			expect(
				upgradeProxyScheme({
					server: "http://198.51.100.10:5010",
					username: "u",
					password: "p",
				}),
			).toEqual({
				server: "socks5://198.51.100.10:5010",
				username: "u",
				password: "p",
			});

			const dualSrv = net.createServer((sock) => {
				let buf = Buffer.alloc(0);
				let mode: "unknown" | "socks_auth" | "socks_cmd" | "http" = "unknown";
				sock.on("data", (chunk) => {
					buf = Buffer.concat([buf, chunk]);
					if (mode === "unknown") {
						if (buf[0] === 0x05) {
							if (buf.length < 4) return;
							buf = buf.subarray(4);
							mode = "socks_auth";
							sock.write(Buffer.from([0x05, 0x02]));
						} else {
							mode = "http";
						}
					}
					if (mode === "http") {
						const text = buf.toString("latin1");
						if (!text.includes("\r\n\r\n")) return;
						const expected = `Basic ${Buffer.from("alice:s@cret").toString("base64")}`;
						if (!text.includes(`Proxy-Authorization: ${expected}`)) {
							sock.end(
								"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
							);
						} else {
							sock.end(
								"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n198.51.100.88",
							);
						}
						return;
					}
					if (mode === "socks_auth") {
						const want = Buffer.from("\x01\x05alice\x06s@cret", "binary");
						if (buf.length < want.length) return;
						const got = buf.subarray(0, want.length);
						buf = buf.subarray(want.length);
						if (!got.equals(want)) {
							sock.end(Buffer.from([0x01, 0x01]));
							return;
						}
						mode = "socks_cmd";
						sock.write(Buffer.from([0x01, 0x00]));
					}
					if (mode === "socks_cmd") {
						if (buf.length < 10) return;
						// Reply VER=5, REP=0, RSV=0, ATYP=1, 127.0.0.1:16680 (0x4128)
						sock.write(
							Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x41, 0x28]),
						);
						buf = Buffer.alloc(0);
					}
				});
			});
			await new Promise<void>((resolve) =>
				dualSrv.listen(0, "127.0.0.1", resolve),
			);
			const dualPort = (dualSrv.address() as net.AddressInfo).port;
			try {
				const dualRes = await preflightProxy(
					`http://alice:s%40cret@127.0.0.1:${dualPort}`,
					{
						probeUrl: "http://example.com/ip",
						probeSocks5: true,
						timeout: 3.0,
					},
				);
				expect(dualRes.ok).toBe(true);
				expect(dualRes.scheme).toBe("http");
				expect(dualRes.supportsSocks5).toBe(true);
				expect(dualRes.supportsUdp).toBe(true);
				expect(dualRes.recommendedScheme).toBe("socks5");
				expect(dualRes.recommendedProxy).toBe(
					`socks5://[REDACTED]@127.0.0.1:${dualPort}`,
				);
				expect(dualRes.estimatedRttMs).toBeGreaterThanOrEqual(50);
				const serializedDual = JSON.stringify(dualRes);
				expect(serializedDual).not.toContain("s@cret");
				expect(serializedDual).not.toContain("s%40cret");
				expect(serializedDual).not.toContain("alice");
			} finally {
				dualSrv.close();
			}
		});
	});
});
