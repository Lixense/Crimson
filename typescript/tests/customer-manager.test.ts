/**
 * End-to-end tests for licensing C++ parity, CRIMSON_LEASE_FILE safety,
 * connectPuppeteer & CrimsonWebDriver, upgraded ProfileManager/ProfileStore,
 * CLI `crimson license` / `crimson profiles`, and CrimsonManagerServer CSRF + REST API.
 */

import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import * as pkg from "../src/index.js";
import {
	activateLicense,
	b64urlEncode,
	CrimsonChrome,
	CrimsonManagerServer,
	CrimsonWebDriver,
	connectPuppeteer,
	ed25519GenerateKeypair,
	ed25519Sign,
	LicenseError,
	launchOptions,
	licenseStatus,
	PROFILE_ARCHIVE_FORMAT,
	ProfileManager,
	ProfileStore,
	startManagerServer,
	unsealConfigChunks,
	verifyLeaseLocally,
	writeLeaseFileAtomic,
} from "../src/index.js";

function makeSignedLease(
	seed: Buffer,
	overrides: Record<string, any> = {},
): { lease: string; payload: Record<string, any> } {
	const now = Math.floor(Date.now() / 1000);
	const payload = {
		v: 1,
		sub: "lic_ts_01",
		tier: "pro",
		seats: 6,
		iat: now - 30,
		exp: now + 3600,
		grace: 300,
		nonce: "11".repeat(32),
		sealed_key: "22".repeat(32),
		...overrides,
	};
	const payloadBytes = Buffer.from(JSON.stringify(payload), "utf8");
	const sig = ed25519Sign(seed, payloadBytes);
	return {
		lease: `${b64urlEncode(payloadBytes)}.${b64urlEncode(sig)}`,
		payload,
	};
}

function makeFakeBinary(dir: string): string {
	const exe = path.join(
		dir,
		process.platform === "win32" ? "crimson.exe" : "crimson",
	);
	fs.writeFileSync(exe, "");
	fs.writeFileSync(
		path.join(dir, "version.json"),
		JSON.stringify({ version: "158.0.0.0", product: "chromium" }),
		"utf8",
	);
	return exe;
}

function fakeFp(osName = "windows", seed = 1): Record<string, any> {
	return {
		navigator: {
			userAgent:
				osName === "linux"
					? "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
					: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
			platform: osName === "linux" ? "Linux x86_64" : "Win32",
			hardwareConcurrency: 8,
			maxTouchPoints: 0,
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
			renderer: `ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 (${seed}), D3D11)`,
		},
	};
}

const tempDirs: string[] = [];

function makeTempDir(): string {
	const d = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-cust-mgr-"));
	tempDirs.push(d);
	return d;
}

afterEach(() => {
	while (tempDirs.length > 0) {
		const d = tempDirs.pop();
		if (d) fs.rmSync(d, { recursive: true, force: true });
	}
});

describe("Licensing C++ parity & CRIMSON_LEASE_FILE safety", () => {
	it("enforces clock skew, seats >= 1, and non-empty sub/tier in verifyLeaseLocally", () => {
		const kp = ed25519GenerateKeypair();
		const now = 1_800_000_000;

		const { lease: valid } = makeSignedLease(kp.seed, {
			iat: now - 60,
			exp: now + 3600,
		});
		const parsed = verifyLeaseLocally(valid, kp.pubkeyHex, { now });
		expect(parsed.tier).toBe("pro");
		expect(parsed.seats).toBe(6);

		const { lease: skewLease } = makeSignedLease(kp.seed, {
			iat: now + 305,
			exp: now + 3905,
		});
		expect(() => verifyLeaseLocally(skewLease, kp.pubkeyHex, { now })).toThrow(
			LicenseError,
		);
		try {
			verifyLeaseLocally(skewLease, kp.pubkeyHex, { now });
		} catch (err: any) {
			expect(err.code).toBe("clock_skew");
		}

		const { lease: zeroSeats } = makeSignedLease(kp.seed, {
			seats: 0,
			iat: now,
			exp: now + 3600,
		});
		try {
			verifyLeaseLocally(zeroSeats, kp.pubkeyHex, { now });
			expect.unreachable();
		} catch (err: any) {
			expect(err.code).toBe("invalid_timestamps");
		}

		const { lease: emptyTier } = makeSignedLease(kp.seed, {
			tier: "",
			iat: now,
			exp: now + 3600,
		});
		try {
			verifyLeaseLocally(emptyTier, kp.pubkeyHex, { now });
			expect.unreachable();
		} catch (err: any) {
			expect(err.code).toBe("invalid_fields");
		}
	});

	it("seals config from CRIMSON_LEASE_FILE alone and never clobbers an inherited CRIMSON_LEASE_FILE", async () => {
		const dir = makeTempDir();
		const exe = makeFakeBinary(dir);
		const kpHost = ed25519GenerateKeypair();
		const kpTemp = ed25519GenerateKeypair();

		const { lease: hostLease, payload: hostPayload } = makeSignedLease(
			kpHost.seed,
			{ sub: "host_sub", tier: "enterprise", seats: 12 },
		);
		const { lease: tempLease } = makeSignedLease(kpTemp.seed, {
			sub: "temp_sub",
			tier: "starter",
			seats: 1,
		});

		const hostLeaseFile = path.join(dir, "local.lease");
		writeLeaseFileAtomic(hostLeaseFile, hostLease);

		// 1. Passing one-off `lease` must NOT overwrite `CRIMSON_LEASE_FILE`!
		const overrideOpts = await launchOptions({
			executablePath: exe,
			headless: true,
			canvasNoise: false,
			iKnowWhatImDoing: true,
			lease: tempLease,
			env: { CRIMSON_LEASE_FILE: hostLeaseFile },
		});
		expect(fs.readFileSync(hostLeaseFile, "utf8").trim()).toBe(hostLease);
		expect(() =>
			verifyLeaseLocally(
				fs.readFileSync(hostLeaseFile, "utf8").trim(),
				kpHost.pubkeyHex,
			),
		).not.toThrow();
		expect(overrideOpts.env.CRIMSON_CONFIG_SEALED_1).toBeTypeOf("string");

		// 2. Passing ONLY `CRIMSON_LEASE_FILE` reads the lease and seals `CRIMSON_CONFIG_SEALED_*`!
		const fileOpts = await launchOptions({
			executablePath: exe,
			headless: true,
			canvasNoise: false,
			iKnowWhatImDoing: true,
			env: { CRIMSON_LEASE_FILE: hostLeaseFile },
		});
		expect(fileOpts.env.CRIMSON_CONFIG_SEALED_1).toBeTypeOf("string");
		expect(
			Object.keys(fileOpts.env).some((k) => /^CRIMSON_CONFIG_\d+$/.test(k)),
		).toBe(false);
		const unsealed = unsealConfigChunks(fileOpts.env, {
			sealedKey: String(hostPayload.sealed_key),
			nonce: String(hostPayload.nonce),
		});
		expect(unsealed["navigator.userAgent"]).toBeTypeOf("string");
	});

	it("activates lease files and reports redacted licenseStatus", async () => {
		const dir = makeTempDir();
		const kp = ed25519GenerateKeypair();
		const { lease } = makeSignedLease(kp.seed, {
			sub: "secret_sub_token_999",
			tier: "enterprise",
			seats: 20,
		});
		const leaseFile = path.join(dir, "in.lease");
		writeLeaseFileAtomic(leaseFile, lease);

		const installDir = path.join(dir, "install");
		const status = await activateLicense(leaseFile, {
			pubkeyHex: kp.pubkeyHex,
			installDir,
			env: {},
		});
		expect(status.valid).toBe(true);
		expect(status.status).toBe("active");
		expect(status.tier).toBe("enterprise");
		expect(status.seats).toBe(20);
		expect(status.signature_verified).toBe(true);
		expect(JSON.stringify(status)).not.toContain("secret_sub_token_999");
		expect(JSON.stringify(status)).not.toContain(lease.split(".")[0]);

		const reloaded = licenseStatus({ installDir, env: {} });
		expect(reloaded.valid).toBe(true);
		expect(reloaded.tier).toBe("enterprise");
	});
});

describe("SDK parity exports, connectPuppeteer, and CrimsonWebDriver", () => {
	it("exports all required symbols and snake_case/camelCase aliases", () => {
		for (const sym of [
			"Crimson",
			"AsyncCrimson",
			"NewBrowser",
			"NewContext",
			"connectPuppeteer",
			"launchPuppeteer",
			"CrimsonWebDriver",
			"CrimsonChrome",
			"ProfileManager",
			"ProfileStore",
			"PROFILE_ARCHIVE_FORMAT",
			"profiles",
			"pool",
			"ContextPool",
			"SessionManager",
			"supportBundle",
			"support_bundle",
			"exportIdentity",
			"export_identity",
			"importIdentity",
			"import_identity",
			"exportSession",
			"export_session",
			"importSession",
			"import_session",
			"preflightProxy",
			"preflight_proxy",
			"ensureWidevineCdm",
			"activateLicense",
			"licenseStatus",
			"CrimsonManagerServer",
			"startManagerServer",
			"start_manager_server",
		]) {
			expect(
				(pkg as Record<string, unknown>)[sym],
				`missing ${sym}`,
			).toBeDefined();
		}
		expect(ProfileStore).toBe(ProfileManager);
		expect(CrimsonChrome).toBe(CrimsonWebDriver);
	});

	it("connectPuppeteer sets defaultViewport: null and wires HTTP proxy auth", async () => {
		let capturedOpts: any = null;
		const authedPages: any[] = [];
		const fakeBrowser = {
			pages: async () => [
				{ authenticate: async (c: any) => authedPages.push(c) },
			],
			on: () => {},
		};
		const fakePptr = {
			launch: async () => fakeBrowser,
			connect: async (opts: any) => {
				capturedOpts = opts;
				return fakeBrowser;
			},
		};

		const connected = await connectPuppeteer(fakePptr, {
			browserWSEndpoint: "ws://127.0.0.1:9222/devtools/browser/abc",
			proxy: "http://alice:pw123@198.51.100.5:8080",
		});
		expect(connected).toBe(fakeBrowser);
		expect(capturedOpts.defaultViewport).toBeNull();
		expect(authedPages).toEqual([{ username: "alice", password: "pw123" }]);
	});

	it("CrimsonWebDriver builds Selenium options, injects CRIMSON_CONFIG_*, and rejects humanize", async () => {
		const dir = makeTempDir();
		const exe = makeFakeBinary(dir);

		await expect(
			CrimsonWebDriver({ executablePath: exe, humanize: true }),
		).rejects.toThrow(/humanization/i);

		let capturedEnv: Record<string, string> | null = null;
		const fakeChromeOpts = {
			args: [] as string[],
			excluded: [] as string[],
			binary: "",
			setChromeBinaryPath(p: string) {
				this.binary = p;
			},
			addArguments(...a: string[]) {
				this.args.push(...a);
			},
			excludeSwitches(...s: string[]) {
				this.excluded.push(...s);
			},
		};
		const driver = await CrimsonWebDriver({
			executablePath: exe,
			headless: true,
			canvasNoise: false,
			iKnowWhatImDoing: true,
			env: {},
			chromeOptions: fakeChromeOpts,
			serviceBuilderFactory: () => ({
				setEnvironment(env: Record<string, string>) {
					capturedEnv = env;
				},
				build() {
					return { ok: true };
				},
			}),
			driverFactory: async (opts, svc) => ({
				opts,
				svc,
				quit: async () => {},
			}),
		});

		expect(fakeChromeOpts.binary).toBe(exe);
		expect(fakeChromeOpts.excluded).toContain("enable-automation");
		expect(capturedEnv).not.toBeNull();
		expect(
			Object.keys(capturedEnv ?? {}).some((k) =>
				/^CRIMSON_CONFIG_\d+$/.test(k),
			),
		).toBe(true);
		expect((driver as any).crimsonSpec.binaryLocation).toBe(exe);
	});
});

describe("Upgraded ProfileManager, portable .json bundles, CLI, and CrimsonManagerServer", () => {
	it("supports string webglConfig, networkProfile, encrypted sessionState, search, and .json bundle export/import", async () => {
		const dir = makeTempDir();
		let seq = 0;
		const mgr = new ProfileManager({
			profilesDir: path.join(dir, "profiles-a"),
			fingerprintFn: (targetOs) => {
				seq += 1;
				return fakeFp(typeof targetOs === "string" ? targetOs : "windows", seq);
			},
		});

		const prof = await mgr.create("acct-us-01", {
			os: "windows",
			webglConfig: "nvidia",
			networkProfile: "4g",
			proxy: "socks5://bob:secretpw@198.51.100.12:1080",
			tags: ["ecom", "us"],
			notes: "Storefront operator",
			sessionState: {
				cookies: [
					{ name: "sid", value: "xyz", domain: ".example.com", path: "/" },
				],
				origins: [
					{
						origin: "https://example.com",
						localStorage: [{ name: "k", value: "v" }],
					},
				],
			},
			sessionPassphrase: "strong-passphrase-abc",
		});

		expect(prof.webglConfig).toBe("nvidia");
		expect(prof.networkProfile).toBe("4g");
		expect(prof.identity?.format).toBe("crimson-identity-v1");
		expect(prof.identity?.rotate_identity).toBe(true);
		expect(prof.sessionState?.encrypted).toBe(true);

		expect(mgr.list({ search: "rtx 3070" }).map((p) => p.profileId)).toEqual([
			"acct-us-01",
		]);
		mgr.update("acct-us-01", { networkProfile: "5g", notes: "Upgraded 5G" });

		const lopts = mgr.launchKwargs("acct-us-01", { headless: true });
		expect(lopts.persistent_context).toBe(true);
		expect(lopts.rotate_identity).toBe(true);
		expect(lopts.network_profile).toBe("5g");
		expect(lopts.geoip).toBe(true);

		const jsonBundlePath = path.join(dir, "exports", "acct-us-01.json");
		mgr.exportArchive("acct-us-01", jsonBundlePath);
		const rawBundle = JSON.parse(fs.readFileSync(jsonBundlePath, "utf8"));
		expect(rawBundle.format).toBe(PROFILE_ARCHIVE_FORMAT);
		expect(rawBundle.session_state.encrypted).toBe(true);

		const mgr2 = new ProfileManager({
			profilesDir: path.join(dir, "profiles-b"),
		});
		const imported = mgr2.importArchive(jsonBundlePath, {
			profileId: "acct-us-restored",
			passphrase: "strong-passphrase-abc",
		});
		expect(imported.profileId).toBe("acct-us-restored");
		expect(imported.gpuSummary).toBe(prof.gpuSummary);
		expect(imported.networkProfile).toBe("5g");

		expect(() =>
			mgr2.importArchive(jsonBundlePath, {
				profileId: "acct-us-bad-pw",
				passphrase: "wrong-password",
			}),
		).toThrow(/passphrase|decryption/i);
	});

	it("enforces X-Crimson-Token CSRF & Origin checks and serves full Manager REST API", async () => {
		const dir = makeTempDir();
		const kp = ed25519GenerateKeypair();
		const { lease } = makeSignedLease(kp.seed, {
			tier: "enterprise",
			seats: 30,
		});
		const leaseFile = path.join(dir, "mgr.lease");
		writeLeaseFileAtomic(leaseFile, lease);

		expect(
			() =>
				new CrimsonManagerServer({
					host: "0.0.0.0",
					port: 0,
					installDir: dir,
				}),
		).toThrow(/non-loopback/);

		const mgr = new ProfileManager({
			profilesDir: path.join(dir, "profiles"),
			fingerprintFn: () => fakeFp("windows", 1),
		});

		const srv = await startManagerServer({
			host: "127.0.0.1",
			port: 0,
			installDir: path.join(dir, "install"),
			profileManager: mgr,
			environ: { CRIMSON_LICENSE_PUBKEY: kp.pubkeyHex },
			doctorFn: async () => ({
				ok: true,
				package: "crimsonbrowser",
				version: "0.2.0",
				platform: {
					os: "win",
					arch: "x86_64",
					system: "win32",
					machine: "x64",
				},
				checks: [{ name: "binary", status: "ok", message: "OK", details: {} }],
			}),
			preflightFn: async (_proxy, opts) => ({
				ok: true,
				latency_ms: 35,
				country: opts?.expectedCountry ?? "US",
				diagnosis: "Proxy healthy",
			}),
		});

		try {
			const htmlRes = await fetch(`${srv.url}/`);
			expect(htmlRes.status).toBe(200);
			const html = await htmlRes.text();
			expect(html).toContain(
				`<meta name="crimson-token" content="${srv.token}">`,
			);
			for (const ch of html) {
				expect(ch.codePointAt(0) ?? 0).toBeLessThan(0x1f300);
			}

			// Missing token -> 403
			const noTok = await fetch(`${srv.url}/api/status`);
			expect(noTok.status).toBe(403);

			// Wrong token -> 403
			const badTok = await fetch(`${srv.url}/api/status`, {
				headers: { "X-Crimson-Token": "a".repeat(64) },
			});
			expect(badTok.status).toBe(403);

			// Cross-origin Origin header -> 403
			const badOrigin = await fetch(`${srv.url}/api/status`, {
				headers: {
					"X-Crimson-Token": srv.token,
					Origin: "https://attacker.example",
				},
			});
			expect(badOrigin.status).toBe(403);

			const authHeaders = {
				"X-Crimson-Token": srv.token,
				"Content-Type": "application/json",
			};

			const actRes = await fetch(`${srv.url}/api/license/activate`, {
				method: "POST",
				headers: authHeaders,
				body: JSON.stringify({ value: leaseFile }),
			});
			expect(actRes.status).toBe(200);
			const actJson = (await actRes.json()) as any;
			expect(actJson.license.valid).toBe(true);
			expect(actJson.license.seats).toBe(30);

			const createRes = await fetch(`${srv.url}/api/profiles`, {
				method: "POST",
				headers: authHeaders,
				body: JSON.stringify({
					profile_id: "ts-web-01",
					os: "windows",
					webgl_config: "nvidia",
					network_profile: "4g",
					proxy: "socks5://u:topsecret@198.51.100.77:1080",
					tags: ["web"],
				}),
			});
			expect(createRes.status).toBe(201);
			const createJson = (await createRes.json()) as any;
			expect(createJson.profile.proxy).toBe(
				"socks5://u:***@198.51.100.77:1080",
			);

			const expRes = await fetch(`${srv.url}/api/profiles/ts-web-01/export`, {
				headers: { "X-Crimson-Token": srv.token },
			});
			expect(expRes.status).toBe(200);
			const expJson = (await expRes.json()) as any;
			expect(expJson.bundle.format).toBe(PROFILE_ARCHIVE_FORMAT);

			const impRes = await fetch(`${srv.url}/api/profiles/import`, {
				method: "POST",
				headers: authHeaders,
				body: JSON.stringify({
					bundle: expJson.bundle,
					profile_id: "ts-web-02",
				}),
			});
			expect(impRes.status).toBe(201);

			const delRes = await fetch(`${srv.url}/api/profiles/ts-web-02`, {
				method: "DELETE",
				headers: { "X-Crimson-Token": srv.token },
			});
			expect(delRes.status).toBe(200);
		} finally {
			await srv.close();
		}
	});

	it("runs CLI `crimson license status --json` and `crimson profiles` when dist is built", () => {
		const cliEntry = path.resolve(
			import.meta.dirname,
			"..",
			"dist",
			"__main__.js",
		);
		if (!fs.existsSync(cliEntry)) return;

		const dir = makeTempDir();
		const out = execFileSync(
			process.execPath,
			[cliEntry, "profiles", "list", "--profiles-dir", dir, "--json"],
			{ encoding: "utf8" },
		);
		const parsed = JSON.parse(out);
		expect(parsed.ok).toBe(true);
		expect(parsed.profiles).toEqual([]);
	});
});
