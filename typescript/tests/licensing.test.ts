import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { chromium } from "playwright-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as crimsonIndex from "../src/index.js";
import {
	acquireLease,
	b64urlDecode,
	b64urlEncode,
	deriveSealIv,
	deriveSealKey,
	ed25519GenerateKeypair,
	ed25519Sign,
	type FetchLike,
	getLeaseRefresher,
	LeaseRefresher,
	LicenseClient,
	LicenseError,
	machineFingerprint,
	parseLease,
	removeTempLeaseFile,
	SeatLimitError,
	sealConfigChunks,
	unsealConfigChunks,
	verifyLeaseLocally,
	writeLeaseFileAtomic,
} from "../src/licensing.js";
import { launchPuppeteer } from "../src/puppeteer.js";
import { launchServer } from "../src/server.js";
import { NewBrowser } from "../src/sync_api.js";
import { launchOptions, utilsDeps } from "../src/utils.js";

function makeSignedLease(
	seed: Buffer,
	overrides: Partial<Record<string, unknown>> = {},
): { lease: string; payload: Record<string, unknown> } {
	const now = Math.floor(Date.now() / 1000);
	const payload: Record<string, unknown> = {
		v: 1,
		sub: "acct_ts_test",
		tier: "pro",
		iat: now,
		exp: now + 3600,
		grace: 900,
		nonce: "a1".repeat(32),
		machine: "",
		seats: 4,
		sealed_key: "b2".repeat(32),
		...overrides,
	};
	const payloadBytes = Buffer.from(JSON.stringify(payload), "utf8");
	const sig = ed25519Sign(seed, payloadBytes);
	return {
		lease: `${b64urlEncode(payloadBytes)}.${b64urlEncode(sig)}`,
		payload,
	};
}

function makeTempDir(): string {
	return fs.mkdtempSync(path.join(os.tmpdir(), "crimson-licensing-"));
}

function makeFakeBinary(dir: string): string {
	const exe = path.join(
		dir,
		process.platform === "win32" ? "crimson.exe" : "crimson",
	);
	fs.writeFileSync(exe, "");
	fs.writeFileSync(
		path.join(dir, "version.json"),
		JSON.stringify({ version: "140.0.7339.127", product: "chromium" }),
		"utf8",
	);
	return exe;
}

const origAcquireLease = utilsDeps.acquireLease;
const tempDirs: string[] = [];

afterEach(() => {
	utilsDeps.acquireLease = origAcquireLease;
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
	while (tempDirs.length > 0) {
		const d = tempDirs.pop();
		if (d) fs.rmSync(d, { recursive: true, force: true });
	}
});

describe("public exports", () => {
	it("re-exports all licensing symbols from index.ts", () => {
		expect(crimsonIndex.LicenseClient).toBe(LicenseClient);
		expect(crimsonIndex.LicenseError).toBe(LicenseError);
		expect(crimsonIndex.SeatLimitError).toBe(SeatLimitError);
		expect(crimsonIndex.LeaseRefresher).toBe(LeaseRefresher);
		expect(crimsonIndex.acquireLease).toBe(acquireLease);
		expect(crimsonIndex.verifyLeaseLocally).toBe(verifyLeaseLocally);
		expect(crimsonIndex.sealConfigChunks).toBe(sealConfigChunks);
		expect(crimsonIndex.unsealConfigChunks).toBe(unsealConfigChunks);
		expect(crimsonIndex.machineFingerprint).toBe(machineFingerprint);
	});
});



describe("AES-256-GCM sealed config transport", () => {
	it("roundtrips multi-chunk sealed config and rejects tampered tags or chunk gaps", () => {
		const sealedKey = "33".repeat(32);
		const nonce = "44".repeat(32);
		const cfg = {
			"navigator.userAgent": "Mozilla/5.0 Chrome/140.0.0.0",
			"navigator.languages": ["en-US", "en"],
			"screen.width": 2560,
			"screen.height": 1440,
			timezone: "Europe/Berlin",
			unicode: "über-東京-test",
		};
		expect(deriveSealKey(sealedKey, nonce).length).toBe(32);
		expect(deriveSealIv(nonce, 1).length).toBe(12);

		const sealed = sealConfigChunks(cfg, { sealedKey, nonce, chunkSize: 40 });
		expect(Object.keys(sealed).length).toBeGreaterThanOrEqual(3);
		expect(unsealConfigChunks(sealed, { sealedKey, nonce })).toEqual(cfg);

		// Tampered auth tag
		const tamperedEnv = { ...sealed };
		const bytes = Buffer.from(
			b64urlDecode(tamperedEnv.CRIMSON_CONFIG_SEALED_1),
		);
		bytes[bytes.length - 1] ^= 0xff;
		tamperedEnv.CRIMSON_CONFIG_SEALED_1 = b64urlEncode(bytes);
		expect(() => unsealConfigChunks(tamperedEnv, { sealedKey, nonce })).toThrow(
			LicenseError,
		);

		// Missing chunk 2 gap
		const { CRIMSON_CONFIG_SEALED_2: _omitted, ...gapEnv } = sealed;
		expect(() => unsealConfigChunks(gapEnv, { sealedKey, nonce })).toThrow(
			LicenseError,
		);
	});
});

describe("LeaseRefresher", () => {
	it("writes CRIMSON_LEASE_FILE atomically and recovers after transient error", async () => {
		const dir = makeTempDir();
		tempDirs.push(dir);
		const leaseFile = path.join(dir, "sub", "crimson.lease");
		const kp = ed25519GenerateKeypair();

		let calls = 0;
		const fetchImpl: FetchLike = async (_url, init) => {
			calls += 1;
			if (calls === 2) {
				throw new Error("simulated network blip");
			}
			const body = JSON.parse(String(init?.body ?? "{}")) as {
				session_id: string;
			};
			const { lease } = makeSignedLease(kp.seed, {
				nonce: calls.toString(16).padStart(64, "0"),
			});
			return {
				status: 200,
				text: async () =>
					JSON.stringify({
						lease,
						session_id: body.session_id,
						refresh_after_sec: 0.04,
					}),
			};
		};

		const client = new LicenseClient({
			licenseKey: "cr_live_refresher",
			licenseUrl: "https://license.example",
			pubkeyHex: kp.pubkeyHex,
			fetchImpl,
		});
		const errors: unknown[] = [];
		const refresher = new LeaseRefresher(client, leaseFile, {
			initialBackoffMs: 25,
			maxBackoffMs: 100,
			onError: (e) => errors.push(e),
		});

		await refresher.start();
		try {
			const deadline = Date.now() + 3000;
			while (
				Date.now() < deadline &&
				(refresher.refreshCount < 2 || refresher.errorCount < 1)
			) {
				await new Promise((r) => setTimeout(r, 20));
			}
			expect(refresher.errorCount).toBeGreaterThanOrEqual(1);
			expect(refresher.refreshCount).toBeGreaterThanOrEqual(2);
			expect(errors.length).toBeGreaterThanOrEqual(1);
			const disk = fs.readFileSync(leaseFile, "utf8").trim();
			expect(verifyLeaseLocally(disk, kp.pubkeyHex).v).toBe(1);
		} finally {
			refresher.stop();
		}

		const written = writeLeaseFileAtomic(path.join(dir, "atomic.lease"), "x.y");
		expect(fs.readFileSync(written, "utf8")).toBe("x.y\n");
	});
});

describe("launchOptions licensing & sealed-config wiring", () => {
	it("injects CRIMSON_LEASE, writes CRIMSON_LEASE_FILE, and seals config when enabled", async () => {
		const dir = makeTempDir();
		tempDirs.push(dir);
		const exe = makeFakeBinary(dir);
		const kp = ed25519GenerateKeypair();
		const { lease, payload } = makeSignedLease(kp.seed);
		const leaseFile = path.join(dir, "launch.lease");

		// 1. Default launch without license args leaves plaintext CRIMSON_CONFIG_* untouched
		const plainOpts = await launchOptions({
			executablePath: exe,
			headless: true,
			canvasNoise: false,
			env: {},
			iKnowWhatImDoing: true,
		});
		expect(plainOpts.env.CRIMSON_LEASE).toBeUndefined();
		expect(plainOpts.env.CRIMSON_CONFIG_SEALED_1).toBeUndefined();
		expect(
			Object.keys(plainOpts.env).some((k) => /^CRIMSON_CONFIG_\d+$/.test(k)),
		).toBe(true);

		// 2. Explicit lease + leaseFile + sealConfig replaces plaintext CRIMSON_CONFIG_*
		const sealedOpts = await launchOptions({
			executablePath: exe,
			headless: true,
			canvasNoise: false,
			env: {},
			lease,
			leaseFile,
			sealConfig: true,
			iKnowWhatImDoing: true,
		});
		expect(sealedOpts.env.CRIMSON_LEASE).toBe(lease);
		expect(sealedOpts.env.CRIMSON_LEASE_FILE).toBe(leaseFile);
		expect(fs.readFileSync(leaseFile, "utf8").trim()).toBe(lease);
		expect(
			Object.keys(sealedOpts.env).some((k) => /^CRIMSON_CONFIG_\d+$/.test(k)),
		).toBe(false);
		expect(sealedOpts.env.CRIMSON_CONFIG_SEALED_1).toBeTypeOf("string");
		const unsealed = unsealConfigChunks(sealedOpts.env, {
			sealedKey: String(payload.sealed_key),
			nonce: String(payload.nonce),
		});
		expect(typeof unsealed["navigator.userAgent"]).toBe("string");

		// 3. Auto-acquisition via licenseKey + licenseUrl
		const calls: Array<{ key?: string; url?: string }> = [];
		utilsDeps.acquireLease = async (opts = {}) => {
			calls.push({ key: opts.licenseKey, url: opts.licenseUrl });
			const parsed = parseLease(lease);
			return {
				lease,
				payload: parsed.payload,
				sessionId: "auto-ts-sess",
				refreshAfterSec: 1800,
				session_id: "auto-ts-sess",
				refresh_after_sec: 1800,
				sealed_key: String(parsed.payload.sealed_key),
				nonce: String(parsed.payload.nonce),
				exp: Number(parsed.payload.exp),
				grace: Number(parsed.payload.grace),
				tier: String(parsed.payload.tier),
				sub: String(parsed.payload.sub),
			};
		};
		const autoOpts = await launchOptions({
			executablePath: exe,
			headless: true,
			canvasNoise: false,
			env: {},
			licenseKey: "cr_live_auto_ts",
			licenseUrl: "https://license.example",
			sealConfig: true,
			iKnowWhatImDoing: true,
		});
		expect(calls).toEqual([
			{ key: "cr_live_auto_ts", url: "https://license.example" },
		]);
		expect(autoOpts.env.CRIMSON_LEASE).toBe(lease);
		expect(autoOpts.env.CRIMSON_CONFIG_SEALED_1).toBeTypeOf("string");

		// 4. sealConfig without any lease fails loudly
		await expect(
			launchOptions({
				executablePath: exe,
				headless: true,
				canvasNoise: false,
				env: {},
				sealConfig: true,
				iKnowWhatImDoing: true,
			}),
		).rejects.toBeInstanceOf(LicenseError);

		expect(machineFingerprint().length).toBe(16);
		if (autoOpts.env.CRIMSON_LEASE_FILE) {
			removeTempLeaseFile(autoOpts.env.CRIMSON_LEASE_FILE);
		}
	});
});

async function waitUntil(
	predicate: () => boolean,
	timeoutMs = 3000,
): Promise<void> {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		if (predicate()) return;
		await new Promise((r) => setTimeout(r, 15));
	}
	expect(predicate()).toBe(true);
}

function makeHeartbeatFetchMock(seed: Buffer, refreshAfterSec = 0.04) {
	const calls: Array<{ url: string; body: Record<string, unknown> }> = [];
	const leases: string[] = [];
	const fetchImpl: FetchLike = async (url, init) => {
		const body = JSON.parse(String(init?.body ?? "{}")) as Record<
			string,
			unknown
		>;
		calls.push({ url, body });
		const idx = calls.length;
		const { lease, payload } = makeSignedLease(seed, {
			nonce: idx.toString(16).padStart(64, "0"),
			machine: String(body.machine ?? ""),
		});
		leases.push(lease);
		return {
			status: 200,
			text: async () =>
				JSON.stringify({
					lease,
					session_id: body.session_id,
					refresh_after_sec: refreshAfterSec,
					exp: payload.exp,
				}),
		};
	};
	return { fetchImpl, calls, leases };
}

describe("automatic LeaseRefresher heartbeat lifecycle", () => {
	it("wires auto temp CRIMSON_LEASE_FILE, heartbeat rotation, and teardown into NewBrowser (normal & persistent)", async () => {
		const dir = makeTempDir();
		tempDirs.push(dir);
		const exe = makeFakeBinary(dir);
		const kp = ed25519GenerateKeypair();
		const { fetchImpl, calls, leases } = makeHeartbeatFetchMock(kp.seed, 0.04);
		vi.stubGlobal("fetch", fetchImpl);

		const seenOpts: Array<Record<string, any>> = [];
		const makeFakeBrowser = () => {
			const handlers = new Map<string, Array<() => void>>();
			return {
				closed: false,
				contexts: () => [],
				on(event: string, cb: () => void) {
					const list = handlers.get(event) ?? [];
					list.push(cb);
					handlers.set(event, list);
				},
				emit(event: string) {
					for (const cb of handlers.get(event) ?? []) cb();
				},
				async close() {
					this.closed = true;
				},
			};
		};

		const fakeBrowserType: any = {
			launch: async (opts: Record<string, any>) => {
				seenOpts.push(opts);
				return makeFakeBrowser();
			},
			launchPersistentContext: async (
				_userDataDir: string,
				opts: Record<string, any>,
			) => {
				seenOpts.push(opts);
				return {
					closed: false,
					pages: () => [],
					on() {},
					async close() {
						this.closed = true;
					},
				};
			},
		};

		// 1. Dynamic lease creates temp CRIMSON_LEASE_FILE, rotates via /v1/heartbeat, cleans up on close().
		const browser: any = await NewBrowser(fakeBrowserType, {
			executablePath: exe,
			headless: true,
			canvasNoise: false,
			env: { CRIMSON_AUTO_WIDEVINE: "0" },
			licenseKey: "cr_live_ts_hb",
			licenseUrl: "https://license.example",
			iKnowWhatImDoing: true,
		});
		const launchOpts = seenOpts.at(-1);
		const tempLeaseFile = String(launchOpts?.env?.CRIMSON_LEASE_FILE);
		expect(fs.existsSync(tempLeaseFile)).toBe(true);
		if (process.platform !== "win32") {
			expect(fs.statSync(tempLeaseFile).mode & 0o777).toBe(0o600);
		}
		const refresher = getLeaseRefresher(browser);
		expect(refresher).toBeInstanceOf(LeaseRefresher);

		await waitUntil(() => (refresher?.refreshCount ?? 0) >= 1);
		expect(calls[0].url).toBe("https://license.example/v1/lease");
		expect(calls[1].url).toBe("https://license.example/v1/heartbeat");
		expect(calls[1].body.session_id).toBe(calls[0].body.session_id);
		const rotated = fs.readFileSync(tempLeaseFile, "utf8").trim();
		expect(rotated).not.toBe(leases[0]);
		expect(verifyLeaseLocally(rotated, kp.pubkeyHex).v).toBe(1);

		await browser.close();
		expect(browser.closed).toBe(true);
		expect(fs.existsSync(tempLeaseFile)).toBe(false);

		// 2. "disconnected" event stops refresher and removes temp lease file.
		const browser2: any = await NewBrowser(fakeBrowserType, {
			executablePath: exe,
			headless: true,
			canvasNoise: false,
			env: { CRIMSON_AUTO_WIDEVINE: "0" },
			licenseKey: "cr_live_ts_disc",
			licenseUrl: "https://license.example",
			iKnowWhatImDoing: true,
		});
		const tempLeaseFile2 = String(seenOpts.at(-1)?.env?.CRIMSON_LEASE_FILE);
		expect(fs.existsSync(tempLeaseFile2)).toBe(true);
		browser2.emit("disconnected");
		expect(fs.existsSync(tempLeaseFile2)).toBe(false);

		// 3. Persistent context rotates and cleans up on context.close().
		const ctx: any = await NewBrowser(fakeBrowserType, {
			persistentContext: true,
			userDataDir: path.join(dir, "profile"),
			executablePath: exe,
			headless: true,
			canvasNoise: false,
			env: { CRIMSON_AUTO_WIDEVINE: "0" },
			licenseKey: "cr_live_ts_ctx",
			licenseUrl: "https://license.example",
			iKnowWhatImDoing: true,
		});
		const ctxTempFile = String(seenOpts.at(-1)?.env?.CRIMSON_LEASE_FILE);
		const ctxRefresher = getLeaseRefresher(ctx);
		expect(ctxRefresher).toBeInstanceOf(LeaseRefresher);
		await waitUntil(() => (ctxRefresher?.refreshCount ?? 0) >= 1);
		await ctx.close();
		expect(ctx.closed).toBe(true);
		expect(fs.existsSync(ctxTempFile)).toBe(false);

		// 4. Caller-supplied leaseFile is rotated and NEVER deleted on close().
		const callerFile = path.join(dir, "caller.lease");
		const browser3: any = await NewBrowser(fakeBrowserType, {
			executablePath: exe,
			headless: true,
			canvasNoise: false,
			env: { CRIMSON_AUTO_WIDEVINE: "0" },
			licenseKey: "cr_live_ts_caller",
			licenseUrl: "https://license.example",
			leaseFile: callerFile,
			iKnowWhatImDoing: true,
		});
		const ref3 = getLeaseRefresher(browser3);
		await waitUntil(() => (ref3?.refreshCount ?? 0) >= 1);
		await browser3.close();
		expect(fs.existsSync(callerFile)).toBe(true);
		expect(
			verifyLeaseLocally(
				fs.readFileSync(callerFile, "utf8").trim(),
				kp.pubkeyHex,
			).v,
		).toBe(1);

		// 5. autoHeartbeat: false skips temp lease file and LeaseRefresher.
		const callsBeforeOff = calls.length;
		const browser4: any = await NewBrowser(fakeBrowserType, {
			executablePath: exe,
			headless: true,
			canvasNoise: false,
			env: { CRIMSON_AUTO_WIDEVINE: "0" },
			licenseKey: "cr_live_ts_off",
			licenseUrl: "https://license.example",
			autoHeartbeat: false,
			iKnowWhatImDoing: true,
		});
		expect(seenOpts.at(-1)?.env?.CRIMSON_LEASE_FILE).toBeUndefined();
		expect(getLeaseRefresher(browser4)).toBeNull();
		await new Promise((r) => setTimeout(r, 90));
		expect(calls.length).toBe(callsBeforeOff + 1);
		await browser4.close();

		// 6. Static lease skips /v1/lease and LeaseRefresher.
		const callsBeforeStatic = calls.length;
		const staticLease = makeSignedLease(kp.seed).lease;
		const browser5: any = await NewBrowser(fakeBrowserType, {
			executablePath: exe,
			headless: true,
			canvasNoise: false,
			env: { CRIMSON_AUTO_WIDEVINE: "0" },
			licenseKey: "cr_live_ts_static",
			licenseUrl: "https://license.example",
			lease: staticLease,
			iKnowWhatImDoing: true,
		});
		expect(seenOpts.at(-1)?.env?.CRIMSON_LEASE_FILE).toBeUndefined();
		expect(getLeaseRefresher(browser5)).toBeNull();
		expect(calls.length).toBe(callsBeforeStatic);
		await browser5.close();
	});

	it("wires automatic LeaseRefresher into launchPuppeteer and launchServer", async () => {
		const dir = makeTempDir();
		tempDirs.push(dir);
		const exe = makeFakeBinary(dir);
		const kp = ed25519GenerateKeypair();
		const { fetchImpl, calls, leases } = makeHeartbeatFetchMock(kp.seed, 0.04);
		vi.stubGlobal("fetch", fetchImpl);

		// Puppeteer
		let pptrOpts: Record<string, any> | undefined;
		const pptrBrowser = await launchPuppeteer(
			{
				launch: async (opts?: Record<string, any>) => {
					pptrOpts = opts;
					return {
						closed: false,
						on() {},
						async close() {
							this.closed = true;
						},
					};
				},
			},
			{
				executablePath: exe,
				headless: true,
				canvasNoise: false,
				env: { CRIMSON_AUTO_WIDEVINE: "0" },
				licenseKey: "cr_live_pptr_hb",
				licenseUrl: "https://license.example",
				iKnowWhatImDoing: true,
			},
		);
		const pptrLeaseFile = String(pptrOpts?.env?.CRIMSON_LEASE_FILE);
		const pptrRef = getLeaseRefresher(pptrBrowser);
		expect(pptrRef).toBeInstanceOf(LeaseRefresher);
		await waitUntil(() => (pptrRef?.refreshCount ?? 0) >= 1);
		expect(fs.readFileSync(pptrLeaseFile, "utf8").trim()).not.toBe(leases[0]);
		await pptrBrowser.close();
		expect(pptrBrowser.closed).toBe(true);
		expect(fs.existsSync(pptrLeaseFile)).toBe(false);

		// launchServer
		let serverOpts: Record<string, any> | undefined;
		vi.spyOn(chromium, "launchServer").mockImplementation((async (
			opts?: Record<string, any>,
		) => {
			serverOpts = opts;
			return {
				closed: false,
				wsEndpoint: () => "ws://127.0.0.1:9999/test",
				on() {},
				async close() {
					this.closed = true;
				},
			} as any;
		}) as any);

		const srv: any = await launchServer({
			executablePath: exe,
			headless: true,
			canvasNoise: false,
			env: { CRIMSON_AUTO_WIDEVINE: "0" },
			licenseKey: "cr_live_srv_hb",
			licenseUrl: "https://license.example",
			iKnowWhatImDoing: true,
		});
		const srvLeaseFile = String(serverOpts?.env?.CRIMSON_LEASE_FILE);
		const srvRef = getLeaseRefresher(srv);
		expect(srvRef).toBeInstanceOf(LeaseRefresher);
		await waitUntil(() => (srvRef?.refreshCount ?? 0) >= 1);
		expect(
			calls.some((c) => c.url === "https://license.example/v1/heartbeat"),
		).toBe(true);
		await srv.close();
		expect(srv.closed).toBe(true);
		expect(fs.existsSync(srvLeaseFile)).toBe(false);
	});
});

it.each([
	[
		429,
		"seat_limit_reached",
		"seat_limit_reached",
		{ active_seats: 2, max_seats: 2 },
	],
	[
		429,
		"seat_churn_limit_reached",
		"seat_churn_limit_reached",
		{ retry_after_sec: 87 },
	],
	[429, "rate_limited", "rate_limited", { retry_after_sec: 60 }],
	[
		403,
		"device_limit_reached",
		"device_limit_reached",
		{ device_count: 4, max_devices: 4 },
	],
	[429, "device_limit_reached", "device_limit_reached", {}],
	[429, "private-diagnostic", "rate_limited", {}],
	[429, null, "rate_limited", {}],
	[403, "private-diagnostic", "http_403", {}],
] as const)("license admission errors %i %s", async (status, reported, expected, fields) => {
	const body = {
		error: reported,
		message: "private-diagnostic",
		sub: "private-diagnostic",
		retry_after_sec: "private-diagnostic",
		device_count: true,
		max_devices: -1,
		...fields,
	};
	const client = new LicenseClient({
		licenseKey: "fixture",
		licenseUrl: "https://issuer.example",
		fetchImpl: async () => ({ status, text: async () => JSON.stringify(body) }),
	});
	const error = await client
		.acquireLease({
			machine: "fixture",
			deviceId: "fixture",
			clientVersion: "fixture",
		})
		.catch((err: LicenseError) => err);
	expect(error).toBeInstanceOf(LicenseError);
	expect(error instanceof SeatLimitError).toBe(
		expected === "seat_limit_reached",
	);
	expect(error).toMatchObject({ code: expected, statusCode: status });
	expect((error as LicenseError).details).toEqual({
		error: expected,
		...fields,
	});
	expect((error as LicenseError).message).not.toContain("private-diagnostic");
});
