import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
	constantTimeEqual,
	handleRequest,
	type KVNamespaceLike,
	type Env as WorkerEnv,
} from "../../server/license-worker/src/index.js";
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
	LeaseRefresher,
	LicenseClient,
	LicenseError,
	machineFingerprint,
	parseLease,
	SeatLimitError,
	sealConfigChunks,
	unsealConfigChunks,
	verifyLeaseLocally,
	writeLeaseFileAtomic,
} from "../src/licensing.js";
import { launchOptions, utilsDeps } from "../src/utils.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "..", "..");
const KEYGEN_SCRIPT = path.join(
	REPO_ROOT,
	"server",
	"license-worker",
	"scripts",
	"keygen.mjs",
);

class MemoryKV implements KVNamespaceLike {
	private readonly store = new Map<string, string>();

	async get(key: string): Promise<string | null> {
		return this.store.get(key) ?? null;
	}

	async put(
		key: string,
		value: string,
		_options?: { expirationTtl?: number },
	): Promise<void> {
		this.store.set(key, value);
	}

	async delete(key: string): Promise<void> {
		this.store.delete(key);
	}
}

function makeWorkerEnv(): {
	env: WorkerEnv;
	pubkeyHex: string;
	adminToken: string;
} {
	const kp = ed25519GenerateKeypair();
	const adminToken = "admin_secret_test_token_12345";
	const env: WorkerEnv = {
		LICENSES: new MemoryKV(),
		SEATS: new MemoryKV(),
		ED25519_PRIVATE_KEY: kp.pkcs8Base64,
		ADMIN_TOKEN: adminToken,
		LEASE_TTL_SECONDS: "3600",
		LEASE_GRACE_SECONDS: "900",
	};
	return { env, pubkeyHex: kp.pubkeyHex, adminToken };
}

function makeWorkerFetch(env: WorkerEnv): FetchLike {
	return async (input: string, init?: RequestInit) => {
		const req = new Request(input, init);
		const resp = await handleRequest(req, env);
		return {
			status: resp.status,
			text: () => resp.text(),
		};
	};
}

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

describe("Cloudflare Worker license server + LicenseClient end-to-end", () => {
	it("handles /health, admin key CRUD, signed leases, seat caps, heartbeats, and revocation", async () => {
		const { env, pubkeyHex, adminToken } = makeWorkerEnv();
		expect(await constantTimeEqual("abc", "abc")).toBe(true);
		expect(await constantTimeEqual("abc", "abd")).toBe(false);
		expect(await constantTimeEqual("abc", "abcd")).toBe(false);

		// GET /health
		const healthResp = await handleRequest(
			new Request("https://license.example/health"),
			env,
		);
		expect(healthResp.status).toBe(200);
		expect(await healthResp.json()).toMatchObject({
			ok: true,
			service: "crimson-license",
		});

		// Admin route rejects bad token
		const badAdmin = await handleRequest(
			new Request("https://license.example/v1/admin/keys", {
				method: "POST",
				headers: {
					Authorization: "Bearer wrong-admin",
					"Content-Type": "application/json",
				},
				body: JSON.stringify({ sub: "acct_1", tier: "pro", max_seats: 2 }),
			}),
			env,
		);
		expect(badAdmin.status).toBe(401);

		// Create license key with max_seats=2
		const createResp = await handleRequest(
			new Request("https://license.example/v1/admin/keys", {
				method: "POST",
				headers: {
					Authorization: `Bearer ${adminToken}`,
					"Content-Type": "application/json",
				},
				body: JSON.stringify({
					sub: "acct_worker_e2e",
					tier: "enterprise",
					max_seats: 2,
				}),
			}),
			env,
		);
		expect(createResp.status).toBe(201);
		const created = (await createResp.json()) as {
			license_key: string;
			sub: string;
			max_seats: number;
		};
		expect(created.license_key.startsWith("crim_live_")).toBe(true);
		expect(created.max_seats).toBe(2);

		const workerFetch = makeWorkerFetch(env);

		// Wrong key returns 401 with received key length diagnostic (never echoes secret)
		const badClient = new LicenseClient({
			licenseKey: "cr_wrong_key_123",
			licenseUrl: "https://license.example",
			pubkeyHex,
			fetchImpl: workerFetch,
		});
		await expect(badClient.acquireLease()).rejects.toMatchObject({
			name: "LicenseError",
			statusCode: 401,
		});
		try {
			await badClient.acquireLease();
		} catch (err) {
			const msg = (err as Error).message;
			expect(msg).toContain("16");
			expect(msg).not.toContain("cr_wrong_key_123");
		}

		// Acquire 2 seats via LicenseClient with local Ed25519 verification
		const client = new LicenseClient({
			licenseKey: created.license_key,
			licenseUrl: "https://license.example",
			pubkeyHex,
			fetchImpl: workerFetch,
		});
		const seat1 = await client.acquireLease({
			sessionId: "seat-1",
			machine: "1122334455667788",
		});
		expect(seat1.sub).toBe("acct_worker_e2e");
		expect(seat1.tier).toBe("enterprise");
		expect(seat1.payload.seats).toBe(2);
		expect(seat1.payload.machine).toBe("1122334455667788");

		const seat2 = await client.acquireLease({
			sessionId: "seat-2",
			machine: "8877665544332211",
		});
		expect(seat2.sessionId).toBe("seat-2");

		// 3rd distinct seat hits 429 SeatLimitError
		await expect(
			client.acquireLease({ sessionId: "seat-3" }),
		).rejects.toBeInstanceOf(SeatLimitError);

		// Heartbeat on existing seat-1 succeeds and rotates nonce + sealed_key
		const hb1 = await client.heartbeat("seat-1", {
			machine: "1122334455667788",
		});
		expect(hb1.nonce).not.toBe(seat1.nonce);
		expect(hb1.sealed_key).not.toBe(seat1.sealed_key);

		// Revoke license key -> subsequent lease returns 403 license_revoked
		const revokeResp = await handleRequest(
			new Request(
				`https://license.example/v1/admin/keys/${encodeURIComponent(created.license_key)}`,
				{
					method: "DELETE",
					headers: { Authorization: `Bearer ${adminToken}` },
				},
			),
			env,
		);
		expect(revokeResp.status).toBe(200);
		await expect(
			client.acquireLease({ sessionId: "seat-1" }),
		).rejects.toMatchObject({
			name: "LicenseError",
			statusCode: 403,
			code: "license_revoked",
		});
	});
});

describe("keygen.mjs interop & local lease verification", () => {
	it("verifies leases generated by server/license-worker/scripts/keygen.mjs", () => {
		const raw = execFileSync(
			process.execPath,
			[
				KEYGEN_SCRIPT,
				"sign-dev-lease",
				"--json",
				"--sub",
				"acct_cli",
				"--tier",
				"pro",
				"--ttl",
				"1800",
				"--grace",
				"600",
				"--seats",
				"3",
				"--machine",
				"cafe0123456789ab",
			],
			{ encoding: "utf8" },
		);
		const parsed = JSON.parse(raw) as { pubkey_hex: string; lease: string };
		const verified = verifyLeaseLocally(parsed.lease, parsed.pubkey_hex, {
			expectedMachine: "cafe0123456789ab",
		});
		expect(verified.sub).toBe("acct_cli");
		expect(verified.seats).toBe(3);
	});

	it("enforces signature, grace window, expiry, and machine binding", () => {
		const kp = ed25519GenerateKeypair();
		const now = 1_750_000_000;
		const { lease } = makeSignedLease(kp.seed, {
			iat: now - 100,
			exp: now + 60,
			grace: 300,
			machine: "0011223344556677",
		});

		expect(
			verifyLeaseLocally(lease, kp.pubkeyHex, {
				now,
				expectedMachine: "0011223344556677",
			}).sub,
		).toBe("acct_ts_test");

		// Inside grace window
		expect(
			verifyLeaseLocally(lease, kp.pubkeyHex, {
				now: now + 200,
				allowGrace: true,
			}).v,
		).toBe(1);
		expect(() =>
			verifyLeaseLocally(lease, kp.pubkeyHex, {
				now: now + 200,
				allowGrace: false,
			}),
		).toThrow(LicenseError);

		// Past grace window
		expect(() =>
			verifyLeaseLocally(lease, kp.pubkeyHex, {
				now: now + 400,
				allowGrace: true,
			}),
		).toThrow(LicenseError);

		// Machine mismatch
		expect(() =>
			verifyLeaseLocally(lease, kp.pubkeyHex, {
				now,
				expectedMachine: "ffffffffffffffff",
			}),
		).toThrow(LicenseError);

		// Tampered payload
		const [pB64, sB64] = lease.split(".");
		const tampered = Buffer.from(b64urlDecode(pB64));
		tampered[2] ^= 0x01;
		expect(() =>
			verifyLeaseLocally(`${b64urlEncode(tampered)}.${sB64}`, kp.pubkeyHex, {
				now,
			}),
		).toThrow(LicenseError);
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
			unicode: "über-東京-🔥",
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
	});
});
