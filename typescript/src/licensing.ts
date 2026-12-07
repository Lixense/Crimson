/**
 * CrimsonBrowser network license lease client, Ed25519 verifier,
 * AES-256-GCM sealed-config transport, and background lease refresher.
 *
 * Wire contract (matches browser/patches/0058-network-license-runtime.patch,
 * server/license-worker/src/index.ts, and python/src/crimson/licensing.py):
 * - Lease string: `<base64url_no_pad(payload_json_utf8)>.<base64url_no_pad(64B_ed25519_sig)>`
 *   where the Ed25519 signature covers the raw decoded `payload_json_utf8` bytes.
 * - Sealed config (`CRIMSON_CONFIG_SEALED_1..N`, 1-indexed):
 *   - `key (32B) = SHA256("crimson-seal-v1|" + sealed_key_lower_hex + "|" + nonce_lower_hex)`
 *   - `iv  (12B) = SHA256("crimson-iv-v1|" + nonce_lower_hex + "|" + chunk_index)[:12]`
 *   - value = `base64url_no_pad(AES-256-GCM(key, iv, plaintext_chunk_utf8, aad="") || tag_16B)`
 */
import {
	createCipheriv,
	createDecipheriv,
	createHash,
	createPrivateKey,
	createPublicKey,
	sign as cryptoSign,
	verify as cryptoVerify,
	generateKeyPairSync,
	randomBytes,
} from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { OS_NAME } from "./paths.js";
import { isPlainObject, orjsonDumps } from "./pycompat.js";

const HEX64_RE = /^[0-9a-f]{64}$/;
const SEALED_ENV_RE = /^CRIMSON_CONFIG_SEALED_(\d+)$/;

// RFC 8410 ASN.1 DER prefixes for raw 32-byte Ed25519 keys.
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED25519_PKCS8_PREFIX = Buffer.from(
	"302e020100300506032b657004220420",
	"hex",
);

export interface LicenseErrorOptions {
	code?: string;
	statusCode?: number;
	details?: Record<string, unknown>;
}

/** Raised when lease acquisition, verification, or config sealing fails. */
export class LicenseError extends Error {
	readonly code: string;
	readonly statusCode?: number;
	readonly details: Record<string, unknown>;

	constructor(message: string, options: LicenseErrorOptions = {}) {
		super(message);
		this.name = "LicenseError";
		this.code = options.code ?? "license_error";
		this.statusCode = options.statusCode;
		this.details = options.details ?? {};
	}
}

/** Raised when the license server denies a lease because all seats are active (HTTP 429). */
export class SeatLimitError extends LicenseError {
	constructor(message: string, options: LicenseErrorOptions = {}) {
		super(message, { ...options, code: options.code ?? "seat_limit_reached" });
		this.name = "SeatLimitError";
	}
}

export interface LeasePayload {
	v: number;
	sub: string;
	tier: string;
	iat: number;
	exp: number;
	grace: number;
	nonce: string;
	machine: string;
	seats: number;
	sealed_key: string;
	[key: string]: unknown;
}

export interface LeaseResult {
	lease: string;
	payload: LeasePayload;
	sessionId: string;
	refreshAfterSec: number;
	/** Snake_case alias for parity with Python LeaseResult. */
	readonly session_id: string;
	readonly refresh_after_sec: number;
	readonly sealed_key: string;
	readonly nonce: string;
	readonly exp: number;
	readonly grace: number;
	readonly tier: string;
	readonly sub: string;
}

function makeLeaseResult(
	lease: string,
	payload: LeasePayload,
	sessionId: string,
	refreshAfterSec: number,
): LeaseResult {
	return {
		lease,
		payload,
		sessionId,
		refreshAfterSec,
		get session_id() {
			return sessionId;
		},
		get refresh_after_sec() {
			return refreshAfterSec;
		},
		get sealed_key() {
			return String(payload.sealed_key ?? "");
		},
		get nonce() {
			return String(payload.nonce ?? "");
		},
		get exp() {
			return Number(payload.exp ?? 0);
		},
		get grace() {
			return Number(payload.grace ?? 0);
		},
		get tier() {
			return String(payload.tier ?? "");
		},
		get sub() {
			return String(payload.sub ?? "");
		},
	};
}

export function b64urlEncode(data: Uint8Array | Buffer): string {
	return Buffer.from(data)
		.toString("base64")
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/g, "");
}

export function b64urlDecode(text: string): Buffer {
	const cleaned = text.trim();
	if (!cleaned || !/^[A-Za-z0-9\-_]+$/.test(cleaned)) {
		throw new LicenseError("Invalid base64url encoding");
	}
	const padLen = (4 - (cleaned.length % 4)) % 4;
	const standard =
		cleaned.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
	return Buffer.from(standard, "base64");
}

export interface Ed25519Keypair {
	seed: Buffer;
	pubkey: Buffer;
	seedHex: string;
	pubkeyHex: string;
	pkcs8Base64: string;
}

export function ed25519GenerateKeypair(): Ed25519Keypair {
	const { privateKey, publicKey } = generateKeyPairSync("ed25519");
	const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" }) as Buffer;
	const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
	const seed = pkcs8.subarray(pkcs8.length - 32);
	const pubkey = spki.subarray(spki.length - 32);
	return {
		seed,
		pubkey,
		seedHex: seed.toString("hex"),
		pubkeyHex: pubkey.toString("hex"),
		pkcs8Base64: pkcs8.toString("base64"),
	};
}

export function ed25519Sign(
	seedBytes: Uint8Array | Buffer,
	message: Uint8Array | Buffer,
): Buffer {
	const seedBuf = Buffer.from(seedBytes);
	const der =
		seedBuf.length === 32
			? Buffer.concat([ED25519_PKCS8_PREFIX, seedBuf])
			: seedBuf;
	const keyObj = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
	return cryptoSign(null, Buffer.from(message), keyObj);
}

export function ed25519Verify(
	pubkeyBytes: Uint8Array | Buffer,
	message: Uint8Array | Buffer,
	signature: Uint8Array | Buffer,
): boolean {
	const pubBuf = Buffer.from(pubkeyBytes);
	const sigBuf = Buffer.from(signature);
	if (pubBuf.length !== 32 || sigBuf.length !== 64) {
		return false;
	}
	try {
		const spki = Buffer.concat([ED25519_SPKI_PREFIX, pubBuf]);
		const keyObj = createPublicKey({ key: spki, format: "der", type: "spki" });
		return cryptoVerify(null, Buffer.from(message), keyObj, sigBuf);
	} catch {
		return false;
	}
}

/** Deterministic 16-hex-char host fingerprint for optional seat machine binding. */
export function machineFingerprint(): string {
	const macs: string[] = [];
	const nets = os.networkInterfaces();
	for (const entries of Object.values(nets)) {
		if (!entries) continue;
		for (const entry of entries) {
			if (!entry.internal && entry.mac && entry.mac !== "00:00:00:00:00:00") {
				macs.push(entry.mac.toLowerCase());
			}
		}
	}
	macs.sort();
	const raw = [
		os.hostname(),
		os.platform(),
		os.arch(),
		macs[0] ?? "no-mac",
	].join("|");
	return createHash("sha256").update(raw, "utf8").digest("hex").slice(0, 16);
}

export interface ParsedLease {
	payload: LeasePayload;
	payloadBytes: Buffer;
	signatureBytes: Buffer;
}

export function parseLease(lease: string): ParsedLease {
	if (typeof lease !== "string") {
		throw new LicenseError(
			'Malformed lease format (received length: 0 chars; expected "<payload>.<signature>").',
		);
	}
	const trimmed = lease.trim();
	const dotIdx = trimmed.indexOf(".");
	if (dotIdx <= 0 || trimmed.indexOf(".", dotIdx + 1) !== -1) {
		throw new LicenseError(
			`Malformed lease format (received length: ${trimmed.length} chars; expected "<payload>.<signature>").`,
		);
	}
	const payloadB64 = trimmed.slice(0, dotIdx);
	const sigB64 = trimmed.slice(dotIdx + 1);
	const payloadBytes = b64urlDecode(payloadB64);
	const signatureBytes = b64urlDecode(sigB64);
	if (signatureBytes.length !== 64) {
		throw new LicenseError(
			`Invalid Ed25519 signature length: expected 64 bytes, got ${signatureBytes.length}`,
		);
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(payloadBytes.toString("utf8"));
	} catch (err) {
		throw new LicenseError(
			`Lease payload is not valid UTF-8 JSON: ${err instanceof Error ? err.message : String(err)}`,
		);
	}
	if (!isPlainObject(parsed)) {
		throw new LicenseError("Lease payload must be a JSON object");
	}
	return {
		payload: parsed as LeasePayload,
		payloadBytes,
		signatureBytes,
	};
}

export interface VerifyLeaseOptions {
	now?: number;
	allowGrace?: boolean;
	expectedMachine?: string;
}

export function verifyLeaseLocally(
	lease: string,
	pubkeyHex: string,
	options: VerifyLeaseOptions = {},
): LeasePayload {
	const pubClean = (pubkeyHex ?? "").trim().toLowerCase();
	if (!HEX64_RE.test(pubClean)) {
		throw new LicenseError(
			`Invalid Ed25519 public key hex (length=${pubClean.length}; expected 64 lowercase hex chars)`,
		);
	}
	const pubkeyBytes = Buffer.from(pubClean, "hex");
	const { payload, payloadBytes, signatureBytes } = parseLease(lease);

	if (!ed25519Verify(pubkeyBytes, payloadBytes, signatureBytes)) {
		throw new LicenseError("Lease Ed25519 signature verification failed", {
			code: "invalid_signature",
		});
	}

	if (payload.v !== 1) {
		throw new LicenseError(`Unsupported lease version: ${String(payload.v)}`, {
			code: "unsupported_version",
		});
	}

	const iat = payload.iat;
	const exp = payload.exp;
	const grace = payload.grace ?? 0;
	if (
		typeof iat !== "number" ||
		typeof exp !== "number" ||
		typeof grace !== "number" ||
		!Number.isFinite(iat) ||
		!Number.isFinite(exp) ||
		!Number.isFinite(grace) ||
		exp <= iat ||
		grace < 0
	) {
		throw new LicenseError("Lease has invalid iat/exp/grace timestamps", {
			code: "invalid_timestamps",
		});
	}

	const now = options.now ?? Date.now() / 1000;
	const allowGrace = options.allowGrace ?? true;
	const deadline = exp + (allowGrace ? grace : 0);
	if (now > deadline) {
		throw new LicenseError(
			`Lease expired at ${exp} (grace=${grace}s, now=${Math.floor(now)})`,
			{ code: "lease_expired" },
		);
	}

	const nonce = String(payload.nonce ?? "").toLowerCase();
	const sealedKey = String(payload.sealed_key ?? "").toLowerCase();
	if (!HEX64_RE.test(nonce) || !HEX64_RE.test(sealedKey)) {
		throw new LicenseError("Lease missing valid 64-hex nonce or sealed_key", {
			code: "invalid_crypto_fields",
		});
	}

	const leaseMachine = String(payload.machine ?? "").toLowerCase();
	if (
		options.expectedMachine &&
		leaseMachine &&
		leaseMachine !== options.expectedMachine.toLowerCase().slice(0, 16)
	) {
		throw new LicenseError(
			`Lease machine binding mismatch: lease=${leaseMachine}, host=${options.expectedMachine}`,
			{ code: "machine_mismatch" },
		);
	}

	return payload;
}

export function deriveSealKey(sealedKeyHex: string, nonceHex: string): Buffer {
	const sk = sealedKeyHex.trim().toLowerCase();
	const nn = nonceHex.trim().toLowerCase();
	if (!HEX64_RE.test(sk) || !HEX64_RE.test(nn)) {
		throw new LicenseError(
			"sealed_key and nonce must each be 64 lowercase hex characters",
		);
	}
	return createHash("sha256")
		.update(`crimson-seal-v1|${sk}|${nn}`, "ascii")
		.digest();
}

export function deriveSealIv(nonceHex: string, chunkIndex: number): Buffer {
	const nn = nonceHex.trim().toLowerCase();
	if (!HEX64_RE.test(nn)) {
		throw new LicenseError("nonce must be 64 lowercase hex characters");
	}
	if (!Number.isInteger(chunkIndex) || chunkIndex < 1) {
		throw new LicenseError(
			`chunkIndex must be an integer >= 1, got ${String(chunkIndex)}`,
		);
	}
	return createHash("sha256")
		.update(`crimson-iv-v1|${nn}|${chunkIndex}`, "ascii")
		.digest()
		.subarray(0, 12);
}

export interface SealConfigOptions {
	sealedKey: string;
	nonce: string;
	chunkSize?: number;
}

export function sealConfigChunks(
	configMap: Record<string, unknown>,
	options: SealConfigOptions,
): Record<string, string> {
	const key = deriveSealKey(options.sealedKey, options.nonce);
	const configBytes = Buffer.from(orjsonDumps(configMap, false), "utf8");
	// Leave headroom for base64url expansion + 16-byte tag within Windows env limit.
	const chunkSize = options.chunkSize ?? (OS_NAME === "win" ? 1400 : 24000);
	if (!Number.isInteger(chunkSize) || chunkSize < 1) {
		throw new LicenseError(
			`chunkSize must be an integer >= 1, got ${String(chunkSize)}`,
		);
	}

	const chunks: Record<string, string> = {};
	const encryptChunk = (idx: number, plain: Buffer): string => {
		const iv = deriveSealIv(options.nonce, idx);
		const cipher = createCipheriv("aes-256-gcm", key, iv);
		const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
		const tag = cipher.getAuthTag();
		return b64urlEncode(Buffer.concat([ct, tag]));
	};

	if (configBytes.length === 0) {
		chunks.CRIMSON_CONFIG_SEALED_1 = encryptChunk(1, Buffer.alloc(0));
		return chunks;
	}

	let idx = 1;
	for (let off = 0; off < configBytes.length; off += chunkSize) {
		const slice = configBytes.subarray(off, off + chunkSize);
		chunks[`CRIMSON_CONFIG_SEALED_${idx}`] = encryptChunk(idx, slice);
		idx += 1;
	}
	return chunks;
}

export interface UnsealConfigOptions {
	sealedKey: string;
	nonce: string;
}

export function unsealConfigChunks(
	envVars: Record<string, unknown>,
	options: UnsealConfigOptions,
): Record<string, unknown> {
	const key = deriveSealKey(options.sealedKey, options.nonce);
	const indexed: Array<[number, string]> = [];
	for (const [k, v] of Object.entries(envVars)) {
		const match = SEALED_ENV_RE.exec(k);
		if (match && typeof v === "string") {
			indexed.push([Number.parseInt(match[1], 10), v]);
		}
	}
	if (indexed.length === 0) {
		throw new LicenseError(
			"No CRIMSON_CONFIG_SEALED_* entries found in environment",
		);
	}
	indexed.sort((a, b) => a[0] - b[0]);

	let expectedIdx = 1;
	const parts: Buffer[] = [];
	for (const [idx, b64Val] of indexed) {
		if (idx !== expectedIdx) {
			throw new LicenseError(
				`Missing sealed config chunk ${expectedIdx} (found ${idx})`,
			);
		}
		const iv = deriveSealIv(options.nonce, idx);
		const ctAndTag = b64urlDecode(b64Val);
		if (ctAndTag.length < 16) {
			throw new LicenseError(
				`Sealed config chunk ${idx} is truncated (${ctAndTag.length} bytes)`,
			);
		}
		const ct = ctAndTag.subarray(0, ctAndTag.length - 16);
		const tag = ctAndTag.subarray(ctAndTag.length - 16);
		try {
			const decipher = createDecipheriv("aes-256-gcm", key, iv);
			decipher.setAuthTag(tag);
			parts.push(Buffer.concat([decipher.update(ct), decipher.final()]));
		} catch (err) {
			throw new LicenseError(
				`AES-256-GCM authentication tag verification failed on chunk ${idx}: ${err instanceof Error ? err.message : String(err)}`,
				{ code: "invalid_auth_tag" },
			);
		}
		expectedIdx += 1;
	}

	let parsed: unknown;
	try {
		parsed = JSON.parse(Buffer.concat(parts).toString("utf8"));
	} catch (err) {
		throw new LicenseError(
			`Unsealed config is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
		);
	}
	if (!isPlainObject(parsed)) {
		throw new LicenseError("Unsealed config must be a JSON object");
	}
	return parsed;
}

/** Atomically write `lease` to `leaseFile` so Chromium never reads a partial file. */
export function writeLeaseFileAtomic(leaseFile: string, lease: string): string {
	const target = path.resolve(leaseFile);
	const dir = path.dirname(target);
	fs.mkdirSync(dir, { recursive: true });
	const tmpFile = path.join(
		dir,
		`.${path.basename(target)}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`,
	);
	let fd: number | null = null;
	try {
		fd = fs.openSync(tmpFile, "w", 0o600);
		fs.writeSync(fd, `${lease.trim()}\n`, null, "utf8");
		fs.fsyncSync(fd);
		fs.closeSync(fd);
		fd = null;
		for (let attempt = 0; attempt < 8; attempt++) {
			try {
				fs.renameSync(tmpFile, target);
				break;
			} catch (renameErr: any) {
				const retryable =
					process.platform === "win32" &&
					(renameErr?.code === "EPERM" ||
						renameErr?.code === "EBUSY" ||
						renameErr?.code === "EACCES");
				if (!retryable || attempt === 7) throw renameErr;
				Atomics.wait(
					new Int32Array(new SharedArrayBuffer(4)),
					0,
					0,
					10 * (attempt + 1),
				);
			}
		}
	} catch (err) {
		if (fd !== null) {
			try {
				fs.closeSync(fd);
			} catch {
				// ignore
			}
		}
		try {
			fs.unlinkSync(tmpFile);
		} catch {
			// ignore
		}
		throw err;
	}
	return target;
}

const tempLeaseFiles = new Set<string>();
let tempLeaseExitRegistered = false;

function cleanupTempLeaseFiles(): void {
	for (const filePath of Array.from(tempLeaseFiles)) {
		try {
			fs.unlinkSync(filePath);
		} catch {
			// ignore
		}
	}
	tempLeaseFiles.clear();
}

/**
 * Create a private temporary lease file (`0o600` on POSIX) under `os.tmpdir()`,
 * write `lease` atomically, and register it for `process.once("exit")` cleanup.
 */
export function createTempLeaseFile(lease: string): string {
	const dir = os.tmpdir();
	for (let attempt = 0; attempt < 16; attempt++) {
		const candidate = path.resolve(
			path.join(
				dir,
				`crimson-lease-${process.pid}-${randomBytes(8).toString("hex")}.lease`,
			),
		);
		let fd: number | null = null;
		try {
			fd = fs.openSync(candidate, "wx", 0o600);
			fs.writeSync(fd, `${lease.trim()}\n`, null, "utf8");
			fs.fsyncSync(fd);
			fs.closeSync(fd);
			fd = null;
			tempLeaseFiles.add(candidate);
			if (!tempLeaseExitRegistered) {
				tempLeaseExitRegistered = true;
				process.once("exit", cleanupTempLeaseFiles);
			}
			return candidate;
		} catch (err: any) {
			if (fd !== null) {
				try {
					fs.closeSync(fd);
				} catch {
					// ignore
				}
			}
			if (err?.code === "EEXIST") continue;
			try {
				fs.unlinkSync(candidate);
			} catch {
				// ignore
			}
			throw err;
		}
	}
	throw new LicenseError("Failed to allocate a unique temporary lease file");
}

/** Delete a temporary lease file created by `createTempLeaseFile`. */
export function removeTempLeaseFile(leaseFile: string): void {
	const resolved = path.resolve(leaseFile);
	tempLeaseFiles.delete(resolved);
	try {
		fs.unlinkSync(resolved);
	} catch {
		// ignore
	}
}

export type FetchLike = (
	input: string,
	init?: RequestInit,
) => Promise<{
	status: number;
	text: () => Promise<string>;
	json?: () => Promise<unknown>;
}>;

export interface LicenseClientOptions {
	licenseKey?: string;
	licenseUrl?: string;
	pubkeyHex?: string;
	timeoutMs?: number;
	fetchImpl?: FetchLike;
}

export class LicenseClient {
	readonly licenseKey: string;
	readonly licenseUrl: string;
	readonly pubkeyHex: string | null;
	readonly timeoutMs: number;
	private readonly fetchImpl: FetchLike;

	constructor(options: LicenseClientOptions = {}) {
		this.licenseKey = (
			options.licenseKey ??
			process.env.CRIMSON_LICENSE_KEY ??
			""
		).trim();
		const rawUrl = (
			options.licenseUrl ??
			process.env.CRIMSON_LICENSE_URL ??
			""
		).trim();
		this.licenseUrl = rawUrl.replace(/\/+$/, "");
		const rawPub = (
			options.pubkeyHex ??
			process.env.CRIMSON_LICENSE_PUBKEY ??
			""
		)
			.trim()
			.toLowerCase();
		this.pubkeyHex = rawPub || null;
		this.timeoutMs = options.timeoutMs ?? 15_000;
		this.fetchImpl = options.fetchImpl ?? (globalThis.fetch as FetchLike);
	}

	private async postJson(
		endpoint: string,
		body: Record<string, unknown>,
	): Promise<Record<string, unknown>> {
		if (!this.licenseUrl) {
			throw new LicenseError(
				"Missing license server URL (set CRIMSON_LICENSE_URL or pass licenseUrl)",
			);
		}
		if (!this.licenseKey) {
			throw new LicenseError(
				"Missing license key (received key length: 0 chars). Set CRIMSON_LICENSE_KEY or pass licenseKey.",
				{ code: "missing_license_key" },
			);
		}
		const url = `${this.licenseUrl}${endpoint}`;
		const controller = new AbortController();
		const timer = setTimeout(() => controller.abort(), this.timeoutMs);
		timer.unref?.();

		let resp: { status: number; text: () => Promise<string> };
		try {
			resp = await this.fetchImpl(url, {
				method: "POST",
				headers: {
					Authorization: `Bearer ${this.licenseKey}`,
					"Content-Type": "application/json",
					Accept: "application/json",
				},
				body: JSON.stringify(body),
				signal: controller.signal,
			});
		} catch (err) {
			throw new LicenseError(
				`License server request to ${url} failed: ${err instanceof Error ? err.message : String(err)}`,
				{ code: "network_error" },
			);
		} finally {
			clearTimeout(timer);
		}

		const rawText = await resp.text();
		let data: Record<string, unknown>;
		try {
			const parsed = JSON.parse(rawText);
			data = isPlainObject(parsed) ? parsed : { message: rawText };
		} catch {
			data = { message: rawText };
		}

		if (resp.status === 429 || data.error === "seat_limit_reached") {
			throw new SeatLimitError(
				String(data.message ?? `Seat limit reached (HTTP ${resp.status})`),
				{
					code: "seat_limit_reached",
					statusCode: resp.status,
					details: data,
				},
			);
		}
		if (resp.status >= 400) {
			let msg = String(
				data.message ?? `License server rejected request (HTTP ${resp.status})`,
			);
			if (resp.status === 401 && !msg.toLowerCase().includes("key length")) {
				msg = `${msg} (sent key length: ${this.licenseKey.length} chars)`;
			}
			throw new LicenseError(msg, {
				code: String(data.error ?? `http_${resp.status}`),
				statusCode: resp.status,
				details: data,
			});
		}
		return data;
	}

	private buildResult(
		data: Record<string, unknown>,
		fallbackSessionId: string,
	): LeaseResult {
		const lease = data.lease;
		if (typeof lease !== "string" || !lease) {
			throw new LicenseError(
				"License server response missing signed lease string",
			);
		}
		const payload = this.pubkeyHex
			? verifyLeaseLocally(lease, this.pubkeyHex)
			: parseLease(lease).payload;
		const sessionId = String(data.session_id ?? fallbackSessionId ?? "");
		const defaultRefresh = Math.max(
			30,
			Math.floor((Number(payload.exp) - Number(payload.iat)) * 0.66),
		);
		const refreshAfterSec = Number(data.refresh_after_sec ?? defaultRefresh);
		return makeLeaseResult(lease, payload, sessionId, refreshAfterSec);
	}

	async acquireLease(
		options: { sessionId?: string; machine?: string } = {},
	): Promise<LeaseResult> {
		const sessionId = options.sessionId ?? randomBytes(16).toString("hex");
		const machine = options.machine ?? machineFingerprint();
		const data = await this.postJson("/v1/lease", {
			session_id: sessionId,
			machine,
		});
		return this.buildResult(data, sessionId);
	}

	async heartbeat(
		sessionId: string,
		options: { machine?: string } = {},
	): Promise<LeaseResult> {
		const machine = options.machine ?? machineFingerprint();
		const data = await this.postJson("/v1/heartbeat", {
			session_id: sessionId,
			machine,
		});
		return this.buildResult(data, sessionId);
	}
}

export interface AcquireLeaseOptions extends LicenseClientOptions {
	sessionId?: string;
	machine?: string;
}

export async function acquireLease(
	options: AcquireLeaseOptions = {},
): Promise<LeaseResult> {
	const client = new LicenseClient(options);
	return client.acquireLease({
		sessionId: options.sessionId,
		machine: options.machine,
	});
}

export interface LeaseRefresherOptions {
	initialLease?: LeaseResult;
	machine?: string;
	initialBackoffMs?: number;
	maxBackoffMs?: number;
	onError?: (err: unknown) => void;
}

/**
 * Background timer keeping `CRIMSON_LEASE_FILE` fresh via heartbeats.
 * Uses unref'd timers so it never keeps Node alive on shutdown, and backs off
 * exponentially on transient errors through the lease's grace window.
 */
export class LeaseRefresher {
	readonly client: LicenseClient;
	readonly leaseFile: string;
	readonly machine: string;
	readonly initialBackoffMs: number;
	readonly maxBackoffMs: number;
	private readonly onError?: (err: unknown) => void;
	private currentLease: LeaseResult | null;
	private _refreshCount = 0;
	private _errorCount = 0;
	private timer: ReturnType<typeof setTimeout> | null = null;
	private stopped = true;
	private currentBackoffMs: number;

	constructor(
		client: LicenseClient,
		leaseFile: string,
		options: LeaseRefresherOptions = {},
	) {
		this.client = client;
		this.leaseFile = path.resolve(leaseFile);
		this.machine = options.machine ?? machineFingerprint();
		this.initialBackoffMs = options.initialBackoffMs ?? 5_000;
		this.maxBackoffMs = options.maxBackoffMs ?? 120_000;
		this.currentBackoffMs = this.initialBackoffMs;
		this.onError = options.onError;
		this.currentLease = options.initialLease ?? null;
		if (this.currentLease) {
			writeLeaseFileAtomic(this.leaseFile, this.currentLease.lease);
		}
	}

	get current(): LeaseResult | null {
		return this.currentLease;
	}

	get refreshCount(): number {
		return this._refreshCount;
	}

	get errorCount(): number {
		return this._errorCount;
	}

	async refreshOnce(): Promise<LeaseResult> {
		const res = this.currentLease
			? await this.client.heartbeat(this.currentLease.sessionId, {
					machine: this.machine,
				})
			: await this.client.acquireLease({ machine: this.machine });
		writeLeaseFileAtomic(this.leaseFile, res.lease);
		this.currentLease = res;
		this._refreshCount += 1;
		return res;
	}

	async start(): Promise<this> {
		if (!this.stopped) return this;
		this.stopped = false;
		this.currentBackoffMs = this.initialBackoffMs;
		if (!this.currentLease) {
			await this.refreshOnce();
		}
		const waitMs = Math.max(
			10,
			(this.currentLease?.refreshAfterSec ?? 30) * 1000,
		);
		this.scheduleNext(waitMs);
		return this;
	}

	private scheduleNext(delayMs: number): void {
		if (this.stopped) return;
		this.timer = setTimeout(() => {
			void this.tick();
		}, delayMs);
		this.timer.unref?.();
	}

	private async tick(): Promise<void> {
		if (this.stopped) return;
		try {
			const res = await this.refreshOnce();
			this.currentBackoffMs = this.initialBackoffMs;
			this.scheduleNext(Math.max(10, res.refreshAfterSec * 1000));
		} catch (err) {
			this._errorCount += 1;
			if (this.onError) {
				try {
					this.onError(err);
				} catch {
					// ignore callback failure
				}
			}
			const retryMs = this.currentBackoffMs;
			this.currentBackoffMs = Math.min(
				this.currentBackoffMs * 2,
				this.maxBackoffMs,
			);
			this.scheduleNext(retryMs);
		}
	}

	stop(): void {
		this.stopped = true;
		if (this.timer !== null) {
			clearTimeout(this.timer);
			this.timer = null;
		}
	}
}

export interface LeaseHeartbeatPlan {
	licenseKey: string;
	licenseUrl: string;
	leaseResult: LeaseResult;
	leaseFile: string;
	ownsLeaseFile: boolean;
	pubkeyHex?: string;
	machine?: string;
}

const LEASE_REFRESHER_SYM = Symbol.for("crimson.leaseRefresher");
const LEASE_CLEANUP_SYM = Symbol.for("crimson.leaseCleanup");
const MAX_HEARTBEAT_PLANS = 256;
const heartbeatPlans = new Map<string, LeaseHeartbeatPlan>();

function planKey(leaseFile: string, lease: string): string {
	return `${path.resolve(leaseFile)}\0${lease.trim()}`;
}

/**
 * Store a pending heartbeat plan keyed by `(leaseFile, lease)` so
 * `launchOptions()` stays pure without adding enumerable keys.
 */
export function registerLeaseHeartbeatPlan(plan: LeaseHeartbeatPlan): void {
	const key = planKey(plan.leaseFile, plan.leaseResult.lease);
	if (heartbeatPlans.size >= MAX_HEARTBEAT_PLANS) {
		const oldest = heartbeatPlans.keys().next().value;
		if (oldest !== undefined) heartbeatPlans.delete(oldest);
	}
	heartbeatPlans.set(key, plan);
}

/** Pop and return the pending `LeaseHeartbeatPlan` for `fromOptions`, if any. */
export function takeLeaseHeartbeatPlan(
	fromOptions: Record<string, any> | null | undefined,
): LeaseHeartbeatPlan | null {
	const env = fromOptions?.env;
	if (!env || typeof env !== "object") return null;
	const leaseFile = env.CRIMSON_LEASE_FILE;
	const lease = env.CRIMSON_LEASE;
	if (!leaseFile || !lease) return null;
	const key = planKey(String(leaseFile), String(lease));
	const plan = heartbeatPlans.get(key) ?? null;
	if (plan) heartbeatPlans.delete(key);
	return plan;
}

/** Clean up an unstarted heartbeat plan (e.g. if browser launch fails). */
export function discardLeaseHeartbeatPlan(
	plan: LeaseHeartbeatPlan | null | undefined,
): void {
	if (!plan) return;
	if (plan.ownsLeaseFile) {
		removeTempLeaseFile(plan.leaseFile);
	}
}

/** Start a `LeaseRefresher` for `plan` and return `{ refresher, cleanup }`. */
export async function startLeaseHeartbeat(
	plan: LeaseHeartbeatPlan,
): Promise<{ refresher: LeaseRefresher; cleanup: () => void }> {
	const client = new LicenseClient({
		licenseKey: plan.licenseKey,
		licenseUrl: plan.licenseUrl,
		pubkeyHex: plan.pubkeyHex,
	});
	const refresher = new LeaseRefresher(client, plan.leaseFile, {
		initialLease: plan.leaseResult,
		machine: plan.machine,
	});
	let cleaned = false;
	const cleanup = () => {
		if (cleaned) return;
		cleaned = true;
		try {
			refresher.stop();
		} finally {
			if (plan.ownsLeaseFile) {
				removeTempLeaseFile(plan.leaseFile);
			}
		}
	};
	try {
		await refresher.start();
	} catch (err) {
		cleanup();
		throw err;
	}
	return { refresher, cleanup };
}

/** Run any attached lease heartbeat cleanup on `target`, if present. */
export function stopLeaseHeartbeat(target: unknown): void {
	const cleanup = (target as any)?.[LEASE_CLEANUP_SYM];
	if (typeof cleanup === "function") cleanup();
}

/** Return the `LeaseRefresher` attached to `target`, if any. */
export function getLeaseRefresher(target: unknown): LeaseRefresher | null {
	return (target as any)?.[LEASE_REFRESHER_SYM] ?? null;
}

/**
 * Start a background `LeaseRefresher` and bind teardown to `target[closeMethod]()`
 * and `"disconnected"` / `"close"` events.
 */
export async function attachLeaseHeartbeat<T>(
	target: T,
	plan: LeaseHeartbeatPlan | null | undefined,
	closeMethod = "close",
): Promise<T> {
	if (!plan) return target;
	const { refresher, cleanup } = await startLeaseHeartbeat(plan);
	const obj = target as any;
	try {
		Object.defineProperty(obj, LEASE_REFRESHER_SYM, {
			value: refresher,
			enumerable: false,
			configurable: true,
		});
		Object.defineProperty(obj, LEASE_CLEANUP_SYM, {
			value: cleanup,
			enumerable: false,
			configurable: true,
		});
	} catch {
		// Ignore non-extensible stubs.
	}

	const originalClose = obj?.[closeMethod];
	if (typeof originalClose === "function") {
		const boundClose = originalClose.bind(obj);
		obj[closeMethod] = async (...args: any[]) => {
			try {
				return await boundClose(...args);
			} finally {
				cleanup();
			}
		};
	}

	if (typeof obj?.on === "function") {
		const event = typeof obj.contexts === "function" ? "disconnected" : "close";
		try {
			obj.on(event, () => cleanup());
		} catch {
			// Ignore test stubs with strict .on() assertions.
		}
	}
	return target;
}
