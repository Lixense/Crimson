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

import { execFileSync } from "node:child_process";
import {
	createCipheriv,
	createDecipheriv,
	createHash,
	createHmac,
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
import { INSTALL_DIR, OS_NAME } from "./paths.js";
import { isPlainObject, orjsonDumps } from "./pycompat.js";

const HEX64_RE = /^[0-9a-f]{64}$/;
const SEALED_ENV_RE = /^CRIMSON_CONFIG_SEALED_(\d+)$/;
export const MAX_CLOCK_SKEW_SEC = 300;
export const ACTIVATED_LICENSE_FILENAME = "license.json";
export const ACTIVATED_LEASE_FILENAME = "activated.lease";
export const DEFAULT_LICENSE_URL = "https://license.crimsonbrowser.com";

// Only desktop/runtime settings are inherited automatically. Explicit env
// overrides can add application settings, never launcher credentials.
const runtimeVariable =
	/^(?:PATH|PATHEXT|HOME|USER|LOGNAME|USERPROFILE|USERNAME|HOMEDRIVE|HOMEPATH|APPDATA|LOCALAPPDATA|PROGRAMDATA|PROGRAMFILES(?:\(X86\))?|PROGRAMW6432|COMMONPROGRAMFILES(?:\(X86\))?|SYSTEMROOT|SYSTEMDRIVE|WINDIR|COMSPEC|TMP|TEMP|TMPDIR|LANG|LANGUAGE|LC_\w+|TZ|DISPLAY|XAUTHORITY|WAYLAND_DISPLAY|XDG_(?:RUNTIME_DIR|CONFIG_HOME|CACHE_HOME|DATA_HOME|DATA_DIRS|SESSION_TYPE|CURRENT_DESKTOP)|DBUS_SESSION_BUS_ADDRESS|GDK_BACKEND|FONTCONFIG_(?:FILE|PATH)|LD_LIBRARY_PATH|DYLD_LIBRARY_PATH|LIBGL_DRIVERS_PATH|LIBGL_ALWAYS_SOFTWARE|VK_ICD_FILENAMES|DRI_PRIME|NO_AT_BRIDGE)$/i;
const nativeVariable =
	/^CRIMSON_(?:LEASE|LEASE_FILE|DEVICE_ID|UCRT_MATH|AUTO_WIDEVINE)$/;
const nativeConfig = /^CRIMSON_CONFIG(?:_(?:SEALED_)?[1-9]\d*)?$/;
const credentialVariable =
	/(?:^|_)(?:SECRET|KEY|PASSWORD|PASSWD|TOKEN|CREDENTIALS?|AUTHORIZATION|COOKIE|CONNECTION_STRING|PRIVATE_KEY|DATABASE_URL|SSH_AUTH_SOCK|VAULT_ADDR)(?:_|$)/i;

export function browserEnvironment<T>(
	input: Record<string, T>,
	options: { inherited?: boolean; keepConfig?: boolean } = {},
): Record<string, T> {
	return Object.fromEntries(
		Object.entries(input).filter(([name]) => {
			if (/^CRIMSON_/i.test(name)) {
				return (
					nativeVariable.test(name) ||
					(options.keepConfig && nativeConfig.test(name))
				);
			}
			return (
				runtimeVariable.test(name) ||
				(!options.inherited && !credentialVariable.test(name))
			);
		}),
	);
}
const DEVICE_SEED_FILENAME = "device.seed";
export const TERMINAL_LEASE_ERROR_CODES = new Set<string>([
	"license_revoked",
	"license_expired",
	"license_suspended",
	"invalid_license_key",
	"client_version_unsupported",
	"client_version_blocked",
	"client_version_required",
	"device_limit_reached",
	"session_device_mismatch",
]);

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

// Temporary limits must not terminate an existing lease refresher.
const LEASE_REJECTIONS = new Set([
	...TERMINAL_LEASE_ERROR_CODES,
	"seat_limit_reached",
	"seat_churn_limit_reached",
	"rate_limited",
	"account_inactive",
	"account_suspended",
	"account_terminated",
	"subscription_unavailable",
	"subscription_expired",
	"subscription_canceled_ended",
	"subscription_ended",
	"past_due_grace_exceeded",
	"trial_expired",
	"license_unavailable",
	"license_service_unavailable",
	"maintenance_mode",
	"device_id_required",
	"missing_license_key",
	"missing_session_id",
	"session_not_found",
	"invalid_json",
]);

function leaseRejection(
	status: number,
	data: Record<string, unknown>,
	keyLength: number,
): LicenseError {
	const code =
		typeof data.error === "string" && LEASE_REJECTIONS.has(data.error)
			? data.error
			: status === 429
				? "rate_limited"
				: `http_${status}`;
	const details: Record<string, unknown> = { error: code };
	// Never copy a free-form message, customer identifier or provider body into an exception.
	for (const field of [
		"retry_after_sec",
		"active_seats",
		"max_seats",
		"device_count",
		"max_devices",
	]) {
		const value = data[field];
		if (
			typeof value === "number" &&
			Number.isInteger(value) &&
			value >= 0 &&
			value <= 2 ** 31 - 1
		) {
			details[field] = value;
		}
	}
	const hints: Record<string, string> = {
		seat_limit_reached:
			"All browser slots are in use. Close an unused browser.",
		seat_churn_limit_reached:
			"New session limit reached. Wait for the start window to reset.",
		rate_limited: "License requests are temporarily rate limited.",
		device_limit_reached:
			"Device activation limit reached. Release an unused device in the dashboard.",
	};
	let message =
		hints[code] ??
		`License server rejected the request (${code}, HTTP ${status}).`;
	if (details.retry_after_sec !== undefined)
		message += ` Retry after ${details.retry_after_sec} seconds.`;
	if (status === 401) message += ` (sent key length: ${keyLength} chars)`;
	const Failure = code === "seat_limit_reached" ? SeatLimitError : LicenseError;
	return new Failure(message, { code, statusCode: status, details });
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
	device_id?: string;
	context?: { url: string; limit: number; token: string; binding?: string };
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

function canonicalOsFamily(): string {
	const p = os.platform();
	if (p === "win32") return "win32";
	if (p === "darwin") return "darwin";
	return "linux";
}

function canonicalArch(): string {
	const a = os.arch();
	if (a === "x64") return "x86_64";
	if (a === "arm64") return "arm64";
	if (a === "ia32") return "x86";
	return a || "unknown";
}

function readOrCreateDeviceSeed(): string {
	const seedPath = path.join(os.homedir(), ".crimson", DEVICE_SEED_FILENAME);
	try {
		if (fs.existsSync(seedPath)) {
			const existing = fs.readFileSync(seedPath, "utf8").trim().toLowerCase();
			if (/^[0-9a-f]{32,64}$/.test(existing)) return existing;
		}
	} catch {
		// fall through to seed generation
	}
	const seed = randomBytes(16).toString("hex");
	try {
		fs.mkdirSync(path.dirname(seedPath), { recursive: true });
		fs.writeFileSync(seedPath, `${seed}\n`, { encoding: "utf8", mode: 0o600 });
	} catch {
		// best effort
	}
	return seed;
}

/** Return a stable, network-independent, OS-minor-version-independent host ID. */
export function getStableHostId(): string {
	const osFam = canonicalOsFamily();
	if (osFam === "linux") {
		for (const candidate of ["/etc/machine-id", "/var/lib/dbus/machine-id"]) {
			try {
				const val = fs.readFileSync(candidate, "utf8").trim().toLowerCase();
				if (val.length >= 16) return val;
			} catch {
				// try next
			}
		}
	} else if (osFam === "darwin") {
		try {
			const out = execFileSync(
				"ioreg",
				["-rd1", "-c", "IOPlatformExpertDevice"],
				{
					encoding: "utf8",
					timeout: 3000,
					stdio: ["ignore", "pipe", "ignore"],
				},
			);
			const match = /"IOPlatformUUID"\s*=\s*"([^"]+)"/.exec(out);
			if (match && match[1].trim().length >= 16) {
				return match[1].trim().toLowerCase();
			}
		} catch {
			// fall back to persistent seed
		}
	} else if (osFam === "win32") {
		try {
			const out = execFileSync(
				"reg",
				[
					"query",
					"HKLM\\SOFTWARE\\Microsoft\\Cryptography",
					"/v",
					"MachineGuid",
				],
				{
					encoding: "utf8",
					timeout: 3000,
					stdio: ["ignore", "pipe", "ignore"],
				},
			);
			const match = /MachineGuid\s+REG_SZ\s+([0-9a-fA-F-]{16,})/.exec(out);
			if (match && match[1].trim().length >= 16) {
				return match[1].trim().toLowerCase();
			}
		} catch {
			// fall back to persistent seed
		}
	}
	return readOrCreateDeviceSeed();
}

/** Privacy-preserving 32-hex HMAC-SHA256 device binding matching Python SDK byte-for-byte. */
export function computeDeviceId(
	licenseKey: string,
	options: { hostId?: string } = {},
): string {
	const prefix = (licenseKey ?? "").trim().slice(0, 14) || "crimson-anon";
	const hid = (options.hostId ?? getStableHostId()).trim().toLowerCase();
	const msg = `crimson-device-v2|${canonicalOsFamily()}|${canonicalArch()}|${hid}`;
	return createHmac("sha256", prefix)
		.update(msg, "utf8")
		.digest("hex")
		.slice(0, 32);
}

/** Read license key from `~/.crimson/license.key` or `./license.key` when present. */
export function readLicenseKeyFallback(): string {
	const candidates = [
		path.join(os.homedir(), ".crimson", "license.key"),
		path.resolve("license.key"),
	];
	for (const p of candidates) {
		try {
			if (fs.existsSync(p)) {
				const val = fs.readFileSync(p, "utf8").trim();
				if (val) return val;
			}
		} catch {
			// ignore unreadable fallback file
		}
	}
	return "";
}

/** Deterministic 16-hex-char host fingerprint for optional seat machine binding. */
export function machineFingerprint(): string {
	const raw = `crimson-machine-v2|${canonicalOsFamily()}|${canonicalArch()}|${getStableHostId()}`;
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
	// The browser counts the offline grace period toward its lifetime ceiling.
	const { iat, exp, grace = 0 } = parsed;
	if (
		typeof iat === "number" &&
		typeof exp === "number" &&
		typeof grace === "number"
	) {
		const offline =
			parsed.offline_enterprise === true ||
			parsed.tier === "offline_enterprise";
		if (exp - iat + grace > (offline ? 2_592_000 : 86_400)) {
			throw new LicenseError(
				"Lease duration including grace exceeds the browser limit. Request a fresh lease.",
				{ code: "lease_duration_exceeded" },
			);
		}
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

	if (
		typeof payload.sub !== "string" ||
		!payload.sub.trim() ||
		typeof payload.tier !== "string" ||
		!payload.tier.trim()
	) {
		throw new LicenseError("Lease missing required non-empty sub/tier fields", {
			code: "invalid_fields",
		});
	}

	const iat = payload.iat;
	const exp = payload.exp;
	const grace = payload.grace ?? 0;
	const seats = payload.seats ?? 1;
	if (
		typeof iat !== "number" ||
		typeof exp !== "number" ||
		typeof grace !== "number" ||
		typeof seats !== "number" ||
		!Number.isFinite(iat) ||
		!Number.isFinite(exp) ||
		!Number.isFinite(grace) ||
		!Number.isInteger(seats) ||
		iat <= 0 ||
		exp <= iat ||
		grace < 0 ||
		seats < 1
	) {
		throw new LicenseError("Lease has invalid iat/exp/grace/seats fields", {
			code: "invalid_timestamps",
		});
	}

	const now = options.now ?? Date.now() / 1000;
	if (iat > now + MAX_CLOCK_SKEW_SEC) {
		throw new LicenseError(
			`System clock precedes lease issuance (iat=${Math.floor(iat)}, now=${Math.floor(now)}; skew exceeds ${MAX_CLOCK_SKEW_SEC}s). Sync your system clock via NTP.`,
			{ code: "clock_skew" },
		);
	}
	const allowGrace = options.allowGrace ?? true;
	const deadline = exp + (allowGrace ? grace : 0);
	if (now > deadline) {
		const elapsed = Math.round(now - deadline);
		throw new LicenseError(
			`Lease expired ${elapsed}s ago (exp=${Math.floor(exp)}, grace=${Math.floor(grace)}s, now=${Math.floor(now)}). Run \`crimson license activate <key_or_lease_path>\` or refresh via license server.`,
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

export function requireCredentialTls(url: string): void {
	if (new URL(url).protocol === "https:" && process.env.NODE_TLS_REJECT_UNAUTHORIZED === "0") {
		throw new LicenseError("TLS certificate verification must be enabled for credentialed requests.");
	}
}

export class LicenseClient {
	readonly licenseKey: string;
	readonly licenseUrl: string;
	readonly pubkeyHex: string | null;
	readonly timeoutMs: number;
	private readonly fetchImpl: FetchLike;

	constructor(options: LicenseClientOptions = {}) {
		const rawKey = options.licenseKey ?? process.env.CRIMSON_LICENSE_KEY ?? "";
		this.licenseKey = rawKey.trim() || readLicenseKeyFallback();
		let rawUrl = (
			options.licenseUrl ??
			process.env.CRIMSON_LICENSE_URL ??
			""
		).trim();
		if (!rawUrl && this.licenseKey) {
			rawUrl = DEFAULT_LICENSE_URL;
		}
		if (rawUrl) {
			let endpoint: URL;
			try {
				endpoint = new URL(rawUrl);
			} catch {
				throw new LicenseError("Invalid license server address.");
			}
			const local =
				endpoint.protocol === "http:" &&
				["127.0.0.1", "[::1]", "localhost"].includes(endpoint.hostname);
			if (
				(!local && endpoint.protocol !== "https:") ||
				endpoint.username ||
				endpoint.password ||
				rawUrl.includes("?") ||
				rawUrl.includes("#")
			) {
				throw new LicenseError(
					"Use HTTPS or a loopback test issuer without credentials, query or fragment.",
				);
			}
		}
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

	private send(input: string, init: RequestInit) {
		requireCredentialTls(input);
		return this.fetchImpl(input, init);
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
		let rawText: string;
		try {
			resp = await this.send(url, {
				method: "POST",
				redirect: "error",
				headers: {
					Authorization: `Bearer ${this.licenseKey}`,
					"Content-Type": "application/json",
					Accept: "application/json",
				},
				body: JSON.stringify(body),
				signal: controller.signal,
			});
			rawText = await resp.text();
		} catch {
			throw new LicenseError("License server request failed.", {
				code: "network_error",
			});
		} finally {
			clearTimeout(timer);
		}

		let data: Record<string, unknown>;
		try {
			const parsed = JSON.parse(rawText);
			data = isPlainObject(parsed) ? parsed : {};
		} catch {
			data = {};
		}

		if (
			resp.status < 200 ||
			resp.status >= 300 ||
			data.error === "seat_limit_reached"
		) {
			throw leaseRejection(resp.status, data, this.licenseKey.length);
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

	private async resolveClientVersion(): Promise<string> {
		try {
			const pkgman = await import("./pkgman.js");
			const v = pkgman.installedVerStr?.();
			return v?.trim() || "0.2.0";
		} catch {
			return "0.2.0";
		}
	}

	async acquireLease(
		options: {
			sessionId?: string;
			machine?: string;
			deviceId?: string;
			clientVersion?: string;
		} = {},
	): Promise<LeaseResult> {
		const sessionId = options.sessionId ?? randomBytes(16).toString("hex");
		const machine = options.machine ?? machineFingerprint();
		const deviceId = options.deviceId ?? computeDeviceId(this.licenseKey);
		const clientVersion =
			options.clientVersion ?? (await this.resolveClientVersion());
		const data = await this.postJson("/v1/lease", {
			session_id: sessionId,
			machine,
			device_id: deviceId,
			os: canonicalOsFamily(),
			arch: canonicalArch(),
			client_version: clientVersion,
		});
		return this.buildResult(data, sessionId);
	}

	async heartbeat(
		sessionId: string,
		options: {
			machine?: string;
			deviceId?: string;
			clientVersion?: string;
		} = {},
	): Promise<LeaseResult> {
		const machine = options.machine ?? machineFingerprint();
		const deviceId = options.deviceId ?? computeDeviceId(this.licenseKey);
		const clientVersion =
			options.clientVersion ?? (await this.resolveClientVersion());
		const data = await this.postJson("/v1/heartbeat", {
			session_id: sessionId,
			machine,
			device_id: deviceId,
			os: canonicalOsFamily(),
			arch: canonicalArch(),
			client_version: clientVersion,
		});
		return this.buildResult(data, sessionId);
	}

	/** Best-effort seat release via `POST /v1/release`; never throws. */
	async releaseLease(
		sessionId: string,
		options: { timeoutMs?: number } = {},
	): Promise<boolean> {
		if (!sessionId || !this.licenseUrl || !this.licenseKey) return false;
		const url = `${this.licenseUrl}/v1/release`;
		const controller = new AbortController();
		const timer = setTimeout(
			() => controller.abort(),
			options.timeoutMs ?? Math.min(this.timeoutMs, 3_000),
		);
		timer.unref?.();
		try {
			const resp = await this.send(url, {
				method: "POST",
				redirect: "error",
				headers: {
					Authorization: `Bearer ${this.licenseKey}`,
					"Content-Type": "application/json",
					Accept: "application/json",
				},
				body: JSON.stringify({ session_id: sessionId }),
				signal: controller.signal,
			});
			return resp.status >= 200 && resp.status < 300;
		} catch {
			return false;
		} finally {
			clearTimeout(timer);
		}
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
		if (this.stopped) return res;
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
			if (this.stopped) return this;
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
			if (
				err instanceof LicenseError &&
				(TERMINAL_LEASE_ERROR_CODES.has(err.code) ||
					err.statusCode === 401 ||
					err.statusCode === 403 ||
					err.statusCode === 426)
			) {
				this.stop();
				return;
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
export async function discardLeaseHeartbeatPlan(
	plan: LeaseHeartbeatPlan | null | undefined,
): Promise<void> {
	if (!plan) return;
	try {
		await new LicenseClient({
			licenseKey: plan.licenseKey,
			licenseUrl: plan.licenseUrl,
		}).releaseLease(plan.leaseResult.sessionId);
	} finally {
		if (plan.ownsLeaseFile) removeTempLeaseFile(plan.leaseFile);
	}
}

/** Start a `LeaseRefresher` for `plan` and return `{ refresher, cleanup }`. */
export async function startLeaseHeartbeat(
	plan: LeaseHeartbeatPlan,
): Promise<{ refresher: LeaseRefresher; cleanup: () => Promise<void> }> {
	const client = new LicenseClient({
		licenseKey: plan.licenseKey,
		licenseUrl: plan.licenseUrl,
		pubkeyHex: plan.pubkeyHex,
	});
	const refresher = new LeaseRefresher(client, plan.leaseFile, {
		initialLease: plan.leaseResult,
		machine: plan.machine,
	});
	let cleanupPromise: Promise<void> | null = null;
	const cleanup = (): Promise<void> => {
		if (cleanupPromise) return cleanupPromise;
		let sessionId: string | null = null;
		try {
			refresher.stop();
			const cur = refresher.current ?? plan.leaseResult;
			sessionId = cur?.sessionId ?? null;
		} finally {
			if (plan.ownsLeaseFile) {
				removeTempLeaseFile(plan.leaseFile);
			}
		}
		cleanupPromise = sessionId
			? client.releaseLease(sessionId).then(() => undefined)
			: Promise.resolve();
		return cleanupPromise;
	};
	try {
		await refresher.start();
	} catch (err) {
		await cleanup();
		throw err;
	}
	return { refresher, cleanup };
}

/** Run any attached lease heartbeat cleanup on `target`, if present. */
export function stopLeaseHeartbeat(target: unknown): void {
	const cleanup = (target as any)?.[LEASE_CLEANUP_SYM];
	if (typeof cleanup === "function") void cleanup();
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
				await cleanup();
			}
		};
	}

	if (typeof obj?.on === "function") {
		const event = typeof obj.contexts === "function" ? "disconnected" : "close";
		try {
			obj.on(event, () => {
				void cleanup();
			});
		} catch {
			// Ignore test stubs with strict .on() assertions.
		}
	}
	return target;
}

// ---- Customer License Activation & Status Inspection -----------------------

export interface ActivatedLicenseRecord {
	schema_version?: number;
	mode?: "lease_file" | "license_key";
	lease_file?: string;
	license_key?: string;
	license_url?: string;
	pubkey_hex?: string;
	activated_at?: number;
}

export interface LicenseStatusSummary {
	configured: boolean;
	valid: boolean;
	status:
		| "not_configured"
		| "active"
		| "grace"
		| "expired"
		| "clock_skew"
		| "invalid"
		| "key_only";
	source: "env" | "file" | "activated" | null;
	tier: string | null;
	seats: number | null;
	iat: number | null;
	exp: number | null;
	grace: number | null;
	ttl_remaining_sec: number | null;
	grace_remaining_sec: number | null;
	expiry_countdown: string | null;
	in_grace: boolean;
	expired: boolean;
	pubkey_configured: boolean;
	pubkey_valid_format: boolean;
	signature_verified: boolean | null;
	license_key_configured: boolean;
	license_url: string | null;
	lease_file: string | null;
	error: string | null;
}

export function formatDurationCountdown(seconds: number): string {
	const total = Math.max(0, Math.round(seconds));
	const days = Math.floor(total / 86400);
	const remDay = total % 86400;
	const hours = Math.floor(remDay / 3600);
	const remHour = remDay % 3600;
	const minutes = Math.floor(remHour / 60);
	const secs = remHour % 60;
	if (days > 0) return `${days}d ${hours}h ${minutes}m`;
	if (hours > 0) return `${hours}h ${minutes}m ${secs}s`;
	if (minutes > 0) return `${minutes}m ${secs}s`;
	return `${secs}s`;
}

function writePrivateJsonAtomic(
	filePath: string,
	payload: Record<string, unknown>,
): string {
	const target = path.resolve(filePath);
	const dir = path.dirname(target);
	fs.mkdirSync(dir, { recursive: true });
	const tmpFile = path.join(
		dir,
		`.${path.basename(target)}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`,
	);
	let fd: number | null = null;
	try {
		fd = fs.openSync(tmpFile, "w", 0o600);
		fs.writeSync(fd, `${JSON.stringify(payload, null, 2)}\n`, null, "utf8");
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

export function loadActivatedLicense(
	options: { installDir?: string } = {},
): ActivatedLicenseRecord | null {
	const root = path.resolve(options.installDir ?? INSTALL_DIR);
	const cfgPath = path.join(root, ACTIVATED_LICENSE_FILENAME);
	if (!fs.existsSync(cfgPath)) return null;
	try {
		const raw = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
		return isPlainObject(raw) ? (raw as ActivatedLicenseRecord) : null;
	} catch {
		return null;
	}
}

async function terminalInput(message: string, secret = false): Promise<string> {
	const { createInterface } = await import("node:readline/promises");
	const { Writable } = await import("node:stream");
	const sink = new Writable({
		write(_data, _encoding, done) {
			done();
		},
	});
	const rl = createInterface({
		input: process.stdin,
		output: secret ? sink : process.stderr,
		terminal: true,
		historySize: 0,
	});
	const cancel = new AbortController();
	rl.once("SIGINT", () => cancel.abort());
	rl.once("close", () => cancel.abort());
	try {
		if (secret) process.stderr.write(message);
		return (
			await rl.question(secret ? "" : message, { signal: cancel.signal })
		).trim();
	} finally {
		rl.close();
		sink.destroy();
		if (secret) process.stderr.write("\n");
	}
}

async function trialApi(path: string, body?: Record<string, string>) {
	const response = await fetch(DEFAULT_LICENSE_URL + path, {
		method: body ? "POST" : "GET",
		headers: body ? { "Content-Type": "application/json" } : {},
		body: body ? JSON.stringify(body) : undefined,
		redirect: "error",
		signal: AbortSignal.timeout(15000),
	});
	if (!response.ok)
		throw new LicenseError(
			"Trial signup unavailable. Use https://www.crimsonbrowser.com/?trial=1",
		);
	return response.json() as Promise<{
		trial?: { enabled?: boolean; policy_version?: string };
		browser_verification_required?: boolean;
		browser_verification_provider?: string | null;
		novelcaptcha_enabled?: boolean;
		email_sent?: boolean;
	}>;
}

export async function terminalLogin(firstLaunch = false): Promise<void> {
	if (
		!process.stdin.isTTY ||
		!process.stderr.isTTY ||
		process.env.CI ||
		process.env.CRIMSON_NONINTERACTIVE
	) {
		if (firstLaunch) return;
		throw new LicenseError(
			"Login requires a terminal. Set CRIMSON_LICENSE_KEY for automation.",
		);
	}
	if (firstLaunch && (loadActivatedLicense() || readLicenseKeyFallback()))
		return;
	let key = await terminalInput(
		"Paste a Crimson key (hidden), or press Enter for a free trial: ",
		true,
	);
	if (!key) {
		const plans = await trialApi("/v1/plans");
		if (plans?.trial?.enabled !== true)
			throw new LicenseError("Trial signup is currently closed.");
		const revision = plans.trial.policy_version;
		// Only older catalogs omit the generic flag. Null or malformed flags require the browser.
		const required =
			"browser_verification_required" in plans
				? plans.browser_verification_required
				: plans.novelcaptcha_enabled;
		if (
			required !== false ||
			plans.browser_verification_provider != null ||
			typeof revision !== "string" ||
			!revision.trim()
		) {
			console.error(
				"Sign up and verify your email at https://www.crimsonbrowser.com/?trial=1",
			);
		} else {
			const email = await terminalInput("Trial email: ");
			if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))
				throw new LicenseError("Enter a valid email address.");
			console.error(
				"Terms https://www.crimsonbrowser.com/legal/terms\nRefund policy https://www.crimsonbrowser.com/legal/refunds\nPrivacy policy https://www.crimsonbrowser.com/legal/privacy",
			);
			const agree = await terminalInput(
				"Accept all three policies and request a trial? Type yes: ",
			);
			if (agree.toLowerCase() !== "yes")
				throw new LicenseError("Signup cancelled. No email was sent.");
			const result = await trialApi("/v1/trial", {
				email,
				accepted_policies: revision,
			});
			if (!result.email_sent)
				throw new LicenseError("Trial email delivery was not confirmed.");
			console.error("Open the verification message and copy your key.");
		}
		key = await terminalInput("Paste the verified key (hidden): ", true);
	}
	if (!/^crim_(?:trial|live)_[a-f0-9]{48}$/.test(key))
		throw new LicenseError("Expected a Crimson trial or paid key.");
	await activateLicense(key, { licenseUrl: DEFAULT_LICENSE_URL });
	console.error(
		"Crimson key verified and saved. The verification slot was released.",
	);
}

function looksLikeLeaseToken(value: string): boolean {
	const stripped = value.trim();
	const dot = stripped.indexOf(".");
	if (dot <= 0 || stripped.indexOf(".", dot + 1) !== -1) return false;
	return dot >= 16 && stripped.length - dot - 1 >= 64;
}

export interface ActivateLicenseOptions {
	licenseUrl?: string;
	pubkeyHex?: string;
	installDir?: string;
	env?: Record<string, string | undefined>;
	fetchImpl?: FetchLike;
}

export async function activateLicense(
	keyOrLeasePath: string,
	options: ActivateLicenseOptions = {},
): Promise<LicenseStatusSummary> {
	const rawInput = String(keyOrLeasePath ?? "").trim();
	if (!rawInput) {
		throw new LicenseError(
			"Provide a license key (`crim_live_...`) or path to a signed `.lease` file.",
			{ code: "missing_activation_input" },
		);
	}

	const effectiveEnv = options.env ?? process.env;
	const root = path.resolve(options.installDir ?? INSTALL_DIR);
	fs.mkdirSync(root, { recursive: true });
	const effectivePub =
		String(options.pubkeyHex ?? effectiveEnv.CRIMSON_LICENSE_PUBKEY ?? "")
			.trim()
			.toLowerCase() || undefined;
	const effectiveUrl =
		String(options.licenseUrl ?? effectiveEnv.CRIMSON_LICENSE_URL ?? "")
			.trim()
			.replace(/\/+$/, "") || undefined;

	let leaseToken: string | null = null;
	const expandedPath = rawInput.startsWith("~/")
		? path.join(os.homedir(), rawInput.slice(2))
		: rawInput;
	let isExistingFile = false;
	try {
		isExistingFile =
			fs.existsSync(expandedPath) && fs.statSync(expandedPath).isFile();
	} catch {
		isExistingFile = false;
	}

	if (isExistingFile) {
		const fileText = fs.readFileSync(expandedPath, "utf8").trim();
		if (!fileText) {
			throw new LicenseError(`Lease file is empty: ${expandedPath}`, {
				code: "empty_lease_file",
			});
		}
		leaseToken = fileText;
	} else if (looksLikeLeaseToken(rawInput)) {
		leaseToken = rawInput;
	}

	const activatedLeasePath = path.join(root, ACTIVATED_LEASE_FILENAME);
	const cfgPath = path.join(root, ACTIVATED_LICENSE_FILENAME);

	if (leaseToken !== null) {
		if (effectivePub) {
			verifyLeaseLocally(leaseToken, effectivePub);
		} else {
			parseLease(leaseToken);
		}
		writeLeaseFileAtomic(activatedLeasePath, leaseToken);
		const record: Record<string, unknown> = {
			schema_version: 1,
			mode: "lease_file",
			lease_file: activatedLeasePath,
			activated_at: Math.floor(Date.now() / 1000),
		};
		if (effectivePub) record.pubkey_hex = effectivePub;
		writePrivateJsonAtomic(cfgPath, record);
		return licenseStatus({
			env: {
				...effectiveEnv,
				CRIMSON_LEASE: "",
				CRIMSON_LEASE_FILE: activatedLeasePath,
			},
			installDir: root,
			pubkeyHex: effectivePub,
		});
	}

	if (rawInput.endsWith(".lease")) {
		throw new LicenseError(`Lease file does not exist: ${expandedPath}`, {
			code: "lease_file_not_found",
		});
	}

	const record: Record<string, unknown> = {
		schema_version: 1,
		mode: "license_key",
		license_key: rawInput,
		activated_at: Math.floor(Date.now() / 1000),
	};
	if (effectiveUrl) record.license_url = effectiveUrl;
	if (effectivePub) record.pubkey_hex = effectivePub;

	const statusEnv: Record<string, string | undefined> = {
		...effectiveEnv,
		CRIMSON_LICENSE_KEY: rawInput,
		CRIMSON_LEASE: "",
		CRIMSON_LEASE_FILE: "",
	};
	if (effectiveUrl) {
		// Verify the key once. Keeping this session would charge a seat between launches.
		const client = new LicenseClient({
			licenseKey: rawInput,
			licenseUrl: effectiveUrl,
			pubkeyHex: effectivePub,
			fetchImpl: options.fetchImpl,
		});
		const acquired = await client.acquireLease();
		if (!(await client.releaseLease(acquired.sessionId))) {
			throw new LicenseError("Could not release the verification session.", {
				code: "activation_release_failed",
			});
		}
		statusEnv.CRIMSON_LICENSE_URL = effectiveUrl;
		statusEnv.CRIMSON_LEASE = acquired.lease;
	}

	writePrivateJsonAtomic(cfgPath, record);
	return licenseStatus({
		env: statusEnv,
		installDir: root,
		pubkeyHex: effectivePub,
	});
}

export interface LicenseStatusOptions {
	env?: Record<string, unknown>;
	installDir?: string;
	pubkeyHex?: string;
	now?: number;
}

export function licenseStatus(
	options: LicenseStatusOptions = {},
): LicenseStatusSummary {
	const effectiveEnv = options.env ?? process.env;
	const root = path.resolve(options.installDir ?? INSTALL_DIR);
	const saved = loadActivatedLicense({ installDir: root }) ?? {};
	const currentTs = options.now ?? Date.now() / 1000;

	const licKey = String(
		effectiveEnv.CRIMSON_LICENSE_KEY ?? saved.license_key ?? "",
	).trim();
	const licUrl =
		String(
			effectiveEnv.CRIMSON_LICENSE_URL ?? saved.license_url ?? "",
		).trim() || null;
	const effPub =
		String(
			options.pubkeyHex ??
				effectiveEnv.CRIMSON_LICENSE_PUBKEY ??
				saved.pubkey_hex ??
				"",
		)
			.trim()
			.toLowerCase() || null;

	let rawLease = String(effectiveEnv.CRIMSON_LEASE ?? "").trim();
	let source: "env" | "file" | "activated" | null = rawLease ? "env" : null;
	let leaseFileStr: string | null = null;

	if (!rawLease) {
		const envLf = String(effectiveEnv.CRIMSON_LEASE_FILE ?? "").trim();
		if (envLf && fs.existsSync(envLf)) {
			try {
				rawLease = fs.readFileSync(envLf, "utf8").trim();
				if (rawLease) {
					source = "file";
					leaseFileStr = envLf;
				}
			} catch {
				// ignore
			}
		}
	}

	if (!rawLease) {
		const savedLf = String(saved.lease_file ?? "").trim();
		if (savedLf && fs.existsSync(savedLf)) {
			try {
				rawLease = fs.readFileSync(savedLf, "utf8").trim();
				if (rawLease) {
					source = "activated";
					leaseFileStr = savedLf;
				}
			} catch {
				// ignore
			}
		}
	}

	if (!source && licKey && saved.license_key) {
		source = "activated";
	}

	const pubkeyValidFormat = Boolean(effPub && HEX64_RE.test(effPub));
	const result: LicenseStatusSummary = {
		configured: Boolean(rawLease || licKey),
		valid: false,
		status: "not_configured",
		source,
		tier: null,
		seats: null,
		iat: null,
		exp: null,
		grace: null,
		ttl_remaining_sec: null,
		grace_remaining_sec: null,
		expiry_countdown: null,
		in_grace: false,
		expired: false,
		pubkey_configured: Boolean(effPub),
		pubkey_valid_format: pubkeyValidFormat,
		signature_verified: null,
		license_key_configured: Boolean(licKey),
		license_url: licUrl,
		lease_file: leaseFileStr,
		error: null,
	};

	if (!rawLease) {
		if (licKey) {
			result.status = "key_only";
			result.valid = true;
		}
		return result;
	}

	let payload: LeasePayload;
	try {
		payload = parseLease(rawLease).payload;
	} catch (err) {
		result.status = "invalid";
		result.error = err instanceof Error ? err.message : String(err);
		return result;
	}

	result.tier = payload.tier != null ? String(payload.tier) : null;
	result.seats =
		typeof payload.seats === "number" && Number.isInteger(payload.seats)
			? payload.seats
			: null;
	result.iat =
		typeof payload.iat === "number" && Number.isFinite(payload.iat)
			? Math.trunc(payload.iat)
			: null;
	result.exp =
		typeof payload.exp === "number" && Number.isFinite(payload.exp)
			? Math.trunc(payload.exp)
			: null;
	result.grace =
		typeof payload.grace === "number" && Number.isFinite(payload.grace)
			? Math.trunc(payload.grace)
			: 0;

	if (effPub) {
		try {
			verifyLeaseLocally(rawLease, effPub, {
				now: currentTs,
				allowGrace: true,
			});
			result.signature_verified = true;
		} catch (err) {
			const code = err instanceof LicenseError ? err.code : "license_error";
			const msg = err instanceof Error ? err.message : String(err);
			if (code === "invalid_signature") {
				result.signature_verified = false;
				result.status = "invalid";
				result.error = msg;
				return result;
			}
			if (code === "clock_skew") {
				result.signature_verified = true;
				result.status = "clock_skew";
				result.error = msg;
				return result;
			}
			if (code === "lease_expired") {
				result.signature_verified = true;
			} else {
				result.status = "invalid";
				result.error = msg;
				return result;
			}
		}
	}

	if (result.exp === null || result.iat === null || result.exp <= result.iat) {
		result.status = "invalid";
		result.error = "Lease has invalid iat/exp timestamps";
		return result;
	}

	if (currentTs + MAX_CLOCK_SKEW_SEC < result.iat) {
		result.status = "clock_skew";
		result.error =
			"System clock precedes lease issuance timestamp; sync clock via NTP.";
		return result;
	}

	const graceSec = Math.max(0, result.grace ?? 0);
	const ttlRem = Math.round(result.exp - currentTs);
	const graceRem = Math.round(result.exp + graceSec - currentTs);
	result.ttl_remaining_sec = Math.max(0, ttlRem);
	result.grace_remaining_sec = Math.max(0, graceRem);

	if (currentTs <= result.exp) {
		result.status = "active";
		result.valid = true;
		result.in_grace = false;
		result.expired = false;
		result.expiry_countdown = formatDurationCountdown(result.exp - currentTs);
	} else if (currentTs <= result.exp + graceSec) {
		result.status = "grace";
		result.valid = true;
		result.in_grace = true;
		result.expired = false;
		result.expiry_countdown = `in grace (${formatDurationCountdown(result.exp + graceSec - currentTs)} left)`;
	} else {
		result.status = "expired";
		result.valid = false;
		result.in_grace = false;
		result.expired = true;
		result.expiry_countdown = `expired ${formatDurationCountdown(currentTs - (result.exp + graceSec))} ago`;
		result.error = "Lease has expired";
	}
	return result;
}
