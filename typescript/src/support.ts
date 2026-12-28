/**
 * Enterprise & customer-support SDK helpers:
 * - Replayable hardware persona snapshots (`exportIdentity` / `importIdentity`)
 * - Encrypted portable session state with `NewContext` `localStorage` hydration (`exportSession` / `importSession`)
 * - Pre-flight HTTP/SOCKS5 proxy & 4G health inspector (`preflightProxy`)
 *
 * TypeScript twin of `python/src/crimson/support.py`.
 */

import {
	createCipheriv,
	createDecipheriv,
	createHash,
	createHmac,
	pbkdf2Sync,
	randomBytes,
	timingSafeEqual,
} from "node:crypto";
import * as dgram from "node:dgram";
import * as fs from "node:fs";
import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";
import * as path from "node:path";
import * as tls from "node:tls";
import {
	allowGeoip,
	getGeolocation,
	getMmdbPath,
} from "camoucore/geolocation.js";
import { ProxyHelper, validIPv4, validIPv6 } from "camoucore/ip.js";
import * as clienthints from "./clienthints.js";
import {
	InvalidLocale,
	UnknownIPLocation,
	UnknownTerritory,
	ValueError,
} from "./exceptions.js";
import { OS_NAMES } from "./fingerprints.js";
import {
	b64urlDecode,
	b64urlEncode,
	parseLease,
	unsealConfigChunks,
} from "./licensing.js";
import { loadDataFile, OS_NAME } from "./paths.js";
import { isPlainObject, stripDangerousKeys } from "./pycompat.js";
import {
	extractTunnelSpec,
	isAnyTlsConfigData,
	isAnyTlsProxy,
	isTunnelProxy,
	TunnelBinaryNotFoundError,
	TunnelError,
	WireGuardConfigError,
	WireGuardTunnel,
} from "./tunnels.js";
import {
	estimateTunnelRttMs,
	getTargetOs,
	isNonPublicIp,
	launchConfig,
	launchOptionsOf,
	normalizeProxy,
	type OsName,
	type ProxyInput,
	socks5ProxyKey,
	utilsDeps,
	validateConfig,
} from "./utils.js";

export type NetworkProfileRecommendation =
	| "broadband"
	| "5g"
	| "4g"
	| "3g"
	| "2g";
export type ProxyStealthGrade = "A+" | "A" | "B" | "C" | "F";
export type ExitTcpOs = "windows" | "macos" | "linux" | "unknown";

export const DEFAULT_STEALTH_PROBE_URL = "https://tls.peet.ws/api/all" as const;
export const DEFAULT_UDP_STUN_TARGET = ["stun.cloudflare.com", 3478] as const;

export const IDENTITY_SNAPSHOT_FORMAT = "crimson-identity-v1" as const;
export const IDENTITY_SNAPSHOT_VERSION = 1 as const;

export const SESSION_STATE_FORMAT = "crimson-session-v1" as const;
export const ENCRYPTED_SESSION_FORMAT = "crimson-session-encrypted-v1" as const;
export const SESSION_STATE_VERSION = 1 as const;
export const SESSION_PBKDF2_ITERATIONS = 210_000 as const;

const SESSION_ENC_AAD = Buffer.from("crimson-session-enc-v1", "utf8");

const DEFAULT_PROXY_PROBE_URLS = [
	"https://api.ipify.org",
	"https://checkip.amazonaws.com",
] as const;

const EPHEMERAL_IDENTITY_KEYS = new Set<string>([
	"proxy:socks5Credentials",
	"geolocation:latitude",
	"geolocation:longitude",
	"geolocation:accuracy",
	"timezone",
	"locale:intl",
	"navigator.languages",
	"webrtc:ipv4",
	"webrtc:ipv6",
	"network:ipv4Only",
	"connection.rtt",
	"connection.downlink",
	"connection.effectiveType",
	"certificates",
	"certificatePaths",
	"allowAddonNewtab",
	"instantAnimations",
	"showcursor",
]);

const EPHEMERAL_IDENTITY_PREFIXES = [
	"proxy:",
	"geolocation:",
	"webrtc:",
	"connection.",
	"locale:",
] as const;

const ROTATION_TOKEN_KEYS = [
	"webGl:farblingToken",
	"AudioContext:profileToken",
	"fonts:metricToken",
] as const;

function utcNowIso(): string {
	return new Date().toISOString();
}

function atomicWriteJson(filePath: string, payload: unknown): void {
	const resolved = path.resolve(filePath);
	const dir = path.dirname(resolved);
	fs.mkdirSync(dir, { recursive: true });
	const tmpPath = path.join(
		dir,
		`.${path.basename(resolved)}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`,
	);
	try {
		fs.writeFileSync(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, {
			encoding: "utf8",
			mode: 0o600,
		});
		fs.renameSync(tmpPath, resolved);
	} catch (error) {
		try {
			fs.rmSync(tmpPath, { force: true });
		} catch {
			// Ignore cleanup failure.
		}
		throw error;
	}
}

function canonicalSortedJson(value: unknown): string {
	if (value === null || typeof value !== "object") {
		return JSON.stringify(value);
	}
	if (Array.isArray(value)) {
		return `[${value.map((item) => canonicalSortedJson(item)).join(",")}]`;
	}
	const obj = value as Record<string, unknown>;
	const keys = Object.keys(obj).sort();
	const pairs = keys.map(
		(k) => `${JSON.stringify(k)}:${canonicalSortedJson(obj[k])}`,
	);
	return `{${pairs.join(",")}}`;
}

let cachedKnownProperties: Set<string> | null = null;
function knownPropertyNames(): Set<string> {
	if (!cachedKnownProperties) {
		const entries = loadDataFile<Array<{ property: string }>>(
			"data/properties.json",
		);
		cachedKnownProperties = new Set(entries.map((e) => e.property));
	}
	return cachedKnownProperties;
}

// ---------------------------------------------------------------------------
// 1. Replayable Hardware Persona Snapshot (exportIdentity / importIdentity)
// ---------------------------------------------------------------------------

export interface IdentitySnapshot {
	schema_version: number;
	format: typeof IDENTITY_SNAPSHOT_FORMAT;
	exported_at: string;
	os: OsName;
	rotate_identity: boolean;
	config: Record<string, any>;
	hmac_sha256?: string;
}

export interface ExportIdentityOptions {
	hmacKey?: string | Uint8Array | Buffer;
	hmac_key?: string | Uint8Array | Buffer;
}

export interface ImportIdentityOptions {
	hmacKey?: string | Uint8Array | Buffer;
	hmac_key?: string | Uint8Array | Buffer;
	asConfig?: boolean;
	as_config?: boolean;
	[overrideKey: string]: any;
}

export interface ImportedIdentityOptions {
	os: OsName;
	config: Record<string, any>;
	rotateIdentity: boolean;
	rotate_identity: boolean;
	iKnowWhatImDoing: true;
	i_know_what_im_doing: true;
	[overrideKey: string]: any;
}

function isEphemeralIdentityKey(key: string): boolean {
	if (EPHEMERAL_IDENTITY_KEYS.has(key)) return true;
	return EPHEMERAL_IDENTITY_PREFIXES.some((p) => key.startsWith(p));
}

function extractConfigFromEnv(
	env: Record<string, unknown>,
): Record<string, any> {
	const unsealed = launchConfig({ env });
	if (Object.keys(unsealed).length > 0) {
		return unsealed;
	}

	const hasSealed = Object.keys(env).some((k) =>
		/^CRIMSON_CONFIG_SEALED_\d+$/.test(k),
	);
	if (!hasSealed) return {};

	let rawLease = String(env.CRIMSON_LEASE ?? "").trim();
	if (!rawLease) {
		const leaseFile = String(env.CRIMSON_LEASE_FILE ?? "").trim();
		if (leaseFile && fs.existsSync(leaseFile)) {
			try {
				rawLease = fs.readFileSync(leaseFile, "utf8").trim();
			} catch {
				rawLease = "";
			}
		}
	}
	if (!rawLease) {
		throw new ValueError(
			"Launch options carry sealed CRIMSON_CONFIG_SEALED_* chunks without an accessible " +
				"CRIMSON_LEASE or CRIMSON_LEASE_FILE to unseal them.",
		);
	}
	const { payload } = parseLease(rawLease);
	return unsealConfigChunks(env, {
		sealedKey: String(payload.sealed_key ?? ""),
		nonce: String(payload.nonce ?? ""),
	});
}

function extractSourceConfig(target: unknown): [Record<string, any>, string?] {
	if (!target || typeof target !== "object") {
		throw new ValueError(
			"exportIdentity requires launchOptions() output, a Crimson Browser, or a config object",
		);
	}

	try {
		const opts = launchOptionsOf(target);
		const cfg = extractConfigFromEnv((opts.env ?? {}) as Record<string, any>);
		const osHint = Object.keys(cfg).length
			? OS_NAMES[getTargetOs(cfg)]
			: undefined;
		return [cfg, osHint];
	} catch {
		// Not a Crimson Browser with attached launchOptions; inspect object fields below.
	}

	if (!isPlainObject(target)) {
		throw new ValueError(
			"NewContext/exportIdentity needs a browser from NewBrowser or Crimson, or launchOptions() output",
		);
	}

	const obj = target as Record<string, any>;
	if ("env" in obj && isPlainObject(obj.env)) {
		const cfg = extractConfigFromEnv(obj.env);
		const osHint = Object.keys(cfg).length
			? OS_NAMES[getTargetOs(cfg)]
			: undefined;
		return [cfg, osHint];
	}

	if (obj.format === IDENTITY_SNAPSHOT_FORMAT && isPlainObject(obj.config)) {
		return [{ ...obj.config }, typeof obj.os === "string" ? obj.os : undefined];
	}

	const known = knownPropertyNames();
	if (Object.keys(obj).some((k) => known.has(k))) {
		return [{ ...obj }, OS_NAMES[getTargetOs(obj)]];
	}

	throw new ValueError(
		"Could not find CRIMSON_CONFIG_* keys on target; pass the object returned by " +
			"launchOptions(), a Browser returned by Crimson/NewBrowser, or a config object.",
	);
}

function inferPersonaOs(config: Record<string, any>, osHint?: string): OsName {
	const ua = config["navigator.userAgent"];
	if (typeof ua === "string" && ua) {
		const uaKey = clienthints.uaOs(ua);
		if (uaKey && OS_NAMES[uaKey]) {
			return OS_NAMES[uaKey] as OsName;
		}
	}
	const navPlat = config["navigator.platform"];
	if (navPlat === "Win32") return "windows";
	if (navPlat === "MacIntel") return "macos";
	if (typeof navPlat === "string" && navPlat.includes("Linux")) return "linux";

	const chPlat = config["userAgentData.platform"];
	if (chPlat === "Windows") return "windows";
	if (chPlat === "macOS") return "macos";
	if (chPlat === "Linux") return "linux";

	if (osHint === "windows" || osHint === "macos" || osHint === "linux") {
		return osHint;
	}
	return OS_NAMES[OS_NAME] as OsName;
}

function normalizeHmacKey(rawKey: string | Uint8Array | Buffer): Buffer {
	const buf =
		typeof rawKey === "string"
			? Buffer.from(rawKey, "utf8")
			: Buffer.from(rawKey);
	if (buf.length === 0) {
		throw new ValueError("hmacKey must not be empty");
	}
	return buf;
}

function computeSnapshotHmac(
	core: {
		format: string;
		schema_version: number;
		os: string;
		rotate_identity: boolean;
		config: Record<string, any>;
	},
	keyBytes: Buffer,
): string {
	const canonical = canonicalSortedJson({
		config: core.config,
		format: core.format,
		os: core.os,
		rotate_identity: core.rotate_identity,
		schema_version: core.schema_version,
	});
	return createHmac("sha256", keyBytes).update(canonical, "utf8").digest("hex");
}

/**
 * Extract a portable, JSON-serializable hardware persona snapshot from
 * `launchOptions()` output, a `Crimson` / `NewBrowser` `Browser`, or a config object.
 */
export function exportIdentity(
	launchOptionsOrBrowser: unknown,
	options: ExportIdentityOptions = {},
): IdentitySnapshot {
	const [rawConfig, osHint] = extractSourceConfig(launchOptionsOrBrowser);
	if (Object.keys(rawConfig).length === 0) {
		throw new ValueError(
			"Target contains no CRIMSON_CONFIG_* identity properties to export",
		);
	}

	const known = knownPropertyNames();
	const personaConfig: Record<string, any> = {};
	for (const [key, value] of Object.entries(rawConfig)) {
		if (isEphemeralIdentityKey(key)) continue;
		if (known.has(key)) {
			personaConfig[key] = structuredClone(value);
		}
	}

	if (Object.keys(personaConfig).length === 0) {
		throw new ValueError(
			"No hardware/persona CRIMSON_CONFIG_* keys remained after stripping ephemeral keys",
		);
	}

	const jsonSafeConfig = JSON.parse(JSON.stringify(personaConfig));
	const resolvedOs = inferPersonaOs(jsonSafeConfig, osHint);
	const hasRotation = ROTATION_TOKEN_KEYS.some((k) => k in jsonSafeConfig);

	const snapshot: IdentitySnapshot = {
		schema_version: IDENTITY_SNAPSHOT_VERSION,
		format: IDENTITY_SNAPSHOT_FORMAT,
		exported_at: utcNowIso(),
		os: resolvedOs,
		rotate_identity: hasRotation,
		config: jsonSafeConfig,
	};

	const rawHmacKey = options.hmacKey ?? options.hmac_key;
	if (rawHmacKey !== undefined) {
		snapshot.hmac_sha256 = computeSnapshotHmac(
			snapshot,
			normalizeHmacKey(rawHmacKey),
		);
	}
	return snapshot;
}

/**
 * Validate a hardware persona snapshot and return launch/context options ready
 * to pass into `launchOptions()`, `Crimson()`, `NewBrowser()`, or `NewContext()`.
 */
export function importIdentity(
	snapshot: IdentitySnapshot | Record<string, any> | string | Buffer,
	options: ImportIdentityOptions & { asConfig: true },
): Record<string, any>;
export function importIdentity(
	snapshot: IdentitySnapshot | Record<string, any> | string | Buffer,
	options: ImportIdentityOptions & { as_config: true },
): Record<string, any>;
export function importIdentity(
	snapshot: IdentitySnapshot | Record<string, any> | string | Buffer,
	options?: ImportIdentityOptions,
): ImportedIdentityOptions;
export function importIdentity(
	snapshot: IdentitySnapshot | Record<string, any> | string | Buffer,
	options: ImportIdentityOptions = {},
): ImportedIdentityOptions | Record<string, any> {
	let parsed: Record<string, any>;
	if (typeof snapshot === "string" || Buffer.isBuffer(snapshot)) {
		try {
			const text = Buffer.isBuffer(snapshot)
				? snapshot.toString("utf8")
				: snapshot;
			parsed = JSON.parse(text);
		} catch (error) {
			throw new ValueError(`Invalid JSON in identity snapshot: ${error}`);
		}
	} else if (isPlainObject(snapshot)) {
		parsed = { ...snapshot };
	} else {
		throw new TypeError(
			`snapshot must be an object or JSON string/Buffer, got ${typeof snapshot}`,
		);
	}

	if (!isPlainObject(parsed)) {
		throw new ValueError("Identity snapshot must decode to a JSON object");
	}
	if (parsed.format !== IDENTITY_SNAPSHOT_FORMAT) {
		throw new ValueError(
			`Unsupported identity snapshot format '${String(parsed.format)}' (expected '${IDENTITY_SNAPSHOT_FORMAT}')`,
		);
	}
	if (parsed.schema_version !== IDENTITY_SNAPSHOT_VERSION) {
		throw new ValueError(
			`Unsupported identity snapshot schema_version '${String(parsed.schema_version)}' (expected ${IDENTITY_SNAPSHOT_VERSION})`,
		);
	}
	if (
		!isPlainObject(parsed.config) ||
		Object.keys(parsed.config).length === 0
	) {
		throw new ValueError(
			"Identity snapshot must contain a non-empty config object",
		);
	}

	const resolvedOs = parsed.os;
	if (
		resolvedOs !== "windows" &&
		resolvedOs !== "macos" &&
		resolvedOs !== "linux"
	) {
		throw new ValueError(
			`Identity snapshot 'os' must be 'windows', 'macos', or 'linux', got '${String(resolvedOs)}'`,
		);
	}

	const rotateFlag = Boolean(parsed.rotate_identity);
	const rawHmacKey = options.hmacKey ?? options.hmac_key;
	if (rawHmacKey !== undefined) {
		const tag = parsed.hmac_sha256;
		if (typeof tag !== "string" || !/^[0-9a-fA-F]{64}$/.test(tag)) {
			throw new ValueError(
				"Identity snapshot is missing a valid hmac_sha256 signature",
			);
		}
		const expectedTag = computeSnapshotHmac(
			{
				format: parsed.format,
				schema_version: parsed.schema_version,
				os: resolvedOs,
				rotate_identity: rotateFlag,
				config: parsed.config,
			},
			normalizeHmacKey(rawHmacKey),
		);
		const actualBuf = Buffer.from(tag.toLowerCase(), "hex");
		const expectedBuf = Buffer.from(expectedTag.toLowerCase(), "hex");
		if (
			actualBuf.length !== expectedBuf.length ||
			!timingSafeEqual(actualBuf, expectedBuf)
		) {
			throw new ValueError(
				"Identity snapshot HMAC verification failed (tampered snapshot or wrong hmacKey)",
			);
		}
	}

	const cleanParsed = stripDangerousKeys(parsed);
	let personaConfig: Record<string, any> = {};
	for (const [k, v] of Object.entries(cleanParsed.config)) {
		if (!isEphemeralIdentityKey(k)) {
			personaConfig[k] = structuredClone(v);
		}
	}

	const ua = personaConfig["navigator.userAgent"];
	if (typeof ua === "string" && clienthints.nonChromeUaToken(ua)) {
		personaConfig["navigator.userAgent"] = clienthints.retargetUserAgent(ua);
	}

	validateConfig(personaConfig);

	const {
		hmacKey: _hk1,
		hmac_key: _hk2,
		asConfig,
		as_config,
		config: overrideConfig,
		...extraOverrides
	} = options;

	if (asConfig || as_config) {
		return personaConfig;
	}

	if (overrideConfig !== undefined) {
		if (!isPlainObject(overrideConfig)) {
			throw new TypeError("config override must be a plain object");
		}
		personaConfig = {
			...personaConfig,
			...structuredClone(overrideConfig),
		};
		validateConfig(personaConfig);
	}

	const hasRotation =
		rotateFlag || ROTATION_TOKEN_KEYS.some((k) => k in personaConfig);

	return {
		os: resolvedOs,
		config: personaConfig,
		rotateIdentity: hasRotation,
		rotate_identity: hasRotation,
		iKnowWhatImDoing: true,
		i_know_what_im_doing: true,
		...extraOverrides,
	};
}

// ---------------------------------------------------------------------------
// 2. Encrypted Portable Session State + NewContext localStorage Hydration
// ---------------------------------------------------------------------------

export interface StorageKeyValue {
	name: string;
	value: string;
}

export interface SessionOriginState {
	origin: string;
	localStorage: StorageKeyValue[];
	sessionStorage?: StorageKeyValue[];
}

export interface SessionState {
	schema_version: number;
	format: typeof SESSION_STATE_FORMAT;
	exported_at: string;
	cookies: Record<string, any>[];
	origins: SessionOriginState[];
}

export interface EncryptedSessionEnvelope {
	schema_version: number;
	format: typeof ENCRYPTED_SESSION_FORMAT;
	encrypted: true;
	kdf: "pbkdf2-sha256";
	iterations: number;
	cipher: "aes-256-gcm";
	salt: string;
	iv: string;
	ciphertext: string;
}

export interface ExportSessionOptions {
	passphrase?: string;
	path?: string;
	includeSessionStorage?: boolean;
	include_session_storage?: boolean;
}

export interface ImportSessionOptions {
	passphrase?: string;
}

export interface ImportSessionResult {
	cookiesImported: number;
	originsImported: number;
	initScriptInstalled: boolean;
	cookies_imported: number;
	origins_imported: number;
	init_script_installed: boolean;
}

const PAGE_EXTRACT_STORAGE_JS = `() => {
  try {
    const origin = window.location && window.location.origin;
    if (!origin || origin === "null" || (!origin.startsWith("http://") && !origin.startsWith("https://"))) {
      return null;
    }
    const localItems = [];
    try {
      for (let i = 0; i < window.localStorage.length; i++) {
        const key = window.localStorage.key(i);
        if (key !== null) {
          localItems.push({ name: key, value: String(window.localStorage.getItem(key) ?? "") });
        }
      }
    } catch {}
    const sessionItems = [];
    try {
      for (let i = 0; i < window.sessionStorage.length; i++) {
        const key = window.sessionStorage.key(i);
        if (key !== null) {
          sessionItems.push({ name: key, value: String(window.sessionStorage.getItem(key) ?? "") });
        }
      }
    } catch {}
    return { origin, localStorage: localItems, sessionStorage: sessionItems };
  } catch {
    return null;
  }
}`;

function safeJsJsonLiteral(data: unknown): string {
	return JSON.stringify(data)
		.replaceAll("<", "\\u003c")
		.replaceAll(">", "\\u003e")
		.replaceAll("\u2028", "\\u2028")
		.replaceAll("\u2029", "\\u2029");
}

/**
 * Build a zero-footprint IIFE init script that hydrates per-origin `localStorage`
 * and `sessionStorage` without exposing globals on `window` or clobbering keys
 * mutated later by the page during the session.
 */
export function buildStorageHydrationScript(
	originsMap: Record<
		string,
		{ localStorage: StorageKeyValue[]; sessionStorage: StorageKeyValue[] }
	>,
): string {
	const literal = safeJsJsonLiteral(originsMap);
	return [
		"(() => {",
		"  try {",
		"    const origin = window.location && window.location.origin;",
		'    if (!origin || origin === "null") return;',
		`    const records = ${literal};`,
		"    if (!Object.prototype.hasOwnProperty.call(records, origin)) return;",
		"    const entry = records[origin];",
		"    if (!entry) return;",
		"    if (Array.isArray(entry.localStorage)) {",
		"      for (let i = 0; i < entry.localStorage.length; i++) {",
		"        const item = entry.localStorage[i];",
		'        if (item && typeof item.name === "string" && window.localStorage.getItem(item.name) === null) {',
		'          window.localStorage.setItem(item.name, String(item.value ?? ""));',
		"        }",
		"      }",
		"    }",
		"    if (Array.isArray(entry.sessionStorage)) {",
		"      for (let i = 0; i < entry.sessionStorage.length; i++) {",
		"        const item = entry.sessionStorage[i];",
		'        if (item && typeof item.name === "string" && window.sessionStorage.getItem(item.name) === null) {',
		'          window.sessionStorage.setItem(item.name, String(item.value ?? ""));',
		"        }",
		"      }",
		"    }",
		"  } catch {}",
		"})();",
	].join("\n");
}

function normalizeStorageItems(items: unknown): StorageKeyValue[] {
	if (!Array.isArray(items)) return [];
	const merged = new Map<string, string>();
	for (const entry of items) {
		if (isPlainObject(entry) && typeof entry.name === "string") {
			merged.set(entry.name, String(entry.value ?? ""));
		}
	}
	return Array.from(merged, ([name, value]) => ({ name, value }));
}

function mergeOriginRecords(
	baseOrigins: readonly Record<string, any>[],
	pageSnapshots: readonly Record<string, any>[],
	includeSessionStorage: boolean,
): SessionOriginState[] {
	const byOrigin = new Map<
		string,
		{ localStorage: Map<string, string>; sessionStorage: Map<string, string> }
	>();

	const ingest = (rec: Record<string, any>) => {
		const origin = String(rec.origin ?? "").trim();
		if (!origin || origin === "null") return;
		let bucket = byOrigin.get(origin);
		if (!bucket) {
			bucket = {
				localStorage: new Map(),
				sessionStorage: new Map(),
			};
			byOrigin.set(origin, bucket);
		}
		for (const item of normalizeStorageItems(rec.localStorage)) {
			bucket.localStorage.set(item.name, item.value);
		}
		if (includeSessionStorage) {
			for (const item of normalizeStorageItems(rec.sessionStorage)) {
				bucket.sessionStorage.set(item.name, item.value);
			}
		}
	};

	for (const rec of baseOrigins) {
		if (isPlainObject(rec)) ingest(rec);
	}
	for (const snap of pageSnapshots) {
		if (isPlainObject(snap)) ingest(snap);
	}

	const sortedOrigins = Array.from(byOrigin.keys()).sort();
	const out: SessionOriginState[] = [];
	for (const origin of sortedOrigins) {
		const bucket = byOrigin.get(origin);
		if (!bucket) continue;
		const ls = Array.from(bucket.localStorage, ([name, value]) => ({
			name,
			value,
		}));
		const ss = includeSessionStorage
			? Array.from(bucket.sessionStorage, ([name, value]) => ({ name, value }))
			: [];
		if (ls.length > 0 || ss.length > 0) {
			const entry: SessionOriginState = { origin, localStorage: ls };
			if (includeSessionStorage) entry.sessionStorage = ss;
			out.push(entry);
		}
	}
	return out;
}

function deriveSessionKey(
	passphrase: string,
	salt: Buffer,
	iterations: number,
): Buffer {
	if (typeof passphrase !== "string" || !passphrase) {
		throw new ValueError("passphrase must be a non-empty string");
	}
	if (!Number.isInteger(iterations) || iterations < 10_000) {
		throw new ValueError(
			`PBKDF2 iterations must be >= 10000, got ${String(iterations)}`,
		);
	}
	return pbkdf2Sync(
		Buffer.from(passphrase, "utf8"),
		salt,
		iterations,
		32,
		"sha256",
	);
}

/**
 * Encrypt a portable session state object with PBKDF2-HMAC-SHA256 + AES-256-GCM
 * (wire-compatible with Python `encrypt_session_state`).
 */
export function encryptSessionState(
	state: Record<string, any>,
	passphrase: string,
	iterations: number = SESSION_PBKDF2_ITERATIONS,
): EncryptedSessionEnvelope {
	const salt = randomBytes(16);
	const iv = randomBytes(12);
	const key = deriveSessionKey(passphrase, salt, iterations);
	const plaintext = Buffer.from(JSON.stringify(state), "utf8");

	const cipher = createCipheriv("aes-256-gcm", key, iv);
	cipher.setAAD(SESSION_ENC_AAD);
	const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
	const tag = cipher.getAuthTag();

	return {
		schema_version: SESSION_STATE_VERSION,
		format: ENCRYPTED_SESSION_FORMAT,
		encrypted: true,
		kdf: "pbkdf2-sha256",
		iterations,
		cipher: "aes-256-gcm",
		salt: b64urlEncode(salt),
		iv: b64urlEncode(iv),
		ciphertext: b64urlEncode(Buffer.concat([ct, tag])),
	};
}

/**
 * Decrypt an AES-256-GCM encrypted session state envelope (wire-compatible with
 * Python `decrypt_session_state`).
 */
export function decryptSessionState(
	envelope: Record<string, any>,
	passphrase: string,
): SessionState {
	if (typeof passphrase !== "string" || !passphrase) {
		throw new ValueError(
			"Encrypted session state requires a non-empty passphrase",
		);
	}
	if (envelope.format !== ENCRYPTED_SESSION_FORMAT || !envelope.encrypted) {
		throw new ValueError(
			`Unsupported encrypted session format: '${String(envelope.format)}'`,
		);
	}
	if (envelope.kdf !== "pbkdf2-sha256" || envelope.cipher !== "aes-256-gcm") {
		throw new ValueError("Unsupported session encryption KDF or cipher");
	}

	const iterations = Number(envelope.iterations ?? 0);
	if (
		!Number.isInteger(iterations) ||
		iterations < 10_000 ||
		iterations > 10_000_000
	) {
		throw new ValueError(
			`Invalid PBKDF2 iteration count in encrypted session: ${String(envelope.iterations)}`,
		);
	}

	let salt: Buffer;
	let iv: Buffer;
	let ctAndTag: Buffer;
	try {
		salt = b64urlDecode(String(envelope.salt ?? ""));
		iv = b64urlDecode(String(envelope.iv ?? ""));
		ctAndTag = b64urlDecode(String(envelope.ciphertext ?? ""));
	} catch (error) {
		throw new ValueError(
			`Malformed base64url field in encrypted session envelope: ${error}`,
		);
	}

	if (salt.length < 16 || iv.length !== 12 || ctAndTag.length < 16) {
		throw new ValueError(
			"Invalid salt, IV, or auth-tag length in encrypted session envelope",
		);
	}

	const key = deriveSessionKey(passphrase, salt, iterations);
	const ct = ctAndTag.subarray(0, ctAndTag.length - 16);
	const tag = ctAndTag.subarray(ctAndTag.length - 16);

	let plainBuf: Buffer;
	try {
		const decipher = createDecipheriv("aes-256-gcm", key, iv);
		decipher.setAAD(SESSION_ENC_AAD);
		decipher.setAuthTag(tag);
		plainBuf = Buffer.concat([decipher.update(ct), decipher.final()]);
	} catch {
		throw new ValueError(
			"Session decryption failed: invalid passphrase or tampered ciphertext",
		);
	}

	let decoded: unknown;
	try {
		decoded = JSON.parse(plainBuf.toString("utf8"));
	} catch (error) {
		throw new ValueError(
			`Decrypted session payload is not valid JSON: ${error}`,
		);
	}
	if (!isPlainObject(decoded)) {
		throw new ValueError("Decrypted session payload must be a JSON object");
	}
	return stripDangerousKeys(decoded) as SessionState;
}

function getContextPages(context: any): any[] {
	if (!context) return [];
	if (typeof context.pages === "function") {
		return [...(context.pages() ?? [])];
	}
	if (Array.isArray(context.pages)) {
		return [...context.pages];
	}
	return [];
}

/**
 * Export cookies and per-origin `localStorage` + `sessionStorage` from a
 * Playwright `BrowserContext` (with optional AES-256-GCM passphrase encryption).
 */
export async function exportSession(
	context: any,
	options?: ExportSessionOptions & { passphrase: string },
): Promise<EncryptedSessionEnvelope>;
export async function exportSession(
	context: any,
	options?: ExportSessionOptions,
): Promise<SessionState | EncryptedSessionEnvelope>;
export async function exportSession(
	context: any,
	options: ExportSessionOptions = {},
): Promise<SessionState | EncryptedSessionEnvelope> {
	const includeSessionStorage =
		(options.includeSessionStorage ?? options.include_session_storage) !==
		false;

	let cookies: Record<string, any>[] = [];
	let baseOrigins: Record<string, any>[] = [];

	const storageStateFn = context?.storageState ?? context?.storage_state;
	if (typeof storageStateFn === "function") {
		const raw = (await storageStateFn.call(context)) ?? {};
		cookies = Array.isArray(raw.cookies) ? raw.cookies : [];
		baseOrigins = Array.isArray(raw.origins) ? raw.origins : [];
	} else if (typeof context?.cookies === "function") {
		cookies = (await context.cookies()) ?? [];
	}

	const pageSnapshots: Record<string, any>[] = [];
	for (const page of getContextPages(context)) {
		if (typeof page?.evaluate === "function") {
			try {
				const snap = await page.evaluate(PAGE_EXTRACT_STORAGE_JS);
				if (isPlainObject(snap)) pageSnapshots.push(snap);
			} catch {
				// Skip closed or restricted pages.
			}
		}
	}

	const origins = mergeOriginRecords(
		baseOrigins,
		pageSnapshots,
		includeSessionStorage,
	);
	const payload: SessionState = {
		schema_version: SESSION_STATE_VERSION,
		format: SESSION_STATE_FORMAT,
		exported_at: utcNowIso(),
		cookies: structuredClone(cookies),
		origins,
	};

	const output =
		options.passphrase !== undefined
			? encryptSessionState(payload, options.passphrase)
			: payload;
	if (options.path) {
		atomicWriteJson(options.path, output);
	}
	return output;
}

/** Alias of `exportSession` for Python `async_export_session` parity. */
export const asyncExportSession: typeof exportSession = exportSession;

function resolveSessionPayload(
	state:
		| SessionState
		| EncryptedSessionEnvelope
		| Record<string, any>
		| string
		| Buffer,
	passphrase?: string,
): {
	cookies: Record<string, any>[];
	originsMap: Record<
		string,
		{ localStorage: StorageKeyValue[]; sessionStorage: StorageKeyValue[] }
	>;
} {
	let rawObj: unknown;
	if (Buffer.isBuffer(state)) {
		rawObj = JSON.parse(state.toString("utf8"));
	} else if (typeof state === "string") {
		const trimmed = state.trim();
		if (trimmed.startsWith("{")) {
			rawObj = JSON.parse(trimmed);
		} else if (fs.existsSync(state) && fs.statSync(state).isFile()) {
			rawObj = JSON.parse(fs.readFileSync(state, "utf8"));
		} else {
			throw new ValueError(
				"Session state string is neither valid JSON nor an existing file path",
			);
		}
	} else if (isPlainObject(state)) {
		rawObj = { ...state };
	} else {
		throw new TypeError(
			`state must be an object, JSON string/Buffer, or file path, got ${typeof state}`,
		);
	}

	if (!isPlainObject(rawObj)) {
		throw new ValueError("Session state must decode to a JSON object");
	}

	let unwrapped: Record<string, any>;
	if (rawObj.encrypted || rawObj.format === ENCRYPTED_SESSION_FORMAT) {
		if (passphrase === undefined) {
			throw new ValueError(
				"Session state is encrypted; pass passphrase to decrypt it",
			);
		}
		unwrapped = decryptSessionState(rawObj, passphrase);
	} else {
		if (rawObj.format !== undefined && rawObj.format !== SESSION_STATE_FORMAT) {
			throw new ValueError(
				`Unsupported session state format '${String(rawObj.format)}'`,
			);
		}
		unwrapped = rawObj;
	}

	const rawCookies = unwrapped.cookies ?? [];
	if (!Array.isArray(rawCookies)) {
		throw new ValueError("Session state 'cookies' must be an array");
	}
	const cookies = rawCookies
		.filter((c) => isPlainObject(c))
		.map((c) => structuredClone(c));

	const rawOrigins = unwrapped.origins ?? [];
	if (!Array.isArray(rawOrigins)) {
		throw new ValueError("Session state 'origins' must be an array");
	}

	const originsMap: Record<
		string,
		{ localStorage: StorageKeyValue[]; sessionStorage: StorageKeyValue[] }
	> = {};
	for (const rec of rawOrigins) {
		if (!isPlainObject(rec)) continue;
		const origin = String(rec.origin ?? "").trim();
		if (!origin || origin === "null") continue;
		const ls = normalizeStorageItems(rec.localStorage);
		const ss = normalizeStorageItems(rec.sessionStorage);
		if (ls.length > 0 || ss.length > 0) {
			originsMap[origin] = { localStorage: ls, sessionStorage: ss };
		}
	}

	return { cookies, originsMap };
}

/**
 * Hydrate cookies and per-origin `localStorage` + `sessionStorage` onto any
 * `Crimson` or `NewContext` `BrowserContext` after `Target.setBrowserContextIdentity`.
 */
export async function importSession(
	context: any,
	state:
		| SessionState
		| EncryptedSessionEnvelope
		| Record<string, any>
		| string
		| Buffer,
	options: ImportSessionOptions = {},
): Promise<ImportSessionResult> {
	const { cookies, originsMap } = resolveSessionPayload(
		state,
		options.passphrase,
	);

	if (cookies.length > 0) {
		const addCookiesFn = context?.addCookies ?? context?.add_cookies;
		if (typeof addCookiesFn !== "function") {
			throw new TypeError("BrowserContext does not expose addCookies()");
		}
		await addCookiesFn.call(context, cookies);
	}

	const originCount = Object.keys(originsMap).length;
	let initScriptInstalled = false;
	if (originCount > 0) {
		const script = buildStorageHydrationScript(originsMap);
		const addInitFn = context?.addInitScript ?? context?.add_init_script;
		if (typeof addInitFn !== "function") {
			throw new TypeError("BrowserContext does not expose addInitScript()");
		}
		await addInitFn.call(context, script);
		initScriptInstalled = true;

		for (const page of getContextPages(context)) {
			if (typeof page?.evaluate === "function") {
				try {
					await page.evaluate(`() => { ${script} }`);
				} catch {
					// Ignore closed or restricted pages.
				}
			}
		}
	}

	return {
		cookiesImported: cookies.length,
		originsImported: originCount,
		initScriptInstalled,
		cookies_imported: cookies.length,
		origins_imported: originCount,
		init_script_installed: initScriptInstalled,
	};
}

/** Alias of `importSession` for Python `async_import_session` parity. */
export const asyncImportSession: typeof importSession = importSession;

// ---------------------------------------------------------------------------
// 3. Pre-Flight Proxy & 4G Health Inspector (preflightProxy)
// ---------------------------------------------------------------------------

export interface RecommendNetworkProfileOptions {
	mobile?: boolean;
	coldTunnel?: boolean;
	cold_tunnel?: boolean;
}

export interface PreflightProxyOptions {
	/** Probe timeout in seconds (default: `10.0`). */
	timeout?: number;
	expectedCountry?: string | null;
	expected_country?: string | null;
	geoipDb?: string;
	geoip_db?: string;
	probeUrl?: string;
	probe_url?: string;
	probeFn?: (proxyUrl: string, timeoutSec: number) => Promise<string> | string;
	probe_fn?: (proxyUrl: string, timeoutSec: number) => Promise<string> | string;
	/** Optionally probe whether the endpoint speaks SOCKS5 + RFC 1928 UDP ASSOCIATE. */
	probeSocks5?: boolean;
	probe_socks5?: boolean;
	socks5ProbeFn?: (
		host: string,
		port: number,
		username: string | undefined,
		password: string | undefined,
		timeoutSec: number,
	) =>
		| Promise<
				| [boolean, boolean]
				| [boolean, boolean, boolean | null]
				| [boolean, boolean, boolean | null, number | null]
		  >
		| [boolean, boolean]
		| [boolean, boolean, boolean | null]
		| [boolean, boolean, boolean | null, number | null];
	socks5_probe_fn?: (
		host: string,
		port: number,
		username: string | undefined,
		password: string | undefined,
		timeoutSec: number,
	) =>
		| Promise<
				| [boolean, boolean]
				| [boolean, boolean, boolean | null]
				| [boolean, boolean, boolean | null, number | null]
		  >
		| [boolean, boolean]
		| [boolean, boolean, boolean | null]
		| [boolean, boolean, boolean | null, number | null];
	/** Opt-in Layer 4 JA4T + split-TCP RTT ratio + SOCKS5/UDP stealth grading. */
	probeStealth?: boolean;
	probe_stealth?: boolean;
	targetOs?: string | null;
	target_os?: string | null;
	stealthProbeUrl?: string;
	stealth_probe_url?: string;
	stealthProbeFn?: (
		proxyUrl: string,
		timeoutSec: number,
	) => Promise<Record<string, any>> | Record<string, any>;
	stealth_probe_fn?: (
		proxyUrl: string,
		timeoutSec: number,
	) => Promise<Record<string, any>> | Record<string, any>;
	probeUdpStun?: boolean;
	probe_udp_stun?: boolean;
	udpStunTarget?: readonly [string, number];
	udp_stun_target?: readonly [string, number];
	probeIpIntel?: boolean;
	probe_ip_intel?: boolean;
	ipIntelFn?: (
		ip: string,
		timeoutSec: number,
	) => Promise<Record<string, any>> | Record<string, any>;
	ip_intel_fn?: (
		ip: string,
		timeoutSec: number,
	) => Promise<Record<string, any>> | Record<string, any>;
	ipapiIsKey?: string | null;
	ipapi_is_key?: string | null;
	spurToken?: string | null;
	spur_token?: string | null;
	ipinfoToken?: string | null;
	ipinfo_token?: string | null;
	synthientKey?: string | null;
	synthient_key?: string | null;
	ip2proxyKey?: string | null;
	ip2proxy_key?: string | null;
}

export interface IpReputationResult {
	ip: string;
	sources: string[];
	intel_status: "ok" | "partial" | "unavailable";
	is_proxy: boolean | null;
	is_relay: boolean | null;
	is_vpn: boolean | null;
	is_datacenter: boolean | null;
	is_tor: boolean | null;
	is_abuser: boolean | null;
	is_mobile: boolean | null;
	is_anycast: boolean | null;
	is_satellite: boolean | null;
	is_anonymous: boolean | null;
	is_compromised: boolean | null;
	is_scraper: boolean | null;
	asn_type: string | null;
	company_type: string | null;
	org: string | null;
	isp: string | null;
	risk_score: number | null;
	delisted_at: string | null;
	delisted_within_30d: boolean;
	subnet_devices: number | null;
	addr_devices: number | null;
	ptr: string | null;
	ptr_class:
		| "residential"
		| "mobile"
		| "hosting_or_proxy"
		| "generic"
		| "missing";
	asn: string | null;
	prefix: string | null;
	as_holder: string | null;
	rdap_org: string | null;
	leased_broker_match: boolean;
	broker_name: string | null;
	org_asn_mismatch: boolean;
	rpki_status: "valid" | "invalid" | "unknown";
	open_proxy_ports: number[];
	shodan_tags: string[];
	country_codes: Record<string, string>;
	geo_mismatch: boolean;
	spur_risks: string[];
	client_proxies: string[];
	concentration_density: number | null;
	privacy_service: string | null;
	flags: string[];
}

export interface ProxyPreflightResult {
	ok: boolean;
	proxy: string;
	scheme: string;
	authenticated: boolean;
	latencyMs: number | null;
	latency_ms: number | null;
	estimatedRttMs: number | null;
	estimated_rtt_ms: number | null;
	exitIp: string | null;
	exit_ip: string | null;
	ipVersion: 4 | 6 | null;
	ip_version: 4 | 6 | null;
	isPublicIp: boolean;
	is_public_ip: boolean;
	nonPublicLeak: boolean;
	non_public_leak: boolean;
	country: string | null;
	timezone: string | null;
	locale: string | null;
	expectedCountry: string | null;
	expected_country: string | null;
	countryMatch: boolean | null;
	country_match: boolean | null;
	geoipAvailable: boolean;
	geoip_available: boolean;
	networkProfile: NetworkProfileRecommendation | null;
	network_profile: NetworkProfileRecommendation | null;
	recommendedNetworkProfile: NetworkProfileRecommendation | null;
	recommended_network_profile: NetworkProfileRecommendation | null;
	supportsSocks5: boolean | null;
	supports_socks5: boolean | null;
	supportsUdp: boolean | null;
	supports_udp: boolean | null;
	supportsQuic: boolean | null;
	supports_quic: boolean | null;
	udpRttMs: number | null;
	udp_rtt_ms: number | null;
	recommendedScheme: string | null;
	recommended_scheme: string | null;
	recommendedProxy: string | null;
	recommended_proxy: string | null;
	targetOs: string | null;
	target_os: string | null;
	exitTcpOs: ExitTcpOs | null;
	exit_tcp_os: ExitTcpOs | null;
	ja4t: string | null;
	ja4tMismatch: boolean | null;
	ja4t_mismatch: boolean | null;
	tcpRttMs: number | null;
	tcp_rtt_ms: number | null;
	tlsRttMs: number | null;
	tls_rtt_ms: number | null;
	rttRatio: number | null;
	rtt_ratio: number | null;
	serverProxySuspected: boolean | null;
	server_proxy_suspected: boolean | null;
	exitIpMismatch: boolean | null;
	exit_ip_mismatch: boolean | null;
	ipReputation: IpReputationResult | null;
	ip_reputation: IpReputationResult | null;
	stealthScore: number | null;
	stealth_score: number | null;
	stealthGrade: ProxyStealthGrade | null;
	stealth_grade: ProxyStealthGrade | null;
	recommendations: string[];
	tunnelBackend: string | null;
	tunnel_backend: string | null;
	isL3Tunnel: boolean;
	is_l3_tunnel: boolean;
	errorCode: string | null;
	error_code: string | null;
	diagnosis: string;
	remediation: string | null;
}

function makePreflightResult(fields: {
	ok: boolean;
	proxy: string;
	scheme: string;
	authenticated: boolean;
	latencyMs?: number | null;
	estimatedRttMs?: number | null;
	exitIp?: string | null;
	ipVersion?: 4 | 6 | null;
	isPublicIp?: boolean;
	nonPublicLeak?: boolean;
	country?: string | null;
	timezone?: string | null;
	locale?: string | null;
	expectedCountry?: string | null;
	countryMatch?: boolean | null;
	geoipAvailable?: boolean;
	networkProfile?: NetworkProfileRecommendation | null;
	supportsSocks5?: boolean | null;
	supportsUdp?: boolean | null;
	supportsQuic?: boolean | null;
	udpRttMs?: number | null;
	recommendedScheme?: string | null;
	recommendedProxy?: string | null;
	targetOs?: string | null;
	exitTcpOs?: ExitTcpOs | null;
	ja4t?: string | null;
	ja4tMismatch?: boolean | null;
	tcpRttMs?: number | null;
	tlsRttMs?: number | null;
	rttRatio?: number | null;
	serverProxySuspected?: boolean | null;
	exitIpMismatch?: boolean | null;
	ipReputation?: IpReputationResult | null;
	stealthScore?: number | null;
	stealthGrade?: ProxyStealthGrade | null;
	recommendations?: readonly string[];
	tunnelBackend?: string | null;
	isL3Tunnel?: boolean;
	errorCode?: string | null;
	diagnosis: string;
	remediation?: string | null;
}): ProxyPreflightResult {
	const latencyMs = fields.latencyMs ?? null;
	const estimatedRttMs = fields.estimatedRttMs ?? null;
	const exitIp = fields.exitIp ?? null;
	const ipVersion = fields.ipVersion ?? null;
	const isPublicIp = fields.isPublicIp ?? false;
	const nonPublicLeak = fields.nonPublicLeak ?? false;
	const country = fields.country ?? null;
	const timezone = fields.timezone ?? null;
	const locale = fields.locale ?? null;
	const expectedCountry = fields.expectedCountry ?? null;
	const countryMatch = fields.countryMatch ?? null;
	const geoipAvailable = fields.geoipAvailable ?? false;
	const networkProfile = fields.networkProfile ?? null;
	const supportsSocks5 = fields.supportsSocks5 ?? null;
	const supportsUdp = fields.supportsUdp ?? null;
	const supportsQuic = fields.supportsQuic ?? null;
	const udpRttMs = fields.udpRttMs ?? null;
	const recommendedScheme = fields.recommendedScheme ?? null;
	const recommendedProxy = fields.recommendedProxy ?? null;
	const targetOs = fields.targetOs ?? null;
	const exitTcpOs = fields.exitTcpOs ?? null;
	const ja4t = fields.ja4t ?? null;
	const ja4tMismatch = fields.ja4tMismatch ?? null;
	const tcpRttMs = fields.tcpRttMs ?? null;
	const tlsRttMs = fields.tlsRttMs ?? null;
	const rttRatio = fields.rttRatio ?? null;
	const serverProxySuspected = fields.serverProxySuspected ?? null;
	const exitIpMismatch = fields.exitIpMismatch ?? null;
	const ipReputation = fields.ipReputation
		? structuredClone(fields.ipReputation)
		: null;
	const stealthScore = fields.stealthScore ?? null;
	const stealthGrade = fields.stealthGrade ?? null;
	const recommendations = fields.recommendations
		? [...fields.recommendations]
		: [];
	const tunnelBackend = fields.tunnelBackend ?? null;
	const isL3Tunnel = fields.isL3Tunnel ?? false;
	const errorCode = fields.errorCode ?? null;
	const remediation = fields.remediation ?? null;

	return {
		ok: fields.ok,
		proxy: fields.proxy,
		scheme: fields.scheme,
		authenticated: fields.authenticated,
		latencyMs,
		latency_ms: latencyMs,
		estimatedRttMs,
		estimated_rtt_ms: estimatedRttMs,
		exitIp,
		exit_ip: exitIp,
		ipVersion,
		ip_version: ipVersion,
		isPublicIp,
		is_public_ip: isPublicIp,
		nonPublicLeak,
		non_public_leak: nonPublicLeak,
		country,
		timezone,
		locale,
		expectedCountry,
		expected_country: expectedCountry,
		countryMatch,
		country_match: countryMatch,
		geoipAvailable,
		geoip_available: geoipAvailable,
		networkProfile,
		network_profile: networkProfile,
		recommendedNetworkProfile: networkProfile,
		recommended_network_profile: networkProfile,
		supportsSocks5,
		supports_socks5: supportsSocks5,
		supportsUdp,
		supports_udp: supportsUdp,
		supportsQuic,
		supports_quic: supportsQuic,
		udpRttMs,
		udp_rtt_ms: udpRttMs,
		recommendedScheme,
		recommended_scheme: recommendedScheme,
		recommendedProxy,
		recommended_proxy: recommendedProxy,
		targetOs,
		target_os: targetOs,
		exitTcpOs,
		exit_tcp_os: exitTcpOs,
		ja4t,
		ja4tMismatch,
		ja4t_mismatch: ja4tMismatch,
		tcpRttMs,
		tcp_rtt_ms: tcpRttMs,
		tlsRttMs,
		tls_rtt_ms: tlsRttMs,
		rttRatio,
		rtt_ratio: rttRatio,
		serverProxySuspected,
		server_proxy_suspected: serverProxySuspected,
		exitIpMismatch,
		exit_ip_mismatch: exitIpMismatch,
		ipReputation,
		ip_reputation: ipReputation,
		stealthScore,
		stealth_score: stealthScore,
		stealthGrade,
		stealth_grade: stealthGrade,
		recommendations,
		tunnelBackend,
		tunnel_backend: tunnelBackend,
		isL3Tunnel,
		is_l3_tunnel: isL3Tunnel,
		errorCode,
		error_code: errorCode,
		diagnosis: fields.diagnosis,
		remediation,
	};
}

/**
 * Map measured proxy latency (`ms`) to a coherent `networkProfile` preset.
 *
 * `preflightProxy()` measures a cold proxy tunnel (~5 RTTs), so `coldTunnel`
 * (default `true`) estimates the warm single-hop RTT first. On desktop
 * personas (`mobile: false`, default), `"3g"` and `"2g"` are never recommended.
 */
export function recommendNetworkProfile(
	latencyMs: number,
	options: RecommendNetworkProfileOptions = {},
): NetworkProfileRecommendation {
	const coldTunnel = (options.coldTunnel ?? options.cold_tunnel) !== false;
	const mobile = Boolean(options.mobile);
	const rttMs = coldTunnel ? latencyMs * 0.2 : latencyMs;
	if (rttMs < 30) return "broadband";
	if (rttMs < 70) return "5g";
	if (!mobile) return "4g";
	if (rttMs < 270) return "4g";
	if (rttMs < 450) return "3g";
	return "2g";
}

const DEFAULT_SCHEME_PORTS: Readonly<Record<string, number>> = {
	http: 80,
	https: 443,
	socks5: 1080,
	quic: 443,
};

/**
 * Return `proxy` rewritten to `scheme` (default `"socks5"`) on the exact same
 * `host:port` and credentials without double-decoding.
 */
export function upgradeProxyScheme(
	proxy: ProxyInput,
	scheme = "socks5",
): ProxyInput {
	let targetScheme = String(scheme ?? "")
		.trim()
		.toLowerCase();
	if (targetScheme === "socks5h") targetScheme = "socks5";
	else if (targetScheme === "masque") targetScheme = "quic";
	if (!Object.hasOwn(DEFAULT_SCHEME_PORTS, targetScheme)) {
		throw new ValueError(
			`Unsupported target proxy scheme '${String(scheme)}'; expected 'socks5', 'http', 'https', or 'quic'.`,
		);
	}

	if (typeof proxy === "string") {
		const raw = proxy.trim();
		if (!raw) throw new ValueError("proxy must not be empty");
		const withScheme = raw.includes("://") ? raw : `http://${raw}`;
		const parsed = new URL(withScheme);
		let origScheme = parsed.protocol.replace(/:$/, "").toLowerCase();
		if (origScheme === "socks5h") origScheme = "socks5";
		else if (origScheme === "masque") origScheme = "quic";
		if (!parsed.hostname) {
			throw new ValueError("Proxy URL is missing a hostname");
		}
		const port = parsed.port
			? Number(parsed.port)
			: (DEFAULT_SCHEME_PORTS[origScheme] ?? 80);
		const afterScheme = withScheme.slice(withScheme.indexOf("://") + 3);
		const slashIdx = afterScheme.indexOf("/");
		const netloc = slashIdx >= 0 ? afterScheme.slice(0, slashIdx) : afterScheme;
		const atIdx = netloc.lastIndexOf("@");
		const userinfo = atIdx >= 0 ? `${netloc.slice(0, atIdx + 1)}` : "";
		return `${targetScheme}://${userinfo}${parsed.hostname}:${port}`;
	}

	if (isPlainObject(proxy)) {
		const norm = normalizeProxy(proxy);
		const server = String(norm?.server ?? "").trim();
		if (!norm || !server) {
			throw new ValueError("Proxy object is missing server");
		}
		const withScheme = server.includes("://") ? server : `http://${server}`;
		const parsed = new URL(withScheme);
		let origScheme = parsed.protocol.replace(/:$/, "").toLowerCase();
		if (origScheme === "socks5h") origScheme = "socks5";
		else if (origScheme === "masque") origScheme = "quic";
		if (!parsed.hostname) {
			throw new ValueError("Proxy server URL is missing a hostname");
		}
		const port = parsed.port
			? Number(parsed.port)
			: (DEFAULT_SCHEME_PORTS[origScheme] ?? 80);
		return {
			...norm,
			server: `${targetScheme}://${parsed.hostname}:${port}`,
		};
	}

	throw new TypeError(
		`proxy must be a URL string or object, got ${typeof proxy}`,
	);
}

/** Format `proxy` as a safe URL string with credentials and WireGuard
 * keys/configs replaced by `[REDACTED]`. */
export function redactProxyUrl(proxy?: ProxyInput | null): string {
	if (!proxy) return "";
	if (proxy instanceof WireGuardTunnel) {
		return proxy.redactedProxyUrl;
	}
	if (isAnyTlsProxy(proxy)) {
		if (isAnyTlsConfigData(proxy)) {
			const host = proxy.server.includes(":")
				? `[${proxy.server}]`
				: proxy.server;
			return `anytls://[REDACTED]@${host}:${proxy.port}`;
		}
		if (typeof proxy === "object") {
			const obj = proxy as Record<string, unknown>;
			const rawSrv = String(obj.server ?? "").trim();
			if (rawSrv.includes("://")) return redactProxyUrl(rawSrv);
			const bare = rawSrv.replace(/^\[|\]$/g, "");
			const host = bare.includes(":") ? `[${bare}]` : bare;
			const port = obj.port ? `:${String(obj.port)}` : "";
			return host ? `anytls://[REDACTED]@${host}${port}` : "anytls://[REDACTED]";
		}
		try {
			const parsed = new URL(String(proxy).trim());
			const bare = parsed.hostname.replace(/^\[|\]$/g, "");
			const host = bare.includes(":") ? `[${bare}]` : bare;
			const port = parsed.port ? `:${parsed.port}` : "";
			return host ? `anytls://[REDACTED]@${host}${port}` : "anytls://[REDACTED]";
		} catch {
			return "anytls://[REDACTED]";
		}
	}
	if (isTunnelProxy(proxy)) {
		if (typeof proxy === "string") {
			const raw = proxy.trim();
			const sep = raw.indexOf("://");
			const scheme = sep >= 0 ? raw.slice(0, sep).toLowerCase() : "wg";
			const low = raw.toLowerCase();
			if (
				low.includes("?config=") ||
				low.includes("&config=") ||
				low.includes("[interface]")
			) {
				return `${scheme}://[REDACTED]`;
			}
			if (sep >= 0) {
				const rest = raw
					.slice(sep + 3)
					.split("?", 1)[0]
					.split("#", 1)[0];
				let base = "";
				try {
					base = path.basename(decodeURIComponent(rest));
				} catch {
					base = "";
				}
				return `${scheme}://${base || "[REDACTED]"}`;
			}
			return `wg://${path.basename(raw)}`;
		}
		if (typeof proxy === "object") {
			const obj = proxy as Record<string, unknown>;
			const tType = String(obj.type ?? "wg")
				.trim()
				.toLowerCase();
			const cfgPath = obj.config_path ?? obj.configPath;
			if (cfgPath) {
				return `${tType}://${path.basename(String(cfgPath))}`;
			}
			if (typeof obj.server === "string") {
				return redactProxyUrl(obj.server);
			}
			return `${tType}://[REDACTED]`;
		}
		return "wg://[REDACTED]";
	}
	try {
		const norm = normalizeProxy(proxy);
		if (!norm) return "";
		const server = String(norm.server ?? "").trim();
		if (!server) return "";
		const hasAuth = Boolean(norm.username || norm.password);
		const withScheme = server.includes("://") ? server : `http://${server}`;
		const parsed = new URL(withScheme);
		const authPrefix = hasAuth ? "[REDACTED]@" : "";
		return `${parsed.protocol}//${authPrefix}${parsed.host}`;
	} catch {
		const raw =
			typeof proxy === "string"
				? proxy
				: String((proxy as Record<string, any>).server ?? "");
		return raw.replace(/:\/\/[^/@\s]+@/, "://[REDACTED]@");
	}
}

function classifyProxyError(
	err: unknown,
	scheme: string,
	authenticated: boolean,
): [string, string, string] {
	const msg =
		err instanceof Error ? `${err.name}: ${err.message}` : String(err);
	const codeProp = String((err as any)?.code ?? "").toUpperCase();
	const low = `${codeProp} ${msg}`.toLowerCase();

	if (
		low.includes("407") ||
		low.includes("proxy authentication") ||
		low.includes("rejected the credentials") ||
		low.includes("authentication failed") ||
		low.includes("offered no usable authentication") ||
		low.includes("no acceptable methods")
	) {
		return [
			"auth_failed",
			`Proxy authentication failed (${scheme.toUpperCase()}).`,
			authenticated
				? "Verify proxy username and password, check URL percent-encoding for special characters, and confirm your account has active bandwidth."
				: "This proxy requires credentials; supply username and password in `proxy`.",
		];
	}

	if (
		codeProp === "ENOTFOUND" ||
		codeProp === "EAI_AGAIN" ||
		low.includes("getaddrinfo") ||
		low.includes("enotfound") ||
		low.includes("eai_again") ||
		low.includes("(code 4)") ||
		low.includes("0x04")
	) {
		return [
			"dns_failed",
			"DNS resolution failed while connecting to or resolving through the proxy.",
			"Verify the proxy hostname is spelled correctly and that outbound DNS / remote proxy DNS is working.",
		];
	}

	if (
		codeProp === "ETIMEDOUT" ||
		low.includes("timed out") ||
		low.includes("etimedout")
	) {
		return [
			"timeout",
			"Proxy probe timed out before receiving an exit IP response.",
			"Check whether the proxy port is reachable, increase `timeout`, or rotate to a healthy exit node.",
		];
	}

	return [
		"tunnel_failed",
		`Proxy tunnel connection failed (${scheme.toUpperCase()}).`,
		"Verify the proxy scheme (http vs socks5), host:port, firewall rules, and upstream exit availability.",
	];
}

function withTimeout<T>(
	timeoutMs: number,
	label: string,
	executor: (
		resolve: (val: T) => void,
		reject: (err: Error) => void,
	) => () => void,
): Promise<T> {
	return new Promise<T>((resolve, reject) => {
		let settled = false;
		let cleanup: (() => void) | undefined;
		const timer = setTimeout(() => {
			if (settled) return;
			settled = true;
			cleanup?.();
			reject(new Error(`${label} timed out after ${timeoutMs} ms`));
		}, timeoutMs);
		cleanup = executor(
			(val) => {
				if (settled) return;
				settled = true;
				clearTimeout(timer);
				resolve(val);
			},
			(err) => {
				if (settled) return;
				settled = true;
				clearTimeout(timer);
				reject(err);
			},
		);
	});
}

const MAX_PROXY_PROBE_BYTES = 4096;

function safeDecodeURIComponent(raw: string): string {
	try {
		return decodeURIComponent(raw);
	} catch {
		throw new ValueError("Malformed percent-encoding in proxy credentials");
	}
}

function ipv6ToBytes(addr: string): Buffer {
	let cleaned = addr.trim().toLowerCase();
	const zoneIdx = cleaned.indexOf("%");
	if (zoneIdx >= 0) cleaned = cleaned.slice(0, zoneIdx);
	const halves = cleaned.split("::");
	if (halves.length > 2) {
		throw new ValueError(`Invalid IPv6 address: ${addr}`);
	}
	const expandPart = (part: string): number[] => {
		if (!part) return [];
		const out: number[] = [];
		for (const group of part.split(":")) {
			if (group.includes(".")) {
				const octets = group.split(".").map((n) => Number.parseInt(n, 10));
				if (
					octets.length !== 4 ||
					octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)
				) {
					throw new ValueError(`Invalid IPv4-mapped IPv6 address: ${addr}`);
				}
				out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
			} else {
				const val = Number.parseInt(group, 16);
				if (!Number.isInteger(val) || val < 0 || val > 0xffff) {
					throw new ValueError(`Invalid IPv6 group: ${addr}`);
				}
				out.push(val);
			}
		}
		return out;
	};
	const left = expandPart(halves[0]);
	const right = halves.length === 2 ? expandPart(halves[1]) : [];
	const missing = 8 - (left.length + right.length);
	if (
		(halves.length === 1 && missing !== 0) ||
		(halves.length === 2 && missing < 0)
	) {
		throw new ValueError(`Invalid IPv6 address length: ${addr}`);
	}
	const groups = [...left, ...new Array<number>(missing).fill(0), ...right];
	const buf = Buffer.alloc(16);
	for (let i = 0; i < 8; i++) buf.writeUInt16BE(groups[i], i * 2);
	return buf;
}

function readCappedResponseBody(
	res: http.IncomingMessage,
	targetUrlStr: string,
	resolve: (val: string) => void,
	reject: (err: Error) => void,
): void {
	const chunks: Buffer[] = [];
	let total = 0;
	let aborted = false;
	res.on("data", (c: Buffer) => {
		if (aborted) return;
		total += c.length;
		if (total > MAX_PROXY_PROBE_BYTES) {
			aborted = true;
			res.destroy();
			reject(new Error("Proxy exit-IP probe response exceeded maximum size"));
			return;
		}
		chunks.push(c);
	});
	res.on("error", (e) => {
		if (!aborted) reject(e as Error);
	});
	res.on("end", () => {
		if (aborted) return;
		const code = res.statusCode ?? 0;
		if (code === 407) {
			reject(new Error("407 Proxy Authentication Required"));
		} else if (code >= 400) {
			reject(new Error(`HTTP ${code} from ${targetUrlStr}`));
		} else {
			resolve(Buffer.concat(chunks).toString("utf8").trim());
		}
	});
}

function openHttpConnectTunnel(
	proxyUrl: URL,
	targetHost: string,
	targetPort: number,
	timeoutMs: number,
): Promise<net.Socket> {
	return withTimeout(timeoutMs, "proxy CONNECT", (resolve, reject) => {
		const isHttpsProxy = proxyUrl.protocol === "https:";
		const host = proxyUrl.hostname.replace(/^\[(.*)\]$/, "$1");
		const port = Number(proxyUrl.port || (isHttpsProxy ? 443 : 80));
		const headers: Record<string, string> = {
			Host: `${targetHost}:${targetPort}`,
		};
		if (proxyUrl.username || proxyUrl.password) {
			const creds = `${safeDecodeURIComponent(proxyUrl.username)}:${safeDecodeURIComponent(proxyUrl.password)}`;
			headers["Proxy-Authorization"] =
				`Basic ${Buffer.from(creds, "utf8").toString("base64")}`;
		}
		const req = (isHttpsProxy ? https : http).request({
			host,
			port,
			method: "CONNECT",
			path: `${targetHost}:${targetPort}`,
			headers,
		});
		req.on("connect", (res, socket) => {
			if (res.statusCode === 200) {
				resolve(socket);
			} else {
				socket.destroy();
				reject(
					new Error(
						`proxy refused CONNECT: ${res.statusCode} ${res.statusMessage ?? ""}`.trim(),
					),
				);
			}
		});
		req.on("error", (err) => reject(err as Error));
		req.end();
		return () => req.destroy();
	});
}

function openSocks5Tunnel(
	proxyUrl: URL,
	targetHost: string,
	targetPort: number,
	timeoutMs: number,
): Promise<net.Socket> {
	return withTimeout(timeoutMs, "SOCKS5 handshake", (resolve, reject) => {
		const username = safeDecodeURIComponent(proxyUrl.username);
		const password = safeDecodeURIComponent(proxyUrl.password);
		const hasAuth = Boolean(proxyUrl.username || proxyUrl.password);
		const socket = net.connect({
			host: proxyUrl.hostname.replace(/^\[(.*)\]$/, "$1"),
			port: Number(proxyUrl.port || 1080),
		});

		let buffered = Buffer.alloc(0);
		let step: "greeting" | "auth" | "connect" = "greeting";

		const fail = (message: string) => {
			socket.destroy();
			reject(new Error(message));
		};

		const sendConnect = () => {
			step = "connect";
			const cleanTarget = targetHost.replace(/^\[(.*)\]$/, "$1");
			const ipVer = net.isIP(cleanTarget);
			if (ipVer === 4) {
				const octets = cleanTarget
					.split(".")
					.map((p) => Number.parseInt(p, 10));
				socket.write(
					Buffer.from([
						5,
						1,
						0,
						1,
						octets[0],
						octets[1],
						octets[2],
						octets[3],
						(targetPort >> 8) & 0xff,
						targetPort & 0xff,
					]),
				);
			} else if (ipVer === 6) {
				socket.write(
					Buffer.concat([
						Buffer.from([5, 1, 0, 4]),
						ipv6ToBytes(cleanTarget),
						Buffer.from([(targetPort >> 8) & 0xff, targetPort & 0xff]),
					]),
				);
			} else {
				const hostBuf = Buffer.from(cleanTarget, "utf8");
				socket.write(
					Buffer.concat([
						Buffer.from([5, 1, 0, 3, hostBuf.length]),
						hostBuf,
						Buffer.from([(targetPort >> 8) & 0xff, targetPort & 0xff]),
					]),
				);
			}
		};

		socket.on("error", (err) => reject(err as Error));
		socket.on("connect", () => {
			socket.write(Buffer.from(hasAuth ? [5, 2, 0, 2] : [5, 1, 0]));
		});

		const onData = (chunk: Buffer) => {
			buffered = Buffer.concat([buffered, chunk]);
			if (step === "greeting") {
				if (buffered.length < 2) return;
				const method = buffered[1];
				buffered = buffered.subarray(2);
				if (method === 0) {
					sendConnect();
				} else if (method === 2 && hasAuth) {
					step = "auth";
					const uBuf = Buffer.from(username, "utf8");
					const pBuf = Buffer.from(password, "utf8");
					socket.write(
						Buffer.concat([
							Buffer.from([1, uBuf.length]),
							uBuf,
							Buffer.from([pBuf.length]),
							pBuf,
						]),
					);
				} else {
					fail("SOCKS5 proxy offered no usable authentication method");
				}
			} else if (step === "auth") {
				if (buffered.length < 2) return;
				const status = buffered[1];
				buffered = buffered.subarray(2);
				if (status !== 0) {
					fail("SOCKS5 proxy rejected the credentials");
				} else {
					sendConnect();
				}
			} else {
				if (buffered.length < 5) return;
				if (buffered[1] !== 0) {
					fail(`SOCKS5 proxy refused the connection (code ${buffered[1]})`);
					return;
				}
				const atyp = buffered[3];
				const replyLen =
					atyp === 1 ? 10 : atyp === 4 ? 22 : atyp === 3 ? 7 + buffered[4] : -1;
				if (replyLen < 0) {
					fail("SOCKS5 proxy sent a malformed reply");
					return;
				}
				if (buffered.length < replyLen) return;
				socket.off("data", onData);
				const remainder = buffered.subarray(replyLen);
				if (remainder.length > 0) socket.unshift(remainder);
				resolve(socket);
			}
		};

		socket.on("data", onData);
		return () => socket.destroy();
	});
}

async function fetchViaProxyOnce(
	targetUrlStr: string,
	proxyUrlStr: string,
	timeoutMs: number,
): Promise<string> {
	const target = new URL(targetUrlStr);
	const proxy = new URL(proxyUrlStr);
	const secure = target.protocol === "https:";
	const targetPort = Number(target.port || (secure ? 443 : 80));

	if (!secure && (proxy.protocol === "http:" || proxy.protocol === "https:")) {
		const isHttpsProxy = proxy.protocol === "https:";
		const headers: Record<string, string> = {
			Host: target.host,
			Connection: "close",
			"User-Agent": "curl/8.5.0",
		};
		if (proxy.username || proxy.password) {
			const creds = `${safeDecodeURIComponent(proxy.username)}:${safeDecodeURIComponent(proxy.password)}`;
			headers["Proxy-Authorization"] =
				`Basic ${Buffer.from(creds, "utf8").toString("base64")}`;
		}
		return withTimeout(timeoutMs, `GET ${targetUrlStr}`, (resolve, reject) => {
			const req = (isHttpsProxy ? https : http).get(
				{
					host: proxy.hostname.replace(/^\[(.*)\]$/, "$1"),
					port: Number(proxy.port || (isHttpsProxy ? 443 : 80)),
					path: targetUrlStr,
					agent: false,
					headers,
				},
				(res) => {
					readCappedResponseBody(res, targetUrlStr, resolve, reject);
				},
			);
			req.on("error", (e) => reject(e as Error));
			return () => req.destroy();
		});
	}

	const rawSocket =
		proxy.protocol === "socks5:" || proxy.protocol === "socks5h:"
			? await openSocks5Tunnel(proxy, target.hostname, targetPort, timeoutMs)
			: await openHttpConnectTunnel(
					proxy,
					target.hostname,
					targetPort,
					timeoutMs,
				);

	const cleanTargetHost = target.hostname.replace(/^\[(.*)\]$/, "$1");
	const stream: net.Socket = secure
		? tls.connect({
				socket: rawSocket,
				...(net.isIP(cleanTargetHost) === 0
					? { servername: cleanTargetHost }
					: {}),
			})
		: rawSocket;

	try {
		return await withTimeout(
			timeoutMs,
			`GET ${targetUrlStr}`,
			(resolve, reject) => {
				stream.once("error", (e) => reject(e as Error));
				const req = (secure ? https : http).get(
					targetUrlStr,
					{
						createConnection: () => stream,
						headers: { Connection: "close", "User-Agent": "curl/8.5.0" },
					},
					(res) => {
						readCappedResponseBody(res, targetUrlStr, resolve, reject);
					},
				);
				req.on("error", (e) => reject(e as Error));
				return () => {
					req.destroy();
					stream.destroy();
				};
			},
		);
	} finally {
		stream.destroy();
	}
}

function encodeSocks5UdpDatagram(
	targetHost: string,
	targetPort: number,
	payload: Buffer,
): Buffer {
	const clean = targetHost.replace(/^\[(.*)\]$/, "$1");
	const ipVer = net.isIP(clean);
	let addrHdr: Buffer;
	if (ipVer === 4) {
		const octets = clean.split(".").map((n) => Number.parseInt(n, 10));
		addrHdr = Buffer.from([
			0x00,
			0x00,
			0x00,
			0x01,
			octets[0],
			octets[1],
			octets[2],
			octets[3],
		]);
	} else if (ipVer === 6) {
		addrHdr = Buffer.concat([
			Buffer.from([0x00, 0x00, 0x00, 0x04]),
			ipv6ToBytes(clean),
		]);
	} else {
		const hostBuf = Buffer.from(clean, "utf8");
		addrHdr = Buffer.concat([
			Buffer.from([0x00, 0x00, 0x00, 0x03, hostBuf.length]),
			hostBuf,
		]);
	}
	const portBuf = Buffer.alloc(2);
	portBuf.writeUInt16BE(targetPort, 0);
	return Buffer.concat([addrHdr, portBuf, payload]);
}

function verifySocks5UdpRelay(
	relayHost: string,
	relayPort: number,
	isV6: boolean,
	udpTarget: readonly [string, number],
	timeoutSec: number,
): Promise<[boolean, number | null]> {
	const txId = randomBytes(12);
	const stunHdr = Buffer.alloc(8);
	stunHdr.writeUInt16BE(0x0001, 0);
	stunHdr.writeUInt16BE(0, 2);
	stunHdr.writeUInt32BE(0x2112a442, 4);
	const stunReq = Buffer.concat([stunHdr, txId]);
	const pkt = encodeSocks5UdpDatagram(udpTarget[0], udpTarget[1], stunReq);
	const udpTimeoutMs = Math.round(
		Math.max(0.15, Math.min(timeoutSec, 1.5)) * 1000,
	);

	return withTimeout<[boolean, number | null]>(
		udpTimeoutMs,
		"SOCKS5 UDP STUN relay",
		(resolve) => {
			const udpSock = dgram.createSocket(isV6 ? "udp6" : "udp4");
			let sendT0 = performance.now();
			const finish = (ok: boolean, rttMs: number | null = null) => {
				try {
					udpSock.close();
				} catch {
					// Ignore close error.
				}
				resolve([ok, ok ? rttMs : null]);
			};
			udpSock.on("error", () => finish(false));
			udpSock.on("message", (reply: Buffer) => {
				const udpRttMs = Math.max(
					0.1,
					Math.round((performance.now() - sendT0) * 100) / 100,
				);
				if (reply.length < 24 || reply[2] !== 0x00) {
					finish(false);
					return;
				}
				const atyp = reply[3];
				const hdrLen =
					atyp === 0x01
						? 10
						: atyp === 0x04
							? 22
							: atyp === 0x03 && reply.length >= 5
								? 7 + reply[4]
								: -1;
				if (hdrLen < 0 || reply.length < hdrLen + 20) {
					finish(false);
					return;
				}
				const body = reply.subarray(hdrLen);
				const msgType = body.readUInt16BE(0);
				const cookie = body.readUInt32BE(4);
				const ok =
					msgType === 0x0101 &&
					cookie === 0x2112a442 &&
					body.subarray(8, 20).equals(txId);
				finish(ok, udpRttMs);
			});
			sendT0 = performance.now();
			udpSock.send(pkt, relayPort, relayHost, (err) => {
				if (err) finish(false);
			});
			return () => {
				try {
					udpSock.close();
				} catch {
					// Ignore close error.
				}
			};
		},
	).catch(() => [false, null]);
}

function isUnspecifiedIp(addr: string): boolean {
	const clean = addr
		.replace(/^\[(.*)\]$/, "$1")
		.trim()
		.toLowerCase();
	return (
		clean === "0.0.0.0" ||
		clean === "::" ||
		/^(?:0{1,4}:){7}0{1,4}$/.test(clean)
	);
}

function probeSocks5UdpCapabilityFull(
	host: string,
	port: number,
	username: string | undefined,
	password: string | undefined,
	timeoutSec: number,
	udpTarget?: readonly [string, number] | null,
): Promise<[boolean, boolean, boolean | null, number | null]> {
	const uBuf = Buffer.from(username ?? "", "utf8");
	const pBuf = Buffer.from(password ?? "", "utf8");
	const hasAuth = uBuf.length > 0 || pBuf.length > 0;
	const noQuicVal = udpTarget ? false : null;
	if (hasAuth && (uBuf.length < 1 || uBuf.length > 255 || pBuf.length > 255)) {
		return Promise.resolve([false, false, noQuicVal, null]);
	}
	const timeoutMs = Math.round(Math.max(0.2, Math.min(timeoutSec, 3.0)) * 1000);
	const cleanHost = host.replace(/^\[(.*)\]$/, "$1");

	return withTimeout<[boolean, boolean, boolean | null, number | null]>(
		timeoutMs,
		"SOCKS5 UDP capability probe",
		(resolve) => {
			const socket = net.connect({ host: cleanHost, port });
			let buffered = Buffer.alloc(0);
			let step: "greeting" | "auth" | "udp_associate" | "udp_stun" = "greeting";
			let socks5Confirmed = false;

			const finish = (
				s5: boolean,
				udp: boolean,
				quic: boolean | null,
				udpRttMs: number | null = null,
			) => {
				socket.destroy();
				resolve([s5, udp, quic, udpRttMs]);
			};

			const sendUdpAssociate = () => {
				socks5Confirmed = true;
				step = "udp_associate";
				const isV6 = socket.remoteFamily === "IPv6";
				const req = isV6
					? Buffer.concat([
							Buffer.from([0x05, 0x03, 0x00, 0x04]),
							Buffer.alloc(18),
						])
					: Buffer.from([
							0x05, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
						]);
				socket.write(req);
			};

			socket.on("error", () => {
				if (step !== "udp_stun") finish(socks5Confirmed, false, noQuicVal);
			});
			socket.on("close", () => {
				if (step !== "udp_stun") finish(socks5Confirmed, false, noQuicVal);
			});
			socket.on("connect", () => {
				socket.write(
					hasAuth
						? Buffer.from([0x05, 0x02, 0x00, 0x02])
						: Buffer.from([0x05, 0x01, 0x00]),
				);
			});
			// If the remote server is an HTTP proxy waiting for a newline (\r\n),
			// don't wait the full 3s timeout when no 2-byte SOCKS5 greeting arrives.
			socket.setTimeout(Math.min(timeoutMs, 600), () => {
				if (step === "greeting" && buffered.length === 0) {
					finish(false, false, noQuicVal);
				}
			});

			socket.on("data", (chunk: Buffer) => {
				if (step === "udp_stun") return;
				buffered = Buffer.concat([buffered, chunk]);
				if (step === "greeting") {
					if (buffered.length < 2) return;
					const ver = buffered[0];
					const method = buffered[1];
					buffered = buffered.subarray(2);
					if (ver !== 0x05) {
						finish(false, false, noQuicVal);
						return;
					}
					if (method === 0x00) {
						sendUdpAssociate();
					} else if (method === 0x02 && hasAuth) {
						step = "auth";
						socket.write(
							Buffer.concat([
								Buffer.from([0x01, uBuf.length]),
								uBuf,
								Buffer.from([pBuf.length]),
								pBuf,
							]),
						);
					} else {
						finish(false, false, noQuicVal);
					}
				} else if (step === "auth") {
					if (buffered.length < 2) return;
					const authVer = buffered[0];
					const status = buffered[1];
					buffered = buffered.subarray(2);
					if (authVer !== 0x01 || status !== 0x00) {
						finish(false, false, noQuicVal);
						return;
					}
					sendUdpAssociate();
				} else {
					if (buffered.length < 5) return;
					if (buffered[0] !== 0x05) {
						finish(false, false, noQuicVal);
						return;
					}
					if (buffered[1] !== 0x00) {
						finish(true, false, noQuicVal);
						return;
					}
					const atyp = buffered[3];
					const totalLen =
						atyp === 1
							? 10
							: atyp === 4
								? 22
								: atyp === 3
									? 7 + buffered[4]
									: -1;
					if (totalLen < 0) {
						finish(true, false, noQuicVal);
						return;
					}
					if (buffered.length < totalLen) return;
					const bndPort =
						(buffered[totalLen - 2] << 8) | buffered[totalLen - 1];
					if (bndPort <= 0) {
						finish(true, false, noQuicVal);
						return;
					}
					if (!udpTarget) {
						finish(true, true, null);
						return;
					}
					let bndAddr = cleanHost;
					if (atyp === 1) {
						bndAddr = `${buffered[4]}.${buffered[5]}.${buffered[6]}.${buffered[7]}`;
					} else if (atyp === 4) {
						const parts: string[] = [];
						for (let i = 0; i < 8; i++) {
							parts.push(buffered.readUInt16BE(4 + i * 2).toString(16));
						}
						bndAddr = parts.join(":");
					} else if (atyp === 3) {
						bndAddr = buffered.subarray(5, 5 + buffered[4]).toString("utf8");
					}
					const relayHost = isUnspecifiedIp(bndAddr)
						? (socket.remoteAddress ?? cleanHost)
						: bndAddr;
					const isV6 =
						net.isIP(relayHost) === 6 || socket.remoteFamily === "IPv6";
					step = "udp_stun";
					void verifySocks5UdpRelay(
						relayHost,
						bndPort,
						isV6,
						udpTarget,
						timeoutSec,
					).then(([quicOk, udpRttMs]) => finish(true, true, quicOk, udpRttMs));
				}
			});

			return () => socket.destroy();
		},
	).catch(() => [false, false, noQuicVal, null]);
}

const MAX_STEALTH_PROBE_BYTES = 131_072;

function normalizeTargetOsInput(
	targetOs?: string | null,
): "windows" | "macos" | "linux" | null {
	if (targetOs === undefined || targetOs === null) return null;
	const val = String(targetOs).trim().toLowerCase();
	if (!val) return null;
	if (val === "win" || val === "windows") return "windows";
	if (val === "mac" || val === "macos" || val === "darwin") return "macos";
	if (val === "lin" || val === "linux") return "linux";
	throw new ValueError(
		`targetOs must be 'windows', 'macos', or 'linux', got '${String(targetOs)}'`,
	);
}

function parseP0fSignature(
	p0fRaw: unknown,
): [number | null, number | null, number | null, number | null, string[]] {
	if (typeof p0fRaw !== "string" || !p0fRaw.trim()) {
		return [null, null, null, null, []];
	}
	const parts = p0fRaw.trim().split(":");
	if (parts.length < 6) {
		return [null, null, null, null, []];
	}
	const leadInt = (tok: string): number | null => {
		const m = /^(\d+)/.exec(tok.trim());
		return m ? Number.parseInt(m[1], 10) : null;
	};
	const ttl = leadInt(parts[1]);
	const mss = leadInt(parts[3]);
	const winParts = parts[4].split(",");
	const winStr = (winParts[0] ?? "").trim();
	const wsStr = (winParts[1] ?? "").trim();
	const windowSize = /^\d+$/.test(winStr) ? Number.parseInt(winStr, 10) : null;
	const wscale = /^\d+$/.test(wsStr) ? Number.parseInt(wsStr, 10) : null;
	const opts = parts[5]
		.split(",")
		.map((t) => t.trim().toLowerCase())
		.filter(Boolean);
	return [ttl, mss, windowSize, wscale, opts];
}

/**
 * Infer passive exit TCP stack OS (`"windows"`, `"macos"`, `"linux"`, or `"unknown"`)
 * and optional `JA4T` string from passive TCP/TLS telemetry.
 */
export function inferExitTcpOs(
	telemetry?: Record<string, any> | null,
): [ExitTcpOs, string | null] {
	if (!telemetry || typeof telemetry !== "object") {
		return ["unknown", null];
	}
	const tcpipMap = isPlainObject(telemetry.tcpip) ? telemetry.tcpip : {};
	const ipBlock = isPlainObject(tcpipMap.ip) ? tcpipMap.ip : {};
	const tcpBlock = isPlainObject(tcpipMap.tcp) ? tcpipMap.tcp : {};
	// tls.peet.ws places the real SYN fingerprint in tcpip.tcp_syn (and tcpip.p0f),
	// while tcpip.tcp reflects the post-handshake ACK packet (e.g. scaled window=6).
	const tcpSynBlock = isPlainObject(tcpipMap.tcp_syn) ? tcpipMap.tcp_syn : {};
	const tlsBlock = isPlainObject(telemetry.tls) ? telemetry.tls : {};

	const rawJa4t =
		telemetry.ja4t ??
		tcpipMap.ja4t ??
		tcpSynBlock.ja4t ??
		tcpBlock.ja4t ??
		tlsBlock.ja4t;
	const ja4tStr =
		typeof rawJa4t === "string" && rawJa4t.trim() ? rawJa4t.trim() : null;

	for (const key of ["os", "os_guess", "p0f_os", "tcp_os", "exit_tcp_os"]) {
		const hint =
			tcpipMap[key] ?? tcpSynBlock[key] ?? tcpBlock[key] ?? telemetry[key];
		if (typeof hint === "string" && hint.trim()) {
			const low = hint.trim().toLowerCase();
			if (low.includes("windows") || low === "win") return ["windows", ja4tStr];
			if (low.includes("mac") || low.includes("darwin") || low.includes("ios"))
				return ["macos", ja4tStr];
			if (low.includes("linux") || low.includes("android"))
				return ["linux", ja4tStr];
		}
	}

	const intOrNull = (v: unknown): number | null => {
		if (typeof v === "boolean" || v === null || v === undefined || v === "")
			return null;
		const n = Number(v);
		return Number.isFinite(n) ? Math.trunc(n) : null;
	};
	const firstInt = (...vals: unknown[]): number | null => {
		for (const v of vals) {
			const parsed = intOrNull(v);
			if (parsed !== null) return parsed;
		}
		return null;
	};

	const [p0fTtl, p0fMss, p0fWindow, p0fWscale, p0fOpts] = parseP0fSignature(
		tcpipMap.p0f ?? telemetry.p0f,
	);

	const ttl = firstInt(
		tcpSynBlock.ttl,
		ipBlock.ttl,
		tcpBlock.ttl,
		tcpipMap.ttl,
		telemetry.ttl,
		p0fTtl,
	);
	let windowSize = firstInt(
		tcpSynBlock.window,
		tcpSynBlock.window_size,
		p0fWindow,
		tcpBlock.window,
		tcpBlock.window_size,
		tcpipMap.window,
		telemetry.window,
	);
	let mss = firstInt(
		tcpSynBlock.mss,
		p0fMss,
		tcpBlock.mss,
		tcpipMap.mss,
		telemetry.mss,
	);
	let wscale = firstInt(
		tcpSynBlock.wscale,
		tcpSynBlock.window_scale,
		p0fWscale,
		tcpBlock.wscale,
		tcpBlock.window_scale,
		tcpipMap.wscale,
		telemetry.wscale,
	);

	const optTokens: string[] = [];
	const rawOpts =
		tcpSynBlock.options ??
		tcpSynBlock.option_order ??
		tcpSynBlock.options_order ??
		tcpBlock.options ??
		tcpBlock.options_order ??
		tcpipMap.options ??
		telemetry.tcp_options;
	if (typeof rawOpts === "string") {
		optTokens.push(
			...rawOpts
				.toLowerCase()
				.split(/[,;\s_-]+/)
				.filter(Boolean),
		);
	} else if (Array.isArray(rawOpts)) {
		for (const item of rawOpts) {
			if (typeof item === "string") {
				const cleaned = item.trim().toLowerCase();
				if (cleaned) optTokens.push(cleaned);
			} else if (typeof item === "number" && Number.isFinite(item)) {
				optTokens.push(String(Math.trunc(item)));
			} else if (isPlainObject(item)) {
				const kv = item.kind ?? item.type ?? item.name;
				if (kv !== undefined && kv !== null) {
					optTokens.push(String(kv).trim().toLowerCase());
				}
			}
		}
	}
	if (optTokens.length === 0 && p0fOpts.length > 0) {
		optTokens.push(...p0fOpts);
	}

	if (ja4tStr) {
		const parts = ja4tStr.split("_");
		if (parts.length >= 4) {
			if (windowSize === null) windowSize = intOrNull(parts[0]);
			if (optTokens.length === 0 && parts[1]) {
				optTokens.push(
					...parts[1]
						.split("-")
						.map((p) => p.trim().toLowerCase())
						.filter(Boolean),
				);
			}
			if (mss === null) mss = intOrNull(parts[2]);
			if (wscale === null) wscale = intOrNull(parts[3]);
		}
	}

	let explicitTs: boolean | undefined;
	const tsCandidates: Array<[Record<string, any>, string]> = [
		[tcpSynBlock, "timestamps"],
		[tcpSynBlock, "timestamp"],
		[telemetry, "timestamp"],
		[telemetry, "timestamps"],
		[tcpBlock, "timestamps"],
		[tcpBlock, "timestamp"],
	];
	for (const [src, key] of tsCandidates) {
		if (key in src && typeof src[key] === "boolean") {
			explicitTs = src[key];
			break;
		}
	}

	let hasTs: boolean | null = null;
	if (typeof explicitTs === "boolean") {
		hasTs = explicitTs;
	} else if (optTokens.length > 0) {
		hasTs = optTokens.some((t) =>
			["8", "ts", "timestamp", "timestamps", "tsopt"].includes(t),
		);
	}
	const hasEol = optTokens.some((t) => ["0", "eol", "eool"].includes(t));

	if (ttl !== null && ttl >= 65 && ttl <= 128) {
		return ["windows", ja4tStr];
	}

	const isMacosShape =
		(windowSize === 65535 && (wscale === 5 || wscale === 6)) ||
		(hasEol && (wscale === 5 || wscale === 6)) ||
		((mss === 1460 || mss === 1440 || mss === 1360) &&
			wscale === 6 &&
			windowSize === 65535);

	if (ttl !== null && ttl >= 1 && ttl <= 64) {
		if (isMacosShape) return ["macos", ja4tStr];
		if (hasTs === true) return ["linux", ja4tStr];
		if (
			hasTs === false &&
			(windowSize === 64240 || windowSize === 65535 || windowSize === 8192) &&
			wscale === 8
		) {
			return ["windows", ja4tStr];
		}
		return ["unknown", ja4tStr];
	}

	if (isMacosShape) return ["macos", ja4tStr];
	if (
		hasTs === false &&
		wscale === 8 &&
		(windowSize === 64240 ||
			windowSize === 65535 ||
			windowSize === 8192 ||
			mss === 1460 ||
			mss === 1440 ||
			mss === 1400 ||
			mss === 1360)
	) {
		return ["windows", ja4tStr];
	}
	if (
		hasTs === true &&
		wscale !== null &&
		wscale >= 7 &&
		wscale <= 14 &&
		windowSize !== 65535
	) {
		return ["linux", ja4tStr];
	}
	return ["unknown", ja4tStr];
}

function mergeBoolFlag(
	current: boolean | null,
	incoming: boolean | null,
): boolean | null {
	if (incoming === true) return true;
	if (incoming === false && current === null) return false;
	return current;
}

const PROXY_PORTS = new Set<number>([
	1080, 1081, 3128, 3129, 4145, 4153, 5678, 8080, 8081, 8118, 8888, 9050, 9999,
	10080,
]);

const PTR_HOSTING_RE =
	/(?:^|[.\-_])(?:vps|vds|cloud|server|srv|host|hosting|datacenter|datacentre|dc|coloc|dedi|dedicated|proxy|vpn|tor|exit|relay|ec2|amazonaws|compute|googleusercontent|azure|digitalocean|linode|vultr|hetzner|ovh|contabo|choopa|leaseweb|m247|worldstream|clouvider|hilco|ipxo|bart)(?:$|[.\-_0-9])/i;

const PTR_MOBILE_RE =
	/(?:^|[.\-_])(?:mobile|cell|cellular|lte|4g|5g|wireless|umts|gprs|wap|tmobile|t-mobile|vzw|verizonwireless|attmobile)(?:$|[.\-_0-9])/i;

const PTR_RESIDENTIAL_RE =
	/(?:^|[.\-_])(?:pool|dyn|dynamic|dhcp|home|res|resid|residential|cable|fiber|fibre|ftth|fttx|dsl|adsl|vdsl|xdsl|broadband|bb|cpe|sub|hsd1|comcast|xfinity|spectrum|charter|cox|verizon|fios|att|sbcglobal|bellsouth|centurylink|optimum|rcn|astound|frontier|windstream|mediacom|btcentralplus|virginm|sky|t-online|vodafone|orange|freebox|sfr|telus|rogers|shaw|bell)(?:$|[.\-_0-9])/i;

const BROKER_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
	["hilco", /\bhilco\b/i],
	["ipv4.global", /ipv4\.global/i],
	["ipxo", /\bipxo\b/i],
	["heficed", /\bheficed\b/i],
	["larus", /\blarus\b/i],
	["alpha strike", /alpha\s*strike/i],
	["cogent", /\bcogent\b/i],
	["m247", /\bm247\b/i],
	["worldstream", /\bworldstream\b/i],
	["clouvider", /\bclouvider\b/i],
	["datacamp", /\bdatacamp\b/i],
	["choopa", /\bchoopa\b/i],
	["vultr", /\bvultr\b/i],
	["hetzner", /\bhetzner\b/i],
	["ovh", /\bovh\b/i],
	["contabo", /\bcontabo\b/i],
	["leaseweb", /\bleaseweb\b/i],
	["psychz", /\bpsychz\b/i],
	["frantech", /\bfrantech\b/i],
	["buyvm", /\bbuyvm\b/i],
	["netactuate", /\bnetactuate\b/i],
	["bart_proxy", /bart[_\-\s]*proxy/i],
	["lse-lease", /(?:^|[\s,;:/])lse-\d+\b/i],
	["ip broker", /\bip\s+broker\b/i],
	["ip lease", /\bip\s+lease\b/i],
];

const HOSTING_TRANSIT_CUE_RE =
	/\b(?:hosting|datacenter|datacentre|cloud|vps|colocation|transit|backbone|carrier|lir|broker|lease)\b/i;

const ORG_STOPWORDS = new Set<string>([
	"inc",
	"llc",
	"ltd",
	"corp",
	"corporation",
	"company",
	"co",
	"plc",
	"gmbh",
	"sa",
	"ag",
	"nv",
	"bv",
	"lp",
	"llp",
	"services",
	"service",
	"communications",
	"communication",
	"telecom",
	"telecommunications",
	"networks",
	"network",
	"internet",
	"broadband",
	"holding",
	"holdings",
	"group",
	"international",
	"global",
	"technologies",
	"technology",
	"tech",
	"the",
	"and",
	"of",
	"us",
	"usa",
	"uk",
	"eu",
	"net",
	"com",
]);

const DBA_GROUP_TOKENS: ReadonlyArray<readonly [string, readonly string[]]> = [
	["comcast", ["comcast", "xfinity"]],
	["charter", ["charter", "spectrum", "twc", "timewarner", "brighthouse"]],
	["att", ["att", "sbc", "sbcglobal", "bellsouth", "cingular"]],
	["verizon", ["verizon", "mci", "uunet", "fios"]],
	["astound", ["rcn", "astound", "grande", "wave"]],
	["tmobile", ["tmobile", "sprint", "metropcs"]],
	["vodafone", ["vodafone", "kabeldeutschland", "unitymedia"]],
	["telekom", ["telekom", "dtag", "tonline"]],
	["orange", ["orange", "wanadoo"]],
	["bt", ["bt", "british", "ee"]],
	[
		"algerie_telecom",
		["algerietelecom", "telecomalgeria", "djaweb", "algerie"],
	],
];

const HARD_SPUR_RISKS = new Set<string>([
	"CALLBACK_PROXY",
	"RESIDENTIAL_PROXY",
	"MOBILE_PROXY",
	"BOTNET",
	"MALWARE_INFRASTRUCTURE",
	"ANONYMIZED_TRAFFIC",
	"TUNNEL",
]);

const IP_INTEL_CACHE_TTL_MS = 300_000;
const PREFIX_INTEL_CACHE_TTL_MS = 900_000;
const ipIntelCache = new Map<
	string,
	{ ts: number; value: IpReputationResult }
>();
const prefixIntelCache = new Map<
	string,
	{ ts: number; value: Record<string, any> }
>();

const ORDERED_INTEL_SOURCES: readonly string[] = [
	"ipapi.is",
	"spur.us",
	"synthient",
	"ip2proxy",
	"ip-api.com",
	"ipinfo.io",
	"proxycheck.io",
	"shodan",
	"ripe",
	"rdap",
];

const GRADE_RANK: Readonly<Record<string, number>> = {
	"A+": 4,
	A: 3,
	B: 2,
	C: 1,
	F: 0,
};

/** Clear in-memory IP and /24 prefix intelligence TTL caches (useful for tests). */
export function clearIpReputationCache(): void {
	ipIntelCache.clear();
	prefixIntelCache.clear();
}

export const clear_ip_reputation_cache = clearIpReputationCache;

function ipPrefixCacheKey(ip: string): string {
	const kind = net.isIP(ip);
	if (kind === 4) {
		const parts = ip.split(".");
		return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
	}
	if (kind === 6) {
		const parts = ip.split(":").slice(0, 3);
		return `${parts.join(":")}::/48`;
	}
	return ip;
}

function classifyPtr(
	ptr: string | null,
): "residential" | "mobile" | "hosting_or_proxy" | "generic" | "missing" {
	const clean = String(ptr ?? "")
		.trim()
		.replace(/\.+$/, "");
	if (!clean) return "missing";
	if (PTR_HOSTING_RE.test(clean)) return "hosting_or_proxy";
	if (PTR_MOBILE_RE.test(clean)) return "mobile";
	if (PTR_RESIDENTIAL_RE.test(clean)) return "residential";
	return "generic";
}

function detectLeasedBroker(
	candidates: ReadonlyArray<string | null | undefined>,
): [boolean, string | null] {
	for (const text of candidates) {
		if (!text) continue;
		for (const [label, pat] of BROKER_PATTERNS) {
			if (pat.test(text)) return [true, label];
		}
	}
	return [false, null];
}

function normalizedOrgTokens(text: string | null): Set<string> {
	if (!text) return new Set();
	const low = text
		.toLowerCase()
		.replaceAll("t-mobile", "tmobile")
		.replaceAll("t-online", "tonline")
		.replaceAll("at&t", "att")
		.replace(/\bas\d+\b/g, " ")
		.replace(/[^a-z0-9]+/g, " ");
	const rawTokens = low
		.split(/\s+/)
		.filter((t) => t.length >= 2 && !ORG_STOPWORDS.has(t));
	const out = new Set<string>();
	for (const tok of rawTokens) {
		let mapped = tok;
		for (const [groupId, aliases] of DBA_GROUP_TOKENS) {
			if (aliases.includes(tok)) {
				mapped = groupId;
				break;
			}
		}
		out.add(mapped);
	}
	const joined = rawTokens.join("");
	for (const [groupId, aliases] of DBA_GROUP_TOKENS) {
		if (aliases.some((a) => a.length >= 5 && joined.includes(a))) {
			out.add(groupId);
		}
	}
	return out;
}

function detectOrgAsnMismatch(opts: {
	rdapOrg: string | null;
	asnHolder: string | null;
	leasedBrokerMatch: boolean;
	asnType: string | null;
	companyType: string | null;
	rdapCountry: string | null;
	ipCountry: string | null;
	extraCueText: string;
}): boolean {
	const rdapTokens = normalizedOrgTokens(opts.rdapOrg);
	const holderTokens = normalizedOrgTokens(opts.asnHolder);
	if (rdapTokens.size === 0 || holderTokens.size === 0) return false;
	for (const tok of rdapTokens) {
		if (holderTokens.has(tok)) return false;
	}
	return (
		opts.leasedBrokerMatch ||
		(opts.asnType ?? "").toLowerCase() === "hosting" ||
		(opts.companyType ?? "").toLowerCase() === "hosting" ||
		HOSTING_TRANSIT_CUE_RE.test(opts.extraCueText) ||
		Boolean(
			opts.rdapCountry &&
				opts.ipCountry &&
				opts.rdapCountry.trim().toUpperCase() !==
					opts.ipCountry.trim().toUpperCase(),
		)
	);
}

function isDelistedWithin30d(delistedAt: string | null): boolean {
	if (!delistedAt) return false;
	const ms = Date.parse(delistedAt);
	if (!Number.isFinite(ms)) return false;
	const ageMs = Date.now() - ms;
	return ageMs >= 0 && ageMs <= 30 * 86_400_000;
}

function normalizeStrList(
	rawVal: unknown,
	mode: "none" | "upper" | "lower" = "none",
): string[] {
	if (!Array.isArray(rawVal)) return [];
	const out = new Set<string>();
	for (const item of rawVal) {
		if (typeof item !== "string") continue;
		let s = item.trim();
		if (!s) continue;
		if (mode === "upper") s = s.toUpperCase();
		else if (mode === "lower") s = s.toLowerCase();
		out.add(s);
	}
	return Array.from(out).sort();
}

function extractRdapInfo(data: Record<string, any>): {
	rdap_org: string | null;
	rdap_country: string | null;
	rdap_handles: string[];
	rdap_remarks: string[];
} {
	const handles: string[] = [];
	const orgs: string[] = [];
	const remarks: string[] = [];
	if (typeof data.name === "string" && data.name.trim()) {
		handles.push(data.name.trim());
	}
	if (typeof data.handle === "string" && data.handle.trim()) {
		handles.push(data.handle.trim());
	}
	const rdapCountry =
		typeof data.country === "string" && data.country.trim()
			? data.country.trim().toUpperCase()
			: null;
	if (Array.isArray(data.remarks)) {
		for (const rem of data.remarks) {
			if (!isPlainObject(rem)) continue;
			if (typeof rem.title === "string" && rem.title.trim()) {
				remarks.push(rem.title.trim());
			}
			if (Array.isArray(rem.description)) {
				for (const desc of rem.description) {
					if (typeof desc === "string" && desc.trim()) {
						remarks.push(desc.trim());
					}
				}
			}
		}
	}
	const walkEntities = (entities: unknown) => {
		if (!Array.isArray(entities)) return;
		for (const ent of entities) {
			if (!isPlainObject(ent)) continue;
			if (typeof ent.handle === "string" && ent.handle.trim()) {
				handles.push(ent.handle.trim());
			}
			if (Array.isArray(ent.vcardArray) && Array.isArray(ent.vcardArray[1])) {
				for (const prop of ent.vcardArray[1]) {
					if (
						Array.isArray(prop) &&
						prop.length >= 4 &&
						String(prop[0]).toLowerCase() === "fn" &&
						typeof prop[3] === "string" &&
						prop[3].trim()
					) {
						orgs.push(prop[3].trim());
					}
				}
			}
			walkEntities(ent.entities);
		}
	};
	walkEntities(data.entities);
	const rdapOrg =
		orgs[0] ??
		(typeof data.name === "string" && data.name.trim()
			? data.name.trim()
			: null);
	return {
		rdap_org: rdapOrg,
		rdap_country: rdapCountry,
		rdap_handles: handles,
		rdap_remarks: remarks,
	};
}

function extractTelemetryExitIp(telemetry: Record<string, any>): string | null {
	for (const key of ["ip", "exit_ip", "client_ip", "ip_address"]) {
		const v = telemetry[key];
		if (typeof v === "string") {
			const cand = v.trim();
			if (validIPv4(cand) || validIPv6(cand)) return cand;
		}
	}
	if (isPlainObject(telemetry.tcpip) && isPlainObject(telemetry.tcpip.ip)) {
		const ipBlk = telemetry.tcpip.ip as Record<string, any>;
		for (const key of ["src", "ip", "addr"]) {
			const v = ipBlk[key];
			if (typeof v === "string") {
				const cand = v.trim();
				if (validIPv4(cand) || validIPv6(cand)) return cand;
			}
		}
	}
	return null;
}

function normalizeIpReputation(
	ip: string,
	raw: Record<string, any>,
): IpReputationResult {
	const optBool = (...keys: string[]): boolean | null => {
		for (const k of keys) {
			if (typeof raw[k] === "boolean") return raw[k];
		}
		return null;
	};
	const optStr = (...keys: string[]): string | null => {
		for (const k of keys) {
			const v = raw[k];
			if (typeof v === "string" && v.trim()) return v.trim();
		}
		return null;
	};
	const optInt = (...keys: string[]): number | null => {
		for (const k of keys) {
			const v = raw[k];
			if (typeof v === "number" && Number.isFinite(v)) {
				return Math.max(0, Math.round(v));
			}
		}
		return null;
	};

	const isProxy = optBool("is_proxy", "isProxy");
	const isRelay = optBool("is_relay", "isRelay");
	const isVpn = optBool("is_vpn", "isVpn");
	const isDatacenter = optBool("is_datacenter", "isDatacenter", "hosting");
	const isTor = optBool("is_tor", "isTor");
	const isAbuser = optBool("is_abuser", "isAbuser");
	const isMobile = optBool("is_mobile", "isMobile", "mobile");
	const isAnycast = optBool("is_anycast", "isAnycast");
	const isSatellite = optBool("is_satellite", "isSatellite");
	const isAnonymous = optBool("is_anonymous", "isAnonymous");
	const isCompromised = optBool("is_compromised", "isCompromised");
	const isScraper = optBool("is_scraper", "isScraper");
	const asnType = optStr("asn_type", "asnType");
	const companyType = optStr("company_type", "companyType");
	const org = optStr("org");
	const isp = optStr("isp");
	const ptr = optStr("ptr", "hostname", "reverse");
	const asnRaw = optStr("asn");
	let asn: string | null = null;
	if (asnRaw) {
		const m = /(\d+)/.exec(asnRaw);
		asn = m ? `AS${m[1]}` : asnRaw.toUpperCase();
	}
	const prefix = optStr("prefix");
	const asHolder = optStr("as_holder", "asHolder");
	const rdapOrg = optStr("rdap_org", "rdapOrg");
	const delistedAt = optStr("delisted_at", "delistedAt");
	const privacyService = optStr("privacy_service", "privacyService");
	const subnetDevices = optInt("subnet_devices", "subnetDevices");
	const addrDevices = optInt("addr_devices", "addrDevices");

	const rawConc =
		"concentration_density" in raw
			? raw.concentration_density
			: raw.concentrationDensity;
	let concentrationDensity: number | null = null;
	if (typeof rawConc === "number" && Number.isFinite(rawConc)) {
		concentrationDensity =
			Math.round(Math.max(0, Math.min(1, rawConc)) * 10_000) / 10_000;
	}

	const rawRisk = "risk_score" in raw ? raw.risk_score : raw.riskScore;
	let riskScore: number | null = null;
	if (typeof rawRisk === "number" && Number.isFinite(rawRisk)) {
		riskScore = Math.max(0, Math.min(100, Math.round(rawRisk)));
	}
	const sources = Array.isArray(raw.sources)
		? raw.sources.filter(
				(s): s is string => typeof s === "string" && s.length > 0,
			)
		: [];
	const keyedTier = sources.some(
		(s) => s === "spur.us" || s === "synthient" || s === "ipapi.is",
	);
	const rawIntelStatus = optStr("intel_status", "intelStatus");
	const intelStatus: "ok" | "partial" | "unavailable" =
		rawIntelStatus === "ok" ||
		rawIntelStatus === "partial" ||
		rawIntelStatus === "unavailable"
			? rawIntelStatus
			: sources.length >= 2 || keyedTier
				? "ok"
				: sources.length === 1
					? "partial"
					: "unavailable";

	const delistedWithin30d =
		typeof raw.delisted_within_30d === "boolean"
			? raw.delisted_within_30d
			: isDelistedWithin30d(delistedAt);

	const rawPtrClass = optStr("ptr_class", "ptrClass");
	const ptrClass: IpReputationResult["ptr_class"] =
		rawPtrClass === "residential" ||
		rawPtrClass === "mobile" ||
		rawPtrClass === "hosting_or_proxy" ||
		rawPtrClass === "generic" ||
		rawPtrClass === "missing"
			? rawPtrClass
			: classifyPtr(ptr);

	const rawRpki = (
		optStr("rpki_status", "rpkiStatus") ?? "unknown"
	).toLowerCase();
	const rpkiStatus: "valid" | "invalid" | "unknown" =
		rawRpki === "valid" || rawRpki === "invalid" || rawRpki === "unknown"
			? rawRpki
			: "unknown";

	const rawPorts =
		"open_proxy_ports" in raw ? raw.open_proxy_ports : raw.openProxyPorts;
	const openProxyPorts = Array.isArray(rawPorts)
		? Array.from(
				new Set(
					rawPorts.filter((p): p is number => Number.isInteger(p) && p > 0),
				),
			).sort((a, b) => a - b)
		: [];

	const shodanTags = normalizeStrList(
		"shodan_tags" in raw ? raw.shodan_tags : raw.shodanTags,
		"lower",
	);
	const spurRisks = normalizeStrList(
		"spur_risks" in raw ? raw.spur_risks : raw.spurRisks,
		"upper",
	);
	const clientProxies = normalizeStrList(
		"client_proxies" in raw ? raw.client_proxies : raw.clientProxies,
		"upper",
	);

	const rawCcs = "country_codes" in raw ? raw.country_codes : raw.countryCodes;
	const countryCodes: Record<string, string> = {};
	if (isPlainObject(rawCcs)) {
		for (const [k, v] of Object.entries(rawCcs)) {
			if (typeof v === "string" && v.trim().length === 2) {
				countryCodes[k] = v.trim().toUpperCase();
			}
		}
	}
	const geoMismatch =
		typeof raw.geo_mismatch === "boolean"
			? raw.geo_mismatch
			: new Set(Object.values(countryCodes)).size >= 2;

	const rdapHandles = normalizeStrList(raw.rdap_handles);
	const rdapRemarks = normalizeStrList(raw.rdap_remarks);
	const operatorName = optStr("operator_name", "operatorName");

	const [detectedBroker, detectedBrokerName] = detectLeasedBroker([
		org,
		isp,
		asHolder,
		rdapOrg,
		operatorName,
		privacyService,
		ptr,
		...rdapHandles,
		...rdapRemarks,
		...spurRisks,
		...clientProxies,
	]);
	const leasedBrokerMatch =
		typeof raw.leased_broker_match === "boolean"
			? raw.leased_broker_match || detectedBroker
			: detectedBroker;
	const brokerName = optStr("broker_name", "brokerName") ?? detectedBrokerName;

	const ipCountry =
		countryCodes["ip-api.com"] ??
		countryCodes["ipinfo.io"] ??
		countryCodes["proxycheck.io"] ??
		countryCodes["ipapi.is"] ??
		null;
	const rdapCountry = countryCodes.rdap ?? null;
	const extraCueText = [
		org,
		isp,
		asHolder,
		rdapOrg,
		...rdapHandles,
		...rdapRemarks,
	]
		.filter(Boolean)
		.join(" ");
	const orgAsnMismatch =
		typeof raw.org_asn_mismatch === "boolean"
			? raw.org_asn_mismatch
			: detectOrgAsnMismatch({
					rdapOrg,
					asnHolder: asHolder ?? isp ?? org,
					leasedBrokerMatch,
					asnType,
					companyType,
					rdapCountry,
					ipCountry,
					extraCueText,
				});

	const flags: string[] = [];
	if (isTor === true) flags.push("tor");
	if (isCompromised === true) flags.push("compromised");
	if (isAbuser === true) flags.push("abuser");
	if (isProxy === true) flags.push("proxy");
	if (isRelay === true) flags.push("relay");
	if (isVpn === true) flags.push("vpn");
	if (isDatacenter === true) flags.push("datacenter");
	if (
		(asnType ?? "").toLowerCase() === "hosting" ||
		(companyType ?? "").toLowerCase() === "hosting"
	) {
		flags.push("hosting_asn");
	}
	if (leasedBrokerMatch) flags.push("leased_broker");
	if (orgAsnMismatch) flags.push("org_asn_mismatch");
	if (ptrClass === "hosting_or_proxy") flags.push("hosting_ptr");
	if (rpkiStatus === "invalid") flags.push("rpki_invalid");
	if (openProxyPorts.length > 0) flags.push("open_proxy_ports");
	if (geoMismatch) flags.push("geo_mismatch");
	if (spurRisks.includes("CALLBACK_PROXY")) flags.push("callback_proxy");
	if (spurRisks.includes("RESIDENTIAL_PROXY")) flags.push("residential_proxy");
	if (spurRisks.includes("MOBILE_PROXY")) flags.push("mobile_proxy");
	if (spurRisks.includes("BOTNET")) flags.push("botnet");
	if (clientProxies.length > 0) flags.push("client_proxy_sdk");
	if (riskScore !== null && riskScore >= 67) flags.push("high_risk");
	else if (riskScore !== null && riskScore >= 33) flags.push("elevated_risk");

	return {
		ip: String(raw.ip ?? ip),
		sources,
		intel_status: intelStatus,
		is_proxy: isProxy,
		is_relay: isRelay,
		is_vpn: isVpn,
		is_datacenter: isDatacenter,
		is_tor: isTor,
		is_abuser: isAbuser,
		is_mobile: isMobile,
		is_anycast: isAnycast,
		is_satellite: isSatellite,
		is_anonymous: isAnonymous,
		is_compromised: isCompromised,
		is_scraper: isScraper,
		asn_type: asnType ? asnType.toLowerCase() : null,
		company_type: companyType ? companyType.toLowerCase() : null,
		org,
		isp,
		risk_score: riskScore,
		delisted_at: delistedAt,
		delisted_within_30d: delistedWithin30d,
		subnet_devices: subnetDevices,
		addr_devices: addrDevices,
		ptr,
		ptr_class: ptrClass,
		asn,
		prefix,
		as_holder: asHolder,
		rdap_org: rdapOrg,
		leased_broker_match: leasedBrokerMatch,
		broker_name: brokerName,
		org_asn_mismatch: orgAsnMismatch,
		rpki_status: rpkiStatus,
		open_proxy_ports: openProxyPorts,
		shodan_tags: shodanTags,
		country_codes: countryCodes,
		geo_mismatch: geoMismatch,
		spur_risks: spurRisks,
		client_proxies: clientProxies,
		concentration_density: concentrationDensity,
		privacy_service: privacyService,
		flags,
	};
}

const BROWSER_INTEL_UA =
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";

function isDocIp(ip: string): boolean {
	const clean = String(ip ?? "")
		.trim()
		.toLowerCase();
	if (net.isIP(clean) === 4) {
		if (
			clean.startsWith("192.0.2.") ||
			clean.startsWith("198.51.100.") ||
			clean.startsWith("203.0.113.")
		) {
			return true;
		}
		const first = Number.parseInt(clean.split(".")[0] ?? "", 10);
		return first >= 240;
	}
	if (net.isIP(clean) === 6) {
		return clean.startsWith("2001:db8:") || clean.startsWith("2001:0db8:");
	}
	return true;
}

function isLoopbackUrl(urlStr?: string | null): boolean {
	if (!urlStr) return false;
	try {
		const host = new URL(urlStr).hostname
			.replace(/^\[(.*)\]$/, "$1")
			.toLowerCase();
		if (!host) return false;
		if (host === "localhost" || host === "::1") return true;
		return net.isIP(host) === 4 && host.startsWith("127.");
	} catch {
		return false;
	}
}

async function fetchJsonDirect(
	urlStr: string,
	timeoutMs: number,
	extraHeaders: Record<string, string> = {},
): Promise<Record<string, any> | null> {
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), timeoutMs);
	try {
		const res = await fetch(urlStr, {
			signal: controller.signal,
			headers: {
				"User-Agent": BROWSER_INTEL_UA,
				Accept: "application/json",
				...extraHeaders,
			},
		});
		if (res.status !== 200) return null;
		const data: unknown = await res.json();
		return isPlainObject(data) ? data : null;
	} catch {
		return null;
	} finally {
		clearTimeout(timer);
	}
}

async function fetchStatusAndJsonDirect(
	urlStr: string,
	timeoutMs: number,
	extraHeaders: Record<string, string> = {},
): Promise<{ status: number; data: Record<string, any> | null }> {
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), timeoutMs);
	try {
		const res = await fetch(urlStr, {
			signal: controller.signal,
			headers: {
				"User-Agent": BROWSER_INTEL_UA,
				Accept: "application/json",
				...extraHeaders,
			},
		});
		if (res.status !== 200) return { status: res.status, data: null };
		const data: unknown = await res.json();
		return { status: 200, data: isPlainObject(data) ? data : null };
	} catch {
		return { status: 0, data: null };
	} finally {
		clearTimeout(timer);
	}
}

/**
 * Query public IP intelligence providers concurrently over HTTPS for `ip`
 * (never sending proxy credentials or cleartext HTTP requests, and never
 * scraping `spur.us/context/<ip>`) and return normalized proxy, callback-mesh,
 * leased-broker, rDNS/PTR, RPKI, RDAP, and open-port signals.
 */
function applySynthientCategoryFlags(
	out: Record<string, any>,
	tags: readonly string[],
): void {
	const tagSet = new Set(tags);
	if (
		tagSet.has("RESIDENTIAL_PROXY") ||
		tagSet.has("MOBILE_PROXY") ||
		tagSet.has("CALLBACK_PROXY") ||
		tagSet.has("PUBLIC_PROXY") ||
		tagSet.has("DATACENTER_PROXY") ||
		tagSet.has("BLOCKCHAIN_PROXY")
	) {
		out.is_proxy = true;
	}
	if (tagSet.has("DATACENTER_PROXY")) out.is_datacenter = true;
	if (
		tagSet.has("FREE_VPN") ||
		tagSet.has("COMMERCIAL_VPN") ||
		tagSet.has("ENTERPRISE_VPN")
	) {
		out.is_vpn = true;
	}
	if (tagSet.has("TOR_NODE")) out.is_tor = true;
	if (tagSet.has("PRIVATE_RELAY")) out.is_relay = true;
	if (tagSet.has("BOTNET")) out.is_compromised = true;
}

export async function probeIpReputation(
	ip: string,
	options: {
		timeout?: number;
		ipapiIsKey?: string | null;
		ipapi_is_key?: string | null;
		spurToken?: string | null;
		spur_token?: string | null;
		ipinfoToken?: string | null;
		ipinfo_token?: string | null;
		synthientKey?: string | null;
		synthient_key?: string | null;
		ip2proxyKey?: string | null;
		ip2proxy_key?: string | null;
		useCache?: boolean;
		use_cache?: boolean;
	} = {},
): Promise<IpReputationResult> {
	const cleanIp = String(ip ?? "").trim();
	if ((!validIPv4(cleanIp) && !validIPv6(cleanIp)) || isNonPublicIp(cleanIp)) {
		return normalizeIpReputation(cleanIp, {});
	}
	const timeoutMs = Math.round(
		Math.max(1.0, Math.min(options.timeout ?? 5.0, 5.0)) * 1000,
	);
	const useCache = (options.useCache ?? options.use_cache) !== false;

	const envStr = (opt: string | null | undefined, envKey: string): string => {
		if (typeof opt === "string") return opt.trim();
		return (process.env[envKey] ?? "").trim();
	};
	const effIpapiKey = envStr(
		options.ipapiIsKey ?? options.ipapi_is_key,
		"CRIMSON_IPAPI_IS_KEY",
	);
	const effSpurToken = envStr(
		options.spurToken ?? options.spur_token,
		"CRIMSON_SPUR_TOKEN",
	);
	const effIpinfoToken = envStr(
		options.ipinfoToken ?? options.ipinfo_token,
		"CRIMSON_IPINFO_TOKEN",
	);
	const effSynthientKey = envStr(
		options.synthientKey ?? options.synthient_key,
		"CRIMSON_SYNTHIENT_KEY",
	);
	const effIp2proxyKey = envStr(
		options.ip2proxyKey ?? options.ip2proxy_key,
		"CRIMSON_IP2PROXY_KEY",
	);
	const keyDigest = createHash("sha256")
		.update(
			`${effIpapiKey}|${effSpurToken}|${effIpinfoToken}|${effSynthientKey}|${effIp2proxyKey}`,
		)
		.digest("hex")
		.slice(0, 16);
	const cacheKey = `${cleanIp}|${keyDigest}`;
	const prefixKey = ipPrefixCacheKey(cleanIp);
	const now = Date.now();

	if (useCache) {
		const cached = ipIntelCache.get(cacheKey);
		if (cached && now - cached.ts < IP_INTEL_CACHE_TTL_MS) {
			return structuredClone(cached.value);
		}
	}

	const fetchIpapi = async (): Promise<[string, Record<string, any>]> => {
		if (!effIpapiKey) return ["ipapi.is", {}];
		const data = await fetchJsonDirect(
			`https://api.ipapi.is/?q=${encodeURIComponent(cleanIp)}&key=${encodeURIComponent(effIpapiKey)}`,
			timeoutMs,
		);
		if (!data || data.error) return ["ipapi.is", {}];
		const out: Record<string, any> = { ok: true };
		for (const k of [
			"is_proxy",
			"is_vpn",
			"is_datacenter",
			"is_tor",
			"is_abuser",
			"is_mobile",
		]) {
			if (typeof data[k] === "boolean") out[k] = data[k];
		}
		if (isPlainObject(data.asn)) {
			if (typeof data.asn.type === "string" && data.asn.type.trim()) {
				out.asn_type = data.asn.type.trim().toLowerCase();
			}
			if (typeof data.asn.org === "string" && data.asn.org.trim()) {
				out.org = data.asn.org.trim();
			}
			if (data.asn.asn !== undefined && data.asn.asn !== null) {
				out.asn = String(data.asn.asn);
			}
		}
		if (isPlainObject(data.company)) {
			if (typeof data.company.type === "string" && data.company.type.trim()) {
				out.company_type = data.company.type.trim().toLowerCase();
			}
			if (typeof data.company.name === "string" && data.company.name.trim()) {
				out.isp = data.company.name.trim();
			}
		}
		if (
			isPlainObject(data.location) &&
			typeof data.location.country_code === "string"
		) {
			out.country_code = data.location.country_code.trim().toUpperCase();
		}
		if (typeof data.hostname === "string" && data.hostname.trim()) {
			out.ptr = data.hostname.trim();
		}
		return ["ipapi.is", out];
	};

	const fetchSpur = async (): Promise<[string, Record<string, any>]> => {
		if (!effSpurToken) return ["spur.us", {}];
		const data = await fetchJsonDirect(
			`https://api.spur.us/v2/context/${encodeURIComponent(cleanIp)}`,
			timeoutMs,
			{ Token: effSpurToken },
		);
		if (!data) return ["spur.us", {}];
		const out: Record<string, any> = { ok: true };
		const risks = normalizeStrList(data.risks, "upper");
		out.spur_risks = risks;
		const infra = String(data.infrastructure ?? "")
			.trim()
			.toUpperCase();
		if (infra === "DATACENTER") out.is_datacenter = true;
		else if (infra === "MOBILE") out.is_mobile = true;
		if (
			risks.includes("CALLBACK_PROXY") ||
			risks.includes("RESIDENTIAL_PROXY")
		) {
			out.is_proxy = true;
		}
		if (risks.includes("TUNNEL") || risks.includes("ANONYMIZED_TRAFFIC")) {
			out.is_anonymous = true;
		}
		if (isPlainObject(data.as)) {
			if (data.as.number !== undefined && data.as.number !== null) {
				out.asn = String(data.as.number);
			}
			if (
				typeof data.as.organization === "string" &&
				data.as.organization.trim()
			) {
				out.as_holder = data.as.organization.trim();
			}
		}
		if (isPlainObject(data.client)) {
			const proxiesList = normalizeStrList(data.client.proxies, "upper");
			out.client_proxies = proxiesList;
			if (proxiesList.length > 0) out.is_proxy = true;
			if (
				isPlainObject(data.client.concentration) &&
				typeof data.client.concentration.density === "number" &&
				Number.isFinite(data.client.concentration.density)
			) {
				out.concentration_density = data.client.concentration.density;
			}
			if (
				typeof data.client.count === "number" &&
				Number.isFinite(data.client.count)
			) {
				out.addr_devices = Math.round(data.client.count);
			}
		}
		if (Array.isArray(data.tunnels)) {
			for (const tun of data.tunnels) {
				if (!isPlainObject(tun)) continue;
				const ttype = String(tun.type ?? "")
					.trim()
					.toUpperCase();
				if (ttype === "VPN") out.is_vpn = true;
				else if (ttype === "TOR") out.is_tor = true;
				else if (ttype === "PROXY") out.is_proxy = true;
				if (typeof tun.operator === "string" && tun.operator.trim()) {
					out.operator_name = tun.operator.trim();
				}
			}
		}
		return ["spur.us", out];
	};

	const fetchSynthient = async (): Promise<[string, Record<string, any>]> => {
		if (!effSynthientKey) return ["synthient", {}];
		// Synthient API v4 requires x-api-key header (never Authorization: Bearer).
		const data = await fetchJsonDirect(
			`https://api.synthient.com/api/v4/lookup/ip/${encodeURIComponent(cleanIp)}`,
			timeoutMs,
			{ "x-api-key": effSynthientKey },
		);
		if (!data) return ["synthient", {}];
		const out: Record<string, any> = { ok: true };
		const intel = isPlainObject(data.intelligence) ? data.intelligence : {};
		const riskVal = intel.risk_score;
		if (typeof riskVal === "number" && Number.isFinite(riskVal)) {
			out.risk_score = Math.round(riskVal);
		}
		const netObj = isPlainObject(data.network) ? data.network : {};
		if (
			typeof netObj.asn === "number" &&
			Number.isInteger(netObj.asn) &&
			netObj.asn > 0
		) {
			out.asn = String(netObj.asn);
		}
		if (typeof netObj.isp === "string" && netObj.isp.trim()) {
			out.isp = netObj.isp.trim();
		}
		if (typeof netObj.org === "string" && netObj.org.trim()) {
			out.org = netObj.org.trim();
		}
		const netType = String(netObj.type ?? "")
			.trim()
			.toLowerCase();
		if (netType) {
			out.asn_type = netType;
			if (netType === "datacenter") out.is_datacenter = true;
			else if (netType === "mobile") out.is_mobile = true;
			else if (netType === "satellite") out.is_satellite = true;
		}
		const locObj = isPlainObject(data.location) ? data.location : {};
		if (
			typeof locObj.country === "string" &&
			locObj.country.trim().length === 2
		) {
			out.country_code = locObj.country.trim().toUpperCase();
		}
		const cats = normalizeStrList(intel.categories, "upper");
		if (cats.length > 0) {
			out.spur_risks = cats;
			applySynthientCategoryFlags(out, cats);
		}
		const provNames: string[] = [];
		const provTypes: string[] = [];
		if (Array.isArray(intel.providers)) {
			for (const entry of intel.providers) {
				if (isPlainObject(entry)) {
					if (typeof entry.provider === "string" && entry.provider.trim()) {
						provNames.push(entry.provider.trim().toUpperCase());
					}
					if (typeof entry.type === "string" && entry.type.trim()) {
						provTypes.push(entry.type.trim().toUpperCase());
					}
				} else if (typeof entry === "string" && entry.trim()) {
					provNames.push(entry.trim().toUpperCase());
				}
			}
		}
		if (provNames.length > 0) {
			out.client_proxies = normalizeStrList(provNames, "upper");
			out.is_proxy = true;
		}
		if (provTypes.length > 0) {
			applySynthientCategoryFlags(out, provTypes);
		}
		const behaviors = normalizeStrList(intel.behavior, "upper");
		if (behaviors.includes("TOR_USER")) {
			out.is_tor = true;
		}
		return ["synthient", out];
	};

	const fetchIp2Proxy = async (): Promise<[string, Record<string, any>]> => {
		if (!effIp2proxyKey) return ["ip2proxy", {}];
		const data = await fetchJsonDirect(
			`https://api.ip2location.io/?key=${encodeURIComponent(effIp2proxyKey)}&ip=${encodeURIComponent(cleanIp)}`,
			timeoutMs,
		);
		if (!data || data.error) return ["ip2proxy", {}];
		const out: Record<string, any> = { ok: true };
		if (typeof data.is_proxy === "boolean") out.is_proxy = data.is_proxy;
		const ptype = String(data.proxy_type ?? "")
			.trim()
			.toUpperCase();
		if (ptype === "VPN") out.is_vpn = true;
		else if (ptype === "TOR") out.is_tor = true;
		else if (ptype === "DCH") out.is_datacenter = true;
		else if (
			ptype === "RES" ||
			ptype === "CPN" ||
			ptype === "EPN" ||
			ptype === "PUB" ||
			ptype === "SES"
		) {
			out.is_proxy = true;
		}
		if (
			typeof data.fraud_score === "number" &&
			Number.isFinite(data.fraud_score)
		) {
			out.risk_score = Math.round(data.fraud_score);
		}
		if (
			typeof data.country_code === "string" &&
			data.country_code.trim().length === 2
		) {
			out.country_code = data.country_code.trim().toUpperCase();
		}
		if (data.asn !== undefined && data.asn !== null) out.asn = String(data.asn);
		if (typeof data.as === "string" && data.as.trim()) {
			out.as_holder = data.as.trim();
		}
		return ["ip2proxy", out];
	};

	const fetchIpApi = async (): Promise<[string, Record<string, any>]> => {
		const data = await fetchJsonDirect(
			`https://demo.ip-api.com/json/${encodeURIComponent(cleanIp)}?fields=status,countryCode,isp,org,as,asname,mobile,proxy,hosting,reverse`,
			timeoutMs,
			{ Origin: "https://ip-api.com", Referer: "https://ip-api.com/" },
		);
		if (!data || data.status !== "success") return ["ip-api.com", {}];
		const out: Record<string, any> = { ok: true };
		if (typeof data.proxy === "boolean") out.is_proxy = data.proxy;
		if (typeof data.hosting === "boolean") out.is_datacenter = data.hosting;
		if (typeof data.mobile === "boolean") out.is_mobile = data.mobile;
		if (typeof data.isp === "string" && data.isp.trim()) {
			out.isp = data.isp.trim();
		}
		const rawOrg = data.org || data.as;
		if (typeof rawOrg === "string" && rawOrg.trim()) out.org = rawOrg.trim();
		if (typeof data.asname === "string" && data.asname.trim()) {
			out.as_holder = data.asname.trim();
		}
		if (typeof data.as === "string" && data.as.trim()) out.asn = data.as.trim();
		if (
			typeof data.countryCode === "string" &&
			data.countryCode.trim().length === 2
		) {
			out.country_code = data.countryCode.trim().toUpperCase();
		}
		if (typeof data.reverse === "string" && data.reverse.trim()) {
			out.ptr = data.reverse.trim();
		}
		return ["ip-api.com", out];
	};

	const fetchIpInfo = async (): Promise<[string, Record<string, any>]> => {
		const infoBody = effIpinfoToken
			? await fetchJsonDirect(
					`https://ipinfo.io/${encodeURIComponent(cleanIp)}?token=${encodeURIComponent(effIpinfoToken)}`,
					timeoutMs,
					{ Authorization: `Bearer ${effIpinfoToken}` },
				)
			: await fetchJsonDirect(
					`https://ipinfo.io/widget/demo/${encodeURIComponent(cleanIp)}`,
					timeoutMs,
					{ Referer: "https://ipinfo.io/" },
				);
		const infoData = effIpinfoToken
			? infoBody
			: infoBody && isPlainObject(infoBody.data)
				? infoBody.data
				: null;
		if (!infoData) return ["ipinfo.io", {}];
		const out: Record<string, any> = { ok: true };
		const priv = isPlainObject(infoData.privacy) ? infoData.privacy : {};
		if (typeof priv.vpn === "boolean") out.is_vpn = priv.vpn;
		if (typeof priv.proxy === "boolean") out.is_proxy = priv.proxy;
		if (typeof priv.tor === "boolean") out.is_tor = priv.tor;
		if (typeof priv.relay === "boolean") out.is_relay = priv.relay;
		if (typeof priv.hosting === "boolean") out.is_datacenter = priv.hosting;
		if (typeof priv.service === "string" && priv.service.trim()) {
			out.privacy_service = priv.service.trim();
		}
		if (typeof infoData.is_hosting === "boolean") {
			out.is_datacenter = mergeBoolFlag(
				out.is_datacenter ?? null,
				infoData.is_hosting,
			);
		}
		if (typeof infoData.is_mobile === "boolean") {
			out.is_mobile = infoData.is_mobile;
		}
		if (typeof infoData.is_anycast === "boolean") {
			out.is_anycast = infoData.is_anycast;
		}
		if (typeof infoData.is_satellite === "boolean") {
			out.is_satellite = infoData.is_satellite;
		}
		if (typeof infoData.is_anonymous === "boolean") {
			out.is_anonymous = infoData.is_anonymous;
			if (
				infoData.is_anonymous === true &&
				out.is_proxy !== true &&
				out.is_vpn !== true &&
				out.is_tor !== true &&
				out.is_relay !== true
			) {
				out.is_proxy = true;
			}
		}
		if (typeof infoData.hostname === "string" && infoData.hostname.trim()) {
			out.ptr = infoData.hostname.trim();
		}
		if (
			typeof infoData.country === "string" &&
			infoData.country.trim().length === 2
		) {
			out.country_code = infoData.country.trim().toUpperCase();
		}
		if (isPlainObject(infoData.asn)) {
			if (typeof infoData.asn.type === "string" && infoData.asn.type.trim()) {
				out.asn_type = infoData.asn.type.trim().toLowerCase();
			}
			if (typeof infoData.asn.name === "string" && infoData.asn.name.trim()) {
				out.isp = infoData.asn.name.trim();
			}
			if (typeof infoData.asn.asn === "string" && infoData.asn.asn.trim()) {
				out.asn = infoData.asn.asn.trim();
			}
		}
		if (isPlainObject(infoData.company)) {
			if (
				typeof infoData.company.type === "string" &&
				infoData.company.type.trim()
			) {
				out.company_type = infoData.company.type.trim().toLowerCase();
			}
			if (
				typeof infoData.company.name === "string" &&
				infoData.company.name.trim()
			) {
				out.org = infoData.company.name.trim();
			}
		}
		return ["ipinfo.io", out];
	};

	const parseProxycheckEntry = (
		entry: Record<string, any>,
	): Record<string, any> => {
		const out: Record<string, any> = { ok: true };
		if (isPlainObject(entry.detections)) {
			const det = entry.detections as Record<string, any>;
			if (typeof det.proxy === "boolean") out.is_proxy = det.proxy;
			if (typeof det.vpn === "boolean") out.is_vpn = det.vpn;
			if (typeof det.tor === "boolean") out.is_tor = det.tor;
			if (typeof det.hosting === "boolean") out.is_datacenter = det.hosting;
			if (typeof det.compromised === "boolean") {
				out.is_compromised = det.compromised;
			}
			if (typeof det.scraper === "boolean") out.is_scraper = det.scraper;
			if (typeof det.anonymous === "boolean") out.is_anonymous = det.anonymous;
			if (typeof det.risk === "number" && Number.isFinite(det.risk)) {
				out.risk_score = Math.max(0, Math.min(100, Math.round(det.risk)));
			}
			if (
				isPlainObject(entry.detection_history) &&
				entry.detection_history.delisted === true &&
				typeof entry.detection_history.delist_datetime === "string" &&
				entry.detection_history.delist_datetime.trim()
			) {
				out.delisted_at = entry.detection_history.delist_datetime.trim();
			}
			if (isPlainObject(entry.device_estimate)) {
				if (
					typeof entry.device_estimate.address === "number" &&
					Number.isFinite(entry.device_estimate.address)
				) {
					out.addr_devices = Math.round(entry.device_estimate.address);
				}
				if (
					typeof entry.device_estimate.subnet === "number" &&
					Number.isFinite(entry.device_estimate.subnet)
				) {
					out.subnet_devices = Math.round(entry.device_estimate.subnet);
				}
			}
			if (isPlainObject(entry.network)) {
				const netObj = entry.network as Record<string, any>;
				if (netObj.asn !== undefined && netObj.asn !== null) {
					out.asn = String(netObj.asn);
				}
				if (typeof netObj.range === "string" && netObj.range.trim()) {
					out.prefix = netObj.range.trim();
				}
				if (typeof netObj.hostname === "string" && netObj.hostname.trim()) {
					out.ptr = netObj.hostname.trim();
				}
				if (typeof netObj.provider === "string" && netObj.provider.trim()) {
					out.isp = netObj.provider.trim();
				}
				if (
					typeof netObj.organisation === "string" &&
					netObj.organisation.trim()
				) {
					out.org = netObj.organisation.trim();
				}
				const ntype = String(netObj.type ?? "")
					.trim()
					.toLowerCase();
				if (
					ntype === "hosting" ||
					ntype === "datacenter" ||
					ntype === "server"
				) {
					out.is_datacenter = mergeBoolFlag(out.is_datacenter ?? null, true);
				} else if (ntype === "wireless" || ntype === "mobile") {
					out.is_mobile = true;
				}
			}
			if (
				isPlainObject(entry.operator) &&
				typeof entry.operator.name === "string" &&
				entry.operator.name.trim()
			) {
				out.operator_name = entry.operator.name.trim();
			}
			if (
				isPlainObject(entry.location) &&
				typeof entry.location.country_code === "string"
			) {
				out.country_code = entry.location.country_code.trim().toUpperCase();
			}
			return out;
		}
		const pxVal = String(entry.proxy ?? "")
			.trim()
			.toLowerCase();
		const kindVal = String(entry.type ?? "")
			.trim()
			.toLowerCase();
		if (pxVal === "yes") out.is_proxy = true;
		else if (pxVal === "no") out.is_proxy = false;
		if (kindVal === "vpn") out.is_vpn = true;
		else if (kindVal === "tor") out.is_tor = true;
		else if (
			kindVal === "hosting" ||
			kindVal === "datacenter" ||
			kindVal === "server"
		) {
			out.is_datacenter = true;
		} else if (kindVal === "wireless" || kindVal === "mobile") {
			out.is_mobile = true;
		}
		if (typeof entry.risk === "number" && Number.isFinite(entry.risk)) {
			out.risk_score = Math.max(0, Math.min(100, Math.round(entry.risk)));
		}
		if (typeof entry.organisation === "string" && entry.organisation.trim()) {
			out.org = entry.organisation.trim();
		}
		if (typeof entry.provider === "string" && entry.provider.trim()) {
			out.isp = entry.provider.trim();
		}
		if (
			typeof entry.isocode === "string" &&
			entry.isocode.trim().length === 2
		) {
			out.country_code = entry.isocode.trim().toUpperCase();
		}
		return out;
	};

	const fetchProxycheck = async (): Promise<[string, Record<string, any>]> => {
		const pcData = await fetchJsonDirect(
			`https://proxycheck.io/v3/${encodeURIComponent(cleanIp)}?vpn=1&asn=1&risk=1`,
			timeoutMs,
		);
		if (
			!pcData ||
			(pcData.status !== "ok" && pcData.status !== "warning") ||
			!isPlainObject(pcData[cleanIp])
		) {
			return ["proxycheck.io", {}];
		}
		return [
			"proxycheck.io",
			parseProxycheckEntry(pcData[cleanIp] as Record<string, any>),
		];
	};

	const fetchShodan = async (): Promise<[string, Record<string, any>]> => {
		const { status, data } = await fetchStatusAndJsonDirect(
			`https://internetdb.shodan.io/${encodeURIComponent(cleanIp)}`,
			timeoutMs,
		);
		if (status === 404) {
			return ["shodan", { ok: true, open_proxy_ports: [], shodan_tags: [] }];
		}
		if (status !== 200 || !data) return ["shodan", {}];
		const portsRaw = Array.isArray(data.ports) ? data.ports : [];
		const openProxyPorts = Array.from(
			new Set(
				portsRaw.filter(
					(p): p is number =>
						typeof p === "number" && Number.isInteger(p) && PROXY_PORTS.has(p),
				),
			),
		).sort((a, b) => a - b);
		const tags = normalizeStrList(data.tags, "lower");
		const out: Record<string, any> = {
			ok: true,
			open_proxy_ports: openProxyPorts,
			shodan_tags: tags,
		};
		const hosts = normalizeStrList(data.hostnames);
		if (hosts.length > 0) out.ptr = hosts[0];
		if (tags.includes("compromised") || tags.includes("malware")) {
			out.is_compromised = true;
		}
		if (tags.includes("tor")) out.is_tor = true;
		return ["shodan", out];
	};

	const fetchRipe = async (): Promise<[string, Record<string, any>]> => {
		const pKey = `ripe|${prefixKey}`;
		if (useCache) {
			const cachedP = prefixIntelCache.get(pKey);
			if (cachedP && Date.now() - cachedP.ts < PREFIX_INTEL_CACHE_TTL_MS) {
				return ["ripe", structuredClone(cachedP.value)];
			}
		}
		const body = await fetchJsonDirect(
			`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(cleanIp)}`,
			timeoutMs,
		);
		const ni = body && isPlainObject(body.data) ? body.data : null;
		if (!ni) return ["ripe", {}];
		const prefixVal = String(ni.prefix ?? "").trim() || null;
		const asnNum =
			Array.isArray(ni.asns) && ni.asns.length > 0
				? String(ni.asns[0]).trim()
				: "";
		const out: Record<string, any> = { ok: true };
		if (prefixVal) out.prefix = prefixVal;
		if (asnNum) {
			out.asn = asnNum;
			const aoBody = await fetchJsonDirect(
				`https://stat.ripe.net/data/as-overview/data.json?resource=${encodeURIComponent(`AS${asnNum}`)}`,
				timeoutMs,
			);
			if (
				aoBody &&
				isPlainObject(aoBody.data) &&
				typeof aoBody.data.holder === "string" &&
				aoBody.data.holder.trim()
			) {
				out.as_holder = aoBody.data.holder.trim();
			}
			if (prefixVal) {
				const rpBody = await fetchJsonDirect(
					`https://stat.ripe.net/data/rpki-validation/data.json?resource=${encodeURIComponent(asnNum)}&prefix=${encodeURIComponent(prefixVal)}`,
					timeoutMs,
				);
				const st = String(rpBody?.data?.status ?? "")
					.trim()
					.toLowerCase();
				if (st === "valid" || st === "invalid" || st === "unknown") {
					out.rpki_status = st;
				}
			}
		}
		if (useCache) {
			prefixIntelCache.set(pKey, {
				ts: Date.now(),
				value: structuredClone(out),
			});
		}
		return ["ripe", out];
	};

	const fetchRdap = async (): Promise<[string, Record<string, any>]> => {
		const pKey = `rdap|${prefixKey}`;
		if (useCache) {
			const cachedP = prefixIntelCache.get(pKey);
			if (cachedP && Date.now() - cachedP.ts < PREFIX_INTEL_CACHE_TTL_MS) {
				return ["rdap", structuredClone(cachedP.value)];
			}
		}
		const data = await fetchJsonDirect(
			`https://rdap.org/ip/${encodeURIComponent(cleanIp)}`,
			timeoutMs,
		);
		if (!data) return ["rdap", {}];
		const extracted = extractRdapInfo(data);
		const out: Record<string, any> = { ok: true, ...extracted };
		if (extracted.rdap_country) out.country_code = extracted.rdap_country;
		if (useCache) {
			prefixIntelCache.set(pKey, {
				ts: Date.now(),
				value: structuredClone(out),
			});
		}
		return ["rdap", out];
	};

	const settled = await Promise.allSettled([
		fetchIpapi(),
		fetchSpur(),
		fetchSynthient(),
		fetchIp2Proxy(),
		fetchIpApi(),
		fetchIpInfo(),
		fetchProxycheck(),
		fetchShodan(),
		fetchRipe(),
		fetchRdap(),
	]);

	const providerResults = new Map<string, Record<string, any>>();
	for (const item of settled) {
		if (item.status === "fulfilled" && item.value[1].ok) {
			providerResults.set(item.value[0], item.value[1]);
		}
	}

	const sources = ORDERED_INTEL_SOURCES.filter((s) => providerResults.has(s));
	const merged: Record<string, any> = { ip: cleanIp, sources };
	const countryCodes: Record<string, string> = {};
	const shodanTagsAcc: string[] = [];
	const spurRisksAcc: string[] = [];
	const clientProxiesAcc: string[] = [];
	const openPortsAcc: number[] = [];
	const rdapHandlesAcc: string[] = [];
	const rdapRemarksAcc: string[] = [];

	for (const src of sources) {
		const p = providerResults.get(src);
		if (!p) continue;
		for (const bkey of [
			"is_proxy",
			"is_relay",
			"is_vpn",
			"is_datacenter",
			"is_tor",
			"is_abuser",
			"is_mobile",
			"is_anycast",
			"is_satellite",
			"is_anonymous",
			"is_compromised",
			"is_scraper",
		]) {
			if (typeof p[bkey] === "boolean") {
				merged[bkey] = mergeBoolFlag(merged[bkey] ?? null, p[bkey]);
			}
		}
		for (const skey of [
			"asn_type",
			"company_type",
			"org",
			"isp",
			"ptr",
			"asn",
			"prefix",
			"as_holder",
			"rdap_org",
			"delisted_at",
			"operator_name",
			"privacy_service",
		]) {
			if (!merged[skey] && typeof p[skey] === "string" && p[skey].trim()) {
				merged[skey] = p[skey].trim();
			}
		}
		if (
			typeof p.rpki_status === "string" &&
			(p.rpki_status === "valid" ||
				p.rpki_status === "invalid" ||
				p.rpki_status === "unknown") &&
			merged.rpki_status !== "invalid"
		) {
			merged.rpki_status = p.rpki_status;
		}
		if (typeof p.risk_score === "number" && Number.isFinite(p.risk_score)) {
			merged.risk_score =
				merged.risk_score === undefined
					? p.risk_score
					: Math.max(merged.risk_score, p.risk_score);
		}
		if (typeof p.subnet_devices === "number") {
			merged.subnet_devices = p.subnet_devices;
		}
		if (typeof p.addr_devices === "number") {
			merged.addr_devices = p.addr_devices;
		}
		if (typeof p.concentration_density === "number") {
			merged.concentration_density =
				merged.concentration_density === undefined
					? p.concentration_density
					: Math.max(merged.concentration_density, p.concentration_density);
		}
		if (
			typeof p.country_code === "string" &&
			p.country_code.trim().length === 2
		) {
			countryCodes[src] = p.country_code.trim().toUpperCase();
		}
		if (Array.isArray(p.shodan_tags)) shodanTagsAcc.push(...p.shodan_tags);
		if (Array.isArray(p.spur_risks)) spurRisksAcc.push(...p.spur_risks);
		if (Array.isArray(p.client_proxies)) {
			clientProxiesAcc.push(...p.client_proxies);
		}
		if (Array.isArray(p.open_proxy_ports)) {
			openPortsAcc.push(...p.open_proxy_ports);
		}
		if (Array.isArray(p.rdap_handles)) rdapHandlesAcc.push(...p.rdap_handles);
		if (Array.isArray(p.rdap_remarks)) rdapRemarksAcc.push(...p.rdap_remarks);
	}

	merged.country_codes = countryCodes;
	merged.shodan_tags = shodanTagsAcc;
	merged.spur_risks = spurRisksAcc;
	merged.client_proxies = clientProxiesAcc;
	merged.open_proxy_ports = openPortsAcc;
	merged.rdap_handles = rdapHandlesAcc;
	merged.rdap_remarks = rdapRemarksAcc;

	const normalized = normalizeIpReputation(cleanIp, merged);
	if (useCache && sources.length > 0) {
		ipIntelCache.set(cacheKey, {
			ts: Date.now(),
			value: structuredClone(normalized),
		});
	}
	return normalized;
}

function measureProxyTcpConnect(
	proxyUrl: URL,
	timeoutMs: number,
): Promise<[net.Socket, number]> {
	return withTimeout(timeoutMs, "proxy TCP connect", (resolve, reject) => {
		const host = proxyUrl.hostname.replace(/^\[(.*)\]$/, "$1");
		const isHttps = proxyUrl.protocol === "https:";
		const isSocks =
			proxyUrl.protocol === "socks5:" || proxyUrl.protocol === "socks5h:";
		const port = Number(proxyUrl.port || (isSocks ? 1080 : isHttps ? 443 : 80));
		const t0 = performance.now();
		const sock = net.connect({ host, port });
		sock.once("error", (err) => reject(err as Error));
		sock.once("connect", () => {
			const rtt = Math.max(
				0.1,
				Math.round((performance.now() - t0) * 100) / 100,
			);
			resolve([sock, rtt]);
		});
		return () => sock.destroy();
	});
}

async function probeStealthTelemetryDefault(
	proxyUrlStr: string,
	stealthProbeUrl: string,
	timeoutSec: number,
	includeLocalTcpRtt = true,
): Promise<Record<string, any>> {
	const timeoutMs = Math.max(100, Math.round(timeoutSec * 1000));
	const proxyUrl = new URL(proxyUrlStr);
	const targetUrl = new URL(stealthProbeUrl);
	const secure = targetUrl.protocol === "https:";
	const targetPort = Number(targetUrl.port || (secure ? 443 : 80));

	const [probeSock, tcpRttMs] = await measureProxyTcpConnect(
		proxyUrl,
		timeoutMs,
	);
	probeSock.destroy();

	if (
		!secure &&
		(proxyUrl.protocol === "http:" || proxyUrl.protocol === "https:")
	) {
		const isHttpsProxy = proxyUrl.protocol === "https:";
		const headers: Record<string, string> = {
			Host: targetUrl.host,
			Accept: "application/json",
			Connection: "close",
			"User-Agent":
				"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
		};
		if (proxyUrl.username || proxyUrl.password) {
			const creds = `${safeDecodeURIComponent(proxyUrl.username)}:${safeDecodeURIComponent(proxyUrl.password)}`;
			headers["Proxy-Authorization"] =
				`Basic ${Buffer.from(creds, "utf8").toString("base64")}`;
		}
		const httpT0 = performance.now();
		let firstByteHttp: number | null = null;
		const bodyHttp = await withTimeout<string>(
			timeoutMs,
			`GET ${stealthProbeUrl}`,
			(resolve, reject) => {
				const chunks: Buffer[] = [];
				let total = 0;
				const req = (isHttpsProxy ? https : http).get(
					{
						host: proxyUrl.hostname.replace(/^\[(.*)\]$/, "$1"),
						port: Number(proxyUrl.port || (isHttpsProxy ? 443 : 80)),
						path: stealthProbeUrl,
						agent: false,
						headers,
					},
					(res) => {
						res.on("data", (c: Buffer) => {
							if (firstByteHttp === null) {
								firstByteHttp = Math.max(
									0.1,
									Math.round((performance.now() - httpT0) * 100) / 100,
								);
							}
							total += c.length;
							if (total <= MAX_STEALTH_PROBE_BYTES) chunks.push(c);
						});
						res.on("error", (e) => reject(e as Error));
						res.on("end", () =>
							resolve(Buffer.concat(chunks).toString("utf8").trim()),
						);
					},
				);
				req.on("error", (e) => reject(e as Error));
				return () => req.destroy();
			},
		);
		let parsedHttp: Record<string, any> = {};
		try {
			const dec = JSON.parse(bodyHttp);
			if (isPlainObject(dec)) parsedHttp = { ...dec };
		} catch {
			parsedHttp = {};
		}
		if (includeLocalTcpRtt && parsedHttp.tcp_rtt_ms === undefined) {
			parsedHttp.tcp_rtt_ms = tcpRttMs;
		}
		if (firstByteHttp !== null && parsedHttp.tls_rtt_ms === undefined) {
			parsedHttp.tls_rtt_ms = firstByteHttp;
		}
		return parsedHttp;
	}

	const tunSock =
		proxyUrl.protocol === "socks5:" || proxyUrl.protocol === "socks5h:"
			? await openSocks5Tunnel(
					proxyUrl,
					targetUrl.hostname,
					targetPort,
					timeoutMs,
				)
			: await openHttpConnectTunnel(
					proxyUrl,
					targetUrl.hostname,
					targetPort,
					timeoutMs,
				);

	const cleanTargetHost = targetUrl.hostname.replace(/^\[(.*)\]$/, "$1");
	let tlsRttMs: number | null = null;
	let stream: net.Socket = tunSock;

	try {
		if (secure) {
			const tlsT0 = performance.now();
			const tlsSock = tls.connect({
				socket: tunSock,
				...(net.isIP(cleanTargetHost) === 0
					? { servername: cleanTargetHost }
					: {}),
			});
			await withTimeout<void>(timeoutMs, "TLS handshake", (resolve, reject) => {
				tlsSock.once("error", (e) => reject(e as Error));
				tlsSock.once("secureConnect", () => {
					tlsRttMs = Math.max(
						0.1,
						Math.round((performance.now() - tlsT0) * 100) / 100,
					);
					resolve();
				});
				return () => tlsSock.destroy();
			});
			stream = tlsSock;
		}

		const httpT0 = performance.now();
		let firstByteMs: number | null = null;
		const bodyText = await withTimeout<string>(
			timeoutMs,
			`GET ${stealthProbeUrl}`,
			(resolve, reject) => {
				const chunks: Buffer[] = [];
				let total = 0;
				const req = (secure ? https : http).get(
					stealthProbeUrl,
					{
						createConnection: () => stream,
						headers: {
							Accept: "application/json",
							Connection: "close",
							"User-Agent":
								"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
						},
					},
					(res) => {
						res.on("data", (c: Buffer) => {
							if (firstByteMs === null) {
								firstByteMs = Math.max(
									0.1,
									Math.round((performance.now() - httpT0) * 100) / 100,
								);
							}
							total += c.length;
							if (total <= MAX_STEALTH_PROBE_BYTES) chunks.push(c);
						});
						res.on("error", (e) => reject(e as Error));
						res.on("end", () =>
							resolve(Buffer.concat(chunks).toString("utf8").trim()),
						);
					},
				);
				req.on("error", (e) => reject(e as Error));
				return () => {
					req.destroy();
					stream.destroy();
				};
			},
		);

		if (tlsRttMs === null && firstByteMs !== null) {
			tlsRttMs = firstByteMs;
		}

		let parsedJson: Record<string, any> = {};
		try {
			const decoded = JSON.parse(bodyText);
			if (isPlainObject(decoded)) parsedJson = { ...decoded };
		} catch {
			parsedJson = {};
		}
		if (includeLocalTcpRtt && parsedJson.tcp_rtt_ms === undefined) {
			parsedJson.tcp_rtt_ms = tcpRttMs;
		}
		if (tlsRttMs !== null && parsedJson.tls_rtt_ms === undefined) {
			parsedJson.tls_rtt_ms = tlsRttMs;
		}
		return parsedJson;
	} finally {
		stream.destroy();
	}
}

function computeProxyStealthScoreAndGrade(opts: {
	ok: boolean;
	scheme: string;
	supportsSocks5: boolean | null;
	supportsUdp: boolean | null;
	supportsQuic: boolean | null;
	targetOs: string | null;
	exitTcpOs: ExitTcpOs | null;
	ja4tMismatch: boolean | null;
	rttRatio: number | null;
	serverProxySuspected?: boolean | null;
	exitIpMismatch?: boolean | null;
	estimatedRttMs?: number | null;
	ipReputation?: IpReputationResult | null;
}): [number, ProxyStealthGrade, string[]] {
	if (!opts.ok) {
		return [
			0,
			"F",
			[
				"Replace or repair the unreachable or leaking proxy before launching a browser session.",
			],
		];
	}

	const recs: string[] = [];
	let score = 100;
	let tier = 4;
	let hardReject = false;
	let hasBrokerOrMismatch = false;
	let scoreCap = 100;

	if (opts.scheme !== "socks5") {
		if (opts.supportsSocks5 === true) {
			const udpClause = opts.supportsUdp ? " and WebRTC UDP" : "";
			recs.push(
				`Switch proxy scheme from ${opts.scheme}:// to socks5:// on the same host and port to unlock SOCKS5${udpClause}.`,
			);
			score -= 18;
			tier = Math.min(tier, 2);
		} else {
			recs.push(
				"Upgrade from HTTP CONNECT to a SOCKS5 proxy with UDP ASSOCIATE so WebRTC UDP candidates route through the exit IP.",
			);
			score -= 14;
			tier = Math.min(tier, 3);
		}
	} else if (opts.supportsUdp === false) {
		recs.push(
			"Enable RFC 1928 UDP ASSOCIATE on the SOCKS5 proxy or switch to a UDP-capable residential SOCKS5 provider for WebRTC and QUIC.",
		);
		score -= 12;
		tier = Math.min(tier, 3);
	} else if (opts.supportsQuic === false) {
		recs.push(
			"Outbound UDP relay blocked STUN/QUIC packets; allow UDP port 443 and STUN on the SOCKS5 exit for HTTP/3 QUIC parity.",
		);
		score -= 10;
		tier = Math.min(tier, 3);
	}

	if (opts.ja4tMismatch === true && opts.exitTcpOs && opts.targetOs) {
		recs.push(
			`Exit TCP stack reports ${opts.exitTcpOs} while target_os is ${opts.targetOs}; align os="${opts.exitTcpOs}" or select a genuine ${opts.targetOs} residential exit.`,
		);
		score -= 18;
		tier = Math.min(tier, tier > 2 ? 2 : 1);
	}

	if (opts.rttRatio !== null) {
		if (opts.rttRatio > 2.8) {
			recs.push(
				`TLS/TCP RTT ratio is ${opts.rttRatio.toFixed(2)} (> 2.8), indicating split-TCP relay lag; run Crimson closer to the proxy exit region or use an end-to-end tunnel.`,
			);
			score -= 35;
			tier = Math.min(tier, 1);
		} else if (opts.rttRatio >= 1.8) {
			recs.push(
				`TLS/TCP RTT ratio is ${opts.rttRatio.toFixed(2)} (1.8 to 2.8); select a proxy gateway geographically closer to your exit IP to tighten handshake timing.`,
			);
			score -= 18;
			tier = Math.min(tier, 2);
		} else if (opts.rttRatio >= 1.45) {
			score -= 5;
		}
	}
	if (
		opts.serverProxySuspected === true &&
		(opts.rttRatio === null || opts.rttRatio <= 2.8)
	) {
		recs.push(
			"Server-side timing telemetry flagged this connection as a suspected proxy; run Crimson closer to the exit region or use an end-to-end tunnel.",
		);
		score -= 18;
		tier = Math.min(tier, 2);
	}
	if (opts.exitIpMismatch === true) {
		recs.push(
			"Exit IP changed between the IP probe and stealth telemetry probe; use a sticky residential session instead of a rotating pool.",
		);
		score -= 15;
		tier = Math.min(tier, 2);
		hasBrokerOrMismatch = true;
	}
	if (opts.estimatedRttMs !== null && opts.estimatedRttMs !== undefined) {
		if (opts.estimatedRttMs > 400) score -= 10;
		else if (opts.estimatedRttMs > 250) score -= 5;
	}

	let hasRepFlags = false;
	if (opts.ipReputation) {
		const rep = opts.ipReputation;
		const sources = rep.sources ?? [];
		if (sources.length === 0 && rep.intel_status === "unavailable") {
			hasRepFlags = true;
			score -= 10;
			tier = Math.min(tier, 3);
			recs.push(
				"IP intelligence sources were unavailable; verify exit reputation before launching strict sessions.",
			);
		}
		const spurRisks = new Set(
			(rep.spur_risks ?? []).map((r) => r.toUpperCase()),
		);
		const clientProxies = (rep.client_proxies ?? []).map((p) =>
			p.toUpperCase(),
		);
		const shodanTags = new Set(
			(rep.shodan_tags ?? []).map((t) => t.toLowerCase()),
		);
		const openPorts = rep.open_proxy_ports ?? [];
		const ptrClass = rep.ptr_class ?? "missing";
		const rpkiStatus = (rep.rpki_status ?? "unknown").toLowerCase();
		const riskNum =
			typeof rep.risk_score === "number" && Number.isFinite(rep.risk_score)
				? Math.trunc(rep.risk_score)
				: null;

		if (
			rep.is_tor === true ||
			spurRisks.has("MALWARE_INFRASTRUCTURE") ||
			shodanTags.has("malware") ||
			shodanTags.has("compromised")
		) {
			hardReject = true;
			hasRepFlags = true;
			score -= 65;
			scoreCap = Math.min(scoreCap, 15);
			tier = Math.min(tier, 1);
		}

		if (
			spurRisks.has("CALLBACK_PROXY") ||
			spurRisks.has("RESIDENTIAL_PROXY") ||
			spurRisks.has("MOBILE_PROXY") ||
			spurRisks.has("BOTNET") ||
			clientProxies.length > 0
		) {
			hardReject = true;
			hasRepFlags = true;
			score -= 55;
			scoreCap = Math.min(scoreCap, 25);
			tier = Math.min(tier, 1);
		}

		const severeLabels: string[] = [];
		if (rep.is_tor === true) severeLabels.push("Tor exit");
		if (rep.is_abuser === true) severeLabels.push("abuser");
		if (rep.is_compromised === true || shodanTags.has("compromised")) {
			severeLabels.push("compromised");
		}
		if (rep.is_proxy === true) severeLabels.push("proxy");
		if (rep.is_relay === true) severeLabels.push("relay");
		if (rep.is_vpn === true) severeLabels.push("VPN");
		if (rep.is_datacenter === true) severeLabels.push("datacenter");
		if (spurRisks.has("ANONYMIZED_TRAFFIC")) {
			severeLabels.push("anonymized traffic");
		}
		if (spurRisks.has("TUNNEL")) severeLabels.push("tunnel");
		if (spurRisks.has("CALLBACK_PROXY")) severeLabels.push("callback proxy");
		if (spurRisks.has("RESIDENTIAL_PROXY")) {
			severeLabels.push("residential proxy");
		}
		if (spurRisks.has("MOBILE_PROXY")) {
			severeLabels.push("mobile proxy");
		}
		if (spurRisks.has("BOTNET")) {
			severeLabels.push("botnet");
		}
		if (clientProxies.length > 0) {
			severeLabels.push(`proxy SDK (${clientProxies.slice(0, 3).join(", ")})`);
		}
		if (spurRisks.has("MALWARE_INFRASTRUCTURE") || shodanTags.has("malware")) {
			severeLabels.push("malware");
		}

		const genericSevereCount = [
			rep.is_proxy === true,
			rep.is_relay === true,
			rep.is_vpn === true,
			rep.is_datacenter === true,
			rep.is_abuser === true,
			rep.is_compromised === true,
			spurRisks.has("ANONYMIZED_TRAFFIC"),
			spurRisks.has("TUNNEL"),
		].filter(Boolean).length;
		if (genericSevereCount > 0) {
			hardReject = true;
			hasRepFlags = true;
			score -= Math.min(65, 45 + Math.max(0, genericSevereCount - 1) * 10);
			scoreCap = Math.min(scoreCap, 35);
			tier = Math.min(tier, 1);
		}

		if (rpkiStatus === "invalid") {
			hardReject = true;
			hasRepFlags = true;
			score -= 40;
			scoreCap = Math.min(scoreCap, 35);
			tier = Math.min(tier, 1);
			severeLabels.push("RPKI invalid");
		}

		if (
			openPorts.length > 0 &&
			(openPorts.length >= 2 ||
				shodanTags.has("proxy") ||
				shodanTags.has("vpn"))
		) {
			hardReject = true;
			hasRepFlags = true;
			score -= 45;
			scoreCap = Math.min(scoreCap, 35);
			tier = Math.min(tier, 1);
			severeLabels.push(
				`open proxy ports (${openPorts.slice(0, 4).join(",")})`,
			);
		}

		if (riskNum !== null && riskNum >= 67) {
			hardReject = true;
			hasRepFlags = true;
			score -= 40;
			scoreCap = Math.min(scoreCap, 35);
			tier = Math.min(tier, 1);
			severeLabels.push(`high risk score ${riskNum}/100`);
		}

		if (severeLabels.length > 0) {
			recs.push(
				`IP intelligence flagged this exit (${severeLabels.join(", ")}); rotate to a clean residential ISP exit.`,
			);
		}

		const modLabels: string[] = [];
		if (rep.leased_broker_match) {
			hasRepFlags = true;
			hasBrokerOrMismatch = true;
			score -= 35;
			if (
				ptrClass === "missing" ||
				ptrClass === "hosting_or_proxy" ||
				rep.org_asn_mismatch
			) {
				tier = Math.min(tier, 1);
			} else {
				tier = Math.min(tier, 2);
			}
			modLabels.push(`leased IP broker (${rep.broker_name ?? "matched"})`);
		}

		if (rep.org_asn_mismatch) {
			hasRepFlags = true;
			hasBrokerOrMismatch = true;
			score -= 20;
			tier = Math.min(tier, 2);
			modLabels.push("WHOIS org and ASN holder mismatch");
		}

		if (
			(rep.asn_type ?? "").toLowerCase() === "hosting" ||
			(rep.company_type ?? "").toLowerCase() === "hosting"
		) {
			hasRepFlags = true;
			score -= 20;
			tier = Math.min(tier, 2);
			modLabels.push("hosting ASN");
		}

		if (ptrClass === "hosting_or_proxy") {
			hasRepFlags = true;
			score -= 20;
			tier = Math.min(tier, 2);
			modLabels.push("hosting or proxy PTR record");
		} else if (ptrClass === "missing" && sources.length > 0) {
			score -= 5;
		}

		if (rep.geo_mismatch) {
			hasRepFlags = true;
			score -= 15;
			tier = Math.min(tier, 2);
			modLabels.push("cross-source country mismatch");
		}

		if (rep.is_anycast === true) {
			hasRepFlags = true;
			score -= 15;
			tier = Math.min(tier, 2);
			modLabels.push("anycast address");
		}
		if (rep.is_satellite === true) {
			hasRepFlags = true;
			score -= 15;
			tier = Math.min(tier, 2);
			modLabels.push("satellite ISP");
		}
		if (rep.delisted_within_30d === true) {
			hasRepFlags = true;
			score -= 15;
			tier = Math.min(tier, 2);
			modLabels.push("recently delisted (<30d)");
		}
		if (riskNum !== null && riskNum >= 33 && riskNum < 67) {
			hasRepFlags = true;
			score -= 15;
			tier = Math.min(tier, 2);
			modLabels.push(`elevated risk score ${riskNum}/100`);
		}

		if (
			openPorts.length === 1 &&
			!shodanTags.has("proxy") &&
			!shodanTags.has("vpn")
		) {
			score -= 15;
			modLabels.push(`open proxy port ${openPorts[0]}`);
		}

		if (
			typeof rep.concentration_density === "number" &&
			rep.concentration_density >= 0.7
		) {
			hasRepFlags = true;
			score -= 20;
			tier = Math.min(tier, 2);
			modLabels.push(
				`high proxy concentration (${rep.concentration_density.toFixed(2)})`,
			);
		}

		if (modLabels.length > 0) {
			recs.push(
				`IP intelligence noted caution signals (${modLabels.join(", ")}); prefer a residential ISP exit for strict targets.`,
			);
		}

		if (!hardReject && !hasBrokerOrMismatch) {
			if (ptrClass === "residential" || ptrClass === "mobile") score += 3;
			if (
				(rep.asn_type ?? "").toLowerCase() === "isp" ||
				rep.is_mobile === true
			) {
				score += 2;
			}
			if (
				opts.scheme === "socks5" &&
				opts.supportsUdp === true &&
				opts.supportsQuic === true
			) {
				score += 3;
			}
		}
	}

	if (tier === 4) {
		const hasFullAPlus =
			opts.scheme === "socks5" &&
			opts.supportsUdp === true &&
			opts.supportsQuic !== false &&
			opts.ja4tMismatch !== true &&
			opts.serverProxySuspected !== true &&
			opts.exitIpMismatch !== true &&
			!hasRepFlags &&
			(opts.rttRatio === null || opts.rttRatio < 1.8) &&
			(opts.exitTcpOs === "windows" ||
				opts.exitTcpOs === "macos" ||
				opts.exitTcpOs === "linux" ||
				opts.rttRatio !== null);
		if (!hasFullAPlus) tier = 3;
	}

	score = Math.max(1, Math.min(100, Math.min(score, scoreCap)));
	if (tier === 3) score = Math.min(score, 89);
	else if (tier === 2) score = Math.min(score, 74);
	else if (tier === 1) score = Math.min(score, 49);

	const grade: ProxyStealthGrade =
		score >= 90 && tier === 4
			? "A+"
			: score >= 75
				? "A"
				: score >= 50
					? "B"
					: "C";
	return [score, grade, recs];
}

async function probeExitIpViaProxy(
	proxyUrlStr: string,
	timeoutSec: number,
	urls: readonly string[],
	scheme = "http",
): Promise<string> {
	const timeoutMs = Math.max(50, Math.round(timeoutSec * 1000));
	let lastErr: unknown;
	for (const url of urls) {
		try {
			return await fetchViaProxyOnce(url, proxyUrlStr, timeoutMs);
		} catch (error) {
			lastErr = error;
			const [code] = classifyProxyError(
				error,
				scheme,
				proxyUrlStr.includes("@"),
			);
			if (code === "auth_failed" || code === "dns_failed") {
				throw error;
			}
		}
	}
	throw lastErr;
}

/**
 * Probe an HTTP(S) or SOCKS5 proxy before browser launch, measuring round-trip
 * latency (`ms`), exit IP, GeoIP country/timezone, non-public/CGNAT leak status,
 * and auto-recommending `networkProfile` (`"broadband"`, `"5g"`, `"4g"`, `"3g"`, `"2g"`).
 * When `probeStealth: true` is passed, also grades Layer 4 `JA4T` OS alignment,
 * `TLS/TCP` split-relay RTT ratio, and `SOCKS5` + `UDP ASSOCIATE` + optional STUN/QUIC.
 */
export async function preflightProxy(
	proxy: ProxyInput,
	options: PreflightProxyOptions = {},
): Promise<ProxyPreflightResult> {
	const timeout = options.timeout ?? 10.0;
	if (
		typeof timeout !== "number" ||
		!Number.isFinite(timeout) ||
		timeout <= 0
	) {
		throw new ValueError(
			`timeout must be a positive number of seconds, got ${String(timeout)}`,
		);
	}

	const probeStealth = Boolean(options.probeStealth ?? options.probe_stealth);
	let resolvedTargetOs = normalizeTargetOsInput(
		options.targetOs ?? options.target_os,
	);
	if (probeStealth && resolvedTargetOs === null) {
		resolvedTargetOs = (OS_NAMES[utilsDeps.osName()] as OsName) ?? "windows";
	}

	const rawExpected = options.expectedCountry ?? options.expected_country;
	const expectedCc =
		typeof rawExpected === "string" && rawExpected.trim()
			? rawExpected.trim().toUpperCase()
			: null;
	const safeProxy = redactProxyUrl(proxy);
	const failGrade: ProxyStealthGrade | null = probeStealth ? "F" : null;
	let failRecs: string[] = probeStealth
		? [
				"Replace or repair the unreachable or leaking proxy before launching a browser session.",
			]
		: [];

	if (!proxy || (typeof proxy === "string" && !proxy.trim())) {
		return makePreflightResult({
			ok: false,
			proxy: "",
			scheme: "",
			authenticated: false,
			expectedCountry: expectedCc,
			targetOs: resolvedTargetOs,
			stealthGrade: failGrade,
			recommendations: failRecs,
			errorCode: "invalid_proxy",
			diagnosis: "Proxy configuration is empty.",
			remediation:
				'Pass a proxy URL such as "socks5://user:pass@host:1080" or "http://user:pass@host:8080".',
		});
	}

	// Handle managed userspace WireGuard / AmneziaWG / AnyTLS tunnels before URL parsing.
	if (isTunnelProxy(proxy)) {
		const isAnyTls = isAnyTlsProxy(proxy);
		let ownedTunnel: WireGuardTunnel | null = null;
		let tunnelObj: WireGuardTunnel;
		try {
			if (proxy instanceof WireGuardTunnel) {
				tunnelObj = proxy;
				if (!tunnelObj.isRunning) {
					await tunnelObj.start();
					ownedTunnel = tunnelObj;
				}
			} else {
				const [tunCfg, tunnelOpts] = extractTunnelSpec(proxy);
				const { preferAmneziawg: _ignored, ...startOpts } = tunnelOpts;
				ownedTunnel = await new WireGuardTunnel(tunCfg, startOpts).start();
				tunnelObj = ownedTunnel;
			}
		} catch (error) {
			if (error instanceof TunnelBinaryNotFoundError) {
				return makePreflightResult({
					ok: false,
					proxy: safeProxy,
					scheme: isAnyTls ? "anytls" : "wireguard",
					authenticated: false,
					expectedCountry: expectedCc,
					targetOs: resolvedTargetOs,
					stealthGrade: failGrade,
					recommendations: probeStealth ? [error.message] : [],
					isL3Tunnel: !isAnyTls,
					errorCode: "tunnel_binary_missing",
					diagnosis: error.message,
					remediation: isAnyTls
						? "Install sing-box or mihomo on PATH."
						: "Install wireproxy, sing-box, xray, or mihomo (or wireproxy-awg for AmneziaWG) on PATH.",
				});
			}
			if (error instanceof WireGuardConfigError) {
				return makePreflightResult({
					ok: false,
					proxy: safeProxy,
					scheme: isAnyTls ? "anytls" : "wireguard",
					authenticated: false,
					expectedCountry: expectedCc,
					targetOs: resolvedTargetOs,
					stealthGrade: failGrade,
					recommendations: failRecs,
					isL3Tunnel: !isAnyTls,
					errorCode: "invalid_proxy",
					diagnosis: `Invalid ${isAnyTls ? "AnyTLS" : "WireGuard"} configuration: ${error.message}`,
					remediation: isAnyTls
						? "Check anytls://password@host:port/?sni=...&insecure=... parameters."
						: "Check PrivateKey, Address, [Peer] PublicKey, Endpoint, and AllowedIPs in the config.",
				});
			}
			if (error instanceof TunnelError) {
				return makePreflightResult({
					ok: false,
					proxy: safeProxy,
					scheme: "wireguard",
					authenticated: false,
					expectedCountry: expectedCc,
					targetOs: resolvedTargetOs,
					stealthGrade: failGrade,
					recommendations: failRecs,
					isL3Tunnel: true,
					errorCode: "tunnel_failed",
					diagnosis: error.message,
					remediation:
						"Verify the WireGuard endpoint is reachable over UDP and keys are valid.",
				});
			}
			throw error;
		}
		try {
			const res = await preflightProxy(tunnelObj.proxy, {
				...options,
				_isL3Tunnel: true,
			} as PreflightProxyOptions);
			return makePreflightResult({
				ok: res.ok,
				proxy: safeProxy,
				scheme: res.scheme,
				authenticated: res.authenticated,
				latencyMs: res.latencyMs,
				estimatedRttMs: res.estimatedRttMs,
				exitIp: res.exitIp,
				ipVersion: res.ipVersion,
				isPublicIp: res.isPublicIp,
				nonPublicLeak: res.nonPublicLeak,
				country: res.country,
				timezone: res.timezone,
				locale: res.locale,
				expectedCountry: res.expectedCountry,
				countryMatch: res.countryMatch,
				geoipAvailable: res.geoipAvailable,
				networkProfile: res.networkProfile,
				supportsSocks5: res.supportsSocks5,
				supportsUdp: res.supportsUdp,
				supportsQuic: res.supportsQuic,
				udpRttMs: res.udpRttMs,
				recommendedScheme: res.recommendedScheme,
				recommendedProxy: res.recommendedProxy,
				targetOs: res.targetOs,
				exitTcpOs: res.exitTcpOs,
				ja4t: res.ja4t,
				ja4tMismatch: res.ja4tMismatch,
				tcpRttMs: res.tcpRttMs,
				tlsRttMs: res.tlsRttMs,
				rttRatio: res.rttRatio,
				serverProxySuspected: res.serverProxySuspected,
				exitIpMismatch: res.exitIpMismatch,
				ipReputation: res.ipReputation,
				stealthScore: res.stealthScore,
				stealthGrade: res.stealthGrade,
				recommendations: res.recommendations,
				tunnelBackend: tunnelObj.backend,
				isL3Tunnel: true,
				errorCode: res.errorCode,
				diagnosis: res.diagnosis,
				remediation: res.remediation,
			});
		} finally {
			if (ownedTunnel) await ownedTunnel.stop();
		}
	}

	let norm: ReturnType<typeof normalizeProxy>;
	try {
		norm = normalizeProxy(proxy);
	} catch (error) {
		return makePreflightResult({
			ok: false,
			proxy: safeProxy,
			scheme: "",
			authenticated: false,
			expectedCountry: expectedCc,
			targetOs: resolvedTargetOs,
			stealthGrade: failGrade,
			recommendations: failRecs,
			errorCode: "invalid_proxy",
			diagnosis: `Malformed proxy configuration: ${error}`,
			remediation:
				"Use scheme://[user:pass@]host:port with http, https, or socks5.",
		});
	}

	const server = String(norm?.server ?? "").trim();
	const authenticated = Boolean(norm?.username || norm?.password);
	if (!norm || !server) {
		return makePreflightResult({
			ok: false,
			proxy: safeProxy,
			scheme: "",
			authenticated,
			expectedCountry: expectedCc,
			targetOs: resolvedTargetOs,
			stealthGrade: failGrade,
			recommendations: failRecs,
			errorCode: "invalid_proxy",
			diagnosis: "Proxy server URL is missing.",
			remediation:
				'Set `server` to "http://host:port" or "socks5://host:port".',
		});
	}

	let parsed: URL;
	try {
		parsed = new URL(server.includes("://") ? server : `http://${server}`);
	} catch {
		return makePreflightResult({
			ok: false,
			proxy: safeProxy,
			scheme: "",
			authenticated,
			expectedCountry: expectedCc,
			targetOs: resolvedTargetOs,
			stealthGrade: failGrade,
			recommendations: failRecs,
			errorCode: "invalid_proxy",
			diagnosis: "Proxy URL could not be parsed.",
			remediation: "Specify a valid scheme://host:port proxy URL.",
		});
	}

	let scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
	if (scheme === "socks5h") scheme = "socks5";
	else if (scheme === "masque") scheme = "quic";
	if (
		scheme !== "http" &&
		scheme !== "https" &&
		scheme !== "socks5" &&
		scheme !== "quic"
	) {
		return makePreflightResult({
			ok: false,
			proxy: safeProxy,
			scheme,
			authenticated,
			expectedCountry: expectedCc,
			targetOs: resolvedTargetOs,
			stealthGrade: failGrade,
			recommendations: failRecs,
			errorCode: "invalid_proxy",
			diagnosis: `Unsupported proxy scheme '${scheme}://'.`,
			remediation:
				"Use http://, https://, socks5://, quic:// (MASQUE), or wg:// (WireGuard).",
		});
	}
	if (!parsed.hostname) {
		return makePreflightResult({
			ok: false,
			proxy: safeProxy,
			scheme,
			authenticated,
			expectedCountry: expectedCc,
			targetOs: resolvedTargetOs,
			stealthGrade: failGrade,
			recommendations: failRecs,
			errorCode: "invalid_proxy",
			diagnosis: "Proxy URL is missing a hostname.",
			remediation: "Specify a valid proxy hostname or IP address and port.",
		});
	}

	if (scheme === "socks5" && authenticated) {
		const userLen = Buffer.byteLength(String(norm?.username ?? ""), "utf8");
		const passLen = Buffer.byteLength(String(norm?.password ?? ""), "utf8");
		if (userLen > 255 || passLen > 255) {
			return makePreflightResult({
				ok: false,
				proxy: safeProxy,
				scheme,
				authenticated: true,
				expectedCountry: expectedCc,
				targetOs: resolvedTargetOs,
				stealthGrade: failGrade,
				recommendations: failRecs,
				errorCode: "invalid_proxy",
				diagnosis:
					"SOCKS5 username or password exceeds RFC 1929 255-byte limit.",
				remediation:
					"Shorten SOCKS5 credentials to 1-255 UTF-8 bytes or switch to HTTP proxy transport.",
			});
		}
		try {
			socks5ProxyKey(server);
		} catch (error) {
			return makePreflightResult({
				ok: false,
				proxy: safeProxy,
				scheme,
				authenticated: true,
				expectedCountry: expectedCc,
				targetOs: resolvedTargetOs,
				stealthGrade: failGrade,
				recommendations: failRecs,
				errorCode: "invalid_proxy",
				diagnosis: `Invalid SOCKS5 endpoint: ${error}`,
				remediation: "Specify a valid host:port for the SOCKS5 proxy.",
			});
		}
	}

	let proxyStr: string;
	try {
		proxyStr = ProxyHelper.asString(norm);
	} catch (error) {
		return makePreflightResult({
			ok: false,
			proxy: safeProxy,
			scheme,
			authenticated,
			expectedCountry: expectedCc,
			targetOs: resolvedTargetOs,
			stealthGrade: failGrade,
			recommendations: failRecs,
			errorCode: "invalid_proxy",
			diagnosis: `Could not build proxy URL: ${error}`,
			remediation: "Check proxy server, username, and password formatting.",
		});
	}

	const customProbeUrl = options.probeUrl ?? options.probe_url;
	const urls = customProbeUrl ? [customProbeUrl] : DEFAULT_PROXY_PROBE_URLS;
	const customProbeFn = options.probeFn ?? options.probe_fn;
	if (scheme === "quic" && !customProbeFn) {
		const masqueFix =
			"Chromium 158 supports quic:// MASQUE proxies natively; pass a custom probeFn or use a local HTTP/SOCKS5 bridge for Node exit-IP preflight.";
		return makePreflightResult({
			ok: false,
			proxy: safeProxy,
			scheme: "quic",
			authenticated,
			expectedCountry: expectedCc,
			supportsQuic: true,
			targetOs: resolvedTargetOs,
			stealthGrade: null,
			recommendations: probeStealth ? [masqueFix] : [],
			errorCode: "masque_probe_unsupported",
			diagnosis:
				"MASQUE (quic://) proxy URL is valid, but direct Node probes cannot speak HTTP/3 CONNECT-UDP.",
			remediation: masqueFix,
		});
	}
	const doSocks5Probe = Boolean(
		options.probeSocks5 ?? options.probe_socks5 ?? probeStealth,
	);
	const customSocks5ProbeFn = options.socks5ProbeFn ?? options.socks5_probe_fn;
	const probeUdpStun = Boolean(options.probeUdpStun ?? options.probe_udp_stun);
	const suppressDefaultExternal = isLoopbackUrl(customProbeUrl);
	const customStunTarget = options.udpStunTarget ?? options.udp_stun_target;
	const effectiveStunTarget =
		probeUdpStun && !(customStunTarget == null && suppressDefaultExternal)
			? (customStunTarget ?? DEFAULT_UDP_STUN_TARGET)
			: null;
	const effectivePort = parsed.port
		? Number(parsed.port)
		: (DEFAULT_SCHEME_PORTS[scheme] ?? 80);

	const invokeS5Probe = async (): Promise<
		[boolean, boolean, boolean | null, number | null]
	> => {
		if (customSocks5ProbeFn) {
			const out = await customSocks5ProbeFn(
				parsed.hostname,
				effectivePort,
				norm.username,
				norm.password,
				timeout,
			);
			const rawRtt = out.length >= 4 ? out[3] : null;
			return [
				Boolean(out[0]),
				Boolean(out[1]),
				out.length >= 3 && out[2] !== null && out[2] !== undefined
					? Boolean(out[2])
					: null,
				typeof rawRtt === "number" && Number.isFinite(rawRtt) && rawRtt > 0
					? Math.round(rawRtt * 100) / 100
					: null,
			];
		}
		return probeSocks5UdpCapabilityFull(
			parsed.hostname,
			effectivePort,
			norm.username,
			norm.password,
			timeout,
			effectiveStunTarget,
		);
	};

	const started = performance.now();
	let rawIp: string;
	try {
		if (customProbeFn) {
			rawIp = String(await customProbeFn(proxyStr, timeout)).trim();
		} else {
			rawIp = await probeExitIpViaProxy(proxyStr, timeout, urls, scheme);
		}
	} catch (error) {
		const elapsedMs = Math.round((performance.now() - started) * 10) / 10;
		let [code, diag, fix] = classifyProxyError(error, scheme, authenticated);
		let supportsS5: boolean | null = null;
		let supportsUdpVal: boolean | null = null;
		let supportsQuicVal: boolean | null = null;
		let recScheme: string | null = null;
		let recProxy: string | null = null;
		if (
			doSocks5Probe &&
			code === "tunnel_failed" &&
			(scheme === "http" || scheme === "https")
		) {
			const [s5Ok, udpOk, quicOk] = await invokeS5Probe();
			supportsS5 = Boolean(s5Ok);
			supportsUdpVal = Boolean(udpOk);
			supportsQuicVal = quicOk;
			if (supportsS5) {
				recScheme = "socks5";
				recProxy = redactProxyUrl(upgradeProxyScheme(proxy, "socks5"));
				const udpNote = supportsUdpVal ? " with UDP ASSOCIATE" : "";
				diag = `${diag} Endpoint responded to SOCKS5${udpNote} on the same port.`;
				fix =
					'Switch proxy scheme from http:// to socks5:// (e.g. upgradeProxyScheme(proxy, "socks5")).';
				if (probeStealth) failRecs = [fix];
			}
		}
		return makePreflightResult({
			ok: false,
			proxy: safeProxy,
			scheme,
			authenticated,
			latencyMs: elapsedMs,
			expectedCountry: expectedCc,
			supportsSocks5: supportsS5,
			supportsUdp: supportsUdpVal,
			supportsQuic: supportsQuicVal,
			recommendedScheme: recScheme,
			recommendedProxy: recProxy,
			targetOs: resolvedTargetOs,
			stealthScore: probeStealth ? 0 : null,
			stealthGrade: failGrade,
			recommendations: failRecs,
			errorCode: code,
			diagnosis: diag,
			remediation: fix,
		});
	}

	const latencyMs = Math.round((performance.now() - started) * 10) / 10;
	let estRttMs = estimateTunnelRttMs(latencyMs);
	const isV4 = validIPv4(rawIp);
	const isV6 = !isV4 && validIPv6(rawIp);
	if (!isV4 && !isV6) {
		return makePreflightResult({
			ok: false,
			proxy: safeProxy,
			scheme,
			authenticated,
			latencyMs,
			estimatedRttMs: estRttMs,
			expectedCountry: expectedCc,
			targetOs: resolvedTargetOs,
			stealthGrade: failGrade,
			recommendations: failRecs,
			errorCode: "invalid_exit_ip",
			diagnosis:
				"Proxy returned a non-IP response (possible captive portal or HTML error page).",
			remediation:
				"Verify the proxy allows HTTPS CONNECT / outbound traffic without intercepting responses.",
		});
	}

	const ipVersion: 4 | 6 = isV4 ? 4 : 6;
	const nonPublic = isNonPublicIp(rawIp);
	let netProfile = recommendNetworkProfile(latencyMs);

	if (nonPublic) {
		return makePreflightResult({
			ok: false,
			proxy: safeProxy,
			scheme,
			authenticated,
			latencyMs,
			estimatedRttMs: estRttMs,
			exitIp: rawIp,
			ipVersion,
			isPublicIp: false,
			nonPublicLeak: true,
			expectedCountry: expectedCc,
			networkProfile: netProfile,
			targetOs: resolvedTargetOs,
			stealthGrade: failGrade,
			recommendations: failRecs,
			errorCode: "non_public_ip",
			diagnosis: `Proxy resolved to non-public/CGNAT address '${rawIp}' (loopback/RFC1918/CGNAT/ULA).`,
			remediation:
				"Ensure the proxy routes traffic to a public internet egress IP rather than an internal or CGNAT interface.",
		});
	}

	let supportsSocks5Res: boolean | null = scheme === "socks5" ? true : null;
	let supportsUdpRes: boolean | null = null;
	let supportsQuicRes: boolean | null = null;
	let udpRttRes: number | null = null;
	if (doSocks5Probe) {
		const [s5Ok, udpOk, quicOk, udpRttVal] = await invokeS5Probe();
		supportsSocks5Res = scheme === "socks5" ? true : Boolean(s5Ok);
		supportsUdpRes = Boolean(udpOk);
		supportsQuicRes = supportsUdpRes
			? quicOk
			: effectiveStunTarget
				? false
				: null;
		if (supportsQuicRes === true && udpRttVal !== null && udpRttVal > 0) {
			udpRttRes = Math.round(udpRttVal * 100) / 100;
		}
	}
	const recSchemeRes = supportsSocks5Res === true ? "socks5" : scheme;
	const recProxyRes =
		recSchemeRes === "socks5" && scheme !== "socks5"
			? redactProxyUrl(upgradeProxyScheme(proxy, "socks5"))
			: safeProxy;

	let exitTcpOsRes: ExitTcpOs | null = null;
	let ja4tRes: string | null = null;
	let ja4tMismatchRes: boolean | null = null;
	let tcpRttRes: number | null = null;
	let tlsRttRes: number | null = null;
	let rttRatioRes: number | null = null;
	let serverProxySuspectedRes: boolean | null = null;
	let exitIpMismatchRes: boolean | null = null;
	let ipReputationRes: IpReputationResult | null = null;
	let stealthScoreRes: number | null = null;
	let stealthGradeRes: ProxyStealthGrade | null = null;
	let stealthRecs: string[] = [];

	if (probeStealth) {
		let telemetry: Record<string, any> | null = null;
		const customStealthUrl =
			options.stealthProbeUrl ?? options.stealth_probe_url;
		const effStealthUrl = customStealthUrl ?? DEFAULT_STEALTH_PROBE_URL;
		const customStealthFn = options.stealthProbeFn ?? options.stealth_probe_fn;
		try {
			if (customStealthFn) {
				telemetry = await customStealthFn(proxyStr, timeout);
			} else if (
				!customProbeFn &&
				!(customStealthUrl == null && suppressDefaultExternal)
			) {
				telemetry = await probeStealthTelemetryDefault(
					proxyStr,
					effStealthUrl,
					timeout,
					!(options as Record<string, unknown>)._isL3Tunnel,
				);
			}
		} catch {
			telemetry = null;
		}

		if (telemetry && typeof telemetry === "object") {
			[exitTcpOsRes, ja4tRes] = inferExitTcpOs(telemetry);
			const telIp = extractTelemetryExitIp(telemetry);
			if (telIp !== null) {
				exitIpMismatchRes = telIp !== rawIp;
			}
			const timingBlock = isPlainObject(telemetry.timing)
				? telemetry.timing
				: {};
			const rawSrvTcp =
				typeof timingBlock.tcp_min_rtt_ms === "number" &&
				Number.isFinite(timingBlock.tcp_min_rtt_ms) &&
				timingBlock.tcp_min_rtt_ms > 0
					? timingBlock.tcp_min_rtt_ms
					: timingBlock.tcp_handshake_rtt_ms;
			const rawSrvTls = timingBlock.tls_rtt_ms;
			if (
				typeof rawSrvTcp === "number" &&
				Number.isFinite(rawSrvTcp) &&
				rawSrvTcp > 0 &&
				typeof rawSrvTls === "number" &&
				Number.isFinite(rawSrvTls) &&
				rawSrvTls > 0
			) {
				tcpRttRes = Math.round(rawSrvTcp * 100) / 100;
				tlsRttRes = Math.round(rawSrvTls * 100) / 100;
			} else {
				const rawTcp =
					"tcp_rtt_ms" in telemetry ? telemetry.tcp_rtt_ms : telemetry.tcpRttMs;
				const rawTls =
					"tls_rtt_ms" in telemetry ? telemetry.tls_rtt_ms : telemetry.tlsRttMs;
				if (
					typeof rawTcp === "number" &&
					Number.isFinite(rawTcp) &&
					rawTcp > 0
				) {
					tcpRttRes = Math.round(rawTcp * 100) / 100;
				}
				if (
					typeof rawTls === "number" &&
					Number.isFinite(rawTls) &&
					rawTls > 0
				) {
					tlsRttRes = Math.round(rawTls * 100) / 100;
				}
			}
			if (tcpRttRes !== null && tlsRttRes !== null && tcpRttRes > 0) {
				rttRatioRes = Math.round((tlsRttRes / tcpRttRes) * 100) / 100;
			}
			if (typeof timingBlock.proxy_suspected === "boolean") {
				serverProxySuspectedRes = timingBlock.proxy_suspected;
			} else if (typeof telemetry.proxy_suspected === "boolean") {
				serverProxySuspectedRes = telemetry.proxy_suspected;
			} else if (typeof telemetry.proxySuspected === "boolean") {
				serverProxySuspectedRes = telemetry.proxySuspected;
			}
			const rawQuic = telemetry.supports_quic ?? telemetry.supportsQuic;
			if (supportsQuicRes === null && typeof rawQuic === "boolean") {
				supportsQuicRes = rawQuic;
			}
		} else {
			exitTcpOsRes = "unknown";
		}

		if (
			resolvedTargetOs &&
			(exitTcpOsRes === "windows" ||
				exitTcpOsRes === "macos" ||
				exitTcpOsRes === "linux")
		) {
			ja4tMismatchRes = exitTcpOsRes !== resolvedTargetOs;
		} else if (exitTcpOsRes === "unknown") {
			ja4tMismatchRes = null;
		}
	}

	if (udpRttRes !== null && udpRttRes > 0) {
		estRttMs = estimateTunnelRttMs(latencyMs, { singleRttMs: udpRttRes });
		netProfile = recommendNetworkProfile(udpRttRes, { coldTunnel: false });
	} else if (tlsRttRes !== null && tlsRttRes > 0) {
		estRttMs = estimateTunnelRttMs(latencyMs, { singleRttMs: tlsRttRes });
		netProfile = recommendNetworkProfile(tlsRttRes, { coldTunnel: false });
	}

	const probeIpIntel = Boolean(options.probeIpIntel ?? options.probe_ip_intel);
	const customIpIntelFn = options.ipIntelFn ?? options.ip_intel_fn;
	if (probeIpIntel) {
		try {
			if (customIpIntelFn) {
				const rawRep = await customIpIntelFn(rawIp, timeout);
				if (isPlainObject(rawRep)) {
					ipReputationRes = normalizeIpReputation(rawIp, rawRep);
				}
			} else if (
				!customProbeFn &&
				!isLoopbackUrl(customProbeUrl) &&
				!isDocIp(rawIp)
			) {
				ipReputationRes = await probeIpReputation(rawIp, {
					timeout: Math.min(timeout, 5.0),
					ipapiIsKey: options.ipapiIsKey ?? options.ipapi_is_key,
					spurToken: options.spurToken ?? options.spur_token,
					ipinfoToken: options.ipinfoToken ?? options.ipinfo_token,
					synthientKey: options.synthientKey ?? options.synthient_key,
					ip2proxyKey: options.ip2proxyKey ?? options.ip2proxy_key,
				});
			}
		} catch {
			ipReputationRes = null;
		}
	}

	let country: string | null = null;
	let timezone: string | null = null;
	let localeTag: string | null = null;
	let geoipAvail = false;
	const geoipDb = options.geoipDb ?? options.geoip_db;

	try {
		const mmdbReady =
			geoipDb !== undefined ||
			utilsDeps.getGeolocation !== getGeolocation ||
			(allowGeoip() && fs.existsSync(getMmdbPath()));
		if (mmdbReady) {
			const geo = await utilsDeps.getGeolocation(rawIp, geoipDb);
			geoipAvail = true;
			const region = geo?.locale?.region ? String(geo.locale.region) : "";
			const lang = geo?.locale?.language ? String(geo.locale.language) : "";
			country = region ? region.toUpperCase() : null;
			localeTag = lang && region ? `${lang}-${region}` : lang || null;
			timezone = geo?.timezone ? String(geo.timezone) : null;
		}
	} catch (error) {
		if (
			error instanceof UnknownIPLocation ||
			error instanceof UnknownTerritory ||
			error instanceof InvalidLocale
		) {
			geoipAvail = Boolean(allowGeoip() && fs.existsSync(getMmdbPath()));
		} else {
			geoipAvail = false;
		}
	}

	let countryMatch: boolean | null = null;
	if (expectedCc !== null && country !== null) {
		countryMatch = country === expectedCc;
		if (!countryMatch) {
			const mismatchFix = `Select a proxy exit node in ${expectedCc} or update expectedCountry.`;
			return makePreflightResult({
				ok: false,
				proxy: safeProxy,
				scheme,
				authenticated,
				latencyMs,
				estimatedRttMs: estRttMs,
				exitIp: rawIp,
				ipVersion,
				isPublicIp: true,
				nonPublicLeak: false,
				country,
				timezone,
				locale: localeTag,
				expectedCountry: expectedCc,
				countryMatch: false,
				geoipAvailable: geoipAvail,
				networkProfile: netProfile,
				supportsSocks5: supportsSocks5Res,
				supportsUdp: supportsUdpRes,
				supportsQuic: supportsQuicRes,
				udpRttMs: udpRttRes,
				recommendedScheme: recSchemeRes,
				recommendedProxy: recProxyRes,
				targetOs: resolvedTargetOs,
				exitTcpOs: exitTcpOsRes,
				ja4t: ja4tRes,
				ja4tMismatch: ja4tMismatchRes,
				tcpRttMs: tcpRttRes,
				tlsRttMs: tlsRttRes,
				rttRatio: rttRatioRes,
				serverProxySuspected: serverProxySuspectedRes,
				exitIpMismatch: exitIpMismatchRes,
				ipReputation: ipReputationRes,
				stealthScore: probeStealth ? 0 : null,
				stealthGrade: probeStealth ? "F" : null,
				recommendations: probeStealth ? [mismatchFix] : [],
				errorCode: "country_mismatch",
				diagnosis: `Proxy exits in ${country}, but expected country ${expectedCc}.`,
				remediation: mismatchFix,
			});
		}
	}

	if (probeStealth) {
		[stealthScoreRes, stealthGradeRes, stealthRecs] =
			computeProxyStealthScoreAndGrade({
				ok: true,
				scheme,
				supportsSocks5: supportsSocks5Res,
				supportsUdp: supportsUdpRes,
				supportsQuic: supportsQuicRes,
				targetOs: resolvedTargetOs,
				exitTcpOs: exitTcpOsRes,
				ja4tMismatch: ja4tMismatchRes,
				rttRatio: rttRatioRes,
				serverProxySuspected: serverProxySuspectedRes,
				exitIpMismatch: exitIpMismatchRes,
				estimatedRttMs: estRttMs,
				ipReputation: ipReputationRes,
			});
	}

	let placeNote =
		country && timezone
			? ` (${country}, ${timezone})`
			: country
				? ` (${country})`
				: "";
	if (expectedCc !== null && country === null) {
		placeNote += " [GeoIP DB unavailable; expectedCountry not verified]";
	}
	let upgradeNote = "";
	if (scheme !== "socks5" && supportsSocks5Res === true) {
		const udpSuffix = supportsUdpRes
			? " + UDP ASSOCIATE (WebRTC UDP ready)"
			: "";
		upgradeNote = `; dual-stack socks5://${udpSuffix} available`;
	}
	let stealthNote = "";
	if (stealthGradeRes !== null) {
		const ratioPart =
			rttRatioRes !== null ? `, RTT ratio ${rttRatioRes.toFixed(2)}` : "";
		const osPart = exitTcpOsRes ? `, exit TCP OS=${exitTcpOsRes}` : "";
		const scorePart =
			stealthScoreRes !== null ? ` (${stealthScoreRes}/100)` : "";
		stealthNote = ` [stealth grade ${stealthGradeRes}${scorePart}${osPart}${ratioPart}]`;
	}

	return makePreflightResult({
		ok: true,
		proxy: safeProxy,
		scheme,
		authenticated,
		latencyMs,
		estimatedRttMs: estRttMs,
		exitIp: rawIp,
		ipVersion,
		isPublicIp: true,
		nonPublicLeak: false,
		country,
		timezone,
		locale: localeTag,
		expectedCountry: expectedCc,
		countryMatch,
		geoipAvailable: geoipAvail,
		networkProfile: netProfile,
		supportsSocks5: supportsSocks5Res,
		supportsUdp: supportsUdpRes,
		supportsQuic: supportsQuicRes,
		udpRttMs: udpRttRes,
		recommendedScheme: recSchemeRes,
		recommendedProxy: recProxyRes,
		targetOs: resolvedTargetOs,
		exitTcpOs: exitTcpOsRes,
		ja4t: ja4tRes,
		ja4tMismatch: ja4tMismatchRes,
		tcpRttMs: tcpRttRes,
		tlsRttMs: tlsRttRes,
		rttRatio: rttRatioRes,
		serverProxySuspected: serverProxySuspectedRes,
		exitIpMismatch: exitIpMismatchRes,
		ipReputation: ipReputationRes,
		stealthScore: stealthScoreRes,
		stealthGrade: stealthGradeRes,
		recommendations: stealthRecs,
		errorCode: null,
		diagnosis: `Proxy healthy via ${rawIp}${placeNote} in ${latencyMs}ms (est. RTT ~${estRttMs}ms, recommended networkProfile='${netProfile}')${upgradeNote}${stealthNote}.`,
		remediation: stealthRecs[0] ?? null,
	});
}

export async function gradeProxyStealth(
	proxy: ProxyInput,
	options: Omit<PreflightProxyOptions, "probeStealth" | "probe_stealth"> = {},
): Promise<ProxyPreflightResult> {
	return preflightProxy(proxy, {
		...options,
		probeSocks5: true,
		probeStealth: true,
		probeIpIntel: options.probeIpIntel ?? options.probe_ip_intel ?? true,
	});
}

export const grade_proxy_stealth = gradeProxyStealth;
export const infer_exit_tcp_os = inferExitTcpOs;
export const probe_ip_reputation = probeIpReputation;

/**
 * Parse newline-separated proxy entries from a `.txt` list, ignoring blank
 * lines and `#` comments, and rewriting `host:port:user:pass` shorthand into
 * `http://user:pass@host:port` with percent-encoded credentials.
 */
export function parseProxyListText(text: string): string[] {
	const entries: string[] = [];
	for (const rawLine of text.split(/\r?\n/)) {
		const line = rawLine.trim();
		if (!line || line.startsWith("#")) continue;
		if (!line.includes("://") && !line.includes("@")) {
			const parts = line.split(":");
			if (parts.length === 4 && /^\d+$/.test(parts[1])) {
				const [host, port, user, pw] = parts;
				entries.push(
					`http://${encodeURIComponent(user)}:${encodeURIComponent(pw)}@${host}:${port}`,
				);
				continue;
			}
		}
		entries.push(line);
	}
	return entries;
}

export const parse_proxy_list_text = parseProxyListText;

// ---------------------------------------------------------------------------
// 4. Concurrent Proxy Pool Ranker (rankProxies / selectBestProxy)
// ---------------------------------------------------------------------------

export interface ProxyPoolEntry {
	rank: number;
	eligible: boolean;
	rejectReasons: string[];
	reject_reasons: string[];
	stealthScore: number;
	stealth_score: number;
	stealthGrade: ProxyStealthGrade;
	stealth_grade: ProxyStealthGrade;
	proxy: string;
	recommendedScheme: string;
	recommended_scheme: string;
	result: ProxyPreflightResult;
	/** Return the unredacted (and auto-upgraded if applicable) proxy input. */
	launchProxy: () => ProxyInput;
	/** snake_case alias of `launchProxy` for Python SDK parity. */
	launch_proxy: () => ProxyInput;
	/** Return a strictly redacted JSON-safe object (never includes credentials). */
	toJSON: () => Record<string, any>;
	/** snake_case alias of `toJSON` for Python SDK parity. */
	to_dict: () => Record<string, any>;
}

export interface RankProxiesOptions extends PreflightProxyOptions {
	minGrade?: ProxyStealthGrade;
	min_grade?: ProxyStealthGrade;
	requireQuic?: boolean;
	require_quic?: boolean;
	allowBroker?: boolean;
	allow_broker?: boolean;
	allowFlaggedIp?: boolean;
	allow_flagged_ip?: boolean;
	upgradeSocks5?: boolean;
	upgrade_socks5?: boolean;
	maxConcurrency?: number;
	max_concurrency?: number;
	top?: number | null;
}

function evaluatePoolEligibility(
	res: ProxyPreflightResult,
	opts: {
		minGrade: string;
		requireQuic: boolean;
		allowBroker: boolean;
		allowFlaggedIp: boolean;
	},
): string[] {
	const reasons: string[] = [];
	if (!res.ok) {
		reasons.push(res.errorCode ?? "probe_failed");
		return reasons;
	}
	const grade = res.stealthGrade ?? "F";
	const minRank = GRADE_RANK[opts.minGrade] ?? 2;
	if ((GRADE_RANK[grade] ?? 0) < minRank) {
		reasons.push(`grade_below_${opts.minGrade}`);
	}
	if (opts.requireQuic && res.supportsQuic !== true) {
		reasons.push("quic_unavailable");
	}
	const rep = res.ipReputation;
	if (rep) {
		if (!opts.allowBroker && rep.leased_broker_match) {
			reasons.push("leased_broker_subnet");
		}
		if (!opts.allowFlaggedIp) {
			const spurRisks = new Set(
				(rep.spur_risks ?? []).map((r) => r.toUpperCase()),
			);
			const hardFlag =
				rep.is_tor === true ||
				rep.is_abuser === true ||
				rep.is_proxy === true ||
				rep.is_relay === true ||
				rep.is_vpn === true ||
				rep.is_datacenter === true ||
				rep.is_compromised === true ||
				(rep.rpki_status ?? "").toLowerCase() === "invalid" ||
				Array.from(spurRisks).some((r) => HARD_SPUR_RISKS.has(r)) ||
				(rep.client_proxies ?? []).length > 0;
			if (hardFlag) reasons.push("flagged_ip");
		}
	}
	return reasons;
}

/**
 * Concurrently probe, filter, and rank a proxy array or `.txt` list path.
 * Returns entries sorted best-first with all proxy credentials redacted in
 * `toJSON()` and serialized output.
 */
export async function rankProxies(
	proxies: readonly ProxyInput[] | string,
	options: RankProxiesOptions = {},
): Promise<ProxyPoolEntry[]> {
	const normMinGrade = String(options.minGrade ?? options.min_grade ?? "B")
		.trim()
		.toUpperCase();
	if (!(normMinGrade in GRADE_RANK) || normMinGrade === "F") {
		throw new ValueError(
			`minGrade must be 'A+', 'A', 'B', or 'C', got '${String(options.minGrade ?? options.min_grade)}'`,
		);
	}
	const maxConcurrency = options.maxConcurrency ?? options.max_concurrency ?? 8;
	if (!Number.isInteger(maxConcurrency) || maxConcurrency < 1) {
		throw new ValueError(
			`maxConcurrency must be a positive integer, got ${String(maxConcurrency)}`,
		);
	}

	const items: ProxyInput[] =
		typeof proxies === "string"
			? parseProxyListText(fs.readFileSync(proxies, "utf8"))
			: [...proxies];
	if (items.length === 0) return [];

	const requireQuic = Boolean(options.requireQuic ?? options.require_quic);
	const allowBroker = Boolean(options.allowBroker ?? options.allow_broker);
	const allowFlaggedIp = Boolean(
		options.allowFlaggedIp ?? options.allow_flagged_ip,
	);
	const upgradeSocks5 =
		(options.upgradeSocks5 ?? options.upgrade_socks5) !== false;
	const top = options.top ?? null;

	const {
		minGrade: _mg1,
		min_grade: _mg2,
		requireQuic: _rq1,
		require_quic: _rq2,
		allowBroker: _ab1,
		allow_broker: _ab2,
		allowFlaggedIp: _af1,
		allow_flagged_ip: _af2,
		upgradeSocks5: _us1,
		upgrade_socks5: _us2,
		maxConcurrency: _mc1,
		max_concurrency: _mc2,
		top: _top,
		...gradeOpts
	} = options;

	const effStun = Boolean(
		gradeOpts.probeUdpStun ?? gradeOpts.probe_udp_stun ?? requireQuic,
	);
	const effStealth =
		(gradeOpts.probeStealth ?? gradeOpts.probe_stealth) !== false;
	const effIntel =
		(gradeOpts.probeIpIntel ?? gradeOpts.probe_ip_intel) !== false;
	const rawEntries: Array<{ idx: number; entry: ProxyPoolEntry }> = [];
	let cursor = 0;

	const worker = async (): Promise<void> => {
		while (true) {
			const idx = cursor++;
			if (idx >= items.length) return;
			const item = items[idx];
			const res = await preflightProxy(item, {
				...gradeOpts,
				probeSocks5: true,
				probeStealth: effStealth,
				probeIpIntel: effIntel,
				probeUdpStun: effStun,
			});
			let launchTarget: ProxyInput = item;
			let recScheme = res.recommendedScheme ?? res.scheme;
			let finalRes = res;
			const shouldUpgrade =
				upgradeSocks5 &&
				res.ok &&
				(res.scheme === "http" || res.scheme === "https") &&
				res.supportsSocks5 === true;
			if (shouldUpgrade) {
				try {
					launchTarget = upgradeProxyScheme(item, "socks5");
					recScheme = "socks5";
					const upgradedProxy = redactProxyUrl(launchTarget);
					const [newScore, newGrade, newRecs] =
						computeProxyStealthScoreAndGrade({
							ok: true,
							scheme: "socks5",
							supportsSocks5: true,
							supportsUdp: res.supportsUdp,
							supportsQuic: res.supportsQuic,
							targetOs: res.targetOs,
							exitTcpOs: res.exitTcpOs,
							ja4tMismatch: res.ja4tMismatch,
							rttRatio: res.rttRatio,
							serverProxySuspected: res.serverProxySuspected,
							exitIpMismatch: res.exitIpMismatch,
							estimatedRttMs: res.estimatedRttMs,
							ipReputation: res.ipReputation,
						});
					finalRes = makePreflightResult({
						ok: res.ok,
						proxy: upgradedProxy,
						scheme: "socks5",
						authenticated: res.authenticated,
						latencyMs: res.latencyMs,
						estimatedRttMs: res.estimatedRttMs,
						exitIp: res.exitIp,
						ipVersion: res.ipVersion,
						isPublicIp: res.isPublicIp,
						nonPublicLeak: res.nonPublicLeak,
						country: res.country,
						timezone: res.timezone,
						locale: res.locale,
						expectedCountry: res.expectedCountry,
						countryMatch: res.countryMatch,
						geoipAvailable: res.geoipAvailable,
						networkProfile: res.networkProfile,
						supportsSocks5: true,
						supportsUdp: res.supportsUdp,
						supportsQuic: res.supportsQuic,
						udpRttMs: res.udpRttMs,
						recommendedScheme: "socks5",
						recommendedProxy: upgradedProxy,
						targetOs: res.targetOs,
						exitTcpOs: res.exitTcpOs,
						ja4t: res.ja4t,
						ja4tMismatch: res.ja4tMismatch,
						tcpRttMs: res.tcpRttMs,
						tlsRttMs: res.tlsRttMs,
						rttRatio: res.rttRatio,
						serverProxySuspected: res.serverProxySuspected,
						exitIpMismatch: res.exitIpMismatch,
						ipReputation: res.ipReputation,
						stealthScore: newScore,
						stealthGrade: newGrade,
						recommendations: newRecs,
						tunnelBackend: res.tunnelBackend,
						isL3Tunnel: res.isL3Tunnel,
						errorCode: res.errorCode,
						diagnosis: res.diagnosis,
						remediation: newRecs[0] ?? null,
					});
				} catch {
					launchTarget = item;
				}
			} else if (!effStealth && res.ok && res.stealthScore === null) {
				const [newScore, newGrade, newRecs] = computeProxyStealthScoreAndGrade({
					ok: true,
					scheme: res.scheme,
					supportsSocks5: res.supportsSocks5,
					supportsUdp: res.supportsUdp,
					supportsQuic: res.supportsQuic,
					targetOs: res.targetOs,
					exitTcpOs: null,
					ja4tMismatch: null,
					rttRatio: null,
					serverProxySuspected: null,
					exitIpMismatch: null,
					estimatedRttMs: res.estimatedRttMs,
					ipReputation: res.ipReputation,
				});
				finalRes = makePreflightResult({
					ok: res.ok,
					proxy: res.proxy,
					scheme: res.scheme,
					authenticated: res.authenticated,
					latencyMs: res.latencyMs,
					estimatedRttMs: res.estimatedRttMs,
					exitIp: res.exitIp,
					ipVersion: res.ipVersion,
					isPublicIp: res.isPublicIp,
					nonPublicLeak: res.nonPublicLeak,
					country: res.country,
					timezone: res.timezone,
					locale: res.locale,
					expectedCountry: res.expectedCountry,
					countryMatch: res.countryMatch,
					geoipAvailable: res.geoipAvailable,
					networkProfile: res.networkProfile,
					supportsSocks5: res.supportsSocks5,
					supportsUdp: res.supportsUdp,
					supportsQuic: res.supportsQuic,
					udpRttMs: res.udpRttMs,
					recommendedScheme: res.recommendedScheme,
					recommendedProxy: res.recommendedProxy,
					targetOs: res.targetOs,
					exitTcpOs: null,
					ja4t: null,
					ja4tMismatch: null,
					tcpRttMs: null,
					tlsRttMs: null,
					rttRatio: null,
					serverProxySuspected: null,
					exitIpMismatch: null,
					ipReputation: res.ipReputation,
					stealthScore: newScore,
					stealthGrade: newGrade,
					recommendations: newRecs,
					tunnelBackend: res.tunnelBackend,
					isL3Tunnel: res.isL3Tunnel,
					errorCode: res.errorCode,
					diagnosis: res.diagnosis,
					remediation: newRecs[0] ?? null,
				});
			}
			const rejectReasons = evaluatePoolEligibility(finalRes, {
				minGrade: normMinGrade,
				requireQuic,
				allowBroker,
				allowFlaggedIp,
			});
			const stealthScore = finalRes.stealthScore ?? 0;
			const stealthGrade: ProxyStealthGrade = finalRes.stealthGrade ?? "F";
			const safeProxy = finalRes.proxy;
			const toDictObj = () => ({
				rank: entry.rank,
				eligible: entry.eligible,
				reject_reasons: [...entry.rejectReasons],
				stealth_score: entry.stealthScore,
				stealth_grade: entry.stealthGrade,
				proxy: entry.proxy,
				recommended_scheme: entry.recommendedScheme,
				result: entry.result,
			});
			const entry: ProxyPoolEntry = {
				rank: 0,
				eligible: rejectReasons.length === 0,
				rejectReasons,
				reject_reasons: rejectReasons,
				stealthScore,
				stealth_score: stealthScore,
				stealthGrade,
				stealth_grade: stealthGrade,
				proxy: safeProxy,
				recommendedScheme: recScheme,
				recommended_scheme: recScheme,
				result: finalRes,
				launchProxy: () => launchTarget,
				launch_proxy: () => launchTarget,
				toJSON: toDictObj,
				to_dict: toDictObj,
			};
			rawEntries.push({ idx, entry });
		}
	};

	const workers = Math.min(maxConcurrency, items.length);
	await Promise.all(Array.from({ length: workers }, () => worker()));

	rawEntries.sort((a, b) => {
		const ae = a.entry;
		const be = b.entry;
		if (ae.eligible !== be.eligible) return ae.eligible ? -1 : 1;
		if (ae.result.ok !== be.result.ok) return ae.result.ok ? -1 : 1;
		if (ae.stealthScore !== be.stealthScore) {
			return be.stealthScore - ae.stealthScore;
		}
		const aQuic = ae.result.supportsQuic === true ? 1 : 0;
		const bQuic = be.result.supportsQuic === true ? 1 : 0;
		if (aQuic !== bQuic) return bQuic - aQuic;
		const aUdp = ae.result.supportsUdp === true ? 1 : 0;
		const bUdp = be.result.supportsUdp === true ? 1 : 0;
		if (aUdp !== bUdp) return bUdp - aUdp;
		const aRtt = ae.result.estimatedRttMs ?? 999_999;
		const bRtt = be.result.estimatedRttMs ?? 999_999;
		if (aRtt !== bRtt) return aRtt - bRtt;
		return a.idx - b.idx;
	});

	const ranked = rawEntries.map(({ entry }, pos) => {
		entry.rank = pos + 1;
		return entry;
	});
	if (top !== null) {
		return ranked.slice(0, Math.max(0, Math.trunc(top)));
	}
	return ranked;
}

export const rank_proxies = rankProxies;

/**
 * Return the highest-ranked eligible `ProxyPoolEntry`, or `null` when no
 * candidate meets the minimum grade / policy constraints.
 */
export async function selectBestProxy(
	proxies: readonly ProxyInput[] | string,
	options: RankProxiesOptions = {},
): Promise<ProxyPoolEntry | null> {
	const ranked = await rankProxies(proxies, options);
	return ranked.find((e) => e.eligible) ?? null;
}

export const select_best_proxy = selectBestProxy;
