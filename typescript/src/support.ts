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
	createHmac,
	pbkdf2Sync,
	randomBytes,
	timingSafeEqual,
} from "node:crypto";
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
}

export interface ProxyPreflightResult {
	ok: boolean;
	proxy: string;
	scheme: string;
	authenticated: boolean;
	latencyMs: number | null;
	latency_ms: number | null;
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
	errorCode?: string | null;
	diagnosis: string;
	remediation?: string | null;
}): ProxyPreflightResult {
	const latencyMs = fields.latencyMs ?? null;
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
	const errorCode = fields.errorCode ?? null;
	const remediation = fields.remediation ?? null;

	return {
		ok: fields.ok,
		proxy: fields.proxy,
		scheme: fields.scheme,
		authenticated: fields.authenticated,
		latencyMs,
		latency_ms: latencyMs,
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
		errorCode,
		error_code: errorCode,
		diagnosis: fields.diagnosis,
		remediation,
	};
}

/** Map measured proxy round-trip latency (ms) to the matching `network_profile`. */
export function recommendNetworkProfile(
	latencyMs: number,
): NetworkProfileRecommendation {
	if (latencyMs < 80) return "broadband";
	if (latencyMs < 160) return "5g";
	if (latencyMs < 450) return "4g";
	if (latencyMs < 1000) return "3g";
	return "2g";
}

/** Format `proxy` as a safe URL string with credentials replaced by `[REDACTED]`. */
export function redactProxyUrl(proxy?: ProxyInput | null): string {
	if (!proxy) return "";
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

	const rawExpected = options.expectedCountry ?? options.expected_country;
	const expectedCc =
		typeof rawExpected === "string" && rawExpected.trim()
			? rawExpected.trim().toUpperCase()
			: null;
	const safeProxy = redactProxyUrl(proxy);

	if (!proxy || (typeof proxy === "string" && !proxy.trim())) {
		return makePreflightResult({
			ok: false,
			proxy: "",
			scheme: "",
			authenticated: false,
			expectedCountry: expectedCc,
			errorCode: "invalid_proxy",
			diagnosis: "Proxy configuration is empty.",
			remediation:
				'Pass a proxy URL such as "socks5://user:pass@host:1080" or "http://user:pass@host:8080".',
		});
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
			errorCode: "invalid_proxy",
			diagnosis: "Proxy URL could not be parsed.",
			remediation: "Specify a valid scheme://host:port proxy URL.",
		});
	}

	let scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
	if (scheme === "socks5h") scheme = "socks5";
	if (scheme !== "http" && scheme !== "https" && scheme !== "socks5") {
		return makePreflightResult({
			ok: false,
			proxy: safeProxy,
			scheme,
			authenticated,
			expectedCountry: expectedCc,
			errorCode: "invalid_proxy",
			diagnosis: `Unsupported proxy scheme '${scheme}://'.`,
			remediation: "Use http://, https://, or socks5:// (or socks5h://).",
		});
	}
	if (!parsed.hostname) {
		return makePreflightResult({
			ok: false,
			proxy: safeProxy,
			scheme,
			authenticated,
			expectedCountry: expectedCc,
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
			errorCode: "invalid_proxy",
			diagnosis: `Could not build proxy URL: ${error}`,
			remediation: "Check proxy server, username, and password formatting.",
		});
	}

	const customProbeUrl = options.probeUrl ?? options.probe_url;
	const urls = customProbeUrl ? [customProbeUrl] : DEFAULT_PROXY_PROBE_URLS;
	const customProbeFn = options.probeFn ?? options.probe_fn;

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
		const [code, diag, fix] = classifyProxyError(error, scheme, authenticated);
		return makePreflightResult({
			ok: false,
			proxy: safeProxy,
			scheme,
			authenticated,
			latencyMs: elapsedMs,
			expectedCountry: expectedCc,
			errorCode: code,
			diagnosis: diag,
			remediation: fix,
		});
	}

	const latencyMs = Math.round((performance.now() - started) * 10) / 10;
	const isV4 = validIPv4(rawIp);
	const isV6 = !isV4 && validIPv6(rawIp);
	if (!isV4 && !isV6) {
		return makePreflightResult({
			ok: false,
			proxy: safeProxy,
			scheme,
			authenticated,
			latencyMs,
			expectedCountry: expectedCc,
			errorCode: "invalid_exit_ip",
			diagnosis:
				"Proxy returned a non-IP response (possible captive portal or HTML error page).",
			remediation:
				"Verify the proxy allows HTTPS CONNECT / outbound traffic without intercepting responses.",
		});
	}

	const ipVersion: 4 | 6 = isV4 ? 4 : 6;
	const nonPublic = isNonPublicIp(rawIp);
	const netProfile = recommendNetworkProfile(latencyMs);

	if (nonPublic) {
		return makePreflightResult({
			ok: false,
			proxy: safeProxy,
			scheme,
			authenticated,
			latencyMs,
			exitIp: rawIp,
			ipVersion,
			isPublicIp: false,
			nonPublicLeak: true,
			expectedCountry: expectedCc,
			networkProfile: netProfile,
			errorCode: "non_public_ip",
			diagnosis: `Proxy resolved to non-public/CGNAT address '${rawIp}' (loopback/RFC1918/CGNAT/ULA).`,
			remediation:
				"Ensure the proxy routes traffic to a public internet egress IP rather than an internal or CGNAT interface.",
		});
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
			return makePreflightResult({
				ok: false,
				proxy: safeProxy,
				scheme,
				authenticated,
				latencyMs,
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
				errorCode: "country_mismatch",
				diagnosis: `Proxy exits in ${country}, but expected country ${expectedCc}.`,
				remediation: `Select a proxy exit node in ${expectedCc} or update expectedCountry.`,
			});
		}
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

	return makePreflightResult({
		ok: true,
		proxy: safeProxy,
		scheme,
		authenticated,
		latencyMs,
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
		errorCode: null,
		diagnosis: `Proxy healthy via ${rawIp}${placeNote} in ${latencyMs}ms (recommended networkProfile='${netProfile}').`,
		remediation: null,
	});
}
