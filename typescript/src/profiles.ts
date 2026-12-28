/**
 * Persistent anti-detect browser profile management with cross-process locking.
 * TypeScript twin of `python/src/crimson/profiles.py`.
 *
 * Stores named profiles on disk (`<INSTALL_DIR>/profiles/<profile_id>/` by
 * default, or a custom `profilesDir`), pairing:
 * - `profile.json` — pinned machine identity (`os`, `screen`, `window`,
 *   `locale`, `webgl_config`, `network_profile`, drawn `fingerprint`, pinned
 *   `identity` snapshot, optional encrypted `session_state`, pinned `config`
 *   keys), default `proxy`, `tags`, `notes`, and timestamps so reopening
 *   `"acc-01"` across restarts keeps one coherent machine identity.
 * - `user_data/` — Chromium persistent profile directory passed with
 *   `persistent_context: true` (persisting cookies, IndexedDB, localStorage,
 *   and HTTP cache, avoiding ephemeral incognito detection).
 * - `profile.lock` — exclusive cross-process + in-process lock recording
 *   `{ pid, host, acquired_at }` with dead-process recovery.
 */

import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { deflateRawSync, inflateRawSync } from "node:zlib";
import type { Browser, BrowserContext } from "playwright-core";
import * as clienthints from "./clienthints.js";
import { nonChromeUaToken, retargetUserAgent } from "./clienthints.js";
import * as coherence from "./coherence.js";
import { FileNotFoundError, ValueError } from "./exceptions.js";
import {
	fingerprintOs,
	fromFpgen,
	OS_KEYS,
	OS_NAMES,
	Screen,
	type ScreenBounds,
} from "./fingerprints.js";
import { INSTALL_DIR, OS_NAME } from "./paths.js";
import { isPlainObject, stripDangerousKeys } from "./pycompat.js";
import {
	decryptSessionState,
	ENCRYPTED_SESSION_FORMAT,
	encryptSessionState,
	exportIdentity,
	exportSession,
	IDENTITY_SNAPSHOT_FORMAT,
	type ImportSessionResult,
	importIdentity,
	importSession,
	SESSION_STATE_FORMAT,
} from "./support.js";
import {
	Crimson,
	type NewBrowserOptions,
	NewContext,
	type NewContextOptions,
} from "./sync_api.js";
import {
	checkValidOs,
	drawFingerprint,
	NETWORK_PROFILE_PRESETS,
	type ProxyInput,
	parseWebglConfigInput,
	type ScreenConstraint,
	utilsDeps,
	type WebglConfigInput,
} from "./utils.js";

const SCHEMA_VERSION = 1;
export const PROFILE_ARCHIVE_FORMAT = "crimson-profile-archive-v1" as const;
const PROFILE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const WINDOWS_RESERVED_NAMES = new Set([
	"CON",
	"PRN",
	"AUX",
	"NUL",
	...Array.from({ length: 9 }, (_, i) => `COM${i + 1}`),
	...Array.from({ length: 9 }, (_, i) => `LPT${i + 1}`),
	...["COM", "LPT"].flatMap((prefix) =>
		[..."\u00b9\u00b2\u00b3"].map((digit) => prefix + digit),
	),
]);
const TRANSIENT_USER_DATA_FILES = new Set([
	"SingletonLock",
	"SingletonCookie",
	"SingletonSocket",
	"lockfile",
	"LOCK",
]);

// In-process registry so concurrent async tasks in the same PID cannot open
// the same profile simultaneously even though process.kill(pid, 0) succeeds.
const activeLocks = new Map<string, string>();

const asyncDispose: symbol | undefined = (Symbol as any).asyncDispose;

export interface ProfileLockMetadata {
	pid: number;
	host: string;
	acquired_at: string;
	token?: string;
}

export class ProfileLockedError extends Error {
	readonly profileId: string;
	readonly lockPath: string;
	readonly ownerPid: number | null;
	readonly ownerHost: string | null;
	readonly acquiredAt: string | null;

	constructor(
		profileId: string,
		lockPath: string,
		details: {
			ownerPid?: number | null;
			ownerHost?: string | null;
			acquiredAt?: string | null;
			message?: string;
		} = {},
	) {
		const ownerPid = details.ownerPid ?? null;
		const ownerHost = details.ownerHost ?? null;
		const acquiredAt = details.acquiredAt ?? null;
		const parts: string[] = [];
		if (ownerPid !== null) parts.push(`pid=${ownerPid}`);
		if (ownerHost) parts.push(`host=${ownerHost}`);
		if (acquiredAt) parts.push(`acquired_at=${acquiredAt}`);
		const suffix = parts.length ? ` (${parts.join(", ")})` : "";
		super(
			details.message ??
				`Profile '${profileId}' is already locked${suffix}: ${lockPath}`,
		);
		this.name = "ProfileLockedError";
		this.profileId = profileId;
		this.lockPath = lockPath;
		this.ownerPid = ownerPid;
		this.ownerHost = ownerHost;
		this.acquiredAt = acquiredAt;
	}
}

export interface SerializedScreenBounds {
	min_width: number | null;
	max_width: number | null;
	min_height: number | null;
	max_height: number | null;
}

export interface ProfileData {
	schema_version: number;
	profile_id: string;
	name?: string;
	os: string | null;
	screen: SerializedScreenBounds | null;
	window: [number, number] | null;
	locale: string | string[] | null;
	proxy: ProxyInput | null;
	webgl_config?: [string, string] | string | null;
	network_profile?: string | null;
	fingerprint: Record<string, any> | null;
	identity?: Record<string, any> | null;
	session_state?: Record<string, any> | null;
	config: Record<string, any>;
	tags: string[];
	notes: string;
	created_at: string;
	last_used_at: string | null;
}

export interface ProfileCreateOptions {
	os?: string | null;
	screen?: ScreenConstraint | null;
	window?: [number, number] | null;
	locale?: string | string[] | null;
	proxy?: ProxyInput | null;
	networkProfile?: string | null;
	network_profile?: string | null;
	fingerprint?: Record<string, any> | null;
	identity?: Record<string, any> | string | Buffer | Uint8Array | null;
	sessionState?: Record<string, any> | string | Buffer | Uint8Array | null;
	session_state?: Record<string, any> | string | Buffer | Uint8Array | null;
	sessionPassphrase?: string;
	session_passphrase?: string;
	config?: Record<string, any> | null;
	webglConfig?: WebglConfigInput | null;
	webgl_config?: WebglConfigInput | null;
	rotateIdentity?: boolean | null;
	rotate_identity?: boolean | null;
	canvasNoise?: boolean | null;
	canvas_noise?: boolean | null;
	cpu?: Record<string, string> | null;
	tags?: string[];
	notes?: string;
	overwrite?: boolean;
}

export interface ProfileUpdateOptions {
	proxy?: ProxyInput | null;
	webglConfig?: WebglConfigInput | null;
	webgl_config?: WebglConfigInput | null;
	networkProfile?: string | null;
	network_profile?: string | null;
	tags?: string[];
	notes?: string;
	locale?: string | string[] | null;
	config?: Record<string, any>;
	sessionState?: Record<string, any> | string | Buffer | Uint8Array | null;
	session_state?: Record<string, any> | string | Buffer | Uint8Array | null;
	sessionPassphrase?: string;
	session_passphrase?: string;
}

export interface ProfileLaunchOptions extends NewBrowserOptions {
	/** Injectable launcher for testing or custom wrappers (defaults to `Crimson`). */
	launcher?: (options: NewBrowserOptions) => Promise<BrowserContext>;
	sessionPassphrase?: string;
	session_passphrase?: string;
}

export interface ProfileOpenContextOptions extends NewContextOptions {
	sessionPassphrase?: string;
	session_passphrase?: string;
	newContextFn?: (
		browser: Browser,
		options?: NewContextOptions,
	) => Promise<BrowserContext>;
	new_context_fn?: (
		browser: Browser,
		options?: NewContextOptions,
	) => Promise<BrowserContext>;
}

export interface ProfileCloneOptions {
	proxy?: ProxyInput | null;
	tags?: string[];
	notes?: string;
	includeUserData?: boolean;
	include_user_data?: boolean;
	regenerateFingerprint?: boolean;
	regenerate_fingerprint?: boolean;
}

export interface ProfileExportOptions {
	includeUserData?: boolean;
	include_user_data?: boolean;
	passphrase?: string;
}

export interface ProfileImportOptions {
	profileId?: string | null;
	profile_id?: string | null;
	overwrite?: boolean;
	passphrase?: string;
}

export interface PortableProfileBundle {
	schema_version: number;
	format: typeof PROFILE_ARCHIVE_FORMAT;
	exported_at: string;
	profile: ProfileData;
	identity: Record<string, any> | null;
	session_state: Record<string, any> | null;
}

export type FingerprintDrawFn = (
	os: string | readonly string[] | null | undefined,
	screen: Screen | null | undefined,
	window: readonly [number, number] | null | undefined,
	webglConfig: readonly [string, string] | null | undefined,
	language?: string,
	cpu?: Record<string, string> | null,
) => Promise<Record<string, any>> | Record<string, any>;

export interface ProfileManagerOptions {
	profilesDir?: string;
	profiles_dir?: string;
	fingerprintFn?: FingerprintDrawFn;
	fingerprint_fn?: FingerprintDrawFn;
}

function utcNowIso(): string {
	return new Date().toISOString();
}

function deepClone<T>(value: T): T {
	return value === undefined ? value : structuredClone(value);
}

function canonicalKey(filePath: string): string {
	const resolved = path.resolve(filePath);
	return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

/** Validate a profile identifier against path traversal and reserved OS names. */
export function validateProfileId(profileId: string): string {
	if (typeof profileId !== "string") {
		throw new ValueError(`profileId must be a string, got ${typeof profileId}`);
	}
	if (
		!profileId ||
		profileId === "." ||
		profileId === ".." ||
		profileId.endsWith(".") ||
		profileId.includes("/") ||
		profileId.includes("\\") ||
		profileId.includes("\0") ||
		!PROFILE_ID_RE.test(profileId)
	) {
		throw new ValueError(
			`Invalid profileId '${profileId}': must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ with no path separators or traversal segments.`,
		);
	}
	const stem = profileId.split(".", 1)[0].toUpperCase();
	if (WINDOWS_RESERVED_NAMES.has(stem)) {
		throw new ValueError(
			`Invalid profileId '${profileId}': reserved OS filename.`,
		);
	}
	return profileId;
}

function resolveProfileDir(profilesDir: string, profileId: string): string {
	validateProfileId(profileId);
	const root = path.resolve(profilesDir);
	const candidate = path.resolve(root, profileId);
	if (fs.lstatSync(candidate, { throwIfNoEntry: false })?.isSymbolicLink()) {
		throw new ValueError("Profile directory must not be a symbolic link");
	}
	if (
		path.dirname(candidate) !== root ||
		path.basename(candidate) !== profileId
	) {
		throw new ValueError(
			`Invalid profileId '${profileId}': resolves outside profilesDir.`,
		);
	}
	return candidate;
}

function isPidAlive(pid: number): boolean {
	if (!Number.isInteger(pid) || pid <= 0) return false;
	try {
		process.kill(pid, 0);
		return true;
	} catch (error: any) {
		if (error?.code === "EPERM") return true;
		return false;
	}
}

function readLockMetadata(lockPath: string): ProfileLockMetadata | null {
	try {
		const raw = fs.readFileSync(lockPath, "utf8").trim();
		if (!raw) return null;
		const parsed = JSON.parse(raw);
		if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
			return null;
		}
		return parsed as ProfileLockMetadata;
	} catch {
		return null;
	}
}

function isLockStale(
	meta: ProfileLockMetadata | null,
	lockPath: string,
): boolean {
	if (!meta) {
		try {
			const ageMs = Date.now() - fs.statSync(lockPath).mtimeMs;
			return ageMs >= 500;
		} catch {
			return true;
		}
	}
	const localHost = os.hostname();
	if (meta.host && meta.host !== localHost) return false;
	if (!Number.isInteger(meta.pid) || meta.pid <= 0) return true;
	return !isPidAlive(meta.pid);
}

const MAX_ARCHIVE_JSON_BYTES = 16 * 1024 * 1024;
const MAX_ZIP_ENTRIES = 10_000;
const MAX_ZIP_ENTRY_BYTES = 64 * 1024 * 1024;
const MAX_ZIP_TOTAL_BYTES = 256 * 1024 * 1024;
const MAX_ZIP_PROFILE_JSON_BYTES = 16 * 1024 * 1024;
const MAX_ZIP_COMPRESSION_RATIO = 100;
const GPU_CONFIG_PREFIXES = ["webGl:", "webGl2:", "webGpu:"];
const OS_CONFIG_KEYS = new Set([
	"navigator.userAgent",
	"navigator.platform",
	"fonts",
	"voices",
]);

function stripStaleConfigKeys(
	cfg: Record<string, any>,
	stripGpu: boolean,
	stripOs: boolean,
): void {
	if (!stripGpu && !stripOs) return;
	for (const key of Object.keys(cfg)) {
		if (stripGpu && GPU_CONFIG_PREFIXES.some((p) => key.startsWith(p))) {
			delete cfg[key];
		} else if (
			stripOs &&
			(OS_CONFIG_KEYS.has(key) || key.startsWith("userAgentData."))
		) {
			delete cfg[key];
		}
	}
}

function swapDirAtomic(stagingDir: string, targetDir: string): void {
	let backupDir: string | null = null;
	let targetExists = false;
	try {
		const st = fs.lstatSync(targetDir);
		if (st.isSymbolicLink()) {
			throw new ValueError(
				`Refusing to overwrite symlink profile directory: ${targetDir}`,
			);
		}
		targetExists = true;
	} catch (err) {
		if (err instanceof ValueError) throw err;
	}
	if (targetExists) {
		backupDir = path.join(
			path.dirname(targetDir),
			`.backup-${path.basename(targetDir)}-${randomBytes(4).toString("hex")}`,
		);
		fs.renameSync(targetDir, backupDir);
	}
	try {
		fs.renameSync(stagingDir, targetDir);
	} catch (err) {
		if (backupDir && fs.existsSync(backupDir) && !fs.existsSync(targetDir)) {
			fs.renameSync(backupDir, targetDir);
		}
		throw err;
	}
	if (backupDir) {
		fs.rmSync(backupDir, { recursive: true, force: true });
	}
}

function atomicWriteJson(filePath: string, payload: unknown): void {
	const dir = path.dirname(filePath);
	fs.mkdirSync(dir, { recursive: true });
	const tmpPath = path.join(
		dir,
		`.${path.basename(filePath)}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`,
	);
	try {
		fs.writeFileSync(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, {
			encoding: "utf8",
			mode: 0o600,
		});
		fs.renameSync(tmpPath, filePath);
	} catch (error) {
		try {
			fs.rmSync(tmpPath, { force: true });
		} catch {
			// Ignore cleanup failures.
		}
		throw error;
	}
}

function serializeScreen(
	screen: ScreenConstraint | SerializedScreenBounds | null | undefined,
): SerializedScreenBounds | null {
	if (screen === undefined || screen === null) return null;
	if (screen instanceof Screen) {
		return {
			min_width: screen.minWidth,
			max_width: screen.maxWidth,
			min_height: screen.minHeight,
			max_height: screen.maxHeight,
		};
	}
	const raw = screen as Record<string, number | null | undefined>;
	return {
		min_width: raw.min_width ?? raw.minWidth ?? null,
		max_width: raw.max_width ?? raw.maxWidth ?? null,
		min_height: raw.min_height ?? raw.minHeight ?? null,
		max_height: raw.max_height ?? raw.maxHeight ?? null,
	};
}

function deserializeScreen(
	data: SerializedScreenBounds | null | undefined,
): Screen | null {
	if (!data) return null;
	const bounds: ScreenBounds = {
		minWidth: data.min_width,
		maxWidth: data.max_width,
		minHeight: data.min_height,
		maxHeight: data.max_height,
	};
	return new Screen(bounds);
}

function normalizeWindow(
	window: readonly [number, number] | number[] | null | undefined,
): [number, number] | null {
	if (window === undefined || window === null) return null;
	if (!Array.isArray(window) || window.length !== 2) {
		throw new ValueError(
			`window must be a [width, height] pair, got ${String(window)}`,
		);
	}
	const w = Math.trunc(Number(window[0]));
	const h = Math.trunc(Number(window[1]));
	if (!Number.isFinite(w) || !Number.isFinite(h) || w <= 0 || h <= 0) {
		throw new ValueError(
			`window dimensions must be positive, got [${window[0]}, ${window[1]}]`,
		);
	}
	return [w, h];
}

function normalizeWebglMetadata(
	webglConfig: WebglConfigInput | readonly string[] | null | undefined,
): [string, string] | string | null {
	if (webglConfig === undefined || webglConfig === null) return null;
	if (typeof webglConfig === "string") {
		parseWebglConfigInput(webglConfig);
		return webglConfig.trim().toLowerCase();
	}
	if (Array.isArray(webglConfig) && webglConfig.length === 2) {
		const pair: [string, string] = [
			String(webglConfig[0]),
			String(webglConfig[1]),
		];
		parseWebglConfigInput(pair);
		return pair;
	}
	throw new ValueError(
		`webgl_config=${String(webglConfig)}: expected (vendor, renderer) tuple or one of 'random', 'nvidia', 'amd', 'intel', 'apple'`,
	);
}

function normalizeNetworkProfile(
	networkProfile: string | null | undefined,
): string | null {
	if (networkProfile === undefined || networkProfile === null) return null;
	const cleaned = String(networkProfile).trim().toLowerCase();
	if (!cleaned) return null;
	if (cleaned !== "auto" && !Object.hasOwn(NETWORK_PROFILE_PRESETS, cleaned)) {
		throw new ValueError(
			`network_profile='${networkProfile}': expected 'auto' or one of ${Object.keys(NETWORK_PROFILE_PRESETS).sort().join(", ")}`,
		);
	}
	return cleaned;
}

function prepareSessionState(
	sessionState:
		| Record<string, any>
		| string
		| Buffer
		| Uint8Array
		| null
		| undefined,
	passphrase?: string,
): Record<string, any> | null {
	if (sessionState === undefined || sessionState === null) return null;
	let parsed: unknown;
	if (Buffer.isBuffer(sessionState) || sessionState instanceof Uint8Array) {
		parsed = JSON.parse(Buffer.from(sessionState).toString("utf8"));
	} else if (typeof sessionState === "string") {
		const stripped = sessionState.trim();
		if (stripped.startsWith("{")) {
			parsed = JSON.parse(stripped);
		} else if (
			fs.existsSync(sessionState) &&
			fs.statSync(sessionState).isFile()
		) {
			parsed = JSON.parse(fs.readFileSync(sessionState, "utf8"));
		} else {
			throw new ValueError(
				"sessionState string is neither JSON nor an existing file path",
			);
		}
	} else if (isPlainObject(sessionState)) {
		parsed = deepClone(sessionState);
	} else {
		throw new TypeError(
			`sessionState must be an object, JSON string/Buffer, or file path, got ${typeof sessionState}`,
		);
	}

	if (!isPlainObject(parsed)) {
		throw new ValueError("sessionState must decode to a JSON object");
	}
	let record = parsed as Record<string, any>;
	if (record.encrypted || record.format === ENCRYPTED_SESSION_FORMAT) {
		if (passphrase !== undefined) {
			decryptSessionState(record, passphrase);
		}
		return record;
	}
	if (!("format" in record)) {
		record = {
			schema_version: 1,
			format: SESSION_STATE_FORMAT,
			exported_at: utcNowIso(),
			cookies: Array.isArray(record.cookies) ? [...record.cookies] : [],
			origins: Array.isArray(record.origins) ? [...record.origins] : [],
		};
	}
	if (passphrase !== undefined) {
		return encryptSessionState(record, passphrase);
	}
	return record;
}

function buildPersonaSnapshotFromFp(params: {
	resolvedOs: string;
	fingerprint: Record<string, any> | null;
	pinnedConfig: Record<string, any>;
	rotateIdentity: boolean;
}): Record<string, any> | null {
	const osKey = (OS_KEYS[params.resolvedOs] ?? OS_NAME) as clienthints.OsKey;
	const cfg: Record<string, any> = {};
	if (params.fingerprint && isPlainObject(params.fingerprint)) {
		Object.assign(cfg, fromFpgen(params.fingerprint, 158, true));
	}
	if (!("navigator.userAgent" in cfg)) {
		cfg["navigator.userAgent"] = clienthints.buildUserAgent({
			milestone: 158,
			fullVersion: "158.0.0.0",
			os: osKey,
		});
	}
	if (!("navigator.platform" in cfg)) {
		cfg["navigator.platform"] = clienthints.NAV_PLATFORM[osKey];
	}
	clienthints.fillClientHints(cfg, osKey, "158.0.0.0");
	Object.assign(cfg, deepClone(params.pinnedConfig));
	coherence.apply(cfg, osKey, new Set(Object.keys(params.pinnedConfig)));
	try {
		const snap = exportIdentity(cfg) as Record<string, any>;
		snap.os = params.resolvedOs;
		if (params.rotateIdentity) {
			snap.rotate_identity = true;
		}
		return snap;
	} catch {
		return null;
	}
}

// ---- Minimal pure-Node standard ZIP archive reader & writer ----------------

const CRC_TABLE = (() => {
	const table = new Uint32Array(256);
	for (let i = 0; i < 256; i++) {
		let c = i;
		for (let j = 0; j < 8; j++) {
			c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
		}
		table[i] = c >>> 0;
	}
	return table;
})();

function crc32(data: Buffer): number {
	let crc = 0xffffffff;
	for (let i = 0; i < data.length; i++) {
		crc = CRC_TABLE[(crc ^ data[i]) & 0xff] ^ (crc >>> 8);
	}
	return (crc ^ 0xffffffff) >>> 0;
}

interface ZipEntryInput {
	name: string;
	data: Buffer;
}

interface ZipEntryDecoded {
	name: string;
	isDirectory: boolean;
	isSymlink: boolean;
	data: Buffer;
}

function createZipBuffer(entries: readonly ZipEntryInput[]): Buffer {
	const localParts: Buffer[] = [];
	const centralParts: Buffer[] = [];
	let offset = 0;

	for (const entry of entries) {
		const nameBuf = Buffer.from(entry.name, "utf8");
		const uncompressed = entry.data;
		const compressed = deflateRawSync(uncompressed);
		const checksum = crc32(uncompressed);

		const localHeader = Buffer.alloc(30);
		localHeader.writeUInt32LE(0x04034b50, 0);
		localHeader.writeUInt16LE(20, 4); // version needed
		localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
		localHeader.writeUInt16LE(8, 8); // DEFLATE
		localHeader.writeUInt16LE(0, 10);
		localHeader.writeUInt16LE(0, 12);
		localHeader.writeUInt32LE(checksum, 14);
		localHeader.writeUInt32LE(compressed.length, 18);
		localHeader.writeUInt32LE(uncompressed.length, 22);
		localHeader.writeUInt16LE(nameBuf.length, 26);
		localHeader.writeUInt16LE(0, 28);

		localParts.push(localHeader, nameBuf, compressed);

		const centralHeader = Buffer.alloc(46);
		centralHeader.writeUInt32LE(0x02014b50, 0);
		centralHeader.writeUInt16LE((3 << 8) | 20, 4); // UNIX + v2.0
		centralHeader.writeUInt16LE(20, 6);
		centralHeader.writeUInt16LE(0x0800, 8);
		centralHeader.writeUInt16LE(8, 10);
		centralHeader.writeUInt16LE(0, 12);
		centralHeader.writeUInt16LE(0, 14);
		centralHeader.writeUInt32LE(checksum, 16);
		centralHeader.writeUInt32LE(compressed.length, 20);
		centralHeader.writeUInt32LE(uncompressed.length, 24);
		centralHeader.writeUInt16LE(nameBuf.length, 28);
		centralHeader.writeUInt16LE(0, 30);
		centralHeader.writeUInt16LE(0, 32);
		centralHeader.writeUInt16LE(0, 34);
		centralHeader.writeUInt16LE(0, 36);
		centralHeader.writeUInt32LE((0o100644 << 16) >>> 0, 38);
		centralHeader.writeUInt32LE(offset, 42);

		centralParts.push(centralHeader, nameBuf);
		offset += localHeader.length + nameBuf.length + compressed.length;
	}

	const centralDirSize = centralParts.reduce((acc, b) => acc + b.length, 0);
	const eocd = Buffer.alloc(22);
	eocd.writeUInt32LE(0x06054b50, 0);
	eocd.writeUInt16LE(0, 4);
	eocd.writeUInt16LE(0, 6);
	eocd.writeUInt16LE(entries.length, 8);
	eocd.writeUInt16LE(entries.length, 10);
	eocd.writeUInt32LE(centralDirSize, 12);
	eocd.writeUInt32LE(offset, 16);
	eocd.writeUInt16LE(0, 20);

	return Buffer.concat([...localParts, ...centralParts, eocd]);
}

function readZipBuffer(buf: Buffer): ZipEntryDecoded[] {
	// Find End of Central Directory signature scanning backwards (max 64KB comment).
	const minOffset = Math.max(0, buf.length - 65557);
	let eocdOffset = -1;
	for (let i = buf.length - 22; i >= minOffset; i--) {
		if (buf.readUInt32LE(i) === 0x06054b50) {
			eocdOffset = i;
			break;
		}
	}
	if (eocdOffset < 0) {
		throw new ValueError(
			"Invalid zip archive: missing end-of-central-directory",
		);
	}

	const diskNo = buf.readUInt16LE(eocdOffset + 4);
	const centralDisk = buf.readUInt16LE(eocdOffset + 6);
	const entriesOnDisk = buf.readUInt16LE(eocdOffset + 8);
	const entryCount = buf.readUInt16LE(eocdOffset + 10);
	const centralOffset = buf.readUInt32LE(eocdOffset + 16);
	if (diskNo !== 0 || centralDisk !== 0 || entriesOnDisk !== entryCount) {
		throw new ValueError(
			"Invalid zip archive: multi-disk archives are not supported",
		);
	}
	if (entryCount === 0xffff || centralOffset === 0xffffffff) {
		throw new ValueError(
			"Invalid zip archive: Zip64 archives are not supported",
		);
	}
	if (entryCount > MAX_ZIP_ENTRIES) {
		throw new ValueError(
			`Profile archive exceeds maximum entry count (${MAX_ZIP_ENTRIES})`,
		);
	}
	const entries: ZipEntryDecoded[] = [];
	let cursor = centralOffset;
	let totalExtracted = 0;

	for (let i = 0; i < entryCount; i++) {
		if (cursor + 46 > buf.length || buf.readUInt32LE(cursor) !== 0x02014b50) {
			throw new ValueError("Invalid zip archive: corrupt central directory");
		}
		const flagBits = buf.readUInt16LE(cursor + 8);
		const method = buf.readUInt16LE(cursor + 10);
		const expectedCrc = buf.readUInt32LE(cursor + 16);
		const compressedSize = buf.readUInt32LE(cursor + 20);
		const uncompressedSize = buf.readUInt32LE(cursor + 24);
		const nameLen = buf.readUInt16LE(cursor + 28);
		const extraLen = buf.readUInt16LE(cursor + 30);
		const commentLen = buf.readUInt16LE(cursor + 32);
		const externalAttr = buf.readUInt32LE(cursor + 38);
		const localOffset = buf.readUInt32LE(cursor + 42);

		if (cursor + 46 + nameLen + extraLen + commentLen > buf.length) {
			throw new ValueError(
				"Invalid zip archive: truncated central directory entry",
			);
		}
		const name = buf
			.subarray(cursor + 46, cursor + 46 + nameLen)
			.toString("utf8");
		cursor += 46 + nameLen + extraLen + commentLen;

		if (flagBits & 0x1) {
			throw new ValueError(
				`Encrypted entry not permitted in profile archive: '${name}'`,
			);
		}
		if (
			compressedSize === 0xffffffff ||
			uncompressedSize === 0xffffffff ||
			localOffset === 0xffffffff
		) {
			throw new ValueError(
				`Invalid zip archive: Zip64 entry not supported ('${name}')`,
			);
		}

		const isSymlink = ((externalAttr >>> 16) & 0o170000) === 0o120000;
		const isDirectory = name.endsWith("/");

		if (isDirectory) {
			entries.push({
				name,
				isDirectory: true,
				isSymlink,
				data: Buffer.alloc(0),
			});
			continue;
		}
		if (uncompressedSize > MAX_ZIP_ENTRY_BYTES) {
			throw new ValueError(`Archive entry exceeds size limit: '${name}'`);
		}
		if (
			uncompressedSize > 1024 * 1024 &&
			(compressedSize === 0 ||
				uncompressedSize > compressedSize * MAX_ZIP_COMPRESSION_RATIO)
		) {
			throw new ValueError(
				`Archive entry exceeds compression ratio limit: '${name}'`,
			);
		}
		if (totalExtracted + uncompressedSize > MAX_ZIP_TOTAL_BYTES) {
			throw new ValueError(
				`Profile archive exceeds maximum extracted size (${MAX_ZIP_TOTAL_BYTES} bytes)`,
			);
		}

		if (
			localOffset + 30 > buf.length ||
			buf.readUInt32LE(localOffset) !== 0x04034b50
		) {
			throw new ValueError(
				`Invalid zip archive: corrupt local header for '${name}'`,
			);
		}
		const localNameLen = buf.readUInt16LE(localOffset + 26);
		const localExtraLen = buf.readUInt16LE(localOffset + 28);
		const dataStart = localOffset + 30 + localNameLen + localExtraLen;
		if (dataStart > buf.length || dataStart + compressedSize > buf.length) {
			throw new ValueError(
				`Invalid zip archive: truncated entry data for '${name}'`,
			);
		}
		const compressed = buf.subarray(dataStart, dataStart + compressedSize);
		const remainingBudget = MAX_ZIP_TOTAL_BYTES - totalExtracted;
		const maxOutputLength = Math.min(MAX_ZIP_ENTRY_BYTES, remainingBudget);

		let data: Buffer;
		if (method === 0) {
			if (compressed.length > maxOutputLength) {
				throw new ValueError(`Archive entry exceeds size limit: '${name}'`);
			}
			data = Buffer.from(compressed);
		} else if (method === 8) {
			try {
				data = inflateRawSync(compressed, { maxOutputLength });
			} catch {
				throw new ValueError(
					`Archive entry failed decompression or exceeded size limit: '${name}'`,
				);
			}
		} else {
			throw new ValueError(
				`Unsupported zip compression method ${method} for '${name}'`,
			);
		}
		if (data.length !== uncompressedSize) {
			throw new ValueError(
				`Uncompressed size mismatch for archive entry '${name}'`,
			);
		}
		totalExtracted += data.length;

		if (crc32(data) !== expectedCrc) {
			throw new ValueError(`CRC mismatch for archive entry '${name}'`);
		}
		entries.push({ name, isDirectory: false, isSymlink, data });
	}
	return entries;
}

function validateArchiveMember(entry: ZipEntryDecoded): string | null {
	const rawName = entry.name.replaceAll("\\", "/");
	if (rawName.includes("\0") || rawName.includes(":")) {
		throw new ValueError(`Unsafe archive entry path: '${entry.name}'`);
	}
	if (rawName.startsWith("/") || /^[A-Za-z]:/.test(rawName)) {
		throw new ValueError(`Unsafe archive entry path: '${entry.name}'`);
	}
	if (entry.isSymlink) {
		throw new ValueError(
			`Symlink entry not permitted in profile archive: '${entry.name}'`,
		);
	}
	const parts = rawName.split("/").filter((p) => p && p !== ".");
	if (!parts.length) return null;
	if (parts.some((p) => p === "..")) {
		throw new ValueError(`Path traversal in archive entry: '${entry.name}'`);
	}
	// A portable profile must not alias another file or name an OS device.
	if (
		parts.some(
			(p) =>
				/[. ]$/.test(p) ||
				/[<>:"|?*]/.test(p) ||
				[...p].some((c) => c.charCodeAt(0) < 32) ||
				WINDOWS_RESERVED_NAMES.has(p.split(".", 1)[0].toUpperCase()),
		)
	) {
		throw new ValueError(`Unsafe archive entry path: '${entry.name}'`);
	}
	if (parts[0] === "profile.lock") return null;
	if (parts[0] === "profile.json" && parts.length === 1) {
		return "profile.json";
	}
	if (parts[0] === "user_data") {
		if (TRANSIENT_USER_DATA_FILES.has(parts[parts.length - 1])) return null;
		return parts.join("/");
	}
	throw new ValueError(`Unexpected entry in profile archive: '${entry.name}'`);
}

function copyUserData(src: string, dst: string): void {
	fs.mkdirSync(dst, { recursive: true });
	if (!fs.existsSync(src)) return;
	for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
		if (TRANSIENT_USER_DATA_FILES.has(entry.name)) continue;
		if (entry.isSymbolicLink()) continue;
		const srcPath = path.join(src, entry.name);
		const dstPath = path.join(dst, entry.name);
		if (entry.isDirectory()) {
			copyUserData(srcPath, dstPath);
		} else if (entry.isFile()) {
			fs.copyFileSync(srcPath, dstPath);
		}
	}
}

function collectUserDataZipEntries(
	profileDir: string,
	dir: string,
	out: ZipEntryInput[],
): void {
	if (!fs.existsSync(dir)) return;
	const entries = fs
		.readdirSync(dir, { withFileTypes: true })
		.sort((a, b) => a.name.localeCompare(b.name));
	for (const entry of entries) {
		if (TRANSIENT_USER_DATA_FILES.has(entry.name)) continue;
		if (entry.isSymbolicLink()) continue;
		const full = path.join(dir, entry.name);
		if (entry.isDirectory()) {
			collectUserDataZipEntries(profileDir, full, out);
		} else if (entry.isFile()) {
			const rel = path.relative(profileDir, full).replaceAll("\\", "/");
			out.push({ name: rel, data: fs.readFileSync(full) });
		}
	}
}

// ---- ProfileLock -----------------------------------------------------------

export class ProfileLock {
	readonly profileId: string;
	readonly lockPath: string;
	private readonly key: string;
	private readonly token: string;
	private isAcquired = false;
	pid: number | null = null;
	host: string | null = null;
	acquiredAt: string | null = null;

	constructor(profileId: string, lockPath: string) {
		this.profileId = profileId;
		this.lockPath = lockPath;
		this.key = canonicalKey(lockPath);
		this.token = randomBytes(16).toString("hex");
	}

	get acquired(): boolean {
		return this.isAcquired;
	}

	acquire(): this {
		if (this.isAcquired) return this;
		fs.mkdirSync(path.dirname(this.lockPath), { recursive: true });

		if (activeLocks.has(this.key)) {
			const meta = readLockMetadata(this.lockPath);
			throw new ProfileLockedError(this.profileId, this.lockPath, {
				ownerPid: meta?.pid ?? process.pid,
				ownerHost: meta?.host ?? os.hostname(),
				acquiredAt: meta?.acquired_at ?? null,
			});
		}
		activeLocks.set(this.key, this.token);

		try {
			const pid = process.pid;
			const host = os.hostname();
			const acquiredAt = utcNowIso();
			const payload = JSON.stringify({
				pid,
				host,
				acquired_at: acquiredAt,
				token: this.token,
			});

			for (let attempt = 0; attempt < 4; attempt++) {
				let fd: number | null = null;
				try {
					fd = fs.openSync(this.lockPath, "wx", 0o600);
					fs.writeFileSync(fd, payload, "utf8");
					fs.fsyncSync(fd);
					fs.closeSync(fd);
					fd = null;
					this.pid = pid;
					this.host = host;
					this.acquiredAt = acquiredAt;
					this.isAcquired = true;
					return this;
				} catch (error: any) {
					if (fd !== null) {
						try {
							fs.closeSync(fd);
						} catch {
							// Ignore close failure.
						}
					}
					if (error?.code !== "EEXIST") throw error;
					const meta = readLockMetadata(this.lockPath);
					if (isLockStale(meta, this.lockPath)) {
						try {
							fs.unlinkSync(this.lockPath);
						} catch (unlinkErr: any) {
							if (unlinkErr?.code !== "ENOENT") {
								throw new ProfileLockedError(this.profileId, this.lockPath, {
									ownerPid: meta?.pid ?? null,
									ownerHost: meta?.host ?? null,
									acquiredAt: meta?.acquired_at ?? null,
								});
							}
						}
						continue;
					}
					throw new ProfileLockedError(this.profileId, this.lockPath, {
						ownerPid: meta?.pid ?? null,
						ownerHost: meta?.host ?? null,
						acquiredAt: meta?.acquired_at ?? null,
					});
				}
			}

			const meta = readLockMetadata(this.lockPath);
			throw new ProfileLockedError(this.profileId, this.lockPath, {
				ownerPid: meta?.pid ?? null,
				ownerHost: meta?.host ?? null,
				acquiredAt: meta?.acquired_at ?? null,
			});
		} catch (error) {
			if (activeLocks.get(this.key) === this.token) {
				activeLocks.delete(this.key);
			}
			throw error;
		}
	}

	release(): void {
		if (!this.isAcquired) return;
		this.isAcquired = false;
		try {
			const meta = readLockMetadata(this.lockPath);
			if (!meta || meta.token === this.token) {
				try {
					fs.unlinkSync(this.lockPath);
				} catch (error: any) {
					if (error?.code !== "ENOENT") throw error;
				}
			}
		} finally {
			if (activeLocks.get(this.key) === this.token) {
				activeLocks.delete(this.key);
			}
		}
	}
}

// ---- CrimsonProfile --------------------------------------------------------

export class CrimsonProfile {
	readonly profileId: string;
	profileDir: string;
	displayName: string | null;
	os: string | null;
	screen: SerializedScreenBounds | null;
	window: [number, number] | null;
	locale: string | string[] | null;
	proxy: ProxyInput | null;
	webglConfig: [string, string] | string | null;
	networkProfile: string | null;
	fingerprint: Record<string, any> | null;
	identity: Record<string, any> | null;
	sessionState: Record<string, any> | null;
	config: Record<string, any>;
	tags: string[];
	notes: string;
	createdAt: string;
	lastUsedAt: string | null;
	schemaVersion: number;

	constructor(data: ProfileData, profileDir: string) {
		this.profileId = validateProfileId(data.profile_id);
		this.profileDir = path.resolve(profileDir);
		this.displayName =
			typeof data.name === "string" && data.name && data.name !== this.profileId
				? data.name
				: null;
		this.os = data.os ?? null;
		this.screen = serializeScreen(data.screen);
		this.window = normalizeWindow(data.window);
		this.locale = data.locale != null ? deepClone(data.locale) : null;
		this.proxy = data.proxy != null ? deepClone(data.proxy) : null;
		this.webglConfig = normalizeWebglMetadata(data.webgl_config);
		this.networkProfile = normalizeNetworkProfile(data.network_profile);
		this.fingerprint =
			data.fingerprint != null ? deepClone(data.fingerprint) : null;
		this.identity =
			data.identity && isPlainObject(data.identity)
				? deepClone(data.identity)
				: null;
		this.sessionState =
			data.session_state && isPlainObject(data.session_state)
				? deepClone(data.session_state)
				: null;
		this.config = data.config ? deepClone(data.config) : {};
		this.tags = Array.isArray(data.tags) ? data.tags.map(String) : [];
		this.notes = String(data.notes ?? "");
		this.createdAt = String(data.created_at || utcNowIso());
		this.lastUsedAt = data.last_used_at ?? null;
		this.schemaVersion = Number(data.schema_version || SCHEMA_VERSION);
	}

	get name(): string {
		return this.displayName || this.profileId;
	}

	/** Snake_case alias of `profileId`. */
	get profile_id(): string {
		return this.profileId;
	}

	/** Snake_case alias of `profileDir`. */
	get profile_dir(): string {
		return this.profileDir;
	}

	/** Snake_case alias of `webglConfig`. */
	get webgl_config(): [string, string] | string | null {
		return this.webglConfig;
	}

	/** Snake_case alias of `networkProfile`. */
	get network_profile(): string | null {
		return this.networkProfile;
	}

	/** Snake_case alias of `sessionState`. */
	get session_state(): Record<string, any> | null {
		return this.sessionState;
	}

	get gpuSummary(): string | null {
		if (
			this.identity &&
			isPlainObject(this.identity.config) &&
			typeof this.identity.config["webGl:renderer"] === "string" &&
			this.identity.config["webGl:renderer"]
		) {
			return this.identity.config["webGl:renderer"];
		}
		if (
			this.fingerprint &&
			isPlainObject(this.fingerprint.gpu) &&
			typeof this.fingerprint.gpu.renderer === "string"
		) {
			return this.fingerprint.gpu.renderer;
		}
		if (Array.isArray(this.webglConfig)) {
			return `${this.webglConfig[0]} / ${this.webglConfig[1]}`;
		}
		if (typeof this.webglConfig === "string") {
			return this.webglConfig;
		}
		return null;
	}

	/** Snake_case alias of `gpuSummary`. */
	get gpu_summary(): string | null {
		return this.gpuSummary;
	}

	get userDataDir(): string {
		return path.join(this.profileDir, "user_data");
	}

	/** Snake_case alias of `userDataDir`. */
	get user_data_dir(): string {
		return this.userDataDir;
	}

	get metadataPath(): string {
		return path.join(this.profileDir, "profile.json");
	}

	get lockPath(): string {
		return path.join(this.profileDir, "profile.lock");
	}

	/** Snake_case alias of `createdAt`. */
	get created_at(): string {
		return this.createdAt;
	}

	/** Snake_case alias of `lastUsedAt`. */
	get last_used_at(): string | null {
		return this.lastUsedAt;
	}

	toJSON(): ProfileData {
		return {
			schema_version: this.schemaVersion,
			profile_id: this.profileId,
			name: this.name,
			os: this.os,
			screen: deepClone(this.screen),
			window: this.window ? [this.window[0], this.window[1]] : null,
			locale: deepClone(this.locale),
			proxy: deepClone(this.proxy),
			webgl_config: Array.isArray(this.webglConfig)
				? [this.webglConfig[0], this.webglConfig[1]]
				: this.webglConfig,
			network_profile: this.networkProfile,
			fingerprint: deepClone(this.fingerprint),
			identity: deepClone(this.identity),
			session_state: deepClone(this.sessionState),
			config: deepClone(this.config),
			tags: [...this.tags],
			notes: this.notes,
			created_at: this.createdAt,
			last_used_at: this.lastUsedAt,
		};
	}

	static fromJSON(raw: unknown, profileDir: string): CrimsonProfile {
		if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
			throw new ValueError("profile.json must contain a JSON object");
		}
		const obj = raw as Record<string, any>;
		if (
			obj.config !== undefined &&
			obj.config !== null &&
			(typeof obj.config !== "object" || Array.isArray(obj.config))
		) {
			throw new ValueError("profile.json config must be an object");
		}
		const rawId = obj.profile_id ?? obj.name ?? path.basename(profileDir);
		return new CrimsonProfile(
			{
				schema_version: Number(obj.schema_version ?? SCHEMA_VERSION),
				profile_id: String(rawId),
				name: typeof obj.name === "string" ? obj.name : undefined,
				os: obj.os ?? null,
				screen: obj.screen ?? null,
				window: obj.window ?? null,
				locale: obj.locale ?? null,
				proxy: obj.proxy ?? null,
				webgl_config: obj.webgl_config ?? null,
				network_profile: obj.network_profile ?? null,
				fingerprint: obj.fingerprint ?? null,
				identity: obj.identity ?? null,
				session_state: obj.session_state ?? null,
				config: obj.config ?? {},
				tags: Array.isArray(obj.tags) ? obj.tags.map(String) : [],
				notes: String(obj.notes ?? ""),
				created_at: String(obj.created_at ?? utcNowIso()),
				last_used_at: obj.last_used_at ?? null,
			},
			profileDir,
		);
	}

	save(): void {
		fs.mkdirSync(this.profileDir, { recursive: true });
		fs.mkdirSync(this.userDataDir, { recursive: true });
		atomicWriteJson(this.metadataPath, this.toJSON());
	}

	update(changes: ProfileUpdateOptions): this {
		if ("proxy" in changes) {
			this.proxy = changes.proxy != null ? deepClone(changes.proxy) : null;
		}
		if ("webglConfig" in changes || "webgl_config" in changes) {
			const raw =
				"webglConfig" in changes ? changes.webglConfig : changes.webgl_config;
			this.webglConfig = normalizeWebglMetadata(raw);
		}
		if ("networkProfile" in changes || "network_profile" in changes) {
			const raw =
				"networkProfile" in changes
					? changes.networkProfile
					: changes.network_profile;
			this.networkProfile = normalizeNetworkProfile(raw);
		}
		if ("tags" in changes) {
			this.tags = Array.isArray(changes.tags) ? changes.tags.map(String) : [];
		}
		if ("notes" in changes) {
			this.notes = String(changes.notes ?? "");
		}
		if ("locale" in changes) {
			this.locale = changes.locale != null ? deepClone(changes.locale) : null;
		}
		if ("config" in changes) {
			this.config = changes.config ? deepClone(changes.config) : {};
		}
		if ("sessionState" in changes || "session_state" in changes) {
			const raw =
				"sessionState" in changes
					? changes.sessionState
					: changes.session_state;
			const passphrase =
				changes.sessionPassphrase ?? changes.session_passphrase;
			this.sessionState = prepareSessionState(raw, passphrase);
		}
		this.save();
		return this;
	}

	async saveSession(
		contextOrState: any,
		options: {
			passphrase?: string;
			includeSessionStorage?: boolean;
			include_session_storage?: boolean;
		} = {},
	): Promise<Record<string, any>> {
		let stored: Record<string, any> | null;
		if (
			typeof contextOrState === "string" ||
			Buffer.isBuffer(contextOrState) ||
			contextOrState instanceof Uint8Array ||
			(isPlainObject(contextOrState) &&
				typeof (contextOrState as any).cookies !== "function" &&
				typeof (contextOrState as any).storageState !== "function")
		) {
			stored = prepareSessionState(contextOrState, options.passphrase);
		} else {
			stored = (await exportSession(contextOrState, {
				passphrase: options.passphrase,
				includeSessionStorage:
					options.includeSessionStorage ?? options.include_session_storage,
			})) as Record<string, any>;
		}
		if (!stored) {
			throw new ValueError("Failed to prepare session state");
		}
		this.sessionState = deepClone(stored);
		this.save();
		return deepClone(stored);
	}

	/** Snake_case alias of `saveSession`. */
	save_session(
		contextOrState: any,
		options: {
			passphrase?: string;
			includeSessionStorage?: boolean;
			include_session_storage?: boolean;
		} = {},
	): Promise<Record<string, any>> {
		return this.saveSession(contextOrState, options);
	}

	async hydrateSession(
		context: any,
		options: { passphrase?: string } = {},
	): Promise<ImportSessionResult | null> {
		if (!this.sessionState) return null;
		if (
			typeof context?.addCookies !== "function" &&
			typeof context?.add_cookies !== "function" &&
			typeof context?.addInitScript !== "function" &&
			typeof context?.add_init_script !== "function"
		) {
			return null;
		}
		return await importSession(context, this.sessionState, {
			passphrase: options.passphrase,
		});
	}

	/** Snake_case alias of `hydrateSession`. */
	hydrate_session(
		context: any,
		options: { passphrase?: string } = {},
	): Promise<ImportSessionResult | null> {
		return this.hydrateSession(context, options);
	}

	isLocked(): boolean {
		if (activeLocks.has(canonicalKey(this.lockPath))) return true;
		if (!fs.existsSync(this.lockPath)) return false;
		const meta = readLockMetadata(this.lockPath);
		return !isLockStale(meta, this.lockPath);
	}

	/** Snake_case alias of `isLocked`. */
	is_locked(): boolean {
		return this.isLocked();
	}

	acquireLock(): ProfileLock {
		return new ProfileLock(this.profileId, this.lockPath).acquire();
	}

	/** Snake_case alias of `acquireLock`. */
	acquire_lock(): ProfileLock {
		return this.acquireLock();
	}

	/** Build launch options for `Crimson()` with pinned identity and persistence. */
	launchOptions(overrides: ProfileLaunchOptions = {}): NewBrowserOptions {
		const {
			launcher: _launcher,
			sessionPassphrase: _sp1,
			session_passphrase: _sp2,
			...rest
		} = overrides;
		const opts: Record<string, any> = { ...rest };
		const result: NewBrowserOptions = {
			persistent_context: true,
			user_data_dir: this.userDataDir,
		};

		if ("os" in opts) {
			const val = opts.os;
			delete opts.os;
			if (val !== undefined && val !== null) result.os = val;
		} else if (this.os !== null) {
			result.os = this.os;
		}

		const hasWebglOverride =
			("webgl_config" in opts && opts.webgl_config != null) ||
			("webglConfig" in opts && opts.webglConfig != null);

		if ("fingerprint" in opts) {
			const val = opts.fingerprint;
			delete opts.fingerprint;
			if (val !== undefined && val !== null) {
				result.fingerprint = deepClone(val);
			}
		} else if (this.fingerprint !== null && !hasWebglOverride) {
			const savedFp = deepClone(this.fingerprint);
			const savedUa = savedFp?.navigator?.userAgent;
			if (typeof savedUa === "string" && nonChromeUaToken(savedUa) !== null) {
				savedFp.navigator.userAgent = retargetUserAgent(savedUa);
			}
			result.fingerprint = savedFp;
		}

		if ("window" in opts) {
			const val = opts.window;
			delete opts.window;
			if (val !== undefined && val !== null) {
				result.window = normalizeWindow(val) ?? undefined;
			}
		} else if (this.window !== null) {
			result.window = [this.window[0], this.window[1]];
		}

		if ("screen" in opts) {
			const val = opts.screen;
			delete opts.screen;
			if (val !== undefined && val !== null) result.screen = val;
		} else if (this.screen !== null && result.fingerprint === undefined) {
			result.screen = deserializeScreen(this.screen) ?? undefined;
		}

		if ("locale" in opts) {
			const val = opts.locale;
			delete opts.locale;
			if (val !== undefined && val !== null) result.locale = val;
		} else if (this.locale !== null) {
			result.locale = deepClone(this.locale);
		}

		const mergedConfig: Record<string, any> = {};
		if (
			result.fingerprint === undefined &&
			!hasWebglOverride &&
			this.identity &&
			this.identity.format === IDENTITY_SNAPSHOT_FORMAT
		) {
			Object.assign(
				mergedConfig,
				importIdentity(this.identity, { asConfig: true }),
			);
			if (!("i_know_what_im_doing" in opts) && !("iKnowWhatImDoing" in opts)) {
				opts.i_know_what_im_doing = true;
			}
		}

		Object.assign(mergedConfig, deepClone(this.config));
		const overrideOs = result.os;
		const osChanged = Boolean(
			overrideOs !== undefined &&
				this.os !== null &&
				OS_KEYS[String(overrideOs).toLowerCase()] !==
					OS_KEYS[this.os.toLowerCase()],
		);
		if (hasWebglOverride || osChanged) {
			stripStaleConfigKeys(mergedConfig, true, osChanged);
		}
		const savedCfgUa = mergedConfig["navigator.userAgent"];
		if (
			typeof savedCfgUa === "string" &&
			nonChromeUaToken(savedCfgUa) !== null
		) {
			mergedConfig["navigator.userAgent"] = retargetUserAgent(savedCfgUa);
		}
		if (opts.config && typeof opts.config === "object") {
			Object.assign(mergedConfig, deepClone(opts.config));
		}
		delete opts.config;
		if (Object.keys(mergedConfig).length > 0) {
			result.config = mergedConfig;
		}

		if ("rotate_identity" in opts || "rotateIdentity" in opts) {
			const rot = opts.rotate_identity ?? opts.rotateIdentity;
			delete opts.rotate_identity;
			delete opts.rotateIdentity;
			if (rot !== undefined && rot !== null) {
				result.rotate_identity = Boolean(rot);
			}
		} else if (
			Boolean(this.identity?.rotate_identity) ||
			typeof this.webglConfig === "string"
		) {
			result.rotate_identity = true;
		}

		if ("network_profile" in opts || "networkProfile" in opts) {
			const np = opts.network_profile ?? opts.networkProfile;
			delete opts.network_profile;
			delete opts.networkProfile;
			if (np !== undefined && np !== null) {
				result.network_profile = normalizeNetworkProfile(np) ?? undefined;
			}
		} else if (this.networkProfile !== null) {
			result.network_profile = this.networkProfile;
		}

		const hasProxyOverride = "proxy" in opts;
		const effectiveProxy = hasProxyOverride ? opts.proxy : this.proxy;
		delete opts.proxy;
		if (effectiveProxy) {
			result.proxy = deepClone(effectiveProxy);
			if (
				!("geoip" in opts) ||
				opts.geoip === undefined ||
				opts.geoip === null
			) {
				delete opts.geoip;
				result.geoip = true;
			}
		}

		// On Linux, disable the native Save-As GTK file chooser on persistent
		// profiles so minimal hosts/containers without GSettings schemas never
		// abort Chromium (SIGABRT) during downloads.
		if (utilsDeps.osName() === "lin") {
			const rawPrefs = opts.chromium_prefs ?? opts.chromiumPrefs;
			delete opts.chromium_prefs;
			delete opts.chromiumPrefs;
			const prefs: Record<string, any> = rawPrefs ? deepClone(rawPrefs) : {};
			const hasPromptPref =
				"download.prompt_for_download" in prefs ||
				(prefs.download &&
					typeof prefs.download === "object" &&
					"prompt_for_download" in prefs.download);
			if (!hasPromptPref) {
				prefs["download.prompt_for_download"] = false;
			}
			result.chromium_prefs = prefs;
		}

		delete opts.persistent_context;
		delete opts.persistentContext;
		delete opts.user_data_dir;
		delete opts.userDataDir;

		Object.assign(result, opts);
		return result;
	}

	/** Alias of `launchOptions()` matching Python's `launch_kwargs()`. */
	launchKwargs(overrides: ProfileLaunchOptions = {}): NewBrowserOptions {
		return this.launchOptions(overrides);
	}

	/** Snake_case alias of `launchOptions()`. */
	launch_kwargs(overrides: ProfileLaunchOptions = {}): NewBrowserOptions {
		return this.launchOptions(overrides);
	}

	/** Build options for `NewContext(browser, ...)` replaying this profile's persona. */
	contextOptions(overrides: ProfileOpenContextOptions = {}): NewContextOptions {
		const {
			sessionPassphrase: _sp1,
			session_passphrase: _sp2,
			newContextFn: _nc1,
			new_context_fn: _nc2,
			...rest
		} = overrides;
		const opts: Record<string, any> = { ...rest };
		let base: Record<string, any>;
		if (this.identity && this.identity.format === IDENTITY_SNAPSHOT_FORMAT) {
			base = importIdentity(this.identity) as Record<string, any>;
		} else {
			base = {};
			if (this.os !== null) base.os = this.os;
			if (this.fingerprint !== null) {
				base.fingerprint = deepClone(this.fingerprint);
			}
			if (Object.keys(this.config).length > 0) {
				base.config = deepClone(this.config);
			}
			if (typeof this.webglConfig === "string") {
				base.rotate_identity = true;
			}
		}

		if (this.locale !== null && !("locale" in opts)) {
			base.locale = deepClone(this.locale);
		}
		if (this.proxy !== null && !("proxy" in opts)) {
			base.proxy = deepClone(this.proxy);
		}
		if (
			this.networkProfile !== null &&
			!("network_profile" in opts) &&
			!("networkProfile" in opts)
		) {
			base.network_profile = this.networkProfile;
		}

		if (opts.config && isPlainObject(opts.config)) {
			base.config = {
				...(base.config ?? {}),
				...deepClone(opts.config),
			};
			delete opts.config;
		}

		return { ...base, ...opts };
	}

	/** Alias of `contextOptions()`. */
	contextKwargs(overrides: ProfileOpenContextOptions = {}): NewContextOptions {
		return this.contextOptions(overrides);
	}

	/** Snake_case alias of `contextOptions()`. */
	context_kwargs(overrides: ProfileOpenContextOptions = {}): NewContextOptions {
		return this.contextOptions(overrides);
	}

	/**
	 * Acquire the exclusive profile lock, launch a persistent Crimson context,
	 * hydrate optional `sessionState`, update `lastUsedAt`, and wire lock release
	 * into `context.close()` (and `Symbol.asyncDispose` when supported).
	 */
	async launch(overrides: ProfileLaunchOptions = {}): Promise<BrowserContext> {
		const lock = this.acquireLock();
		try {
			fs.mkdirSync(this.userDataDir, { recursive: true });
			const launchOpts = this.launchOptions(overrides);
			const launchFn =
				overrides.launcher ??
				((o: NewBrowserOptions) => Crimson({ ...o, persistent_context: true }));
			const context = await launchFn(launchOpts);

			if (this.sessionState !== null) {
				await this.hydrateSession(context, {
					passphrase:
						overrides.sessionPassphrase ?? overrides.session_passphrase,
				});
			}

			this.lastUsedAt = utcNowIso();
			this.save();

			let released = false;
			const releaseOnce = () => {
				if (released) return;
				released = true;
				lock.release();
			};

			const target = context as any;
			const originalClose =
				typeof target.close === "function" ? target.close.bind(target) : null;
			target.close = async (...args: any[]) => {
				try {
					if (originalClose) return await originalClose(...args);
				} finally {
					releaseOnce();
				}
			};
			if (typeof target.on === "function") {
				target.on("close", releaseOnce);
			}
			if (asyncDispose && !(asyncDispose in target)) {
				target[asyncDispose] = () => target.close();
			}
			return context;
		} catch (error) {
			lock.release();
			throw error;
		}
	}

	/** Alias of `launch()` matching Python's `async_launch()`. */
	asyncLaunch(overrides: ProfileLaunchOptions = {}): Promise<BrowserContext> {
		return this.launch(overrides);
	}

	/** Snake_case alias of `asyncLaunch()`. */
	async_launch(overrides: ProfileLaunchOptions = {}): Promise<BrowserContext> {
		return this.launch(overrides);
	}

	/**
	 * Launch this profile for the duration of `fn`, closing the context and
	 * releasing the lock automatically in a `finally` block.
	 */
	async use<T>(
		fn: (context: BrowserContext) => Promise<T> | T,
		overrides: ProfileLaunchOptions = {},
	): Promise<T> {
		const context = await this.launch(overrides);
		try {
			return await fn(context);
		} finally {
			await context.close();
		}
	}
}

// ---- ProfileManager --------------------------------------------------------

export class ProfileManager {
	readonly profilesDir: string;
	private readonly customFingerprintFn: FingerprintDrawFn | null;

	constructor(options: ProfileManagerOptions | string = {}) {
		if (typeof options === "string") {
			this.profilesDir = path.resolve(options);
			this.customFingerprintFn = null;
		} else {
			const dir = options.profilesDir ?? options.profiles_dir;
			this.profilesDir = path.resolve(
				dir ?? path.join(INSTALL_DIR, "profiles"),
			);
			this.customFingerprintFn =
				options.fingerprintFn ?? options.fingerprint_fn ?? null;
		}
	}

	/** Snake_case alias of `profilesDir`. */
	get profiles_dir(): string {
		return this.profilesDir;
	}

	private async drawProfileFingerprint(params: {
		targetOs: string;
		screen: Screen | null;
		window: [number, number] | null;
		webglConfig: [string, string] | string | null;
		locale: string | string[] | null;
		cpu: Record<string, string> | null;
	}): Promise<Record<string, any>> {
		let primaryLang: string | undefined;
		if (typeof params.locale === "string" && params.locale) {
			primaryLang = params.locale;
		} else if (Array.isArray(params.locale) && params.locale.length > 0) {
			primaryLang = String(params.locale[0]);
		}
		const { pair, gpuVendor } = parseWebglConfigInput(params.webglConfig);
		if (this.customFingerprintFn) {
			return await this.customFingerprintFn(
				params.targetOs,
				params.screen,
				params.window,
				pair,
				primaryLang,
				params.cpu,
			);
		}
		return await drawFingerprint(
			params.targetOs,
			params.screen,
			params.window,
			pair,
			primaryLang,
			params.cpu,
			null,
			gpuVendor,
		);
	}

	async create(
		profileId: string,
		options: ProfileCreateOptions = {},
	): Promise<CrimsonProfile> {
		fs.mkdirSync(this.profilesDir, { recursive: true });
		const profileDir = resolveProfileDir(this.profilesDir, profileId);
		const metadataPath = path.join(profileDir, "profile.json");

		let lock: ProfileLock | null = null;
		if (fs.existsSync(metadataPath)) {
			if (!options.overwrite) {
				throw new Error(
					`Profile '${profileId}' already exists at ${profileDir}`,
				);
			}
			lock = new ProfileLock(
				profileId,
				path.join(profileDir, "profile.lock"),
			).acquire();
		}

		try {
			const normalizedWebgl = normalizeWebglMetadata(
				options.webglConfig ?? options.webgl_config,
			);
			const normalizedNet = normalizeNetworkProfile(
				options.networkProfile ?? options.network_profile,
			);
			const serializedScreen = serializeScreen(options.screen);
			const screenObj = deserializeScreen(serializedScreen);
			const normalizedWindow = normalizeWindow(options.window);
			const { impliesRotate } = parseWebglConfigInput(normalizedWebgl);
			const explicitRotate =
				options.rotateIdentity ?? options.rotate_identity ?? null;
			let effectiveRotate =
				explicitRotate !== null ? Boolean(explicitRotate) : impliesRotate;

			let resolvedOs: string;
			let pinnedFp: Record<string, any> | null;
			let pinnedIdentity: Record<string, any> | null = null;
			let pinnedConfig: Record<string, any>;

			if (options.identity != null) {
				const imported = importIdentity(options.identity as any) as Record<
					string,
					any
				>;
				const importedOs = String(imported.os);
				if (
					options.os &&
					OS_KEYS[options.os.toLowerCase()] !==
						OS_KEYS[importedOs.toLowerCase()]
				) {
					throw new ValueError(
						`Profile os='${options.os}' conflicts with imported identity os='${importedOs}'`,
					);
				}
				resolvedOs = options.os || importedOs;
				checkValidOs(resolvedOs);
				effectiveRotate = effectiveRotate || Boolean(imported.rotate_identity);
				pinnedFp =
					options.fingerprint != null ? deepClone(options.fingerprint) : null;
				const baseIdCfg: Record<string, any> = { ...imported.config };
				if (options.config) {
					Object.assign(
						baseIdCfg,
						deepClone(stripDangerousKeys(options.config)),
					);
				}
				const fatalViolations = coherence
					.validate(baseIdCfg, OS_KEYS[resolvedOs])
					.filter((v) => coherence.FATAL_RULES.has(v.rule));
				if (fatalViolations.length > 0) {
					throw new ValueError(
						`Imported identity violates coherence for os='${resolvedOs}': ${fatalViolations[0].detail}`,
					);
				}
				pinnedIdentity = exportIdentity(baseIdCfg) as Record<string, any>;
				pinnedIdentity.os = resolvedOs;
				if (effectiveRotate) {
					pinnedIdentity.rotate_identity = true;
				}
				pinnedConfig = options.config
					? deepClone(stripDangerousKeys(options.config))
					: {};
			} else {
				const targetOs = options.os || OS_NAMES[OS_NAME];
				checkValidOs(targetOs);
				pinnedFp =
					options.fingerprint != null
						? deepClone(options.fingerprint)
						: await this.drawProfileFingerprint({
								targetOs,
								screen: screenObj,
								window: normalizedWindow,
								webglConfig: normalizedWebgl,
								locale: options.locale ?? null,
								cpu: options.cpu ?? null,
							});

				const drawnOsKey =
					pinnedFp && typeof pinnedFp === "object"
						? fingerprintOs(pinnedFp)
						: null;
				resolvedOs = drawnOsKey ? OS_NAMES[drawnOsKey] : targetOs;

				pinnedConfig = options.config ? deepClone(options.config) : {};
				const rawCanvasNoise =
					options.canvasNoise ?? options.canvas_noise ?? null;
				const effectiveCanvasNoise =
					rawCanvasNoise !== null
						? Boolean(rawCanvasNoise)
						: OS_KEYS[resolvedOs] !== OS_NAME || effectiveRotate;
				if (effectiveCanvasNoise && !("canvas:farblingToken" in pinnedConfig)) {
					// Keep cross-OS and rotated canvas farbling deterministic for this profile across restarts.
					pinnedConfig["canvas:farblingToken"] =
						randomBytes(16).toString("hex");
				}
				if (effectiveRotate) {
					if (
						effectiveCanvasNoise &&
						!("webGl:farblingToken" in pinnedConfig)
					) {
						pinnedConfig["webGl:farblingToken"] =
							randomBytes(16).toString("hex");
					}
					if (!("AudioContext:profileToken" in pinnedConfig)) {
						pinnedConfig["AudioContext:profileToken"] =
							randomBytes(16).toString("hex");
					}
					if (effectiveCanvasNoise && !("fonts:metricToken" in pinnedConfig)) {
						pinnedConfig["fonts:metricToken"] = randomBytes(16).toString("hex");
					}
				}
				pinnedIdentity = buildPersonaSnapshotFromFp({
					resolvedOs,
					fingerprint: pinnedFp,
					pinnedConfig,
					rotateIdentity: effectiveRotate,
				});
			}

			const preparedSession = prepareSessionState(
				options.sessionState ?? options.session_state,
				options.sessionPassphrase ?? options.session_passphrase,
			);

			const profile = new CrimsonProfile(
				{
					schema_version: SCHEMA_VERSION,
					profile_id: profileId,
					name: profileId,
					os: resolvedOs,
					screen: serializedScreen,
					window: normalizedWindow,
					locale: options.locale != null ? deepClone(options.locale) : null,
					proxy: options.proxy != null ? deepClone(options.proxy) : null,
					webgl_config: normalizedWebgl,
					network_profile: normalizedNet,
					fingerprint: pinnedFp,
					identity: pinnedIdentity,
					session_state: preparedSession,
					config: pinnedConfig,
					tags: Array.isArray(options.tags) ? options.tags.map(String) : [],
					notes: String(options.notes ?? ""),
					created_at: utcNowIso(),
					last_used_at: null,
				},
				profileDir,
			);
			profile.save();
			return profile;
		} finally {
			lock?.release();
		}
	}

	get(profileId: string): CrimsonProfile | null {
		const profileDir = resolveProfileDir(this.profilesDir, profileId);
		const metadataPath = path.join(profileDir, "profile.json");
		if (!fs.existsSync(metadataPath)) return null;
		const parsed = JSON.parse(fs.readFileSync(metadataPath, "utf8"));
		return CrimsonProfile.fromJSON(parsed, profileDir);
	}

	async getOrCreate(
		profileId: string,
		options: ProfileCreateOptions = {},
	): Promise<CrimsonProfile> {
		const existing = this.get(profileId);
		if (existing) return existing;
		return this.create(profileId, options);
	}

	/** Snake_case alias of `getOrCreate`. */
	get_or_create(
		profileId: string,
		options: ProfileCreateOptions = {},
	): Promise<CrimsonProfile> {
		return this.getOrCreate(profileId, options);
	}

	update(profileId: string, changes: ProfileUpdateOptions): CrimsonProfile {
		const profile = this.get(profileId);
		if (!profile) {
			throw new FileNotFoundError(`Profile '${profileId}' does not exist`);
		}
		const lock = profile.acquireLock();
		try {
			return profile.update(changes);
		} finally {
			lock.release();
		}
	}

	list(options: { tag?: string; search?: string } = {}): CrimsonProfile[] {
		if (!fs.existsSync(this.profilesDir)) return [];
		const needle =
			typeof options.search === "string" && options.search.trim()
				? options.search.trim().toLowerCase()
				: null;
		const out: CrimsonProfile[] = [];
		const entries = fs
			.readdirSync(this.profilesDir, { withFileTypes: true })
			.sort((a, b) => a.name.localeCompare(b.name));
		for (const entry of entries) {
			if (!entry.isDirectory()) continue;
			const dir = path.join(this.profilesDir, entry.name);
			const metaPath = path.join(dir, "profile.json");
			if (!fs.existsSync(metaPath)) continue;
			try {
				validateProfileId(entry.name);
				const parsed = JSON.parse(fs.readFileSync(metaPath, "utf8"));
				const profile = CrimsonProfile.fromJSON(parsed, dir);
				if (options.tag !== undefined && !profile.tags.includes(options.tag)) {
					continue;
				}
				if (needle !== null) {
					const haystack = [
						profile.profileId,
						profile.name,
						profile.os ?? "",
						profile.notes,
						profile.tags.join(" "),
						profile.networkProfile ?? "",
						profile.gpuSummary ?? "",
					]
						.join(" ")
						.toLowerCase();
					if (!haystack.includes(needle)) continue;
				}
				out.push(profile);
			} catch {
				// Skip malformed entries cleanly.
			}
		}
		return out;
	}

	delete(profileId: string, options: { force?: boolean } = {}): boolean {
		const profileDir = resolveProfileDir(this.profilesDir, profileId);
		try {
			const st = fs.lstatSync(profileDir);
			if (st.isSymbolicLink()) {
				throw new ValueError(
					`Refusing to delete symlink profile directory: ${profileDir}`,
				);
			}
		} catch (err) {
			if (err instanceof ValueError) throw err;
			return false;
		}
		let lock: ProfileLock | null = null;
		if (!options.force) {
			lock = new ProfileLock(
				profileId,
				path.join(profileDir, "profile.lock"),
			).acquire();
		}
		try {
			fs.rmSync(profileDir, { recursive: true, force: true });
			return true;
		} finally {
			lock?.release();
		}
	}

	async clone(
		sourceId: string,
		targetId: string,
		options: ProfileCloneOptions = {},
	): Promise<CrimsonProfile> {
		const source = this.get(sourceId);
		if (!source) {
			throw new FileNotFoundError(`Profile '${sourceId}' does not exist`);
		}
		const targetDir = resolveProfileDir(this.profilesDir, targetId);
		if (fs.existsSync(path.join(targetDir, "profile.json"))) {
			throw new Error(`Profile '${targetId}' already exists at ${targetDir}`);
		}

		const includeUserData =
			options.includeUserData ?? options.include_user_data ?? true;
		const regenerateFingerprint =
			options.regenerateFingerprint ?? options.regenerate_fingerprint ?? false;

		const lock = source.acquireLock();
		try {
			const clonedConfig = deepClone(source.config);
			let fp: Record<string, any> | null;
			let clonedIdentity: Record<string, any> | null;
			if (regenerateFingerprint) {
				stripStaleConfigKeys(clonedConfig, true, false);
				fp = await this.drawProfileFingerprint({
					targetOs: source.os || OS_NAMES[OS_NAME],
					screen: deserializeScreen(source.screen),
					window: source.window,
					webglConfig: source.webglConfig,
					locale: source.locale,
					cpu: null,
				});
				const isRot =
					Boolean(source.identity?.rotate_identity) ||
					typeof source.webglConfig === "string";
				if (isRot) {
					clonedConfig["canvas:farblingToken"] =
						randomBytes(16).toString("hex");
					clonedConfig["webGl:farblingToken"] = randomBytes(16).toString("hex");
					clonedConfig["AudioContext:profileToken"] =
						randomBytes(16).toString("hex");
					clonedConfig["fonts:metricToken"] = randomBytes(16).toString("hex");
				}
				clonedIdentity = buildPersonaSnapshotFromFp({
					resolvedOs: source.os || OS_NAMES[OS_NAME],
					fingerprint: fp,
					pinnedConfig: clonedConfig,
					rotateIdentity: isRot,
				});
			} else {
				fp = deepClone(source.fingerprint);
				clonedIdentity = deepClone(source.identity);
			}

			const cloned = new CrimsonProfile(
				{
					schema_version: SCHEMA_VERSION,
					profile_id: targetId,
					name: targetId,
					os: source.os,
					screen: deepClone(source.screen),
					window: source.window ? [source.window[0], source.window[1]] : null,
					locale: deepClone(source.locale),
					proxy:
						"proxy" in options
							? deepClone(options.proxy ?? null)
							: deepClone(source.proxy),
					webgl_config: Array.isArray(source.webglConfig)
						? [source.webglConfig[0], source.webglConfig[1]]
						: source.webglConfig,
					network_profile: source.networkProfile,
					fingerprint: fp,
					identity: clonedIdentity,
					session_state: includeUserData
						? deepClone(source.sessionState)
						: null,
					config: clonedConfig,
					tags:
						"tags" in options
							? (options.tags ?? []).map(String)
							: [...source.tags],
					notes:
						"notes" in options ? String(options.notes ?? "") : source.notes,
					created_at: utcNowIso(),
					last_used_at: null,
				},
				targetDir,
			);

			fs.mkdirSync(targetDir, { recursive: true });
			if (includeUserData) {
				copyUserData(source.userDataDir, cloned.userDataDir);
			} else {
				fs.mkdirSync(cloned.userDataDir, { recursive: true });
			}
			cloned.save();
			return cloned;
		} finally {
			lock.release();
		}
	}

	buildPortableBundle(
		profileId: string,
		options: { passphrase?: string } = {},
	): PortableProfileBundle {
		const profile = this.get(profileId);
		if (!profile) {
			throw new FileNotFoundError(`Profile '${profileId}' does not exist`);
		}
		const meta = profile.toJSON();
		let sess = meta.session_state ?? null;
		if (
			sess &&
			isPlainObject(sess) &&
			options.passphrase !== undefined &&
			!sess.encrypted
		) {
			sess = encryptSessionState(sess, options.passphrase);
			meta.session_state = sess;
		}
		return {
			schema_version: 1,
			format: PROFILE_ARCHIVE_FORMAT,
			exported_at: utcNowIso(),
			profile: meta,
			identity: deepClone(meta.identity ?? null),
			session_state: deepClone(sess),
		};
	}

	/** Snake_case alias of `buildPortableBundle`. */
	build_portable_bundle(
		profileId: string,
		options: { passphrase?: string } = {},
	): PortableProfileBundle {
		return this.buildPortableBundle(profileId, options);
	}

	exportArchive(
		profileId: string,
		archivePath: string,
		options: ProfileExportOptions = {},
	): string {
		const profile = this.get(profileId);
		if (!profile) {
			throw new FileNotFoundError(`Profile '${profileId}' does not exist`);
		}
		const includeUserData =
			options.includeUserData ?? options.include_user_data ?? true;
		const dest = path.resolve(archivePath);
		fs.mkdirSync(path.dirname(dest), { recursive: true });

		const lock = profile.acquireLock();
		try {
			if (dest.toLowerCase().endsWith(".json")) {
				const bundle = this.buildPortableBundle(profileId, {
					passphrase: options.passphrase,
				});
				atomicWriteJson(dest, bundle);
				return dest;
			}

			const metaObj = profile.toJSON();
			if (
				metaObj.session_state &&
				isPlainObject(metaObj.session_state) &&
				options.passphrase !== undefined &&
				!metaObj.session_state.encrypted
			) {
				metaObj.session_state = encryptSessionState(
					metaObj.session_state,
					options.passphrase,
				);
			}

			const zipEntries: ZipEntryInput[] = [
				{
					name: "profile.json",
					data: Buffer.from(`${JSON.stringify(metaObj, null, 2)}\n`, "utf8"),
				},
			];
			if (includeUserData) {
				collectUserDataZipEntries(
					profile.profileDir,
					profile.userDataDir,
					zipEntries,
				);
			}
			const zipBuf = createZipBuffer(zipEntries);
			const tmpPath = path.join(
				path.dirname(dest),
				`.profile-export-${process.pid}-${randomBytes(6).toString("hex")}.zip`,
			);
			try {
				fs.writeFileSync(tmpPath, zipBuf, { mode: 0o600 });
				fs.renameSync(tmpPath, dest);
			} catch (error) {
				try {
					fs.rmSync(tmpPath, { force: true });
				} catch {
					// Ignore cleanup errors.
				}
				throw error;
			}
		} finally {
			lock.release();
		}
		return dest;
	}

	/** Snake_case alias of `exportArchive`. */
	export_archive(
		profileId: string,
		archivePath: string,
		options: ProfileExportOptions = {},
	): string {
		return this.exportArchive(profileId, archivePath, options);
	}

	private importJsonBundle(
		rawObj: Record<string, any>,
		options: ProfileImportOptions,
	): CrimsonProfile {
		const cleanRaw = stripDangerousKeys(rawObj);
		let meta: Record<string, any>;
		if (cleanRaw.format === PROFILE_ARCHIVE_FORMAT) {
			if (!isPlainObject(cleanRaw.profile)) {
				throw new ValueError(
					"Portable profile archive is missing profile object",
				);
			}
			meta = deepClone(cleanRaw.profile);
			if (cleanRaw.identity != null && meta.identity == null) {
				meta.identity = deepClone(cleanRaw.identity);
			}
			if (cleanRaw.session_state != null) {
				meta.session_state = deepClone(cleanRaw.session_state);
			}
		} else {
			meta = deepClone(cleanRaw);
		}

		const overrideId = options.profileId ?? options.profile_id;
		const resolvedId = validateProfileId(
			overrideId !== undefined && overrideId !== null
				? overrideId
				: String(meta.profile_id ?? meta.name ?? ""),
		);
		if (isPlainObject(meta.identity)) {
			importIdentity(meta.identity as any);
		}
		if (isPlainObject(meta.session_state)) {
			const sess = meta.session_state as Record<string, any>;
			if (
				(sess.encrypted || sess.format === ENCRYPTED_SESSION_FORMAT) &&
				options.passphrase !== undefined
			) {
				decryptSessionState(sess, options.passphrase);
			}
		}

		const targetDir = resolveProfileDir(this.profilesDir, resolvedId);
		let existingLock: ProfileLock | null = null;
		if (fs.existsSync(path.join(targetDir, "profile.json"))) {
			if (!options.overwrite) {
				throw new Error(
					`Profile '${resolvedId}' already exists at ${targetDir}`,
				);
			}
			existingLock = new ProfileLock(
				resolvedId,
				path.join(targetDir, "profile.lock"),
			).acquire();
		}

		const stagingDir = fs.mkdtempSync(
			path.join(this.profilesDir, `.import-${resolvedId}-`),
		);
		try {
			meta.profile_id = resolvedId;
			const imported = CrimsonProfile.fromJSON(meta, stagingDir);
			imported.save();
			swapDirAtomic(stagingDir, targetDir);
			imported.profileDir = targetDir;
			return imported;
		} catch (error) {
			fs.rmSync(stagingDir, { recursive: true, force: true });
			throw error;
		} finally {
			existingLock?.release();
		}
	}

	importArchive(
		archivePathOrBundle: string | Record<string, any>,
		optionsOrProfileId: ProfileImportOptions | string | null = {},
		extraOptions: ProfileImportOptions = {},
	): CrimsonProfile {
		const options: ProfileImportOptions =
			typeof optionsOrProfileId === "string" || optionsOrProfileId === null
				? { ...extraOptions, profileId: optionsOrProfileId }
				: { ...optionsOrProfileId };

		fs.mkdirSync(this.profilesDir, { recursive: true });
		if (isPlainObject(archivePathOrBundle)) {
			return this.importJsonBundle(archivePathOrBundle, options);
		}

		const src = path.resolve(archivePathOrBundle);
		if (!fs.existsSync(src)) {
			throw new FileNotFoundError(`Profile archive not found: ${src}`);
		}

		const fd = fs.openSync(src, "r");
		const head = Buffer.alloc(4);
		let bytesRead = 0;
		try {
			bytesRead = fs.readSync(fd, head, 0, 4, 0);
		} finally {
			fs.closeSync(fd);
		}
		const isPkZip =
			bytesRead >= 4 &&
			head[0] === 0x50 &&
			head[1] === 0x4b &&
			(head[2] === 0x03 || head[2] === 0x05);
		if (!isPkZip) {
			if (fs.statSync(src).size > MAX_ARCHIVE_JSON_BYTES) {
				throw new ValueError(
					`JSON profile archive exceeds ${MAX_ARCHIVE_JSON_BYTES} bytes`,
				);
			}
			const parsedJson = JSON.parse(fs.readFileSync(src, "utf8"));
			if (!isPlainObject(parsedJson)) {
				throw new ValueError("JSON profile archive must contain a JSON object");
			}
			return this.importJsonBundle(parsedJson, options);
		}
		const fileStat = fs.statSync(src);
		if (fileStat.size > MAX_ZIP_TOTAL_BYTES) {
			throw new ValueError(
				`Profile archive exceeds maximum size (${MAX_ZIP_TOTAL_BYTES} bytes)`,
			);
		}
		const fileBuf = fs.readFileSync(src);

		const decoded = readZipBuffer(fileBuf);
		const validated: Array<{ entry: ZipEntryDecoded; rel: string }> = [];
		const seenPaths = new Set<string>();
		let metaEntry: ZipEntryDecoded | null = null;

		for (const entry of decoded) {
			const rel = validateArchiveMember(entry);
			if (entry.isDirectory || rel === null) continue;
			const relKey = rel.toLowerCase();
			if (seenPaths.has(relKey)) {
				throw new ValueError(
					`Duplicate entry in profile archive: '${entry.name}'`,
				);
			}
			seenPaths.add(relKey);
			if (rel === "profile.json") {
				if (entry.data.length > MAX_ZIP_PROFILE_JSON_BYTES) {
					throw new ValueError(
						`profile.json exceeds ${MAX_ZIP_PROFILE_JSON_BYTES} bytes`,
					);
				}
				metaEntry = entry;
			}
			validated.push({ entry, rel });
		}
		if (!metaEntry) {
			throw new ValueError("Profile archive is missing profile.json");
		}
		const rawParsedMeta = JSON.parse(metaEntry.data.toString("utf8"));
		if (!isPlainObject(rawParsedMeta)) {
			throw new ValueError("profile.json in archive must be a JSON object");
		}
		const rawMeta = stripDangerousKeys(rawParsedMeta);
		if (isPlainObject(rawMeta.identity)) {
			importIdentity(rawMeta.identity as any);
		}
		if (isPlainObject(rawMeta.session_state)) {
			const sess = rawMeta.session_state as Record<string, any>;
			if (
				(sess.encrypted || sess.format === ENCRYPTED_SESSION_FORMAT) &&
				options.passphrase !== undefined
			) {
				decryptSessionState(sess, options.passphrase);
			}
		}

		const overrideId = options.profileId ?? options.profile_id;
		const resolvedId = validateProfileId(
			overrideId !== undefined && overrideId !== null
				? overrideId
				: String(rawMeta.profile_id ?? ""),
		);
		const targetDir = resolveProfileDir(this.profilesDir, resolvedId);

		let existingLock: ProfileLock | null = null;
		if (fs.existsSync(path.join(targetDir, "profile.json"))) {
			if (!options.overwrite) {
				throw new Error(
					`Profile '${resolvedId}' already exists at ${targetDir}`,
				);
			}
			existingLock = new ProfileLock(
				resolvedId,
				path.join(targetDir, "profile.lock"),
			).acquire();
		}

		const stagingDir = fs.mkdtempSync(
			path.join(this.profilesDir, `.import-${resolvedId}-`),
		);
		try {
			fs.mkdirSync(path.join(stagingDir, "user_data"), { recursive: true });
			const stagingRoot = path.resolve(stagingDir);
			for (const { entry, rel } of validated) {
				const destFile = path.resolve(stagingRoot, rel);
				if (
					destFile !== stagingRoot &&
					!destFile.startsWith(`${stagingRoot}${path.sep}`)
				) {
					throw new ValueError(`Unsafe archive entry path: '${entry.name}'`);
				}
				fs.mkdirSync(path.dirname(destFile), { recursive: true });
				fs.writeFileSync(destFile, entry.data);
			}

			rawMeta.profile_id = resolvedId;
			const imported = CrimsonProfile.fromJSON(rawMeta, stagingDir);
			imported.save();

			swapDirAtomic(stagingDir, targetDir);
			imported.profileDir = targetDir;
			return imported;
		} catch (error) {
			fs.rmSync(stagingDir, { recursive: true, force: true });
			throw error;
		} finally {
			existingLock?.release();
		}
	}

	/** Snake_case alias of `importArchive`. */
	import_archive(
		archivePathOrBundle: string | Record<string, any>,
		optionsOrProfileId: ProfileImportOptions | string | null = {},
		extraOptions: ProfileImportOptions = {},
	): CrimsonProfile {
		return this.importArchive(
			archivePathOrBundle,
			optionsOrProfileId,
			extraOptions,
		);
	}

	launchOptions(
		profileId: string,
		overrides: ProfileLaunchOptions = {},
	): NewBrowserOptions {
		const profile = this.get(profileId);
		if (!profile) {
			throw new FileNotFoundError(`Profile '${profileId}' does not exist`);
		}
		return profile.launchOptions(overrides);
	}

	launchKwargs(
		profileId: string,
		overrides: ProfileLaunchOptions = {},
	): NewBrowserOptions {
		return this.launchOptions(profileId, overrides);
	}

	launch_kwargs(
		profileId: string,
		overrides: ProfileLaunchOptions = {},
	): NewBrowserOptions {
		return this.launchOptions(profileId, overrides);
	}

	contextOptions(
		profileId: string,
		overrides: ProfileOpenContextOptions = {},
	): NewContextOptions {
		const profile = this.get(profileId);
		if (!profile) {
			throw new FileNotFoundError(`Profile '${profileId}' does not exist`);
		}
		return profile.contextOptions(overrides);
	}

	contextKwargs(
		profileId: string,
		overrides: ProfileOpenContextOptions = {},
	): NewContextOptions {
		return this.contextOptions(profileId, overrides);
	}

	context_kwargs(
		profileId: string,
		overrides: ProfileOpenContextOptions = {},
	): NewContextOptions {
		return this.contextOptions(profileId, overrides);
	}

	async openContext(
		browser: Browser,
		profileId: string,
		overrides: ProfileOpenContextOptions = {},
	): Promise<BrowserContext> {
		const profile = this.get(profileId);
		if (!profile) {
			throw new FileNotFoundError(`Profile '${profileId}' does not exist`);
		}
		const factory =
			overrides.newContextFn ?? overrides.new_context_fn ?? NewContext;
		const ctx = await factory(browser, profile.contextOptions(overrides));
		if (profile.sessionState !== null) {
			await profile.hydrateSession(ctx, {
				passphrase: overrides.sessionPassphrase ?? overrides.session_passphrase,
			});
		}
		profile.lastUsedAt = utcNowIso();
		profile.save();
		return ctx;
	}

	/** Snake_case alias of `openContext`. */
	open_context(
		browser: Browser,
		profileId: string,
		overrides: ProfileOpenContextOptions = {},
	): Promise<BrowserContext> {
		return this.openContext(browser, profileId, overrides);
	}

	launch(
		profileId: string,
		overrides: ProfileLaunchOptions = {},
	): Promise<BrowserContext> {
		const profile = this.get(profileId);
		if (!profile) {
			throw new FileNotFoundError(`Profile '${profileId}' does not exist`);
		}
		return profile.launch(overrides);
	}

	asyncLaunch(
		profileId: string,
		overrides: ProfileLaunchOptions = {},
	): Promise<BrowserContext> {
		return this.launch(profileId, overrides);
	}

	async_launch(
		profileId: string,
		overrides: ProfileLaunchOptions = {},
	): Promise<BrowserContext> {
		return this.launch(profileId, overrides);
	}

	use<T>(
		profileId: string,
		fn: (context: BrowserContext) => Promise<T> | T,
		overrides: ProfileLaunchOptions = {},
	): Promise<T> {
		const profile = this.get(profileId);
		if (!profile) {
			throw new FileNotFoundError(`Profile '${profileId}' does not exist`);
		}
		return profile.use(fn, overrides);
	}
}

export const ProfileStore = ProfileManager;
export type ProfileStore = ProfileManager;
