/**
 * Persistent anti-detect browser profile management with cross-process locking.
 * TypeScript twin of `python/src/crimson/profiles.py`.
 *
 * Stores named profiles on disk (`<INSTALL_DIR>/profiles/<profile_id>/` by
 * default, or a custom `profilesDir`), pairing:
 * - `profile.json` — pinned machine identity (`os`, `screen`, `window`,
 *   `locale`, drawn `fingerprint`, pinned `config` keys), default `proxy`,
 *   `tags`, `notes`, and timestamps so reopening `"acc-01"` across restarts
 *   keeps one coherent machine identity.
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
import type { BrowserContext } from "playwright-core";
import { nonChromeUaToken, retargetUserAgent } from "./clienthints.js";
import { FileNotFoundError, ValueError } from "./exceptions.js";
import {
	fingerprintOs,
	OS_KEYS,
	OS_NAMES,
	Screen,
	type ScreenBounds,
} from "./fingerprints.js";
import { INSTALL_DIR, OS_NAME } from "./paths.js";
import { Crimson, type NewBrowserOptions } from "./sync_api.js";
import {
	checkValidOs,
	drawFingerprint,
	type ProxyInput,
	type ScreenConstraint,
	utilsDeps,
} from "./utils.js";

const SCHEMA_VERSION = 1;
const PROFILE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const WINDOWS_RESERVED_NAMES = new Set([
	"CON",
	"PRN",
	"AUX",
	"NUL",
	...Array.from({ length: 9 }, (_, i) => `COM${i + 1}`),
	...Array.from({ length: 9 }, (_, i) => `LPT${i + 1}`),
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
	os: string | null;
	screen: SerializedScreenBounds | null;
	window: [number, number] | null;
	locale: string | string[] | null;
	proxy: ProxyInput | null;
	fingerprint: Record<string, any> | null;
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
	fingerprint?: Record<string, any> | null;
	config?: Record<string, any> | null;
	webglConfig?: [string, string] | null;
	webgl_config?: [string, string] | null;
	cpu?: Record<string, string> | null;
	tags?: string[];
	notes?: string;
	overwrite?: boolean;
}

export interface ProfileUpdateOptions {
	proxy?: ProxyInput | null;
	tags?: string[];
	notes?: string;
	locale?: string | string[] | null;
	config?: Record<string, any>;
}

export interface ProfileLaunchOptions extends NewBrowserOptions {
	/** Injectable launcher for testing or custom wrappers (defaults to `Crimson`). */
	launcher?: (options: NewBrowserOptions) => Promise<BrowserContext>;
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
}

export interface ProfileImportOptions {
	profileId?: string | null;
	profile_id?: string | null;
	overwrite?: boolean;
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

function atomicWriteJson(filePath: string, payload: unknown): void {
	const dir = path.dirname(filePath);
	fs.mkdirSync(dir, { recursive: true });
	const tmpPath = path.join(
		dir,
		`.${path.basename(filePath)}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`,
	);
	try {
		fs.writeFileSync(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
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

	const entryCount = buf.readUInt16LE(eocdOffset + 10);
	const centralOffset = buf.readUInt32LE(eocdOffset + 16);
	const entries: ZipEntryDecoded[] = [];
	let cursor = centralOffset;

	for (let i = 0; i < entryCount; i++) {
		if (cursor + 46 > buf.length || buf.readUInt32LE(cursor) !== 0x02014b50) {
			throw new ValueError("Invalid zip archive: corrupt central directory");
		}
		const method = buf.readUInt16LE(cursor + 10);
		const expectedCrc = buf.readUInt32LE(cursor + 16);
		const compressedSize = buf.readUInt32LE(cursor + 20);
		const nameLen = buf.readUInt16LE(cursor + 28);
		const extraLen = buf.readUInt16LE(cursor + 30);
		const commentLen = buf.readUInt16LE(cursor + 32);
		const externalAttr = buf.readUInt32LE(cursor + 38);
		const localOffset = buf.readUInt32LE(cursor + 42);

		const name = buf
			.subarray(cursor + 46, cursor + 46 + nameLen)
			.toString("utf8");
		cursor += 46 + nameLen + extraLen + commentLen;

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
		const compressed = buf.subarray(dataStart, dataStart + compressedSize);

		let data: Buffer;
		if (method === 0) {
			data = Buffer.from(compressed);
		} else if (method === 8) {
			data = inflateRawSync(compressed);
		} else {
			throw new ValueError(
				`Unsupported zip compression method ${method} for '${name}'`,
			);
		}

		if (crc32(data) !== expectedCrc) {
			throw new ValueError(`CRC mismatch for archive entry '${name}'`);
		}
		entries.push({ name, isDirectory: false, isSymlink, data });
	}
	return entries;
}

function validateArchiveMember(entry: ZipEntryDecoded): string | null {
	const rawName = entry.name.replaceAll("\\", "/");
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
	os: string | null;
	screen: SerializedScreenBounds | null;
	window: [number, number] | null;
	locale: string | string[] | null;
	proxy: ProxyInput | null;
	fingerprint: Record<string, any> | null;
	config: Record<string, any>;
	tags: string[];
	notes: string;
	createdAt: string;
	lastUsedAt: string | null;
	schemaVersion: number;

	constructor(data: ProfileData, profileDir: string) {
		this.profileId = validateProfileId(data.profile_id);
		this.profileDir = path.resolve(profileDir);
		this.os = data.os ?? null;
		this.screen = serializeScreen(data.screen);
		this.window = normalizeWindow(data.window);
		this.locale = data.locale != null ? deepClone(data.locale) : null;
		this.proxy = data.proxy != null ? deepClone(data.proxy) : null;
		this.fingerprint =
			data.fingerprint != null ? deepClone(data.fingerprint) : null;
		this.config = data.config ? deepClone(data.config) : {};
		this.tags = Array.isArray(data.tags) ? data.tags.map(String) : [];
		this.notes = String(data.notes ?? "");
		this.createdAt = String(data.created_at || utcNowIso());
		this.lastUsedAt = data.last_used_at ?? null;
		this.schemaVersion = Number(data.schema_version || SCHEMA_VERSION);
	}

	/** Snake_case alias of `profileId`. */
	get profile_id(): string {
		return this.profileId;
	}

	/** Snake_case alias of `profileDir`. */
	get profile_dir(): string {
		return this.profileDir;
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
			os: this.os,
			screen: deepClone(this.screen),
			window: this.window ? [this.window[0], this.window[1]] : null,
			locale: deepClone(this.locale),
			proxy: deepClone(this.proxy),
			fingerprint: deepClone(this.fingerprint),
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
		return new CrimsonProfile(
			{
				schema_version: Number(obj.schema_version ?? SCHEMA_VERSION),
				profile_id: String(obj.profile_id ?? path.basename(profileDir)),
				os: obj.os ?? null,
				screen: obj.screen ?? null,
				window: obj.window ?? null,
				locale: obj.locale ?? null,
				proxy: obj.proxy ?? null,
				fingerprint: obj.fingerprint ?? null,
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
		this.save();
		return this;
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
		const { launcher: _launcher, ...rest } = overrides;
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

		if ("fingerprint" in opts) {
			const val = opts.fingerprint;
			delete opts.fingerprint;
			if (val !== undefined && val !== null) {
				result.fingerprint = deepClone(val);
			}
		} else if (this.fingerprint !== null) {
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

		const mergedConfig: Record<string, any> = { ...deepClone(this.config) };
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

	/**
	 * Acquire the exclusive profile lock, launch a persistent Crimson context,
	 * update `lastUsedAt`, and wire lock release into `context.close()` (and
	 * `Symbol.asyncDispose` when supported).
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
	private readonly fingerprintFn: FingerprintDrawFn;

	constructor(options: ProfileManagerOptions | string = {}) {
		if (typeof options === "string") {
			this.profilesDir = path.resolve(options);
			this.fingerprintFn = drawFingerprint;
		} else {
			const dir = options.profilesDir ?? options.profiles_dir;
			this.profilesDir = path.resolve(
				dir ?? path.join(INSTALL_DIR, "profiles"),
			);
			this.fingerprintFn =
				options.fingerprintFn ?? options.fingerprint_fn ?? drawFingerprint;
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
		webglConfig: [string, string] | null;
		locale: string | string[] | null;
		cpu: Record<string, string> | null;
	}): Promise<Record<string, any>> {
		let primaryLang: string | undefined;
		if (typeof params.locale === "string" && params.locale) {
			primaryLang = params.locale;
		} else if (Array.isArray(params.locale) && params.locale.length > 0) {
			primaryLang = String(params.locale[0]);
		}
		return await this.fingerprintFn(
			params.targetOs,
			params.screen,
			params.window,
			params.webglConfig,
			primaryLang,
			params.cpu,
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
			const targetOs = options.os || OS_NAMES[OS_NAME];
			checkValidOs(targetOs);
			const serializedScreen = serializeScreen(options.screen);
			const screenObj = deserializeScreen(serializedScreen);
			const normalizedWindow = normalizeWindow(options.window);
			const webglConfig = options.webglConfig ?? options.webgl_config ?? null;

			const pinnedFp =
				options.fingerprint != null
					? deepClone(options.fingerprint)
					: await this.drawProfileFingerprint({
							targetOs,
							screen: screenObj,
							window: normalizedWindow,
							webglConfig,
							locale: options.locale ?? null,
							cpu: options.cpu ?? null,
						});

			const drawnOsKey =
				pinnedFp && typeof pinnedFp === "object"
					? fingerprintOs(pinnedFp)
					: null;
			const resolvedOs = drawnOsKey ? OS_NAMES[drawnOsKey] : targetOs;

			const pinnedConfig: Record<string, any> = options.config
				? deepClone(options.config)
				: {};
			if (
				OS_KEYS[resolvedOs] !== OS_NAME &&
				!("canvas:farblingToken" in pinnedConfig)
			) {
				// Keep cross-OS canvas farbling deterministic for this profile across restarts.
				pinnedConfig["canvas:farblingToken"] = randomBytes(16).toString("hex");
			}

			const profile = new CrimsonProfile(
				{
					schema_version: SCHEMA_VERSION,
					profile_id: profileId,
					os: resolvedOs,
					screen: serializedScreen,
					window: normalizedWindow,
					locale: options.locale != null ? deepClone(options.locale) : null,
					proxy: options.proxy != null ? deepClone(options.proxy) : null,
					fingerprint: pinnedFp,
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

	list(options: { tag?: string } = {}): CrimsonProfile[] {
		if (!fs.existsSync(this.profilesDir)) return [];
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
				out.push(profile);
			} catch {
				// Skip malformed entries cleanly.
			}
		}
		return out;
	}

	delete(profileId: string, options: { force?: boolean } = {}): boolean {
		const profileDir = resolveProfileDir(this.profilesDir, profileId);
		if (!fs.existsSync(profileDir)) return false;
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
			const fp = regenerateFingerprint
				? await this.drawProfileFingerprint({
						targetOs: source.os || OS_NAMES[OS_NAME],
						screen: deserializeScreen(source.screen),
						window: source.window,
						webglConfig: null,
						locale: source.locale,
						cpu: null,
					})
				: deepClone(source.fingerprint);

			const cloned = new CrimsonProfile(
				{
					schema_version: SCHEMA_VERSION,
					profile_id: targetId,
					os: source.os,
					screen: deepClone(source.screen),
					window: source.window ? [source.window[0], source.window[1]] : null,
					locale: deepClone(source.locale),
					proxy:
						"proxy" in options
							? deepClone(options.proxy ?? null)
							: deepClone(source.proxy),
					fingerprint: fp,
					config: deepClone(source.config),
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
			const zipEntries: ZipEntryInput[] = [
				{ name: "profile.json", data: fs.readFileSync(profile.metadataPath) },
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
				fs.writeFileSync(tmpPath, zipBuf);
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

	importArchive(
		archivePath: string,
		options: ProfileImportOptions = {},
	): CrimsonProfile {
		const src = path.resolve(archivePath);
		if (!fs.existsSync(src)) {
			throw new FileNotFoundError(`Profile archive not found: ${src}`);
		}
		fs.mkdirSync(this.profilesDir, { recursive: true });

		const decoded = readZipBuffer(fs.readFileSync(src));
		const validated: Array<{ entry: ZipEntryDecoded; rel: string }> = [];
		let metaEntry: ZipEntryDecoded | null = null;

		for (const entry of decoded) {
			const rel = validateArchiveMember(entry);
			if (entry.isDirectory || rel === null) continue;
			if (rel === "profile.json") metaEntry = entry;
			validated.push({ entry, rel });
		}
		if (!metaEntry) {
			throw new ValueError("Profile archive is missing profile.json");
		}
		const rawMeta = JSON.parse(metaEntry.data.toString("utf8"));
		if (!rawMeta || typeof rawMeta !== "object" || Array.isArray(rawMeta)) {
			throw new ValueError("profile.json in archive must be a JSON object");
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

			if (fs.existsSync(targetDir)) {
				fs.rmSync(targetDir, { recursive: true, force: true });
			}
			fs.renameSync(stagingDir, targetDir);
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
		archivePath: string,
		options: ProfileImportOptions = {},
	): CrimsonProfile {
		return this.importArchive(archivePath, options);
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
