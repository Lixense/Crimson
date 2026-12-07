/**
 * Automatic Widevine CDM discovery and verified official Component provisioning.
 *
 * TypeScript twin of python/src/crimson/widevine.py.
 */
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { raiseForStatus, unzip } from "camoucore/download.js";
import { CorruptedDownload } from "./exceptions.js";
import { getActivePath } from "./multiversion.js";
import {
	ARCH_MAP,
	LAUNCH_FILE,
	loadDataFile,
	OS_NAME,
	rprint,
} from "./paths.js";
import {
	clearQuarantineAndMotw,
	httpGet,
	isAutoDownloadEnabled,
	pkgmanDeps,
	withDownloadLock,
} from "./pkgman.js";
import { warn } from "./warnings.js";

export const AUTO_WIDEVINE_ENV = "CRIMSON_AUTO_WIDEVINE";
export const WIDEVINE_METADATA_FILE = ".crimson-widevine.json";

const MIN_REAL_BROWSER_BYTES = 65_536;
const SHA512_RE = /^[0-9a-fA-F]{128}$/;
const CRX3_MAGIC = Buffer.from("Cr24", "ascii");
const ZIP_LOCAL_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
const ZIP_EOCD_MAGIC = Buffer.from([0x50, 0x4b, 0x05, 0x06]);
const ZIP_CEN_MAGIC = Buffer.from([0x50, 0x4b, 0x01, 0x02]);
const MACHO_MAGICS = [
	Buffer.from([0xfe, 0xed, 0xfa, 0xce]),
	Buffer.from([0xce, 0xfa, 0xed, 0xfe]),
	Buffer.from([0xfe, 0xed, 0xfa, 0xcf]),
	Buffer.from([0xcf, 0xfa, 0xed, 0xfe]),
	Buffer.from([0xca, 0xfe, 0xba, 0xbe]),
	Buffer.from([0xbe, 0xba, 0xfe, 0xca]),
];

const OS_ALIASES: Record<string, string> = {
	win: "win",
	win32: "win",
	windows: "win",
	mac: "mac",
	macos: "mac",
	darwin: "mac",
	lin: "lin",
	linux: "lin",
};

const ARCH_ALIASES: Record<string, string> = {
	x86_64: "x86_64",
	amd64: "x86_64",
	x64: "x86_64",
	arm64: "arm64",
	aarch64: "arm64",
	i686: "i686",
	i386: "i686",
	x86: "i686",
	ia32: "i686",
};

export interface WidevinePinEntry {
	mozillaKey: string;
	platformSubdir: string;
	libraryName: string;
	filesize?: number;
	sha512: string;
	urls: string[];
	version?: string;
}

export interface WidevinePinsFile {
	manifestUrl: string;
	version: string;
	allowedDownloadHosts: string[];
	platforms: Record<string, WidevinePinEntry>;
}

export interface WidevinePlatformSpec {
	platformKey: string;
	mozillaKey: string;
	platformSubdir: string;
	libraryName: string;
	version: string;
	sha512: string;
	urls: readonly string[];
	filesize?: number;
}

export interface EnsureWidevineOptions {
	executablePath?: string;
	osName?: string;
	arch?: string;
	userDataDir?: string;
	installDir?: string;
	autoDownload?: boolean;
	allowLocalDiscovery?: boolean;
	refreshManifest?: boolean;
	force?: boolean;
	quiet?: boolean;
	env?: Record<string, string | undefined>;
}

/** Load the pinned Widevine component table from `data/widevine.json`. */
export function loadWidevinePins(): WidevinePinsFile {
	return loadDataFile<WidevinePinsFile>("data/widevine.json");
}

export function normalizeWidevineOs(osName?: string): string {
	if (!osName) return OS_NAME;
	const key = osName.trim().toLowerCase();
	return OS_ALIASES[key] ?? key;
}

export function normalizeWidevineArch(arch?: string): string {
	const raw = (arch ?? os.arch()).trim().toLowerCase();
	const mapped = ARCH_MAP[raw] ?? raw;
	return ARCH_ALIASES[mapped] ?? mapped;
}

/** Canonical `<os>-<arch>` key (e.g. `win-x86_64`, `mac-arm64`). */
export function widevinePlatformKey(osName?: string, arch?: string): string {
	return `${normalizeWidevineOs(osName)}-${normalizeWidevineArch(arch)}`;
}

/** Return the pinned Widevine component metadata for `(osName, arch)`. */
export function getPinnedWidevineSpec(
	osName?: string,
	arch?: string,
): WidevinePlatformSpec | null {
	const pins = loadWidevinePins();
	const pkey = widevinePlatformKey(osName, arch);
	const entry = pins.platforms?.[pkey];
	if (!entry) return null;
	return {
		platformKey: pkey,
		mozillaKey: String(entry.mozillaKey),
		platformSubdir: String(entry.platformSubdir),
		libraryName: String(entry.libraryName),
		version: String(entry.version ?? pins.version),
		sha512: String(entry.sha512).toLowerCase(),
		urls: (entry.urls ?? []).filter(Boolean).map(String),
		filesize: entry.filesize !== undefined ? Number(entry.filesize) : undefined,
	};
}

function expectedLayoutForPlatform(
	osName?: string,
	arch?: string,
): [string, string] | null {
	const spec = getPinnedWidevineSpec(osName, arch);
	if (spec) return [spec.platformSubdir, spec.libraryName];
	const normOs = normalizeWidevineOs(osName);
	const normArch = normalizeWidevineArch(arch);
	if (normOs === "lin" && normArch === "arm64") {
		return ["linux_arm64", "libwidevinecdm.so"];
	}
	if (normOs === "lin" && normArch === "i686") {
		return ["linux_x86", "libwidevinecdm.so"];
	}
	return null;
}

/** Whether automatic Widevine CDM provisioning is enabled. */
export function isAutoWidevineEnabled(
	autoWidevine?: boolean,
	env?: Record<string, string | undefined>,
): boolean {
	if (autoWidevine !== undefined) return Boolean(autoWidevine);
	const environment = env ?? process.env;
	const raw = (environment[AUTO_WIDEVINE_ENV] ?? "").trim().toLowerCase();
	if (raw) {
		return !["0", "false", "no", "off"].includes(raw);
	}
	return isAutoDownloadEnabled();
}

function versionTuple(versionStr: string): number[] {
	const trimmed = versionStr.trim();
	if (!trimmed) return [];
	const parts: number[] = [];
	for (const piece of trimmed.split(".")) {
		if (!/^\d+$/.test(piece)) return [];
		parts.push(Number.parseInt(piece, 10));
	}
	return parts;
}

function compareVersionTuples(a: number[], b: number[]): number {
	const len = Math.max(a.length, b.length);
	for (let i = 0; i < len; i++) {
		const va = a[i] ?? 0;
		const vb = b[i] ?? 0;
		if (va !== vb) return va - vb;
	}
	return 0;
}

/** Return the CDM version string from `<cdmDir>/manifest.json`, or null. */
export function readWidevineVersion(cdmDir: string): string | null {
	const manifestPath = path.join(cdmDir, "manifest.json");
	try {
		if (!fs.existsSync(manifestPath) || !fs.statSync(manifestPath).isFile()) {
			return null;
		}
		const data = JSON.parse(fs.readFileSync(manifestPath, "utf-8"));
		if (!data || typeof data !== "object" || Array.isArray(data)) return null;
		const version = (data as { version?: unknown }).version;
		if (typeof version !== "string" || versionTuple(version).length === 0) {
			return null;
		}
		return version.trim();
	} catch {
		return null;
	}
}

/** Expected `_platform_specific/<subdir>/<library>` path inside `cdmDir`. */
export function widevineLibraryPath(
	cdmDir: string,
	options?: { osName?: string; arch?: string },
): string | null {
	const layout = expectedLayoutForPlatform(options?.osName, options?.arch);
	if (!layout) return null;
	const [subdir, libName] = layout;
	return path.join(cdmDir, "_platform_specific", subdir, libName);
}

/** True when `cdmDir` contains a valid manifest and non-empty native CDM binary. */
export function isWidevineInstalled(
	cdmDir: string,
	options?: { osName?: string; arch?: string },
): boolean {
	if (!readWidevineVersion(cdmDir)) return false;
	const libPath = widevineLibraryPath(cdmDir, options);
	if (!libPath) return false;
	try {
		const st = fs.statSync(libPath);
		return st.isFile() && st.size > 0;
	} catch {
		return false;
	}
}

/** Return `<exeDir>/WidevineCdm` beside the resolved Crimson binary. */
export function targetWidevineDir(executablePath: string): string {
	const resolvedExe = path.resolve(executablePath);
	return path.join(path.dirname(resolvedExe), "WidevineCdm");
}

/** Shared cache location `<installDir>/widevine/<os>-<arch>/WidevineCdm`. */
export function cachedWidevineDir(options?: {
	installDir?: string;
	osName?: string;
	arch?: string;
}): string {
	const root = options?.installDir ?? pkgmanDeps.installDir();
	return path.join(
		root,
		"widevine",
		widevinePlatformKey(options?.osName, options?.arch),
		"WidevineCdm",
	);
}

function listSubdirs(dirPath: string): string[] {
	try {
		if (!fs.existsSync(dirPath) || !fs.statSync(dirPath).isDirectory()) {
			return [];
		}
		return fs
			.readdirSync(dirPath, { withFileTypes: true })
			.filter((d) => d.isDirectory())
			.map((d) => path.join(dirPath, d.name));
	} catch {
		return [];
	}
}

/** Scan local Google Chrome installations / Component Updater dirs for a valid CDM. */
export function discoverLocalWidevine(options?: {
	osName?: string;
	arch?: string;
	env?: Record<string, string | undefined>;
	extraRoots?: readonly string[];
}): string | null {
	const normOs = normalizeWidevineOs(options?.osName);
	const normArch = normalizeWidevineArch(options?.arch);
	const environment = options?.env ?? process.env;

	const candidates: string[] = [];
	if (options?.extraRoots && options.extraRoots.length > 0) {
		for (const root of options.extraRoots) {
			candidates.push(root);
			for (const child of listSubdirs(root)) {
				candidates.push(child);
				candidates.push(path.join(child, "WidevineCdm"));
			}
		}
	} else if (normOs === "win") {
		const localAppData = (environment.LOCALAPPDATA ?? "").trim();
		if (localAppData) {
			const cuDir = path.join(
				localAppData,
				"Google",
				"Chrome",
				"User Data",
				"WidevineCdm",
			);
			candidates.push(...listSubdirs(cuDir));
		}
		for (const envKey of [
			"ProgramFiles",
			"ProgramW6432",
			"ProgramFiles(x86)",
			"LOCALAPPDATA",
		]) {
			const rootVal = (environment[envKey] ?? "").trim();
			if (!rootVal) continue;
			const appDir = path.join(rootVal, "Google", "Chrome", "Application");
			for (const sub of listSubdirs(appDir)) {
				candidates.push(path.join(sub, "WidevineCdm"));
			}
		}
	} else if (normOs === "mac") {
		const homeRaw = (environment.HOME ?? "").trim();
		const homeDir = homeRaw ? path.resolve(homeRaw) : os.homedir();
		const cuDir = path.join(
			homeDir,
			"Library",
			"Application Support",
			"Google",
			"Chrome",
			"WidevineCdm",
		);
		candidates.push(...listSubdirs(cuDir));

		const versionsDir =
			"/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions";
		candidates.push(
			path.join(versionsDir, "Current", "Libraries", "WidevineCdm"),
		);
		for (const sub of listSubdirs(versionsDir)) {
			candidates.push(path.join(sub, "Libraries", "WidevineCdm"));
		}
	} else if (normOs === "lin") {
		for (const sysDir of [
			"/opt/google/chrome/WidevineCdm",
			"/opt/google/chrome-beta/WidevineCdm",
			"/opt/google/chrome-unstable/WidevineCdm",
		]) {
			candidates.push(sysDir);
		}
		const homeRaw = (environment.HOME ?? "").trim();
		const homeDir = homeRaw ? path.resolve(homeRaw) : os.homedir();
		const cuDir = path.join(homeDir, ".config", "google-chrome", "WidevineCdm");
		candidates.push(...listSubdirs(cuDir));
	}

	let bestDir: string | null = null;
	let bestVer: number[] = [];
	const seen = new Set<string>();
	for (const candidate of candidates) {
		let resolved: string;
		try {
			resolved = fs.realpathSync(candidate);
		} catch {
			continue;
		}
		if (seen.has(resolved)) continue;
		seen.add(resolved);
		if (!isWidevineInstalled(resolved, { osName: normOs, arch: normArch })) {
			continue;
		}
		const verStr = readWidevineVersion(resolved);
		if (!verStr) continue;
		const verTuple = versionTuple(verStr);
		if (bestDir === null || compareVersionTuples(verTuple, bestVer) > 0) {
			bestDir = resolved;
			bestVer = verTuple;
		}
	}
	return bestDir;
}

/** Verify `data` against an expected 128-hex SHA-512 digest. */
export function verifySha512Bytes(
	data: Uint8Array | Buffer,
	expectedSha512: string,
	desc = "Widevine CDM",
): string {
	const expected = expectedSha512.trim().toLowerCase();
	if (!SHA512_RE.test(expected)) {
		throw new CorruptedDownload(
			`Invalid expected SHA-512 digest for ${desc}: ${JSON.stringify(expectedSha512)}`,
		);
	}
	const actual = createHash("sha512").update(data).digest("hex").toLowerCase();
	if (actual !== expected) {
		throw new CorruptedDownload(
			`SHA-512 mismatch for ${desc}: expected ${expected}, got ${actual}`,
		);
	}
	return actual;
}

/** Validate a Google CRX3 header and return its embedded ZIP archive slice. */
export function extractCrx3ZipPayload(rawBytes: Uint8Array | Buffer): Buffer {
	const buf = Buffer.isBuffer(rawBytes) ? rawBytes : Buffer.from(rawBytes);
	if (buf.length < 16 || !buf.subarray(0, 4).equals(CRX3_MAGIC)) {
		throw new CorruptedDownload(
			"Invalid Widevine CRX3 archive: missing Cr24 header magic",
		);
	}
	const version = buf.readUInt32LE(4);
	const headerLen = buf.readUInt32LE(8);
	if (version !== 3) {
		throw new CorruptedDownload(
			`Unsupported Widevine CRX version ${version} (expected 3)`,
		);
	}
	const zipOffset = 12 + headerLen;
	if (headerLen === 0 || zipOffset + 4 > buf.length) {
		throw new CorruptedDownload("Truncated Widevine CRX3 header");
	}
	if (!buf.subarray(zipOffset, zipOffset + 4).equals(ZIP_LOCAL_MAGIC)) {
		throw new CorruptedDownload(
			"Invalid Widevine CRX3 archive: embedded ZIP payload missing",
		);
	}
	return buf.subarray(zipOffset);
}

function validateZipMemberPath(memberName: string): void {
	const normalized = memberName.replaceAll("\\", "/");
	if (!normalized || normalized.endsWith("/")) return;
	if (
		normalized.startsWith("/") ||
		normalized.split("/", 1)[0]?.includes(":")
	) {
		throw new CorruptedDownload(
			`Refusing unsafe absolute path in Widevine archive: ${JSON.stringify(memberName)}`,
		);
	}
	const parts = normalized.split("/").filter((p) => p.length > 0 && p !== ".");
	if (parts.length === 0 || parts.includes("..")) {
		throw new CorruptedDownload(
			`Refusing path-traversal entry in Widevine archive: ${JSON.stringify(memberName)}`,
		);
	}
}

function validateZipCentralDirectory(zipBuf: Buffer): void {
	const minSearch = Math.max(0, zipBuf.length - 65_558);
	let eocdIdx = -1;
	for (let i = zipBuf.length - 22; i >= minSearch; i--) {
		if (zipBuf.subarray(i, i + 4).equals(ZIP_EOCD_MAGIC)) {
			eocdIdx = i;
			break;
		}
	}
	if (eocdIdx === -1) {
		throw new CorruptedDownload(
			"Corrupt ZIP payload inside Widevine CRX3: missing EOCD record",
		);
	}
	const cdEntries = zipBuf.readUInt16LE(eocdIdx + 10);
	const cdOffset = zipBuf.readUInt32LE(eocdIdx + 16);
	if (cdOffset > eocdIdx) {
		throw new CorruptedDownload(
			"Corrupt ZIP payload inside Widevine CRX3: invalid central directory offset",
		);
	}
	let pos = cdOffset;
	for (let idx = 0; idx < cdEntries; idx++) {
		if (
			pos + 46 > eocdIdx ||
			!zipBuf.subarray(pos, pos + 4).equals(ZIP_CEN_MAGIC)
		) {
			throw new CorruptedDownload(
				"Corrupt ZIP payload inside Widevine CRX3: truncated central directory",
			);
		}
		const nameLen = zipBuf.readUInt16LE(pos + 28);
		const extraLen = zipBuf.readUInt16LE(pos + 30);
		const commentLen = zipBuf.readUInt16LE(pos + 32);
		if (pos + 46 + nameLen + extraLen + commentLen > eocdIdx) {
			throw new CorruptedDownload(
				"Corrupt ZIP payload inside Widevine CRX3: entry exceeds central directory",
			);
		}
		const entryName = zipBuf
			.subarray(pos + 46, pos + 46 + nameLen)
			.toString("utf-8");
		validateZipMemberPath(entryName);
		pos += 46 + nameLen + extraLen + commentLen;
	}
}

function promoteStagingDir(staging: string, dest: string): void {
	const parent = path.dirname(dest);
	fs.mkdirSync(parent, { recursive: true });
	let backup: string | null = null;
	if (fs.existsSync(dest)) {
		backup = path.join(
			parent,
			`.${path.basename(dest)}.old.${process.pid}.${Date.now()}`,
		);
		fs.rmSync(backup, { recursive: true, force: true });
		fs.renameSync(dest, backup);
	}
	try {
		fs.renameSync(staging, dest);
	} catch (error) {
		if (backup && fs.existsSync(backup) && !fs.existsSync(dest)) {
			try {
				fs.renameSync(backup, dest);
			} catch {
				// Best-effort rollback.
			}
		}
		throw error;
	} finally {
		if (backup && fs.existsSync(backup)) {
			fs.rmSync(backup, { recursive: true, force: true });
		}
	}
}

function finalizeWidevineStaging(
	staging: string,
	dest: string,
	options: {
		osName: string;
		arch: string;
		source: string;
		sha512?: string;
	},
): string {
	const version = readWidevineVersion(staging);
	if (
		!version ||
		!isWidevineInstalled(staging, {
			osName: options.osName,
			arch: options.arch,
		})
	) {
		throw new CorruptedDownload(
			`Extracted Widevine CDM is missing manifest.json or ${options.osName}/${options.arch} native library`,
		);
	}
	const libPath = widevineLibraryPath(staging, {
		osName: options.osName,
		arch: options.arch,
	});
	if (libPath && process.platform !== "win32") {
		try {
			fs.chmodSync(libPath, 0o755);
		} catch {
			// Best-effort permission fix.
		}
	}
	const meta: Record<string, string> = {
		version,
		platform: widevinePlatformKey(options.osName, options.arch),
		source: options.source,
	};
	if (options.sha512) {
		meta.sha512 = options.sha512;
	}
	fs.writeFileSync(
		path.join(staging, WIDEVINE_METADATA_FILE),
		JSON.stringify(meta),
	);
	clearQuarantineAndMotw(staging);
	promoteStagingDir(staging, dest);
	return dest;
}

/** Verify SHA-512, unwrap CRX3, and atomically extract Widevine into `destDir`. */
export function unpackWidevineCrx3(
	crxBytes: Uint8Array | Buffer,
	destDir: string,
	options: {
		expectedSha512: string;
		osName?: string;
		arch?: string;
		source?: string;
	},
): string {
	const normOs = normalizeWidevineOs(options.osName);
	const normArch = normalizeWidevineArch(options.arch);
	const verifiedSha = verifySha512Bytes(crxBytes, options.expectedSha512);
	const zipBuf = extractCrx3ZipPayload(crxBytes);
	validateZipCentralDirectory(zipBuf);

	const parent = path.dirname(destDir);
	fs.mkdirSync(parent, { recursive: true });
	const staging = path.join(
		parent,
		`.${path.basename(destDir)}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 8)}.tmp`,
	);
	fs.rmSync(staging, { recursive: true, force: true });
	fs.mkdirSync(staging, { recursive: true });
	try {
		try {
			unzip(zipBuf, staging, undefined, false);
		} catch (error) {
			const msg = error instanceof Error ? error.message : String(error);
			throw new CorruptedDownload(
				`Corrupt ZIP payload inside Widevine CRX3: ${msg}`,
			);
		}
		return finalizeWidevineStaging(staging, destDir, {
			osName: normOs,
			arch: normArch,
			source: options.source ?? "google-crx3",
			sha512: verifiedSha,
		});
	} finally {
		if (fs.existsSync(staging)) {
			fs.rmSync(staging, { recursive: true, force: true });
		}
	}
}

function copyWidevineTreeAtomic(
	srcDir: string,
	destDir: string,
	options: { osName: string; arch: string; source: string },
): string {
	const parent = path.dirname(destDir);
	fs.mkdirSync(parent, { recursive: true });
	const staging = path.join(
		parent,
		`.${path.basename(destDir)}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 8)}.tmp`,
	);
	fs.rmSync(staging, { recursive: true, force: true });
	try {
		fs.cpSync(srcDir, staging, { recursive: true, dereference: true });
		return finalizeWidevineStaging(staging, destDir, options);
	} finally {
		if (fs.existsSync(staging)) {
			fs.rmSync(staging, { recursive: true, force: true });
		}
	}
}

function isAllowedWidevineUrl(
	url: string,
	allowedHosts: readonly string[],
): boolean {
	try {
		const parsed = new URL(url);
		if (parsed.protocol.toLowerCase() !== "https:") return false;
		const host = parsed.hostname.toLowerCase();
		return allowedHosts.some((h) => h.toLowerCase() === host);
	} catch {
		return false;
	}
}

/** Fetch Mozilla's official GMP Widevine manifest and validate Google CDN hosts + SHA-512. */
export async function fetchRemoteWidevineSpec(options?: {
	osName?: string;
	arch?: string;
	timeoutMs?: number;
}): Promise<WidevinePlatformSpec | null> {
	const pinned = getPinnedWidevineSpec(options?.osName, options?.arch);
	if (!pinned) return null;
	const pins = loadWidevinePins();
	const manifestUrl = (pins.manifestUrl ?? "").trim();
	const allowedHosts = pins.allowedDownloadHosts ?? [];
	if (!manifestUrl) return null;

	const response = await httpGet(manifestUrl, {
		headers: {},
		signal: AbortSignal.timeout(options?.timeoutMs ?? 10_000),
	});
	raiseForStatus(response, manifestUrl);
	const payload = (await response.json()) as {
		vendors?: {
			"gmp-widevinecdm"?: {
				version?: string;
				hashFunction?: string;
				platforms?: Record<
					string,
					{
						alias?: string;
						fileUrl?: string;
						mirrorUrls?: string[];
						hashValue?: string;
						filesize?: number;
					}
				>;
			};
		};
	};
	const vendor = payload.vendors?.["gmp-widevinecdm"];
	if (!vendor) return null;
	const version = String(vendor.version ?? "").trim();
	const hashFn = String(vendor.hashFunction ?? "")
		.trim()
		.toLowerCase();
	if (versionTuple(version).length === 0 || hashFn !== "sha512") return null;

	const platforms = vendor.platforms ?? {};
	let entry = platforms[pinned.mozillaKey];
	let hops = 0;
	while (entry && typeof entry.alias === "string" && hops < 5) {
		entry = platforms[entry.alias];
		hops++;
	}
	if (!entry) return null;

	const sha512 = String(entry.hashValue ?? "")
		.trim()
		.toLowerCase();
	if (!SHA512_RE.test(sha512)) return null;

	const rawUrls: string[] = [];
	for (const mirror of entry.mirrorUrls ?? []) {
		if (
			typeof mirror === "string" &&
			isAllowedWidevineUrl(mirror, allowedHosts)
		) {
			rawUrls.push(mirror);
		}
	}
	if (
		typeof entry.fileUrl === "string" &&
		isAllowedWidevineUrl(entry.fileUrl, allowedHosts) &&
		!rawUrls.includes(entry.fileUrl)
	) {
		rawUrls.push(entry.fileUrl);
	}
	if (rawUrls.length === 0) return null;

	return {
		platformKey: pinned.platformKey,
		mozillaKey: pinned.mozillaKey,
		platformSubdir: pinned.platformSubdir,
		libraryName: pinned.libraryName,
		version,
		sha512,
		urls: rawUrls,
		filesize: entry.filesize !== undefined ? Number(entry.filesize) : undefined,
	};
}

async function downloadCrx3Bytes(
	urls: readonly string[],
	timeoutMs = 60_000,
): Promise<[Buffer, string]> {
	const pins = loadWidevinePins();
	const allowedHosts = pins.allowedDownloadHosts ?? [];
	let lastErr: unknown;
	for (const url of urls) {
		if (!isAllowedWidevineUrl(url, allowedHosts)) {
			lastErr = new CorruptedDownload(
				`Refusing untrusted Widevine download host: ${url}`,
			);
			continue;
		}
		try {
			const response = await httpGet(url, {
				headers: {},
				signal: AbortSignal.timeout(timeoutMs),
			});
			raiseForStatus(response, url);
			const ab = await response.arrayBuffer();
			return [Buffer.from(ab), url];
		} catch (error) {
			lastErr = error;
		}
	}
	if (lastErr !== undefined) throw lastErr;
	throw new Error("No Widevine download URLs configured");
}

function writeFileAtomic(dest: string, content: string): void {
	const parent = path.dirname(dest);
	fs.mkdirSync(parent, { recursive: true });
	const tmp = path.join(
		parent,
		`.${path.basename(dest)}.${process.pid}.${Date.now()}.tmp`,
	);
	try {
		fs.writeFileSync(tmp, content);
		fs.renameSync(tmp, dest);
	} finally {
		if (fs.existsSync(tmp)) {
			try {
				fs.unlinkSync(tmp);
			} catch {
				// Best-effort cleanup.
			}
		}
	}
}

/** Populate `<userDataDir>/WidevineCdm/<version>/` (plus Linux hint file). */
export function seedUserDataWidevine(
	cdmDir: string,
	userDataDir: string,
	options?: { osName?: string; arch?: string },
): string | null {
	const normOs = normalizeWidevineOs(options?.osName);
	const normArch = normalizeWidevineArch(options?.arch);
	const version = readWidevineVersion(cdmDir);
	if (
		!version ||
		!isWidevineInstalled(cdmDir, { osName: normOs, arch: normArch })
	) {
		return null;
	}
	const cuRoot = path.join(userDataDir, "WidevineCdm");
	const dest = path.join(cuRoot, version);
	try {
		if (!isWidevineInstalled(dest, { osName: normOs, arch: normArch })) {
			copyWidevineTreeAtomic(cdmDir, dest, {
				osName: normOs,
				arch: normArch,
				source: "user-data-seed",
			});
		}
		if (normOs === "lin") {
			const hintFile = path.join(
				cuRoot,
				"latest-component-updated-widevine-cdm",
			);
			writeFileAtomic(hintFile, JSON.stringify({ Path: path.resolve(dest) }));
		}
		return dest;
	} catch {
		return null;
	}
}

function resolveDefaultExecutable(): string | null {
	const active = getActivePath();
	if (active === null) return null;
	const candidate =
		OS_NAME === "mac"
			? path.resolve(
					active,
					"Crimson.app",
					"Contents",
					"Resources",
					LAUNCH_FILE[OS_NAME],
				)
			: path.resolve(active, LAUNCH_FILE[OS_NAME]);
	return fs.existsSync(candidate) ? candidate : null;
}

/**
 * Ensure a genuine Google Widevine CDM is provisioned beside Crimson (or in cache).
 *
 * Returns the path to the provisioned `WidevineCdm` directory, or `null` when
 * the target architecture has no desktop Widevine component (such as `lin-arm64`)
 * and no local Chrome copy is available, or when `autoDownload` is disabled and
 * no local/cached CDM exists.
 */
export async function ensureWidevineCdm(
	options?: EnsureWidevineOptions,
): Promise<string | null> {
	const normOs = normalizeWidevineOs(options?.osName);
	const normArch = normalizeWidevineArch(options?.arch);
	const root = options?.installDir ?? pkgmanDeps.installDir();
	const allowLocal = options?.allowLocalDiscovery ?? true;
	const force = Boolean(options?.force);
	const quiet = Boolean(options?.quiet);

	const resolvedExe = options?.executablePath
		? path.resolve(options.executablePath)
		: resolveDefaultExecutable();
	const targetDir = resolvedExe ? targetWidevineDir(resolvedExe) : null;
	const cacheDir = cachedWidevineDir({
		installDir: root,
		osName: normOs,
		arch: normArch,
	});

	if (
		!force &&
		targetDir &&
		isWidevineInstalled(targetDir, { osName: normOs, arch: normArch })
	) {
		if (options?.userDataDir) {
			seedUserDataWidevine(targetDir, options.userDataDir, {
				osName: normOs,
				arch: normArch,
			});
		}
		return targetDir;
	}

	return withDownloadLock(root, async () => {
		if (
			!force &&
			targetDir &&
			isWidevineInstalled(targetDir, { osName: normOs, arch: normArch })
		) {
			if (options?.userDataDir) {
				seedUserDataWidevine(targetDir, options.userDataDir, {
					osName: normOs,
					arch: normArch,
				});
			}
			return targetDir;
		}

		if (
			force ||
			!isWidevineInstalled(cacheDir, { osName: normOs, arch: normArch })
		) {
			const localCdm = allowLocal
				? discoverLocalWidevine({
						osName: normOs,
						arch: normArch,
						env: options?.env,
					})
				: null;
			if (localCdm) {
				copyWidevineTreeAtomic(localCdm, cacheDir, {
					osName: normOs,
					arch: normArch,
					source: "local-chrome",
				});
			} else {
				if (!isAutoWidevineEnabled(options?.autoDownload, options?.env)) {
					return null;
				}
				const pinned = getPinnedWidevineSpec(normOs, normArch);
				if (!pinned) return null;

				const specsToTry: WidevinePlatformSpec[] = [];
				if (options?.refreshManifest) {
					try {
						const remote = await fetchRemoteWidevineSpec({
							osName: normOs,
							arch: normArch,
						});
						if (remote) specsToTry.push(remote);
					} catch {
						// Fall back to pinned table.
					}
				}
				specsToTry.push(pinned);

				let provisioned = false;
				let lastErr: unknown;
				for (let idx = 0; idx < specsToTry.length; idx++) {
					const spec = specsToTry[idx];
					try {
						if (!quiet) {
							rprint(
								`Provisioning Widevine CDM v${spec.version} (${spec.platformKey})...`,
								"yellow",
							);
						}
						const [crxBytes] = await downloadCrx3Bytes(spec.urls);
						unpackWidevineCrx3(crxBytes, cacheDir, {
							expectedSha512: spec.sha512,
							osName: normOs,
							arch: normArch,
							source: "google-crx3",
						});
						provisioned = true;
						break;
					} catch (error) {
						if (error instanceof CorruptedDownload) throw error;
						lastErr = error;
						if (!options?.refreshManifest && idx === specsToTry.length - 1) {
							try {
								const remote = await fetchRemoteWidevineSpec({
									osName: normOs,
									arch: normArch,
								});
								if (
									remote &&
									JSON.stringify(remote.urls) !== JSON.stringify(spec.urls)
								) {
									const [crxBytes] = await downloadCrx3Bytes(remote.urls);
									unpackWidevineCrx3(crxBytes, cacheDir, {
										expectedSha512: remote.sha512,
										osName: normOs,
										arch: normArch,
										source: "google-crx3",
									});
									provisioned = true;
									break;
								}
							} catch (remoteErr) {
								if (remoteErr instanceof CorruptedDownload) throw remoteErr;
								lastErr = remoteErr;
							}
						}
					}
				}

				if (!provisioned) {
					if (lastErr !== undefined) throw lastErr;
					return null;
				}
			}
		}

		let activeCdmDir = cacheDir;
		if (targetDir && path.resolve(targetDir) !== path.resolve(cacheDir)) {
			try {
				copyWidevineTreeAtomic(cacheDir, targetDir, {
					osName: normOs,
					arch: normArch,
					source: "crimson-cache",
				});
				activeCdmDir = targetDir;
			} catch {
				// Executable directory may be read-only; keep cacheDir and seed userDataDir.
				activeCdmDir = cacheDir;
			}
		}

		if (options?.userDataDir) {
			seedUserDataWidevine(activeCdmDir, options.userDataDir, {
				osName: normOs,
				arch: normArch,
			});
		}
		return activeCdmDir;
	});
}

/**
 * True if `executablePath` is a real native PE/ELF/Mach-O browser binary (>= 64 KiB).
 *
 * Unit-test stubs (e.g. `#!/bin/sh` or 6-byte `MZfake` fixtures) return false
 * so implicit pre-launch checks stay instant and offline during unit tests.
 */
export function isRealBrowserBinary(
	executablePath?: string | null,
): executablePath is string {
	if (!executablePath) return false;
	try {
		const st = fs.statSync(executablePath);
		if (!st.isFile() || st.size < MIN_REAL_BROWSER_BYTES) return false;
		const fd = fs.openSync(executablePath, "r");
		const buf = Buffer.alloc(4);
		try {
			if (fs.readSync(fd, buf, 0, 4, 0) < 2) return false;
		} finally {
			fs.closeSync(fd);
		}
		if (buf[0] === 0x4d && buf[1] === 0x5a) return true;
		if (
			buf[0] === 0x7f &&
			buf[1] === 0x45 &&
			buf[2] === 0x4c &&
			buf[3] === 0x46
		) {
			return true;
		}
		return MACHO_MAGICS.some((m) => buf.equals(m));
	} catch {
		return false;
	}
}

/** Best-effort automatic Widevine provisioning before spawning a real browser binary. */
export async function maybeEnsureWidevineForLaunch(
	executablePath?: string | null,
	options?: {
		userDataDir?: string;
		env?: Record<string, string | undefined>;
	},
): Promise<string | null> {
	if (!isRealBrowserBinary(executablePath)) return null;
	try {
		return await ensureWidevineCdm({
			executablePath,
			userDataDir: options?.userDataDir,
			quiet: true,
			env: options?.env,
		});
	} catch (error) {
		const msg = error instanceof Error ? error.message : String(error);
		warn(
			`Widevine CDM auto-provisioning skipped (${msg}); falling back to built-in capability responder.`,
			"RuntimeWarning",
		);
		return null;
	}
}
