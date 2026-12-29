/**
 * Browser package management: version resolution, GitHub release discovery,
 * download/extract, and path lookup.
 *
 * TypeScript twin of python/src/crimson/pkgman.py.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import { execFileSync } from "node:child_process";
import { once } from "node:events";
import * as fs from "node:fs";
import { createRequire } from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import type { Writable } from "node:stream";
import { GITHUB_TOKEN, raiseForStatus, request } from "camoucore/download.js";
import { CONSTRAINTS, LIBRARY_VERSION } from "./__version__.js";
import {
	effectivePin,
	loadPin,
	pinMatches,
	pinSpec,
	warnIfUnpaired,
} from "./browser-pin.js";
import {
	CrimsonNotInstalled,
	FileNotFoundError,
	MissingRelease,
	ProfileDirectoryError,
	UnsupportedArchitecture,
	UnsupportedOS,
	UnsupportedVersion,
} from "./exceptions.js";
import { DEFAULT_LICENSE_URL, loadActivatedLicense, requireCredentialTls } from "./licensing.js";
// pkgman and multiversion are mutually dependent, exactly as the Python twin's
// function-local imports are. Every use below sits inside a function body, so
// the ESM cycle resolves before any binding is read.
import {
	findInstalledVersion,
	getActivePath,
	getDefaultChannel,
	installVersioned,
	loadConfig,
	loadRepoCache,
} from "./multiversion.js";
import {
	ARCH_MAP,
	INSTALL_DIR,
	LAUNCH_FILE,
	loadDataFile,
	OS_ARCH_MATRIX,
	OS_MAP,
	OS_NAME,
	rprint,
} from "./paths.js";
import { comparePyStr, ValueError } from "./pycompat.js";
import { extractReleaseZip } from "./release-zip.js";
import { warn } from "./warnings.js";

/**
 * Ensure Chromium's Linux configuration directory exists before startup.
 *
 * Chromium probes ~/.config/crimson even when Playwright supplies a temporary
 * profile.
 * On a read-only HOME -- the normal shape for a container that bakes the bundle
 * in as root and runs as a non-root user -- a missing directory makes startup
 * stall with no diagnostic, surfacing as a launch timeout rather than as a
 * permissions error. An existing directory may itself still be read-only, which
 * is fine: Chromium only needs it to be there.
 */
export function ensureBrowserProfileDir(
	env?: Record<string, unknown>,
): string | undefined {
	if (OS_NAME !== "lin") return undefined;

	const environment = env ?? process.env;
	const configuredHome = environment.HOME;
	const home = configuredHome
		? expandUser(String(configuredHome))
		: os.homedir();
	const profileDir = path.join(home, ".config", "crimson");
	if (fs.existsSync(profileDir) && fs.statSync(profileDir).isDirectory()) {
		return profileDir;
	}

	try {
		fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
	} catch (error) {
		throw new ProfileDirectoryError(
			`Crimson requires '${profileDir}' to exist before launch, but it could ` +
				"not be created. For a read-only runtime, create this directory " +
				"before making HOME read-only.",
			{ cause: error },
		);
	}

	if (!fs.statSync(profileDir).isDirectory()) {
		throw new ProfileDirectoryError(
			`Crimson requires '${profileDir}' to be a directory before launch.`,
		);
	}
	return profileDir;
}

/** os.path.expanduser for the forms a HOME value can take. */
function expandUser(p: string): string {
	if (p === "~") return os.homedir();
	if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
	return p;
}

/**
 * Parse a semver string into a comparable tuple.
 */
export function parseSemver(version: string): number[] {
	// A prerelease compares as its release: 0.5.8b1 (PEP 440) and 0.5.8-beta.1
	// (semver) are both 0.5.8, exactly as in the Python twin.
	const release = version
		.replace(/^[\^~]+/, "")
		.split(/(?<=\d)(?:[-+]|(?:a|b|rc|dev|\.dev|\.post)\d*)/)[0];
	const parts = release.split(".");
	// int() semantics: the whole part must be an integer ("1a" -> 0).
	const out = parts.map((part) =>
		/^\s*[+-]?\d+\s*$/.test(part) ? Number.parseInt(part, 10) : 0,
	);
	while (out.length < 3) out.push(0);
	return out;
}

function compareTuples(a: number[], b: number[]): number {
	const len = Math.max(a.length, b.length);
	for (let i = 0; i < len; i++) {
		const x = a[i] ?? 0;
		const y = b[i] ?? 0;
		if (x < y) return -1;
		if (x > y) return 1;
	}
	return 0;
}

/**
 * A comparable browser version string (up to 5 parts).
 */
export class Version {
	readonly build: string;
	readonly version?: string;
	readonly sortedRel: number[];

	constructor(build: string, version?: string) {
		this.build = build;
		this.version = version;
		// Mirrors the Python twin: digits stay numeric, a leading letter becomes
		// ord(c) - 1024 so "alpha" < "beta" < numeric builds sort sanely.
		const parts = build
			.split(".")
			.map((x) => (/^\d+$/.test(x) ? Number(x) : x.charCodeAt(0) - 1024));
		const padding = 5 - (build.split(".").length - 1);
		for (let i = 0; i < padding; i++) parts.push(0);
		this.sortedRel = parts;
	}

	get fullString(): string {
		return `${this.version}-${this.build}`;
	}

	/** Whether the build channel is alpha (like "alpha.26"). */
	get isAlpha(): boolean {
		return this.build.split(".")[0].toLowerCase() === "alpha";
	}

	compare(other: Version): number {
		return compareTuples(this.sortedRel, other.sortedRel);
	}

	equals(other: Version): boolean {
		return this.compare(other) === 0;
	}

	lessThan(other: Version): boolean {
		return this.compare(other) < 0;
	}

	greaterOrEqual(other: Version): boolean {
		return this.compare(other) >= 0;
	}

	isSupported(): boolean {
		return (
			this.compare(effectiveVersionMin()) >= 0 && this.compare(VERSION_MAX) < 0
		);
	}

	/**
	 * Read the version from version.json at the given path.
	 */
	static fromPath(dir: string = INSTALL_DIR): Version {
		const versionPath = path.join(dir, "version.json");
		if (!fs.existsSync(versionPath)) {
			throw new FileNotFoundError(
				`Version information not found at ${versionPath}. ` +
					"Please run `crimson fetch` to install.",
			);
		}
		const data = JSON.parse(fs.readFileSync(versionPath, "utf-8"));
		// "release" and then "tag" win over "build", as the Python twin's pops do.
		const build =
			"release" in data ? data.release : "tag" in data ? data.tag : data.build;
		if (build === undefined) {
			throw new Error(`KeyError: 'build' (in ${versionPath})`);
		}
		return new Version(build, data.version ?? undefined);
	}

	static buildMinMax(): [Version, Version] {
		return [
			new Version(CONSTRAINTS.MIN_VERSION),
			new Version(CONSTRAINTS.MAX_VERSION),
		];
	}
}

export const [VERSION_MIN, VERSION_MAX] = Version.buildMinMax();

/**
 * Seams the Python tests reach with monkeypatch (VERSION_MIN,
 * _resolved_playwright_version, CrimsonFetcher). Production code never
 * reassigns these.
 */
export const pkgmanDeps = {
	versionMin: (): Version => VERSION_MIN,
	resolvedPlaywrightVersion: (): number[] | null => resolvedPlaywrightVersion(),
	/** The fetcher the auto-install path runs `install()` on. */
	newFetcher: async (): Promise<{ install(): Promise<unknown> }> =>
		new CrimsonFetcher().init(),
	/** HTTP request function; overridable in unit tests. */
	request: (url: string, init: RequestInit): Promise<Response> =>
		request(url, init),
	/** Install root directory; overridable in unit tests. */
	installDir: (): string => INSTALL_DIR,
};

export const DOWNLOAD_URL_ENV = "CRIMSON_DOWNLOAD_URL";
export const LICENSE_KEY_ENV = "CRIMSON_LICENSE_KEY";
export const AUTO_DOWNLOAD_ENV = "CRIMSON_AUTO_DOWNLOAD";
export const SKIP_FONTS_ENV = "CRIMSON_SKIP_FONTS";
export const DEFAULT_RELEASES_URL =
	"https://license.crimsonbrowser.com/v1/releases";
export const DEFAULT_DOWNLOAD_BASE_URL =
	"https://license.crimsonbrowser.com/v1/download";
export const FONTS_CACHE_DIR_NAME = "fonts-cache";
const FONT_FILE_SUFFIXES = [".ttf", ".otf", ".ttc", ".woff", ".woff2", ".pfb"];
export const LOCK_FILENAME = ".crimson-download.lock";

const SHA256_RE = /^[0-9a-fA-F]{64}$/;
const HEAVY_ASSET_MARKERS = [
	"-full",
	"-debug",
	"-symbols",
	"-pdb",
	"-bundle",
	"-fat",
];

/** Optional commercial CDN / custom release base or direct archive URL. */
export function getDownloadBaseUrl(): string | undefined {
	const raw = (process.env[DOWNLOAD_URL_ENV] ?? "").trim();
	return raw || undefined;
}

/** Optional commercial license key sent as Bearer auth to API/custom CDN hosts. */
function readLicenseKeyFile(filePath: string): string | undefined {
	try {
		if (!fs.existsSync(filePath)) return undefined;
		const lines = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
		for (const line of lines) {
			const clean = line.trim();
			if (clean && !clean.startsWith("#")) return clean;
		}
	} catch {
		return undefined;
	}
	return undefined;
}

export function getLicenseKey(): string | undefined {
	const raw = (process.env[LICENSE_KEY_ENV] ?? "").trim();
	if (raw) return raw;
	const candidates = [
		path.resolve("license.key"),
		path.join(os.homedir(), ".crimson", "license.key"),
	];
	for (const candidate of candidates) {
		const found = readLicenseKeyFile(candidate);
		if (found) return found;
	}
	return undefined;
}

/** Whether automatic first-launch binary downloads are enabled. */
export function isAutoDownloadEnabled(autoDownload?: boolean): boolean {
	if (autoDownload !== undefined) return Boolean(autoDownload);
	const raw = (process.env[AUTO_DOWNLOAD_ENV] ?? "").trim().toLowerCase();
	return !["0", "false", "no", "off"].includes(raw);
}

function isDirectArchiveUrl(url: string): boolean {
	try {
		return new URL(url).pathname.toLowerCase().endsWith(".zip");
	} catch {
		return url.toLowerCase().endsWith(".zip");
	}
}

/** Resolve a GitHub-style API path against CRIMSON_DOWNLOAD_URL when set. */
export function resolveApiUrl(apiPath: string, baseUrl?: string): string {
	const base = baseUrl ?? getDownloadBaseUrl();
	const cleanPath = apiPath.replace(/^\/+/, "");
	if (!base) return `https://api.github.com/${cleanPath}`;
	const cleanBase = base.replace(/\/+$/, "");
	if (cleanBase.endsWith("/releases")) {
		if (cleanPath.endsWith("/releases")) return cleanBase;
		const tagIdx = cleanPath.indexOf("/releases/tags/");
		if (tagIdx !== -1) {
			const tag = cleanPath.slice(tagIdx + "/releases/tags/".length);
			return `${cleanBase}/tags/${tag}`;
		}
	}
	return `${cleanBase}/${cleanPath}`;
}

/** Resolve relative asset URLs returned by a custom CDN release manifest. */
export function resolveAssetUrl(url: string, baseUrl?: string): string {
	if (!url) return url;
	if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(url)) return url;
	const base = baseUrl ?? getDownloadBaseUrl();
	if (!base) return url;
	return new URL(url, `${base.replace(/\/+$/, "")}/`).toString();
}

function originForAuth(url: string): string {
	const parsed = new URL(url);
	const protocol = parsed.protocol.toLowerCase();
	const hostname = parsed.hostname.toLowerCase();
	const port =
		parsed.port ||
		(protocol === "https:" ? "443" : protocol === "http:" ? "80" : "");
	return `${protocol}//${hostname}:${port}`;
}

function sameOriginForAuth(urlA: string, urlB: string): boolean {
	try {
		return originForAuth(urlA) === originForAuth(urlB);
	} catch {
		return false;
	}
}

/** Build Authorization headers for API and commercial CDN requests. */
export function authHeaders(
	url: string,
	options?: { licenseKey?: string; githubToken?: string },
): Record<string, string> {
	const key = options?.licenseKey ?? getLicenseKey();
	const token =
		options?.githubToken ?? (process.env.GITHUB_TOKEN || GITHUB_TOKEN);
	let endpoint: URL;
	try {
		endpoint = new URL(url);
	} catch {
		return {};
	}
	const local = endpoint.protocol === "http:" && ["127.0.0.1", "[::1]", "localhost"].includes(endpoint.hostname);
	if ((!local && endpoint.protocol !== "https:") || endpoint.username || endpoint.password) return {};

	if (sameOriginForAuth(url, "https://api.github.com")) {
		return token ? { Authorization: `Bearer ${token}` } : {};
	}
	if (!key && options?.licenseKey === undefined) {
		const saved = loadActivatedLicense();
		if (
			saved?.license_key &&
			sameOriginForAuth(url, saved.license_url || DEFAULT_LICENSE_URL)
		) {
			return { Authorization: "Bearer " + saved.license_key };
		}
	}

	const origins = [getDownloadBaseUrl(), process.env.CRIMSON_LICENSE_URL, DEFAULT_DOWNLOAD_BASE_URL];
	if (key && origins.some((origin) => origin && sameOriginForAuth(url, origin))) {
		return { Authorization: `Bearer ${key}` };
	}
	return {};
}

function stripAuthHeader(
	headers: Record<string, string>,
): Record<string, string> {
	const out: Record<string, string> = {};
	for (const [k, v] of Object.entries(headers)) {
		if (k.toLowerCase() !== "authorization") out[k] = v;
	}
	return out;
}

/**
 * GET a URL with manual redirect handling that strips Authorization cross-host.
 *
 * Prevents leaking CRIMSON_LICENSE_KEY or GITHUB_TOKEN when an API or commercial
 * CDN redirects to S3, Azure Blob Storage, or GitHub release object storage.
 */
export async function httpGet(
	url: string,
	options?: {
		headers?: Record<string, string>;
		signal?: AbortSignal;
		maxRedirects?: number;
	},
): Promise<Response> {
	const maxRedirects = options?.maxRedirects ?? 10;
	let reqHeaders = { ...(options?.headers ?? authHeaders(url)) };
	let currentUrl = url;

	for (let hop = 0; hop <= maxRedirects; hop++) {
		if (Object.keys(reqHeaders).some((name) => name.toLowerCase() === "authorization"))
			requireCredentialTls(currentUrl);
		const response = await pkgmanDeps.request(currentUrl, {
			headers: reqHeaders,
			redirect: "manual",
			signal: options?.signal,
		});
		if ([301, 302, 303, 307, 308].includes(response.status)) {
			const location = response.headers.get("location");
			if (!location) return response;
			const nextUrl = new URL(location, currentUrl).toString();
			if (!sameOriginForAuth(currentUrl, nextUrl)) {
				reqHeaders = stripAuthHeader(reqHeaders);
			}
			// Drain/cancel redirect body so keep-alive sockets are not leaked.
			await response.body?.cancel?.().catch(() => {});
			currentUrl = nextUrl;
			continue;
		}
		return response;
	}
	throw new Error(`Exceeded ${maxRedirects} redirects for ${url}`);
}

function parseVersionTuple(version: string): number[] {
	const raw = String(version ?? "")
		.trim()
		.split("-", 1)[0];
	const out: number[] = [];
	for (const part of raw.split(".")) {
		if (/^\d+$/.test(part)) out.push(Number.parseInt(part, 10));
		else break;
	}
	return out;
}

function stableJsonStringify(value: unknown): string {
	if (value === null || typeof value !== "object") {
		return JSON.stringify(value);
	}
	if (Array.isArray(value)) {
		return `[${value.map((v) => stableJsonStringify(v)).join(",")}]`;
	}
	const obj = value as Record<string, unknown>;
	const keys = Object.keys(obj).sort();
	return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJsonStringify(obj[k])}`).join(",")}}`;
}

export interface ReleaseManifest {
	schema?: number;
	interface?: number;
	channel?: "stable" | "preview" | string;
	version?: string;
	release?: string;
	min_safe_version?: string;
	approved_versions?: string[];
	manifest_sig?: string;
	assets?: Record<string, { sha256?: string; size?: number }>;
	[key: string]: unknown;
}

/**
 * Verify Ed25519 signature on a release `manifest.json`.
 * Fails closed if `manifest_sig` is present and invalid, or if a pubkey is
 * configured (`CRIMSON_MANIFEST_PUBKEY` or option) and no signature exists.
 */
export async function verifyReleaseManifest(
	manifest: ReleaseManifest,
	options?: { pubkeyHex?: string; sigOverride?: string },
): Promise<ReleaseManifest> {
	if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
		throw new UnsupportedVersion("Release manifest must be a JSON object");
	}
	const effectivePub = (
		options?.pubkeyHex ??
		(process.env.CRIMSON_MANIFEST_PUBKEY || "")
	)
		.trim()
		.toLowerCase();
	const sigB64 = String(
		options?.sigOverride ?? manifest.manifest_sig ?? "",
	).trim();

	if (!sigB64) {
		if (effectivePub) {
			throw new UnsupportedVersion(
				"Release manifest is unsigned (missing manifest_sig) with a configured verification key",
			);
		}
		return manifest;
	}
	if (!effectivePub) {
		if (sigB64.length < 64) {
			throw new UnsupportedVersion(
				"Release manifest carries a malformed manifest_sig",
			);
		}
		return manifest;
	}

	const { b64urlDecode, ed25519Verify } = await import("./licensing.js");
	let pubBytes: Buffer;
	let sigBytes: Buffer;
	try {
		pubBytes = Buffer.from(effectivePub, "hex");
		sigBytes = b64urlDecode(sigB64);
	} catch (err) {
		throw new UnsupportedVersion(
			`Invalid manifest signature or public key: ${err instanceof Error ? err.message : String(err)}`,
		);
	}
	const unsigned: Record<string, unknown> = {};
	for (const [k, v] of Object.entries(manifest)) {
		if (k !== "manifest_sig") unsigned[k] = v;
	}
	const canonical = Buffer.from(stableJsonStringify(unsigned), "utf8");
	if (
		pubBytes.length !== 32 ||
		sigBytes.length !== 64 ||
		!ed25519Verify(pubBytes, canonical, sigBytes)
	) {
		throw new UnsupportedVersion(
			"Release manifest Ed25519 signature verification failed",
		);
	}
	return manifest;
}

/**
 * Enforce anti-downgrade floor against `min_safe_version` (with authenticated
 * rollback allowlist via `approved_versions`).
 */
export function enforceMinSafeVersion(
	version: string,
	build = "",
	options?: { minSafeVersion?: string; approvedVersions?: string[] },
): void {
	const floor = (
		options?.minSafeVersion ??
		process.env.CRIMSON_MIN_SAFE_VERSION ??
		""
	).trim();
	if (!floor) return;
	const targetT = parseVersionTuple(version);
	const floorT = parseVersionTuple(floor);
	if (!targetT.length || !floorT.length) return;
	if (compareTuples(targetT, floorT) >= 0) return;

	const approved = new Set(
		(options?.approvedVersions ?? [])
			.map((v) => String(v).trim())
			.filter(Boolean),
	);
	const full = build ? `${version}-${build}` : version;
	if (approved.has(version) || approved.has(full)) return;

	throw new UnsupportedVersion(
		`Refusing downgrade to Crimson ${full}: below min_safe_version ${floor} ` +
			"(not in approved_versions rollback allowlist).",
	);
}

/** Stream an asset into `target` with commercial CDN auth, safe redirects, and HTTP Range resume. */
export async function downloadAsset(
	url: string,
	target: Writable,
	options?: { signal?: AbortSignal; resumePath?: string },
): Promise<void> {
	let offset = 0;
	if (options?.resumePath && fs.existsSync(options.resumePath)) {
		try {
			offset = fs.statSync(options.resumePath).size;
		} catch {
			offset = 0;
		}
	}

	const headers: Record<string, string> = { ...authHeaders(url) };
	if (offset > 0) headers.Range = `bytes=${offset}-`;

	let response = await httpGet(url, { signal: options?.signal, headers });
	if (offset > 0 && response.status === 416) {
		await response.body?.cancel?.().catch(() => {});
		if (options?.resumePath) {
			try {
				fs.unlinkSync(options.resumePath);
			} catch {
				// ignore
			}
		}
		offset = 0;
		delete headers.Range;
		response = await httpGet(url, { signal: options?.signal, headers });
	}
	raiseForStatus(response, url);
	if (!response.body) {
		throw new Error(`Response from ${url} had no body`);
	}
	// If the server ignored Range and sent 200 OK instead of 206 Partial Content,
	// ensure we write from byte 0 rather than appending onto stale partial bytes.
	let writeTarget: Writable = target;
	let tempTruncateStream: fs.WriteStream | null = null;
	if (offset > 0 && response.status !== 206 && options?.resumePath) {
		target.end();
		tempTruncateStream = fs.createWriteStream(options.resumePath, {
			flags: "w",
		});
		writeTarget = tempTruncateStream;
	}
	try {
		for await (const chunk of response.body) {
			if (writeTarget.errored) throw writeTarget.errored;
			if (!writeTarget.write(chunk)) await once(writeTarget, "drain");
		}
	} finally {
		if (tempTruncateStream) {
			tempTruncateStream.end();
			await once(tempTruncateStream, "close");
		}
	}
}

/** Rank standalone slim `crimson-*.zip` assets ahead of heavy/other variants. */
export function assetPreferenceTier(name: string): number {
	const lower = name.toLowerCase();
	const isCrimsonZip = lower.startsWith("crimson-") && lower.endsWith(".zip");
	const isHeavy = HEAVY_ASSET_MARKERS.some((marker) => lower.includes(marker));
	if (isCrimsonZip && lower.includes("-slim")) return 0;
	if (isCrimsonZip && !isHeavy) return 1;
	if (isCrimsonZip) return 2;
	return 3;
}

/** Extract a 64-hex SHA256 digest from a `.sha256` sidecar or `SHA256SUMS`. */
export function parseSha256Sidecar(
	text: string,
	assetName?: string,
): string | undefined {
	const lines = text
		.split(/\r?\n/)
		.map((l) => l.trim())
		.filter((l) => l.length > 0 && !l.startsWith("#"));
	if (lines.length === 0) return undefined;
	if (lines.length === 1) {
		const token = lines[0].split(/\s+/)[0];
		return SHA256_RE.test(token) ? token.toLowerCase() : undefined;
	}
	if (assetName) {
		const target = assetName.toLowerCase();
		for (const line of lines) {
			const match = line.match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
			if (match) {
				const fname = path.posix.basename(
					match[2].trim().replaceAll("\\", "/"),
				);
				if (fname.toLowerCase() === target) return match[1].toLowerCase();
			}
		}
	}
	return undefined;
}

/** Locate a `<asset>.sha256` (or `SHA256SUMS`) sidecar URL in a release. */
export function findSidecarSha256Url(
	asset: GitHubAsset,
	release?: GitHubRelease,
): string | undefined {
	if (!release || !asset.name) return undefined;
	const exactName = `${asset.name}.sha256`.toLowerCase();
	let fallbackUrl: string | undefined;
	for (const candidate of release.assets ?? []) {
		const cname = (candidate.name ?? "").toLowerCase();
		if (!candidate.browser_download_url) continue;
		if (cname === exactName) {
			return resolveAssetUrl(candidate.browser_download_url);
		}
		if (
			(cname === "sha256sums" ||
				cname === "sha256sums.txt" ||
				cname === "checksums.sha256") &&
			!fallbackUrl
		) {
			fallbackUrl = resolveAssetUrl(candidate.browser_download_url);
		}
	}
	return fallbackUrl;
}

/** Download and parse a `.sha256` sidecar file; returns undefined on 404. */
export async function fetchSha256Sidecar(
	url: string,
	assetName?: string,
): Promise<string | undefined> {
	const response = await httpGet(url, {
		signal: AbortSignal.timeout(20_000),
	});
	if (response.status === 404) return undefined;
	raiseForStatus(response, url);
	return parseSha256Sidecar(await response.text(), assetName);
}

/** Return true if a process with `pid` currently exists on this host. */
export function isPidAlive(pid: number): boolean {
	if (!Number.isInteger(pid) || pid <= 0) return false;
	try {
		process.kill(pid, 0);
		return true;
	} catch (error) {
		const code = (error as NodeJS.ErrnoException)?.code;
		return code === "EPERM";
	}
}

/** Determine whether an existing download lock belongs to a dead or timed-out owner. */
export function isLockStale(lockPath: string, staleAfterMs: number): boolean {
	let stat: fs.Stats;
	try {
		stat = fs.statSync(lockPath);
	} catch {
		return false;
	}

	const nowMs = Date.now();
	let raw = "";
	try {
		raw = fs.readFileSync(lockPath, "utf-8");
	} catch {
		return nowMs - stat.mtimeMs >= staleAfterMs;
	}

	if (!raw.trim()) {
		return nowMs - stat.mtimeMs >= 5_000;
	}

	let payload: { pid?: number; created_at?: number; hostname?: string };
	try {
		payload = JSON.parse(raw);
	} catch {
		return nowMs - stat.mtimeMs >= 5_000;
	}

	if (
		typeof payload.created_at === "number" &&
		nowMs - payload.created_at * 1000 >= staleAfterMs
	) {
		return true;
	}

	if (typeof payload.pid === "number" && payload.pid > 0) {
		if (!payload.hostname || payload.hostname === os.hostname()) {
			if (!isPidAlive(payload.pid)) return true;
		}
	}

	return nowMs - stat.mtimeMs >= staleAfterMs;
}

const lockContext = new AsyncLocalStorage<Set<string>>();
const inProcessMutexes = new Map<string, Promise<void>>();

export interface DownloadLockOptions {
	timeoutMs?: number;
	staleAfterMs?: number;
	pollIntervalMs?: number;
}

/**
 * Cross-process and in-process re-entrant lock at `<installDir>/.crimson-download.lock`.
 *
 * Serializes concurrent workers on the same host (both multiple Node processes
 * and concurrent async calls inside one process) and recovers stale locks left
 * behind by crashed processes.
 */
export async function withDownloadLock<T>(
	installDir: string | undefined,
	fn: () => Promise<T>,
	options?: DownloadLockOptions,
): Promise<T> {
	const root = installDir ?? pkgmanDeps.installDir();
	fs.mkdirSync(root, { recursive: true });
	const lockPath = path.resolve(root, LOCK_FILENAME);

	// Re-enter immediately if the current async call chain already holds this lock.
	const held = lockContext.getStore();
	if (held?.has(lockPath)) {
		return fn();
	}

	const timeoutMs = options?.timeoutMs ?? 600_000;
	const staleAfterMs = options?.staleAfterMs ?? 600_000;
	const pollIntervalMs = options?.pollIntervalMs ?? 100;

	// Serialize concurrent async callers within this process first.
	const prev = inProcessMutexes.get(lockPath) ?? Promise.resolve();
	let releaseInProcess!: () => void;
	const current = new Promise<void>((resolve) => {
		releaseInProcess = resolve;
	});
	const tail = prev.then(() => current);
	inProcessMutexes.set(lockPath, tail);

	await prev;
	try {
		const deadline = Date.now() + timeoutMs;
		let acquired = false;

		while (!acquired) {
			try {
				const fd = fs.openSync(lockPath, "wx", 0o600);
				try {
					const payload = JSON.stringify({
						pid: process.pid,
						created_at: Date.now() / 1000,
						hostname: os.hostname(),
					});
					fs.writeSync(fd, payload);
					fs.fsyncSync(fd);
				} finally {
					fs.closeSync(fd);
				}
				acquired = true;
			} catch (error) {
				const code = (error as NodeJS.ErrnoException)?.code;
				if (code !== "EEXIST") throw error;

				if (isLockStale(lockPath, staleAfterMs)) {
					try {
						fs.unlinkSync(lockPath);
					} catch {
						// Another worker already recovered it.
					}
					continue;
				}
				if (Date.now() >= deadline) {
					throw new Error(
						`Timed out after ${(timeoutMs / 1000).toFixed(1)}s waiting for download lock ${lockPath}`,
					);
				}
				await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
			}
		}

		const nextHeld = new Set(held);
		nextHeld.add(lockPath);
		try {
			return await lockContext.run(nextHeld, fn);
		} finally {
			try {
				fs.unlinkSync(lockPath);
			} catch {
				// Already removed.
			}
		}
	} finally {
		releaseInProcess();
		if (inProcessMutexes.get(lockPath) === tail) {
			inProcessMutexes.delete(lockPath);
		}
	}
}

/**
 * The resolved playwright-core version string, or null when it cannot be read.
 * The Python twin asks importlib.metadata for `playwright`; the npm package
 * that plays that role here is playwright-core.
 */
export function resolvedPlaywrightVersionRaw(): string | null {
	return installedPackageVersion("playwright-core");
}

/** An installed npm package's version, or null if it cannot be read. */
export function installedPackageVersion(name: string): string | null {
	try {
		const require = createRequire(import.meta.url);
		const pkg = JSON.parse(
			fs.readFileSync(require.resolve(`${name}/package.json`), "utf-8"),
		);
		return typeof pkg.version === "string" ? pkg.version : null;
	} catch {
		return null;
	}
}

/** The installed Playwright version, or null if it cannot be determined. */
export function resolvedPlaywrightVersion(): number[] | null {
	const raw = resolvedPlaywrightVersionRaw();
	return raw === null ? null : parseSemver(raw);
}

/** The installed Playwright version for messages ("the installed version"
 *  when it cannot be read). */
export function resolvedPlaywrightVersionStr(): string {
	return resolvedPlaywrightVersionRaw() ?? "the installed version";
}

/**
 * The lowest browser build this install can actually talk to.
 *
 * VERSION_MIN, raised by whatever the resolved Playwright requires. When the
 * Playwright version cannot be read we fall back to VERSION_MIN rather than
 * assuming the worst: a spurious forced re-download is worse than leaving a
 * working install alone, and package.json caps Playwright anyway.
 */
export function effectiveVersionMin(): Version {
	let floor = pkgmanDeps.versionMin();
	const playwrightVersion = pkgmanDeps.resolvedPlaywrightVersion();
	if (playwrightVersion === null) return floor;
	for (const [
		requiredPlaywright,
		build,
	] of CONSTRAINTS.PLAYWRIGHT_BROWSER_FLOORS) {
		if (
			compareTuples(playwrightVersion, [...requiredPlaywright]) >= 0 &&
			floor.lessThan(new Version(build))
		) {
			floor = new Version(build);
		}
	}
	return floor;
}

/** One `versions:` entry of a browser repo in repos.yml. */
export interface BrowserVersionConstraint {
	python_library?: { min?: string; max?: string };
	/** Absent means "assume every build is supported". */
	browser?: {
		stable?: { min?: string; max?: string };
		prerelease?: { min?: string; max?: string };
		min?: string;
		max?: string;
	} | null;
}

/** One `browsers:` entry of repos.yml. */
export interface BrowserRepoEntry {
	/** Primary repo first, then fallbacks: a comma-separated string or a list. */
	repo: string | string[];
	name: string;
	pattern?: string;
	versions?: BrowserVersionConstraint[];
}

/**
 * Find the browser build constraint for the current library version.
 */
function findVersionConstraints(
	versions: BrowserVersionConstraint[],
	libraryVersion: string,
): BrowserVersionConstraint["browser"] | undefined {
	const libParts = parseSemver(libraryVersion);
	let newest: BrowserVersionConstraint["browser"] | undefined;
	let newestMin: number[] | undefined;

	for (const entry of versions) {
		const pyLib = entry.python_library ?? {};
		const libMin = parseSemver(pyLib.min ?? "0");
		const libMax = parseSemver(pyLib.max ?? "999");
		if (
			compareTuples(libMin, libParts) <= 0 &&
			compareTuples(libParts, libMax) < 0
		) {
			return entry.browser;
		}
		if (newestMin === undefined || compareTuples(libMin, newestMin) > 0) {
			newestMin = libMin;
			newest = entry.browser;
		}
	}
	return newest;
}

/**
 * Get the min and max build bounds for a channel.
 */
function channelBounds(
	browser: BrowserVersionConstraint["browser"] | undefined,
	channel: "stable" | "prerelease",
): [string | undefined, string | undefined] {
	if (!browser) return [undefined, undefined];
	if ("stable" in browser || "prerelease" in browser) {
		const section = browser[channel] ?? {};
		return [section.min, section.max];
	}
	return [browser.min, browser.max];
}

/**
 * Configuration for a Crimson repository.
 */
export class RepoConfig {
	repos: string[];
	name: string;
	pattern: string;
	stableMin?: string;
	stableMax?: string;
	prereleaseMin?: string;
	prereleaseMax?: string;

	constructor(init: {
		repos: string[];
		name: string;
		pattern: string;
		stableMin?: string;
		stableMax?: string;
		prereleaseMin?: string;
		prereleaseMax?: string;
	}) {
		this.repos = init.repos;
		this.name = init.name;
		this.pattern = init.pattern;
		this.stableMin = init.stableMin;
		this.stableMax = init.stableMax;
		this.prereleaseMin = init.prereleaseMin;
		this.prereleaseMax = init.prereleaseMax;
	}

	/** Primary GitHub repo. */
	get repo(): string {
		return this.repos[0];
	}

	static loadRepos(spoofLibraryVersion?: string): RepoConfig[] {
		const data = loadDataFile("repos.yml");
		return ((data.browsers ?? []) as BrowserRepoEntry[]).map((r) =>
			RepoConfig.fromEntry(r, spoofLibraryVersion),
		);
	}

	static getDefaultName(): string {
		return loadDataFile("repos.yml").default?.browser ?? "Official";
	}

	static fromEntry(
		entry: BrowserRepoEntry,
		spoofLibraryVersion?: string,
	): RepoConfig {
		if (!("pattern" in entry) || entry.pattern == null) {
			throw new Error(
				`Repo '${entry.name ?? "unknown"}' missing required pattern`,
			);
		}

		let browser: BrowserVersionConstraint["browser"] | undefined;
		if (entry.versions?.length) {
			browser = findVersionConstraints(
				entry.versions,
				spoofLibraryVersion || LIBRARY_VERSION,
			);
		}
		const [stableMin, stableMax] = channelBounds(browser, "stable");
		const [prereleaseMin, prereleaseMax] = channelBounds(browser, "prerelease");

		// Parse comma separated repos list (primary + fallbacks)
		const repos =
			typeof entry.repo === "string"
				? entry.repo.split(",").map((r) => r.trim())
				: entry.repo;

		return new RepoConfig({
			repos,
			name: entry.name,
			pattern: String(entry.pattern),
			stableMin,
			stableMax,
			prereleaseMin,
			prereleaseMax,
		});
	}

	static getDefault(): RepoConfig {
		const found = RepoConfig.findByName(RepoConfig.getDefaultName());
		return found ?? RepoConfig.loadRepos()[0];
	}

	static findByName(name: string): RepoConfig | undefined {
		const lower = name.toLowerCase();
		return RepoConfig.loadRepos().find((r) => r.name.toLowerCase() === lower);
	}

	getOsName(spoofOs?: string): string {
		if (spoofOs) return spoofOs;
		const osName = OS_MAP[process.platform];
		if (!osName) {
			throw new UnsupportedOS(`OS ${process.platform} is not supported`);
		}
		return osName;
	}

	getArch(spoofArch?: string): string {
		if (spoofArch) return spoofArch;
		const platArch = os.arch().toLowerCase();
		const arch = ARCH_MAP[platArch];
		if (!arch) {
			throw new UnsupportedArchitecture(
				`Architecture ${platArch} is not supported`,
			);
		}
		return arch;
	}

	/**
	 * Build the asset regex from the config pattern string.
	 */
	buildPattern(spoofOs?: string, spoofArch?: string): RegExp {
		const replacements: Record<string, string> = {
			name: "(?<name>\\w+)",
			version: "(?<version>[^-]+)",
			build: "(?<build>[^-]+)",
			os: escapeRegExp(this.getOsName(spoofOs)),
			arch: escapeRegExp(this.getArch(spoofArch)),
		};
		const pattern = this.pattern.replace(/\./g, "\\.");
		const regex = pattern.replace(
			/\{(\w+)\}/g,
			(match, key) => replacements[key] ?? match,
		);
		return new RegExp(`^${regex}$`);
	}

	/**
	 * Check if a build is within the supported range for its channel.
	 */
	isVersionSupported(version: Version, isPrerelease: boolean = false): boolean {
		const buildMin = isPrerelease ? this.prereleaseMin : this.stableMin;
		const buildMax = isPrerelease ? this.prereleaseMax : this.stableMax;
		if (buildMin == null || buildMax == null) {
			return true;
		}
		return (
			new Version(buildMin).compare(version) <= 0 &&
			version.compare(new Version(buildMax)) <= 0
		);
	}
}

function escapeRegExp(value: string): string {
	return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export interface GitHubAsset {
	name: string;
	browser_download_url: string;
	id?: number;
	size?: number;
	updated_at?: string;
	created_at?: string;
	digest?: string;
}

export interface GitHubRelease {
	prerelease?: boolean;
	assets: GitHubAsset[];
}

/** Whether this library speaks a browser's declared interface. */
export function interfaceSupported(iface: number): boolean {
	return CONSTRAINTS.MIN_INTERFACE <= iface && iface <= CONSTRAINTS.INTERFACE;
}

const releaseManifests = new Map<string | number, ReleaseManifest>();

const OFFICIAL_RELEASE_CATALOG_ORIGIN = "https://license.crimsonbrowser.com";

function releaseManifestPubkey(
	catalogUrl?: string,
	required = false,
): string | undefined {
	const override = process.env.CRIMSON_MANIFEST_PUBKEY?.trim();
	if (override) return override;

	const source = catalogUrl ?? getDownloadBaseUrl() ?? DEFAULT_RELEASES_URL;
	let origin: string;
	try {
		origin = new URL(source).origin;
	} catch {
		if (required)
			throw new UnsupportedVersion(
				"Set CRIMSON_MANIFEST_PUBKEY to the trusted Ed25519 release key for this catalog.",
			);
		return undefined;
	}
	if (origin === OFFICIAL_RELEASE_CATALOG_ORIGIN) {
		try {
			const trust = loadDataFile<{
				schema: number;
				catalog_origin: string;
				algorithm: string;
				public_key_hex: string;
			}>("data/release-trust.json");
			if (
				trust.schema !== 1 ||
				trust.catalog_origin !== OFFICIAL_RELEASE_CATALOG_ORIGIN ||
				trust.algorithm !== "ed25519" ||
				!/^[0-9a-f]{64}$/.test(trust.public_key_hex)
			) {
				throw new Error("unsupported trust-root schema");
			}
			return trust.public_key_hex;
		} catch {
			throw new UnsupportedVersion(
				"The packaged release verification key is missing or invalid",
			);
		}
	}
	if (required)
		throw new UnsupportedVersion(
			"Set CRIMSON_MANIFEST_PUBKEY to the trusted Ed25519 release key for this catalog.",
		);
	return undefined;
}

/** Fetch and verify `manifest.json` (including Ed25519 `manifest_sig`) for a release. */
export async function fetchReleaseManifest(
	release: GitHubRelease,
	options?: { requireSignature?: boolean; catalogUrl?: string },
): Promise<ReleaseManifest | null> {
	const pubkey = options?.requireSignature
		? releaseManifestPubkey(options.catalogUrl, true)
		: process.env.CRIMSON_MANIFEST_PUBKEY?.trim() || undefined;
	const manifestAsset = (release.assets ?? []).find(
		(a) => a.name === "manifest.json",
	);
	if (!manifestAsset) {
		if (options?.requireSignature || pubkey)
			throw new UnsupportedVersion(
				"The release feed must include a signed manifest",
			);
		return null;
	}
	const key = resolveAssetUrl(manifestAsset.browser_download_url);
	let manifest = releaseManifests.get(key);
	if (!manifest) {
		const url = resolveAssetUrl(manifestAsset.browser_download_url);
		const response = await httpGet(url, {
			signal: AbortSignal.timeout(20_000),
		});
		raiseForStatus(response, url);
		manifest = (await response.json()) as ReleaseManifest;
		let sigOverride: string | undefined;
		if (manifest && !manifest.manifest_sig) {
			const sigAsset = (release.assets ?? []).find(
				(a) => a.name === "manifest.json.sig",
			);
			if (sigAsset?.browser_download_url) {
				const sigResp = await httpGet(
					resolveAssetUrl(sigAsset.browser_download_url),
					{ signal: AbortSignal.timeout(20_000) },
				);
				if (sigResp.ok) {
					sigOverride = (await sigResp.text()).trim();
				}
			}
		}
		await verifyReleaseManifest(manifest, { pubkeyHex: pubkey, sigOverride });
		if (sigOverride) manifest = { ...manifest, manifest_sig: sigOverride };
		releaseManifests.set(key, manifest);
	}
	// Recheck cached bytes against current trust, including after key rotation.
	return verifyReleaseManifest(manifest, { pubkeyHex: pubkey });
}

async function releaseSha256(
	release: GitHubRelease,
	name: string,
	digest?: string | null,
	requireSignature = false,
): Promise<string | undefined> {
	if (requireSignature || process.env.CRIMSON_MANIFEST_PUBKEY) {
		const manifest = await fetchReleaseManifest(release, { requireSignature });
		const sha = manifest?.assets?.[name]?.sha256;
		if (typeof sha !== "string" || !/^[0-9a-f]{64}$/i.test(sha))
			throw new UnsupportedVersion(
				"Missing signed SHA-256 for the requested release asset",
			);
		return sha.toLowerCase();
	}
	return digest?.startsWith("sha256:")
		? digest.slice("sha256:".length)
		: undefined;
}

/**
 * The browser interface a GitHub release declares in its manifest.json. A
 * release without a manifest, or a manifest without the field, predates the
 * field and is interface 1.
 */
export async function releaseInterface(
	release: GitHubRelease,
	options?: { requireSignature?: boolean; catalogUrl?: string },
): Promise<number> {
	const manifest = await fetchReleaseManifest(release, options);
	return Number(manifest?.interface ?? 1);
}

/** The interface recorded in an install's version.json at install time. */
export function installedInterface(installPath: string): number {
	const data = JSON.parse(
		fs.readFileSync(path.join(installPath, "version.json"), "utf-8"),
	) as { interface?: number };
	return Number(data.interface ?? 1);
}

/** Why a browser needs a newer package, and the command that gets one. */
export function upgradeMessage(version: Version, iface: number): string {
	return (
		`Crimson v${version.fullString} needs a newer crimson package: it uses browser interface ` +
		`${iface}, and this package supports ${CONSTRAINTS.MIN_INTERFACE}-` +
		`${CONSTRAINTS.INTERFACE}. Upgrade with \`npm install crimson@latest\`.`
	);
}

export function incompatibleMessage(version: Version, iface: number): string {
	return (
		`${upgradeMessage(version, iface)} ` +
		"Or run `crimson fetch` to install a browser this package supports."
	);
}

/** A build the last `crimson sync` found that needs a newer package. */
export interface IncompatibleBuild {
	repo: string;
	version: string;
	build: string;
	interface: number;
}

let outdatedWarned = false;

/**
 * Warn once when the last `crimson sync` found a browser release that needs
 * a newer package. Reads the sync cache, so a launch makes no request.
 */
export function warnIfPackageOutdated(): void {
	if (outdatedWarned) return;
	const newer = (loadRepoCache().incompatible ?? []) as IncompatibleBuild[];
	if (!newer.length) return;
	outdatedWarned = true;
	const versionOf = (v: IncompatibleBuild) => new Version(v.build, v.version);
	const newest = newer.reduce((a, b) =>
		versionOf(b).compare(versionOf(a)) > 0 ? b : a,
	);
	warn(upgradeMessage(versionOf(newest), newest.interface));
}

/** Test hook: forget that the warning was already issued. */
export function resetOutdatedWarning(): void {
	outdatedWarned = false;
}

function resolveDefaultDownloadBase(baseUrl?: string): string {
	const raw = (baseUrl ?? getDownloadBaseUrl() ?? "").replace(/\/+$/, "");
	if (!raw) return DEFAULT_DOWNLOAD_BASE_URL;
	if (raw.endsWith("/releases")) {
		return `${raw.slice(0, -"/releases".length)}/download`;
	}
	if (isDirectArchiveUrl(raw)) {
		const idx = raw.lastIndexOf("/");
		return idx > 0 ? raw.slice(0, idx) : raw;
	}
	return raw;
}

function dirHasFontFiles(dir: string): boolean {
	if (!fs.existsSync(dir)) return false;
	const stack = [dir];
	while (stack.length > 0) {
		const current = stack.pop();
		if (!current) continue;
		let entries: fs.Dirent[];
		try {
			entries = fs.readdirSync(current, { withFileTypes: true });
		} catch {
			continue;
		}
		for (const entry of entries) {
			const full = path.join(current, entry.name);
			if (entry.isDirectory()) {
				stack.push(full);
			} else if (
				entry.isFile() &&
				FONT_FILE_SUFFIXES.some((s) => entry.name.toLowerCase().endsWith(s))
			) {
				return true;
			}
		}
	}
	return false;
}

function browserResourcesDir(installDir: string): string {
	const macRes = path.join(installDir, "Crimson.app", "Contents", "Resources");
	return fs.existsSync(macRes) && fs.statSync(macRes).isDirectory()
		? macRes
		: installDir;
}

function linkOrCopyFontsDir(srcFonts: string, dstFonts: string): void {
	if (fs.existsSync(dstFonts)) return;
	try {
		fs.symlinkSync(
			srcFonts,
			dstFonts,
			process.platform === "win32" ? "junction" : "dir",
		);
		return;
	} catch {
		// Fall through to recursive copy when symlinks/junctions are disallowed.
	}
	fs.cpSync(srcFonts, dstFonts, { recursive: true });
}

/**
 * Ensure the matching per-OS font pack is cached once and exposed for a split
 * install. Monolithic archives that already bundle `fonts/` return immediately.
 * On macOS, code-signed `Crimson.app` bundles are never mutated after signing.
 */
export async function ensureFontsInstalled(
	installDir: string,
	options?: {
		osShort?: string;
		release?: GitHubRelease;
		baseUrl?: string;
	},
): Promise<string | null> {
	const skip = (process.env[SKIP_FONTS_ENV] ?? "").trim().toLowerCase();
	if (["1", "true", "yes", "on"].includes(skip)) return null;

	const resDir = browserResourcesDir(installDir);
	const dstFonts = path.join(resDir, "fonts");
	if (dirHasFontFiles(dstFonts)) return dstFonts;

	let meta: Record<string, unknown> = {};
	const vjPath = path.join(installDir, "version.json");
	if (fs.existsSync(vjPath)) {
		try {
			meta = JSON.parse(fs.readFileSync(vjPath, "utf-8"));
		} catch {
			meta = {};
		}
	}
	const targetOs = options?.osShort ?? OS_NAME;
	const assetName = String(meta.fonts_asset ?? `crimson-fonts-${targetOs}.zip`);
	const expectedBundleSha = String(meta.fonts_bundle_sha256 ?? "").trim();

	const cacheParent = path.join(pkgmanDeps.installDir(), FONTS_CACHE_DIR_NAME);
	const cacheRoot = path.join(cacheParent, targetOs);
	const cachedFonts = path.join(cacheRoot, "fonts");
	const cachedStamp = path.join(cachedFonts, ".bundle-sha256");

	const isCacheValid = () =>
		dirHasFontFiles(cachedFonts) &&
		(!expectedBundleSha ||
			(fs.existsSync(cachedStamp) &&
				fs.readFileSync(cachedStamp, "utf-8").trim() === expectedBundleSha));

	if (!isCacheValid()) {
		let fontUrl: string | undefined;
		let expectedZipSha: string | undefined;
		let sha256Url: string | undefined;

		if (options?.release) {
			const match = (options.release.assets ?? []).find(
				(a) => (a.name ?? "").toLowerCase() === assetName.toLowerCase(),
			);
			if (match?.browser_download_url) {
				fontUrl = resolveAssetUrl(match.browser_download_url, options.baseUrl);
				expectedZipSha = await releaseSha256(
					options.release,
					match.name,
					match.digest,
					true,
				);
				sha256Url = findSidecarSha256Url(match, options.release);
			}
		}
		if (!fontUrl) {
			if (options?.release || process.env.CRIMSON_MANIFEST_PUBKEY)
				throw new UnsupportedVersion(
					"The signed release feed must include the requested font pack",
				);
			fontUrl = `${resolveDefaultDownloadBase(options?.baseUrl)}/${assetName}`;
			sha256Url = `${fontUrl}.sha256`;
		}

		fs.mkdirSync(cacheParent, { recursive: true });
		await withDownloadLock(cacheParent, async () => {
			if (isCacheValid()) return;
			const { flattenSingleRoot, verifySha256 } = await import(
				"camoucore/download.js"
			);
			const staging = fs.mkdtempSync(
				path.join(cacheParent, `.${targetOs}.staging-`),
			);
			const tempZip = path.join(
				cacheParent,
				`.${targetOs}.${process.pid}.${Date.now()}.zip.tmp`,
			);
			try {
				const out = fs.createWriteStream(tempZip);
				const done = (async () => {
					try {
						rprint(`Downloading font pack (${targetOs}): ${fontUrl}`);
						await downloadAsset(fontUrl as string, out);
					} finally {
						out.end();
					}
				})();
				await Promise.all([done, once(out, "close")]);
				if (!expectedZipSha && sha256Url) {
					expectedZipSha = await fetchSha256Sidecar(sha256Url, assetName);
				}
				verifySha256(tempZip, expectedZipSha, `Crimson fonts (${targetOs})`);
				await extractReleaseZip(tempZip, staging);
				flattenSingleRoot(staging);
				if (
					fs.existsSync(path.join(staging, "groups.json")) &&
					!fs.existsSync(path.join(staging, "fonts"))
				) {
					const wrapped = path.join(staging, "fonts");
					fs.mkdirSync(wrapped);
					for (const entry of fs.readdirSync(staging)) {
						if (entry !== "fonts") {
							fs.renameSync(
								path.join(staging, entry),
								path.join(wrapped, entry),
							);
						}
					}
				}
				if (fs.existsSync(cacheRoot)) {
					const backup = path.join(
						cacheParent,
						`.${targetOs}.old-${process.pid}`,
					);
					fs.rmSync(backup, { recursive: true, force: true });
					fs.renameSync(cacheRoot, backup);
					fs.renameSync(staging, cacheRoot);
					fs.rmSync(backup, { recursive: true, force: true });
				} else {
					fs.renameSync(staging, cacheRoot);
				}
			} finally {
				fs.rmSync(tempZip, { force: true });
				fs.rmSync(staging, { recursive: true, force: true });
			}
		});
	}

	const codeSig = path.join(
		installDir,
		"Crimson.app",
		"Contents",
		"_CodeSignature",
	);
	if (resDir !== installDir && fs.existsSync(codeSig)) {
		return cachedFonts;
	}
	linkOrCopyFontsDir(cachedFonts, dstFonts);
	return dstFonts;
}

/**
 * Fetch a release endpoint from CRIMSON_DOWNLOAD_URL when set, else Cloudflare
 * R2 (DEFAULT_RELEASES_URL) with seamless fallback to api.github.com.
 */
async function fetchReleaseJson<T>(apiPath: string): Promise<T | null> {
	const explicitBase = getDownloadBaseUrl();
	if (explicitBase) {
		const url = resolveApiUrl(apiPath, explicitBase);
		const response = await httpGet(url, {
			signal: AbortSignal.timeout(20_000),
		});
		if (response.status === 404 && apiPath.includes("/releases/tags/")) {
			return null;
		}
		raiseForStatus(response, url);
		return (await response.json()) as T;
	}

	const r2Url = resolveApiUrl(apiPath, DEFAULT_RELEASES_URL);
	try {
		const response = await httpGet(r2Url, {
			signal: AbortSignal.timeout(20_000),
		});
		if (response.ok) return (await response.json()) as T;
		if (![404, 502, 503, 504].includes(response.status)) {
			raiseForStatus(response, r2Url);
		}
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		if (!/fetch|network|timeout|abort|404|502|503|504/i.test(message)) {
			throw error;
		}
	}

	const fallbackUrl = resolveApiUrl(apiPath, "");
	const response = await httpGet(fallbackUrl, {
		signal: AbortSignal.timeout(20_000),
	});
	if (response.status === 404 && apiPath.includes("/releases/tags/")) {
		return null;
	}
	raiseForStatus(response, fallbackUrl);
	return (await response.json()) as T;
}

/** A GitHub repo's releases (or commercial CDN releases), newest first. */
async function githubReleases(repo: string): Promise<GitHubRelease[]> {
	const data = await fetchReleaseJson<GitHubRelease[]>(
		`repos/${repo}/releases`,
	);
	return data ?? [];
}

/**
 * Information about an available Crimson version on GitHub.
 */
export class AvailableVersion {
	version: Version;
	url: string;
	isPrerelease: boolean;
	assetId?: number;
	assetSize?: number;
	assetUpdatedAt?: string;
	sha256?: string;
	assetCreatedAt?: string;
	interface = 1;
	sha256Url?: string;
	assetName?: string;
	release?: GitHubRelease;

	constructor(init: {
		version: Version;
		url: string;
		isPrerelease: boolean;
		assetId?: number;
		assetSize?: number;
		assetUpdatedAt?: string;
		sha256?: string;
		assetCreatedAt?: string;
		interface?: number;
		sha256Url?: string;
		assetName?: string;
		release?: GitHubRelease;
	}) {
		Object.assign(this, init);
		this.version = init.version;
		this.url = init.url;
		this.isPrerelease = init.isPrerelease;
	}

	/** First 8 hex chars of the sha256, or empty when unknown. */
	get sha8(): string {
		return (this.sha256 ?? "").slice(0, 8);
	}

	get display(): string {
		const pre = this.isPrerelease ? " (prerelease)" : "";
		return `v${this.version.fullString}${pre}`;
	}

	toMetadata(): Record<string, any> {
		return {
			version: this.version.version ?? null,
			build: this.version.build,
			prerelease: this.isPrerelease,
			asset_id: this.assetId ?? null,
			asset_size: this.assetSize ?? null,
			asset_updated_at: this.assetUpdatedAt ?? null,
			sha256: this.sha256 ?? null,
			created_at: this.assetCreatedAt ?? null,
			interface: this.interface,
		};
	}
}

/**
 * Handles fetching and installing Crimson.
 */
export class CrimsonFetcher {
	githubRepos: string[];
	githubRepo: string;
	isPrerelease = false;
	repoConfig: RepoConfig;
	arch: string;
	pattern: RegExp;
	installedSha256?: string;
	release?: GitHubRelease;
	installedSha256Url?: string;
	installedAssetName?: string;
	installedCreatedAt?: string;
	installedInterface = 1;
	_versionObj?: Version;
	_selectedVersion?: AvailableVersion;
	_url?: string;

	constructor(repoConfig?: RepoConfig, selectedVersion?: AvailableVersion) {
		this.repoConfig = repoConfig ?? RepoConfig.getDefault();
		this.githubRepos = this.repoConfig.repos;
		this.githubRepo = this.githubRepos[0];
		this.arch = this.getPlatformArch();
		this.pattern = this.repoConfig.buildPattern();

		if (selectedVersion) {
			this._selectedVersion = selectedVersion;
			this._versionObj = selectedVersion.version;
			this._url = selectedVersion.url;
			this.isPrerelease = selectedVersion.isPrerelease;
			this.installedSha256 = selectedVersion.sha256;
			this.installedSha256Url = selectedVersion.sha256Url;
			this.installedAssetName = selectedVersion.assetName;
			this.installedCreatedAt = selectedVersion.assetCreatedAt;
			this.installedInterface = selectedVersion.interface;
			this.release = selectedVersion.release;
		}
	}

	/**
	 * The Python constructor calls fetch_latest() inline; downloads are async in
	 * JS, so callers do `await new CrimsonFetcher().init()` instead.
	 */
	async init(): Promise<this> {
		if (!this._versionObj) {
			await this.fetchLatest();
		}
		return this;
	}

	/** First 8 hex chars of the installed asset sha, or empty. */
	get installedSha8(): string {
		return (this.installedSha256 ?? "").slice(0, 8);
	}

	/**
	 * Match a release asset against version constraints, OS, and arch.
	 */
	checkAsset(
		asset: GitHubAsset,
		release?: GitHubRelease,
	): [Version, string] | null {
		const match = this.pattern.exec(asset.name);
		if (!match?.groups) return null;

		const version = new Version(match.groups.build, match.groups.version);
		// A released library installs exactly the browser it was released with
		// (browser-pin.ts), unless the user explicitly chose something else.
		const pin = effectivePin(loadConfig());
		if (
			pin &&
			!pinMatches(
				pin,
				this.repoConfig.name,
				match.groups.version,
				match.groups.build,
			)
		) {
			return null;
		}
		const isPrerelease = Boolean(release?.prerelease) || version.isAlpha;
		if (!pin && !this.repoConfig.isVersionSupported(version, isPrerelease)) {
			return null;
		}

		const digest = asset.digest ?? "";
		if (digest.startsWith("sha256:")) {
			this.installedSha256 = digest.slice("sha256:".length);
		}
		this.installedSha256Url = findSidecarSha256Url(asset, release);
		this.installedAssetName = asset.name;
		this.installedCreatedAt = asset.created_at;

		return [version, resolveAssetUrl(asset.browser_download_url)];
	}

	/**
	 * Whether a release whose asset checkAsset() matched may be used. The
	 * Python twin decides this inside check_asset(); reading a manifest is
	 * async here, so it is a separate step.
	 */
	async acceptRelease(
		release: GitHubRelease,
		[version]: [Version, string],
	): Promise<boolean> {
		const iface = await releaseInterface(release, { requireSignature: true });
		if (!interfaceSupported(iface)) {
			rprint(incompatibleMessage(version, iface), "yellow");
			return false;
		}
		const manifest = await fetchReleaseManifest(release, { requireSignature: true });
		if (manifest) {
			enforceMinSafeVersion(version.version ?? "", version.build, {
				minSafeVersion: manifest.min_safe_version,
				approvedVersions: manifest.approved_versions,
			});
		}
		if (this.installedAssetName) {
			this.installedSha256 = await releaseSha256(
				release,
				this.installedAssetName,
				undefined,
				true,
			);
		}
		this.installedInterface = iface;
		this.release = release;
		return true;
	}

	missingAssetError(): never {
		throw new MissingRelease(
			`No matching release found for ${OS_NAME} ${this.arch} in the ` +
				"supported range. Please update the crimson package.",
		);
	}

	protected getReleases(githubRepo: string): Promise<GitHubRelease[]> {
		return githubReleases(githubRepo);
	}

	/**
	 * Fetch the first matching release asset, trying fallback repos on failure.
	 * Honors CRIMSON_DOWNLOAD_URL (direct archive URL or custom CDN release API)
	 * and prefers standalone slim `crimson-*.zip` assets when available.
	 */
	async getAsset(): Promise<[Version, string]> {
		const directUrl = getDownloadBaseUrl();
		if (directUrl && isDirectArchiveUrl(directUrl)) {
			if (process.env.CRIMSON_MANIFEST_PUBKEY)
				throw new UnsupportedVersion(
					"Use the signed release feed instead of a direct archive URL",
				);
			const parsed = new URL(directUrl);
			const filename = path.posix.basename(parsed.pathname);
			const match = this.pattern.exec(filename);
			const version = match?.groups
				? new Version(match.groups.build, match.groups.version)
				: new Version("custom", "custom");
			this.installedAssetName = filename;
			const sidecar = new URL(directUrl);
			sidecar.pathname = `${parsed.pathname}.sha256`;
			this.installedSha256Url = sidecar.toString();
			this.isPrerelease = version.isAlpha;
			return [version, directUrl];
		}

		let lastError: unknown;
		for (const repo of this.githubRepos) {
			try {
				const releases = await this.getReleases(repo);
				for (const release of releases) {
					const sortedAssets = [...(release.assets ?? [])].sort((a, b) => {
						const tierDiff =
							assetPreferenceTier(a.name) - assetPreferenceTier(b.name);
						return tierDiff !== 0 ? tierDiff : a.name.localeCompare(b.name);
					});
					for (const asset of sortedAssets) {
						const data = this.checkAsset(asset, release);
						if (data && (await this.acceptRelease(release, data))) {
							this.githubRepo = repo;
							this.isPrerelease = release.prerelease ?? false;
							return data;
						}
					}
				}
			} catch (error) {
				lastError = error;
			}
		}

		if (lastError) throw lastError;
		this.missingAssetError();
	}

	getPlatformArch(): string {
		const arch = (this.repoConfig ?? RepoConfig.getDefault()).getArch();
		if (!OS_ARCH_MATRIX[OS_NAME].includes(arch)) {
			throw new UnsupportedArchitecture(
				`Architecture ${arch} is not supported for ${OS_NAME}`,
			);
		}
		return arch;
	}

	/**
	 * Fetch the latest crimson release for the current platform.
	 */
	async fetchLatest(): Promise<void> {
		const [versionObj, url] = await this.getAsset();
		this._versionObj = versionObj;
		this._url = url;
	}

	static async downloadFile(
		file: Writable,
		url: string,
		options?: { resumePath?: string },
	): Promise<void> {
		rprint(`Downloading package: ${url}`);
		await downloadAsset(url, file, options);
	}

	/**
	 * Download and install crimson to a versioned subdirectory.
	 */
	async install(replace: boolean = false): Promise<boolean> {
		if (this._selectedVersion) await this.revalidateSelectedVersion();
		const installed = await installVersioned(this, replace);
		ensureBrowserProfileDir();
		const active = getActivePath();
		if (active) {
			const exePath =
				OS_NAME === "mac"
					? path.resolve(
							active,
							"Crimson.app",
							"Contents",
							"Resources",
							LAUNCH_FILE[OS_NAME],
						)
					: path.resolve(active, LAUNCH_FILE[OS_NAME]);
			const { maybeEnsureWidevineForLaunch } = await import("./widevine.js");
			await maybeEnsureWidevineForLaunch(exePath);
		}
		return installed;
	}

	private async revalidateSelectedVersion(): Promise<void> {
		const selected = this._selectedVersion;
		if (!selected) return;

		let release = selected.release;
		if (!release) {
			const tag = `v${selected.version.fullString}`;
			for (const repo of this.githubRepos) {
				release = await fetchReleaseJson<GitHubRelease>(
					`repos/${repo}/releases/tags/${tag}`,
				) ?? undefined;
				if (release) break;
			}
			if (!release) throw new MissingRelease(`No signed release found for ${tag}`);
		}

		const manifest = await fetchReleaseManifest(release, { requireSignature: true });
		if (
			!manifest ||
			manifest.version !== selected.version.version ||
			manifest.release !== selected.version.build
		) {
			throw new UnsupportedVersion(
				"The signed release does not match the selected build",
			);
		}
		const asset = (release.assets ?? []).find((item) => {
			if (selected.assetName && item.name !== selected.assetName) return false;
			const match = this.pattern.exec(item.name);
			return Boolean(
				match?.groups &&
				match.groups.version === selected.version.version &&
				match.groups.build === selected.version.build,
			);
		});
		if (!asset?.browser_download_url)
			throw new MissingRelease(
				`The signed release does not contain ${selected.version.fullString}`,
			);

		const digest = await releaseSha256(release, asset.name, undefined, true);
		if (!digest)
			throw new UnsupportedVersion(
				"Missing signed SHA-256 for the requested release asset",
			);
		if (selected.sha256 && selected.sha256.toLowerCase() !== digest.toLowerCase())
			throw new UnsupportedVersion(
				"The cached release digest does not match the signed release",
			);
		selected.release = release;
		selected.assetName = asset.name;
		selected.sha256 = digest;
		selected.sha256Url = findSidecarSha256Url(asset, release);
		selected.url = resolveAssetUrl(asset.browser_download_url);
		this.release = release;
		this._url = selected.url;
		this.installedAssetName = asset.name;
		this.installedSha256 = digest;
		this.installedSha256Url = selected.sha256Url;
		this.installedInterface = Number(manifest.interface ?? 1);
	}

	get url(): string {
		if (!this._url) {
			throw new ValueError(
				"Url is not available. Make sure to run init() first.",
			);
		}
		return this._url;
	}

	get version(): string {
		if (!this._versionObj?.version) {
			throw new ValueError(
				"Version is not available. Make sure to run init() first.",
			);
		}
		return this._versionObj.version;
	}

	get build(): string {
		if (!this._versionObj) {
			throw new ValueError(
				"Build information is not available. Make sure to run init() first.",
			);
		}
		return this._versionObj.build;
	}

	get verstr(): string {
		if (!this._versionObj) {
			throw new ValueError(
				"Version is not available. Make sure to run init() first.",
			);
		}
		return this._versionObj.fullString;
	}
}

/**
 * Fetch all supported versions from GitHub for the current platform. With
 * includeIncompatible, builds that need a newer package are returned too
 * (check `interfaceSupported(v.interface)`) instead of being reported.
 */
export async function listAvailableVersions(
	repoConfig?: RepoConfig,
	includePrerelease: boolean = true,
	spoofOs?: string,
	spoofArch?: string,
	includeIncompatible: boolean = false,
): Promise<AvailableVersion[]> {
	const config = repoConfig ?? RepoConfig.getDefault();
	const pattern = config.buildPattern(spoofOs, spoofArch);

	const osName = spoofOs ?? OS_NAME;
	const arch = config.getArch(spoofArch);
	if (!(OS_ARCH_MATRIX[osName] ?? []).includes(arch)) {
		throw new UnsupportedArchitecture(
			`Architecture ${arch} is not supported for ${osName}`,
		);
	}

	let releases: GitHubRelease[] = [];
	let lastError: unknown;
	for (const repo of config.repos) {
		try {
			releases = await githubReleases(repo);
			break;
		} catch (error) {
			lastError = error;
		}
	}
	if (!releases.length && lastError) throw lastError;

	const versions: AvailableVersion[] = [];
	for (const release of releases) {
		versions.push(
			...(await releaseVersions(
				release,
				config,
				pattern,
				includePrerelease,
				includeIncompatible,
			)),
		);
	}

	versions.sort((a, b) => {
		const byVersion = b.version.compare(a.version);
		if (byVersion !== 0) return byVersion;
		return comparePyStr(b.assetCreatedAt ?? "", a.assetCreatedAt ?? "");
	});
	return versions;
}

/**
 * The supported builds the release tagged `tag` holds for this platform, read
 * with one API call per repo of the source. Empty when no repo has the tag.
 */
export async function taggedVersions(
	repoConfig: RepoConfig,
	tag: string,
	osShort?: string,
	arch?: string,
): Promise<AvailableVersion[]> {
	for (const repo of repoConfig.repos) {
		const release = await fetchReleaseJson<GitHubRelease>(
			`repos/${repo}/releases/tags/${tag}`,
		);
		if (!release) continue;
		return releaseVersions(
			release,
			repoConfig,
			repoConfig.buildPattern(osShort, arch),
		);
	}
	return [];
}

/** Save the paired release without installing a foreign executable into the host cache. */
export async function downloadArchives(
	osShort: string,
	arch: string,
	destination: string,
	coreOnly: boolean,
): Promise<void> {
	const pin = loadPin();
	const config = pin
		? RepoConfig.findByName(pin.repoName)
		: RepoConfig.getDefault();
	if (!config)
		throw new UnsupportedVersion("Unknown browser repository in SDK pin");
	const versions = pin
		? await taggedVersions(config, pin.tag, osShort, arch)
		: await listAvailableVersions(config, true, osShort, arch);
	const selected = versions.find(
		(v) => !pin || v.version.fullString === pinSpec(pin),
	);
	if (!selected?.release)
		throw new MissingRelease(`No compatible release for ${osShort}/${arch}`);
	const { release, version } = selected;
	const manifest = await fetchReleaseManifest(release, { requireSignature: true });
	if (
		!manifest ||
		manifest.version !== version.version ||
		manifest.release !== version.build
	)
		throw new UnsupportedVersion(
			"The signed release does not match the selected build",
		);
	enforceMinSafeVersion(version.version ?? "", version.build, {
		minSafeVersion: manifest.min_safe_version,
		approvedVersions: manifest.approved_versions,
	});
	if (!/^[0-9.]+-[A-Za-z0-9.]+$/.test(version.fullString))
		throw new UnsupportedVersion("Invalid release version");
	const names = [`crimson-${version.fullString}-${osShort}.${arch}.zip`];
	if (!coreOnly) names.push(`crimson-fonts-${osShort}.zip`);
	const assets = await Promise.all(
		names.map(async (name) => {
			const asset = release.assets.find((a) => a.name === name);
			if (!asset) throw new MissingRelease(`Missing archive: ${name}`);
			return {
				name,
				url: resolveAssetUrl(asset.browser_download_url),
				expected: await releaseSha256(release, name, undefined, true),
			};
		}),
	);
	const dir = path.resolve(destination);
	const { verifySha256 } = await import("camoucore/download.js");
	await withDownloadLock(dir, async () => {
		for (const { name, url, expected } of assets) {
			const target = path.join(dir, name);
			const current = fs.lstatSync(target, { throwIfNoEntry: false });
			if (current) {
				if (!current.isFile()) throw new Error(`Refusing non-file: ${name}`);
				verifySha256(target, expected, name);
			} else {
				const tmp = fs.mkdtempSync(path.join(dir, ".crimson-"));
				const partial = path.join(tmp, name);
				try {
					const stream = fs.createWriteStream(partial);
					const closed = once(stream, "close");
					await Promise.all([
						downloadAsset(url, stream).finally(() => stream.end()),
						closed,
					]);
					verifySha256(partial, expected, name);
					fs.linkSync(partial, target);
				} finally {
					fs.rmSync(tmp, { recursive: true, force: true });
				}
			}
			rprint(`Verified ${target}`);
		}
	});
}

/**
 * The release's assets that match `pattern` and the source's version range.
 */
async function releaseVersions(
	release: GitHubRelease,
	config: RepoConfig,
	pattern: RegExp,
	includePrerelease = true,
	includeIncompatible = false,
): Promise<AvailableVersion[]> {
	const isPrerelease = release.prerelease ?? false;
	if (isPrerelease && !includePrerelease) return [];

	const versions: AvailableVersion[] = [];
	const sortedAssets = [...(release.assets ?? [])].sort((a, b) => {
		const tierDiff = assetPreferenceTier(a.name) - assetPreferenceTier(b.name);
		return tierDiff !== 0 ? tierDiff : a.name.localeCompare(b.name);
	});
	for (const asset of sortedAssets) {
		const match = pattern.exec(asset.name);
		if (!match?.groups) continue;

		const version = new Version(match.groups.build, match.groups.version);
		const assetPrerelease = isPrerelease || version.isAlpha;
		if (assetPrerelease && !includePrerelease) continue;
		if (!config.isVersionSupported(version, assetPrerelease)) continue;
		const iface = await releaseInterface(release);
		if (!interfaceSupported(iface) && !includeIncompatible) {
			rprint(incompatibleMessage(version, iface), "yellow");
			continue;
		}

		const sha256 = await releaseSha256(release, asset.name, asset.digest);
		const sha256Url = findSidecarSha256Url(asset, release);

		versions.push(
			new AvailableVersion({
				version,
				url: resolveAssetUrl(asset.browser_download_url),
				isPrerelease: assetPrerelease,
				assetId: asset.id,
				assetSize: asset.size,
				assetUpdatedAt: asset.updated_at,
				sha256,
				assetCreatedAt: asset.created_at,
				interface: iface,
				sha256Url,
				assetName: asset.name,
				release,
			}),
		);
	}
	return versions;
}

/**
 * Get the full version string of the active install.
 */
export function installedVerStr(fromDir?: string): string {
	// An explicit directory (the folder holding a sandbox/alt-version
	// executable_path) reads that build's version.json instead of the active
	// install's. Mac-bundle aware: an executable inside
	// Crimson.app/Contents/MacOS/ belongs to an install whose version.json sits
	// three levels up -- unless a deployment stamped one beside the binary.
	if (fromDir) {
		let dir = fromDir;
		if (
			path.basename(dir) === "MacOS" &&
			!fs.existsSync(path.join(dir, "version.json"))
		) {
			dir = path.dirname(path.dirname(path.dirname(dir)));
		}
		return Version.fromPath(dir).fullString;
	}

	const active = getActivePath();
	if (active === null) throw notInstalledError();
	const version = Version.fromPath(active);
	if (path.basename(path.dirname(path.dirname(active))) === "browsers") {
		warnIfUnpaired(
			path.basename(path.dirname(active)),
			version.version ?? "",
			version.build,
		);
	}
	return version.fullString;
}

/**
 * Whether INSTALL_DIR's root holds a supported build.
 *
 * Only the pre-multiversion flat layout wrote version.json at the root; the
 * versioned layout keeps it under browsers/<repo>/<version>/. A missing root
 * version.json means "no legacy install here", so the caller should fall
 * through to a fetch rather than raise. The alpha.1 floor masked this: no
 * install was ever unsupported, so this branch was never reached.
 */
export function rootInstallSupported(): boolean {
	try {
		return Version.fromPath().isSupported();
	} catch (error) {
		if (error instanceof FileNotFoundError) return false;
		throw error;
	}
}

/** What is missing -- the paired build, a pin, or a channel -- and how to get it. */
function notInstalledError(): CrimsonNotInstalled {
	const config = loadConfig();
	const pin = effectivePin(config);
	const pinned = config.pinned;
	const channel = config.channel || getDefaultChannel();
	const missing = pin
		? `${pin.repoName} ${pinSpec(pin)}, the browser this crimson release pairs with,`
		: pinned
			? `${channel}/${pinned}`
			: channel;
	return new CrimsonNotInstalled(
		`${missing} is not installed. Please run \`crimson fetch\` to install.`,
	);
}

/**
 * The part of the Python twin's crimson_path() that runs before it would
 * download: returns the install to use, or null when a fetch is needed (only
 * possible with `downloadIfMissing`; otherwise the Python errors are raised).
 */
function resolveInstalledPath(downloadIfMissing: boolean): string | null {
	const installDir = pkgmanDeps.installDir();
	const active = getActivePath();
	if (active) {
		const installed = Version.fromPath(active);
		const iface = installedInterface(active);
		if (!interfaceSupported(iface)) {
			throw new UnsupportedVersion(incompatibleMessage(installed, iface));
		}
		if (installed.isSupported()) return active;
	}

	const entries = fs.existsSync(installDir)
		? fs.readdirSync(installDir).filter((name) => name !== LOCK_FILENAME)
		: [];
	if (entries.length === 0) {
		if (!downloadIfMissing) throw notInstalledError();
	} else if (rootInstallSupported()) {
		return installDir;
	} else if (!downloadIfMissing) {
		// Other builds are installed, but not the one this release pairs with.
		if (effectivePin(loadConfig())) throw notInstalledError();
		throw new UnsupportedVersion("Crimson executable is outdated.");
	}
	return null;
}

/**
 * Full path to the active crimson folder.
 *
 * This is the Python twin's crimson_path(download_if_missing=False): it is
 * called from synchronous path helpers, and a download is asynchronous in JS.
 * `ensureCrimsonInstalled()` is the download_if_missing=True half;
 * `launchOptions()` awaits it before any path lookup, so first-run
 * auto-download behaviour is preserved.
 */
export function crimsonPath(): string {
	return resolveInstalledPath(false) as string;
}

export interface EnsureInstalledOptions {
	autoDownload?: boolean;
	lockTimeoutMs?: number;
}

/**
 * Resolve the active browser, downloading it first when nothing usable is
 * installed. Acquires a cross-process lock at `<installDir>/.crimson-download.lock`
 * so concurrent workers wait on a single download instead of racing.
 */
export async function ensureCrimsonInstalled(
	options?: EnsureInstalledOptions,
): Promise<string> {
	const canDownload = isAutoDownloadEnabled(options?.autoDownload);
	const found = resolveInstalledPath(canDownload);
	if (found !== null) return found;

	const installDir = pkgmanDeps.installDir();
	return withDownloadLock(
		installDir,
		async () => {
			// Another worker may have completed the install while we waited.
			const afterWait = resolveInstalledPath(true);
			if (afterWait !== null) return afterWait;

			const fetcher = await pkgmanDeps.newFetcher();
			await fetcher.install();

			// Re-check rather than recurse.
			//
			// If the newest published build is still below the floor -- a library
			// published ahead of its browser release, or a repos source that does not
			// carry it -- install() is a no-op ("already installed") and recursing here
			// spun ~1000 fetch attempts into a stack overflow, having hammered the
			// GitHub API into a rate limit on the way. Say what is actually wrong.
			const active = getActivePath();
			if (active && Version.fromPath(active).isSupported()) {
				return active;
			}
			if (fs.existsSync(installDir) && rootInstallSupported()) {
				return installDir;
			}
			throw new UnsupportedVersion(
				"No available Crimson build satisfies this library's minimum " +
					`(${CONSTRAINTS.MIN_VERSION}). The matching browser release may not be ` +
					"published yet; wait for it, or install an older crimson release.",
			);
		},
		{ timeoutMs: options?.lockTimeoutMs },
	);
}

/**
 * A file the build ships, found from its executable: beside it, or in
 * Contents/Resources when the executable is a macOS app bundle's Contents/MacOS/.
 */
export function buildFile(executablePath: string, name: string): string {
	const directory = path.dirname(executablePath);
	return path.basename(directory) === "MacOS"
		? path.join(path.dirname(directory), "Resources", name)
		: path.join(directory, name);
}

/** Get the path to a file in the crimson directory. */
export function getPath(file: string): string {
	if (OS_NAME === "mac") {
		return path.resolve(
			crimsonPath(),
			"Crimson.app",
			"Contents",
			"Resources",
			file,
		);
	}
	return path.join(crimsonPath(), file);
}

/**
 * Get the path to the crimson executable.
 */
export function launchPath(browserPath?: string): string {
	let execPath: string;
	if (browserPath) {
		execPath =
			OS_NAME === "mac"
				? path.resolve(
						browserPath,
						"Crimson.app",
						"Contents",
						"Resources",
						LAUNCH_FILE[OS_NAME],
					)
				: path.join(browserPath, LAUNCH_FILE[OS_NAME]);
	} else {
		execPath = getPath(LAUNCH_FILE[OS_NAME]);
	}

	if (!fs.existsSync(execPath)) {
		throw new CrimsonNotInstalled(
			`Crimson is not installed at ${browserPath ?? crimsonPath()}. ` +
				"Please run `crimson fetch` to install.",
		);
	}
	return execPath;
}

/**
 * The executable of the installed build `specifier` names (the `browser`
 * launch option). Like `crimson set`, it overrides the pairing: it never
 * downloads, and it warns when the build is not the paired one.
 */
export function selectedLaunchPath(specifier: string): string {
	const installPath = findInstalledVersion(specifier);
	if (installPath === null) {
		throw new ValueError(
			`Browser version '${specifier}' not found. Run \`crimson list\` to see installed versions.`,
		);
	}
	const version = Version.fromPath(installPath);
	const iface = installedInterface(installPath);
	if (!interfaceSupported(iface)) {
		throw new UnsupportedVersion(incompatibleMessage(version, iface));
	}
	warnIfUnpaired(
		path.basename(path.dirname(installPath)),
		version.version ?? "",
		version.build,
	);
	return launchPath(installPath);
}

/**
 * chmod -R 755 on POSIX so the freshly-extracted binaries are executable.
 * (The zip does not carry usable permission bits on every platform.)
 */
export function makeExecutable(dir: string): void {
	if (OS_NAME === "win") return;
	try {
		execFileSync("chmod", ["-R", "755", dir]);
	} catch (error) {
		rprint(`Warning: could not chmod ${dir}: ${error}`, "yellow");
	}
}

/**
 * Format an asset timestamp as "Mon D", or "Mon D, YYYY" when the year differs.
 */
export function formatAssetDate(iso?: string, now?: Date): string {
	if (!iso) return "";
	const dt = new Date(iso);
	if (Number.isNaN(dt.getTime())) return "";
	const currentYear = (now ?? new Date()).getFullYear();
	const month = dt.toLocaleString("en-US", { month: "short" });
	if (dt.getFullYear() === currentYear) {
		return `${month} ${dt.getDate()}`;
	}
	return `${month} ${dt.getDate()}, ${dt.getFullYear()}`;
}
