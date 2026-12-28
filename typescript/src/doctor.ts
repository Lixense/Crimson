/**
 * Environment and installation diagnostics for `crimson doctor` / `crimsonbrowser doctor`.
 *
 * TypeScript twin of python/src/crimson/doctor.py.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { LIBRARY_VERSION } from "./__version__.js";
import * as clienthints from "./clienthints.js";
import * as coherence from "./coherence.js";
import { fromFpgen } from "./fingerprints.js";
import { LicenseError, parseLease, verifyLeaseLocally } from "./licensing.js";
import { getActivePath, listInstalled } from "./multiversion.js";
import {
	ARCH_MAP,
	LAUNCH_FILE,
	OS_ARCH_MATRIX,
	OS_MAP,
	OS_NAME,
} from "./paths.js";
import {
	buildFile,
	getDownloadBaseUrl,
	getLicenseKey,
	installedInterface,
	interfaceSupported,
	isAutoDownloadEnabled,
	pkgmanDeps,
	Version,
} from "./pkgman.js";
import {
	ALLOWED_OS_TARGETS,
	drawFingerprint,
	launchConfig,
	type ProxyInput,
	type TargetOS,
} from "./utils.js";
import {
	cachedWidevineDir,
	discoverLocalWidevine,
	getPinnedWidevineSpec,
	isAutoWidevineEnabled,
	isWidevineInstalled,
	readWidevineVersion,
	targetWidevineDir,
	widevinePlatformKey,
} from "./widevine.js";

export type CheckStatus = "ok" | "warn" | "fail";

export interface DoctorCheck {
	name: string;
	status: CheckStatus;
	message: string;
	details: Record<string, unknown>;
}

export interface DoctorReport {
	ok: boolean;
	package: string;
	version: string;
	platform: {
		os: string;
		arch: string;
		system: string;
		machine: string;
	};
	checks: DoctorCheck[];
}

export interface DoctorOptions {
	executablePath?: string;
	skipFpgen?: boolean;
	platform?: NodeJS.Platform;
	env?: Record<string, string | undefined>;
	findOnPath?: (bin: string) => string | null;
}

const FONT_FILE_SUFFIXES = [".ttf", ".otf", ".ttc", ".woff", ".woff2", ".pfb"];
const MACHO_MAGICS = [
	Buffer.from([0xfe, 0xed, 0xfa, 0xce]),
	Buffer.from([0xce, 0xfa, 0xed, 0xfe]),
	Buffer.from([0xfe, 0xed, 0xfa, 0xcf]),
	Buffer.from([0xcf, 0xfa, 0xed, 0xfe]),
	Buffer.from([0xca, 0xfe, 0xba, 0xbe]),
	Buffer.from([0xbe, 0xba, 0xfe, 0xca]),
];
const OS_TARGET_NAME: Record<string, string> = {
	win: "windows",
	lin: "linux",
	mac: "macos",
};

function redactSecret(secret: string): string {
	if (secret.length >= 8) {
		return `${secret.slice(0, 4)}...(${secret.length} chars)`;
	}
	return `***(${secret.length} chars)`;
}

function sanitizeUrl(rawUrl: string): string {
	try {
		const parsed = new URL(rawUrl);
		if (parsed.username || parsed.password) {
			parsed.username = "";
			parsed.password = "";
			return parsed.toString();
		}
		return rawUrl;
	} catch {
		return rawUrl;
	}
}

function detectBinaryFormat(binaryPath: string): string | null {
	try {
		const fd = fs.openSync(binaryPath, "r");
		const buf = Buffer.alloc(4);
		try {
			const read = fs.readSync(fd, buf, 0, 4, 0);
			if (read < 2) return null;
		} finally {
			fs.closeSync(fd);
		}
		if (
			buf[0] === 0x7f &&
			buf[1] === 0x45 &&
			buf[2] === 0x4c &&
			buf[3] === 0x46
		) {
			return "lin";
		}
		if (buf[0] === 0x4d && buf[1] === 0x5a) {
			return "win";
		}
		if (MACHO_MAGICS.some((m) => buf.equals(m))) {
			return "mac";
		}
		return null;
	} catch {
		return null;
	}
}

function findBinaryOnPath(
	bin: string,
	env: Record<string, string | undefined>,
): string | null {
	const pathVar = env.PATH || env.Path || "";
	for (const dir of pathVar.split(path.delimiter)) {
		if (!dir) continue;
		const candidate = path.join(dir, bin);
		try {
			if (fs.statSync(candidate).isFile()) {
				fs.accessSync(candidate, fs.constants.X_OK);
				return candidate;
			}
		} catch {
			// Continue scanning PATH entries.
		}
	}
	return null;
}

function checkBinary(
	executablePath: string | undefined,
	env: Record<string, string | undefined>,
): [DoctorCheck, string | null] {
	const envExec = (env.CRIMSON_EXECUTABLE_PATH ?? "").trim() || undefined;
	const explicit = executablePath || envExec;

	if (explicit) {
		const binary = path.resolve(explicit);
		if (!fs.existsSync(binary) || !fs.statSync(binary).isFile()) {
			return [
				{
					name: "binary",
					status: "fail",
					message: `Configured binary does not exist: ${binary}`,
					details: { path: binary, source: "explicit" },
				},
				null,
			];
		}

		let verStr: string | null = null;
		let iface: number | null = null;
		let versionDir = path.dirname(binary);
		if (
			path.basename(versionDir) === "MacOS" &&
			!fs.existsSync(path.join(versionDir, "version.json"))
		) {
			versionDir = path.dirname(path.dirname(path.dirname(versionDir)));
		}
		if (fs.existsSync(path.join(versionDir, "version.json"))) {
			try {
				verStr = Version.fromPath(versionDir).fullString;
				iface = installedInterface(versionDir);
			} catch {
				verStr = null;
			}
		}
		if (iface !== null && !interfaceSupported(iface)) {
			return [
				{
					name: "binary",
					status: "fail",
					message: `Binary at ${binary} uses unsupported interface ${iface}`,
					details: { path: binary, version: verStr, interface: iface },
				},
				binary,
			];
		}
		return [
			{
				name: "binary",
				status: "ok",
				message: `Using binary at ${binary}${verStr ? ` (v${verStr})` : ""}`,
				details: {
					path: binary,
					version: verStr,
					interface: iface,
					source: "explicit",
				},
			},
			binary,
		];
	}

	const active = getActivePath();
	if (active === null) {
		const autoDl = isAutoDownloadEnabled();
		const msg = autoDl
			? "No Crimson binary installed yet; first launch will auto-download or run `crimson fetch`."
			: "No Crimson binary installed and CRIMSON_AUTO_DOWNLOAD is disabled; run `crimson fetch`.";
		return [
			{
				name: "binary",
				status: "warn",
				message: msg,
				details: {
					installed: false,
					install_dir: pkgmanDeps.installDir(),
					auto_download: autoDl,
				},
			},
			null,
		];
	}

	const binary =
		OS_NAME === "mac"
			? path.resolve(
					active,
					"Crimson.app",
					"Contents",
					"Resources",
					LAUNCH_FILE[OS_NAME],
				)
			: path.resolve(active, LAUNCH_FILE[OS_NAME]);

	if (!fs.existsSync(binary) || !fs.statSync(binary).isFile()) {
		return [
			{
				name: "binary",
				status: "fail",
				message: `Active install directory exists (${active}) but executable is missing: ${binary}`,
				details: { install_path: active, path: binary, installed: false },
			},
			null,
		];
	}

	let ver: Version;
	let iface: number;
	try {
		ver = Version.fromPath(active);
		iface = installedInterface(active);
	} catch (error) {
		return [
			{
				name: "binary",
				status: "fail",
				message: `Active install metadata at ${active} is unreadable: ${error}`,
				details: { install_path: active, path: binary },
			},
			binary,
		];
	}

	if (!interfaceSupported(iface)) {
		return [
			{
				name: "binary",
				status: "fail",
				message: `Installed Crimson v${ver.fullString} requires unsupported interface ${iface}.`,
				details: { path: binary, version: ver.fullString, interface: iface },
			},
			binary,
		];
	}

	if (!ver.isSupported()) {
		return [
			{
				name: "binary",
				status: "warn",
				message: `Installed Crimson v${ver.fullString} is below the minimum supported build.`,
				details: {
					path: binary,
					version: ver.fullString,
					interface: iface,
					supported: false,
				},
			},
			binary,
		];
	}

	return [
		{
			name: "binary",
			status: "ok",
			message: `Crimson v${ver.fullString} installed at ${binary}`,
			details: {
				path: binary,
				install_path: active,
				version: ver.fullString,
				interface: iface,
				installed: true,
			},
		},
		binary,
	];
}

function checkPlatform(
	binaryPath: string | null,
	plat: NodeJS.Platform,
): DoctorCheck {
	const rawMachine = os.arch().toLowerCase();
	const mappedOs = OS_MAP[plat];
	const mappedArch = ARCH_MAP[rawMachine];

	if (!mappedOs) {
		return {
			name: "platform",
			status: "fail",
			message: `Unsupported OS: ${plat}`,
			details: { system: plat, machine: rawMachine },
		};
	}
	if (!mappedArch || !(OS_ARCH_MATRIX[mappedOs] ?? []).includes(mappedArch)) {
		return {
			name: "platform",
			status: "fail",
			message: `Unsupported architecture ${rawMachine} for ${mappedOs}`,
			details: {
				os: mappedOs,
				system: plat,
				machine: rawMachine,
				arch: mappedArch ?? null,
			},
		};
	}

	const details: Record<string, unknown> = {
		os: mappedOs,
		arch: mappedArch,
		system: plat,
		machine: rawMachine,
	};
	if (binaryPath && fs.existsSync(binaryPath)) {
		const binOs = detectBinaryFormat(binaryPath);
		if (binOs !== null) {
			details.binary_format_os = binOs;
			if (binOs !== mappedOs) {
				return {
					name: "platform",
					status: "fail",
					message: `Binary format (${binOs}) does not match host OS (${mappedOs})`,
					details,
				};
			}
		}
	}

	return {
		name: "platform",
		status: "ok",
		message: `Supported host platform: ${mappedOs}/${mappedArch}`,
		details,
	};
}

function checkFonts(binaryPath: string | null): DoctorCheck {
	if (!binaryPath || !fs.existsSync(binaryPath)) {
		return {
			name: "fonts",
			status: "warn",
			message: "Skipped bundled font check (no Crimson binary installed yet).",
			details: { checked: false },
		};
	}

	let fontsDir = buildFile(binaryPath, "fonts");
	const fontconfigDir = buildFile(binaryPath, "fontconfig");
	if (!fs.existsSync(fontsDir)) {
		const cachedFonts = path.join(
			pkgmanDeps.installDir(),
			"fonts-cache",
			OS_NAME,
			"fonts",
		);
		if (fs.existsSync(cachedFonts)) fontsDir = cachedFonts;
	}
	let totalFonts = 0;
	const perGroup: Record<string, number> = {};

	if (fs.existsSync(fontsDir) && fs.statSync(fontsDir).isDirectory()) {
		const stack = [fontsDir];
		while (stack.length > 0) {
			const current = stack.pop();
			if (!current) continue;
			for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
				const full = path.join(current, entry.name);
				if (entry.isDirectory()) {
					stack.push(full);
				} else if (
					entry.isFile() &&
					FONT_FILE_SUFFIXES.some((s) => entry.name.toLowerCase().endsWith(s))
				) {
					totalFonts++;
					const rel = path.relative(fontsDir, current);
					const bucket = rel ? rel.split(path.sep)[0] : "root";
					perGroup[bucket] = (perGroup[bucket] ?? 0) + 1;
				}
			}
		}
	}

	const details = {
		fonts_dir: fontsDir,
		fontconfig_dir: fontconfigDir,
		fontconfig_present:
			fs.existsSync(fontconfigDir) && fs.statSync(fontconfigDir).isDirectory(),
		total_fonts: totalFonts,
		by_group: perGroup,
	};

	if (totalFonts > 0) {
		return {
			name: "fonts",
			status: "ok",
			message: `Found ${totalFonts} bundled font file(s) in ${fontsDir}`,
			details,
		};
	}
	return {
		name: "fonts",
		status: "warn",
		message: `No bundled font files found under ${fontsDir}`,
		details,
	};
}

function checkDisplay(
	plat: NodeJS.Platform,
	env: Record<string, string | undefined>,
	findOnPath?: (bin: string) => string | null,
): DoctorCheck {
	if (plat !== "linux") {
		return {
			name: "display",
			status: "ok",
			message: `Native display server available (${plat}).`,
			details: { platform: plat, native: true },
		};
	}

	const display = env.DISPLAY || null;
	const wayland = env.WAYLAND_DISPLAY || null;
	const xvfb = (findOnPath ?? ((b) => findBinaryOnPath(b, env)))("Xvfb");
	const details = {
		platform: plat,
		display,
		wayland_display: wayland,
		xvfb_path: xvfb,
	};
	if (display || wayland || xvfb) {
		const parts: string[] = [];
		if (display) parts.push(`DISPLAY=${display}`);
		if (wayland) parts.push(`WAYLAND_DISPLAY=${wayland}`);
		if (xvfb) parts.push(`Xvfb=${xvfb}`);
		return {
			name: "display",
			status: "ok",
			message: `Linux display ready (${parts.join(", ")}).`,
			details,
		};
	}
	return {
		name: "display",
		status: "warn",
		message:
			"No DISPLAY, WAYLAND_DISPLAY, or Xvfb found; install xvfb for headed/virtual mode.",
		details,
	};
}

function checkCommercialConfig(): DoctorCheck {
	const licenseKey = getLicenseKey();
	const downloadUrl = getDownloadBaseUrl();
	const autoDownload = isAutoDownloadEnabled();
	const sanitized = downloadUrl ? sanitizeUrl(downloadUrl) : null;

	const details: Record<string, unknown> = {
		license_key_configured: Boolean(licenseKey),
		license_key_redacted: licenseKey ? redactSecret(licenseKey) : null,
		download_url: sanitized,
		auto_download: autoDownload,
	};

	if (downloadUrl) {
		let valid = false;
		try {
			const parsed = new URL(downloadUrl);
			valid =
				(parsed.protocol === "http:" || parsed.protocol === "https:") &&
				Boolean(parsed.host);
		} catch {
			valid = false;
		}
		if (!valid) {
			return {
				name: "commercial_config",
				status: "fail",
				message: `Invalid CRIMSON_DOWNLOAD_URL (expected http(s)://...): ${sanitized}`,
				details,
			};
		}
	}

	const summary = [
		`license_key=${licenseKey ? "set" : "not set"}`,
		`download_url=${sanitized ?? "default (GitHub Releases)"}`,
		`auto_download=${autoDownload ? "enabled" : "disabled"}`,
	].join(", ");

	return {
		name: "commercial_config",
		status: "ok",
		message: summary,
		details,
	};
}

async function checkFpgen(): Promise<DoctorCheck> {
	const started = performance.now();
	const targetOs = OS_TARGET_NAME[OS_NAME] ?? "linux";
	try {
		const fp = await drawFingerprint(targetOs, null, null, null);
		const cfg = fromFpgen(fp, 158);
		clienthints.fillClientHints(cfg, OS_NAME, "158.0.0.0");
		const violations = coherence.apply(cfg, OS_NAME);
		const fatal = violations.filter((v) => coherence.FATAL_RULES.has(v.rule));
		const elapsedMs = Math.round((performance.now() - started) * 10) / 10;

		const details: Record<string, unknown> = {
			os: targetOs,
			keys_generated: Object.keys(cfg).length,
			webgl_renderer: cfg["webGl:renderer"] ?? null,
			screen: [cfg["screen.width"] ?? null, cfg["screen.height"] ?? null],
			repaired_violations: violations.length,
			fatal_violations: fatal.map((v) => v.rule),
			elapsed_ms: elapsedMs,
		};
		if (fatal.length > 0) {
			return {
				name: "fpgen",
				status: "fail",
				message: `fpgen coherence check failed with ${fatal.length} fatal violation(s)`,
				details,
			};
		}
		return {
			name: "fpgen",
			status: "ok",
			message: `fpgen coherence OK (${targetOs}, ${Object.keys(cfg).length} keys in ${elapsedMs}ms)`,
			details,
		};
	} catch (error) {
		const elapsedMs = Math.round((performance.now() - started) * 10) / 10;
		const message = error instanceof Error ? error.message : String(error);
		return {
			name: "fpgen",
			status: "fail",
			message: `fpgen smoke test failed: ${message}`,
			details: { os: targetOs, elapsed_ms: elapsedMs, error: message },
		};
	}
}

function checkWidevine(
	binaryPath: string | null,
	plat: NodeJS.Platform,
	env: Record<string, string | undefined>,
): DoctorCheck {
	const osKey = OS_MAP[plat] ?? OS_NAME;
	const pkey = widevinePlatformKey(osKey);
	const autoWv = isAutoWidevineEnabled(undefined, env);

	if (binaryPath) {
		const beside = targetWidevineDir(binaryPath);
		if (isWidevineInstalled(beside, { osName: osKey })) {
			const ver = readWidevineVersion(beside);
			return {
				name: "widevine",
				status: "ok",
				message: `Widevine CDM v${ver} installed beside binary (${beside})`,
				details: {
					installed: true,
					source: "bundled",
					version: ver,
					path: beside,
					platform: pkey,
				},
			};
		}
	}

	const cacheDir = cachedWidevineDir({ osName: osKey });
	if (isWidevineInstalled(cacheDir, { osName: osKey })) {
		const ver = readWidevineVersion(cacheDir);
		return {
			name: "widevine",
			status: "ok",
			message: `Widevine CDM v${ver} cached (${cacheDir})`,
			details: {
				installed: true,
				source: "cache",
				version: ver,
				path: cacheDir,
				platform: pkey,
			},
		};
	}

	const localCdm = discoverLocalWidevine({ osName: osKey, env });
	if (localCdm) {
		const ver = readWidevineVersion(localCdm);
		return {
			name: "widevine",
			status: "ok",
			message: `Local Google Chrome Widevine CDM v${ver} available (auto-copies on launch)`,
			details: {
				installed: true,
				source: "local-chrome",
				version: ver,
				path: localCdm,
				platform: pkey,
			},
		};
	}

	const pinned = getPinnedWidevineSpec(osKey);
	if (!pinned) {
		return {
			name: "widevine",
			status: "warn",
			message: `No desktop Widevine CDM binary published for ${pkey}; built-in capability fallback active.`,
			details: { installed: false, platform: pkey, auto_widevine: autoWv },
		};
	}

	const msg = autoWv
		? `Widevine CDM not yet cached; first launch or \`crimson widevine\` will auto-provision v${pinned.version}.`
		: "Widevine CDM not installed and CRIMSON_AUTO_WIDEVINE is disabled; run `crimson widevine`.";
	return {
		name: "widevine",
		status: "warn",
		message: msg,
		details: {
			installed: false,
			platform: pkey,
			pinned_version: pinned.version,
			auto_widevine: autoWv,
		},
	};
}

/** Run all Crimson environment and installation diagnostics. */
export async function runDoctor(
	options?: DoctorOptions,
): Promise<DoctorReport> {
	const plat = options?.platform ?? process.platform;
	const env = options?.env ?? process.env;
	const [binaryCheck, binaryPath] = checkBinary(options?.executablePath, env);

	const checks: DoctorCheck[] = [
		binaryCheck,
		checkPlatform(binaryPath, plat),
		checkFonts(binaryPath),
		checkWidevine(binaryPath, plat, env),
		checkDisplay(plat, env, options?.findOnPath),
		checkCommercialConfig(),
	];
	if (!options?.skipFpgen) {
		checks.push(await checkFpgen());
	}

	const ok = checks.every((c) => c.status !== "fail");
	const rawMachine = os.arch().toLowerCase();
	return {
		ok,
		package: "crimsonbrowser",
		version: LIBRARY_VERSION,
		platform: {
			os: OS_MAP[plat] ?? plat,
			arch: ARCH_MAP[rawMachine] ?? rawMachine,
			system: plat,
			machine: rawMachine,
		},
		checks,
	};
}

/** Render a human-readable diagnostic summary. */
export function formatDoctorReport(report: DoctorReport): string {
	const icons: Record<CheckStatus, string> = {
		ok: "[OK]",
		warn: "[WARN]",
		fail: "[FAIL]",
	};
	const lines = [
		`Crimson Doctor (${report.package} v${report.version} on ${report.platform.os}/${report.platform.arch})`,
		"",
	];
	for (const check of report.checks) {
		lines.push(
			`  ${icons[check.status].padEnd(6)} ${check.name.padEnd(18)} ${check.message}`,
		);
	}
	lines.push("");
	lines.push(
		report.ok ? "Status: OK" : "Status: FAILED (one or more checks failed)",
	);
	return lines.join("\n");
}

/** Print the doctor report as JSON or human-readable text. */
export function printDoctorReport(
	report: DoctorReport,
	asJson: boolean = false,
): void {
	if (asJson) {
		process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
		return;
	}
	process.stdout.write(`${formatDoctorReport(report)}\n`);
}

export interface SupportBundleOptions extends DoctorOptions {
	proxy?: ProxyInput | Record<string, unknown> | null;
	proxyTimeout?: number;
	proxy_timeout?: number;
	expectedCountry?: string | null;
	expected_country?: string | null;
	launchOptions?: Record<string, unknown> | null;
	launch_options?: Record<string, unknown> | null;
	now?: number;
}

export interface SupportBundle {
	schema_version: 1;
	format: "crimson-support-bundle-v1";
	generated_at: string;
	ok: boolean;
	sdk: {
		package: string;
		version: string;
		runtime: "node";
		runtime_version: string;
	};
	platform: {
		os: string;
		arch: string;
		system: string;
		machine: string;
		release: string;
	};
	browser: {
		installed: boolean;
		status: CheckStatus;
		version: string | null;
		interface: number | null;
		path: string | null;
		installed_versions: Array<{
			version: string;
			channel: string;
			active: boolean;
		}>;
	};
	widevine: {
		ready: boolean;
		status: CheckStatus;
		version: string | null;
		source: string | null;
		platform: string | null;
		path: string | null;
		message: string;
	};
	lease: {
		configured: boolean;
		status:
			| "not_configured"
			| "active"
			| "grace"
			| "expired"
			| "invalid"
			| "key_only";
		source: string | null;
		license_key_configured: boolean;
		tier: string | null;
		seats: number | null;
		ttl_remaining_sec: number | null;
		grace_remaining_sec: number | null;
		in_grace: boolean;
		expired: boolean;
		signature_verified: boolean | null;
		sealed_config_present: boolean;
		sealed_chunks_count: number;
		error?: string;
	};
	coherence: {
		status: CheckStatus;
		host_os: string;
		host_arch: string;
		allowed_target_oses: string[];
		webgl_renderer: unknown;
		repaired_violations: number;
		fatal_violations: unknown[];
		x86_on_arm_risk: boolean;
	};
	proxy_preflight: Record<string, unknown> | null;
	environment: Record<string, string>;
	checks: DoctorCheck[];
}

const URL_CRED_RE = /([A-Za-z][A-Za-z0-9+.-]*:\/\/)([^/@\s]+@)/g;
const LEASE_TOKEN_RE = /\b[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{64,}\b/g;
const UNIX_HOME_RE = /(\/(?:Users|home)\/)([^/\\\s"':]+)/g;
const WIN_HOME_RE = /([A-Za-z]:[\\/]+Users[\\/]+)([^/\\\s"':]+)/gi;
const SEALED_KEY_NAME_RE = /^CRIMSON_CONFIG_SEALED_\d+$/;
const SENSITIVE_OBJECT_KEYS = new Set([
	"license_key",
	"licenseKey",
	"lease",
	"sealed_key",
	"sealedKey",
	"nonce",
	"password",
	"secret",
	"token",
	"authorization",
]);

function escapeRegExp(raw: string): string {
	return raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function candidateUsernames(env: Record<string, unknown>): string[] {
	const set = new Set<string>();
	for (const k of ["USER", "USERNAME", "LOGNAME"]) {
		const v = env[k];
		if (typeof v === "string" && v.trim()) set.add(v.trim());
	}
	try {
		const u = os.userInfo().username;
		if (u) set.add(u);
	} catch {
		// Ignore container environments without passwd entry.
	}
	try {
		const base = path.basename(os.homedir());
		if (base) set.add(base);
	} catch {
		// Ignore homedir failure.
	}
	return Array.from(set).sort((a, b) => b.length - a.length);
}

function candidateHomeDirs(env: Record<string, unknown>): string[] {
	const rawHomes: string[] = [];
	try {
		rawHomes.push(os.homedir());
	} catch {
		// Ignore homedir failure.
	}
	for (const k of ["HOME", "USERPROFILE"]) {
		const v = env[k];
		if (typeof v === "string" && v.trim()) rawHomes.push(v.trim());
	}
	const variants = new Set<string>();
	for (const h of rawHomes) {
		const cleaned = h.replace(/[/\\]+$/, "");
		if (cleaned.length >= 4) {
			variants.add(cleaned);
			variants.add(cleaned.replaceAll("\\", "/"));
			variants.add(cleaned.replaceAll("/", "\\"));
		}
	}
	return Array.from(variants).sort((a, b) => b.length - a.length);
}

/** Redact credentials, leases, license keys, and home usernames from `text`. */
export function redactSupportText(
	text: string,
	options: {
		extraSecrets?: Iterable<string>;
		homeDirs?: Iterable<string>;
		usernames?: Iterable<string>;
	} = {},
): string {
	if (!text) return text;
	let out = text;

	const secrets = Array.from(options.extraSecrets ?? [])
		.filter((s) => typeof s === "string" && s.length >= 4)
		.sort((a, b) => b.length - a.length);
	for (const secret of secrets) {
		out = out.replaceAll(secret, "[REDACTED]");
	}

	out = out.replace(URL_CRED_RE, "$1[REDACTED]@");
	out = out.replace(LEASE_TOKEN_RE, "[REDACTED_LEASE]");

	for (const home of options.homeDirs ?? []) {
		if (process.platform === "win32") {
			out = out.replace(new RegExp(escapeRegExp(home), "gi"), "~");
		} else {
			out = out.replaceAll(home, "~");
		}
	}

	out = out.replace(WIN_HOME_RE, "$1[REDACTED]");
	out = out.replace(UNIX_HOME_RE, "$1[REDACTED]");

	for (const uname of options.usernames ?? []) {
		if (uname.length >= 2) {
			const flags = process.platform === "win32" ? "gi" : "g";
			const re = new RegExp(
				`([\\\\/])${escapeRegExp(uname)}(?=[\\\\/]|$)`,
				flags,
			);
			out = out.replace(re, "$1[REDACTED]");
		}
	}
	return out;
}

/** Recursively redact secrets, proxy credentials, sealed chunks, and usernames. */
export function redactSupportData<T>(
	value: T,
	options: {
		extraSecrets?: Iterable<string>;
		homeDirs?: Iterable<string>;
		usernames?: Iterable<string>;
	} = {},
): T {
	if (typeof value === "string") {
		return redactSupportText(value, options) as unknown as T;
	}
	if (Array.isArray(value)) {
		return value.map((item) =>
			redactSupportData(item, options),
		) as unknown as T;
	}
	if (value && typeof value === "object") {
		const out: Record<string, unknown> = {};
		for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
			if (
				SEALED_KEY_NAME_RE.test(key) ||
				key === "CRIMSON_LICENSE_KEY" ||
				key === "CRIMSON_LEASE" ||
				(SENSITIVE_OBJECT_KEYS.has(key) &&
					(v === null || typeof v !== "object"))
			) {
				out[key] =
					v !== null && v !== undefined && v !== "" && v !== false
						? "[REDACTED]"
						: v;
			} else if (key === "license_key_redacted" && v) {
				out[key] = "[REDACTED]";
			} else if (
				key === "proxy:socks5Credentials" &&
				v &&
				typeof v === "object" &&
				!Array.isArray(v)
			) {
				const masked: Record<string, string> = {};
				for (const ep of Object.keys(v as Record<string, unknown>)) {
					masked[ep] = "[REDACTED]";
				}
				out[key] = masked;
			} else if (key === "username" && v) {
				out[key] = "[REDACTED]";
			} else {
				out[key] = redactSupportData(v, options);
			}
		}
		return out as unknown as T;
	}
	return value;
}

function inspectLeaseStatus(
	mergedEnv: Record<string, unknown>,
	nowSec: number | undefined,
	extraSecrets: Set<string>,
): SupportBundle["lease"] {
	const currentTs = nowSec ?? Date.now() / 1000;
	const licKey = String(
		mergedEnv.CRIMSON_LICENSE_KEY ?? getLicenseKey() ?? "",
	).trim();
	if (licKey) extraSecrets.add(licKey);

	const sealedKeys = Object.keys(mergedEnv).filter(
		(k) =>
			SEALED_KEY_NAME_RE.test(k) &&
			mergedEnv[k] !== undefined &&
			mergedEnv[k] !== null &&
			mergedEnv[k] !== "",
	);
	for (const sk of sealedKeys) {
		const sval = mergedEnv[sk];
		if (typeof sval === "string" && sval) extraSecrets.add(sval);
	}

	let rawLease = String(mergedEnv.CRIMSON_LEASE ?? "").trim();
	let leaseSource: string | null = rawLease ? "env" : null;
	const leaseFile = String(mergedEnv.CRIMSON_LEASE_FILE ?? "").trim();
	if (!rawLease && leaseFile && fs.existsSync(leaseFile)) {
		try {
			rawLease = fs.readFileSync(leaseFile, "utf8").trim();
			if (rawLease) leaseSource = "file";
		} catch {
			rawLease = "";
		}
	}
	if (rawLease) extraSecrets.add(rawLease);

	const base: SupportBundle["lease"] = {
		configured: Boolean(rawLease || licKey),
		status: "not_configured",
		source: leaseSource,
		license_key_configured: Boolean(licKey),
		tier: null,
		seats: null,
		ttl_remaining_sec: null,
		grace_remaining_sec: null,
		in_grace: false,
		expired: false,
		signature_verified: null,
		sealed_config_present: sealedKeys.length > 0,
		sealed_chunks_count: sealedKeys.length,
	};

	if (!rawLease) {
		if (licKey) base.status = "key_only";
		return base;
	}

	let payload: Record<string, unknown>;
	try {
		payload = parseLease(rawLease).payload;
	} catch (error) {
		base.status = "invalid";
		base.error = error instanceof Error ? error.message : String(error);
		return base;
	}

	for (const secretField of ["sealed_key", "nonce", "sub"]) {
		const sval = payload[secretField];
		if (typeof sval === "string" && sval) extraSecrets.add(sval);
	}

	const pubkeyHex = String(mergedEnv.CRIMSON_LICENSE_PUBKEY ?? "").trim();
	if (pubkeyHex) {
		try {
			verifyLeaseLocally(rawLease, pubkeyHex, {
				now: currentTs,
				allowGrace: true,
			});
			base.signature_verified = true;
		} catch (error) {
			if (error instanceof LicenseError && error.code === "invalid_signature") {
				base.signature_verified = false;
				base.status = "invalid";
				base.error = "Lease Ed25519 signature verification failed";
				return base;
			}
			base.signature_verified = true;
		}
	}

	const exp = payload.exp;
	const grace = payload.grace ?? 0;
	base.tier = payload.tier != null ? String(payload.tier) : null;
	base.seats =
		typeof payload.seats === "number" && Number.isInteger(payload.seats)
			? payload.seats
			: null;

	if (typeof exp === "number" && Number.isFinite(exp)) {
		const graceSec =
			typeof grace === "number" && Number.isFinite(grace)
				? Math.max(0, grace)
				: 0;
		const ttlRem = Math.round(exp - currentTs);
		const graceDeadline = exp + graceSec;
		const graceRem = Math.round(graceDeadline - currentTs);

		base.ttl_remaining_sec = Math.max(0, ttlRem);
		base.grace_remaining_sec = Math.max(0, graceRem);
		if (currentTs <= exp) {
			base.status = "active";
			base.in_grace = false;
			base.expired = false;
		} else if (currentTs <= graceDeadline) {
			base.status = "grace";
			base.in_grace = true;
			base.expired = false;
		} else {
			base.status = "expired";
			base.in_grace = false;
			base.expired = true;
		}
	} else {
		base.status = "invalid";
		base.error = "Lease missing numeric exp timestamp";
	}

	return base;
}

function inspectCoherenceSummary(
	report: DoctorReport,
	launchOpts?: Record<string, unknown> | null,
): SupportBundle["coherence"] {
	const hostOs = report.platform.os;
	const hostArch = report.platform.arch;
	const allowed = [...(ALLOWED_OS_TARGETS[hostOs as TargetOS] ?? [])];
	const fpgenCheck = report.checks.find((c) => c.name === "fpgen");
	let status: CheckStatus = fpgenCheck ? fpgenCheck.status : "ok";
	let webglRenderer = fpgenCheck?.details.webgl_renderer ?? null;
	const repaired = Number(fpgenCheck?.details.repaired_violations ?? 0);
	const fatal = Array.isArray(fpgenCheck?.details.fatal_violations)
		? [...fpgenCheck.details.fatal_violations]
		: [];
	let x86OnArmRisk = false;

	if (launchOpts && typeof launchOpts === "object") {
		const cfg = launchConfig(launchOpts as Record<string, any>);
		if (Object.keys(cfg).length > 0) {
			webglRenderer = cfg["webGl:renderer"] ?? webglRenderer;
			if (
				(cfg["cpu:identity"] === "intel" || cfg["cpu:identity"] === "amd") &&
				(hostArch === "arm64" || hostArch === "aarch64")
			) {
				x86OnArmRisk = true;
				if (status === "ok") status = "warn";
			}
		}
	}

	return {
		status,
		host_os: hostOs,
		host_arch: hostArch,
		allowed_target_oses: allowed,
		webgl_renderer: webglRenderer,
		repaired_violations: repaired,
		fatal_violations: fatal,
		x86_on_arm_risk: x86OnArmRisk,
	};
}

/**
 * Collect a strictly redacted customer-support diagnostic bundle safe to paste
 * into public support tickets or bug reports.
 */
export async function supportBundle(
	options: SupportBundleOptions = {},
): Promise<SupportBundle> {
	const { preflightProxy } = await import("./support.js");
	const baseEnv = options.env ?? process.env;
	const effectiveEnv: Record<string, string | undefined> = { ...baseEnv };
	const launchOpts = options.launchOptions ?? options.launch_options ?? null;

	if (
		launchOpts &&
		typeof launchOpts === "object" &&
		launchOpts.env &&
		typeof launchOpts.env === "object"
	) {
		for (const [k, v] of Object.entries(
			launchOpts.env as Record<string, unknown>,
		)) {
			if (effectiveEnv[k] === undefined && v !== undefined && v !== null) {
				effectiveEnv[k] = String(v);
			}
		}
	}

	let effectiveExec = options.executablePath;
	if (!effectiveExec && launchOpts && typeof launchOpts === "object") {
		const rawExec =
			(launchOpts as Record<string, unknown>).executablePath ??
			(launchOpts as Record<string, unknown>).executable_path;
		if (typeof rawExec === "string" && rawExec) {
			effectiveExec = rawExec;
		}
	}

	const extraSecrets = new Set<string>();
	if (launchOpts && typeof launchOpts === "object") {
		const loProxy = (launchOpts as Record<string, unknown>).proxy;
		if (loProxy && typeof loProxy === "object") {
			for (const ck of ["username", "password"]) {
				const cv = (loProxy as Record<string, unknown>)[ck];
				if (typeof cv === "string" && cv) extraSecrets.add(cv);
			}
		}
	}

	const proxyOpt = options.proxy;
	if (proxyOpt && typeof proxyOpt === "object") {
		for (const ck of ["username", "password"]) {
			const cv = (proxyOpt as Record<string, unknown>)[ck];
			if (typeof cv === "string" && cv) extraSecrets.add(cv);
		}
	} else if (typeof proxyOpt === "string" && proxyOpt.includes("@")) {
		try {
			const parsedP = new URL(
				proxyOpt.includes("://") ? proxyOpt : `http://${proxyOpt}`,
			);
			if (parsedP.username)
				extraSecrets.add(decodeURIComponent(parsedP.username));
			if (parsedP.password)
				extraSecrets.add(decodeURIComponent(parsedP.password));
		} catch {
			// URL regex still scrubs user:pass@ segments.
		}
	}

	const report = await runDoctor({
		executablePath: effectiveExec,
		skipFpgen: options.skipFpgen,
		platform: options.platform,
		env: effectiveEnv,
		findOnPath: options.findOnPath,
	});
	const byName = Object.fromEntries(report.checks.map((c) => [c.name, c]));
	const binaryChk = byName.binary;
	const wvChk = byName.widevine;

	const installedSummary: Array<{
		version: string;
		channel: string;
		active: boolean;
	}> = [];
	try {
		for (const inst of listInstalled()) {
			installedSummary.push({
				version: inst.version.fullString,
				channel: inst.channelPath,
				active: Boolean(inst.isActive),
			});
		}
	} catch {
		// Ignore missing install directory.
	}

	const leaseInfo = inspectLeaseStatus(effectiveEnv, options.now, extraSecrets);
	const coherenceInfo = inspectCoherenceSummary(report, launchOpts);

	let proxySummary: Record<string, unknown> | null = null;
	if (proxyOpt !== undefined && proxyOpt !== null) {
		if (
			typeof proxyOpt === "object" &&
			"exit_ip" in proxyOpt &&
			"ok" in proxyOpt
		) {
			proxySummary = { ...(proxyOpt as Record<string, unknown>) };
		} else {
			const timeout = options.proxyTimeout ?? options.proxy_timeout ?? 10.0;
			const expectedCountry =
				options.expectedCountry ?? options.expected_country;
			const res = await preflightProxy(proxyOpt as ProxyInput, {
				timeout,
				expectedCountry,
			});
			proxySummary = { ...res };
		}
	}

	const crimsonEnvSummary: Record<string, string> = {};
	for (const key of Object.keys(effectiveEnv).sort()) {
		if (!key.startsWith("CRIMSON_")) continue;
		const val = effectiveEnv[key];
		if (val === undefined) continue;
		if (/^CRIMSON_CONFIG_\d+$/.test(key)) {
			crimsonEnvSummary[key] = `<unsealed chunk (${String(val).length} chars)>`;
		} else if (
			SEALED_KEY_NAME_RE.test(key) ||
			key === "CRIMSON_LICENSE_KEY" ||
			key === "CRIMSON_LEASE"
		) {
			crimsonEnvSummary[key] = "[REDACTED]";
		} else {
			crimsonEnvSummary[key] = String(val);
		}
	}

	const leaseOk =
		leaseInfo.status !== "expired" && leaseInfo.status !== "invalid";
	const proxyOk = proxySummary === null ? true : Boolean(proxySummary.ok);
	const overallOk = Boolean(report.ok && leaseOk && proxyOk);

	const rawBundle: SupportBundle = {
		schema_version: 1,
		format: "crimson-support-bundle-v1",
		generated_at: new Date().toISOString(),
		ok: overallOk,
		sdk: {
			package: report.package,
			version: report.version,
			runtime: "node",
			runtime_version: process.versions.node,
		},
		platform: {
			...report.platform,
			release: os.release(),
		},
		browser: {
			installed: Boolean(binaryChk && binaryChk.status === "ok"),
			status: binaryChk ? binaryChk.status : "warn",
			version: (binaryChk?.details.version as string | null) ?? null,
			interface: (binaryChk?.details.interface as number | null) ?? null,
			path: (binaryChk?.details.path as string | null) ?? null,
			installed_versions: installedSummary,
		},
		widevine: {
			ready: Boolean(wvChk?.details.installed),
			status: wvChk ? wvChk.status : "warn",
			version: (wvChk?.details.version as string | null) ?? null,
			source: (wvChk?.details.source as string | null) ?? null,
			platform: (wvChk?.details.platform as string | null) ?? null,
			path: (wvChk?.details.path as string | null) ?? null,
			message: wvChk ? wvChk.message : "",
		},
		lease: leaseInfo,
		coherence: coherenceInfo,
		proxy_preflight: proxySummary,
		environment: crimsonEnvSummary,
		checks: report.checks,
	};

	const homeDirs = candidateHomeDirs(effectiveEnv);
	const usernames = candidateUsernames(effectiveEnv);
	return redactSupportData(rawBundle, {
		extraSecrets,
		homeDirs,
		usernames,
	});
}

/** Format a redacted support bundle as indented JSON for ticket pasting. */
export function formatSupportBundle(bundle: SupportBundle): string {
	return JSON.stringify(bundle, null, 2);
}

/** Print the redacted support bundle to stdout. */
export function printSupportBundle(
	bundle: SupportBundle,
	_asJson: boolean = true,
): void {
	process.stdout.write(`${formatSupportBundle(bundle)}\n`);
}
