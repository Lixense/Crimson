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
import { getActivePath } from "./multiversion.js";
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
import { drawFingerprint } from "./utils.js";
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

	const fontsDir = buildFile(binaryPath, "fonts");
	const fontconfigDir = buildFile(binaryPath, "fontconfig");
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
