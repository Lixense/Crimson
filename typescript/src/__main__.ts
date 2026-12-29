#!/usr/bin/env node
/**
 * The `crimson` CLI.
 *
 * TypeScript twin of python/src/crimson/__main__.py. Every command is present,
 * with the same arguments, output and config/cache files. The interactive
 * pickers (`set`, `set --geoip`, `remove --select`) use a numbered
 * prompt in place of inquirer's arrow-key list.
 */
import "./node-floor.js";
import * as fs from "node:fs";
import * as path from "node:path";
import * as readline from "node:readline";
import {
	allowGeoip,
	downloadMmdb,
	GEOIP_DIR,
	type GeoIPRepo,
	getMmdbPath,
	loadGeoipConfig,
	loadGeoipRepos,
	saveGeoipConfig,
	warnIfDeprecated,
} from "camoucore/geolocation.js";
import { Argument, Command, Option } from "commander";
import { ensureModel } from "fpgen-js";
import { LIBRARY_VERSION } from "./__version__.js";
import {
	type BrowserPin,
	effectivePin,
	loadPin,
	pinSpec,
} from "./browser-pin.js";
import { FileNotFoundError } from "./exceptions.js";
import {
	BROWSERS_DIR,
	type CachedVersion,
	CONFIG_FILE,
	findInstall,
	getActivePath,
	getDefaultChannel,
	type InstalledVersion,
	installedLabel,
	latestPerBuild,
	listInstalled,
	loadConfig,
	loadRepoCache,
	printTree,
	REPO_CACHE_FILE,
	type RepoCache,
	removeVersion,
	saveConfig,
	saveRepoCache,
} from "./multiversion.js";
import {
	INSTALL_DIR,
	LAUNCHER_CONSTANTS,
	OS_NAME,
	rprint,
	style,
} from "./paths.js";
import {
	AvailableVersion,
	CrimsonFetcher,
	downloadArchives,
	formatAssetDate,
	type IncompatibleBuild,
	incompatibleMessage,
	installedPackageVersion,
	installedVerStr,
	interfaceSupported,
	listAvailableVersions,
	RepoConfig,
	resolvedPlaywrightVersionRaw,
	taggedVersions,
	upgradeMessage,
	Version,
} from "./pkgman.js";

// --------------------------------------------------------------------------
// click-style output + prompts
// --------------------------------------------------------------------------

/** click.secho */
function secho(
	text: string,
	opts: { fg?: string | null; bold?: boolean; nl?: boolean } = {},
): void {
	process.stdout.write(style(text, opts) + (opts.nl === false ? "" : "\n"));
}

/** click.echo */
function echo(text = "", nl = true): void {
	process.stdout.write(text + (nl ? "\n" : ""));
}

let rl: readline.Interface | null = null;
const pendingLines: string[] = [];
const lineWaiters: Array<(line: string | null) => void> = [];
let stdinClosed = false;

function readLine(): Promise<string | null> {
	if (!rl) {
		rl = readline.createInterface({ input: process.stdin });
		rl.on("line", (line) => {
			const waiter = lineWaiters.shift();
			if (waiter) waiter(line);
			else pendingLines.push(line);
		});
		rl.on("close", () => {
			stdinClosed = true;
			for (const waiter of lineWaiters.splice(0)) waiter(null);
		});
	}
	const queued = pendingLines.shift();
	if (queued !== undefined) return Promise.resolve(queued);
	if (stdinClosed) return Promise.resolve(null);
	return new Promise((resolve) => lineWaiters.push(resolve));
}

function closePrompts(): void {
	rl?.close();
	rl = null;
}

/** click.confirm (default No). EOF answers No. */
async function confirm(message: string): Promise<boolean> {
	for (;;) {
		process.stdout.write(`${message} [y/N]: `);
		const answer = await readLine();
		if (answer === null) {
			echo();
			return false;
		}
		const value = answer.trim().toLowerCase();
		if (value === "") return false;
		if (value === "y" || value === "yes") return true;
		if (value === "n" || value === "no") return false;
		echo("Error: invalid input");
	}
}

/**
 * Generic selection, standing in for the Python twin's inquirer list.
 * Returns the selected value, or null on cancel/EOF.
 */
async function select<T>(
	choices: Array<[string, T]>,
	message: string,
): Promise<T | null> {
	echo(`${style("[?]", { fg: "yellow" })} ${message}:`);
	choices.forEach(([label], i) => {
		echo(`  ${style(String(i + 1).padStart(2), { fg: "cyan" })}) ${label}`);
	});
	for (;;) {
		process.stdout.write(`Choice [1-${choices.length}]: `);
		const answer = await readLine();
		if (answer === null || answer.trim() === "") {
			if (answer === null) echo();
			return null;
		}
		const n = Number.parseInt(answer.trim(), 10);
		if (Number.isInteger(n) && n >= 1 && n <= choices.length) {
			return choices[n - 1][1];
		}
		echo(`Error: enter a number between 1 and ${choices.length}`);
	}
}

// --------------------------------------------------------------------------
// helpers
// --------------------------------------------------------------------------

/** Find an installed version by channel path, build, or full version string. */
function findInstalled(specifier: string): InstalledVersion | null {
	const spec = specifier.toLowerCase();
	const installed = listInstalled();
	const parts = spec.split("/");

	for (const v of installed) {
		if (
			v.channelPath.toLowerCase() === spec ||
			v.relativePath.toLowerCase() === spec ||
			v.version.build.toLowerCase() === spec ||
			v.version.fullString.toLowerCase() === spec
		) {
			return v;
		}
		// Match repo/version without channel, for example official/134.0.2-beta.20
		if (parts.length === 2) {
			const [repo, ver] = parts;
			if (v.repoName === repo && v.version.fullString.toLowerCase() === ver) {
				return v;
			}
		}
	}

	// Match repo/channel, for example official/stable gets the latest installed
	// for that channel
	if (parts.length === 2) {
		const [repo, ctype] = parts;
		if (ctype === "stable" || ctype === "prerelease") {
			const isPre = ctype === "prerelease";
			for (const v of installed) {
				if (v.repoName === repo && v.isPrerelease === isPre) return v;
			}
		}
	}

	return null;
}

/** Name of the active GeoIP source. */
function getGeoIPSourceName(): string {
	try {
		return loadGeoipConfig().name ?? "Default";
	} catch {
		return "Default";
	}
}

/**
 * Sync available versions from the remote repositories. Returns true on success.
 */
async function doSync(spoofOs?: string, spoofArch?: string): Promise<boolean> {
	rprint("Syncing repositories...", "yellow");

	const cache: {
		repos: Array<{ name: string; repo: string; versions: CachedVersion[] }>;
		incompatible: IncompatibleBuild[];
		spoof_os: string | null;
		spoof_arch: string | null;
	} = {
		repos: [],
		incompatible: [],
		spoof_os: spoofOs ?? null,
		spoof_arch: spoofArch ?? null,
	};

	for (const repoConfig of RepoConfig.loadRepos()) {
		rprint(`  ${repoConfig.name}...`, "cyan", false);
		try {
			const listed = await listAvailableVersions(
				repoConfig,
				true,
				spoofOs,
				spoofArch,
				true,
			);
			const versions = listed.filter((v) => interfaceSupported(v.interface));
			for (const v of listed) {
				if (interfaceSupported(v.interface)) continue;
				cache.incompatible.push({
					repo: repoConfig.name,
					version: v.version.version ?? "",
					build: v.version.build,
					interface: v.interface,
				});
			}
			cache.repos.push({
				name: repoConfig.name,
				repo: repoConfig.repo,
				versions: versions.map(
					(v) =>
						({
							version: v.version.version ?? null,
							build: v.version.build,
							url: v.url,
							is_prerelease: v.isPrerelease,
							asset_id: v.assetId ?? null,
							asset_size: v.assetSize ?? null,
							asset_updated_at: v.assetUpdatedAt ?? null,
							sha256: v.sha256 ?? null,
							created_at: v.assetCreatedAt ?? null,
							interface: v.interface,
						}) as unknown as CachedVersion,
				),
			});
			rprint(` ${versions.length} versions`, "green");
		} catch (e) {
			rprint(` Error: ${errorMessage(e)}`, "red");
		}
	}

	saveRepoCache(cache as RepoCache);
	if (cache.incompatible.length) {
		const versionOf = (v: IncompatibleBuild) => new Version(v.build, v.version);
		const newest = cache.incompatible.reduce((a, b) =>
			versionOf(b).compare(versionOf(a)) > 0 ? b : a,
		);
		rprint(upgradeMessage(versionOf(newest), newest.interface), "yellow");
	}
	const total = cache.repos.reduce((sum, r) => sum + r.versions.length, 0);
	const platformStr = spoofOs ? ` (${spoofOs}/${spoofArch})` : "";
	rprint(
		`\nSynced ${total} versions from ${cache.repos.length} repos${platformStr}.`,
		"green",
	);

	return true;
}

function errorMessage(e: unknown): string {
	return e instanceof Error ? e.message : String(e);
}

/** Ensure a repo cache exists. Returns true if synced. */
function ensureSynced(): boolean {
	if (!fs.existsSync(REPO_CACHE_FILE)) {
		rprint("No repo cache found. Run 'crimson sync' first.", "red");
		return false;
	}
	return true;
}

type RepoBlock = { name: string; versions?: CachedVersion[] };

/** Cache block for a repo by name. */
function repoData(cache: RepoCache, repoName: string): RepoBlock | null {
	return (
		(cache.repos ?? []).find(
			(r) => r.name.toLowerCase() === repoName.toLowerCase(),
		) ?? null
	);
}

/**
 * Resolve a version-build or version-build-sha8 spec against cache entries.
 * Returns [asset, sha] for a specific date, [latest, null] to follow the
 * latest, or [null, null] when the spec is unknown.
 */
function resolveSpec(
	repo: RepoBlock,
	spec: string,
): [CachedVersion | null, string | null] {
	const versions = repo.versions ?? [];
	for (const v of versions) {
		const sha = v.sha256 || "";
		if (sha && spec === `${v.version}-${v.build}-${sha.slice(0, 8)}`) {
			return [v, sha];
		}
	}
	for (const v of latestPerBuild(versions)) {
		if (spec === `${v.version}-${v.build}`) return [v, null];
	}
	return [null, null];
}

/** Cache entry a pin resolves to: the specific sha asset or the build's latest. */
function pinTarget(
	repo: RepoBlock,
	pinned: string,
	pinnedSha?: string | null,
): CachedVersion | null {
	const versions = repo.versions ?? [];
	if (pinnedSha) {
		return versions.find((v) => v.sha256 === pinnedSha) ?? null;
	}
	return (
		latestPerBuild(versions).find(
			(v) => `${v.version}-${v.build}` === pinned,
		) ?? null
	);
}

/** Set to track a channel (fetches the latest on fetch). */
function setChannel(repoName: string, channelType: string): void {
	const config = loadConfig();
	config.channel = `${repoName}/${channelType}`;
	delete config.pinned;
	delete config.pinned_sha;

	// Check if the latest for this channel is already installed
	const isPre = channelType === "prerelease";
	const cache = loadRepoCache();
	for (const repo of cache.repos ?? []) {
		if (repo.name.toLowerCase() !== repoName.toLowerCase()) continue;
		const candidates = (repo.versions ?? []).filter(
			(v) => (v.is_prerelease ?? false) === isPre,
		);
		if (candidates.length) {
			const latestBuild = candidates[0].build;
			for (const inst of listInstalled()) {
				if (
					inst.version.build === latestBuild &&
					inst.repoName === repoName.toLowerCase()
				) {
					config.active_version = inst.relativePath;
					saveConfig(config);
					secho(`Channel: ${repoName.toLowerCase()}/${channelType}`, {
						fg: "cyan",
						bold: true,
					});
					secho(`Using latest: ${inst.channelPath} (installed)`, {
						fg: "green",
					});
					return;
				}
			}
		}
		break;
	}

	delete config.active_version;
	saveConfig(config);
	secho(`Channel: ${repoName.toLowerCase()}/${channelType}`, {
		fg: "cyan",
		bold: true,
	});
	secho("Run 'crimson fetch' to install latest.", { fg: "yellow" });
}

/** Pin a version-build, optionally to a specific dated asset by sha. */
function setPinned(
	repoName: string,
	channelType: string,
	verData: CachedVersion,
	inst: InstalledVersion | null,
	sha?: string | null,
): void {
	const config = loadConfig();
	config.channel = `${repoName.toLowerCase()}/${channelType}`;
	config.pinned = `${verData.version}-${verData.build}`;
	if (sha) {
		config.pinned_sha = sha;
	} else {
		delete config.pinned_sha;
	}
	const tag = sha ? ` (${sha.slice(0, 8)})` : "";
	const display = `${repoName.toLowerCase()}/${channelType}/${verData.version}-${verData.build}${tag}`;
	if (inst) {
		config.active_version = inst.relativePath;
		saveConfig(config);
		secho(`Pinned: ${display} (installed)`, { fg: "green" });
	} else {
		delete config.active_version;
		saveConfig(config);
		secho(`Pinned: ${display}`, { fg: "cyan", bold: true });
		secho("Run 'crimson fetch' to install.", { fg: "yellow" });
	}
}

/** A command's failure, printed as its message, with exit code 1. */
class CommandFailed extends Error {}

/** Stop the command with an error, so a script or CI step stops here. */
function fail(message: string): never {
	throw new CommandFailed(message);
}

/**
 * The build `spec` names, read from its own release with one API call. Null
 * when the source has no such tag: early builds were published under others.
 */
async function taggedBuild(
	repoName: string,
	tag: string,
	spec: string,
): Promise<[RepoConfig, AvailableVersion] | null> {
	const repoConfig = RepoConfig.findByName(repoName);
	if (!repoConfig) return null;
	const match = (await taggedVersions(repoConfig, tag)).find(
		(v) => v.version.fullString === spec,
	);
	return match ? [repoConfig, match] : null;
}

/**
 * Sync every source, then resolve against the cache the build fetch was asked
 * for: `spec`, the release's pin, or the user's pin or channel.
 */
async function syncedBuild(
	config: ReturnType<typeof loadConfig>,
	repoName: string | null,
	spec: string | null,
	pin: BrowserPin | null,
): Promise<[RepoConfig | undefined, AvailableVersion]> {
	await doSync();
	const cache = loadRepoCache();

	let repo: RepoBlock | null = null;
	let verData: CachedVersion | null = null;
	if (pin && repoName && spec) {
		repo = repoData(cache, repoName);
		if (repo) verData = pinTarget(repo, spec, undefined);
		if (!verData) {
			fail(
				`${pin.tag}, the browser this crimson release pairs with, is not in ` +
					`${repoName}'s releases. Run 'crimson sync' and try again.`,
			);
		}
	} else if (repoName && spec) {
		repo = repoData(cache, repoName);
		if (repo) [verData] = resolveSpec(repo, spec);
	} else if (config.pinned) {
		const channel = config.channel ?? "";
		repoName = channel.includes("/") ? channel.split("/")[0] : channel;
		repo = repoData(cache, repoName);
		if (repo) verData = pinTarget(repo, config.pinned, config.pinned_sha);
	} else {
		const channel = config.channel || getDefaultChannel();
		const slash = channel.indexOf("/");
		const name = slash === -1 ? channel : channel.slice(0, slash);
		const ctype = slash === -1 ? "stable" : channel.slice(slash + 1);
		repoName = name;
		repo = repoData(cache, repoName);
		if (repo) {
			const isPre = ctype === "prerelease";
			let latest = latestPerBuild(repo.versions ?? []).filter(
				(v) => (v.is_prerelease ?? false) === isPre,
			);
			if (!latest.length && !config.channel && !isPre) {
				latest = latestPerBuild(repo.versions ?? []);
			}
			verData = latest[0] ?? null;
		}
	}

	if (!verData || !repo) {
		const incompatible = (
			(cache.incompatible ?? []) as IncompatibleBuild[]
		).find(
			(v) =>
				spec &&
				v.repo.toLowerCase() === (repoName ?? "").toLowerCase() &&
				`${v.version}-${v.build}` === spec,
		);
		if (incompatible) {
			fail(
				incompatibleMessage(
					new Version(incompatible.build, incompatible.version),
					incompatible.interface,
				),
			);
		}
		fail(
			`Version '${spec || repoName}' not found in cache. Run 'crimson sync'.`,
		);
	}

	const selected = new AvailableVersion({
		version: new Version(verData.build, verData.version),
		url: verData.url,
		isPrerelease: verData.is_prerelease ?? false,
		sha256: verData.sha256 ?? undefined,
		assetCreatedAt: verData.created_at ?? undefined,
		interface: verData.interface ?? 1,
	});
	return [RepoConfig.findByName(repo.name), selected];
}

/**
 * Checks & updates Crimson.
 */
class CrimsonUpdate extends CrimsonFetcher {
	currentVerStr: string | null = null;

	async init(): Promise<this> {
		await super.init();
		try {
			this.currentVerStr = installedVerStr();
		} catch (error) {
			if (!(error instanceof FileNotFoundError)) throw error;
			this.currentVerStr = null;
		}
		return this;
	}

	isUpdatedNeeded(): boolean {
		return this.currentVerStr === null || this.currentVerStr !== this.verstr;
	}

	async update(replace = false, iKnowWhatImDoing = false): Promise<void> {
		if (!this.isUpdatedNeeded() && !replace) {
			rprint("Crimson binaries up to date!", "green");
			rprint(`Current version: v${this.currentVerStr}`, "green");
			return;
		}

		if (this.isPrerelease && !iKnowWhatImDoing) {
			rprint(`Warning: v${this.verstr} is a prerelease version!`, "yellow");
			if (!(await confirm("Continue with prerelease installation?"))) {
				fail("Installation cancelled.");
			}
		}

		const action = this.currentVerStr ? "Installing" : "Fetching";
		rprint(`${action} Crimson v${this.verstr}...`, "yellow");
		await this.install(replace);
	}
}

// --------------------------------------------------------------------------
// commands
// --------------------------------------------------------------------------

const program = new Command();
program.name("crimson").version(LIBRARY_VERSION);

program
	.command("login")
	.description("Activate a key or sign up for an email-verified free trial")
	.action(async () => {
		const { terminalLogin } = await import("./licensing.js");
		await terminalLogin();
	});

program
	.command("sync")
	.description("Sync available versions from remote repositories")
	.addOption(
		new Option("--spoof-os <os>", "Spoof OS (auto = native)").choices([
			"auto",
			"mac",
			"win",
			"lin",
		]),
	)
	.addOption(
		new Option(
			"--spoof-arch <arch>",
			"Spoof architecture (auto = native)",
		).choices(["auto", "x86_64", "i686", "arm64"]),
	)
	.action(async ({ spoofOs, spoofArch }) => {
		await doSync(
			spoofOs === "auto" ? undefined : spoofOs,
			spoofArch === "auto" ? undefined : spoofArch,
		);
	});

async function installBrowser(version?: string): Promise<void> {
	const config = loadConfig();
	const pin = version ? null : effectivePin(config);

	let repoName: string | null = null;
	let spec: string | null = null;
	let tag: string | null = null;
	if (version) {
		const parts = version.toLowerCase().split("/");
		if (parts.length === 1) {
			repoName = RepoConfig.getDefaultName();
			spec = parts[0];
		} else if (parts.length === 2 || parts.length === 3) {
			repoName = parts[0];
			spec = parts[parts.length - 1];
		} else {
			fail(
				"Format: version-build, repo/version-build, or repo/channel/version-build",
			);
		}
		spec = spec.replace(/^v+/, "");
		tag = `v${spec}`;
	} else if (pin) {
		// This library release pairs with exactly one browser build.
		repoName = pin.repoName;
		spec = pinSpec(pin);
		tag = pin.tag;
	}

	const [repoConfig, selected] =
		(repoName && spec && tag && (await taggedBuild(repoName, tag, spec))) ||
		(await syncedBuild(config, repoName, spec, pin));
	try {
		const updater = await new CrimsonUpdate(repoConfig, selected).init();
		// The paired build is what this release was tested with; installing
		// it needs no "this is a prerelease" confirmation even when it is one.
		await updater.update(false, pin !== null);
	} catch (e) {
		if (e instanceof CommandFailed) throw e;
		const msg = errorMessage(e);
		if (msg.includes("404") || msg.includes("Not Found")) {
			rprint("Release not found (404). Asset may have been removed.", "red");
			fail("Run 'crimson sync' to refresh available versions.");
		}
		fail(`Error: ${msg}`);
	}
}

const targets = LAUNCHER_CONSTANTS.downloadTargets;
program
	.command("download")
	.alias("install")
	.description(
		"Install locally, export another platform, or check bundled languages",
	)
	.addArgument(
		new Argument("[target]").choices([...Object.keys(targets), "language"]),
	)
	.argument("[locale]", "Bundled language to check, e.g. fr")
	.option("-o, --output <directory>", "Save verified ZIPs without installing")
	.option(
		"--core-only",
		"Export only the browser ZIP, without the separate font pack",
	)
	.action(
		async (
			target?: string,
			locale?: string,
			opts: { output?: string; coreOnly?: boolean } = {},
		) => {
			if (locale && target !== "language")
				fail("A locale goes after 'download language'.");
			if (target === "language") {
				if (opts.output || opts.coreOnly)
					fail("Language resources are part of the local browser.");
				const active = getActivePath();
				if (!active)
					echo(
						"Paired browser not installed. Run 'crimson download' to install it.",
					);
				const tags = new Set<string>(
					active ? [] : LAUNCHER_CONSTANTS.browserLocales,
				);
				if (active)
					for (const pack of fs.globSync(
						[
							"locales/*.pak",
							"Crimson.app/Contents/Frameworks/*.framework/Versions/*/Resources/*.lproj/locale.pak",
						],
						{ cwd: active },
					)) {
						if (!fs.statSync(path.join(active, pack)).isFile()) continue;
						const tag = pack.endsWith("locale.pak")
							? path.basename(path.dirname(pack), ".lproj")
							: path.basename(pack, ".pak");
						if (/^[a-z]{2,3}(?:[-_](?:[A-Z]{2}|[0-9]{3}))?$/.test(tag))
							tags.add(tag === "en" ? "en-US" : tag.replace("_", "-"));
					}
				if (!tags.size) fail("No bundled language resources found.");
				if (!locale) {
					echo(`Bundled languages: ${[...tags].sort().join(", ")}`);
					return;
				}
				const requested = locale.replace("_", "-").toLowerCase();
				const match = [...tags].find((tag) => tag.toLowerCase() === requested);
				if (!match)
					fail(
						"Unknown language. Run 'crimson download language' to list bundled languages.",
					);
				const label = active
					? "Already bundled"
					: "Included in the paired build";
				echo(`${label}: ${match}. Use locale: '${match}' at launch.`);
				return;
			}
			const nativeArch = RepoConfig.getDefault().getArch();
			const [os, arch] = target ? targets[target] : [OS_NAME, nativeArch];
			if (
				!opts.output &&
				!opts.coreOnly &&
				os === OS_NAME &&
				arch === nativeArch
			) {
				await installBrowser();
				return;
			}
			await downloadArchives(
				os,
				arch,
				opts.output ?? "crimson-downloads",
				!!opts.coreOnly,
			);
		},
	);

program
	.command("fetch")
	.description(
		"Install a browser version and provision optional runtime components",
	)
	.argument("[version]", "e.g. official/152.0.7977.42-alpha.1")
	.action(async (version?: string) => {
		await installBrowser(version);
		if (allowGeoip()) {
			await downloadMmdb();
		}
		// Fetch the pinned fpgen model now rather than on the first launch.
		await ensureModel();
		const activeDir = getActivePath();
		if (activeDir) {
			const { LAUNCH_FILE, OS_NAME } = await import("./paths.js");
			const exePath =
				OS_NAME === "mac"
					? path.resolve(
							activeDir,
							"Crimson.app",
							"Contents",
							"Resources",
							LAUNCH_FILE[OS_NAME],
						)
					: path.resolve(activeDir, LAUNCH_FILE[OS_NAME]);
			const { maybeEnsureWidevineForLaunch } = await import("./widevine.js");
			await maybeEnsureWidevineForLaunch(exePath);
		}
		// The default addons are not part of the browser bundle: each is
		// downloaded from the release pinned in data/, and verified against its
		// sha256.
		try {
			const { fetchDefaultAddons } = await import("./addons.js");
			await fetchDefaultAddons();
		} catch (e) {
			fail(`Error installing the default addons: ${errorMessage(e)}`);
		}
	});

program
	.command("set")
	.description(
		"Set the active Crimson version to use & fetch.\n" +
			"By default, this opens an interactive selector for versions and settings.\n" +
			"You can also pass a specifier to activate directly:\n" +
			"Pin version:\n" +
			"    crimson set official/stable/134.0.2-beta.20\n" +
			"Automatically find latest in a channel source:\n" +
			"    crimson set official/stable",
	)
	.argument("[specifier]")
	.option("--geoip", "Select GeoIP source instead")
	.option(
		"--release",
		"Forget any explicit choice and use the browser this crimson release pairs with",
	)
	.action(async (specifier: string | undefined, { geoip, release }) => {
		if (geoip) {
			await selectGeoIPSource();
			return;
		}

		if (release) {
			const releasePin = loadPin();
			if (!releasePin) {
				rprint(
					"This crimson is a development copy; it pairs with no particular browser.",
					"yellow",
				);
				return;
			}
			const config = loadConfig();
			delete config.channel;
			delete config.pinned;
			delete config.pinned_sha;
			delete config.active_version;
			saveConfig(config);
			rprint(
				`Using the paired browser: ${releasePin.repoName} ${pinSpec(releasePin)} (${releasePin.tag})`,
				"green",
			);
			rprint("Run 'crimson fetch' if it is not installed.", "yellow");
			return;
		}

		if (specifier) {
			const parts = specifier.toLowerCase().split("/");

			// 2-part sets a channel like official/stable
			if (parts.length === 2) {
				const [repoName, ctype] = parts;
				if (ctype !== "stable" && ctype !== "prerelease") {
					rprint(
						`Unknown channel type '${ctype}'. Use 'stable' or 'prerelease'.`,
						"red",
					);
					return;
				}
				setChannel(repoName, ctype);
				return;
			}

			// 1-part pins in the default repo, 3-part names the repo and channel
			let repoName: string;
			let spec: string;
			if (parts.length === 1) {
				repoName = RepoConfig.getDefaultName();
				spec = parts[0];
			} else if (parts.length === 3) {
				const ctype = parts[1];
				[repoName, , spec] = parts;
				if (ctype !== "stable" && ctype !== "prerelease") {
					rprint(
						`Unknown channel type '${ctype}'. Use 'stable' or 'prerelease'.`,
						"red",
					);
					return;
				}
			} else {
				rprint(`Invalid specifier '${specifier}'.`, "red");
				rprint(
					"Use: version-build, repo/channel, or repo/channel/version-build",
					"yellow",
				);
				return;
			}

			if (!ensureSynced()) return;
			const repo = repoData(loadRepoCache(), repoName);
			if (!repo) {
				rprint(
					`Repo '${repoName.toLowerCase()}' not in cache. Run 'crimson sync'.`,
					"red",
				);
				return;
			}
			const [verData, sha] = resolveSpec(repo, spec.replace(/^v+/, ""));
			if (!verData) {
				rprint(
					`Version '${spec}' not found in ${repoName.toLowerCase()}.`,
					"red",
				);
				return;
			}
			const ctype = verData.is_prerelease ? "prerelease" : "stable";
			const vb = `${verData.version}-${verData.build}`;
			const count = (repo.versions ?? []).filter(
				(x) => `${x.version}-${x.build}` === vb,
			).length;
			const inst = findInstall(vb, verData.sha256, listInstalled(), count);
			setPinned(repo.name, ctype, verData, inst, sha);
			return;
		}

		if (!ensureSynced()) return;
		await interactiveSet();
	});

async function interactiveSet(): Promise<void> {
	const cache = loadRepoCache();
	const installedList = listInstalled();

	if (!cache.repos?.length) {
		rprint("No versions in cache. Run 'crimson sync' first.", "red");
		return;
	}

	const channels: Array<[string, string, CachedVersion]> = [];
	for (const repo of cache.repos) {
		const versions = repo.versions ?? [];
		const stable = latestPerBuild(versions.filter((v) => !v.is_prerelease));
		const prereleases = latestPerBuild(versions.filter((v) => v.is_prerelease));
		if (stable.length) channels.push([repo.name, "stable", stable[0]]);
		if (prereleases.length) {
			channels.push([repo.name, "prerelease", prereleases[0]]);
		}
	}

	const config = loadConfig();
	const channel = config.channel || getDefaultChannel();
	const pinned = config.pinned;
	const pinnedSha = config.pinned_sha;

	if (pinned) {
		secho(`Pinned: ${channel.toLowerCase()}/${pinned}`, { fg: "cyan" });
	} else {
		secho(`Channel: ${channel.toLowerCase()}`, { fg: "cyan" });
	}
	echo();

	// Full dated lists so the pin picker can show every date, not just the latest
	const channelVersions: Array<[string, string, CachedVersion[]]> = [];
	for (const repo of cache.repos) {
		const versions = repo.versions ?? [];
		const stable = versions.filter((v) => !v.is_prerelease);
		const prereleases = versions.filter((v) => v.is_prerelease);
		if (stable.length) channelVersions.push([repo.name, "stable", stable]);
		if (prereleases.length) {
			channelVersions.push([repo.name, "prerelease", prereleases]);
		}
	}

	type Action = "channel" | "exit" | ["pin", string, string, CachedVersion[]];

	for (;;) {
		const choices: Array<[string, Action]> = [["Set channel", "channel"]];
		for (const [name, ctype, versions] of channelVersions) {
			const label = `Pin version: ${style(`${name.toLowerCase()}/${ctype}`, { fg: "cyan", bold: true })}`;
			choices.push([label, ["pin", name, ctype, versions]]);
		}
		choices.push([style("Exit", { fg: "bright_black" }), "exit"]);

		const action = await select(choices, "Select");
		if (action === null || action === "exit") return;

		if (action === "channel") {
			const chChoices: Array<[string, [string, string] | null]> = [];
			for (const [name, ctype, latest] of channels) {
				const verStr = `v${latest.version}-${latest.build}`;
				const isCurrent = channel === `${name}/${ctype}`;
				let label = `${name.toLowerCase()}/${ctype} (latest: ${verStr})`;
				if (isCurrent) {
					label = `${style(label, { fg: "green", bold: true })} (current)`;
				}
				chChoices.push([label, [name, ctype]]);
			}
			chChoices.push([style("Back", { fg: "bright_black" }), null]);

			const chAnswer = await select(chChoices, "Set channel");
			if (!chAnswer) continue;
			setChannel(chAnswer[0], chAnswer[1]);
			return;
		}

		const [, rname, ctype, versions] = action;
		const vbCounts = new Map<string, number>();
		for (const x of versions) {
			const key = `${x.version}-${x.build}`;
			vbCounts.set(key, (vbCounts.get(key) ?? 0) + 1);
		}

		const vChoices: Array<[string, CachedVersion | null]> = [];
		for (const v of versions) {
			const vb = `${v.version}-${v.build}`;
			const sha = v.sha256 || "";
			const date = formatAssetDate(v.created_at ?? undefined);
			const inst = findInstall(
				vb,
				v.sha256 ?? undefined,
				installedList,
				vbCounts.get(vb) ?? 0,
			);
			const isPinned = pinned === vb && (pinnedSha ?? null) === (sha || null);
			let color: string | null;
			let bold: boolean;
			let status: string;
			if (isPinned) {
				[color, bold, status] = ["green", true, "(pinned)"];
			} else if (inst) {
				[color, bold, status] = [null, false, "(installed)"];
			} else {
				[color, bold, status] = ["bright_black", false, ""];
			}
			const cells = [date, sha ? `(${sha.slice(0, 8)})` : "", status].filter(
				Boolean,
			);
			const meta = cells.length ? `  ${cells.join("  ")}` : "";
			vChoices.push([style(`v${vb}`, { fg: color, bold }) + meta, v]);
		}
		vChoices.push([style("Back", { fg: "bright_black" }), null]);

		const verData = await select(
			vChoices,
			`Pin version (${rname.toLowerCase()}/${ctype})`,
		);
		if (!verData) continue;

		const vb = `${verData.version}-${verData.build}`;
		const inst = findInstall(
			vb,
			verData.sha256 ?? undefined,
			installedList,
			vbCounts.get(vb) ?? 0,
		);
		setPinned(rname, ctype, verData, inst, verData.sha256);
		return;
	}
}

/** Interactive selection of the GeoIP source. */
async function selectGeoIPSource(): Promise<void> {
	const [repos] = loadGeoipRepos();
	if (!repos.length) {
		rprint("No GeoIP sources configured.", "red");
		return;
	}

	let current = "";
	try {
		current = loadGeoipConfig().name ?? "";
	} catch {
		// unreadable config: nothing is marked active
	}
	const choices: Array<[string, GeoIPRepo]> = repos.map((r) => [
		r.name +
			(r.deprecated ? " (deprecated)" : "") +
			(r.name === current ? " [active]" : ""),
		r,
	]);

	const selected = await select(choices, "Select GeoIP source");
	if (!selected) return;

	saveGeoipConfig(selected, true);
	rprint(`GeoIP source: ${selected.name}`, "green");
	warnIfDeprecated(selected);
}

program
	.command("list")
	.description(
		"List Crimson versions\n\n" +
			"installed  Show installed versions (default)\n" +
			"all        Show all available versions from synced repos",
	)
	.addArgument(
		new Argument("[mode]").choices(["installed", "all"]).default("installed"),
	)
	.option("--path", "Show full paths")
	.action((mode: string, { path: showPaths }: { path?: boolean }) => {
		if (mode === "all") {
			listAll(Boolean(showPaths));
		} else {
			listInstalledVersions(Boolean(showPaths));
		}
	});

function listInstalledVersions(showPaths: boolean): void {
	printTree(true, showPaths);

	echo();
	secho("geoip/", { fg: "cyan", bold: true, nl: false });
	if (showPaths && fs.existsSync(GEOIP_DIR)) {
		secho(` -> ${GEOIP_DIR}`, { fg: "bright_black" });
	} else {
		echo();
	}

	if (fs.existsSync(GEOIP_DIR)) {
		const mmdb = getMmdbPath();
		if (fs.existsSync(mmdb)) {
			echo(`    └── ${path.basename(mmdb)} `, false);
			secho(`(${getGeoIPSourceName()})`, { fg: "green" });
		} else {
			rprint("    └── Not downloaded", "yellow");
		}
	} else {
		rprint("    └── Not configured", "yellow");
	}
}

function listAll(showPaths: boolean): void {
	if (!ensureSynced()) return;

	const cache = loadRepoCache();
	const installed = new Map(listInstalled().map((v) => [v.version.build, v]));

	rprint("Available versions:\n", "yellow");

	for (const repo of cache.repos ?? []) {
		const versions = latestPerBuild(repo.versions ?? []);

		secho(`${repo.name}/`, { fg: "cyan", bold: true });

		versions.forEach((v, i) => {
			const fullVer = `${v.version}-${v.build}`;
			const inst = installed.get(v.build);
			const isLast = i === versions.length - 1;
			const prefix = isLast ? "└── " : "├── ";
			const active = Boolean(inst?.isActive);

			echo(`    ${prefix}`, false);
			secho(`v${fullVer}`, {
				fg: active ? "green" : null,
				bold: active,
				nl: false,
			});

			if (v.is_prerelease) {
				secho(" (prerelease)", { fg: "yellow", nl: false });
			} else {
				secho(" (stable)", { fg: "blue", nl: false });
			}

			if (inst) {
				if (inst.isActive) {
					secho(" (installed, active)", { fg: "green", bold: true, nl: false });
				} else {
					secho(" (installed)", { fg: "green", nl: false });
				}
				if (showPaths) {
					secho(` -> ${inst.path}`, { fg: "bright_black", nl: false });
				}
			}

			echo();
		});

		echo();
	}
}

program
	.command("remove")
	.description(
		"Remove downloaded data. By default, this removes everything.\n" +
			"Pass --select to pick a browser version to remove.",
	)
	.argument("[version_path]")
	.option("--select", "Interactively select a version to remove")
	.option("-y, --yes", "Skip confirmation prompts")
	.action(
		async (
			versionPath: string | undefined,
			{ select: doSelect, yes }: { select?: boolean; yes?: boolean },
		) => {
			// Select mode: interactively pick a single version
			if (doSelect) {
				const installed = listInstalled();
				if (!installed.length) {
					rprint("No browser versions installed.", "yellow");
					return;
				}
				const choices: Array<[string, InstalledVersion]> = installed.map(
					(v) => {
						const tag = installedLabel(v);
						const suffix = tag ? ` (${tag})` : "";
						return [
							v.channelPath + suffix + (v.isActive ? " [active]" : ""),
							v,
						];
					},
				);
				const target = await select(choices, "Select version to remove");
				if (!target) {
					rprint("Cancelled.", "yellow");
					return;
				}
				if (yes || (await confirm(`Remove ${target.channelPath}?`))) {
					removeVersion(target.path);
					rprint(`Removed ${target.channelPath}`, "green");
				}
				return;
			}

			// Specific version: remove just that one
			if (versionPath) {
				const target = findInstalled(versionPath);
				if (!target) {
					rprint(`Version '${versionPath}' not found.`, "red");
					return;
				}
				if (yes || (await confirm(`Remove ${target.channelPath}?`))) {
					removeVersion(target.path);
					rprint(`Removed ${target.channelPath}`, "green");
				}
				return;
			}

			// Default: remove everything
			if (
				!fs.existsSync(INSTALL_DIR) ||
				fs.readdirSync(INSTALL_DIR).length === 0
			) {
				rprint("Nothing to remove.", "yellow");
				return;
			}

			if (
				yes ||
				(await confirm(`Remove the crimson data directory (${INSTALL_DIR})?`))
			) {
				fs.rmSync(INSTALL_DIR, { recursive: true, force: true });
				rprint("Removed crimson data directory.", "green");
			}
		},
	);

program
	.command("test")
	.description("Open the Playwright inspector")
	.argument("[url]")
	.option("--executable-path <path>", "Path to the Crimson executable")
	.action(async (url: string | undefined, { executablePath }) => {
		const { Crimson } = await import("./sync_api.js");
		const browser = await Crimson({
			headless: false,
			executable_path: executablePath,
		});
		try {
			const page = await browser.newPage();
			if (url) {
				await page.goto(url);
			}
			await page.pause();
		} finally {
			await browser.close();
		}
	});

program
	.command("open")
	.description(
		"Launch an interactive Crimson session and clean up any managed tunnel on close",
	)
	.argument("[urls...]")
	.option("--executable-path <path>", "Path to the Crimson executable")
	.option("--lease-file <path>", "Path to a Crimson license lease file")
	.option("--proxy <url>", "Proxy URL (http/https/socks5/anytls/wg/awg)")
	.option(
		"--geoip",
		"Derive timezone/locale/geolocation/WebRTC from proxy exit IP",
	)
	.option("--os <os>", "Target OS identity (windows, macos, linux)")
	.option("--locale <locale>", "Explicit locale tag(s), e.g. en-US")
	.option("--user-data-dir <dir>", "Persistent profile directory")
	.option(
		"--exclude-addon <name>",
		"Default addon name to exclude (repeatable)",
		(val: string, acc: string[]) => [...acc, val],
		[] as string[],
	)
	.option("--humanize", "Enable humanized input hooks (Playwright mode only)")
	.option("--standalone", "Spawn Crimson directly without Playwright CDP pipe")
	.option("--headless", "Launch headless")
	.option("--debug", "Enable verbose browser logging")
	.action(async (urls: string[], opts: Record<string, any>) => {
		const { spawn } = await import("node:child_process");
		const os = await import("node:os");
		const {
			discardLeaseHeartbeatPlan,
			startLeaseHeartbeat,
			takeLeaseHeartbeatPlan,
		} = await import("./licensing.js");
		const { Crimson, waitUntilClosed } = await import("./sync_api.js");
		const { discardTunnelPlan, takeTunnelPlan } = await import("./tunnels.js");
		const { launchCommandArgs, launchOptions } = await import("./utils.js");

		let tempProfileDir: string | null = null;
		let userDataDir: string | undefined = opts.userDataDir;
		if (!userDataDir) {
			// Avoid ChromeProcessSingleton IPC delegation in --standalone mode and
			// ensure Playwright exits cleanly when the human closes the last tab.
			tempProfileDir = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-open-"));
			userDataDir = tempProfileDir;
		}

		const launchKwargs: Record<string, any> = {
			headless: Boolean(opts.headless),
			debug: Boolean(opts.debug),
			user_data_dir: userDataDir,
		};
		if (opts.executablePath) launchKwargs.executable_path = opts.executablePath;
		if (opts.leaseFile) launchKwargs.lease_file = opts.leaseFile;
		if (opts.proxy) launchKwargs.proxy = opts.proxy;
		if (opts.geoip) launchKwargs.geoip = true;
		if (opts.os) launchKwargs.os = opts.os;
		if (opts.locale) launchKwargs.locale = opts.locale;
		if (Array.isArray(opts.excludeAddon) && opts.excludeAddon.length > 0) {
			launchKwargs.exclude_addons = opts.excludeAddon;
		}

		try {
			if (opts.standalone) {
				if (opts.humanize) {
					rprint(
						"--humanize requires Playwright mode (omit --standalone).",
						"red",
					);
					process.exit(1);
				}
				const built = await launchOptions(launchKwargs);
				const tunnelPlan = takeTunnelPlan(built);
				const heartbeatPlan = takeLeaseHeartbeatPlan(built);
				let heartbeatCleanup: (() => Promise<void>) | null = null;
				try {
					const cmdArgs = [...launchCommandArgs(built), ...urls];
					const env: Record<string, string> = {};
					for (const [k, v] of Object.entries(built.env ?? {})) {
						if (v !== undefined && v !== null) env[k] = String(v);
					}
					if (heartbeatPlan) {
						const started = await startLeaseHeartbeat(heartbeatPlan);
						heartbeatCleanup = started.cleanup;
					}
					const child = spawn(String(built.executablePath), cmdArgs, {
						env,
						stdio: "inherit",
					});
					const onSigInt = () => {
						child.kill("SIGTERM");
					};
					process.once("SIGINT", onSigInt);
					const exitCode = await new Promise<number>((resolve, reject) => {
						child.once("error", reject);
						child.once("exit", (code) => resolve(code ?? 0));
					}).finally(() => {
						process.removeListener("SIGINT", onSigInt);
					});
					if (exitCode !== 0) process.exitCode = exitCode;
				} finally {
					if (heartbeatCleanup) {
						await heartbeatCleanup();
					} else if (heartbeatPlan) {
						await discardLeaseHeartbeatPlan(heartbeatPlan);
					}
					await discardTunnelPlan(tunnelPlan);
				}
				return;
			}

			if (opts.humanize) launchKwargs.humanize = true;
			launchKwargs.persistent_context = true;

			const handle = await Crimson(launchKwargs);
			try {
				const ctx = handle as any;
				const first = ctx.pages()[0] ?? (await ctx.newPage());
				for (let i = 0; i < urls.length; i++) {
					const p = i === 0 ? first : await ctx.newPage();
					await p.goto(urls[i]);
				}
				await waitUntilClosed(handle, { exitWhenNoPages: true });
			} finally {
				await handle.close();
			}
		} finally {
			if (tempProfileDir) {
				fs.rmSync(tempProfileDir, { recursive: true, force: true });
			}
		}
	});

program
	.command("record")
	.description(
		"Record user interactions, network traffic, and WebSockets to crimson.recording.v1 JSON",
	)
	.argument("[urls...]")
	.option("-o, --output <path>", "Output JSON recording path", "recording.json")
	.option(
		"--bundle-dir <dir>",
		"Also write an AutomatiQ-style bundle directory (SUMMARY.json, timeline.json, README.md, transactions/)",
	)
	.option("--executable-path <path>", "Path to the Crimson executable")
	.option("--lease-file <path>", "Path to a Crimson license lease file")
	.option("--proxy <url>", "Proxy URL (http/https/socks5/anytls/wg/awg)")
	.option(
		"--geoip",
		"Derive timezone/locale/geolocation/WebRTC from proxy exit IP",
	)
	.option("--os <os>", "Target OS identity (windows, macos, linux)")
	.option("--locale <locale>", "Explicit locale tag(s), e.g. en-US")
	.option("--user-data-dir <dir>", "Persistent profile directory")
	.option("--headless", "Launch headless")
	.option("--no-redact-passwords", "Keep password input values unredacted")
	.option(
		"--no-redact-secrets",
		"Keep Authorization/Cookie headers and secret body fields unredacted",
	)
	.option(
		"--max-body-bytes <n>",
		"Maximum captured body bytes per request/response/frame",
		"262144",
	)
	.option("--debug", "Enable verbose browser logging")
	.action(async (urls: string[], opts: Record<string, any>) => {
		const os = await import("node:os");
		const { CrimsonRecorder } = await import("./recorder.js");
		const { Crimson, waitUntilClosed } = await import("./sync_api.js");

		const maxBodyBytes = Number(opts.maxBodyBytes);
		if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes <= 0) {
			fail("--max-body-bytes must be a positive integer.");
		}

		const tempProfileDir = opts.userDataDir
			? null
			: fs.mkdtempSync(path.join(os.tmpdir(), "crimson-rec-"));
		try {
			const launchKwargs: Record<string, any> = {
				headless: Boolean(opts.headless),
				debug: Boolean(opts.debug),
				user_data_dir: tempProfileDir ?? opts.userDataDir,
				persistent_context: true,
			};
			if (opts.executablePath)
				launchKwargs.executable_path = opts.executablePath;
			if (opts.leaseFile) launchKwargs.lease_file = opts.leaseFile;
			if (opts.proxy) launchKwargs.proxy = opts.proxy;
			if (opts.geoip) launchKwargs.geoip = true;
			if (opts.os) launchKwargs.os = opts.os;
			if (opts.locale) launchKwargs.locale = opts.locale;

			const handle = await Crimson(launchKwargs);
			const ctx = handle as any;
			const recorder = new CrimsonRecorder(ctx, {
				output: opts.output ?? "recording.json",
				bundleDir: opts.bundleDir ?? null,
				redactPasswords: opts.redactPasswords !== false,
				redactSecrets: opts.redactSecrets !== false,
				maxBodyBytes,
			});

			let finalizePromise: Promise<void> | null = null;
			let savedRecording: any = null;
			const finalize = (): Promise<void> => {
				if (finalizePromise) return finalizePromise;
				finalizePromise = (async () => {
					try {
						savedRecording = await recorder.stop();
					} finally {
						try {
							await handle.close();
						} catch {
							// Browser may already be closed.
						}
					}
				})();
				return finalizePromise;
			};

			const onSignal = () => {
				void finalize();
			};
			process.once("SIGINT", onSignal);
			process.once("SIGTERM", onSignal);

			try {
				const first = await recorder.startPage();
				for (let i = 0; i < urls.length; i++) {
					const p = i === 0 ? first : await ctx.newPage();
					await p.goto(urls[i]);
				}
				rprint(
					`Recording to ${path.resolve(opts.output ?? "recording.json")}. Close the browser or press Ctrl+C to save.`,
					"cyan",
				);
				await waitUntilClosed(handle, { exitWhenNoPages: true });
			} finally {
				process.removeListener("SIGINT", onSignal);
				process.removeListener("SIGTERM", onSignal);
				await finalize();
			}

			if (savedRecording) {
				rprint(
					`Saved ${savedRecording.summary.total_steps} steps, ${savedRecording.summary.total_requests} requests (${savedRecording.summary.api_requests} API), ${savedRecording.summary.websocket_frames} WS frames -> ${path.resolve(opts.output ?? "recording.json")}`,
					"green",
				);
				if (opts.bundleDir) {
					rprint(`Saved bundle -> ${path.resolve(opts.bundleDir)}`, "green");
				}
			}
		} finally {
			if (tempProfileDir)
				fs.rmSync(tempProfileDir, { recursive: true, force: true });
		}
	});

program
	.command("inspect")
	.description(
		"Check a recording or bundle offline and show counts without recorded content",
	)
	.argument("<recordingPath>", "JSON file or bundle directory")
	.option("--json", "Print a machine-readable summary")
	.action(async (recordingPath: string, opts: { json?: boolean }) => {
		const { inspectRecording } = await import("./recorder.js");
		const info = inspectRecording(recordingPath);
		if (opts.json) {
			echo(JSON.stringify(info, null, 2));
			return;
		}
		const counted = (n: number, label: string) =>
			`${n} ${label}${n === 1 ? "" : "s"}`;
		const labels = [
			counted(info.total_steps, "step"),
			counted(info.total_requests, "request"),
			counted(info.websocket_frames, "WebSocket frame"),
			counted(info.redacted_steps, "redacted step"),
		];
		echo(`${info.format}  ${labels.join(", ")}`);
		echo(
			Object.entries(info.actions)
				.map(([kind, count]) => `${kind} ${count}`)
				.join(", ") ||
				"No steps recorded. Record an interaction before replaying.",
		);
	});

program
	.command("replay")
	.description("Replay a crimson.recording.v1 recording or bundle")
	.argument("<recordingPath>", "JSON file or bundle directory")
	.option("--executable-path <path>", "Path to the Crimson executable")
	.option("--lease-file <path>", "Path to a Crimson license lease file")
	.option("--proxy <url>", "Proxy URL (http/https/socks5/anytls/wg/awg)")
	.option(
		"--geoip",
		"Derive timezone/locale/geolocation/WebRTC from proxy exit IP",
	)
	.option("--os <os>", "Target OS identity (windows, macos, linux)")
	.option("--headless", "Launch headless")
	.option("--no-humanize", "Disable humanized input during replay")
	.option(
		"--var <entry>",
		"Variable substitution KEY=VAL for inputs/redacted fields (repeatable)",
		(val: string, acc: string[]) => [...acc, val],
		[] as string[],
	)
	.option("--timeout-ms <n>", "Per-step timeout in milliseconds", "10000")
	.option("--step-delay-ms <n>", "Delay between steps in milliseconds", "150")
	.option("--strict", "Abort on the first step failure")
	.action(async (recordingPath: string, opts: Record<string, any>) => {
		const os = await import("node:os");
		const { inspectRecording, loadRecording, replayRecording } = await import(
			"./recorder.js"
		);
		const { Crimson } = await import("./sync_api.js");

		const recording = loadRecording(recordingPath);
		inspectRecording(recording);
		const timeoutMs = Number(opts.timeoutMs);
		const stepDelayMs = Number(opts.stepDelayMs);
		if (
			!Number.isSafeInteger(timeoutMs) ||
			timeoutMs < 0 ||
			!Number.isSafeInteger(stepDelayMs) ||
			stepDelayMs < 0
		) {
			fail("--timeout-ms and --step-delay-ms must be non-negative integers.");
		}
		const variables: Record<string, string> = {};
		for (const raw of (opts.var ?? []) as string[]) {
			const idx = raw.indexOf("=");
			if (idx <= 0) {
				fail("Invalid --var entry. Expected KEY=VALUE.");
			}
			variables[raw.slice(0, idx)] = raw.slice(idx + 1);
		}

		const tempProfileDir = fs.mkdtempSync(
			path.join(os.tmpdir(), "crimson-replay-"),
		);
		const launchKwargs: Record<string, any> = {
			headless: Boolean(opts.headless),
			user_data_dir: tempProfileDir,
			persistent_context: true,
			humanize: opts.humanize !== false,
		};
		if (opts.executablePath) launchKwargs.executable_path = opts.executablePath;
		if (opts.leaseFile) launchKwargs.lease_file = opts.leaseFile;
		if (opts.proxy) launchKwargs.proxy = opts.proxy;
		if (opts.geoip) launchKwargs.geoip = true;
		if (opts.os) launchKwargs.os = opts.os;

		let handle;
		try {
			handle = await Crimson(launchKwargs);
			const res = await replayRecording(handle as any, recording, {
				humanize: opts.humanize !== false,
				variables,
				timeoutMs,
				stepDelayMs,
				strict: Boolean(opts.strict),
			});
			echo(
				JSON.stringify(
					{
						ok: res.ok,
						stepsExecuted: res.stepsExecuted,
						stepsFailed: res.stepsFailed,
						errors: res.errors,
						finalUrl: res.finalUrl,
					},
					null,
					2,
				),
			);
			if (!res.ok) process.exitCode = 1;
		} finally {
			try {
				await handle?.close();
			} finally {
				fs.rmSync(tempProfileDir, { recursive: true, force: true });
			}
		}
	});

program
	.command("codegen")
	.description(
		"Generate a standalone Python or TypeScript script from a crimson.recording.v1 JSON file",
	)
	.argument("<recordingPath>", "JSON file or bundle directory")
	.addOption(
		new Option("--lang <language>", "Target language")
			.choices(["python", "typescript"])
			.default("typescript"),
	)
	.option("-o, --output <path>", "Write generated code to a file")
	.action(async (recordingPath: string, opts: Record<string, any>) => {
		const { generateCodeFromRecording, inspectRecording, loadRecording } =
			await import("./recorder.js");
		const recording = loadRecording(recordingPath);
		inspectRecording(recording);
		const code = generateCodeFromRecording(recording, {
			language: (opts.lang ?? "typescript") as "python" | "typescript",
		});
		if (opts.output) {
			const resolved = path.resolve(opts.output);
			fs.mkdirSync(path.dirname(resolved), { recursive: true });
			fs.writeFileSync(resolved, code, "utf8");
			rprint(`Generated ${opts.lang} script -> ${resolved}`, "green");
		} else {
			process.stdout.write(code);
		}
	});

program
	.command("server")
	.description("Launch a Playwright server")
	.action(async () => {
		// The Python twin hands launch options to launchServer.js, which logs
		// exactly this; the server runs until the process is told to stop.
		const { launchServer } = await import("./server.js");
		const started = performance.now();
		console.info("Launching server...");
		const server = await launchServer();
		console.log(
			`Server launched: ${(performance.now() - started).toFixed(3)}ms`,
		);
		console.log("Websocket endpoint:\x1b[93m", server.wsEndpoint(), "\x1b[0m");

		await new Promise<void>((resolve) => {
			const stop = () => resolve();
			process.once("SIGINT", stop);
			process.once("SIGTERM", stop);
		});
		await server.close();
	});

// --------------------------------------------------------------------------
// version
// --------------------------------------------------------------------------

class VersionInfo {
	rows: Array<
		[string, string, { fg?: string; bold?: boolean; dim?: boolean }]
	> = [];

	row(label: string, value: string, fg: string | "dim" = "green"): void {
		this.rows.push([
			style(`  ${label}`, { dim: true }),
			value,
			fg === "dim" ? { dim: true } : { fg },
		]);
	}

	header(title: string): void {
		this.rows.push([style(title, { bold: true }), "", {}]);
	}

	pkg(label: string, version: string | null): void {
		if (version) this.row(label, `v${version}`);
		else this.row(label, "?", "dim");
	}

	packages(): void {
		this.header("Packages");
		this.pkg("Crimson", LIBRARY_VERSION);
		this.pkg("fpgen", installedPackageVersion("fpgen-js"));
		this.pkg("Playwright", resolvedPlaywrightVersionRaw());
	}

	browser(): void {
		this.header("Browser");

		const config = loadConfig();
		const pinned = config.pinned;
		const channel = config.channel || getDefaultChannel();

		// Active: what was set (channel or pinned version)
		if (pinned) {
			this.row("Active", `${channel.toLowerCase()}/${pinned}`);
		} else {
			this.row("Active", channel.toLowerCase());
		}

		// Find the active installed version
		const activeV = listInstalled().find((v) => v.isActive) ?? null;

		if (activeV) {
			this.row("Current browser", `v${activeV.version.fullString}`);
		} else {
			this.row("Current browser", "Not installed", "dim");
		}

		if (activeV?.createdAt) {
			this.row("Build date", formatAssetDate(activeV.createdAt), "dim");
		}
		if (activeV?.sha256) {
			this.row("SHA256", activeV.sha256.slice(0, 12), "dim");
		}

		if (activeV) {
			this.row("Installed", "Yes", "green");
		} else {
			this.row("Installed", "No", "red");
		}

		// Check if the installed version is the latest in its own channel
		if (activeV) {
			const ctype = activeV.isPrerelease ? "prerelease" : "stable";
			const repoCh = `${activeV.repoName}/${ctype}`;
			let isLatest = false;
			for (const repo of loadRepoCache().repos ?? []) {
				if (repo.name.toLowerCase() !== activeV.repoName.toLowerCase()) {
					continue;
				}
				const candidates = (repo.versions ?? []).filter(
					(v) => (v.is_prerelease ?? false) === activeV.isPrerelease,
				);
				if (
					candidates.length &&
					activeV.version.build === candidates[0].build
				) {
					isLatest = true;
				}
				break;
			}
			this.row(
				`Latest in ${repoCh}?`,
				isLatest ? "Yes" : "No",
				isLatest ? "green" : "red",
			);
		}

		// Last repo sync time from the cache file mtime
		if (fs.existsSync(REPO_CACHE_FILE)) {
			this.row(
				"Last Sync",
				localTimestamp(fs.statSync(REPO_CACHE_FILE).mtime),
				"dim",
			);
		} else {
			this.row("Last Sync", "Never", "red");
		}
	}

	geoip(): void {
		this.header("GeoIP");
		if (!allowGeoip()) {
			this.row("Status", "Not supported (install crimson[geoip])", "dim");
			return;
		}
		const mmdbPath = getMmdbPath();
		if (fs.existsSync(mmdbPath)) {
			this.row("Database", loadGeoipConfig().name ?? "Unknown");
			this.row("Updated", localTimestamp(fs.statSync(mmdbPath).mtime), "dim");
		} else {
			this.row("Database", "Not installed", "dim");
		}
	}

	storage(): void {
		this.header("Storage");
		this.row("Install path", INSTALL_DIR, "cyan");
		this.row("Browser(s) directory size", dirSize(BROWSERS_DIR), "dim");
		if (allowGeoip()) {
			this.row("GeoIP database size", dirSize(GEOIP_DIR), "dim");
		}
		this.row("Config file", CONFIG_FILE, "cyan");
		this.row("Repo cache", REPO_CACHE_FILE, "cyan");
	}

	async printAll(): Promise<void> {
		this.packages();
		this.browser();
		this.geoip();
		this.storage();
		// rich's Table.grid(padding=(0, 2)): the first column padded to its
		// widest cell, then two spaces.
		// biome-ignore lint/suspicious/noControlCharactersInRegex: strips ANSI codes to measure
		const visible = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, "").length;
		const width = Math.max(...this.rows.map(([label]) => visible(label)));
		for (const [label, value, st] of this.rows) {
			const pad = " ".repeat(width - visible(label));
			echo(value ? `${label}${pad}  ${style(value, st)}` : label);
		}
	}
}

/** "%Y-%m-%d %H:%M" in local time. */
function localTimestamp(d: Date): string {
	const p = (n: number) => String(n).padStart(2, "0");
	return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

function dirSize(dir: string): string {
	if (!fs.existsSync(dir)) return "Nothing here";
	let total = 0;
	const walk = (current: string) => {
		for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
			const full = path.join(current, entry.name);
			if (entry.isDirectory()) walk(full);
			else if (entry.isFile()) total += fs.statSync(full).size;
		}
	};
	walk(dir);
	let size = total;
	for (const unit of ["B", "KB", "MB"]) {
		if (size < 1024) {
			return unit === "B" ? `${size} B` : `${size.toFixed(1)} ${unit}`;
		}
		size /= 1024;
	}
	return `${size.toFixed(1)} GB`;
}

program
	.command("gpu-xorg-config")
	.description('Print the Xorg config headless="virtual-gpu" needs for GPU')
	.argument("[gpu]")
	.action(async (gpu: string | undefined) => {
		const { selectGpu, xorgConfig } = await import("./gpudisplay.js");
		process.stdout.write(xorgConfig(selectGpu(gpu)));
	});

program
	.command("gpu-setup")
	.description(
		'Print a root script that sets this machine up for headless="virtual-gpu" on GPU',
	)
	.argument("[gpu]")
	.action(async (gpu: string | undefined) => {
		const { selectGpu, setupScript } = await import("./gpudisplay.js");
		process.stdout.write(setupScript(selectGpu(gpu)));
	});

program
	.command("version")
	.description("Display version, package, browser, and storage info")
	.action(async () => {
		await new VersionInfo().printAll();
	});

program
	.command("active")
	.description("Print the current active version")
	.action(() => {
		const config = loadConfig();
		const pinned = config.pinned;
		const channel = config.channel || getDefaultChannel();
		const installed = listInstalled();

		const label = (v: InstalledVersion) => {
			const sha8 = (v.sha256 ?? "").slice(0, 8);
			return sha8 ? `${v.channelPath} (${sha8})` : v.channelPath;
		};

		const pin = effectivePin(config);
		if (pin) {
			const target = findInstalled(`${pin.repoName}/${pinSpec(pin)}`);
			if (target) {
				echo(`${label(target)} (paired with this release)`);
			} else {
				echo(
					`${pin.repoName}/${pinSpec(pin)} (paired with this release) `,
					false,
				);
				rprint("(not fetched)", "yellow");
			}
			return;
		}

		if (pinned) {
			const pinnedSha = config.pinned_sha;
			const target = pinnedSha
				? (installed.find((v) => v.sha256 === pinnedSha) ?? null)
				: findInstalled(`${channel.toLowerCase()}/${pinned}`);
			if (target) {
				echo(label(target));
			} else {
				echo(`${channel.toLowerCase()}/${pinned} `, false);
				rprint("(not fetched)", "yellow");
			}
			return;
		}

		for (const v of installed) {
			if (v.isActive) {
				echo(label(v));
				return;
			}
		}
		echo(`${channel.toLowerCase()} `, false);
		rprint("(not fetched)", "yellow");
	});

program
	.command("path")
	.description("Print the install directory path")
	.action(() => {
		echo(INSTALL_DIR);
	});

program
	.command("widevine")
	.description(
		"Automatically discover or download & verify Google Widevine CDM",
	)
	.option("--force", "Re-provision Widevine CDM even if already installed")
	.option(
		"--refresh-manifest",
		"Query official remote Widevine manifest before pinned metadata",
	)
	.option(
		"--executable-path <path>",
		"Provision beside a specific Crimson executable",
	)
	.option("--json", "Output status as JSON")
	.action(
		async ({
			force,
			refreshManifest,
			executablePath,
			json,
		}: {
			force?: boolean;
			refreshManifest?: boolean;
			executablePath?: string;
			json?: boolean;
		}) => {
			const { ensureWidevineCdm, readWidevineVersion, widevinePlatformKey } =
				await import("./widevine.js");
			const pkey = widevinePlatformKey();
			let cdmDir: string | null;
			try {
				cdmDir = await ensureWidevineCdm({
					executablePath,
					autoDownload: true,
					refreshManifest: Boolean(refreshManifest),
					force: Boolean(force),
					quiet: Boolean(json),
				});
			} catch (e) {
				if (json) {
					echo(
						JSON.stringify(
							{ ok: false, platform: pkey, error: errorMessage(e) },
							null,
							2,
						),
					);
					process.exitCode = 1;
					return;
				}
				fail(`Error provisioning Widevine CDM: ${errorMessage(e)}`);
			}

			if (!cdmDir) {
				if (json) {
					echo(
						JSON.stringify(
							{
								ok: true,
								installed: false,
								platform: pkey,
								path: null,
								version: null,
							},
							null,
							2,
						),
					);
					return;
				}
				rprint(
					`No desktop Widevine CDM binary available for ${pkey}; built-in capability responder remains active.`,
					"yellow",
				);
				return;
			}

			const ver = readWidevineVersion(cdmDir);
			if (json) {
				echo(
					JSON.stringify(
						{
							ok: true,
							installed: true,
							platform: pkey,
							path: cdmDir,
							version: ver,
						},
						null,
						2,
					),
				);
				return;
			}
			rprint(`Widevine CDM v${ver} ready at ${cdmDir}`, "green");
		},
	);

program
	.command("doctor")
	.description(
		"Run environment, binary, font, display, commercial CDN, and fpgen diagnostics",
	)
	.option("--json", "Output diagnostics as JSON")
	.option(
		"--support-bundle",
		"Output redacted customer-support diagnostic bundle as JSON",
	)
	.option(
		"--proxy <proxy>",
		"Optional proxy URL to preflight in --support-bundle",
	)
	.option("--executable-path <path>", "Inspect a specific Crimson executable")
	.action(
		async ({
			json,
			supportBundle: wantSupportBundle,
			proxy,
			executablePath,
		}: {
			json?: boolean;
			supportBundle?: boolean;
			proxy?: string;
			executablePath?: string;
		}) => {
			const {
				printDoctorReport,
				printSupportBundle,
				runDoctor,
				supportBundle,
			} = await import("./doctor.js");
			if (wantSupportBundle) {
				const bundle = await supportBundle({ executablePath, proxy });
				printSupportBundle(bundle, true);
				return;
			}
			const report = await runDoctor({ executablePath });
			printDoctorReport(report, Boolean(json));
			if (!report.ok) {
				process.exitCode = 1;
			}
		},
	);

function printLicenseSummary(
	summary: Record<string, any>,
	asJson = false,
): void {
	if (asJson) {
		echo(JSON.stringify(summary, null, 2));
		return;
	}
	const statusStr = String(summary.status || "unknown").toUpperCase();
	const color = summary.valid
		? "green"
		: statusStr === "NOT_CONFIGURED"
			? "yellow"
			: "red";
	rprint(`License Status: ${statusStr}`, color);
	echo(`  Configured:       ${summary.configured ? "yes" : "no"}`);
	echo(`  Source:           ${summary.source ?? "-"}`);
	echo(`  Tier:             ${summary.tier ?? "-"}`);
	echo(`  Seats:            ${summary.seats ?? "-"}`);
	echo(`  Lease Valid:      ${summary.valid ? "yes" : "no"}`);
	echo(`  Expiry Countdown: ${summary.expiry_countdown ?? "-"}`);
	const pubStatus =
		summary.signature_verified === true
			? "verified (Ed25519)"
			: summary.signature_verified === false
				? "signature invalid"
				: summary.pubkey_configured
					? "configured"
					: "not configured";
	echo(`  Pubkey Status:    ${pubStatus}`);
	if (summary.error) {
		rprint(`  Error:            ${summary.error}`, "red");
	}
}

const licenseCmd = program
	.command("license")
	.description(
		"Inspect or activate Crimson license keys and Ed25519 seat leases",
	);

licenseCmd
	.command("status", { isDefault: true })
	.description(
		"Show active license tier, seats, lease validity, expiry countdown, and pubkey status",
	)
	.option("--json", "Output redacted license status as JSON")
	.option(
		"--pubkey <hex>",
		"Optional 64-hex Ed25519 public key to verify signature against",
	)
	.action(async ({ json, pubkey }: { json?: boolean; pubkey?: string }) => {
		const { licenseStatus } = await import("./licensing.js");
		const summary = licenseStatus({ pubkeyHex: pubkey });
		printLicenseSummary(summary, Boolean(json));
		if (summary.configured && !summary.valid) {
			process.exitCode = 1;
		}
	});

licenseCmd
	.command("activate")
	.description(
		"Activate a license key or local signed .lease file for future launches",
	)
	.argument("<key_or_lease_path>")
	.option(
		"--license-url <url>",
		"Optional license server URL for online lease exchange",
	)
	.option(
		"--pubkey <hex>",
		"Optional 64-hex Ed25519 public key for signature verification",
	)
	.option("--json", "Output activation status as JSON")
	.action(
		async (
			keyOrLeasePath: string,
			{
				licenseUrl,
				pubkey,
				json,
			}: { licenseUrl?: string; pubkey?: string; json?: boolean },
		) => {
			const { activateLicense, LicenseError } = await import("./licensing.js");
			try {
				const summary = await activateLicense(keyOrLeasePath, {
					licenseUrl,
					pubkeyHex: pubkey,
				});
				printLicenseSummary(summary, Boolean(json));
			} catch (err) {
				if (json) {
					echo(
						JSON.stringify(
							{
								ok: false,
								error: errorMessage(err),
								code: err instanceof LicenseError ? err.code : "license_error",
							},
							null,
							2,
						),
					);
					process.exitCode = 1;
					return;
				}
				fail(`License activation failed: ${errorMessage(err)}`);
			}
		},
	);

function redactCliProxy(proxy: unknown): unknown {
	if (!proxy) return null;
	if (typeof proxy === "string") {
		try {
			const hasScheme = proxy.includes("://");
			const parsed = new URL(hasScheme ? proxy : `http://${proxy}`);
			if (parsed.username || parsed.password) {
				const user = parsed.username ? decodeURIComponent(parsed.username) : "";
				const scheme = hasScheme ? `${parsed.protocol}//` : "";
				const port = parsed.port ? `:${parsed.port}` : "";
				const auth = user ? `${user}:***@` : "***@";
				return `${scheme}${auth}${parsed.hostname}${port}`;
			}
			return proxy;
		} catch {
			return proxy;
		}
	}
	return proxy;
}

const profilesCmd = program
	.command("profiles")
	.description(
		"Manage persistent anti-detect customer profiles (identity + cookies + storage)",
	);

profilesCmd
	.command("list")
	.description("List persistent customer profiles")
	.option("--tag <tag>", "Filter profiles by tag")
	.option("--search <query>", "Search profiles by name, OS, GPU, tag, or notes")
	.option("--profiles-dir <dir>", "Custom profiles directory")
	.option("--json", "Output profiles as JSON")
	.action(
		async ({
			tag,
			search,
			profilesDir,
			json,
		}: {
			tag?: string;
			search?: string;
			profilesDir?: string;
			json?: boolean;
		}) => {
			const { ProfileManager } = await import("./profiles.js");
			const mgr = new ProfileManager(profilesDir ?? {});
			const items = mgr.list({ tag, search }).map((p) => ({
				profile_id: p.profileId,
				name: p.name,
				os: p.os,
				gpu_summary: p.gpuSummary,
				network_profile: p.networkProfile,
				proxy: redactCliProxy(p.proxy),
				tags: p.tags,
				notes: p.notes,
				is_locked: p.isLocked(),
				created_at: p.createdAt,
				last_used_at: p.lastUsedAt,
			}));
			if (json) {
				echo(JSON.stringify({ ok: true, profiles: items }, null, 2));
				return;
			}
			if (!items.length) {
				rprint("No profiles found.", "yellow");
				return;
			}
			for (const item of items) {
				const tagsStr = item.tags.length ? ` [${item.tags.join(", ")}]` : "";
				const lockStr = item.is_locked ? " (LOCKED)" : "";
				echo(
					`${item.profile_id}${lockStr}  os=${item.os ?? "-"}  gpu=${item.gpu_summary ?? "default"}  net=${item.network_profile ?? "-"}${tagsStr}`,
				);
			}
		},
	);

profilesCmd
	.command("create")
	.description(
		"Create a named persistent profile with a pinned hardware identity",
	)
	.argument("<name>")
	.option("--os <os>", "Target OS (windows, macos, linux)")
	.option("--gpu <gpu>", "GPU family (random, nvidia, amd, intel, apple)")
	.option("--proxy <proxy>", "Default proxy URL (socks5://... or http://...)")
	.option(
		"--network-profile <profile>",
		"Network profile (4g, 5g, wifi, broadband, 3g, 2g, slow-2g, auto)",
	)
	.option("--locale <locale>", "Primary locale tag (e.g. en-US, de-DE)")
	.option(
		"--tag <tag>",
		"Tag to attach (repeatable)",
		(val: string, prev: string[]) => [...prev, val],
		[] as string[],
	)
	.option("--notes <notes>", "Profile notes", "")
	.option("--overwrite", "Overwrite if profile already exists")
	.option("--profiles-dir <dir>", "Custom profiles directory")
	.option("--json", "Output created profile as JSON")
	.action(
		async (
			name: string,
			{
				os: targetOs,
				gpu,
				proxy,
				networkProfile,
				locale,
				tag,
				notes,
				overwrite,
				profilesDir,
				json,
			}: {
				os?: string;
				gpu?: string;
				proxy?: string;
				networkProfile?: string;
				locale?: string;
				tag?: string[];
				notes?: string;
				overwrite?: boolean;
				profilesDir?: string;
				json?: boolean;
			},
		) => {
			const { ProfileManager } = await import("./profiles.js");
			const mgr = new ProfileManager(profilesDir ?? {});
			try {
				const created = await mgr.create(name, {
					os: targetOs ?? null,
					webglConfig: gpu ?? null,
					proxy: proxy ?? null,
					networkProfile: networkProfile ?? null,
					locale: locale ?? null,
					tags: tag ?? [],
					notes: notes ?? "",
					overwrite: Boolean(overwrite),
				});
				const summary = {
					profile_id: created.profileId,
					os: created.os,
					gpu_summary: created.gpuSummary,
					network_profile: created.networkProfile,
					proxy: redactCliProxy(created.proxy),
					tags: created.tags,
					notes: created.notes,
					created_at: created.createdAt,
				};
				if (json) {
					echo(JSON.stringify({ ok: true, profile: summary }, null, 2));
					return;
				}
				rprint(
					`Created profile '${created.profileId}' (${created.os}, ${created.gpuSummary ?? "default GPU"})`,
					"green",
				);
			} catch (err) {
				if (json) {
					echo(
						JSON.stringify({ ok: false, error: errorMessage(err) }, null, 2),
					);
					process.exitCode = 1;
					return;
				}
				fail(`Error creating profile '${name}': ${errorMessage(err)}`);
			}
		},
	);

profilesCmd
	.command("show")
	.description("Show details for a stored profile")
	.argument("<name>")
	.option("--profiles-dir <dir>", "Custom profiles directory")
	.option("--json", "Output profile details as JSON")
	.action(
		async (
			name: string,
			{ profilesDir, json }: { profilesDir?: string; json?: boolean },
		) => {
			const { ProfileManager } = await import("./profiles.js");
			const mgr = new ProfileManager(profilesDir ?? {});
			const profile = mgr.get(name);
			if (!profile) {
				if (json) {
					echo(
						JSON.stringify(
							{ ok: false, error: `Profile '${name}' not found` },
							null,
							2,
						),
					);
					process.exitCode = 1;
					return;
				}
				fail(`Profile '${name}' not found.`);
			}
			const summary = {
				profile_id: profile.profileId,
				name: profile.name,
				os: profile.os,
				gpu_summary: profile.gpuSummary,
				network_profile: profile.networkProfile,
				proxy: redactCliProxy(profile.proxy),
				tags: profile.tags,
				notes: profile.notes,
				created_at: profile.createdAt,
				last_used_at: profile.lastUsedAt,
			};
			if (json) {
				echo(JSON.stringify({ ok: true, profile: summary }, null, 2));
				return;
			}
			echo(`Profile:         ${summary.profile_id}`);
			echo(`OS:              ${summary.os ?? "-"}`);
			echo(`GPU Persona:     ${summary.gpu_summary ?? "default"}`);
			echo(`Network Profile: ${summary.network_profile ?? "-"}`);
			echo(`Proxy:           ${summary.proxy ?? "-"}`);
			echo(
				`Tags:            ${summary.tags.length ? summary.tags.join(", ") : "-"}`,
			);
			echo(`Notes:           ${summary.notes || "-"}`);
			echo(`Created At:      ${summary.created_at}`);
			echo(`Last Used At:    ${summary.last_used_at ?? "never"}`);
		},
	);

profilesCmd
	.command("delete")
	.description("Delete a stored profile and its user_data directory")
	.argument("<name>")
	.option("--force", "Delete even if a stale lock exists")
	.option("--profiles-dir <dir>", "Custom profiles directory")
	.option("--json", "Output deletion result as JSON")
	.action(
		async (
			name: string,
			{
				force,
				profilesDir,
				json,
			}: { force?: boolean; profilesDir?: string; json?: boolean },
		) => {
			const { ProfileManager } = await import("./profiles.js");
			const mgr = new ProfileManager(profilesDir ?? {});
			try {
				const deleted = mgr.delete(name, { force: Boolean(force) });
				if (!deleted) {
					if (json) {
						echo(
							JSON.stringify(
								{ ok: false, error: `Profile '${name}' not found` },
								null,
								2,
							),
						);
						process.exitCode = 1;
						return;
					}
					fail(`Profile '${name}' not found.`);
				}
				if (json) {
					echo(
						JSON.stringify(
							{ ok: true, deleted: true, profile_id: name },
							null,
							2,
						),
					);
					return;
				}
				rprint(`Deleted profile '${name}'.`, "green");
			} catch (err) {
				if (json) {
					echo(
						JSON.stringify({ ok: false, error: errorMessage(err) }, null, 2),
					);
					process.exitCode = 1;
					return;
				}
				fail(`Error deleting profile '${name}': ${errorMessage(err)}`);
			}
		},
	);

profilesCmd
	.command("export")
	.description("Export a profile to a portable .json bundle or .zip archive")
	.argument("<name>")
	.argument("<out_path>")
	.option(
		"--passphrase <passphrase>",
		"Optional passphrase to encrypt session state",
	)
	.option(
		"--no-user-data",
		"Exclude user_data directory when exporting a .zip archive",
	)
	.option("--profiles-dir <dir>", "Custom profiles directory")
	.option("--json", "Output export result as JSON")
	.action(
		async (
			name: string,
			outPath: string,
			{
				passphrase,
				userData,
				profilesDir,
				json,
			}: {
				passphrase?: string;
				userData?: boolean;
				profilesDir?: string;
				json?: boolean;
			},
		) => {
			const { ProfileManager } = await import("./profiles.js");
			const mgr = new ProfileManager(profilesDir ?? {});
			try {
				const dest = mgr.exportArchive(name, outPath, {
					includeUserData: userData !== false,
					passphrase,
				});
				if (json) {
					echo(
						JSON.stringify({ ok: true, profile_id: name, path: dest }, null, 2),
					);
					return;
				}
				rprint(`Exported profile '${name}' to ${dest}`, "green");
			} catch (err) {
				if (json) {
					echo(
						JSON.stringify({ ok: false, error: errorMessage(err) }, null, 2),
					);
					process.exitCode = 1;
					return;
				}
				fail(`Error exporting profile '${name}': ${errorMessage(err)}`);
			}
		},
	);

profilesCmd
	.command("import")
	.description("Import a portable .json bundle or .zip profile archive")
	.argument("<in_path>")
	.option("--name <name>", "Override imported profile ID")
	.option("--overwrite", "Overwrite existing profile if present")
	.option(
		"--passphrase <passphrase>",
		"Optional passphrase to verify encrypted session state",
	)
	.option("--profiles-dir <dir>", "Custom profiles directory")
	.option("--json", "Output imported profile as JSON")
	.action(
		async (
			inPath: string,
			{
				name,
				overwrite,
				passphrase,
				profilesDir,
				json,
			}: {
				name?: string;
				overwrite?: boolean;
				passphrase?: string;
				profilesDir?: string;
				json?: boolean;
			},
		) => {
			const { ProfileManager } = await import("./profiles.js");
			const mgr = new ProfileManager(profilesDir ?? {});
			try {
				const imported = mgr.importArchive(inPath, {
					profileId: name ?? null,
					overwrite: Boolean(overwrite),
					passphrase,
				});
				if (json) {
					echo(
						JSON.stringify(
							{
								ok: true,
								profile: {
									profile_id: imported.profileId,
									os: imported.os,
									gpu_summary: imported.gpuSummary,
								},
							},
							null,
							2,
						),
					);
					return;
				}
				rprint(`Imported profile '${imported.profileId}'`, "green");
			} catch (err) {
				if (json) {
					echo(
						JSON.stringify({ ok: false, error: errorMessage(err) }, null, 2),
					);
					process.exitCode = 1;
					return;
				}
				fail(
					`Error importing profile archive '${inPath}': ${errorMessage(err)}`,
				);
			}
		},
	);

program
	.command("proxy-check")
	.description(
		"Grade a proxy URL or .txt proxy list for SOCKS5/UDP, JA4T OS match, and RTT ratio",
	)
	.argument("[proxy_or_file]")
	.option(
		"--pool <path>",
		"Rank a .txt proxy pool file concurrently and pick the cleanest exit",
	)
	.option("--concurrency <n>", "Max concurrent probes in --pool mode", "8")
	.addOption(
		new Option(
			"--min-grade <grade>",
			"Minimum acceptable stealth grade in --pool mode",
		)
			.choices(["A+", "A", "B", "C"])
			.default("B"),
	)
	.option(
		"--top <n>",
		"Limit output to the top N ranked proxies in --pool mode",
	)
	.option("--best", "Output only the single best eligible proxy in --pool mode")
	.option(
		"--require-quic",
		"Require verified UDP/STUN QUIC relay support in --pool mode",
	)
	.addOption(
		new Option(
			"--os <os>",
			"Target browser identity OS to verify against exit TCP stack (JA4T)",
		).choices(["windows", "macos", "linux"]),
	)
	.option("--country <cc>", "Expected 2-letter ISO exit country (e.g. US, DE)")
	.option("--timeout <sec>", "Probe timeout in seconds", "10")
	.option("--probe-url <url>", "Custom exit-IP probe URL")
	.option(
		"--stealth-url <url>",
		"Custom passive TCP/TLS fingerprint telemetry URL",
	)
	.option(
		"--no-stealth",
		"Skip passive TCP/TLS JA4T and split-RTT telemetry probe",
	)
	.option("--no-intel", "Skip direct HTTPS IP reputation checks")
	.option(
		"--ipapi-key <key>",
		"Optional ipapi.is API key (or CRIMSON_IPAPI_IS_KEY env var)",
	)
	.option(
		"--spur-token <token>",
		"Optional Spur v2 API token (or CRIMSON_SPUR_TOKEN env var)",
	)
	.option(
		"--synthient-key <key>",
		"Optional Synthient v4 API key (or CRIMSON_SYNTHIENT_KEY env var)",
	)
	.option("--stun", "Also verify end-to-end UDP relay reachability via STUN")
	.option("--json", "Output redacted diagnostic report as JSON")
	.action(
		async (
			proxyOrFile: string | undefined,
			{
				pool: poolPath,
				concurrency,
				minGrade,
				top,
				best,
				requireQuic,
				os: targetOs,
				country,
				timeout,
				probeUrl,
				stealthUrl,
				stealth,
				intel,
				ipapiKey,
				spurToken,
				synthientKey,
				stun,
				json,
			}: {
				pool?: string;
				concurrency?: string;
				minGrade?: string;
				top?: string;
				best?: boolean;
				requireQuic?: boolean;
				os?: string;
				country?: string;
				timeout?: string;
				probeUrl?: string;
				stealthUrl?: string;
				stealth?: boolean;
				intel?: boolean;
				ipapiKey?: string;
				spurToken?: string;
				synthientKey?: string;
				stun?: boolean;
				json?: boolean;
			},
		) => {
			const { parseProxyListText, preflightProxy, rankProxies } = await import(
				"./support.js"
			);
			const { isTunnelProxy } = await import("./tunnels.js");
			const timeoutSec = Number(timeout ?? "10");
			const wantStealth = stealth !== false;
			const wantIntel = intel !== false;
			const effIpapiKey = ipapiKey ?? process.env.CRIMSON_IPAPI_IS_KEY ?? null;
			const effSpurToken = spurToken ?? process.env.CRIMSON_SPUR_TOKEN ?? null;
			const effSynthientKey =
				synthientKey ?? process.env.CRIMSON_SYNTHIENT_KEY ?? null;

			if (poolPath) {
				const resolvedPool = poolPath.trim();
				if (
					!fs.existsSync(resolvedPool) ||
					!fs.statSync(resolvedPool).isFile()
				) {
					if (json) {
						echo(
							JSON.stringify(
								{
									ok: false,
									error: `Proxy pool file not found: ${poolPath}`,
								},
								null,
								2,
							),
						);
						process.exitCode = 1;
						return;
					}
					fail(`Proxy pool file not found: ${poolPath}`);
				}
				const maxConc = Math.max(
					1,
					Number.parseInt(String(concurrency ?? "8"), 10) || 8,
				);
				const topN = best
					? 1
					: top !== undefined
						? Number.parseInt(String(top), 10)
						: null;
				const ranked = await rankProxies(resolvedPool, {
					targetOs: targetOs ?? null,
					expectedCountry: country ?? null,
					minGrade: (minGrade ?? "B") as "A+" | "A" | "B" | "C",
					requireQuic: Boolean(requireQuic),
					maxConcurrency: maxConc,
					top: topN,
					timeout: timeoutSec,
					probeUrl,
					stealthProbeUrl: stealthUrl,
					probeStealth: wantStealth,
					probeUdpStun: Boolean(stun || requireQuic),
					probeIpIntel: wantIntel,
					ipapiIsKey: effIpapiKey,
					spurToken: effSpurToken,
					synthientKey: effSynthientKey,
				});
				if (best) {
					const winner = ranked.find((e) => e.eligible) ?? null;
					if (json) {
						echo(
							JSON.stringify(
								{
									ok: winner !== null,
									best: winner ? winner.toJSON() : null,
								},
								null,
								2,
							),
						);
					} else if (winner) {
						secho(`[${winner.stealth_grade} ${winner.stealth_score}/100] `, {
							fg: "green",
							bold: true,
							nl: false,
						});
						echo(
							`${winner.proxy} (scheme=${winner.recommended_scheme}, rtt~${winner.result.estimated_rtt_ms ?? "-"}ms)`,
						);
					} else {
						rprint("No eligible proxies matched pool criteria.", "red");
					}
					if (!winner) process.exitCode = 1;
					return;
				}
				const eligibleCount = ranked.filter((e) => e.eligible).length;
				if (json) {
					const grades: Record<string, number> = {};
					for (const e of ranked) {
						grades[e.stealth_grade] = (grades[e.stealth_grade] ?? 0) + 1;
					}
					echo(
						JSON.stringify(
							{
								ok: eligibleCount > 0,
								total: ranked.length,
								eligible: eligibleCount,
								rejected: ranked.length - eligibleCount,
								grades,
								results: ranked.map((e) => e.toJSON()),
							},
							null,
							2,
						),
					);
				} else {
					for (const e of ranked) {
						const color =
							e.eligible &&
							(e.stealth_grade === "A+" || e.stealth_grade === "A")
								? "green"
								: e.eligible
									? "yellow"
									: "red";
						const statusTag = e.eligible
							? "ELIGIBLE"
							: `REJECT:${e.reject_reasons.join(",")}`;
						secho(`#${e.rank} [${e.stealth_grade} ${e.stealth_score}/100] `, {
							fg: color,
							bold: true,
							nl: false,
						});
						const quicStr =
							e.result.supports_quic === true
								? "yes"
								: e.result.supports_quic === false
									? "no"
									: "-";
						echo(
							`${e.proxy} | ${statusTag} | rtt~${e.result.estimated_rtt_ms ?? "-"}ms | quic=${quicStr}`,
						);
					}
				}
				if (eligibleCount === 0) process.exitCode = 1;
				return;
			}

			if (!proxyOrFile?.trim()) {
				fail("Provide a proxy URL, a .txt proxy list file, or --pool <path>.");
			}

			const rawArg = proxyOrFile.trim();
			let isFile = false;
			let proxies: string[];

			if (
				!rawArg.includes("://") &&
				!isTunnelProxy(rawArg) &&
				((fs.existsSync(rawArg) && fs.statSync(rawArg).isFile()) ||
					rawArg.toLowerCase().endsWith(".txt"))
			) {
				if (!fs.existsSync(rawArg) || !fs.statSync(rawArg).isFile()) {
					if (json) {
						echo(
							JSON.stringify(
								{ ok: false, error: `Proxy list file not found: ${rawArg}` },
								null,
								2,
							),
						);
						process.exitCode = 1;
						return;
					}
					fail(`Proxy list file not found: ${rawArg}`);
				}
				isFile = true;
				try {
					proxies = parseProxyListText(fs.readFileSync(rawArg, "utf8"));
				} catch (err) {
					if (json) {
						echo(
							JSON.stringify({ ok: false, error: errorMessage(err) }, null, 2),
						);
						process.exitCode = 1;
						return;
					}
					fail(`Failed to read proxy list '${rawArg}': ${errorMessage(err)}`);
				}
				if (proxies.length === 0) {
					if (json) {
						echo(
							JSON.stringify(
								{
									ok: false,
									error: "Proxy list file contains no proxy entries",
									results: [],
								},
								null,
								2,
							),
						);
						process.exitCode = 1;
						return;
					}
					fail("Proxy list file contains no proxy entries.");
				}
			} else {
				proxies = [rawArg];
			}

			const results = [];
			for (const item of proxies) {
				const res = await preflightProxy(item, {
					timeout: timeoutSec,
					expectedCountry: country ?? null,
					probeUrl,
					probeSocks5: true,
					probeStealth: wantStealth,
					targetOs: targetOs ?? null,
					stealthProbeUrl: stealthUrl,
					probeUdpStun: Boolean(stun),
					probeIpIntel: wantIntel,
					ipapiIsKey: effIpapiKey,
					spurToken: effSpurToken,
					synthientKey: effSynthientKey,
				});
				results.push(res);
			}

			const allOk = results.every((r) => Boolean(r.ok));
			if (json) {
				if (!isFile && results.length === 1) {
					echo(JSON.stringify(results[0], null, 2));
				} else {
					const grades: Record<string, number> = {};
					for (const r of results) {
						const g = String(r.stealth_grade ?? "ungraded");
						grades[g] = (grades[g] ?? 0) + 1;
					}
					echo(
						JSON.stringify(
							{
								ok: allOk,
								total: results.length,
								passed: results.filter((r) => r.ok).length,
								failed: results.filter((r) => !r.ok).length,
								grades,
								results,
							},
							null,
							2,
						),
					);
				}
				if (!allOk) process.exitCode = 1;
				return;
			}

			results.forEach((r, idx) => {
				if (idx > 0) echo();
				const grade = r.stealth_grade ?? (r.ok ? "OK" : "F");
				const gradeColor =
					grade === "A+" || grade === "A" || grade === "OK"
						? "green"
						: grade === "B"
							? "yellow"
							: "red";
				secho(`[${grade}] `, { fg: gradeColor, bold: true, nl: false });
				echo(r.proxy || "(invalid proxy)");
				if (r.ok) {
					const loc = r.timezone
						? `${r.country ?? "-"} (${r.timezone})`
						: (r.country ?? "-");
					const udpState =
						r.supports_udp === true
							? "yes"
							: r.supports_udp === false
								? "no"
								: "untested";
					const s5State =
						r.supports_socks5 === true
							? "yes"
							: r.supports_socks5 === false
								? "no"
								: "untested";
					echo(
						`  Exit IP: ${r.exit_ip} | Location: ${loc} | Latency: ${r.latency_ms}ms (network_profile=${r.network_profile})`,
					);
					const quicPart =
						r.supports_quic !== null && r.supports_quic !== undefined
							? ` | QUIC/STUN=${r.supports_quic ? "yes" : "no"}`
							: "";
					echo(
						`  Transport: scheme=${r.scheme} | SOCKS5=${s5State} | UDP ASSOCIATE=${udpState}${quicPart}`,
					);
					if (wantStealth) {
						const ratioTxt =
							typeof r.rtt_ratio === "number" ? r.rtt_ratio.toFixed(2) : "-";
						const tcpTxt = r.tcp_rtt_ms !== null ? `${r.tcp_rtt_ms}ms` : "-";
						const tlsTxt = r.tls_rtt_ms !== null ? `${r.tls_rtt_ms}ms` : "-";
						const mismatchTxt =
							r.ja4t_mismatch === true
								? "MISMATCH"
								: r.ja4t_mismatch === false
									? "match"
									: "unknown";
						echo(
							`  Stealth: exit_tcp_os=${r.exit_tcp_os ?? "unknown"} (target_os=${r.target_os ?? "-"}, ${mismatchTxt}) | TCP RTT=${tcpTxt}, TLS RTT=${tlsTxt}, Ratio=${ratioTxt}`,
						);
					}
					const rep = r.ip_reputation;
					if (rep && rep.sources.length > 0) {
						const flagsTxt =
							rep.flags.length > 0 ? rep.flags.join(",") : "clean";
						const riskTxt =
							rep.risk_score !== null ? `${rep.risk_score}/100` : "-";
						echo(
							`  Intel: ${flagsTxt} | risk=${riskTxt} | sources=${rep.sources.join(",")}`,
						);
					}
					for (const rec of r.recommendations ?? []) {
						rprint(`  Action: ${rec}`, "yellow");
					}
				} else {
					rprint(`  Error (${r.error_code}): ${r.diagnosis}`, "red");
					if (r.remediation) {
						echo(`  Action: ${r.remediation}`);
					}
				}
			});

			if (!allOk) process.exitCode = 1;
		},
	);

program
	.command("manager")
	.description(
		"Launch the localhost Customer & Profile Manager Web UI and REST API",
	)
	.option("--host <host>", "Bind address (loopback by default)", "127.0.0.1")
	.option("--port <port>", "TCP port to listen on", "8765")
	.option("--profiles-dir <dir>", "Custom profiles directory")
	.option("--allow-remote", "Allow binding to a non-loopback network interface")
	.option("--open", "Open the dashboard URL in the default browser")
	.action(
		async ({
			host,
			port,
			profilesDir,
			allowRemote,
			open: openBrowser,
		}: {
			host?: string;
			port?: string;
			profilesDir?: string;
			allowRemote?: boolean;
			open?: boolean;
		}) => {
			const { startManagerServer } = await import("./manager_server.js");
			const server = await startManagerServer({
				host: host ?? "127.0.0.1",
				port: Number.parseInt(String(port ?? "8765"), 10),
				profilesDir,
				allowRemote: Boolean(allowRemote),
				openBrowser: Boolean(openBrowser),
			});
			if (allowRemote) {
				rprint(
					"Warning: --allow-remote exposes the Manager UI without TLS or user auth; " +
						"place it behind a reverse proxy with authentication.",
					"yellow",
				);
			}
			rprint(
				`Crimson Customer & Profile Manager listening on ${server.url}`,
				"green",
			);
			echo("Press Ctrl+C to stop.");
			await new Promise<void>((resolve) => {
				const stop = () => {
					void server.close().finally(resolve);
				};
				process.once("SIGINT", stop);
				process.once("SIGTERM", stop);
			});
		},
	);

program
	.parseAsync(process.argv)
	.catch((error) => {
		rprint(
			error instanceof CommandFailed
				? error.message
				: `Error: ${errorMessage(error)}`,
			"red",
		);
		process.exitCode = 1;
	})
	.finally(closePrompts);
