/**
 * Port of python/tests/test_cli_list.py: `crimson list --path` shows
 * install paths in both listing modes.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

let tmp: string;
let savedXdg: string | undefined;
let savedArgv: string[];

beforeEach(() => {
	tmp = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-cli-"));
	savedXdg = process.env.XDG_CACHE_HOME;
	savedArgv = process.argv;
	process.env.XDG_CACHE_HOME = tmp;
	vi.resetModules();
});

afterEach(() => {
	if (savedXdg === undefined) delete process.env.XDG_CACHE_HOME;
	else process.env.XDG_CACHE_HOME = savedXdg;
	process.argv = savedArgv;
	vi.doUnmock("../src/multiversion.js");
	vi.restoreAllMocks();
	fs.rmSync(tmp, { recursive: true, force: true });
});

it("offers first launch login before binary installation except with credentials", async () => {
	const login = vi.fn(async () => {});
	vi.doMock("../src/licensing.js", async () => ({
		...(await vi.importActual<typeof import("../src/licensing.js")>(
			"../src/licensing.js",
		)),
		terminalLogin: login,
	}));
	try {
		const { launchOptions, utilsDeps } = await import("../src/utils.js");
		vi.spyOn(utilsDeps, "ensureBrowserProfileDir").mockImplementation(
			() => undefined,
		);
		const install = vi
			.spyOn(utilsDeps, "ensureCrimsonInstalled")
			.mockRejectedValue(new Error("stop before download"));
		await expect(launchOptions({ env: {}, headless: true })).rejects.toThrow(
			"stop before download",
		);
		expect(login).toHaveBeenCalledWith(true);
		expect(login.mock.invocationCallOrder[0]).toBeLessThan(
			install.mock.invocationCallOrder[0],
		);
		await expect(
			launchOptions({
				env: { CRIMSON_LICENSE_KEY: "provided" },
				headless: true,
			}),
		).rejects.toThrow("stop before download");
		expect(login).toHaveBeenCalledTimes(1);
	} finally {
		vi.doUnmock("../src/licensing.js");
	}
});

it("login refuses redirected stdin and stays silent on unattended launches", async () => {
	const { terminalLogin } = await import("../src/licensing.js");
	vi.stubEnv("CI", "true");
	try {
		await expect(terminalLogin()).rejects.toThrow("CRIMSON_LICENSE_KEY");
		await expect(terminalLogin(true)).resolves.toBeUndefined();
	} finally {
		vi.unstubAllEnvs();
	}
});

it("maps alternate target architectures to their release archive names", async () => {
	const { LAUNCHER_CONSTANTS } = await import("../src/paths.js");
	expect(LAUNCHER_CONSTANTS.downloadTargets["linux-arm64"]).toEqual([
		"lin",
		"arm64",
	]);
	expect(LAUNCHER_CONSTANTS.downloadTargets["macos-intel"]).toEqual([
		"mac",
		"x86_64",
	]);
});

it.each([
	["locales/fr.pak", "fr"],
	[
		"Crimson.app/Contents/Frameworks/Crimson Framework.framework/Versions/159/Resources/pt_BR.lproj/locale.pak",
		"pt-BR",
	],
])("download language reads %s without a network request", async (resource, expected) => {
	const actual = await import("../src/multiversion.js");
	vi.doMock("../src/multiversion.js", () => ({
		...actual,
		getActivePath: () => tmp,
	}));
	const pack = path.join(tmp, resource);
	fs.mkdirSync(path.dirname(pack), { recursive: true });
	fs.writeFileSync(pack, "fixture");
	let output = "";
	vi.spyOn(process.stdout, "write").mockImplementation((chunk) => {
		output += String(chunk);
		return true;
	});
	process.argv = ["node", "crimson", "download", "language"];
	await import("../src/__main__.js");
	await new Promise((resolve) => setTimeout(resolve, 0));
	vi.mocked(process.stdout.write).mockRestore();
	expect(output).toContain(expected);
});

it("list all --path shows the path of an installed build", async () => {
	const install = "/cache/browsers/official/152.0.4-beta.30";
	const actual = await import("../src/multiversion.js");
	const { Version } = await import("../src/pkgman.js");
	fs.mkdirSync(path.dirname(actual.REPO_CACHE_FILE), { recursive: true });
	fs.writeFileSync(
		actual.REPO_CACHE_FILE,
		JSON.stringify({
			repos: [
				{
					name: "official",
					versions: [{ version: "152.0.4", build: "beta.30" }],
				},
			],
		}),
	);
	const installed = new actual.InstalledVersion({
		repoName: "official",
		version: new Version("beta.30", "152.0.4"),
		path: install,
	});
	vi.doMock("../src/multiversion.js", () => ({
		...actual,
		listInstalled: () => [installed],
	}));

	let output = "";
	vi.spyOn(process.stdout, "write").mockImplementation((chunk) => {
		output += String(chunk);
		return true;
	});
	process.argv = ["node", "crimson", "list", "all", "--path"];
	await import("../src/__main__.js");
	await new Promise((resolve) => setTimeout(resolve, 0));
	vi.mocked(process.stdout.write).mockRestore();

	expect(process.exitCode ?? 0).toBe(0);
	expect(output).toContain(install);
});
