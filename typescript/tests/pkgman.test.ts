import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { FileNotFoundError } from "../src/exceptions.js";
import {
	LOCAL_DATA,
	loadDataFile,
	OS_ARCH_MATRIX,
	OS_NAME,
} from "../src/paths.js";
import {
	AvailableVersion,
	clearQuarantineAndMotw,
	formatAssetDate,
	pkgmanDeps,
	RepoConfig,
	Version,
} from "../src/pkgman.js";

describe("Version ordering", () => {
	it("orders alpha < beta < numeric builds", () => {
		const alpha = new Version("alpha.5");
		const beta = new Version("beta.5");
		expect(alpha.lessThan(beta)).toBe(true);
		expect(beta.lessThan(alpha)).toBe(false);
	});

	it("orders numerically within a channel", () => {
		expect(new Version("beta.9").lessThan(new Version("beta.20"))).toBe(true);
		expect(new Version("beta.20").lessThan(new Version("beta.9"))).toBe(false);
	});

	it("treats equal builds as equal", () => {
		expect(new Version("beta.20").equals(new Version("beta.20"))).toBe(true);
	});

	it("reports the full version string", () => {
		expect(new Version("beta.28", "152.0.4").fullString).toBe(
			"152.0.4-beta.28",
		);
	});

	it("detects the alpha channel", () => {
		expect(new Version("alpha.26").isAlpha).toBe(true);
		expect(new Version("beta.26").isAlpha).toBe(false);
	});

	it("accepts builds inside the supported range", () => {
		// CONSTRAINTS is alpha.1 <= v < 1, with no Playwright floor: Crimson is
		// driven over CDP.
		const saved = pkgmanDeps.resolvedPlaywrightVersion;
		try {
			pkgmanDeps.resolvedPlaywrightVersion = () => [1, 60, 0];
			expect(new Version("beta.28").isSupported()).toBe(true);
			expect(new Version("alpha.1").isSupported()).toBe(true);
			pkgmanDeps.resolvedPlaywrightVersion = () => [1, 62, 0];
			expect(new Version("beta.28").isSupported()).toBe(true);
			expect(new Version("beta.30").isSupported()).toBe(true);
			expect(new Version("1").isSupported()).toBe(false);
		} finally {
			pkgmanDeps.resolvedPlaywrightVersion = saved;
		}
	});

	it("reads version.json like the Python twin (release/tag win over build)", () => {
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-vj-"));
		try {
			const write = (data: object) =>
				fs.writeFileSync(path.join(dir, "version.json"), JSON.stringify(data));
			write({ version: "1.0", build: "beta.1" });
			expect(Version.fromPath(dir).fullString).toBe("1.0-beta.1");
			write({ version: "1.0", build: "beta.1", release: "beta.2" });
			expect(Version.fromPath(dir).build).toBe("beta.2");
			write({ version: "1.0", tag: "beta.3" });
			expect(Version.fromPath(dir).build).toBe("beta.3");
			fs.rmSync(path.join(dir, "version.json"));
			expect(() => Version.fromPath(dir)).toThrow(FileNotFoundError);
		} finally {
			fs.rmSync(dir, { recursive: true, force: true });
		}
	});
});

describe("RepoConfig", () => {
	it("parses the comma-separated fallback repo list", () => {
		const official = RepoConfig.findByName("Official");
		expect(official).toBeDefined();
		expect(official?.repos).toEqual(["Lixense/Crimson"]);
		expect(
			RepoConfig.fromEntry({
				repo: "a/b, c/d",
				name: "Two",
				pattern: "{name}.zip",
			}).repos,
		).toEqual(["a/b", "c/d"]);
		expect(official?.repo).toBe("Lixense/Crimson");
	});

	it("defaults to the repo named in the config", () => {
		expect(RepoConfig.getDefaultName()).toBe("Official");
		expect(RepoConfig.getDefault().name).toBe("Official");
	});

	it("builds an asset regex that captures name/version/build", () => {
		const config = RepoConfig.getDefault();
		const pattern = config.buildPattern("lin", "x86_64");
		const match = pattern.exec("crimson-152.0.4-beta.28-lin.x86_64.zip");
		expect(match?.groups?.version).toBe("152.0.4");
		expect(match?.groups?.build).toBe("beta.28");
	});

	it("does not match another platform's asset or .sha256 sidecars", () => {
		const pattern = RepoConfig.getDefault().buildPattern("lin", "x86_64");
		expect(pattern.exec("crimson-152.0.4-beta.28-win.x86_64.zip")).toBeNull();
		expect(
			pattern.exec("crimson-152.0.4-beta.28-lin.x86_64.zip.sha256"),
		).toBeNull();
	});

	it("applies the stable channel's build floor", () => {
		const official = RepoConfig.getDefault();
		// Official pins stable to beta.1+; prerelease is unbounded.
		expect(official.isVersionSupported(new Version("beta.28"), false)).toBe(
			true,
		);
		expect(official.isVersionSupported(new Version("alpha.9"), false)).toBe(
			false,
		);
		expect(official.isVersionSupported(new Version("alpha.1"), true)).toBe(
			true,
		);
	});

	it("treats a repo with no browser constraints as unbounded", () => {
		const bare = RepoConfig.fromEntry({
			repo: "a/b",
			name: "Bare",
			pattern: "{name}.zip",
		});
		expect(bare.isVersionSupported(new Version("beta.1"), false)).toBe(true);
	});
});

describe("platform matrix", () => {
	it("knows the arches the current OS ships", () => {
		expect(OS_ARCH_MATRIX[OS_NAME].length).toBeGreaterThan(0);
	});
});

describe("formatAssetDate", () => {
	it("omits the year for the current year", () => {
		const now = new Date("2026-08-02T00:00:00Z");
		expect(formatAssetDate("2026-03-14T10:00:00Z", now)).toMatch(/^Mar 1[34]$/);
	});

	it("includes the year for another year", () => {
		const now = new Date("2026-08-02T00:00:00Z");
		expect(formatAssetDate("2024-03-14T10:00:00Z", now)).toMatch(
			/^Mar 1[34], 2024$/,
		);
	});

	it("returns empty for missing or unparseable input", () => {
		expect(formatAssetDate(undefined)).toBe("");
		expect(formatAssetDate("not-a-date")).toBe("");
	});
});

describe("the fpgen model directory", () => {
	/** fpgen's model directory once paths.ts is imported with this env. */
	async function modelDirWith(env: string): Promise<[string, string]> {
		vi.stubEnv("CRIMSON_FPGEN_DATA", env);
		vi.resetModules();
		const { INSTALL_DIR } = await import("../src/paths.js");
		const { modelDir } = await import("fpgen-js");
		return [modelDir(), INSTALL_DIR];
	}

	afterEach(() => {
		vi.unstubAllEnvs();
		vi.resetModules();
	});

	it("is fpgen/ in the Crimson cache", async () => {
		const [dir, installDir] = await modelDirWith("");
		expect(dir).toBe(path.join(installDir, "fpgen"));
	});

	it("is $CRIMSON_FPGEN_DATA when set", async () => {
		const env = path.join(os.tmpdir(), "crimson-fpgen-data");
		expect((await modelDirWith(env))[0]).toBe(env);
	});
});

describe("repos.yml", () => {
	it("is the file the Python package ships", () => {
		const shipped = fs.readFileSync(
			path.join(import.meta.dirname, "../../python/src/crimson/repos.yml"),
			"utf-8",
		);
		const ours = fs.readFileSync(path.join(LOCAL_DATA, "repos.yml"), "utf-8");
		expect(ours).toBe(shipped);
		expect(loadDataFile("repos.yml").default.browser).toBe("Official");
	});
});

describe("AvailableVersion.toMetadata", () => {
	it("writes unknown fields as null, as orjson does for None", () => {
		const v = new AvailableVersion({
			version: new Version("beta.30", "152.0.4"),
			url: "u",
			isPrerelease: false,
		});
		expect(JSON.stringify(v.toMetadata())).toBe(
			'{"version":"152.0.4","build":"beta.30","prerelease":false,"asset_id":null,"asset_size":null,"asset_updated_at":null,"sha256":null,"created_at":null,"interface":1}',
		);
	});
});

describe("parseSemver", () => {
	// Mirrors test_prerelease_library_versions_parse_as_their_release.
	it.each([
		["0.5.8", [0, 5, 8]],
		["0.5.8b1", [0, 5, 8]],
		["0.5.8rc2", [0, 5, 8]],
		["0.5.8.dev3", [0, 5, 8]],
		["0.5.8-beta.1", [0, 5, 8]],
		["^0.5.0", [0, 5, 0]],
		["1", [1, 0, 0]],
	])("%s parses as its release", async (raw, expected) => {
		const { parseSemver } = await import("../src/pkgman.js");
		expect(parseSemver(raw)).toEqual(expected);
	});
});

describe("clearQuarantineAndMotw", () => {
	it("runs xattr -dr com.apple.quarantine on darwin and ignores errors", () => {
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-q-mac-"));
		try {
			const calls: Array<[string, readonly string[] | undefined]> = [];
			clearQuarantineAndMotw(dir, {
				platform: "darwin",
				exec: ((file: string, args?: readonly string[]) => {
					calls.push([file, args]);
					throw new Error("xattr exit 1 (attribute absent)");
				}) as never,
			});
			expect(calls).toEqual([["xattr", ["-dr", "com.apple.quarantine", dir]]]);
		} finally {
			fs.rmSync(dir, { recursive: true, force: true });
		}
	});

	it("removes :Zone.Identifier ADS on .exe and .dll files on win32", () => {
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-q-win-"));
		try {
			const sub = path.join(dir, "nested");
			fs.mkdirSync(sub, { recursive: true });
			const exe = path.join(dir, "crimson.exe");
			const dll = path.join(sub, "CHROME.DLL");
			const pak = path.join(dir, "resources.pak");
			fs.writeFileSync(exe, "MZ");
			fs.writeFileSync(dll, "MZ");
			fs.writeFileSync(pak, "pak");

			const unlinked: string[] = [];
			clearQuarantineAndMotw(dir, {
				platform: "win32",
				unlink: (target) => {
					unlinked.push(target);
					throw Object.assign(new Error("ENOENT"), { code: "ENOENT" });
				},
			});
			expect(unlinked.sort()).toEqual(
				[`${exe}:Zone.Identifier`, `${dll}:Zone.Identifier`].sort(),
			);

			if (process.platform === "win32") {
				const ads = `${exe}:Zone.Identifier`;
				fs.writeFileSync(ads, "[ZoneTransfer]\r\nZoneId=3\r\n");
				expect(fs.existsSync(ads)).toBe(true);
				clearQuarantineAndMotw(dir);
				expect(fs.existsSync(ads)).toBe(false);
				expect(fs.existsSync(exe)).toBe(true);
			}
		} finally {
			fs.rmSync(dir, { recursive: true, force: true });
		}
	});

	it("is a no-op on linux and missing directories", () => {
		const exec = vi.fn();
		const unlink = vi.fn();
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-q-lin-"));
		try {
			fs.writeFileSync(path.join(dir, "crimson.exe"), "MZ");
			clearQuarantineAndMotw(dir, {
				platform: "linux",
				exec: exec as never,
				unlink,
			});
			clearQuarantineAndMotw(path.join(dir, "does-not-exist"), {
				platform: "darwin",
				exec: exec as never,
				unlink,
			});
			expect(exec).not.toHaveBeenCalled();
			expect(unlink).not.toHaveBeenCalled();
		} finally {
			fs.rmSync(dir, { recursive: true, force: true });
		}
	});
});
