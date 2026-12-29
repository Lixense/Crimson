/**
 * Platform constants, install paths and the bundled data files. A leaf of the
 * module graph: pkgman.ts and multiversion.ts import each other, and both need
 * these values while they are still being evaluated.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { setModelDir } from "fpgen-js";
import { parse as parseYaml } from "yaml";
import { PRODUCT } from "./product.js";

export { rprint, style } from "camoucore/download.js";
export { ARCH_MAP, OS_MAP, OS_NAME } from "camoucore/host.js";

const CACHE_ROOT = process.env.CRIMSON_CACHE_ROOT?.trim();
export const INSTALL_DIR = CACHE_ROOT
	? path.resolve(CACHE_ROOT, "crimson")
	: PRODUCT.cacheDir;

/**
 * The data files both launchers read. They live in python/src/crimson/, the one
 * copy in the repo; `pnpm build` copies them into dist/data-files/ for the npm
 * tarball, so one seed draws one identity in either launcher.
 */
export const DATA_FILES: readonly string[] = [
	"browser-pin.json",
	"data/bundle-fonts.json",
	"data/chrome-languages.json",
	"data/properties.json",
	"data/release-trust.json",
	"data/system-colors.json",
	"data/ubo.json",
	"data/widevine.json",
	"fpgen.yml",
	"launcher-constants.json",
	"repos.yml",
	"warnings.yml",
];

/**
 * Where DATA_FILES are read from: dist/data-files/ in a built package, else
 * python/src/crimson/ itself when running from src/ in the repo.
 */
export const LOCAL_DATA: string = fs.existsSync(
	path.join(import.meta.dirname, "data-files"),
)
	? path.join(import.meta.dirname, "data-files")
	: path.resolve(import.meta.dirname, "..", "..", "python", "src", "crimson");

/** A data file (relative to LOCAL_DATA), parsed as YAML or JSON by its extension. */
export function loadDataFile<T = any>(file: string): T {
	const text = fs.readFileSync(path.resolve(LOCAL_DATA, file), "utf-8");
	return (file.endsWith(".yml") ? parseYaml(text) : JSON.parse(text)) as T;
}

/** Values both launchers use, kept in one file (python/src/crimson/launcher-constants.json). */
export interface LauncherConstants {
	browserLocales: string[];
	downloadTargets: Record<string, [string, string]>;
	plausibleCoreCounts: number[];
	appleSiliconCores: number[];
	intelMacIgpCores: number[];
	intelMacDgpuExtraCores: number[];
	appleSiliconPanels: Record<string, [number, number][]>;
	taskbarHeight: Record<"win" | "mac" | "lin", number>;
	plausibleDpr: Record<"win" | "mac" | "lin", number[]>;
	essentialFonts: Record<"win" | "mac" | "lin", string[]>;
	cpuManufacturers: Record<"win" | "mac" | "lin", Record<string, string[]>>;
	intelOnlyCoreCounts: number[];
}
export const LAUNCHER_CONSTANTS: Readonly<LauncherConstants> = loadDataFile(
	"launcher-constants.json",
);

// Crimson keeps the fpgen model in its cache, beside the browsers.
setModelDir(process.env.CRIMSON_FPGEN_DATA || path.join(INSTALL_DIR, "fpgen"));

export const OS_ARCH_MATRIX: Record<string, string[]> = {
	win: ["x86_64", "i686"],
	mac: ["x86_64", "arm64"],
	lin: ["x86_64", "arm64", "i686"],
};

export const LAUNCH_FILE: Record<string, string> = {
	win: "crimson.exe",
	mac: "../MacOS/crimson",
	lin: "crimson",
};
