#!/usr/bin/env node
/**
 * The npm twin of `twine check`: prove the tarball `npm publish` would upload is
 * a working package before it goes anywhere.
 *
 *   1. its version equals the Python package's (the two launchers ship in
 *      lockstep, and a user comparing `crimson version` across them should
 *      see one number);
 *   2. it carries every file src/ reads at runtime -- the DATA_FILES it takes
 *      from python/src/crimson and any non-TS file under src/ -- since a file
 *      missing only shows up on a user's machine, as an ENOENT from inside dist/;
 *   3. installed into an empty project, it imports and exposes its entry
 *      points, and its CLI starts.
 *
 * Run after `pnpm build`: node scripts/check-pack.mjs
 */
import { execFileSync } from "node:child_process";
import {
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { asPep440 } from "./pep440.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const problems = [];
const isWin = process.platform === "win32";

// 1. package name, bins, and version lockstep with the Python package
const pyproject = readFileSync(
	join(root, "..", "python", "pyproject.toml"),
	"utf8",
);
const pyName = pyproject.match(/^name\s*=\s*"([^"]+)"/m)?.[1];
if (pkg.name !== "crimsonbrowser" || pyName !== pkg.name) {
	problems.push(
		`package name mismatch: package.json=${pkg.name}, python/pyproject.toml=${pyName} (expected crimsonbrowser)`,
	);
}
for (const binName of ["crimson", "crimsonbrowser"]) {
	if (!pkg.bin?.[binName]) {
		problems.push(`package.json bin is missing "${binName}"`);
	}
}
const pyVersion = pyproject.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
if (pyVersion !== asPep440(pkg.version)) {
	problems.push(
		`package.json version ${pkg.version} != python/pyproject.toml ${pyVersion}`,
	);
}
if (pkg.private)
	problems.push("package.json is private: npm will refuse to publish it");

// 2. every runtime data file is in the tarball
// npm 10 still runs `prepare` (the build) on pack despite --ignore-scripts, and
// its banner lands on stdout ahead of the JSON.
const packOut = execFileSync(
	"npm",
	["pack", "--dry-run", "--json", "--ignore-scripts"],
	{
		cwd: root,
		encoding: "utf8",
		shell: isWin,
	},
);
const packed = JSON.parse(packOut.slice(packOut.search(/^\[/m)))[0];
const inTarball = new Set(packed.files.map((f) => f.path));
function walk(dir) {
	return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
		e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)],
	);
}
const src = join(root, "src");
for (const file of walk(src)) {
	const rel = relative(src, file).replaceAll("\\", "/");
	if (/\.ts$/.test(rel)) {
		const js = `dist/${rel.replace(/\.ts$/, ".js")}`;
		if (!rel.endsWith(".d.ts") && !inTarball.has(js))
			problems.push(`missing ${js}`);
	} else if (!inTarball.has(`dist/${rel}`)) {
		problems.push(
			`missing dist/${rel} (a non-TS file under src/ that copy-files does not ship)`,
		);
	}
}
const { DATA_FILES } = await import(
	pathToFileURL(join(root, "dist", "paths.js")).href
);
for (const name of DATA_FILES) {
	if (!inTarball.has(`dist/data-files/${name}`))
		problems.push(`missing dist/data-files/${name}`);
}
console.log(
	`${packed.filename}: ${packed.entryCount} files, ${(packed.size / 1e6).toFixed(1)} MB packed`,
);

// 3. installs and imports in a clean project
if (problems.length === 0) {
	const tmp = mkdtempSync(join(tmpdir(), "crimson-pack-"));
	try {
		const tgz = execFileSync(
			"npm",
			["pack", "--ignore-scripts", "--pack-destination", tmp],
			{
				cwd: root,
				encoding: "utf8",
				shell: isWin,
			},
		)
			.trim()
			.split("\n")
			.pop()
			.trim();
		writeFileSync(
			join(tmp, "package.json"),
			'{"name":"pack-check","private":true,"type":"module"}',
		);
		const pwSpec = `playwright-core@${pkg.peerDependencies["playwright-core"]}`;
		execFileSync(
			"npm",
			[
				"install",
				"--no-audit",
				"--no-fund",
				join(tmp, tgz),
				isWin ? `"${pwSpec}"` : pwSpec,
			],
			{
				cwd: tmp,
				stdio: "inherit",
				shell: isWin,
			},
		);
		const probe = `
			const m = await import(${JSON.stringify(pkg.name)});
			for (const name of ["Crimson", "NewBrowser", "launchOptions"]) {
				if (typeof m[name] !== "function") throw new Error("missing export " + name);
			}
			console.log("exports:", Object.keys(m).length);
		`;
		execFileSync("node", ["--input-type=module", "-e", probe], {
			cwd: tmp,
			stdio: "inherit",
		});
		for (const bin of Object.keys(pkg.bin ?? {})) {
			execFileSync("npx", ["--no-install", bin, "--help"], {
				cwd: tmp,
				stdio: "ignore",
				shell: isWin,
			});
		}
	} catch (err) {
		problems.push(`clean install failed: ${err.message}`);
	} finally {
		rmSync(tmp, { recursive: true, force: true });
	}
}

if (problems.length) {
	console.error(problems.map((p) => `  - ${p}`).join("\n"));
	process.exit(1);
}
console.log("pack check OK");
