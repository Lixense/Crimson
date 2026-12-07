import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import AdmZip from "adm-zip";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runDoctor } from "../src/doctor.js";
import { CorruptedDownload } from "../src/exceptions.js";
import * as indexExports from "../src/index.js";
import { OS_NAME } from "../src/paths.js";
import { pkgmanDeps } from "../src/pkgman.js";
import {
	discoverLocalWidevine,
	ensureWidevineCdm,
	getPinnedWidevineSpec,
	isRealBrowserBinary,
	isWidevineInstalled,
	loadWidevinePins,
	maybeEnsureWidevineForLaunch,
	readWidevineVersion,
	unpackWidevineCrx3,
	WIDEVINE_METADATA_FILE,
} from "../src/widevine.js";

function makeCrx3Buffer(
	entries: Record<string, Buffer | string>,
	opts?: { crxVersion?: number; header?: Buffer; magic?: Buffer },
): Buffer {
	const zip = new AdmZip();
	for (const [name, data] of Object.entries(entries)) {
		zip.addFile(name, Buffer.isBuffer(data) ? data : Buffer.from(data));
	}
	const zipBuf = zip.toBuffer();
	const magic = opts?.magic ?? Buffer.from("Cr24", "ascii");
	const header =
		opts?.header ?? Buffer.from([0x0a, 0x04, 0x74, 0x65, 0x73, 0x74]);
	const prefix = Buffer.alloc(12);
	magic.copy(prefix, 0, 0, 4);
	prefix.writeUInt32LE(opts?.crxVersion ?? 3, 4);
	prefix.writeUInt32LE(header.length, 8);
	return Buffer.concat([prefix, header, zipBuf]);
}

function makeRawZipWithCustomNames(
	entries: Array<{ name: string; content: Buffer }>,
): Buffer {
	// Build a minimal valid uncompressed ZIP with arbitrary raw member names (e.g. "../../escaped.so")
	// because AdmZip sanitizes addFile() names before writing.
	const localChunks: Buffer[] = [];
	const centralChunks: Buffer[] = [];
	let offset = 0;

	for (const entry of entries) {
		const nameBuf = Buffer.from(entry.name, "utf-8");
		const data = entry.content;

		const local = Buffer.alloc(30 + nameBuf.length);
		local.writeUInt32LE(0x04034b50, 0);
		local.writeUInt16LE(20, 4);
		local.writeUInt16LE(0, 6);
		local.writeUInt16LE(0, 8); // store
		local.writeUInt32LE(0, 14); // crc32 (unchecked before central-dir validation)
		local.writeUInt32LE(data.length, 18);
		local.writeUInt32LE(data.length, 22);
		local.writeUInt16LE(nameBuf.length, 26);
		local.writeUInt16LE(0, 28);
		nameBuf.copy(local, 30);

		const central = Buffer.alloc(46 + nameBuf.length);
		central.writeUInt32LE(0x02014b50, 0);
		central.writeUInt16LE(20, 4);
		central.writeUInt16LE(20, 6);
		central.writeUInt32LE(data.length, 20);
		central.writeUInt32LE(data.length, 24);
		central.writeUInt16LE(nameBuf.length, 28);
		central.writeUInt32LE(offset, 42);
		nameBuf.copy(central, 46);

		localChunks.push(local, data);
		centralChunks.push(central);
		offset += local.length + data.length;
	}

	const centralBuf = Buffer.concat(centralChunks);
	const eocd = Buffer.alloc(22);
	eocd.writeUInt32LE(0x06054b50, 0);
	eocd.writeUInt16LE(entries.length, 8);
	eocd.writeUInt16LE(entries.length, 10);
	eocd.writeUInt32LE(centralBuf.length, 12);
	eocd.writeUInt32LE(offset, 16);

	return Buffer.concat([...localChunks, centralBuf, eocd]);
}

function validCdmEntries(
	subdir = "win_x64",
	libName = "widevinecdm.dll",
	version = "4.10.3112.0",
): Record<string, Buffer | string> {
	return {
		"manifest.json": JSON.stringify({
			manifest_version: 2,
			name: "WidevineCdm",
			version,
			"x-cdm-codecs": "vp8,vp09,avc1,av01",
		}),
		LICENSE: "Widevine License",
		[`_platform_specific/${subdir}/${libName}`]: Buffer.from(
			"MZ\x90\x00FAKE_WIDEVINE_BINARY",
		),
		[`_platform_specific/${subdir}/${libName}.sig`]:
			Buffer.from("FAKE_GOOGLE_SIG"),
	};
}

function writeLocalCdm(
	cdmDir: string,
	subdir = "win_x64",
	libName = "widevinecdm.dll",
	version = "4.10.3112.0",
): string {
	for (const [rel, content] of Object.entries(
		validCdmEntries(subdir, libName, version),
	)) {
		const target = path.join(cdmDir, rel);
		fs.mkdirSync(path.dirname(target), { recursive: true });
		fs.writeFileSync(target, content);
	}
	return cdmDir;
}

const savedDeps = {
	installDir: pkgmanDeps.installDir,
	request: pkgmanDeps.request,
};

afterEach(() => {
	pkgmanDeps.installDir = savedDeps.installDir;
	pkgmanDeps.request = savedDeps.request;
	vi.unstubAllEnvs();
});

describe("Widevine CDM automatic provisioning", () => {
	it("ships pinned SHA-512 specs for all 6 desktop targets and exports public helpers", () => {
		const pins = loadWidevinePins();
		expect(pins.version).toBe("4.10.3112.0");
		expect(pins.allowedDownloadHosts).toContain("www.google.com");
		expect(pins.allowedDownloadHosts).toContain("edgedl.me.gvt1.com");

		const expected: Record<string, [string, string]> = {
			"win-x86_64": ["win_x64", "widevinecdm.dll"],
			"win-i686": ["win_x86", "widevinecdm.dll"],
			"win-arm64": ["win_arm64", "widevinecdm.dll"],
			"mac-arm64": ["mac_arm64", "libwidevinecdm.dylib"],
			"mac-x86_64": ["mac_x64", "libwidevinecdm.dylib"],
			"lin-x86_64": ["linux_x64", "libwidevinecdm.so"],
		};
		expect(Object.keys(pins.platforms).sort()).toEqual(
			Object.keys(expected).sort(),
		);
		for (const [key, [subdir, lib]] of Object.entries(expected)) {
			const [osPart, archPart] = key.split("-");
			const spec = getPinnedWidevineSpec(osPart, archPart);
			expect(spec).not.toBeNull();
			expect(spec?.platformSubdir).toBe(subdir);
			expect(spec?.libraryName).toBe(lib);
			expect(spec?.sha512).toMatch(/^[0-9a-f]{128}$/);
			expect(spec?.urls.every((u) => u.startsWith("https://"))).toBe(true);
		}
		expect(typeof indexExports.ensureWidevineCdm).toBe("function");
	});

	it("verifies CRX3 SHA-512 and rejects tampering, CRX v2, and Zip-Slip traversal", () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-wv-crx-"));
		try {
			const crx = makeCrx3Buffer(
				validCdmEntries("linux_x64", "libwidevinecdm.so"),
			);
			const goodSha = createHash("sha512").update(crx).digest("hex");
			const badSha = "f".repeat(128);
			const dest = path.join(root, "out", "WidevineCdm");

			expect(() =>
				unpackWidevineCrx3(crx, dest, {
					expectedSha512: badSha,
					osName: "lin",
					arch: "x86_64",
				}),
			).toThrow(CorruptedDownload);
			expect(fs.existsSync(dest)).toBe(false);

			// Raw Zip-Slip member inside valid CRX3 header + matching SHA-512 must fail before extraction
			const rawSlipZip = makeRawZipWithCustomNames([
				{ name: "../../escaped.so", content: Buffer.from("evil") },
			]);
			const header = Buffer.from([0x0a, 0x02, 0x6f, 0x6b]);
			const prefix = Buffer.alloc(12);
			Buffer.from("Cr24").copy(prefix, 0);
			prefix.writeUInt32LE(3, 4);
			prefix.writeUInt32LE(header.length, 8);
			const slipCrx = Buffer.concat([prefix, header, rawSlipZip]);
			const slipSha = createHash("sha512").update(slipCrx).digest("hex");

			expect(() =>
				unpackWidevineCrx3(slipCrx, dest, {
					expectedSha512: slipSha,
					osName: "lin",
					arch: "x86_64",
				}),
			).toThrow(CorruptedDownload);
			expect(fs.existsSync(dest)).toBe(false);
			expect(fs.existsSync(path.join(root, "escaped.so"))).toBe(false);

			// Unsupported CRX v2 rejected
			const v2Crx = makeCrx3Buffer(
				validCdmEntries("linux_x64", "libwidevinecdm.so"),
				{ crxVersion: 2 },
			);
			const v2Sha = createHash("sha512").update(v2Crx).digest("hex");
			expect(() =>
				unpackWidevineCrx3(v2Crx, dest, {
					expectedSha512: v2Sha,
					osName: "lin",
					arch: "x86_64",
				}),
			).toThrow(CorruptedDownload);

			// Valid CRX3 unpacks atomically
			const unpacked = unpackWidevineCrx3(crx, dest, {
				expectedSha512: goodSha,
				osName: "lin",
				arch: "x86_64",
			});
			expect(unpacked).toBe(dest);
			expect(isWidevineInstalled(dest, { osName: "lin", arch: "x86_64" })).toBe(
				true,
			);
			expect(readWidevineVersion(dest)).toBe("4.10.3112.0");
			const meta = JSON.parse(
				fs.readFileSync(path.join(dest, WIDEVINE_METADATA_FILE), "utf-8"),
			);
			expect(meta.sha512).toBe(goodSha);
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("discovers newest matching-arch local Google Chrome CDM without network calls", async () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-wv-local-"));
		try {
			const localAppData = path.join(root, "LocalAppData");
			const progFiles = path.join(root, "ProgramFiles");

			writeLocalCdm(
				path.join(
					progFiles,
					"Google",
					"Chrome",
					"Application",
					"156.0.0.0",
					"WidevineCdm",
				),
				"win_x64",
				"widevinecdm.dll",
				"4.10.2891.0",
			);
			writeLocalCdm(
				path.join(
					localAppData,
					"Google",
					"Chrome",
					"User Data",
					"WidevineCdm",
					"4.10.9999.0",
				),
				"win_x86",
				"widevinecdm.dll",
				"4.10.9999.0",
			);
			const newest = writeLocalCdm(
				path.join(
					localAppData,
					"Google",
					"Chrome",
					"User Data",
					"WidevineCdm",
					"4.10.3112.0",
				),
				"win_x64",
				"widevinecdm.dll",
				"4.10.3112.0",
			);

			const fakeEnv = {
				LOCALAPPDATA: localAppData,
				ProgramFiles: progFiles,
				ProgramW6432: "",
				"ProgramFiles(x86)": "",
			};

			const found = discoverLocalWidevine({
				osName: "win",
				arch: "x86_64",
				env: fakeEnv,
			});
			expect(found).toBe(fs.realpathSync(newest));

			pkgmanDeps.request = async () => {
				throw new Error("unexpected network call");
			};
			const exePath = path.join(root, "browser", "crimson.exe");
			fs.mkdirSync(path.dirname(exePath), { recursive: true });
			fs.writeFileSync(exePath, Buffer.alloc(70_000, 0x4d));
			const profileDir = path.join(root, "profile");

			const provisioned = await ensureWidevineCdm({
				executablePath: exePath,
				osName: "win",
				arch: "x86_64",
				installDir: path.join(root, "cache"),
				userDataDir: profileDir,
				env: fakeEnv,
				quiet: true,
			});
			expect(provisioned).toBe(path.join(path.dirname(exePath), "WidevineCdm"));
			expect(
				isWidevineInstalled(provisioned as string, {
					osName: "win",
					arch: "x86_64",
				}),
			).toBe(true);
			expect(
				isWidevineInstalled(
					path.join(profileDir, "WidevineCdm", "4.10.3112.0"),
					{ osName: "win", arch: "x86_64" },
				),
			).toBe(true);
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("serializes concurrent CRX3 downloads, strips license headers, and writes Linux hint file", async () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-wv-dl-"));
		try {
			const pinned = getPinnedWidevineSpec("lin", "x86_64");
			expect(pinned).not.toBeNull();

			// Serve a synthetic CRX3 through remote manifest fallback when primary fails,
			// and verify Authorization is never sent to Google CDN.
			const crx = makeCrx3Buffer(
				validCdmEntries("linux_x64", "libwidevinecdm.so"),
			);
			const crxSha = createHash("sha512").update(crx).digest("hex");
			vi.stubEnv("CRIMSON_LICENSE_KEY", "crm_secret_never_leak_to_google");

			let crxDownloads = 0;
			const mirrorUrl =
				"https://www.google.com/dl/release2/chrome_component/mock/widevine_linux64.crx3";

			pkgmanDeps.request = async (url, init) => {
				const hdrs = (init.headers ?? {}) as Record<string, string>;
				expect(hdrs.Authorization).toBeUndefined();
				expect(hdrs.authorization).toBeUndefined();

				if (url.includes("widevinecdm.json")) {
					return new Response(
						JSON.stringify({
							vendors: {
								"gmp-widevinecdm": {
									version: "4.10.3112.0",
									hashFunction: "sha512",
									platforms: {
										"Linux_x86_64-gcc3": {
											fileUrl: mirrorUrl,
											hashValue: crxSha,
											filesize: crx.length,
										},
									},
								},
							},
						}),
						{ status: 200 },
					);
				}
				if (url === mirrorUrl) {
					crxDownloads++;
					await new Promise((r) => setTimeout(r, 60));
					return new Response(crx, { status: 200 });
				}
				return new Response("Not Found", { status: 404 });
			};

			const exePath = path.join(root, "bin", "crimson");
			fs.mkdirSync(path.dirname(exePath), { recursive: true });
			const elf = Buffer.alloc(70_000);
			Buffer.from([0x7f, 0x45, 0x4c, 0x46]).copy(elf, 0);
			fs.writeFileSync(exePath, elf);
			const profileDir = path.join(root, "lin-profile");
			const cacheRoot = path.join(root, "cache");

			const results = await Promise.all(
				Array.from({ length: 8 }, () =>
					ensureWidevineCdm({
						executablePath: exePath,
						osName: "lin",
						arch: "x86_64",
						installDir: cacheRoot,
						userDataDir: profileDir,
						allowLocalDiscovery: false,
						refreshManifest: true,
						quiet: true,
					}),
				),
			);

			expect(crxDownloads).toBe(1);
			const expectedDir = path.join(path.dirname(exePath), "WidevineCdm");
			for (const res of results) {
				expect(res).toBe(expectedDir);
			}
			const hintPath = path.join(
				profileDir,
				"WidevineCdm",
				"latest-component-updated-widevine-cdm",
			);
			expect(fs.existsSync(hintPath)).toBe(true);
			const hint = JSON.parse(fs.readFileSync(hintPath, "utf-8"));
			expect(path.resolve(hint.Path)).toBe(
				path.resolve(profileDir, "WidevineCdm", "4.10.3112.0"),
			);
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("handles lin-arm64, skips tiny unit-test stubs, and reports Widevine in runDoctor", async () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-wv-doc-"));
		try {
			const armRes = await ensureWidevineCdm({
				osName: "lin",
				arch: "arm64",
				installDir: path.join(root, "cache"),
				allowLocalDiscovery: false,
				quiet: true,
			});
			expect(armRes).toBeNull();

			const stubBin = path.join(root, "stub");
			fs.writeFileSync(stubBin, "#!/bin/sh\nexit 0\n");
			expect(isRealBrowserBinary(stubBin)).toBe(false);
			expect(await maybeEnsureWidevineForLaunch(stubBin)).toBeNull();

			const realBin = path.join(
				root,
				"real",
				OS_NAME === "win" ? "crimson.exe" : "crimson",
			);
			fs.mkdirSync(path.dirname(realBin), { recursive: true });
			const binBuf = Buffer.alloc(70_000);
			if (OS_NAME === "win") {
				Buffer.from("MZ").copy(binBuf, 0);
			} else {
				Buffer.from([0x7f, 0x45, 0x4c, 0x46]).copy(binBuf, 0);
			}
			fs.writeFileSync(realBin, binBuf);
			expect(isRealBrowserBinary(realBin)).toBe(true);

			const [subdir, libName] =
				OS_NAME === "win"
					? ["win_x64", "widevinecdm.dll"]
					: OS_NAME === "mac"
						? ["mac_arm64", "libwidevinecdm.dylib"]
						: ["linux_x64", "libwidevinecdm.so"];
			writeLocalCdm(
				path.join(path.dirname(realBin), "WidevineCdm"),
				subdir,
				libName,
			);

			const report = await runDoctor({
				executablePath: realBin,
				skipFpgen: true,
			});
			const wv = report.checks.find((c) => c.name === "widevine");
			expect(wv?.status).toBe("ok");
			expect(wv?.details.source).toBe("bundled");
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});
});
