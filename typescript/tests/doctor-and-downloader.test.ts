import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import AdmZip from "adm-zip";
import { afterEach, describe, expect, it, vi } from "vitest";
import { loadPin, pinSpec } from "../src/browser-pin.js";
import { formatDoctorReport, runDoctor } from "../src/doctor.js";
import { CorruptedDownload, CrimsonNotInstalled } from "../src/exceptions.js";
import { installVersioned } from "../src/multiversion.js";
import { OS_NAME } from "../src/paths.js";
import {
	AvailableVersion,
	authHeaders,
	CrimsonFetcher,
	ensureCrimsonInstalled,
	findSidecarSha256Url,
	httpGet,
	LOCK_FILENAME,
	parseSha256Sidecar,
	pkgmanDeps,
	RepoConfig,
	resolveApiUrl,
	Version,
	withDownloadLock,
} from "../src/pkgman.js";

function makeZipBuffer(entries: Record<string, Buffer>): Buffer {
	const zip = new AdmZip();
	for (const [name, data] of Object.entries(entries)) {
		zip.addFile(name, data);
	}
	return zip.toBuffer();
}

const savedDeps = {
	installDir: pkgmanDeps.installDir,
	newFetcher: pkgmanDeps.newFetcher,
	request: pkgmanDeps.request,
};

afterEach(() => {
	pkgmanDeps.installDir = savedDeps.installDir;
	pkgmanDeps.newFetcher = savedDeps.newFetcher;
	pkgmanDeps.request = savedDeps.request;
	vi.unstubAllEnvs();
});

describe("crimsonbrowser npm package metadata", () => {
	it("publishes as crimsonbrowser with both crimson and crimsonbrowser bins", () => {
		const pkg = JSON.parse(
			fs.readFileSync(
				path.resolve(import.meta.dirname, "..", "package.json"),
				"utf-8",
			),
		);
		expect(pkg.name).toBe("crimsonbrowser");
		expect(pkg.bin.crimson).toBe("dist/__main__.js");
		expect(pkg.bin.crimsonbrowser).toBe("dist/__main__.js");
	});
});

describe("cross-process and concurrent download locking", () => {
	it("serializes 10 concurrent first-launch workers onto a single download", async () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-lock-"));
		try {
			pkgmanDeps.installDir = () => root;
			let downloadCalls = 0;

			pkgmanDeps.newFetcher = async () => ({
				async install() {
					downloadCalls++;
					await new Promise((r) => setTimeout(r, 120));
					const pin = loadPin();
					const rel = pin ? `browsers/${pin.repoName}/${pinSpec(pin)}` : "browsers/official/158.0.1-beta.1";
					const vdir = path.join(root, rel);
					fs.mkdirSync(vdir, { recursive: true });
					fs.writeFileSync(
						path.join(vdir, "version.json"),
						JSON.stringify({
							version: pin?.version ?? "158.0.1",
							build: pin?.build ?? "beta.1",
							interface: 2,
						}),
					);
					fs.writeFileSync(path.join(root, ".0.5_FLAG"), "");
					fs.writeFileSync(
						path.join(root, "config.json"),
						JSON.stringify({ active_version: rel }),
					);
				},
			});

			const results = await Promise.all(
				Array.from({ length: 10 }, () => ensureCrimsonInstalled()),
			);

			expect(downloadCalls).toBe(1);
			const pin = loadPin();
			const expected = path.join(
				root,
				"browsers",
				pin?.repoName ?? "official",
				pin ? pinSpec(pin) : "158.0.1-beta.1",
			);
			for (const resolved of results) {
				expect(path.resolve(resolved)).toBe(path.resolve(expected));
			}
			expect(fs.existsSync(path.join(root, LOCK_FILENAME))).toBe(false);
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("recovers stale locks (dead PID or expired timestamp) and allows async re-entrancy", async () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-stale-"));
		try {
			const lockPath = path.join(root, LOCK_FILENAME);
			fs.writeFileSync(
				lockPath,
				JSON.stringify({
					pid: 99999999,
					created_at: Date.now() / 1000,
					hostname: os.hostname(),
				}),
			);

			const value = await withDownloadLock(
				root,
				async () => {
					const payload = JSON.parse(fs.readFileSync(lockPath, "utf-8"));
					expect(payload.pid).toBe(process.pid);
					// Nested re-entry in same async call chain succeeds without deadlocking
					return withDownloadLock(root, async () => "nested-ok", {
						timeoutMs: 1000,
					});
				},
				{ timeoutMs: 5000, pollIntervalMs: 20 },
			);

			expect(value).toBe("nested-ok");
			expect(fs.existsSync(lockPath)).toBe(false);
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("respects autoDownload: false and CRIMSON_AUTO_DOWNLOAD=false", async () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-nodl-"));
		try {
			pkgmanDeps.installDir = () => root;
			await expect(
				ensureCrimsonInstalled({ autoDownload: false }),
			).rejects.toThrow(CrimsonNotInstalled);

			vi.stubEnv("CRIMSON_AUTO_DOWNLOAD", "false");
			await expect(ensureCrimsonInstalled()).rejects.toThrow(
				CrimsonNotInstalled,
			);
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});
});

describe("commercial CDN, license key auth, and cross-host redirect stripping", () => {
	it("sends Bearer auth to custom CDN and strips Authorization on cross-host redirects to S3/Azure Blob", async () => {
		vi.stubEnv("CRIMSON_DOWNLOAD_URL", "https://cdn.crimsonbrowser.com/v1");
		vi.stubEnv("CRIMSON_LICENSE_KEY", "crm_live_secret_token_42");

		expect(resolveApiUrl("repos/Lixense/Crimson/releases")).toBe(
			"https://cdn.crimsonbrowser.com/v1/repos/Lixense/Crimson/releases",
		);
		expect(authHeaders("https://cdn.crimsonbrowser.com/v1/releases")).toEqual({
			Authorization: "Bearer crm_live_secret_token_42",
		});

		const calls: Array<{ url: string; headers: Record<string, string> }> = [];
		pkgmanDeps.request = async (url, init) => {
			const hdrs = Object.fromEntries(
				Object.entries((init.headers as Record<string, string>) ?? {}),
			);
			calls.push({ url, headers: hdrs });
			if (url === "https://cdn.crimsonbrowser.com/v1/download") {
				return new Response(null, {
					status: 302,
					headers: { Location: "/v1/signed" },
				});
			}
			if (url === "https://cdn.crimsonbrowser.com/v1/signed") {
				return new Response(null, {
					status: 302,
					headers: {
						Location:
							"https://crimson-builds.s3.amazonaws.com/crimson.zip?X-Amz-Sig=1",
					},
				});
			}
			return new Response("OK", { status: 200 });
		};

		const resp = await httpGet("https://cdn.crimsonbrowser.com/v1/download");
		expect(resp.status).toBe(200);
		expect(calls).toHaveLength(3);
		expect(calls[0].headers.Authorization).toBe(
			"Bearer crm_live_secret_token_42",
		);
		expect(calls[1].headers.Authorization).toBe(
			"Bearer crm_live_secret_token_42",
		);
		expect(calls[2].headers.Authorization).toBeUndefined();

		// Also verify Azure Blob Storage cross-host redirect
		const azureCalls: Array<{ url: string; headers: Record<string, string> }> =
			[];
		pkgmanDeps.request = async (url, init) => {
			azureCalls.push({
				url,
				headers: { ...((init.headers as Record<string, string>) ?? {}) },
			});
			if (url.includes("cdn.crimsonbrowser.com")) {
				return new Response(null, {
					status: 307,
					headers: {
						Location:
							"https://crimson.blob.core.windows.net/dist/crimson.zip?sig=xyz",
					},
				});
			}
			return new Response("OK", { status: 200 });
		};
		const azResp = await httpGet("https://cdn.crimsonbrowser.com/v1/azure");
		expect(azResp.status).toBe(200);
		expect(azureCalls[0].headers.Authorization).toBe(
			"Bearer crm_live_secret_token_42",
		);
		expect(azureCalls[1].headers.Authorization).toBeUndefined();
	});
});

describe("slim asset preference, .sha256 sidecar verification, and atomic staging", () => {
	it("rejects .zip.sha256 as a zip match and parses sidecar checksums", () => {
		const pattern = RepoConfig.getDefault().buildPattern("lin", "x86_64");
		expect(
			pattern.exec("crimson-158.0.1-beta.5-lin.x86_64.zip.sha256"),
		).toBeNull();
		expect(
			pattern.exec("crimson-158.0.1-beta.5-lin.x86_64.zip"),
		).not.toBeNull();

		const digest = "a".repeat(64);
		expect(
			parseSha256Sidecar(
				`${digest}  crimson-158.0.1-beta.5-lin.x86_64.zip\n`,
				"crimson-158.0.1-beta.5-lin.x86_64.zip",
			),
		).toBe(digest);
		expect(
			findSidecarSha256Url(
				{
					name: "crimson-158.0.1-beta.5-lin.x86_64.zip",
					browser_download_url: "https://example.invalid/a.zip",
				},
				{
					assets: [
						{
							name: "crimson-158.0.1-beta.5-lin.x86_64.zip",
							browser_download_url: "https://example.invalid/a.zip",
						},
						{
							name: "crimson-158.0.1-beta.5-lin.x86_64.zip.sha256",
							browser_download_url: "https://example.invalid/a.zip.sha256",
						},
					],
				},
			),
		).toBe("https://example.invalid/a.zip.sha256");
	});

	it("verifies .sha256 sidecar digest and swaps staging directory atomically", async () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-stage-"));
		try {
			pkgmanDeps.installDir = () => root;
			const zipBuf = makeZipBuffer({
				"crimson-158.0.1-beta.5/crimson": Buffer.from("\x7fELFfake"),
				"crimson-158.0.1-beta.5/crimson.exe": Buffer.from("MZfake"),
			});
			const goodSha = createHash("sha256").update(zipBuf).digest("hex");
			const badSha = "0".repeat(64);

			class StubDownloadFetcher extends CrimsonFetcher {
				static override async downloadFile(
					file: NodeJS.WritableStream,
				): Promise<void> {
					file.write(zipBuf);
				}
			}

			const makeFetcher = (shaUrl: string) =>
				new StubDownloadFetcher(
					RepoConfig.getDefault(),
					new AvailableVersion({
						version: new Version("beta.5", "158.0.1"),
						url: "https://example.invalid/crimson-158.0.1-beta.5-lin.x86_64.zip",
						isPrerelease: false,
						sha256Url: shaUrl,
						assetName: "crimson-158.0.1-beta.5-lin.x86_64.zip",
						interface: 2,
					}),
				);

			// 1. Mismatched sidecar throws CorruptedDownload and leaves no install or staging dir
			pkgmanDeps.request = async () =>
				new Response(`${badSha}  crimson-158.0.1-beta.5-lin.x86_64.zip\n`, {
					status: 200,
				});
			await expect(
				installVersioned(makeFetcher("https://example.invalid/bad.sha256")),
			).rejects.toThrow(CorruptedDownload);

			const repoDir = path.join(root, "browsers", "official");
			expect(fs.existsSync(path.join(repoDir, "158.0.1-beta.5"))).toBe(false);
			if (fs.existsSync(repoDir)) {
				expect(
					fs.readdirSync(repoDir).filter((n) => n.startsWith(".")),
				).toEqual([]);
			}

			// 2. Valid sidecar succeeds and writes verified sha256 into version.json
			pkgmanDeps.request = async () =>
				new Response(`${goodSha}  crimson-158.0.1-beta.5-lin.x86_64.zip\n`, {
					status: 200,
				});
			const installed = await installVersioned(
				makeFetcher("https://example.invalid/good.sha256"),
			);
			expect(installed).toBe(true);

			const installDir = path.join(repoDir, "158.0.1-beta.5");
			expect(fs.existsSync(installDir)).toBe(true);
			const meta = JSON.parse(
				fs.readFileSync(path.join(installDir, "version.json"), "utf-8"),
			);
			expect(meta.sha256).toBe(goodSha);
			expect(fs.readdirSync(repoDir).filter((n) => n.startsWith("."))).toEqual(
				[],
			);
			expect(fs.existsSync(path.join(root, LOCK_FILENAME))).toBe(false);
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});
});

describe("crimson doctor diagnostics", () => {
	it("checks binary, platform, fonts, display, commercial config (redacting secrets), and fpgen", async () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-doc-"));
		try {
			pkgmanDeps.installDir = () => root;
			const pin = loadPin();
			const rel = pin ? `browsers/${pin.repoName}/${pinSpec(pin)}` : "browsers/official/158.0.1-beta.5";
			const vdir = path.join(root, rel);
			fs.mkdirSync(path.join(vdir, "fonts", "windows"), { recursive: true });
			fs.mkdirSync(path.join(vdir, "fontconfig", "windows"), {
				recursive: true,
			});
			fs.writeFileSync(path.join(vdir, "fonts", "windows", "arial.ttf"), "TTF");
			fs.writeFileSync(
				path.join(vdir, "version.json"),
				JSON.stringify({ version: pin?.version ?? "158.0.1", build: pin?.build ?? "beta.5", interface: 2 }),
			);
			fs.writeFileSync(path.join(root, ".0.5_FLAG"), "");
			fs.writeFileSync(
				path.join(root, "config.json"),
				JSON.stringify({ active_version: rel }),
			);

			if (OS_NAME === "win") {
				fs.writeFileSync(path.join(vdir, "crimson.exe"), Buffer.from("MZfake"));
			} else if (OS_NAME === "mac") {
				const macBin = path.join(
					vdir,
					"Crimson.app",
					"Contents",
					"MacOS",
					"crimson",
				);
				fs.mkdirSync(path.dirname(macBin), { recursive: true });
				fs.writeFileSync(macBin, Buffer.from([0xcf, 0xfa, 0xed, 0xfe]));
			} else {
				fs.writeFileSync(
					path.join(vdir, "crimson"),
					Buffer.from([0x7f, 0x45, 0x4c, 0x46]),
				);
			}

			vi.stubEnv("CRIMSON_LICENSE_KEY", "crm_top_secret_value_123456");
			vi.stubEnv(
				"CRIMSON_DOWNLOAD_URL",
				"https://cdn.crimsonbrowser.com/releases",
			);

			const report = await runDoctor();
			expect(report.ok).toBe(true);
			expect(report.package).toBe("crimsonbrowser");
			const byName = Object.fromEntries(report.checks.map((c) => [c.name, c]));
			expect(byName.binary.status).toBe("ok");
			expect(byName.platform.status).toBe("ok");
			expect(byName.fonts.status).toBe("ok");
			expect(byName.fonts.details.total_fonts).toBe(1);
			expect(byName.commercial_config.status).toBe("ok");
			expect(byName.fpgen.status).toBe("ok");

			// License key must be redacted in both JSON and text output.
			const combined = JSON.stringify(report) + formatDoctorReport(report);
			expect(combined).not.toContain("crm_top_secret_value_123456");

			// Linux display check without DISPLAY/Xvfb -> warn; with Xvfb -> ok
			const linNoDisplay = await runDoctor({
				skipFpgen: true,
				platform: "linux",
				env: {},
				findOnPath: () => null,
			});
			expect(
				linNoDisplay.checks.find((c) => c.name === "display")?.status,
			).toBe("warn");

			const linWithXvfb = await runDoctor({
				skipFpgen: true,
				platform: "linux",
				env: {},
				findOnPath: (bin) => (bin === "Xvfb" ? "/usr/bin/Xvfb" : null),
			});
			expect(linWithXvfb.checks.find((c) => c.name === "display")?.status).toBe(
				"ok",
			);

			// Invalid CRIMSON_DOWNLOAD_URL fails doctor
			vi.stubEnv("CRIMSON_DOWNLOAD_URL", "not-a-url");
			const badUrl = await runDoctor({ skipFpgen: true });
			expect(badUrl.ok).toBe(false);
			expect(
				badUrl.checks.find((c) => c.name === "commercial_config")?.status,
			).toBe("fail");
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});
});
