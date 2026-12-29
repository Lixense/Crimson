/**
 * Regression tests for SDK coherence, proxy/Selenium hygiene, archive safety,
 * prototype-pollution guards, manager server hardening, and licensing timeouts.
 */

import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { deflateRawSync } from "node:zlib";
import { afterEach, describe, expect, it } from "vitest";
import {
	buildSeleniumSpec,
	exportIdentity,
	InvalidIP,
	importIdentity,
	LeaseRefresher,
	LicenseClient,
	launchOptions,
	ProfileManager,
	preflightProxy,
	startManagerServer,
} from "../src/index.js";
import { crc32 } from "../src/pycompat.js";
import {
	drawFingerprint,
	parseWebglConfigInput,
	writeChromiumPrefs,
} from "../src/utils.js";
import { recordWarnings } from "../src/warnings.js";
import { backendMatchesOs } from "../src/webgl.js";

function makeFakeBinary(dir: string): string {
	const exe = path.join(
		dir,
		process.platform === "win32" ? "crimson.exe" : "crimson",
	);
	fs.writeFileSync(exe, "");
	fs.writeFileSync(
		path.join(dir, "version.json"),
		JSON.stringify({ version: "158.0.0.0", product: "chromium" }),
		"utf8",
	);
	return exe;
}

function buildZip(
	entries: Array<{
		name: string;
		data: Buffer;
		flagBits?: number;
		method?: 0 | 8;
		uncompressedSizeOverride?: number;
	}>,
): Buffer {
	const localParts: Buffer[] = [];
	const centralParts: Buffer[] = [];
	let offset = 0;

	for (const entry of entries) {
		const nameBuf = Buffer.from(entry.name, "utf8");
		const method = entry.method ?? 0;
		const flagBits = entry.flagBits ?? 0;
		const compressed =
			method === 8 ? deflateRawSync(entry.data) : Buffer.from(entry.data);
		const checksum = crc32(entry.data);
		const uncompSize = entry.uncompressedSizeOverride ?? entry.data.length;

		const local = Buffer.alloc(30);
		local.writeUInt32LE(0x04034b50, 0);
		local.writeUInt16LE(20, 4);
		local.writeUInt16LE(flagBits, 6);
		local.writeUInt16LE(method, 8);
		local.writeUInt32LE(checksum, 14);
		local.writeUInt32LE(compressed.length, 18);
		local.writeUInt32LE(uncompSize, 22);
		local.writeUInt16LE(nameBuf.length, 26);
		localParts.push(local, nameBuf, compressed);

		const central = Buffer.alloc(46);
		central.writeUInt32LE(0x02014b50, 0);
		central.writeUInt16LE(20, 4);
		central.writeUInt16LE(20, 6);
		central.writeUInt16LE(flagBits, 8);
		central.writeUInt16LE(method, 10);
		central.writeUInt32LE(checksum, 16);
		central.writeUInt32LE(compressed.length, 20);
		central.writeUInt32LE(uncompSize, 24);
		central.writeUInt16LE(nameBuf.length, 28);
		central.writeUInt32LE(offset, 42);
		centralParts.push(central, nameBuf);

		offset += local.length + nameBuf.length + compressed.length;
	}

	const centralDir = Buffer.concat(centralParts);
	const eocd = Buffer.alloc(22);
	eocd.writeUInt32LE(0x06054b50, 0);
	eocd.writeUInt16LE(entries.length, 8);
	eocd.writeUInt16LE(entries.length, 10);
	eocd.writeUInt32LE(centralDir.length, 12);
	eocd.writeUInt32LE(offset, 16);

	return Buffer.concat([...localParts, centralDir, eocd]);
}

function fakeFp(osName = "windows", seed = 1): Record<string, any> {
	return {
		navigator: {
			userAgent:
				osName === "linux"
					? "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
					: osName === "macos"
						? "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
						: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
			platform:
				osName === "linux"
					? "Linux x86_64"
					: osName === "macos"
						? "MacIntel"
						: "Win32",
			hardwareConcurrency: 8,
			maxTouchPoints: 0,
		},
		screen: {
			width: 1920,
			height: 1080,
			availWidth: 1920,
			availHeight: 1040,
			colorDepth: 24,
			devicePixelRatio: 1,
		},
		gpu: {
			vendor: "Google Inc. (NVIDIA)",
			renderer: `ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (${seed}) Direct3D11 vs_5_0 ps_5_0, D3D11)`,
		},
	};
}

const tempDirs: string[] = [];

function makeTempDir(): string {
	const d = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-sec-audit-"));
	tempDirs.push(d);
	return d;
}

afterEach(() => {
	while (tempDirs.length > 0) {
		const d = tempDirs.pop();
		if (d) fs.rmSync(d, { recursive: true, force: true });
	}
	delete (Object.prototype as any).polluted;
});

describe("OS/GPU coherence & proxy/Selenium hygiene", () => {
	it("rejects cross-OS WebGL backends strictly", () => {
		expect(
			backendMatchesOs(
				"ANGLE (Intel Inc., Intel(R) Iris(TM) Graphics 6100, OpenGL 4.1)",
				"lin",
			),
		).toBe(false);
		expect(
			backendMatchesOs(
				"ANGLE (NVIDIA Corporation, NVIDIA GeForce GT 750M OpenGL Engine, OpenGL 4.1)",
				"lin",
			),
		).toBe(false);
		expect(
			backendMatchesOs(
				"ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)",
				"win",
			),
		).toBe(false);
		expect(
			backendMatchesOs(
				"ANGLE (NVIDIA, RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
				"mac",
			),
		).toBe(false);
		expect(
			backendMatchesOs(
				"ANGLE (Intel, Mesa Intel(R) Iris(R) Xe Graphics, OpenGL ES 3.2)",
				"win",
			),
		).toBe(false);
		expect(
			backendMatchesOs("ANGLE (AMD, AMD Radeon Graphics, OpenGL 4.6)", "lin"),
		).toBe(true);
		expect(
			backendMatchesOs(
				"ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)",
				"mac",
			),
		).toBe(true);
	});

	it("validates webglConfig tuple shape and webrtc_ip syntax", async () => {
		expect(() => parseWebglConfigInput(["only-one"] as any)).toThrow();
		expect(() => parseWebglConfigInput(["", "renderer"])).toThrow();
		const bin = makeFakeBinary(makeTempDir());
		await expect(
			launchOptions({
				executablePath: bin,
				os: "windows",
				webrtc_ip: "not-an-ip",
				headless: true,
			}),
		).rejects.toThrow(/valid IPv4\/IPv6/);
	});

	it("filters macOS nvidia draws by OS backend in fpgen", async () => {
		const fp = await drawFingerprint(
			"macos",
			null,
			null,
			null,
			undefined,
			null,
			null,
			"nvidia",
		);
		expect(backendMatchesOs(fp.gpu.renderer, "macos")).toBe(true);
	});

	it("caps proxy preflight response size and warns on HTTP proxy creds in Selenium", async () => {
		const server = http.createServer((_req, res) => {
			res.writeHead(200, { "Content-Type": "text/plain" });
			res.end("9".repeat(8192));
		});
		await new Promise<void>((resolve) =>
			server.listen(0, "127.0.0.1", resolve),
		);
		try {
			const addr = server.address() as { port: number };
			const oversized = await preflightProxy(`http://127.0.0.1:${addr.port}`, {
				timeout: 3,
			});
			expect(oversized.ok).toBe(false);
		} finally {
			server.closeAllConnections?.();
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}

		const bin = makeFakeBinary(makeTempDir());
		const run = await recordWarnings(() =>
			buildSeleniumSpec({
				executablePath: bin,
				os: "windows",
				fingerprint: fakeFp("windows"),
				headless: true,
				proxy: "http://alice:secret@127.0.0.1:8080",
			}),
		);
		expect(run.error).toBeUndefined();
		expect(
			run.warnings.some((w) =>
				w.message.includes("HTTP(S) proxy credentials cannot be passed"),
			),
		).toBe(true);
		expect(
			run.result?.arguments.some((a) => a.includes("AutomationControlled")),
		).toBe(false);
		expect(run.result?.excludeSwitches).toContain("enable-automation");
		expect(InvalidIP).toBeDefined();
	});
});

describe("Archive safety, prototype-pollution guards, manager server & licensing", () => {
	it("blocks zip-bombs, encrypted/duplicate/ADS entries, invalid identities, and prototype pollution", async () => {
		const dir = makeTempDir();
		const mgr = new ProfileManager({
			profilesDir: path.join(dir, "profiles"),
			fingerprintFn: async (o) => fakeFp(String(o || "windows")),
		});
		const base = await mgr.create("win-prof", {
			os: "windows",
			config: {
				"webGl:renderer": "ANGLE (NVIDIA, RTX 3060 Direct3D11, D3D11)",
			},
		});
		const baseIdentity = exportIdentity({
			"navigator.userAgent":
				"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/158.0.0.0 Safari/537.36",
			"navigator.platform": "Win32",
			"userAgentData.platform": "Windows",
			"webGl:vendor": "Google Inc. (NVIDIA)",
			"webGl:renderer":
				"ANGLE (NVIDIA, RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
		});

		await expect(
			mgr.create("bad-os", { os: "macos", identity: baseIdentity }),
		).rejects.toThrow(/conflicts with imported identity/);

		await expect(
			mgr.create("bad-gpu", {
				os: "windows",
				identity: baseIdentity,
				config: {
					"webGl:renderer":
						"ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)",
				},
			}),
		).rejects.toThrow(/violates coherence/);

		const lk = mgr.launchOptions("win-prof", { webglConfig: "amd" });
		expect(lk.config?.["webGl:renderer"]).toBeUndefined();

		const metaBuf = Buffer.from(JSON.stringify(base.toJSON()), "utf8");
		const dupZip = path.join(dir, "dup.zip");
		fs.writeFileSync(
			dupZip,
			buildZip([
				{ name: "profile.json", data: metaBuf },
				{ name: "user_data/a.txt", data: Buffer.from("1") },
				{ name: "user_data/a.txt", data: Buffer.from("2") },
			]),
		);
		expect(() => mgr.importArchive(dupZip, "dup-test")).toThrow(
			/Duplicate entry/,
		);

		const encZip = path.join(dir, "enc.zip");
		fs.writeFileSync(
			encZip,
			buildZip([{ name: "profile.json", data: metaBuf, flagBits: 1 }]),
		);
		expect(() => mgr.importArchive(encZip, "enc-test")).toThrow(
			/Encrypted entry/,
		);

		const adsZip = path.join(dir, "ads.zip");
		fs.writeFileSync(
			adsZip,
			buildZip([
				{ name: "profile.json", data: metaBuf },
				{ name: "user_data/file.txt:stream", data: Buffer.from("x") },
			]),
		);
		expect(() => mgr.importArchive(adsZip, "ads-test")).toThrow(
			/Unsafe archive entry path/,
		);

		const bombZip = path.join(dir, "bomb.zip");
		fs.writeFileSync(
			bombZip,
			buildZip([
				{ name: "profile.json", data: metaBuf },
				{
					name: "user_data/bomb.bin",
					data: Buffer.alloc(2 * 1024 * 1024),
					method: 8,
				},
			]),
		);
		expect(() => mgr.importArchive(bombZip, "bomb-test")).toThrow(
			/compression ratio/,
		);

		// Prototype pollution guards (dotted keys and nested values on new keys)
		const nestedPayload = JSON.parse(
			'{"__proto__":{"polluted":true}}',
		) as Record<string, any>;
		writeChromiumPrefs(path.join(dir, "prefs"), {
			"__proto__.polluted": true,
			"constructor.prototype.polluted": true,
			nested_new: nestedPayload,
			"safe.flag": true,
		});
		const savedPrefs = JSON.parse(
			fs.readFileSync(
				path.join(dir, "prefs", "Default", "Preferences"),
				"utf8",
			),
		);
		expect(Object.hasOwn(savedPrefs.nested_new, "__proto__")).toBe(false);
		expect(({} as any).polluted).toBeUndefined();

		const pollutedSnap = JSON.parse(
			JSON.stringify(baseIdentity).replace(
				'"config":{',
				'"config":{"__proto__":{"polluted":true},',
			),
		);
		const imported = importIdentity(pollutedSnap) as Record<string, any>;
		expect(Object.hasOwn(imported.config, "__proto__")).toBe(false);
		expect(({} as any).polluted).toBeUndefined();
	});

	it("hardens manager server host checks, route parsing, and validation", async () => {
		const dir = makeTempDir();
		const mgr = new ProfileManager({
			profilesDir: path.join(dir, "profiles"),
			fingerprintFn: async (o) => fakeFp(String(o || "windows")),
		});
		const srv = await startManagerServer({
			host: "127.0.0.1",
			port: 0,
			installDir: path.join(dir, "install"),
			profileManager: mgr,
		});
		try {
			const parsed = new URL(srv.url);
			const reqStatus = (
				reqPath: string,
				headers: Record<string, string> = {},
			) =>
				new Promise<{ status: number; headers: http.IncomingHttpHeaders }>(
					(resolve, reject) => {
						const req = http.request(
							{
								hostname: parsed.hostname,
								port: Number(parsed.port),
								path: reqPath,
								method: "GET",
								headers,
							},
							(res) => {
								res.resume();
								res.on("end", () =>
									resolve({
										status: res.statusCode ?? 0,
										headers: res.headers,
									}),
								);
							},
						);
						req.on("error", reject);
						req.end();
					},
				);

			const rebind = await reqStatus("/api/status", {
				Host: "127.evil.com",
				"X-Crimson-Token": srv.token,
			});
			expect(rebind.status).toBe(403);
			expect(rebind.headers["referrer-policy"]).toBe("no-referrer");
			expect(rebind.headers["cache-control"]).toBe("no-store");

			const expandedV6 = await reqStatus("/api/status", {
				Host: "[0:0:0:0:0:0:0:1]:8765",
				"X-Crimson-Token": srv.token,
			});
			expect(expandedV6.status).toBe(200);

			for (const badPath of [
				"/api/profiles/a%2Fb",
				"/api/profiles//foo",
				"/api/profiles/%E0%A4%A",
			]) {
				const res = await reqStatus(badPath, { "X-Crimson-Token": srv.token });
				expect(res.status).toBe(400);
			}

			const badTags = await fetch(`${srv.url}/api/profiles`, {
				method: "POST",
				headers: {
					"X-Crimson-Token": srv.token,
					"Content-Type": "application/json",
				},
				body: JSON.stringify({ profile_id: "bad-tags", tags: "abc" }),
			});
			expect(badTags.status).toBe(400);

			for (const badVal of [-1, true, [5], " "]) {
				const badTimeout = await fetch(`${srv.url}/api/proxy/preflight`, {
					method: "POST",
					headers: {
						"X-Crimson-Token": srv.token,
						"Content-Type": "application/json",
					},
					body: JSON.stringify({
						proxy: "http://127.0.0.1:8080",
						timeout_sec: badVal,
					}),
				});
				expect(badTimeout.status).toBe(400);
			}
		} finally {
			await srv.close();
		}
	});

	it("keeps LicenseClient timeout active during body read and skips lease write after stop", async () => {
		let bodyAborted = false;
		const stalledFetch = async (
			_url: string,
			init?: { signal?: AbortSignal },
		) => ({
			status: 200,
			text: () =>
				new Promise<string>((_resolve, reject) => {
					init?.signal?.addEventListener("abort", () => {
						bodyAborted = true;
						reject(new Error("private transport diagnostic"));
					});
				}),
		});
		const client = new LicenseClient({
			licenseUrl: "https://license.invalid",
			licenseKey: "test-key",
			timeoutMs: 40,
			fetchImpl: stalledFetch as any,
		});
		await expect(client.acquireLease()).rejects.toMatchObject({
			name: "LicenseError",
			code: "network_error",
			message: "License server request failed.",
		});
		expect(bodyAborted).toBe(true);

		const dir = makeTempDir();
		const leaseFile = path.join(dir, "temp.lease");
		let resolveAcquire!: (v: any) => void;
		const slowClient = new LicenseClient({
			licenseUrl: "https://license.invalid",
			licenseKey: "test-key",
			fetchImpl: (async () => ({ status: 200, text: async () => "{}" })) as any,
		});
		slowClient.acquireLease = () =>
			new Promise((resolve) => {
				resolveAcquire = resolve;
			});

		const refresher = new LeaseRefresher(slowClient, leaseFile);
		const startPromise = refresher.start();
		refresher.stop();
		resolveAcquire({
			lease: "payload.sig",
			sessionId: "s1",
			sub: "sub1",
			tier: "pro",
			seats: 1,
			iat: 0,
			exp: 100,
			grace: 10,
			nonce: "0".repeat(64),
			sealedKey: "1".repeat(64),
			refreshAfterSec: 60,
		});
		await startPromise;
		expect(fs.existsSync(leaseFile)).toBe(false);
	});
});
