/**
 * Tests for ProfileManager, CrimsonProfile, exclusive cross-process + in-process
 * locking, portable .zip export/import (with Zip Slip protection), upgraded
 * ContextPool / AsyncContextPool, and SessionManager / AsyncSessionManager.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { crc32, deflateRawSync } from "node:zlib";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as pkg from "../src/index.js";
import {
	AsyncContextPool,
	AsyncSessionManager,
	ContextPool,
	CrimsonProfile,
	ProfileLockedError,
	ProfileManager,
	Screen,
	SessionManager,
	validateProfileId,
} from "../src/index.js";

function fakeFp(osName = "windows", seed = 1): Record<string, any> {
	const ua =
		osName === "linux"
			? "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
			: osName === "macos"
				? "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
				: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
	const platform =
		osName === "linux"
			? "Linux x86_64"
			: osName === "macos"
				? "MacIntel"
				: "Win32";
	return {
		navigator: { userAgent: ua, platform, hardwareConcurrency: 8 },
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
			renderer: `ANGLE (NVIDIA, Fake GPU ${seed}, D3D11)`,
		},
	};
}

function makeManager(rootDir: string): ProfileManager {
	let seq = 0;
	return new ProfileManager({
		profilesDir: path.join(rootDir, "profiles"),
		fingerprintFn: (targetOs) => {
			seq += 1;
			const name = typeof targetOs === "string" ? targetOs : "windows";
			return fakeFp(name, seq);
		},
	});
}

function makeFakeContext(idx: number, options: Record<string, any>) {
	const listeners: Record<string, Array<() => void>> = {};
	const ctx: any = {
		idx,
		options: { ...options },
		openPages: [] as any[],
		_closed: false,
		healthy: true,
		pages() {
			return this.openPages;
		},
		on(event: string, fn: () => void) {
			listeners[event] ??= [];
			listeners[event].push(fn);
		},
		async close() {
			this._closed = true;
			for (const fn of listeners.close ?? []) fn();
		},
	};
	return ctx;
}

function buildMaliciousZip(
	entries: Array<{ name: string; data: Buffer }>,
): Buffer {
	const localParts: Buffer[] = [];
	const centralParts: Buffer[] = [];
	let offset = 0;
	for (const entry of entries) {
		const nameBuf = Buffer.from(entry.name, "utf8");
		const compressed = deflateRawSync(entry.data);
		const sum = crc32(entry.data) >>> 0;
		const local = Buffer.alloc(30);
		local.writeUInt32LE(0x04034b50, 0);
		local.writeUInt16LE(20, 4);
		local.writeUInt16LE(0x0800, 6);
		local.writeUInt16LE(8, 8);
		local.writeUInt32LE(sum, 14);
		local.writeUInt32LE(compressed.length, 18);
		local.writeUInt32LE(entry.data.length, 22);
		local.writeUInt16LE(nameBuf.length, 26);
		localParts.push(local, nameBuf, compressed);

		const central = Buffer.alloc(46);
		central.writeUInt32LE(0x02014b50, 0);
		central.writeUInt16LE(20, 4);
		central.writeUInt16LE(20, 6);
		central.writeUInt16LE(0x0800, 8);
		central.writeUInt16LE(8, 10);
		central.writeUInt32LE(sum, 16);
		central.writeUInt32LE(compressed.length, 20);
		central.writeUInt32LE(entry.data.length, 24);
		central.writeUInt16LE(nameBuf.length, 28);
		central.writeUInt32LE(offset, 42);
		centralParts.push(central, nameBuf);
		offset += local.length + nameBuf.length + compressed.length;
	}
	const centralSize = centralParts.reduce((a, b) => a + b.length, 0);
	const eocd = Buffer.alloc(22);
	eocd.writeUInt32LE(0x06054b50, 0);
	eocd.writeUInt16LE(entries.length, 8);
	eocd.writeUInt16LE(entries.length, 10);
	eocd.writeUInt32LE(centralSize, 12);
	eocd.writeUInt32LE(offset, 16);
	return Buffer.concat([...localParts, ...centralParts, eocd]);
}

describe("Public exports for profiles and sessions", () => {
	it("exports ProfileManager, CrimsonProfile, ProfileLockedError, SessionManager, AsyncSessionManager, runDoctor", () => {
		expect(pkg.ProfileManager).toBe(ProfileManager);
		expect(pkg.CrimsonProfile).toBe(CrimsonProfile);
		expect(pkg.ProfileLockedError).toBe(ProfileLockedError);
		expect(pkg.ContextPool).toBe(ContextPool);
		expect(pkg.AsyncContextPool).toBe(AsyncContextPool);
		expect(pkg.SessionManager).toBe(SessionManager);
		expect(pkg.AsyncSessionManager).toBe(AsyncSessionManager);
		expect(typeof pkg.runDoctor).toBe("function");
	});
});

describe("ProfileManager & CrimsonProfile", () => {
	let tmpDir: string;

	beforeEach(() => {
		tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-profiles-test-"));
	});

	afterEach(() => {
		fs.rmSync(tmpDir, { recursive: true, force: true });
	});

	it.each([
		"",
		".",
		"..",
		"../escape",
		"..\\escape",
		"nested/id",
		"nested\\id",
		"has space",
		"-leading-dash",
		"null\0byte",
		"CON",
		"nul.txt",
		"COM1",
		"a".repeat(129),
	])("rejects invalid or traversal profileId: %j", async (badId) => {
		const mgr = makeManager(tmpDir);
		expect(() => validateProfileId(badId)).toThrow();
		await expect(mgr.create(badId)).rejects.toThrow();
		expect(() => mgr.get(badId)).toThrow();
	});

	it("creates, pins identity across restarts, clones, updates, filters, and deletes profiles", async () => {
		const mgr = makeManager(tmpDir);

		const p1 = await mgr.create("acc-01", {
			os: "windows",
			screen: new Screen({
				minWidth: 1280,
				maxWidth: 1920,
				minHeight: 720,
				maxHeight: 1080,
			}),
			window: [1366, 768],
			locale: "en-US",
			proxy: "socks5://alice:pw@198.51.100.10:1080",
			tags: ["ecom", "us"],
			notes: "Primary storefront account",
		});

		expect(p1.profileId).toBe("acc-01");
		expect(fs.existsSync(p1.metadataPath)).toBe(true);
		expect(fs.existsSync(p1.userDataDir)).toBe(true);
		expect(p1.lastUsedAt).toBeNull();

		const reopened = mgr.get("acc-01");
		expect(reopened).not.toBeNull();
		expect(reopened?.fingerprint).toEqual(p1.fingerprint);
		expect(reopened?.os).toBe("windows");
		expect(reopened?.window).toEqual([1366, 768]);
		expect(reopened?.locale).toBe("en-US");
		expect(reopened?.proxy).toBe("socks5://alice:pw@198.51.100.10:1080");
		expect(reopened?.tags).toEqual(["ecom", "us"]);

		const same = await mgr.getOrCreate("acc-01", { os: "linux" });
		expect(same.fingerprint).toEqual(p1.fingerprint);
		expect(same.os).toBe("windows");

		fs.mkdirSync(path.join(p1.userDataDir, "Default"), { recursive: true });
		fs.writeFileSync(
			path.join(p1.userDataDir, "Default", "Cookies"),
			"sqlite-cookie-blob",
		);
		fs.writeFileSync(path.join(p1.userDataDir, "SingletonLock"), "transient");

		const cloned = await mgr.clone("acc-01", "acc-02", {
			tags: ["backup"],
			notes: "Cloned account",
		});
		expect(cloned.profileId).toBe("acc-02");
		expect(cloned.fingerprint).toEqual(p1.fingerprint);
		expect(
			fs.readFileSync(
				path.join(cloned.userDataDir, "Default", "Cookies"),
				"utf8",
			),
		).toBe("sqlite-cookie-blob");
		expect(fs.existsSync(path.join(cloned.userDataDir, "SingletonLock"))).toBe(
			false,
		);
		expect(fs.existsSync(cloned.lockPath)).toBe(false);

		cloned.update({ tags: ["backup", "eu"], notes: "Updated" });
		expect(mgr.list().map((p) => p.profileId)).toEqual(["acc-01", "acc-02"]);
		expect(mgr.list({ tag: "eu" }).map((p) => p.profileId)).toEqual(["acc-02"]);

		expect(mgr.delete("acc-02")).toBe(true);
		expect(mgr.delete("acc-02")).toBe(false);
		expect(mgr.get("acc-02")).toBeNull();
	});

	it("enforces exclusive in-process & cross-process locks and recovers dead-PID locks", async () => {
		const mgr = makeManager(tmpDir);
		const profile = await mgr.create("acc-lock", { os: "windows" });

		const lock = profile.acquireLock();
		try {
			expect(lock.acquired).toBe(true);
			expect(profile.isLocked()).toBe(true);
			const meta = JSON.parse(fs.readFileSync(profile.lockPath, "utf8"));
			expect(meta.pid).toBe(process.pid);
			expect(meta.host).toBe(os.hostname());
			expect(typeof meta.acquired_at).toBe("string");

			expect(() => profile.acquireLock()).toThrow(ProfileLockedError);
			expect(() => mgr.delete("acc-lock")).toThrow(ProfileLockedError);
		} finally {
			lock.release();
		}
		expect(profile.isLocked()).toBe(false);
		expect(fs.existsSync(profile.lockPath)).toBe(false);

		// Cross-process live PID lock file raises ProfileLockedError.
		fs.writeFileSync(
			profile.lockPath,
			JSON.stringify({
				pid: process.pid,
				host: os.hostname(),
				acquired_at: "2026-01-01T00:00:00Z",
			}),
		);
		expect(profile.isLocked()).toBe(true);
		expect(() => profile.acquireLock()).toThrow(ProfileLockedError);

		// Remote host lock file raises ProfileLockedError.
		fs.writeFileSync(
			profile.lockPath,
			JSON.stringify({
				pid: 99999999,
				host: "other-vps-node",
				acquired_at: "2026-01-01T00:00:00Z",
			}),
		);
		expect(() => profile.acquireLock()).toThrow(ProfileLockedError);

		// Dead local PID lock file is recovered automatically!
		fs.writeFileSync(
			profile.lockPath,
			JSON.stringify({
				pid: 99999999,
				host: os.hostname(),
				acquired_at: "2026-01-01T00:00:00Z",
			}),
		);
		expect(profile.isLocked()).toBe(false);
		const recovered = profile.acquireLock();
		expect(recovered.pid).toBe(process.pid);
		recovered.release();
		expect(fs.existsSync(profile.lockPath)).toBe(false);
	});

	it("launches persistent contexts with auto geoip=true, updates lastUsedAt, and releases lock on close or error", async () => {
		const mgr = makeManager(tmpDir);
		const profile = await mgr.create("acc-launch", {
			os: "windows",
			locale: "de-DE",
			proxy: "http://u:p@198.51.100.20:8080",
		});

		const calls: any[] = [];
		const fakeLauncher = async (opts: any) => {
			calls.push(opts);
			expect(profile.isLocked()).toBe(true);
			return makeFakeContext(calls.length, opts);
		};

		const ctx = await profile.launch({
			launcher: fakeLauncher,
			headless: true,
		});
		expect(calls[0].persistent_context).toBe(true);
		expect(calls[0].user_data_dir).toBe(profile.userDataDir);
		expect(calls[0].proxy).toBe("http://u:p@198.51.100.20:8080");
		expect(calls[0].geoip).toBe(true);
		expect(calls[0].fingerprint).toEqual(profile.fingerprint);
		expect(profile.lastUsedAt).not.toBeNull();
		expect(profile.isLocked()).toBe(true);

		await ctx.close();
		expect(profile.isLocked()).toBe(false);

		// Explicit geoip: false is preserved.
		await profile.use(
			async () => {
				expect(calls[1].geoip).toBe(false);
			},
			{ launcher: fakeLauncher, geoip: false },
		);
		expect(profile.isLocked()).toBe(false);

		// Failed launch releases lock cleanly.
		await expect(
			profile.launch({
				launcher: async () => {
					throw new Error("launch boom");
				},
			}),
		).rejects.toThrow("launch boom");
		expect(profile.isLocked()).toBe(false);
	});

	it("exports and imports portable .zip archives and blocks Zip Slip", async () => {
		const nodeA = makeManager(path.join(tmpDir, "node-a"));
		const profile = await nodeA.create("acc-vps", {
			os: "windows",
			tags: ["prod"],
			notes: "Portable",
		});
		fs.mkdirSync(path.join(profile.userDataDir, "Default"), {
			recursive: true,
		});
		fs.writeFileSync(
			path.join(profile.userDataDir, "Default", "LocalStorage.dat"),
			"persisted-data",
		);
		fs.writeFileSync(path.join(profile.userDataDir, "SingletonLock"), "skip");

		const archive = path.join(tmpDir, "exports", "acc-vps.zip");
		const written = nodeA.exportArchive("acc-vps", archive);
		expect(written).toBe(path.resolve(archive));
		expect(fs.existsSync(archive)).toBe(true);

		const nodeB = makeManager(path.join(tmpDir, "node-b"));
		const imported = nodeB.importArchive(archive, {
			profileId: "acc-vps-copy",
		});
		expect(imported.profileId).toBe("acc-vps-copy");
		expect(imported.fingerprint).toEqual(profile.fingerprint);
		expect(imported.tags).toEqual(["prod"]);
		expect(
			fs.readFileSync(
				path.join(imported.userDataDir, "Default", "LocalStorage.dat"),
				"utf8",
			),
		).toBe("persisted-data");
		expect(
			fs.existsSync(path.join(imported.userDataDir, "SingletonLock")),
		).toBe(false);

		expect(() =>
			nodeB.importArchive(archive, { profileId: "acc-vps-copy" }),
		).toThrow(/already exists/);
		const overwritten = nodeB.importArchive(archive, {
			profileId: "acc-vps-copy",
			overwrite: true,
		});
		expect(overwritten.profileId).toBe("acc-vps-copy");

		// Malicious Zip Slip archive is rejected.
		const evilZip = path.join(tmpDir, "evil.zip");
		fs.writeFileSync(
			evilZip,
			buildMaliciousZip([
				{
					name: "profile.json",
					data: Buffer.from(JSON.stringify(profile.toJSON()), "utf8"),
				},
				{ name: "../escaped.txt", data: Buffer.from("pwned", "utf8") },
			]),
		);
		expect(() =>
			nodeB.importArchive(evilZip, { profileId: "evil-test" }),
		).toThrow(/traversal/i);
		expect(
			fs.existsSync(path.join(tmpDir, "node-b", "profiles", "escaped.txt")),
		).toBe(false);
	});
});

describe("Upgraded ContextPool / AsyncContextPool", () => {
	it("bounds concurrency across 40 tasks, enforces acquire timeouts, rotates proxies, and replaces unhealthy contexts", async () => {
		const created: any[] = [];
		const create = async (_browser: any, opts: Record<string, any> = {}) => {
			await new Promise((r) => setTimeout(r, 2));
			const ctx = makeFakeContext(created.length, opts);
			created.push(ctx);
			return ctx;
		};

		// 1. Multiplex 40 tasks across maxConcurrent=4 with maxLeasesPerContext=4.
		const pool = new AsyncContextPool({} as any, {
			maxConcurrent: 4,
			maxLeasesPerContext: 4,
			newContext: create,
		});
		let active = 0;
		let peak = 0;
		let sawWaiting = false;

		const results = await Promise.all(
			Array.from({ length: 40 }, () =>
				pool.use(async (ctx: any) => {
					active += 1;
					peak = Math.max(peak, active);
					if (pool.stats().waiting > 0) sawWaiting = true;
					await new Promise((r) => setTimeout(r, 4));
					active -= 1;
					return ctx.idx;
				}),
			),
		);
		expect(results).toHaveLength(40);
		expect(peak).toBe(4);
		expect(sawWaiting).toBe(true);
		const st = pool.stats();
		expect(st.maxConcurrent).toBe(4);
		expect(st.totalLeases).toBe(40);
		expect(st.recycled).toBeGreaterThanOrEqual(7);
		expect(st.totalCreated).toBe(st.recycled + st.idle);
		expect(st.replacedUnhealthy).toBe(0);
		expect(st.active).toBe(0);
		expect(st.waiting).toBe(0);
		const perCtx = new Map<number, number>();
		for (const idx of results) perCtx.set(idx, (perCtx.get(idx) ?? 0) + 1);
		expect(Math.max(...perCtx.values())).toBeLessThanOrEqual(4);
		await pool.close();

		// 2. Acquire timeout rejects with TimeoutError cleanly.
		const timeoutPool = new ContextPool({} as any, {
			maxConcurrent: 1,
			acquireTimeout: 0.04,
			newContext: create,
		});
		const lease = await timeoutPool.acquire();
		await expect(timeoutPool.acquire({ timeout: 0.03 })).rejects.toMatchObject({
			name: "TimeoutError",
		});
		expect(timeoutPool.stats().waiting).toBe(0);
		await lease.release();
		await timeoutPool.close();

		// 3. Proxy rotation (round-robin, stickyKey, and per-lease override).
		const proxies = ["http://p1:8080", "http://p2:8080", "http://p3:8080"];
		const proxyPool = new ContextPool({} as any, {
			maxConcurrent: 3,
			proxies,
			newContext: create,
		});
		const seenRr: Array<any> = [];
		for (let i = 0; i < 6; i++) {
			const l = await proxyPool.acquire();
			seenRr.push(l.proxy);
			await l.release();
		}
		expect(seenRr).toEqual([...proxies, ...proxies]);
		expect(proxyPool.totalCreated).toBe(3);

		const s1 = await proxyPool.acquire({ stickyKey: "tenant-alpha" });
		const stickyProxy = s1.proxy;
		await s1.release();
		const s2 = await proxyPool.acquire({ stickyKey: "tenant-alpha" });
		expect(s2.proxy).toEqual(stickyProxy);
		await s2.release();

		const override = await proxyPool.acquire({
			proxy: "socks5://special:1080",
		});
		expect(override.proxy).toBe("socks5://special:1080");
		await override.release();
		expect((override.context as any)._closed).toBe(true);
		await proxyPool.close();

		// 4. Unhealthy & closed context auto-replacement.
		const healthPool = new ContextPool({} as any, {
			maxConcurrent: 2,
			healthCheck: (ctx: any) => Boolean(ctx.healthy),
			newContext: create,
		});
		let firstCtx: any;
		await healthPool.use(async (ctx) => {
			firstCtx = ctx;
		});
		firstCtx._closed = true;

		let secondCtx: any;
		await healthPool.use(async (ctx: any) => {
			secondCtx = ctx;
			expect(ctx).not.toBe(firstCtx);
			expect(healthPool.stats().replacedUnhealthy).toBe(1);
			ctx.healthy = false;
		});
		expect(secondCtx._closed).toBe(true);
		expect(healthPool.stats().replacedUnhealthy).toBe(2);
		expect(healthPool.stats().idle).toBe(0);
		await healthPool.close();
	});
});

describe("SessionManager / AsyncSessionManager", () => {
	let tmpDir: string;

	beforeEach(() => {
		tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "crimson-sessions-test-"));
	});

	afterEach(() => {
		fs.rmSync(tmpDir, { recursive: true, force: true });
	});

	it("orchestrates concurrent persistent profiles with maxConcurrent, sticky proxies, locking, and timeout", async () => {
		const mgr = makeManager(tmpDir);
		const sm = new AsyncSessionManager({
			profileManager: mgr,
			maxConcurrent: 2,
			acquireTimeout: 0.5,
			proxies: ["http://p1:8080", "http://p2:8080"],
			proxyStrategy: "sticky",
			defaultLaunchOptions: { headless: true },
			launcher: async (opts: any) => {
				await new Promise((r) => setTimeout(r, 5));
				return makeFakeContext(0, opts);
			},
		});

		const ids = ["acc-01", "acc-02", "acc-03", "acc-04", "acc-05"];
		let active = 0;
		let peak = 0;

		const results = await sm.runProfiles(ids, async (pid, ctx: any) => {
			active += 1;
			peak = Math.max(peak, active);
			await new Promise((r) => setTimeout(r, 10));
			active -= 1;
			return {
				pid,
				proxy: ctx.options.proxy,
				geoip: ctx.options.geoip,
				persistent: ctx.options.persistent_context,
			};
		});

		expect(results.map((r) => r.pid)).toEqual(ids);
		expect(peak).toBe(2);
		expect(
			results.every((r) => r.geoip === true && r.persistent === true),
		).toBe(true);

		// Sticky proxy gives same profile same proxy across reopens.
		const ctx0 = await sm.openProfile("acc-01");
		expect((ctx0 as any).options.proxy).toBe(results[0].proxy);

		// Duplicate concurrent open of same profile raises ProfileLockedError & frees slot.
		await expect(sm.openProfile("acc-01")).rejects.toThrow(ProfileLockedError);
		expect(sm.stats().active).toBe(1);

		// Fill remaining slot and verify acquire timeout.
		const ctx1 = await sm.openProfile("acc-02");
		await expect(
			sm.openProfile("acc-03", { timeout: 0.03 }),
		).rejects.toMatchObject({ name: "TimeoutError" });

		await ctx0.close();
		await ctx1.close();
		expect(sm.stats().active).toBe(0);
		await sm.close();
	});

	it("sanitizes legacy saved profiles carrying Avast GLS user-agent tokens on launch", async () => {
		const mgr = makeManager(tmpDir);
		const legacyFp = fakeFp("windows", 7);
		legacyFp.navigator.userAgent =
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 GLS/100.10.9939.100";
		const profile = await mgr.create("legacy-avast", {
			os: "windows",
			fingerprint: legacyFp,
			config: {
				"navigator.userAgent":
					"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 GLS/100.10.9939.100",
			},
		});
		const opts = profile.launchOptions();
		expect(opts.fingerprint?.navigator?.userAgent).toBe(
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
		);
		expect(opts.config?.["navigator.userAgent"]).toBe(
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
		);
	});
});
