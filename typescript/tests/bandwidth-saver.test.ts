import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import * as zlib from "node:zlib";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
	attachBandwidthSaver,
	BANDWIDTH_MODES,
	BandwidthSaver,
	DEFAULT_ALLOW_DOMAINS,
	DEFAULT_TRACKER_DOMAINS,
	ESTIMATED_SAVED_BYTES_BY_TYPE,
	TRANSPARENT_PNG_1X1,
} from "../src/bandwidth_saver.js";
import { ValueError } from "../src/exceptions.js";
import * as publicApi from "../src/index.js";

interface FakeUpstream {
	status?: number;
	url?: string;
	headers?: Record<string, string>;
	body?: Buffer | string;
}

interface MockDispatchResult {
	action: "continued" | "fulfilled" | "aborted";
	fulfillArgs?: {
		status?: number;
		headers?: Record<string, string>;
		body?: Buffer | string;
	};
	fetchCount: number;
}

/** Lightweight Playwright Page / BrowserContext test double for route interception. */
function makeMockTarget() {
	let routeHandler: ((route: any, request: any) => Promise<void>) | null = null;
	const responseListeners = new Set<(resp: any) => any>();
	const requestFailedListeners = new Set<(req: any) => any>();

	const target = {
		route: vi.fn(async (_pattern: any, handler: any) => {
			routeHandler = handler;
		}),
		unroute: vi.fn(async (_pattern: any, handler?: any) => {
			if (!handler || handler === routeHandler) routeHandler = null;
		}),
		on: vi.fn((event: string, listener: any) => {
			if (event === "response") responseListeners.add(listener);
			if (event === "requestfailed") requestFailedListeners.add(listener);
		}),
		off: vi.fn((event: string, listener: any) => {
			if (event === "response") responseListeners.delete(listener);
			if (event === "requestfailed") requestFailedListeners.delete(listener);
		}),
		isRouted: () => routeHandler !== null,
		responseListenerCount: () => responseListeners.size,
		requestFailedListenerCount: () => requestFailedListeners.size,
		async dispatch(opts: {
			url: string;
			resourceType: string;
			method?: string;
			pageUrl?: string;
			headers?: Record<string, string>;
			upstream?: FakeUpstream;
			responseContentLength?: number;
			failRequest?: boolean;
		}): Promise<MockDispatchResult> {
			if (!routeHandler) {
				throw new Error("No route handler attached");
			}
			const reqHeaders = opts.headers ?? {};
			const request = {
				url: () => opts.url,
				resourceType: () => opts.resourceType,
				method: () => opts.method ?? "GET",
				headers: () => reqHeaders,
				frame: () => ({
					url: () => opts.pageUrl ?? "https://app.example.com/dashboard",
					page: () => ({
						url: () => opts.pageUrl ?? "https://app.example.com/dashboard",
					}),
				}),
			};

			let action: "continued" | "fulfilled" | "aborted" = "continued";
			let fulfillArgs: MockDispatchResult["fulfillArgs"];
			let fetchCount = 0;

			const route = {
				continue: async () => {
					action = "continued";
					if (opts.failRequest) {
						for (const listener of requestFailedListeners) {
							await listener(request);
						}
						return;
					}
					if (opts.upstream) {
						const up = opts.upstream;
						const buf = Buffer.isBuffer(up.body)
							? up.body
							: Buffer.from(up.body ?? "", "utf8");
						const resp = {
							request: () => request,
							url: () => up.url ?? opts.url,
							status: () => up.status ?? 200,
							headers: () => up.headers ?? {},
							body: async () => buf,
						};
						for (const listener of responseListeners) {
							await listener(resp);
						}
					} else if (opts.responseContentLength !== undefined) {
						const resp = {
							request: () => request,
							url: () => opts.url,
							status: () => 200,
							headers: () => ({
								"content-length": String(opts.responseContentLength),
							}),
						};
						for (const listener of responseListeners) {
							await listener(resp);
						}
					}
				},
				abort: async () => {
					action = "aborted";
				},
				fulfill: async (args: any) => {
					action = "fulfilled";
					fulfillArgs = args;
					// Simulate Playwright emitting a response event for fulfilled routes too.
					const resp = {
						request: () => request,
						url: () => opts.url,
						status: () => args.status ?? 200,
						headers: () => ({
							"content-length": String(
								Buffer.isBuffer(args.body)
									? args.body.length
									: Buffer.byteLength(String(args.body ?? "")),
							),
						}),
					};
					for (const listener of responseListeners) {
						await listener(resp);
					}
				},
				fetch: async () => {
					fetchCount += 1;
					throw new Error(
						"route.fetch() must NEVER be called by BandwidthSaver (leaks Node.js TLS)",
					);
				},
			};

			await routeHandler(route, request);
			return { action, fulfillArgs, fetchCount };
		},
	};
	return target;
}

describe("Stealth-Safe Proxy Bandwidth Saver (bandwidth_saver.ts)", () => {
	const tempDirs: string[] = [];

	afterEach(() => {
		for (const dir of tempDirs.splice(0, tempDirs.length)) {
			fs.rmSync(dir, { recursive: true, force: true });
		}
	});

	function makeTempCacheDir(): string {
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cw-bw-cache-"));
		tempDirs.push(dir);
		return dir;
	}

	it("re-exports BandwidthSaver and attachBandwidthSaver from index.ts", () => {
		expect(publicApi.BandwidthSaver).toBe(BandwidthSaver);
		expect(publicApi.attachBandwidthSaver).toBe(attachBandwidthSaver);
		expect(publicApi.BANDWIDTH_MODES).toEqual(BANDWIDTH_MODES);
		expect(publicApi.TRANSPARENT_PNG_1X1).toBe(TRANSPARENT_PNG_1X1);
	});

	it("ships a genuine 1x1 fully transparent RGBA PNG with valid chunks", () => {
		expect(TRANSPARENT_PNG_1X1.length).toBe(68);
		expect(TRANSPARENT_PNG_1X1.subarray(0, 8)).toEqual(
			Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
		);
		// IHDR: width=1, height=1, bitDepth=8, colorType=6 (RGBA)
		expect(TRANSPARENT_PNG_1X1.readUInt32BE(16)).toBe(1);
		expect(TRANSPARENT_PNG_1X1.readUInt32BE(20)).toBe(1);
		expect(TRANSPARENT_PNG_1X1[24]).toBe(8);
		expect(TRANSPARENT_PNG_1X1[25]).toBe(6);

		// Parse chunks and verify IDAT inflates to filter=0 + RGBA(0,0,0,0).
		let offset = 8;
		let idatData: Buffer | null = null;
		let sawIend = false;
		while (offset < TRANSPARENT_PNG_1X1.length) {
			const len = TRANSPARENT_PNG_1X1.readUInt32BE(offset);
			const type = TRANSPARENT_PNG_1X1.subarray(
				offset + 4,
				offset + 8,
			).toString("ascii");
			const data = TRANSPARENT_PNG_1X1.subarray(offset + 8, offset + 8 + len);
			if (type === "IDAT") idatData = data;
			if (type === "IEND") sawIend = true;
			offset += 12 + len;
		}
		expect(idatData).not.toBeNull();
		expect([...zlib.inflateSync(idatData as Buffer)]).toEqual([0, 0, 0, 0, 0]);
		expect(sawIend).toBe(true);
	});

	it("validates constructor options loudly", () => {
		expect(() => new BandwidthSaver({ mode: "turbo" as any })).toThrow(
			ValueError,
		);
		expect(() => new BandwidthSaver({ maxCacheBytes: -1 })).toThrow(ValueError);
		expect(() => new BandwidthSaver({ minCacheMaxAge: -10 })).toThrow(
			ValueError,
		);
		expect(() => new BandwidthSaver({ cacheDir: "   " })).toThrow(ValueError);
	});

	it("mode 'stealth' (default) never blocks core resources or security/challenge/auth/payment domains", () => {
		const saver = new BandwidthSaver();
		expect(saver.mode).toBe("stealth");
		const pageUrl = "https://shop.example.com/checkout";

		// Normal site & CDN assets must never be blocked or stubbed in stealth mode.
		const protectedCases: Array<[string, string]> = [
			["https://shop.example.com/checkout", "document"],
			["https://cdn.shop.example.com/app.css", "stylesheet"],
			["https://cdn.shop.example.com/bundle.js", "script"],
			["https://shop.example.com/api/cart", "xhr"],
			["https://shop.example.com/api/prices", "fetch"],
			["https://shop.example.com/ws", "websocket"],
			["https://fonts.gstatic.com/s/inter/v18/inter.woff2", "font"],
			["https://cdn.other-site.com/hero.jpg", "image"],
			["https://shop.example.com/dev/module.ts", "script"],
			["data:image/png;base64,AAAA", "image"],
			["blob:https://shop.example.com/1234", "media"],
		];
		for (const [url, resourceType] of protectedCases) {
			const d = saver.decide({ url, resourceType, pageUrl });
			expect(["proxy", "cache-or-proxy"]).toContain(d.action);
		}

		// Heavy streaming media IS blocked cleanly (204) in stealth mode.
		for (const [url, resourceType] of [
			["https://cdn.example.com/promo.mp4", "media"],
			["https://cdn.example.com/stream.m3u8", "xhr"],
			["https://cdn.example.com/chunk-001.ts", "media"],
			["https://cdn.example.com/clip.webm", "media"],
			["https://cdn.example.com/audio.mp3", "media"],
			["https://cdn.example.com/sound.ogg", "other"],
		]) {
			const d = saver.decide({ url, resourceType, pageUrl });
			expect(d.action).toBe("block");
			expect(d.status).toBe(204);
		}

		// Third-party ad/analytics/session-replay bloat is cleanly neutralized (never aborted).
		const hotjarJs = saver.decide({
			url: "https://static.hotjar.com/c/hotjar-123.js",
			resourceType: "script",
			pageUrl,
		});
		expect(hotjarJs.action).toBe("block");
		expect(hotjarJs.status).toBe(200);
		expect(hotjarJs.contentType).toContain("javascript");

		const clarityJs = saver.decide({
			url: "https://www.clarity.ms/tag/abc",
			resourceType: "script",
			pageUrl,
		});
		expect(clarityJs.action).toBe("block");
		expect(clarityJs.status).toBe(200);

		const segmentXhr = saver.decide({
			url: "https://api.segment.io/v1/t",
			resourceType: "fetch",
			pageUrl,
		});
		expect(segmentXhr.action).toBe("block");
		expect(segmentXhr.status).toBe(204);

		const doubleclickImg = saver.decide({
			url: "https://ad.doubleclick.net/pixel.gif",
			resourceType: "image",
			pageUrl,
		});
		expect(doubleclickImg.action).toBe("stub-image");
		expect(doubleclickImg.status).toBe(200);

		// First-party navigation to a tracker domain itself is NEVER blocked.
		const firstPartyHotjar = saver.decide({
			url: "https://static.hotjar.com/c/app.js",
			resourceType: "script",
			pageUrl: "https://www.hotjar.com/pricing",
		});
		expect(["proxy", "cache-or-proxy"]).toContain(firstPartyHotjar.action);

		// blockTrackers: false disables third-party tracker blocking.
		const noTrackerBlock = new BandwidthSaver({
			mode: "stealth",
			blockTrackers: false,
		});
		expect(
			noTrackerBlock.decide({
				url: "https://static.hotjar.com/c/hotjar-123.js",
				resourceType: "script",
				pageUrl,
			}).action,
		).toBe("cache-or-proxy");
	});

	it("always bypasses security, challenge, auth, payment, challenge paths, and user allowDomains even in aggressive mode", () => {
		const saver = new BandwidthSaver({
			mode: "aggressive",
			allowDomains: ["*.trusted-partner.example", "exact.allow.test"],
			blockDomains: ["trusted-partner.example", "ads.custom.test"],
		});
		const pageUrl = "https://target.example.com/login";

		const mustBypass: Array<[string, string]> = [
			["https://challenges.cloudflare.com/turnstile/v0/api.js", "script"],
			[
				"https://target.example.com/cdn-cgi/challenge-platform/h/b/orchestrate",
				"script",
			],
			["https://target.example.com/cdn-cgi/bm/cv/result", "xhr"],
			["https://js.hcaptcha.com/1/api.js", "script"],
			["https://imgs.hcaptcha.com/challenge-tile.jpg", "image"],
			["https://www.recaptcha.net/recaptcha/api.js", "script"],
			["https://www.google.com/recaptcha/api2/payload?c=1", "image"],
			["https://client-api.arkoselabs.com/fc/assets/tile.png", "image"],
			["https://geo.captcha-delivery.com/captcha/?initialCid=1", "document"],
			["https://client.perimeterx.net/PX123/main.min.js", "script"],
			["https://target.example.com/_sec/cp_challenge/verify", "fetch"],
			["https://js.stripe.com/v3/", "script"],
			["https://accounts.google.com/o/oauth2/v2/auth", "document"],
			["https://login.microsoftonline.com/common/oauth2/authorize", "document"],
			["https://cdn.trusted-partner.example/hero.jpg", "image"],
			["https://exact.allow.test/video.mp4", "media"],
		];

		for (const [url, resourceType] of mustBypass) {
			const decision = saver.decide({ url, resourceType, pageUrl });
			expect(decision.action, `${url} must bypass untouched`).toBe("proxy");
			expect(decision.reason).toBe("allowlisted");
		}

		// User blockDomains blocks non-allowlisted domains.
		expect(
			saver.decide({
				url: "https://cdn.ads.custom.test/banner.jpg",
				resourceType: "image",
				pageUrl,
			}).action,
		).toBe("stub-image");
	});

	it("mode 'balanced' stubs third-party images with 1x1 PNG while preserving same-site images (including co.uk)", () => {
		const saver = new BandwidthSaver({ mode: "balanced" });
		const pageUrl = "https://www.shop.co.uk/product/123";

		// Same-site subdomain image stays real by default in balanced mode.
		expect(
			saver.decide({
				url: "https://img.shop.co.uk/product.webp",
				resourceType: "image",
				pageUrl,
			}).action,
		).toBe("proxy");

		// Third-party image is stubbed with 1x1 PNG.
		const thirdPartyImg = saver.decide({
			url: "https://images.unsplash.com/photo-123.jpg",
			resourceType: "image",
			pageUrl,
		});
		expect(thirdPartyImg).toEqual({
			action: "stub-image",
			reason: "balanced-image",
			status: 200,
			contentType: "image/png",
		});

		// Fonts, CSS, and scripts remain real in balanced mode.
		expect(
			saver.decide({
				url: "https://fonts.gstatic.com/s/roboto/v30/font.woff2",
				resourceType: "font",
				pageUrl,
			}).action,
		).toBe("cache-or-proxy");

		// Opting out of first-party images stubs them too.
		const strictBalanced = new BandwidthSaver({
			mode: "balanced",
			allowFirstPartyImages: false,
		});
		expect(
			strictBalanced.decide({
				url: "https://img.shop.co.uk/product.webp",
				resourceType: "image",
				pageUrl,
			}).action,
		).toBe("stub-image");
	});

	it("mode 'aggressive' stubs all non-allowlisted images and blocks third-party fonts only", () => {
		const saver = new BandwidthSaver({ mode: "aggressive" });
		const pageUrl = "https://www.news.example.com/article";

		expect(
			saver.decide({
				url: "https://img.news.example.com/photo.jpg",
				resourceType: "image",
				pageUrl,
			}).action,
		).toBe("stub-image");

		expect(
			saver.decide({
				url: "https://fonts.gstatic.com/s/inter/v18/inter.woff2",
				resourceType: "font",
				pageUrl,
			}),
		).toEqual({
			action: "block",
			reason: "aggressive-font",
			status: 204,
		});

		// First-party fonts stay real.
		expect(
			saver.decide({
				url: "https://static.news.example.com/icons.woff2",
				resourceType: "font",
				pageUrl,
			}).action,
		).toBe("cache-or-proxy");
	});

	it("captures public immutable JS/CSS/font passively via route.continue() (zero route.fetch()) and strips encoding headers on cached replay", async () => {
		const target = makeMockTarget();
		const saver = await attachBandwidthSaver(target, {
			mode: "stealth",
			enableStaticCache: true,
		});

		const jsBody = `export const bundle = '${"x".repeat(50_000)}';`;
		const jsUrl = "https://cdn.app.example.com/assets/app.abc123.js";

		// First request (cache miss): MUST pass through route.continue() so Crimson Chromium
		// performs the real BoringSSL HTTP/2/HTTP/3 fetch — route.fetch() is called 0 times.
		const first = await target.dispatch({
			url: jsUrl,
			resourceType: "script",
			upstream: {
				status: 200,
				headers: {
					"content-type": "application/javascript; charset=utf-8",
					"cache-control": "public, max-age=31536000, immutable",
					"access-control-allow-origin": "*",
					"content-encoding": "br",
					"transfer-encoding": "chunked",
					trailers: "x-checksum",
				},
				body: jsBody,
			},
		});
		expect(first.action).toBe("continued");
		expect(first.fetchCount).toBe(0);

		// Second & third requests: served from local cache with sanitized replay headers and ZERO proxy fetches.
		const second = await target.dispatch({
			url: jsUrl,
			resourceType: "script",
		});
		const third = await target.dispatch({ url: jsUrl, resourceType: "script" });
		expect(second.action).toBe("fulfilled");
		expect(second.fetchCount).toBe(0);
		expect(third.fetchCount).toBe(0);
		expect(second.fulfillArgs?.headers?.["content-encoding"]).toBeUndefined();
		expect(second.fulfillArgs?.headers?.["transfer-encoding"]).toBeUndefined();
		expect(second.fulfillArgs?.headers?.trailers).toBeUndefined();
		expect(second.fulfillArgs?.headers?.["access-control-allow-origin"]).toBe(
			"*",
		);
		expect(second.fulfillArgs?.headers?.["content-length"]).toBe(
			String(Buffer.byteLength(jsBody)),
		);
		expect(second.fulfillArgs?.body).toEqual(Buffer.from(jsBody, "utf8"));

		const s = saver.stats();
		expect(s.totalRequests).toBe(3);
		expect(s.proxiedRequests).toBe(1);
		expect(s.cacheHits).toBe(2);
		expect(s.cacheEntries).toBe(1);
		expect(s.proxiedBytes).toBe(Buffer.byteLength(jsBody));
		expect(s.savedBytes).toBe(Buffer.byteLength(jsBody) * 2);
		expect(s.estimatedSavingsPct).toBeCloseTo(66.67, 1);

		await saver.detach();
	});

	it("never caches Set-Cookie, private/no-store/max-age=0, origin-scoped CORS, redirects, Vary: Cookie, Authorization, or non-200 responses and passes them untouched", async () => {
		const target = makeMockTarget();
		const saver = await attachBandwidthSaver(target, { mode: "stealth" });

		const uncacheableCases: Array<{
			url: string;
			reqHeaders?: Record<string, string>;
			upstream: FakeUpstream;
		}> = [
			{
				url: "https://cdn.example.com/with-cookie.js",
				upstream: {
					status: 200,
					headers: {
						"cache-control": "public, max-age=86400",
						"set-cookie": "sid=secret; HttpOnly",
					},
					body: "var a = 1;",
				},
			},
			{
				url: "https://cdn.example.com/private.js",
				upstream: {
					status: 200,
					headers: { "cache-control": "private, max-age=86400" },
					body: "var b = 2;",
				},
			},
			{
				url: "https://cdn.example.com/no-store.js",
				upstream: {
					status: 200,
					headers: { "cache-control": "no-store, immutable" },
					body: "var c = 3;",
				},
			},
			{
				url: "https://cdn.example.com/no-cache-field.js",
				upstream: {
					status: 200,
					headers: {
						"cache-control": 'public, no-cache="Set-Cookie", max-age=86400',
					},
					body: "var c2 = 3;",
				},
			},
			{
				url: "https://cdn.example.com/immutable-zero.js",
				upstream: {
					status: 200,
					headers: { "cache-control": "public, max-age=0, immutable" },
					body: "var c3 = 3;",
				},
			},
			{
				url: "https://cdn.example.com/short-ttl.js",
				upstream: {
					status: 200,
					headers: { "cache-control": "public, max-age=300" },
					body: "var d = 4;",
				},
			},
			{
				url: "https://cdn.example.com/vary-cookie.js",
				upstream: {
					status: 200,
					headers: {
						"cache-control": "public, max-age=86400",
						vary: "Accept-Encoding, Cookie",
					},
					body: "var e = 5;",
				},
			},
			{
				url: "https://cdn.example.com/origin-scoped-cors.js",
				upstream: {
					status: 200,
					headers: {
						"cache-control": "public, max-age=86400, immutable",
						"access-control-allow-origin": "https://app.example.com",
					},
					body: "var cors = 1;",
				},
			},
			{
				url: "https://cdn.example.com/vary-origin.js",
				upstream: {
					status: 200,
					headers: {
						"cache-control": "public, max-age=86400, immutable",
						vary: "Origin",
					},
					body: "var varyOrigin = 1;",
				},
			},
			{
				url: "https://cdn.example.com/redirected.js",
				upstream: {
					status: 200,
					url: "https://cdn.example.com/v2/redirected.js",
					headers: { "cache-control": "public, max-age=86400, immutable" },
					body: "var redir = 1;",
				},
			},
			{
				url: "https://cdn.example.com/not-found.js",
				upstream: {
					status: 404,
					headers: { "cache-control": "public, max-age=86400" },
					body: "not found",
				},
			},
			{
				url: "https://cdn.example.com/authed.js",
				reqHeaders: { authorization: "Bearer secret-token" },
				upstream: {
					status: 200,
					headers: { "cache-control": "public, immutable" },
					body: "var f = 6;",
				},
			},
		];

		for (const tc of uncacheableCases) {
			const res = await target.dispatch({
				url: tc.url,
				resourceType: "script",
				headers: tc.reqHeaders,
				upstream: tc.upstream,
			});
			expect(res.action).toBe("continued");
			expect(res.fetchCount).toBe(0);
		}
		expect(saver.stats().cacheEntries).toBe(0);

		// Calling again must continue live over Chromium (zero cache hits, zero route.fetch).
		const again = await target.dispatch({
			url: "https://cdn.example.com/with-cookie.js",
			resourceType: "script",
			upstream: {
				status: 200,
				headers: {
					"cache-control": "public, max-age=86400",
					"set-cookie": "sid=secret2; HttpOnly",
				},
				body: "var a = 1;",
			},
		});
		expect(again.action).toBe("continued");
		expect(again.fetchCount).toBe(0);
		expect(saver.stats().cacheHits).toBe(0);

		// Failed requests clean up pending tracking cleanly.
		const failed = await target.dispatch({
			url: "https://cdn.example.com/failed.js",
			resourceType: "script",
			failRequest: true,
		});
		expect(failed.action).toBe("continued");
		expect(saver.stats().cacheEntries).toBe(0);
		await saver.detach();
	});

	it("shares cached static assets across separate workers via disk cacheDir and respects LRU + clearCache()", async () => {
		const cacheDir = makeTempCacheDir();
		const cssBody = `body{color:#111}${"/*pad*/".repeat(500)}`;
		const cssUrl = "https://cdn.example.com/styles.v9.css";

		// Worker 1 populates disk cache passively via route.continue() + response listener.
		const t1 = makeMockTarget();
		const worker1 = await attachBandwidthSaver(t1, { cacheDir });
		const r1 = await t1.dispatch({
			url: cssUrl,
			resourceType: "stylesheet",
			upstream: {
				status: 200,
				headers: {
					"content-type": "text/css",
					"cache-control": "public, max-age=86400",
				},
				body: cssBody,
			},
		});
		expect(r1.action).toBe("continued");
		expect(r1.fetchCount).toBe(0);

		// Worker 2 starts cold with empty memory cache, hits Worker 1's disk cache.
		const t2 = makeMockTarget();
		const worker2 = await attachBandwidthSaver(t2, { cacheDir });
		const r2 = await t2.dispatch({ url: cssUrl, resourceType: "stylesheet" });
		expect(r2.action).toBe("fulfilled");
		expect(r2.fetchCount).toBe(0);
		expect(r2.fulfillArgs?.body).toEqual(Buffer.from(cssBody, "utf8"));
		expect(worker2.stats().cacheHits).toBe(1);
		expect(worker2.stats().cacheEntries).toBe(1);

		// clearCache() wipes both memory and disk cache files.
		worker2.clearCache();
		expect(worker2.stats().cacheEntries).toBe(0);
		expect(
			fs
				.readdirSync(cacheDir)
				.filter((f) => f.endsWith(".bin") || f.endsWith(".meta.json")),
		).toEqual([]);

		// LRU eviction respects maxCacheBytes.
		const t3 = makeMockTarget();
		const small = await attachBandwidthSaver(t3, { maxCacheBytes: 100 });
		for (const name of ["a.js", "b.js", "c.js"]) {
			await t3.dispatch({
				url: `https://cdn.example.com/${name}`,
				resourceType: "script",
				upstream: {
					status: 200,
					headers: { "cache-control": "public, immutable" },
					body: "x".repeat(45),
				},
			});
		}
		// 3 * 45 = 135 > 100 -> oldest entry ("a.js") evicted, 2 remain (90 <= 100).
		expect(small.stats().cacheEntries).toBe(2);

		await worker1.detach();
		await worker2.detach();
		await small.detach();
	});

	it("reports accurate live metrics, avoids double-counting, and detaches cleanly", async () => {
		const target = makeMockTarget();
		const saver = await attachBandwidthSaver(target, { mode: "balanced" });
		// Re-attaching the same target is idempotent.
		await saver.attach(target);
		expect(target.route).toHaveBeenCalledTimes(1);

		// 1. HTML document (proxied via route.continue with Content-Length 25 KB)
		await target.dispatch({
			url: "https://app.example.com/feed",
			resourceType: "document",
			responseContentLength: 25_000,
		});
		// 2. Third-party images (stubbed with 1x1 PNG)
		const imgRes = await target.dispatch({
			url: "https://images.thirdparty.net/1.jpg",
			resourceType: "image",
		});
		expect(imgRes.action).toBe("fulfilled");
		expect(imgRes.fulfillArgs?.status).toBe(200);
		expect(imgRes.fulfillArgs?.body).toEqual(TRANSPARENT_PNG_1X1);

		await target.dispatch({
			url: "https://images.thirdparty.net/2.jpg",
			resourceType: "image",
		});
		// 3. Heavy video stream (blocked 204)
		const vidRes = await target.dispatch({
			url: "https://video.example.com/hero.mp4",
			resourceType: "media",
		});
		expect(vidRes.action).toBe("fulfilled");
		expect(vidRes.fulfillArgs?.status).toBe(204);
		// 4. Third-party tracker script (clean empty 200 JS)
		await target.dispatch({
			url: "https://static.hotjar.com/c/hotjar.js",
			resourceType: "script",
		});

		const s = saver.stats();
		expect(s.totalRequests).toBe(5);
		expect(s.proxiedRequests).toBe(1);
		expect(s.blockedRequests).toBe(2);
		expect(s.stubbedImages).toBe(2);
		expect(s.proxiedBytes).toBe(25_000);
		const expectedSaved =
			(ESTIMATED_SAVED_BYTES_BY_TYPE.image - TRANSPARENT_PNG_1X1.length) * 2 +
			ESTIMATED_SAVED_BYTES_BY_TYPE.media +
			ESTIMATED_SAVED_BYTES_BY_TYPE.script;
		expect(s.savedBytes).toBe(expectedSaved);
		expect(s.estimatedSavingsPct).toBeGreaterThan(80);
		expect(s.byResourceType.image.stubbed).toBe(2);
		expect(s.byResourceType.media.blocked).toBe(1);
		expect(s.byResourceType.document.proxiedBytes).toBe(25_000);

		// Stats snapshot is isolated from internal state.
		s.totalRequests = 9999;
		expect(saver.stats().totalRequests).toBe(5);

		saver.resetStats();
		expect(saver.stats().totalRequests).toBe(0);
		expect(saver.stats().savedBytes).toBe(0);

		await saver.detach();
		expect(target.isRouted()).toBe(false);
		expect(target.responseListenerCount()).toBe(0);
		expect(target.requestFailedListenerCount()).toBe(0);
		// Idempotent second detach.
		await saver.detach();
	});

	it("exports non-empty built-in security allowlist and tracker blocklist with zero overlap", () => {
		expect(DEFAULT_ALLOW_DOMAINS.length).toBeGreaterThan(30);
		expect(DEFAULT_TRACKER_DOMAINS.length).toBeGreaterThan(25);
		const allowSet = new Set(DEFAULT_ALLOW_DOMAINS);
		for (const tracker of DEFAULT_TRACKER_DOMAINS) {
			expect(allowSet.has(tracker), `${tracker} overlaps allowlist`).toBe(
				false,
			);
		}
	});
});
