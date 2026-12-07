/**
 * Stealth-Safe Proxy Bandwidth Saver for Playwright Page and BrowserContext.
 *
 * Cuts paid residential/mobile proxy consumption by blocking heavy streaming
 * media and third-party ad/analytics/session-replay bloat, optionally stubbing
 * non-critical images with a valid 1x1 transparent PNG (200 OK, zero onerror
 * traps), and caching public immutable JS/CSS/font responses locally in memory
 * and optionally on disk across concurrent workers.
 *
 * Anti-bot stealth invariant: security, challenge, auth, payment, and
 * verification domains (plus user allowDomains and challenge paths) are always
 * proxied untouched — never blocked, never stubbed, never cached.
 *
 * TypeScript twin of python/src/crimson/bandwidth_saver.py.
 */
import { createHash, randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { BrowserContext, Page, Request, Route } from "playwright-core";
import { ValueError } from "./exceptions.js";

export type BandwidthMode = "stealth" | "balanced" | "aggressive";

export const BANDWIDTH_MODES: readonly BandwidthMode[] = Object.freeze([
	"stealth",
	"balanced",
	"aggressive",
]);

/** Valid 68-byte 1x1 8-bit RGBA fully transparent PNG (verified IHDR/IDAT/IEND CRCs). */
export const TRANSPARENT_PNG_1X1_BASE64 =
	"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR4nGNgAAIAAAUAAXpeqz8AAAAASUVORK5CYII=";

export const TRANSPARENT_PNG_1X1: Buffer = Buffer.from(
	TRANSPARENT_PNG_1X1_BASE64,
	"base64",
);

export const DEFAULT_MAX_CACHE_BYTES = 64 * 1024 * 1024;
export const DEFAULT_MIN_CACHE_MAX_AGE = 3600;
export const DEFAULT_CACHE_DIR_NAME = "crimson-bandwidth-cache";

/** Built-in security, challenge, auth, payment, and verification bypass allowlist. */
export const DEFAULT_ALLOW_DOMAINS: readonly string[] = Object.freeze([
	// Cloudflare & Turnstile
	"challenges.cloudflare.com",
	"turnstile.cloudflare.com",
	"cf-assets.com",
	// hCaptcha
	"hcaptcha.com",
	"hcaptcha.net",
	// reCAPTCHA
	"recaptcha.net",
	// Arkose Labs / FunCaptcha
	"arkoselabs.com",
	"funcaptcha.com",
	// DataDome
	"datadome.co",
	"captcha-delivery.com",
	// PerimeterX / HUMAN Security
	"perimeterx.net",
	"px-cdn.net",
	"px-cloud.net",
	"pxchk.net",
	"humansecurity.com",
	// Imperva / Incapsula / Kasada / AWS WAF / GeeTest / CAPTCHAs
	"imperva.com",
	"incapsula.com",
	"incapdns.net",
	"kasada.io",
	"kpsdk.net",
	"awswaf.com",
	"geetest.com",
	"gee-test.com",
	"geevisit.com",
	"friendlycaptcha.com",
	"mtcaptcha.com",
	// Anti-fraud / Device Risk / Identity Verification
	"fingerprint.com",
	"fpjs.io",
	"fpcdn.io",
	"fpnpmcdn.net",
	"castle.io",
	"sift.com",
	"siftscience.com",
	"forter.com",
	"riskified.com",
	"signifyd.com",
	"kount.net",
	"online-metrix.net",
	"threatmetrix.com",
	"iovation.com",
	"withpersona.com",
	"veriff.com",
	"onfido.com",
	"id.me",
	// OAuth / SSO / Auth Providers
	"accounts.google.com",
	"apis.google.com",
	"identitytoolkit.googleapis.com",
	"login.microsoftonline.com",
	"login.live.com",
	"msauth.net",
	"appleid.apple.com",
	"idmsa.apple.com",
	"auth0.com",
	"okta.com",
	"oktacdn.com",
	"onelogin.com",
	"clerk.com",
	"clerk.accounts.dev",
	"cognito-idp.amazonaws.com",
	"duosecurity.com",
	// Payments / 3-D Secure / Banking
	"stripe.com",
	"stripe.network",
	"stripecdn.com",
	"paypal.com",
	"paypalobjects.com",
	"braintreegateway.com",
	"braintree-api.com",
	"adyen.com",
	"adyenpayments.com",
	"checkout.com",
	"cardinalcommerce.com",
	"squareup.com",
	"squarecdn.com",
	"plaid.com",
]);

/** URL path fragments that belong to bot-challenge or CAPTCHA flows on any origin. */
export const DEFAULT_ALLOW_PATH_PREFIXES: readonly string[] = Object.freeze([
	"/cdn-cgi/challenge-platform",
	"/cdn-cgi/bm/",
	"/cdn-cgi/turnstile",
	"/_incapsula_resource",
	"/_sec/",
	"/akam/",
	"/recaptcha/",
	"/hcaptcha/",
	"/turnstile/",
	"/arkose/",
	"/px/captcha",
]);

/** Built-in third-party ad, analytics, and session-replay bloat domains. */
export const DEFAULT_TRACKER_DOMAINS: readonly string[] = Object.freeze([
	// Ad networks
	"doubleclick.net",
	"googlesyndication.com",
	"googleadservices.com",
	"adservice.google.com",
	"adnxs.com",
	"criteo.com",
	"criteo.net",
	"taboola.com",
	"outbrain.com",
	"pubmatic.com",
	"rubiconproject.com",
	"openx.net",
	"amazon-adsystem.com",
	"casalemedia.com",
	"adsrvr.org",
	// Analytics & tag bloat
	"google-analytics.com",
	"googletagmanager.com",
	"segment.io",
	"segment.com",
	"mixpanel.com",
	"mxpnl.com",
	"amplitude.com",
	"heap.io",
	"heapanalytics.com",
	"scorecardresearch.com",
	"quantserve.com",
	"omtrdc.net",
	"demdex.net",
	"krxd.net",
	"bat.bing.com",
	// Session replay & RUM telemetry
	"hotjar.com",
	"hotjar.io",
	"fullstory.com",
	"clarity.ms",
	"logrocket.com",
	"lr-ingest.io",
	"mouseflow.com",
	"crazyegg.com",
	"luckyorange.com",
	"inspectlet.com",
	"newrelic.com",
	"nr-data.net",
]);

/** Conservative per-resource-type byte estimates when a request is prevented before fetching. */
export const ESTIMATED_SAVED_BYTES_BY_TYPE: Readonly<Record<string, number>> =
	Object.freeze({
		media: 512_000,
		image: 45_000,
		font: 35_000,
		script: 30_000,
		stylesheet: 12_000,
		other: 2_048,
	});

const STREAMING_MEDIA_EXTENSIONS: readonly string[] = [
	".mp4",
	".m4v",
	".webm",
	".mkv",
	".mov",
	".avi",
	".m3u8",
	".mpd",
	".m4s",
	".mp3",
	".ogg",
	".ogv",
	".oga",
	".opus",
	".wav",
	".flac",
	".aac",
	".m4a",
	".flv",
];

// Resource types never classified as streaming media by URL extension alone.
const NON_MEDIA_PROTECTED_TYPES: ReadonlySet<string> = new Set([
	"document",
	"stylesheet",
	"script",
	"font",
	"websocket",
	"eventsource",
	"manifest",
]);

const STATIC_CACHEABLE_TYPES: ReadonlySet<string> = new Set([
	"script",
	"stylesheet",
	"font",
]);

// Hop-by-hop, sensitive auth/cookie, and content-encoding headers stripped on cached copies.
// Playwright's response.body() yields decoded bytes, so forwarding Content-Encoding causes
// ERR_CONTENT_DECODING_FAILED when replayed from cache via route.fulfill().
const STRIPPED_CACHE_HEADERS: ReadonlySet<string> = new Set([
	"set-cookie",
	"set-cookie2",
	"authorization",
	"proxy-authorization",
	"proxy-authenticate",
	"www-authenticate",
	"connection",
	"keep-alive",
	"transfer-encoding",
	"upgrade",
	"content-encoding",
	"content-length",
	"te",
	"trailer",
	"trailers",
	"proxy-connection",
]);

// Common two-label public suffixes for accurate same-site (first-party vs third-party) checks.
const TWO_LABEL_PUBLIC_SUFFIXES: ReadonlySet<string> = new Set([
	"co.uk",
	"org.uk",
	"ac.uk",
	"gov.uk",
	"com.au",
	"net.au",
	"org.au",
	"co.jp",
	"ne.jp",
	"or.jp",
	"com.br",
	"com.cn",
	"com.mx",
	"com.tr",
	"co.in",
	"co.kr",
	"co.nz",
	"co.za",
	"com.sg",
	"com.hk",
	"com.tw",
	"com.ar",
	"com.id",
	"com.ua",
	"com.pl",
]);

export interface BandwidthSaverOptions {
	/** Bandwidth saving preset (default: "stealth"). */
	mode?: BandwidthMode;
	/** Additional domains (or "*.example.com") always proxied untouched. */
	allowDomains?: readonly string[];
	/** Additional domains to block cleanly (still overridden by allowDomains). */
	blockDomains?: readonly string[];
	/** Whether to block third-party ad/analytics/session-replay trackers (default: true). */
	blockTrackers?: boolean;
	/**
	 * Keep same-site images real instead of stubbing with 1x1 PNG.
	 * Defaults to `true` in `"balanced"`, `false` in `"aggressive"`.
	 */
	allowFirstPartyImages?: boolean;
	/** Cache public immutable GET script/stylesheet/font responses locally (default: true). */
	enableStaticCache?: boolean;
	/** Maximum bytes held in the local static-asset cache (default: 64 MiB). */
	maxCacheBytes?: number;
	/** Minimum Cache-Control max-age (seconds) to cache a non-immutable asset (default: 3600). */
	minCacheMaxAge?: number;
	/** Directory for shared cross-worker disk cache, or `true` for `os.tmpdir()/crimson-bandwidth-cache`. */
	cacheDir?: string | boolean;
	/** Store static cache entries on disk (defaults to `os.tmpdir()/crimson-bandwidth-cache`). */
	diskCache?: boolean;
}

export interface ResourceTypeStats {
	total: number;
	proxied: number;
	blocked: number;
	stubbed: number;
	cacheHits: number;
	proxiedBytes: number;
	savedBytes: number;
}

export interface BandwidthStats {
	totalRequests: number;
	proxiedRequests: number;
	blockedRequests: number;
	stubbedImages: number;
	cacheHits: number;
	cacheEntries: number;
	proxiedBytes: number;
	savedBytes: number;
	estimatedSavingsPct: number;
	byResourceType: Record<string, ResourceTypeStats>;
}

export type RouteAction = "proxy" | "block" | "stub-image" | "cache-or-proxy";

export interface RouteDecisionInput {
	url: string;
	resourceType: string;
	method?: string;
	pageUrl?: string | null;
	headers?: Readonly<Record<string, string>>;
}

export interface RouteDecision {
	action: RouteAction;
	reason: string;
	status?: number;
	contentType?: string;
}

export interface RouteTargetLike {
	route(
		url: string | RegExp | ((url: URL) => boolean),
		handler: (route: any, request: any) => Promise<any> | any,
	): Promise<void>;
	unroute(
		url: string | RegExp | ((url: URL) => boolean),
		handler?: (route: any, request: any) => Promise<any> | any,
	): Promise<void>;
	on?: (event: any, listener: (...args: any[]) => any) => any;
	off?: (event: any, listener: (...args: any[]) => any) => any;
	removeListener?: (event: any, listener: (...args: any[]) => any) => any;
}

export type BandwidthTarget = Page | BrowserContext | RouteTargetLike;

interface CacheEntry {
	url: string;
	status: number;
	headers: Record<string, string>;
	body: Buffer;
	expiresAt: number;
	size: number;
}

interface DiskCacheMeta {
	url: string;
	status: number;
	headers: Record<string, string>;
	expiresAt: number;
	size: number;
}

interface AttachmentRecord {
	target: BandwidthTarget;
	handler: (route: Route, request: Request) => Promise<void>;
	responseListener?: (response: any) => Promise<void>;
	requestFailedListener?: (request: any) => void;
}

interface PendingCacheRequest {
	url: string;
	resourceType: string;
}

function normalizeDomainRule(rule: string): string {
	let cleaned = rule.trim().toLowerCase();
	if (cleaned.includes("://")) {
		try {
			cleaned = new URL(cleaned).hostname.toLowerCase();
		} catch {
			return "";
		}
	}
	return cleaned.replace(/^\*\./, "").replace(/^\.+|\.+$/g, "");
}

function matchesDomain(host: string, domains: readonly string[]): boolean {
	for (const domain of domains) {
		if (host === domain || host.endsWith(`.${domain}`)) return true;
	}
	return false;
}

function registrableDomain(host: string): string {
	const normalized = host.toLowerCase().replace(/\.+$/, "");
	if (
		!normalized ||
		normalized === "localhost" ||
		normalized.includes(":") ||
		/^\d+(?:\.\d+){3}$/.test(normalized)
	) {
		return normalized;
	}
	const parts = normalized.split(".");
	if (parts.length <= 2) return normalized;
	const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
	if (TWO_LABEL_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
		return `${parts[parts.length - 3]}.${lastTwo}`;
	}
	return lastTwo;
}

function parseHostname(urlStr: string | null | undefined): string | null {
	if (!urlStr) return null;
	try {
		const parsed = new URL(urlStr);
		if (parsed.protocol !== "http:" && parsed.protocol !== "https:")
			return null;
		return parsed.hostname.toLowerCase();
	} catch {
		return null;
	}
}

function isSameSite(hostA: string, hostB: string | null): boolean {
	if (!hostB) return false;
	return registrableDomain(hostA) === registrableDomain(hostB);
}

function lowerHeaders(
	headers?: Readonly<Record<string, string>>,
): Record<string, string> {
	const out: Record<string, string> = {};
	if (!headers) return out;
	for (const [k, v] of Object.entries(headers)) {
		out[k.toLowerCase()] = v;
	}
	return out;
}

function isStreamingMediaUrl(pathname: string, resourceType: string): boolean {
	if (resourceType === "media") return true;
	if (NON_MEDIA_PROTECTED_TYPES.has(resourceType)) return false;
	const lower = pathname.toLowerCase();
	if (STREAMING_MEDIA_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
		return true;
	}
	// Treat .ts as MPEG-TS video only on non-script/non-API "other" fetches.
	return resourceType === "other" && lower.endsWith(".ts");
}

function canonicalCacheUrl(urlStr: string): string {
	try {
		const parsed = new URL(urlStr);
		parsed.hash = "";
		return parsed.href;
	} catch {
		return urlStr;
	}
}

function sanitizeCachedHeaders(
	headers: Record<string, string>,
	bodyLength: number,
	status = 200,
): Record<string, string> {
	const clean: Record<string, string> = {};
	for (const [key, value] of Object.entries(headers)) {
		const lower = key.toLowerCase();
		if (STRIPPED_CACHE_HEADERS.has(lower)) continue;
		clean[lower] = value;
	}
	if (status !== 204 && status !== 304) {
		clean["content-length"] = String(bodyLength);
	}
	return clean;
}

function parseCacheExpiry(
	status: number,
	headers: Record<string, string>,
	minCacheMaxAge: number,
	maxCacheBytes: number,
	bodyLength: number,
): number | null {
	if (status !== 200) return null;
	if (bodyLength <= 0 || bodyLength > maxCacheBytes) return null;
	if ("set-cookie" in headers || "set-cookie2" in headers) return null;

	// Origin-scoped CORS responses cannot be safely shared across different requesting origins.
	const acao = headers["access-control-allow-origin"]?.trim();
	if (acao !== undefined && acao !== "*") return null;

	const vary = headers.vary;
	if (vary) {
		const tokens = vary.split(",").map((part) => part.trim().toLowerCase());
		if (
			tokens.includes("*") ||
			tokens.includes("cookie") ||
			tokens.includes("authorization") ||
			(tokens.includes("origin") && acao !== "*")
		) {
			return null;
		}
	}

	const cc = headers["cache-control"];
	if (!cc) return null;
	const directives = cc.split(",").map((part) => part.trim().toLowerCase());
	let isImmutable = false;
	let maxAge: number | null = null;
	for (const directive of directives) {
		if (
			directive === "no-store" ||
			directive === "no-cache" ||
			directive.startsWith("no-cache=") ||
			directive === "private" ||
			directive.startsWith("private=")
		) {
			return null;
		}
		if (directive === "immutable") {
			isImmutable = true;
		} else if (directive.startsWith("max-age=")) {
			const raw = directive.slice("max-age=".length).replace(/^"|"$/g, "");
			if (!/^\d+$/.test(raw)) return null;
			const parsed = Number(raw);
			if (parsed <= 0) return null;
			maxAge = parsed;
		}
	}

	if (!isImmutable && (maxAge === null || maxAge < minCacheMaxAge)) {
		return null;
	}
	const ttlSeconds =
		maxAge !== null && maxAge > 0 ? maxAge : Math.max(minCacheMaxAge, 86400);
	return Date.now() + ttlSeconds * 1000;
}

function estimatedBytesFor(resourceType: string): number {
	return (
		ESTIMATED_SAVED_BYTES_BY_TYPE[resourceType] ??
		ESTIMATED_SAVED_BYTES_BY_TYPE.other
	);
}

function isClosedTargetError(err: unknown): boolean {
	const msg = err instanceof Error ? err.message : String(err);
	return /Target .*closed|Route is already handled|Browser has been closed|Context closed|Protocol error/i.test(
		msg,
	);
}

function emptyBucket(): ResourceTypeStats {
	return {
		total: 0,
		proxied: 0,
		blocked: 0,
		stubbed: 0,
		cacheHits: 0,
		proxiedBytes: 0,
		savedBytes: 0,
	};
}

/**
 * Playwright route interceptor that minimizes residential/mobile proxy
 * bandwidth while preserving anti-bot stealth invariants.
 */
export class BandwidthSaver {
	readonly mode: BandwidthMode;
	readonly blockTrackers: boolean;
	readonly allowFirstPartyImages: boolean;
	readonly enableStaticCache: boolean;
	readonly maxCacheBytes: number;
	readonly minCacheMaxAge: number;
	readonly cacheDir: string | null;

	private readonly allowDomains: readonly string[];
	private readonly blockDomains: readonly string[];
	private readonly trackerDomains: readonly string[];
	private readonly memoryCache = new Map<string, CacheEntry>();
	private memoryCacheBytes = 0;

	private readonly attachments: AttachmentRecord[] = [];
	private readonly handledRequests = new WeakSet<object>();
	private readonly pendingCacheRequests = new WeakMap<
		object,
		PendingCacheRequest
	>();

	private totalRequests = 0;
	private proxiedRequests = 0;
	private blockedRequests = 0;
	private stubbedImages = 0;
	private cacheHits = 0;
	private proxiedBytes = 0;
	private savedBytes = 0;
	private readonly byResourceType = new Map<string, ResourceTypeStats>();

	constructor(options: BandwidthSaverOptions = {}) {
		const mode = options.mode ?? "stealth";
		if (!(BANDWIDTH_MODES as readonly string[]).includes(mode)) {
			throw new ValueError(
				`mode must be one of ${BANDWIDTH_MODES.join(", ")}, got ${JSON.stringify(mode)}`,
			);
		}
		this.mode = mode;

		const maxCacheBytes = options.maxCacheBytes ?? DEFAULT_MAX_CACHE_BYTES;
		if (!Number.isFinite(maxCacheBytes) || maxCacheBytes < 0) {
			throw new ValueError("maxCacheBytes must be a non-negative number");
		}
		this.maxCacheBytes = Math.trunc(maxCacheBytes);

		const minCacheMaxAge = options.minCacheMaxAge ?? DEFAULT_MIN_CACHE_MAX_AGE;
		if (!Number.isFinite(minCacheMaxAge) || minCacheMaxAge < 0) {
			throw new ValueError("minCacheMaxAge must be a non-negative number");
		}
		this.minCacheMaxAge = Math.trunc(minCacheMaxAge);

		this.blockTrackers = options.blockTrackers ?? true;
		this.allowFirstPartyImages =
			options.allowFirstPartyImages ?? mode === "balanced";
		this.enableStaticCache = options.enableStaticCache ?? true;

		if (typeof options.cacheDir === "boolean") {
			this.cacheDir = options.cacheDir
				? path.join(os.tmpdir(), DEFAULT_CACHE_DIR_NAME)
				: null;
		} else if (options.cacheDir !== undefined) {
			const trimmed = options.cacheDir.trim();
			if (!trimmed) {
				throw new ValueError("cacheDir must be a non-empty path");
			}
			this.cacheDir = path.resolve(trimmed);
		} else if (options.diskCache) {
			this.cacheDir = path.join(os.tmpdir(), DEFAULT_CACHE_DIR_NAME);
		} else {
			this.cacheDir = null;
		}

		const userAllow = (options.allowDomains ?? [])
			.map(normalizeDomainRule)
			.filter(Boolean);
		this.allowDomains = [...new Set([...DEFAULT_ALLOW_DOMAINS, ...userAllow])];
		this.blockDomains = [
			...new Set(
				(options.blockDomains ?? []).map(normalizeDomainRule).filter(Boolean),
			),
		];
		this.trackerDomains = DEFAULT_TRACKER_DOMAINS;
	}

	/**
	 * Pure classification of how this saver will handle a single request.
	 * Useful for diagnostics and deterministic unit testing.
	 */
	decide(input: RouteDecisionInput): RouteDecision {
		let parsed: URL;
		try {
			parsed = new URL(input.url);
		} catch {
			return { action: "proxy", reason: "invalid-url" };
		}
		if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
			return { action: "proxy", reason: "non-http" };
		}

		const host = parsed.hostname.toLowerCase();
		const pathnameLower = parsed.pathname.toLowerCase();
		const resourceType = (input.resourceType || "other").toLowerCase();
		const method = (input.method || "GET").toUpperCase();
		const reqHeaders = lowerHeaders(input.headers);
		const pageHost =
			parseHostname(input.pageUrl) ??
			parseHostname(reqHeaders.referer) ??
			parseHostname(reqHeaders.origin);

		// 1. Security / challenge / auth / payment allowlist + user allowDomains always pass untouched.
		if (
			matchesDomain(host, this.allowDomains) ||
			DEFAULT_ALLOW_PATH_PREFIXES.some((p) => pathnameLower.includes(p))
		) {
			return { action: "proxy", reason: "allowlisted" };
		}

		// 2. Explicit user blockDomains (never blocks top-level documents or websockets).
		if (
			resourceType !== "document" &&
			resourceType !== "websocket" &&
			this.blockDomains.length > 0 &&
			matchesDomain(host, this.blockDomains)
		) {
			return this.syntheticBlockDecision(resourceType, "blocked-domain");
		}

		// 3. Third-party ad / analytics / session-replay trackers (never blocks first-party, document, websocket).
		if (
			this.blockTrackers &&
			resourceType !== "document" &&
			resourceType !== "websocket" &&
			!isSameSite(host, pageHost) &&
			matchesDomain(host, this.trackerDomains)
		) {
			return this.syntheticBlockDecision(resourceType, "tracker");
		}

		// 4. Heavy streaming media is blocked in all modes.
		if (isStreamingMediaUrl(parsed.pathname, resourceType)) {
			return { action: "block", reason: "media", status: 204 };
		}

		// 5. Mode-specific rules.
		if (this.mode === "balanced" || this.mode === "aggressive") {
			if (resourceType === "image") {
				const keepFirstParty =
					this.allowFirstPartyImages && isSameSite(host, pageHost);
				if (!keepFirstParty) {
					return {
						action: "stub-image",
						reason:
							this.mode === "balanced" ? "balanced-image" : "aggressive-image",
						status: 200,
						contentType: "image/png",
					};
				}
			}
			if (
				this.mode === "aggressive" &&
				resourceType === "font" &&
				!isSameSite(host, pageHost)
			) {
				return { action: "block", reason: "aggressive-font", status: 204 };
			}
		}

		// 6. Local static-asset cache eligibility for public immutable GET JS/CSS/font.
		if (
			this.enableStaticCache &&
			this.maxCacheBytes > 0 &&
			method === "GET" &&
			STATIC_CACHEABLE_TYPES.has(resourceType) &&
			!("authorization" in reqHeaders)
		) {
			return { action: "cache-or-proxy", reason: "static-cacheable" };
		}

		return { action: "proxy", reason: "passthrough" };
	}

	private syntheticBlockDecision(
		resourceType: string,
		reason: string,
	): RouteDecision {
		if (resourceType === "image") {
			return {
				action: "stub-image",
				reason,
				status: 200,
				contentType: "image/png",
			};
		}
		if (resourceType === "script") {
			return {
				action: "block",
				reason,
				status: 200,
				contentType: "application/javascript; charset=utf-8",
			};
		}
		if (resourceType === "stylesheet") {
			return {
				action: "block",
				reason,
				status: 200,
				contentType: "text/css; charset=utf-8",
			};
		}
		return { action: "block", reason, status: 204 };
	}

	/** Attach route interception to a Playwright Page or BrowserContext. */
	async attach(target: BandwidthTarget): Promise<this> {
		if (this.attachments.some((entry) => entry.target === target)) {
			return this;
		}
		const handler = async (route: Route, request: Request): Promise<void> => {
			await this.handleRoute(route, request);
		};
		await target.route("**/*", handler);

		let responseListener: ((response: any) => Promise<void>) | undefined;
		let requestFailedListener: ((request: any) => void) | undefined;
		if (typeof target.on === "function") {
			responseListener = (response: any) => this.observeResponse(response);
			requestFailedListener = (request: any) => {
				if (request) this.pendingCacheRequests.delete(request);
			};
			target.on("response", responseListener);
			target.on("requestfailed", requestFailedListener);
		}
		this.attachments.push({
			target,
			handler,
			responseListener,
			requestFailedListener,
		});
		return this;
	}

	/** Detach all active route handlers and response listeners. Safe to call repeatedly. */
	async detach(): Promise<void> {
		const active = this.attachments.splice(0, this.attachments.length);
		for (const {
			target,
			handler,
			responseListener,
			requestFailedListener,
		} of active) {
			try {
				await target.unroute("**/*", handler);
			} catch (err) {
				if (!isClosedTargetError(err)) throw err;
			}
			const remove = (
				event: "response" | "requestfailed",
				listener?: (...args: any[]) => any,
			) => {
				if (!listener) return;
				try {
					const emitter = target as RouteTargetLike;
					if (typeof emitter.off === "function") {
						emitter.off(event, listener);
					} else if (typeof emitter.removeListener === "function") {
						emitter.removeListener(event, listener);
					}
				} catch {
					// Target already torn down.
				}
			};
			remove("response", responseListener);
			remove("requestfailed", requestFailedListener);
		}
	}

	/** Return a live snapshot of bandwidth metrics and per-resource-type breakdowns. */
	stats(): BandwidthStats {
		const totalConsidered = this.proxiedBytes + this.savedBytes;
		const estimatedSavingsPct =
			totalConsidered > 0
				? Math.round((this.savedBytes / totalConsidered) * 10000) / 100
				: 0;
		const byResourceType: Record<string, ResourceTypeStats> = {};
		for (const [key, value] of this.byResourceType.entries()) {
			byResourceType[key] = { ...value };
		}
		return {
			totalRequests: this.totalRequests,
			proxiedRequests: this.proxiedRequests,
			blockedRequests: this.blockedRequests,
			stubbedImages: this.stubbedImages,
			cacheHits: this.cacheHits,
			cacheEntries: this.memoryCache.size,
			proxiedBytes: this.proxiedBytes,
			savedBytes: this.savedBytes,
			estimatedSavingsPct,
			byResourceType,
		};
	}

	/** Reset all request and byte counters without clearing cached static assets. */
	resetStats(): void {
		this.totalRequests = 0;
		this.proxiedRequests = 0;
		this.blockedRequests = 0;
		this.stubbedImages = 0;
		this.cacheHits = 0;
		this.proxiedBytes = 0;
		this.savedBytes = 0;
		this.byResourceType.clear();
	}

	/** Clear both in-memory and disk static-asset caches. */
	clearCache(): void {
		this.memoryCache.clear();
		this.memoryCacheBytes = 0;
		if (!this.cacheDir) return;
		try {
			for (const entry of fs.readdirSync(this.cacheDir)) {
				if (entry.endsWith(".meta.json") || entry.endsWith(".bin")) {
					try {
						fs.unlinkSync(path.join(this.cacheDir, entry));
					} catch {
						// Ignore concurrent worker removals.
					}
				}
			}
		} catch {
			// Cache directory may not exist yet.
		}
	}

	private bucketFor(resourceType: string): ResourceTypeStats {
		let bucket = this.byResourceType.get(resourceType);
		if (!bucket) {
			bucket = emptyBucket();
			this.byResourceType.set(resourceType, bucket);
		}
		return bucket;
	}

	private extractPageUrl(request: Request): string | null {
		try {
			const frame = request.frame?.();
			if (frame) {
				const pageUrl =
					typeof (frame as any).page === "function"
						? (frame as any).page()?.url?.()
						: undefined;
				if (pageUrl && pageUrl !== "about:blank") return pageUrl;
				const frameUrl = frame.url?.();
				if (frameUrl && frameUrl !== "about:blank") return frameUrl;
			}
		} catch {
			// Detached frame or service worker request.
		}
		return null;
	}

	private async observeResponse(response: any): Promise<void> {
		try {
			const request = response?.request?.();
			if (!request || this.handledRequests.has(request)) return;

			const pending = this.pendingCacheRequests.get(request);
			if (pending) this.pendingCacheRequests.delete(request);

			const headers = lowerHeaders(response.headers?.());
			const rawLength = headers["content-length"];
			const headerBytes =
				rawLength && /^\d+$/.test(rawLength) ? Number(rawLength) : 0;
			const resourceType =
				pending?.resourceType ??
				String(request.resourceType?.() || "other").toLowerCase();
			const bucket = this.bucketFor(resourceType);

			if (headerBytes > 0) {
				this.proxiedBytes += headerBytes;
				bucket.proxiedBytes += headerBytes;
			}

			if (!pending || typeof response.body !== "function") return;

			// Never cache redirects or non-200 / uncacheable responses.
			const status =
				typeof response.status === "function" ? Number(response.status()) : 200;
			const respUrl =
				typeof response.url === "function" ? String(response.url()) : undefined;
			if (
				respUrl &&
				canonicalCacheUrl(respUrl) !== canonicalCacheUrl(pending.url)
			) {
				return;
			}
			if (headerBytes > this.maxCacheBytes) return;

			const probeSize = headerBytes > 0 ? headerBytes : 1;
			if (
				parseCacheExpiry(
					status,
					headers,
					this.minCacheMaxAge,
					this.maxCacheBytes,
					probeSize,
				) === null
			) {
				return;
			}

			const body = (await response.body()) as Buffer;
			if (!Buffer.isBuffer(body) || body.length === 0) return;

			if (headerBytes === 0) {
				this.proxiedBytes += body.length;
				bucket.proxiedBytes += body.length;
			} else if (body.length !== headerBytes) {
				const delta = body.length - headerBytes;
				this.proxiedBytes = Math.max(0, this.proxiedBytes + delta);
				bucket.proxiedBytes = Math.max(0, bucket.proxiedBytes + delta);
			}

			const expiresAt = parseCacheExpiry(
				status,
				headers,
				this.minCacheMaxAge,
				this.maxCacheBytes,
				body.length,
			);
			if (expiresAt === null) return;

			// Sanitize headers ONLY on the cached copy; the live browser response is never modified.
			const cleanHeaders = sanitizeCachedHeaders(headers, body.length, status);
			this.putCached({
				url: pending.url,
				status,
				headers: cleanHeaders,
				body,
				expiresAt,
				size: body.length,
			});
		} catch {
			// Never let telemetry or passive cache capture disrupt page navigation.
		}
	}

	private async handleRoute(route: Route, request: Request): Promise<void> {
		const url = request.url();
		const resourceType = (request.resourceType() || "other").toLowerCase();
		const method = request.method();
		const reqHeaders = request.headers();
		const pageUrl = this.extractPageUrl(request);

		const decision = this.decide({
			url,
			resourceType,
			method,
			pageUrl,
			headers: reqHeaders,
		});

		this.totalRequests += 1;
		const bucket = this.bucketFor(resourceType);
		bucket.total += 1;

		let counted = false;
		try {
			if (decision.action === "block") {
				this.handledRequests.add(request);
				const saved = estimatedBytesFor(resourceType);
				this.blockedRequests += 1;
				this.savedBytes += saved;
				bucket.blocked += 1;
				bucket.savedBytes += saved;
				counted = true;

				const status = decision.status ?? 204;
				const headers: Record<string, string> = {};
				if (decision.contentType)
					headers["content-type"] = decision.contentType;
				await route.fulfill({ status, headers, body: "" });
				return;
			}

			if (decision.action === "stub-image") {
				this.handledRequests.add(request);
				const saved = Math.max(
					0,
					estimatedBytesFor("image") - TRANSPARENT_PNG_1X1.length,
				);
				this.stubbedImages += 1;
				this.savedBytes += saved;
				bucket.stubbed += 1;
				bucket.savedBytes += saved;
				counted = true;

				await route.fulfill({
					status: 200,
					headers: {
						"content-type": "image/png",
						"content-length": String(TRANSPARENT_PNG_1X1.length),
						"cache-control": "public, max-age=3600",
					},
					body: TRANSPARENT_PNG_1X1,
				});
				return;
			}

			if (decision.action === "cache-or-proxy") {
				const cached = this.getCached(url);
				if (cached) {
					this.handledRequests.add(request);
					this.cacheHits += 1;
					this.savedBytes += cached.size;
					bucket.cacheHits += 1;
					bucket.savedBytes += cached.size;
					counted = true;
					await route.fulfill({
						status: cached.status,
						headers: cached.headers,
						body: cached.body,
					});
					return;
				}

				// Cache miss: let Crimson Chromium itself perform the real BoringSSL
				// HTTP/2/HTTP/3 fetch via route.continue() (never route.fetch(), which
				// uses Node.js TLS). observeResponse() captures cacheable bodies passively.
				this.pendingCacheRequests.set(request, { url, resourceType });
			}

			this.proxiedRequests += 1;
			bucket.proxied += 1;
			counted = true;
			await route.continue();
		} catch (err) {
			if (isClosedTargetError(err)) return;
			this.handledRequests.delete(request);
			this.pendingCacheRequests.delete(request);
			if (!counted) {
				this.proxiedRequests += 1;
				bucket.proxied += 1;
			}
			try {
				await route.continue();
			} catch (fallbackErr) {
				if (!isClosedTargetError(fallbackErr)) throw fallbackErr;
			}
		}
	}

	private getCached(url: string): CacheEntry | null {
		const canonical = canonicalCacheUrl(url);
		const now = Date.now();
		const mem = this.memoryCache.get(canonical);
		if (mem) {
			if (now < mem.expiresAt) {
				// Refresh LRU position.
				this.memoryCache.delete(canonical);
				this.memoryCache.set(canonical, mem);
				return mem;
			}
			this.memoryCache.delete(canonical);
			this.memoryCacheBytes = Math.max(0, this.memoryCacheBytes - mem.size);
		}

		if (!this.cacheDir) return null;
		const diskEntry = this.readDiskCache(canonical, now);
		if (diskEntry) {
			this.storeMemoryCache(diskEntry);
			return diskEntry;
		}
		return null;
	}

	private putCached(entry: CacheEntry): void {
		const canonicalEntry: CacheEntry = {
			...entry,
			url: canonicalCacheUrl(entry.url),
		};
		this.storeMemoryCache(canonicalEntry);
		if (this.cacheDir) {
			this.writeDiskCache(canonicalEntry);
		}
	}

	private storeMemoryCache(entry: CacheEntry): void {
		if (entry.size > this.maxCacheBytes) return;
		const existing = this.memoryCache.get(entry.url);
		if (existing) {
			this.memoryCacheBytes = Math.max(
				0,
				this.memoryCacheBytes - existing.size,
			);
			this.memoryCache.delete(entry.url);
		}
		while (
			this.memoryCacheBytes + entry.size > this.maxCacheBytes &&
			this.memoryCache.size > 0
		) {
			const oldestKey = this.memoryCache.keys().next().value;
			if (oldestKey === undefined) break;
			const oldest = this.memoryCache.get(oldestKey);
			this.memoryCache.delete(oldestKey);
			if (oldest) {
				this.memoryCacheBytes = Math.max(
					0,
					this.memoryCacheBytes - oldest.size,
				);
			}
		}
		this.memoryCache.set(entry.url, entry);
		this.memoryCacheBytes += entry.size;
	}

	private cacheKeyHash(url: string): string {
		return createHash("sha256").update(url, "utf8").digest("hex");
	}

	private readDiskCache(url: string, now: number): CacheEntry | null {
		if (!this.cacheDir) return null;
		const key = this.cacheKeyHash(url);
		const metaPath = path.join(this.cacheDir, `${key}.meta.json`);
		const binPath = path.join(this.cacheDir, `${key}.bin`);
		try {
			const meta = JSON.parse(
				fs.readFileSync(metaPath, "utf8"),
			) as DiskCacheMeta;
			if (meta.url !== url || !(now < meta.expiresAt)) {
				try {
					fs.unlinkSync(metaPath);
					fs.unlinkSync(binPath);
				} catch {
					// Ignore concurrent cleanup.
				}
				return null;
			}
			const body = fs.readFileSync(binPath);
			if (body.length !== meta.size || body.length > this.maxCacheBytes) {
				return null;
			}
			return {
				url: meta.url,
				status: meta.status,
				headers: meta.headers,
				body,
				expiresAt: meta.expiresAt,
				size: body.length,
			};
		} catch {
			return null;
		}
	}

	private writeDiskCache(entry: CacheEntry): void {
		if (!this.cacheDir) return;
		try {
			fs.mkdirSync(this.cacheDir, { recursive: true });
			const key = this.cacheKeyHash(entry.url);
			const nonce = `${process.pid}.${randomBytes(4).toString("hex")}`;
			const binTmp = path.join(this.cacheDir, `${key}.${nonce}.bin.tmp`);
			const metaTmp = path.join(this.cacheDir, `${key}.${nonce}.meta.tmp`);
			const binPath = path.join(this.cacheDir, `${key}.bin`);
			const metaPath = path.join(this.cacheDir, `${key}.meta.json`);

			// Write payload before metadata so concurrent workers never read partial data.
			fs.writeFileSync(binTmp, entry.body);
			fs.renameSync(binTmp, binPath);

			const meta: DiskCacheMeta = {
				url: entry.url,
				status: entry.status,
				headers: entry.headers,
				expiresAt: entry.expiresAt,
				size: entry.size,
			};
			fs.writeFileSync(metaTmp, JSON.stringify(meta), "utf8");
			fs.renameSync(metaTmp, metaPath);

			this.pruneDiskCache();
		} catch {
			// Disk cache is an optimization; never break live page loads on FS error.
		}
	}

	private pruneDiskCache(): void {
		if (!this.cacheDir) return;
		try {
			const files = fs
				.readdirSync(this.cacheDir)
				.filter((name) => name.endsWith(".bin"))
				.map((name) => {
					const full = path.join(this.cacheDir as string, name);
					const stat = fs.statSync(full);
					return { name, full, size: stat.size, mtimeMs: stat.mtimeMs };
				});
			let total = files.reduce((sum, f) => sum + f.size, 0);
			if (total <= this.maxCacheBytes) return;
			files.sort((a, b) => a.mtimeMs - b.mtimeMs);
			for (const file of files) {
				if (total <= this.maxCacheBytes) break;
				try {
					fs.unlinkSync(file.full);
					const metaPath = file.full.replace(/\.bin$/, ".meta.json");
					if (fs.existsSync(metaPath)) fs.unlinkSync(metaPath);
					total -= file.size;
				} catch {
					// Ignore concurrent eviction.
				}
			}
		} catch {
			// Ignore directory scan races.
		}
	}
}

/**
 * Create a BandwidthSaver and attach it to a Playwright Page or BrowserContext.
 */
export async function attachBandwidthSaver(
	target: BandwidthTarget,
	options: BandwidthSaverOptions = {},
): Promise<BandwidthSaver> {
	const saver = new BandwidthSaver(options);
	await saver.attach(target);
	return saver;
}
