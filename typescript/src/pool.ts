/**
 * Concurrent session-multiplexing pool and multi-profile session manager.
 * TypeScript twin of `python/src/crimson/pool.py`.
 *
 * 1. `ContextPool` / `AsyncContextPool` — multiplexes isolated `NewContext()`
 *    identities (patch 0034) across a single Chromium process with bounded
 *    concurrency (`maxConcurrent` / `maxSize`), acquire `timeout`, per-lease
 *    `proxy` overrides, proxy rotation (`proxies` round-robin / sticky-per-key),
 *    automatic recycling (`maxLeasesPerContext` / `maxUses`, `maxAgeSeconds`),
 *    unhealthy/closed context auto-replacement, and rich `.stats()`.
 * 2. `SessionManager` / `AsyncSessionManager` — orchestrates concurrent
 *    persistent-profile sessions backed by `ProfileManager` with bounded
 *    `maxConcurrent` slots, acquire timeouts, per-profile locks, and proxy
 *    assignment.
 */

import { createHash } from "node:crypto";
import type { Browser, BrowserContext, BrowserContextOptions } from "playwright-core";
import { FileNotFoundError } from "./exceptions.js";
import { getLeaseRefresher } from "./licensing.js";
import {
	type ProfileCreateOptions,
	type ProfileLaunchOptions,
	ProfileManager,
} from "./profiles.js";
import { ValueError } from "./pycompat.js";
import {
	type NewBrowserOptions,
	NewContext,
	type NewContextOptions,
} from "./sync_api.js";
import { normalizeProxy, type ProxyInput } from "./utils.js";

export type ProxyStrategy = "round_robin" | "sticky";

export interface ContextPoolOptions {
	/** Maximum number of concurrent browser contexts held by the pool (default: 4). */
	maxSize?: number;
	/** Snake_case alias of `maxSize`. */
	max_size?: number;
	/** Bounded concurrency cap (alias of `maxSize`). */
	maxConcurrent?: number;
	/** Snake_case alias of `maxConcurrent`. */
	max_concurrent?: number;
	/** Retire and recycle a context after this many leases (`null`/`undefined` disables). */
	maxUses?: number | null;
	/** Snake_case alias of `maxUses`. */
	max_uses?: number | null;
	/** Alias of `maxUses`: recycle a context after this many leases. */
	maxLeasesPerContext?: number | null;
	/** Snake_case alias of `maxLeasesPerContext`. */
	max_leases_per_context?: number | null;
	/** Retire and recycle a context once its age in seconds reaches this threshold. */
	maxAgeSeconds?: number | null;
	/** Snake_case alias of `maxAgeSeconds`. */
	max_age_seconds?: number | null;
	/** Default maximum seconds to wait in `acquire()` before throwing TimeoutError. */
	acquireTimeout?: number | null;
	/** Snake_case alias of `acquireTimeout`. */
	acquire_timeout?: number | null;
	/** Optional proxy list rotated across pooled contexts (round-robin or sticky-per-key). */
	proxies?: readonly ProxyInput[] | null;
	/** Proxy selection strategy when `proxies` is provided (`"round_robin"` default). */
	proxyStrategy?: ProxyStrategy;
	/** Snake_case alias of `proxyStrategy`. */
	proxy_strategy?: ProxyStrategy;
	/** Optional health predicate; returning `false` or throwing triggers auto-replacement. */
	healthCheck?: (context: BrowserContext) => boolean | Promise<boolean>;
	/** Snake_case alias of `healthCheck`. */
	health_check?: (context: BrowserContext) => boolean | Promise<boolean>;
	/** Close leftover open `Page` tabs before returning a context to idle (default: true). */
	closePagesOnRelease?: boolean;
	/** Snake_case alias of `closePagesOnRelease`. */
	close_pages_on_release?: boolean;
	/** Clear cookies before returning a context to idle (default: false). */
	clearCookiesOnRelease?: boolean;
	/** Snake_case alias of `clearCookiesOnRelease`. */
	clear_cookies_on_release?: boolean;
	/** Default `NewContext` options applied when creating pooled contexts. */
	contextOptions?: NewContextOptions;
	/** Snake_case alias of `contextOptions`. */
	context_options?: NewContextOptions;
	/** Optional custom context factory (defaults to `NewContext`). */
	newContext?: (
		browser: Browser,
		options?: NewContextOptions,
	) => Promise<BrowserContext>;
	/** Optional monotonic clock returning seconds (defaults to `performance.now() / 1000`). */
	clock?: () => number;
}

export interface AcquireContextOptions extends NewContextOptions {
	/** Maximum seconds to wait for a free slot (overrides `acquireTimeout`). */
	timeout?: number | null;
	/** Sticky key selecting a deterministic proxy slot when `proxies` is configured. */
	stickyKey?: string | null;
	/** Snake_case alias of `stickyKey`. */
	sticky_key?: string | null;
	/** Alias of `stickyKey`. */
	proxyKey?: string | null;
	/** Snake_case alias of `proxyKey`. */
	proxy_key?: string | null;
}

export interface ContextPoolStats {
	maxSize: number;
	maxConcurrent: number;
	size: number;
	active: number;
	inUse: number;
	idle: number;
	waiting: number;
	creating: number;
	totalCreated: number;
	totalLeases: number;
	totalRotated: number;
	recycled: number;
	replacedUnhealthy: number;
	closed: boolean;
}

interface PoolEntry {
	context: BrowserContext;
	createdAt: number;
	uses: number;
	dedicated: boolean;
	invalidated: boolean;
	proxySlot: number | null;
	proxy: ProxyInput | null;
}

export interface PooledContextLease {
	readonly context: BrowserContext;
	readonly uses: number;
	readonly createdAt: number;
	readonly proxy: ProxyInput | null;
	invalidate(): void;
	release(): Promise<void>;
}

interface Waiter {
	resolve: () => void;
	reject: (err: Error) => void;
}

type RetirementReason = "unhealthy" | "recycled";

function deepClone<T>(value: T): T {
	return value === undefined ? value : structuredClone(value);
}

function stickyProxyIndex(key: string, count: number): number {
	const digest = createHash("sha256").update(key, "utf8").digest();
	return digest.readUInt32BE(0) % count;
}

function makeTimeoutError(message: string): Error {
	const err = new Error(message);
	err.name = "TimeoutError";
	return err;
}

function validatePositiveTimeout(
	value: number | null | undefined,
	name: string,
): number | null {
	if (value === undefined || value === null) return null;
	if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
		throw new ValueError(
			`${name} must be a positive number or null, got ${String(value)}`,
		);
	}
	return value;
}

function isContextClosed(context: BrowserContext): boolean {
	const raw = context as any;
	return Boolean(raw?._closed || raw?._closingOrClosed);
}

class LeaseImpl implements PooledContextLease {
	private released = false;

	constructor(
		private readonly pool: ContextPool,
		private readonly entry: PoolEntry,
	) {}

	get context(): BrowserContext {
		return this.entry.context;
	}

	get uses(): number {
		return this.entry.uses;
	}

	get createdAt(): number {
		return this.entry.createdAt;
	}

	get proxy(): ProxyInput | null {
		return this.entry.proxy != null ? deepClone(this.entry.proxy) : null;
	}

	invalidate(): void {
		this.entry.invalidated = true;
	}

	async release(): Promise<void> {
		if (this.released) return;
		this.released = true;
		await this.pool._releaseEntry(this.entry);
	}
}

const asyncDispose: symbol | undefined = (Symbol as any).asyncDispose;
if (asyncDispose) {
	(LeaseImpl.prototype as any)[asyncDispose] = function (this: LeaseImpl) {
		return this.release();
	};
}

export class ContextPool {
	/** Pool ordinary Playwright contexts without automatic location lookups. */
	static forPlaywright(
		browser: Browser,
		options: Omit<ContextPoolOptions, "newContext"> = {},
	): ContextPool {
		return new ContextPool(browser, {
			...options,
			newContext(owner, { proxy, ...context } = {}) {
				return owner.newContext({
					...(context as BrowserContextOptions),
					proxy: normalizeProxy(proxy) ?? undefined,
				});
			},
		});
	}

	readonly maxSize: number;
	readonly maxConcurrent: number;
	readonly maxUses: number | null;
	readonly maxLeasesPerContext: number | null;
	readonly maxAgeSeconds: number | null;
	readonly acquireTimeout: number | null;
	readonly proxyStrategy: ProxyStrategy;
	readonly closePagesOnRelease: boolean;
	readonly clearCookiesOnRelease: boolean;

	private readonly defaultOptions: NewContextOptions;
	private readonly proxies: ProxyInput[];
	private proxyCursor = 0;
	private readonly healthCheckFn:
		| ((context: BrowserContext) => boolean | Promise<boolean>)
		| null;
	private readonly createContext: (
		browser: Browser,
		options?: NewContextOptions,
	) => Promise<BrowserContext>;
	private readonly nowSeconds: () => number;

	private readonly idle: PoolEntry[] = [];
	private readonly active = new Set<PoolEntry>();
	private readonly waiters: Waiter[] = [];
	private creatingCount = 0;
	private isClosed = false;
	private createdTotal = 0;
	private leasesTotal = 0;
	private recycledTotal = 0;
	private replacedUnhealthyTotal = 0;

	constructor(
		readonly browser: Browser,
		options: ContextPoolOptions = {},
	) {
		const rawMaxSize = options.maxSize ?? options.max_size;
		const rawMaxConcurrent = options.maxConcurrent ?? options.max_concurrent;
		if (
			rawMaxSize !== undefined &&
			rawMaxConcurrent !== undefined &&
			rawMaxSize !== rawMaxConcurrent
		) {
			throw new ValueError(
				`maxSize (${String(rawMaxSize)}) and maxConcurrent (${String(rawMaxConcurrent)}) cannot disagree`,
			);
		}
		const maxSize = rawMaxConcurrent ?? rawMaxSize ?? 4;
		if (
			typeof maxSize !== "number" ||
			!Number.isInteger(maxSize) ||
			maxSize < 1
		) {
			throw new ValueError(
				`maxSize must be an integer >= 1, got ${String(maxSize)}`,
			);
		}

		const rawUses = options.maxUses ?? options.max_uses;
		const rawLeases =
			options.maxLeasesPerContext ?? options.max_leases_per_context;
		if (
			rawUses !== undefined &&
			rawUses !== null &&
			rawLeases !== undefined &&
			rawLeases !== null &&
			rawUses !== rawLeases
		) {
			throw new ValueError(
				`maxUses (${String(rawUses)}) and maxLeasesPerContext (${String(rawLeases)}) cannot disagree`,
			);
		}
		const resolvedMaxUses = rawLeases ?? rawUses ?? null;
		if (
			resolvedMaxUses !== null &&
			(typeof resolvedMaxUses !== "number" ||
				!Number.isInteger(resolvedMaxUses) ||
				resolvedMaxUses < 1)
		) {
			throw new ValueError(
				`maxUses must be an integer >= 1 or null, got ${String(resolvedMaxUses)}`,
			);
		}

		const rawMaxAge = options.maxAgeSeconds ?? options.max_age_seconds ?? null;
		if (
			rawMaxAge !== null &&
			(typeof rawMaxAge !== "number" ||
				!Number.isFinite(rawMaxAge) ||
				rawMaxAge <= 0)
		) {
			throw new ValueError(
				`maxAgeSeconds must be a positive number or null, got ${String(rawMaxAge)}`,
			);
		}

		const resolvedTimeout = validatePositiveTimeout(
			options.acquireTimeout ?? options.acquire_timeout,
			"acquireTimeout",
		);

		const strategy =
			options.proxyStrategy ?? options.proxy_strategy ?? "round_robin";
		if (strategy !== "round_robin" && strategy !== "sticky") {
			throw new ValueError(
				`proxyStrategy must be 'round_robin' or 'sticky', got ${String(strategy)}`,
			);
		}

		this.maxSize = maxSize;
		this.maxConcurrent = maxSize;
		this.maxUses = resolvedMaxUses;
		this.maxLeasesPerContext = resolvedMaxUses;
		this.maxAgeSeconds = rawMaxAge;
		this.acquireTimeout = resolvedTimeout;
		this.proxyStrategy = strategy;
		this.proxies = options.proxies
			? options.proxies.map((p) => deepClone(p))
			: [];
		this.healthCheckFn = options.healthCheck ?? options.health_check ?? null;
		this.closePagesOnRelease =
			options.closePagesOnRelease ?? options.close_pages_on_release ?? true;
		this.clearCookiesOnRelease =
			options.clearCookiesOnRelease ??
			options.clear_cookies_on_release ??
			false;
		this.defaultOptions = {
			...(options.contextOptions ?? options.context_options ?? {}),
		};
		this.createContext = options.newContext ?? NewContext;
		this.nowSeconds = options.clock ?? (() => performance.now() / 1000);
	}

	get closed(): boolean {
		return this.isClosed;
	}

	get idleCount(): number {
		return this.idle.length;
	}

	get inUseCount(): number {
		return this.active.size;
	}

	get activeCount(): number {
		return this.active.size;
	}

	get waitingCount(): number {
		return this.waiters.length;
	}

	get size(): number {
		return this.idle.length + this.active.size;
	}

	get totalCreated(): number {
		return this.createdTotal;
	}

	get totalLeases(): number {
		return this.leasesTotal;
	}

	get recycled(): number {
		return this.recycledTotal;
	}

	get replacedUnhealthy(): number {
		return this.replacedUnhealthyTotal;
	}

	get totalRotated(): number {
		return this.recycledTotal + this.replacedUnhealthyTotal;
	}

	stats(): ContextPoolStats {
		return {
			maxSize: this.maxSize,
			maxConcurrent: this.maxConcurrent,
			size: this.size,
			active: this.inUseCount,
			inUse: this.inUseCount,
			idle: this.idleCount,
			waiting: this.waitingCount,
			creating: this.creatingCount,
			totalCreated: this.createdTotal,
			totalLeases: this.leasesTotal,
			totalRotated: this.totalRotated,
			recycled: this.recycledTotal,
			replacedUnhealthy: this.replacedUnhealthyTotal,
			closed: this.isClosed,
		};
	}

	/** Mark an active `BrowserContext` for unhealthy replacement on release. */
	invalidate(context: BrowserContext): void {
		for (const entry of this.active) {
			if (entry.context === context) {
				entry.invalidated = true;
				return;
			}
		}
	}

	private selectProxySlot(
		overrides: NewContextOptions,
		stickyKey: string | null,
	): [number | null, ProxyInput | null] {
		if ("proxy" in overrides || this.proxies.length === 0) {
			const explicit = overrides.proxy ?? this.defaultOptions.proxy ?? null;
			return [null, explicit != null ? deepClone(explicit) : null];
		}
		if (stickyKey !== null) {
			const slot = stickyProxyIndex(stickyKey, this.proxies.length);
			return [slot, deepClone(this.proxies[slot])];
		}
		const slot = this.proxyCursor % this.proxies.length;
		this.proxyCursor = (this.proxyCursor + 1) % this.proxies.length;
		return [slot, deepClone(this.proxies[slot])];
	}

	private popIdleCandidate(proxySlot: number | null): PoolEntry | null {
		if (proxySlot === null) {
			return this.idle.shift() ?? null;
		}
		const idx = this.idle.findIndex((e) => e.proxySlot === proxySlot);
		if (idx < 0) return null;
		return this.idle.splice(idx, 1)[0];
	}

	private retirementReason(entry: PoolEntry): RetirementReason | null {
		if (entry.invalidated || isContextClosed(entry.context)) {
			return "unhealthy";
		}
		if (entry.dedicated) {
			return "recycled";
		}
		if (this.maxUses !== null && entry.uses >= this.maxUses) {
			return "recycled";
		}
		if (
			this.maxAgeSeconds !== null &&
			this.nowSeconds() - entry.createdAt >= this.maxAgeSeconds
		) {
			return "recycled";
		}
		return null;
	}

	private recordRetirement(reason: RetirementReason): void {
		if (reason === "unhealthy") {
			this.replacedUnhealthyTotal += 1;
		} else {
			this.recycledTotal += 1;
		}
	}

	private wakeNext(): void {
		const next = this.waiters.shift();
		next?.resolve();
	}

	private async safeClose(context: BrowserContext): Promise<void> {
		try {
			await context.close();
		} catch {
			// Ignore close errors on already-terminated contexts.
		}
	}

	private async checkHealth(context: BrowserContext): Promise<boolean> {
		if (isContextClosed(context)) return false;
		if (!this.healthCheckFn) return true;
		try {
			return Boolean(await this.healthCheckFn(context));
		} catch {
			return false;
		}
	}

	private async prepareReuse(context: BrowserContext): Promise<boolean> {
		try {
			if (this.closePagesOnRelease && typeof context.pages === "function") {
				const pages = [...context.pages()];
				for (const page of pages) {
					await page.close();
				}
			}
			if (
				this.clearCookiesOnRelease &&
				typeof context.clearCookies === "function"
			) {
				await context.clearCookies();
			}
			return await this.checkHealth(context);
		} catch {
			return false;
		}
	}

	private waitForSlot(
		timeoutSec: number | null,
		deadline: number | null,
	): Promise<void> {
		return new Promise<void>((resolve, reject) => {
			if (deadline !== null) {
				const remaining = deadline - this.nowSeconds();
				if (remaining <= 0) {
					reject(
						makeTimeoutError(
							`Timed out after ${timeoutSec}s waiting for a free context (maxConcurrent=${this.maxConcurrent})`,
						),
					);
					return;
				}
			}

			let timer: ReturnType<typeof setTimeout> | null = null;
			const waiter: Waiter = {
				resolve: () => {
					if (timer !== null) clearTimeout(timer);
					resolve();
				},
				reject: (err: Error) => {
					if (timer !== null) clearTimeout(timer);
					reject(err);
				},
			};
			this.waiters.push(waiter);

			if (deadline !== null) {
				const delayMs = Math.max(0, (deadline - this.nowSeconds()) * 1000);
				timer = setTimeout(() => {
					const idx = this.waiters.indexOf(waiter);
					if (idx >= 0) {
						this.waiters.splice(idx, 1);
						reject(
							makeTimeoutError(
								`Timed out after ${timeoutSec}s waiting for a free context (maxConcurrent=${this.maxConcurrent})`,
							),
						);
					}
				}, delayMs);
			}
		});
	}

	/**
	 * Acquire a `PooledContextLease` from the pool. Call `await lease.release()`
	 * when done, or prefer `await pool.use(async (context) => { ... })`.
	 */
	async acquire(options?: AcquireContextOptions): Promise<PooledContextLease> {
		const raw = options ? { ...options } : {};
		const effectiveTimeout =
			"timeout" in raw
				? validatePositiveTimeout(raw.timeout, "timeout")
				: this.acquireTimeout;
		const rawKey =
			raw.stickyKey ?? raw.sticky_key ?? raw.proxyKey ?? raw.proxy_key ?? null;
		const stickyKey = rawKey !== null ? String(rawKey) : null;

		delete raw.timeout;
		delete raw.stickyKey;
		delete raw.sticky_key;
		delete raw.proxyKey;
		delete raw.proxy_key;

		const overrides: NewContextOptions = raw;
		const hasOverrides = Object.keys(overrides).length > 0;
		const deadline =
			effectiveTimeout !== null ? this.nowSeconds() + effectiveTimeout : null;
		const [selectedSlot, selectedProxy] = this.selectProxySlot(
			overrides,
			stickyKey,
		);

		for (;;) {
			if (this.isClosed) {
				throw new Error("ContextPool is closed");
			}

			const staleContexts: BrowserContext[] = [];
			let chosen: PoolEntry | null = null;

			if (!hasOverrides) {
				for (;;) {
					const candidate = this.popIdleCandidate(selectedSlot);
					if (!candidate) break;
					const reason = this.retirementReason(candidate);
					if (reason !== null) {
						this.recordRetirement(reason);
						staleContexts.push(candidate.context);
						continue;
					}
					this.active.add(candidate);
					chosen = candidate;
					break;
				}
			}

			let createNow = false;
			if (!chosen && this.active.size + this.creatingCount < this.maxSize) {
				// Avoid preparing hundreds of contexts when this pool alone fills the license.
				// The browser still reserves each context across all pools and processes.
				const limit = getLeaseRefresher(this.browser)?.current?.payload.context?.limit;
				const capacity = limit && limit > 0 ? Math.min(limit, this.maxSize) : this.maxSize;
				if (this.active.size + this.creatingCount >= capacity) {
					for (const stale of staleContexts) await this.safeClose(stale);
					throw new Error("Crimson live context limit reached. Close a context or reduce your pool.");
				}
				while (
					this.idle.length + this.active.size + this.creatingCount >=
						capacity &&
					this.idle.length > 0
				) {
					const evicted = this.idle.shift() as PoolEntry;
					const reason = this.retirementReason(evicted) ?? "recycled";
					this.recordRetirement(reason);
					staleContexts.push(evicted.context);
				}
				this.creatingCount += 1;
				createNow = true;
			}

			for (const stale of staleContexts) {
				await this.safeClose(stale);
			}

			if (chosen) {
				if (!(await this.checkHealth(chosen.context))) {
					this.active.delete(chosen);
					this.replacedUnhealthyTotal += 1;
					await this.safeClose(chosen.context);
					this.wakeNext();
					continue;
				}
				chosen.uses += 1;
				this.leasesTotal += 1;
				return new LeaseImpl(this, chosen);
			}

			if (createNow) {
				const merged: NewContextOptions = hasOverrides
					? { ...this.defaultOptions, ...overrides }
					: { ...this.defaultOptions };
				if (selectedSlot !== null && !("proxy" in overrides) && selectedProxy) {
					merged.proxy = deepClone(selectedProxy);
				}
				let context: BrowserContext;
				try {
					context = await this.createContext(this.browser, merged);
				} catch (error) {
					this.creatingCount -= 1;
					this.wakeNext();
					throw error;
				}
				this.creatingCount -= 1;
				if (this.isClosed) {
					await this.safeClose(context);
					throw new Error("ContextPool is closed");
				}
				const entry: PoolEntry = {
					context,
					createdAt: this.nowSeconds(),
					uses: 1,
					dedicated: hasOverrides,
					invalidated: false,
					proxySlot: hasOverrides ? null : selectedSlot,
					proxy: merged.proxy != null ? deepClone(merged.proxy) : null,
				};
				this.createdTotal += 1;
				this.leasesTotal += 1;
				this.active.add(entry);
				return new LeaseImpl(this, entry);
			}

			await this.waitForSlot(effectiveTimeout, deadline);
		}
	}

	/**
	 * Lease an isolated `BrowserContext` for the duration of `fn` and release it
	 * automatically in a `finally` block.
	 */
	async use<T>(
		fn: (context: BrowserContext, lease: PooledContextLease) => Promise<T> | T,
		overrides?: AcquireContextOptions,
	): Promise<T> {
		const lease = await this.acquire(overrides);
		try {
			return await fn(lease.context, lease);
		} finally {
			await lease.release();
		}
	}

	/** Alias of `use()` matching Python's `with pool.acquire() as context:`. */
	withContext<T>(
		fn: (context: BrowserContext, lease: PooledContextLease) => Promise<T> | T,
		overrides?: AcquireContextOptions,
	): Promise<T> {
		return this.use(fn, overrides);
	}

	/** @internal */
	async _releaseEntry(entry: PoolEntry): Promise<void> {
		if (!this.active.delete(entry)) return;

		let reason = this.retirementReason(entry);
		let retire = this.isClosed || reason !== null;
		if (!retire && !(await this.prepareReuse(entry.context))) {
			retire = true;
			reason = "unhealthy";
		}

		const recheck = retire ? reason : this.retirementReason(entry);
		if (!retire && !this.isClosed && recheck === null) {
			this.idle.push(entry);
			this.wakeNext();
			return;
		}

		if (!this.isClosed) {
			this.recordRetirement(recheck ?? reason ?? "recycled");
		}
		try {
			await this.safeClose(entry.context);
		} finally {
			this.wakeNext();
		}
	}

	/** Close all idle and active contexts and reject pending waiters. */
	async close(): Promise<void> {
		this.isClosed = true;
		while (this.waiters.length > 0) {
			const waiter = this.waiters.shift();
			waiter?.reject(new Error("ContextPool is closed"));
		}
		const contexts = [
			...this.idle.map((e) => e.context),
			...Array.from(this.active, (e) => e.context),
		];
		this.idle.length = 0;
		this.active.clear();
		for (const ctx of contexts) {
			await this.safeClose(ctx);
		}
	}
}

if (asyncDispose) {
	(ContextPool.prototype as any)[asyncDispose] = function (this: ContextPool) {
		return this.close();
	};
}

/** Explicit async alias of `ContextPool`, mirroring Python's `AsyncContextPool`. */
export const AsyncContextPool = ContextPool;

// ---- SessionManager / AsyncSessionManager ----------------------------------

export interface SessionManagerOptions {
	profileManager?: ProfileManager;
	profile_manager?: ProfileManager;
	profilesDir?: string;
	profiles_dir?: string;
	maxConcurrent?: number;
	max_concurrent?: number;
	acquireTimeout?: number | null;
	acquire_timeout?: number | null;
	proxies?: readonly ProxyInput[] | null;
	proxyStrategy?: ProxyStrategy;
	proxy_strategy?: ProxyStrategy;
	defaultLaunchOptions?: NewBrowserOptions;
	default_launch_options?: NewBrowserOptions;
	launcher?: (options: NewBrowserOptions) => Promise<BrowserContext>;
	clock?: () => number;
}

export interface OpenProfileOptions extends ProfileLaunchOptions {
	createIfMissing?: boolean;
	create_if_missing?: boolean;
	timeout?: number | null;
	profileOptions?: ProfileCreateOptions;
	profile_options?: ProfileCreateOptions;
}

export interface SessionManagerStats {
	maxConcurrent: number;
	active: number;
	waiting: number;
	totalSessions: number;
	failedSessions: number;
	activeProfiles: string[];
	closed: boolean;
}

export class SessionManager {
	readonly profileManager: ProfileManager;
	readonly maxConcurrent: number;
	readonly acquireTimeout: number | null;
	readonly proxyStrategy: ProxyStrategy;

	private readonly proxies: ProxyInput[];
	private proxyCursor = 0;
	private readonly defaultLaunchOptions: NewBrowserOptions;
	private readonly launcher?: (
		options: NewBrowserOptions,
	) => Promise<BrowserContext>;
	private readonly nowSeconds: () => number;

	private readonly activeProfilesSet = new Set<string>();
	private readonly openContexts = new Set<BrowserContext>();
	private readonly waiters: Waiter[] = [];
	private activeCount = 0;
	private totalSessionsCount = 0;
	private failedSessionsCount = 0;
	private isClosed = false;

	constructor(options: SessionManagerOptions = {}) {
		const maxConcurrent = options.maxConcurrent ?? options.max_concurrent ?? 4;
		if (
			typeof maxConcurrent !== "number" ||
			!Number.isInteger(maxConcurrent) ||
			maxConcurrent < 1
		) {
			throw new ValueError(
				`maxConcurrent must be an integer >= 1, got ${String(maxConcurrent)}`,
			);
		}
		const strategy =
			options.proxyStrategy ?? options.proxy_strategy ?? "sticky";
		if (strategy !== "sticky" && strategy !== "round_robin") {
			throw new ValueError(
				`proxyStrategy must be 'sticky' or 'round_robin', got ${String(strategy)}`,
			);
		}

		this.profileManager =
			options.profileManager ??
			options.profile_manager ??
			new ProfileManager({
				profilesDir: options.profilesDir ?? options.profiles_dir,
			});
		this.maxConcurrent = maxConcurrent;
		this.acquireTimeout = validatePositiveTimeout(
			options.acquireTimeout ?? options.acquire_timeout,
			"acquireTimeout",
		);
		this.proxyStrategy = strategy;
		this.proxies = options.proxies
			? options.proxies.map((p) => deepClone(p))
			: [];
		this.defaultLaunchOptions = {
			...(options.defaultLaunchOptions ?? options.default_launch_options ?? {}),
		};
		this.launcher = options.launcher;
		this.nowSeconds = options.clock ?? (() => performance.now() / 1000);
	}

	get closed(): boolean {
		return this.isClosed;
	}

	stats(): SessionManagerStats {
		return {
			maxConcurrent: this.maxConcurrent,
			active: this.activeCount,
			waiting: this.waiters.length,
			totalSessions: this.totalSessionsCount,
			failedSessions: this.failedSessionsCount,
			activeProfiles: [...this.activeProfilesSet].sort(),
			closed: this.isClosed,
		};
	}

	private pickProxyForProfile(profileId: string): ProxyInput | null {
		if (this.proxies.length === 0) return null;
		if (this.proxyStrategy === "sticky") {
			return deepClone(
				this.proxies[stickyProxyIndex(profileId, this.proxies.length)],
			);
		}
		const proxy = this.proxies[this.proxyCursor % this.proxies.length];
		this.proxyCursor = (this.proxyCursor + 1) % this.proxies.length;
		return deepClone(proxy);
	}

	private wakeNext(): void {
		const next = this.waiters.shift();
		next?.resolve();
	}

	private async acquireSlot(timeoutSec: number | null): Promise<void> {
		const deadline =
			timeoutSec !== null ? this.nowSeconds() + timeoutSec : null;
		for (;;) {
			if (this.isClosed) {
				throw new Error("SessionManager is closed");
			}
			if (this.activeCount < this.maxConcurrent) {
				this.activeCount += 1;
				return;
			}
			await new Promise<void>((resolve, reject) => {
				if (deadline !== null && deadline - this.nowSeconds() <= 0) {
					reject(
						makeTimeoutError(
							`Timed out after ${timeoutSec}s waiting for a session slot (maxConcurrent=${this.maxConcurrent})`,
						),
					);
					return;
				}
				let timer: ReturnType<typeof setTimeout> | null = null;
				const waiter: Waiter = {
					resolve: () => {
						if (timer !== null) clearTimeout(timer);
						resolve();
					},
					reject: (err: Error) => {
						if (timer !== null) clearTimeout(timer);
						reject(err);
					},
				};
				this.waiters.push(waiter);
				if (deadline !== null) {
					const delayMs = Math.max(0, (deadline - this.nowSeconds()) * 1000);
					timer = setTimeout(() => {
						const idx = this.waiters.indexOf(waiter);
						if (idx >= 0) {
							this.waiters.splice(idx, 1);
							reject(
								makeTimeoutError(
									`Timed out after ${timeoutSec}s waiting for a session slot (maxConcurrent=${this.maxConcurrent})`,
								),
							);
						}
					}, delayMs);
				}
			});
		}
	}

	private releaseSlot(profileId: string, context?: BrowserContext): void {
		this.activeCount = Math.max(0, this.activeCount - 1);
		this.activeProfilesSet.delete(profileId);
		if (context) this.openContexts.delete(context);
		this.wakeNext();
	}

	/**
	 * Acquire a concurrency slot and launch `profileId` as a persistent context.
	 * Closing the returned context releases both the profile lock and the slot.
	 */
	async openProfile(
		profileId: string,
		options: OpenProfileOptions = {},
	): Promise<BrowserContext> {
		const {
			createIfMissing,
			create_if_missing,
			timeout,
			profileOptions,
			profile_options,
			launcher,
			...launchOverrides
		} = options;
		const effectiveCreate = createIfMissing ?? create_if_missing ?? true;
		const effectiveTimeout =
			"timeout" in options
				? validatePositiveTimeout(timeout, "timeout")
				: this.acquireTimeout;

		await this.acquireSlot(effectiveTimeout);
		let slotReleased = false;
		const releaseOnce = (ctx?: BrowserContext) => {
			if (slotReleased) return;
			slotReleased = true;
			this.releaseSlot(profileId, ctx);
		};

		try {
			const profile = effectiveCreate
				? await this.profileManager.getOrCreate(
						profileId,
						profileOptions ?? profile_options ?? {},
					)
				: this.profileManager.get(profileId);
			if (!profile) {
				throw new FileNotFoundError(`Profile '${profileId}' does not exist`);
			}

			const merged: ProfileLaunchOptions = {
				...this.defaultLaunchOptions,
				...launchOverrides,
				launcher: launcher ?? this.launcher,
			};
			if (!("proxy" in merged) && !profile.proxy) {
				const assigned = this.pickProxyForProfile(profileId);
				if (assigned) merged.proxy = assigned;
			}

			this.activeProfilesSet.add(profileId);
			this.totalSessionsCount += 1;

			const context = await profile.launch(merged);
			this.openContexts.add(context);

			const target = context as any;
			const prevClose =
				typeof target.close === "function" ? target.close.bind(target) : null;
			target.close = async (...args: any[]) => {
				try {
					if (prevClose) return await prevClose(...args);
				} finally {
					releaseOnce(context);
				}
			};
			if (typeof target.on === "function") {
				target.on("close", () => releaseOnce(context));
			}
			return context;
		} catch (error) {
			this.failedSessionsCount += 1;
			releaseOnce();
			throw error;
		}
	}

	/** Snake_case alias of `openProfile`. */
	open_profile(
		profileId: string,
		options: OpenProfileOptions = {},
	): Promise<BrowserContext> {
		return this.openProfile(profileId, options);
	}

	/** Open a profile for the duration of `fn`, closing and releasing cleanly. */
	async useProfile<T>(
		profileId: string,
		fn: (context: BrowserContext) => Promise<T> | T,
		options: OpenProfileOptions = {},
	): Promise<T> {
		const context = await this.openProfile(profileId, options);
		try {
			return await fn(context);
		} catch (error) {
			this.failedSessionsCount += 1;
			throw error;
		} finally {
			await context.close();
		}
	}

	/** Snake_case alias of `useProfile`. */
	use_profile<T>(
		profileId: string,
		fn: (context: BrowserContext) => Promise<T> | T,
		options: OpenProfileOptions = {},
	): Promise<T> {
		return this.useProfile(profileId, fn, options);
	}

	/**
	 * Run `workerFn(profileId, context)` across all `profileIds` bounded by
	 * `maxConcurrent`, returning results in input order.
	 */
	async runProfiles<T>(
		profileIds: readonly string[],
		workerFn: (profileId: string, context: BrowserContext) => Promise<T> | T,
		options: OpenProfileOptions = {},
	): Promise<T[]> {
		return Promise.all(
			profileIds.map((pid) =>
				this.useProfile(pid, (ctx) => workerFn(pid, ctx), options),
			),
		);
	}

	/** Snake_case alias of `runProfiles`. */
	run_profiles<T>(
		profileIds: readonly string[],
		workerFn: (profileId: string, context: BrowserContext) => Promise<T> | T,
		options: OpenProfileOptions = {},
	): Promise<T[]> {
		return this.runProfiles(profileIds, workerFn, options);
	}

	/** Close the manager, reject pending waiters, and close active sessions. */
	async close(): Promise<void> {
		this.isClosed = true;
		while (this.waiters.length > 0) {
			const waiter = this.waiters.shift();
			waiter?.reject(new Error("SessionManager is closed"));
		}
		const active = [...this.openContexts];
		this.openContexts.clear();
		for (const ctx of active) {
			try {
				await ctx.close();
			} catch {
				// Ignore teardown errors on already-closed contexts.
			}
		}
	}
}

if (asyncDispose) {
	(SessionManager.prototype as any)[asyncDispose] = function (
		this: SessionManager,
	) {
		return this.close();
	};
}

/** Explicit async alias of `SessionManager`, mirroring Python's `AsyncSessionManager`. */
export const AsyncSessionManager = SessionManager;
