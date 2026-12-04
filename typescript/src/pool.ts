/**
 * Session-multiplexing pool around `NewContext()` (0034).
 * TypeScript twin of `python/src/camouwolf/pool.py`.
 *
 * Multiplexes isolated browser contexts across a single Chromium process so
 * concurrent tasks each receive a distinct C++-enforced device identity
 * (headers, Client Hints, WebGL/WebGPU, fonts, timezone, locale, WebRTC, and
 * proxy) at ~10x lower RAM than launching separate browser processes.
 */

import type { Browser, BrowserContext } from "playwright-core";
import { ValueError } from "./pycompat.js";
import { NewContext, type NewContextOptions } from "./sync_api.js";

export interface ContextPoolOptions {
	/** Maximum number of concurrent browser contexts held by the pool (default: 4). */
	maxSize?: number;
	/** Snake_case alias of `maxSize`. */
	max_size?: number;
	/** Retire and rotate a context after this many leases (`null`/`undefined` disables). */
	maxUses?: number | null;
	/** Snake_case alias of `maxUses`. */
	max_uses?: number | null;
	/** Retire and rotate a context once its age in seconds reaches this threshold. */
	maxAgeSeconds?: number | null;
	/** Snake_case alias of `maxAgeSeconds`. */
	max_age_seconds?: number | null;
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

export interface ContextPoolStats {
	maxSize: number;
	size: number;
	idle: number;
	inUse: number;
	creating: number;
	totalCreated: number;
	totalRotated: number;
	closed: boolean;
}

interface PoolEntry {
	context: BrowserContext;
	createdAt: number;
	uses: number;
	dedicated: boolean;
	invalidated: boolean;
}

export interface PooledContextLease {
	readonly context: BrowserContext;
	readonly uses: number;
	readonly createdAt: number;
	invalidate(): void;
	release(): Promise<void>;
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
	readonly maxSize: number;
	readonly maxUses: number | null;
	readonly maxAgeSeconds: number | null;
	readonly closePagesOnRelease: boolean;
	readonly clearCookiesOnRelease: boolean;

	private readonly defaultOptions: NewContextOptions;
	private readonly createContext: (
		browser: Browser,
		options?: NewContextOptions,
	) => Promise<BrowserContext>;
	private readonly nowSeconds: () => number;

	private readonly idle: PoolEntry[] = [];
	private readonly active = new Set<PoolEntry>();
	private readonly waiters: Array<{
		resolve: () => void;
		reject: (err: Error) => void;
	}> = [];
	private creatingCount = 0;
	private isClosed = false;
	private createdTotal = 0;
	private rotatedTotal = 0;

	constructor(
		readonly browser: Browser,
		options: ContextPoolOptions = {},
	) {
		const maxSize = options.maxSize ?? options.max_size ?? 4;
		if (
			typeof maxSize !== "number" ||
			!Number.isInteger(maxSize) ||
			maxSize < 1
		) {
			throw new ValueError(
				`maxSize must be an integer >= 1, got ${String(maxSize)}`,
			);
		}
		const rawMaxUses = options.maxUses ?? options.max_uses ?? null;
		if (
			rawMaxUses !== null &&
			(typeof rawMaxUses !== "number" ||
				!Number.isInteger(rawMaxUses) ||
				rawMaxUses < 1)
		) {
			throw new ValueError(
				`maxUses must be an integer >= 1 or null, got ${String(rawMaxUses)}`,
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

		this.maxSize = maxSize;
		this.maxUses = rawMaxUses;
		this.maxAgeSeconds = rawMaxAge;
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

	get size(): number {
		return this.idle.length + this.active.size;
	}

	get totalCreated(): number {
		return this.createdTotal;
	}

	get totalRotated(): number {
		return this.rotatedTotal;
	}

	stats(): ContextPoolStats {
		return {
			maxSize: this.maxSize,
			size: this.size,
			idle: this.idleCount,
			inUse: this.inUseCount,
			creating: this.creatingCount,
			totalCreated: this.createdTotal,
			totalRotated: this.rotatedTotal,
			closed: this.isClosed,
		};
	}

	/** Mark an active `BrowserContext` to be rotated on release. */
	invalidate(context: BrowserContext): void {
		for (const entry of this.active) {
			if (entry.context === context) {
				entry.invalidated = true;
				return;
			}
		}
	}

	private isExpired(entry: PoolEntry): boolean {
		if (
			entry.invalidated ||
			entry.dedicated ||
			isContextClosed(entry.context)
		) {
			return true;
		}
		if (this.maxUses !== null && entry.uses >= this.maxUses) {
			return true;
		}
		if (
			this.maxAgeSeconds !== null &&
			this.nowSeconds() - entry.createdAt >= this.maxAgeSeconds
		) {
			return true;
		}
		return false;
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
			return true;
		} catch {
			return false;
		}
	}

	/**
	 * Acquire a `PooledContextLease` from the pool. Call `await lease.release()`
	 * when done, or prefer `await pool.use(async (context) => { ... })`.
	 */
	async acquire(overrides?: NewContextOptions): Promise<PooledContextLease> {
		const hasOverrides =
			overrides !== undefined && Object.keys(overrides).length > 0;

		for (;;) {
			if (this.isClosed) {
				throw new Error("ContextPool is closed");
			}

			const staleContexts: BrowserContext[] = [];
			let chosen: PoolEntry | null = null;

			if (!hasOverrides) {
				while (this.idle.length > 0) {
					const candidate = this.idle.shift() as PoolEntry;
					if (this.isExpired(candidate)) {
						this.rotatedTotal += 1;
						staleContexts.push(candidate.context);
						continue;
					}
					candidate.uses += 1;
					this.active.add(candidate);
					chosen = candidate;
					break;
				}
			}

			let createNow = false;
			if (!chosen && this.active.size + this.creatingCount < this.maxSize) {
				while (
					this.idle.length + this.active.size + this.creatingCount >=
						this.maxSize &&
					this.idle.length > 0
				) {
					const evicted = this.idle.shift() as PoolEntry;
					this.rotatedTotal += 1;
					staleContexts.push(evicted.context);
				}
				this.creatingCount += 1;
				createNow = true;
			}

			for (const stale of staleContexts) {
				await this.safeClose(stale);
			}

			if (chosen) {
				return new LeaseImpl(this, chosen);
			}

			if (createNow) {
				const merged: NewContextOptions = hasOverrides
					? { ...this.defaultOptions, ...overrides }
					: { ...this.defaultOptions };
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
				};
				this.createdTotal += 1;
				this.active.add(entry);
				return new LeaseImpl(this, entry);
			}

			await new Promise<void>((resolve, reject) => {
				this.waiters.push({ resolve, reject });
			});
		}
	}

	/**
	 * Lease an isolated `BrowserContext` for the duration of `fn` and release it
	 * automatically in a `finally` block.
	 */
	async use<T>(
		fn: (context: BrowserContext, lease: PooledContextLease) => Promise<T> | T,
		overrides?: NewContextOptions,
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
		overrides?: NewContextOptions,
	): Promise<T> {
		return this.use(fn, overrides);
	}

	/** @internal */
	async _releaseEntry(entry: PoolEntry): Promise<void> {
		if (!this.active.delete(entry)) return;

		let retire = this.isClosed || this.isExpired(entry);
		if (!retire && !(await this.prepareReuse(entry.context))) {
			retire = true;
		}

		if (!retire && !this.isClosed && !this.isExpired(entry)) {
			this.idle.push(entry);
			this.wakeNext();
			return;
		}

		if (!this.isClosed) {
			this.rotatedTotal += 1;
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
