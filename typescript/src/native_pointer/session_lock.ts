/**
 * Multi-user / multi-session state isolation, crash-safe cross-process FIFO
 * cursor locking, and orphaned native helper cleanup.
 *
 * Ensures concurrent browser workers sharing an OS cursor domain serialize
 * their trajectories cleanly without interleaving moves or stealing focus,
 * while workers on independent sessions, virtual displays (Xvfb), or seats
 * execute in parallel with zero contention.
 */

import { createHash, randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

export const POINTER_LOCK_TIMEOUT_ENV = "CRIMSON_POINTER_LOCK_TIMEOUT_MS";
export const POINTER_SESSION_ENV = "CRIMSON_POINTER_SESSION";

const DEFAULT_LOCK_TIMEOUT_MS = 30_000;
const DEFAULT_LEASE_DURATION_MS = 15_000;
const DEFAULT_HEARTBEAT_INTERVAL_MS = 2_000;
const INITIALIZING_OWNER_GRACE_MS = 2_000;

let ticketSequence = 0;

export interface UserSessionIdentity {
	/** Stable slug identifying the OS user (e.g. `u1000` or `u-alice`). */
	userSlug: string;
	/** Stable slug identifying the login/display session (e.g. `s1-console`, `x11-_99`). */
	sessionSlug: string;
	/** Per-user root under `os.tmpdir()` (`.../crimson-pointer/<userSlug>`). */
	userRoot: string;
	/** Per-user, per-session root (`.../crimson-pointer/<userSlug>/<sessionSlug>`). */
	sessionRoot: string;
	/** Compiled native helper binary cache directory. */
	binDir: string;
	/** Active helper PID lease directory for orphan sweeping. */
	helpersDir: string;
	/** Per-session lab / diagnostic reports directory. */
	reportsDir: string;
	/** Cross-process cursor domain locks directory (`<userRoot>/locks`). */
	locksRoot: string;
}

export interface ResolveSessionIdentityOptions {
	env?: NodeJS.ProcessEnv;
	platform?: NodeJS.Platform;
	arch?: string;
	baseTmpDir?: string;
	sessionKey?: string;
	win32SessionId?: number;
}

export class PointerLockTimeoutError extends Error {
	readonly cursorDomainId: string;
	readonly timeoutMs: number;
	readonly ownerPid: number | null;
	readonly queueLength: number;

	constructor(details: {
		cursorDomainId: string;
		timeoutMs: number;
		ownerPid?: number | null;
		queueLength?: number;
	}) {
		const ownerPid = details.ownerPid ?? null;
		const queueLength = details.queueLength ?? 0;
		const ownerPart = ownerPid !== null ? `, ownerPid=${ownerPid}` : "";
		super(
			`Timed out after ${details.timeoutMs}ms waiting for native pointer lock on cursor domain "${details.cursorDomainId}" (queueLength=${queueLength}${ownerPart})`,
		);
		this.name = "PointerLockTimeoutError";
		this.cursorDomainId = details.cursorDomainId;
		this.timeoutMs = details.timeoutMs;
		this.ownerPid = ownerPid;
		this.queueLength = queueLength;
	}
}

export function sanitizeSlug(raw: string, maxLen = 40): string {
	const trimmed = raw.trim();
	if (!trimmed) return "default";
	const cleaned = trimmed
		.replace(/[^a-zA-Z0-9._-]+/g, "_")
		.replace(/^_+|_+$/g, "");
	if (!cleaned) {
		return createHash("sha256").update(trimmed).digest("hex").slice(0, 12);
	}
	if (cleaned.length <= maxLen) return cleaned;
	const suffix = createHash("sha256").update(trimmed).digest("hex").slice(0, 8);
	return `${cleaned.slice(0, Math.max(8, maxLen - 9))}-${suffix}`;
}

function ensurePrivateDir(dirPath: string): void {
	fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
}

/**
 * Resolve isolated per-user and per-session directories inside `os.tmpdir()`
 * so binaries, helper PID records, locks, and reports never collide across
 * OS users, RDP sessions, Fast User Switching sessions, or X11/Wayland displays.
 */
export function resolveUserSessionIdentity(
	options: ResolveSessionIdentityOptions = {},
): UserSessionIdentity {
	const env = options.env ?? process.env;
	const platform = options.platform ?? process.platform;
	const baseTmpDir = options.baseTmpDir ?? os.tmpdir();

	const explicitEnv = options.env !== undefined;
	let rawUser = "";
	if (explicitEnv) {
		const envUser =
			platform !== "win32"
				? env.UID || env.USER || env.LOGNAME || env.USERNAME
				: env.USERNAME || env.USER;
		if (envUser) {
			rawUser =
				platform !== "win32" && /^\d+$/.test(envUser)
					? `u${envUser}`
					: `u-${envUser}`;
		}
	}
	if (!rawUser) {
		try {
			const info = os.userInfo();
			if (
				platform !== "win32" &&
				typeof info.uid === "number" &&
				info.uid >= 0
			) {
				rawUser = `u${info.uid}`;
			} else if (info.username) {
				rawUser = `u-${info.username}`;
			}
		} catch {
			// Container or restricted passwd entry fallback.
		}
	}
	if (!rawUser) {
		rawUser =
			env.UID ??
			env.USER ??
			env.LOGNAME ??
			env.USERNAME ??
			`pid-${process.pid}`;
		rawUser = `u-${rawUser}`;
	}
	const userSlug = sanitizeSlug(rawUser.toLowerCase(), 32);

	let rawSession =
		options.sessionKey?.trim() || env[POINTER_SESSION_ENV]?.trim() || "";
	if (!rawSession) {
		if (platform === "win32") {
			const sid =
				options.win32SessionId !== undefined
					? `s${options.win32SessionId}`
					: "";
			const sessionName = env.SESSIONNAME?.trim() || "winsta";
			rawSession = sid ? `${sid}-${sessionName}` : sessionName;
		} else if (platform === "linux") {
			const xdgSession = env.XDG_SESSION_ID?.trim();
			const seat = env.XDG_SEAT?.trim();
			const wl = env.WAYLAND_DISPLAY?.trim();
			const x11 = env.DISPLAY?.trim();
			const parts = [
				xdgSession ? `xdg-${xdgSession}` : "",
				seat ? `seat-${seat}` : "",
				wl ? `wl-${wl}` : "",
				x11 ? `x11-${x11}` : "",
			].filter(Boolean);
			rawSession = parts.length > 0 ? parts.join("_") : "linux-default";
		} else if (platform === "darwin") {
			const secSession = env.SECURITYSESSIONID?.trim();
			rawSession = secSession ? `aqua-${secSession}` : `aqua-${userSlug}`;
		} else {
			rawSession = `${platform}-default`;
		}
	}
	const sessionSlug = sanitizeSlug(rawSession.toLowerCase(), 40);

	const rootBase = path.join(baseTmpDir, "crimson-pointer");
	const userRoot = path.join(rootBase, userSlug);
	const sessionRoot = path.join(userRoot, sessionSlug);
	const binDir = path.join(sessionRoot, "bin");
	const helpersDir = path.join(sessionRoot, "helpers");
	const reportsDir = path.join(sessionRoot, "reports");
	const locksRoot = path.join(userRoot, "locks");

	ensurePrivateDir(userRoot);
	ensurePrivateDir(sessionRoot);
	ensurePrivateDir(binDir);
	ensurePrivateDir(helpersDir);
	ensurePrivateDir(reportsDir);
	ensurePrivateDir(locksRoot);

	return {
		userSlug,
		sessionSlug,
		userRoot,
		sessionRoot,
		binDir,
		helpersDir,
		reportsDir,
		locksRoot,
	};
}

/**
 * Compute the cursor contention domain key for a native pointer transport.
 * Workers with identical `cursorDomainId` share one physical/virtual cursor and
 * serialize through `CrossProcessCursorLock`; workers with distinct keys (e.g.
 * separate Windows RDP sessions or separate Linux Xvfb `DISPLAY`s) run in parallel.
 */
export function computeCursorDomainId(params: {
	platform?: NodeJS.Platform;
	mechanism?: string;
	env?: NodeJS.ProcessEnv;
	win32SessionId?: number;
	win32DesktopName?: string;
	display?: string;
	waylandDisplay?: string;
	seat?: string;
	macosSessionId?: string | number;
}): string {
	const platform = params.platform ?? process.platform;
	const env = params.env ?? process.env;

	if (platform === "win32") {
		const sid = params.win32SessionId ?? 0;
		const desktop = sanitizeSlug(
			(params.win32DesktopName || env.SESSIONNAME || "default").toLowerCase(),
			32,
		);
		return `win32-s${sid}-${desktop}`;
	}

	if (platform === "linux") {
		if (params.mechanism === "linux_uinput") {
			const seat = sanitizeSlug(
				(
					params.seat ||
					env.CRIMSON_UINPUT_SEAT ||
					env.XDG_SEAT ||
					"seat0"
				).toLowerCase(),
				32,
			);
			return `linux-uinput-${seat}`;
		}
		const display = sanitizeSlug(
			(params.display || env.DISPLAY || ":0").toLowerCase(),
			32,
		);
		return `linux-x11-${display}`;
	}

	if (platform === "darwin") {
		const cgSid = sanitizeSlug(
			String(
				params.macosSessionId ?? env.SECURITYSESSIONID ?? "console",
			).toLowerCase(),
			32,
		);
		return `macos-cg-${cgSid}`;
	}

	return `${platform}-default`;
}

/**
 * Cross-platform process liveness check.
 * `process.kill(pid, 0)` throws `ESRCH` when the PID no longer exists, and
 * `EPERM` when the PID is alive under another user account.
 */
export function isProcessAlive(pid: number): boolean {
	if (!Number.isInteger(pid) || pid <= 0) return false;
	if (pid === process.pid) return true;
	try {
		process.kill(pid, 0);
		return true;
	} catch (err: any) {
		if (err && err.code === "EPERM") {
			return true;
		}
		return false;
	}
}

interface LockTicketPayload {
	pid: number;
	token: string;
	createdAtMs: number;
	expiresAtMs: number;
}

interface LockOwnerPayload {
	pid: number;
	token: string;
	cursorDomainId: string;
	acquiredAtMs: number;
	expiresAtMs: number;
}

interface LockHeartbeatPayload {
	pid: number;
	token: string;
	updatedAtMs: number;
	expiresAtMs: number;
}

export interface AcquireCursorLockOptions {
	cursorDomainId: string;
	locksRoot?: string;
	timeoutMs?: number;
	leaseDurationMs?: number;
	heartbeatIntervalMs?: number;
	pollIntervalMs?: number;
	/** Custom liveness probe (primarily for deterministic unit testing). */
	isPidAlive?: (pid: number) => boolean;
}

export interface CursorLockLease {
	readonly cursorDomainId: string;
	readonly token: string;
	readonly waitMs: number;
	readonly staleRecovered: boolean;
	refresh(): void;
	release(): Promise<void>;
}

function safeReadJson<T>(filePath: string): T | null {
	try {
		const raw = fs.readFileSync(filePath, "utf-8");
		if (!raw.trim()) return null;
		return JSON.parse(raw) as T;
	} catch {
		return null;
	}
}

function safeUnlink(filePath: string): void {
	try {
		fs.unlinkSync(filePath);
	} catch {
		// Already removed by owner or reaper.
	}
}

function atomicWriteJson(filePath: string, data: unknown): void {
	const dir = path.dirname(filePath);
	const tmp = path.join(
		dir,
		`.tmp-${process.pid}-${Date.now()}-${randomBytes(4).toString("hex")}`,
	);
	try {
		fs.writeFileSync(tmp, JSON.stringify(data), {
			encoding: "utf-8",
			mode: 0o600,
		});
		fs.renameSync(tmp, filePath);
	} catch (err) {
		safeUnlink(tmp);
		throw err;
	}
}

const sleepMs = (ms: number): Promise<void> =>
	new Promise((resolve) => setTimeout(resolve, ms));

export function parseLockTimeoutMs(
	explicit?: number,
	env: NodeJS.ProcessEnv = process.env,
): number {
	if (explicit !== undefined && Number.isFinite(explicit) && explicit > 0) {
		return Math.floor(explicit);
	}
	const raw = env[POINTER_LOCK_TIMEOUT_ENV]?.trim();
	if (raw) {
		const parsed = Number(raw);
		if (Number.isFinite(parsed) && parsed > 0) {
			return Math.floor(parsed);
		}
	}
	return DEFAULT_LOCK_TIMEOUT_MS;
}

/**
 * Fair FIFO cross-process (and in-process) lock guarding a single OS cursor domain.
 *
 * - Contenders enqueue ordered ticket files in `<domainDir>/tickets/` so wakeups
 *   proceed strictly in arrival order without starvation.
 * - Ownership is established atomically via `O_CREAT | O_EXCL` (`"wx"`) on
 *   `<domainDir>/owner.lock` with periodic heartbeats in `heartbeat-<token>.json`.
 * - Crashed (`SIGKILL`ed) or hung holders are detected via `isProcessAlive(pid)`
 *   and lease expiration, evicted under a `reaper.lck` directory guard, and
 *   recovered automatically without wedging the queue.
 */
export class CrossProcessCursorLock {
	private readonly cursorDomainId: string;
	private readonly domainDir: string;
	private readonly ticketsDir: string;
	private readonly ownerLockPath: string;
	private readonly reaperDirPath: string;
	private readonly isPidAlive: (pid: number) => boolean;

	constructor(options: {
		cursorDomainId: string;
		locksRoot?: string;
		isPidAlive?: (pid: number) => boolean;
	}) {
		this.cursorDomainId = options.cursorDomainId;
		const locksRoot =
			options.locksRoot ?? resolveUserSessionIdentity().locksRoot;
		const domainSlug = sanitizeSlug(options.cursorDomainId, 48);
		this.domainDir = path.join(locksRoot, domainSlug);
		this.ticketsDir = path.join(this.domainDir, "tickets");
		this.ownerLockPath = path.join(this.domainDir, "owner.lock");
		this.reaperDirPath = path.join(this.domainDir, "reaper.lck");
		this.isPidAlive = options.isPidAlive ?? isProcessAlive;

		ensurePrivateDir(this.domainDir);
		ensurePrivateDir(this.ticketsDir);
	}

	private heartbeatPathFor(token: string): string {
		return path.join(this.domainDir, `heartbeat-${token}.json`);
	}

	private inspectOwner(nowMs: number): {
		exists: boolean;
		stale: boolean;
		owner: LockOwnerPayload | null;
	} {
		let stat: fs.Stats;
		try {
			stat = fs.statSync(this.ownerLockPath);
		} catch {
			return { exists: false, stale: false, owner: null };
		}

		const owner = safeReadJson<LockOwnerPayload>(this.ownerLockPath);
		if (!owner?.token || typeof owner.pid !== "number") {
			// Handle the sub-millisecond window right after openSync("wx") before JSON flush.
			const ageMs = nowMs - stat.mtimeMs;
			return {
				exists: true,
				stale: ageMs > INITIALIZING_OWNER_GRACE_MS,
				owner: null,
			};
		}

		if (!this.isPidAlive(owner.pid)) {
			return { exists: true, stale: true, owner };
		}

		let effectiveExpiresAt = owner.expiresAtMs;
		const hb = safeReadJson<LockHeartbeatPayload>(
			this.heartbeatPathFor(owner.token),
		);
		if (hb && hb.token === owner.token && hb.expiresAtMs > effectiveExpiresAt) {
			effectiveExpiresAt = hb.expiresAtMs;
		}

		return {
			exists: true,
			stale: nowMs > effectiveExpiresAt,
			owner,
		};
	}

	private tryEvictStaleOwner(
		expectedToken: string | null,
		nowMs: number,
	): boolean {
		// Serialize stale eviction across processes using an atomic reaper directory.
		try {
			fs.mkdirSync(this.reaperDirPath, { mode: 0o700 });
		} catch {
			try {
				const st = fs.statSync(this.reaperDirPath);
				if (nowMs - st.mtimeMs > 5_000) {
					fs.rmdirSync(this.reaperDirPath);
					fs.mkdirSync(this.reaperDirPath, { mode: 0o700 });
				} else {
					return false;
				}
			} catch {
				return false;
			}
		}

		try {
			const check = this.inspectOwner(Date.now());
			if (!check.exists || !check.stale) {
				return false;
			}
			const currentToken = check.owner?.token ?? null;
			if (currentToken !== expectedToken) {
				return false;
			}
			if (currentToken) {
				safeUnlink(this.heartbeatPathFor(currentToken));
			}
			safeUnlink(this.ownerLockPath);
			return true;
		} finally {
			try {
				fs.rmdirSync(this.reaperDirPath);
			} catch {
				// Ignore.
			}
		}
	}

	private pruneAndListTickets(nowMs: number): string[] {
		let entries: string[];
		try {
			entries = fs.readdirSync(this.ticketsDir);
		} catch {
			ensurePrivateDir(this.ticketsDir);
			return [];
		}

		const valid: string[] = [];
		for (const name of entries) {
			if (!name.endsWith(".ticket.json")) continue;
			const full = path.join(this.ticketsDir, name);
			const payload = safeReadJson<LockTicketPayload>(full);
			if (!payload) {
				try {
					const st = fs.statSync(full);
					if (nowMs - st.mtimeMs > INITIALIZING_OWNER_GRACE_MS) {
						safeUnlink(full);
					} else {
						valid.push(name);
					}
				} catch {
					// Already deleted.
				}
				continue;
			}
			if (nowMs > payload.expiresAtMs || !this.isPidAlive(payload.pid)) {
				safeUnlink(full);
				continue;
			}
			valid.push(name);
		}

		valid.sort();
		return valid;
	}

	async acquire(
		options: Omit<AcquireCursorLockOptions, "cursorDomainId"> = {},
	): Promise<CursorLockLease> {
		const timeoutMs = parseLockTimeoutMs(options.timeoutMs);
		const leaseDurationMs =
			options.leaseDurationMs ?? DEFAULT_LEASE_DURATION_MS;
		const heartbeatIntervalMs =
			options.heartbeatIntervalMs ??
			Math.max(
				50,
				Math.min(
					DEFAULT_HEARTBEAT_INTERVAL_MS,
					Math.floor(leaseDurationMs / 3),
				),
			);
		const basePollMs = options.pollIntervalMs ?? 8;

		const startMs = Date.now();
		const deadlineMs = startMs + timeoutMs;
		const token = `${process.pid}-${startMs}-${randomBytes(6).toString("hex")}`;
		ticketSequence = (ticketSequence + 1) % 1_000_000;
		const ticketFileName = `${String(startMs).padStart(15, "0")}-${String(
			process.pid,
		).padStart(
			8,
			"0",
		)}-${String(ticketSequence).padStart(6, "0")}-${randomBytes(3).toString(
			"hex",
		)}.ticket.json`;
		const ticketPath = path.join(this.ticketsDir, ticketFileName);

		const ticketPayload: LockTicketPayload = {
			pid: process.pid,
			token,
			createdAtMs: startMs,
			expiresAtMs: deadlineMs + leaseDurationMs,
		};
		atomicWriteJson(ticketPath, ticketPayload);

		let staleRecovered = false;
		let lastOwnerPid: number | null = null;
		let lastQueueLen = 1;

		try {
			while (true) {
				const nowMs = Date.now();
				const tickets = this.pruneAndListTickets(nowMs);
				lastQueueLen = tickets.length;

				// Re-create ticket if an external cleanup swept tmpdir mid-wait.
				if (!tickets.includes(ticketFileName)) {
					if (nowMs >= deadlineMs) {
						throw new PointerLockTimeoutError({
							cursorDomainId: this.cursorDomainId,
							timeoutMs,
							ownerPid: lastOwnerPid,
							queueLength: lastQueueLen,
						});
					}
					atomicWriteJson(ticketPath, {
						...ticketPayload,
						expiresAtMs: deadlineMs + leaseDurationMs,
					});
					continue;
				}

				const isHead = tickets[0] === ticketFileName;
				const ownerState = this.inspectOwner(nowMs);
				lastOwnerPid = ownerState.owner?.pid ?? null;

				if (ownerState.exists && ownerState.stale) {
					const evicted = this.tryEvictStaleOwner(
						ownerState.owner?.token ?? null,
						nowMs,
					);
					if (evicted) {
						staleRecovered = true;
					}
				}

				if (isHead) {
					let fd: number | null = null;
					try {
						fd = fs.openSync(
							this.ownerLockPath,
							fs.constants.O_CREAT |
								fs.constants.O_EXCL |
								fs.constants.O_WRONLY,
							0o600,
						);
						const acquiredAtMs = Date.now();
						const ownerPayload: LockOwnerPayload = {
							pid: process.pid,
							token,
							cursorDomainId: this.cursorDomainId,
							acquiredAtMs,
							expiresAtMs: acquiredAtMs + leaseDurationMs,
						};
						fs.writeFileSync(fd, JSON.stringify(ownerPayload), "utf-8");
						fs.closeSync(fd);
						fd = null;

						// Remove our queue ticket immediately so the next contender becomes head.
						safeUnlink(ticketPath);

						let released = false;
						const refresh = () => {
							if (released) return;
							const t = Date.now();
							const hb: LockHeartbeatPayload = {
								pid: process.pid,
								token,
								updatedAtMs: t,
								expiresAtMs: t + leaseDurationMs,
							};
							try {
								atomicWriteJson(this.heartbeatPathFor(token), hb);
							} catch {
								// Ignore if lock dir was torn down on exit.
							}
						};

						const timer = setInterval(refresh, heartbeatIntervalMs);
						if (typeof timer.unref === "function") {
							timer.unref();
						}

						const release = async (): Promise<void> => {
							if (released) return;
							released = true;
							clearInterval(timer);
							safeUnlink(this.heartbeatPathFor(token));
							const current = safeReadJson<LockOwnerPayload>(
								this.ownerLockPath,
							);
							if (!current || current.token === token) {
								safeUnlink(this.ownerLockPath);
							}
						};

						return {
							cursorDomainId: this.cursorDomainId,
							token,
							waitMs: Math.max(0, acquiredAtMs - startMs),
							staleRecovered,
							refresh,
							release,
						};
					} catch (err: any) {
						if (fd !== null) {
							try {
								fs.closeSync(fd);
							} catch {
								// Ignore.
							}
						}
						if (!err || err.code !== "EEXIST") {
							throw err;
						}
					}
				}

				if (Date.now() >= deadlineMs) {
					throw new PointerLockTimeoutError({
						cursorDomainId: this.cursorDomainId,
						timeoutMs,
						ownerPid: lastOwnerPid,
						queueLength: lastQueueLen,
					});
				}

				const jitter = Math.floor(Math.random() * 5);
				const remaining = Math.max(1, deadlineMs - Date.now());
				await sleepMs(Math.min(remaining, basePollMs + jitter));
			}
		} catch (err) {
			safeUnlink(ticketPath);
			throw err;
		}
	}

	async withLock<T>(
		fn: (lease: CursorLockLease) => Promise<T>,
		options: Omit<AcquireCursorLockOptions, "cursorDomainId"> = {},
	): Promise<T> {
		const lease = await this.acquire(options);
		try {
			return await fn(lease);
		} finally {
			await lease.release();
		}
	}
}

export async function withCursorDomainLock<T>(
	options: AcquireCursorLockOptions,
	fn: (lease: CursorLockLease) => Promise<T>,
): Promise<T> {
	const lock = new CrossProcessCursorLock({
		cursorDomainId: options.cursorDomainId,
		locksRoot: options.locksRoot,
		isPidAlive: options.isPidAlive,
	});
	return lock.withLock(fn, options);
}

interface HelperLeaseRecord {
	helperPid: number;
	ownerPid: number;
	helperName: string;
	exePath: string;
	createdAtMs: number;
}

/**
 * Record a spawned native helper process and sweep any orphaned helpers left
 * behind if an earlier worker crashed (`SIGKILL`) without closing stdin cleanly.
 */
export function registerHelperProcess(params: {
	helpersDir: string;
	helperPid: number;
	helperName: string;
	exePath: string;
	ownerPid?: number;
}): () => void {
	ensurePrivateDir(params.helpersDir);
	const recordPath = path.join(
		params.helpersDir,
		`helper-${params.helperPid}.json`,
	);
	const record: HelperLeaseRecord = {
		helperPid: params.helperPid,
		ownerPid: params.ownerPid ?? process.pid,
		helperName: params.helperName,
		exePath: params.exePath,
		createdAtMs: Date.now(),
	};
	try {
		atomicWriteJson(recordPath, record);
	} catch {
		// Best effort.
	}
	return () => {
		safeUnlink(recordPath);
	};
}

export function sweepOrphanedHelpers(
	helpersDir: string,
	isPidAlive: (pid: number) => boolean = isProcessAlive,
): number {
	let entries: string[];
	try {
		entries = fs.readdirSync(helpersDir);
	} catch {
		return 0;
	}

	let swept = 0;
	for (const entry of entries) {
		if (!entry.endsWith(".json")) continue;
		const full = path.join(helpersDir, entry);
		const rec = safeReadJson<HelperLeaseRecord>(full);
		if (!rec || typeof rec.ownerPid !== "number") {
			safeUnlink(full);
			continue;
		}
		if (isPidAlive(rec.ownerPid)) {
			continue;
		}
		if (typeof rec.helperPid === "number" && isPidAlive(rec.helperPid)) {
			try {
				process.kill(rec.helperPid, "SIGTERM");
				swept += 1;
			} catch {
				// Process exited concurrently or PID recycled by another user.
			}
		}
		safeUnlink(full);
	}
	return swept;
}
