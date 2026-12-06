/**
 * Shared persistent NDJSON child-process transport and cross-platform types
 * used by the Windows (`Win32PointerHelper`), Linux (`LinuxPointerHelper`),
 * and macOS (`MacOSPointerHelper`) native pointer helpers.
 */

import { type ChildProcessWithoutNullStreams, spawn } from "node:child_process";
import * as readline from "node:readline";
import { registerHelperProcess, sweepOrphanedHelpers } from "./session_lock.js";
import type {
	MouseButton,
	Point2D,
	PointerActionKind,
	VirtualDesktopBounds,
} from "./trajectory.js";

export type PointerInjectionMechanism =
	| "win32_user32"
	| "linux_xtest"
	| "linux_uinput"
	| "macos_quartz"
	| "none";

export interface NativeWindowRect {
	left: number;
	top: number;
	width: number;
	height: number;
}

export interface NativeWindowInfo {
	found: boolean;
	focused: boolean;
	pid?: number;
	title?: string;
	rect?: NativeWindowRect;
	clientRect?: NativeWindowRect;
	backingScaleFactor?: number;
}

export interface NativePointerState {
	cursor: Point2D;
	bounds: VirtualDesktopBounds;
	inputAvailable?: boolean;
	reason?: string;
	mechanism?: PointerInjectionMechanism;
	cursorDomainId?: string;
	sessionId?: string | number;
	desktopName?: string;
	backingScaleFactor?: number;
	win32Error?: number;
	nativeError?: number;
}

export interface NativeExecuteSample {
	/** Exact native OS coordinate (physical pixels on Win32/X11, Quartz points on macOS). */
	x?: number;
	y?: number;
	/** Normalized 0..65535 virtual-desktop coordinates (used by Linux /dev/uinput EV_ABS and fallback). */
	nx: number;
	ny: number;
	tMs: number;
	action: PointerActionKind;
	button?: MouseButton;
	clickCount?: number;
}

export interface NativeExecuteResult {
	dispatched: number;
	sentCount?: number;
	skippedDuplicateMoves?: number;
	lastError?: number;
	elapsedMs: number;
	cursor: Point2D;
	mechanism?: PointerInjectionMechanism;
}

export interface WindowLookupQuery {
	pid?: number;
	title?: string;
}

/**
 * Low-level OS pointer transport implemented by `Win32PointerHelper`,
 * `LinuxPointerHelper`, and `MacOSPointerHelper`.
 */
export interface NativePointerTransport {
	getState(): Promise<NativePointerState>;
	executeTrajectory(
		samples: NativeExecuteSample[],
	): Promise<NativeExecuteResult>;
	sendButton(
		action: "down" | "up",
		button: MouseButton,
	): Promise<{ cursor: Point2D }>;
	setCursorPos(
		x: number,
		y: number,
		normalized?: { nx: number; ny: number },
	): Promise<{ cursor: Point2D }>;
	focusWindow(query: WindowLookupQuery): Promise<NativeWindowInfo>;
	getWindowRect(query: WindowLookupQuery): Promise<NativeWindowInfo>;
	dispose(): Promise<void>;
}

interface PendingRequest {
	resolve: (value: Record<string, any>) => void;
	reject: (error: Error) => void;
}

const activeHelpers = new Set<PersistentNdjsonHelper>();
let exitHookRegistered = false;

function registerExitHook(): void {
	if (exitHookRegistered) return;
	exitHookRegistered = true;
	process.once("exit", () => {
		for (const helper of activeHelpers) {
			helper.killSync();
		}
		activeHelpers.clear();
	});
}

export interface PersistentNdjsonHelperConfig {
	label: string;
	resolveExecutable: () => {
		exePath: string;
		args?: string[];
		env?: NodeJS.ProcessEnv;
		helpersDir?: string;
	};
}

/**
 * Resident child-process client speaking single-line NDJSON (`{ id, op, ... }`)
 * over stdin/stdout so an entire trajectory dispatches in one IPC round-trip.
 */
export class PersistentNdjsonHelper {
	private child: ChildProcessWithoutNullStreams | null = null;
	private rl: readline.Interface | null = null;
	private unregisterLease: (() => void) | null = null;
	private nextId = 1;
	private readonly pending = new Map<number, PendingRequest>();
	private readonly config: PersistentNdjsonHelperConfig;
	private stderrChunks: string[] = [];
	private spawnCount = 0;

	constructor(config: PersistentNdjsonHelperConfig) {
		this.config = config;
	}

	getSpawnCount(): number {
		return this.spawnCount;
	}

	private ensureStarted(): ChildProcessWithoutNullStreams {
		if (this.child && !this.child.killed && this.child.exitCode === null) {
			return this.child;
		}

		const {
			exePath,
			args = [],
			env,
			helpersDir,
		} = this.config.resolveExecutable();
		if (helpersDir) {
			sweepOrphanedHelpers(helpersDir);
		}

		const child = spawn(exePath, args, {
			stdio: ["pipe", "pipe", "pipe"],
			windowsHide: true,
			...(env ? { env } : {}),
		});
		this.spawnCount += 1;
		this.child = child;
		this.stderrChunks = [];
		activeHelpers.add(this);
		registerExitHook();

		if (helpersDir && typeof child.pid === "number" && child.pid > 0) {
			this.unregisterLease = registerHelperProcess({
				helpersDir,
				helperPid: child.pid,
				helperName: this.config.label,
				exePath,
			});
		}

		child.stderr.setEncoding("utf-8");
		child.stderr.on("data", (chunk: string) => {
			this.stderrChunks.push(chunk);
			if (this.stderrChunks.length > 32) this.stderrChunks.shift();
		});

		const rl = readline.createInterface({ input: child.stdout });
		this.rl = rl;
		rl.on("line", (line) => {
			const trimmed = line.trim();
			if (!trimmed) return;
			let msg: Record<string, any>;
			try {
				msg = JSON.parse(trimmed) as Record<string, any>;
			} catch {
				return;
			}
			const id = Number(msg.id);
			const entry = this.pending.get(id);
			if (!entry) return;
			this.pending.delete(id);
			if (msg.ok) {
				entry.resolve(msg);
			} else {
				entry.reject(
					new Error(String(msg.error ?? `${this.config.label} helper error`)),
				);
			}
		});

		const failAll = (reason: string) => {
			for (const [, entry] of this.pending) {
				entry.reject(new Error(reason));
			}
			this.pending.clear();
			this.rl?.close();
			this.rl = null;
			this.child = null;
			this.unregisterLease?.();
			this.unregisterLease = null;
			activeHelpers.delete(this);
		};

		child.once("error", (err) => {
			failAll(`${this.config.label} helper process error: ${err.message}`);
		});
		child.once("exit", (code, signal) => {
			const detail = this.stderrChunks.join("").trim();
			failAll(
				`${this.config.label} helper exited (code=${code}, signal=${signal})${detail ? `: ${detail}` : ""}`,
			);
		});

		return child;
	}

	send(
		payload: Record<string, unknown>,
		timeoutMs = 30_000,
	): Promise<Record<string, any>> {
		const child = this.ensureStarted();
		const id = this.nextId++;
		const line = `${JSON.stringify({ id, ...payload })}\n`;

		return new Promise((resolve, reject) => {
			const timer =
				timeoutMs > 0
					? setTimeout(() => {
							if (!this.pending.delete(id)) return;
							reject(
								new Error(
									`${this.config.label} helper timed out after ${timeoutMs}ms (${String(payload.op)})`,
								),
							);
						}, timeoutMs)
					: undefined;

			this.pending.set(id, {
				resolve: (v) => {
					if (timer) clearTimeout(timer);
					resolve(v);
				},
				reject: (e) => {
					if (timer) clearTimeout(timer);
					reject(e);
				},
			});

			child.stdin.write(line, "utf-8", (err) => {
				if (!err) return;
				if (timer) clearTimeout(timer);
				if (this.pending.delete(id)) {
					reject(
						new Error(
							`Failed writing to ${this.config.label} helper: ${err.message}`,
						),
					);
				}
			});
		});
	}

	killSync(): void {
		const child = this.child;
		this.child = null;
		this.rl?.close();
		this.rl = null;
		this.unregisterLease?.();
		this.unregisterLease = null;
		activeHelpers.delete(this);
		if (child && !child.killed && child.exitCode === null) {
			try {
				child.kill();
			} catch {
				// Process already exited.
			}
		}
	}

	async dispose(): Promise<void> {
		const child = this.child;
		if (!child || child.killed || child.exitCode !== null) {
			this.killSync();
			return;
		}
		try {
			await this.send({ op: "quit" }, 1_500);
		} catch {
			// Fall through to hard kill.
		}
		this.killSync();
	}
}

export function parseNativeWindowInfo(
	res: Record<string, any>,
): NativeWindowInfo {
	const info: NativeWindowInfo = {
		found: Boolean(res.found),
		focused: Boolean(res.focused),
	};
	if (typeof res.pid === "number") info.pid = res.pid;
	if (typeof res.title === "string") info.title = res.title;
	if (
		typeof res.backingScaleFactor === "number" &&
		res.backingScaleFactor > 0
	) {
		info.backingScaleFactor = res.backingScaleFactor;
	}
	if (res.rect && typeof res.rect === "object") {
		info.rect = {
			left: Number(res.rect.left ?? 0),
			top: Number(res.rect.top ?? 0),
			width: Number(res.rect.width ?? 0),
			height: Number(res.rect.height ?? 0),
		};
	}
	if (res.clientRect && typeof res.clientRect === "object") {
		info.clientRect = {
			left: Number(res.clientRect.left ?? 0),
			top: Number(res.clientRect.top ?? 0),
			width: Number(res.clientRect.width ?? 0),
			height: Number(res.clientRect.height ?? 0),
		};
	}
	return info;
}
