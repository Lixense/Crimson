/**
 * Cross-platform, multi-user native OS pointer backend for Crimson.
 *
 * - Precomputes neuromotor trajectories in Node (`./trajectory.js`), platform-agnostic.
 * - Maps viewport CSS coordinates using OS-specific DPI/scale math:
 *     - Windows (`win32`): Per-Monitor DPI v2 physical screen pixels (`SetCursorPos` + `mouse_event`).
 *     - Linux (`linux`): X11 root pixels (`XTest`) or normalized virtual-desktop space (`/dev/uinput` EV_ABS).
 *     - macOS (`darwin` `x64` & `arm64`): Quartz global display points (`CGEvent`), Retina-safe.
 * - Serializes concurrent workers sharing a cursor domain via `CrossProcessCursorLock`
 *   while letting independent sessions / Xvfb displays / seats run in parallel.
 */

import {
	disposeSharedLinuxHelpers,
	getSharedLinuxHelper,
	isLinuxHelperAvailable,
	type LinuxMechanismSetting,
	selectLinuxCapability,
} from "./linux_helper.js";
import {
	disposeSharedMacOSHelper,
	getSharedMacOSHelper,
	isMacOSHelperAvailable,
	MACOS_TCC_SETUP_HINT,
} from "./macos_helper.js";
import type {
	NativeExecuteSample,
	NativePointerTransport,
	NativeWindowRect,
	PointerInjectionMechanism,
} from "./ndjson_helper.js";
import {
	CrossProcessCursorLock,
	type CursorLockLease,
	computeCursorDomainId,
	parseLockTimeoutMs,
	resolveUserSessionIdentity,
} from "./session_lock.js";
import {
	generatePointerTrajectory,
	type MouseButton,
	normalizeVirtualDesktopCoord,
	type Point2D,
	type TargetBox,
	type TrajectoryMetrics,
	type VirtualDesktopBounds,
} from "./trajectory.js";
import {
	disposeSharedWin32Helper,
	getSharedWin32Helper,
	isWin32HelperAvailable,
} from "./win32_helper.js";

export const POINTER_BACKEND_ENV = "CRIMSON_POINTER_BACKEND";

export type PointerBackendSetting = "native" | "driver" | "auto";
export type ResolvedPointerBackend = "native" | "driver";
export type CursorRestorePolicy =
	| "none"
	| "restore_after_action"
	| "restore_on_close";
export type PointerLockMode = "auto" | "always" | "none";

export interface ResolvePointerBackendOptions {
	backend?: PointerBackendSetting;
	env?: NodeJS.ProcessEnv;
	platform?: NodeJS.Platform;
	nativeAvailable?: boolean;
}

export interface ViewportWindowMetrics {
	screenX: number;
	screenY: number;
	outerWidth: number;
	outerHeight: number;
	innerWidth: number;
	innerHeight: number;
	devicePixelRatio: number;
	screenWidth?: number;
	screenHeight?: number;
	/** Target OS coordinate model (`"win32"` physical pixels, `"darwin"` Quartz points, `"linux"` X11/Wayland). */
	platform?: NodeJS.Platform;
	/** macOS Retina backing scale factor (`1.0` or `2.0`), informational. */
	backingScaleFactor?: number;
	/** Client area in native OS coordinates (physical pixels on Win32/X11, Quartz points on macOS). */
	clientRect?: NativeWindowRect;
	/** Outer window rect in native OS coordinates (physical pixels on Win32/X11, Quartz points on macOS). */
	windowRect?: NativeWindowRect;
}

export interface NativePointerCapability {
	platform: NodeJS.Platform;
	arch: string;
	nativeAvailable: boolean;
	mechanism: PointerInjectionMechanism;
	reason: string;
	cursorDomainId: string;
	sessionId?: string | number;
	desktopName?: string;
	backingScaleFactor?: number;
}

export interface ProbeNativeCapabilityOptions {
	env?: NodeJS.ProcessEnv;
	platform?: NodeJS.Platform;
	arch?: string;
	linuxMechanism?: LinuxMechanismSetting;
	uinputPath?: string;
	transport?: NativePointerTransport;
}

export interface LocatorLike {
	boundingBox(options?: { timeout?: number }): Promise<TargetBox | null>;
	scrollIntoViewIfNeeded?(options?: { timeout?: number }): Promise<void>;
}

export interface PageLike {
	evaluate<R = any>(
		fn: string | ((...args: any[]) => R),
		arg?: any,
	): Promise<R>;
	locator(selector: string): LocatorLike & { first?: () => LocatorLike };
	mouse: {
		move(x: number, y: number, options?: Record<string, any>): Promise<void>;
		down(options?: {
			button?: MouseButton;
			clickCount?: number;
		}): Promise<void>;
		up(options?: { button?: MouseButton; clickCount?: number }): Promise<void>;
	};
	bringToFront?(): Promise<void>;
	title?(): Promise<string>;
	once?(event: string, listener: (...args: any[]) => void): void;
	context?(): {
		browser?(): {
			process?(): { pid?: number } | null;
		} | null;
	} | null;
}

export interface NativePointerOptions {
	/**
	 * Backend mode. When omitted: honors `realMouse`, then `CRIMSON_POINTER_BACKEND`
	 * if set, otherwise defaults to `"auto"` (native OS pointer when available,
	 * falling back to driver-side Playwright mouse input).
	 */
	backend?: PointerBackendSetting;
	/**
	 * Shorthand toggle giving callers explicit control over the physical OS mouse:
	 * - `true`: drive the real OS mouse (`backend: "native"`, fails loudly if unavailable)
	 * - `false`: stay inside Playwright's in-page mouse (`backend: "driver"`, never moves the user's cursor)
	 * Ignored if `backend` is explicitly set.
	 */
	realMouse?: boolean;
	/** Policy for restoring the host OS cursor after native pointer actions. */
	cursorRestore?: CursorRestorePolicy;
	/** Whether to activate/focus the browser window before native actions. Defaults to `true`. */
	focusWindow?: boolean;
	/** Explicit browser process ID for foreground window lookup. */
	windowPid?: number;
	/** Explicit window title substring for foreground window lookup. */
	windowTitle?: string;
	/** Default overshoot probability passed to the trajectory generator. */
	overshootProb?: number;
	/** Optional custom RNG seed for deterministic trajectories. */
	seed?: number;
	/** Cross-process cursor lock mode (`"auto"` by default). */
	lockMode?: PointerLockMode;
	/** Timeout in ms waiting for another worker to release the shared OS cursor. */
	lockTimeoutMs?: number;
	/** Optional custom directory root for cross-process cursor lock queues. */
	locksRoot?: string;
	/** Optional Linux mechanism preference (`"auto" | "xtest" | "uinput"`). */
	linuxMechanism?: LinuxMechanismSetting;
	/** Custom transport (primarily for testing). */
	transport?: NativePointerTransport;
	/** Whether `dispose()` should also dispose a custom/owned transport. */
	ownsTransport?: boolean;
	/** Override environment map when resolving `CRIMSON_POINTER_BACKEND`. */
	env?: NodeJS.ProcessEnv;
	/** Override host platform when resolving backend availability. */
	platform?: NodeJS.Platform;
	/** Override host CPU architecture (`x64`, `arm64`, etc.). */
	arch?: string;
	/** Override native availability check (primarily for testing). */
	nativeAvailable?: boolean;
	/** Optional sleep function for driver-side fallback playback and hold floors. */
	sleep?: (ms: number) => Promise<void>;
}

export interface NativeMoveOptions {
	overshootProb?: number;
	seed?: number;
	focusWindow?: boolean;
	lockTimeoutMs?: number;
}

export interface NativeClickOptions extends NativeMoveOptions {
	button?: MouseButton;
	clickCount?: number;
	timeout?: number;
}

export interface NativePointerActionResult {
	backend: ResolvedPointerBackend;
	platform: NodeJS.Platform;
	arch: string;
	mechanism: PointerInjectionMechanism;
	nativeAvailable: boolean;
	nativeReason: string;
	cursorDomainId?: string;
	lockWaitMs?: number;
	/** Final landing point in viewport CSS pixels. */
	endpoint: Point2D;
	/** Final landing point in native OS screen space (`null` in driver mode). */
	screenEndpoint: Point2D | null;
	metrics: TrajectoryMetrics;
	dispatchedSamples: number;
	/** Number of OS input events accepted by the native helper. */
	sentSamples?: number;
	/** Non-zero OS error code if injection failed. */
	win32Error?: number;
	elapsedMs: number;
}

export function parsePointerBackendSetting(
	raw: string | undefined,
): PointerBackendSetting | undefined {
	if (!raw) return undefined;
	const normalized = raw.trim().toLowerCase();
	if (
		normalized === "native" ||
		normalized === "driver" ||
		normalized === "auto"
	) {
		return normalized;
	}
	return undefined;
}

/** Check static native helper availability on `win32`, `linux`, or `darwin`. */
export function isNativePointerPlatformSupported(
	env: NodeJS.ProcessEnv = process.env,
	platform: NodeJS.Platform = process.platform,
): boolean {
	if (platform === "win32") return isWin32HelperAvailable(env, "win32");
	if (platform === "linux") return isLinuxHelperAvailable(env, "linux");
	if (platform === "darwin") return isMacOSHelperAvailable(env, "darwin");
	return false;
}

/**
 * Resolve which pointer backend should run, honoring `CRIMSON_POINTER_BACKEND`
 * (`native | driver | auto`) with driver-side input kept as the default when
 * unset and automatic fallback in `"auto"` mode when native is unavailable.
 */
export function resolvePointerBackend(
	options: ResolvePointerBackendOptions = {},
): ResolvedPointerBackend {
	const env = options.env ?? process.env;
	const platform = options.platform ?? process.platform;
	const setting =
		options.backend ??
		parsePointerBackendSetting(env[POINTER_BACKEND_ENV]) ??
		"driver";

	if (setting === "driver") return "driver";

	const available =
		options.nativeAvailable ?? isNativePointerPlatformSupported(env, platform);
	if (!available) return "driver";

	return "native";
}

function createPlatformSharedTransport(options: {
	platform: NodeJS.Platform;
	arch: string;
	env: NodeJS.ProcessEnv;
	linuxMechanism?: LinuxMechanismSetting;
}): NativePointerTransport {
	if (options.platform === "win32") {
		return getSharedWin32Helper({ env: options.env });
	}
	if (options.platform === "linux") {
		return getSharedLinuxHelper({
			env: options.env,
			platform: "linux",
			arch: options.arch,
			mechanism: options.linuxMechanism,
		});
	}
	if (options.platform === "darwin") {
		return getSharedMacOSHelper({
			env: options.env,
			platform: "darwin",
			arch: options.arch,
		});
	}
	throw new Error(
		`Unsupported platform "${options.platform}" for native OS pointer injection`,
	);
}

/** Dispose all shared native pointer helper processes across platforms. */
export async function disposeAllSharedNativeHelpers(): Promise<void> {
	await Promise.all([
		disposeSharedWin32Helper().catch(() => undefined),
		disposeSharedLinuxHelpers().catch(() => undefined),
		disposeSharedMacOSHelper().catch(() => undefined),
	]);
}

function staticUnavailableCapability(
	options: ProbeNativeCapabilityOptions,
): NativePointerCapability | null {
	const env = options.env ?? process.env;
	const platform = options.platform ?? process.platform;
	const arch = options.arch ?? process.arch;

	if (platform === "win32") {
		if (!isWin32HelperAvailable(env, "win32")) {
			return {
				platform,
				arch,
				nativeAvailable: false,
				mechanism: "win32_user32",
				reason:
					"win32_missing_csc: Windows .NET Framework csc.exe not found under %WINDIR%\\Microsoft.NET\\Framework64\\v4.0.30319",
				cursorDomainId: computeCursorDomainId({
					platform: "win32",
					mechanism: "win32_user32",
					env,
				}),
			};
		}
		return null;
	}

	if (platform === "linux") {
		const cap = selectLinuxCapability({
			env,
			platform: "linux",
			arch,
			mechanism: options.linuxMechanism,
			uinputPath: options.uinputPath,
		});
		if (!cap.available) {
			return {
				platform,
				arch,
				nativeAvailable: false,
				mechanism: cap.mechanism,
				reason: cap.reason,
				cursorDomainId: cap.cursorDomainId,
				desktopName: cap.isWayland ? cap.waylandDisplay : cap.display,
			};
		}
		return null;
	}

	if (platform === "darwin") {
		if (!isMacOSHelperAvailable(env, "darwin")) {
			return {
				platform,
				arch,
				nativeAvailable: false,
				mechanism: "macos_quartz",
				reason:
					"macos_missing_clang: install Xcode Command Line Tools ('xcode-select --install') to compile the Quartz pointer helper",
				cursorDomainId: computeCursorDomainId({
					platform: "darwin",
					mechanism: "macos_quartz",
					env,
				}),
			};
		}
		return null;
	}

	return {
		platform,
		arch,
		nativeAvailable: false,
		mechanism: "none",
		reason: `unsupported_platform: native pointer injection is not implemented for platform "${platform}"`,
		cursorDomainId: computeCursorDomainId({ platform, env }),
	};
}

/**
 * Live capability probe reporting whether native OS pointer injection is
 * available on the current host/session, which mechanism is active, and the
 * exact actionable reason when unavailable (e.g. Win32 non-input desktop,
 * Wayland `/dev/uinput` permissions, or macOS TCC Accessibility denial).
 */
export async function probeNativePointerCapability(
	options: ProbeNativeCapabilityOptions = {},
): Promise<NativePointerCapability> {
	const env = options.env ?? process.env;
	const platform = options.platform ?? process.platform;
	const arch = options.arch ?? process.arch;

	if (!options.transport) {
		const staticFail = staticUnavailableCapability(options);
		if (staticFail) return staticFail;
	}

	const transport =
		options.transport ??
		createPlatformSharedTransport({
			platform,
			arch,
			env,
			linuxMechanism: options.linuxMechanism,
		});

	try {
		const state = await transport.getState();
		const nativeAvailable = state.inputAvailable !== false;
		const defaultMechanism: PointerInjectionMechanism =
			platform === "win32"
				? "win32_user32"
				: platform === "darwin"
					? "macos_quartz"
					: platform === "linux"
						? "linux_xtest"
						: "none";
		const mechanism = state.mechanism ?? defaultMechanism;
		const cursorDomainId =
			state.cursorDomainId ??
			computeCursorDomainId({
				platform,
				mechanism,
				env,
				win32SessionId:
					typeof state.sessionId === "number" ? state.sessionId : undefined,
				win32DesktopName: state.desktopName,
				macosSessionId: state.sessionId,
			});
		const fallbackReason = nativeAvailable
			? `ok (${mechanism})`
			: platform === "darwin"
				? `macos_tcc_accessibility_denied: ${MACOS_TCC_SETUP_HINT}`
				: `${platform}_input_denied (error=${state.nativeError ?? state.win32Error ?? 5})`;

		return {
			platform,
			arch,
			nativeAvailable,
			mechanism,
			reason: state.reason ?? fallbackReason,
			cursorDomainId,
			...(state.sessionId !== undefined ? { sessionId: state.sessionId } : {}),
			...(state.desktopName ? { desktopName: state.desktopName } : {}),
			...(state.backingScaleFactor !== undefined
				? { backingScaleFactor: state.backingScaleFactor }
				: {}),
		};
	} catch (err: any) {
		return {
			platform,
			arch,
			nativeAvailable: false,
			mechanism: "none",
			reason: `helper_probe_failed: ${err?.message ?? String(err)}`,
			cursorDomainId: computeCursorDomainId({ platform, env }),
		};
	}
}

/**
 * Effective OS-coordinate-units-per-CSS-pixel scale for mapping viewport
 * coordinates onto the target OS's native pointer coordinate space:
 * - `win32`: physical screen pixels (`clientRect.width / innerWidth` or `devicePixelRatio`).
 * - `darwin`: Quartz global points (1:1 with CSS pixels at 100% zoom, even on 2x Retina!).
 * - `linux`: X11 root pixels (`clientRect.width / innerWidth` or `devicePixelRatio`) or 1.0 on Wayland uinput.
 */
export function effectiveViewportScale(
	metrics: ViewportWindowMetrics,
	platformOverride?: NodeJS.Platform,
): number {
	const platform = platformOverride ?? metrics.platform ?? "win32";

	if (platform === "darwin") {
		// macOS CGEvent operates in logical Quartz points, NEVER multiplied by Retina 2x DPR.
		if (
			metrics.clientRect &&
			metrics.clientRect.width > 0 &&
			metrics.innerWidth > 0
		) {
			const ratio = metrics.clientRect.width / metrics.innerWidth;
			if (ratio >= 0.5 && ratio <= 4) return ratio;
		}
		if (
			metrics.windowRect &&
			metrics.windowRect.width > 0 &&
			metrics.outerWidth > 0
		) {
			const ratio = metrics.windowRect.width / metrics.outerWidth;
			if (ratio >= 0.5 && ratio <= 4) return ratio;
		}
		return 1;
	}

	const dpr =
		Number.isFinite(metrics.devicePixelRatio) && metrics.devicePixelRatio > 0
			? metrics.devicePixelRatio
			: 1;
	if (
		metrics.clientRect &&
		metrics.clientRect.width > 0 &&
		metrics.clientRect.height > 0 &&
		metrics.innerWidth > 0 &&
		metrics.innerHeight > 0
	) {
		const expectedWidth = metrics.innerWidth * dpr;
		if (Math.abs(metrics.clientRect.width - expectedWidth) <= 32 * dpr) {
			return dpr;
		}
		const ratio = metrics.clientRect.width / metrics.innerWidth;
		if (
			ratio >= 0.75 &&
			ratio <= 4 &&
			metrics.clientRect.height >= metrics.innerHeight * ratio - 8 * ratio
		) {
			return ratio;
		}
	}
	return dpr;
}

/**
 * Compute the native OS origin `(originX, originY)` of viewport `(0, 0)` using
 * per-OS DPI/scale rules (`win32` physical pixels, `darwin` Quartz points, `linux` root pixels).
 */
export function computeViewportOriginPx(
	metrics: ViewportWindowMetrics,
	platformOverride?: NodeJS.Platform,
): Point2D {
	const platform = platformOverride ?? metrics.platform ?? "win32";
	const scale = effectiveViewportScale(metrics, platform);
	const vpWidth = metrics.innerWidth * scale;
	const vpHeight = metrics.innerHeight * scale;

	if (
		metrics.clientRect &&
		metrics.clientRect.width > 0 &&
		metrics.clientRect.height > 0 &&
		vpWidth > 0 &&
		vpHeight > 0 &&
		Math.abs(metrics.clientRect.width - vpWidth) <= 32 * scale &&
		metrics.clientRect.height >= vpHeight - 8 * scale
	) {
		const horizontalInset = Math.max(
			0,
			(metrics.clientRect.width - vpWidth) / 2,
		);
		const topChrome = Math.max(0, metrics.clientRect.height - vpHeight);
		return {
			x: metrics.clientRect.left + horizontalInset,
			y: metrics.clientRect.top + topChrome,
		};
	}

	// macOS CGWindowListCopyWindowInfo supplies outer windowRect in top-left Quartz points.
	if (
		platform === "darwin" &&
		metrics.windowRect &&
		metrics.windowRect.width > 0 &&
		metrics.windowRect.height > 0 &&
		vpWidth > 0 &&
		vpHeight > 0 &&
		metrics.windowRect.height >= vpHeight - 8 * scale
	) {
		const horizontalInset = Math.max(
			0,
			(metrics.windowRect.width - vpWidth) / 2,
		);
		const topChromePts = Math.max(
			0,
			metrics.windowRect.height - vpHeight - horizontalInset,
		);
		return {
			x: metrics.windowRect.left + horizontalInset,
			y: metrics.windowRect.top + topChromePts,
		};
	}

	const borderXDip = Math.max(0, (metrics.outerWidth - metrics.innerWidth) / 2);
	const chromeHeightDip = Math.max(
		0,
		metrics.outerHeight - metrics.innerHeight - borderXDip,
	);

	return {
		x: (metrics.screenX + borderXDip) * scale,
		y: (metrics.screenY + chromeHeightDip) * scale,
	};
}

/** Map a viewport CSS-pixel point to native OS screen coordinates. */
export function viewportToScreen(
	point: Point2D,
	metrics: ViewportWindowMetrics,
	platformOverride?: NodeJS.Platform,
): Point2D {
	const platform = platformOverride ?? metrics.platform ?? "win32";
	const scale = effectiveViewportScale(metrics, platform);
	const origin = computeViewportOriginPx(metrics, platform);
	return {
		x: origin.x + point.x * scale,
		y: origin.y + point.y * scale,
	};
}

/** Map a viewport CSS-pixel bounding box to native OS screen coordinates. */
export function viewportBoxToScreen(
	box: TargetBox,
	metrics: ViewportWindowMetrics,
	platformOverride?: NodeJS.Platform,
): TargetBox {
	const platform = platformOverride ?? metrics.platform ?? "win32";
	const scale = effectiveViewportScale(metrics, platform);
	const topLeft = viewportToScreen({ x: box.x, y: box.y }, metrics, platform);
	return {
		x: topLeft.x,
		y: topLeft.y,
		width: box.width * scale,
		height: box.height * scale,
	};
}

/** Inverse of `viewportToScreen`: native OS screen coordinates to viewport CSS pixels. */
export function screenToViewport(
	point: Point2D,
	metrics: ViewportWindowMetrics,
	platformOverride?: NodeJS.Platform,
): Point2D {
	const platform = platformOverride ?? metrics.platform ?? "win32";
	const scale = effectiveViewportScale(metrics, platform);
	const origin = computeViewportOriginPx(metrics, platform);
	return {
		x: (point.x - origin.x) / scale,
		y: (point.y - origin.y) / scale,
	};
}

function readWindowMetricsInPage(): ViewportWindowMetrics {
	const w = globalThis as unknown as {
		screenX: number;
		screenY: number;
		outerWidth: number;
		outerHeight: number;
		innerWidth: number;
		innerHeight: number;
		devicePixelRatio?: number;
		screen?: { width?: number; height?: number };
	};
	return {
		screenX: Number(w.screenX) || 0,
		screenY: Number(w.screenY) || 0,
		outerWidth: Number(w.outerWidth) || 0,
		outerHeight: Number(w.outerHeight) || 0,
		innerWidth: Number(w.innerWidth) || 0,
		innerHeight: Number(w.innerHeight) || 0,
		devicePixelRatio: Number(w.devicePixelRatio) || 1,
		screenWidth: Number(w.screen?.width) || 0,
		screenHeight: Number(w.screen?.height) || 0,
	};
}

function isTargetBox(value: unknown): value is TargetBox {
	return (
		Boolean(value) &&
		typeof value === "object" &&
		"x" in (value as Record<string, unknown>) &&
		"y" in (value as Record<string, unknown>) &&
		"width" in (value as Record<string, unknown>) &&
		"height" in (value as Record<string, unknown>)
	);
}

function isLocatorLike(value: unknown): value is LocatorLike {
	return (
		Boolean(value) &&
		typeof value === "object" &&
		typeof (value as LocatorLike).boundingBox === "function"
	);
}

const defaultSleep = (ms: number): Promise<void> =>
	new Promise((resolve) => setTimeout(resolve, ms));

export class NativePointer {
	readonly backend: ResolvedPointerBackend;
	readonly cursorRestore: CursorRestorePolicy;
	readonly platform: NodeJS.Platform;
	readonly arch: string;

	private readonly requestedBackend: PointerBackendSetting;
	private readonly env: NodeJS.ProcessEnv;
	private readonly page: PageLike;
	private readonly transport: NativePointerTransport | null;
	private readonly ownsTransport: boolean;
	private readonly focusWindowDefault: boolean;
	private readonly windowPid?: number;
	private readonly windowTitle?: string;
	private readonly defaultOvershootProb?: number;
	private readonly defaultSeed?: number;
	private readonly lockMode: PointerLockMode;
	private readonly lockTimeoutMs: number;
	private readonly locksRoot: string;
	private readonly linuxMechanism?: LinuxMechanismSetting;
	private readonly sleep: (ms: number) => Promise<void>;

	private savedInitialCursor: Point2D | null = null;
	private savedInitialBounds: VirtualDesktopBounds | null = null;
	private driverCursor: Point2D = { x: 0, y: 0 };
	private lastMetrics: TrajectoryMetrics | null = null;
	private cachedDomainId: string | null = null;
	private heldButtonLease: CursorLockLease | null = null;
	private lastMoveCompletedAt = 0;
	private lastDownCompletedAt = 0;
	private disposed = false;

	constructor(page: PageLike, options: NativePointerOptions = {}) {
		this.page = page;
		this.env = options.env ?? process.env;
		this.platform = options.platform ?? process.platform;
		this.arch = options.arch ?? process.arch;
		this.cursorRestore = options.cursorRestore ?? "none";
		this.focusWindowDefault = options.focusWindow ?? true;
		this.windowPid = options.windowPid;
		this.windowTitle = options.windowTitle;
		this.defaultOvershootProb = options.overshootProb;
		this.defaultSeed = options.seed;
		this.lockMode = options.lockMode ?? "auto";
		this.lockTimeoutMs = parseLockTimeoutMs(options.lockTimeoutMs, this.env);
		this.linuxMechanism = options.linuxMechanism;
		this.sleep = options.sleep ?? defaultSleep;

		const sessionIdentity = resolveUserSessionIdentity({
			env: this.env,
			platform: this.platform,
			arch: this.arch,
		});
		this.locksRoot = options.locksRoot ?? sessionIdentity.locksRoot;

		const effectiveSetting: PointerBackendSetting =
			options.backend ??
			(options.realMouse !== undefined
				? options.realMouse
					? "native"
					: "driver"
				: undefined) ??
			parsePointerBackendSetting(this.env[POINTER_BACKEND_ENV]) ??
			"auto";
		this.requestedBackend = effectiveSetting;

		const nativeAvailable =
			options.transport !== undefined
				? true
				: (options.nativeAvailable ??
					isNativePointerPlatformSupported(this.env, this.platform));

		if (effectiveSetting === "native" && !nativeAvailable) {
			const staticCap = staticUnavailableCapability({
				env: this.env,
				platform: this.platform,
				arch: this.arch,
				linuxMechanism: this.linuxMechanism,
			});
			throw new Error(
				`NativePointer: backend "native" requested, but native OS pointer injection is unavailable on ${this.platform}/${this.arch} (${staticCap?.reason ?? "helper unavailable"}).`,
			);
		}

		this.backend = resolvePointerBackend({
			backend: effectiveSetting,
			env: this.env,
			platform: this.platform,
			nativeAvailable,
		});

		if (this.backend === "native") {
			this.transport =
				options.transport ??
				createPlatformSharedTransport({
					platform: this.platform,
					arch: this.arch,
					env: this.env,
					linuxMechanism: this.linuxMechanism,
				});
			this.ownsTransport =
				options.ownsTransport ?? options.transport !== undefined;
		} else {
			this.transport = null;
			this.ownsTransport = false;
		}

		if (
			this.backend === "native" &&
			this.cursorRestore === "restore_on_close" &&
			typeof page.once === "function"
		) {
			page.once("close", () => {
				void this.restoreCursor().catch(() => undefined);
			});
		}
	}

	/** Metrics from the most recent `move()` or `click()` call. */
	getLastMetrics(): TrajectoryMetrics | null {
		return this.lastMetrics;
	}

	/** Probe native pointer capability for this instance's host/session/transport. */
	async probeCapability(): Promise<NativePointerCapability> {
		return probeNativePointerCapability({
			env: this.env,
			platform: this.platform,
			arch: this.arch,
			linuxMechanism: this.linuxMechanism,
			...(this.transport ? { transport: this.transport } : {}),
		});
	}

	private shouldUseCursorLock(): boolean {
		if (this.lockMode === "none") return false;
		if (this.lockMode === "always") return true;
		return this.backend === "native" && this.transport !== null;
	}

	private async resolveWindowQuery(): Promise<{
		pid?: number;
		title?: string;
	}> {
		let pid = this.windowPid;
		if (pid === undefined) {
			try {
				pid = this.page.context?.()?.browser?.()?.process?.()?.pid;
			} catch {
				pid = undefined;
			}
		}

		let title = this.windowTitle;
		if (title === undefined && typeof this.page.title === "function") {
			try {
				const t = await this.page.title();
				if (t) title = t;
			} catch {
				title = undefined;
			}
		}

		return { pid, title };
	}

	private async prepareWindow(
		shouldFocus: boolean,
	): Promise<ViewportWindowMetrics> {
		const rawMetrics = (await this.page.evaluate(readWindowMetricsInPage)) as
			| Partial<ViewportWindowMetrics>
			| undefined;
		const jsMetrics: ViewportWindowMetrics = {
			screenX: Number(rawMetrics?.screenX ?? 0) || 0,
			screenY: Number(rawMetrics?.screenY ?? 0) || 0,
			outerWidth: Number(rawMetrics?.outerWidth ?? 0) || 0,
			outerHeight: Number(rawMetrics?.outerHeight ?? 0) || 0,
			innerWidth: Number(rawMetrics?.innerWidth ?? 0) || 0,
			innerHeight: Number(rawMetrics?.innerHeight ?? 0) || 0,
			devicePixelRatio: Number(rawMetrics?.devicePixelRatio ?? 1) || 1,
			screenWidth: Number(rawMetrics?.screenWidth ?? 0) || 0,
			screenHeight: Number(rawMetrics?.screenHeight ?? 0) || 0,
			platform: this.platform,
		};

		if (this.backend !== "native" || !this.transport) {
			return jsMetrics;
		}

		if (shouldFocus && typeof this.page.bringToFront === "function") {
			try {
				await this.page.bringToFront();
			} catch {
				// Best effort when page is mocked or headless.
			}
		}

		const query = await this.resolveWindowQuery();
		if (query.pid !== undefined || query.title !== undefined) {
			try {
				const winInfo = shouldFocus
					? await this.transport.focusWindow(query)
					: await this.transport.getWindowRect(query);
				if (winInfo.found) {
					return {
						...jsMetrics,
						windowRect: winInfo.rect,
						clientRect: winInfo.clientRect,
						...(winInfo.backingScaleFactor !== undefined
							? { backingScaleFactor: winInfo.backingScaleFactor }
							: {}),
					};
				}
			} catch {
				// Fall back to JS window metrics if OS window lookup fails.
			}
		}

		return jsMetrics;
	}

	private defaultMechanism(): PointerInjectionMechanism {
		if (this.platform === "win32") return "win32_user32";
		if (this.platform === "darwin") return "macos_quartz";
		if (this.platform === "linux") return "linux_xtest";
		return "none";
	}

	private async readCursorAndBounds(): Promise<{
		cursor: Point2D;
		bounds: VirtualDesktopBounds;
		inputAvailable: boolean;
		mechanism: PointerInjectionMechanism;
		reason: string;
		cursorDomainId: string;
		win32Error?: number;
	}> {
		if (!this.transport) {
			throw new Error("Native pointer transport is not active");
		}
		const state = await this.transport.getState();
		const inputAvailable = state.inputAvailable ?? true;
		const mechanism = state.mechanism ?? this.defaultMechanism();
		const cursorDomainId =
			state.cursorDomainId ??
			this.cachedDomainId ??
			computeCursorDomainId({
				platform: this.platform,
				mechanism,
				env: this.env,
				win32SessionId:
					typeof state.sessionId === "number" ? state.sessionId : undefined,
				win32DesktopName: state.desktopName,
				macosSessionId: state.sessionId,
			});
		this.cachedDomainId = cursorDomainId;

		if (inputAvailable && this.savedInitialCursor === null) {
			this.savedInitialCursor = { ...state.cursor };
			this.savedInitialBounds = { ...state.bounds };
		}

		const errCode = state.win32Error ?? state.nativeError;
		const reason =
			state.reason ??
			(inputAvailable
				? `ok (${mechanism})`
				: `${this.platform}_input_denied (error=${errCode ?? 5})`);

		return {
			cursor: state.cursor,
			bounds: state.bounds,
			inputAvailable,
			mechanism,
			reason,
			cursorDomainId,
			win32Error: errCode,
		};
	}

	private async withDomainLock<T>(
		cursorDomainId: string,
		timeoutMs: number | undefined,
		fn: (lease: CursorLockLease | null) => Promise<T>,
	): Promise<T> {
		if (!this.shouldUseCursorLock()) {
			return fn(null);
		}
		if (this.heldButtonLease) {
			this.heldButtonLease.refresh();
			return fn(this.heldButtonLease);
		}
		const lock = new CrossProcessCursorLock({
			cursorDomainId,
			locksRoot: this.locksRoot,
		});
		return lock.withLock((lease) => fn(lease), {
			timeoutMs: timeoutMs ?? this.lockTimeoutMs,
		});
	}

	async getCursorPos(): Promise<Point2D> {
		if (this.backend === "native" && this.transport) {
			const state = await this.transport.getState();
			return state.cursor;
		}
		return { ...this.driverCursor };
	}

	async restoreCursor(): Promise<Point2D | null> {
		if (
			this.backend !== "native" ||
			!this.transport ||
			!this.savedInitialCursor
		) {
			return null;
		}
		const target = this.savedInitialCursor;
		const bounds =
			this.savedInitialBounds ?? (await this.transport.getState()).bounds;
		const normalized = normalizeVirtualDesktopCoord(target.x, target.y, bounds);
		const res = await this.transport.setCursorPos(
			target.x,
			target.y,
			normalized,
		);
		return res.cursor;
	}

	async down(button: MouseButton = "left"): Promise<void> {
		if (this.backend === "native" && this.transport) {
			const preState = await this.readCursorAndBounds();
			if (!preState.inputAvailable) {
				if (this.requestedBackend === "native") {
					throw new Error(
						`NativePointer.down: desktop denied OS cursor access (${preState.reason}, error=${preState.win32Error ?? 5})`,
					);
				}
				await this.page.mouse.down({ button });
				this.lastDownCompletedAt = performance.now();
				return;
			}
			if (this.shouldUseCursorLock() && !this.heldButtonLease) {
				const lock = new CrossProcessCursorLock({
					cursorDomainId: preState.cursorDomainId,
					locksRoot: this.locksRoot,
				});
				this.heldButtonLease = await lock.acquire({
					timeoutMs: this.lockTimeoutMs,
				});
			}
			try {
				const sinceMove = performance.now() - this.lastMoveCompletedAt;
				if (this.lastMoveCompletedAt > 0 && sinceMove >= 0 && sinceMove < 85) {
					await this.sleep(Math.round(95 - sinceMove));
				}
				await this.transport.sendButton("down", button);
				this.lastDownCompletedAt = performance.now();
			} catch (err) {
				if (this.heldButtonLease) {
					const lease = this.heldButtonLease;
					this.heldButtonLease = null;
					await lease.release().catch(() => undefined);
				}
				throw err;
			}
			return;
		}
		await this.page.mouse.down({ button });
		this.lastDownCompletedAt = performance.now();
	}

	async up(button: MouseButton = "left"): Promise<void> {
		if (this.backend === "native" && this.transport) {
			try {
				const state = await this.readCursorAndBounds();
				if (!state.inputAvailable) {
					if (this.requestedBackend === "native") {
						throw new Error(
							`NativePointer.up: desktop denied OS cursor access (${state.reason}, error=${state.win32Error ?? 5})`,
						);
					}
					await this.page.mouse.up({ button });
					return;
				}
				const sinceDown = performance.now() - this.lastDownCompletedAt;
				if (this.lastDownCompletedAt > 0 && sinceDown >= 0 && sinceDown < 55) {
					await this.sleep(Math.round(70 - sinceDown));
				}
				await this.transport.sendButton("up", button);
			} finally {
				if (this.heldButtonLease) {
					const lease = this.heldButtonLease;
					this.heldButtonLease = null;
					await lease.release().catch(() => undefined);
				}
			}
			return;
		}
		await this.page.mouse.up({ button });
	}

	async move(
		x: number,
		y: number,
		opts: NativeMoveOptions = {},
	): Promise<NativePointerActionResult> {
		return this.executeMoveOrClick({ x, y }, false, opts);
	}

	async click(
		selectorOrPoint: string | Point2D | TargetBox | LocatorLike,
		opts: NativeClickOptions = {},
	): Promise<NativePointerActionResult> {
		let target: Point2D | TargetBox;

		if (typeof selectorOrPoint === "string") {
			const rawLocator = this.page.locator(selectorOrPoint);
			const locator =
				typeof rawLocator.first === "function"
					? rawLocator.first()
					: rawLocator;
			target = await this.resolveLocatorBox(
				locator,
				selectorOrPoint,
				opts.timeout,
			);
		} else if (isLocatorLike(selectorOrPoint)) {
			target = await this.resolveLocatorBox(
				selectorOrPoint,
				"locator",
				opts.timeout,
			);
		} else if (isTargetBox(selectorOrPoint)) {
			target = selectorOrPoint;
		} else {
			target = selectorOrPoint;
		}

		return this.executeMoveOrClick(target, true, opts);
	}

	private async resolveLocatorBox(
		locator: LocatorLike,
		label: string,
		timeout?: number,
	): Promise<TargetBox> {
		// Check boundingBox first before scrolling: calling wrapped `locator.scrollIntoViewIfNeeded()`
		// unconditionally on a humanized Crimson page triggers myuri's `intoView`, which injects
		// CDP `mouseMoved` / `mouseWheel` events when an element sits near the 15% scroll pad.
		let box = await locator.boundingBox(
			timeout !== undefined ? { timeout } : undefined,
		);
		let needsScroll = !box || box.width <= 0 || box.height <= 0;
		if (!needsScroll && box) {
			try {
				const vp = (await this.page.evaluate(readWindowMetricsInPage)) as
					| Partial<ViewportWindowMetrics>
					| undefined;
				const vw = Number(vp?.innerWidth ?? 0) || 0;
				const vh = Number(vp?.innerHeight ?? 0) || 0;
				if (vw > 0 && vh > 0) {
					needsScroll =
						box.x + box.width <= 0 ||
						box.y + box.height <= 0 ||
						box.x >= vw ||
						box.y >= vh;
				}
			} catch {
				// Keep existing box if viewport read is mocked.
			}
		}
		if (needsScroll && typeof locator.scrollIntoViewIfNeeded === "function") {
			await locator.scrollIntoViewIfNeeded({
				...(timeout !== undefined ? { timeout } : {}),
				humanConfig: false,
			} as { timeout?: number });
			box = await locator.boundingBox(
				timeout !== undefined ? { timeout } : undefined,
			);
		}
		if (!box || box.width <= 0 || box.height <= 0) {
			throw new Error(
				`NativePointer.click: target "${label}" is not visible or has no bounding box`,
			);
		}
		return box;
	}

	private async executeMoveOrClick(
		viewportTarget: Point2D | TargetBox,
		click: boolean,
		opts: NativeClickOptions,
	): Promise<NativePointerActionResult> {
		const overshootProb = opts.overshootProb ?? this.defaultOvershootProb;
		const seed = opts.seed ?? this.defaultSeed;
		const button = opts.button ?? "left";
		const clickCount = opts.clickCount ?? 1;

		if (this.backend === "native" && this.transport) {
			const probeState = await this.readCursorAndBounds();
			if (!probeState.inputAvailable && this.requestedBackend === "native") {
				throw new Error(
					`NativePointer: desktop denied OS cursor access (${probeState.reason}, win32Error=${probeState.win32Error ?? 5}). Do not mask native failures with a driver fallback.`,
				);
			}

			if (probeState.inputAvailable) {
				return this.withDomainLock(
					probeState.cursorDomainId,
					opts.lockTimeoutMs,
					async (lease) => {
						const metrics = await this.prepareWindow(
							opts.focusWindow ?? this.focusWindowDefault,
						);
						const state = await this.readCursorAndBounds();
						if (!state.inputAvailable) {
							throw new Error(
								`NativePointer: OS desktop lost cursor access during lock (${state.reason})`,
							);
						}

						// On Wayland uinput where X11 bounds aren't queried, refine virtual desktop
						// bounds from the compositor's reported screen dimensions if present.
						const effectiveBounds: VirtualDesktopBounds =
							state.mechanism === "linux_uinput" &&
							metrics.screenWidth &&
							metrics.screenHeight &&
							metrics.screenWidth > 0 &&
							metrics.screenHeight > 0
								? {
										left: 0,
										top: 0,
										width: metrics.screenWidth,
										height: metrics.screenHeight,
									}
								: state.bounds;

						const mappingPlatform: NodeJS.Platform =
							state.mechanism === "linux_uinput" ? "darwin" : this.platform;
						const preActionCursor = { ...state.cursor };

						const screenTarget: Point2D | TargetBox = isTargetBox(
							viewportTarget,
						)
							? viewportBoxToScreen(viewportTarget, metrics, mappingPlatform)
							: viewportToScreen(viewportTarget, metrics, mappingPlatform);

						const generated = generatePointerTrajectory({
							start: state.cursor,
							target: screenTarget,
							click,
							button,
							clickCount,
							overshootProb,
							seed,
							bounds: effectiveBounds,
						});

						const encodedSamples: NativeExecuteSample[] = generated.samples.map(
							(sample) => {
								const { nx, ny } = normalizeVirtualDesktopCoord(
									sample.x,
									sample.y,
									effectiveBounds,
								);
								return {
									x: Math.round(sample.x),
									y: Math.round(sample.y),
									nx,
									ny,
									tMs: sample.tMs,
									action: sample.action,
									...(sample.button ? { button: sample.button } : {}),
									...(clickCount > 1 ? { clickCount } : {}),
								};
							},
						);

						const execResult = await (
							this.transport as NativePointerTransport
						).executeTrajectory(encodedSamples);

						if (
							this.requestedBackend === "native" &&
							((execResult.sentCount ?? execResult.dispatched) === 0 ||
								Boolean(execResult.lastError))
						) {
							throw new Error(
								`NativePointer: native dispatch failed on ${this.platform}/${this.arch} (${state.mechanism}, sent=${execResult.sentCount ?? 0}/${execResult.dispatched}, error=${execResult.lastError ?? 0})`,
							);
						}

						if (this.cursorRestore === "restore_after_action") {
							const restoreNorm = normalizeVirtualDesktopCoord(
								preActionCursor.x,
								preActionCursor.y,
								effectiveBounds,
							);
							await (this.transport as NativePointerTransport).setCursorPos(
								preActionCursor.x,
								preActionCursor.y,
								restoreNorm,
							);
						}

						const viewportEndpoint = screenToViewport(
							generated.endpoint,
							metrics,
							mappingPlatform,
						);
						this.driverCursor = viewportEndpoint;
						this.lastMetrics = generated.metrics;
						if (!click) {
							this.lastMoveCompletedAt = performance.now();
						}

						return {
							backend: "native",
							platform: this.platform,
							arch: this.arch,
							mechanism: execResult.mechanism ?? state.mechanism,
							nativeAvailable: true,
							nativeReason: state.reason,
							cursorDomainId: state.cursorDomainId,
							lockWaitMs: lease?.waitMs ?? 0,
							endpoint: viewportEndpoint,
							screenEndpoint: generated.endpoint,
							metrics: generated.metrics,
							dispatchedSamples: execResult.dispatched,
							sentSamples: execResult.sentCount ?? execResult.dispatched,
							...(execResult.lastError
								? { win32Error: execResult.lastError }
								: {}),
							elapsedMs: execResult.elapsedMs,
						};
					},
				);
			}
		}

		// Driver-side fallback through Playwright mouse API (only when backend is "driver" or "auto").
		const fallbackReason =
			this.backend === "driver"
				? "driver_selected"
				: "auto_fallback_native_unavailable";
		const generated = generatePointerTrajectory({
			start: this.driverCursor,
			target: viewportTarget,
			click,
			button,
			clickCount,
			overshootProb,
			seed,
		});

		const startedAt = performance.now();
		let prevT = 0;
		let completedClicks = 0;

		for (let i = 0; i < generated.samples.length; i++) {
			const sample = generated.samples[i];
			const dt = i === 0 ? sample.tMs : sample.tMs - prevT;
			prevT = sample.tMs;
			if (dt > 0) {
				await this.sleep(dt);
			}

			if (sample.action === "move") {
				await this.page.mouse.move(sample.x, sample.y);
				this.driverCursor = { x: sample.x, y: sample.y };
			} else if (sample.action === "down") {
				const cc = completedClicks + 1;
				await this.page.mouse.down({
					button: sample.button ?? button,
					clickCount: cc,
				});
			} else if (sample.action === "up") {
				completedClicks += 1;
				await this.page.mouse.up({
					button: sample.button ?? button,
					clickCount: completedClicks,
				});
			}
		}

		this.driverCursor = { ...generated.endpoint };
		this.lastMetrics = generated.metrics;

		return {
			backend: "driver",
			platform: this.platform,
			arch: this.arch,
			mechanism: "none",
			nativeAvailable: false,
			nativeReason: fallbackReason,
			endpoint: { ...generated.endpoint },
			screenEndpoint: null,
			metrics: generated.metrics,
			dispatchedSamples: generated.samples.length,
			elapsedMs: Number((performance.now() - startedAt).toFixed(3)),
		};
	}

	async dispose(): Promise<void> {
		if (this.disposed) return;
		this.disposed = true;

		if (this.heldButtonLease) {
			const lease = this.heldButtonLease;
			this.heldButtonLease = null;
			await lease.release().catch(() => undefined);
		}

		if (this.cursorRestore === "restore_on_close") {
			await this.restoreCursor().catch(() => undefined);
		}

		if (this.ownsTransport && this.transport) {
			await this.transport.dispose();
		}
	}
}

/** Create a cross-platform `NativePointer` controller attached to a Playwright `page`. */
export function createNativePointer(
	page: PageLike,
	options?: NativePointerOptions,
): NativePointer {
	return new NativePointer(page, options);
}
