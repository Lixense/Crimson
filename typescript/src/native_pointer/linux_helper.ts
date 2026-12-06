/**
 * Persistent native Linux pointer helper (`x64` and `arm64`) supporting two
 * real OS injection mechanisms over one stdin/stdout NDJSON pipe:
 *
 * 1. `linux_xtest` — X11 `XTestFakeMotionEvent` / `XTestFakeButtonEvent` loaded
 *    dynamically via `dlopen("libX11.so.6")` + `dlopen("libXtst.so.6")` (plus
 *    optional `libXinerama.so.1` for multi-screen & negative-origin layouts).
 *    Works on desktop X11 and per-worker `Xvfb` virtual displays without
 *    requiring `-dev` header packages at compile time.
 * 2. `linux_uinput` — Kernel virtual HID pointer via `/dev/uinput` (`EV_ABS`
 *    `0..65535` with `INPUT_PROP_DIRECT` for unaccelerated 1:1 absolute cursor
 *    positioning + `BTN_LEFT`/`BTN_RIGHT`/`BTN_MIDDLE`). Required on Wayland
 *    compositors (where global `XTest` is restricted) and also usable on
 *    headless/multi-seat setups.
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import {
	type NativeExecuteResult,
	type NativeExecuteSample,
	type NativePointerState,
	type NativePointerTransport,
	type NativeWindowInfo,
	PersistentNdjsonHelper,
	type PointerInjectionMechanism,
	parseNativeWindowInfo,
	type WindowLookupQuery,
} from "./ndjson_helper.js";
import {
	computeCursorDomainId,
	resolveUserSessionIdentity,
} from "./session_lock.js";
import type { MouseButton, Point2D } from "./trajectory.js";

export const LINUX_MECHANISM_ENV = "CRIMSON_LINUX_POINTER_MECHANISM";
export const LINUX_UINPUT_PATH_ENV = "CRIMSON_UINPUT_PATH";

export type LinuxMechanismSetting = "auto" | "xtest" | "uinput";

export interface LinuxHelperOptions {
	cacheDir?: string;
	ccPath?: string;
	mechanism?: LinuxMechanismSetting;
	uinputPath?: string;
	env?: NodeJS.ProcessEnv;
	platform?: NodeJS.Platform;
	arch?: string;
}

export interface LinuxCapabilitySelection {
	available: boolean;
	mechanism: PointerInjectionMechanism;
	mode: "xtest" | "uinput" | "none";
	reason: string;
	cursorDomainId: string;
	isWayland: boolean;
	display: string;
	waylandDisplay: string;
	uinputPath: string;
	ccPath: string | null;
}

export function parseLinuxMechanismSetting(
	raw: string | undefined,
): LinuxMechanismSetting {
	const v = raw?.trim().toLowerCase();
	if (v === "xtest" || v === "uinput" || v === "auto") return v;
	return "auto";
}

export function isWaylandEnvironment(
	env: NodeJS.ProcessEnv = process.env,
): boolean {
	if (env.WAYLAND_DISPLAY && env.WAYLAND_DISPLAY.trim().length > 0) {
		return true;
	}
	return (env.XDG_SESSION_TYPE ?? "").trim().toLowerCase() === "wayland";
}

/** Locate a system C compiler (`cc`, `gcc`, or `clang`) on Linux. */
export function findLinuxCompiler(
	env: NodeJS.ProcessEnv = process.env,
	platform: NodeJS.Platform = process.platform,
): string | null {
	if (platform !== "linux") return null;
	const explicit = env.CRIMSON_CC_PATH?.trim() || env.CC?.trim();
	if (explicit && fs.existsSync(explicit)) return explicit;

	const pathDirs = (env.PATH ?? "/usr/local/bin:/usr/bin:/bin")
		.split(path.delimiter)
		.filter(Boolean);
	for (const bin of ["cc", "gcc", "clang"]) {
		for (const dir of pathDirs) {
			const candidate = path.join(dir, bin);
			try {
				fs.accessSync(candidate, fs.constants.X_OK);
				return candidate;
			} catch {
				// Try next.
			}
		}
	}
	return null;
}

function checkUinputAccess(
	uinputPath: string,
	fsImpl: Pick<typeof fs, "existsSync" | "accessSync" | "constants"> = fs,
): { writable: boolean; exists: boolean; errorHint: string } {
	if (!fsImpl.existsSync(uinputPath)) {
		return {
			writable: false,
			exists: false,
			errorHint: `${uinputPath} does not exist (run 'sudo modprobe uinput')`,
		};
	}
	try {
		fsImpl.accessSync(uinputPath, fsImpl.constants.W_OK);
		return { writable: true, exists: true, errorHint: "" };
	} catch {
		return {
			writable: false,
			exists: true,
			errorHint: `${uinputPath} is not writable by current user (add udev rule: KERNEL=="uinput", MODE="0660", GROUP="uinput", OPTIONS+="static_node=uinput" and add user to group 'uinput')`,
		};
	}
}

/**
 * Determine which Linux injection mechanism applies to the active environment,
 * strictly refusing to pretend `XTest` works on Wayland.
 */
export function selectLinuxCapability(
	options: LinuxHelperOptions = {},
	deps?: {
		findCompiler?: (
			env: NodeJS.ProcessEnv,
			platform: NodeJS.Platform,
		) => string | null;
		checkUinput?: (uinputPath: string) => {
			writable: boolean;
			exists: boolean;
			errorHint: string;
		};
	},
): LinuxCapabilitySelection {
	const env = options.env ?? process.env;
	const platform = options.platform ?? process.platform;
	const uinputPath =
		options.uinputPath ?? env[LINUX_UINPUT_PATH_ENV]?.trim() ?? "/dev/uinput";
	const display = env.DISPLAY?.trim() ?? "";
	const waylandDisplay = env.WAYLAND_DISPLAY?.trim() ?? "";
	const isWayland = isWaylandEnvironment(env);
	const requested =
		options.mechanism ?? parseLinuxMechanismSetting(env[LINUX_MECHANISM_ENV]);

	const ccPath =
		options.ccPath ?? (deps?.findCompiler ?? findLinuxCompiler)(env, platform);

	if (platform !== "linux") {
		return {
			available: false,
			mechanism: "none",
			mode: "none",
			reason: `linux_unsupported_platform: host is ${platform}`,
			cursorDomainId: computeCursorDomainId({ platform, env }),
			isWayland,
			display,
			waylandDisplay,
			uinputPath,
			ccPath: null,
		};
	}

	if (!ccPath) {
		return {
			available: false,
			mechanism: "none",
			mode: "none",
			reason:
				"linux_missing_compiler: install gcc or clang (e.g. 'sudo apt-get install -y gcc libc6-dev') to compile the native pointer helper",
			cursorDomainId: computeCursorDomainId({ platform: "linux", env }),
			isWayland,
			display,
			waylandDisplay,
			uinputPath,
			ccPath: null,
		};
	}

	const uinputStatus = (deps?.checkUinput ?? checkUinputAccess)(uinputPath);

	// Wayland compositors isolate XWayland and block global XTest pointer motion.
	if (isWayland) {
		if (requested === "xtest") {
			return {
				available: false,
				mechanism: "none",
				mode: "none",
				reason:
					"wayland_blocks_xtest: global XTest injection does not move the Wayland compositor cursor when WAYLAND_DISPLAY/XDG_SESSION_TYPE=wayland is active. Use CRIMSON_LINUX_POINTER_MECHANISM=uinput (/dev/uinput) or run inside an isolated Xvfb X11 server with WAYLAND_DISPLAY unset.",
				cursorDomainId: computeCursorDomainId({
					platform: "linux",
					mechanism: "linux_uinput",
					env,
				}),
				isWayland,
				display,
				waylandDisplay,
				uinputPath,
				ccPath,
			};
		}

		const domain = computeCursorDomainId({
			platform: "linux",
			mechanism: "linux_uinput",
			env,
		});
		if (!uinputStatus.writable) {
			return {
				available: false,
				mechanism: "linux_uinput",
				mode: "uinput",
				reason: `wayland_uinput_unavailable: ${uinputStatus.errorHint}`,
				cursorDomainId: domain,
				isWayland,
				display,
				waylandDisplay,
				uinputPath,
				ccPath,
			};
		}

		return {
			available: true,
			mechanism: "linux_uinput",
			mode: "uinput",
			reason: `ok (wayland virtual HID via ${uinputPath})`,
			cursorDomainId: domain,
			isWayland,
			display,
			waylandDisplay,
			uinputPath,
			ccPath,
		};
	}

	// Explicit uinput request on X11 or headless DRM/KMS.
	if (requested === "uinput") {
		const domain = computeCursorDomainId({
			platform: "linux",
			mechanism: "linux_uinput",
			env,
		});
		if (!uinputStatus.writable) {
			return {
				available: false,
				mechanism: "linux_uinput",
				mode: "uinput",
				reason: `linux_uinput_unavailable: ${uinputStatus.errorHint}`,
				cursorDomainId: domain,
				isWayland,
				display,
				waylandDisplay,
				uinputPath,
				ccPath,
			};
		}
		return {
			available: true,
			mechanism: "linux_uinput",
			mode: "uinput",
			reason: `ok (linux virtual HID via ${uinputPath})`,
			cursorDomainId: domain,
			isWayland,
			display,
			waylandDisplay,
			uinputPath,
			ccPath,
		};
	}

	// X11 / Xvfb path (`DISPLAY` set and not Wayland).
	if (display) {
		const domain = computeCursorDomainId({
			platform: "linux",
			mechanism: "linux_xtest",
			display,
			env,
		});
		return {
			available: true,
			mechanism: "linux_xtest",
			mode: "xtest",
			reason: `ok (x11 XTest on DISPLAY=${display})`,
			cursorDomainId: domain,
			isWayland,
			display,
			waylandDisplay,
			uinputPath,
			ccPath,
		};
	}

	return {
		available: false,
		mechanism: "none",
		mode: "none",
		reason:
			"linux_no_display: neither DISPLAY nor WAYLAND_DISPLAY is set; start Xvfb (VirtualDisplay / --ozone-platform=x11) for XTest or run a Wayland compositor with /dev/uinput.",
		cursorDomainId: computeCursorDomainId({ platform: "linux", env }),
		isWayland,
		display,
		waylandDisplay,
		uinputPath,
		ccPath,
	};
}

export function isLinuxHelperAvailable(
	env: NodeJS.ProcessEnv = process.env,
	platform: NodeJS.Platform = process.platform,
): boolean {
	return selectLinuxCapability({ env, platform }).available;
}

export function packTrajectorySamples(samples: NativeExecuteSample[]): string {
	const parts: string[] = [];
	for (const s of samples) {
		const px = Math.round(s.x ?? 0);
		const py = Math.round(s.y ?? 0);
		const nx = Math.max(0, Math.min(65535, Math.round(s.nx)));
		const ny = Math.max(0, Math.min(65535, Math.round(s.ny)));
		const act = s.action === "down" ? "d" : s.action === "up" ? "u" : "m";
		const btn = s.button === "right" ? "r" : s.button === "middle" ? "m" : "l";
		const clicks = Math.max(1, Math.round(s.clickCount ?? 1));
		parts.push(
			`${px},${py},${nx},${ny},${s.tMs.toFixed(3)},${act},${btn},${clicks}`,
		);
	}
	return parts.join(";");
}

// Self-contained C11 helper using dlopen for X11/XTest/Xinerama and kernel ioctl for /dev/uinput.
export const LINUX_HELPER_C = `
#define _GNU_SOURCE
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uinput.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

typedef unsigned long XID;
typedef XID Window;
typedef XID Atom;
typedef int Bool;
typedef int Status;
typedef unsigned long Time;
typedef void Display;

typedef struct {
    int x, y;
    int width, height;
    int border_width;
    int depth;
    void *visual;
    Window root;
    int c_class;
    int bit_gravity;
    int win_gravity;
    int backing_store;
    unsigned long backing_planes;
    unsigned long backing_pixel;
    Bool save_under;
    XID colormap;
    Bool map_installed;
    int map_state;
    long all_event_masks;
    long your_event_mask;
    long do_not_propagate_mask;
    Bool override_redirect;
    void *screen;
} X11WinAttrs;

typedef struct {
    int type;
    unsigned long serial;
    Bool send_event;
    Display *display;
    Window window;
    Atom message_type;
    int format;
    union {
        char b[20];
        short s[10];
        long l[5];
    } data;
} X11ClientMessageEvent;

typedef union {
    int type;
    X11ClientMessageEvent xclient;
    long pad[24];
} X11Event;

typedef struct {
    int screen_number;
    short x_org;
    short y_org;
    short width;
    short height;
} XineramaScreenInfo;

typedef int (*XErrorHandlerFn)(Display *, void *);

static struct {
    bool tried;
    bool ok;
    char err[256];
    void *libX11;
    void *libXtst;
    void *libXinerama;
    Display *dpy;
    Display *(*XOpenDisplay)(const char *);
    int (*XCloseDisplay)(Display *);
    int (*XDefaultScreen)(Display *);
    Window (*XRootWindow)(Display *, int);
    int (*XDisplayWidth)(Display *, int);
    int (*XDisplayHeight)(Display *, int);
    int (*XFlush)(Display *);
    int (*XSync)(Display *, Bool);
    Bool (*XQueryPointer)(Display *, Window, Window *, Window *, int *, int *, int *, int *, unsigned int *);
    Status (*XQueryTree)(Display *, Window, Window *, Window *, Window **, unsigned int *);
    Status (*XGetWindowAttributes)(Display *, Window, X11WinAttrs *);
    Bool (*XTranslateCoordinates)(Display *, Window, Window, int, int, int *, int *, Window *);
    Atom (*XInternAtom)(Display *, const char *, Bool);
    int (*XGetWindowProperty)(Display *, Window, Atom, long, long, Bool, Atom, Atom *, int *, unsigned long *, unsigned long *, unsigned char **);
    Status (*XFetchName)(Display *, Window, char **);
    int (*XFree)(void *);
    int (*XRaiseWindow)(Display *, Window);
    int (*XSetInputFocus)(Display *, Window, int, Time);
    int (*XGetInputFocus)(Display *, Window *, int *);
    Status (*XSendEvent)(Display *, Window, Bool, long, X11Event *);
    XErrorHandlerFn (*XSetErrorHandler)(XErrorHandlerFn);
    Bool (*XTestQueryExtension)(Display *, int *, int *, int *, int *);
    int (*XTestFakeMotionEvent)(Display *, int, int, int, unsigned long);
    int (*XTestFakeButtonEvent)(Display *, unsigned int, Bool, unsigned long);
    Bool (*XineramaIsActive)(Display *);
    XineramaScreenInfo *(*XineramaQueryScreens)(Display *, int *);
} g_x11 = {0};

static struct {
    bool open;
    int fd;
    int last_nx;
    int last_ny;
    int last_px;
    int last_py;
    bool has_pos;
    char err[256];
} g_uinput = { .fd = -1, .last_nx = 32768, .last_ny = 32768, .last_px = 0, .last_py = 0 };

static int ignore_x_error(Display *dpy, void *ev) {
    (void)dpy;
    (void)ev;
    return 0;
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void wait_until_ns(uint64_t target_ns) {
    for (;;) {
        uint64_t cur = now_ns();
        if (cur >= target_ns) break;
        uint64_t rem = target_ns - cur;
        if (rem > 1500000ULL) {
            struct timespec req;
            uint64_t sleep_ns = rem - 800000ULL;
            req.tv_sec = (time_t)(sleep_ns / 1000000000ULL);
            req.tv_nsec = (long)(sleep_ns % 1000000000ULL);
            nanosleep(&req, NULL);
        }
    }
}

static bool init_x11(void) {
    if (g_x11.tried) return g_x11.ok;
    g_x11.tried = true;

    g_x11.libX11 = dlopen("libX11.so.6", RTLD_LAZY | RTLD_LOCAL);
    if (!g_x11.libX11) {
        snprintf(g_x11.err, sizeof(g_x11.err), "dlopen(libX11.so.6) failed: %s", dlerror());
        return false;
    }
    g_x11.libXtst = dlopen("libXtst.so.6", RTLD_LAZY | RTLD_LOCAL);
    if (!g_x11.libXtst) {
        snprintf(g_x11.err, sizeof(g_x11.err), "dlopen(libXtst.so.6) failed: %s", dlerror());
        return false;
    }

    #define LOAD_X11(name) do { \\
        g_x11.name = dlsym(g_x11.libX11, #name); \\
        if (!g_x11.name) { snprintf(g_x11.err, sizeof(g_x11.err), "missing X11 symbol %s", #name); return false; } \\
    } while (0)
    #define LOAD_XTST(name) do { \\
        g_x11.name = dlsym(g_x11.libXtst, #name); \\
        if (!g_x11.name) { snprintf(g_x11.err, sizeof(g_x11.err), "missing Xtst symbol %s", #name); return false; } \\
    } while (0)

    LOAD_X11(XOpenDisplay);
    LOAD_X11(XCloseDisplay);
    LOAD_X11(XDefaultScreen);
    LOAD_X11(XRootWindow);
    LOAD_X11(XDisplayWidth);
    LOAD_X11(XDisplayHeight);
    LOAD_X11(XFlush);
    LOAD_X11(XSync);
    LOAD_X11(XQueryPointer);
    LOAD_X11(XQueryTree);
    LOAD_X11(XGetWindowAttributes);
    LOAD_X11(XTranslateCoordinates);
    LOAD_X11(XInternAtom);
    LOAD_X11(XGetWindowProperty);
    LOAD_X11(XFetchName);
    LOAD_X11(XFree);
    LOAD_X11(XRaiseWindow);
    LOAD_X11(XSetInputFocus);
    LOAD_X11(XGetInputFocus);
    LOAD_X11(XSendEvent);
    LOAD_X11(XSetErrorHandler);
    LOAD_XTST(XTestQueryExtension);
    LOAD_XTST(XTestFakeMotionEvent);
    LOAD_XTST(XTestFakeButtonEvent);

    g_x11.libXinerama = dlopen("libXinerama.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (g_x11.libXinerama) {
        g_x11.XineramaIsActive = dlsym(g_x11.libXinerama, "XineramaIsActive");
        g_x11.XineramaQueryScreens = dlsym(g_x11.libXinerama, "XineramaQueryScreens");
    }

    g_x11.XSetErrorHandler(ignore_x_error);
    g_x11.dpy = g_x11.XOpenDisplay(NULL);
    if (!g_x11.dpy) {
        const char *disp = getenv("DISPLAY");
        snprintf(g_x11.err, sizeof(g_x11.err), "XOpenDisplay(%s) failed", disp ? disp : "");
        return false;
    }

    int ev_b = 0, err_b = 0, maj = 0, min = 0;
    if (!g_x11.XTestQueryExtension(g_x11.dpy, &ev_b, &err_b, &maj, &min)) {
        snprintf(g_x11.err, sizeof(g_x11.err), "XTest extension unavailable on DISPLAY");
        return false;
    }

    g_x11.ok = true;
    return true;
}

static void read_x11_bounds(int *left, int *top, int *width, int *height) {
    int scr = g_x11.XDefaultScreen(g_x11.dpy);
    *left = 0;
    *top = 0;
    *width = g_x11.XDisplayWidth(g_x11.dpy, scr);
    *height = g_x11.XDisplayHeight(g_x11.dpy, scr);

    if (g_x11.XineramaIsActive && g_x11.XineramaQueryScreens && g_x11.XineramaIsActive(g_x11.dpy)) {
        int count = 0;
        XineramaScreenInfo *screens = g_x11.XineramaQueryScreens(g_x11.dpy, &count);
        if (screens && count > 0) {
            int min_x = screens[0].x_org;
            int min_y = screens[0].y_org;
            int max_x = screens[0].x_org + screens[0].width;
            int max_y = screens[0].y_org + screens[0].height;
            for (int i = 1; i < count; i++) {
                if (screens[i].x_org < min_x) min_x = screens[i].x_org;
                if (screens[i].y_org < min_y) min_y = screens[i].y_org;
                if (screens[i].x_org + screens[i].width > max_x) max_x = screens[i].x_org + screens[i].width;
                if (screens[i].y_org + screens[i].height > max_y) max_y = screens[i].y_org + screens[i].height;
            }
            *left = min_x;
            *top = min_y;
            *width = max_x - min_x;
            *height = max_y - min_y;
            g_x11.XFree(screens);
        }
    }
    if (*width <= 0) *width = 1920;
    if (*height <= 0) *height = 1080;
}

static bool init_uinput(void) {
    if (g_uinput.open && g_uinput.fd >= 0) return true;
    const char *dev_path = getenv("CRIMSON_UINPUT_PATH");
    if (!dev_path || !dev_path[0]) dev_path = "/dev/uinput";

    int fd = open(dev_path, O_WRONLY | O_NONBLOCK);
    if (fd < 0) {
        snprintf(g_uinput.err, sizeof(g_uinput.err), "open(%s) failed: %s (errno=%d)", dev_path, strerror(errno), errno);
        return false;
    }

    ioctl(fd, UI_SET_EVBIT, EV_KEY);
    ioctl(fd, UI_SET_KEYBIT, BTN_LEFT);
    ioctl(fd, UI_SET_KEYBIT, BTN_RIGHT);
    ioctl(fd, UI_SET_KEYBIT, BTN_MIDDLE);

    ioctl(fd, UI_SET_EVBIT, EV_ABS);
    ioctl(fd, UI_SET_ABSBIT, ABS_X);
    ioctl(fd, UI_SET_ABSBIT, ABS_Y);
#ifdef UI_SET_PROPBIT
#ifdef INPUT_PROP_DIRECT
    ioctl(fd, UI_SET_PROPBIT, INPUT_PROP_DIRECT);
#endif
#endif

    struct uinput_user_dev uidev;
    memset(&uidev, 0, sizeof(uidev));
    snprintf(uidev.name, UINPUT_MAX_NAME_SIZE, "Crimson Virtual HID Pointer %d", (int)getpid());
    uidev.id.bustype = BUS_USB;
    uidev.id.vendor = 0x1d6b;
    uidev.id.product = 0x0104;
    uidev.id.version = 1;
    uidev.absmin[ABS_X] = 0;
    uidev.absmax[ABS_X] = 65535;
    uidev.absmin[ABS_Y] = 0;
    uidev.absmax[ABS_Y] = 65535;

    if (write(fd, &uidev, sizeof(uidev)) < 0) {
        snprintf(g_uinput.err, sizeof(g_uinput.err), "uinput write setup failed: %s", strerror(errno));
        close(fd);
        return false;
    }
    if (ioctl(fd, UI_DEV_CREATE) < 0) {
        snprintf(g_uinput.err, sizeof(g_uinput.err), "ioctl(UI_DEV_CREATE) failed: %s", strerror(errno));
        close(fd);
        return false;
    }

    // Give udevd / libinput time once on initial creation to attach the virtual pointer.
    struct timespec settle = { .tv_sec = 0, .tv_nsec = 120000000L };
    nanosleep(&settle, NULL);

    g_uinput.fd = fd;
    g_uinput.open = true;
    return true;
}

static void close_uinput(void) {
    if (g_uinput.open && g_uinput.fd >= 0) {
        ioctl(g_uinput.fd, UI_DEV_DESTROY);
        close(g_uinput.fd);
    }
    g_uinput.fd = -1;
    g_uinput.open = false;
}

static bool emit_ev(int fd, uint16_t type, uint16_t code, int32_t value) {
    struct input_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = type;
    ev.code = code;
    ev.value = value;
    return write(fd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev);
}

static bool uinput_move_abs(int nx, int ny, int px, int py) {
    if (nx < 0) nx = 0;
    if (nx > 65535) nx = 65535;
    if (ny < 0) ny = 0;
    if (ny > 65535) ny = 65535;
    if (!emit_ev(g_uinput.fd, EV_ABS, ABS_X, nx)) return false;
    if (!emit_ev(g_uinput.fd, EV_ABS, ABS_Y, ny)) return false;
    if (!emit_ev(g_uinput.fd, EV_SYN, SYN_REPORT, 0)) return false;
    g_uinput.last_nx = nx;
    g_uinput.last_ny = ny;
    g_uinput.last_px = px;
    g_uinput.last_py = py;
    g_uinput.has_pos = true;
    return true;
}

static bool uinput_button(char btn_ch, bool is_down) {
    uint16_t code = BTN_LEFT;
    if (btn_ch == 'r') code = BTN_RIGHT;
    else if (btn_ch == 'm') code = BTN_MIDDLE;
    if (!emit_ev(g_uinput.fd, EV_KEY, code, is_down ? 1 : 0)) return false;
    return emit_ev(g_uinput.fd, EV_SYN, SYN_REPORT, 0);
}

static long x11_window_pid(Window w) {
    Atom pid_atom = g_x11.XInternAtom(g_x11.dpy, "_NET_WM_PID", 1);
    if (!pid_atom) return -1;
    Atom actual_type = 0;
    int actual_format = 0;
    unsigned long nitems = 0, bytes_after = 0;
    unsigned char *prop = NULL;
    if (g_x11.XGetWindowProperty(g_x11.dpy, w, pid_atom, 0, 1, 0, 6 /* XA_CARDINAL */,
            &actual_type, &actual_format, &nitems, &bytes_after, &prop) == 0 && prop) {
        long val = -1;
        if (nitems >= 1 && actual_format == 32) {
            val = *(unsigned long *)prop;
        }
        g_x11.XFree(prop);
        return val;
    }
    if (prop) g_x11.XFree(prop);
    return -1;
}

static void x11_window_title(Window w, char *buf, size_t cap) {
    buf[0] = '\\0';
    Atom net_wm_name = g_x11.XInternAtom(g_x11.dpy, "_NET_WM_NAME", 1);
    Atom utf8_str = g_x11.XInternAtom(g_x11.dpy, "UTF8_STRING", 1);
    if (net_wm_name && utf8_str) {
        Atom actual_type = 0;
        int actual_format = 0;
        unsigned long nitems = 0, bytes_after = 0;
        unsigned char *prop = NULL;
        if (g_x11.XGetWindowProperty(g_x11.dpy, w, net_wm_name, 0, 256, 0, utf8_str,
                &actual_type, &actual_format, &nitems, &bytes_after, &prop) == 0 && prop && nitems > 0) {
            size_t copy_len = nitems < cap - 1 ? (size_t)nitems : cap - 1;
            memcpy(buf, prop, copy_len);
            buf[copy_len] = '\\0';
            g_x11.XFree(prop);
            return;
        }
        if (prop) g_x11.XFree(prop);
    }
    char *wm_name = NULL;
    if (g_x11.XFetchName(g_x11.dpy, w, &wm_name) && wm_name) {
        snprintf(buf, cap, "%s", wm_name);
        g_x11.XFree(wm_name);
    }
}

typedef struct {
    bool found;
    Window win;
    long pid;
    char title[256];
    int x, y, width, height;
    int score;
} X11Cand;

static void search_x11_tree(Window root, Window cur, long target_pid, const char *title_q, int depth, X11Cand *best) {
    if (depth > 8) return;
    X11WinAttrs attrs;
    if (cur != root && g_x11.XGetWindowAttributes(g_x11.dpy, cur, &attrs)) {
        if (attrs.map_state == 2 && attrs.width >= 50 && attrs.height >= 50) {
            long wpid = x11_window_pid(cur);
            char wtitle[256];
            x11_window_title(cur, wtitle, sizeof(wtitle));
            bool pid_match = (target_pid > 0 && wpid == target_pid);
            bool title_match = (title_q[0] != '\\0' && wtitle[0] != '\\0' && strcasestr(wtitle, title_q) != NULL);
            bool eligible = false;
            if (target_pid > 0 && title_q[0] != '\\0') eligible = pid_match || title_match;
            else if (target_pid > 0) eligible = pid_match;
            else if (title_q[0] != '\\0') eligible = title_match;

            if (eligible) {
                int score = (pid_match ? 100 : 0) + (title_match ? 80 : 0);
                int area = attrs.width * attrs.height;
                int best_area = best->width * best->height;
                if (!best->found || score > best->score || (score == best->score && area > best_area)) {
                    int abs_x = attrs.x, abs_y = attrs.y;
                    Window child_ign = 0;
                    g_x11.XTranslateCoordinates(g_x11.dpy, cur, root, 0, 0, &abs_x, &abs_y, &child_ign);
                    best->found = true;
                    best->win = cur;
                    best->pid = wpid > 0 ? wpid : target_pid;
                    snprintf(best->title, sizeof(best->title), "%s", wtitle);
                    best->x = abs_x;
                    best->y = abs_y;
                    best->width = attrs.width;
                    best->height = attrs.height;
                    best->score = score;
                }
            }
        }
    }

    Window r_ret = 0, p_ret = 0, *children = NULL;
    unsigned int nchild = 0;
    if (g_x11.XQueryTree(g_x11.dpy, cur, &r_ret, &p_ret, &children, &nchild) && children) {
        for (unsigned int i = 0; i < nchild; i++) {
            search_x11_tree(root, children[i], target_pid, title_q, depth + 1, best);
        }
        g_x11.XFree(children);
    }
}

static bool extract_json_string(const char *line, const char *key, char *out, size_t cap) {
    out[0] = '\\0';
    char pat[64];
    snprintf(pat, sizeof(pat), "\\"%s\\"", key);
    const char *p = strstr(line, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p && (*p == ' ' || *p == '\\t' || *p == ':')) p++;
    if (*p != '\\"') return false;
    p++;
    size_t i = 0;
    while (*p && *p != '\\"' && i + 1 < cap) {
        if (*p == '\\\\' && p[1]) p++;
        out[i++] = *p++;
    }
    out[i] = '\\0';
    return true;
}

static long extract_json_long(const char *line, const char *key, long fallback) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\\"%s\\"", key);
    const char *p = strstr(line, pat);
    if (!p) return fallback;
    p += strlen(pat);
    while (*p && (*p == ' ' || *p == '\\t' || *p == ':')) p++;
    char *endp = NULL;
    long v = strtol(p, &endp, 10);
    return endp != p ? v : fallback;
}

static void decode_hex(const char *hex, char *out, size_t cap) {
    size_t i = 0;
    while (hex[0] && hex[1] && i + 1 < cap) {
        char pair[3] = { hex[0], hex[1], '\\0' };
        out[i++] = (char)strtol(pair, NULL, 16);
        hex += 2;
    }
    out[i] = '\\0';
}

static void print_json_escaped(const char *s) {
    putchar('"');
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\\\') { putchar('\\\\'); putchar(c); }
        else if (c == '\\n') { fputs("\\\\n", stdout); }
        else if (c == '\\r') { fputs("\\\\r", stdout); }
        else if (c == '\\t') { fputs("\\\\t", stdout); }
        else if (c >= 0x20) { putchar(c); }
    }
    putchar('"');
}

int main(int argc, char **argv) {
    bool use_uinput = (argc > 1 && strcmp(argv[1], "uinput") == 0);
    char *line = NULL;
    size_t cap = 0;

    while (getline(&line, &cap, stdin) != -1) {
        long id = extract_json_long(line, "id", 0);
        char op[32];
        if (!extract_json_string(line, "op", op, sizeof(op))) continue;

        if (strcmp(op, "quit") == 0) {
            printf("{\\"id\\":%ld,\\"ok\\":true}\\n", id);
            fflush(stdout);
            break;
        }
        if (strcmp(op, "ping") == 0) {
            printf("{\\"id\\":%ld,\\"ok\\":true}\\n", id);
            fflush(stdout);
            continue;
        }
        if (strcmp(op, "getState") == 0) {
            if (use_uinput) {
                bool ok = init_uinput();
                int bw = (int)extract_json_long(line, "fallbackWidth", 1920);
                int bh = (int)extract_json_long(line, "fallbackHeight", 1080);
                if (bw <= 0) bw = 1920;
                if (bh <= 0) bh = 1080;
                printf("{\\"id\\":%ld,\\"ok\\":true,\\"inputAvailable\\":%s,\\"mechanism\\":\\"linux_uinput\\",\\"reason\\":",
                    id, ok ? "true" : "false");
                print_json_escaped(ok ? "ok" : g_uinput.err);
                printf(",\\"cursor\\":{\\"x\\":%d,\\"y\\":%d},\\"bounds\\":{\\"left\\":0,\\"top\\":0,\\"width\\":%d,\\"height\\":%d}}\\n",
                    g_uinput.last_px, g_uinput.last_py, bw, bh);
                fflush(stdout);
            } else {
                bool ok = init_x11();
                int cx = 0, cy = 0, bl = 0, bt = 0, bw = 1920, bh = 1080;
                if (ok) {
                    read_x11_bounds(&bl, &bt, &bw, &bh);
                    Window root = g_x11.XRootWindow(g_x11.dpy, g_x11.XDefaultScreen(g_x11.dpy));
                    Window rr = 0, cr = 0;
                    int wx = 0, wy = 0;
                    unsigned int mask = 0;
                    g_x11.XQueryPointer(g_x11.dpy, root, &rr, &cr, &cx, &cy, &wx, &wy, &mask);
                }
                printf("{\\"id\\":%ld,\\"ok\\":true,\\"inputAvailable\\":%s,\\"mechanism\\":\\"linux_xtest\\",\\"reason\\":",
                    id, ok ? "true" : "false");
                print_json_escaped(ok ? "ok" : g_x11.err);
                printf(",\\"cursor\\":{\\"x\\":%d,\\"y\\":%d},\\"bounds\\":{\\"left\\":%d,\\"top\\":%d,\\"width\\":%d,\\"height\\":%d}}\\n",
                    cx, cy, bl, bt, bw, bh);
                fflush(stdout);
            }
            continue;
        }
        if (strcmp(op, "focusWindow") == 0 || strcmp(op, "getWindowRect") == 0) {
            bool do_focus = (strcmp(op, "focusWindow") == 0);
            if (use_uinput || !init_x11()) {
                printf("{\\"id\\":%ld,\\"ok\\":true,\\"found\\":false,\\"focused\\":false}\\n", id);
                fflush(stdout);
                continue;
            }
            long target_pid = extract_json_long(line, "pid", 0);
            char hex_buf[1024];
            char title_q[512];
            title_q[0] = '\\0';
            if (extract_json_string(line, "titleHex", hex_buf, sizeof(hex_buf))) {
                decode_hex(hex_buf, title_q, sizeof(title_q));
            }
            Window root = g_x11.XRootWindow(g_x11.dpy, g_x11.XDefaultScreen(g_x11.dpy));
            X11Cand best;
            memset(&best, 0, sizeof(best));
            search_x11_tree(root, root, target_pid, title_q, 0, &best);
            if (!best.found) {
                printf("{\\"id\\":%ld,\\"ok\\":true,\\"found\\":false,\\"focused\\":false}\\n", id);
                fflush(stdout);
                continue;
            }
            Window focused_w = 0;
            int revert = 0;
            g_x11.XGetInputFocus(g_x11.dpy, &focused_w, &revert);
            if (do_focus && focused_w != best.win) {
                Atom net_active = g_x11.XInternAtom(g_x11.dpy, "_NET_ACTIVE_WINDOW", 1);
                if (net_active) {
                    X11Event xev;
                    memset(&xev, 0, sizeof(xev));
                    xev.xclient.type = 33; /* ClientMessage */
                    xev.xclient.send_event = 1;
                    xev.xclient.display = g_x11.dpy;
                    xev.xclient.window = best.win;
                    xev.xclient.message_type = net_active;
                    xev.xclient.format = 32;
                    xev.xclient.data.l[0] = 2;
                    g_x11.XSendEvent(g_x11.dpy, root, 0, (1L << 20) | (1L << 19), &xev);
                }
                g_x11.XRaiseWindow(g_x11.dpy, best.win);
                g_x11.XSetInputFocus(g_x11.dpy, best.win, 1 /* RevertToParent */, 0UL);
                g_x11.XSync(g_x11.dpy, 0);
                g_x11.XGetInputFocus(g_x11.dpy, &focused_w, &revert);
            }
            printf("{\\"id\\":%ld,\\"ok\\":true,\\"found\\":true,\\"focused\\":%s,\\"pid\\":%ld,\\"title\\":",
                id, (focused_w == best.win) ? "true" : "false", best.pid);
            print_json_escaped(best.title);
            printf(",\\"rect\\":{\\"left\\":%d,\\"top\\":%d,\\"width\\":%d,\\"height\\":%d},\\"clientRect\\":{\\"left\\":%d,\\"top\\":%d,\\"width\\":%d,\\"height\\":%d}}\\n",
                best.x, best.y, best.width, best.height, best.x, best.y, best.width, best.height);
            fflush(stdout);
            continue;
        }
        if (strcmp(op, "setCursor") == 0) {
            int px = (int)extract_json_long(line, "x", 0);
            int py = (int)extract_json_long(line, "y", 0);
            int nx = (int)extract_json_long(line, "nx", 32768);
            int ny = (int)extract_json_long(line, "ny", 32768);
            int last_err = 0;
            if (use_uinput) {
                if (!init_uinput() || !uinput_move_abs(nx, ny, px, py)) last_err = errno ? errno : 5;
            } else {
                if (!init_x11()) last_err = 5;
                else {
                    g_x11.XTestFakeMotionEvent(g_x11.dpy, -1, px, py, 0UL);
                    g_x11.XFlush(g_x11.dpy);
                }
            }
            printf("{\\"id\\":%ld,\\"ok\\":true,\\"lastError\\":%d,\\"cursor\\":{\\"x\\":%d,\\"y\\":%d}}\\n",
                id, last_err, px, py);
            fflush(stdout);
            continue;
        }
        if (strcmp(op, "button") == 0) {
            char act[16], btn[16];
            extract_json_string(line, "action", act, sizeof(act));
            extract_json_string(line, "button", btn, sizeof(btn));
            bool is_down = (strcmp(act, "down") == 0);
            char bch = btn[0] ? (char)tolower((unsigned char)btn[0]) : 'l';
            int cx = 0, cy = 0, last_err = 0;
            if (use_uinput) {
                if (!init_uinput() || !uinput_button(bch, is_down)) last_err = errno ? errno : 5;
                cx = g_uinput.last_px;
                cy = g_uinput.last_py;
            } else {
                if (!init_x11()) last_err = 5;
                else {
                    unsigned int xbtn = (bch == 'r') ? 3 : ((bch == 'm') ? 2 : 1);
                    g_x11.XTestFakeButtonEvent(g_x11.dpy, xbtn, is_down ? 1 : 0, 0UL);
                    g_x11.XFlush(g_x11.dpy);
                    Window root = g_x11.XRootWindow(g_x11.dpy, g_x11.XDefaultScreen(g_x11.dpy));
                    Window rr = 0, cr = 0; int wx = 0, wy = 0; unsigned int m = 0;
                    g_x11.XQueryPointer(g_x11.dpy, root, &rr, &cr, &cx, &cy, &wx, &wy, &m);
                }
            }
            printf("{\\"id\\":%ld,\\"ok\\":true,\\"lastError\\":%d,\\"cursor\\":{\\"x\\":%d,\\"y\\":%d}}\\n",
                id, last_err, cx, cy);
            fflush(stdout);
            continue;
        }
        if (strcmp(op, "execute") == 0) {
            uint64_t t_start = now_ns();
            int dispatched = 0, sent_count = 0, skipped_dups = 0, last_err = 0;
            int last_px = 0, last_py = 0, last_nx = -1, last_ny = -1;
            bool has_last = false;
            bool ready = false;

            if (use_uinput) {
                ready = init_uinput();
                if (!ready) last_err = errno ? errno : 5;
                else if (g_uinput.has_pos) {
                    last_px = g_uinput.last_px;
                    last_py = g_uinput.last_py;
                    last_nx = g_uinput.last_nx;
                    last_ny = g_uinput.last_ny;
                    has_last = true;
                }
            } else {
                ready = init_x11();
                if (!ready) last_err = 5;
                else {
                    Window root = g_x11.XRootWindow(g_x11.dpy, g_x11.XDefaultScreen(g_x11.dpy));
                    Window rr = 0, cr = 0; int wx = 0, wy = 0; unsigned int m = 0;
                    if (g_x11.XQueryPointer(g_x11.dpy, root, &rr, &cr, &last_px, &last_py, &wx, &wy, &m)) {
                        has_last = true;
                    }
                }
            }

            const char *pk_key = strstr(line, "\\"packed\\"");
            const char *p = NULL;
            if (pk_key) {
                p = strchr(pk_key + 8, '"');
                if (p) p++;
            }

            if (ready && p) {
                t_start = now_ns();
                double base_t = -1.0;
                while (*p && *p != '"') {
                    char *endp = NULL;
                    int px = (int)strtol(p, &endp, 10); if (!endp || *endp != ',') break; p = endp + 1;
                    int py = (int)strtol(p, &endp, 10); if (!endp || *endp != ',') break; p = endp + 1;
                    int nx = (int)strtol(p, &endp, 10); if (!endp || *endp != ',') break; p = endp + 1;
                    int ny = (int)strtol(p, &endp, 10); if (!endp || *endp != ',') break; p = endp + 1;
                    double t_ms = strtod(p, &endp); if (!endp || *endp != ',') break; p = endp + 1;
                    char act = *p; if (!act || p[1] != ',') break; p += 2;
                    char btn = *p; if (!btn) break; p += 1;
                    if (*p == ',') {
                        p += 1;
                        (void)strtol(p, &endp, 10);
                        p = endp ? endp : p;
                    }
                    if (*p == ';') p++;

                    if (base_t < 0.0) base_t = t_ms;
                    double rel_ms = t_ms - base_t;
                    if (rel_ms > 0.0) {
                        uint64_t target_ns = t_start + (uint64_t)(rel_ms * 1000000.0);
                        wait_until_ns(target_ns);
                    }

                    if (act == 'd') {
                        // Never emit a 0ms move before button press when already at target.
                        if (!has_last || px != last_px || py != last_py) {
                            if (use_uinput) uinput_move_abs(nx, ny, px, py);
                            else {
                                g_x11.XTestFakeMotionEvent(g_x11.dpy, -1, px, py, 0UL);
                                g_x11.XFlush(g_x11.dpy);
                            }
                            last_px = px; last_py = py; last_nx = nx; last_ny = ny; has_last = true;
                            struct timespec ts95 = { .tv_sec = 0, .tv_nsec = 95000000L };
                            nanosleep(&ts95, NULL);
                            t_start = now_ns();
                            base_t = t_ms;
                        }
                        if (use_uinput) {
                            if (uinput_button(btn, true)) sent_count++; else last_err = 5;
                        } else {
                            unsigned int xbtn = (btn == 'r') ? 3 : ((btn == 'm') ? 2 : 1);
                            g_x11.XTestFakeButtonEvent(g_x11.dpy, xbtn, 1, 0UL);
                            g_x11.XFlush(g_x11.dpy);
                            sent_count++;
                        }
                    } else if (act == 'u') {
                        // Release strictly in place without any synthetic drag move before mouseup.
                        if (use_uinput) {
                            if (uinput_button(btn, false)) sent_count++; else last_err = 5;
                        } else {
                            unsigned int xbtn = (btn == 'r') ? 3 : ((btn == 'm') ? 2 : 1);
                            g_x11.XTestFakeButtonEvent(g_x11.dpy, xbtn, 0, 0UL);
                            g_x11.XFlush(g_x11.dpy);
                            sent_count++;
                        }
                    } else {
                        bool same_pos = use_uinput
                            ? (has_last && px == last_px && py == last_py && nx == last_nx && ny == last_ny)
                            : (has_last && px == last_px && py == last_py);
                        if (!same_pos) {
                            if (use_uinput) {
                                if (uinput_move_abs(nx, ny, px, py)) sent_count++; else last_err = 5;
                            } else {
                                g_x11.XTestFakeMotionEvent(g_x11.dpy, -1, px, py, 0UL);
                                g_x11.XFlush(g_x11.dpy);
                                sent_count++;
                            }
                            last_px = px; last_py = py; last_nx = nx; last_ny = ny; has_last = true;
                        } else {
                            skipped_dups++;
                            sent_count++;
                        }
                    }
                    dispatched++;
                }
            }

            double elapsed_ms = (double)(now_ns() - t_start) / 1000000.0;
            printf("{\\"id\\":%ld,\\"ok\\":true,\\"dispatched\\":%d,\\"sentCount\\":%d,\\"skippedDuplicateMoves\\":%d,\\"lastError\\":%d,\\"elapsedMs\\":%.3f,\\"cursor\\":{\\"x\\":%d,\\"y\\":%d}}\\n",
                id, dispatched, sent_count, skipped_dups, last_err, elapsed_ms, last_px, last_py);
            fflush(stdout);
            continue;
        }

        printf("{\\"id\\":%ld,\\"ok\\":false,\\"error\\":\\"unknown op\\"}\\n", id);
        fflush(stdout);
    }

    free(line);
    close_uinput();
    if (g_x11.dpy && g_x11.XCloseDisplay) g_x11.XCloseDisplay(g_x11.dpy);
    return 0;
}
`;

/**
 * Compile the Linux C helper once per user/session/architecture into `os.tmpdir()`.
 */
export function ensureLinuxHelperBinary(
	options: LinuxHelperOptions = {},
): string {
	const env = options.env ?? process.env;
	const platform = options.platform ?? process.platform;
	const arch = options.arch ?? process.arch;
	const cc = options.ccPath ?? findLinuxCompiler(env, platform);
	if (!cc) {
		throw new Error(
			"Linux native pointer helper requires a C compiler (cc, gcc, or clang)",
		);
	}

	const session = resolveUserSessionIdentity({ env, platform: "linux" });
	const cacheDir = options.cacheDir ?? session.binDir;
	fs.mkdirSync(cacheDir, { recursive: true, mode: 0o700 });

	const hash = createHash("sha256")
		.update(LINUX_HELPER_C)
		.digest("hex")
		.slice(0, 16);
	const exePath = path.join(cacheDir, `crimson-linux-pointer-${arch}-${hash}`);
	if (fs.existsSync(exePath)) return exePath;

	const unique = `${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
	const srcPath = path.join(cacheDir, `crimson-linux-pointer-${unique}.c`);
	const tmpExePath = path.join(cacheDir, `crimson-linux-pointer-${unique}`);

	try {
		fs.writeFileSync(srcPath, LINUX_HELPER_C, {
			encoding: "utf-8",
			mode: 0o600,
		});
		execFileSync(
			cc,
			["-O2", "-std=gnu11", "-o", tmpExePath, srcPath, "-ldl", "-lm"],
			{
				stdio: "pipe",
			},
		);
		fs.chmodSync(tmpExePath, 0o700);
		try {
			fs.renameSync(tmpExePath, exePath);
		} catch (err) {
			if (!fs.existsSync(exePath)) throw err;
		}
		return exePath;
	} finally {
		for (const p of [srcPath, tmpExePath]) {
			try {
				if (fs.existsSync(p)) fs.unlinkSync(p);
			} catch {
				// Best-effort cleanup.
			}
		}
	}
}

/**
 * Persistent Linux native pointer helper client (`linux_xtest` or `linux_uinput`).
 */
export class LinuxPointerHelper implements NativePointerTransport {
	private readonly client: PersistentNdjsonHelper;
	private readonly options: LinuxHelperOptions;

	constructor(options: LinuxHelperOptions = {}) {
		this.options = options;
		this.client = new PersistentNdjsonHelper({
			label: "Linux pointer",
			resolveExecutable: () => {
				const cap = selectLinuxCapability(options);
				const session = resolveUserSessionIdentity({
					env: options.env,
					platform: "linux",
				});
				const modeArg = cap.mode === "uinput" ? "uinput" : "xtest";
				return {
					exePath: ensureLinuxHelperBinary(options),
					args: [modeArg],
					helpersDir: session.helpersDir,
					env: options.env ?? process.env,
				};
			},
		});
	}

	getSpawnCount(): number {
		return this.client.getSpawnCount();
	}

	async ping(): Promise<boolean> {
		const res = await this.client.send({ op: "ping" }, 5_000);
		return Boolean(res.ok);
	}

	async getState(): Promise<NativePointerState> {
		const cap = selectLinuxCapability(this.options);
		if (!cap.available) {
			return {
				cursor: { x: 0, y: 0 },
				bounds: { left: 0, top: 0, width: 1920, height: 1080 },
				inputAvailable: false,
				reason: cap.reason,
				mechanism: cap.mechanism,
				cursorDomainId: cap.cursorDomainId,
				nativeError: 5,
			};
		}

		const res = await this.client.send({ op: "getState" }, 5_000);
		const inputAvailable = Boolean(res.inputAvailable);
		const mechanism: PointerInjectionMechanism =
			res.mechanism === "linux_uinput" ? "linux_uinput" : "linux_xtest";
		const reason = inputAvailable
			? cap.reason
			: `linux_helper_denied (${mechanism}): ${String(res.reason ?? "unavailable")}`;

		return {
			cursor: {
				x: Number(res.cursor?.x ?? 0),
				y: Number(res.cursor?.y ?? 0),
			},
			bounds: {
				left: Number(res.bounds?.left ?? 0),
				top: Number(res.bounds?.top ?? 0),
				width: Math.max(1, Number(res.bounds?.width ?? 1920)),
				height: Math.max(1, Number(res.bounds?.height ?? 1080)),
			},
			inputAvailable,
			reason,
			mechanism,
			cursorDomainId: cap.cursorDomainId,
			desktopName: cap.isWayland ? cap.waylandDisplay : cap.display,
			...(inputAvailable ? {} : { nativeError: 5, win32Error: 5 }),
		};
	}

	async executeTrajectory(
		samples: NativeExecuteSample[],
	): Promise<NativeExecuteResult> {
		const cap = selectLinuxCapability(this.options);
		const maxT = samples.length > 0 ? samples[samples.length - 1].tMs : 0;
		const timeoutMs = Math.max(15_000, Math.ceil(maxT) + 10_000);
		const packed = packTrajectorySamples(samples);
		const res = await this.client.send({ op: "execute", packed }, timeoutMs);
		return {
			dispatched: Number(res.dispatched ?? samples.length),
			sentCount: typeof res.sentCount === "number" ? res.sentCount : 0,
			skippedDuplicateMoves:
				typeof res.skippedDuplicateMoves === "number"
					? res.skippedDuplicateMoves
					: 0,
			lastError: typeof res.lastError === "number" ? res.lastError : 0,
			elapsedMs: Number(res.elapsedMs ?? 0),
			cursor: {
				x: Number(res.cursor?.x ?? 0),
				y: Number(res.cursor?.y ?? 0),
			},
			mechanism: cap.mechanism,
		};
	}

	async sendButton(
		action: "down" | "up",
		button: MouseButton,
	): Promise<{ cursor: Point2D }> {
		const res = await this.client.send({ op: "button", action, button }, 5_000);
		if (Number(res.lastError ?? 0) !== 0) {
			throw new Error(
				`Linux native button ${action} failed (error=${res.lastError})`,
			);
		}
		return {
			cursor: {
				x: Number(res.cursor?.x ?? 0),
				y: Number(res.cursor?.y ?? 0),
			},
		};
	}

	async setCursorPos(
		x: number,
		y: number,
		normalized?: { nx: number; ny: number },
	): Promise<{ cursor: Point2D }> {
		const res = await this.client.send(
			{
				op: "setCursor",
				x: Math.round(x),
				y: Math.round(y),
				nx: normalized?.nx ?? 32768,
				ny: normalized?.ny ?? 32768,
			},
			5_000,
		);
		return {
			cursor: {
				x: Number(res.cursor?.x ?? x),
				y: Number(res.cursor?.y ?? y),
			},
		};
	}

	async focusWindow(query: WindowLookupQuery): Promise<NativeWindowInfo> {
		const titleHex = query.title
			? Buffer.from(query.title, "utf-8").toString("hex")
			: "";
		const res = await this.client.send(
			{ op: "focusWindow", pid: query.pid ?? 0, titleHex },
			5_000,
		);
		return parseNativeWindowInfo(res);
	}

	async getWindowRect(query: WindowLookupQuery): Promise<NativeWindowInfo> {
		const titleHex = query.title
			? Buffer.from(query.title, "utf-8").toString("hex")
			: "";
		const res = await this.client.send(
			{ op: "getWindowRect", pid: query.pid ?? 0, titleHex },
			5_000,
		);
		return parseNativeWindowInfo(res);
	}

	killSync(): void {
		this.client.killSync();
	}

	async dispose(): Promise<void> {
		await this.client.dispose();
	}
}

const sharedLinuxHelpers = new Map<string, LinuxPointerHelper>();

export function getSharedLinuxHelper(
	options: LinuxHelperOptions = {},
): LinuxPointerHelper {
	const cap = selectLinuxCapability(options);
	const key = `${cap.mode}:${cap.cursorDomainId}`;
	let helper = sharedLinuxHelpers.get(key);
	if (!helper) {
		helper = new LinuxPointerHelper(options);
		sharedLinuxHelpers.set(key, helper);
	}
	return helper;
}

export async function disposeSharedLinuxHelpers(): Promise<void> {
	const list = [...sharedLinuxHelpers.values()];
	sharedLinuxHelpers.clear();
	await Promise.all(list.map((h) => h.dispose().catch(() => undefined)));
}
