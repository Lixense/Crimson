/**
 * Persistent native macOS pointer helper (`x64` Intel and `arm64` Apple Silicon)
 * using CoreGraphics Quartz Event Services (`CGEventCreateMouseEvent`,
 * `CGEventPost(kCGSessionEventTap, ...)`, `CGWarpMouseCursorPosition`) over a
 * single stdin/stdout NDJSON pipe.
 *
 * - Detects TCC Accessibility permission (`AXIsProcessTrusted()`) and reports
 *   actionable grant steps when denied.
 * - Verifies the calling user's Aqua GUI session is active (`CGSessionCopyCurrentDictionary`
 *   `kCGSSessionOnConsoleKey`) and posts to `kCGSessionEventTap` for Fast User
 *   Switching safety.
 * - Maps multi-display Quartz global points (including negative-origin displays)
 *   and reports Retina `backingScaleFactor`.
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { packTrajectorySamples } from "./linux_helper.js";
import {
	type NativeExecuteResult,
	type NativeExecuteSample,
	type NativePointerState,
	type NativePointerTransport,
	type NativeWindowInfo,
	PersistentNdjsonHelper,
	parseNativeWindowInfo,
	type WindowLookupQuery,
} from "./ndjson_helper.js";
import {
	computeCursorDomainId,
	resolveUserSessionIdentity,
} from "./session_lock.js";
import type { MouseButton, Point2D } from "./trajectory.js";

export interface MacOSHelperOptions {
	cacheDir?: string;
	clangPath?: string;
	env?: NodeJS.ProcessEnv;
	platform?: NodeJS.Platform;
	arch?: string;
}

/** Locate `clang` on macOS (`x64` or `arm64`). */
export function findMacOSCompiler(
	env: NodeJS.ProcessEnv = process.env,
	platform: NodeJS.Platform = process.platform,
): string | null {
	if (platform !== "darwin") return null;
	const explicit = env.CRIMSON_CLANG_PATH?.trim() || env.CC?.trim();
	if (explicit && fs.existsSync(explicit)) return explicit;

	const candidates = [
		"/usr/bin/clang",
		"/Library/Developer/CommandLineTools/usr/bin/clang",
	];
	for (const candidate of candidates) {
		try {
			fs.accessSync(candidate, fs.constants.X_OK);
			return candidate;
		} catch {
			// Try next.
		}
	}

	const pathDirs = (env.PATH ?? "/usr/bin:/bin")
		.split(path.delimiter)
		.filter(Boolean);
	for (const dir of pathDirs) {
		const candidate = path.join(dir, "clang");
		try {
			fs.accessSync(candidate, fs.constants.X_OK);
			return candidate;
		} catch {
			// Continue.
		}
	}
	return null;
}

export function isMacOSHelperAvailable(
	env: NodeJS.ProcessEnv = process.env,
	platform: NodeJS.Platform = process.platform,
): boolean {
	return findMacOSCompiler(env, platform) !== null;
}

export const MACOS_TCC_SETUP_HINT =
	"Grant Accessibility permission to your Terminal / Node / runner binary in System Settings > Privacy & Security > Accessibility (or reset stale entries with 'tccutil reset Accessibility <bundle-id>').";

// Universal Objective-C source compiled natively for x86_64 or arm64 on macOS.
export const MACOS_HELPER_OBJC = `
#import <AppKit/AppKit.h>
#import <ApplicationServices/ApplicationServices.h>
#import <Foundation/Foundation.h>
#include <ctype.h>
#include <mach/mach_time.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static void wait_until_ns(uint64_t target_ns) {
    for (;;) {
        uint64_t cur = now_ns();
        if (cur >= target_ns) break;
        uint64_t rem = target_ns - cur;
        if (rem > 1500000ULL) {
            useconds_t us = (useconds_t)((rem - 800000ULL) / 1000ULL);
            if (us > 0) usleep(us);
        }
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

static void inspect_cg_session(bool *on_console, long *session_id, bool *login_done) {
    *on_console = true;
    *login_done = true;
    *session_id = (long)geteuid();
    CFDictionaryRef dict = CGSessionCopyCurrentDictionary();
    if (!dict) {
        *on_console = false;
        *login_done = false;
        return;
    }
    CFBooleanRef consoleVal = CFDictionaryGetValue(dict, kCGSessionOnConsoleKey);
    if (consoleVal) {
        *on_console = CFBooleanGetValue(consoleVal);
    }
    CFBooleanRef loginVal = CFDictionaryGetValue(dict, kCGSessionLoginDoneKey);
    if (loginVal) {
        *login_done = CFBooleanGetValue(loginVal);
    }
    CFNumberRef sidVal = CFDictionaryGetValue(dict, CFSTR("kCGSSessionIDKey"));
    if (sidVal) {
        long sid = 0;
        if (CFNumberGetValue(sidVal, kCFNumberLongType, &sid)) {
            *session_id = sid;
        }
    }
    CFRelease(dict);
}

static void read_display_union_and_scale(int *left, int *top, int *width, int *height, double *backing_scale) {
    CGDirectDisplayID displays[32];
    uint32_t count = 0;
    *left = 0;
    *top = 0;
    *width = 1440;
    *height = 900;
    *backing_scale = 1.0;

    if (CGGetActiveDisplayList(32, displays, &count) == kCGErrorSuccess && count > 0) {
        CGRect u = CGDisplayBounds(displays[0]);
        for (uint32_t i = 1; i < count; i++) {
            u = CGRectUnion(u, CGDisplayBounds(displays[i]));
        }
        *left = (int)floor(u.origin.x);
        *top = (int)floor(u.origin.y);
        *width = (int)ceil(u.size.width);
        *height = (int)ceil(u.size.height);
    }

    NSArray<NSScreen *> *screens = [NSScreen screens];
    if (screens && [screens count] > 0) {
        NSScreen *mainScreen = [NSScreen mainScreen] ?: [screens objectAtIndex:0];
        if (mainScreen) {
            double s = (double)[mainScreen backingScaleFactor];
            if (s > 0.0) *backing_scale = s;
        }
    }
    if (*width <= 0) *width = 1440;
    if (*height <= 0) *height = 900;
}

static void read_cursor_point(int *x, int *y) {
    CGEventRef ev = CGEventCreate(NULL);
    if (!ev) {
        *x = 0;
        *y = 0;
        return;
    }
    CGPoint pt = CGEventGetLocation(ev);
    CFRelease(ev);
    *x = (int)llround(pt.x);
    *y = (int)llround(pt.y);
}

static double backing_scale_for_rect(CGRect quartzRect) {
    CGDirectDisplayID displays[16];
    uint32_t count = 0;
    if (CGGetDisplaysWithRect(quartzRect, 16, displays, &count) == kCGErrorSuccess && count > 0) {
        CGDisplayModeRef mode = CGDisplayCopyDisplayMode(displays[0]);
        if (mode) {
            size_t pw = CGDisplayModeGetPixelWidth(mode);
            size_t lw = CGDisplayModeGetWidth(mode);
            CGDisplayModeRelease(mode);
            if (lw > 0 && pw >= lw) {
                return (double)pw / (double)lw;
            }
        }
    }
    NSScreen *mainScreen = [NSScreen mainScreen];
    return mainScreen ? (double)[mainScreen backingScaleFactor] : 1.0;
}

static void post_quartz_move(CGEventSourceRef src, int px, int py, int dx, int dy, int held_btn) {
    CGEventType type = kCGEventMouseMoved;
    CGMouseButton button = kCGMouseButtonLeft;
    if (held_btn == 1) { type = kCGEventLeftMouseDragged; button = kCGMouseButtonLeft; }
    else if (held_btn == 2) { type = kCGEventRightMouseDragged; button = kCGMouseButtonRight; }
    else if (held_btn == 3) { type = kCGEventOtherMouseDragged; button = kCGMouseButtonCenter; }

    CGEventRef ev = CGEventCreateMouseEvent(src, type, CGPointMake((CGFloat)px, (CGFloat)py), button);
    if (!ev) return;
    CGEventSetIntegerValueField(ev, kCGMouseEventDeltaX, (int64_t)dx);
    CGEventSetIntegerValueField(ev, kCGMouseEventDeltaY, (int64_t)dy);
    CGEventPost(kCGSessionEventTap, ev);
    CFRelease(ev);
}

static void post_quartz_button(CGEventSourceRef src, int px, int py, char btn_ch, bool is_down, int click_count) {
    CGEventType type = is_down ? kCGEventLeftMouseDown : kCGEventLeftMouseUp;
    CGMouseButton button = kCGMouseButtonLeft;
    if (btn_ch == 'r') {
        type = is_down ? kCGEventRightMouseDown : kCGEventRightMouseUp;
        button = kCGMouseButtonRight;
    } else if (btn_ch == 'm') {
        type = is_down ? kCGEventOtherMouseDown : kCGEventOtherMouseUp;
        button = kCGMouseButtonCenter;
    }
    CGEventRef ev = CGEventCreateMouseEvent(src, type, CGPointMake((CGFloat)px, (CGFloat)py), button);
    if (!ev) return;
    CGEventSetIntegerValueField(ev, kCGMouseEventClickState, (int64_t)(click_count > 0 ? click_count : 1));
    CGEventPost(kCGSessionEventTap, ev);
    CFRelease(ev);
}

int main(int argc, const char *argv[]) {
    (void)argc;
    (void)argv;
    @autoreleasepool {
        CGEventSourceRef eventSource = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
        int held_btn = 0;
        char *line = NULL;
        size_t cap = 0;

        while (getline(&line, &cap, stdin) != -1) {
            @autoreleasepool {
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
                    bool on_console = true, login_done = true;
                    long session_id = 0;
                    inspect_cg_session(&on_console, &session_id, &login_done);
                    bool tcc_ok = AXIsProcessTrusted() ? true : false;
                    bool input_ok = on_console && login_done && tcc_ok;

                    int cx = 0, cy = 0, bl = 0, bt = 0, bw = 1440, bh = 900;
                    double scale = 1.0;
                    read_display_union_and_scale(&bl, &bt, &bw, &bh, &scale);
                    read_cursor_point(&cx, &cy);

                    const char *reason = "ok";
                    if (!on_console || !login_done) {
                        reason = "macos_session_not_on_console: active login session is detached or backgrounded via Fast User Switching";
                    } else if (!tcc_ok) {
                        reason = "macos_tcc_accessibility_denied: grant Accessibility permission in System Settings > Privacy & Security > Accessibility";
                    }

                    printf("{\\"id\\":%ld,\\"ok\\":true,\\"inputAvailable\\":%s,\\"tccTrusted\\":%s,\\"onConsole\\":%s,\\"sessionId\\":%ld,\\"backingScaleFactor\\":%.2f,\\"mechanism\\":\\"macos_quartz\\",\\"reason\\":",
                        id, input_ok ? "true" : "false", tcc_ok ? "true" : "false", on_console ? "true" : "false", session_id, scale);
                    print_json_escaped(reason);
                    printf(",\\"cursor\\":{\\"x\\":%d,\\"y\\":%d},\\"bounds\\":{\\"left\\":%d,\\"top\\":%d,\\"width\\":%d,\\"height\\":%d}}\\n",
                        cx, cy, bl, bt, bw, bh);
                    fflush(stdout);
                    continue;
                }
                if (strcmp(op, "focusWindow") == 0 || strcmp(op, "getWindowRect") == 0) {
                    bool do_focus = (strcmp(op, "focusWindow") == 0);
                    long target_pid = extract_json_long(line, "pid", 0);
                    char hex_buf[1024];
                    char title_q[512];
                    title_q[0] = '\\0';
                    if (extract_json_string(line, "titleHex", hex_buf, sizeof(hex_buf))) {
                        decode_hex(hex_buf, title_q, sizeof(title_q));
                    }
                    NSString *titleQuery = title_q[0] ? [NSString stringWithUTF8String:title_q] : nil;

                    CFArrayRef winList = CGWindowListCopyWindowInfo(
                        kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements,
                        kCGNullWindowID);
                    bool found = false;
                    long matched_pid = 0;
                    NSString *matched_title = @"";
                    CGRect bestRect = CGRectZero;
                    int bestScore = -1;

                    if (winList) {
                        CFIndex n = CFArrayGetCount(winList);
                        for (CFIndex i = 0; i < n; i++) {
                            NSDictionary *entry = (__bridge NSDictionary *)CFArrayGetValueAtIndex(winList, i);
                            int layer = [[entry objectForKey:(__bridge NSString *)kCGWindowLayer] intValue];
                            if (layer != 0) continue;
                            long wpid = [[entry objectForKey:(__bridge NSString *)kCGWindowOwnerPID] longValue];
                            NSString *wname = [entry objectForKey:(__bridge NSString *)kCGWindowName] ?: @"";
                            NSString *owner = [entry objectForKey:(__bridge NSString *)kCGWindowOwnerName] ?: @"";
                            NSDictionary *boundsDict = [entry objectForKey:(__bridge NSString *)kCGWindowBounds];
                            CGRect rc = CGRectZero;
                            if (!boundsDict || !CGRectMakeWithDictionaryRepresentation((__bridge CFDictionaryRef)boundsDict, &rc)) {
                                continue;
                            }
                            if (rc.size.width < 50 || rc.size.height < 50) continue;

                            bool pidMatch = (target_pid > 0 && wpid == target_pid);
                            bool titleMatch = false;
                            if (titleQuery && [titleQuery length] > 0) {
                                titleMatch = ([wname rangeOfString:titleQuery options:NSCaseInsensitiveSearch].location != NSNotFound) ||
                                             ([owner rangeOfString:titleQuery options:NSCaseInsensitiveSearch].location != NSNotFound);
                            }

                            bool okMatch = false;
                            if (target_pid > 0 && titleQuery && [titleQuery length] > 0) okMatch = pidMatch || titleMatch;
                            else if (target_pid > 0) okMatch = pidMatch;
                            else if (titleQuery && [titleQuery length] > 0) okMatch = titleMatch;
                            if (!okMatch) continue;

                            int score = (pidMatch ? 100 : 0) + (titleMatch ? 80 : 0);
                            double area = rc.size.width * rc.size.height;
                            double bestArea = bestRect.size.width * bestRect.size.height;
                            if (!found || score > bestScore || (score == bestScore && area > bestArea)) {
                                found = true;
                                bestScore = score;
                                bestRect = rc;
                                matched_pid = wpid;
                                matched_title = [wname length] > 0 ? wname : owner;
                            }
                        }
                        CFRelease(winList);
                    }

                    if (!found) {
                        printf("{\\"id\\":%ld,\\"ok\\":true,\\"found\\":false,\\"focused\\":false}\\n", id);
                        fflush(stdout);
                        continue;
                    }

                    bool is_focused = false;
                    NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:(pid_t)matched_pid];
                    if (app) {
                        if (do_focus && ![app isActive]) {
                            [app activateWithOptions:NSApplicationActivateIgnoringOtherApps];
                        }
                        is_focused = [app isActive];
                    }
                    if (do_focus && AXIsProcessTrusted()) {
                        AXUIElementRef axApp = AXUIElementCreateApplication((pid_t)matched_pid);
                        if (axApp) {
                            CFTypeRef windowsRef = NULL;
                            if (AXUIElementCopyAttributeValue(axApp, kAXWindowsAttribute, &windowsRef) == kAXErrorSuccess && windowsRef) {
                                CFArrayRef axWins = (CFArrayRef)windowsRef;
                                if (CFArrayGetCount(axWins) > 0) {
                                    AXUIElementRef firstWin = (AXUIElementRef)CFArrayGetValueAtIndex(axWins, 0);
                                    AXUIElementPerformAction(firstWin, kAXRaiseAction);
                                    AXUIElementSetAttributeValue(firstWin, kAXMainAttribute, kCFBooleanTrue);
                                }
                                CFRelease(windowsRef);
                            }
                            CFRelease(axApp);
                        }
                    }

                    double scale = backing_scale_for_rect(bestRect);
                    int rl = (int)llround(bestRect.origin.x);
                    int rt = (int)llround(bestRect.origin.y);
                    int rw = (int)llround(bestRect.size.width);
                    int rh = (int)llround(bestRect.size.height);

                    printf("{\\"id\\":%ld,\\"ok\\":true,\\"found\\":true,\\"focused\\":%s,\\"pid\\":%ld,\\"backingScaleFactor\\":%.2f,\\"title\\":",
                        id, is_focused ? "true" : "false", matched_pid, scale);
                    print_json_escaped([matched_title UTF8String] ?: "");
                    printf(",\\"rect\\":{\\"left\\":%d,\\"top\\":%d,\\"width\\":%d,\\"height\\":%d}}\\n",
                        rl, rt, rw, rh);
                    fflush(stdout);
                    continue;
                }
                if (strcmp(op, "setCursor") == 0) {
                    int px = (int)extract_json_long(line, "x", 0);
                    int py = (int)extract_json_long(line, "y", 0);
                    int last_err = 0;
                    if (!AXIsProcessTrusted()) {
                        last_err = 5;
                    } else {
                        CGWarpMouseCursorPosition(CGPointMake((CGFloat)px, (CGFloat)py));
                        CGAssociateMouseAndMouseCursorPosition(true);
                    }
                    int cx = px, cy = py;
                    read_cursor_point(&cx, &cy);
                    printf("{\\"id\\":%ld,\\"ok\\":true,\\"lastError\\":%d,\\"cursor\\":{\\"x\\":%d,\\"y\\":%d}}\\n",
                        id, last_err, cx, cy);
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
                    read_cursor_point(&cx, &cy);
                    if (!AXIsProcessTrusted()) {
                        last_err = 5;
                    } else {
                        post_quartz_button(eventSource, cx, cy, bch, is_down, 1);
                        if (is_down) held_btn = (bch == 'r') ? 2 : ((bch == 'm') ? 3 : 1);
                        else held_btn = 0;
                    }
                    printf("{\\"id\\":%ld,\\"ok\\":true,\\"lastError\\":%d,\\"cursor\\":{\\"x\\":%d,\\"y\\":%d}}\\n",
                        id, last_err, cx, cy);
                    fflush(stdout);
                    continue;
                }
                if (strcmp(op, "execute") == 0) {
                    uint64_t t_start = now_ns();
                    int dispatched = 0, sent_count = 0, skipped_dups = 0, last_err = 0;
                    int last_px = 0, last_py = 0;
                    read_cursor_point(&last_px, &last_py);
                    bool has_last = true;

                    bool on_console = true, login_done = true;
                    long sid = 0;
                    inspect_cg_session(&on_console, &sid, &login_done);
                    bool ready = on_console && login_done && (AXIsProcessTrusted() ? true : false);
                    if (!ready) last_err = 5;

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
                            (void)strtol(p, &endp, 10); if (!endp || *endp != ',') break; p = endp + 1;
                            (void)strtol(p, &endp, 10); if (!endp || *endp != ',') break; p = endp + 1;
                            double t_ms = strtod(p, &endp); if (!endp || *endp != ',') break; p = endp + 1;
                            char act = *p; if (!act || p[1] != ',') break; p += 2;
                            char btn = *p; if (!btn) break; p += 1;
                            int clicks = 1;
                            if (*p == ',') {
                                p += 1;
                                clicks = (int)strtol(p, &endp, 10);
                                if (clicks < 1) clicks = 1;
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
                                if (!has_last || px != last_px || py != last_py) {
                                    post_quartz_move(eventSource, px, py, px - last_px, py - last_py, held_btn);
                                    last_px = px; last_py = py; has_last = true;
                                    usleep(95000);
                                    t_start = now_ns();
                                    base_t = t_ms;
                                }
                                post_quartz_button(eventSource, last_px, last_py, btn, true, clicks);
                                held_btn = (btn == 'r') ? 2 : ((btn == 'm') ? 3 : 1);
                                sent_count++;
                            } else if (act == 'u') {
                                post_quartz_button(eventSource, last_px, last_py, btn, false, clicks);
                                held_btn = 0;
                                sent_count++;
                            } else {
                                if (!has_last || px != last_px || py != last_py) {
                                    post_quartz_move(eventSource, px, py, px - last_px, py - last_py, held_btn);
                                    last_px = px; last_py = py; has_last = true;
                                    sent_count++;
                                } else {
                                    skipped_dups++;
                                    sent_count++;
                                }
                            }
                            dispatched++;
                        }
                    }

                    double elapsed_ms = (double)(now_ns() - t_start) / 1000000.0;
                    int cx = last_px, cy = last_py;
                    read_cursor_point(&cx, &cy);
                    printf("{\\"id\\":%ld,\\"ok\\":true,\\"dispatched\\":%d,\\"sentCount\\":%d,\\"skippedDuplicateMoves\\":%d,\\"lastError\\":%d,\\"elapsedMs\\":%.3f,\\"cursor\\":{\\"x\\":%d,\\"y\\":%d}}\\n",
                        id, dispatched, sent_count, skipped_dups, last_err, elapsed_ms, cx, cy);
                    fflush(stdout);
                    continue;
                }

                printf("{\\"id\\":%ld,\\"ok\\":false,\\"error\\":\\"unknown op\\"}\\n", id);
                fflush(stdout);
            }
        }

        free(line);
        if (eventSource) CFRelease(eventSource);
    }
    return 0;
}
`;

/**
 * Compile the macOS Quartz Objective-C helper once per user/session/arch (`x64` or `arm64`).
 */
export function ensureMacOSHelperBinary(
	options: MacOSHelperOptions = {},
): string {
	const env = options.env ?? process.env;
	const platform = options.platform ?? process.platform;
	const arch = options.arch ?? process.arch;
	const clang = options.clangPath ?? findMacOSCompiler(env, platform);
	if (!clang) {
		throw new Error(
			"macOS native pointer helper requires Xcode Command Line Tools clang ('xcode-select --install')",
		);
	}

	const session = resolveUserSessionIdentity({ env, platform: "darwin" });
	const cacheDir = options.cacheDir ?? session.binDir;
	fs.mkdirSync(cacheDir, { recursive: true, mode: 0o700 });

	const hash = createHash("sha256")
		.update(MACOS_HELPER_OBJC)
		.digest("hex")
		.slice(0, 16);
	const exePath = path.join(cacheDir, `crimson-macos-pointer-${arch}-${hash}`);
	if (fs.existsSync(exePath)) return exePath;

	const clangArch = arch === "arm64" ? "arm64" : "x86_64";
	const unique = `${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
	const srcPath = path.join(cacheDir, `crimson-macos-pointer-${unique}.m`);
	const tmpExePath = path.join(cacheDir, `crimson-macos-pointer-${unique}`);

	try {
		fs.writeFileSync(srcPath, MACOS_HELPER_OBJC, {
			encoding: "utf-8",
			mode: 0o600,
		});
		execFileSync(
			clang,
			[
				"-O2",
				"-fobjc-arc",
				"-arch",
				clangArch,
				"-framework",
				"ApplicationServices",
				"-framework",
				"AppKit",
				"-framework",
				"Foundation",
				"-o",
				tmpExePath,
				srcPath,
			],
			{ stdio: "pipe" },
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
 * Persistent macOS Quartz pointer helper client (`macos_quartz`, `x64` & `arm64`).
 */
export class MacOSPointerHelper implements NativePointerTransport {
	private readonly client: PersistentNdjsonHelper;
	private readonly options: MacOSHelperOptions;

	constructor(options: MacOSHelperOptions = {}) {
		this.options = options;
		this.client = new PersistentNdjsonHelper({
			label: "macOS Quartz pointer",
			resolveExecutable: () => {
				const session = resolveUserSessionIdentity({
					env: options.env,
					platform: "darwin",
				});
				return {
					exePath: ensureMacOSHelperBinary(options),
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
		const env = this.options.env ?? process.env;
		const platform = this.options.platform ?? process.platform;
		if (!isMacOSHelperAvailable(env, platform)) {
			return {
				cursor: { x: 0, y: 0 },
				bounds: { left: 0, top: 0, width: 1440, height: 900 },
				inputAvailable: false,
				reason:
					"macos_missing_clang: install Xcode Command Line Tools ('xcode-select --install') to compile the Quartz pointer helper",
				mechanism: "macos_quartz",
				cursorDomainId: computeCursorDomainId({ platform: "darwin", env }),
				nativeError: 5,
			};
		}

		const res = await this.client.send({ op: "getState" }, 5_000);
		const inputAvailable = Boolean(res.inputAvailable);
		const sessionId =
			typeof res.sessionId === "number" ? res.sessionId : undefined;
		const cursorDomainId = computeCursorDomainId({
			platform: "darwin",
			mechanism: "macos_quartz",
			macosSessionId: sessionId,
			env,
		});
		const reason = inputAvailable
			? `ok (macos_quartz session=${sessionId ?? "console"} scale=${res.backingScaleFactor ?? 1}x)`
			: String(
					res.reason ??
						`macos_tcc_accessibility_denied: ${MACOS_TCC_SETUP_HINT}`,
				);

		return {
			cursor: {
				x: Number(res.cursor?.x ?? 0),
				y: Number(res.cursor?.y ?? 0),
			},
			bounds: {
				left: Number(res.bounds?.left ?? 0),
				top: Number(res.bounds?.top ?? 0),
				width: Math.max(1, Number(res.bounds?.width ?? 1440)),
				height: Math.max(1, Number(res.bounds?.height ?? 900)),
			},
			inputAvailable,
			reason,
			mechanism: "macos_quartz",
			cursorDomainId,
			sessionId,
			backingScaleFactor:
				typeof res.backingScaleFactor === "number" ? res.backingScaleFactor : 1,
			...(inputAvailable ? {} : { nativeError: 5, win32Error: 5 }),
		};
	}

	async executeTrajectory(
		samples: NativeExecuteSample[],
	): Promise<NativeExecuteResult> {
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
			mechanism: "macos_quartz",
		};
	}

	async sendButton(
		action: "down" | "up",
		button: MouseButton,
	): Promise<{ cursor: Point2D }> {
		const res = await this.client.send({ op: "button", action, button }, 5_000);
		if (Number(res.lastError ?? 0) !== 0) {
			throw new Error(
				`macOS Quartz button ${action} failed: ${MACOS_TCC_SETUP_HINT}`,
			);
		}
		return {
			cursor: {
				x: Number(res.cursor?.x ?? 0),
				y: Number(res.cursor?.y ?? 0),
			},
		};
	}

	async setCursorPos(x: number, y: number): Promise<{ cursor: Point2D }> {
		const res = await this.client.send(
			{ op: "setCursor", x: Math.round(x), y: Math.round(y) },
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

let sharedMacOSHelper: MacOSPointerHelper | null = null;

export function getSharedMacOSHelper(
	options?: MacOSHelperOptions,
): MacOSPointerHelper {
	if (!sharedMacOSHelper) {
		sharedMacOSHelper = new MacOSPointerHelper(options);
	}
	return sharedMacOSHelper;
}

export async function disposeSharedMacOSHelper(): Promise<void> {
	if (!sharedMacOSHelper) return;
	const h = sharedMacOSHelper;
	sharedMacOSHelper = null;
	await h.dispose();
}
