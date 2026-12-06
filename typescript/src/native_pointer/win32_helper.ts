/**
 * Persistent native Win32 pointer helper using C#/.NET Framework `csc.exe`,
 * `SetCursorPos`, and `mouse_event` over a single stdin/stdout NDJSON pipe.
 *
 * - Compiled once per user/session into `os.tmpdir()` (content-hashed) and kept
 *   resident as a single child process.
 * - Targets the calling process's own Windows session (`ProcessIdToSessionId` +
 *   `OpenInputDesktop`) so concurrent RDP / multi-session workers never inject
 *   into Console Session 0/1 by mistake.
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
	type NativeWindowRect,
	PersistentNdjsonHelper,
	parseNativeWindowInfo,
	type WindowLookupQuery,
} from "./ndjson_helper.js";
import {
	computeCursorDomainId,
	resolveUserSessionIdentity,
} from "./session_lock.js";
import type { MouseButton, Point2D } from "./trajectory.js";

export type Win32WindowRect = NativeWindowRect;
export type Win32WindowInfo = NativeWindowInfo;
export type Win32PointerState = NativePointerState;
export type Win32ExecuteSample = NativeExecuteSample;
export type Win32ExecuteResult = NativeExecuteResult;
export type { NativePointerTransport, WindowLookupQuery };

// C# 5 source compiled once via .NET Framework csc.exe into per-user/session os.tmpdir().
const WIN32_HELPER_CS = `
using System;
using System.Collections;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace CrimsonNativePointer {
    internal static class Program {
        private const int SM_XVIRTUALSCREEN = 76;
        private const int SM_YVIRTUALSCREEN = 77;
        private const int SM_CXVIRTUALSCREEN = 78;
        private const int SM_CYVIRTUALSCREEN = 79;

        private const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
        private const uint MOUSEEVENTF_LEFTUP = 0x0004;
        private const uint MOUSEEVENTF_RIGHTDOWN = 0x0008;
        private const uint MOUSEEVENTF_RIGHTUP = 0x0010;
        private const uint MOUSEEVENTF_MIDDLEDOWN = 0x0020;
        private const uint MOUSEEVENTF_MIDDLEUP = 0x0040;

        private const int SW_RESTORE = 9;
        private const uint ASFW_ANY = 0xFFFFFFFF;
        private const int UOI_NAME = 2;
        private const uint DESKTOP_WRITEOBJECTS = 0x0080;
        private static readonly IntPtr DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = new IntPtr(-4);

        [StructLayout(LayoutKind.Sequential)]
        private struct POINT {
            public int X;
            public int Y;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RECT {
            public int Left;
            public int Top;
            public int Right;
            public int Bottom;
        }

        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetProcessDpiAwarenessContext(IntPtr dpiFlag);

        [DllImport("shcore.dll")]
        private static extern int SetProcessDpiAwareness(int value);

        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool GetCursorPos(out POINT lpPoint);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetCursorPos(int X, int Y);

        [DllImport("user32.dll")]
        private static extern int GetSystemMetrics(int nIndex);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern void mouse_event(uint dwFlags, uint dx, uint dy, uint dwData, UIntPtr dwExtraInfo);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryPerformanceCounter(out long lpPerformanceCount);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryPerformanceFrequency(out long lpFrequency);

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentProcessId();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

        [DllImport("kernel32.dll")]
        private static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("winmm.dll")]
        private static extern uint timeBeginPeriod(uint uPeriod);

        [DllImport("winmm.dll")]
        private static extern uint timeEndPeriod(uint uPeriod);

        [DllImport("user32.dll")]
        private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern bool IsIconic(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetWindowTextLength(IntPtr hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool GetClientRect(IntPtr hWnd, out RECT lpRect);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool ClientToScreen(IntPtr hWnd, ref POINT lpPoint);

        [DllImport("user32.dll")]
        private static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll")]
        private static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern bool BringWindowToTop(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        [DllImport("user32.dll")]
        private static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentThreadId();

        [DllImport("user32.dll")]
        private static extern bool AllowSetForegroundWindow(uint dwProcessId);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr GetThreadDesktop(uint dwThreadId);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetUserObjectInformation(IntPtr hObj, int nIndex, StringBuilder pvInfo, int nLength, out int lpnLengthNeeded);

        private static long _qpcFreq = 1;

        private static void EnableDpiAwareness() {
            try {
                if (SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)) return;
            } catch { }
            try {
                if (SetProcessDpiAwareness(2) == 0) return;
            } catch { }
            try {
                SetProcessDPIAware();
            } catch { }
        }

        private static string QueryDesktopObjectName(IntPtr hDesk) {
            if (hDesk == IntPtr.Zero) return "";
            var sb = new StringBuilder(256);
            int needed;
            if (GetUserObjectInformation(hDesk, UOI_NAME, sb, sb.Capacity * 2, out needed)) {
                return sb.ToString();
            }
            return "";
        }

        private static void InspectSessionAndDesktop(out int sessionId, out int consoleSessionId, out string desktopName) {
            uint sid = 0;
            if (!ProcessIdToSessionId(GetCurrentProcessId(), out sid)) {
                sid = 0;
            }
            sessionId = (int)sid;
            uint csid = WTSGetActiveConsoleSessionId();
            consoleSessionId = csid == 0xFFFFFFFF ? -1 : (int)csid;

            string name = "";
            IntPtr hInput = OpenInputDesktop(0, false, DESKTOP_WRITEOBJECTS);
            if (hInput != IntPtr.Zero) {
                try {
                    name = QueryDesktopObjectName(hInput);
                } finally {
                    CloseDesktop(hInput);
                }
            }
            if (string.IsNullOrEmpty(name)) {
                IntPtr hThreadDesk = GetThreadDesktop(GetCurrentThreadId());
                name = QueryDesktopObjectName(hThreadDesk);
            }
            desktopName = string.IsNullOrEmpty(name) ? "default" : name;
        }

        private static Dictionary<string, object> ReadCursor(out bool ok, out int err) {
            POINT pt;
            ok = GetCursorPos(out pt);
            err = ok ? 0 : Marshal.GetLastWin32Error();
            var d = new Dictionary<string, object>();
            d["x"] = pt.X;
            d["y"] = pt.Y;
            return d;
        }

        private static Dictionary<string, object> ReadCursor() {
            bool ok;
            int err;
            return ReadCursor(out ok, out err);
        }

        private static Dictionary<string, object> ReadBounds() {
            int left = GetSystemMetrics(SM_XVIRTUALSCREEN);
            int top = GetSystemMetrics(SM_YVIRTUALSCREEN);
            int width = GetSystemMetrics(SM_CXVIRTUALSCREEN);
            int height = GetSystemMetrics(SM_CYVIRTUALSCREEN);
            if (width <= 0) width = 1;
            if (height <= 0) height = 1;
            var d = new Dictionary<string, object>();
            d["left"] = left;
            d["top"] = top;
            d["width"] = width;
            d["height"] = height;
            return d;
        }

        private static int ClampNorm(int v) {
            if (v < 0) return 0;
            if (v > 65535) return 65535;
            return v;
        }

        private static void DenormalizePixel(int nx, int ny, out int x, out int y) {
            int left = GetSystemMetrics(SM_XVIRTUALSCREEN);
            int top = GetSystemMetrics(SM_YVIRTUALSCREEN);
            int width = GetSystemMetrics(SM_CXVIRTUALSCREEN);
            int height = GetSystemMetrics(SM_CYVIRTUALSCREEN);
            if (width <= 1) width = 2;
            if (height <= 1) height = 2;
            x = left + (int)Math.Round(((double)ClampNorm(nx) * (double)(width - 1)) / 65535.0);
            y = top + (int)Math.Round(((double)ClampNorm(ny) * (double)(height - 1)) / 65535.0);
        }

        private static bool PositionCursor(int x, int y, out int win32Error) {
            bool ok = SetCursorPos(x, y);
            win32Error = ok ? 0 : Marshal.GetLastWin32Error();
            return ok;
        }

        private static uint ButtonFlag(string action, string button) {
            bool isDown = string.Equals(action, "down", StringComparison.OrdinalIgnoreCase);
            if (string.Equals(button, "right", StringComparison.OrdinalIgnoreCase)) {
                return isDown ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP;
            }
            if (string.Equals(button, "middle", StringComparison.OrdinalIgnoreCase)) {
                return isDown ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_MIDDLEUP;
            }
            return isDown ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
        }

        private static bool DispatchButtonOnly(uint flag, out int win32Error) {
            POINT probe;
            if (!GetCursorPos(out probe)) {
                int probeErr = Marshal.GetLastWin32Error();
                win32Error = probeErr != 0 ? probeErr : 5;
                return false;
            }
            mouse_event(flag, 0, 0, 0, UIntPtr.Zero);
            win32Error = 0;
            return true;
        }

        private static void WaitUntilTicks(long targetTicks) {
            long now;
            QueryPerformanceCounter(out now);
            while (now < targetTicks) {
                double remainMs = (double)(targetTicks - now) * 1000.0 / (double)_qpcFreq;
                if (remainMs > 2.2) {
                    int sleepMs = (int)(remainMs - 1.5);
                    if (sleepMs < 1) sleepMs = 1;
                    Thread.Sleep(sleepMs);
                } else {
                    Thread.SpinWait(25);
                }
                QueryPerformanceCounter(out now);
            }
        }

        private static double GetDouble(Dictionary<string, object> dict, string key, double fallback) {
            object val;
            if (!dict.TryGetValue(key, out val) || val == null) return fallback;
            return Convert.ToDouble(val);
        }

        private static int GetInt(Dictionary<string, object> dict, string key, int fallback) {
            object val;
            if (!dict.TryGetValue(key, out val) || val == null) return fallback;
            return Convert.ToInt32(val);
        }

        private static string GetString(Dictionary<string, object> dict, string key, string fallback) {
            object val;
            if (!dict.TryGetValue(key, out val) || val == null) return fallback;
            return Convert.ToString(val);
        }

        private static string ReadWindowTitle(IntPtr hWnd) {
            int len = GetWindowTextLength(hWnd);
            if (len <= 0) return "";
            var sb = new StringBuilder(len + 1);
            GetWindowText(hWnd, sb, sb.Capacity);
            return sb.ToString();
        }

        private static string ReadWindowClass(IntPtr hWnd) {
            var sb = new StringBuilder(128);
            GetClassName(hWnd, sb, sb.Capacity);
            return sb.ToString();
        }

        private sealed class WindowCandidate {
            public IntPtr Hwnd;
            public uint Pid;
            public string Title;
            public string ClassName;
            public RECT Rect;
            public int Score;
        }

        private static WindowCandidate FindTargetWindow(int targetPid, string titleQuery) {
            bool hasPid = targetPid > 0;
            bool hasTitle = !string.IsNullOrEmpty(titleQuery);
            if (!hasPid && !hasTitle) return null;

            uint mySessionId = 0;
            bool haveMySession = ProcessIdToSessionId(GetCurrentProcessId(), out mySessionId);

            WindowCandidate best = null;
            EnumWindows(delegate(IntPtr hWnd, IntPtr lParam) {
                if (!IsWindowVisible(hWnd)) return true;
                RECT rc;
                if (!GetWindowRect(hWnd, out rc)) return true;
                int w = rc.Right - rc.Left;
                int h = rc.Bottom - rc.Top;
                if (w < 50 || h < 50) return true;

                uint pid;
                GetWindowThreadProcessId(hWnd, out pid);

                uint winSessionId;
                if (haveMySession && ProcessIdToSessionId(pid, out winSessionId) && winSessionId != mySessionId) {
                    return true;
                }

                string title = ReadWindowTitle(hWnd);
                string cls = ReadWindowClass(hWnd);

                bool pidMatch = hasPid && ((int)pid == targetPid);
                bool titleMatch = hasTitle && !string.IsNullOrEmpty(title) &&
                    title.IndexOf(titleQuery, StringComparison.OrdinalIgnoreCase) >= 0;

                if (hasPid && hasTitle) {
                    if (!pidMatch && !titleMatch) return true;
                } else if (hasPid) {
                    if (!pidMatch) return true;
                } else if (hasTitle) {
                    if (!titleMatch) return true;
                }

                int score = 0;
                if (pidMatch) score += 100;
                if (titleMatch) score += 80;
                if (cls.StartsWith("Chrome_WidgetWin", StringComparison.OrdinalIgnoreCase)) score += 20;
                if (best == null || score > best.Score ||
                    (score == best.Score && (w * h) > ((best.Rect.Right - best.Rect.Left) * (best.Rect.Bottom - best.Rect.Top)))) {
                    best = new WindowCandidate {
                        Hwnd = hWnd,
                        Pid = pid,
                        Title = title,
                        ClassName = cls,
                        Rect = rc,
                        Score = score
                    };
                }
                return true;
            }, IntPtr.Zero);

            return best;
        }

        private static Dictionary<string, object> BuildWindowResponse(int id, WindowCandidate cand, bool focus) {
            var res = new Dictionary<string, object>();
            res["id"] = id;
            res["ok"] = true;
            if (cand == null) {
                res["found"] = false;
                res["focused"] = false;
                return res;
            }

            if (focus) {
                if (IsIconic(cand.Hwnd)) {
                    ShowWindow(cand.Hwnd, SW_RESTORE);
                }
                if (GetForegroundWindow() != cand.Hwnd) {
                    AllowSetForegroundWindow(ASFW_ANY);
                    BringWindowToTop(cand.Hwnd);
                    SetForegroundWindow(cand.Hwnd);
                }
                if (GetForegroundWindow() != cand.Hwnd) {
                    IntPtr fg = GetForegroundWindow();
                    uint fgPid;
                    uint fgThread = fg != IntPtr.Zero ? GetWindowThreadProcessId(fg, out fgPid) : 0;
                    uint curThread = GetCurrentThreadId();
                    uint targetPid;
                    uint targetThread = GetWindowThreadProcessId(cand.Hwnd, out targetPid);
                    bool attachedFg = false;
                    bool attachedTarget = false;
                    try {
                        if (fgThread != 0 && fgThread != curThread) {
                            attachedFg = AttachThreadInput(curThread, fgThread, true);
                        }
                        if (targetThread != 0 && targetThread != curThread) {
                            attachedTarget = AttachThreadInput(curThread, targetThread, true);
                        }
                        BringWindowToTop(cand.Hwnd);
                        SetForegroundWindow(cand.Hwnd);
                    } finally {
                        if (attachedTarget) AttachThreadInput(curThread, targetThread, false);
                        if (attachedFg) AttachThreadInput(curThread, fgThread, false);
                    }
                }
            }

            RECT wr;
            GetWindowRect(cand.Hwnd, out wr);
            RECT cr;
            GetClientRect(cand.Hwnd, out cr);
            POINT origin = new POINT { X = 0, Y = 0 };
            ClientToScreen(cand.Hwnd, ref origin);

            var rectDict = new Dictionary<string, object>();
            rectDict["left"] = wr.Left;
            rectDict["top"] = wr.Top;
            rectDict["width"] = wr.Right - wr.Left;
            rectDict["height"] = wr.Bottom - wr.Top;

            var clientDict = new Dictionary<string, object>();
            clientDict["left"] = origin.X;
            clientDict["top"] = origin.Y;
            clientDict["width"] = cr.Right - cr.Left;
            clientDict["height"] = cr.Bottom - cr.Top;

            res["found"] = true;
            res["focused"] = GetForegroundWindow() == cand.Hwnd;
            res["pid"] = (int)cand.Pid;
            res["title"] = cand.Title;
            res["rect"] = rectDict;
            res["clientRect"] = clientDict;
            return res;
        }

        private static Dictionary<string, object> HandleExecute(int id, Dictionary<string, object> req) {
            var list = req.ContainsKey("samples") ? req["samples"] as IList : null;
            int dispatched = 0;
            int sentCount = 0;
            int skippedDuplicateMoves = 0;
            int lastError = 0;
            long startTicks;
            QueryPerformanceCounter(out startTicks);

            POINT initialPt;
            bool cursorAccessible = GetCursorPos(out initialPt);
            if (!cursorAccessible) {
                int initErr = Marshal.GetLastWin32Error();
                lastError = initErr != 0 ? initErr : 5;
            }

            if (cursorAccessible && list != null && list.Count > 0) {
                int lastPx = initialPt.X;
                int lastPy = initialPt.Y;
                bool hasLastPos = true;

                timeBeginPeriod(1);
                try {
                    QueryPerformanceCounter(out startTicks);
                    double baseT = -1.0;
                    for (int i = 0; i < list.Count; i++) {
                        var s = list[i] as Dictionary<string, object>;
                        if (s == null) continue;
                        double tMs = GetDouble(s, "tMs", 0.0);
                        if (baseT < 0.0) baseT = tMs;
                        double relMs = tMs - baseT;
                        if (relMs > 0.0) {
                            long targetTicks = startTicks + (long)(relMs * (double)_qpcFreq / 1000.0);
                            WaitUntilTicks(targetTicks);
                        }

                        int px;
                        int py;
                        if (s.ContainsKey("x") && s.ContainsKey("y")) {
                            px = GetInt(s, "x", 0);
                            py = GetInt(s, "y", 0);
                        } else {
                            int nx = GetInt(s, "nx", 0);
                            int ny = GetInt(s, "ny", 0);
                            DenormalizePixel(nx, ny, out px, out py);
                        }
                        string action = GetString(s, "action", "move");
                        string button = GetString(s, "button", "left");

                        int err = 0;
                        if (string.Equals(action, "down", StringComparison.OrdinalIgnoreCase)) {
                            // Never call SetCursorPos on button down when the move phase already placed
                            // the cursor on target — calling SetCursorPos at dt=0ms before LEFTDOWN
                            // injects a synthetic zero-delta WM_MOUSEMOVE that wipes out pre-click stillness.
                            if (!hasLastPos || px != lastPx || py != lastPy) {
                                bool posOk = PositionCursor(px, py, out err);
                                if (posOk) {
                                    lastPx = px;
                                    lastPy = py;
                                    hasLastPos = true;
                                    Thread.Sleep(95);
                                    QueryPerformanceCounter(out startTicks);
                                    baseT = tMs;
                                }
                            }
                            int btnErr;
                            if (DispatchButtonOnly(ButtonFlag(action, button), out btnErr)) {
                                sentCount += 1;
                            } else if (err == 0) {
                                err = btnErr;
                            }
                        } else if (string.Equals(action, "up", StringComparison.OrdinalIgnoreCase)) {
                            // Never call SetCursorPos on button up — releasing in place avoids a synthetic
                            // 0ms drag WM_MOUSEMOVE while buttons=1 immediately before WM_LBUTTONUP.
                            int btnErr;
                            if (DispatchButtonOnly(ButtonFlag(action, button), out btnErr)) {
                                sentCount += 1;
                            } else {
                                err = btnErr;
                            }
                        } else {
                            // Hardware mice only emit HID reports when integer pixel coordinates change.
                            // Skipping unchanged integer pixels prevents synthetic movementX=0,movementY=0 spam.
                            if (!hasLastPos || px != lastPx || py != lastPy) {
                                bool posOk = PositionCursor(px, py, out err);
                                if (posOk) {
                                    lastPx = px;
                                    lastPy = py;
                                    hasLastPos = true;
                                    sentCount += 1;
                                }
                            } else {
                                skippedDuplicateMoves += 1;
                                sentCount += 1;
                            }
                        }
                        if (err != 0 && lastError == 0) lastError = err;
                        dispatched++;
                    }
                } finally {
                    timeEndPeriod(1);
                }
            } else if (!cursorAccessible && list != null) {
                dispatched = list.Count;
            }

            long endTicks;
            QueryPerformanceCounter(out endTicks);
            double elapsedMs = (double)(endTicks - startTicks) * 1000.0 / (double)_qpcFreq;

            var res = new Dictionary<string, object>();
            res["id"] = id;
            res["ok"] = true;
            res["dispatched"] = dispatched;
            res["sentCount"] = sentCount;
            res["skippedDuplicateMoves"] = skippedDuplicateMoves;
            res["lastError"] = lastError;
            res["elapsedMs"] = Math.Round(elapsedMs, 3);
            res["cursor"] = ReadCursor();
            return res;
        }

        public static int Main(string[] args) {
            EnableDpiAwareness();
            QueryPerformanceFrequency(out _qpcFreq);
            if (_qpcFreq <= 0) _qpcFreq = 10000000;

            Console.InputEncoding = new UTF8Encoding(false);
            Console.OutputEncoding = new UTF8Encoding(false);

            var serializer = new JavaScriptSerializer();
            serializer.MaxJsonLength = int.MaxValue;

            string line;
            while ((line = Console.In.ReadLine()) != null) {
                if (string.IsNullOrWhiteSpace(line)) continue;
                int id = 0;
                try {
                    var req = serializer.DeserializeObject(line) as Dictionary<string, object>;
                    if (req == null) continue;
                    id = GetInt(req, "id", 0);
                    string op = GetString(req, "op", "");

                    if (string.Equals(op, "quit", StringComparison.OrdinalIgnoreCase)) {
                        var bye = new Dictionary<string, object>();
                        bye["id"] = id;
                        bye["ok"] = true;
                        Console.Out.WriteLine(serializer.Serialize(bye));
                        Console.Out.Flush();
                        break;
                    }

                    Dictionary<string, object> res;
                    if (string.Equals(op, "ping", StringComparison.OrdinalIgnoreCase)) {
                        res = new Dictionary<string, object>();
                        res["id"] = id;
                        res["ok"] = true;
                    } else if (string.Equals(op, "getState", StringComparison.OrdinalIgnoreCase)) {
                        bool cursorOk;
                        int cursorErr;
                        int sessionId;
                        int consoleSessionId;
                        string desktopName;
                        InspectSessionAndDesktop(out sessionId, out consoleSessionId, out desktopName);
                        res = new Dictionary<string, object>();
                        res["id"] = id;
                        res["ok"] = true;
                        res["cursor"] = ReadCursor(out cursorOk, out cursorErr);
                        res["inputAvailable"] = cursorOk;
                        res["win32Error"] = cursorErr;
                        res["sessionId"] = sessionId;
                        res["consoleSessionId"] = consoleSessionId;
                        res["desktopName"] = desktopName;
                        res["bounds"] = ReadBounds();
                    } else if (string.Equals(op, "execute", StringComparison.OrdinalIgnoreCase)) {
                        res = HandleExecute(id, req);
                    } else if (string.Equals(op, "button", StringComparison.OrdinalIgnoreCase)) {
                        string action = GetString(req, "action", "down");
                        string button = GetString(req, "button", "left");
                        int btnErr;
                        DispatchButtonOnly(ButtonFlag(action, button), out btnErr);
                        res = new Dictionary<string, object>();
                        res["id"] = id;
                        res["ok"] = true;
                        res["lastError"] = btnErr;
                        res["cursor"] = ReadCursor();
                    } else if (string.Equals(op, "setCursor", StringComparison.OrdinalIgnoreCase)) {
                        int x;
                        int y;
                        if (req.ContainsKey("x") && req.ContainsKey("y")) {
                            x = GetInt(req, "x", 0);
                            y = GetInt(req, "y", 0);
                        } else {
                            int nx = GetInt(req, "nx", 0);
                            int ny = GetInt(req, "ny", 0);
                            DenormalizePixel(nx, ny, out x, out y);
                        }
                        int setErr;
                        PositionCursor(x, y, out setErr);
                        res = new Dictionary<string, object>();
                        res["id"] = id;
                        res["ok"] = true;
                        res["lastError"] = setErr;
                        res["cursor"] = ReadCursor();
                    } else if (string.Equals(op, "focusWindow", StringComparison.OrdinalIgnoreCase)) {
                        int pid = GetInt(req, "pid", 0);
                        string title = GetString(req, "title", "");
                        var cand = FindTargetWindow(pid, title);
                        res = BuildWindowResponse(id, cand, true);
                    } else if (string.Equals(op, "getWindowRect", StringComparison.OrdinalIgnoreCase)) {
                        int pid = GetInt(req, "pid", 0);
                        string title = GetString(req, "title", "");
                        var cand = FindTargetWindow(pid, title);
                        res = BuildWindowResponse(id, cand, false);
                    } else {
                        res = new Dictionary<string, object>();
                        res["id"] = id;
                        res["ok"] = false;
                        res["error"] = "unknown op: " + op;
                    }

                    Console.Out.WriteLine(serializer.Serialize(res));
                    Console.Out.Flush();
                } catch (Exception ex) {
                    var err = new Dictionary<string, object>();
                    err["id"] = id;
                    err["ok"] = false;
                    err["error"] = ex.Message;
                    Console.Out.WriteLine(serializer.Serialize(err));
                    Console.Out.Flush();
                }
            }
            return 0;
        }
    }
}
`;

export interface Win32HelperOptions {
	/** Directory inside `os.tmpdir()` for the cached compiled executable. */
	cacheDir?: string;
	/** Explicit path to `csc.exe` (defaults to .NET Framework 4.x `csc.exe`). */
	cscPath?: string;
	/** Optional environment map for per-user/per-session directory resolution. */
	env?: NodeJS.ProcessEnv;
}

/** Locate the built-in Windows .NET Framework C# compiler (`csc.exe`). */
export function findCscPath(
	env: NodeJS.ProcessEnv = process.env,
	platform: NodeJS.Platform = process.platform,
): string | null {
	if (platform !== "win32") return null;
	if (env.CRIMSON_CSC_PATH && fs.existsSync(env.CRIMSON_CSC_PATH)) {
		return env.CRIMSON_CSC_PATH;
	}
	const sysRoot = env.SystemRoot || env.WINDIR || "C:\\Windows";
	const candidates = [
		path.join(sysRoot, "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe"),
		path.join(sysRoot, "Microsoft.NET", "Framework", "v4.0.30319", "csc.exe"),
	];
	for (const candidate of candidates) {
		if (fs.existsSync(candidate)) return candidate;
	}
	return null;
}

/** Whether the native Win32 pointer helper can compile/run on this host. */
export function isWin32HelperAvailable(
	env: NodeJS.ProcessEnv = process.env,
	platform: NodeJS.Platform = process.platform,
): boolean {
	return findCscPath(env, platform) !== null;
}

/**
 * Compile the Win32 helper once into the isolated per-user/per-session `os.tmpdir()`
 * cache directory keyed by architecture and content hash.
 */
export function ensureWin32HelperBinary(options?: Win32HelperOptions): string {
	const csc = options?.cscPath ?? findCscPath(options?.env);
	if (!csc) {
		throw new Error(
			"Win32 native pointer helper requires Windows .NET Framework csc.exe",
		);
	}

	const sessionIdentity = resolveUserSessionIdentity({
		env: options?.env,
		platform: "win32",
	});
	const cacheDir = options?.cacheDir ?? sessionIdentity.binDir;
	fs.mkdirSync(cacheDir, { recursive: true });

	const hash = createHash("sha256")
		.update(WIN32_HELPER_CS)
		.digest("hex")
		.slice(0, 16);
	const exePath = path.join(
		cacheDir,
		`crimson-win32-pointer-${process.arch}-${hash}.exe`,
	);
	if (fs.existsSync(exePath)) return exePath;

	const unique = `${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
	const srcPath = path.join(cacheDir, `crimson-pointer-${unique}.cs`);
	const tmpExePath = path.join(cacheDir, `crimson-pointer-${unique}.exe`);

	try {
		fs.writeFileSync(srcPath, WIN32_HELPER_CS, "utf-8");
		execFileSync(
			csc,
			[
				"/nologo",
				"/optimize+",
				"/target:exe",
				"/r:System.Web.Extensions.dll",
				`/out:${tmpExePath}`,
				srcPath,
			],
			{ stdio: "pipe", windowsHide: true },
		);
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
				// Best-effort cleanup in os.tmpdir().
			}
		}
	}
}

/**
 * Persistent client managing one resident Win32 native pointer helper process.
 */
export class Win32PointerHelper implements NativePointerTransport {
	private readonly client: PersistentNdjsonHelper;

	constructor(options: Win32HelperOptions = {}) {
		this.client = new PersistentNdjsonHelper({
			label: "Win32 pointer",
			resolveExecutable: () => {
				const session = resolveUserSessionIdentity({
					env: options.env,
					platform: "win32",
				});
				return {
					exePath: ensureWin32HelperBinary(options),
					helpersDir: session.helpersDir,
					env: options.env,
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

	async getState(): Promise<Win32PointerState> {
		const res = await this.client.send({ op: "getState" }, 5_000);
		const inputAvailable =
			res.inputAvailable === undefined ? true : Boolean(res.inputAvailable);
		const win32Error =
			typeof res.win32Error === "number" ? res.win32Error : undefined;
		const sessionId =
			typeof res.sessionId === "number" ? res.sessionId : undefined;
		const desktopName =
			typeof res.desktopName === "string" && res.desktopName
				? res.desktopName
				: "default";
		const cursorDomainId = computeCursorDomainId({
			platform: "win32",
			mechanism: "win32_user32",
			win32SessionId: sessionId,
			win32DesktopName: desktopName,
		});
		const reason = inputAvailable
			? `ok (win32 session=${sessionId ?? 0} desktop=${desktopName})`
			: `win32_input_desktop_denied: session=${sessionId ?? 0} desktop=${desktopName} win32Error=${win32Error ?? 5}`;

		return {
			cursor: {
				x: Number(res.cursor?.x ?? 0),
				y: Number(res.cursor?.y ?? 0),
			},
			bounds: {
				left: Number(res.bounds?.left ?? 0),
				top: Number(res.bounds?.top ?? 0),
				width: Math.max(1, Number(res.bounds?.width ?? 1)),
				height: Math.max(1, Number(res.bounds?.height ?? 1)),
			},
			inputAvailable,
			reason,
			mechanism: "win32_user32",
			cursorDomainId,
			sessionId,
			desktopName,
			win32Error,
			nativeError: win32Error,
		};
	}

	async executeTrajectory(
		samples: Win32ExecuteSample[],
	): Promise<Win32ExecuteResult> {
		const maxT = samples.length > 0 ? samples[samples.length - 1].tMs : 0;
		const timeoutMs = Math.max(15_000, Math.ceil(maxT) + 10_000);
		const res = await this.client.send({ op: "execute", samples }, timeoutMs);
		return {
			dispatched: Number(res.dispatched ?? 0),
			sentCount:
				typeof res.sentCount === "number"
					? res.sentCount
					: Number(res.dispatched ?? 0),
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
			mechanism: "win32_user32",
		};
	}

	async sendButton(
		action: "down" | "up",
		button: MouseButton,
	): Promise<{ cursor: Point2D }> {
		const res = await this.client.send({ op: "button", action, button }, 5_000);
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
		const payload: Record<string, unknown> = {
			op: "setCursor",
			x: Math.round(x),
			y: Math.round(y),
		};
		if (normalized) {
			payload.nx = normalized.nx;
			payload.ny = normalized.ny;
		}
		const res = await this.client.send(payload, 5_000);
		return {
			cursor: {
				x: Number(res.cursor?.x ?? x),
				y: Number(res.cursor?.y ?? y),
			},
		};
	}

	async focusWindow(query: WindowLookupQuery): Promise<Win32WindowInfo> {
		const res = await this.client.send(
			{ op: "focusWindow", pid: query.pid ?? 0, title: query.title ?? "" },
			5_000,
		);
		return parseNativeWindowInfo(res);
	}

	async getWindowRect(query: WindowLookupQuery): Promise<Win32WindowInfo> {
		const res = await this.client.send(
			{ op: "getWindowRect", pid: query.pid ?? 0, title: query.title ?? "" },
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

let sharedHelper: Win32PointerHelper | null = null;

/** Return the process-wide persistent Win32 pointer helper instance. */
export function getSharedWin32Helper(
	options?: Win32HelperOptions,
): Win32PointerHelper {
	if (!sharedHelper) {
		sharedHelper = new Win32PointerHelper(options);
	}
	return sharedHelper;
}

/** Dispose the process-wide shared helper, if any. */
export async function disposeSharedWin32Helper(): Promise<void> {
	if (!sharedHelper) return;
	const helper = sharedHelper;
	sharedHelper = null;
	await helper.dispose();
}
