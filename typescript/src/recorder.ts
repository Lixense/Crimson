/**
 * Crimson Recorder: stealth user-flow & network/WebSocket recorder, AutomatiQ-
 * style bundle exporter, replay engine, and Python/TypeScript code generator.
 *
 * Schema: `crimson.recording.v1` (byte-compatible with python/src/crimson/recorder.py).
 *
 * Stealth invariant:
 * - Network traffic, WebSocket frames, navigations, dialogs, and tabs are
 *   captured 100% passively from Playwright's BrowserContext/Page listeners.
 * - DOM interaction listeners run strictly inside a CDP isolated world
 *   (`__crimson_utility__`) bound via `Runtime.addBinding(..., { executionContextName })`.
 *   Main-world `window`, `console`, `Element.prototype`, `EventTarget.prototype`,
 *   `fetch`, and `XMLHttpRequest` are NEVER touched.
 */
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import type {
	Browser,
	BrowserContext,
	CDPSession,
	Dialog,
	Frame,
	Locator,
	Page,
	Request,
	Response,
	WebSocket,
} from "playwright-core";
import { LIBRARY_VERSION } from "./__version__.js";
import { humanizeBrowser } from "./_humanize_playwright.js";
import { atomicWriteJson } from "./atomic-json.js";
import { OS_NAMES } from "./fingerprints.js";
import { launchOptionsOf, launchOs, type OsName, utilsDeps } from "./utils.js";

export const RECORDING_FORMAT = "crimson.recording.v1" as const;
export const REDACTED_VALUE = "[REDACTED]" as const;
export const ISOLATED_WORLD_NAME = "__crimson_utility__" as const;
export const ISOLATED_BINDING_NAME = "__crimson_utility_emit" as const;
export const DEFAULT_MAX_BODY_BYTES = 262_144;
export const DEFAULT_INPUT_DEBOUNCE_MS = 450;
export const DEFAULT_SCROLL_DEBOUNCE_MS = 300;

const SENSITIVE_HEADERS = new Set([
	"authorization",
	"proxy-authorization",
	"cookie",
	"set-cookie",
	"x-api-key",
	"x-auth-token",
	"x-csrf-token",
]);

const SENSITIVE_KEYS = new Set([
	"password",
	"passwd",
	"secret",
	"token",
	"access_token",
	"refresh_token",
	"api_key",
	"apikey",
	"client_secret",
]);

const API_RESOURCE_TYPES = new Set(["fetch", "xhr"]);

const BINARY_CONTENT_TYPE_RE =
	/^(?:image|audio|video|font)\/|^application\/(?:octet-stream|pdf|zip|gzip|x-gzip|x-tar|x-7z-compressed|x-rar-compressed|wasm|protobuf|grpc|msgpack|vnd\.|x-font|font-)/i;

const IGNORED_NAV_PREFIXES = ["about:blank", "chrome://", "devtools://"];
const IGNORED_NET_PREFIXES = [
	"data:",
	"blob:",
	"devtools:",
	"chrome-extension:",
];

const STEP_KINDS = [
	"navigate",
	"click",
	"dblclick",
	"input",
	"keypress",
	"select",
	"check",
	"uncheck",
	"submit",
	"scroll",
	"tab_open",
	"tab_close",
	"tab_switch",
	"dialog",
] as const;
export type RecordingStepType = (typeof STEP_KINDS)[number];

export interface RecordingBBox {
	x: number;
	y: number;
	width: number;
	height: number;
}

export interface RecordingTarget {
	primary_selector: string | null;
	fallbacks: string[];
	role: string | null;
	name: string | null;
	tag: string | null;
	text: string | null;
	input_type: string | null;
	bbox: RecordingBBox | null;
}

export interface RecordingScroll {
	x: number;
	y: number;
	delta_x: number;
	delta_y: number;
}

export interface RecordingDialog {
	type: string;
	message: string;
	default_value: string | null;
}

export type RecordingStepValue = string | string[] | boolean | null;

export interface RecordingStep {
	id: string;
	ts_ms: number;
	type: RecordingStepType;
	page_id: string;
	frame_url: string;
	url: string;
	target: RecordingTarget | null;
	value: RecordingStepValue;
	key: string | null;
	scroll: RecordingScroll | null;
	dialog: RecordingDialog | null;
	redacted: boolean;
	triggered_request_ids: string[];
	triggered_ws_ids: string[];
}

export interface RecordingNetworkEntry {
	id: string;
	ts_ms: number;
	duration_ms: number;
	page_id: string;
	frame_url: string;
	caused_by_step_id: string | null;
	resource_type: string;
	method: string;
	url: string;
	status: number | null;
	status_text: string | null;
	content_type: string | null;
	initiator: string | null;
	request_headers: Record<string, string>;
	post_data: string | null;
	response_headers: Record<string, string>;
	response_body: unknown;
	response_truncated: boolean;
	response_binary: boolean;
	response_size: number;
	is_json: boolean;
	failed: boolean;
	failure_text: string | null;
}

export interface RecordingWebSocketFrame {
	direction: "sent" | "received";
	ts_ms: number;
	payload: string | null;
	truncated: boolean;
	binary: boolean;
	caused_by_step_id: string | null;
}

export interface RecordingWebSocket {
	id: string;
	page_id: string;
	url: string;
	caused_by_step_id: string | null;
	opened_at_ms: number;
	closed_at_ms: number | null;
	frames: RecordingWebSocketFrame[];
}

export interface RecordingMetadata {
	redacted_passwords: boolean;
	redacted_secrets: boolean;
	max_body_bytes: number;
	recorder: "crimson-ts" | "crimson-py";
	version: string;
}

export interface RecordingSummary {
	total_steps: number;
	total_requests: number;
	api_requests: number;
	websocket_frames: number;
	pages_visited: string[];
	domains: string[];
}

export interface CrimsonRecording {
	format: typeof RECORDING_FORMAT;
	session_id: string;
	started_at: string;
	ended_at: string;
	duration_ms: number;
	start_url: string;
	target_os: string;
	metadata: RecordingMetadata;
	summary: RecordingSummary;
	steps: RecordingStep[];
	network: RecordingNetworkEntry[];
	websockets: RecordingWebSocket[];
}

export interface CrimsonRecorderOptions {
	output?: string | null;
	bundleDir?: string | null;
	redactPasswords?: boolean;
	redactSecrets?: boolean;
	maxBodyBytes?: number;
	inputDebounceMs?: number;
	scrollDebounceMs?: number;
	captureNetworkBodies?: boolean;
	captureWebSockets?: boolean;
	targetOs?: string | null;
	handleDialogs?: "accept" | "dismiss" | "none";
}

export interface ReplayRecordingOptions {
	humanize?: boolean;
	variables?: Record<string, string>;
	timeoutMs?: number;
	stepDelayMs?: number;
	strict?: boolean;
}

export interface ReplayStepError {
	step_id: string;
	type: RecordingStepType;
	message: string;
}

export interface ReplayResult {
	ok: boolean;
	stepsExecuted: number;
	stepsFailed: number;
	errors: ReplayStepError[];
	finalUrl: string;
	pages: Page[];
}

export interface GenerateCodeOptions {
	language?: "typescript" | "python";
	lang?: "typescript" | "python";
}

interface RawDomEvent {
	type: RecordingStepType;
	frame_url?: string;
	url?: string;
	target?: Partial<RecordingTarget> | null;
	value?: RecordingStepValue;
	key?: string | null;
	scroll?: RecordingScroll | null;
	is_password?: boolean;
}

interface PendingRequestState {
	entry: RecordingNetworkEntry;
	startPerfMs: number;
}

interface CdpSessionState {
	session: CDPSession;
	pageId: string;
	isolatedContextIds: Set<number>;
	onCreated: (params: any) => void;
	onDestroyed: (params: any) => void;
	onCleared: () => void;
	onBinding: (params: any) => void;
	onFrameNavigated: (params: any) => void;
	onFrameAttached: (params: any) => void;
}

function emptyTarget(): RecordingTarget {
	return {
		primary_selector: null,
		fallbacks: [],
		role: null,
		name: null,
		tag: null,
		text: null,
		input_type: null,
		bbox: null,
	};
}

function normalizeTarget(
	raw?: Partial<RecordingTarget> | null,
): RecordingTarget {
	if (!raw) return emptyTarget();
	const fallbacks = Array.isArray(raw.fallbacks)
		? Array.from(
				new Set(
					raw.fallbacks.filter(
						(s): s is string => typeof s === "string" && s.length > 0,
					),
				),
			)
		: [];
	const primary =
		typeof raw.primary_selector === "string" && raw.primary_selector.length > 0
			? raw.primary_selector
			: (fallbacks[0] ?? null);
	let bbox: RecordingBBox | null = null;
	if (
		raw.bbox &&
		typeof raw.bbox.x === "number" &&
		typeof raw.bbox.y === "number" &&
		typeof raw.bbox.width === "number" &&
		typeof raw.bbox.height === "number"
	) {
		bbox = {
			x: Math.round(raw.bbox.x * 10) / 10,
			y: Math.round(raw.bbox.y * 10) / 10,
			width: Math.round(raw.bbox.width * 10) / 10,
			height: Math.round(raw.bbox.height * 10) / 10,
		};
	}
	return {
		primary_selector: primary,
		fallbacks: fallbacks.filter((s) => s !== primary),
		role: typeof raw.role === "string" ? raw.role : null,
		name: typeof raw.name === "string" ? raw.name : null,
		tag: typeof raw.tag === "string" ? raw.tag : null,
		text: typeof raw.text === "string" ? raw.text : null,
		input_type: typeof raw.input_type === "string" ? raw.input_type : null,
		bbox,
	};
}

function isSensitiveKey(key: string): boolean {
	const lowered = key.trim().toLowerCase();
	if (SENSITIVE_KEYS.has(lowered)) return true;
	return (
		lowered.includes("password") ||
		lowered.includes("passwd") ||
		lowered.endsWith("_secret") ||
		lowered.endsWith("_token") ||
		lowered === "api_key" ||
		lowered === "apikey"
	);
}

function redactHeaders(
	headers: Record<string, string>,
	redactSecrets: boolean,
): Record<string, string> {
	const out: Record<string, string> = {};
	for (const [k, v] of Object.entries(headers)) {
		const lower = k.toLowerCase();
		if (redactSecrets && SENSITIVE_HEADERS.has(lower)) {
			out[lower] = REDACTED_VALUE;
		} else {
			out[lower] = v;
		}
	}
	return out;
}

function redactJsonValue(value: unknown, redactSecrets: boolean): unknown {
	if (!redactSecrets || value === null || value === undefined) return value;
	if (Array.isArray(value)) {
		return value.map((item) => redactJsonValue(item, redactSecrets));
	}
	if (typeof value === "object") {
		const out: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
			if (isSensitiveKey(k) && (typeof v !== "object" || v === null)) {
				out[k] = v !== null && v !== undefined && v !== "" ? REDACTED_VALUE : v;
			} else {
				out[k] = redactJsonValue(v, redactSecrets);
			}
		}
		return out;
	}
	return value;
}

function redactPostData(
	raw: string | null,
	contentType: string | null,
	redactSecrets: boolean,
	maxBodyBytes: number,
): string | null {
	if (raw === null || raw === undefined || raw === "") return null;
	let out = raw;
	if (redactSecrets) {
		const ct = (contentType ?? "").toLowerCase();
		const trimmed = raw.trim();
		if (
			ct.includes("json") ||
			trimmed.startsWith("{") ||
			trimmed.startsWith("[")
		) {
			try {
				out = JSON.stringify(redactJsonValue(JSON.parse(trimmed), true));
			} catch {
				// Not valid JSON; fall through to raw check below.
			}
		} else if (
			ct.includes("application/x-www-form-urlencoded") ||
			(trimmed.includes("=") && !trimmed.includes("\n"))
		) {
			try {
				const params = new URLSearchParams(trimmed);
				let changed = false;
				for (const [k] of Array.from(params.entries())) {
					if (isSensitiveKey(k)) {
						params.set(k, REDACTED_VALUE);
						changed = true;
					}
				}
				if (changed) out = params.toString();
			} catch {
				// Leave unchanged on malformed form bodies.
			}
		}
	}
	if (Buffer.byteLength(out, "utf8") > maxBodyBytes) {
		out = Buffer.from(out, "utf8").subarray(0, maxBodyBytes).toString("utf8");
	}
	return out;
}

function looksBinaryBuffer(buf: Buffer): boolean {
	const sampleLen = Math.min(buf.length, 4096);
	if (sampleLen === 0) return false;
	let suspicious = 0;
	for (let i = 0; i < sampleLen; i++) {
		const b = buf[i];
		if (b === 0) return true;
		if (b < 0x09 || (b > 0x0d && b < 0x20)) suspicious++;
	}
	return suspicious / sampleLen > 0.12;
}

function isBinaryContentType(contentType: string | null): boolean {
	if (!contentType) return false;
	const mime = contentType.split(";")[0]?.trim() ?? "";
	if (!mime) return false;
	if (
		/^text\//i.test(mime) ||
		/json|xml|javascript|ecmascript|x-www-form-urlencoded|svg\+xml/i.test(mime)
	) {
		return false;
	}
	return BINARY_CONTENT_TYPE_RE.test(mime);
}

function isJsonContentType(contentType: string | null): boolean {
	if (!contentType) return false;
	return /\bjson\b|\+json\b/i.test(contentType);
}

function shouldIgnoreUrl(url: string, prefixes: string[]): boolean {
	const lower = url.toLowerCase();
	return prefixes.some((p) => lower.startsWith(p));
}

function buildDomCaptureScript(options: {
	bindingName: string;
	redactPasswords: boolean;
	inputDebounceMs: number;
	scrollDebounceMs: number;
}): string {
	// Runs STRICTLY inside the `__crimson_utility__` CDP isolated world.
	// Never accesses or writes properties on the page's main-world `window`.
	return `(() => {
	const STATE_KEY = "__crimson_utility_recorder_state__";
	if (globalThis[STATE_KEY] && globalThis[STATE_KEY].installed) {
		return;
	}
	const BINDING = ${JSON.stringify(options.bindingName)};
	const REDACT_PASSWORDS = ${JSON.stringify(options.redactPasswords)};
	const INPUT_DEBOUNCE_MS = ${JSON.stringify(options.inputDebounceMs)};
	const SCROLL_DEBOUNCE_MS = ${JSON.stringify(options.scrollDebounceMs)};
	const SPECIAL_KEYS = new Set([
		"Enter", "Tab", "Escape", "ArrowUp", "ArrowDown",
		"ArrowLeft", "ArrowRight", "Home", "End", "PageUp", "PageDown"
	]);

	let pendingInput = null;
	let pendingInputTimer = null;
	let pendingScroll = null;
	let pendingScrollTimer = null;
	let lastScrollX = Math.round(window.scrollX || 0);
	let lastScrollY = Math.round(window.scrollY || 0);

	function emit(payload) {
		try {
			const fn = globalThis[BINDING];
			if (typeof fn === "function") {
				fn(JSON.stringify(payload));
			}
		} catch {
			// Isolated world might be tearing down during navigation.
		}
	}

	function esc(value) {
		if (typeof CSS !== "undefined" && typeof CSS.escape === "function") {
			return CSS.escape(value);
		}
		return String(value).replace(/[^a-zA-Z0-9_-]/g, (c) => "\\\\" + c);
	}

	function attrEsc(value) {
		return String(value).replace(/\\\\/g, "\\\\\\\\").replace(/"/g, '\\\\"');
	}

	function isUnique(selector, el) {
		try {
			const matches = document.querySelectorAll(selector);
			return matches.length === 1 && matches[0] === el;
		} catch {
			return false;
		}
	}

	function buildCssPath(el) {
		const parts = [];
		let cur = el;
		let depth = 0;
		while (cur && cur.nodeType === 1 && depth < 8) {
			const tag = cur.tagName.toLowerCase();
			if (cur.id) {
				const idSel = "#" + esc(cur.id);
				if (isUnique(idSel, el)) {
					parts.unshift(idSel);
					break;
				}
			}
			let part = tag;
			const parent = cur.parentElement;
			if (parent) {
				const siblings = Array.from(parent.children).filter(
					(c) => c.tagName === cur.tagName
				);
				if (siblings.length > 1) {
					const idx = siblings.indexOf(cur) + 1;
					part += ":nth-of-type(" + idx + ")";
				}
			}
			parts.unshift(part);
			const candidate = parts.join(" > ");
			if (isUnique(candidate, el)) {
				return candidate;
			}
			cur = parent;
			depth++;
		}
		return parts.join(" > ");
	}

	function inferRole(el, tag, inputType) {
		const explicit = el.getAttribute("role");
		if (explicit) return explicit.trim().toLowerCase();
		if (tag === "button") return "button";
		if (tag === "a" && el.hasAttribute("href")) return "link";
		if (tag === "select") return "combobox";
		if (tag === "textarea") return "textbox";
		if (tag === "form") return "form";
		if (tag === "input") {
			if (inputType === "checkbox") return "checkbox";
			if (inputType === "radio") return "radio";
			if (inputType === "submit" || inputType === "button" || inputType === "reset") {
				return "button";
			}
			if (inputType === "search") return "searchbox";
			return "textbox";
		}
		return null;
	}

	function getLabelText(el) {
		const aria = el.getAttribute("aria-label");
		if (aria && aria.trim()) return aria.trim().slice(0, 120);
		if (el.id) {
			try {
				const lbl = document.querySelector('label[for="' + attrEsc(el.id) + '"]');
				if (lbl && lbl.textContent && lbl.textContent.trim()) {
					return lbl.textContent.trim().slice(0, 120);
				}
			} catch {}
		}
		const wrapping = el.closest && el.closest("label");
		if (wrapping && wrapping.textContent && wrapping.textContent.trim()) {
			return wrapping.textContent.trim().replace(/\\s+/g, " ").slice(0, 120);
		}
		return null;
	}

	function extractTarget(rawEl) {
		const el = rawEl && rawEl.nodeType === 1 ? rawEl : rawEl && rawEl.parentElement;
		if (!el || el.nodeType !== 1) {
			return {
				primary_selector: null,
				fallbacks: [],
				role: null,
				name: null,
				tag: null,
				text: null,
				input_type: null,
				bbox: null,
			};
		}
		const tag = el.tagName.toLowerCase();
		const inputType = tag === "input" ? (el.getAttribute("type") || "text").toLowerCase() : null;
		const isPassword = inputType === "password";
		const candidates = [];

		const testId = el.getAttribute("data-testid");
		if (testId) candidates.push('[data-testid="' + attrEsc(testId) + '"]');
		const dataTest = el.getAttribute("data-test");
		if (dataTest) candidates.push('[data-test="' + attrEsc(dataTest) + '"]');
		const dataCy = el.getAttribute("data-cy");
		if (dataCy) candidates.push('[data-cy="' + attrEsc(dataCy) + '"]');
		if (el.id) {
			const idSel = "#" + esc(el.id);
			if (isUnique(idSel, el)) candidates.push(idSel);
		}
		const nameAttr = el.getAttribute("name");
		if (nameAttr) {
			const sel = tag + '[name="' + attrEsc(nameAttr) + '"]';
			if (isUnique(sel, el)) candidates.push(sel);
		}
		const ariaLabel = el.getAttribute("aria-label");
		if (ariaLabel) {
			const sel = tag + '[aria-label="' + attrEsc(ariaLabel) + '"]';
			if (isUnique(sel, el)) candidates.push(sel);
		}
		const placeholder = el.getAttribute("placeholder");
		if (placeholder) {
			const sel = tag + '[placeholder="' + attrEsc(placeholder) + '"]';
			if (isUnique(sel, el)) candidates.push(sel);
		}
		const cssPath = buildCssPath(el);
		if (cssPath) candidates.push(cssPath);

		const isFormControl = tag === "input" || tag === "textarea" || tag === "select";
		let visibleText = null;
		if (!isFormControl || (inputType === "submit" || inputType === "button")) {
			const rawTxt = tag === "input" ? el.value : (el.innerText || el.textContent);
			if (rawTxt && String(rawTxt).trim()) {
				visibleText = String(rawTxt).replace(/\\s+/g, " ").trim().slice(0, 120);
			}
		}
		if (visibleText && (tag === "button" || tag === "a") && visibleText.length <= 60) {
			candidates.push("text=" + visibleText);
		}

		const dedup = [];
		for (const c of candidates) {
			if (c && !dedup.includes(c)) dedup.push(c);
		}
		const primary = dedup[0] || null;
		const fallbacks = dedup.slice(1, 9);

		let bbox = null;
		try {
			const r = el.getBoundingClientRect();
			if (r) {
				bbox = {
					x: Math.round(r.x * 10) / 10,
					y: Math.round(r.y * 10) / 10,
					width: Math.round(r.width * 10) / 10,
					height: Math.round(r.height * 10) / 10,
				};
			}
		} catch {}

		const labelName = getLabelText(el);
		const accessibleName = isPassword
			? (labelName || placeholder || nameAttr || null)
			: (labelName || el.getAttribute("title") || placeholder || el.getAttribute("alt") || visibleText || null);

		return {
			primary_selector: primary,
			fallbacks,
			role: inferRole(el, tag, inputType),
			name: accessibleName ? String(accessibleName).slice(0, 120) : null,
			tag,
			text: visibleText,
			input_type: inputType,
			bbox,
		};
	}

	function flushPendingInput() {
		if (pendingInputTimer !== null) {
			clearTimeout(pendingInputTimer);
			pendingInputTimer = null;
		}
		if (!pendingInput) return;
		const payload = pendingInput;
		pendingInput = null;
		emit(payload);
	}

	function flushPendingScroll() {
		if (pendingScrollTimer !== null) {
			clearTimeout(pendingScrollTimer);
			pendingScrollTimer = null;
		}
		if (!pendingScroll) return;
		const payload = pendingScroll;
		pendingScroll = null;
		emit(payload);
	}

	function flushAll() {
		flushPendingInput();
		flushPendingScroll();
	}

	function pickActionElement(rawTarget) {
		if (!rawTarget || rawTarget.nodeType !== 1) {
			return rawTarget && rawTarget.parentElement ? rawTarget.parentElement : null;
		}
		if (rawTarget.closest) {
			const interactive = rawTarget.closest(
				'a, button, input, select, textarea, label, [role="button"], [role="link"], [role="checkbox"], [role="radio"], [data-testid]'
			);
			if (interactive) return interactive;
		}
		return rawTarget;
	}

	document.addEventListener(
		"click",
		(ev) => {
			if (!ev || ev.detail > 1) {
				// Let dblclick handler capture detail === 2 without double-counting.
				if (ev && ev.detail === 2) return;
			}
			const el = pickActionElement(ev.target);
			if (!el) return;
			// Avoid emitting a separate click before checkbox/radio change if already handled cleanly;
			// still flush pending text input from the previous field first.
			flushPendingInput();
			flushPendingScroll();
			const tag = el.tagName.toLowerCase();
			const inputType = tag === "input" ? (el.getAttribute("type") || "text").toLowerCase() : null;
			if (tag === "input" && (inputType === "checkbox" || inputType === "radio")) {
				return;
			}
			emit({
				type: "click",
				frame_url: location.href,
				url: location.href,
				target: extractTarget(el),
			});
		},
		{ capture: true, passive: true }
	);

	document.addEventListener(
		"dblclick",
		(ev) => {
			const el = pickActionElement(ev.target);
			if (!el) return;
			flushAll();
			emit({
				type: "dblclick",
				frame_url: location.href,
				url: location.href,
				target: extractTarget(el),
			});
		},
		{ capture: true, passive: true }
	);

	document.addEventListener(
		"input",
		(ev) => {
			const el = ev.target;
			if (!el || el.nodeType !== 1) return;
			const tag = el.tagName.toLowerCase();
			if (tag !== "input" && tag !== "textarea") return;
			const inputType = tag === "input" ? (el.getAttribute("type") || "text").toLowerCase() : null;
			if (inputType === "checkbox" || inputType === "radio" || inputType === "submit" || inputType === "button" || inputType === "file") {
				return;
			}
			const isPassword = inputType === "password";
			const rawValue = typeof el.value === "string" ? el.value : "";
			const nextTarget = extractTarget(el);
			const key = nextTarget.primary_selector || tag;
			if (pendingInput && pendingInput._key !== key) {
				flushPendingInput();
			}
			pendingInput = {
				_key: key,
				type: "input",
				frame_url: location.href,
				url: location.href,
				target: nextTarget,
				value: isPassword && REDACT_PASSWORDS ? ${JSON.stringify(REDACTED_VALUE)} : rawValue,
				is_password: isPassword,
			};
			if (pendingInputTimer !== null) clearTimeout(pendingInputTimer);
			pendingInputTimer = setTimeout(flushPendingInput, INPUT_DEBOUNCE_MS);
		},
		{ capture: true, passive: true }
	);

	document.addEventListener(
		"change",
		(ev) => {
			const el = ev.target;
			if (!el || el.nodeType !== 1) return;
			const tag = el.tagName.toLowerCase();
			const inputType = tag === "input" ? (el.getAttribute("type") || "text").toLowerCase() : null;
			if (tag === "select") {
				flushAll();
				emit({
					type: "select",
					frame_url: location.href,
					url: location.href,
					target: extractTarget(el),
					value: typeof el.value === "string" ? el.value : null,
				});
			} else if (tag === "input" && (inputType === "checkbox" || inputType === "radio")) {
				flushAll();
				emit({
					type: el.checked ? "check" : "uncheck",
					frame_url: location.href,
					url: location.href,
					target: extractTarget(el),
					value: Boolean(el.checked),
				});
			} else if (tag === "input" || tag === "textarea") {
				flushPendingInput();
			}
		},
		{ capture: true, passive: true }
	);

	document.addEventListener(
		"keydown",
		(ev) => {
			if (!ev) return;
			const isSpecial = SPECIAL_KEYS.has(ev.key);
			const isShortcut = (ev.ctrlKey || ev.metaKey) && ev.key && ev.key.length === 1;
			if (!isSpecial && !isShortcut) return;
			flushPendingInput();
			const keyName = isShortcut
				? (ev.metaKey ? "Meta+" : "Control+") + ev.key
				: ev.key;
			emit({
				type: "keypress",
				frame_url: location.href,
				url: location.href,
				target: extractTarget(ev.target),
				key: keyName,
			});
		},
		{ capture: true, passive: true }
	);

	document.addEventListener(
		"submit",
		(ev) => {
			const el = ev.target;
			if (!el || el.nodeType !== 1) return;
			flushAll();
			emit({
				type: "submit",
				frame_url: location.href,
				url: location.href,
				target: extractTarget(el),
			});
		},
		{ capture: true, passive: true }
	);

	document.addEventListener(
		"scroll",
		() => {
			const x = Math.round(window.scrollX || 0);
			const y = Math.round(window.scrollY || 0);
			const dx = x - lastScrollX;
			const dy = y - lastScrollY;
			if (dx === 0 && dy === 0) return;
			lastScrollX = x;
			lastScrollY = y;
			if (pendingScroll) {
				pendingScroll.scroll = {
					x,
					y,
					delta_x: pendingScroll.scroll.delta_x + dx,
					delta_y: pendingScroll.scroll.delta_y + dy,
				};
			} else {
				pendingScroll = {
					type: "scroll",
					frame_url: location.href,
					url: location.href,
					target: emptyTargetObj(),
					scroll: { x, y, delta_x: dx, delta_y: dy },
				};
			}
			if (pendingScrollTimer !== null) clearTimeout(pendingScrollTimer);
			pendingScrollTimer = setTimeout(flushPendingScroll, SCROLL_DEBOUNCE_MS);
		},
		{ capture: true, passive: true }
	);

	function emptyTargetObj() {
		return {
			primary_selector: null,
			fallbacks: [],
			role: null,
			name: null,
			tag: null,
			text: null,
			input_type: null,
			bbox: null,
		};
	}

	window.addEventListener("pagehide", flushAll, { capture: true, passive: true });
	window.addEventListener("beforeunload", flushAll, { capture: true, passive: true });

	globalThis[STATE_KEY] = { installed: true, flush: flushAll };
})();`;
}

function getContextFromTarget(
	target: Browser | BrowserContext,
): BrowserContext {
	if (typeof (target as Browser).contexts === "function") {
		const contexts = (target as Browser).contexts();
		if (contexts.length > 0) return contexts[0];
		throw new Error(
			"CrimsonRecorder: Browser has no active BrowserContext yet; pass a BrowserContext or open a context first.",
		);
	}
	return target as BrowserContext;
}

function detectTargetOs(target: Browser | BrowserContext | Page): string {
	try {
		return launchOs(launchOptionsOf(target));
	} catch {
		try {
			return OS_NAMES[utilsDeps.osName()] as OsName;
		} catch {
			return process.platform === "win32"
				? "windows"
				: process.platform === "darwin"
					? "macos"
					: "linux";
		}
	}
}

export class CrimsonRecorder {
	private readonly context: BrowserContext;
	private readonly options: Required<
		Pick<
			CrimsonRecorderOptions,
			| "redactPasswords"
			| "redactSecrets"
			| "maxBodyBytes"
			| "inputDebounceMs"
			| "scrollDebounceMs"
			| "captureNetworkBodies"
			| "captureWebSockets"
			| "handleDialogs"
		>
	> & {
		output: string | null;
		bundleDir: string | null;
		targetOs: string;
	};

	private running = false;
	private startedAtIso = "";
	private endedAtIso = "";
	private startedPerfMs = 0;
	private durationMs = 0;
	private sessionId = "";
	private startUrl = "";

	private stepCounter = 0;
	private reqCounter = 0;
	private wsCounter = 0;
	private pageCounter = 0;

	private readonly steps: RecordingStep[] = [];
	private readonly stepById = new Map<string, RecordingStep>();
	private readonly network: RecordingNetworkEntry[] = [];
	private readonly websockets: RecordingWebSocket[] = [];
	private readonly pendingRequests = new Map<Request, PendingRequestState>();
	private readonly pendingBodyReads = new Set<Promise<void>>();
	private readonly pageIds = new WeakMap<Page, string>();
	private readonly pageById = new Map<string, Page>();
	private readonly lastMainUrlByPage = new Map<string, string>();
	private readonly lastActionStepByPage = new Map<string, string>();
	private lastGlobalStepId: string | null = null;
	private lastGlobalActionStepId: string | null = null;

	private readonly contextListeners: Array<{
		emitter: any;
		event: string;
		fn: (...args: any[]) => void;
	}> = [];
	private readonly pageListeners = new WeakMap<
		Page,
		Array<{ event: string; fn: (...args: any[]) => void }>
	>();
	private readonly cdpSessions = new Set<CdpSessionState>();
	private readonly attachedCdpFrames = new WeakSet<Frame>();
	private readonly attachedPages = new WeakSet<Page>();
	private readonly domScript: string;

	constructor(
		target: Browser | BrowserContext,
		options: CrimsonRecorderOptions = {},
	) {
		this.context = getContextFromTarget(target);
		this.options = {
			output: options.output ?? null,
			bundleDir: options.bundleDir ?? null,
			redactPasswords: options.redactPasswords ?? true,
			redactSecrets: options.redactSecrets ?? true,
			maxBodyBytes: options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES,
			inputDebounceMs: options.inputDebounceMs ?? DEFAULT_INPUT_DEBOUNCE_MS,
			scrollDebounceMs: options.scrollDebounceMs ?? DEFAULT_SCROLL_DEBOUNCE_MS,
			captureNetworkBodies: options.captureNetworkBodies ?? true,
			captureWebSockets: options.captureWebSockets ?? true,
			targetOs: options.targetOs ?? detectTargetOs(target),
			handleDialogs: options.handleDialogs ?? "none",
		};
		this.domScript = buildDomCaptureScript({
			bindingName: ISOLATED_BINDING_NAME,
			redactPasswords: this.options.redactPasswords,
			inputDebounceMs: this.options.inputDebounceMs,
			scrollDebounceMs: this.options.scrollDebounceMs,
		});
	}

	/** Attach to the first page before the caller can navigate or interact. */
	async startPage(): Promise<Page> {
		if (this.running) throw new Error("Call startPage() before starting the recorder");
		const page = this.context.pages()[0] ?? (await this.context.newPage());
		await this.start();
		return page;
	}

	async start(): Promise<this> {
		if (this.running) return this;
		this.running = true;
		this.startedAtIso = new Date().toISOString();
		this.endedAtIso = this.startedAtIso;
		this.startedPerfMs = performance.now();
		this.sessionId = `rec_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`;

		const onPage = (page: Page) => {
			if (!this.running) return;
			const pageId = this.getOrAssignPageId(page);
			this.recordStep({
				type: "tab_open",
				pageId,
				frameUrl: safePageUrl(page),
				url: safePageUrl(page),
				target: null,
			});
			void this.attachPage(page);
		};
		this.addContextListener(this.context, "page", onPage);

		for (const page of this.context.pages()) {
			const pageId = this.getOrAssignPageId(page);
			const initialUrl = safePageUrl(page);
			if (
				!this.startUrl &&
				initialUrl &&
				!shouldIgnoreUrl(initialUrl, IGNORED_NAV_PREFIXES)
			) {
				this.startUrl = initialUrl;
			}
			this.lastMainUrlByPage.set(pageId, initialUrl);
			await this.attachPage(page);
		}
		return this;
	}

	async stop(): Promise<CrimsonRecording> {
		if (!this.running) {
			return this.toJSON();
		}

		// Flush any pending debounced input/scroll timers in live isolated worlds.
		const flushTasks: Promise<unknown>[] = [];
		for (const state of Array.from(this.cdpSessions)) {
			for (const contextId of Array.from(state.isolatedContextIds)) {
				flushTasks.push(
					state.session
						.send("Runtime.evaluate", {
							contextId,
							expression:
								'(() => { const s = globalThis["__crimson_utility_recorder_state__"]; if (s && typeof s.flush === "function") s.flush(); })()',
							returnByValue: false,
						})
						.catch(() => undefined),
				);
			}
		}
		if (flushTasks.length > 0) {
			await withTimeout(Promise.allSettled(flushTasks), 500);
		}

		this.running = false;
		this.endedAtIso = new Date().toISOString();
		this.durationMs = Math.max(
			0,
			Math.round(performance.now() - this.startedPerfMs),
		);

		// Wait briefly for in-flight response body reads so final API calls are captured.
		if (this.pendingBodyReads.size > 0) {
			await withTimeout(
				Promise.allSettled(Array.from(this.pendingBodyReads)),
				1500,
			);
		}

		// Detach CDP sessions & remove all listeners cleanly.
		for (const state of Array.from(this.cdpSessions)) {
			await this.detachCdpState(state);
		}
		this.cdpSessions.clear();

		for (const { emitter, event, fn } of this.contextListeners) {
			try {
				emitter.removeListener?.(event, fn);
			} catch {
				// Ignore already-closed emitters.
			}
		}
		this.contextListeners.length = 0;

		for (const page of this.pageById.values()) {
			this.removePageListeners(page);
		}

		const recording = this.toJSON();
		if (this.options.output) {
			saveRecording(this.options.output, recording);
		}
		if (this.options.bundleDir) {
			saveBundle(this.options.bundleDir, recording);
		}
		return recording;
	}

	toJSON(): CrimsonRecording {
		const pagesVisited: string[] = [];
		const seenPages = new Set<string>();
		const domainSet = new Set<string>();

		const addVisited = (rawUrl: string | null | undefined) => {
			if (!rawUrl || shouldIgnoreUrl(rawUrl, IGNORED_NAV_PREFIXES)) return;
			if (!seenPages.has(rawUrl)) {
				seenPages.add(rawUrl);
				pagesVisited.push(rawUrl);
			}
			try {
				const host = new URL(rawUrl).hostname;
				if (host) domainSet.add(host);
			} catch {
				// Ignore non-URL strings.
			}
		};

		if (this.startUrl) addVisited(this.startUrl);
		for (const step of this.steps) {
			if (step.type === "navigate" || step.type === "tab_open") {
				addVisited(step.url);
			}
		}
		for (const req of this.network) {
			try {
				const host = new URL(req.url).hostname;
				if (host) domainSet.add(host);
			} catch {
				// Ignore.
			}
		}

		const apiRequests = this.network.filter((r) =>
			API_RESOURCE_TYPES.has(r.resource_type),
		).length;
		const wsFrames = this.websockets.reduce(
			(sum, ws) => sum + ws.frames.length,
			0,
		);
		const durationMs = this.running
			? Math.max(0, Math.round(performance.now() - this.startedPerfMs))
			: this.durationMs;

		return {
			format: RECORDING_FORMAT,
			session_id: this.sessionId || `rec_${Date.now()}`,
			started_at: this.startedAtIso || new Date().toISOString(),
			ended_at: this.endedAtIso || new Date().toISOString(),
			duration_ms: durationMs,
			start_url: this.startUrl || pagesVisited[0] || "",
			target_os: this.options.targetOs,
			metadata: {
				redacted_passwords: this.options.redactPasswords,
				redacted_secrets: this.options.redactSecrets,
				max_body_bytes: this.options.maxBodyBytes,
				recorder: "crimson-ts",
				version: LIBRARY_VERSION,
			},
			summary: {
				total_steps: this.steps.length,
				total_requests: this.network.length,
				api_requests: apiRequests,
				websocket_frames: wsFrames,
				pages_visited: pagesVisited,
				domains: Array.from(domainSet).sort(),
			},
			steps: this.steps.map((s) => ({
				...s,
				target: s.target
					? { ...s.target, fallbacks: [...s.target.fallbacks] }
					: null,
				triggered_request_ids: [...s.triggered_request_ids],
				triggered_ws_ids: [...s.triggered_ws_ids],
			})),
			network: this.network.map((r) => ({ ...r })),
			websockets: this.websockets.map((ws) => ({
				...ws,
				frames: ws.frames.map((f) => ({ ...f })),
			})),
		};
	}

	get recording(): CrimsonRecording {
		return this.toJSON();
	}

	save(outputPath?: string): string {
		const targetPath = outputPath ?? this.options.output;
		if (!targetPath) {
			throw new Error("CrimsonRecorder.save() requires an output file path.");
		}
		return saveRecording(targetPath, this.toJSON());
	}

	saveBundle(bundleDir?: string): string {
		const targetDir = bundleDir ?? this.options.bundleDir;
		if (!targetDir) {
			throw new Error(
				"CrimsonRecorder.saveBundle() requires a bundle directory path.",
			);
		}
		return saveBundle(targetDir, this.toJSON());
	}

	private nowMs(): number {
		return Math.max(0, Math.round(performance.now() - this.startedPerfMs));
	}

	private getOrAssignPageId(page: Page): string {
		const existing = this.pageIds.get(page);
		if (existing) return existing;
		this.pageCounter++;
		const id = `page_${this.pageCounter}`;
		this.pageIds.set(page, id);
		this.pageById.set(id, page);
		return id;
	}

	private addContextListener(
		emitter: any,
		event: string,
		fn: (...args: any[]) => void,
	): void {
		if (typeof emitter?.on === "function") {
			emitter.on(event, fn);
			this.contextListeners.push({ emitter, event, fn });
		}
	}

	private addPageListener(
		page: Page,
		event: string,
		fn: (...args: any[]) => void,
	): void {
		if (typeof (page as any)?.on !== "function") return;
		(page as any).on(event, fn);
		let list = this.pageListeners.get(page);
		if (!list) {
			list = [];
			this.pageListeners.set(page, list);
		}
		list.push({ event, fn });
	}

	private removePageListeners(page: Page): void {
		const list = this.pageListeners.get(page);
		if (!list) return;
		for (const { event, fn } of list) {
			try {
				(page as any).removeListener?.(event, fn);
			} catch {
				// Ignore closed pages.
			}
		}
		this.pageListeners.delete(page);
	}

	private correlationStepId(pageId: string): string | null {
		return (
			this.lastActionStepByPage.get(pageId) ??
			this.lastGlobalActionStepId ??
			this.lastGlobalStepId
		);
	}

	private recordStep(input: {
		type: RecordingStepType;
		pageId: string;
		frameUrl: string;
		url: string;
		target: RecordingTarget | null;
		value?: RecordingStepValue;
		key?: string | null;
		scroll?: RecordingScroll | null;
		dialog?: RecordingDialog | null;
		redacted?: boolean;
	}): RecordingStep {
		this.stepCounter++;
		const id = `step_${String(this.stepCounter).padStart(3, "0")}`;
		const step: RecordingStep = {
			id,
			ts_ms: this.nowMs(),
			type: input.type,
			page_id: input.pageId,
			frame_url: input.frameUrl,
			url: input.url,
			target: input.target,
			value: input.value ?? null,
			key: input.key ?? null,
			scroll: input.scroll ?? null,
			dialog: input.dialog ?? null,
			redacted: Boolean(input.redacted),
			triggered_request_ids: [],
			triggered_ws_ids: [],
		};
		this.steps.push(step);
		this.stepById.set(id, step);
		this.lastGlobalStepId = id;
		if (
			input.type !== "scroll" &&
			input.type !== "tab_close" &&
			input.type !== "tab_switch"
		) {
			this.lastActionStepByPage.set(input.pageId, id);
			this.lastGlobalActionStepId = id;
		}
		if (
			!this.startUrl &&
			input.url &&
			!shouldIgnoreUrl(input.url, IGNORED_NAV_PREFIXES)
		) {
			this.startUrl = input.url;
		}
		return step;
	}

	private async attachPage(page: Page): Promise<void> {
		if (this.attachedPages.has(page)) return;
		this.attachedPages.add(page);
		const pageId = this.getOrAssignPageId(page);

		this.addPageListener(page, "framenavigated", (frame: Frame) => {
			if (!this.running) return;
			const frameUrl = safeFrameUrl(frame);
			if (frame === page.mainFrame()) {
				if (
					frameUrl &&
					!shouldIgnoreUrl(frameUrl, IGNORED_NAV_PREFIXES) &&
					this.lastMainUrlByPage.get(pageId) !== frameUrl
				) {
					this.lastMainUrlByPage.set(pageId, frameUrl);
					this.recordStep({
						type: "navigate",
						pageId,
						frameUrl,
						url: frameUrl,
						target: null,
					});
				}
			} else if (frameUrl && !shouldIgnoreUrl(frameUrl, IGNORED_NAV_PREFIXES)) {
				// Attempt isolated-world CDP attach for cross-origin OOPIFs.
				if (isCrossOriginFrame(page, frame)) {
					void this.attachFrameCdp(pageId, frame);
				}
			}
		});

		this.addPageListener(page, "frameattached", (frame: Frame) => {
			if (!this.running) return;
			if (frame !== page.mainFrame() && isCrossOriginFrame(page, frame)) {
				void this.attachFrameCdp(pageId, frame);
			}
		});

		this.addPageListener(page, "request", (request: Request) => {
			if (!this.running) return;
			const url = request.url();
			if (shouldIgnoreUrl(url, IGNORED_NET_PREFIXES)) return;
			this.reqCounter++;
			const id = `req_${String(this.reqCounter).padStart(3, "0")}`;
			const rawReqHeaders = safeHeaders(request);
			const contentType = rawReqHeaders["content-type"] ?? null;
			const causedBy = this.correlationStepId(pageId);
			let frameUrl = safePageUrl(page);
			try {
				const frame = request.frame();
				if (frame) frameUrl = safeFrameUrl(frame);
			} catch {
				// Detached frame.
			}
			const entry: RecordingNetworkEntry = {
				id,
				ts_ms: this.nowMs(),
				duration_ms: 0,
				page_id: pageId,
				frame_url: frameUrl,
				caused_by_step_id: causedBy,
				resource_type: request.resourceType(),
				method: request.method(),
				url,
				status: null,
				status_text: null,
				content_type: contentType,
				initiator: null,
				request_headers: redactHeaders(
					rawReqHeaders,
					this.options.redactSecrets,
				),
				post_data: redactPostData(
					request.postData(),
					contentType,
					this.options.redactSecrets,
					this.options.maxBodyBytes,
				),
				response_headers: {},
				response_body: null,
				response_truncated: false,
				response_binary: false,
				response_size: 0,
				is_json: false,
				failed: false,
				failure_text: null,
			};
			this.network.push(entry);
			this.pendingRequests.set(request, {
				entry,
				startPerfMs: performance.now(),
			});
			if (typeof (request as any).allHeaders === "function") {
				const headerTask = (request as any)
					.allHeaders()
					.then((all: Record<string, string>) => {
						entry.request_headers = redactHeaders(
							all,
							this.options.redactSecrets,
						);
						const ct = all["content-type"] ?? entry.content_type;
						if (ct && !entry.content_type) entry.content_type = ct;
					})
					.catch(() => undefined);
				this.pendingBodyReads.add(headerTask);
				void headerTask.finally(() => this.pendingBodyReads.delete(headerTask));
			}
			if (causedBy) {
				const step = this.stepById.get(causedBy);
				if (step && !step.triggered_request_ids.includes(id)) {
					step.triggered_request_ids.push(id);
				}
			}
		});

		this.addPageListener(page, "response", (response: Response) => {
			const request = response.request();
			const state = this.pendingRequests.get(request);
			if (!state) return;
			const { entry, startPerfMs } = state;
			entry.duration_ms = Math.max(
				0,
				Math.round(performance.now() - startPerfMs),
			);
			entry.status = response.status();
			entry.status_text = response.statusText() || null;
			const rawRespHeaders = safeResponseHeaders(response);
			entry.response_headers = redactHeaders(
				rawRespHeaders,
				this.options.redactSecrets,
			);
			if (typeof (response as any).allHeaders === "function") {
				const respHeaderTask = (response as any)
					.allHeaders()
					.then((all: Record<string, string>) => {
						entry.response_headers = redactHeaders(
							all,
							this.options.redactSecrets,
						);
						if (!entry.content_type && all["content-type"]) {
							entry.content_type = all["content-type"];
						}
					})
					.catch(() => undefined);
				this.pendingBodyReads.add(respHeaderTask);
				void respHeaderTask.finally(() =>
					this.pendingBodyReads.delete(respHeaderTask),
				);
			}
			const respContentType = rawRespHeaders["content-type"] ?? null;
			entry.content_type = respContentType;

			const contentLengthRaw = rawRespHeaders["content-length"];
			const contentLength = contentLengthRaw
				? Number.parseInt(contentLengthRaw, 10)
				: Number.NaN;
			if (Number.isFinite(contentLength) && contentLength >= 0) {
				entry.response_size = contentLength;
			}

			if (isBinaryContentType(respContentType)) {
				entry.response_binary = true;
				entry.response_truncated =
					Number.isFinite(contentLength) &&
					contentLength > this.options.maxBodyBytes;
				entry.response_body = null;
				entry.is_json = false;
				return;
			}

			if (
				Number.isFinite(contentLength) &&
				contentLength > this.options.maxBodyBytes
			) {
				entry.response_truncated = true;
				entry.response_body = null;
				entry.is_json = false;
				return;
			}

			if (!this.options.captureNetworkBodies) {
				return;
			}

			const readTask = this.readResponseBodySafe(response, entry);
			this.pendingBodyReads.add(readTask);
			void readTask.finally(() => this.pendingBodyReads.delete(readTask));
		});

		this.addPageListener(page, "requestfinished", (request: Request) => {
			const state = this.pendingRequests.get(request);
			if (state) {
				state.entry.duration_ms = Math.max(
					state.entry.duration_ms,
					Math.round(performance.now() - state.startPerfMs),
				);
				this.pendingRequests.delete(request);
			}
		});

		this.addPageListener(page, "requestfailed", (request: Request) => {
			const state = this.pendingRequests.get(request);
			if (state) {
				state.entry.duration_ms = Math.max(
					0,
					Math.round(performance.now() - state.startPerfMs),
				);
				state.entry.failed = true;
				state.entry.failure_text = request.failure()?.errorText ?? "failed";
				this.pendingRequests.delete(request);
			}
		});

		if (this.options.captureWebSockets) {
			this.addPageListener(page, "websocket", (ws: WebSocket) => {
				if (!this.running) return;
				this.wsCounter++;
				const id = `ws_${String(this.wsCounter).padStart(3, "0")}`;
				const causedBy = this.correlationStepId(pageId);
				const record: RecordingWebSocket = {
					id,
					page_id: pageId,
					url: ws.url(),
					caused_by_step_id: causedBy,
					opened_at_ms: this.nowMs(),
					closed_at_ms: null,
					frames: [],
				};
				this.websockets.push(record);
				if (causedBy) {
					const step = this.stepById.get(causedBy);
					if (step && !step.triggered_ws_ids.includes(id)) {
						step.triggered_ws_ids.push(id);
					}
				}
				const pushFrame = (
					direction: "sent" | "received",
					rawPayload: string | Buffer,
				) => {
					const isBuf = Buffer.isBuffer(rawPayload);
					const buf = isBuf ? rawPayload : Buffer.from(rawPayload, "utf8");
					const binary = isBuf && looksBinaryBuffer(buf);
					const truncated = buf.length > this.options.maxBodyBytes;
					const sliced = truncated
						? buf.subarray(0, this.options.maxBodyBytes)
						: buf;
					record.frames.push({
						direction,
						ts_ms: this.nowMs(),
						payload: binary ? null : sliced.toString("utf8"),
						truncated,
						binary,
						caused_by_step_id: this.correlationStepId(pageId) ?? causedBy,
					});
				};
				ws.on("framesent", (ev) => pushFrame("sent", ev.payload));
				ws.on("framereceived", (ev) => pushFrame("received", ev.payload));
				ws.on("close", () => {
					record.closed_at_ms = this.nowMs();
				});
			});
		}

		this.addPageListener(page, "dialog", (dialog: Dialog) => {
			if (!this.running) return;
			const pageUrl = safePageUrl(page);
			this.recordStep({
				type: "dialog",
				pageId,
				frameUrl: pageUrl,
				url: pageUrl,
				target: null,
				dialog: {
					type: dialog.type(),
					message: dialog.message(),
					default_value: dialog.defaultValue() || null,
				},
			});
			if (this.options.handleDialogs === "accept") {
				void dialog.accept().catch(() => undefined);
			} else if (this.options.handleDialogs === "dismiss") {
				void dialog.dismiss().catch(() => undefined);
			}
		});

		this.addPageListener(page, "close", () => {
			if (!this.running) return;
			const pageUrl = this.lastMainUrlByPage.get(pageId) ?? "";
			this.recordStep({
				type: "tab_close",
				pageId,
				frameUrl: pageUrl,
				url: pageUrl,
				target: null,
			});
			this.removePageListeners(page);
			for (const state of Array.from(this.cdpSessions)) {
				if (state.pageId === pageId) {
					void this.detachCdpState(state);
					this.cdpSessions.delete(state);
				}
			}
		});

		await this.attachPageCdp(page, pageId);

		// Also attach to any already-loaded cross-origin iframes.
		if (typeof page.frames === "function") {
			for (const frame of page.frames()) {
				if (frame !== page.mainFrame() && isCrossOriginFrame(page, frame)) {
					await this.attachFrameCdp(pageId, frame);
				}
			}
		}
	}

	private async readResponseBodySafe(
		response: Response,
		entry: RecordingNetworkEntry,
	): Promise<void> {
		try {
			const buf = await response.body();
			entry.response_size = Math.max(entry.response_size, buf.length);
			if (buf.length === 0) return;
			if (looksBinaryBuffer(buf)) {
				entry.response_binary = true;
				entry.response_truncated = buf.length > this.options.maxBodyBytes;
				entry.response_body = null;
				entry.is_json = false;
				return;
			}
			const truncated = buf.length > this.options.maxBodyBytes;
			const sliced = truncated
				? buf.subarray(0, this.options.maxBodyBytes)
				: buf;
			const text = sliced.toString("utf8");
			entry.response_truncated = truncated;
			if (
				!truncated &&
				(isJsonContentType(entry.content_type) ||
					text.trimStart().startsWith("{") ||
					text.trimStart().startsWith("["))
			) {
				try {
					const parsed = JSON.parse(text);
					entry.is_json = true;
					entry.response_body = redactJsonValue(
						parsed,
						this.options.redactSecrets,
					);
					return;
				} catch {
					// Fall back to plain UTF-8 text when Content-Type mislabels invalid JSON.
				}
			}
			entry.response_body = text;
		} catch {
			// Redirects, aborted requests, or evicted response bodies cannot be read.
		}
	}

	private async attachPageCdp(page: Page, pageId: string): Promise<void> {
		if (typeof this.context.newCDPSession !== "function") return;
		try {
			const session = await this.context.newCDPSession(page);
			await this.configureCdpSession(session, pageId);
		} catch {
			// Mocked or non-Chromium context: keep passive network recording only.
		}
	}

	private async attachFrameCdp(pageId: string, frame: Frame): Promise<void> {
		if (this.attachedCdpFrames.has(frame)) return;
		if (typeof this.context.newCDPSession !== "function") return;
		this.attachedCdpFrames.add(frame);
		try {
			const session = await this.context.newCDPSession(frame as any);
			await this.configureCdpSession(session, pageId);
		} catch {
			// Same-process frames share the page target CDP session.
		}
	}

	private async configureCdpSession(
		session: CDPSession,
		pageId: string,
	): Promise<void> {
		const isolatedContextIds = new Set<number>();

		const injectFrameWorld = async (frameId: string) => {
			if (!this.running || !frameId) return;
			try {
				const res = await session.send("Page.createIsolatedWorld", {
					frameId,
					worldName: ISOLATED_WORLD_NAME,
					grantUniveralAccess: false,
				});
				const ctxId = (res as any)?.executionContextId;
				if (typeof ctxId === "number") {
					isolatedContextIds.add(ctxId);
					await session.send("Runtime.evaluate", {
						contextId: ctxId,
						expression: this.domScript,
						returnByValue: false,
					});
				}
			} catch {
				// Frame may have detached or navigated away.
			}
		};

		const onCreated = (params: any) => {
			const ctx = params?.context;
			if (
				ctx &&
				ctx.name === ISOLATED_WORLD_NAME &&
				typeof ctx.id === "number"
			) {
				isolatedContextIds.add(ctx.id);
			}
		};
		const onDestroyed = (params: any) => {
			if (typeof params?.executionContextId === "number") {
				isolatedContextIds.delete(params.executionContextId);
			}
		};
		const onCleared = () => {
			isolatedContextIds.clear();
		};
		const onBinding = (params: any) => {
			if (!this.running) return;
			if (params?.name !== ISOLATED_BINDING_NAME) return;
			// Strictly accept calls originating from our isolated world only.
			if (!isolatedContextIds.has(params?.executionContextId)) return;
			if (typeof params?.payload !== "string") return;
			let event: RawDomEvent;
			try {
				event = JSON.parse(params.payload) as RawDomEvent;
			} catch {
				return;
			}
			const isPassword = Boolean(event.is_password);
			const redacted = isPassword && this.options.redactPasswords;
			const value: RecordingStepValue = redacted
				? REDACTED_VALUE
				: typeof event.value === "string" ||
						typeof event.value === "boolean" ||
						Array.isArray(event.value)
					? event.value
					: null;
			const page = this.pageById.get(pageId);
			const frameUrl = event.frame_url ?? (page ? safePageUrl(page) : "");
			const url = page ? safePageUrl(page) : (event.url ?? frameUrl);
			this.recordStep({
				type: event.type,
				pageId,
				frameUrl,
				url,
				target: normalizeTarget(event.target),
				value,
				key: typeof event.key === "string" ? event.key : null,
				scroll: event.scroll ?? null,
				redacted,
			});
		};
		const onFrameNavigated = (params: any) => {
			const frameId = params?.frame?.id;
			if (typeof frameId === "string") {
				void injectFrameWorld(frameId);
			}
		};
		const onFrameAttached = (params: any) => {
			const frameId = params?.frameId;
			if (typeof frameId === "string") {
				void injectFrameWorld(frameId);
			}
		};

		session.on("Runtime.executionContextCreated", onCreated);
		session.on("Runtime.executionContextDestroyed", onDestroyed);
		session.on("Runtime.executionContextsCleared", onCleared);
		session.on("Runtime.bindingCalled", onBinding);
		session.on("Page.frameNavigated", onFrameNavigated);
		session.on("Page.frameAttached", onFrameAttached);

		const state: CdpSessionState = {
			session,
			pageId,
			isolatedContextIds,
			onCreated,
			onDestroyed,
			onCleared,
			onBinding,
			onFrameNavigated,
			onFrameAttached,
		};
		this.cdpSessions.add(state);

		await session.send("Page.enable");
		await session.send("Runtime.enable");
		await session.send("Runtime.addBinding", {
			name: ISOLATED_BINDING_NAME,
			executionContextName: ISOLATED_WORLD_NAME,
		});
		await session.send("Page.addScriptToEvaluateOnNewDocument", {
			source: this.domScript,
			worldName: ISOLATED_WORLD_NAME,
		});

		// Inject into already-open frames inside this target.
		try {
			const tree = await session.send("Page.getFrameTree");
			const frameIds = collectFrameIds((tree as any)?.frameTree);
			for (const fid of frameIds) {
				await injectFrameWorld(fid);
			}
		} catch {
			// Best effort for initial frame tree.
		}
	}

	private async detachCdpState(state: CdpSessionState): Promise<void> {
		try {
			state.session.off("Runtime.executionContextCreated", state.onCreated);
			state.session.off("Runtime.executionContextDestroyed", state.onDestroyed);
			state.session.off("Runtime.executionContextsCleared", state.onCleared);
			state.session.off("Runtime.bindingCalled", state.onBinding);
			state.session.off("Page.frameNavigated", state.onFrameNavigated);
			state.session.off("Page.frameAttached", state.onFrameAttached);
			await state.session.detach();
		} catch {
			// Target may already be closed.
		}
	}
}

function collectFrameIds(node: any, out: string[] = []): string[] {
	if (!node) return out;
	if (typeof node.frame?.id === "string") {
		out.push(node.frame.id);
	}
	if (Array.isArray(node.childFrames)) {
		for (const child of node.childFrames) {
			collectFrameIds(child, out);
		}
	}
	return out;
}

function safePageUrl(page: Page): string {
	try {
		return page.url();
	} catch {
		return "";
	}
}

function safeFrameUrl(frame: Frame): string {
	try {
		return frame.url();
	} catch {
		return "";
	}
}

function safeHeaders(request: Request): Record<string, string> {
	try {
		return request.headers();
	} catch {
		return {};
	}
}

function safeResponseHeaders(response: Response): Record<string, string> {
	try {
		return response.headers();
	} catch {
		return {};
	}
}

function isCrossOriginFrame(page: Page, frame: Frame): boolean {
	try {
		const pageUrl = safePageUrl(page);
		const frameUrl = safeFrameUrl(frame);
		if (
			!pageUrl ||
			!frameUrl ||
			shouldIgnoreUrl(frameUrl, IGNORED_NAV_PREFIXES)
		) {
			return false;
		}
		return new URL(pageUrl).origin !== new URL(frameUrl).origin;
	} catch {
		return false;
	}
}

async function withTimeout<T>(
	promise: Promise<T>,
	ms: number,
): Promise<T | void> {
	let timer: NodeJS.Timeout | undefined;
	try {
		return await Promise.race([
			promise,
			new Promise<void>((resolve) => {
				timer = setTimeout(resolve, ms);
			}),
		]);
	} finally {
		if (timer !== undefined) clearTimeout(timer);
	}
}

export function saveRecording(
	filePath: string,
	recording: CrimsonRecording,
): string {
	const resolved = path.resolve(filePath);
	atomicWriteJson(resolved, recording);
	return resolved;
}

export function loadRecording(pathOrDir: string): CrimsonRecording {
	let resolved = path.resolve(pathOrDir);
	let text: string;
	try {
		if (fs.statSync(resolved).isDirectory()) {
			resolved = path.join(resolved, "recording.json");
		}
		text = fs.readFileSync(resolved, "utf8");
	} catch {
		throw new Error(
			"Cannot read the recording. Choose a readable JSON file or a bundle containing recording.json.",
		);
	}
	let raw: CrimsonRecording;
	try {
		raw = JSON.parse(text);
	} catch {
		throw new Error(
			"Invalid recording JSON. Check that the file was saved completely.",
		);
	}
	if (!raw || raw.format !== RECORDING_FORMAT) {
		throw new Error(
			`Unsupported recording format. Expected ${RECORDING_FORMAT}.`,
		);
	}
	return raw;
}

/** Check a workflow offline. Return recomputed counts without recorded content. */
export function inspectRecording(source: string | CrimsonRecording) {
	const data = typeof source === "string" ? loadRecording(source) : source;
	if (data?.format !== RECORDING_FORMAT) {
		throw new Error(
			`Unsupported recording format. Expected ${RECORDING_FORMAT}.`,
		);
	}
	const { steps, network = [], websockets = [] } = data;
	if (!Array.isArray(steps)) {
		throw new Error(
			"Expected a steps array. Choose recording.json rather than a bundle summary.",
		);
	}
	const actions: Partial<Record<RecordingStepType, number>> = {};
	let redacted = 0;
	for (const [index, step] of steps.entries()) {
		if (!STEP_KINDS.includes(step?.type)) {
			throw new Error(
				`Step ${index + 1} has a missing or unsupported action. Check the recording version.`,
			);
		}
		if (
			step.target != null &&
			(typeof step.target !== "object" || Array.isArray(step.target))
		) {
			throw new Error(
				`Step ${index + 1} has an invalid target. Expected an object or null.`,
			);
		}
		actions[step.type] = (actions[step.type] ?? 0) + 1;
		if (step.redacted === true) redacted++;
	}
	if (
		!Array.isArray(network) ||
		network.some((row) => typeof row?.id !== "string")
	) {
		throw new Error("Expected a network array of requests with IDs.");
	}
	if (
		!Array.isArray(websockets) ||
		websockets.some((row) => !Array.isArray(row?.frames))
	) {
		throw new Error(
			"Expected a websockets array with a frames list for each connection.",
		);
	}
	return {
		format: RECORDING_FORMAT,
		total_steps: steps.length,
		total_requests: network.length,
		websocket_frames: websockets.reduce((n, row) => n + row.frames.length, 0),
		redacted_steps: redacted,
		actions,
	};
}

export function saveBundle(
	bundleDir: string,
	recording: CrimsonRecording,
): string {
	const resolved = path.resolve(bundleDir);
	const txDir = path.join(resolved, "transactions");
	fs.mkdirSync(txDir, { recursive: true });

	saveRecording(path.join(resolved, "recording.json"), recording);

	for (const req of recording.network) {
		fs.writeFileSync(
			path.join(txDir, `${req.id}.json`),
			`${JSON.stringify(req, null, 2)}\n`,
			"utf8",
		);
	}

	if (recording.websockets.length > 0) {
		const wsDir = path.join(resolved, "websockets");
		fs.mkdirSync(wsDir, { recursive: true });
		for (const ws of recording.websockets) {
			fs.writeFileSync(
				path.join(wsDir, `${ws.id}.json`),
				`${JSON.stringify(ws, null, 2)}\n`,
				"utf8",
			);
		}
	}

	const endpointCounts = new Map<string, number>();
	for (const req of recording.network) {
		if (!API_RESOURCE_TYPES.has(req.resource_type)) continue;
		try {
			const u = new URL(req.url);
			const key = `${req.method} ${u.pathname}`;
			endpointCounts.set(key, (endpointCounts.get(key) ?? 0) + 1);
		} catch {
			// Ignore malformed URLs.
		}
	}
	const topEndpoints = Array.from(endpointCounts.entries())
		.sort((a, b) => b[1] - a[1])
		.slice(0, 20)
		.map(([endpoint, count]) => ({ endpoint, count }));

	const summaryDoc = {
		format: recording.format,
		session_id: recording.session_id,
		started_at: recording.started_at,
		ended_at: recording.ended_at,
		duration_ms: recording.duration_ms,
		start_url: recording.start_url,
		target_os: recording.target_os,
		metadata: recording.metadata,
		summary: recording.summary,
		top_endpoints: topEndpoints,
		step_outline: recording.steps.map((s) => ({
			id: s.id,
			ts_ms: s.ts_ms,
			type: s.type,
			page_id: s.page_id,
			selector: s.target?.primary_selector ?? null,
			triggered_request_ids: s.triggered_request_ids,
		})),
	};
	fs.writeFileSync(
		path.join(resolved, "SUMMARY.json"),
		`${JSON.stringify(summaryDoc, null, 2)}\n`,
		"utf8",
	);

	const timeline: Array<Record<string, unknown>> = [];
	for (const step of recording.steps) {
		timeline.push({
			event_type: "step",
			kind: "step",
			ts_ms: step.ts_ms,
			id: step.id,
			type: step.type,
			page_id: step.page_id,
			selector: step.target?.primary_selector ?? null,
			url: step.url,
			triggered_request_ids: step.triggered_request_ids,
		});
	}
	for (const req of recording.network) {
		timeline.push({
			event_type: "network_request",
			kind: "request",
			ts_ms: req.ts_ms,
			id: req.id,
			method: req.method,
			url: req.url,
			status: req.status,
			resource_type: req.resource_type,
			caused_by_step_id: req.caused_by_step_id,
		});
	}
	for (const ws of recording.websockets) {
		for (const frame of ws.frames) {
			timeline.push({
				event_type: "websocket_frame",
				kind: "websocket_frame",
				ts_ms: frame.ts_ms,
				ws_id: ws.id,
				direction: frame.direction,
				caused_by_step_id: frame.caused_by_step_id,
				binary: frame.binary,
				truncated: frame.truncated,
			});
		}
	}
	timeline.sort((a, b) => Number(a.ts_ms) - Number(b.ts_ms));
	fs.writeFileSync(
		path.join(resolved, "timeline.json"),
		`${JSON.stringify(timeline, null, 2)}\n`,
		"utf8",
	);

	const readmeLines = [
		`# Crimson Recording Bundle (${recording.session_id})`,
		"",
		`- Format: \`${recording.format}\``,
		`- Start URL: ${recording.start_url || "(none)"}`,
		`- Duration: ${recording.duration_ms}ms`,
		`- Steps: ${recording.summary.total_steps}`,
		`- Requests: ${recording.summary.total_requests} (${recording.summary.api_requests} API)`,
		`- WebSocket frames: ${recording.summary.websocket_frames}`,
		"",
		"## Layout",
		"",
		"- `SUMMARY.json`: overview, top API endpoints, and step outline.",
		"- `timeline.json`: chronological steps, HTTP requests, and WebSocket frames.",
		"- `recording.json`: complete replayable recording.",
		"- `transactions/<req_id>.json`: full captured HTTP request/response entries.",
	];
	if (recording.websockets.length > 0) {
		readmeLines.push(
			"- `websockets/<ws_id>.json`: WebSocket connection metadata and frames.",
		);
	}
	readmeLines.push("", "## Steps", "");
	for (const step of recording.steps) {
		const targetDesc =
			step.target?.primary_selector ?? step.target?.text ?? step.url;
		const reqNote =
			step.triggered_request_ids.length > 0
				? ` -> [${step.triggered_request_ids.join(", ")}]`
				: "";
		readmeLines.push(
			`- \`${step.id}\` (${step.type}) on \`${step.page_id}\`: ${targetDesc}${reqNote}`,
		);
	}
	fs.writeFileSync(
		path.join(resolved, "README.md"),
		`${readmeLines.join("\n")}\n`,
		"utf8",
	);
	return resolved;
}

export async function recordSession<T>(
	target: Browser | BrowserContext,
	fn: (recorder: CrimsonRecorder) => Promise<T>,
	options: CrimsonRecorderOptions = {},
): Promise<{ result: T; recording: CrimsonRecording }> {
	const recorder = new CrimsonRecorder(target, options);
	await recorder.start();
	let result!: T;
	let thrown: unknown;
	let hasError = false;
	try {
		result = await fn(recorder);
	} catch (err) {
		hasError = true;
		thrown = err;
	}
	const recording = await recorder.stop();
	if (hasError) throw thrown;
	return { result, recording };
}

function resolveInputValue(
	step: RecordingStep,
	variables: Record<string, string>,
): string {
	const raw =
		typeof step.value === "string"
			? step.value
			: step.value === null || step.value === undefined
				? ""
				: String(step.value);
	const t = step.target;
	const candidates = [
		t?.name,
		t?.primary_selector,
		step.id,
		t?.input_type === "password" ? "password" : null,
	].filter((x): x is string => typeof x === "string" && x.length > 0);
	for (const key of candidates) {
		if (Object.hasOwn(variables, key)) return variables[key];
	}
	if (step.redacted) {
		if (Object.hasOwn(variables, "password")) return variables.password;
		const envPwd = process.env.CRIMSON_PASSWORD;
		if (envPwd !== undefined) return envPwd;
	}
	return raw;
}

function frameScopeForStep(page: Page, step: RecordingStep): Page | Frame {
	if (!step.frame_url || step.frame_url === safePageUrl(page)) {
		return page;
	}
	if (typeof page.frames === "function") {
		for (const frame of page.frames()) {
			if (safeFrameUrl(frame) === step.frame_url) {
				return frame;
			}
		}
		// Match by pathname if query/hash changed on replay.
		try {
			const want = new URL(step.frame_url);
			for (const frame of page.frames()) {
				const fUrl = safeFrameUrl(frame);
				if (!fUrl) continue;
				const got = new URL(fUrl);
				if (got.pathname === want.pathname && got.origin === want.origin) {
					return frame;
				}
			}
		} catch {
			// Fall back to main page.
		}
	}
	return page;
}

function selectorCandidates(target: RecordingTarget): string[] {
	const out: string[] = [];
	if (target.primary_selector) out.push(target.primary_selector);
	for (const fb of target.fallbacks) {
		if (fb && !out.includes(fb)) out.push(fb);
	}
	return out;
}

async function resolveLocator(
	scope: Page | Frame,
	target: RecordingTarget,
	timeoutMs: number,
): Promise<Locator | null> {
	const candidates = selectorCandidates(target);
	const perTryTimeout = Math.max(250, Math.min(timeoutMs, 1500));

	for (const sel of candidates) {
		try {
			const loc = scope.locator(sel).first();
			if ((await loc.count()) > 0) {
				await loc.waitFor({ state: "visible", timeout: perTryTimeout });
				return loc;
			}
		} catch {
			// Try next fallback selector.
		}
	}

	if (target.role && target.name) {
		try {
			const loc = scope
				.getByRole(target.role as any, { name: target.name })
				.first();
			if ((await loc.count()) > 0) {
				await loc.waitFor({ state: "visible", timeout: perTryTimeout });
				return loc;
			}
		} catch {
			// Fall through.
		}
	}

	if (target.text) {
		try {
			const loc = scope.getByText(target.text).first();
			if ((await loc.count()) > 0) {
				await loc.waitFor({ state: "visible", timeout: perTryTimeout });
				return loc;
			}
		} catch {
			// Fall through.
		}
	}

	// Second pass: return first attached selector even if temporarily hidden.
	for (const sel of candidates) {
		try {
			const loc = scope.locator(sel).first();
			if ((await loc.count()) > 0) return loc;
		} catch {
			// Continue.
		}
	}
	return null;
}

function shouldSkipRedundantSubmit(
	step: RecordingStep,
	prevStep: RecordingStep | null | undefined,
): boolean {
	if (step.type !== "submit" || !prevStep) return false;
	if (prevStep.page_id !== step.page_id) return false;
	if (step.ts_ms - prevStep.ts_ms > 1500) return false;
	return (
		prevStep.type === "click" ||
		(prevStep.type === "keypress" && prevStep.key === "Enter")
	);
}

async function gotoIfNeeded(
	page: Page,
	url: string,
	timeoutMs: number,
): Promise<void> {
	if (safePageUrl(page) === url) return;
	try {
		await page.goto(url, { timeout: timeoutMs });
	} catch (err) {
		if (String(err).includes("is interrupted by another navigation")) {
			await page.waitForURL(url, { timeout: timeoutMs });
			await page.waitForLoadState("domcontentloaded");
			return;
		}
		throw err;
	}
}

export async function replayRecording(
	target: Page | BrowserContext,
	recordingOrPath: CrimsonRecording | string,
	options: ReplayRecordingOptions = {},
): Promise<ReplayResult> {
	const recording =
		typeof recordingOrPath === "string"
			? loadRecording(recordingOrPath)
			: recordingOrPath;
	const humanize = options.humanize ?? true;
	const variables = options.variables ?? {};
	const timeoutMs = options.timeoutMs ?? 10_000;
	const stepDelayMs = options.stepDelayMs ?? 150;
	const strict = options.strict ?? false;

	const isPage = typeof (target as Page).goto === "function";
	const context: BrowserContext = isPage
		? (target as Page).context()
		: (target as BrowserContext);
	if (humanize) {
		const humanizeSetupKey = Symbol.for("crimson.humanize");
		const alreadyAttached = Boolean(
			(context as any)[humanizeSetupKey] ||
				(typeof context.browser === "function" &&
					(context.browser() as any)?.[humanizeSetupKey]),
		);
		if (!alreadyAttached) {
			humanizeBrowser(context, true);
		}
	}

	const pagesById = new Map<string, Page>();
	const openPages = context.pages();
	let activePage: Page = isPage
		? (target as Page)
		: (openPages[0] ?? (await context.newPage()));

	// Map popup pages opened during replay to the next recorded tab_open page_id.
	const popupQueue: Page[] = [];
	const onPopup = (page: Page) => {
		popupQueue.push(page);
	};
	context.on?.("page", onPopup);

	const errors: ReplayStepError[] = [];
	let stepsExecuted = 0;

	try {
		const firstStep = recording.steps[0];
		if (
			recording.start_url &&
			!shouldIgnoreUrl(recording.start_url, IGNORED_NAV_PREFIXES) &&
			firstStep?.type !== "navigate" &&
			firstStep?.type !== "tab_open" &&
			shouldIgnoreUrl(safePageUrl(activePage), IGNORED_NAV_PREFIXES)
		) {
			await gotoIfNeeded(activePage, recording.start_url, timeoutMs);
		}

		for (let i = 0; i < recording.steps.length; i++) {
			const step = recording.steps[i];
			const prevStep = i > 0 ? recording.steps[i - 1] : null;
			if (shouldSkipRedundantSubmit(step, prevStep)) {
				stepsExecuted++;
				continue;
			}
			if (step.type === "tab_open") {
				if (!pagesById.has(step.page_id)) {
					if (popupQueue.length > 0) {
						const popped = popupQueue.shift()!;
						pagesById.set(step.page_id, popped);
						activePage = popped;
					} else if (
						pagesById.size === 0 &&
						shouldIgnoreUrl(safePageUrl(activePage), IGNORED_NAV_PREFIXES)
					) {
						pagesById.set(step.page_id, activePage);
						if (step.url && !shouldIgnoreUrl(step.url, IGNORED_NAV_PREFIXES)) {
							await gotoIfNeeded(activePage, step.url, timeoutMs);
						}
					} else {
						const np = await context.newPage();
						pagesById.set(step.page_id, np);
						activePage = np;
						if (step.url && !shouldIgnoreUrl(step.url, IGNORED_NAV_PREFIXES)) {
							await gotoIfNeeded(np, step.url, timeoutMs);
						}
					}
				}
				stepsExecuted++;
				continue;
			}

			let page = pagesById.get(step.page_id);
			if (!page) {
				if (pagesById.size === 0) {
					page = activePage;
					pagesById.set(step.page_id, page);
				} else if (popupQueue.length > 0) {
					page = popupQueue.shift()!;
					pagesById.set(step.page_id, page);
				} else {
					page = activePage;
					pagesById.set(step.page_id, page);
				}
			}
			activePage = page;

			try {
				if (step.type === "navigate") {
					if (step.url && !shouldIgnoreUrl(step.url, IGNORED_NAV_PREFIXES)) {
						await gotoIfNeeded(page, step.url, timeoutMs);
					}
				} else if (step.type === "tab_close") {
					if (!page.isClosed()) {
						await page.close();
					}
					pagesById.delete(step.page_id);
					const remaining = context.pages().filter((p) => !p.isClosed());
					if (remaining.length > 0) activePage = remaining[0];
				} else if (step.type === "tab_switch") {
					if (!page.isClosed()) {
						await page.bringToFront();
					}
				} else if (step.type === "dialog") {
					// Dialogs are handled by page listeners; no direct action required.
				} else if (step.type === "scroll") {
					if (step.scroll) {
						if (step.scroll.delta_x !== 0 || step.scroll.delta_y !== 0) {
							await page.mouse.wheel(step.scroll.delta_x, step.scroll.delta_y);
						} else {
							await page.evaluate(({ x, y }) => window.scrollTo(x, y), {
								x: step.scroll.x,
								y: step.scroll.y,
							});
						}
					}
				} else if (step.type === "keypress") {
					const scope = frameScopeForStep(page, step);
					const key = step.key ?? "Enter";
					const loc =
						step.target &&
						(step.target.primary_selector || step.target.fallbacks.length > 0)
							? await resolveLocator(scope, step.target, timeoutMs)
							: null;
					if (loc) {
						await loc.press(key, { timeout: timeoutMs });
					} else {
						await page.keyboard.press(key);
					}
				} else {
					const scope = frameScopeForStep(page, step);
					const t = step.target;
					const loc = t ? await resolveLocator(scope, t, timeoutMs) : null;
					if (!loc) {
						if (
							!strict &&
							t?.bbox &&
							(step.type === "click" || step.type === "dblclick")
						) {
							const cx = t.bbox.x + t.bbox.width / 2;
							const cy = t.bbox.y + t.bbox.height / 2;
							if (step.type === "dblclick") {
								await page.mouse.dblclick(cx, cy);
							} else {
								await page.mouse.click(cx, cy);
							}
						} else {
							throw new Error(
								`Could not locate target ${JSON.stringify(t?.primary_selector ?? t?.text ?? t?.role)}`,
							);
						}
					} else if (step.type === "click") {
						await loc.click({ timeout: timeoutMs });
					} else if (step.type === "dblclick") {
						await loc.dblclick({ timeout: timeoutMs });
					} else if (step.type === "input") {
						await loc.fill(resolveInputValue(step, variables), {
							timeout: timeoutMs,
						});
					} else if (step.type === "select") {
						const selectVal = Array.isArray(step.value)
							? step.value
							: typeof step.value === "string"
								? step.value
								: "";
						await loc.selectOption(selectVal, { timeout: timeoutMs });
					} else if (step.type === "check") {
						await loc.check({ timeout: timeoutMs });
					} else if (step.type === "uncheck") {
						await loc.uncheck({ timeout: timeoutMs });
					} else if (step.type === "submit") {
						await loc.evaluate((el) => {
							const form =
								el.tagName === "FORM"
									? (el as HTMLFormElement)
									: (el as HTMLInputElement).form;
							if (form) {
								if (typeof form.requestSubmit === "function") {
									form.requestSubmit();
								} else {
									form.submit();
								}
							}
						});
					}
				}
				stepsExecuted++;
			} catch (err) {
				const message = err instanceof Error ? err.message : String(err);
				errors.push({ step_id: step.id, type: step.type, message });
				if (strict) throw err;
			}

			if (stepDelayMs > 0) {
				await new Promise((resolve) => setTimeout(resolve, stepDelayMs));
			}
		}
	} finally {
		context.removeListener?.("page", onPopup);
	}

	const finalPages = context.pages();
	const finalUrl =
		activePage && !activePage.isClosed()
			? safePageUrl(activePage)
			: finalPages[0]
				? safePageUrl(finalPages[0])
				: "";

	return {
		ok: errors.length === 0,
		stepsExecuted,
		stepsFailed: errors.length,
		errors,
		finalUrl,
		pages: finalPages,
	};
}

function pyStr(value: string): string {
	return JSON.stringify(value);
}

export function generateCodeFromRecording(
	recordingOrPath: CrimsonRecording | string,
	options: GenerateCodeOptions | "typescript" | "python" = {},
): string {
	const recording =
		typeof recordingOrPath === "string"
			? loadRecording(recordingOrPath)
			: recordingOrPath;
	const lang =
		typeof options === "string"
			? options
			: (options.language ?? options.lang ?? "typescript");

	const reqById = new Map<string, RecordingNetworkEntry>();
	for (const req of recording.network ?? []) {
		reqById.set(req.id, req);
	}

	if (lang === "python") {
		return generatePythonCode(recording, reqById);
	}
	return generateTypeScriptCode(recording, reqById);
}

export const generateScript = generateCodeFromRecording;

function correlatedComment(
	step: RecordingStep,
	reqById: Map<string, RecordingNetworkEntry>,
	prefix: string,
): string | null {
	const apiReqs = step.triggered_request_ids
		.map((id) => reqById.get(id))
		.filter((r): r is RecordingNetworkEntry =>
			Boolean(r && API_RESOURCE_TYPES.has(r.resource_type)),
		);
	if (apiReqs.length === 0) return null;
	const summary = apiReqs
		.map((r) => `${r.method} ${r.url} -> ${r.status ?? "?"}`)
		.join(", ");
	return `${prefix} Correlated API: ${summary}`;
}

function generateTypeScriptCode(
	recording: CrimsonRecording,
	reqById: Map<string, RecordingNetworkEntry>,
): string {
	const lines: string[] = [
		'import { Crimson } from "crimsonbrowser";',
		"",
		"async function gotoIfNeeded(page: any, url: string, timeoutMs = 15000): Promise<void> {",
		"\tif (page.url() === url) return;",
		"\ttry {",
		"\t\tawait page.goto(url, { timeout: timeoutMs });",
		"\t} catch (err) {",
		'\t\tif (String(err).includes("is interrupted by another navigation")) {',
		"\t\t\tawait page.waitForURL(url, { timeout: timeoutMs });",
		'\t\t\tawait page.waitForLoadState("domcontentloaded");',
		"\t\t\treturn;",
		"\t\t}",
		"\t\tthrow err;",
		"\t}",
		"}",
		"",
		`// Generated from ${recording.format} (${recording.session_id})`,
		"async function run() {",
		"\tconst browser = await Crimson({ headless: true, humanize: true });",
		"\tconst context = await browser.newContext();",
		"\tconst pages = new Map<string, any>();",
		"\tconst popupQueue: any[] = [];",
		"\tconst onPopup = (p: any) => popupQueue.push(p);",
		'\tcontext.on("page", onPopup);',
		"\tlet page = await context.newPage();",
		"",
		"\ttry {",
	];

	const firstStep = recording.steps[0];
	if (
		recording.start_url &&
		!shouldIgnoreUrl(recording.start_url, IGNORED_NAV_PREFIXES) &&
		firstStep?.type !== "navigate" &&
		firstStep?.type !== "tab_open"
	) {
		lines.push(
			`\t\tawait gotoIfNeeded(page, ${JSON.stringify(recording.start_url)});`,
		);
	}

	const seenPageIds = new Set<string>();
	for (let i = 0; i < recording.steps.length; i++) {
		const step = recording.steps[i];
		const prevStep = i > 0 ? recording.steps[i - 1] : null;
		const apiNote = correlatedComment(step, reqById, "\t\t//");
		lines.push(`\t\t// ${step.id}: ${step.type} (${step.page_id})`);
		if (apiNote) lines.push(apiNote);
		if (shouldSkipRedundantSubmit(step, prevStep)) {
			lines.push(
				"\t\t// Skipped redundant submit (preceded by click/Enter within 1500ms).",
			);
			continue;
		}

		if (step.type === "tab_open") {
			lines.push(
				`\t\tif (popupQueue.length > 0) {`,
				`\t\t\tpage = popupQueue.shift();`,
				`\t\t} else if (pages.size === 0 && (!page.url() || page.url() === "about:blank")) {`,
				`\t\t\t// Reuse initial blank page.`,
				`\t\t} else {`,
				`\t\t\tpage = await context.newPage();`,
				`\t\t}`,
				`\t\tpages.set(${JSON.stringify(step.page_id)}, page);`,
			);
			if (step.url && !shouldIgnoreUrl(step.url, IGNORED_NAV_PREFIXES)) {
				lines.push(`\t\tawait gotoIfNeeded(page, ${JSON.stringify(step.url)});`);
			}
			seenPageIds.add(step.page_id);
			continue;
		}
		if (!seenPageIds.has(step.page_id)) {
			lines.push(`\t\tpages.set(${JSON.stringify(step.page_id)}, page);`);
			seenPageIds.add(step.page_id);
		} else {
			lines.push(
				`\t\tpage = pages.get(${JSON.stringify(step.page_id)}) ?? page;`,
			);
		}

		const sel = step.target?.primary_selector ?? null;
		const isIframe =
			Boolean(step.frame_url) &&
			Boolean(step.url) &&
			step.frame_url !== step.url &&
			!shouldIgnoreUrl(step.frame_url, IGNORED_NAV_PREFIXES);
		const targetRef = isIframe
			? `(page.frames().find((f: any) => f.url() === ${JSON.stringify(step.frame_url)}) ?? page)`
			: "page";
		if (step.type === "navigate") {
			if (step.url && !shouldIgnoreUrl(step.url, IGNORED_NAV_PREFIXES)) {
				lines.push(`\t\tawait gotoIfNeeded(page, ${JSON.stringify(step.url)});`);
			}
		} else if (step.type === "click" && sel) {
			lines.push(
				`\t\tawait ${targetRef}.locator(${JSON.stringify(sel)}).first().click();`,
			);
		} else if (step.type === "dblclick" && sel) {
			lines.push(
				`\t\tawait ${targetRef}.locator(${JSON.stringify(sel)}).first().dblclick();`,
			);
		} else if (step.type === "input" && sel) {
			const valExpr = step.redacted
				? 'process.env.CRIMSON_PASSWORD ?? ""'
				: JSON.stringify(typeof step.value === "string" ? step.value : String(step.value ?? ""));
			lines.push(
				`\t\tawait ${targetRef}.locator(${JSON.stringify(sel)}).first().fill(${valExpr});`,
			);
		} else if (step.type === "select" && sel) {
			const selVal = Array.isArray(step.value)
				? step.value
				: typeof step.value === "string"
					? step.value
					: "";
			lines.push(
				`\t\tawait ${targetRef}.locator(${JSON.stringify(sel)}).first().selectOption(${JSON.stringify(selVal)});`,
			);
		} else if (step.type === "check" && sel) {
			lines.push(
				`\t\tawait ${targetRef}.locator(${JSON.stringify(sel)}).first().check();`,
			);
		} else if (step.type === "uncheck" && sel) {
			lines.push(
				`\t\tawait ${targetRef}.locator(${JSON.stringify(sel)}).first().uncheck();`,
			);
		} else if (step.type === "submit" && sel) {
			lines.push(
				`\t\tawait ${targetRef}.locator(${JSON.stringify(sel)}).first().evaluate((el) => ((el as HTMLFormElement).requestSubmit?.() ?? (el as HTMLFormElement).submit?.()));`,
			);
		} else if (step.type === "keypress") {
			const key = JSON.stringify(step.key ?? "Enter");
			if (sel) {
				lines.push(
					`\t\tawait ${targetRef}.locator(${JSON.stringify(sel)}).first().press(${key});`,
				);
			} else {
				lines.push(`\t\tawait page.keyboard.press(${key});`);
			}
		} else if (step.type === "scroll" && step.scroll) {
			lines.push(
				`\t\tawait page.mouse.wheel(${step.scroll.delta_x}, ${step.scroll.delta_y});`,
			);
		} else if (step.type === "tab_close") {
			lines.push(`\t\tawait page.close();`);
		}
	}

	lines.push(
		"\t} finally {",
		'\t\tcontext.removeListener("page", onPopup);',
		"\t\tawait browser.close();",
		"\t}",
		"}",
		"",
		"run().catch((err) => {",
		"\tconsole.error(err);",
		"\tprocess.exit(1);",
		"});",
		"",
	);
	return lines.join("\n");
}

function generatePythonCode(
	recording: CrimsonRecording,
	reqById: Map<string, RecordingNetworkEntry>,
): string {
	const lines: string[] = [
		"import os",
		"from crimsonbrowser import Crimson",
		"",
		"def _goto_if_needed(page, url: str, timeout_ms: int = 15000) -> None:",
		"    if page.url == url:",
		"        return",
		"    try:",
		"        page.goto(url, timeout=timeout_ms)",
		"    except Exception as exc:",
		'        if "is interrupted by another navigation" in str(exc):',
		"            page.wait_for_url(url, timeout=timeout_ms)",
		'            page.wait_for_load_state("domcontentloaded")',
		"            return",
		"        raise",
		"",
		`# Generated from ${recording.format} (${recording.session_id})`,
		"def run() -> None:",
		"    with Crimson(headless=True, humanize=True) as browser:",
		"        context = browser.new_context()",
		"        pages = {}",
		"        popup_queue = []",
		'        context.on("page", lambda p: popup_queue.append(p))',
		"        page = context.new_page()",
	];

	const firstStep = recording.steps[0];
	if (
		recording.start_url &&
		!shouldIgnoreUrl(recording.start_url, IGNORED_NAV_PREFIXES) &&
		firstStep?.type !== "navigate" &&
		firstStep?.type !== "tab_open"
	) {
		lines.push(`        _goto_if_needed(page, ${pyStr(recording.start_url)})`);
	}

	const seenPageIds = new Set<string>();
	for (let i = 0; i < recording.steps.length; i++) {
		const step = recording.steps[i];
		const prevStep = i > 0 ? recording.steps[i - 1] : null;
		const apiNote = correlatedComment(step, reqById, "        #");
		lines.push(`        # ${step.id}: ${step.type} (${step.page_id})`);
		if (apiNote) lines.push(apiNote);
		if (shouldSkipRedundantSubmit(step, prevStep)) {
			lines.push(
				"        # Skipped redundant submit (preceded by click/Enter within 1500ms).",
			);
			continue;
		}

		if (step.type === "tab_open") {
			lines.push(
				"        if popup_queue:",
				"            page = popup_queue.pop(0)",
				'        elif not pages and (not page.url or page.url == "about:blank"):',
				"            pass",
				"        else:",
				"            page = context.new_page()",
				`        pages[${pyStr(step.page_id)}] = page`,
			);
			if (step.url && !shouldIgnoreUrl(step.url, IGNORED_NAV_PREFIXES)) {
				lines.push(`        _goto_if_needed(page, ${pyStr(step.url)})`);
			}
			seenPageIds.add(step.page_id);
			continue;
		}
		if (!seenPageIds.has(step.page_id)) {
			lines.push(`        pages[${pyStr(step.page_id)}] = page`);
			seenPageIds.add(step.page_id);
		} else {
			lines.push(`        page = pages.get(${pyStr(step.page_id)}, page)`);
		}

		const sel = step.target?.primary_selector ?? null;
		const isIframe =
			Boolean(step.frame_url) &&
			Boolean(step.url) &&
			step.frame_url !== step.url &&
			!shouldIgnoreUrl(step.frame_url, IGNORED_NAV_PREFIXES);
		const targetRef = isIframe
			? `(next((f for f in page.frames if f.url == ${pyStr(step.frame_url)}), page))`
			: "page";
		if (step.type === "navigate") {
			if (step.url && !shouldIgnoreUrl(step.url, IGNORED_NAV_PREFIXES)) {
				lines.push(`        _goto_if_needed(page, ${pyStr(step.url)})`);
			}
		} else if (step.type === "click" && sel) {
			lines.push(`        ${targetRef}.locator(${pyStr(sel)}).first.click()`);
		} else if (step.type === "dblclick" && sel) {
			lines.push(
				`        ${targetRef}.locator(${pyStr(sel)}).first.dblclick()`,
			);
		} else if (step.type === "input" && sel) {
			const valExpr = step.redacted
				? 'os.environ.get("CRIMSON_PASSWORD", "")'
				: pyStr(typeof step.value === "string" ? step.value : String(step.value ?? ""));
			lines.push(
				`        ${targetRef}.locator(${pyStr(sel)}).first.fill(${valExpr})`,
			);
		} else if (step.type === "select" && sel) {
			const selVal = Array.isArray(step.value)
				? step.value
				: typeof step.value === "string"
					? step.value
					: "";
			lines.push(
				`        ${targetRef}.locator(${pyStr(sel)}).first.select_option(${JSON.stringify(selVal)})`,
			);
		} else if (step.type === "check" && sel) {
			lines.push(`        ${targetRef}.locator(${pyStr(sel)}).first.check()`);
		} else if (step.type === "uncheck" && sel) {
			lines.push(`        ${targetRef}.locator(${pyStr(sel)}).first.uncheck()`);
		} else if (step.type === "submit" && sel) {
			lines.push(
				`        ${targetRef}.locator(${pyStr(sel)}).first.evaluate("el => (el.requestSubmit ? el.requestSubmit() : el.submit())")`,
			);
		} else if (step.type === "keypress") {
			const key = pyStr(step.key ?? "Enter");
			if (sel) {
				lines.push(
					`        ${targetRef}.locator(${pyStr(sel)}).first.press(${key})`,
				);
			} else {
				lines.push(`        page.keyboard.press(${key})`);
			}
		} else if (step.type === "scroll" && step.scroll) {
			lines.push(
				`        page.mouse.wheel(${step.scroll.delta_x}, ${step.scroll.delta_y})`,
			);
		} else if (step.type === "tab_close") {
			lines.push("        page.close()");
		}
	}

	lines.push("", 'if __name__ == "__main__":', "    run()", "");
	return lines.join("\n");
}
