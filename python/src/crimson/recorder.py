"""Zero-leak stealth workflow recorder, AutomatiQ-style bundle exporter, replay engine, and code generator.

Records user interactions (click, dblclick, debounced input, keypress, select,
check/uncheck, submit, debounced scroll, navigate, tab open/switch/close,
dialog) inside a dedicated CDP isolated world (``__crimson_utility__``) so the
page's main world ``window``, ``console``, prototypes, ``fetch``, and
``XMLHttpRequest`` remain completely untouched. Network requests, responses,
failures, and WebSocket frames are captured passively through Playwright's
``BrowserContext`` / ``Page`` events outside the page.

Both Python (``crimson``) and TypeScript (``crimsonbrowser``) emit the exact
same ``crimson.recording.v1`` JSON schema and AutomatiQ-style bundle directory
layout (``README.md``, ``SUMMARY.json``, ``timeline.json``, ``recording.json``,
``transactions/<req_id>.json``, ``websockets/<ws_id>.json``).
"""

from __future__ import annotations

import asyncio
import json
import math
import re
import secrets
import time
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Literal, Mapping, Optional, Sequence, Set, Tuple, Union
from urllib.parse import parse_qsl, urlencode, urlparse

import orjson

RECORDING_FORMAT = "crimson.recording.v1"
REDACTED_VALUE = "[REDACTED]"
ISOLATED_WORLD_NAME = "__crimson_utility__"
ISOLATED_BINDING_NAME = "__crimson_utility_emit"
DEFAULT_MAX_BODY_BYTES = 262_144
DEFAULT_CORRELATION_WINDOW_MS = 15_000
DEFAULT_INPUT_COALESCE_MS = 2_500

SENSITIVE_HEADERS: Set[str] = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
}

SENSITIVE_KEYS: Set[str] = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "client_secret",
    "credit_card",
    "card_number",
    "cvv",
    "ssn",
}

_BINARY_MIME_PREFIXES: Tuple[str, ...] = (
    "image/",
    "video/",
    "audio/",
    "font/",
)

_BINARY_MIME_EXACT: Set[str] = {
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-7z-compressed",
    "application/wasm",
    "application/x-protobuf",
    "application/grpc",
    "application/vnd.ms-fontobject",
}

_API_RESOURCE_TYPES: Set[str] = {"fetch", "xhr"}
_TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_.-]*)\s*\}\}")
_SAFE_FILE_ID_RE = re.compile(r"[^A-Za-z0-9_.-]+")


def _recorder_version() -> str:
    for pkg in ("crimsonbrowser", "crimson"):
        try:
            return _pkg_version(pkg)
        except PackageNotFoundError:
            continue
    return "0.2.0"


def _utc_iso(ts_ms: float) -> str:
    return datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _build_isolated_script(*, redact_passwords: bool, scroll_debounce_ms: int = 300) -> str:
    """Return the self-contained script executed strictly in ``__crimson_utility__``."""
    cfg = json.dumps(
        {
            "binding": ISOLATED_BINDING_NAME,
            "redactPasswords": bool(redact_passwords),
            "scrollDebounceMs": max(50, int(scroll_debounce_ms)),
            "redactedValue": REDACTED_VALUE,
        }
    )
    return (
        f"(() => {{\n"
        f"  const CFG = {cfg};\n"
        f"  if (globalThis.__crimsonUtilityActive) return;\n"
        f"  globalThis.__crimsonUtilityActive = true;\n"
        f"\n"
        f"  const emit = (payload) => {{\n"
        f"    try {{\n"
        f"      const fn = globalThis[CFG.binding];\n"
        f"      if (typeof fn !== 'function') return;\n"
        f"      payload.frame_url = location.href;\n"
        f"      payload.is_top = window === window.top;\n"
        f"      payload.ts_ms = Date.now();\n"
        f"      fn(JSON.stringify(payload));\n"
        f"    }} catch (_) {{}}\n"
        f"  }};\n"
        f"\n"
        f"  const escAttr = (v) => String(v).replace(/\\\\/g, '\\\\\\\\').replace(/\"/g, '\\\\\"').replace(/\\r/g, '\\\\r').replace(/\\n/g, '\\\\n');\n"
        f"  const cssEsc = (v) => (typeof CSS !== 'undefined' && CSS.escape) ? CSS.escape(String(v)) : String(v).replace(/[^a-zA-Z0-9_-]/g, '\\\\$&');\n"
        f"  const rootOf = (el) => {{ try {{ return el.getRootNode ? el.getRootNode() : document; }} catch (_) {{ return document; }} }};\n"
        f"  const isUnique = (root, sel) => {{\n"
        f"    try {{ return root.querySelectorAll(sel).length === 1; }} catch (_) {{ return false; }}\n"
        f"  }};\n"
        f"\n"
        f"  const getAccessibleName = (el) => {{\n"
        f"    const aria = el.getAttribute && el.getAttribute('aria-label');\n"
        f"    if (aria && aria.trim()) return aria.trim().slice(0, 120);\n"
        f"    const id = el.id;\n"
        f"    if (id) {{\n"
        f"      try {{\n"
        f"        const root = rootOf(el);\n"
        f"        const lbl = root.querySelector && root.querySelector('label[for=\"' + escAttr(id) + '\"]');\n"
        f"        if (lbl && lbl.textContent && lbl.textContent.trim()) return lbl.textContent.trim().slice(0, 120);\n"
        f"      }} catch (_) {{}}\n"
        f"    }}\n"
        f"    const closestLbl = el.closest && el.closest('label');\n"
        f"    if (closestLbl && closestLbl.textContent && closestLbl.textContent.trim()) {{\n"
        f"      return closestLbl.textContent.trim().replace(/\\s+/g, ' ').slice(0, 120);\n"
        f"    }}\n"
        f"    const title = el.getAttribute && el.getAttribute('title');\n"
        f"    if (title && title.trim()) return title.trim().slice(0, 120);\n"
        f"    const placeholder = el.getAttribute && el.getAttribute('placeholder');\n"
        f"    if (placeholder && placeholder.trim()) return placeholder.trim().slice(0, 120);\n"
        f"    const alt = el.getAttribute && el.getAttribute('alt');\n"
        f"    if (alt && alt.trim()) return alt.trim().slice(0, 120);\n"
        f"    const tag = (el.tagName || '').toLowerCase();\n"
        f"    if (tag === 'input' && ['submit', 'button', 'reset'].includes((el.type || '').toLowerCase()) && el.value) {{\n"
        f"      return String(el.value).trim().slice(0, 120);\n"
        f"    }}\n"
        f"    const txt = (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim();\n"
        f"    if (txt) return txt.slice(0, 120);\n"
        f"    return null;\n"
        f"  }};\n"
        f"\n"
        f"  const getRole = (el) => {{\n"
        f"    const explicit = el.getAttribute && el.getAttribute('role');\n"
        f"    if (explicit) return explicit.trim().toLowerCase();\n"
        f"    const tag = (el.tagName || '').toLowerCase();\n"
        f"    if (tag === 'button') return 'button';\n"
        f"    if (tag === 'a' && el.hasAttribute('href')) return 'link';\n"
        f"    if (tag === 'textarea') return 'textbox';\n"
        f"    if (tag === 'select') return 'combobox';\n"
        f"    if (tag === 'option') return 'option';\n"
        f"    if (tag === 'img') return 'img';\n"
        f"    if (/^h[1-6]$/.test(tag)) return 'heading';\n"
        f"    if (tag === 'input') {{\n"
        f"      const t = (el.type || 'text').toLowerCase();\n"
        f"      if (t === 'checkbox') return 'checkbox';\n"
        f"      if (t === 'radio') return 'radio';\n"
        f"      if (t === 'search') return 'searchbox';\n"
        f"      if (t === 'submit' || t === 'button' || t === 'reset') return 'button';\n"
        f"      if (t === 'number') return 'spinbutton';\n"
        f"      return 'textbox';\n"
        f"    }}\n"
        f"    return null;\n"
        f"  }};\n"
        f"\n"
        f"  const buildCssPath = (el, root, allowIds) => {{\n"
        f"    const parts = [];\n"
        f"    let cur = el;\n"
        f"    let depth = 0;\n"
        f"    while (cur && cur.nodeType === 1 && depth < 12) {{\n"
        f"      const tag = cur.tagName.toLowerCase();\n"
        f"      if (allowIds && cur.id) {{\n"
        f"        const idSel = '#' + cssEsc(cur.id);\n"
        f"        if (isUnique(root, idSel)) {{\n"
        f"          parts.unshift(idSel);\n"
        f"          break;\n"
        f"        }}\n"
        f"      }}\n"
        f"      if (tag === 'html' || tag === 'body') {{\n"
        f"        parts.unshift(tag);\n"
        f"        break;\n"
        f"      }}\n"
        f"      let part = tag;\n"
        f"      const parent = cur.parentElement;\n"
        f"      if (parent) {{\n"
        f"        const sameTag = Array.from(parent.children).filter((c) => c.tagName === cur.tagName);\n"
        f"        if (sameTag.length > 1) {{\n"
        f"          part += ':nth-of-type(' + (sameTag.indexOf(cur) + 1) + ')';\n"
        f"        }}\n"
        f"      }}\n"
        f"      parts.unshift(part);\n"
        f"      const candidate = parts.join(' > ');\n"
        f"      if (isUnique(root, candidate)) return candidate;\n"
        f"      cur = parent;\n"
        f"      depth += 1;\n"
        f"    }}\n"
        f"    return parts.join(' > ');\n"
        f"  }};\n"
        f"\n"
        f"  const buildSelectors = (el) => {{\n"
        f"    const root = rootOf(el);\n"
        f"    const tag = el.tagName.toLowerCase();\n"
        f"    const cands = [];\n"
        f"    const addUnique = (sel) => {{\n"
        f"      if (!sel || cands.includes(sel)) return;\n"
        f"      if (isUnique(root, sel)) cands.push(sel);\n"
        f"    }};\n"
        f"    for (const attr of ['data-testid', 'data-test', 'data-cy', 'data-qa']) {{\n"
        f"      const v = el.getAttribute && el.getAttribute(attr);\n"
        f"      if (v) addUnique('[' + attr + '=\"' + escAttr(v) + '\"]');\n"
        f"    }}\n"
        f"    if (el.id) addUnique('#' + cssEsc(el.id));\n"
        f"    const nameAttr = el.getAttribute && el.getAttribute('name');\n"
        f"    if (nameAttr) addUnique(tag + '[name=\"' + escAttr(nameAttr) + '\"]');\n"
        f"    const aria = el.getAttribute && el.getAttribute('aria-label');\n"
        f"    if (aria && aria.trim()) addUnique(tag + '[aria-label=\"' + escAttr(aria.trim()) + '\"]');\n"
        f"    const placeholder = el.getAttribute && el.getAttribute('placeholder');\n"
        f"    if (placeholder && placeholder.trim()) addUnique(tag + '[placeholder=\"' + escAttr(placeholder.trim()) + '\"]');\n"
        f"    const cssWithId = buildCssPath(el, root, true);\n"
        f"    if (cssWithId && !cands.includes(cssWithId)) cands.push(cssWithId);\n"
        f"    const cssStructural = buildCssPath(el, root, false);\n"
        f"    if (cssStructural && !cands.includes(cssStructural)) cands.push(cssStructural);\n"
        f"    const role = getRole(el);\n"
        f"    const accName = getAccessibleName(el);\n"
        f"    if (role && accName && accName.length <= 80 && !isPasswordEl(el)) {{\n"
        f"      const roleSel = 'role=' + role + '[name=\"' + escAttr(accName) + '\"i]';\n"
        f"      if (!cands.includes(roleSel)) cands.push(roleSel);\n"
        f"    }}\n"
        f"    const rawText = (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim();\n"
        f"    if (rawText && rawText.length <= 80 && ['a', 'button', 'label', 'option', 'summary'].includes(tag) && !isPasswordEl(el)) {{\n"
        f"      const txtSel = 'text=' + JSON.stringify(rawText);\n"
        f"      if (!cands.includes(txtSel)) cands.push(txtSel);\n"
        f"    }}\n"
        f"    const primary = cands.shift() || tag;\n"
        f"    return {{ primary_selector: primary, fallbacks: cands }};\n"
        f"  }};\n"
        f"\n"
        f"  const isPasswordEl = (el) => {{\n"
        f"    return !!el && (el.tagName || '').toLowerCase() === 'input' && (el.type || '').toLowerCase() === 'password';\n"
        f"  }};\n"
        f"\n"
        f"  const resolveInteractive = (ev) => {{\n"
        f"    let node = (ev.composedPath && ev.composedPath()[0]) || ev.target;\n"
        f"    if (!node) return null;\n"
        f"    if (node.nodeType !== 1) node = node.parentElement;\n"
        f"    if (!node || !node.tagName) return null;\n"
        f"    return node;\n"
        f"  }};\n"
        f"\n"
        f"  const resolveClickTarget = (ev) => {{\n"
        f"    const el = resolveInteractive(ev);\n"
        f"    if (!el) return null;\n"
        f"    const hit = el.closest && el.closest('a,button,[role=\"button\"],[role=\"link\"],[role=\"menuitem\"],[role=\"tab\"],input,select,textarea,label,summary');\n"
        f"    return hit || el;\n"
        f"  }};\n"
        f"\n"
        f"  const describeTarget = (el) => {{\n"
        f"    const sel = buildSelectors(el);\n"
        f"    const tag = el.tagName.toLowerCase();\n"
        f"    const pwd = isPasswordEl(el);\n"
        f"    const rawText = pwd ? null : (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim();\n"
        f"    let bbox = null;\n"
        f"    try {{\n"
        f"      const r = el.getBoundingClientRect();\n"
        f"      bbox = {{\n"
        f"        x: Math.round(r.x * 10) / 10,\n"
        f"        y: Math.round(r.y * 10) / 10,\n"
        f"        width: Math.round(r.width * 10) / 10,\n"
        f"        height: Math.round(r.height * 10) / 10,\n"
        f"      }};\n"
        f"    }} catch (_) {{}}\n"
        f"    const name = el.getAttribute && (el.getAttribute('name') || null);\n"
        f"    const accName = pwd ? (name || getAccessibleName(el)) : getAccessibleName(el);\n"
        f"    return {{\n"
        f"      primary_selector: sel.primary_selector,\n"
        f"      fallbacks: sel.fallbacks,\n"
        f"      role: getRole(el),\n"
        f"      name: accName,\n"
        f"      tag,\n"
        f"      text: rawText ? rawText.slice(0, 120) : null,\n"
        f"      input_type: tag === 'input' ? (el.type || 'text').toLowerCase() : null,\n"
        f"      bbox,\n"
        f"    }};\n"
        f"  }};\n"
        f"\n"
        f"  let lastScrollX = window.scrollX || 0;\n"
        f"  let lastScrollY = window.scrollY || 0;\n"
        f"  let scrollTimer = null;\n"
        f"  const flushScroll = () => {{\n"
        f"    if (scrollTimer !== null) {{ clearTimeout(scrollTimer); scrollTimer = null; }}\n"
        f"    const sx = Math.round(window.scrollX || 0);\n"
        f"    const sy = Math.round(window.scrollY || 0);\n"
        f"    const dx = Math.round(sx - lastScrollX);\n"
        f"    const dy = Math.round(sy - lastScrollY);\n"
        f"    if (Math.abs(dx) < 40 && Math.abs(dy) < 40) return;\n"
        f"    lastScrollX = sx;\n"
        f"    lastScrollY = sy;\n"
        f"    emit({{\n"
        f"      type: 'scroll',\n"
        f"      target: {{\n"
        f"        primary_selector: 'document',\n"
        f"        fallbacks: [],\n"
        f"        role: 'document',\n"
        f"        name: null,\n"
        f"        tag: 'document',\n"
        f"        text: null,\n"
        f"        input_type: null,\n"
        f"        bbox: null,\n"
        f"      }},\n"
        f"      scroll: {{ x: sx, y: sy, delta_x: dx, delta_y: dy }},\n"
        f"      value: null,\n"
        f"      key: null,\n"
        f"      redacted: false,\n"
        f"    }});\n"
        f"  }};\n"
        f"\n"
        f"  const SPECIAL_KEYS = new Set([\n"
        f"    'Enter', 'Tab', 'Escape', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight',\n"
        f"    'PageUp', 'PageDown', 'Home', 'End'\n"
        f"  ]);\n"
        f"\n"
        f"  document.addEventListener('click', (ev) => {{\n"
        f"    flushScroll();\n"
        f"    const el = resolveClickTarget(ev);\n"
        f"    if (!el) return;\n"
        f"    const tag = el.tagName.toLowerCase();\n"
        f"    const inputType = tag === 'input' ? (el.type || 'text').toLowerCase() : '';\n"
        f"    if (tag === 'select' || tag === 'option' || inputType === 'checkbox' || inputType === 'radio') return;\n"
        f"    emit({{\n"
        f"      type: 'click',\n"
        f"      target: describeTarget(el),\n"
        f"      value: null,\n"
        f"      key: null,\n"
        f"      redacted: false,\n"
        f"    }});\n"
        f"  }}, {{ capture: true, passive: true }});\n"
        f"\n"
        f"  document.addEventListener('dblclick', (ev) => {{\n"
        f"    const el = resolveClickTarget(ev);\n"
        f"    if (!el) return;\n"
        f"    emit({{\n"
        f"      type: 'dblclick',\n"
        f"      target: describeTarget(el),\n"
        f"      value: null,\n"
        f"      key: null,\n"
        f"      redacted: false,\n"
        f"    }});\n"
        f"  }}, {{ capture: true, passive: true }});\n"
        f"\n"
        f"  document.addEventListener('input', (ev) => {{\n"
        f"    const el = resolveInteractive(ev);\n"
        f"    if (!el) return;\n"
        f"    const tag = el.tagName.toLowerCase();\n"
        f"    const inputType = tag === 'input' ? (el.type || 'text').toLowerCase() : '';\n"
        f"    if (tag === 'select' || inputType === 'checkbox' || inputType === 'radio') return;\n"
        f"    const pwd = isPasswordEl(el);\n"
        f"    const shouldRedact = pwd && CFG.redactPasswords;\n"
        f"    let val;\n"
        f"    if (shouldRedact) {{\n"
        f"      val = CFG.redactedValue;\n"
        f"    }} else if (el.isContentEditable && tag !== 'input' && tag !== 'textarea') {{\n"
        f"      val = String(el.textContent || '');\n"
        f"    }} else {{\n"
        f"      val = String(el.value == null ? '' : el.value);\n"
        f"    }}\n"
        f"    emit({{\n"
        f"      type: 'input',\n"
        f"      target: describeTarget(el),\n"
        f"      value: val,\n"
        f"      key: null,\n"
        f"      redacted: shouldRedact,\n"
        f"    }});\n"
        f"  }}, {{ capture: true, passive: true }});\n"
        f"\n"
        f"  document.addEventListener('change', (ev) => {{\n"
        f"    const el = resolveInteractive(ev);\n"
        f"    if (!el) return;\n"
        f"    const tag = el.tagName.toLowerCase();\n"
        f"    const inputType = tag === 'input' ? (el.type || 'text').toLowerCase() : '';\n"
        f"    if (tag === 'select') {{\n"
        f"      emit({{\n"
        f"        type: 'select',\n"
        f"        target: describeTarget(el),\n"
        f"        value: el.multiple ? Array.from(el.selectedOptions || []).map((o) => o.value) : String(el.value || ''),\n"
        f"        key: null,\n"
        f"        redacted: false,\n"
        f"      }});\n"
        f"      return;\n"
        f"    }}\n"
        f"    if (inputType === 'checkbox') {{\n"
        f"      emit({{\n"
        f"        type: el.checked ? 'check' : 'uncheck',\n"
        f"        target: describeTarget(el),\n"
        f"        value: !!el.checked,\n"
        f"        key: null,\n"
        f"        redacted: false,\n"
        f"      }});\n"
        f"      return;\n"
        f"    }}\n"
        f"    if (inputType === 'radio') {{\n"
        f"      emit({{\n"
        f"        type: 'check',\n"
        f"        target: describeTarget(el),\n"
        f"        value: String(el.value || 'on'),\n"
        f"        key: null,\n"
        f"        redacted: false,\n"
        f"      }});\n"
        f"      return;\n"
        f"    }}\n"
        f"    if (tag === 'input' || tag === 'textarea') {{\n"
        f"      const pwd = isPasswordEl(el);\n"
        f"      const shouldRedact = pwd && CFG.redactPasswords;\n"
        f"      emit({{\n"
        f"        type: 'input',\n"
        f"        target: describeTarget(el),\n"
        f"        value: shouldRedact ? CFG.redactedValue : String(el.value == null ? '' : el.value),\n"
        f"        key: null,\n"
        f"        redacted: shouldRedact,\n"
        f"        from_change: true,\n"
        f"      }});\n"
        f"    }}\n"
        f"  }}, {{ capture: true, passive: true }});\n"
        f"\n"
        f"  document.addEventListener('keydown', (ev) => {{\n"
        f"    const k = ev.key;\n"
        f"    if (!k) return;\n"
        f"    const mods = [];\n"
        f"    if (ev.ctrlKey) mods.push('Control');\n"
        f"    if (ev.metaKey) mods.push('Meta');\n"
        f"    if (ev.altKey) mods.push('Alt');\n"
        f"    if (!SPECIAL_KEYS.has(k) && mods.length === 0) return;\n"
        f"    if (['Control', 'Meta', 'Alt', 'Shift'].includes(k)) return;\n"
        f"    if (ev.shiftKey && SPECIAL_KEYS.has(k) && k === 'Tab') mods.push('Shift');\n"
        f"    const combo = mods.length ? mods.join('+') + '+' + k : k;\n"
        f"    const el = resolveInteractive(ev);\n"
        f"    emit({{\n"
        f"      type: 'keypress',\n"
        f"      target: el ? describeTarget(el) : null,\n"
        f"      value: null,\n"
        f"      key: combo,\n"
        f"      redacted: false,\n"
        f"    }});\n"
        f"  }}, {{ capture: true, passive: true }});\n"
        f"\n"
        f"  document.addEventListener('submit', (ev) => {{\n"
        f"    const el = resolveInteractive(ev);\n"
        f"    if (!el) return;\n"
        f"    emit({{\n"
        f"      type: 'submit',\n"
        f"      target: describeTarget(el),\n"
        f"      value: null,\n"
        f"      key: null,\n"
        f"      redacted: false,\n"
        f"    }});\n"
        f"  }}, {{ capture: true, passive: true }});\n"
        f"\n"
        f"  window.addEventListener('scroll', () => {{\n"
        f"    if (scrollTimer !== null) clearTimeout(scrollTimer);\n"
        f"    scrollTimer = setTimeout(flushScroll, CFG.scrollDebounceMs);\n"
        f"  }}, {{ capture: true, passive: true }});\n"
        f"\n"
        f"  window.addEventListener('pagehide', flushScroll, {{ capture: true, passive: true }});\n"
        f"  globalThis.__crimsonUtilityFlush = flushScroll;\n"
        f"}})();"
    )


def _redact_headers(headers: Mapping[str, Any], *, redact_secrets: bool) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k, v in headers.items():
        ks = str(k)
        if redact_secrets and ks.lower() in SENSITIVE_HEADERS:
            out[ks] = REDACTED_VALUE
        else:
            out[ks] = str(v)
    return out


def _is_sensitive_key(key: str) -> bool:
    lowered = str(key).lower()
    return (
        lowered in SENSITIVE_KEYS
        or "password" in lowered
        or "passwd" in lowered
        or lowered.endswith("_secret")
        or lowered.endswith("_token")
    )


def _redact_json_value(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            str(k): (
                REDACTED_VALUE
                if _is_sensitive_key(str(k)) and v not in (None, "", False)
                else _redact_json_value(v)
            )
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_redact_json_value(item) for item in obj]
    return obj


def _redact_post_data(
    post_data: Optional[str],
    content_type: str,
    *,
    redact_secrets: bool,
    max_body_bytes: int,
) -> Optional[str]:
    if post_data is None:
        return None
    raw = post_data
    if redact_secrets:
        ct = content_type.lower()
        stripped = raw.lstrip()
        if "json" in ct or stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(raw)
                raw = json.dumps(_redact_json_value(parsed), ensure_ascii=False)
            except (ValueError, TypeError):
                pass
        elif "x-www-form-urlencoded" in ct or ("=" in raw and "\n" not in raw and not stripped.startswith("<")):
            try:
                pairs = parse_qsl(raw, keep_blank_values=True)
                if pairs:
                    redacted_pairs = [
                        (k, REDACTED_VALUE if _is_sensitive_key(k) and v else v)
                        for k, v in pairs
                    ]
                    raw = urlencode(redacted_pairs)
            except ValueError:
                pass
    encoded = raw.encode("utf-8", errors="replace")
    if len(encoded) > max_body_bytes:
        return encoded[:max_body_bytes].decode("utf-8", errors="replace")
    return raw


def _is_binary_content_type(content_type: str) -> bool:
    mime = content_type.split(";", 1)[0].strip().lower()
    if not mime:
        return False
    return mime in _BINARY_MIME_EXACT or any(mime.startswith(p) for p in _BINARY_MIME_PREFIXES)


def _decode_response_body(
    raw_bytes: Optional[bytes],
    content_type: str,
    *,
    max_body_bytes: int,
    redact_secrets: bool,
    declared_size: Optional[int] = None,
) -> Tuple[Any, bool, bool, bool, int]:
    """Return ``(body, is_json, response_binary, response_truncated, response_size)``."""
    if _is_binary_content_type(content_type):
        size = len(raw_bytes) if raw_bytes is not None else int(declared_size or 0)
        return None, False, True, size > max_body_bytes, size
    if raw_bytes is None:
        size = int(declared_size or 0)
        return None, False, False, size > max_body_bytes, size
    size = len(raw_bytes)
    if size == 0:
        return None, False, False, False, 0

    truncated = size > max_body_bytes
    sample = raw_bytes[:max_body_bytes]
    if b"\x00" in sample:
        return None, False, True, truncated, size
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError:
        if truncated:
            # Slicing mid-UTF-8 codepoint (1..3 trailing bytes) must not misclassify text as binary.
            text = None
            for trim in (1, 2, 3):
                if len(sample) <= trim:
                    break
                try:
                    text = sample[:-trim].decode("utf-8")
                    break
                except UnicodeDecodeError:
                    continue
            if text is None:
                return None, False, True, True, size
        else:
            return None, False, True, False, size

    ct_lower = content_type.lower()
    looks_json = "json" in ct_lower or text.lstrip().startswith(("{", "["))
    if not truncated and looks_json:
        try:
            parsed = json.loads(text)
            if redact_secrets:
                parsed = _redact_json_value(parsed)
            return parsed, True, False, False, size
        except (ValueError, TypeError):
            pass
    return text, False, False, truncated, size


def _parse_content_length(headers: Mapping[str, Any]) -> Optional[int]:
    for k, v in headers.items():
        if str(k).lower() == "content-length":
            try:
                val = int(str(v).strip())
                return val if val >= 0 else None
            except ValueError:
                return None
    return None


def _get_header(headers: Mapping[str, Any], name: str) -> str:
    target = name.lower()
    for k, v in headers.items():
        if str(k).lower() == target:
            return str(v)
    return ""


def _decode_ws_payload(payload: Any, *, max_body_bytes: int) -> Tuple[Optional[str], bool, bool]:
    """Return ``(payload_str_or_none, binary, truncated)``."""
    if isinstance(payload, (bytes, bytearray, memoryview)):
        raw = bytes(payload)
        truncated = len(raw) > max_body_bytes
        sample = raw[:max_body_bytes]
        if b"\x00" in sample:
            return None, True, truncated
        try:
            return sample.decode("utf-8"), False, truncated
        except UnicodeDecodeError:
            return None, True, truncated
    text = str(payload)
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) > max_body_bytes:
        return encoded[:max_body_bytes].decode("utf-8", errors="replace"), False, True
    return text, False, False


def _extract_domain(url: str) -> Optional[str]:
    try:
        parsed = urlparse(url)
        if parsed.scheme in ("http", "https", "ws", "wss") and parsed.netloc:
            return parsed.hostname
    except ValueError:
        pass
    return None


def _safe_file_id(item_id: str) -> str:
    return _SAFE_FILE_ID_RE.sub("_", str(item_id))[:80] or "item"


def _normalize_target(raw_target: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(raw_target, Mapping):
        return None
    raw_bbox = raw_target.get("bbox")
    bbox = None
    if isinstance(raw_bbox, Mapping):
        try:
            bbox = {
                "x": float(raw_bbox["x"]),
                "y": float(raw_bbox["y"]),
                "width": float(raw_bbox["width"]),
                "height": float(raw_bbox["height"]),
            }
        except (KeyError, TypeError, ValueError):
            bbox = None
    return {
        "primary_selector": str(raw_target.get("primary_selector") or ""),
        "fallbacks": [str(s) for s in (raw_target.get("fallbacks") or []) if s],
        "role": raw_target.get("role"),
        "name": raw_target.get("name"),
        "tag": raw_target.get("tag"),
        "text": raw_target.get("text"),
        "input_type": raw_target.get("input_type"),
        "bbox": bbox,
    }


def _normalize_context_and_pages(target: Any) -> Tuple[Any, List[Any]]:
    if hasattr(target, "contexts") and hasattr(target, "new_context"):
        # Browser instance: monitor existing contexts and their pages.
        contexts = list(getattr(target, "contexts", ()) or ())
        pages: List[Any] = []
        for ctx in contexts:
            pages.extend(list(getattr(ctx, "pages", ()) or ()))
        return target, pages
    if hasattr(target, "pages"):
        return target, list(getattr(target, "pages", ()) or ())
    if hasattr(target, "context"):
        return target.context, [target]
    return target, []


def _infer_target_os(target: Any) -> Optional[str]:
    for attr in ("_crimson_os", "_os"):
        val = getattr(target, attr, None)
        if isinstance(val, str) and val:
            return val
    return None


class _RecordingState:
    """Shared synchronous state machine for sync and async recorders."""

    def __init__(
        self,
        *,
        output: Optional[Union[str, Path]] = None,
        bundle_dir: Optional[Union[str, Path]] = None,
        redact_passwords: bool = True,
        redact_secrets: bool = True,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        target_os: Optional[str] = None,
        start_url: Optional[str] = None,
        input_coalesce_ms: int = DEFAULT_INPUT_COALESCE_MS,
        correlation_window_ms: int = DEFAULT_CORRELATION_WINDOW_MS,
        recorder_name: str = "crimson-py",
    ) -> None:
        self.output = Path(output) if output is not None else None
        self.bundle_dir = Path(bundle_dir) if bundle_dir is not None else None
        self.redact_passwords = bool(redact_passwords)
        self.redact_secrets = bool(redact_secrets)
        self.max_body_bytes = max(1024, int(max_body_bytes))
        self.target_os = target_os
        self.start_url = start_url
        self.input_coalesce_ms = max(0, int(input_coalesce_ms))
        self.correlation_window_ms = max(0, int(correlation_window_ms))
        self.recorder_name = recorder_name
        self.session_id = f"rec_{secrets.token_hex(6)}"

        self.started_at_ms: Optional[float] = None
        self.ended_at_ms: Optional[float] = None
        self.started_mono: Optional[float] = None
        self.ended_mono: Optional[float] = None

        self.steps: List[Dict[str, Any]] = []
        self.network: List[Dict[str, Any]] = []
        self.websockets: List[Dict[str, Any]] = []

        self._page_ids: Dict[int, str] = {}
        self._page_urls: Dict[str, str] = {}
        self._page_seq = 0
        self._step_seq = 0
        self._req_seq = 0
        self._ws_seq = 0
        self._active_page_id: Optional[str] = None
        self._last_step_by_page: Dict[str, Dict[str, Any]] = {}
        self._last_input_by_target: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        self._last_step: Optional[Dict[str, Any]] = None
        self._req_by_obj: Dict[int, Dict[str, Any]] = {}
        self._req_start_mono: Dict[int, float] = {}
        self._ws_by_obj: Dict[int, Dict[str, Any]] = {}
        self._finalized = False

    def mark_started(self) -> None:
        if self.started_at_ms is None:
            self.started_at_ms = time.time() * 1000.0
            self.started_mono = time.monotonic()

    def mark_ended(self) -> None:
        if self.started_at_ms is None:
            self.mark_started()
        self.ended_at_ms = time.time() * 1000.0
        self.ended_mono = time.monotonic()

    def _elapsed_ms(self, raw_epoch_ms: Optional[float] = None) -> int:
        if self.started_at_ms is None:
            self.mark_started()
        assert self.started_at_ms is not None
        now_ms = raw_epoch_ms if raw_epoch_ms is not None else time.time() * 1000.0
        return max(0, int(round(now_ms - self.started_at_ms)))

    def page_id_for(self, page: Any) -> str:
        key = id(page)
        existing = self._page_ids.get(key)
        if existing is not None:
            return existing
        self._page_seq += 1
        pid = f"page_{self._page_seq}"
        self._page_ids[key] = pid
        if self._active_page_id is None:
            self._active_page_id = pid
        return pid

    def _safe_page_url(self, page: Any) -> str:
        pid = self._page_ids.get(id(page))
        try:
            url = str(page.url or "")
        except Exception:
            url = ""
        if url:
            if pid:
                self._page_urls[pid] = url
            return url
        return self._page_urls.get(pid or "", "")

    def _append_step(
        self,
        *,
        step_type: str,
        page_id: str,
        frame_url: str,
        url: str,
        target: Optional[Dict[str, Any]] = None,
        value: Any = None,
        key: Optional[str] = None,
        scroll: Optional[Dict[str, Any]] = None,
        dialog: Optional[Dict[str, Any]] = None,
        redacted: bool = False,
        ts_ms: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = self._elapsed_ms(ts_ms)
        if not self.start_url and url.startswith(("http://", "https://")):
            self.start_url = url

        # Coalesce consecutive input/scroll steps on the same target so rapid
        # typing ("hello") produces one clean step instead of 5 noisy entries.
        if self.steps and step_type in ("input", "scroll"):
            prev = self.steps[-1]
            same_page = prev["page_id"] == page_id and prev["frame_url"] == frame_url
            prev_sel = (prev.get("target") or {}).get("primary_selector")
            cur_sel = (target or {}).get("primary_selector")
            if (
                prev["type"] == step_type
                and same_page
                and prev_sel == cur_sel
                and (ts - prev["ts_ms"]) <= self.input_coalesce_ms
            ):
                if step_type == "input":
                    prev["value"] = value
                    prev["redacted"] = bool(redacted)
                    prev["ts_ms"] = ts
                    prev["url"] = url or prev["url"]
                    self._last_step_by_page[page_id] = prev
                    self._last_step = prev
                    return prev
                if step_type == "scroll" and scroll and prev.get("scroll"):
                    prev["scroll"]["x"] = scroll["x"]
                    prev["scroll"]["y"] = scroll["y"]
                    prev["scroll"]["delta_x"] += scroll["delta_x"]
                    prev["scroll"]["delta_y"] += scroll["delta_y"]
                    prev["ts_ms"] = ts
                    self._last_step_by_page[page_id] = prev
                    self._last_step = prev
                    return prev

        self._step_seq += 1
        step: Dict[str, Any] = {
            "id": f"step_{self._step_seq:03d}",
            "ts_ms": ts,
            "type": step_type,
            "page_id": page_id,
            "frame_url": frame_url,
            "url": url,
            "target": target,
            "value": value,
            "key": key,
            "scroll": scroll,
            "dialog": dialog,
            "redacted": bool(redacted),
            "triggered_request_ids": [],
            "triggered_ws_ids": [],
        }
        self.steps.append(step)
        if step_type == "input" and target and target.get("primary_selector"):
            self._last_input_by_target[(page_id, frame_url, str(target["primary_selector"]))] = step
        if step_type != "tab_close":
            self._last_step_by_page[page_id] = step
            self._last_step = step
        return step

    def record_dom_event(self, page: Any, raw_payload: str) -> None:
        try:
            data = json.loads(raw_payload)
        except (ValueError, TypeError):
            return
        if not isinstance(data, Mapping):
            return
        step_type = str(data.get("type") or "")
        if step_type not in (
            "click",
            "dblclick",
            "input",
            "keypress",
            "select",
            "check",
            "uncheck",
            "submit",
            "scroll",
        ):
            return

        pid = self.page_id_for(page)
        page_url = self._safe_page_url(page)
        frame_url = str(data.get("frame_url") or page_url)
        ts_ms = float(data["ts_ms"]) if isinstance(data.get("ts_ms"), (int, float)) else None

        # Track cross-tab focus switches automatically when user acts on another tab.
        if self._active_page_id and self._active_page_id != pid and step_type not in ("scroll",):
            self._append_step(
                step_type="tab_switch",
                page_id=pid,
                frame_url=page_url,
                url=page_url,
                ts_ms=ts_ms,
            )
        self._active_page_id = pid

        target = _normalize_target(data.get("target"))
        value = data.get("value")
        redacted = bool(data.get("redacted", False))
        if (
            self.redact_passwords
            and target
            and (target.get("input_type") or "").lower() == "password"
            and step_type == "input"
        ):
            value = REDACTED_VALUE
            redacted = True

        # Skip redundant change-originated input step if it duplicates the last input value
        # for the same target (even if another control's event fired before blur's change event).
        if data.get("from_change") and target and target.get("primary_selector"):
            prev_inp = self._last_input_by_target.get((pid, frame_url, str(target["primary_selector"])))
            if prev_inp is not None and prev_inp["value"] == value and bool(prev_inp["redacted"]) == redacted:
                return

        scroll_obj = None
        if step_type == "scroll" and isinstance(data.get("scroll"), Mapping):
            sc = data["scroll"]
            scroll_obj = {
                "x": int(sc.get("x", 0)),
                "y": int(sc.get("y", 0)),
                "delta_x": int(sc.get("delta_x", 0)),
                "delta_y": int(sc.get("delta_y", 0)),
            }

        self._append_step(
            step_type=step_type,
            page_id=pid,
            frame_url=frame_url,
            url=page_url or frame_url,
            target=target,
            value=value,
            key=str(data["key"]) if data.get("key") is not None else None,
            scroll=scroll_obj,
            redacted=redacted,
            ts_ms=ts_ms,
        )

    def record_tab_open(self, page: Any) -> Dict[str, Any]:
        pid = self.page_id_for(page)
        url = self._safe_page_url(page)
        self._active_page_id = pid
        return self._append_step(step_type="tab_open", page_id=pid, frame_url=url, url=url)

    def record_tab_close(self, page: Any) -> Dict[str, Any]:
        pid = self.page_id_for(page)
        url = self._safe_page_url(page)
        step = self._append_step(step_type="tab_close", page_id=pid, frame_url=url, url=url)
        if self._active_page_id == pid:
            self._active_page_id = None
        return step

    def record_navigation(self, page: Any, url: str) -> Optional[Dict[str, Any]]:
        if not url or url == "about:blank":
            return None
        pid = self.page_id_for(page)
        self._page_urls[pid] = url
        now_ms = time.time() * 1000.0
        now_rel = self._elapsed_ms(now_ms)
        # Avoid duplicate consecutive navigate steps for the same URL.
        if self.steps:
            prev = self.steps[-1]
            if prev["type"] == "navigate" and prev["page_id"] == pid and prev["url"] == url and (now_rel - prev["ts_ms"]) < 200:
                return None
        self._active_page_id = pid
        return self._append_step(step_type="navigate", page_id=pid, frame_url=url, url=url, ts_ms=now_ms)

    def record_dialog(self, page: Any, dialog: Any) -> Dict[str, Any]:
        pid = self.page_id_for(page)
        url = self._safe_page_url(page)
        d_type = str(getattr(dialog, "type", "alert") or "alert")
        d_msg = str(getattr(dialog, "message", "") or "")
        d_default = getattr(dialog, "default_value", None)
        return self._append_step(
            step_type="dialog",
            page_id=pid,
            frame_url=url,
            url=url,
            value=d_default if d_default else None,
            dialog={
                "type": d_type,
                "message": d_msg,
                "default_value": d_default if d_default else None,
            },
        )

    def _correlate_step(self, page_id: Optional[str], ts_ms: int) -> Optional[Dict[str, Any]]:
        candidate = self._last_step_by_page.get(page_id or "") or self._last_step
        if candidate is None:
            return None
        if self.correlation_window_ms and (ts_ms - candidate["ts_ms"]) > self.correlation_window_ms:
            return None
        return candidate

    def record_request(self, request: Any) -> Dict[str, Any]:
        ts_ms = self._elapsed_ms()
        self._req_seq += 1
        req_id = f"req_{self._req_seq:03d}"

        page = None
        frame_url = ""
        try:
            frame = request.frame
            if frame is not None:
                frame_url = str(getattr(frame, "url", "") or "")
                page = getattr(frame, "page", None)
        except Exception:
            frame = None
        pid = self.page_id_for(page) if page is not None else self._active_page_id

        try:
            raw_headers = dict(request.headers or {})
        except Exception:
            raw_headers = {}
        ct = _get_header(raw_headers, "content-type")
        try:
            post_data = request.post_data
        except Exception:
            post_data = None
        redacted_post = _redact_post_data(
            post_data,
            ct,
            redact_secrets=self.redact_secrets,
            max_body_bytes=self.max_body_bytes,
        )

        step = self._correlate_step(pid, ts_ms)
        caused_by = step["id"] if step is not None else None
        if step is not None and req_id not in step["triggered_request_ids"]:
            step["triggered_request_ids"].append(req_id)

        entry: Dict[str, Any] = {
            "id": req_id,
            "ts_ms": ts_ms,
            "duration_ms": 0,
            "page_id": pid,
            "frame_url": frame_url,
            "caused_by_step_id": caused_by,
            "resource_type": str(getattr(request, "resource_type", "other") or "other"),
            "method": str(getattr(request, "method", "GET") or "GET").upper(),
            "url": str(getattr(request, "url", "") or ""),
            "status": None,
            "status_text": "",
            "content_type": "",
            "request_headers": _redact_headers(raw_headers, redact_secrets=self.redact_secrets),
            "post_data": redacted_post,
            "response_headers": {},
            "response_body": None,
            "response_truncated": False,
            "response_binary": False,
            "response_size": 0,
            "is_json": False,
            "failed": False,
            "failure_text": None,
            "initiator": None,
        }
        self.network.append(entry)
        self._req_by_obj[id(request)] = entry
        self._req_start_mono[id(request)] = time.monotonic()
        return entry

    def update_response_meta(self, response: Any) -> Optional[Dict[str, Any]]:
        try:
            req = response.request
        except Exception:
            return None
        entry = self._req_by_obj.get(id(req))
        if entry is None:
            entry = self.record_request(req)
        try:
            raw_headers = dict(response.headers or {})
        except Exception:
            raw_headers = {}
        entry["status"] = getattr(response, "status", None)
        entry["status_text"] = str(getattr(response, "status_text", "") or "")
        entry["content_type"] = _get_header(raw_headers, "content-type")
        entry["response_headers"] = _redact_headers(raw_headers, redact_secrets=self.redact_secrets)
        declared_size = _parse_content_length(raw_headers)
        if declared_size is not None:
            entry["response_size"] = declared_size
        start = self._req_start_mono.get(id(req))
        if start is not None:
            entry["duration_ms"] = max(0, int(round((time.monotonic() - start) * 1000.0)))
        return entry

    def apply_response_body(self, entry: Dict[str, Any], raw_bytes: Optional[bytes]) -> None:
        ct = entry.get("content_type") or ""
        declared_size = entry.get("response_size") or None
        body, is_json, is_bin, is_trunc, size = _decode_response_body(
            raw_bytes,
            ct,
            max_body_bytes=self.max_body_bytes,
            redact_secrets=self.redact_secrets,
            declared_size=declared_size,
        )
        entry["response_body"] = body
        entry["is_json"] = is_json
        entry["response_binary"] = is_bin
        entry["response_truncated"] = is_trunc
        entry["response_size"] = size

    def mark_request_failed(self, request: Any) -> None:
        entry = self._req_by_obj.get(id(request))
        if entry is None:
            entry = self.record_request(request)
        entry["failed"] = True
        failure = None
        try:
            failure = request.failure
        except Exception:
            failure = None
        if isinstance(failure, Mapping):
            entry["failure_text"] = str(failure.get("errorText") or failure)
        elif failure is not None:
            entry["failure_text"] = str(failure)
        start = self._req_start_mono.get(id(request))
        if start is not None:
            entry["duration_ms"] = max(0, int(round((time.monotonic() - start) * 1000.0)))

    def record_websocket_open(self, page: Any, ws: Any) -> Dict[str, Any]:
        ts_ms = self._elapsed_ms()
        self._ws_seq += 1
        ws_id = f"ws_{self._ws_seq:03d}"
        pid = self.page_id_for(page)
        step = self._correlate_step(pid, ts_ms)
        caused_by = step["id"] if step is not None else None
        if step is not None and ws_id not in step["triggered_ws_ids"]:
            step["triggered_ws_ids"].append(ws_id)
        entry: Dict[str, Any] = {
            "id": ws_id,
            "page_id": pid,
            "url": str(getattr(ws, "url", "") or ""),
            "caused_by_step_id": caused_by,
            "opened_at_ms": ts_ms,
            "closed_at_ms": None,
            "frames": [],
        }
        self.websockets.append(entry)
        self._ws_by_obj[id(ws)] = entry
        return entry

    def record_websocket_frame(self, ws: Any, direction: Literal["sent", "received"], payload: Any) -> None:
        entry = self._ws_by_obj.get(id(ws))
        if entry is None:
            return
        ts_ms = self._elapsed_ms()
        decoded, is_bin, is_trunc = _decode_ws_payload(payload, max_body_bytes=self.max_body_bytes)
        step = self._correlate_step(entry.get("page_id"), ts_ms)
        caused_by = step["id"] if step is not None else entry.get("caused_by_step_id")
        if step is not None and entry["id"] not in step["triggered_ws_ids"]:
            step["triggered_ws_ids"].append(entry["id"])
        entry["frames"].append(
            {
                "direction": direction,
                "ts_ms": ts_ms,
                "payload": decoded,
                "truncated": is_trunc,
                "binary": is_bin,
                "caused_by_step_id": caused_by,
            }
        )

    def record_websocket_close(self, ws: Any) -> None:
        entry = self._ws_by_obj.get(id(ws))
        if entry is not None and entry["closed_at_ms"] is None:
            entry["closed_at_ms"] = self._elapsed_ms()

    def _backfill_document_correlations(self) -> None:
        """Link initial document requests that fired just before ``framenavigated``."""
        step_by_id = {s["id"]: s for s in self.steps}
        nav_steps = [s for s in self.steps if s["type"] == "navigate"]
        for req in self.network:
            if req["resource_type"] != "document" or req["caused_by_step_id"] is not None:
                continue
            for nav in nav_steps:
                if nav["page_id"] == req["page_id"] and nav["url"] == req["url"]:
                    delta = nav["ts_ms"] - req["ts_ms"]
                    if -200 <= delta <= 5000:
                        req["caused_by_step_id"] = nav["id"]
                        if req["id"] not in nav["triggered_request_ids"]:
                            nav["triggered_request_ids"].append(req["id"])
                        break
        # Ensure every step's triggered lists stay sorted and free of duplicates.
        for req in self.network:
            sid = req.get("caused_by_step_id")
            if sid and sid in step_by_id and req["id"] not in step_by_id[sid]["triggered_request_ids"]:
                step_by_id[sid]["triggered_request_ids"].append(req["id"])

    def to_dict(self) -> Dict[str, Any]:
        self._backfill_document_correlations()
        start_ms = self.started_at_ms if self.started_at_ms is not None else time.time() * 1000.0
        end_ms = self.ended_at_ms if self.ended_at_ms is not None else time.time() * 1000.0
        if self.started_mono is not None and self.ended_mono is not None:
            duration_ms = max(0, int(round((self.ended_mono - self.started_mono) * 1000.0)))
        else:
            duration_ms = max(0, int(round(end_ms - start_ms)))
        max_ts = max(
            [duration_ms]
            + [int(s.get("ts_ms") or 0) for s in self.steps]
            + [int(r.get("ts_ms") or 0) for r in self.network]
            + [int(w.get("closed_at_ms") or w.get("opened_at_ms") or 0) for w in self.websockets]
            + [int(f.get("ts_ms") or 0) for w in self.websockets for f in (w.get("frames") or ())]
        )
        duration_ms = max_ts

        pages_visited: List[str] = []
        domains: List[str] = []
        for s in self.steps:
            u = s.get("url") or ""
            if u.startswith(("http://", "https://")) and u not in pages_visited:
                pages_visited.append(u)
            d = _extract_domain(u)
            if d and d not in domains:
                domains.append(d)
        for req in self.network:
            d = _extract_domain(req.get("url") or "")
            if d and d not in domains:
                domains.append(d)
        for ws in self.websockets:
            d = _extract_domain(ws.get("url") or "")
            if d and d not in domains:
                domains.append(d)

        api_requests = sum(1 for r in self.network if r.get("resource_type") in _API_RESOURCE_TYPES)
        ws_frames = sum(len(w.get("frames") or ()) for w in self.websockets)

        return {
            "format": RECORDING_FORMAT,
            "session_id": self.session_id,
            "started_at": _utc_iso(start_ms),
            "ended_at": _utc_iso(end_ms),
            "duration_ms": duration_ms,
            "start_url": self.start_url or (pages_visited[0] if pages_visited else ""),
            "target_os": self.target_os,
            "metadata": {
                "redacted_passwords": self.redact_passwords,
                "redacted_secrets": self.redact_secrets,
                "max_body_bytes": self.max_body_bytes,
                "recorder": self.recorder_name,
                "version": _recorder_version(),
            },
            "summary": {
                "total_steps": len(self.steps),
                "total_requests": len(self.network),
                "api_requests": api_requests,
                "websocket_frames": ws_frames,
                "pages_visited": pages_visited,
                "domains": domains,
            },
            "steps": list(self.steps),
            "network": list(self.network),
            "websockets": list(self.websockets),
        }


def _plain_json(value: Any) -> bool:
    # orjson turns nonfinite floats into null and accepts some Python-only objects.
    # Preserve the previous encoder's behavior outside the recorder's JSON types.
    kind = type(value)
    if kind is dict:
        return all(type(key) is str and _plain_json(item) for key, item in value.items())
    if kind is list:
        return all(_plain_json(item) for item in value)
    if kind is float:
        return math.isfinite(value)
    if kind is int:
        return -(2**63) <= value < 2**64
    return value is None or kind is str or kind is bool


def save_recording(recording: Mapping[str, Any], path: Union[str, Path]) -> Path:
    """Write a private JSON file and replace its destination only after a successful save."""
    from .licensing import _private_atomic_output

    dest = Path(path)
    try:
        plain = _plain_json(recording)
    except RecursionError:
        plain = False
    if plain:
        encoded = orjson.dumps(recording, option=orjson.OPT_INDENT_2 | orjson.OPT_APPEND_NEWLINE)
    else:
        encoded = (json.dumps(recording, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    with _private_atomic_output(dest, binary=True) as output:
        output.write(encoded)
    return dest


def load_recording(source: Union[str, Path, Mapping[str, Any]]) -> Dict[str, Any]:
    """Load and validate a ``crimson.recording.v1`` recording from a dict, JSON file, or bundle directory."""
    if isinstance(source, Mapping):
        data = dict(source)
    else:
        p = Path(source)
        if p.is_dir():
            p = p / "recording.json"
        data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("format") != RECORDING_FORMAT:
        raise ValueError(f"Unsupported recording format. Expected {RECORDING_FORMAT}.")
    return data


_STEP_KINDS = frozenset({
    "navigate", "click", "dblclick", "input", "keypress", "select", "check", "uncheck",
    "submit", "scroll", "tab_open", "tab_close", "tab_switch", "dialog",
})


def inspect_recording(source: Union[str, Path, Mapping[str, Any]]) -> Dict[str, Any]:
    """Check the recording structure offline and return counts without recorded content."""
    data = load_recording(source)
    steps = data.get("steps")
    if not isinstance(steps, list):
        raise ValueError("Expected a steps array. Choose recording.json rather than a bundle summary.")
    actions: Dict[str, int] = {}
    redacted = 0
    for number, step in enumerate(steps, 1):
        kind = step.get("type") if isinstance(step, dict) else None
        if not isinstance(kind, str) or kind not in _STEP_KINDS:
            raise ValueError(f"Step {number} has a missing or unsupported action. Check the recording version.")
        if step.get("target") is not None and not isinstance(step["target"], dict):
            raise ValueError(f"Step {number} has an invalid target. Expected an object or null.")
        actions[kind] = actions.get(kind, 0) + 1
        redacted += int(step.get("redacted") is True)
    network = data.get("network", [])
    if not isinstance(network, list) or any(not isinstance(row, dict) or not isinstance(row.get("id"), str) for row in network):
        raise ValueError("Expected a network array of requests with IDs.")
    sockets = data.get("websockets", [])
    if not isinstance(sockets, list) or any(not isinstance(row, dict) or not isinstance(row.get("frames"), list) for row in sockets):
        raise ValueError("Expected a websockets array with a frames list for each connection.")
    return {
        "format": RECORDING_FORMAT,
        "total_steps": len(steps),
        "total_requests": len(network),
        "websocket_frames": sum(len(row["frames"]) for row in sockets),
        "redacted_steps": redacted,
        "actions": actions,
    }


def save_bundle(recording: Mapping[str, Any], bundle_dir: Union[str, Path]) -> Path:
    """Export an AutomatiQ-style directory bundle from a ``crimson.recording.v1`` recording.

    Layout::

        <bundle_dir>/
            README.md
            SUMMARY.json
            timeline.json
            recording.json
            transactions/<req_id>.json
            websockets/<ws_id>.json   (when WebSocket connections were recorded)
    """
    dest = Path(bundle_dir)
    tx_dir = dest / "transactions"
    tx_dir.mkdir(parents=True, exist_ok=True)

    req_by_id = {str(r["id"]): r for r in recording.get("network") or ()}
    for req in recording.get("network") or ():
        fname = f"{_safe_file_id(str(req['id']))}.json"
        (tx_dir / fname).write_text(json.dumps(req, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    websockets = list(recording.get("websockets") or ())
    if websockets:
        ws_dir = dest / "websockets"
        ws_dir.mkdir(parents=True, exist_ok=True)
        for ws in websockets:
            fname = f"{_safe_file_id(str(ws['id']))}.json"
            (ws_dir / fname).write_text(json.dumps(ws, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    save_recording(recording, dest / "recording.json")

    session_flow: List[Dict[str, Any]] = []
    for step in recording.get("steps") or ():
        triggered = []
        for rid in step.get("triggered_request_ids") or ():
            r = req_by_id.get(str(rid))
            if r is not None:
                triggered.append(
                    {
                        "id": r["id"],
                        "method": r.get("method"),
                        "url": r.get("url"),
                        "status": r.get("status"),
                        "file": f"transactions/{_safe_file_id(str(r['id']))}.json",
                    }
                )
        session_flow.append(
            {
                "step_id": step["id"],
                "ts_ms": step.get("ts_ms"),
                "type": step.get("type"),
                "page_id": step.get("page_id"),
                "url": step.get("url"),
                "target": (step.get("target") or {}).get("primary_selector"),
                "value": step.get("value"),
                "key": step.get("key"),
                "triggered_requests": triggered,
            }
        )

    summary_doc = {
        "format": recording.get("format", RECORDING_FORMAT),
        "session_id": recording.get("session_id"),
        "started_at": recording.get("started_at"),
        "ended_at": recording.get("ended_at"),
        "duration_ms": recording.get("duration_ms"),
        "start_url": recording.get("start_url"),
        "target_os": recording.get("target_os"),
        "metadata": recording.get("metadata", {}),
        "summary": recording.get("summary", {}),
        "session_flow": session_flow,
    }
    (dest / "SUMMARY.json").write_text(json.dumps(summary_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    timeline: List[Dict[str, Any]] = []
    for step in recording.get("steps") or ():
        timeline.append(
            {
                "event_type": "step",
                "id": step["id"],
                "ts_ms": step.get("ts_ms", 0),
                "page_id": step.get("page_id"),
                "type": step.get("type"),
                "url": step.get("url"),
                "target": (step.get("target") or {}).get("primary_selector"),
                "value": step.get("value"),
                "key": step.get("key"),
                "triggered_request_ids": step.get("triggered_request_ids", []),
                "triggered_ws_ids": step.get("triggered_ws_ids", []),
            }
        )
    for req in recording.get("network") or ():
        fname = f"transactions/{_safe_file_id(str(req['id']))}.json"
        timeline.append(
            {
                "event_type": "network_request",
                "id": req["id"],
                "ts_ms": req.get("ts_ms", 0),
                "page_id": req.get("page_id"),
                "caused_by_step_id": req.get("caused_by_step_id"),
                "resource_type": req.get("resource_type"),
                "method": req.get("method"),
                "url": req.get("url"),
                "status": req.get("status"),
                "is_json": req.get("is_json", False),
                "file": fname,
            }
        )
    for ws in websockets:
        fname = f"websockets/{_safe_file_id(str(ws['id']))}.json"
        timeline.append(
            {
                "event_type": "websocket",
                "id": ws["id"],
                "ts_ms": ws.get("opened_at_ms", 0),
                "page_id": ws.get("page_id"),
                "caused_by_step_id": ws.get("caused_by_step_id"),
                "url": ws.get("url"),
                "frame_count": len(ws.get("frames") or ()),
                "file": fname,
            }
        )
    timeline.sort(key=lambda item: (item.get("ts_ms") or 0, str(item.get("id") or "")))
    (dest / "timeline.json").write_text(json.dumps(timeline, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    meta = recording.get("metadata") or {}
    stats = recording.get("summary") or {}
    redact_note = (
        "Passwords and sensitive headers/keys are redacted with `[REDACTED]`."
        if meta.get("redacted_passwords", True) or meta.get("redacted_secrets", True)
        else "WARNING: Redaction was disabled for this recording. Treat this folder as secret."
    )
    ws_line = (
        "- `websockets/<ws_id>.json`: WebSocket connection metadata and captured frames.\n"
        if websockets
        else ""
    )
    readme = (
        f"# Crimson Recording Bundle\n\n"
        f"Session `{recording.get('session_id')}` (`{recording.get('format', RECORDING_FORMAT)}`).\n\n"
        f"## Privacy\n\n{redact_note}\n\n"
        f"## Summary\n\n"
        f"- Start URL: `{recording.get('start_url') or ''}`\n"
        f"- Duration: `{recording.get('duration_ms', 0)} ms`\n"
        f"- Steps: `{stats.get('total_steps', 0)}`\n"
        f"- HTTP Requests: `{stats.get('total_requests', 0)}` (`{stats.get('api_requests', 0)}` API fetch/XHR)\n"
        f"- WebSocket Frames: `{stats.get('websocket_frames', 0)}`\n\n"
        f"## Layout\n\n"
        f"- `SUMMARY.json`: step-by-step digest with triggered API requests.\n"
        f"- `timeline.json`: merged chronological stream of steps, network requests, and WebSockets.\n"
        f"- `recording.json`: complete `{RECORDING_FORMAT}` payload for `crimson replay` / `crimson codegen`.\n"
        f"- `transactions/<req_id>.json`: full request/response details per HTTP transaction.\n"
        f"{ws_line}\n"
        f"## How To Use\n\n"
        f"1. Read `SUMMARY.json` first to trace the workflow from step A to step B.\n"
        f"2. Inspect `transactions/<req_id>.json` for exact request methods, URLs, headers, and JSON bodies.\n"
        f"3. Replay directly with `crimson replay recording.json` or generate code with "
        f"`crimson codegen recording.json --lang python -o flow.py`.\n"
    )
    (dest / "README.md").write_text(readme, encoding="utf-8")
    return dest


def _process_child_cdp_message(
    raw_msg: str,
    cids: Set[int],
    *,
    script: str,
    on_dom_event: Callable[[str], None],
) -> List[Tuple[str, Dict[str, Any]]]:
    """Parse a child-iframe CDP message and return follow-up ``(method, params)`` commands."""
    try:
        msg = json.loads(raw_msg)
    except (ValueError, TypeError):
        return []
    if not isinstance(msg, Mapping):
        return []
    method = msg.get("method")
    mparams = msg.get("params") or {}
    if method == "Runtime.executionContextCreated":
        c = mparams.get("context") or {}
        aux = c.get("auxData") or {}
        if c.get("name") == ISOLATED_WORLD_NAME and not aux.get("isDefault", False):
            cid = c.get("id")
            if isinstance(cid, int):
                cids.add(cid)
        return []
    if method == "Runtime.executionContextDestroyed":
        cid = mparams.get("executionContextId")
        if isinstance(cid, int):
            cids.discard(cid)
        return []
    if method == "Runtime.bindingCalled":
        if mparams.get("name") != ISOLATED_BINDING_NAME:
            return []
        cid = mparams.get("executionContextId")
        if cids and isinstance(cid, int) and cid not in cids:
            return []
        payload = mparams.get("payload")
        if isinstance(payload, str):
            on_dom_event(payload)
        return []
    result = msg.get("result")
    if isinstance(result, Mapping):
        if "frameTree" in result:
            commands: List[Tuple[str, Dict[str, Any]]] = []
            stack = [result.get("frameTree") or {}]
            while stack:
                node = stack.pop()
                fid = (node.get("frame") or {}).get("id")
                if fid:
                    commands.append(
                        (
                            "Page.createIsolatedWorld",
                            {
                                "frameId": str(fid),
                                "worldName": ISOLATED_WORLD_NAME,
                                "grantUniveralAccess": False,
                            },
                        )
                    )
                for child in node.get("childFrames") or ():
                    stack.append(child)
            return commands
        if "executionContextId" in result and isinstance(result["executionContextId"], int):
            cid = result["executionContextId"]
            cids.add(cid)
            return [
                (
                    "Runtime.evaluate",
                    {"contextId": cid, "expression": script, "returnByValue": False},
                )
            ]
    return []


def _child_attach_commands(script: str) -> List[Tuple[str, Dict[str, Any]]]:
    return [
        ("Page.enable", {}),
        ("Runtime.enable", {}),
        (
            "Runtime.addBinding",
            {"name": ISOLATED_BINDING_NAME, "executionContextName": ISOLATED_WORLD_NAME},
        ),
        (
            "Page.addScriptToEvaluateOnNewDocument",
            {"source": script, "worldName": ISOLATED_WORLD_NAME},
        ),
        ("Page.getFrameTree", {}),
    ]


class CrimsonRecorder:
    """Synchronous zero-main-world-leak recorder for Playwright ``BrowserContext`` or ``Browser``."""

    def __init__(
        self,
        target: Any,
        *,
        output: Optional[Union[str, Path]] = None,
        bundle_dir: Optional[Union[str, Path]] = None,
        redact_passwords: bool = True,
        redact_secrets: bool = True,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        target_os: Optional[str] = None,
        dialog_action: Optional[Literal["accept", "dismiss"]] = None,
    ) -> None:
        self._target = target
        self._context, _ = _normalize_context_and_pages(target)
        self._dialog_action = dialog_action
        self._state = _RecordingState(
            output=output,
            bundle_dir=bundle_dir,
            redact_passwords=redact_passwords,
            redact_secrets=redact_secrets,
            max_body_bytes=max_body_bytes,
            target_os=target_os or _infer_target_os(target),
            recorder_name="crimson-py",
        )
        self._script = _build_isolated_script(redact_passwords=redact_passwords)
        self._started = False
        self._stopped = False
        self._listeners: List[Tuple[Any, str, Callable[..., Any]]] = []
        self._attached_pages: Set[int] = set()
        self._attached_contexts: Set[int] = set()
        self._cdp_sessions: List[Any] = []
        self._ctx_ids_by_session: Dict[int, Set[int]] = {}
        self._saved_data: Optional[Dict[str, Any]] = None

    def _on(self, emitter: Any, event: str, handler: Callable[..., Any]) -> None:
        if hasattr(emitter, "on"):
            emitter.on(event, handler)
            self._listeners.append((emitter, event, handler))

    def start_page(self) -> Any:
        """Start recording and return the first page ready for immediate navigation."""
        if self._started:
            raise RuntimeError("Call start_page() before starting the recorder")
        context, pages = _normalize_context_and_pages(self._target)
        # A new-page callback can still be attaching when new_page() returns.
        page = pages[0] if pages else context.new_page()
        self.start()
        return page

    def start(self) -> "CrimsonRecorder":
        if self._started:
            return self
        self._started = True
        self._state.mark_started()

        if hasattr(self._target, "contexts") and hasattr(self._target, "new_context"):
            for ctx in list(getattr(self._target, "contexts", ()) or ()):
                self._attach_context(ctx)
        else:
            self._attach_context(self._context)
        return self

    def _attach_context(self, ctx: Any) -> None:
        if id(ctx) in self._attached_contexts:
            return
        self._attached_contexts.add(id(ctx))

        self._on(ctx, "request", self._state.record_request)
        self._on(ctx, "response", self._on_response)
        self._on(ctx, "requestfinished", self._on_request_finished)
        self._on(ctx, "requestfailed", self._state.mark_request_failed)
        self._on(ctx, "page", self._on_new_page)

        for page in list(getattr(ctx, "pages", ()) or ()):
            self._attach_page(page, is_new=False)

    def _on_new_page(self, page: Any) -> None:
        self._state.record_tab_open(page)
        self._attach_page(page, is_new=True)

    def _on_response(self, response: Any) -> None:
        self._state.update_response_meta(response)

    def _on_request_finished(self, request: Any) -> None:
        entry = self._state._req_by_obj.get(id(request))
        if entry is None:
            return
        try:
            response = request.response()
        except Exception:
            response = None
        if response is None:
            return
        self._state.update_response_meta(response)
        if hasattr(request, "all_headers"):
            try:
                all_req = request.all_headers()
                if isinstance(all_req, Mapping) and all_req:
                    entry["request_headers"] = _redact_headers(all_req, redact_secrets=self._state.redact_secrets)
            except Exception:
                pass
        if hasattr(response, "all_headers"):
            try:
                all_res = response.all_headers()
                if isinstance(all_res, Mapping) and all_res:
                    entry["response_headers"] = _redact_headers(all_res, redact_secrets=self._state.redact_secrets)
            except Exception:
                pass
        status = entry.get("status")
        if status in (204, 304) or (isinstance(status, int) and 300 <= status < 400):
            return
        if _is_binary_content_type(entry.get("content_type") or ""):
            self._state.apply_response_body(entry, None)
            return
        try:
            raw = response.body()
        except Exception:
            raw = None
        self._state.apply_response_body(entry, raw)

    def _attach_page(self, page: Any, *, is_new: bool) -> None:
        pid = id(page)
        if pid in self._attached_pages:
            return
        self._attached_pages.add(pid)
        self._state.page_id_for(page)
        if not is_new:
            cur_url = self._state._safe_page_url(page)
            if cur_url and cur_url != "about:blank" and not self._state.start_url:
                self._state.start_url = cur_url

        def _on_frame_nav(frame: Any) -> None:
            try:
                if frame == page.main_frame:
                    self._state.record_navigation(page, str(frame.url or ""))
                elif self._cdp_sessions:
                    self._ensure_frame_world(frame)
            except Exception:
                pass

        def _on_frame_attached(frame: Any) -> None:
            self._ensure_frame_world(frame)

        def _on_ws(ws: Any) -> None:
            self._state.record_websocket_open(page, ws)
            self._on(ws, "framesent", lambda payload: self._state.record_websocket_frame(ws, "sent", payload))
            self._on(ws, "framereceived", lambda payload: self._state.record_websocket_frame(ws, "received", payload))
            self._on(ws, "close", lambda *_args: self._state.record_websocket_close(ws))

        def _on_close(*_args: Any) -> None:
            self._state.record_tab_close(page)

        self._on(page, "framenavigated", _on_frame_nav)
        self._on(page, "frameattached", _on_frame_attached)
        self._on(page, "websocket", _on_ws)
        self._on(page, "close", _on_close)

        if self._dialog_action is not None:
            def _on_dialog(dialog: Any) -> None:
                self._state.record_dialog(page, dialog)
                try:
                    if self._dialog_action == "accept":
                        dialog.accept()
                    else:
                        dialog.dismiss()
                except Exception:
                    pass

            self._on(page, "dialog", _on_dialog)

        self._attach_cdp_isolated_world(page)

    def _attach_cdp_isolated_world(self, page: Any) -> None:
        ctx = getattr(page, "context", None) or self._context
        if not hasattr(ctx, "new_cdp_session"):
            return
        try:
            session = ctx.new_cdp_session(page)
        except Exception:
            # Never fall back to main-world injection when CDP is unavailable.
            return
        self._cdp_sessions.append(session)
        valid_ids: Set[int] = set()
        child_valid_ids: Dict[str, Set[int]] = {}
        child_seq = [0]
        self._ctx_ids_by_session[id(session)] = valid_ids
        setattr(session, "_crimson_page", page)

        def _send_child(child_sid: str, method: str, params: Optional[Mapping[str, Any]] = None) -> None:
            child_seq[0] += 1
            try:
                session.send(
                    "Target.sendMessageToTarget",
                    {
                        "sessionId": child_sid,
                        "message": json.dumps({"id": child_seq[0], "method": method, "params": dict(params or {})}),
                    },
                )
            except Exception:
                pass

        def _on_ctx_created(params: Mapping[str, Any]) -> None:
            c = params.get("context") or {}
            aux = c.get("auxData") or {}
            if c.get("name") == ISOLATED_WORLD_NAME and not aux.get("isDefault", False):
                cid = c.get("id")
                if isinstance(cid, int):
                    valid_ids.add(cid)

        def _on_ctx_destroyed(params: Mapping[str, Any]) -> None:
            cid = params.get("executionContextId")
            if isinstance(cid, int):
                valid_ids.discard(cid)

        def _on_binding(params: Mapping[str, Any]) -> None:
            if params.get("name") != ISOLATED_BINDING_NAME:
                return
            cid = params.get("executionContextId")
            if valid_ids and isinstance(cid, int) and cid not in valid_ids:
                return
            payload = params.get("payload")
            if isinstance(payload, str):
                self._state.record_dom_event(page, payload)

        def _on_child_attached(params: Mapping[str, Any]) -> None:
            ti = params.get("targetInfo") or {}
            child_sid = params.get("sessionId")
            if ti.get("type") != "iframe" or not isinstance(child_sid, str) or not child_sid:
                return
            child_valid_ids.setdefault(child_sid, set())
            for method, cmd_params in _child_attach_commands(self._script):
                _send_child(child_sid, method, cmd_params)

        def _on_child_detached(params: Mapping[str, Any]) -> None:
            child_sid = params.get("sessionId")
            if isinstance(child_sid, str):
                child_valid_ids.pop(child_sid, None)

        def _on_child_message(params: Mapping[str, Any]) -> None:
            child_sid = params.get("sessionId")
            raw_msg = params.get("message")
            if not isinstance(child_sid, str) or not isinstance(raw_msg, str):
                return
            cids = child_valid_ids.setdefault(child_sid, set())
            for method, cmd_params in _process_child_cdp_message(
                raw_msg,
                cids,
                script=self._script,
                on_dom_event=lambda payload: self._state.record_dom_event(page, payload),
            ):
                _send_child(child_sid, method, cmd_params)

        self._on(session, "Runtime.executionContextCreated", _on_ctx_created)
        self._on(session, "Runtime.executionContextDestroyed", _on_ctx_destroyed)
        self._on(session, "Runtime.bindingCalled", _on_binding)
        self._on(session, "Target.attachedToTarget", _on_child_attached)
        self._on(session, "Target.detachedFromTarget", _on_child_detached)
        self._on(session, "Target.receivedMessageFromTarget", _on_child_message)

        try:
            session.send("Page.enable")
            session.send("Runtime.enable")
            session.send(
                "Runtime.addBinding",
                {"name": ISOLATED_BINDING_NAME, "executionContextName": ISOLATED_WORLD_NAME},
            )
            session.send(
                "Page.addScriptToEvaluateOnNewDocument",
                {"source": self._script, "worldName": ISOLATED_WORLD_NAME},
            )
            tree = session.send("Page.getFrameTree")
            self._inject_frame_tree(session, tree.get("frameTree") or {})
            session.send(
                "Target.setAutoAttach",
                {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": False},
            )
        except Exception:
            pass

    def _inject_frame_tree(self, session: Any, node: Mapping[str, Any]) -> None:
        frame = node.get("frame") or {}
        frame_id = frame.get("id")
        if frame_id:
            self._inject_frame_id(session, str(frame_id))
        for child in node.get("childFrames") or ():
            self._inject_frame_tree(session, child)

    def _inject_frame_id(self, session: Any, frame_id: str) -> None:
        try:
            res = session.send(
                "Page.createIsolatedWorld",
                {
                    "frameId": frame_id,
                    "worldName": ISOLATED_WORLD_NAME,
                    "grantUniveralAccess": False,
                },
            )
            cid = res.get("executionContextId")
            if isinstance(cid, int):
                self._ctx_ids_by_session.setdefault(id(session), set()).add(cid)
                session.send(
                    "Runtime.evaluate",
                    {"contextId": cid, "expression": self._script, "returnByValue": False},
                )
        except Exception:
            # Cross-origin OOPIF frames are managed by their own target session.
            pass

    def _ensure_frame_world(self, frame: Any) -> None:
        page = getattr(frame, "page", None)
        if page is None:
            return
        session = next((s for s in self._cdp_sessions if getattr(s, "_crimson_page", None) is page), None)
        if session is None:
            return
        try:
            tree = session.send("Page.getFrameTree")
            self._inject_frame_tree(session, tree.get("frameTree") or {})
        except Exception:
            pass

    def stop(self) -> Dict[str, Any]:
        if self._stopped:
            return self._saved_data or self._state.to_dict()
        self._stopped = True
        self._state.mark_ended()

        # Flush pending debounced scroll strictly inside the isolated world (never dispatch DOM events on window).
        for session in self._cdp_sessions:
            for cid in list(self._ctx_ids_by_session.get(id(session), ())):
                try:
                    session.send(
                        "Runtime.evaluate",
                        {
                            "contextId": cid,
                            "expression": "globalThis.__crimsonUtilityFlush && globalThis.__crimsonUtilityFlush();",
                            "returnByValue": False,
                        },
                    )
                except Exception:
                    pass

        for emitter, event, handler in self._listeners:
            if hasattr(emitter, "remove_listener"):
                try:
                    emitter.remove_listener(event, handler)
                except Exception:
                    pass
        self._listeners.clear()

        for session in self._cdp_sessions:
            try:
                session.detach()
            except Exception:
                pass
        self._cdp_sessions.clear()

        data = self._state.to_dict()
        self._saved_data = data
        if self._state.output is not None:
            save_recording(data, self._state.output)
        if self._state.bundle_dir is not None:
            save_bundle(data, self._state.bundle_dir)
        return data

    def to_dict(self) -> Dict[str, Any]:
        return self._saved_data if self._saved_data is not None else self._state.to_dict()

    @property
    def recording(self) -> Dict[str, Any]:
        return self.to_dict()

    def save(self, path: Optional[Union[str, Path]] = None) -> Path:
        dest = Path(path) if path is not None else self._state.output
        if dest is None:
            raise ValueError("No output path specified for save().")
        return save_recording(self.to_dict(), dest)

    def save_bundle(self, bundle_dir: Optional[Union[str, Path]] = None) -> Path:
        dest = Path(bundle_dir) if bundle_dir is not None else self._state.bundle_dir
        if dest is None:
            raise ValueError("No bundle_dir specified for save_bundle().")
        return save_bundle(self.to_dict(), dest)

    def __enter__(self) -> "CrimsonRecorder":
        return self.start()

    def __exit__(self, *_args: Any) -> None:
        self.stop()


class AsyncCrimsonRecorder:
    """Asynchronous zero-main-world-leak recorder for Playwright ``BrowserContext`` or ``Browser``."""

    def __init__(
        self,
        target: Any,
        *,
        output: Optional[Union[str, Path]] = None,
        bundle_dir: Optional[Union[str, Path]] = None,
        redact_passwords: bool = True,
        redact_secrets: bool = True,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        target_os: Optional[str] = None,
        dialog_action: Optional[Literal["accept", "dismiss"]] = None,
    ) -> None:
        self._target = target
        self._context, _ = _normalize_context_and_pages(target)
        self._dialog_action = dialog_action
        self._state = _RecordingState(
            output=output,
            bundle_dir=bundle_dir,
            redact_passwords=redact_passwords,
            redact_secrets=redact_secrets,
            max_body_bytes=max_body_bytes,
            target_os=target_os or _infer_target_os(target),
            recorder_name="crimson-py",
        )
        self._script = _build_isolated_script(redact_passwords=redact_passwords)
        self._started = False
        self._stopped = False
        self._listeners: List[Tuple[Any, str, Callable[..., Any]]] = []
        self._attached_pages: Set[int] = set()
        self._attached_contexts: Set[int] = set()
        self._cdp_sessions: List[Any] = []
        self._ctx_ids_by_session: Dict[int, Set[int]] = {}
        self._pending_tasks: Set[asyncio.Task[Any]] = set()
        self._saved_data: Optional[Dict[str, Any]] = None

    def _spawn(self, coro: Any) -> None:
        task = asyncio.create_task(coro)
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)

    def _on(self, emitter: Any, event: str, handler: Callable[..., Any]) -> None:
        if hasattr(emitter, "on"):
            emitter.on(event, handler)
            self._listeners.append((emitter, event, handler))

    async def start_page(self) -> Any:
        """Start recording and return the first page ready for immediate navigation."""
        if self._started:
            raise RuntimeError("Call start_page() before starting the recorder")
        context, pages = _normalize_context_and_pages(self._target)
        page = pages[0] if pages else await context.new_page()
        await self.start()
        return page

    async def start(self) -> "AsyncCrimsonRecorder":
        if self._started:
            return self
        self._started = True
        self._state.mark_started()

        if hasattr(self._target, "contexts") and hasattr(self._target, "new_context"):
            for ctx in list(getattr(self._target, "contexts", ()) or ()):
                await self._attach_context(ctx)
        else:
            await self._attach_context(self._context)
        return self

    async def _attach_context(self, ctx: Any) -> None:
        if id(ctx) in self._attached_contexts:
            return
        self._attached_contexts.add(id(ctx))

        self._on(ctx, "request", self._state.record_request)
        self._on(ctx, "response", self._on_response)
        self._on(ctx, "requestfinished", self._on_request_finished)
        self._on(ctx, "requestfailed", self._state.mark_request_failed)
        self._on(ctx, "page", lambda page: self._spawn(self._on_new_page(page)))

        for page in list(getattr(ctx, "pages", ()) or ()):
            await self._attach_page(page, is_new=False)

    async def _on_new_page(self, page: Any) -> None:
        self._state.record_tab_open(page)
        await self._attach_page(page, is_new=True)

    def _on_response(self, response: Any) -> None:
        self._state.update_response_meta(response)

    def _on_request_finished(self, request: Any) -> None:
        entry = self._state._req_by_obj.get(id(request))
        if entry is None:
            return

        async def _capture_body() -> None:
            try:
                response = await request.response()
            except Exception:
                response = None
            if response is None:
                return
            self._state.update_response_meta(response)
            if hasattr(request, "all_headers"):
                try:
                    all_req = await request.all_headers()
                    if isinstance(all_req, Mapping) and all_req:
                        entry["request_headers"] = _redact_headers(all_req, redact_secrets=self._state.redact_secrets)
                except Exception:
                    pass
            if hasattr(response, "all_headers"):
                try:
                    all_res = await response.all_headers()
                    if isinstance(all_res, Mapping) and all_res:
                        entry["response_headers"] = _redact_headers(all_res, redact_secrets=self._state.redact_secrets)
                except Exception:
                    pass
            status = entry.get("status")
            if status in (204, 304) or (isinstance(status, int) and 300 <= status < 400):
                return
            if _is_binary_content_type(entry.get("content_type") or ""):
                self._state.apply_response_body(entry, None)
                return
            try:
                raw = await response.body()
            except Exception:
                raw = None
            self._state.apply_response_body(entry, raw)

        self._spawn(_capture_body())

    async def _attach_page(self, page: Any, *, is_new: bool) -> None:
        pid = id(page)
        if pid in self._attached_pages:
            return
        self._attached_pages.add(pid)
        self._state.page_id_for(page)
        if not is_new:
            cur_url = self._state._safe_page_url(page)
            if cur_url and cur_url != "about:blank" and not self._state.start_url:
                self._state.start_url = cur_url

        def _on_frame_nav(frame: Any) -> None:
            try:
                if frame == page.main_frame:
                    self._state.record_navigation(page, str(frame.url or ""))
                elif self._cdp_sessions:
                    self._spawn(self._ensure_frame_world(page))
            except Exception:
                pass

        def _on_ws(ws: Any) -> None:
            self._state.record_websocket_open(page, ws)
            self._on(ws, "framesent", lambda payload: self._state.record_websocket_frame(ws, "sent", payload))
            self._on(ws, "framereceived", lambda payload: self._state.record_websocket_frame(ws, "received", payload))
            self._on(ws, "close", lambda *_args: self._state.record_websocket_close(ws))

        self._on(page, "framenavigated", _on_frame_nav)
        self._on(page, "frameattached", lambda _frame: self._spawn(self._ensure_frame_world(page)))
        self._on(page, "websocket", _on_ws)
        self._on(page, "close", lambda *_args: self._state.record_tab_close(page))

        if self._dialog_action is not None:
            def _on_dialog(dialog: Any) -> None:
                self._state.record_dialog(page, dialog)
                if self._dialog_action == "accept":
                    self._spawn(dialog.accept())
                else:
                    self._spawn(dialog.dismiss())

            self._on(page, "dialog", _on_dialog)

        await self._attach_cdp_isolated_world(page)

    async def _attach_cdp_isolated_world(self, page: Any) -> None:
        ctx = getattr(page, "context", None) or self._context
        if not hasattr(ctx, "new_cdp_session"):
            return
        try:
            session = await ctx.new_cdp_session(page)
        except Exception:
            return
        self._cdp_sessions.append(session)
        valid_ids: Set[int] = set()
        child_valid_ids: Dict[str, Set[int]] = {}
        child_seq = [0]
        self._ctx_ids_by_session[id(session)] = valid_ids
        setattr(session, "_crimson_page", page)

        async def _send_child(child_sid: str, method: str, params: Optional[Mapping[str, Any]] = None) -> None:
            child_seq[0] += 1
            try:
                await session.send(
                    "Target.sendMessageToTarget",
                    {
                        "sessionId": child_sid,
                        "message": json.dumps({"id": child_seq[0], "method": method, "params": dict(params or {})}),
                    },
                )
            except Exception:
                pass

        def _on_ctx_created(params: Mapping[str, Any]) -> None:
            c = params.get("context") or {}
            aux = c.get("auxData") or {}
            if c.get("name") == ISOLATED_WORLD_NAME and not aux.get("isDefault", False):
                cid = c.get("id")
                if isinstance(cid, int):
                    valid_ids.add(cid)

        def _on_ctx_destroyed(params: Mapping[str, Any]) -> None:
            cid = params.get("executionContextId")
            if isinstance(cid, int):
                valid_ids.discard(cid)

        def _on_binding(params: Mapping[str, Any]) -> None:
            if params.get("name") != ISOLATED_BINDING_NAME:
                return
            cid = params.get("executionContextId")
            if valid_ids and isinstance(cid, int) and cid not in valid_ids:
                return
            payload = params.get("payload")
            if isinstance(payload, str):
                self._state.record_dom_event(page, payload)

        async def _attach_child(child_sid: str) -> None:
            child_valid_ids.setdefault(child_sid, set())
            for method, cmd_params in _child_attach_commands(self._script):
                await _send_child(child_sid, method, cmd_params)

        def _on_child_attached(params: Mapping[str, Any]) -> None:
            ti = params.get("targetInfo") or {}
            child_sid = params.get("sessionId")
            if ti.get("type") != "iframe" or not isinstance(child_sid, str) or not child_sid:
                return
            self._spawn(_attach_child(child_sid))

        def _on_child_detached(params: Mapping[str, Any]) -> None:
            child_sid = params.get("sessionId")
            if isinstance(child_sid, str):
                child_valid_ids.pop(child_sid, None)

        def _on_child_message(params: Mapping[str, Any]) -> None:
            child_sid = params.get("sessionId")
            raw_msg = params.get("message")
            if not isinstance(child_sid, str) or not isinstance(raw_msg, str):
                return
            cids = child_valid_ids.setdefault(child_sid, set())
            for method, cmd_params in _process_child_cdp_message(
                raw_msg,
                cids,
                script=self._script,
                on_dom_event=lambda payload: self._state.record_dom_event(page, payload),
            ):
                self._spawn(_send_child(child_sid, method, cmd_params))

        self._on(session, "Runtime.executionContextCreated", _on_ctx_created)
        self._on(session, "Runtime.executionContextDestroyed", _on_ctx_destroyed)
        self._on(session, "Runtime.bindingCalled", _on_binding)
        self._on(session, "Target.attachedToTarget", _on_child_attached)
        self._on(session, "Target.detachedFromTarget", _on_child_detached)
        self._on(session, "Target.receivedMessageFromTarget", _on_child_message)

        try:
            await session.send("Page.enable")
            await session.send("Runtime.enable")
            await session.send(
                "Runtime.addBinding",
                {"name": ISOLATED_BINDING_NAME, "executionContextName": ISOLATED_WORLD_NAME},
            )
            await session.send(
                "Page.addScriptToEvaluateOnNewDocument",
                {"source": self._script, "worldName": ISOLATED_WORLD_NAME},
            )
            tree = await session.send("Page.getFrameTree")
            await self._inject_frame_tree(session, tree.get("frameTree") or {})
            await session.send(
                "Target.setAutoAttach",
                {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": False},
            )
        except Exception:
            pass

    async def _inject_frame_tree(self, session: Any, node: Mapping[str, Any]) -> None:
        frame = node.get("frame") or {}
        frame_id = frame.get("id")
        if frame_id:
            try:
                res = await session.send(
                    "Page.createIsolatedWorld",
                    {
                        "frameId": str(frame_id),
                        "worldName": ISOLATED_WORLD_NAME,
                        "grantUniveralAccess": False,
                    },
                )
                cid = res.get("executionContextId")
                if isinstance(cid, int):
                    self._ctx_ids_by_session.setdefault(id(session), set()).add(cid)
                    await session.send(
                        "Runtime.evaluate",
                        {"contextId": cid, "expression": self._script, "returnByValue": False},
                    )
            except Exception:
                pass
        for child in node.get("childFrames") or ():
            await self._inject_frame_tree(session, child)

    async def _ensure_frame_world(self, page: Any) -> None:
        session = next((s for s in self._cdp_sessions if getattr(s, "_crimson_page", None) is page), None)
        if session is None:
            return
        try:
            tree = await session.send("Page.getFrameTree")
            await self._inject_frame_tree(session, tree.get("frameTree") or {})
        except Exception:
            pass

    async def stop(self) -> Dict[str, Any]:
        if self._stopped:
            return self._saved_data or self._state.to_dict()
        self._stopped = True
        self._state.mark_ended()

        if self._pending_tasks:
            await asyncio.gather(*list(self._pending_tasks), return_exceptions=True)

        for session in self._cdp_sessions:
            for cid in list(self._ctx_ids_by_session.get(id(session), ())):
                try:
                    await session.send(
                        "Runtime.evaluate",
                        {
                            "contextId": cid,
                            "expression": "globalThis.__crimsonUtilityFlush && globalThis.__crimsonUtilityFlush();",
                            "returnByValue": False,
                        },
                    )
                except Exception:
                    pass

        for emitter, event, handler in self._listeners:
            if hasattr(emitter, "remove_listener"):
                try:
                    emitter.remove_listener(event, handler)
                except Exception:
                    pass
        self._listeners.clear()

        for session in self._cdp_sessions:
            try:
                await session.detach()
            except Exception:
                pass
        self._cdp_sessions.clear()

        data = self._state.to_dict()
        self._saved_data = data
        if self._state.output is not None:
            save_recording(data, self._state.output)
        if self._state.bundle_dir is not None:
            save_bundle(data, self._state.bundle_dir)
        return data

    def to_dict(self) -> Dict[str, Any]:
        return self._saved_data if self._saved_data is not None else self._state.to_dict()

    @property
    def recording(self) -> Dict[str, Any]:
        return self.to_dict()

    def save(self, path: Optional[Union[str, Path]] = None) -> Path:
        dest = Path(path) if path is not None else self._state.output
        if dest is None:
            raise ValueError("No output path specified for save().")
        return save_recording(self.to_dict(), dest)

    def save_bundle(self, bundle_dir: Optional[Union[str, Path]] = None) -> Path:
        dest = Path(bundle_dir) if bundle_dir is not None else self._state.bundle_dir
        if dest is None:
            raise ValueError("No bundle_dir specified for save_bundle().")
        return save_bundle(self.to_dict(), dest)

    async def __aenter__(self) -> "AsyncCrimsonRecorder":
        return await self.start()

    async def __aexit__(self, *_args: Any) -> None:
        await self.stop()


def record_session(
    target: Any,
    *,
    output: Optional[Union[str, Path]] = None,
    bundle_dir: Optional[Union[str, Path]] = None,
    url: Optional[str] = None,
    exit_when_no_pages: bool = True,
    redact_passwords: bool = True,
    redact_secrets: bool = True,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    target_os: Optional[str] = None,
    dialog_action: Optional[Literal["accept", "dismiss"]] = None,
) -> Dict[str, Any]:
    """Record an interactive sync Crimson session until the browser closes or Ctrl+C."""
    from .sync_api import wait_until_closed

    recorder = CrimsonRecorder(
        target,
        output=output,
        bundle_dir=bundle_dir,
        redact_passwords=redact_passwords,
        redact_secrets=redact_secrets,
        max_body_bytes=max_body_bytes,
        target_os=target_os,
        dialog_action=dialog_action,
    )
    try:
        if url:
            recorder.start_page().goto(url)
        else:
            recorder.start()
        try:
            wait_until_closed(target, exit_when_no_pages=exit_when_no_pages)
        except KeyboardInterrupt:
            pass
    finally:
        data = recorder.stop()
    return data


async def async_record_session(
    target: Any,
    *,
    output: Optional[Union[str, Path]] = None,
    bundle_dir: Optional[Union[str, Path]] = None,
    url: Optional[str] = None,
    exit_when_no_pages: bool = True,
    redact_passwords: bool = True,
    redact_secrets: bool = True,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    target_os: Optional[str] = None,
    dialog_action: Optional[Literal["accept", "dismiss"]] = None,
) -> Dict[str, Any]:
    """Record an interactive async Crimson session until the browser closes or Ctrl+C."""
    from .async_api import wait_until_closed as async_wait_until_closed

    recorder = AsyncCrimsonRecorder(
        target,
        output=output,
        bundle_dir=bundle_dir,
        redact_passwords=redact_passwords,
        redact_secrets=redact_secrets,
        max_body_bytes=max_body_bytes,
        target_os=target_os,
        dialog_action=dialog_action,
    )
    try:
        if url:
            page = await recorder.start_page()
            await page.goto(url)
        else:
            await recorder.start()
        try:
            await async_wait_until_closed(target, exit_when_no_pages=exit_when_no_pages)
        except (KeyboardInterrupt, asyncio.CancelledError):
            pass
    finally:
        data = await recorder.stop()
    return data


def _substitute_vars(text: str, variables: Mapping[str, Any]) -> str:
    def _repl(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in variables:
            return str(variables[key])
        return match.group(0)

    return _TEMPLATE_VAR_RE.sub(_repl, text)


def _resolve_step_value(step: Mapping[str, Any], variables: Mapping[str, Any]) -> Tuple[Any, bool]:
    """Return ``(resolved_value, skipped_due_to_missing_secret)``."""
    raw = step.get("value")
    target = step.get("target") or {}
    is_redacted = bool(step.get("redacted")) or raw == REDACTED_VALUE
    if is_redacted:
        candidates = [
            step.get("id"),
            target.get("name"),
            target.get("primary_selector"),
        ]
        for key in candidates:
            if key and str(key) in variables:
                return variables[str(key)], False
        if (target.get("input_type") or "").lower() == "password" and "password" in variables:
            return variables["password"], False
        return None, True
    if isinstance(raw, str) and variables:
        return _substitute_vars(raw, variables), False
    return raw, False


def _selector_candidates(target: Optional[Mapping[str, Any]]) -> List[str]:
    if not target:
        return []
    out: List[str] = []
    primary = str(target.get("primary_selector") or "").strip()
    if primary and primary != "document":
        out.append(primary)
    for fb in target.get("fallbacks") or ():
        s = str(fb).strip()
        if s and s not in out:
            out.append(s)
    role = target.get("role")
    name = target.get("name")
    if role and name and len(str(name)) <= 80:
        escaped = str(name).replace("\\", "\\\\").replace('"', '\\"')
        role_sel = f'role={role}[name="{escaped}"i]'
        if role_sel not in out:
            out.append(role_sel)
    text = target.get("text")
    if text and len(str(text)) <= 80 and (target.get("tag") or "") in ("a", "button", "label", "option", "summary"):
        txt_sel = f"text={json.dumps(str(text))}"
        if txt_sel not in out:
            out.append(txt_sel)
    return out


def _pick_frame_scope(page: Any, frame_url: str) -> Any:
    if not frame_url:
        return page
    try:
        page_url = str(page.url or "")
        if frame_url == page_url:
            return page
        frames = list(getattr(page, "frames", ()) or ())
        for fr in frames:
            if str(getattr(fr, "url", "") or "") == frame_url:
                return fr
        parsed_target = urlparse(frame_url)
        target_key = (parsed_target.scheme, parsed_target.netloc, parsed_target.path)
        for fr in frames:
            pf = urlparse(str(getattr(fr, "url", "") or ""))
            if (pf.scheme, pf.netloc, pf.path) == target_key:
                return fr
    except Exception:
        pass
    return page


def _resolve_locator_sync(
    scope: Any,
    candidates: Sequence[str],
    *,
    timeout_ms: int,
) -> Tuple[Optional[Any], Optional[str]]:
    if not candidates:
        return None, None
    probe_ms = max(250, min(timeout_ms, 2000)) if len(candidates) > 1 else timeout_ms
    for sel in candidates:
        try:
            loc = scope.locator(sel).first
            loc.wait_for(state="visible", timeout=probe_ms)
            return loc, sel
        except Exception:
            continue
    # Second pass with the full timeout on the primary selector handles slow loads.
    if len(candidates) > 1 and timeout_ms > probe_ms:
        try:
            loc = scope.locator(candidates[0]).first
            loc.wait_for(state="visible", timeout=timeout_ms)
            return loc, candidates[0]
        except Exception:
            pass
    return None, None


async def _resolve_locator_async(
    scope: Any,
    candidates: Sequence[str],
    *,
    timeout_ms: int,
) -> Tuple[Optional[Any], Optional[str]]:
    if not candidates:
        return None, None
    probe_ms = max(250, min(timeout_ms, 2000)) if len(candidates) > 1 else timeout_ms
    for sel in candidates:
        try:
            loc = scope.locator(sel).first
            await loc.wait_for(state="visible", timeout=probe_ms)
            return loc, sel
        except Exception:
            continue
    if len(candidates) > 1 and timeout_ms > probe_ms:
        try:
            loc = scope.locator(candidates[0]).first
            await loc.wait_for(state="visible", timeout=timeout_ms)
            return loc, candidates[0]
        except Exception:
            pass
    return None, None


def _is_interrupted_nav_error(exc: Exception) -> bool:
    msg = str(exc)
    return "is interrupted by another navigation" in msg or "ERR_ABORTED" in msg


def _goto_if_needed_sync(page: Any, url: str, timeout_ms: int) -> None:
    try:
        if str(page.url or "") == url:
            if hasattr(page, "wait_for_load_state"):
                try:
                    page.wait_for_load_state("domcontentloaded", timeout=timeout_ms)
                except Exception:
                    pass
            return
    except Exception:
        pass
    try:
        page.goto(url, timeout=timeout_ms)
    except Exception as exc:
        if not _is_interrupted_nav_error(exc):
            raise
        if hasattr(page, "wait_for_url"):
            try:
                page.wait_for_url(url, timeout=timeout_ms)
            except Exception:
                if str(getattr(page, "url", "") or "") != url:
                    raise
        if hasattr(page, "wait_for_load_state"):
            try:
                page.wait_for_load_state("domcontentloaded", timeout=timeout_ms)
            except Exception:
                pass


async def _goto_if_needed_async(page: Any, url: str, timeout_ms: int) -> None:
    try:
        if str(page.url or "") == url:
            if hasattr(page, "wait_for_load_state"):
                try:
                    await page.wait_for_load_state("domcontentloaded", timeout=timeout_ms)
                except Exception:
                    pass
            return
    except Exception:
        pass
    try:
        await page.goto(url, timeout=timeout_ms)
    except Exception as exc:
        if not _is_interrupted_nav_error(exc):
            raise
        if hasattr(page, "wait_for_url"):
            try:
                await page.wait_for_url(url, timeout=timeout_ms)
            except Exception:
                if str(getattr(page, "url", "") or "") != url:
                    raise
        if hasattr(page, "wait_for_load_state"):
            try:
                await page.wait_for_load_state("domcontentloaded", timeout=timeout_ms)
            except Exception:
                pass


def _is_blank_url(page: Any) -> bool:
    try:
        u = str(page.url or "").strip()
    except Exception:
        return True
    return u in ("", "about:blank")


def _is_redundant_submit(step: Mapping[str, Any], prev_step: Optional[Mapping[str, Any]]) -> bool:
    """Return True when a ``submit`` step was already fired by the immediately preceding click or Enter."""
    if prev_step is None or str(step.get("type") or "") != "submit":
        return False
    if str(prev_step.get("page_id") or "") != str(step.get("page_id") or ""):
        return False
    prev_type = str(prev_step.get("type") or "")
    if prev_type != "click" and not (prev_type == "keypress" and str(prev_step.get("key") or "") == "Enter"):
        return False
    cur_ts = step.get("ts_ms")
    prev_ts = prev_step.get("ts_ms")
    if isinstance(cur_ts, (int, float)) and isinstance(prev_ts, (int, float)):
        return 0 <= (cur_ts - prev_ts) <= 1500
    return True


def replay_recording(
    target: Any,
    recording: Union[str, Path, Mapping[str, Any]],
    *,
    humanize: bool = True,
    variables: Optional[Mapping[str, Any]] = None,
    timeout_ms: int = 10_000,
    step_delay_ms: int = 150,
    strict: bool = False,
) -> Dict[str, Any]:
    """Replay a ``crimson.recording.v1`` workflow on a sync ``Page`` or ``BrowserContext``."""
    _ = humanize  # Humanized input flows automatically when the context/browser was launched with humanize=True.
    rec = load_recording(recording)
    vars_map = dict(variables or {})
    context, pages = _normalize_context_and_pages(target)
    is_single_page = hasattr(target, "goto") and hasattr(target, "locator")
    current_page = target if is_single_page else (pages[0] if pages else context.new_page())
    page_map: Dict[str, Any] = {}
    popup_queue: List[Any] = []

    def _on_popup(pg: Any) -> None:
        if pg is current_page or pg in page_map.values() or pg in popup_queue:
            return
        popup_queue.append(pg)

    if hasattr(context, "on"):
        context.on("page", _on_popup)

    executed = 0
    skipped: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    fallback_hits: List[Dict[str, Any]] = []
    steps = list(rec.get("steps") or ())
    prev_step_type = ""

    try:
        first_type = str(steps[0].get("type") or "") if steps else ""
        start_url = _substitute_vars(str(rec.get("start_url") or ""), vars_map)
        if (
            start_url.startswith(("http://", "https://"))
            and first_type not in ("navigate", "tab_open")
            and _is_blank_url(current_page)
        ):
            _goto_if_needed_sync(current_page, start_url, timeout_ms)

        for idx, step in enumerate(steps):
            prev_step = steps[idx - 1] if idx > 0 else None
            sid = str(step.get("id") or "")
            stype = str(step.get("type") or "")
            pid = str(step.get("page_id") or "page_1")
            if stype != "tab_open" and pid not in page_map:
                page_map[pid] = current_page

            try:
                if stype == "submit" and _is_redundant_submit(step, prev_step):
                    skipped.append({"step_id": sid, "reason": "triggered_by_previous_action"})
                    prev_step_type = stype
                    continue
                if stype == "tab_open":
                    target_url = str(step.get("url") or "")
                    resolved_url = _substitute_vars(target_url, vars_map) if target_url and target_url != "about:blank" else ""
                    if not page_map and not popup_queue and _is_blank_url(current_page):
                        page_map[pid] = current_page
                        if resolved_url:
                            _goto_if_needed_sync(current_page, resolved_url, timeout_ms)
                    else:
                        if not popup_queue and prev_step_type in ("click", "dblclick", "keypress", "submit") and hasattr(current_page, "wait_for_timeout"):
                            deadline = time.monotonic() + min(timeout_ms, 500) / 1000.0
                            while not popup_queue and time.monotonic() < deadline:
                                try:
                                    current_page.wait_for_timeout(50)
                                except Exception:
                                    break
                        if popup_queue:
                            current_page = popup_queue.pop(0)
                            page_map[pid] = current_page
                            if resolved_url:
                                _goto_if_needed_sync(current_page, resolved_url, timeout_ms)
                        elif not is_single_page and hasattr(context, "new_page"):
                            current_page = context.new_page()
                            page_map[pid] = current_page
                            if resolved_url:
                                _goto_if_needed_sync(current_page, resolved_url, timeout_ms)
                    executed += 1
                    prev_step_type = stype
                    continue
                if stype == "tab_switch":
                    if pid in page_map and not (hasattr(page_map[pid], "is_closed") and page_map[pid].is_closed()):
                        current_page = page_map[pid]
                        if hasattr(current_page, "bring_to_front"):
                            current_page.bring_to_front()
                    executed += 1
                    prev_step_type = stype
                    continue
                if stype == "tab_close":
                    pg = page_map.pop(pid, None)
                    if pg in popup_queue:
                        popup_queue.remove(pg)
                    if pg is not None and (not is_single_page or pg is not target) and not (hasattr(pg, "is_closed") and pg.is_closed()):
                        pg.close()
                        if current_page is pg and page_map:
                            current_page = next(iter(page_map.values()))
                    executed += 1
                    prev_step_type = stype
                    continue
                if stype == "dialog":
                    skipped.append({"step_id": sid, "reason": "passive_dialog_step"})
                    prev_step_type = stype
                    continue

                page = page_map.get(pid, current_page)
                if stype == "navigate":
                    nav_url = _substitute_vars(str(step.get("url") or ""), vars_map)
                    if nav_url:
                        _goto_if_needed_sync(page, nav_url, timeout_ms)
                    executed += 1
                    prev_step_type = stype
                    continue

                target_info = step.get("target")
                scope = _pick_frame_scope(page, str(step.get("frame_url") or ""))
                if stype == "scroll":
                    sc = step.get("scroll") or {}
                    page.mouse.wheel(float(sc.get("delta_x", 0)), float(sc.get("delta_y", 0)))
                    executed += 1
                    prev_step_type = stype
                    continue

                if stype == "keypress":
                    key = str(step.get("key") or "")
                    if key:
                        cands = _selector_candidates(target_info)
                        if cands:
                            loc, matched = _resolve_locator_sync(scope, cands, timeout_ms=min(timeout_ms, 2000))
                            if loc is not None:
                                if matched != cands[0]:
                                    fallback_hits.append({"step_id": sid, "primary": cands[0], "used": matched})
                                loc.press(key, timeout=timeout_ms)
                            else:
                                page.keyboard.press(key)
                        else:
                            page.keyboard.press(key)
                    executed += 1
                    prev_step_type = stype
                    continue

                cands = _selector_candidates(target_info)
                loc, matched = _resolve_locator_sync(scope, cands, timeout_ms=timeout_ms)
                if loc is not None and cands and matched != cands[0]:
                    fallback_hits.append({"step_id": sid, "primary": cands[0], "used": matched})

                if stype in ("click", "dblclick"):
                    if loc is not None:
                        if stype == "click":
                            loc.click(timeout=timeout_ms)
                        else:
                            loc.dblclick(timeout=timeout_ms)
                    else:
                        bbox = (target_info or {}).get("bbox")
                        if not strict and isinstance(bbox, Mapping):
                            cx = float(bbox["x"]) + float(bbox["width"]) / 2.0
                            cy = float(bbox["y"]) + float(bbox["height"]) / 2.0
                            if stype == "click":
                                page.mouse.click(cx, cy)
                            else:
                                page.mouse.dblclick(cx, cy)
                            fallback_hits.append({"step_id": sid, "primary": cands[0] if cands else None, "used": f"bbox({cx:.1f},{cy:.1f})"})
                        else:
                            raise RuntimeError(f"Could not locate target for {sid}: {cands}")
                    executed += 1
                elif stype == "input":
                    val, missing_secret = _resolve_step_value(step, vars_map)
                    if missing_secret:
                        msg = f"Missing variable override for redacted step {sid}"
                        if strict:
                            raise ValueError(msg)
                        skipped.append({"step_id": sid, "reason": "missing_redacted_variable"})
                        prev_step_type = stype
                        continue
                    if loc is None:
                        raise RuntimeError(f"Could not locate input for {sid}: {cands}")
                    loc.fill(str(val if val is not None else ""), timeout=timeout_ms)
                    executed += 1
                elif stype == "select":
                    if loc is None:
                        raise RuntimeError(f"Could not locate select for {sid}: {cands}")
                    val = step.get("value")
                    loc.select_option(val, timeout=timeout_ms)
                    executed += 1
                elif stype in ("check", "uncheck"):
                    if loc is None:
                        raise RuntimeError(f"Could not locate checkbox/radio for {sid}: {cands}")
                    if stype == "check":
                        loc.check(timeout=timeout_ms)
                    else:
                        loc.uncheck(timeout=timeout_ms)
                    executed += 1
                elif stype == "submit":
                    if loc is not None:
                        loc.evaluate("form => form.requestSubmit ? form.requestSubmit() : form.submit()")
                    executed += 1
                else:
                    skipped.append({"step_id": sid, "reason": f"unsupported_type:{stype}"})

                prev_step_type = stype
                if step_delay_ms > 0 and hasattr(page, "wait_for_timeout"):
                    page.wait_for_timeout(step_delay_ms)
            except Exception as exc:
                errors.append({"step_id": sid, "type": stype, "error": str(exc)})
                prev_step_type = stype
                if strict:
                    break
    finally:
        if hasattr(context, "remove_listener"):
            try:
                context.remove_listener("page", _on_popup)
            except Exception:
                pass

    try:
        final_url = str(current_page.url or "")
    except Exception:
        final_url = ""
    return {
        "ok": len(errors) == 0,
        "executed_steps": executed,
        "skipped_steps": skipped,
        "errors": errors,
        "fallback_hits": fallback_hits,
        "final_url": final_url,
    }


async def async_replay_recording(
    target: Any,
    recording: Union[str, Path, Mapping[str, Any]],
    *,
    humanize: bool = True,
    variables: Optional[Mapping[str, Any]] = None,
    timeout_ms: int = 10_000,
    step_delay_ms: int = 150,
    strict: bool = False,
) -> Dict[str, Any]:
    """Replay a ``crimson.recording.v1`` workflow on an async ``Page`` or ``BrowserContext``."""
    _ = humanize
    rec = load_recording(recording)
    vars_map = dict(variables or {})
    context, pages = _normalize_context_and_pages(target)
    is_single_page = hasattr(target, "goto") and hasattr(target, "locator")
    current_page = target if is_single_page else (pages[0] if pages else await context.new_page())
    page_map: Dict[str, Any] = {}
    popup_queue: List[Any] = []

    def _on_popup(pg: Any) -> None:
        if pg is current_page or pg in page_map.values() or pg in popup_queue:
            return
        popup_queue.append(pg)

    if hasattr(context, "on"):
        context.on("page", _on_popup)

    executed = 0
    skipped: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    fallback_hits: List[Dict[str, Any]] = []
    steps = list(rec.get("steps") or ())
    prev_step_type = ""

    try:
        first_type = str(steps[0].get("type") or "") if steps else ""
        start_url = _substitute_vars(str(rec.get("start_url") or ""), vars_map)
        if (
            start_url.startswith(("http://", "https://"))
            and first_type not in ("navigate", "tab_open")
            and _is_blank_url(current_page)
        ):
            await _goto_if_needed_async(current_page, start_url, timeout_ms)

        for idx, step in enumerate(steps):
            prev_step = steps[idx - 1] if idx > 0 else None
            sid = str(step.get("id") or "")
            stype = str(step.get("type") or "")
            pid = str(step.get("page_id") or "page_1")
            if stype != "tab_open" and pid not in page_map:
                page_map[pid] = current_page

            try:
                if stype == "submit" and _is_redundant_submit(step, prev_step):
                    skipped.append({"step_id": sid, "reason": "triggered_by_previous_action"})
                    prev_step_type = stype
                    continue
                if stype == "tab_open":
                    target_url = str(step.get("url") or "")
                    resolved_url = _substitute_vars(target_url, vars_map) if target_url and target_url != "about:blank" else ""
                    if not page_map and not popup_queue and _is_blank_url(current_page):
                        page_map[pid] = current_page
                        if resolved_url:
                            await _goto_if_needed_async(current_page, resolved_url, timeout_ms)
                    else:
                        if not popup_queue and prev_step_type in ("click", "dblclick", "keypress", "submit"):
                            deadline = time.monotonic() + min(timeout_ms, 500) / 1000.0
                            while not popup_queue and time.monotonic() < deadline:
                                await asyncio.sleep(0.05)
                        if popup_queue:
                            current_page = popup_queue.pop(0)
                            page_map[pid] = current_page
                            if resolved_url:
                                await _goto_if_needed_async(current_page, resolved_url, timeout_ms)
                        elif not is_single_page and hasattr(context, "new_page"):
                            current_page = await context.new_page()
                            page_map[pid] = current_page
                            if resolved_url:
                                await _goto_if_needed_async(current_page, resolved_url, timeout_ms)
                    executed += 1
                    prev_step_type = stype
                    continue
                if stype == "tab_switch":
                    if pid in page_map and not (hasattr(page_map[pid], "is_closed") and page_map[pid].is_closed()):
                        current_page = page_map[pid]
                        if hasattr(current_page, "bring_to_front"):
                            await current_page.bring_to_front()
                    executed += 1
                    prev_step_type = stype
                    continue
                if stype == "tab_close":
                    pg = page_map.pop(pid, None)
                    if pg in popup_queue:
                        popup_queue.remove(pg)
                    if pg is not None and (not is_single_page or pg is not target) and not (hasattr(pg, "is_closed") and pg.is_closed()):
                        await pg.close()
                        if current_page is pg and page_map:
                            current_page = next(iter(page_map.values()))
                    executed += 1
                    prev_step_type = stype
                    continue
                if stype == "dialog":
                    skipped.append({"step_id": sid, "reason": "passive_dialog_step"})
                    prev_step_type = stype
                    continue

                page = page_map.get(pid, current_page)
                if stype == "navigate":
                    nav_url = _substitute_vars(str(step.get("url") or ""), vars_map)
                    if nav_url:
                        await _goto_if_needed_async(page, nav_url, timeout_ms)
                    executed += 1
                    prev_step_type = stype
                    continue

                target_info = step.get("target")
                scope = _pick_frame_scope(page, str(step.get("frame_url") or ""))
                if stype == "scroll":
                    sc = step.get("scroll") or {}
                    await page.mouse.wheel(float(sc.get("delta_x", 0)), float(sc.get("delta_y", 0)))
                    executed += 1
                    prev_step_type = stype
                    continue

                if stype == "keypress":
                    key = str(step.get("key") or "")
                    if key:
                        cands = _selector_candidates(target_info)
                        if cands:
                            loc, matched = await _resolve_locator_async(scope, cands, timeout_ms=min(timeout_ms, 2000))
                            if loc is not None:
                                if matched != cands[0]:
                                    fallback_hits.append({"step_id": sid, "primary": cands[0], "used": matched})
                                await loc.press(key, timeout=timeout_ms)
                            else:
                                await page.keyboard.press(key)
                        else:
                            await page.keyboard.press(key)
                    executed += 1
                    prev_step_type = stype
                    continue

                cands = _selector_candidates(target_info)
                loc, matched = await _resolve_locator_async(scope, cands, timeout_ms=timeout_ms)
                if loc is not None and cands and matched != cands[0]:
                    fallback_hits.append({"step_id": sid, "primary": cands[0], "used": matched})

                if stype in ("click", "dblclick"):
                    if loc is not None:
                        if stype == "click":
                            await loc.click(timeout=timeout_ms)
                        else:
                            await loc.dblclick(timeout=timeout_ms)
                    else:
                        bbox = (target_info or {}).get("bbox")
                        if not strict and isinstance(bbox, Mapping):
                            cx = float(bbox["x"]) + float(bbox["width"]) / 2.0
                            cy = float(bbox["y"]) + float(bbox["height"]) / 2.0
                            if stype == "click":
                                await page.mouse.click(cx, cy)
                            else:
                                await page.mouse.dblclick(cx, cy)
                            fallback_hits.append({"step_id": sid, "primary": cands[0] if cands else None, "used": f"bbox({cx:.1f},{cy:.1f})"})
                        else:
                            raise RuntimeError(f"Could not locate target for {sid}: {cands}")
                    executed += 1
                elif stype == "input":
                    val, missing_secret = _resolve_step_value(step, vars_map)
                    if missing_secret:
                        msg = f"Missing variable override for redacted step {sid}"
                        if strict:
                            raise ValueError(msg)
                        skipped.append({"step_id": sid, "reason": "missing_redacted_variable"})
                        prev_step_type = stype
                        continue
                    if loc is None:
                        raise RuntimeError(f"Could not locate input for {sid}: {cands}")
                    await loc.fill(str(val if val is not None else ""), timeout=timeout_ms)
                    executed += 1
                elif stype == "select":
                    if loc is None:
                        raise RuntimeError(f"Could not locate select for {sid}: {cands}")
                    await loc.select_option(step.get("value"), timeout=timeout_ms)
                    executed += 1
                elif stype in ("check", "uncheck"):
                    if loc is None:
                        raise RuntimeError(f"Could not locate checkbox/radio for {sid}: {cands}")
                    if stype == "check":
                        await loc.check(timeout=timeout_ms)
                    else:
                        await loc.uncheck(timeout=timeout_ms)
                    executed += 1
                elif stype == "submit":
                    if loc is not None:
                        await loc.evaluate("form => form.requestSubmit ? form.requestSubmit() : form.submit()")
                    executed += 1
                else:
                    skipped.append({"step_id": sid, "reason": f"unsupported_type:{stype}"})

                prev_step_type = stype
                if step_delay_ms > 0 and hasattr(page, "wait_for_timeout"):
                    await page.wait_for_timeout(step_delay_ms)
            except Exception as exc:
                errors.append({"step_id": sid, "type": stype, "error": str(exc)})
                prev_step_type = stype
                if strict:
                    break
    finally:
        if hasattr(context, "remove_listener"):
            try:
                context.remove_listener("page", _on_popup)
            except Exception:
                pass

    try:
        final_url = str(current_page.url or "")
    except Exception:
        final_url = ""
    return {
        "ok": len(errors) == 0,
        "executed_steps": executed,
        "skipped_steps": skipped,
        "errors": errors,
        "fallback_hits": fallback_hits,
        "final_url": final_url,
    }


def _api_comment(step: Mapping[str, Any], req_by_id: Mapping[str, Mapping[str, Any]]) -> str:
    hits = []
    for rid in step.get("triggered_request_ids") or ():
        r = req_by_id.get(str(rid))
        if r and r.get("resource_type") in _API_RESOURCE_TYPES:
            hits.append(f"{r.get('method')} {r.get('url')} -> {r.get('status')}")
    return f"triggers {'; '.join(hits)}" if hits else ""


def generate_script(
    recording: Union[str, Path, Mapping[str, Any]],
    lang: Literal["python", "typescript"] = "python",
) -> str:
    """Compile a ``crimson.recording.v1`` recording into a standalone ``crimsonbrowser`` script."""
    rec = load_recording(recording)
    language = lang.lower()
    if language not in ("python", "typescript"):
        raise ValueError(f"Unsupported language {lang!r}; expected 'python' or 'typescript'.")
    req_by_id = {str(r["id"]): r for r in rec.get("network") or ()}
    if language == "python":
        return _generate_python(rec, req_by_id)
    return _generate_typescript(rec, req_by_id)


def _generate_python(rec: Mapping[str, Any], req_by_id: Mapping[str, Mapping[str, Any]]) -> str:
    lines = [
        '"""Generated by Crimson Recorder (crimson.recording.v1)."""',
        "",
        "from __future__ import annotations",
        "",
        "from typing import Any, Mapping, Optional, Sequence",
        "",
        "from crimsonbrowser import Crimson",
        "",
        "",
        "def _locate(scope: Any, selectors: Sequence[str], timeout_ms: int = 10000) -> Any:",
        "    probe = max(250, min(timeout_ms, 2000)) if len(selectors) > 1 else timeout_ms",
        "    for sel in selectors:",
        "        try:",
        "            loc = scope.locator(sel).first",
        '            loc.wait_for(state="visible", timeout=probe)',
        "            return loc",
        "        except Exception:",
        "            continue",
        "    raise RuntimeError(f'No matching selector found: {list(selectors)}')",
        "",
        "",
        "def _scope_for(page: Any, frame_url: str) -> Any:",
        "    if not frame_url or frame_url == page.url:",
        "        return page",
        "    for fr in page.frames:",
        "        if fr.url == frame_url:",
        "            return fr",
        "    return page",
        "",
        "",
        "def _goto_if_needed(page: Any, url: str, timeout_ms: int = 10000) -> None:",
        "    if page.url == url:",
        "        try:",
        '            page.wait_for_load_state("domcontentloaded", timeout=timeout_ms)',
        "        except Exception:",
        "            pass",
        "        return",
        "    try:",
        "        page.goto(url, timeout=timeout_ms)",
        "    except Exception as exc:",
        '        msg = str(exc)',
        '        if "is interrupted by another navigation" not in msg and "ERR_ABORTED" not in msg:',
        "            raise",
        "        try:",
        "            page.wait_for_url(url, timeout=timeout_ms)",
        "        except Exception:",
        "            if page.url != url:",
        "                raise",
        "        try:",
        '            page.wait_for_load_state("domcontentloaded", timeout=timeout_ms)',
        "        except Exception:",
        "            pass",
        "",
        "",
        "def run(",
        "    *,",
        "    headless: bool = False,",
        "    humanize: bool = True,",
        "    variables: Optional[Mapping[str, Any]] = None,",
        "    executable_path: Optional[str] = None,",
        "    lease_file: Optional[str] = None,",
        "    timeout_ms: int = 10000,",
        ") -> str:",
        "    vars_map = dict(variables or {})",
        "    launch_kwargs: dict[str, Any] = {'headless': headless, 'humanize': humanize}",
        "    if executable_path:",
        "        launch_kwargs['executable_path'] = executable_path",
        "    if lease_file:",
        "        launch_kwargs['lease_file'] = lease_file",
        "",
        "    with Crimson(**launch_kwargs) as browser:",
        "        context = browser.new_context()",
        "        page = context.new_page()",
        "        pages: dict[str, Any] = {}",
        "        popup_queue: list[Any] = []",
        "",
        "        def _on_popup(pg: Any) -> None:",
        "            if pg is page or pg in pages.values() or pg in popup_queue:",
        "                return",
        "            popup_queue.append(pg)",
        "",
        '        context.on("page", _on_popup)',
        "        try:",
    ]

    steps = list(rec.get("steps") or ())
    first_type = str(steps[0].get("type") or "") if steps else ""
    start_url = str(rec.get("start_url") or "")
    if start_url.startswith(("http://", "https://")) and first_type not in ("navigate", "tab_open"):
        lines.append(f"            if (page.url or '') in ('', 'about:blank'):")
        lines.append(f"                _goto_if_needed(page, {start_url!r}, timeout_ms)")
    prev_type = ""
    for idx, step in enumerate(steps):
        prev_step = steps[idx - 1] if idx > 0 else None
        sid = str(step.get("id") or "")
        stype = str(step.get("type") or "")
        pid = str(step.get("page_id") or "page_1")
        frame_url = str(step.get("frame_url") or "")
        note = _api_comment(step, req_by_id)
        comment = f"# {sid}: {stype}" + (f" ({note})" if note else "")
        lines.append(f"            {comment}")
        if stype == "submit" and _is_redundant_submit(step, prev_step):
            lines.append("            # already triggered by previous click or Enter")
            prev_type = stype
            continue
        if stype == "tab_open":
            target_url = str(step.get("url") or "")
            non_blank_url = target_url if target_url and target_url != "about:blank" else ""
            lines.append("            if not pages and not popup_queue and (page.url or '') in ('', 'about:blank'):")
            lines.append(f"                pages[{pid!r}] = page")
            lines.append("            else:")
            if prev_type in ("click", "dblclick", "keypress", "submit"):
                lines.append("                _waited = 0")
                lines.append("                while not popup_queue and _waited < min(timeout_ms, 500):")
                lines.append("                    page.wait_for_timeout(50)")
                lines.append("                    _waited += 50")
            lines.append("                page = popup_queue.pop(0) if popup_queue else context.new_page()")
            lines.append(f"                pages[{pid!r}] = page")
            if non_blank_url:
                lines.append(f"            _goto_if_needed(page, {non_blank_url!r}, timeout_ms)")
        elif stype == "tab_switch":
            lines.append(f"            page = pages.get({pid!r}, page)")
            lines.append("            page.bring_to_front()")
        elif stype == "tab_close":
            lines.append(f"            _pg = pages.pop({pid!r}, None)")
            lines.append("            if _pg in popup_queue:")
            lines.append("                popup_queue.remove(_pg)")
            lines.append("            if _pg is not None:")
            lines.append("                _pg.close()")
            lines.append("                if page is _pg and pages:")
            lines.append("                    page = next(iter(pages.values()))")
        elif stype == "navigate":
            lines.append(f"            page = pages.setdefault({pid!r}, page)")
            lines.append(f"            _goto_if_needed(page, {str(step.get('url') or '')!r}, timeout_ms)")
        elif stype == "scroll":
            sc = step.get("scroll") or {}
            lines.append(f"            page.mouse.wheel({float(sc.get('delta_x', 0))}, {float(sc.get('delta_y', 0))})")
        elif stype == "keypress":
            key = str(step.get("key") or "")
            cands = _selector_candidates(step.get("target"))
            if cands:
                lines.append(f"            _locate(_scope_for(page, {frame_url!r}), {cands!r}, timeout_ms).press({key!r}, timeout=timeout_ms)")
            else:
                lines.append(f"            page.keyboard.press({key!r})")
        elif stype in ("click", "dblclick"):
            cands = _selector_candidates(step.get("target"))
            lines.append(f"            _locate(_scope_for(page, {frame_url!r}), {cands!r}, timeout_ms).{stype}(timeout=timeout_ms)")
        elif stype == "input":
            cands = _selector_candidates(step.get("target"))
            if step.get("redacted") or step.get("value") == REDACTED_VALUE:
                t_name = (step.get("target") or {}).get("name")
                if t_name:
                    lines.append(f"            _val = vars_map.get({sid!r}) or vars_map.get({t_name!r}) or vars_map.get('password', '')")
                else:
                    lines.append(f"            _val = vars_map.get({sid!r}) or vars_map.get('password', '')")
                lines.append(f"            _locate(_scope_for(page, {frame_url!r}), {cands!r}, timeout_ms).fill(str(_val), timeout=timeout_ms)")
            else:
                lines.append(f"            _locate(_scope_for(page, {frame_url!r}), {cands!r}, timeout_ms).fill({str(step.get('value') or '')!r}, timeout=timeout_ms)")
        elif stype == "select":
            cands = _selector_candidates(step.get("target"))
            lines.append(f"            _locate(_scope_for(page, {frame_url!r}), {cands!r}, timeout_ms).select_option({step.get('value')!r}, timeout=timeout_ms)")
        elif stype in ("check", "uncheck"):
            cands = _selector_candidates(step.get("target"))
            lines.append(f"            _locate(_scope_for(page, {frame_url!r}), {cands!r}, timeout_ms).{stype}(timeout=timeout_ms)")
        elif stype == "submit":
            cands = _selector_candidates(step.get("target"))
            lines.append(
                f"            _locate(_scope_for(page, {frame_url!r}), {cands!r}, timeout_ms)"
                ".evaluate('form => form.requestSubmit ? form.requestSubmit() : form.submit()')"
            )
        prev_type = stype

    lines.extend(
        [
            "            return page.url",
            "        finally:",
            '            context.remove_listener("page", _on_popup)',
            "",
            "",
            'if __name__ == "__main__":',
            "    print(run())",
            "",
        ]
    )
    return "\n".join(lines)


def _generate_typescript(rec: Mapping[str, Any], req_by_id: Mapping[str, Mapping[str, Any]]) -> str:
    lines = [
        "// Generated by Crimson Recorder (crimson.recording.v1).",
        'import { Crimson } from "crimsonbrowser";',
        "",
        "type Scope = { locator(selector: string): { first(): any } };",
        "",
        "async function locate(scope: Scope, selectors: string[], timeoutMs = 10000) {",
        "  const probe = selectors.length > 1 ? Math.max(250, Math.min(timeoutMs, 2000)) : timeoutMs;",
        "  for (const sel of selectors) {",
        "    try {",
        "      const loc = scope.locator(sel).first();",
        '      await loc.waitFor({ state: "visible", timeout: probe });',
        "      return loc;",
        "    } catch {",
        "      continue;",
        "    }",
        "  }",
        "  throw new Error(`No matching selector found: ${JSON.stringify(selectors)}`);",
        "}",
        "",
        "function scopeFor(page: any, frameUrl: string): Scope {",
        "  if (!frameUrl || frameUrl === page.url()) return page;",
        "  const match = page.frames().find((f: any) => f.url() === frameUrl);",
        "  return match ?? page;",
        "}",
        "",
        "async function gotoIfNeeded(page: any, url: string, timeoutMs = 10000): Promise<void> {",
        "  if (page.url() === url) {",
        '    try { await page.waitForLoadState("domcontentloaded", { timeout: timeoutMs }); } catch {}',
        "    return;",
        "  }",
        "  try {",
        "    await page.goto(url, { timeout: timeoutMs });",
        "  } catch (err) {",
        "    const msg = String(err);",
        '    if (!msg.includes("is interrupted by another navigation") && !msg.includes("ERR_ABORTED")) throw err;',
        "    try {",
        "      await page.waitForURL(url, { timeout: timeoutMs });",
        "    } catch (waitErr) {",
        "      if (page.url() !== url) throw waitErr;",
        "    }",
        '    try { await page.waitForLoadState("domcontentloaded", { timeout: timeoutMs }); } catch {}',
        "  }",
        "}",
        "",
        "export interface RunOptions {",
        "  headless?: boolean;",
        "  humanize?: boolean;",
        "  variables?: Record<string, string>;",
        "  executablePath?: string;",
        "  leaseFile?: string;",
        "  timeoutMs?: number;",
        "}",
        "",
        "export async function run(options: RunOptions = {}): Promise<string> {",
        "  const vars = options.variables ?? {};",
        "  const timeoutMs = options.timeoutMs ?? 10000;",
        "  const browser = await Crimson({",
        "    headless: options.headless ?? false,",
        "    humanize: options.humanize ?? true,",
        "    ...(options.executablePath ? { executablePath: options.executablePath } : {}),",
        "    ...(options.leaseFile ? { leaseFile: options.leaseFile } : {}),",
        "  });",
        "  try {",
        "    const context = await browser.newContext();",
        "    let page = await context.newPage();",
        "    const pages = new Map<string, any>();",
        "    const popupQueue: any[] = [];",
        "    const onPopup = (pg: any) => {",
        "      if (pg === page || popupQueue.includes(pg)) return;",
        "      for (const existing of pages.values()) { if (existing === pg) return; }",
        "      popupQueue.push(pg);",
        "    };",
        '    context.on("page", onPopup);',
        "    try {",
    ]

    steps = list(rec.get("steps") or ())
    first_type = str(steps[0].get("type") or "") if steps else ""
    start_url = str(rec.get("start_url") or "")
    if start_url.startswith(("http://", "https://")) and first_type not in ("navigate", "tab_open"):
        lines.append('      if (!page.url() || page.url() === "about:blank") {')
        lines.append(f"        await gotoIfNeeded(page, {json.dumps(start_url)}, timeoutMs);")
        lines.append("      }")
    prev_type = ""
    for idx, step in enumerate(steps):
        prev_step = steps[idx - 1] if idx > 0 else None
        sid = str(step.get("id") or "")
        stype = str(step.get("type") or "")
        pid = str(step.get("page_id") or "page_1")
        frame_url = str(step.get("frame_url") or "")
        note = _api_comment(step, req_by_id)
        lines.append(f"      // {sid}: {stype}" + (f" ({note})" if note else ""))
        if stype == "submit" and _is_redundant_submit(step, prev_step):
            lines.append("      // already triggered by previous click or Enter")
            prev_type = stype
            continue
        if stype == "tab_open":
            target_url = str(step.get("url") or "")
            non_blank_url = target_url if target_url and target_url != "about:blank" else ""
            lines.append('      if (pages.size === 0 && popupQueue.length === 0 && (!page.url() || page.url() === "about:blank")) {')
            lines.append(f"        pages.set({json.dumps(pid)}, page);")
            lines.append("      } else {")
            if prev_type in ("click", "dblclick", "keypress", "submit"):
                lines.append("        let waited = 0;")
                lines.append("        while (popupQueue.length === 0 && waited < Math.min(timeoutMs, 500)) {")
                lines.append("          await page.waitForTimeout(50);")
                lines.append("          waited += 50;")
                lines.append("        }")
            lines.append("        page = popupQueue.length > 0 ? popupQueue.shift() : await context.newPage();")
            lines.append(f"        pages.set({json.dumps(pid)}, page);")
            lines.append("      }")
            if non_blank_url:
                lines.append(f"      await gotoIfNeeded(page, {json.dumps(non_blank_url)}, timeoutMs);")
        elif stype == "tab_switch":
            lines.append(f"      page = pages.get({json.dumps(pid)}) ?? page;")
            lines.append("      await page.bringToFront();")
        elif stype == "tab_close":
            lines.append(f"      const closing_{_safe_file_id(sid)} = pages.get({json.dumps(pid)});")
            lines.append(f"      pages.delete({json.dumps(pid)});")
            lines.append(f"      const pqIdx_{_safe_file_id(sid)} = closing_{_safe_file_id(sid)} ? popupQueue.indexOf(closing_{_safe_file_id(sid)}) : -1;")
            lines.append(f"      if (pqIdx_{_safe_file_id(sid)} >= 0) popupQueue.splice(pqIdx_{_safe_file_id(sid)}, 1);")
            lines.append(f"      if (closing_{_safe_file_id(sid)}) await closing_{_safe_file_id(sid)}.close();")
            lines.append("      if (pages.size > 0) page = pages.values().next().value;")
        elif stype == "navigate":
            lines.append(f"      page = pages.get({json.dumps(pid)}) ?? page;")
            lines.append(f"      pages.set({json.dumps(pid)}, page);")
            lines.append(f"      await gotoIfNeeded(page, {json.dumps(str(step.get('url') or ''))}, timeoutMs);")
        elif stype == "scroll":
            sc = step.get("scroll") or {}
            lines.append(f"      await page.mouse.wheel({float(sc.get('delta_x', 0))}, {float(sc.get('delta_y', 0))});")
        elif stype == "keypress":
            key = str(step.get("key") or "")
            cands = _selector_candidates(step.get("target"))
            if cands:
                lines.append(f"      await (await locate(scopeFor(page, {json.dumps(frame_url)}), {json.dumps(cands)}, timeoutMs)).press({json.dumps(key)}, {{ timeout: timeoutMs }});")
            else:
                lines.append(f"      await page.keyboard.press({json.dumps(key)});")
        elif stype in ("click", "dblclick"):
            cands = _selector_candidates(step.get("target"))
            lines.append(f"      await (await locate(scopeFor(page, {json.dumps(frame_url)}), {json.dumps(cands)}, timeoutMs)).{stype}({{ timeout: timeoutMs }});")
        elif stype == "input":
            cands = _selector_candidates(step.get("target"))
            if step.get("redacted") or step.get("value") == REDACTED_VALUE:
                name_key = json.dumps(str((step.get("target") or {}).get("name") or ""))
                lines.append(f"      await (await locate(scopeFor(page, {json.dumps(frame_url)}), {json.dumps(cands)}, timeoutMs)).fill(vars[{json.dumps(sid)}] ?? vars[{name_key}] ?? vars.password ?? \"\", {{ timeout: timeoutMs }});")
            else:
                lines.append(f"      await (await locate(scopeFor(page, {json.dumps(frame_url)}), {json.dumps(cands)}, timeoutMs)).fill({json.dumps(str(step.get('value') or ''))}, {{ timeout: timeoutMs }});")
        elif stype == "select":
            cands = _selector_candidates(step.get("target"))
            lines.append(f"      await (await locate(scopeFor(page, {json.dumps(frame_url)}), {json.dumps(cands)}, timeoutMs)).selectOption({json.dumps(step.get('value'))}, {{ timeout: timeoutMs }});")
        elif stype in ("check", "uncheck"):
            cands = _selector_candidates(step.get("target"))
            lines.append(f"      await (await locate(scopeFor(page, {json.dumps(frame_url)}), {json.dumps(cands)}, timeoutMs)).{stype}({{ timeout: timeoutMs }});")
        elif stype == "submit":
            cands = _selector_candidates(step.get("target"))
            lines.append(
                f"      await (await locate(scopeFor(page, {json.dumps(frame_url)}), {json.dumps(cands)}, timeoutMs))"
                '.evaluate((form: HTMLFormElement) => form.requestSubmit ? form.requestSubmit() : form.submit());'
            )
        prev_type = stype

    lines.extend(
        [
            "      return page.url();",
            "    } finally {",
            '      context.removeListener("page", onPopup);',
            "    }",
            "  } finally {",
            "    await browser.close();",
            "  }",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


__all__ = [
    "RECORDING_FORMAT",
    "REDACTED_VALUE",
    "ISOLATED_WORLD_NAME",
    "DEFAULT_MAX_BODY_BYTES",
    "CrimsonRecorder",
    "AsyncCrimsonRecorder",
    "record_session",
    "async_record_session",
    "save_recording",
    "load_recording",
    "inspect_recording",
    "save_bundle",
    "replay_recording",
    "async_replay_recording",
    "generate_script",
]
