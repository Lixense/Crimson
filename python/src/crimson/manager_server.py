"""Zero-dependency localhost Customer & Profile Manager Web UI and REST API.

Binds strictly to ``127.0.0.1`` by default and protects every ``/api/*`` route
with:
- Constant-time ``X-Crimson-Token`` header verification (per-session 256-bit
  secret embedded only in ``GET /`` HTML) so cross-origin pages cannot issue
  CSRF requests against ``localhost``.
- Loopback ``Host`` and ``Origin`` validation to block DNS-rebinding attacks
  unless ``allow_remote=True`` is explicitly enabled by the operator.
"""

from __future__ import annotations

from functools import partial
import hmac
import html
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import math
import os
from pathlib import Path
import secrets
import threading
from typing import Any, Callable, Dict, Mapping, Optional, Tuple, Union
from urllib.parse import parse_qs, unquote, urlsplit
import webbrowser

from .doctor import run_doctor
from .licensing import LicenseError, activate_license, license_status
from .pkgman import INSTALL_DIR, _get_library_version
from .profiles import CrimsonProfile, ProfileLockedError, ProfileManager
from .support import preflight_proxy

_LOOPBACK_HOSTS = frozenset({'127.0.0.1', 'localhost', '::1', '[::1]'})
_MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024
_MAX_PREFLIGHT_TIMEOUT_SEC = 120.0


def _is_loopback_bind(host: str) -> bool:
    cleaned = host.strip().lower()
    if cleaned in _LOOPBACK_HOSTS:
        return True
    bare = cleaned[1:-1] if cleaned.startswith('[') and cleaned.endswith(']') else cleaned
    try:
        return ipaddress.ip_address(bare).is_loopback
    except ValueError:
        return False


def _parse_profile_route_id(encoded_segment: str) -> str:
    if not encoded_segment or '/' in encoded_segment:
        raise ValueError('Invalid profile ID path segment')
    decoded = unquote(encoded_segment)
    if not decoded or '/' in decoded or '\\' in decoded:
        raise ValueError(f"Invalid profile ID '{decoded}'")
    return decoded


def _extract_hostname(host_header: str) -> str:
    raw = host_header.strip().lower()
    if not raw:
        return ''
    if raw.startswith('['):
        end = raw.find(']')
        return raw[: end + 1] if end != -1 else raw
    if ':' in raw:
        return raw.split(':', 1)[0]
    return raw


def _redact_proxy_value(proxy: Any) -> Any:
    if proxy is None:
        return None
    if isinstance(proxy, str):
        parsed = urlsplit(proxy)
        if parsed.username or parsed.password:
            user = parsed.username or ''
            host = parsed.hostname or ''
            if ':' in host and not host.startswith('['):
                host = f'[{host}]'
            netloc = f'{user}:***@{host}' if user else f'***@{host}'
            if parsed.port:
                netloc = f'{netloc}:{parsed.port}'
            return parsed._replace(netloc=netloc).geturl()
        return proxy
    if isinstance(proxy, Mapping):
        out = dict(proxy)
        if out.get('password'):
            out['password'] = '***'
        if isinstance(out.get('server'), str):
            out['server'] = _redact_proxy_value(out['server'])
        return out
    return str(proxy)


def _serialize_profile_summary(profile: CrimsonProfile) -> Dict[str, Any]:
    sess = profile.session_state
    return {
        'profile_id': profile.profile_id,
        'name': profile.name,
        'os': profile.os,
        'webgl_config': list(profile.webgl_config)
        if isinstance(profile.webgl_config, tuple)
        else profile.webgl_config,
        'gpu_summary': profile.gpu_summary,
        'network_profile': profile.network_profile,
        'locale': profile.locale,
        'window': list(profile.window) if profile.window else None,
        'proxy': _redact_proxy_value(profile.proxy),
        'has_proxy': bool(profile.proxy),
        'has_identity': profile.identity is not None,
        'rotate_identity': bool(
            (profile.identity and profile.identity.get('rotate_identity'))
            or isinstance(profile.webgl_config, str)
        ),
        'has_session': sess is not None,
        'session_encrypted': bool(isinstance(sess, Mapping) and sess.get('encrypted')),
        'is_locked': profile.is_locked(),
        'tags': list(profile.tags),
        'notes': profile.notes,
        'created_at': profile.created_at,
        'last_used_at': profile.last_used_at,
        'python_snippet': (
            f"from crimson import Crimson, ProfileManager\n"
            f"mgr = ProfileManager()\n"
            f"with Crimson(**mgr.launch_kwargs({profile.profile_id!r})) as browser:\n"
            f"    page = browser.new_page()"
        ),
        'typescript_snippet': (
            f"import {{ Crimson, ProfileManager }} from 'crimsonbrowser';\n"
            f"const mgr = new ProfileManager();\n"
            f"const browser = await Crimson(mgr.launchOptions({json.dumps(profile.profile_id)}));"
        ),
    }


def render_manager_html(token: str, version: str) -> str:
    safe_token = html.escape(token, quote=True)
    safe_ver = html.escape(version, quote=True)
    return _DASHBOARD_HTML_TEMPLATE.replace('__CRIMSON_TOKEN__', safe_token).replace(
        '__CRIMSON_VERSION__', safe_ver
    )


_DASHBOARD_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="crimson-token" content="__CRIMSON_TOKEN__">
<title>Crimson Customer &amp; Profile Manager</title>
<style>
:root {
  --bg: #0b0d12;
  --panel: #121620;
  --panel-elev: #181d2a;
  --border: #252c3f;
  --text: #eef1f8;
  --muted: #939db8;
  --accent: #e11d48;
  --accent-hover: #f43f5e;
  --ok: #10b981;
  --warn: #f59e0b;
  --fail: #ef4444;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  font-size: 14px;
  line-height: 1.5;
}
header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 16px 28px;
  background: var(--panel);
  border-bottom: 1px solid var(--border);
}
.brand {
  display: flex;
  align-items: center;
  gap: 12px;
  font-weight: 600;
  font-size: 16px;
  letter-spacing: -0.01em;
}
.brand-mark {
  width: 12px;
  height: 12px;
  border-radius: 3px;
  background: var(--accent);
  box-shadow: 0 0 12px rgba(225, 29, 72, 0.6);
}
.ver {
  font-family: var(--mono);
  font-size: 12px;
  color: var(--muted);
  padding: 2px 8px;
  border: 1px solid var(--border);
  border-radius: 999px;
}
main {
  max-width: 1280px;
  margin: 0 auto;
  padding: 24px 28px 56px;
  display: grid;
  gap: 20px;
}
.grid-top {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
  gap: 16px;
}
.card {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 18px 20px;
}
.card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
  gap: 8px;
}
.card-title {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
}
.pill {
  display: inline-flex;
  align-items: center;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  font-family: var(--mono);
  letter-spacing: 0.03em;
  border: 1px solid transparent;
}
.pill-ok { background: rgba(16,185,129,0.12); color: var(--ok); border-color: rgba(16,185,129,0.3); }
.pill-warn { background: rgba(245,158,11,0.12); color: var(--warn); border-color: rgba(245,158,11,0.3); }
.pill-fail { background: rgba(239,68,68,0.12); color: var(--fail); border-color: rgba(239,68,68,0.3); }
.pill-neutral { background: var(--panel-elev); color: var(--muted); border-color: var(--border); }
.kv-list {
  display: grid;
  grid-template-columns: auto 1fr;
  gap: 6px 14px;
  font-size: 13px;
  margin-bottom: 14px;
}
.kv-key { color: var(--muted); }
.kv-val { font-family: var(--mono); word-break: break-all; }
.row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
input, select, textarea {
  background: var(--panel-elev);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 7px 10px;
  font-size: 13px;
  font-family: inherit;
}
input:focus, select:focus, textarea:focus {
  outline: none;
  border-color: var(--accent);
}
button {
  background: var(--panel-elev);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 7px 12px;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  transition: border-color 0.15s, background 0.15s;
}
button:hover { border-color: var(--muted); }
button.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #fff;
}
button.primary:hover { background: var(--accent-hover); border-color: var(--accent-hover); }
button.danger { color: var(--fail); }
button.danger:hover { border-color: var(--fail); background: rgba(239,68,68,0.1); }
.form-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 10px;
  margin-top: 10px;
}
.field { display: flex; flex-direction: column; gap: 4px; }
.field label { font-size: 12px; color: var(--muted); }
table {
  width: 100%;
  border-collapse: collapse;
  margin-top: 12px;
  font-size: 13px;
}
th, td {
  text-align: left;
  padding: 10px 8px;
  border-bottom: 1px solid var(--border);
  vertical-align: middle;
}
th { color: var(--muted); font-weight: 500; font-size: 12px; text-transform: uppercase; letter-spacing: 0.03em; }
.tag {
  display: inline-block;
  background: var(--panel-elev);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 1px 6px;
  font-size: 11px;
  margin-right: 4px;
  color: var(--muted);
}
.mono { font-family: var(--mono); font-size: 12px; }
.status-msg {
  margin-top: 8px;
  font-size: 12px;
  font-family: var(--mono);
  color: var(--muted);
}
pre.snippet {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 10px;
  font-family: var(--mono);
  font-size: 12px;
  overflow-x: auto;
  margin: 8px 0 0;
}
.hidden { display: none !important; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span class="brand-mark"></span>
    <span>Crimson Customer &amp; Profile Manager</span>
    <span class="ver">v__CRIMSON_VERSION__</span>
  </div>
  <div class="row">
    <button type="button" id="btn-refresh-all">Refresh Status</button>
  </div>
</header>
<main>
  <div class="grid-top">
    <section class="card">
      <div class="card-header">
        <h2 class="card-title">License &amp; Lease Seat Status</h2>
        <span id="lic-pill" class="pill pill-neutral">CHECKING</span>
      </div>
      <div class="kv-list" id="lic-details"></div>
      <form id="form-activate" class="row">
        <input type="password" id="inp-license" placeholder="Activate license key or lease path..." style="flex:1;min-width:180px" autocomplete="off">
        <button type="submit" class="primary">Activate</button>
      </form>
      <div id="lic-msg" class="status-msg"></div>
    </section>

    <section class="card">
      <div class="card-header">
        <h2 class="card-title">Binary &amp; Widevine Health</h2>
        <span id="doc-pill" class="pill pill-neutral">CHECKING</span>
      </div>
      <div class="kv-list" id="doc-details"></div>
      <div class="row">
        <button type="button" id="btn-doctor-full">Run Coherence &amp; Doctor Check</button>
      </div>
      <div id="doc-msg" class="status-msg"></div>
    </section>

    <section class="card">
      <div class="card-header">
        <h2 class="card-title">Proxy Stealth Grader &amp; 4G Preflight</h2>
        <span id="px-pill" class="pill pill-neutral">IDLE</span>
      </div>
      <form id="form-proxy">
        <div class="row">
          <input type="text" id="inp-proxy" placeholder="socks5://user:pass@host:1080 or http://..." style="flex:1;min-width:170px">
          <select id="inp-proxy-os" title="Target Identity OS">
            <option value="">Host OS</option>
            <option value="windows">windows</option>
            <option value="macos">macos</option>
            <option value="linux">linux</option>
          </select>
          <input type="text" id="inp-country" placeholder="CC (US)" style="width:68px" maxlength="2">
          <button type="submit" class="primary">Grade</button>
        </div>
      </form>
      <div class="kv-list hidden" id="px-details" style="margin-top:12px"></div>
      <div id="px-msg" class="status-msg">Enter an HTTP or SOCKS5 proxy URL to grade JA4T OS match, TLS/TCP RTT ratio, and SOCKS5 UDP readiness.</div>
    </section>
  </div>

  <section class="card">
    <div class="card-header">
      <h2 class="card-title">Persistent Anti-Detect Profiles</h2>
      <div class="row">
        <input type="search" id="inp-search" placeholder="Search name, GPU, OS, tag, notes...">
        <input type="text" id="inp-tag-filter" placeholder="Filter tag..." style="width:130px">
        <button type="button" id="btn-toggle-create" class="primary">New Profile</button>
        <label style="margin:0">
          <input type="file" id="inp-import-file" accept=".json" class="hidden">
          <span class=" row"><button type="button" id="btn-import-trigger">Import Bundle</button></span>
        </label>
      </div>
    </div>

    <form id="form-create" class="card hidden" style="margin-top:12px;background:var(--panel-elev)">
      <div class="form-grid">
        <div class="field">
          <label for="cp-name">Profile Name</label>
          <input id="cp-name" required pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,127}" placeholder="storefront-us-01">
        </div>
        <div class="field">
          <label for="cp-os">Target OS</label>
          <select id="cp-os">
            <option value="">Host Default</option>
            <option value="windows">windows</option>
            <option value="macos">macos</option>
            <option value="linux">linux</option>
          </select>
        </div>
        <div class="field">
          <label for="cp-gpu">GPU Family (webgl_config)</label>
          <select id="cp-gpu">
            <option value="">Host / Default</option>
            <option value="random">random (rotated)</option>
            <option value="nvidia">nvidia</option>
            <option value="amd">amd</option>
            <option value="intel">intel</option>
            <option value="apple">apple</option>
          </select>
        </div>
        <div class="field">
          <label for="cp-net">Network Profile</label>
          <select id="cp-net">
            <option value="">Default</option>
            <option value="auto">auto (RTT matched)</option>
            <option value="broadband">broadband</option>
            <option value="wifi">wifi</option>
            <option value="5g">5g</option>
            <option value="4g">4g</option>
            <option value="3g">3g</option>
            <option value="2g">2g</option>
            <option value="slow-2g">slow-2g</option>
          </select>
        </div>
        <div class="field">
          <label for="cp-proxy">Default Proxy</label>
          <input id="cp-proxy" placeholder="socks5://user:pass@host:port">
        </div>
        <div class="field">
          <label for="cp-tags">Tags (comma-separated)</label>
          <input id="cp-tags" placeholder="ecom, tier1">
        </div>
      </div>
      <div class="field" style="margin-top:10px">
        <label for="cp-notes">Notes</label>
        <input id="cp-notes" placeholder="Account notes or operator context">
      </div>
      <div class="row" style="margin-top:12px">
        <button type="submit" class="primary">Create Pinned Profile</button>
        <button type="button" id="btn-cancel-create">Cancel</button>
      </div>
    </form>

    <div id="prof-msg" class="status-msg"></div>
    <table>
      <thead>
        <tr>
          <th>Profile</th>
          <th>OS / Persona GPU</th>
          <th>Network / Proxy</th>
          <th>Tags &amp; Notes</th>
          <th>Last Used</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody id="prof-tbody"></tbody>
    </table>
    <div id="snippet-box" class="hidden">
      <pre class="snippet" id="snippet-pre"></pre>
    </div>
  </section>
</main>
<script>
(() => {
  const TOKEN = document.querySelector('meta[name="crimson-token"]').getAttribute('content');

  async function api(path, opts = {}) {
    const headers = Object.assign({ 'X-Crimson-Token': TOKEN }, opts.headers || {});
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method: opts.method || 'GET',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const data = await res.json().catch(() => ({ ok: false, error: 'Invalid JSON response' }));
    if (!res.ok || data.ok === false) {
      throw new Error(data.error || ('HTTP ' + res.status));
    }
    return data;
  }

  function setKv(container, pairs) {
    container.textContent = '';
    for (const [k, v] of pairs) {
      const dk = document.createElement('div');
      dk.className = 'kv-key';
      dk.textContent = k;
      const dv = document.createElement('div');
      dv.className = 'kv-val';
      dv.textContent = v == null || v === '' ? '-' : String(v);
      container.appendChild(dk);
      container.appendChild(dv);
    }
  }

  function setPill(el, kind, label) {
    el.className = 'pill pill-' + kind;
    el.textContent = label;
  }

  async function loadLicense() {
    try {
      const { license } = await api('/api/license');
      const kind = license.valid ? 'ok' : (license.status === 'not_configured' ? 'neutral' : 'warn');
      setPill(document.getElementById('lic-pill'), kind, String(license.status || 'unknown').toUpperCase());
      setKv(document.getElementById('lic-details'), [
        ['Tier / Seats', (license.tier || '-') + (license.seats ? ' (' + license.seats + ' seats)' : '')],
        ['Lease Countdown', license.expiry_countdown || '-'],
        ['License Key', license.license_key_configured ? 'configured' : 'not set'],
        ['Pubkey Verified', license.pubkey_configured ? (license.signature_verified ? 'yes (Ed25519)' : 'configured') : 'not set'],
      ]);
      document.getElementById('lic-msg').textContent = license.error || '';
    } catch (err) {
      setPill(document.getElementById('lic-pill'), 'fail', 'ERROR');
      document.getElementById('lic-msg').textContent = err.message;
    }
  }

  async function loadDoctor(skipFpgen = true) {
    const pill = document.getElementById('doc-pill');
    setPill(pill, 'neutral', 'RUNNING');
    try {
      const { report } = await api('/api/doctor?skip_fpgen=' + (skipFpgen ? '1' : '0'));
      setPill(pill, report.ok ? 'ok' : 'warn', report.ok ? 'HEALTHY' : 'ATTENTION');
      const byName = {};
      for (const c of report.checks || []) byName[c.name] = c;
      setKv(document.getElementById('doc-details'), [
        ['Platform', report.platform.os + '/' + report.platform.arch],
        ['Browser Binary', byName.binary ? byName.binary.status.toUpperCase() + ' - ' + byName.binary.message : '-'],
        ['Widevine CDM', byName.widevine ? byName.widevine.status.toUpperCase() + ' - ' + byName.widevine.message : '-'],
        ['Coherence', byName.fpgen ? byName.fpgen.status.toUpperCase() + ' - ' + byName.fpgen.message : 'click Run Coherence Check'],
      ]);
      document.getElementById('doc-msg').textContent = '';
    } catch (err) {
      setPill(pill, 'fail', 'ERROR');
      document.getElementById('doc-msg').textContent = err.message;
    }
  }

  async function loadProfiles() {
    const search = document.getElementById('inp-search').value.trim();
    const tag = document.getElementById('inp-tag-filter').value.trim();
    const qs = new URLSearchParams();
    if (search) qs.set('search', search);
    if (tag) qs.set('tag', tag);
    const { profiles } = await api('/api/profiles?' + qs.toString());
    const tbody = document.getElementById('prof-tbody');
    tbody.textContent = '';
    if (!profiles.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 6;
      td.style.color = 'var(--muted)';
      td.textContent = 'No profiles match the current filter.';
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const p of profiles) {
      const tr = document.createElement('tr');

      const tdName = document.createElement('td');
      const strong = document.createElement('strong');
      strong.className = 'mono';
      strong.textContent = p.profile_id;
      tdName.appendChild(strong);
      if (p.is_locked) {
        const lk = document.createElement('span');
        lk.className = 'pill pill-warn';
        lk.style.marginLeft = '6px';
        lk.textContent = 'LOCKED';
        tdName.appendChild(lk);
      }
      tr.appendChild(tdName);

      const tdGpu = document.createElement('td');
      tdGpu.className = 'mono';
      tdGpu.textContent = (p.os || 'host') + ' | ' + (p.gpu_summary || 'default GPU');
      tr.appendChild(tdGpu);

      const tdNet = document.createElement('td');
      tdNet.className = 'mono';
      tdNet.textContent = (p.network_profile || 'default') + (p.proxy ? ' (' + p.proxy + ')' : '');
      tr.appendChild(tdNet);

      const tdTags = document.createElement('td');
      for (const t of p.tags || []) {
        const sp = document.createElement('span');
        sp.className = 'tag';
        sp.textContent = t;
        tdTags.appendChild(sp);
      }
      if (p.notes) {
        const nt = document.createElement('div');
        nt.style.color = 'var(--muted)';
        nt.style.fontSize = '12px';
        nt.textContent = p.notes;
        tdTags.appendChild(nt);
      }
      tr.appendChild(tdTags);

      const tdUsed = document.createElement('td');
      tdUsed.className = 'mono';
      tdUsed.textContent = p.last_used_at ? p.last_used_at.replace('T', ' ').slice(0, 19) + 'Z' : 'never';
      tr.appendChild(tdUsed);

      const tdAct = document.createElement('td');
      const actRow = document.createElement('div');
      actRow.className = 'row';

      const btnCode = document.createElement('button');
      btnCode.textContent = 'Code';
      btnCode.onclick = () => {
        const box = document.getElementById('snippet-box');
        const pre = document.getElementById('snippet-pre');
        pre.textContent = '# Python\\n' + p.python_snippet + '\\n\\n// TypeScript\\n' + p.typescript_snippet;
        box.classList.remove('hidden');
      };

      const btnExp = document.createElement('button');
      btnExp.textContent = 'Export';
      btnExp.onclick = async () => {
        const out = await api('/api/profiles/' + encodeURIComponent(p.profile_id) + '/export');
        const blob = new Blob([JSON.stringify(out.bundle, null, 2)], { type: 'application/json' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = p.profile_id + '.crimson-profile.json';
        a.click();
        URL.revokeObjectURL(a.href);
      };

      const btnDel = document.createElement('button');
      btnDel.className = 'danger';
      btnDel.textContent = 'Delete';
      btnDel.onclick = async () => {
        try {
          await api('/api/profiles/' + encodeURIComponent(p.profile_id), { method: 'DELETE' });
          await loadProfiles();
        } catch (err) {
          document.getElementById('prof-msg').textContent = err.message;
        }
      };

      actRow.append(btnCode, btnExp, btnDel);
      tdAct.appendChild(actRow);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    }
  }

  document.getElementById('form-activate').onsubmit = async (ev) => {
    ev.preventDefault();
    const inp = document.getElementById('inp-license');
    const val = inp.value.trim();
    if (!val) return;
    try {
      await api('/api/license/activate', { method: 'POST', body: { value: val } });
      inp.value = '';
      await loadLicense();
    } catch (err) {
      document.getElementById('lic-msg').textContent = err.message;
    }
  };

  document.getElementById('btn-doctor-full').onclick = () => loadDoctor(false);
  document.getElementById('btn-refresh-all').onclick = () => {
    loadLicense();
    loadDoctor(true);
    loadProfiles();
  };

  document.getElementById('form-proxy').onsubmit = async (ev) => {
    ev.preventDefault();
    const proxy = document.getElementById('inp-proxy').value.trim();
    const cc = document.getElementById('inp-country').value.trim();
    const targetOs = document.getElementById('inp-proxy-os').value || null;
    if (!proxy) return;
    const pill = document.getElementById('px-pill');
    const details = document.getElementById('px-details');
    setPill(pill, 'neutral', 'PROBING');
    try {
      const { result } = await api('/api/proxy/preflight', {
        method: 'POST',
        body: { proxy, expected_country: cc || null, target_os: targetOs, probe_stealth: true },
      });
      const grade = result.stealth_grade || (result.ok ? 'OK' : 'F');
      const pillKind = !result.ok ? 'fail' : ((grade === 'A+' || grade === 'A' || grade === 'OK') ? 'ok' : 'warn');
      setPill(pill, pillKind, result.ok ? ('GRADE ' + grade + ' (' + result.latency_ms + 'ms)') : (result.error_code || 'FAIL').toUpperCase());
      if (result.ok) {
        details.classList.remove('hidden');
        const udpLabel = result.supports_udp === true ? 'UDP ready' : (result.supports_udp === false ? 'no UDP' : 'untested');
        const s5Label = result.supports_socks5 === true ? 'SOCKS5 (' + udpLabel + ')' : (result.scheme || '-');
        const osLabel = (result.exit_tcp_os || 'unknown') + (result.ja4t_mismatch === true ? ' (MISMATCH vs ' + result.target_os + ')' : (result.ja4t_mismatch === false ? ' (matched)' : ''));
        const ratioLabel = result.rtt_ratio != null ? (Number(result.rtt_ratio).toFixed(2) + 'x (TCP ' + result.tcp_rtt_ms + 'ms / TLS ' + result.tls_rtt_ms + 'ms)') : '-';
        setKv(details, [
          ['Exit IP / Geo', (result.exit_ip || '-') + (result.country ? ' (' + result.country + (result.timezone ? ', ' + result.timezone : '') + ')' : '')],
          ['Transport', s5Label],
          ['Exit TCP Stack', osLabel],
          ['TLS / TCP Ratio', ratioLabel],
        ]);
      } else {
        details.classList.add('hidden');
      }
      const recs = Array.isArray(result.recommendations) && result.recommendations.length
        ? ' ' + result.recommendations.join(' ')
        : (result.remediation ? ' ' + result.remediation : '');
      document.getElementById('px-msg').textContent = result.diagnosis + recs;
    } catch (err) {
      details.classList.add('hidden');
      setPill(pill, 'fail', 'ERROR');
      document.getElementById('px-msg').textContent = err.message;
    }
  };

  document.getElementById('btn-toggle-create').onclick = () => {
    document.getElementById('form-create').classList.toggle('hidden');
  };
  document.getElementById('btn-cancel-create').onclick = () => {
    document.getElementById('form-create').classList.add('hidden');
  };

  document.getElementById('form-create').onsubmit = async (ev) => {
    ev.preventDefault();
    const tagsRaw = document.getElementById('cp-tags').value;
    const body = {
      profile_id: document.getElementById('cp-name').value.trim(),
      os: document.getElementById('cp-os').value || null,
      webgl_config: document.getElementById('cp-gpu').value || null,
      network_profile: document.getElementById('cp-net').value || null,
      proxy: document.getElementById('cp-proxy').value.trim() || null,
      tags: tagsRaw ? tagsRaw.split(',').map((s) => s.trim()).filter(Boolean) : [],
      notes: document.getElementById('cp-notes').value.trim(),
    };
    try {
      await api('/api/profiles', { method: 'POST', body });
      ev.target.reset();
      document.getElementById('form-create').classList.add('hidden');
      document.getElementById('prof-msg').textContent = 'Created profile ' + body.profile_id;
      await loadProfiles();
    } catch (err) {
      document.getElementById('prof-msg').textContent = err.message;
    }
  };

  document.getElementById('inp-search').oninput = () => loadProfiles();
  document.getElementById('inp-tag-filter').oninput = () => loadProfiles();

  document.getElementById('btn-import-trigger').onclick = () => {
    document.getElementById('inp-import-file').click();
  };
  document.getElementById('inp-import-file').onchange = async (ev) => {
    const file = ev.target.files && ev.target.files[0];
    if (!file) return;
    try {
      const text = await file.text();
      const bundle = JSON.parse(text);
      const res = await api('/api/profiles/import', { method: 'POST', body: { bundle, overwrite: true } });
      document.getElementById('prof-msg').textContent = 'Imported profile ' + res.profile.profile_id;
      await loadProfiles();
    } catch (err) {
      document.getElementById('prof-msg').textContent = 'Import failed: ' + err.message;
    } finally {
      ev.target.value = '';
    }
  };

  loadLicense();
  loadDoctor(true);
  loadProfiles();
})();
</script>
</body>
</html>
"""


class _ManagerRequestHandler(BaseHTTPRequestHandler):
    server_version = 'CrimsonManager/1.0'

    def __init__(self, manager: 'CrimsonManagerServer', *args: Any, **kwargs: Any) -> None:
        self._manager = manager
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: Mapping[str, Any]) -> None:
        raw = json.dumps(payload, indent=2).encode('utf-8')
        self._send_bytes(status, raw, 'application/json; charset=utf-8')

    def _check_host_and_origin(self) -> Optional[str]:
        if not self._manager.allow_remote:
            host_hdr = self.headers.get('Host', '')
            hostname = _extract_hostname(host_hdr)
            if hostname and not _is_loopback_bind(hostname):
                return f'Rejected non-loopback Host header: {hostname}'
            origin = self.headers.get('Origin', '').strip()
            if origin:
                try:
                    origin_netloc = urlsplit(origin).netloc
                except ValueError:
                    return f'Rejected malformed Origin header: {origin}'
                origin_host = _extract_hostname(origin_netloc)
                if not _is_loopback_bind(origin_host):
                    return f'Rejected cross-origin request from {origin}'
        return None

    def _verify_api_auth(self) -> bool:
        host_err = self._check_host_and_origin()
        if host_err is not None:
            self._send_json(HTTPStatus.FORBIDDEN, {'ok': False, 'error': host_err})
            return False
        provided = (self.headers.get('X-Crimson-Token') or '').strip()
        if not provided or not hmac.compare_digest(provided, self._manager.token):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {'ok': False, 'error': 'Missing or invalid X-Crimson-Token header'},
            )
            return False
        return True

    def _read_chunked_body(self) -> Optional[bytes]:
        chunks = []
        total = 0
        while True:
            size_line = self.rfile.readline(128)
            if not size_line:
                self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': 'Truncated chunked request body'})
                return None
            if len(size_line) == 128 and not size_line.endswith(b'\n'):
                self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': 'Malformed chunk header'})
                return None
            try:
                chunk_size = int(size_line.split(b';', 1)[0].strip(), 16)
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': 'Invalid chunk size'})
                return None
            if chunk_size < 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': 'Negative chunk size'})
                return None
            if chunk_size == 0:
                # Drain optional trailer lines up to the terminating CRLF.
                for _ in range(32):
                    line = self.rfile.readline(4096)
                    if not line or line in (b'\r\n', b'\n'):
                        break
                break
            total += chunk_size
            if total > _MAX_REQUEST_BODY_BYTES:
                self._send_json(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    {'ok': False, 'error': f'Request body exceeds {_MAX_REQUEST_BODY_BYTES} bytes'},
                )
                return None
            remaining = chunk_size
            while remaining > 0:
                part = self.rfile.read(min(65536, remaining))
                if not part:
                    self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': 'Truncated chunk data'})
                    return None
                chunks.append(part)
                remaining -= len(part)
            trailer = self.rfile.readline(4)
            if trailer not in (b'\r\n', b'\n'):
                self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': 'Malformed chunk terminator'})
                return None
        return b''.join(chunks)

    def _read_json_body(self) -> Optional[Dict[str, Any]]:
        te = (self.headers.get('Transfer-Encoding') or '').strip().lower()
        if te:
            if te != 'chunked':
                self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': f'Unsupported Transfer-Encoding: {te}'})
                return None
            raw = self._read_chunked_body()
            if raw is None:
                return None
            if not raw:
                return {}
        else:
            raw_len = self.headers.get('Content-Length')
            if not raw_len:
                return {}
            try:
                length = int(raw_len.strip())
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': 'Invalid Content-Length'})
                return None
            if length < 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': 'Invalid Content-Length'})
                return None
            if length > _MAX_REQUEST_BODY_BYTES:
                self._send_json(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    {'ok': False, 'error': f'Request body exceeds {_MAX_REQUEST_BODY_BYTES} bytes'},
                )
                return None
            if length == 0:
                return {}
            parts = []
            remaining = length
            while remaining > 0:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': 'Truncated request body'})
                    return None
                parts.append(chunk)
                remaining -= len(chunk)
            raw = b''.join(parts)
        try:
            parsed = json.loads(raw.decode('utf-8'))
        except (UnicodeDecodeError, ValueError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': f'Invalid JSON body: {exc}'})
            return None
        if not isinstance(parsed, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': 'JSON body must be an object'})
            return None
        return parsed

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        route = parsed.path
        query = parse_qs(parsed.query)

        if route in ('/', '/index.html'):
            host_err = self._check_host_and_origin()
            if host_err is not None:
                self._send_json(HTTPStatus.FORBIDDEN, {'ok': False, 'error': host_err})
                return
            page = render_manager_html(self._manager.token, _get_library_version()).encode('utf-8')
            self._send_bytes(
                HTTPStatus.OK,
                page,
                'text/html; charset=utf-8',
                extra_headers={
                    'Content-Security-Policy': (
                        "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                        "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
                    )
                },
            )
            return

        if not route.startswith('/api/'):
            self._send_json(HTTPStatus.NOT_FOUND, {'ok': False, 'error': f'Unknown route: {route}'})
            return

        if not self._verify_api_auth():
            return

        try:
            if route == '/api/status':
                profiles = self._manager.profile_manager.list()
                lic = license_status(
                    install_dir=self._manager.install_dir,
                    env=self._manager.environ,
                )
                self._send_json(
                    HTTPStatus.OK,
                    {
                        'ok': True,
                        'version': _get_library_version(),
                        'profiles_dir': str(self._manager.profile_manager.profiles_dir),
                        'profile_count': len(profiles),
                        'license': lic,
                    },
                )
                return

            if route == '/api/license':
                lic = license_status(
                    install_dir=self._manager.install_dir,
                    env=self._manager.environ,
                )
                self._send_json(HTTPStatus.OK, {'ok': True, 'license': lic})
                return

            if route == '/api/doctor':
                skip_raw = (query.get('skip_fpgen') or ['1'])[0].strip().lower()
                skip_fpgen = skip_raw in ('1', 'true', 'yes')
                report = self._manager.doctor_fn(skip_fpgen=skip_fpgen)
                rep_dict = report.to_dict() if hasattr(report, 'to_dict') else dict(report)
                self._send_json(HTTPStatus.OK, {'ok': True, 'report': rep_dict})
                return

            if route == '/api/profiles':
                tag = (query.get('tag') or [None])[0]
                search = (query.get('search') or [None])[0]
                profiles = self._manager.profile_manager.list(tag=tag, search=search)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        'ok': True,
                        'profiles': [_serialize_profile_summary(p) for p in profiles],
                    },
                )
                return

            if route.startswith('/api/profiles/'):
                tail = route[len('/api/profiles/') :]
                if tail.endswith('/export'):
                    raw_id = _parse_profile_route_id(tail[: -len('/export')])
                    passphrase = (query.get('passphrase') or [None])[0]
                    bundle = self._manager.profile_manager.build_portable_bundle(
                        raw_id, passphrase=passphrase
                    )
                    self._send_json(HTTPStatus.OK, {'ok': True, 'bundle': bundle})
                    return

                raw_id = _parse_profile_route_id(tail)
                profile = self._manager.profile_manager.get(raw_id)
                if profile is None:
                    self._send_json(
                        HTTPStatus.NOT_FOUND,
                        {'ok': False, 'error': f"Profile '{raw_id}' not found"},
                    )
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {'ok': True, 'profile': _serialize_profile_summary(profile)},
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {'ok': False, 'error': f'Unknown API endpoint: {route}'})
        except FileNotFoundError as exc:
            self._send_json(HTTPStatus.NOT_FOUND, {'ok': False, 'error': str(exc)})
        except (ValueError, LicenseError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {'ok': False, 'error': str(exc)})

    def do_POST(self) -> None:
        parsed = urlsplit(self.path)
        route = parsed.path
        if not route.startswith('/api/'):
            self._send_json(HTTPStatus.NOT_FOUND, {'ok': False, 'error': f'Unknown route: {route}'})
            return
        if not self._verify_api_auth():
            return
        body = self._read_json_body()
        if body is None:
            return

        try:
            if route == '/api/license/activate':
                value = str(body.get('value') or body.get('key_or_lease') or '').strip()
                activation = activate_license(
                    value,
                    license_url=body.get('license_url'),
                    pubkey_hex=body.get('pubkey'),
                    install_dir=self._manager.install_dir,
                    env=self._manager.environ,
                )
                lic = license_status(
                    install_dir=self._manager.install_dir,
                    env=self._manager.environ,
                )
                self._send_json(
                    HTTPStatus.OK,
                    {'ok': True, 'activation': activation, 'license': lic},
                )
                return

            if route == '/api/proxy/preflight':
                proxy = body.get('proxy')
                if not proxy:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {'ok': False, 'error': 'Missing required field: proxy'},
                    )
                    return
                expected_country = body.get('expected_country') or body.get('expectedCountry')
                target_os = body.get('target_os') or body.get('targetOs') or None
                raw_probe_stealth = body.get('probe_stealth') if 'probe_stealth' in body else body.get('probeStealth')
                probe_stealth = True if raw_probe_stealth is None else bool(raw_probe_stealth)
                raw_timeout = body.get('timeout_sec')
                if raw_timeout is None:
                    timeout_sec = 8.0
                else:
                    if isinstance(raw_timeout, bool):
                        raise ValueError(f'timeout_sec must be between 0 and {_MAX_PREFLIGHT_TIMEOUT_SEC}')
                    timeout_sec = float(raw_timeout)
                    if not math.isfinite(timeout_sec) or timeout_sec <= 0 or timeout_sec > _MAX_PREFLIGHT_TIMEOUT_SEC:
                        raise ValueError(f'timeout_sec must be between 0 and {_MAX_PREFLIGHT_TIMEOUT_SEC}')
                if self._manager.preflight_fn is preflight_proxy:
                    raw_res = preflight_proxy(
                        proxy,
                        expected_country=expected_country,
                        timeout=timeout_sec,
                        probe_socks5=True,
                        probe_stealth=probe_stealth,
                        target_os=target_os,
                    )
                else:
                    raw_res = self._manager.preflight_fn(
                        proxy,
                        expected_country=expected_country,
                        timeout_sec=timeout_sec,
                        target_os=target_os,
                        probe_stealth=probe_stealth,
                    )
                result = raw_res.to_dict() if hasattr(raw_res, 'to_dict') else dict(raw_res)
                self._send_json(HTTPStatus.OK, {'ok': True, 'result': result})
                return

            if route == '/api/profiles':
                raw_tags = body.get('tags')
                if raw_tags is not None and (
                    not isinstance(raw_tags, list) or any(not isinstance(t, str) for t in raw_tags)
                ):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {'ok': False, 'error': 'tags must be an array of strings'},
                    )
                    return
                profile_id = str(body.get('profile_id') or body.get('name') or '').strip()
                created = self._manager.profile_manager.create(
                    profile_id,
                    os=body.get('os') or None,
                    webgl_config=body.get('webgl_config') or body.get('gpu') or None,
                    network_profile=body.get('network_profile') or None,
                    locale=body.get('locale') or None,
                    proxy=body.get('proxy') or None,
                    tags=raw_tags if raw_tags is not None else [],
                    notes=str(body.get('notes') or ''),
                    overwrite=bool(body.get('overwrite', False)),
                )
                self._send_json(
                    HTTPStatus.CREATED,
                    {'ok': True, 'profile': _serialize_profile_summary(created)},
                )
                return

            if route == '/api/profiles/import':
                bundle = body.get('bundle')
                if not isinstance(bundle, Mapping):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {'ok': False, 'error': 'Import requires a JSON bundle object'},
                    )
                    return
                imported = self._manager.profile_manager.import_archive(
                    bundle,
                    profile_id=body.get('profile_id') or body.get('name') or None,
                    overwrite=bool(body.get('overwrite', False)),
                    passphrase=body.get('passphrase') or None,
                )
                self._send_json(
                    HTTPStatus.CREATED,
                    {'ok': True, 'profile': _serialize_profile_summary(imported)},
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {'ok': False, 'error': f'Unknown API endpoint: {route}'})
        except FileExistsError as exc:
            self._send_json(HTTPStatus.CONFLICT, {'ok': False, 'error': str(exc)})
        except ProfileLockedError as exc:
            self._send_json(HTTPStatus.CONFLICT, {'ok': False, 'error': str(exc)})
        except LicenseError as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {'ok': False, 'error': str(exc), 'code': exc.code},
            )
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {'ok': False, 'error': str(exc)})

    def _handle_update(self) -> None:
        parsed = urlsplit(self.path)
        route = parsed.path
        if not route.startswith('/api/profiles/'):
            self._send_json(HTTPStatus.NOT_FOUND, {'ok': False, 'error': f'Unknown route: {route}'})
            return
        if not self._verify_api_auth():
            return
        try:
            raw_id = _parse_profile_route_id(route[len('/api/profiles/') :])
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': str(exc)})
            return
        body = self._read_json_body()
        if body is None:
            return
        if 'tags' in body and body['tags'] is not None and (
            not isinstance(body['tags'], list) or any(not isinstance(t, str) for t in body['tags'])
        ):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {'ok': False, 'error': 'tags must be an array of strings'},
            )
            return
        kwargs: Dict[str, Any] = {}
        for field_name in ('proxy', 'webgl_config', 'network_profile', 'tags', 'notes', 'locale'):
            if field_name in body:
                kwargs[field_name] = body[field_name]
        try:
            updated = self._manager.profile_manager.update(raw_id, **kwargs)
            self._send_json(
                HTTPStatus.OK,
                {'ok': True, 'profile': _serialize_profile_summary(updated)},
            )
        except FileNotFoundError as exc:
            self._send_json(HTTPStatus.NOT_FOUND, {'ok': False, 'error': str(exc)})
        except ProfileLockedError as exc:
            self._send_json(HTTPStatus.CONFLICT, {'ok': False, 'error': str(exc)})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': str(exc)})

    def do_PATCH(self) -> None:
        self._handle_update()

    def do_PUT(self) -> None:
        self._handle_update()

    def do_DELETE(self) -> None:
        parsed = urlsplit(self.path)
        route = parsed.path
        query = parse_qs(parsed.query)
        if not route.startswith('/api/profiles/'):
            self._send_json(HTTPStatus.NOT_FOUND, {'ok': False, 'error': f'Unknown route: {route}'})
            return
        if not self._verify_api_auth():
            return
        try:
            raw_id = _parse_profile_route_id(route[len('/api/profiles/') :])
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': str(exc)})
            return
        force = (query.get('force') or ['0'])[0].strip().lower() in ('1', 'true', 'yes')
        try:
            deleted = self._manager.profile_manager.delete(raw_id, force=force)
            if not deleted:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {'ok': False, 'error': f"Profile '{raw_id}' not found"},
                )
                return
            self._send_json(
                HTTPStatus.OK,
                {'ok': True, 'deleted': True, 'profile_id': raw_id},
            )
        except ProfileLockedError as exc:
            self._send_json(HTTPStatus.CONFLICT, {'ok': False, 'error': str(exc)})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {'ok': False, 'error': str(exc)})


class CrimsonManagerServer:
    """Localhost HTTP server for the Crimson Customer & Profile Manager."""

    def __init__(
        self,
        host: str = '127.0.0.1',
        port: int = 8765,
        *,
        profiles_dir: Optional[Union[str, Path]] = None,
        install_dir: Optional[Union[str, Path]] = None,
        profile_manager: Optional[ProfileManager] = None,
        allow_remote: bool = False,
        token: Optional[str] = None,
        environ: Optional[Mapping[str, str]] = None,
        doctor_fn: Optional[Callable[..., Any]] = None,
        preflight_fn: Optional[Callable[..., Dict[str, Any]]] = None,
    ) -> None:
        if not allow_remote and not _is_loopback_bind(host):
            raise ValueError(
                f'Refusing to bind Crimson Manager to non-loopback host {host!r} '
                'without allow_remote=True.'
            )
        self.allow_remote = bool(allow_remote)
        self.install_dir = Path(install_dir) if install_dir is not None else INSTALL_DIR
        self.profile_manager = profile_manager or ProfileManager(
            profiles_dir if profiles_dir is not None else (self.install_dir / 'profiles')
        )
        self.token = token if (isinstance(token, str) and len(token) >= 32) else secrets.token_hex(32)
        self.environ: Mapping[str, str] = environ if environ is not None else os.environ
        self.doctor_fn = doctor_fn or run_doctor
        self.preflight_fn = preflight_fn or preflight_proxy

        handler_factory = partial(_ManagerRequestHandler, self)
        self._httpd = ThreadingHTTPServer((host, int(port)), handler_factory)
        self._httpd.daemon_threads = True
        addr = self._httpd.server_address
        self.host = str(addr[0])
        self.port = int(addr[1])
        self._thread: Optional[threading.Thread] = None
        self._closed = False

    @property
    def url(self) -> str:
        fmt_host = f'[{self.host}]' if ':' in self.host and not self.host.startswith('[') else self.host
        return f'http://{fmt_host}:{self.port}'

    def start(self) -> 'CrimsonManagerServer':
        """Start serving HTTP requests in a background daemon thread."""
        if self._thread is not None and self._thread.is_alive():
            return self
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={'poll_interval': 0.1},
            name='crimson-manager-httpd',
            daemon=True,
        )
        self._thread.start()
        return self

    def serve_forever(self) -> None:
        """Serve HTTP requests in the current thread until interrupted or closed."""
        self._httpd.serve_forever(poll_interval=0.2)

    def close(self) -> None:
        """Stop the HTTP server and release its listening socket."""
        if self._closed:
            return
        self._closed = True
        if self._thread is not None and self._thread.is_alive():
            self._httpd.shutdown()
            self._thread.join(timeout=3.0)
        self._httpd.server_close()

    def __enter__(self) -> 'CrimsonManagerServer':
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


def start_manager_server(
    host: str = '127.0.0.1',
    port: int = 8765,
    *,
    profiles_dir: Optional[Union[str, Path]] = None,
    install_dir: Optional[Union[str, Path]] = None,
    profile_manager: Optional[ProfileManager] = None,
    allow_remote: bool = False,
    open_browser: bool = False,
    background: bool = True,
    token: Optional[str] = None,
    environ: Optional[Mapping[str, str]] = None,
    doctor_fn: Optional[Callable[..., Any]] = None,
    preflight_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> CrimsonManagerServer:
    """Create and start a localhost Customer & Profile Manager server.

    Never opens a browser window unless ``open_browser=True`` is explicitly passed.
    When ``background=True`` (the default for programmatic callers), starts a
    background daemon thread and returns the live :class:`CrimsonManagerServer`.
    """
    server = CrimsonManagerServer(
        host=host,
        port=port,
        profiles_dir=profiles_dir,
        install_dir=install_dir,
        profile_manager=profile_manager,
        allow_remote=allow_remote,
        token=token,
        environ=environ,
        doctor_fn=doctor_fn,
        preflight_fn=preflight_fn,
    )
    if background:
        server.start()
        if open_browser:
            webbrowser.open(server.url)
        return server

    open_timer: Optional[threading.Timer] = None
    if open_browser:
        open_timer = threading.Timer(0.15, webbrowser.open, args=(server.url,))
        open_timer.daemon = True
        open_timer.start()
    try:
        server.serve_forever()
    finally:
        if open_timer is not None:
            open_timer.cancel()
        server.close()
    return server


__all__ = [
    'CrimsonManagerServer',
    'render_manager_html',
    'start_manager_server',
]
