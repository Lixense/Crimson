/**
 * Zero-dependency localhost Customer & Profile Manager Web UI and REST API.
 * TypeScript twin of `python/src/crimson/manager_server.py`.
 *
 * Binds strictly to `127.0.0.1` by default and protects every `/api/*` route
 * with constant-time `X-Crimson-Token` verification + loopback `Host`/`Origin`
 * checks so cross-origin websites cannot issue CSRF or DNS-rebinding requests.
 */

import { spawn } from "node:child_process";
import { randomBytes, timingSafeEqual } from "node:crypto";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import * as net from "node:net";
import * as path from "node:path";
import { LIBRARY_VERSION } from "./__version__.js";
import { type DoctorReport, runDoctor } from "./doctor.js";
import { FileNotFoundError, ValueError } from "./exceptions.js";
import { activateLicense, LicenseError, licenseStatus } from "./licensing.js";
import { INSTALL_DIR } from "./paths.js";
import {
	type CrimsonProfile,
	ProfileLockedError,
	ProfileManager,
} from "./profiles.js";
import { isPlainObject, stripDangerousKeys } from "./pycompat.js";
import { preflightProxy } from "./support.js";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024;
const MAX_PREFLIGHT_TIMEOUT_SEC = 120;

function isLoopbackBind(host: string): boolean {
	const cleaned = host.trim().toLowerCase();
	if (LOOPBACK_HOSTS.has(cleaned)) return true;
	const bare = cleaned.replace(/^\[(.*)\]$/, "$1");
	if (bare === "::1") return true;
	if (net.isIP(bare) === 4) return bare.startsWith("127.");
	if (net.isIP(bare) === 6) {
		return /^(?:0{1,4}:){7}0{0,3}1$/.test(bare) || /^::0*1$/.test(bare);
	}
	return false;
}

function parseProfileRouteId(encodedSegment: string): string {
	if (!encodedSegment || encodedSegment.includes("/")) {
		throw new ValueError("Invalid profile ID path segment");
	}
	let decoded: string;
	try {
		decoded = decodeURIComponent(encodedSegment);
	} catch {
		throw new ValueError("Malformed percent-encoding in profile ID");
	}
	if (!decoded || decoded.includes("/") || decoded.includes("\\")) {
		throw new ValueError(`Invalid profile ID '${decoded}'`);
	}
	return decoded;
}

function extractHostname(hostHeader: string): string {
	const raw = hostHeader.trim().toLowerCase();
	if (!raw) return "";
	if (raw.startsWith("[")) {
		const end = raw.indexOf("]");
		return end !== -1 ? raw.slice(0, end + 1) : raw;
	}
	const idx = raw.indexOf(":");
	return idx !== -1 ? raw.slice(0, idx) : raw;
}

function escapeHtml(text: string): string {
	return text
		.replaceAll("&", "&amp;")
		.replaceAll("<", "&lt;")
		.replaceAll(">", "&gt;")
		.replaceAll('"', "&quot;")
		.replaceAll("'", "&#39;");
}

function redactProxyValue(proxy: unknown): unknown {
	if (proxy === undefined || proxy === null) return null;
	if (typeof proxy === "string") {
		try {
			const hasScheme = proxy.includes("://");
			const parsed = new URL(hasScheme ? proxy : `http://${proxy}`);
			if (parsed.username || parsed.password) {
				const user = parsed.username ? decodeURIComponent(parsed.username) : "";
				const scheme = hasScheme ? `${parsed.protocol}//` : "";
				const port = parsed.port ? `:${parsed.port}` : "";
				const auth = user ? `${user}:***@` : "***@";
				return `${scheme}${auth}${parsed.hostname}${port}`;
			}
			return proxy;
		} catch {
			return proxy;
		}
	}
	if (isPlainObject(proxy)) {
		const out: Record<string, unknown> = { ...proxy };
		if (out.password) out.password = "***";
		if (typeof out.server === "string") {
			out.server = redactProxyValue(out.server);
		}
		return out;
	}
	return String(proxy);
}

function serializeProfileSummary(
	profile: CrimsonProfile,
): Record<string, unknown> {
	const sess = profile.sessionState;
	return {
		profile_id: profile.profileId,
		name: profile.name,
		os: profile.os,
		webgl_config: Array.isArray(profile.webglConfig)
			? [profile.webglConfig[0], profile.webglConfig[1]]
			: profile.webglConfig,
		gpu_summary: profile.gpuSummary,
		network_profile: profile.networkProfile,
		locale: profile.locale,
		window: profile.window ? [profile.window[0], profile.window[1]] : null,
		proxy: redactProxyValue(profile.proxy),
		has_proxy: Boolean(profile.proxy),
		has_identity: profile.identity !== null,
		rotate_identity: Boolean(
			profile.identity?.rotate_identity ||
				typeof profile.webglConfig === "string",
		),
		has_session: sess !== null,
		session_encrypted: Boolean(isPlainObject(sess) && sess.encrypted),
		is_locked: profile.isLocked(),
		tags: [...profile.tags],
		notes: profile.notes,
		created_at: profile.createdAt,
		last_used_at: profile.lastUsedAt,
		python_snippet: [
			"from crimson import Crimson, ProfileManager",
			"mgr = ProfileManager()",
			`with Crimson(**mgr.launch_kwargs(${JSON.stringify(profile.profileId)})) as browser:`,
			"    page = browser.new_page()",
		].join("\n"),
		typescript_snippet: [
			"import { Crimson, ProfileManager } from 'crimsonbrowser';",
			"const mgr = new ProfileManager();",
			`const browser = await Crimson(mgr.launchOptions(${JSON.stringify(profile.profileId)}));`,
		].join("\n"),
	};
}

const DASHBOARD_HTML_TEMPLATE = `<!DOCTYPE html>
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
body { margin: 0; background: var(--bg); color: var(--text); font-family: var(--sans); font-size: 14px; line-height: 1.5; }
header { display: flex; align-items: center; justify-content: space-between; padding: 16px 28px; background: var(--panel); border-bottom: 1px solid var(--border); }
.brand { display: flex; align-items: center; gap: 12px; font-weight: 600; font-size: 16px; }
.brand-mark { width: 12px; height: 12px; border-radius: 3px; background: var(--accent); box-shadow: 0 0 12px rgba(225, 29, 72, 0.6); }
.ver { font-family: var(--mono); font-size: 12px; color: var(--muted); padding: 2px 8px; border: 1px solid var(--border); border-radius: 999px; }
main { max-width: 1280px; margin: 0 auto; padding: 24px 28px 56px; display: grid; gap: 20px; }
.grid-top { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; }
.card-header { display: flex; align-items: center; justify-content: space-between; margin-bottom: 12px; gap: 8px; }
.card-title { margin: 0; font-size: 14px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
.pill { display: inline-flex; align-items: center; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 600; font-family: var(--mono); border: 1px solid transparent; }
.pill-ok { background: rgba(16,185,129,0.12); color: var(--ok); border-color: rgba(16,185,129,0.3); }
.pill-warn { background: rgba(245,158,11,0.12); color: var(--warn); border-color: rgba(245,158,11,0.3); }
.pill-fail { background: rgba(239,68,68,0.12); color: var(--fail); border-color: rgba(239,68,68,0.3); }
.pill-neutral { background: var(--panel-elev); color: var(--muted); border-color: var(--border); }
.kv-list { display: grid; grid-template-columns: auto 1fr; gap: 6px 14px; font-size: 13px; margin-bottom: 14px; }
.kv-key { color: var(--muted); }
.kv-val { font-family: var(--mono); word-break: break-all; }
.row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
input, select { background: var(--panel-elev); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 10px; font-size: 13px; font-family: inherit; }
button { background: var(--panel-elev); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 12px; font-size: 13px; font-weight: 500; cursor: pointer; }
button.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
button.danger { color: var(--fail); }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; margin-top: 10px; }
.field { display: flex; flex-direction: column; gap: 4px; }
.field label { font-size: 12px; color: var(--muted); }
table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-weight: 500; font-size: 12px; text-transform: uppercase; }
.tag { display: inline-block; background: var(--panel-elev); border: 1px solid var(--border); border-radius: 4px; padding: 1px 6px; font-size: 11px; margin-right: 4px; color: var(--muted); }
.mono { font-family: var(--mono); font-size: 12px; }
.status-msg { margin-top: 8px; font-size: 12px; font-family: var(--mono); color: var(--muted); }
pre.snippet { background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 10px; font-family: var(--mono); font-size: 12px; overflow-x: auto; margin: 8px 0 0; }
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
  <div class="row"><button type="button" id="btn-refresh-all">Refresh Status</button></div>
</header>
<main>
  <div class="grid-top">
    <section class="card">
      <div class="card-header"><h2 class="card-title">License &amp; Lease Seat Status</h2><span id="lic-pill" class="pill pill-neutral">CHECKING</span></div>
      <div class="kv-list" id="lic-details"></div>
      <form id="form-activate" class="row">
        <input type="password" id="inp-license" placeholder="Activate license key or lease path..." style="flex:1;min-width:180px" autocomplete="off">
        <button type="submit" class="primary">Activate</button>
      </form>
      <div id="lic-msg" class="status-msg"></div>
    </section>
    <section class="card">
      <div class="card-header"><h2 class="card-title">Binary &amp; Widevine Health</h2><span id="doc-pill" class="pill pill-neutral">CHECKING</span></div>
      <div class="kv-list" id="doc-details"></div>
      <div class="row"><button type="button" id="btn-doctor-full">Run Coherence &amp; Doctor Check</button></div>
      <div id="doc-msg" class="status-msg"></div>
    </section>
    <section class="card">
      <div class="card-header"><h2 class="card-title">Proxy Stealth Grader &amp; 4G Preflight</h2><span id="px-pill" class="pill pill-neutral">IDLE</span></div>
      <form id="form-proxy"><div class="row">
        <input type="text" id="inp-proxy" placeholder="socks5://user:pass@host:1080 or http://..." style="flex:1;min-width:170px">
        <select id="inp-proxy-os" title="Target Identity OS"><option value="">Host OS</option><option value="windows">windows</option><option value="macos">macos</option><option value="linux">linux</option></select>
        <input type="text" id="inp-country" placeholder="CC (US)" style="width:68px" maxlength="2">
        <button type="submit" class="primary">Grade</button>
      </div></form>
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
      </div>
    </div>
    <form id="form-create" class="card hidden" style="margin-top:12px;background:var(--panel-elev)">
      <div class="form-grid">
        <div class="field"><label for="cp-name">Profile Name</label><input id="cp-name" required placeholder="storefront-us-01"></div>
        <div class="field"><label for="cp-os">Target OS</label><select id="cp-os"><option value="">Host Default</option><option value="windows">windows</option><option value="macos">macos</option><option value="linux">linux</option></select></div>
        <div class="field"><label for="cp-gpu">GPU Family</label><select id="cp-gpu"><option value="">Host / Default</option><option value="random">random</option><option value="nvidia">nvidia</option><option value="amd">amd</option><option value="intel">intel</option><option value="apple">apple</option></select></div>
        <div class="field"><label for="cp-net">Network Profile</label><select id="cp-net"><option value="">Default</option><option value="auto">auto</option><option value="broadband">broadband</option><option value="wifi">wifi</option><option value="5g">5g</option><option value="4g">4g</option><option value="3g">3g</option><option value="2g">2g</option><option value="slow-2g">slow-2g</option></select></div>
        <div class="field"><label for="cp-proxy">Default Proxy</label><input id="cp-proxy" placeholder="socks5://user:pass@host:port"></div>
        <div class="field"><label for="cp-tags">Tags</label><input id="cp-tags" placeholder="ecom, tier1"></div>
      </div>
      <div class="field" style="margin-top:10px"><label for="cp-notes">Notes</label><input id="cp-notes" placeholder="Account notes"></div>
      <div class="row" style="margin-top:12px"><button type="submit" class="primary">Create Pinned Profile</button></div>
    </form>
    <div id="prof-msg" class="status-msg"></div>
    <table><thead><tr><th>Profile</th><th>OS / Persona GPU</th><th>Network / Proxy</th><th>Tags &amp; Notes</th><th>Last Used</th><th>Actions</th></tr></thead><tbody id="prof-tbody"></tbody></table>
    <div id="snippet-box" class="hidden"><pre class="snippet" id="snippet-pre"></pre></div>
  </section>
</main>
<script>
(() => {
  const TOKEN = document.querySelector('meta[name="crimson-token"]').getAttribute('content');
  async function api(p, o = {}) {
    const h = Object.assign({ 'X-Crimson-Token': TOKEN }, o.headers || {});
    if (o.body !== undefined) h['Content-Type'] = 'application/json';
    const r = await fetch(p, { method: o.method || 'GET', headers: h, body: o.body !== undefined ? JSON.stringify(o.body) : undefined });
    const d = await r.json().catch(() => ({ ok: false, error: 'Invalid JSON response' }));
    if (!r.ok || d.ok === false) throw new Error(d.error || ('HTTP ' + r.status));
    return d;
  }
  function setKv(c, pairs) {
    c.textContent = '';
    for (const [k, v] of pairs) {
      const dk = document.createElement('div'); dk.className = 'kv-key'; dk.textContent = k;
      const dv = document.createElement('div'); dv.className = 'kv-val'; dv.textContent = v == null || v === '' ? '-' : String(v);
      c.append(dk, dv);
    }
  }
  function setPill(el, kind, label) { el.className = 'pill pill-' + kind; el.textContent = label; }
  async function loadLicense() {
    try {
      const { license } = await api('/api/license');
      const kind = license.valid ? 'ok' : (license.status === 'not_configured' ? 'neutral' : 'warn');
      setPill(document.getElementById('lic-pill'), kind, String(license.status || 'unknown').toUpperCase());
      setKv(document.getElementById('lic-details'), [
        ['Tier / Seats', (license.tier || '-') + (license.seats ? ' (' + license.seats + ' seats)' : '')],
        ['Lease Countdown', license.expiry_countdown || '-'],
        ['License Key', license.license_key_configured ? 'configured' : 'not set'],
      ]);
      document.getElementById('lic-msg').textContent = license.error || '';
    } catch (e) { setPill(document.getElementById('lic-pill'), 'fail', 'ERROR'); document.getElementById('lic-msg').textContent = e.message; }
  }
  async function loadDoctor(skip = true) {
    const pill = document.getElementById('doc-pill'); setPill(pill, 'neutral', 'RUNNING');
    try {
      const { report } = await api('/api/doctor?skip_fpgen=' + (skip ? '1' : '0'));
      setPill(pill, report.ok ? 'ok' : 'warn', report.ok ? 'HEALTHY' : 'ATTENTION');
      const by = {}; for (const c of report.checks || []) by[c.name] = c;
      setKv(document.getElementById('doc-details'), [
        ['Platform', report.platform.os + '/' + report.platform.arch],
        ['Browser Binary', by.binary ? by.binary.status.toUpperCase() + ' - ' + by.binary.message : '-'],
        ['Widevine CDM', by.widevine ? by.widevine.status.toUpperCase() + ' - ' + by.widevine.message : '-'],
      ]);
    } catch (e) { setPill(pill, 'fail', 'ERROR'); document.getElementById('doc-msg').textContent = e.message; }
  }
  async function loadProfiles() {
    const qs = new URLSearchParams();
    const s = document.getElementById('inp-search').value.trim(); if (s) qs.set('search', s);
    const t = document.getElementById('inp-tag-filter').value.trim(); if (t) qs.set('tag', t);
    const { profiles } = await api('/api/profiles?' + qs.toString());
    const tb = document.getElementById('prof-tbody'); tb.textContent = '';
    for (const p of profiles) {
      const tr = document.createElement('tr');
      const td1 = document.createElement('td'); td1.textContent = p.profile_id; tr.appendChild(td1);
      const td2 = document.createElement('td'); td2.textContent = (p.os || 'host') + ' | ' + (p.gpu_summary || 'default'); tr.appendChild(td2);
      const td3 = document.createElement('td'); td3.textContent = (p.network_profile || 'default') + (p.proxy ? ' (' + p.proxy + ')' : ''); tr.appendChild(td3);
      const td4 = document.createElement('td'); td4.textContent = (p.tags || []).join(', '); tr.appendChild(td4);
      const td5 = document.createElement('td'); td5.textContent = p.last_used_at || 'never'; tr.appendChild(td5);
      const td6 = document.createElement('td');
      const del = document.createElement('button'); del.className = 'danger'; del.textContent = 'Delete';
      del.onclick = async () => { await api('/api/profiles/' + encodeURIComponent(p.profile_id), { method: 'DELETE' }); await loadProfiles(); };
      td6.appendChild(del); tr.appendChild(td6); tb.appendChild(tr);
    }
  }
  document.getElementById('form-activate').onsubmit = async (ev) => {
    ev.preventDefault();
    const v = document.getElementById('inp-license').value.trim();
    if (!v) return;
    await api('/api/license/activate', { method: 'POST', body: { value: v } });
    document.getElementById('inp-license').value = '';
    await loadLicense();
  };
  document.getElementById('btn-doctor-full').onclick = () => loadDoctor(false);
  document.getElementById('btn-refresh-all').onclick = () => { loadLicense(); loadDoctor(true); loadProfiles(); };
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
      const { result } = await api('/api/proxy/preflight', { method: 'POST', body: { proxy, expected_country: cc || null, target_os: targetOs, probe_stealth: true } });
      const grade = result.stealth_grade || (result.ok ? 'OK' : 'F');
      const kind = !result.ok ? 'fail' : ((grade === 'A+' || grade === 'A' || grade === 'OK') ? 'ok' : 'warn');
      setPill(pill, kind, result.ok ? ('GRADE ' + grade + ' (' + result.latency_ms + 'ms)') : (result.error_code || 'FAIL').toUpperCase());
      if (result.ok) {
        details.classList.remove('hidden');
        const udp = result.supports_udp === true ? 'UDP ready' : (result.supports_udp === false ? 'no UDP' : 'untested');
        const s5 = result.supports_socks5 === true ? 'SOCKS5 (' + udp + ')' : (result.scheme || '-');
        const osLbl = (result.exit_tcp_os || 'unknown') + (result.ja4t_mismatch === true ? ' (MISMATCH vs ' + result.target_os + ')' : (result.ja4t_mismatch === false ? ' (matched)' : ''));
        const ratioLbl = result.rtt_ratio != null ? (Number(result.rtt_ratio).toFixed(2) + 'x (TCP ' + result.tcp_rtt_ms + 'ms / TLS ' + result.tls_rtt_ms + 'ms)') : '-';
        setKv(details, [
          ['Exit IP / Geo', (result.exit_ip || '-') + (result.country ? ' (' + result.country + (result.timezone ? ', ' + result.timezone : '') + ')' : '')],
          ['Transport', s5],
          ['Exit TCP Stack', osLbl],
          ['TLS / TCP Ratio', ratioLbl],
        ]);
      } else {
        details.classList.add('hidden');
      }
      const recs = Array.isArray(result.recommendations) && result.recommendations.length ? ' ' + result.recommendations.join(' ') : (result.remediation ? ' ' + result.remediation : '');
      document.getElementById('px-msg').textContent = result.diagnosis + recs;
    } catch (e) {
      details.classList.add('hidden');
      setPill(pill, 'fail', 'ERROR');
      document.getElementById('px-msg').textContent = e.message;
    }
  };
  document.getElementById('btn-toggle-create').onclick = () => document.getElementById('form-create').classList.toggle('hidden');
  document.getElementById('form-create').onsubmit = async (ev) => {
    ev.preventDefault();
    await api('/api/profiles', { method: 'POST', body: {
      profile_id: document.getElementById('cp-name').value.trim(),
      os: document.getElementById('cp-os').value || null,
      webgl_config: document.getElementById('cp-gpu').value || null,
      network_profile: document.getElementById('cp-net').value || null,
      proxy: document.getElementById('cp-proxy').value.trim() || null,
      tags: document.getElementById('cp-tags').value.split(',').map((x) => x.trim()).filter(Boolean),
      notes: document.getElementById('cp-notes').value.trim(),
    }});
    ev.target.reset();
    document.getElementById('form-create').classList.add('hidden');
    await loadProfiles();
  };
  document.getElementById('inp-search').oninput = () => loadProfiles();
  document.getElementById('inp-tag-filter').oninput = () => loadProfiles();
  loadLicense(); loadDoctor(true); loadProfiles();
})();
</script>
</body>
</html>
`;

export function renderManagerHtml(
	token: string,
	version: string = LIBRARY_VERSION,
): string {
	return DASHBOARD_HTML_TEMPLATE.replaceAll(
		"__CRIMSON_TOKEN__",
		escapeHtml(token),
	).replaceAll("__CRIMSON_VERSION__", escapeHtml(version));
}

export interface ManagerServerOptions {
	host?: string;
	port?: number;
	profilesDir?: string;
	profiles_dir?: string;
	installDir?: string;
	install_dir?: string;
	profileManager?: ProfileManager;
	allowRemote?: boolean;
	allow_remote?: boolean;
	openBrowser?: boolean;
	open_browser?: boolean;
	token?: string;
	environ?: Record<string, string | undefined>;
	doctorFn?: (opts?: { skipFpgen?: boolean }) => Promise<DoctorReport>;
	preflightFn?: (
		proxy: any,
		opts?: {
			expectedCountry?: string | null;
			timeout?: number;
			targetOs?: string | null;
			probeStealth?: boolean;
		},
	) => Promise<any>;
}

function openExternalUrl(url: string): void {
	if (process.platform === "win32") {
		spawn("cmd", ["/c", "start", "", url], {
			detached: true,
			stdio: "ignore",
		}).unref();
	} else if (process.platform === "darwin") {
		spawn("open", [url], { detached: true, stdio: "ignore" }).unref();
	} else {
		spawn("xdg-open", [url], { detached: true, stdio: "ignore" }).unref();
	}
}

export class CrimsonManagerServer {
	readonly allowRemote: boolean;
	readonly installDir: string;
	readonly profileManager: ProfileManager;
	readonly token: string;
	readonly environ: Record<string, string | undefined>;
	private readonly doctorFn: (opts?: {
		skipFpgen?: boolean;
	}) => Promise<DoctorReport>;
	private readonly preflightFn: (
		proxy: any,
		opts?: {
			expectedCountry?: string | null;
			timeout?: number;
			targetOs?: string | null;
			probeStealth?: boolean;
		},
	) => Promise<any>;
	private readonly server: http.Server;
	private boundHost: string;
	private boundPort: number;

	constructor(options: ManagerServerOptions = {}) {
		const requestedHost = options.host ?? "127.0.0.1";
		const allowRemote = Boolean(options.allowRemote ?? options.allow_remote);
		if (!allowRemote && !isLoopbackBind(requestedHost)) {
			throw new ValueError(
				`Refusing to bind Crimson Manager to non-loopback host '${requestedHost}' without allowRemote: true.`,
			);
		}
		this.allowRemote = allowRemote;
		this.installDir = path.resolve(
			options.installDir ?? options.install_dir ?? INSTALL_DIR,
		);
		const profDir =
			options.profilesDir ??
			options.profiles_dir ??
			path.join(this.installDir, "profiles");
		this.profileManager = options.profileManager ?? new ProfileManager(profDir);
		this.token =
			typeof options.token === "string" && options.token.length >= 32
				? options.token
				: randomBytes(32).toString("hex");
		this.environ = options.environ ?? process.env;
		this.doctorFn =
			options.doctorFn ?? ((opts) => runDoctor({ skipFpgen: opts?.skipFpgen }));
		this.preflightFn =
			options.preflightFn ??
			((proxy, opts) =>
				preflightProxy(proxy, {
					expectedCountry: opts?.expectedCountry ?? undefined,
					timeout: opts?.timeout,
					probeSocks5: true,
					probeStealth: opts?.probeStealth ?? true,
					targetOs: opts?.targetOs ?? null,
				}));
		this.boundHost = requestedHost;
		this.boundPort = options.port ?? 8765;
		this.server = http.createServer((req, res) => {
			void this.handleRequest(req, res);
		});
	}

	get host(): string {
		return this.boundHost;
	}

	get port(): number {
		return this.boundPort;
	}

	get url(): string {
		const h =
			this.boundHost.includes(":") && !this.boundHost.startsWith("[")
				? `[${this.boundHost}]`
				: this.boundHost;
		return `http://${h}:${this.boundPort}`;
	}

	async listen(): Promise<this> {
		await new Promise<void>((resolve, reject) => {
			const onError = (err: Error) => {
				this.server.off("listening", onListening);
				reject(err);
			};
			const onListening = () => {
				this.server.off("error", onError);
				const addr = this.server.address() as AddressInfo | null;
				if (addr) {
					this.boundHost = addr.address;
					this.boundPort = addr.port;
				}
				resolve();
			};
			this.server.once("error", onError);
			this.server.once("listening", onListening);
			this.server.listen(this.boundPort, this.boundHost);
		});
		return this;
	}

	async close(): Promise<void> {
		if (!this.server.listening) return;
		this.server.closeAllConnections?.();
		await new Promise<void>((resolve) => {
			this.server.close(() => resolve());
		});
	}

	private sendBytes(
		res: http.ServerResponse,
		status: number,
		body: Buffer,
		contentType: string,
		extraHeaders: Record<string, string> = {},
	): void {
		res.writeHead(status, {
			"Content-Type": contentType,
			"Content-Length": String(body.length),
			"Cache-Control": "no-store",
			"Referrer-Policy": "no-referrer",
			"X-Content-Type-Options": "nosniff",
			"X-Frame-Options": "DENY",
			...extraHeaders,
		});
		res.end(body);
	}

	private sendJson(
		res: http.ServerResponse,
		status: number,
		payload: Record<string, unknown>,
	): void {
		this.sendBytes(
			res,
			status,
			Buffer.from(JSON.stringify(payload, null, 2), "utf8"),
			"application/json; charset=utf-8",
		);
	}

	private checkHostAndOrigin(req: http.IncomingMessage): string | null {
		if (!this.allowRemote) {
			const hostHdr = String(req.headers.host ?? "");
			const hostname = extractHostname(hostHdr);
			if (hostname && !isLoopbackBind(hostname)) {
				return `Rejected non-loopback Host header: ${hostname}`;
			}
			const origin = String(req.headers.origin ?? "").trim();
			if (origin) {
				try {
					const originHost = extractHostname(new URL(origin).host);
					if (!isLoopbackBind(originHost)) {
						return `Rejected cross-origin request from ${origin}`;
					}
				} catch {
					return `Rejected malformed Origin header: ${origin}`;
				}
			}
		}
		return null;
	}

	private verifyApiAuth(
		req: http.IncomingMessage,
		res: http.ServerResponse,
	): boolean {
		const hostErr = this.checkHostAndOrigin(req);
		if (hostErr) {
			this.sendJson(res, 403, { ok: false, error: hostErr });
			return false;
		}
		const provided = String(req.headers["x-crimson-token"] ?? "").trim();
		const expectedBuf = Buffer.from(this.token, "utf8");
		const providedBuf = Buffer.from(provided, "utf8");
		if (
			providedBuf.length !== expectedBuf.length ||
			!timingSafeEqual(providedBuf, expectedBuf)
		) {
			this.sendJson(res, 403, {
				ok: false,
				error: "Missing or invalid X-Crimson-Token header",
			});
			return false;
		}
		return true;
	}

	private async readJsonBody(
		req: http.IncomingMessage,
		res: http.ServerResponse,
	): Promise<Record<string, any> | null> {
		const rawLen = req.headers["content-length"];
		if (rawLen !== undefined) {
			const headerVal = Array.isArray(rawLen) ? rawLen[0] : rawLen;
			if (!/^\d+$/.test(headerVal.trim())) {
				this.sendJson(res, 400, {
					ok: false,
					error: "Invalid Content-Length",
				});
				req.destroy();
				return null;
			}
			const declared = Number(headerVal.trim());
			if (!Number.isSafeInteger(declared) || declared < 0) {
				this.sendJson(res, 400, {
					ok: false,
					error: "Invalid Content-Length",
				});
				req.destroy();
				return null;
			}
			if (declared > MAX_REQUEST_BODY_BYTES) {
				this.sendJson(res, 413, {
					ok: false,
					error: `Request body exceeds ${MAX_REQUEST_BODY_BYTES} bytes`,
				});
				req.destroy();
				return null;
			}
		}
		const chunks: Buffer[] = [];
		let total = 0;
		for await (const chunk of req) {
			const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
			total += buf.length;
			if (total > MAX_REQUEST_BODY_BYTES) {
				this.sendJson(res, 413, {
					ok: false,
					error: `Request body exceeds ${MAX_REQUEST_BODY_BYTES} bytes`,
				});
				req.destroy();
				return null;
			}
			chunks.push(buf);
		}
		if (total === 0) return {};
		let parsed: unknown;
		try {
			parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
		} catch (error) {
			this.sendJson(res, 400, {
				ok: false,
				error: `Invalid JSON body: ${error instanceof Error ? error.message : String(error)}`,
			});
			return null;
		}
		if (!isPlainObject(parsed)) {
			this.sendJson(res, 400, {
				ok: false,
				error: "JSON body must be an object",
			});
			return null;
		}
		return stripDangerousKeys(parsed);
	}

	private async handleRequest(
		req: http.IncomingMessage,
		res: http.ServerResponse,
	): Promise<void> {
		const method = (req.method ?? "GET").toUpperCase();
		let parsedUrl: URL;
		try {
			parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
		} catch {
			this.sendJson(res, 400, { ok: false, error: "Malformed request URL" });
			return;
		}
		const route = parsedUrl.pathname;

		if (method === "GET" && (route === "/" || route === "/index.html")) {
			const hostErr = this.checkHostAndOrigin(req);
			if (hostErr) {
				this.sendJson(res, 403, { ok: false, error: hostErr });
				return;
			}
			this.sendBytes(
				res,
				200,
				Buffer.from(renderManagerHtml(this.token, LIBRARY_VERSION), "utf8"),
				"text/html; charset=utf-8",
				{
					"Content-Security-Policy":
						"default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'",
				},
			);
			return;
		}

		if (!route.startsWith("/api/")) {
			this.sendJson(res, 404, { ok: false, error: `Unknown route: ${route}` });
			return;
		}

		if (!this.verifyApiAuth(req, res)) return;

		try {
			if (method === "GET") {
				if (route === "/api/status") {
					const profiles = this.profileManager.list();
					const license = licenseStatus({
						installDir: this.installDir,
						env: this.environ,
					});
					this.sendJson(res, 200, {
						ok: true,
						version: LIBRARY_VERSION,
						profiles_dir: this.profileManager.profilesDir,
						profile_count: profiles.length,
						license,
					});
					return;
				}
				if (route === "/api/license") {
					const license = licenseStatus({
						installDir: this.installDir,
						env: this.environ,
					});
					this.sendJson(res, 200, { ok: true, license });
					return;
				}
				if (route === "/api/doctor") {
					const skipRaw = (parsedUrl.searchParams.get("skip_fpgen") ?? "1")
						.trim()
						.toLowerCase();
					const skipFpgen =
						skipRaw === "1" || skipRaw === "true" || skipRaw === "yes";
					const report = await this.doctorFn({ skipFpgen });
					this.sendJson(res, 200, { ok: true, report });
					return;
				}
				if (route === "/api/profiles") {
					const tag = parsedUrl.searchParams.get("tag") ?? undefined;
					const search = parsedUrl.searchParams.get("search") ?? undefined;
					const profiles = this.profileManager.list({ tag, search });
					this.sendJson(res, 200, {
						ok: true,
						profiles: profiles.map((p) => serializeProfileSummary(p)),
					});
					return;
				}
				if (route.startsWith("/api/profiles/")) {
					const tail = route.slice("/api/profiles/".length);
					if (tail.endsWith("/export")) {
						const rawId = parseProfileRouteId(tail.slice(0, -"/export".length));
						const passphrase =
							parsedUrl.searchParams.get("passphrase") ?? undefined;
						const bundle = this.profileManager.buildPortableBundle(rawId, {
							passphrase,
						});
						this.sendJson(res, 200, { ok: true, bundle });
						return;
					}
					const rawId = parseProfileRouteId(tail);
					const profile = this.profileManager.get(rawId);
					if (!profile) {
						this.sendJson(res, 404, {
							ok: false,
							error: `Profile '${rawId}' not found`,
						});
						return;
					}
					this.sendJson(res, 200, {
						ok: true,
						profile: serializeProfileSummary(profile),
					});
					return;
				}
			}

			if (method === "POST") {
				const body = await this.readJsonBody(req, res);
				if (!body) return;

				if (route === "/api/license/activate") {
					const value = String(body.value ?? body.key_or_lease ?? "").trim();
					const activation = await activateLicense(value, {
						licenseUrl: body.license_url ?? body.licenseUrl,
						pubkeyHex: body.pubkey ?? body.pubkeyHex,
						installDir: this.installDir,
						env: this.environ,
					});
					const license = licenseStatus({
						installDir: this.installDir,
						env: this.environ,
					});
					this.sendJson(res, 200, { ok: true, activation, license });
					return;
				}
				if (route === "/api/proxy/preflight") {
					if (!body.proxy) {
						this.sendJson(res, 400, {
							ok: false,
							error: "Missing required field: proxy",
						});
						return;
					}
					const rawTimeout = body.timeout_sec;
					let timeoutSec = 8;
					if (rawTimeout !== undefined && rawTimeout !== null) {
						if (
							typeof rawTimeout === "boolean" ||
							(typeof rawTimeout !== "number" &&
								(typeof rawTimeout !== "string" || !rawTimeout.trim()))
						) {
							this.sendJson(res, 400, {
								ok: false,
								error: `timeout_sec must be between 0 and ${MAX_PREFLIGHT_TIMEOUT_SEC}`,
							});
							return;
						}
						timeoutSec = Number(rawTimeout);
					}
					if (
						!Number.isFinite(timeoutSec) ||
						timeoutSec <= 0 ||
						timeoutSec > MAX_PREFLIGHT_TIMEOUT_SEC
					) {
						this.sendJson(res, 400, {
							ok: false,
							error: `timeout_sec must be between 0 and ${MAX_PREFLIGHT_TIMEOUT_SEC}`,
						});
						return;
					}
					const rawProbeStealth =
						"probe_stealth" in body ? body.probe_stealth : body.probeStealth;
					const probeStealth =
						rawProbeStealth === undefined ? true : Boolean(rawProbeStealth);
					const result = await this.preflightFn(body.proxy, {
						expectedCountry: body.expected_country ?? body.expectedCountry,
						timeout: timeoutSec,
						targetOs: body.target_os ?? body.targetOs ?? null,
						probeStealth,
					});
					this.sendJson(res, 200, { ok: true, result });
					return;
				}
				if (route === "/api/profiles") {
					if (
						body.tags !== undefined &&
						body.tags !== null &&
						(!Array.isArray(body.tags) ||
							body.tags.some((t: unknown) => typeof t !== "string"))
					) {
						this.sendJson(res, 400, {
							ok: false,
							error: "tags must be an array of strings",
						});
						return;
					}
					const profileId = String(body.profile_id ?? body.name ?? "").trim();
					const created = await this.profileManager.create(profileId, {
						os: body.os || null,
						webglConfig:
							body.webgl_config ?? body.webglConfig ?? body.gpu ?? null,
						networkProfile: body.network_profile ?? body.networkProfile ?? null,
						locale: body.locale ?? null,
						proxy: body.proxy ?? null,
						tags: body.tags ?? [],
						notes: String(body.notes ?? ""),
						overwrite: Boolean(body.overwrite),
					});
					this.sendJson(res, 201, {
						ok: true,
						profile: serializeProfileSummary(created),
					});
					return;
				}
				if (route === "/api/profiles/import") {
					if (!isPlainObject(body.bundle)) {
						this.sendJson(res, 400, {
							ok: false,
							error: "Import requires a JSON bundle object",
						});
						return;
					}
					const imported = this.profileManager.importArchive(body.bundle, {
						profileId: body.profile_id ?? body.name ?? null,
						overwrite: Boolean(body.overwrite),
						passphrase: body.passphrase ?? undefined,
					});
					this.sendJson(res, 201, {
						ok: true,
						profile: serializeProfileSummary(imported),
					});
					return;
				}
			}

			if (
				(method === "PATCH" || method === "PUT") &&
				route.startsWith("/api/profiles/")
			) {
				const rawId = parseProfileRouteId(route.slice("/api/profiles/".length));
				const body = await this.readJsonBody(req, res);
				if (!body) return;
				if (
					"tags" in body &&
					body.tags !== undefined &&
					body.tags !== null &&
					(!Array.isArray(body.tags) ||
						body.tags.some((t: unknown) => typeof t !== "string"))
				) {
					this.sendJson(res, 400, {
						ok: false,
						error: "tags must be an array of strings",
					});
					return;
				}
				const changes: Record<string, any> = {};
				for (const field of [
					"proxy",
					"webgl_config",
					"webglConfig",
					"network_profile",
					"networkProfile",
					"tags",
					"notes",
					"locale",
				]) {
					if (field in body) changes[field] = body[field];
				}
				const updated = this.profileManager.update(rawId, changes);
				this.sendJson(res, 200, {
					ok: true,
					profile: serializeProfileSummary(updated),
				});
				return;
			}

			if (method === "DELETE" && route.startsWith("/api/profiles/")) {
				const rawId = parseProfileRouteId(route.slice("/api/profiles/".length));
				const forceRaw = (parsedUrl.searchParams.get("force") ?? "0")
					.trim()
					.toLowerCase();
				const force =
					forceRaw === "1" || forceRaw === "true" || forceRaw === "yes";
				const deleted = this.profileManager.delete(rawId, { force });
				if (!deleted) {
					this.sendJson(res, 404, {
						ok: false,
						error: `Profile '${rawId}' not found`,
					});
					return;
				}
				this.sendJson(res, 200, {
					ok: true,
					deleted: true,
					profile_id: rawId,
				});
				return;
			}

			this.sendJson(res, 404, {
				ok: false,
				error: `Unknown API endpoint: ${method} ${route}`,
			});
		} catch (error) {
			if (error instanceof FileNotFoundError) {
				this.sendJson(res, 404, { ok: false, error: error.message });
			} else if (error instanceof ProfileLockedError) {
				this.sendJson(res, 409, { ok: false, error: error.message });
			} else if (error instanceof LicenseError) {
				this.sendJson(res, 400, {
					ok: false,
					error: error.message,
					code: error.code,
				});
			} else if (error instanceof ValueError) {
				this.sendJson(res, 400, { ok: false, error: error.message });
			} else if (
				error instanceof Error &&
				error.message.includes("already exists")
			) {
				this.sendJson(res, 409, { ok: false, error: error.message });
			} else {
				this.sendJson(res, 500, {
					ok: false,
					error: error instanceof Error ? error.message : String(error),
				});
			}
		}
	}
}

export async function startManagerServer(
	options: ManagerServerOptions = {},
): Promise<CrimsonManagerServer> {
	const server = new CrimsonManagerServer(options);
	await server.listen();
	if (options.openBrowser ?? options.open_browser) {
		openExternalUrl(server.url);
	}
	return server;
}

export const start_manager_server = startManagerServer;
