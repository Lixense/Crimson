"""Tests for Crimson's Enterprise & Customer-Support SDK Suite:
1. Redacted Customer-Support Diagnostic Bundle (`support_bundle` + `crimson doctor --support-bundle`)
2. Replayable Hardware Persona Snapshot (`export_identity` & `import_identity`)
3. Encrypted Portable Session State with `NewContext` `localStorage` Hydration (`export_session` / `import_session` + Async)
4. Pre-Flight Proxy & 4G Health Inspector (`preflight_proxy`)
"""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional
import warnings

from click.testing import CliRunner
import pytest

import crimson
import crimsonbrowser
from crimson import (
    ENCRYPTED_SESSION_FORMAT,
    IDENTITY_SNAPSHOT_FORMAT,
    SESSION_STATE_FORMAT,
    AsyncNewContext,
    DefaultAddons,
    NewContext,
    ProxyPreflightResult,
    __main__ as cli_mod,
    async_export_session,
    async_import_session,
    build_storage_hydration_script,
    decrypt_session_state,
    doctor,
    encrypt_session_state,
    export_identity,
    export_session,
    format_support_bundle,
    import_identity,
    import_session,
    launch_options,
    licensing,
    preflight_proxy,
    recommend_network_profile,
    support_bundle,
    sync_api,
    upgrade_proxy_scheme,
    utils,
)


@pytest.fixture(autouse=True)
def linux_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(utils, 'OS_NAME', 'lin')


def _make_signed_lease(
    *,
    tier: str = 'enterprise',
    seats: int = 25,
    iat: float = 1_700_000_000.0,
    exp: float = 1_700_003_600.0,
    grace: int = 300,
    sub: str = 'cus_secret_enterprise_99',
) -> tuple[str, str, Dict[str, Any]]:
    seed, pub = licensing.ed25519_generate_keypair()
    payload = {
        'v': 1,
        'sub': sub,
        'tier': tier,
        'seats': seats,
        'iat': int(iat),
        'exp': int(exp),
        'grace': grace,
        'nonce': 'a1' * 32,
        'sealed_key': 'b2' * 32,
        'machine': licensing.machine_fingerprint(),
    }
    payload_bytes = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    sig = licensing.ed25519_sign(seed, payload_bytes)
    lease = f'{licensing.b64url_encode(payload_bytes)}.{licensing.b64url_encode(sig)}'
    return lease, pub.hex(), payload


# ---------------------------------------------------------------------------
# 0. Public SDK Exports & crimsonbrowser Parity
# ---------------------------------------------------------------------------


def test_public_exports_in_crimson_and_crimsonbrowser() -> None:
    expected = (
        'support_bundle',
        'format_support_bundle',
        'print_support_bundle',
        'redact_support_text',
        'redact_support_data',
        'export_identity',
        'import_identity',
        'export_session',
        'async_export_session',
        'import_session',
        'async_import_session',
        'encrypt_session_state',
        'decrypt_session_state',
        'build_storage_hydration_script',
        'preflight_proxy',
        'ProxyPreflightResult',
        'recommend_network_profile',
        'redact_proxy_url',
        'upgrade_proxy_scheme',
        'upgradeProxyScheme',
        'IDENTITY_SNAPSHOT_FORMAT',
        'SESSION_STATE_FORMAT',
        'ENCRYPTED_SESSION_FORMAT',
    )
    for name in expected:
        assert name in crimson.__all__, f'{name} missing from crimson.__all__'
        assert name in crimsonbrowser.__all__, f'{name} missing from crimsonbrowser.__all__'
        assert getattr(crimson, name) is getattr(crimsonbrowser, name)


# ---------------------------------------------------------------------------
# 1. Redacted Customer-Support Diagnostic Bundle + CLI
# ---------------------------------------------------------------------------


def test_support_bundle_collects_diagnostics_and_strictly_redacts_all_secrets(
    options: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now_ts = 1_700_001_800.0
    raw_lease, pubkey_hex, lease_payload = _make_signed_lease(
        tier='enterprise',
        seats=50,
        iat=1_700_000_000.0,
        exp=1_700_003_600.0,
        grace=600,
        sub='cus_topsecret_org_id',
    )
    secret_license_key = 'crm_live_super_secret_key_987654321'
    secret_proxy_user = 'corp_proxy_user_42'
    secret_proxy_pass = 'corp_proxy_pass_hunter2'
    proxy_url = f'socks5://{secret_proxy_user}:{secret_proxy_pass}@198.51.100.50:1080'

    launch = options(
        os='windows',
        license_key=secret_license_key,
        lease=raw_lease,
        seal_config=True,
        proxy=proxy_url,
        i_know_what_im_doing=True,
    )
    sealed_chunk_val = launch['env']['CRIMSON_CONFIG_SEALED_1']
    assert len(sealed_chunk_val) > 32

    fake_home = tmp_path / 'Users' / 'secret_alice_home'
    fake_home.mkdir(parents=True)
    monkeypatch.setenv('CRIMSON_LICENSE_KEY', secret_license_key)
    monkeypatch.setenv('CRIMSON_LEASE', raw_lease)
    monkeypatch.setenv('CRIMSON_LICENSE_PUBKEY', pubkey_hex)

    fake_preflight = preflight_proxy(
        proxy_url,
        probe_fn=lambda _p, _t: '198.51.100.50',
    )

    bundle = support_bundle(
        executable_path=launch['executable_path'],
        proxy=fake_preflight,
        launch_options=launch,
        env={
            **launch['env'],
            'CRIMSON_LICENSE_PUBKEY': pubkey_hex,
            'HOME': str(fake_home),
            'USER': 'secret_alice_home',
            'CUSTOM_NOTE_PATH': '/home/secret_linux_bob/.cache/crimson',
        },
        skip_fpgen=False,
        now=now_ts,
    )

    assert bundle['format'] == 'crimson-support-bundle-v1'
    assert bundle['schema_version'] == 1
    assert bundle['ok'] is True
    assert bundle['sdk']['package'] == 'crimsonbrowser'
    assert bundle['sdk']['runtime'] == 'python'
    assert 'os' in bundle['platform'] and 'arch' in bundle['platform']
    assert bundle['browser']['installed'] is True
    assert 'ready' in bundle['widevine']
    assert bundle['lease']['configured'] is True
    assert bundle['lease']['status'] == 'active'
    assert bundle['lease']['tier'] == 'enterprise'
    assert bundle['lease']['seats'] == 50
    assert bundle['lease']['ttl_remaining_sec'] == 1800
    assert bundle['lease']['signature_verified'] is True
    assert bundle['lease']['sealed_config_present'] is True
    assert bundle['lease']['sealed_chunks_count'] >= 1
    assert bundle['proxy_preflight']['ok'] is True
    assert bundle['proxy_preflight']['exit_ip'] == '198.51.100.50'
    assert bundle['coherence']['status'] == 'ok'

    serialized = json.dumps(bundle) + '\n' + format_support_bundle(bundle)
    forbidden_substrings = [
        secret_license_key,
        secret_license_key[:8],
        raw_lease,
        lease_payload['sealed_key'],
        lease_payload['nonce'],
        lease_payload['sub'],
        sealed_chunk_val,
        secret_proxy_user,
        secret_proxy_pass,
        'secret_alice_home',
    ]
    for secret in forbidden_substrings:
        assert secret not in serialized, f'Secret leaked into support bundle: {secret!r}'

    # Also verify home path redaction helper on Windows, macOS, and Linux paths.
    redacted_paths = doctor.redact_support_data(
        {
            'win': r'C:\Users\jdoe\AppData\Local\crimson\crimson.exe',
            'mac': '/Users/jdoe/Library/Caches/crimson/Crimson.app',
            'lin': '/home/jdoe/.local/share/crimson/crimson',
            'url': 'http://myuser:mypass@203.0.113.1:8080/status',
        }
    )
    assert 'jdoe' not in json.dumps(redacted_paths)
    assert 'myuser' not in json.dumps(redacted_paths)
    assert 'mypass' not in json.dumps(redacted_paths)


def test_support_bundle_detects_grace_and_expired_leases(monkeypatch: pytest.MonkeyPatch) -> None:
    raw_lease, pubkey_hex, _ = _make_signed_lease(
        iat=1_700_000_000.0,
        exp=1_700_001_000.0,
        grace=300,
    )
    env = {
        'CRIMSON_LEASE': raw_lease,
        'CRIMSON_LICENSE_PUBKEY': pubkey_hex,
    }

    grace_bundle = support_bundle(env=env, skip_fpgen=True, now=1_700_001_120.0)
    assert grace_bundle['lease']['status'] == 'grace'
    assert grace_bundle['lease']['in_grace'] is True
    assert grace_bundle['lease']['expired'] is False
    assert grace_bundle['lease']['ttl_remaining_sec'] == 0
    assert grace_bundle['lease']['grace_remaining_sec'] == 180

    expired_bundle = support_bundle(env=env, skip_fpgen=True, now=1_700_001_500.0)
    assert expired_bundle['lease']['status'] == 'expired'
    assert expired_bundle['lease']['expired'] is True
    assert expired_bundle['ok'] is False


def test_cli_doctor_support_bundle_and_json(bundle: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret_key = 'crm_cli_secret_token_abcdef123456'
    monkeypatch.setenv('CRIMSON_LICENSE_KEY', secret_key)

    runner = CliRunner()
    res1 = runner.invoke(cli_mod.cli, ['doctor', '--support-bundle', '--executable-path', str(bundle)])
    assert res1.exit_code == 0, res1.output
    parsed1 = json.loads(res1.output)
    assert parsed1['format'] == 'crimson-support-bundle-v1'
    assert parsed1['lease']['license_key_configured'] is True
    assert secret_key not in res1.output

    res2 = runner.invoke(
        cli_mod.cli,
        ['doctor', '--support-bundle', '--json', '--executable-path', str(bundle)],
    )
    assert res2.exit_code == 0, res2.output
    parsed2 = json.loads(res2.output)
    assert parsed2['sdk']['package'] == 'crimsonbrowser'
    assert secret_key not in res2.output


# ---------------------------------------------------------------------------
# 2. Replayable Hardware Persona Snapshot (export_identity & import_identity)
# ---------------------------------------------------------------------------


def test_export_and_import_identity_replays_rotated_persona_across_restarts_and_contexts(
    options: Any,
    bundle: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from camoucore.locales import Geolocation, Locale

    ip_seq = iter(['198.51.100.11', '203.0.113.99'])
    geo_seq = iter(
        [
            Geolocation(locale=Locale(language='en', region='US'), longitude=-74.0, latitude=40.7, timezone='America/New_York'),
            Geolocation(locale=Locale(language='de', region='DE'), longitude=13.4, latitude=52.5, timezone='Europe/Berlin'),
        ]
    )
    monkeypatch.setattr(utils, 'geoip_allowed', lambda: None)
    monkeypatch.setattr(utils, 'public_ip', lambda proxy=None: next(ip_seq))
    monkeypatch.setattr(utils, 'get_geolocation', lambda ip, geoip_db=None: next(geo_seq))

    # Account #42 initial launch with rotate_identity=True + authenticated SOCKS5 proxy
    launch_1 = options(
        os='windows',
        rotate_identity=True,
        proxy='socks5://acct42:secretpw1@198.51.100.11:1080',
        geoip=True,
    )
    cfg_1 = utils.launch_config(launch_1)
    assert 'proxy:socks5Credentials' in cfg_1
    assert cfg_1['webrtc:ipv4'] == '198.51.100.11'
    assert cfg_1['timezone'] == 'America/New_York'

    snapshot = export_identity(launch_1, hmac_key='account-42-signing-secret')
    assert snapshot['format'] == IDENTITY_SNAPSHOT_FORMAT
    assert snapshot['schema_version'] == 1
    assert snapshot['os'] == 'windows'
    assert snapshot['rotate_identity'] is True
    assert len(snapshot['hmac_sha256']) == 64

    # Must be pure JSON-serializable and stripped of all ephemeral/proxy/geoip keys
    json_blob = json.dumps(snapshot)
    assert 'secretpw1' not in json_blob
    assert '198.51.100.11' not in json_blob
    assert 'America/New_York' not in json_blob
    for ephemeral in (
        'proxy:socks5Credentials',
        'webrtc:ipv4',
        'webrtc:ipv6',
        'geolocation:latitude',
        'geolocation:longitude',
        'timezone',
        'locale:intl',
        'connection.rtt',
    ):
        assert ephemeral not in snapshot['config']

    # Every hardware & farbling persona key must be captured
    pinned_keys = (
        'webGl:vendor',
        'webGl:renderer',
        'canvas:farblingToken',
        'webGl:farblingToken',
        'AudioContext:profileToken',
        'fonts:metricToken',
        'navigator.userAgent',
        'navigator.platform',
        'navigator.hardwareConcurrency',
        'userAgentData.platform',
        'screen.width',
        'screen.height',
        'window.outerWidth',
        'window.outerHeight',
        'fonts',
        'voices',
    )
    for key in pinned_keys:
        assert key in snapshot['config'], f'Expected {key} in snapshot config'
        assert snapshot['config'][key] == cfg_1[key]

    # Restart Account #42 on a completely different German proxy; hardware persona stays identical!
    restored_kwargs = import_identity(json_blob, hmac_key='account-42-signing-secret')
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        launch_2 = options(
            **restored_kwargs,
            proxy='socks5://acct42_de:secretpw2@203.0.113.99:1080',
            geoip=True,
        )
    assert not [w for w in caught if issubclass(w.category, crimson.LeakWarning)]

    cfg_2 = utils.launch_config(launch_2)
    for key in pinned_keys:
        assert cfg_2[key] == cfg_1[key], f'Mismatch on {key} across restart'
    if 'cpu:identity' in cfg_1:
        assert cfg_2['cpu:identity'] == cfg_1['cpu:identity']
    # Ephemeral network/exit fields reflect the new German proxy!
    assert cfg_2['webrtc:ipv4'] == '203.0.113.99'
    assert cfg_2['timezone'] == 'Europe/Berlin'
    assert cfg_2['proxy:socks5Credentials'] == {'203.0.113.99:1080': {'username': 'acct42_de', 'password': 'secretpw2'}}

    # Also test direct `launch_options(config=import_identity(..., as_config=True), ...)`
    cfg_only = import_identity(snapshot, hmac_key='account-42-signing-secret', as_config=True)
    launch_3 = options(os=snapshot['os'], config=cfg_only, i_know_what_im_doing=True)
    assert utils.launch_config(launch_3)['webGl:renderer'] == cfg_1['webGl:renderer']
    assert utils.launch_config(launch_3)['canvas:farblingToken'] == cfg_1['canvas:farblingToken']

    # Also test exporting from a Browser instance AND replaying into NewContext!
    cdp_sent: List[tuple[str, Any]] = []

    class _FakeCDPSession:
        def __init__(self) -> None:
            self._calls = 0

        def send(self, method: str, params: Any = None) -> Any:
            cdp_sent.append((method, params))
            if method == 'Target.getBrowserContexts':
                self._calls += 1
                return {'browserContextIds': [] if self._calls == 1 else ['ctx-42']}
            return {}

        def detach(self) -> None:
            pass

    class _FakeBrowser:
        def new_browser_cdp_session(self) -> _FakeCDPSession:
            return _FakeCDPSession()

        def new_context(self, **kw: Any) -> Dict[str, Any]:
            return {'options': kw}

    fake_browser = _FakeBrowser()
    host_launch = options(os='windows', locale='en-US', rotate_identity=True)
    utils.attach_context_defaults(fake_browser, host_launch)

    browser_snap = export_identity(fake_browser)
    assert browser_snap['os'] == 'windows'
    assert browser_snap['config']['webGl:renderer'] == utils.launch_config(host_launch)['webGl:renderer']

    NewContext(fake_browser, **import_identity(snapshot, hmac_key='account-42-signing-secret'))
    set_id_calls = [params for method, params in cdp_sent if method == 'Target.setBrowserContextIdentity']
    assert len(set_id_calls) == 1
    ctx_identity = json.loads(set_id_calls[0]['identity'])
    for tok_key in (
        'webGl:vendor',
        'webGl:renderer',
        'canvas:farblingToken',
        'webGl:farblingToken',
        'AudioContext:profileToken',
        'fonts:metricToken',
        'fonts',
        'voices',
    ):
        assert ctx_identity[tok_key] == cfg_1[tok_key]


def test_export_identity_unseals_sealed_launch_options_and_verifies_hmac(options: Any) -> None:
    raw_lease, _, _ = _make_signed_lease()
    sealed_launch = options(
        os='windows',
        rotate_identity=True,
        lease=raw_lease,
        seal_config=True,
        i_know_what_im_doing=True,
    )
    assert not any(k.startswith('CRIMSON_CONFIG_') and not k.startswith('CRIMSON_CONFIG_SEALED_') for k in sealed_launch['env'])

    snap = export_identity(sealed_launch, hmac_key=b'binary-secret-key')
    assert snap['rotate_identity'] is True
    assert len(snap['config']['webGl:farblingToken']) == 32

    # Wrong HMAC key rejected
    with pytest.raises(ValueError, match='HMAC verification failed'):
        import_identity(snap, hmac_key='wrong-key')

    # Tampered snapshot rejected
    tampered = json.loads(json.dumps(snap))
    tampered['config']['canvas:farblingToken'] = '0' * 32
    with pytest.raises(ValueError, match='HMAC verification failed'):
        import_identity(tampered, hmac_key=b'binary-secret-key')


# ---------------------------------------------------------------------------
# 3. Encrypted Portable Session State + NewContext localStorage Hydration
# ---------------------------------------------------------------------------


def test_encrypted_session_export_import_and_new_context_hydration_order(
    options: Any,
    tmp_path: Path,
) -> None:
    events: List[str] = []

    class _FakePage:
        def evaluate(self, _script: str) -> Dict[str, Any]:
            return {
                'origin': 'https://shop.example.com',
                'localStorage': [
                    {'name': 'auth_token', 'value': 'jwt_live_abc123'},
                    {'name': 'theme', 'value': 'dark'},
                ],
                'sessionStorage': [
                    {'name': 'checkout_step', 'value': 'shipping'},
                ],
            }

    class _SourceContext:
        pages = [_FakePage()]

        def storage_state(self) -> Dict[str, Any]:
            return {
                'cookies': [
                    {
                        'name': 'sid',
                        'value': 'cookie_secret_xyz',
                        'domain': '.example.com',
                        'path': '/',
                        'httpOnly': True,
                        'secure': True,
                        'sameSite': 'Lax',
                    }
                ],
                'origins': [
                    {
                        'origin': 'https://sso.example.com',
                        'localStorage': [{'name': 'sso_remember', 'value': 'true'}],
                    }
                ],
            }

    session_file = tmp_path / 'acct42.session.enc.json'
    encrypted = export_session(
        _SourceContext(),
        passphrase='correct-horse-battery-staple',
        path=session_file,
    )
    assert encrypted['format'] == ENCRYPTED_SESSION_FORMAT
    assert encrypted['encrypted'] is True
    assert session_file.is_file()

    raw_disk = session_file.read_text(encoding='utf-8')
    assert 'jwt_live_abc123' not in raw_disk
    assert 'cookie_secret_xyz' not in raw_disk
    assert 'sso_remember' not in raw_disk

    # Missing or wrong passphrase fails cleanly
    with pytest.raises(ValueError, match='encrypted'):
        import_session(object(), session_file)
    with pytest.raises(ValueError, match='invalid passphrase or tampered'):
        import_session(object(), session_file, passphrase='wrong-password')

    # Tampered ciphertext fails GCM tag verification
    tampered = dict(encrypted)
    tampered['ciphertext'] = tampered['ciphertext'][:-4] + ('AAAA' if not tampered['ciphertext'].endswith('AAAA') else 'BBBB')
    with pytest.raises(ValueError, match='invalid passphrase or tampered'):
        decrypt_session_state(tampered, 'correct-horse-battery-staple')

    # Verify NewContext + import_session runs add_cookies & add_init_script AFTER Target.setBrowserContextIdentity!
    added_cookies: List[Dict[str, Any]] = []
    init_scripts: List[str] = []

    class _HydratedContext:
        pages: List[Any] = []

        def add_cookies(self, cookies: List[Dict[str, Any]]) -> None:
            events.append('add_cookies')
            added_cookies.extend(cookies)

        def add_init_script(self, script: str) -> None:
            events.append('add_init_script')
            init_scripts.append(script)

    class _FakeCDP:
        def __init__(self) -> None:
            self._n = 0

        def send(self, method: str, _params: Any = None) -> Any:
            events.append(method)
            if method == 'Target.getBrowserContexts':
                self._n += 1
                return {'browserContextIds': [] if self._n == 1 else ['ctx-hydrated']}
            return {}

        def detach(self) -> None:
            events.append('detach')

    class _FakeBrowser:
        def new_browser_cdp_session(self) -> _FakeCDP:
            return _FakeCDP()

        def new_context(self, **_kw: Any) -> _HydratedContext:
            events.append('new_context')
            return _HydratedContext()

    fake_browser = _FakeBrowser()
    utils.attach_context_defaults(fake_browser, options(os='windows', locale='en-US'))

    ctx = NewContext(fake_browser)
    summary = import_session(ctx, session_file, passphrase='correct-horse-battery-staple')

    assert summary == {
        'cookies_imported': 1,
        'origins_imported': 2,
        'init_script_installed': True,
    }
    assert events.index('Target.setBrowserContextIdentity') < events.index('add_cookies') < events.index('add_init_script')
    assert added_cookies[0]['value'] == 'cookie_secret_xyz'
    assert len(init_scripts) == 1

    # Execute the actual generated JS init script in Node to prove per-origin hydration,
    # zero window global pollution, and non-clobbering on subsequent page navigations!
    node_harness = """
const vm = require("node:vm");
const script = process.env.HYDRATION_SCRIPT;

function makeStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    get length() { return map.size; },
    key(i) { return Array.from(map.keys())[i] ?? null; },
    getItem(k) { return map.has(k) ? map.get(k) : null; },
    setItem(k, v) { map.set(String(k), String(v)); },
    dump() { return Object.fromEntries(map); },
  };
}

function runForOrigin(origin, existingLocal = {}) {
  const ls = makeStorage(existingLocal);
  const ss = makeStorage();
  const win = { location: { origin }, localStorage: ls, sessionStorage: ss };
  const beforeKeys = Object.keys(win);
  vm.runInNewContext(script, { window: win });
  const afterKeys = Object.keys(win);
  return { local: ls.dump(), session: ss.dump(), extraGlobals: afterKeys.filter(k => !beforeKeys.includes(k)) };
}

const shop1 = runForOrigin("https://shop.example.com");
const shopAfterRefresh = runForOrigin("https://shop.example.com", { auth_token: "rotated_jwt_999" });
const sso = runForOrigin("https://sso.example.com");
const stranger = runForOrigin("https://stranger.example.org");
console.log(JSON.stringify({ shop1, shopAfterRefresh, sso, stranger }));
"""
    proc = subprocess.run(
        ['node', '-e', node_harness],
        env={**os.environ, 'HYDRATION_SCRIPT': init_scripts[0]},
        capture_output=True,
        text=True,
        check=True,
    )
    hydrated = json.loads(proc.stdout)
    assert hydrated['shop1']['local'] == {'auth_token': 'jwt_live_abc123', 'theme': 'dark'}
    assert hydrated['shop1']['session'] == {'checkout_step': 'shipping'}
    assert hydrated['shop1']['extraGlobals'] == []
    # Mutated token must NOT be clobbered on subsequent navigation!
    assert hydrated['shopAfterRefresh']['local'] == {'auth_token': 'rotated_jwt_999', 'theme': 'dark'}
    assert hydrated['sso']['local'] == {'sso_remember': 'true'}
    assert hydrated['stranger']['local'] == {}
    assert hydrated['stranger']['session'] == {}


def test_async_export_and_import_session_with_async_new_context(options: Any) -> None:
    async def run() -> None:
        class _AsyncPage:
            async def evaluate(self, _js: str) -> Dict[str, Any]:
                return {
                    'origin': 'https://portal.example.com',
                    'localStorage': [{'name': 'k1', 'value': 'v1'}],
                    'sessionStorage': [{'name': 's1', 'value': 'sv1'}],
                }

        class _AsyncSourceCtx:
            pages = [_AsyncPage()]

            async def storage_state(self) -> Dict[str, Any]:
                return {'cookies': [{'name': 'c1', 'value': 'cv1', 'domain': '.example.com', 'path': '/'}], 'origins': []}

        enc = await async_export_session(_AsyncSourceCtx(), passphrase='async-secret-passphrase')
        assert enc['encrypted'] is True

        recorded: List[str] = []

        class _AsyncTargetCtx:
            pages: List[Any] = []

            async def add_cookies(self, cookies: List[Dict[str, Any]]) -> None:
                recorded.append(f"cookies:{len(cookies)}")

            async def add_init_script(self, script: str) -> None:
                recorded.append(f"init:{'portal.example.com' in script}")

        class _AsyncCDP:
            def __init__(self) -> None:
                self._n = 0

            async def send(self, method: str, _params: Any = None) -> Any:
                recorded.append(method)
                if method == 'Target.getBrowserContexts':
                    self._n += 1
                    return {'browserContextIds': [] if self._n == 1 else ['async-ctx-1']}
                return {}

            async def detach(self) -> None:
                pass

        class _AsyncBrowser:
            async def new_browser_cdp_session(self) -> _AsyncCDP:
                return _AsyncCDP()

            async def new_context(self, **_kw: Any) -> _AsyncTargetCtx:
                return _AsyncTargetCtx()

        browser = _AsyncBrowser()
        utils.attach_context_defaults(browser, options(os='windows', locale='en-US'))

        ctx = await AsyncNewContext(browser)
        res = await async_import_session(ctx, enc, passphrase='async-secret-passphrase')
        assert res == {'cookies_imported': 1, 'origins_imported': 1, 'init_script_installed': True}
        assert recorded.index('Target.setBrowserContextIdentity') < recorded.index('cookies:1') < recorded.index('init:True')

    asyncio.run(run())


# ---------------------------------------------------------------------------
# 4. Pre-Flight Proxy & 4G Health Inspector (preflight_proxy)
# ---------------------------------------------------------------------------


def test_preflight_proxy_latency_recommendations_geoip_and_cgnat_leak(
    options: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from camoucore.locales import Geolocation, Locale

    # Cold tunnel latency (~5 RTTs) on desktop never recommends 3g/2g
    assert recommend_network_profile(80) == 'broadband'
    assert recommend_network_profile(220) == '5g'
    assert recommend_network_profile(620) == '4g'
    assert recommend_network_profile(1300) == '4g'
    assert recommend_network_profile(2200) == '4g'
    # Explicit mobile=True or cold_tunnel=False supports cellular buckets
    assert recommend_network_profile(1800, mobile=True) == '3g'
    assert recommend_network_profile(2500, mobile=True) == '2g'
    assert recommend_network_profile(320, mobile=True, cold_tunnel=False) == '3g'
    assert recommend_network_profile(600, mobile=True, cold_tunnel=False) == '2g'

    monkeypatch.setattr('crimson.support.ALLOW_GEOIP', True)
    monkeypatch.setattr(
        'crimson.support.get_geolocation',
        lambda ip, geoip_db=None: Geolocation(
            locale=Locale(language='de', region='DE'),
            longitude=13.4,
            latitude=52.5,
            timezone='Europe/Berlin',
        ),
    )

    # Simulate a ~650ms cold proxy probe (~130ms single-hop RTT -> desktop '4g') in Germany
    def slow_probe(_proxy_url: str, _timeout: float) -> str:
        time.sleep(0.40)
        return '198.51.100.77'

    res_ok = preflight_proxy(
        'socks5://mob_user:mob_secret@198.51.100.1:1080',
        expected_country='de',
        probe_fn=slow_probe,
    )
    assert isinstance(res_ok, ProxyPreflightResult)
    assert res_ok.ok is True
    assert res_ok['ok'] is True
    assert 'mob_user' not in res_ok.proxy and 'mob_secret' not in res_ok.proxy
    assert res_ok.exit_ip == '198.51.100.77'
    assert res_ok.country == 'DE'
    assert res_ok.timezone == 'Europe/Berlin'
    assert res_ok.country_match is True
    assert res_ok.network_profile == '4g'
    assert res_ok.recommended_network_profile == '4g'

    # Recommended profile feeds straight into launch_options!
    launched = options(os='windows', network_profile=res_ok.network_profile)
    assert utils.launch_config(launched)['connection.effectiveType'] == '4g'

    # Expected country mismatch -> actionable failure
    res_mismatch = preflight_proxy(
        'http://198.51.100.1:8080',
        expected_country='US',
        probe_fn=lambda _p, _t: '198.51.100.77',
    )
    assert res_mismatch.ok is False
    assert res_mismatch.error_code == 'country_mismatch'
    assert res_mismatch.country == 'DE'
    assert res_mismatch.country_match is False
    assert res_mismatch.remediation is not None

    # CGNAT (100.64.0.0/10) & RFC 1918 non-public leak detection
    for leak_ip in ('100.64.42.9', '10.12.0.5', '127.0.0.1', 'fc00::1'):
        leak_res = preflight_proxy('http://198.51.100.1:8080', probe_fn=lambda _p, _t, ip=leak_ip: ip)
        assert leak_res.ok is False
        assert leak_res.non_public_leak is True
        assert leak_res.is_public_ip is False
        assert leak_res.error_code == 'non_public_ip'


def test_preflight_proxy_real_local_http_and_socks5_diagnostics() -> None:
    # 1. Invalid proxy inputs
    bad_scheme = preflight_proxy('ftp://127.0.0.1:21')
    assert bad_scheme.ok is False and bad_scheme.error_code == 'invalid_proxy'

    # 2. Real local HTTP proxy server: 407 auth failure vs 200 OK with valid Basic auth
    class _ProxyHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            auth = self.headers.get('Proxy-Authorization', '')
            if auth != 'Basic YWxpY2U6c2VjcmV0':  # alice:secret
                self.send_response(407, 'Proxy Authentication Required')
                self.send_header('Proxy-Authenticate', 'Basic realm="proxy"')
                self.end_headers()
                return
            body = b'203.0.113.88\n'
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = HTTPServer(('127.0.0.1', 0), _ProxyHandler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        res_407 = preflight_proxy(
            f'http://alice:wrongpass@127.0.0.1:{port}',
            probe_url='http://example.com/ip',
            timeout=3.0,
        )
        assert res_407.ok is False
        assert res_407.error_code == 'auth_failed'
        assert 'wrongpass' not in json.dumps(res_407.to_dict())

        res_200 = preflight_proxy(
            f'http://alice:secret@127.0.0.1:{port}',
            probe_url='http://example.com/ip',
            timeout=3.0,
        )
        assert res_200.ok is True
        assert res_200.exit_ip == '203.0.113.88'
        assert res_200.latency_ms is not None and res_200.latency_ms >= 0
        assert 'secret' not in json.dumps(res_200.to_dict())
    finally:
        server.shutdown()
        server.server_close()

    # 3. Real local SOCKS5 server rejecting RFC 1929 credentials
    socks_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    socks_srv.bind(('127.0.0.1', 0))
    socks_srv.listen(2)
    socks_port = socks_srv.getsockname()[1]

    def _socks_reject_worker() -> None:
        try:
            conn, _ = socks_srv.accept()
            with conn:
                _ = conn.recv(64)
                conn.sendall(b'\x05\x02')  # Select username/password auth
                _ = conn.recv(128)
                conn.sendall(b'\x01\x01')  # Auth failed (status=0x01)
        except OSError:
            pass

    t_socks = threading.Thread(target=_socks_reject_worker, daemon=True)
    t_socks.start()
    try:
        res_socks_bad = preflight_proxy(
            f'socks5://user:badpw@127.0.0.1:{socks_port}',
            probe_url='http://example.com/ip',
            timeout=3.0,
        )
        assert res_socks_bad.ok is False
        assert res_socks_bad.error_code == 'auth_failed'
    finally:
        socks_srv.close()

    # 4. DNS failure & timeout classification
    res_dns = preflight_proxy(
        'http://198.51.100.1:8080',
        probe_fn=lambda _p, _t: (_ for _ in ()).throw(socket.gaierror(11001, 'getaddrinfo failed')),
    )
    assert res_dns.ok is False and res_dns.error_code == 'dns_failed'

    res_timeout = preflight_proxy(
        'http://198.51.100.1:8080',
        probe_fn=lambda _p, _t: (_ for _ in ()).throw(TimeoutError('timed out')),
    )
    assert res_timeout.ok is False and res_timeout.error_code == 'timeout'

    # 5. Dual-stack HTTP + SOCKS5 + RFC 1928 UDP ASSOCIATE detection & scheme upgrade
    assert upgrade_proxy_scheme('http://alice:p%2520s%40cret@198.51.100.10:5010') == (
        'socks5://alice:p%2520s%40cret@198.51.100.10:5010'
    )
    assert upgrade_proxy_scheme('http://alice:pw@198.51.100.10') == 'socks5://alice:pw@198.51.100.10:80'
    assert upgrade_proxy_scheme({'server': 'http://198.51.100.10:5010', 'username': 'u', 'password': 'p'}) == {
        'server': 'socks5://198.51.100.10:5010',
        'username': 'u',
        'password': 'p',
    }

    dual_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dual_srv.bind(('127.0.0.1', 0))
    dual_srv.listen(4)
    dual_port = dual_srv.getsockname()[1]

    def _dual_stack_worker() -> None:
        for _ in range(2):
            try:
                conn, _ = dual_srv.accept()
            except OSError:
                return
            with conn:
                first = conn.recv(1, socket.MSG_PEEK)
                if first == b'\x05':
                    greet = conn.recv(16)
                    assert greet == b'\x05\x02\x00\x02'
                    conn.sendall(b'\x05\x02')
                    auth = conn.recv(64)
                    # 0x01, len("alice")=5, "alice", len("s@cret")=6, "s@cret"
                    if auth != b'\x01\x05alice\x06s@cret':
                        conn.sendall(b'\x01\x01')
                        continue
                    conn.sendall(b'\x01\x00')
                    cmd = conn.recv(32)
                    assert cmd[:3] == b'\x05\x03\x00'
                    # Reply VER=5, REP=0, RSV=0, ATYP=1, 127.0.0.1, port 16680 (0x4128)
                    conn.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x41\x28')
                else:
                    req_data = conn.recv(1024).decode('latin-1', errors='replace')
                    if 'Proxy-Authorization: Basic YWxpY2U6c0BjcmV0' not in req_data:
                        conn.sendall(b'HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n')
                    else:
                        conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n198.51.100.88')

    t_dual = threading.Thread(target=_dual_stack_worker, daemon=True)
    t_dual.start()
    try:
        dual_res = preflight_proxy(
            f'http://alice:s%40cret@127.0.0.1:{dual_port}',
            probe_url='http://example.com/ip',
            probe_socks5=True,
            timeout=3.0,
        )
        assert dual_res.ok is True
        assert dual_res.scheme == 'http'
        assert dual_res.supports_socks5 is True
        assert dual_res.supports_udp is True
        assert dual_res.recommended_scheme == 'socks5'
        assert dual_res.recommended_proxy == f'socks5://[REDACTED]@127.0.0.1:{dual_port}'
        assert dual_res.estimated_rtt_ms is not None and dual_res.estimated_rtt_ms >= 50
        dumped_dual = json.dumps(dual_res.to_dict())
        assert 's@cret' not in dumped_dual and 's%40cret' not in dumped_dual and 'alice' not in dumped_dual
    finally:
        dual_srv.close()


def test_cross_language_python_typescript_hmac_and_aes_gcm_session_parity(options: Any) -> None:
    ts_dist = Path(__file__).resolve().parents[2] / 'typescript' / 'dist' / 'index.js'
    if not ts_dist.is_file():
        pytest.skip('TypeScript dist not built yet')

    launch = options(os='windows', rotate_identity=True)
    py_snap = export_identity(launch, hmac_key='shared-enterprise-hmac-key')
    py_enc = encrypt_session_state(
        {
            'schema_version': 1,
            'format': SESSION_STATE_FORMAT,
            'exported_at': '2026-12-20T00:00:00Z',
            'cookies': [{'name': 'cross_sid', 'value': 'secret_99', 'domain': '.example.com', 'path': '/'}],
            'origins': [
                {
                    'origin': 'https://cross.example.com',
                    'localStorage': [{'name': 'ls_k', 'value': 'ls_v'}],
                    'sessionStorage': [{'name': 'ss_k', 'value': 'ss_v'}],
                }
            ],
        },
        'cross-sdk-passphrase-123',
    )

    node_script = """
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.env.TS_DIST).href);
const pySnap = JSON.parse(process.env.PY_SNAP);
const pyEnc = JSON.parse(process.env.PY_ENC);

const imported = mod.importIdentity(pySnap, { hmacKey: "shared-enterprise-hmac-key" });
const decrypted = mod.decryptSessionState(pyEnc, "cross-sdk-passphrase-123");
const tsSnap = mod.exportIdentity(pySnap.config, { hmacKey: "shared-enterprise-hmac-key" });
const tsEnc = mod.encryptSessionState(decrypted, "cross-sdk-passphrase-123");
console.log(JSON.stringify({
  renderer: imported.config["webGl:renderer"],
  cookie: decrypted.cookies[0].value,
  tsSnap,
  tsEnc,
}));
"""
    proc = subprocess.run(
        ['node', '--input-type=module', '-e', node_script],
        env={
            **os.environ,
            'TS_DIST': str(ts_dist),
            'PY_SNAP': json.dumps(py_snap),
            'PY_ENC': json.dumps(py_enc),
        },
        capture_output=True,
        text=True,
        check=True,
    )
    res = json.loads(proc.stdout)
    assert res['renderer'] == py_snap['config']['webGl:renderer']
    assert res['cookie'] == 'secret_99'

    # Now verify Python imports TS's HMAC-signed snapshot and decrypts TS's AES-256-GCM envelope!
    from_ts_snap = import_identity(res['tsSnap'], hmac_key='shared-enterprise-hmac-key')
    assert from_ts_snap['config']['canvas:farblingToken'] == py_snap['config']['canvas:farblingToken']
    from_ts_session = decrypt_session_state(res['tsEnc'], 'cross-sdk-passphrase-123')
    assert from_ts_session['origins'][0]['localStorage'] == [{'name': 'ls_k', 'value': 'ls_v'}]

