"""Regression tests for SDK coherence, proxy/Selenium hygiene, archive safety,
manager server hardening, and licensing heartbeat shutdown races."""

from __future__ import annotations

import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Dict
import urllib.error
import urllib.request
import warnings
import zipfile

import pytest

from crimson import (
    CrimsonManagerServer,
    DefaultAddons,
    ProfileManager,
    build_selenium_spec,
    export_identity,
    preflight_proxy,
    start_manager_server,
    utils,
    webgl,
)
from crimson.exceptions import InvalidIP
from crimson.licensing import LeaseRefresher, LeaseResult, LicenseClient
from crimson.utils import write_chromium_prefs


def _fake_fp(os_name: str = 'windows', seed: int = 1) -> Dict[str, Any]:
    if os_name == 'linux':
        ua = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36'
        platform = 'Linux x86_64'
        renderer = f'ANGLE (AMD, AMD Radeon RX 6600 ({seed}), OpenGL 4.6)'
    elif os_name == 'macos':
        ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36'
        platform = 'MacIntel'
        renderer = f'ANGLE (Apple, ANGLE Metal Renderer: Apple M2 ({seed}), Unspecified Version)'
    else:
        ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36'
        platform = 'Win32'
        renderer = f'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 ({seed}) Direct3D11 vs_5_0 ps_5_0, D3D11)'
    return {
        'navigator': {'userAgent': ua, 'platform': platform, 'hardwareConcurrency': 8, 'maxTouchPoints': 0},
        'screen': {'width': 1920, 'height': 1080, 'availWidth': 1920, 'availHeight': 1040, 'colorDepth': 24, 'devicePixelRatio': 1},
        'gpu': {'vendor': 'Google Inc. (NVIDIA)', 'renderer': renderer},
    }


def _make_manager(tmp_path: Path) -> ProfileManager:
    counter = [0]

    def draw_fn(target_os, screen, window, webgl_config, language, cpu):
        counter[0] += 1
        return _fake_fp(target_os if isinstance(target_os, str) else 'windows', counter[0])

    return ProfileManager(tmp_path / 'profiles', fingerprint_fn=draw_fn)


def test_webgl_backend_matches_os_rejects_cross_os_renderers() -> None:
    assert webgl.backend_matches_os('ANGLE (NVIDIA, RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)', 'win') is True
    assert webgl.backend_matches_os('ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)', 'mac') is True
    assert webgl.backend_matches_os('ANGLE (Intel Inc., Intel(R) Iris(TM) Graphics 6100, OpenGL 4.1)', 'mac') is True
    assert webgl.backend_matches_os('ANGLE (NVIDIA Corporation, NVIDIA GeForce GT 750M OpenGL Engine, OpenGL 4.1)', 'mac') is True
    assert webgl.backend_matches_os('ANGLE (AMD, AMD Radeon Graphics (radeonsi renoir ACO), OpenGL 4.6)', 'lin') is True
    assert webgl.backend_matches_os('ANGLE (Intel, Mesa Intel(R) HD Graphics 620 (KBL GT2), OpenGL ES 3.2)', 'lin') is True
    assert webgl.backend_matches_os('ANGLE (NVIDIA, Vulkan 1.3.277 (NVIDIA Tesla P6), NVIDIA)', 'lin') is True

    # Cross-OS contradictions must all be rejected.
    assert webgl.backend_matches_os('ANGLE (Intel Inc., Intel(R) Iris(TM) Graphics 6100, OpenGL 4.1)', 'lin') is False
    assert webgl.backend_matches_os('ANGLE (NVIDIA Corporation, NVIDIA GeForce GT 750M OpenGL Engine, OpenGL 4.1)', 'lin') is False
    assert webgl.backend_matches_os('ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)', 'win') is False
    assert webgl.backend_matches_os('ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)', 'lin') is False
    assert webgl.backend_matches_os('ANGLE (NVIDIA, RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)', 'mac') is False
    assert webgl.backend_matches_os('ANGLE (NVIDIA, RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)', 'lin') is False
    assert webgl.backend_matches_os('ANGLE (Intel, Mesa Intel(R) Iris(R) Xe Graphics, OpenGL ES 3.2)', 'win') is False
    assert webgl.backend_matches_os('ANGLE (Intel, Mesa Intel(R) Iris(R) Xe Graphics, OpenGL ES 3.2)', 'mac') is False


def test_webgl_config_validation_and_os_gpu_coherence(options: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(utils, 'OS_NAME', 'lin')
    with pytest.raises(ValueError, match='expected a 2-tuple'):
        options(os='windows', webgl_config=('only-one',))
    with pytest.raises(ValueError, match='expected a 2-tuple'):
        options(os='windows', webgl_config=('', 'renderer'))
    with pytest.raises(ValueError, match='vendor family'):
        options(os='windows', webgl_config='apple', allow_os_mismatch=True)
    with pytest.raises(ValueError, match='vendor family'):
        options(os='linux', webgl_config='apple', allow_os_mismatch=True)

    # Real fpgen trace on macOS includes a spoofed D3D11 NVIDIA row (24x heavier
    # than the real macOS GT 750M OpenGL 4.1 row); predicate must filter by OS.
    fp = utils.draw_fingerprint('macos', None, None, None, gpu_vendor='nvidia')
    assert webgl.backend_matches_os(fp['gpu']['renderer'], 'macos') is True


def test_loopback_proxy_check_and_webrtc_ip_validation(options: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(utils, 'OS_NAME', 'lin')
    assert utils._is_loopback_proxy('http://127.0.0.1:8080') is True
    assert utils._is_loopback_proxy('socks5://[::1]:1080') is True
    assert utils._is_loopback_proxy('http://localhost:3128') is True
    assert utils._is_loopback_proxy('http://127.0.0.1.evil.com:8080') is False
    assert utils._is_loopback_proxy('http://my-localhost.example:8080') is False

    # Invalid explicit webrtc_ip must fail loudly.
    with pytest.raises(ValueError, match='valid IPv4/IPv6'):
        options(os='linux', webrtc_ip='not-an-ip')

    # Non-public auto webrtc_ip must be rejected.
    monkeypatch.setattr(utils, 'public_ip', lambda proxy=None: '100.64.10.20')
    with pytest.raises(InvalidIP):
        options(os='linux', webrtc_ip='auto')


def test_preflight_proxy_preserves_encoded_percent_and_caps_response_size() -> None:
    seen_proxy: list[str] = []
    # Single decode of 'p%2520' is 'p%20' (4 bytes), NOT 'p ' (double-decoded).
    res = preflight_proxy(
        'socks5://user:p%2520@198.51.100.5:1080',
        probe_fn=lambda proxy_url, _timeout: (seen_proxy.append(proxy_url), '198.51.100.5')[1],
    )
    assert res.ok is True
    assert 'p%2520' in seen_proxy[0]

    # Oversized proxy probe body must fail without buffering gigabytes.
    class _HugeHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            payload = b'9' * 8192
            self.send_response(200)
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = HTTPServer(('127.0.0.1', 0), _HugeHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        oversized = preflight_proxy(f'http://127.0.0.1:{port}', timeout=3.0)
        assert oversized.ok is False
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2)


def test_selenium_warns_on_http_proxy_credentials_and_keeps_stealth_flags(bundle: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(utils, 'OS_NAME', 'lin')
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        spec = build_selenium_spec(
            executable_path=bundle,
            exclude_addons=[DefaultAddons.UBO],
            os='linux',
            headless=True,
            proxy='http://alice:secret@127.0.0.1:8080',
        )
    assert any('HTTP(S) proxy credentials cannot be passed' in str(w.message) for w in caught)
    assert '--disable-blink-features=AutomationControlled' in spec.arguments
    assert 'enable-automation' in spec.exclude_switches


def test_profile_archive_security_and_coherence_guards(tmp_path: Path) -> None:
    mgr = _make_manager(tmp_path)
    base = mgr.create('win-prof', os='windows', config={'webGl:renderer': 'ANGLE (NVIDIA, RTX 3060 Direct3D11, D3D11)'})
    base_identity = export_identity(
        {
            'navigator.userAgent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/158.0.0.0 Safari/537.36',
            'navigator.platform': 'Win32',
            'userAgentData.platform': 'Windows',
            'webGl:vendor': 'Google Inc. (NVIDIA)',
            'webGl:renderer': 'ANGLE (NVIDIA, RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)',
        }
    )

    # Mismatched os vs imported identity os must fail loudly.
    with pytest.raises(ValueError, match='conflicts with imported identity'):
        mgr.create('bad-os', os='macos', identity=base_identity)

    # Tampered cross-OS GPU in config alongside imported identity must fail loudly.
    with pytest.raises(ValueError, match='violates coherence'):
        mgr.create(
            'bad-gpu',
            os='windows',
            identity=base_identity,
            config={'webGl:renderer': 'ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)'},
        )

    # Overriding webgl_config strips stale webGl:* keys from profile.config.
    lk = mgr.launch_kwargs('win-prof', webgl_config='amd')
    assert 'webGl:renderer' not in (lk.get('config') or {})

    # Duplicate entries in zip rejected.
    dup_zip = tmp_path / 'dup.zip'
    with zipfile.ZipFile(dup_zip, 'w') as zf:
        zf.writestr('profile.json', json.dumps(base.to_dict()))
        zf.writestr('user_data/a.txt', '1')
        zf.writestr('user_data/a.txt', '2')
    with pytest.raises(ValueError, match='Duplicate entry'):
        mgr.import_archive(dup_zip, profile_id='dup-test')

    # Encrypted zip entry rejected (patch flag_bits bit 0 in local & central headers
    # because zipfile.ZipFile.writestr clears flag_bits for unencrypted writes).
    enc_zip = tmp_path / 'enc.zip'
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
        zf.writestr('profile.json', json.dumps(base.to_dict()))
    raw_zip = bytearray(buf.getvalue())
    lh_pos = raw_zip.index(b'PK\x03\x04')
    cd_pos = raw_zip.index(b'PK\x01\x02')
    raw_zip[lh_pos + 6] |= 0x1
    raw_zip[cd_pos + 8] |= 0x1
    enc_zip.write_bytes(bytes(raw_zip))
    with pytest.raises(ValueError, match='Encrypted entry'):
        mgr.import_archive(enc_zip, profile_id='enc-test')

    # Windows ADS / colon path rejected.
    ads_zip = tmp_path / 'ads.zip'
    with zipfile.ZipFile(ads_zip, 'w') as zf:
        zf.writestr('profile.json', json.dumps(base.to_dict()))
        zf.writestr('user_data/file.txt:stream', 'bad')
    with pytest.raises(ValueError, match='Unsafe archive entry path'):
        mgr.import_archive(ads_zip, profile_id='ads-test')

    # Invalid identity inside .zip rejected.
    bad_id_zip = tmp_path / 'bad-id.zip'
    bad_meta = base.to_dict()
    bad_meta['identity'] = {'format': 'wrong-format', 'os': 'windows', 'config': {'a': 1}}
    with zipfile.ZipFile(bad_id_zip, 'w') as zf:
        zf.writestr('profile.json', json.dumps(bad_meta))
    with pytest.raises(ValueError):
        mgr.import_archive(bad_id_zip, profile_id='bad-id-test')

    # Compression ratio zip-bomb rejected (> 1 MiB, > 100x ratio).
    bomb_zip = tmp_path / 'bomb.zip'
    with zipfile.ZipFile(bomb_zip, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr('profile.json', json.dumps(base.to_dict()))
        zf.writestr('user_data/bomb.bin', b'\x00' * (2 * 1024 * 1024))
    with pytest.raises(ValueError, match='compression ratio'):
        mgr.import_archive(bomb_zip, profile_id='bomb-test')


def test_manager_server_security_hardening(tmp_path: Path) -> None:
    mgr = _make_manager(tmp_path)
    with start_manager_server(
        host='127.0.0.1',
        port=0,
        install_dir=tmp_path / 'install',
        profile_manager=mgr,
    ) as srv:
        # 1. DNS-rebinding bypass '127.evil.com' must be rejected with 403.
        conn = http.client.HTTPConnection(srv.host, srv.port, timeout=5)
        conn.request('GET', '/api/status', headers={'Host': '127.evil.com', 'X-Crimson-Token': srv.token})
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 403
        assert resp.getheader('Referrer-Policy') == 'no-referrer'
        assert resp.getheader('Cache-Control') == 'no-store'
        conn.close()

        # 2. Malformed Origin header rejected with 403, not 500.
        conn = http.client.HTTPConnection(srv.host, srv.port, timeout=5)
        conn.request(
            'GET',
            '/api/status',
            headers={'Origin': 'http://[bad-origin', 'X-Crimson-Token': srv.token},
        )
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 403
        conn.close()

        # 3. Strict path validation rejects nested/encoded-slash/double-slash profile IDs.
        for bad_path in ('/api/profiles/a%2Fb', '/api/profiles//foo', '/api/profiles/a/b'):
            conn = http.client.HTTPConnection(srv.host, srv.port, timeout=5)
            conn.request('GET', bad_path, headers={'X-Crimson-Token': srv.token})
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 400, f'Expected 400 for {bad_path}, got {resp.status}'
            conn.close()

        # 4. Chunked transfer-encoding works for valid JSON create.
        body_bytes = json.dumps({'profile_id': 'chunked-ok', 'os': 'windows', 'tags': ['t1']}).encode('utf-8')
        chunked_payload = f'{len(body_bytes):x}\r\n'.encode('ascii') + body_bytes + b'\r\n0\r\n\r\n'
        conn = http.client.HTTPConnection(srv.host, srv.port, timeout=5)
        conn.request(
            'POST',
            '/api/profiles',
            body=chunked_payload,
            headers={
                'X-Crimson-Token': srv.token,
                'Transfer-Encoding': 'chunked',
                'Content-Type': 'application/json',
            },
        )
        resp = conn.getresponse()
        data = json.loads(resp.read().decode('utf-8'))
        assert resp.status == 201
        assert data['profile']['profile_id'] == 'chunked-ok'
        conn.close()

        # 5. String tags and invalid timeout_sec rejected with 400.
        for path, payload in (
            ('/api/profiles', {'profile_id': 'bad-tags', 'tags': 'abc'}),
            ('/api/proxy/preflight', {'proxy': 'http://127.0.0.1:8080', 'timeout_sec': -5}),
            ('/api/proxy/preflight', {'proxy': 'http://127.0.0.1:8080', 'timeout_sec': 9999}),
            ('/api/proxy/preflight', {'proxy': 'http://127.0.0.1:8080', 'timeout_sec': True}),
        ):
            req = urllib.request.Request(
                f'{srv.url}{path}',
                data=json.dumps(payload).encode('utf-8'),
                headers={'X-Crimson-Token': srv.token, 'Content-Type': 'application/json'},
                method='POST',
            )
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                urllib.request.urlopen(req, timeout=5)
            assert exc_info.value.code == 400


def test_lease_refresher_does_not_recreate_lease_file_after_stop(tmp_path: Path) -> None:
    lease_file = tmp_path / 'temp.lease'
    entered = threading.Event()
    proceed = threading.Event()

    class _SlowClient(LicenseClient):
        def __init__(self) -> None:
            super().__init__(license_url='https://license.invalid', license_key='test-key')

        def acquire_lease(self, session_id=None, machine=None) -> LeaseResult:
            entered.set()
            proceed.wait(timeout=3)
            return LeaseResult(
                lease='payload.sig',
                session_id='sess-1',
                payload={
                    'sub': 'sub-1',
                    'tier': 'pro',
                    'seats': 1,
                    'iat': int(time.time()),
                    'exp': int(time.time()) + 3600,
                    'grace': 300,
                    'nonce': '00' * 32,
                    'sealed_key': '11' * 32,
                },
                refresh_after_sec=60,
            )

    refresher = LeaseRefresher(_SlowClient(), lease_file)
    refresher._stop_event.clear()

    errors: list[BaseException] = []

    def _run() -> None:
        try:
            refresher.refresh_once()
        except BaseException as exc:
            errors.append(exc)

    t = threading.Thread(target=_run)
    t.start()
    assert entered.wait(timeout=2)
    refresher.stop(timeout=0.05)
    proceed.set()
    t.join(timeout=2)
    assert not errors
    assert not lease_file.exists()
