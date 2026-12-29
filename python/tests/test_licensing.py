"""Tests for Crimson network license leases, Ed25519 verification,
AES-256-GCM sealed-config transport, LeaseRefresher, and launch_options wiring.
"""

from __future__ import annotations

import json
import asyncio
import os
import subprocess
import time
from pathlib import Path
from typing import Any, Dict

import pytest

import crimson
import crimson.utils as crimson_utils
from crimson import (
    LeaseRefresher,
    LeaseResult,
    LicenseClient,
    LicenseError,
    SeatLimitError,
    acquire_lease,
    launch_options,
    machine_fingerprint,
    seal_config_chunks,
    unseal_config_chunks,
    verify_lease_locally,
)
from crimson.licensing import (
    b64url_decode,
    b64url_encode,
    derive_seal_iv,
    derive_seal_key,
    ed25519_generate_keypair,
    ed25519_sign,
    ed25519_verify,
    parse_lease,
    write_lease_file_atomic,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
KEYGEN_SCRIPT = REPO_ROOT / 'server' / 'license-worker' / 'scripts' / 'keygen.mjs'


def _make_signed_lease(
    seed: bytes,
    *,
    sub: str = 'acct_test',
    tier: str = 'pro',
    iat: int | None = None,
    exp: int | None = None,
    grace: int = 900,
    seats: int = 5,
    machine: str = '',
    nonce: str | None = None,
    sealed_key: str | None = None,
) -> tuple[str, Dict[str, Any]]:
    now = int(time.time())
    payload = {
        'v': 1,
        'sub': sub,
        'tier': tier,
        'iat': now if iat is None else iat,
        'exp': (now + 3600) if exp is None else exp,
        'grace': grace,
        'nonce': nonce or ('a1' * 32),
        'machine': machine,
        'seats': seats,
        'sealed_key': sealed_key or ('b2' * 32),
    }
    payload_bytes = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    sig = ed25519_sign(seed, payload_bytes)
    return f'{b64url_encode(payload_bytes)}.{b64url_encode(sig)}', payload


def _make_fake_binary(tmp_path: Path) -> Path:
    exe = tmp_path / ('crimson.exe' if os.name == 'nt' else 'crimson')
    exe.write_bytes(b'')
    (tmp_path / 'version.json').write_text(
        json.dumps({'version': '140.0.7339.127', 'product': 'chromium'}),
        encoding='utf-8',
    )
    return exe


class _FakeResponse:
    def __init__(self, status_code: int, body: Dict[str, Any]) -> None:
        self.status_code = status_code
        self._body = body
        self.text = json.dumps(body)

    def json(self) -> Dict[str, Any]:
        return self._body


def test_public_exports() -> None:
    for name in (
        'LicenseClient',
        'LicenseError',
        'SeatLimitError',
        'LeaseRefresher',
        'LeaseResult',
        'acquire_lease',
        'verify_lease_locally',
        'seal_config_chunks',
        'unseal_config_chunks',
        'machine_fingerprint',
    ):
        assert hasattr(crimson, name), f'missing export crimson.{name}'
        assert name in crimson.__all__


def test_pure_python_ed25519_and_node_interop() -> None:
    seed, pub = ed25519_generate_keypair()
    msg = b'{"v":1,"sub":"py-interop"}'
    sig = ed25519_sign(seed, msg)
    assert len(sig) == 64
    assert ed25519_verify(pub, msg, sig) is True
    assert ed25519_verify(pub, msg + b'!', sig) is False

    # Verify Python-generated Ed25519 signature inside Node 22 node:crypto.
    node_code = (
        'const crypto = require("node:crypto");'
        'const [pubHex, msgHex, sigHex] = process.argv.slice(1);'
        'const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(pubHex, "hex")]);'
        'const key = crypto.createPublicKey({ key: spki, format: "der", type: "spki" });'
        'const ok = crypto.verify(null, Buffer.from(msgHex, "hex"), key, Buffer.from(sigHex, "hex"));'
        'if (!ok) process.exit(2);'
    )
    proc = subprocess.run(
        ['node', '-e', node_code, pub.hex(), msg.hex(), sig.hex()],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f'Node Ed25519 verify failed: {proc.stderr}'


@pytest.mark.skipif(not KEYGEN_SCRIPT.is_file(), reason='private server keygen not present in public SDK repo')
def test_keygen_mjs_lease_verified_by_python() -> None:
    proc = subprocess.run(
        [
            'node',
            str(KEYGEN_SCRIPT),
            'sign-dev-lease',
            '--json',
            '--sub',
            'acct_interop',
            '--tier',
            'enterprise',
            '--ttl',
            '3600',
            '--grace',
            '900',
            '--seats',
            '8',
            '--machine',
            'deadbeef12345678',
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    payload = verify_lease_locally(
        data['lease'],
        data['pubkey_hex'],
        expected_machine='deadbeef12345678',
    )
    assert payload['v'] == 1
    assert payload['sub'] == 'acct_interop'
    assert payload['tier'] == 'enterprise'
    assert payload['seats'] == 8
    assert payload['machine'] == 'deadbeef12345678'


def test_verify_lease_locally_failure_modes() -> None:
    seed, pub = ed25519_generate_keypair()
    pub_hex = pub.hex()
    now = 1_750_000_000

    lease, _ = _make_signed_lease(
        seed,
        iat=now - 100,
        exp=now + 60,
        grace=300,
        machine='1234567890abcdef',
    )
    verified = verify_lease_locally(lease, pub_hex, now=now, expected_machine='1234567890abcdef')
    assert verified['sub'] == 'acct_test'

    # Inside grace window: allowed by default, rejected when allow_grace=False.
    assert verify_lease_locally(lease, pub_hex, now=now + 200, allow_grace=True)['sub'] == 'acct_test'
    with pytest.raises(LicenseError) as exc_no_grace:
        verify_lease_locally(lease, pub_hex, now=now + 200, allow_grace=False)
    assert exc_no_grace.value.code == 'lease_expired'

    # Past grace window: rejected even with allow_grace=True.
    with pytest.raises(LicenseError) as exc_expired:
        verify_lease_locally(lease, pub_hex, now=now + 400, allow_grace=True)
    assert exc_expired.value.code == 'lease_expired'

    # Machine mismatch.
    with pytest.raises(LicenseError) as exc_mach:
        verify_lease_locally(lease, pub_hex, now=now, expected_machine='ffffffffffffffff')
    assert exc_mach.value.code == 'machine_mismatch'

    # Tampered payload fails signature check.
    p_b64, s_b64 = lease.split('.', 1)
    tampered_bytes = bytearray(b64url_decode(p_b64))
    tampered_bytes[2] ^= 0x01
    tampered_lease = f'{b64url_encode(bytes(tampered_bytes))}.{s_b64}'
    with pytest.raises(LicenseError) as exc_sig:
        verify_lease_locally(tampered_lease, pub_hex, now=now)
    assert exc_sig.value.code == 'invalid_signature'

    # Malformed lease.
    with pytest.raises(LicenseError):
        verify_lease_locally('not-a-valid-lease', pub_hex, now=now)


def test_sealed_config_chunks_roundtrip_and_node_aes_gcm_interop() -> None:
    sealed_key = '11' * 32
    nonce = '22' * 32
    config = {
        'navigator.userAgent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0.0.0',
        'navigator.languages': ['en-US', 'en'],
        'screen.width': 1920,
        'screen.height': 1080,
        'timezone': 'America/New_York',
        'unicode': 'café-日本語-🚀',
    }
    sealed_env = seal_config_chunks(config, sealed_key=sealed_key, nonce=nonce, chunk_size=48)
    assert len(sealed_env) >= 3
    assert all(k.startswith('CRIMSON_CONFIG_SEALED_') for k in sealed_env)

    # Pure Python roundtrip.
    recovered = unseal_config_chunks(sealed_env, sealed_key=sealed_key, nonce=nonce)
    assert recovered == config

    # Cross-check key/IV derivation + AES-256-GCM decryption inside Node node:crypto.
    node_decrypt = (
        'const crypto = require("node:crypto");'
        'const input = JSON.parse(process.argv[1]);'
        'const key = crypto.createHash("sha256").update(`crimson-seal-v1|${input.sealed_key}|${input.nonce}`, "ascii").digest();'
        'const entries = Object.entries(input.env)'
        '  .map(([k, v]) => [parseInt(k.split("_").pop(), 10), v])'
        '  .sort((a, b) => a[0] - b[0]);'
        'const parts = [];'
        'for (const [idx, b64] of entries) {'
        '  const iv = crypto.createHash("sha256").update(`crimson-iv-v1|${input.nonce}|${idx}`, "ascii").digest().subarray(0, 12);'
        '  const raw = Buffer.from(b64.replace(/-/g, "+").replace(/_/g, "/"), "base64");'
        '  const ct = raw.subarray(0, raw.length - 16);'
        '  const tag = raw.subarray(raw.length - 16);'
        '  const d = crypto.createDecipheriv("aes-256-gcm", key, iv);'
        '  d.setAuthTag(tag);'
        '  parts.push(Buffer.concat([d.update(ct), d.final()]));'
        '}'
        'process.stdout.write(Buffer.concat(parts).toString("utf8"));'
    )
    proc = subprocess.run(
        ['node', '-e', node_decrypt, json.dumps({'sealed_key': sealed_key, 'nonce': nonce, 'env': sealed_env})],
        capture_output=True,
        text=True,
        encoding='utf-8',
        check=False,
    )
    assert proc.returncode == 0, f'Node AES-256-GCM decrypt failed: {proc.stderr}'
    assert json.loads(proc.stdout) == config

    # Tampered chunk fails auth tag verification.
    bad_env = dict(sealed_env)
    raw = bytearray(b64url_decode(bad_env['CRIMSON_CONFIG_SEALED_1']))
    raw[-1] ^= 0xFF
    bad_env['CRIMSON_CONFIG_SEALED_1'] = b64url_encode(bytes(raw))
    with pytest.raises(LicenseError) as exc_tag:
        unseal_config_chunks(bad_env, sealed_key=sealed_key, nonce=nonce)
    assert exc_tag.value.code == 'invalid_auth_tag'

    # Missing chunk index gap fails loudly.
    gap_env = {k: v for k, v in sealed_env.items() if k != 'CRIMSON_CONFIG_SEALED_2'}
    with pytest.raises(LicenseError):
        unseal_config_chunks(gap_env, sealed_key=sealed_key, nonce=nonce)

    assert len(derive_seal_key(sealed_key, nonce)) == 32
    assert len(derive_seal_iv(nonce, 1)) == 12


def test_license_client_lease_heartbeat_401_and_429() -> None:
    seed, pub = ed25519_generate_keypair()
    pub_hex = pub.hex()
    calls: list[tuple[str, Dict[str, Any]]] = []

    def fake_post(url: str, *, json: Dict[str, Any], headers: Dict[str, str], timeout: float) -> _FakeResponse:
        calls.append((url, json))
        if headers['Authorization'] == 'Bearer bad-key':
            return _FakeResponse(401, {'error': 'invalid_license_key', 'message': 'Invalid license key'})
        if json.get('session_id') == 'over-limit':
            return _FakeResponse(429, {'error': 'seat_limit_reached', 'message': 'Max seats active'})
        lease, payload = _make_signed_lease(seed, machine=json.get('machine', ''))
        return _FakeResponse(
            200,
            {
                'lease': lease,
                'session_id': json['session_id'],
                'refresh_after_sec': 1200,
                'exp': payload['exp'],
            },
        )

    res = acquire_lease(
        license_key='cr_live_valid_key',
        license_url='https://license.example/',
        pubkey_hex=pub_hex,
        session_id='sess-1',
        machine='abcd1234abcd1234',
        http_post=fake_post,
    )
    assert isinstance(res, LeaseResult)
    assert res.session_id == 'sess-1'
    assert res.refresh_after_sec == 1200
    assert res.tier == 'pro'
    assert calls[0][0] == 'https://license.example/v1/lease'

    client = LicenseClient(
        license_key='cr_live_valid_key',
        license_url='https://license.example',
        pubkey_hex=pub_hex,
        http_post=fake_post,
    )
    hb = client.heartbeat('sess-1', machine='abcd1234abcd1234')
    assert hb.session_id == 'sess-1'
    assert calls[1][0] == 'https://license.example/v1/heartbeat'

    # 401 diagnostic includes sent key length (without echoing the key).
    bad_client = LicenseClient(
        license_key='bad-key',
        license_url='https://license.example',
        http_post=fake_post,
    )
    with pytest.raises(LicenseError) as exc_401:
        bad_client.acquire_lease()
    assert exc_401.value.status_code == 401
    assert '7 chars' in str(exc_401.value)
    assert 'bad-key' not in str(exc_401.value)

    # 429 raises SeatLimitError.
    with pytest.raises(SeatLimitError) as exc_429:
        client.acquire_lease(session_id='over-limit')
    assert exc_429.value.code == 'seat_limit_reached'


@pytest.mark.parametrize('status,reported,expected,fields', [
    (429, 'seat_limit_reached', 'seat_limit_reached', {'active_seats': 2, 'max_seats': 2}),
    (429, 'seat_churn_limit_reached', 'seat_churn_limit_reached', {'retry_after_sec': 87}),
    (429, 'rate_limited', 'rate_limited', {'retry_after_sec': 60}),
    (403, 'device_limit_reached', 'device_limit_reached', {'device_count': 4, 'max_devices': 4}),
    (429, 'device_limit_reached', 'device_limit_reached', {}),
    (429, 'private-diagnostic', 'rate_limited', {}),
    (429, None, 'rate_limited', {}),
    (403, 'private-diagnostic', 'http_403', {}),
])
def test_license_admission_errors(status, reported, expected, fields) -> None:
    body = {
        'error': reported, 'message': 'private-diagnostic', 'sub': 'private-diagnostic',
        'retry_after_sec': 'private-diagnostic', 'device_count': True, 'max_devices': -1, **fields,
    }
    client = LicenseClient(license_key='fixture', license_url='https://issuer.example',
                           http_post=lambda *args, **kwargs: _FakeResponse(status, body))
    with pytest.raises(LicenseError) as caught:
        client.acquire_lease(machine='fixture', device_id='fixture', client_version='fixture')
    error = caught.value
    assert error.code == expected and error.status_code == status
    assert isinstance(error, SeatLimitError) == (expected == 'seat_limit_reached')
    assert error.details == {'error': expected, **fields}
    assert 'private-diagnostic' not in str(error)


def test_lease_refresher_atomic_file_and_backoff_recovery(tmp_path: Path) -> None:
    seed, pub = ed25519_generate_keypair()
    pub_hex = pub.hex()
    lease_path = tmp_path / 'runtime' / 'crimson.lease'
    attempt = {'count': 0}

    def fake_post(url: str, *, json: Dict[str, Any], headers: Dict[str, str], timeout: float) -> _FakeResponse:
        attempt['count'] += 1
        # Fail the second call transiently to test backoff recovery.
        if attempt['count'] == 2:
            raise ConnectionError('simulated transient outage')
        nonce = f'{attempt["count"]:064x}'
        lease, _ = _make_signed_lease(seed, nonce=nonce)
        return _FakeResponse(
            200,
            {
                'lease': lease,
                'session_id': json['session_id'],
                'refresh_after_sec': 0.05,
            },
        )

    client = LicenseClient(
        license_key='cr_live_refresh',
        license_url='https://license.example',
        pubkey_hex=pub_hex,
        http_post=fake_post,
    )
    errors: list[Exception] = []
    with LeaseRefresher(
        client,
        lease_path,
        initial_backoff_sec=0.03,
        max_backoff_sec=0.1,
        on_error=errors.append,
    ) as refresher:
        deadline = time.time() + 3.0
        while time.time() < deadline and (refresher.refresh_count < 2 or refresher.error_count < 1):
            time.sleep(0.02)
        assert refresher.error_count >= 1
        assert refresher.refresh_count >= 2
        assert len(errors) >= 1
        assert lease_path.exists()
        disk_lease = lease_path.read_text(encoding='utf-8').strip()
        assert verify_lease_locally(disk_lease, pub_hex)['v'] == 1

    # Verify atomic helper does not leave temp files behind.
    extra = write_lease_file_atomic(tmp_path / 'atomic.lease', 'a.b')
    assert extra.read_text(encoding='utf-8') == 'a.b\n'
    assert not list(tmp_path.glob('*.tmp'))


def test_helper_returns_online_session_before_browser(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seed, _ = ed25519_generate_keypair()
    events: list[str] = []
    grants: list[str] = []

    def acquire(**_: Any) -> LeaseResult:
        events.append('acquire')
        token, payload = _make_signed_lease(seed, nonce=str(len(grants) + 1) * 64)
        grants.append(token)
        return LeaseResult(token, {**payload, 'context': {'limit': 10}}, str(len(grants)), 300)

    def helper(_exe: Any, _headless: bool, env: Dict[str, Any], _args: Any) -> None:
        assert env['CRIMSON_LEASE'] == grants[0]
        events.append('helper')

    def release(_: Any, sid: str) -> bool:
        assert sid == '1'
        events.append('release')
        return True

    monkeypatch.setattr(crimson_utils, 'acquire_lease', acquire)
    monkeypatch.setattr(LicenseClient, 'release_lease', release)
    monkeypatch.setattr(crimson_utils, 'host_gpu', helper)
    options = launch_options(
        executable_path=_make_fake_binary(tmp_path), headless=True, env={}, auto_heartbeat=False,
        os=crimson_utils.OS_NAMES[crimson_utils.OS_NAME], license_key='fixture',
        license_url='http://127.0.0.1:9999', i_know_what_im_doing=True,
    )
    assert events == ['acquire', 'helper', 'release', 'acquire']
    assert options['env']['CRIMSON_LEASE'] == grants[1]


@pytest.mark.parametrize('inherited', [True, False])
def test_launcher_keeps_account_credentials_out_of_browser(tmp_path, monkeypatch, inherited):
    from crimson.licensing import take_lease_heartbeat_plan, remove_temp_lease_file
    seed, pub = ed25519_generate_keypair()
    token, payload = _make_signed_lease(seed)
    private = {
        'CRIMSON_LICENSE_KEY': 'fixture-account-key', 'CRIMSON_LICENSE_URL': 'http://127.0.0.1:9999',
        'CRIMSON_LICENSE_PUBKEY': pub.hex(), 'CRIMSON_MANIFEST_PUBKEY': pub.hex(),
        'Crimson_License_Key': 'fixture-account-key', 'CRIMSON_CONFIG_SEALED_999': 'stale',
        'CRIMSON_CONFIG': '{}', 'CRIMSON_TIER': 'fixture', 'GITHUB_TOKEN': 'fixture-token',
        'DATABASE_URL': 'fixture-database', 'PRIVATE_APP_VALUE': 'fixture-inherited',
    }
    source = {**private, 'PATH': os.environ.get('PATH', ''), 'CUSTOM_FLAG': 'enabled'}
    if inherited:
        for name, value in source.items():
            monkeypatch.setenv(name, value)
    calls = []

    def acquire(**kwargs):
        calls.append(kwargs)
        return LeaseResult(token, payload, 'fixture-session', 300)

    monkeypatch.setattr(crimson_utils, 'acquire_lease', acquire)
    options = launch_options(executable_path=_make_fake_binary(tmp_path), headless=True,
                             canvas_noise=False, env=None if inherited else source, i_know_what_im_doing=True)
    browser_env = options['env']
    assert all(name not in browser_env for name in private if name != 'PRIVATE_APP_VALUE')
    assert ('PRIVATE_APP_VALUE' in browser_env) is not inherited
    assert ('CUSTOM_FLAG' in browser_env) is not inherited
    assert browser_env['PATH'] == source['PATH']
    assert browser_env['CRIMSON_LEASE'] == token
    assert calls[0]['license_key'] == private['CRIMSON_LICENSE_KEY']
    assert calls[0]['pubkey_hex'] == pub.hex()
    plan = take_lease_heartbeat_plan(options)
    assert plan.license_key == private['CRIMSON_LICENSE_KEY']
    assert plan.license_url == private['CRIMSON_LICENSE_URL']
    remove_temp_lease_file(plan.lease_file)
    assert source['CRIMSON_LICENSE_KEY'] == 'fixture-account-key'


@pytest.mark.parametrize('asynchronous', [False, True])
def test_from_options_cannot_reintroduce_credentials(tmp_path, monkeypatch, asynchronous):
    from crimson import sync_api, async_api, widevine
    from unittest.mock import Mock
    options = {'executable_path': str(_make_fake_binary(tmp_path)), 'headless': True,
               'env': {'CRIMSON_LICENSE_KEY': 'fixture', 'GITHUB_TOKEN': 'fixture',
                       'CRIMSON_CONFIG_1': '{}', 'PATH': os.environ.get('PATH', '')}}
    original = dict(options['env'])
    monkeypatch.setattr(widevine, 'maybe_ensure_widevine_for_launch', lambda *args, **kwargs: None)

    def capture(**kwargs):
        assert kwargs['env'] == {'CRIMSON_CONFIG_1': '{}', 'PATH': original['PATH']}
        raise RuntimeError('captured browser options')

    async def async_capture(**kwargs):
        capture(**kwargs)

    pw = Mock()
    pw.chromium.launch = async_capture if asynchronous else capture
    with pytest.raises(RuntimeError, match='captured browser options'):
        if asynchronous:
            asyncio.run(async_api.AsyncNewBrowser(pw, from_options=options))
        else:
            sync_api.NewBrowser(pw, from_options=options)
    assert options['env'] == original


def test_host_helper_does_not_inherit_launcher_secrets(monkeypatch):
    from crimson import host_rendering
    monkeypatch.setenv('GITHUB_TOKEN', 'fixture-token')
    monkeypatch.setenv('CRIMSON_LICENSE_KEY', 'fixture-key')
    seen = []

    class Child:
        returncode = 0

        def communicate(self, body, **kwargs):
            seen.append(json.loads(body)['env'])
            return 'null', ''

    def popen(*args, **kwargs):
        assert 'GITHUB_TOKEN' not in kwargs['env']
        assert 'CRIMSON_LICENSE_KEY' not in kwargs['env']
        return Child()

    monkeypatch.setattr(host_rendering.subprocess, 'Popen', popen)
    host_rendering._host_gpu.cache_clear()
    assert host_rendering.host_gpu('fixture-browser', True, {
        'CRIMSON_LICENSE_KEY': 'fixture-key', 'GITHUB_TOKEN': 'fixture-token',
        'CRIMSON_LEASE': 'signed-fixture', 'DISPLAY': ':fixture',
    }) is None
    assert seen == [{'CRIMSON_LEASE': 'signed-fixture', 'DISPLAY': ':fixture'}]
    host_rendering._host_gpu.cache_clear()


def test_launch_options_licensing_and_sealed_config_wiring(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exe = _make_fake_binary(tmp_path)
    seed, pub = ed25519_generate_keypair()
    lease_str, lease_payload = _make_signed_lease(seed)
    lease_file = tmp_path / 'active.lease'

    # 1. Default launch without license args keeps plaintext CRIMSON_CONFIG_1 and no lease env vars.
    base_opts = launch_options(
        executable_path=exe,
        headless=True,
        canvas_noise=False,
        env={},
        i_know_what_im_doing=True,
    )
    assert 'CRIMSON_LEASE' not in base_opts['env']
    assert 'CRIMSON_CONFIG_SEALED_1' not in base_opts['env']
    assert any(k.startswith('CRIMSON_CONFIG_') for k in base_opts['env'])

    # 2. Explicit lease + lease_file + seal_config=True replaces plaintext CRIMSON_CONFIG_* with SEALED chunks.
    sealed_opts = launch_options(
        executable_path=exe,
        headless=True,
        canvas_noise=False,
        env={},
        lease=lease_str,
        lease_file=lease_file,
        seal_config=True,
        i_know_what_im_doing=True,
    )
    assert sealed_opts['env']['CRIMSON_LEASE'] == lease_str
    assert sealed_opts['env']['CRIMSON_LEASE_FILE'] == str(lease_file)
    assert lease_file.read_text(encoding='utf-8').strip() == lease_str
    assert not any(k.startswith('CRIMSON_CONFIG_') and not k.startswith('CRIMSON_CONFIG_SEALED_') for k in sealed_opts['env'])
    assert 'CRIMSON_CONFIG_SEALED_1' in sealed_opts['env']
    recovered = unseal_config_chunks(
        sealed_opts['env'],
        sealed_key=lease_payload['sealed_key'],
        nonce=lease_payload['nonce'],
    )
    assert 'navigator.userAgent' in recovered

    # 3. Auto-acquisition via license_key + license_url.
    acquired_calls: list[tuple[str | None, str | None]] = []

    def fake_acquire(*, license_key: str | None = None, license_url: str | None = None, **_: Any) -> LeaseResult:
        acquired_calls.append((license_key, license_url))
        p, _, _ = parse_lease(lease_str)
        return LeaseResult(lease=lease_str, payload=p, session_id='auto-sess', refresh_after_sec=1800)

    monkeypatch.setattr(crimson_utils, 'acquire_lease', fake_acquire)
    auto_opts = launch_options(
        executable_path=exe,
        headless=True,
        canvas_noise=False,
        env={},
        license_key='cr_live_auto',
        license_url='https://license.example',
        seal_config=True,
        i_know_what_im_doing=True,
    )
    assert acquired_calls == [('cr_live_auto', 'https://license.example')]
    assert auto_opts['env']['CRIMSON_LEASE'] == lease_str
    assert 'CRIMSON_CONFIG_SEALED_1' in auto_opts['env']
    assert verify_lease_locally(auto_opts['env']['CRIMSON_LEASE'], pub.hex())['v'] == 1

    # 4. seal_config=True without an active lease fails loudly.
    with pytest.raises(LicenseError):
        launch_options(
            executable_path=exe,
            headless=True,
            canvas_noise=False,
            env={},
            seal_config=True,
            i_know_what_im_doing=True,
        )

    assert len(machine_fingerprint()) == 16

    # 5. Regression: host_gpu probe during native-OS draw_identity receives CRIMSON_LEASE
    # and active leases auto-seal CRIMSON_CONFIG_SEALED_* by default.
    seen_probe_leases: list[str | None] = []

    def fake_host_gpu(_exe: Any, _headless: bool, probe_env: Dict[str, Any], _args: Any) -> Any:
        seen_probe_leases.append(probe_env.get('CRIMSON_LEASE'))
        return ('Google Inc. (Intel)', 'ANGLE (Intel, Mesa Intel(R) UHD Graphics, OpenGL 4.6)')

    monkeypatch.setattr(crimson_utils, 'host_gpu', fake_host_gpu)
    native_opts = launch_options(
        executable_path=exe,
        os=crimson_utils.OS_NAMES[crimson_utils.OS_NAME],
        headless=True,
        env={},
        license_key='cr_live_probe',
        license_url='https://license.example',
        i_know_what_im_doing=True,
    )
    assert seen_probe_leases == [lease_str]
    assert 'CRIMSON_CONFIG_SEALED_1' in native_opts['env']
    assert not any(
        k.startswith('CRIMSON_CONFIG_') and not k.startswith('CRIMSON_CONFIG_SEALED_')
        for k in native_opts['env']
    )
    # Clean up temp lease files created by pure launch_options() calls above.
    from crimson.licensing import remove_temp_lease_file

    for opts in (auto_opts, native_opts):
        lf = opts['env'].get('CRIMSON_LEASE_FILE')
        if lf:
            remove_temp_lease_file(lf)


def _make_heartbeat_http_mock(seed: bytes, *, refresh_after_sec: float = 0.04):
    """Return a fake requests.post handler recording /v1/lease and /v1/heartbeat calls."""
    calls: list[tuple[str, Dict[str, Any]]] = []
    leases: list[str] = []

    def fake_post(url: str, *, json: Dict[str, Any], headers: Dict[str, str], timeout: float,
                  allow_redirects: bool = False, verify: Any = True) -> _FakeResponse:
        assert allow_redirects is False and verify
        calls.append((url, dict(json)))
        idx = len(calls)
        nonce = f'{idx:064x}'
        lease, payload = _make_signed_lease(seed, nonce=nonce, machine=json.get('machine', ''))
        leases.append(lease)
        return _FakeResponse(
            200,
            {
                'lease': lease,
                'session_id': json['session_id'],
                'refresh_after_sec': refresh_after_sec,
                'exp': payload['exp'],
            },
        )

    return fake_post, calls, leases


def _wait_until(predicate, timeout: float = 3.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return
        time.sleep(0.015)
    assert predicate(), 'condition was not met before timeout'


def test_auto_heartbeat_sync_new_browser_and_crimson_context_manager(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import requests
    from crimson import sync_api

    exe = _make_fake_binary(tmp_path)
    seed, pub = ed25519_generate_keypair()
    pub_hex = pub.hex()
    fake_post, calls, leases = _make_heartbeat_http_mock(seed, refresh_after_sec=0.04)
    monkeypatch.setattr(requests, 'post', fake_post)
    monkeypatch.setattr('crimson.widevine.maybe_ensure_widevine_for_launch', lambda *a, **kw: None)

    captured_launch_opts: list[Dict[str, Any]] = []

    class _FakeBrowser:
        def __init__(self) -> None:
            self.contexts: list[Any] = []
            self.closed = False
            self._handlers: Dict[str, list[Any]] = {}

        def on(self, event: str, cb: Any) -> None:
            self._handlers.setdefault(event, []).append(cb)

        def emit(self, event: str) -> None:
            for cb in list(self._handlers.get(event, ())):
                cb()

        def close(self) -> None:
            self.closed = True

    class _FakeChromium:
        def launch(self, **opts: Any) -> _FakeBrowser:
            captured_launch_opts.append(opts)
            return _FakeBrowser()

    fake_pw = type('FakePW', (), {'chromium': _FakeChromium()})()

    # 1. Dynamic lease via license_key + license_url creates private temp CRIMSON_LEASE_FILE,
    #    starts LeaseRefresher, rotates via /v1/heartbeat, and cleans up on close().
    browser = sync_api.NewBrowser(
        fake_pw,
        executable_path=exe,
        headless=True,
        canvas_noise=False,
        env={},
        license_key='cr_live_hb_sync',
        license_url='https://license.example',
        i_know_what_im_doing=True,
    )
    launch_opts = captured_launch_opts[-1]
    assert not [k for k in launch_opts if k.startswith('_')]
    temp_lease_path = Path(launch_opts['env']['CRIMSON_LEASE_FILE'])
    assert temp_lease_path.exists()
    if os.name == 'posix':
        assert (temp_lease_path.stat().st_mode & 0o777) == 0o600
    assert temp_lease_path.read_text(encoding='utf-8').strip() in leases

    refresher = getattr(browser, '_crimson_lease_refresher', None)
    assert isinstance(refresher, LeaseRefresher)
    _wait_until(lambda: refresher.refresh_count >= 1)

    # /v1/lease followed by /v1/heartbeat with the SAME session_id, and file rotated on disk.
    assert calls[0][0] == 'https://license.example/v1/lease'
    assert calls[1][0] == 'https://license.example/v1/heartbeat'
    assert calls[1][1]['session_id'] == calls[0][1]['session_id']
    rotated = temp_lease_path.read_text(encoding='utf-8').strip()
    assert rotated != leases[0]
    assert verify_lease_locally(rotated, pub_hex)['v'] == 1

    browser.close()
    assert browser.closed is True
    assert refresher._thread is None
    assert not temp_lease_path.exists()

    # 2. Unexpected browser "disconnected" event also stops refresher and deletes temp lease file.
    browser2 = sync_api.NewBrowser(
        fake_pw,
        executable_path=exe,
        headless=True,
        canvas_noise=False,
        env={},
        license_key='cr_live_hb_disc',
        license_url='https://license.example',
        i_know_what_im_doing=True,
    )
    temp_lease_path2 = Path(captured_launch_opts[-1]['env']['CRIMSON_LEASE_FILE'])
    refresher2 = getattr(browser2, '_crimson_lease_refresher', None)
    assert isinstance(refresher2, LeaseRefresher)
    assert temp_lease_path2.exists()
    browser2.emit('disconnected')
    assert refresher2._thread is None
    assert not temp_lease_path2.exists()

    # 3. Caller-supplied lease_file is rotated by heartbeats and NEVER deleted on close().
    caller_lease = tmp_path / 'caller-owned.lease'
    browser3 = sync_api.NewBrowser(
        fake_pw,
        executable_path=exe,
        headless=True,
        canvas_noise=False,
        env={},
        license_key='cr_live_hb_caller',
        license_url='https://license.example',
        lease_file=caller_lease,
        i_know_what_im_doing=True,
    )
    refresher3 = getattr(browser3, '_crimson_lease_refresher', None)
    assert isinstance(refresher3, LeaseRefresher)
    _wait_until(lambda: refresher3.refresh_count >= 1)
    browser3.close()
    assert refresher3._thread is None
    assert caller_lease.exists()
    assert verify_lease_locally(caller_lease.read_text(encoding='utf-8').strip(), pub_hex)['v'] == 1

    # 4. auto_heartbeat=False disables LeaseRefresher and temp lease file creation.
    before_calls = len(calls)
    browser4 = sync_api.NewBrowser(
        fake_pw,
        executable_path=exe,
        headless=True,
        canvas_noise=False,
        env={},
        license_key='cr_live_hb_off',
        license_url='https://license.example',
        auto_heartbeat=False,
        i_know_what_im_doing=True,
    )
    assert 'CRIMSON_LEASE_FILE' not in captured_launch_opts[-1]['env']
    assert getattr(browser4, '_crimson_lease_refresher', None) is None
    time.sleep(0.1)
    assert len(calls) == before_calls + 1  # only /v1/lease, zero /v1/heartbeat
    browser4.close()

    # 5. Static lease= never calls /v1/lease or starts LeaseRefresher.
    before_calls = len(calls)
    static_lease, _ = _make_signed_lease(seed)
    browser5 = sync_api.NewBrowser(
        fake_pw,
        executable_path=exe,
        headless=True,
        canvas_noise=False,
        env={},
        license_key='cr_live_static',
        license_url='https://license.example',
        lease=static_lease,
        i_know_what_im_doing=True,
    )
    assert 'CRIMSON_LEASE_FILE' not in captured_launch_opts[-1]['env']
    assert getattr(browser5, '_crimson_lease_refresher', None) is None
    assert len(calls) == before_calls
    browser5.close()


def test_auto_heartbeat_async_new_browser_and_persistent_context(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio
    import requests
    from crimson import async_api

    exe = _make_fake_binary(tmp_path)
    seed, pub = ed25519_generate_keypair()
    fake_post, calls, leases = _make_heartbeat_http_mock(seed, refresh_after_sec=0.04)
    monkeypatch.setattr(requests, 'post', fake_post)
    monkeypatch.setattr('crimson.widevine.maybe_ensure_widevine_for_launch', lambda *a, **kw: None)

    captured_opts: list[Dict[str, Any]] = []

    class _FakeAsyncContext:
        def __init__(self) -> None:
            self.closed = False
            self.pages: list[Any] = []

        def on(self, _event: str, _cb: Any) -> None:
            pass

        async def close(self) -> None:
            self.closed = True

    class _FakeAsyncChromium:
        async def launch_persistent_context(self, **opts: Any) -> _FakeAsyncContext:
            captured_opts.append(opts)
            return _FakeAsyncContext()

    fake_pw = type('FakeAsyncPW', (), {'chromium': _FakeAsyncChromium()})()

    async def _run() -> None:
        ctx = await async_api.AsyncNewBrowser(
            fake_pw,
            persistent_context=True,
            user_data_dir=str(tmp_path / 'profile'),
            executable_path=exe,
            headless=True,
            canvas_noise=False,
            env={},
            license_key='cr_live_async_hb',
            license_url='https://license.example',
            i_know_what_im_doing=True,
        )
        temp_path = Path(captured_opts[-1]['env']['CRIMSON_LEASE_FILE'])
        refresher = getattr(ctx, '_crimson_lease_refresher', None)
        assert isinstance(refresher, LeaseRefresher)
        _wait_until(lambda: refresher.refresh_count >= 1)
        assert calls[0][0] == 'https://license.example/v1/lease'
        assert calls[1][0] == 'https://license.example/v1/heartbeat'
        assert temp_path.read_text(encoding='utf-8').strip() != leases[0]
        assert verify_lease_locally(temp_path.read_text(encoding='utf-8').strip(), pub.hex())['v'] == 1

        await ctx.close()
        assert ctx.closed is True
        assert refresher._thread is None
        assert not temp_path.exists()

    asyncio.run(_run())


def test_auto_heartbeat_selenium_crimson_chrome(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import requests
    from crimson.selenium import CrimsonChrome

    exe = _make_fake_binary(tmp_path)
    seed, pub = ed25519_generate_keypair()
    fake_post, calls, leases = _make_heartbeat_http_mock(seed, refresh_after_sec=0.04)
    monkeypatch.setattr(requests, 'post', fake_post)
    monkeypatch.setattr('crimson.widevine.maybe_ensure_widevine_for_launch', lambda *a, **kw: None)

    class _FakeOptions:
        def __init__(self) -> None:
            self.binary_location = ''
            self.arguments: list[str] = []

        def add_argument(self, arg: str) -> None:
            self.arguments.append(arg)

    class _FakeService:
        def __init__(self, **kw: Any) -> None:
            self.env = kw.get('env', {})

    class _FakeDriver:
        def __init__(self, *, options: Any, service: Any) -> None:
            self.options = options
            self.service = service
            self.quit_called = False

        def quit(self) -> None:
            self.quit_called = True

    driver = CrimsonChrome(
        options=_FakeOptions(),
        service_cls=_FakeService,
        webdriver_cls=_FakeDriver,
        executable_path=exe,
        headless=True,
        canvas_noise=False,
        env={},
        license_key='cr_live_selenium_hb',
        license_url='https://license.example',
        i_know_what_im_doing=True,
    )
    temp_path = Path(driver.service.env['CRIMSON_LEASE_FILE'])
    refresher = getattr(driver, '_crimson_lease_refresher', None)
    assert isinstance(refresher, LeaseRefresher)
    _wait_until(lambda: refresher.refresh_count >= 1)
    assert calls[0][0] == 'https://license.example/v1/lease'
    assert calls[1][0] == 'https://license.example/v1/heartbeat'
    assert temp_path.read_text(encoding='utf-8').strip() != leases[0]
    assert verify_lease_locally(temp_path.read_text(encoding='utf-8').strip(), pub.hex())['v'] == 1

    driver.quit()
    assert driver.quit_called is True
    assert refresher._thread is None
    assert not temp_path.exists()


def test_auto_heartbeat_launch_server(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import io
    import requests
    from crimson import server

    exe = _make_fake_binary(tmp_path)
    seed, pub = ed25519_generate_keypair()
    fake_post, calls, leases = _make_heartbeat_http_mock(seed, refresh_after_sec=0.04)
    monkeypatch.setattr(requests, 'post', fake_post)
    monkeypatch.setattr('crimson.widevine.maybe_ensure_widevine_for_launch', lambda *a, **kw: None)
    monkeypatch.setattr(server, 'get_nodejs', lambda: str(tmp_path / 'node'))

    observed: Dict[str, Any] = {}

    class _FakeProc:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            self.stdin = io.StringIO()
            self.stdout = None
            self.returncode = 0

        def poll(self) -> int:
            return 0

        def wait(self, timeout: float | None = None) -> int:
            if 'lease_path' in observed:
                return 0
            raw_b64 = self.stdin.getvalue().strip()
            cfg = json.loads(
                __import__('base64').b64decode(raw_b64).decode('utf-8')
            )
            lease_path = Path(cfg['env']['CRIMSON_LEASE_FILE'])
            observed['lease_path'] = lease_path
            _wait_until(lambda: len(calls) >= 2 and lease_path.read_text(encoding='utf-8').strip() != leases[0])
            observed['rotated'] = lease_path.read_text(encoding='utf-8').strip()
            return 0

    monkeypatch.setattr(server.subprocess, 'Popen', _FakeProc)

    with pytest.raises(RuntimeError, match='Server process terminated unexpectedly'):
        server.launch_server(
            executable_path=exe,
            headless=True,
            canvas_noise=False,
            env={},
            license_key='cr_live_server_hb',
            license_url='https://license.example',
            i_know_what_im_doing=True,
        )

    assert calls[0][0] == 'https://license.example/v1/lease'
    assert calls[1][0] == 'https://license.example/v1/heartbeat'
    assert verify_lease_locally(observed['rotated'], pub.hex())['v'] == 1
    assert not observed['lease_path'].exists()


def test_sealed_launch_config_supports_geolocation_cores_os_and_new_context(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import camoucore.cpu_affinity as cpu_affinity
    from crimson import sync_api

    exe = _make_fake_binary(tmp_path)
    seed, _pub = ed25519_generate_keypair()
    lease_str, _payload = _make_signed_lease(seed)
    lease_file = tmp_path / 'sealed-only.lease'
    write_lease_file_atomic(lease_file, lease_str)

    monkeypatch.setattr(crimson_utils, 'OS_NAME', 'lin')
    monkeypatch.setattr(cpu_affinity, 'supported', lambda: True)
    monkeypatch.setattr(cpu_affinity, 'host_cores', lambda: list(range(32)))

    sealed_opts = launch_options(
        executable_path=exe,
        os='windows',
        headless=True,
        canvas_noise=False,
        pin_cpu_cores=True,
        config={
            'geolocation:latitude': 40.7128,
            'geolocation:longitude': -74.006,
            'geolocation:accuracy': 18.5,
            'navigator.hardwareConcurrency': 8,
            'timezone': 'America/New_York',
        },
        env={},
        lease=lease_str,
        lease_file=lease_file,
        seal_config=True,
        i_know_what_im_doing=True,
    )
    assert not any(
        k.startswith('CRIMSON_CONFIG_') and not k.startswith('CRIMSON_CONFIG_SEALED_')
        for k in sealed_opts['env']
    )

    # 1. Inline CRIMSON_LEASE unsealing
    cfg_inline = crimson_utils.launch_config(sealed_opts)
    assert cfg_inline['timezone'] == 'America/New_York'
    assert crimson_utils.launch_os(sealed_opts) == 'windows'
    assert crimson_utils.launch_geolocation(sealed_opts) == {
        'latitude': 40.7128,
        'longitude': -74.006,
        'accuracy': 18.5,
    }
    assert crimson_utils.pinned_core_count(sealed_opts) == 8
    ctx_cfg, ctx_langs = crimson_utils.context_identity(sealed_opts, locale='en-US')
    assert ctx_cfg['navigator.platform'] == 'Win32'
    assert ctx_cfg['navigator.hardwareConcurrency'] == 8
    assert ctx_langs[0] == 'en-US'

    # 2. CRIMSON_LEASE_FILE fallback when CRIMSON_LEASE is absent
    file_only_opts = {
        **sealed_opts,
        'env': {k: v for k, v in sealed_opts['env'].items() if k != 'CRIMSON_LEASE'},
    }
    assert crimson_utils.launch_config(file_only_opts)['timezone'] == 'America/New_York'
    assert crimson_utils.launch_os(file_only_opts) == 'windows'
    assert crimson_utils.launch_geolocation(file_only_opts) == {
        'latitude': 40.7128,
        'longitude': -74.006,
        'accuracy': 18.5,
    }
    assert crimson_utils.pinned_core_count(file_only_opts) == 8

    # 3. Missing or malformed lease returns {} cleanly without raising
    no_lease_opts = {
        **sealed_opts,
        'env': {
            k: v
            for k, v in sealed_opts['env'].items()
            if k not in ('CRIMSON_LEASE', 'CRIMSON_LEASE_FILE')
        },
    }
    assert crimson_utils.launch_config(no_lease_opts) == {}
    bad_lease_opts = {
        **sealed_opts,
        'env': {**no_lease_opts['env'], 'CRIMSON_LEASE': 'malformed.lease'},
    }
    assert crimson_utils.launch_config(bad_lease_opts) == {}

    # 4. End-to-end sync_api.NewBrowser(seal_config=True) -> NewContext() + new_context() geolocation
    monkeypatch.setattr('crimson.widevine.maybe_ensure_widevine_for_launch', lambda *a, **kw: None)

    class _Ctx:
        def __init__(self, kw: Dict[str, Any]) -> None:
            self.kw = kw

    class _Sess:
        def __init__(self, b: Any) -> None:
            self.b = b

        def send(self, method: str, params: Any = None) -> Dict[str, Any]:
            if method == 'Target.getBrowserContexts':
                return {'browserContextIds': [f'ctx{i}' for i in range(len(self.b.contexts))]}
            assert method == 'Target.setBrowserContextIdentity'
            self.b.identities.append(params)
            return {}

        def detach(self) -> None:
            pass

    class _Browser:
        def __init__(self) -> None:
            self.contexts: list[Dict[str, Any]] = []
            self.identities: list[Dict[str, Any]] = []

        def on(self, *_a: Any) -> None:
            pass

        def new_context(self, **kw: Any) -> _Ctx:
            self.contexts.append(kw)
            return _Ctx(kw)

        def new_browser_cdp_session(self) -> _Sess:
            return _Sess(self)

    fake_browser = _Browser()
    fake_pw = type('FakePW', (), {'chromium': type('FakeChr', (), {'launch': lambda self, **kw: fake_browser})()})()
    launched = sync_api.NewBrowser(fake_pw, from_options=sealed_opts)
    launched.new_context()
    assert launched.contexts[0]['geolocation'] == {
        'latitude': 40.7128,
        'longitude': -74.006,
        'accuracy': 18.5,
    }
    sync_api.NewContext(launched, locale='en-US')
    assert len(launched.identities) == 1
    assert json.loads(launched.identities[0]['identity'])['navigator.platform'] == 'Win32'


def test_release_lease_and_heartbeat_cleanup_swallows_errors(tmp_path, monkeypatch):
    from crimson.licensing import LeaseHeartbeatPlan, LeaseResult, LicenseClient, start_lease_heartbeat

    calls: list[tuple[str, Any]] = []

    def fake_post(url: str, json: Any = None, headers: Any = None, timeout: float = 0.0):
        calls.append((url, json, headers, timeout))
        if url.endswith('/v1/release'):
            return _FakeResponse(200, {'ok': True})
        return _FakeResponse(200, {'lease': 'tok', 'refresh_after_sec': 60})

    client = LicenseClient(
        license_key='crm_trial_abc',
        license_url='https://license.example',
        http_post=fake_post,
    )
    assert client.release_lease('sess-123') is True
    assert calls[-1][0] == 'https://license.example/v1/release'
    assert calls[-1][1] == {'session_id': 'sess-123'}
    assert calls[-1][2]['Authorization'] == 'Bearer crm_trial_abc'
    assert calls[-1][3] <= 3.0

    # Older servers returning 404 or network errors must never raise.
    err_client = LicenseClient(
        license_key='crm_trial_abc',
        license_url='https://license.example',
        http_post=lambda *_a, **_kw: _FakeResponse(404, {'error': 'not_found'}),
    )
    assert err_client.release_lease('sess-404') is False

    def boom(*_a, **_kw):
        raise RuntimeError('network down')

    net_client = LicenseClient(
        license_key='crm_trial_abc',
        license_url='https://license.example',
        http_post=boom,
    )
    assert net_client.release_lease('sess-net') is False

    # start_lease_heartbeat cleanup must call /v1/release with active session_id.
    release_calls: list[tuple[str, Any]] = []

    def hb_post(url: str, json: Any = None, headers: Any = None, timeout: float = 0.0,
                allow_redirects: bool = False, verify: Any = True):
        assert allow_redirects is False and verify
        if url.endswith('/v1/release'):
            release_calls.append((url, json))
            return _FakeResponse(200, {'ok': True})
        return _FakeResponse(404, {})

    monkeypatch.setattr('crimson.licensing.requests.post', hb_post)
    lease_file = tmp_path / 'trial.lease'
    plan = LeaseHeartbeatPlan(
        license_key='crm_trial_abc',
        license_url='https://license.example',
        lease_result=LeaseResult(
            lease='dummy.lease',
            payload={'sub': 'trial', 'exp': 9999999999},
            session_id='sess-hb-1',
            refresh_after_sec=60.0,
        ),
        lease_file=lease_file,
        owns_lease_file=True,
    )
    _refresher, cleanup = start_lease_heartbeat(plan)
    cleanup()
    assert release_calls == [('https://license.example/v1/release', {'session_id': 'sess-hb-1'})]
    assert not lease_file.exists()
