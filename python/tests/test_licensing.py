"""Tests for Crimson network license leases, Ed25519 verification,
AES-256-GCM sealed-config transport, LeaseRefresher, and launch_options wiring.
"""

from __future__ import annotations

import json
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
