"""End-to-end tests for licensing C++ parity, SDK exports, ProfileManager, CLI, and CrimsonManagerServer."""

from __future__ import annotations

import json
import os
from pathlib import Path
import time
from typing import Any, Dict
import urllib.error
import urllib.request

from click.testing import CliRunner
import pytest

import crimson
import crimsonbrowser
from crimson.__main__ import cli
from crimson.doctor import DoctorCheck, DoctorReport
from crimson.licensing import (
    LicenseError,
    activate_license,
    b64url_encode,
    ed25519_generate_keypair,
    ed25519_sign,
    license_status,
    unseal_config_chunks,
    verify_lease_locally,
    write_lease_file_atomic,
)
from crimson.manager_server import CrimsonManagerServer, start_manager_server
from crimson.profiles import PROFILE_ARCHIVE_FORMAT, ProfileManager, ProfileStore
from crimson.selenium import CrimsonChrome, CrimsonWebDriver
from crimson.utils import launch_options


def _make_signed_lease(
    seed: bytes,
    *,
    sub: str = 'lic_cust_01',
    tier: str = 'pro',
    seats: Any = 5,
    iat: float | None = None,
    exp: float | None = None,
    grace: int = 300,
) -> str:
    now_ts = int(time.time()) if iat is None else iat
    exp_ts = (int(now_ts) + 3600) if exp is None else exp
    payload = {
        'v': 1,
        'sub': sub,
        'tier': tier,
        'seats': seats,
        'iat': now_ts,
        'exp': exp_ts,
        'grace': grace,
        'nonce': '11' * 32,
        'sealed_key': '22' * 32,
    }
    payload_bytes = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    sig_b64 = b64url_encode(ed25519_sign(seed, payload_bytes))
    return f'{b64url_encode(payload_bytes)}.{sig_b64}'


def _fake_fp(target_os: str = 'windows', seed: int = 1) -> Dict[str, Any]:
    ua_map = {
        'windows': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
        'macos': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
        'linux': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
    }
    plat_map = {'windows': 'Win32', 'macos': 'MacIntel', 'linux': 'Linux x86_64'}
    return {
        'navigator': {
            'userAgent': ua_map.get(target_os, ua_map['windows']),
            'platform': plat_map.get(target_os, 'Win32'),
            'hardwareConcurrency': 8,
            'maxTouchPoints': 0,
        },
        'screen': {
            'width': 1920,
            'height': 1080,
            'availWidth': 1920,
            'availHeight': 1040,
            'colorDepth': 24,
            'devicePixelRatio': 1,
        },
        'gpu': {
            'vendor': 'Google Inc. (NVIDIA)',
            'renderer': f'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 ({seed}) Direct3D11 vs_5_0 ps_5_0, D3D11)',
        },
    }


def _http_json(
    url: str,
    *,
    method: str = 'GET',
    headers: Dict[str, str] | None = None,
    body: Dict[str, Any] | None = None,
) -> tuple[int, Dict[str, Any]]:
    raw = json.dumps(body).encode('utf-8') if body is not None else None
    req_headers = dict(headers or {})
    if raw is not None:
        req_headers.setdefault('Content-Type', 'application/json')
    req = urllib.request.Request(url, data=raw, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode('utf-8'))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode('utf-8'))


class TestLicensingCppParityAndLeaseFileSafety:
    def test_verify_lease_locally_enforces_cpp_fields_and_clock_skew(self) -> None:
        priv, pub_bytes = ed25519_generate_keypair()
        pub = pub_bytes.hex()
        now_ts = 1_800_000_000.0

        valid = _make_signed_lease(priv, iat=now_ts - 60, exp=now_ts + 3600)
        parsed = verify_lease_locally(valid, pub, now=now_ts)
        assert parsed['tier'] == 'pro'
        assert parsed['seats'] == 5

        # Clock rollback > 300s must fail with clock_skew.
        future_lease = _make_signed_lease(priv, iat=now_ts + 305, exp=now_ts + 3905)
        with pytest.raises(LicenseError) as skew_err:
            verify_lease_locally(future_lease, pub, now=now_ts)
        assert skew_err.value.code == 'clock_skew'

        # Invalid seats (< 1 or bool) and empty sub/tier must fail cleanly.
        zero_seats = _make_signed_lease(priv, seats=0, iat=now_ts, exp=now_ts + 3600)
        with pytest.raises(LicenseError) as seats_err:
            verify_lease_locally(zero_seats, pub, now=now_ts)
        assert seats_err.value.code == 'invalid_timestamps'

        empty_tier = _make_signed_lease(priv, tier='', iat=now_ts, exp=now_ts + 3600)
        with pytest.raises(LicenseError) as fields_err:
            verify_lease_locally(empty_tier, pub, now=now_ts)
        assert fields_err.value.code == 'invalid_fields'

    def test_launch_options_reads_lease_file_for_sealing_and_never_clobbers_inherited_lease_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        priv_host, pub_host_bytes = ed25519_generate_keypair()
        pub_host = pub_host_bytes.hex()
        priv_temp, _ = ed25519_generate_keypair()

        host_lease = _make_signed_lease(priv_host, sub='host_sub', tier='enterprise', seats=10)
        ephemeral_lease = _make_signed_lease(priv_temp, sub='temp_sub', tier='starter', seats=1)

        host_lease_path = tmp_path / 'local.lease'
        write_lease_file_atomic(host_lease_path, host_lease)

        fake_bin = tmp_path / ('crimson.exe' if os.name == 'nt' else 'crimson')
        fake_bin.write_bytes(b'MZ' if os.name == 'nt' else b'\x7fELF')
        (tmp_path / 'version.json').write_text(
            json.dumps({'version': '158.0.0.0', 'product': 'chromium'}),
            encoding='utf-8',
        )

        monkeypatch.setenv('CRIMSON_LEASE_FILE', str(host_lease_path))

        # 1. Passing one-off `lease=` MUST NOT overwrite `CRIMSON_LEASE_FILE` on disk!
        opts_override = launch_options(
            executable_path=str(fake_bin),
            lease=ephemeral_lease,
            headless=True,
            canvas_noise=False,
            i_know_what_im_doing=True,
        )
        assert host_lease_path.read_text(encoding='utf-8').strip() == host_lease
        verify_lease_locally(host_lease_path.read_text(encoding='utf-8').strip(), pub_host)
        assert any(k.startswith('CRIMSON_CONFIG_SEALED_') for k in opts_override['env'])

        # 2. Relying solely on `CRIMSON_LEASE_FILE` automatically seals `CRIMSON_CONFIG_SEALED_*`!
        opts_from_file = launch_options(
            executable_path=str(fake_bin),
            headless=True,
            canvas_noise=False,
            i_know_what_im_doing=True,
        )
        env = opts_from_file['env']
        assert any(k.startswith('CRIMSON_CONFIG_SEALED_') for k in env)
        assert not any(k.startswith('CRIMSON_CONFIG_') and not k.startswith('CRIMSON_CONFIG_SEALED_') for k in env)
        parsed_host = verify_lease_locally(host_lease, pub_host)
        unsealed = unseal_config_chunks(
            env,
            sealed_key=parsed_host['sealed_key'],
            nonce=parsed_host['nonce'],
        )
        assert 'navigator.userAgent' in unsealed

    def test_activate_license_and_status_redact_secrets(self, tmp_path: Path) -> None:
        priv, pub_bytes = ed25519_generate_keypair()
        pub = pub_bytes.hex()
        secret_lease = _make_signed_lease(priv, sub='acct_secret_99', tier='enterprise', seats=25)
        lease_file = tmp_path / 'input.lease'
        write_lease_file_atomic(lease_file, secret_lease)

        install_dir = tmp_path / 'install'
        summary = activate_license(
            str(lease_file),
            pubkey_hex=pub,
            install_dir=install_dir,
            env={},
        )
        assert summary['valid'] is True
        assert summary['status'] == 'active'
        assert summary['tier'] == 'enterprise'
        assert summary['seats'] == 25
        assert summary['signature_verified'] is True
        assert summary['expiry_countdown']

        # Raw lease string and sealed_key must never appear in serialized status output.
        dumped = json.dumps(summary)
        assert secret_lease.split('.')[0] not in dumped
        assert 'acct_secret_99' not in dumped

        reloaded = license_status(install_dir=install_dir, env={})
        assert reloaded['valid'] is True
        assert reloaded['tier'] == 'enterprise'


class TestSdkExportsAndSeleniumAlias:
    def test_all_customer_and_sdk_exports_present_on_crimson_and_crimsonbrowser(self) -> None:
        expected = [
            'Crimson',
            'AsyncCrimson',
            'NewBrowser',
            'NewContext',
            'CrimsonChrome',
            'CrimsonWebDriver',
            'ProfileManager',
            'ProfileStore',
            'PROFILE_ARCHIVE_FORMAT',
            'profiles',
            'pool',
            'ContextPool',
            'SessionManager',
            'support_bundle',
            'supportBundle',
            'export_identity',
            'import_identity',
            'export_session',
            'import_session',
            'preflight_proxy',
            'preflightProxy',
            'ensure_widevine_cdm',
            'activate_license',
            'license_status',
            'CrimsonManagerServer',
            'start_manager_server',
        ]
        for sym in expected:
            assert hasattr(crimson, sym), f'crimson missing {sym}'
            assert hasattr(crimsonbrowser, sym), f'crimsonbrowser missing {sym}'
        assert CrimsonWebDriver is CrimsonChrome
        assert ProfileStore is ProfileManager


class TestUpgradedProfileManagerAndCli:
    def test_profile_manager_gpu_vendor_session_bundle_and_launch_kwargs(self, tmp_path: Path) -> None:
        seen_calls: list[Any] = []

        def fake_draw(target_os, screen, window, webgl_pair, lang, cpu):
            seen_calls.append((target_os, webgl_pair, lang))
            return _fake_fp(target_os or 'windows', len(seen_calls))

        mgr = ProfileManager(tmp_path / 'profiles', fingerprint_fn=fake_draw)
        prof = mgr.create(
            'shop-us-01',
            os='windows',
            webgl_config='nvidia',
            network_profile='4g',
            proxy='socks5://alice:topsecret@198.51.100.42:1080',
            locale='en-US',
            tags=['ecom', 'vip'],
            notes='Main checkout profile',
            session_state={
                'cookies': [{'name': 'sid', 'value': 'cookie123', 'domain': '.example.com', 'path': '/'}],
                'origins': [{'origin': 'https://example.com', 'localStorage': [{'name': 'tok', 'value': 'abc'}]}],
            },
            session_passphrase='vault-passphrase-123',
        )
        assert prof.webgl_config == 'nvidia'
        assert prof.network_profile == '4g'
        assert prof.identity is not None
        assert prof.identity['format'] == 'crimson-identity-v1'
        assert prof.identity['rotate_identity'] is True
        assert prof.session_state is not None
        assert prof.session_state['encrypted'] is True

        # Search and update
        assert [p.profile_id for p in mgr.list(search='rtx 3060')] == ['shop-us-01']
        assert [p.profile_id for p in mgr.list(search='checkout')] == ['shop-us-01']
        mgr.update('shop-us-01', notes='Updated notes', network_profile='5g')
        assert mgr.get('shop-us-01').network_profile == '5g'  # type: ignore[union-attr]

        # 1-line launch_kwargs and context_kwargs
        lkwargs = mgr.launch_kwargs('shop-us-01', headless=True)
        assert lkwargs['persistent_context'] is True
        assert lkwargs['rotate_identity'] is True
        assert lkwargs['network_profile'] == '5g'
        assert lkwargs['geoip'] is True

        ckwargs = mgr.context_kwargs('shop-us-01')
        assert ckwargs['os'] == 'windows'
        assert ckwargs['i_know_what_im_doing'] is True
        assert ckwargs['network_profile'] == '5g'

        # Portable single-file .json export & import into another ProfileManager
        bundle_path = tmp_path / 'exports' / 'shop-us-01.json'
        mgr.export_archive('shop-us-01', bundle_path)
        raw_bundle = json.loads(bundle_path.read_text(encoding='utf-8'))
        assert raw_bundle['format'] == PROFILE_ARCHIVE_FORMAT
        assert raw_bundle['session_state']['encrypted'] is True

        mgr2 = ProfileManager(tmp_path / 'profiles-b', fingerprint_fn=fake_draw)
        imported = mgr2.import_archive(
            bundle_path,
            profile_id='shop-us-restored',
            passphrase='vault-passphrase-123',
        )
        assert imported.profile_id == 'shop-us-restored'
        assert imported.gpu_summary == prof.gpu_summary
        assert imported.network_profile == '5g'

        with pytest.raises(ValueError, match='passphrase|decryption'):
            mgr2.import_archive(
                bundle_path,
                profile_id='shop-us-bad-pw',
                passphrase='wrong-password',
            )

    def test_cli_license_and_profiles_commands(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        priv, pub_bytes = ed25519_generate_keypair()
        pub = pub_bytes.hex()
        lease = _make_signed_lease(priv, tier='pro', seats=8)
        lease_path = tmp_path / 'cli.lease'
        write_lease_file_atomic(lease_path, lease)

        profiles_dir = tmp_path / 'cli-profiles'
        monkeypatch.setattr('crimson.licensing.INSTALL_DIR', tmp_path / 'cli-install')
        monkeypatch.setattr(
            'crimson.profiles.draw_fingerprint',
            lambda target_os, *a, **kw: _fake_fp(target_os or 'windows', 1),
        )

        runner = CliRunner()
        res_act = runner.invoke(
            cli,
            ['license', 'activate', str(lease_path), '--pubkey', pub, '--json'],
        )
        assert res_act.exit_code == 0, res_act.output
        act_payload = json.loads(res_act.output)
        assert act_payload['valid'] is True
        assert act_payload['tier'] == 'pro'
        assert act_payload['seats'] == 8

        res_create = runner.invoke(
            cli,
            [
                'profiles',
                'create',
                'cli-acct-1',
                '--os',
                'windows',
                '--gpu',
                'nvidia',
                '--network-profile',
                '4g',
                '--proxy',
                'http://bob:my_secret_pw@198.51.100.9:8080',
                '--tag',
                'prod',
                '--notes',
                'CLI created',
                '--profiles-dir',
                str(profiles_dir),
                '--json',
            ],
        )
        assert res_create.exit_code == 0, res_create.output
        assert 'my_secret_pw' not in res_create.output
        created_json = json.loads(res_create.output)
        assert created_json['ok'] is True
        assert created_json['profile']['proxy'] == 'http://bob:***@198.51.100.9:8080'

        out_bundle = tmp_path / 'cli-acct-1.json'
        res_exp = runner.invoke(
            cli,
            ['profiles', 'export', 'cli-acct-1', str(out_bundle), '--profiles-dir', str(profiles_dir), '--json'],
        )
        assert res_exp.exit_code == 0, res_exp.output
        assert out_bundle.is_file()

        res_imp = runner.invoke(
            cli,
            [
                'profiles',
                'import',
                str(out_bundle),
                '--name',
                'cli-acct-2',
                '--profiles-dir',
                str(profiles_dir),
                '--json',
            ],
        )
        assert res_imp.exit_code == 0, res_imp.output
        assert json.loads(res_imp.output)['profile']['profile_id'] == 'cli-acct-2'

        res_list = runner.invoke(cli, ['profiles', 'list', '--profiles-dir', str(profiles_dir), '--json'])
        assert res_list.exit_code == 0
        assert [p['profile_id'] for p in json.loads(res_list.output)['profiles']] == [
            'cli-acct-1',
            'cli-acct-2',
        ]

        res_del = runner.invoke(
            cli,
            ['profiles', 'delete', 'cli-acct-2', '--profiles-dir', str(profiles_dir), '--json'],
        )
        assert res_del.exit_code == 0
        assert json.loads(res_del.output)['deleted'] is True


class TestCrimsonManagerServerSecurityAndApi:
    def test_refuses_non_loopback_bind_by_default(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match='non-loopback'):
            CrimsonManagerServer(host='0.0.0.0', port=0, install_dir=tmp_path)

    def test_csrf_token_protection_and_full_rest_workflow(self, tmp_path: Path) -> None:
        priv, pub_bytes = ed25519_generate_keypair()
        pub = pub_bytes.hex()
        lease = _make_signed_lease(priv, tier='enterprise', seats=15)
        lease_file = tmp_path / 'srv.lease'
        write_lease_file_atomic(lease_file, lease)

        mgr = ProfileManager(
            tmp_path / 'profiles',
            fingerprint_fn=lambda target_os, *a, **kw: _fake_fp(target_os or 'windows', 1),
        )
        fake_doctor = lambda skip_fpgen=True: DoctorReport(
            ok=True,
            package='crimsonbrowser',
            version='0.2.0',
            platform={'os': 'win', 'arch': 'x86_64', 'system': 'win32', 'machine': 'amd64'},
            checks=[DoctorCheck(name='binary', status='ok', message='Binary ready')],
        )
        fake_preflight = lambda proxy, **kw: {
            'ok': True,
            'proxy': 'socks5://u:***@198.51.100.1:1080',
            'latency_ms': 42,
            'country': kw.get('expected_country') or 'US',
            'diagnosis': 'Proxy healthy',
        }

        with start_manager_server(
            host='127.0.0.1',
            port=0,
            install_dir=tmp_path / 'install',
            profile_manager=mgr,
            environ={'CRIMSON_LICENSE_PUBKEY': pub},
            doctor_fn=fake_doctor,
            preflight_fn=fake_preflight,
        ) as srv:
            # 1. Serve HTML with embedded token and zero emojis.
            with urllib.request.urlopen(f'{srv.url}/', timeout=5) as resp:
                html_text = resp.read().decode('utf-8')
                assert resp.status == 200
            assert f'<meta name="crimson-token" content="{srv.token}">' in html_text
            assert all(ord(ch) < 0x1F300 for ch in html_text)

            # 2. Reject missing token, wrong token, and cross-origin Origin headers with 403!
            st_no_tok, _ = _http_json(f'{srv.url}/api/status')
            assert st_no_tok == 403

            st_bad_tok, _ = _http_json(
                f'{srv.url}/api/status',
                headers={'X-Crimson-Token': '0' * 64},
            )
            assert st_bad_tok == 403

            st_bad_origin, _ = _http_json(
                f'{srv.url}/api/status',
                headers={'X-Crimson-Token': srv.token, 'Origin': 'https://evil.example'},
            )
            assert st_bad_origin == 403

            auth = {'X-Crimson-Token': srv.token}

            # 3. Activate lease, run doctor, run proxy preflight, and CRUD/export/import profiles.
            st_act, act_body = _http_json(
                f'{srv.url}/api/license/activate',
                method='POST',
                headers=auth,
                body={'value': str(lease_file)},
            )
            assert st_act == 200
            assert act_body['license']['valid'] is True
            assert act_body['license']['seats'] == 15

            st_doc, doc_body = _http_json(f'{srv.url}/api/doctor?skip_fpgen=1', headers=auth)
            assert st_doc == 200
            assert doc_body['report']['ok'] is True

            st_px, px_body = _http_json(
                f'{srv.url}/api/proxy/preflight',
                method='POST',
                headers=auth,
                body={'proxy': 'socks5://u:secret@198.51.100.1:1080', 'expected_country': 'US'},
            )
            assert st_px == 200
            assert px_body['result']['ok'] is True

            st_cr, cr_body = _http_json(
                f'{srv.url}/api/profiles',
                method='POST',
                headers=auth,
                body={
                    'profile_id': 'web-prof-1',
                    'os': 'windows',
                    'webgl_config': 'nvidia',
                    'network_profile': '4g',
                    'proxy': 'socks5://user:supersecret@198.51.100.8:1080',
                    'tags': ['web', 'tier1'],
                    'notes': 'Dashboard profile',
                },
            )
            assert st_cr == 201
            assert cr_body['profile']['proxy'] == 'socks5://user:***@198.51.100.8:1080'

            st_exp, exp_body = _http_json(
                f'{srv.url}/api/profiles/web-prof-1/export',
                headers=auth,
            )
            assert st_exp == 200
            assert exp_body['bundle']['format'] == PROFILE_ARCHIVE_FORMAT

            st_imp, imp_body = _http_json(
                f'{srv.url}/api/profiles/import',
                method='POST',
                headers=auth,
                body={'bundle': exp_body['bundle'], 'profile_id': 'web-prof-2'},
            )
            assert st_imp == 201
            assert imp_body['profile']['profile_id'] == 'web-prof-2'

            st_del, del_body = _http_json(
                f'{srv.url}/api/profiles/web-prof-2',
                method='DELETE',
                headers=auth,
            )
            assert st_del == 200
            assert del_body['deleted'] is True
