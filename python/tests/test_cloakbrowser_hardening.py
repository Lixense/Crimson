"""Regression tests covering CloakHQ/CloakBrowser launcher, persona, proxy,
and GeoIP issues (#444, #629, #591, #658, #579, #609, #559, #538, #651)."""

from __future__ import annotations

import asyncio
from pathlib import Path
import warnings

import pytest

from camoucore.locales import Geolocation, Locale
from crimson import coherence, profiles as profiles_mod, utils
from crimson._warnings import LeakWarning
from crimson.exceptions import InvalidIP, InvalidLocale, UnknownTerritory
from crimson.profiles import ProfileManager
from crimson.switches import audit_switches


def _fake_bundle(tmp_path: Path) -> Path:
    exe = tmp_path / 'crimson'
    exe.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
    (tmp_path / 'version.json').write_text('{"version": "158.0.8127.36", "product": "chrome"}', encoding='utf-8')
    return exe


def _fake_fp(os_name: str = 'linux') -> dict:
    if os_name == 'windows':
        ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36'
        plat = 'Win32'
        gpu = {'vendor': 'Google Inc. (NVIDIA)', 'renderer': 'ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 Direct3D11 vs_5_0 ps_5_0, D3D11)'}
    else:
        ua = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36'
        plat = 'Linux x86_64'
        gpu = {'vendor': 'Google Inc. (NVIDIA Corporation)', 'renderer': 'ANGLE (NVIDIA Corporation, NVIDIA GeForce RTX 3060/PCIe/SSE2, OpenGL 4.5.0)'}
    return {
        'navigator': {'userAgent': ua, 'platform': plat, 'hardwareConcurrency': 8},
        'screen': {'width': 1920, 'height': 1080, 'availWidth': 1920, 'availHeight': 1040, 'colorDepth': 24, 'devicePixelRatio': 1},
        'gpu': gpu,
    }


# ---- #444: ARM64 host / Linux persona architecture coherence ---------------


def test_444_linux_arm_architecture_repaired_even_without_gpu_renderer():
    cfg = {
        'navigator.userAgent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
        'navigator.platform': 'Linux x86_64',
        'userAgentData.platform': 'Linux',
        'userAgentData.platformVersion': '6.12.0',
        'userAgentData.architecture': 'arm',
        'userAgentData.bitness': '64',
        'userAgentData.uaFullVersion': '158.0.8127.36',
    }
    violations = coherence.validate(cfg, 'lin')
    assert any(v.rule == 'architecture' for v in violations)

    remaining = coherence.apply(cfg, 'lin')
    assert not any(v.rule == 'architecture' for v in remaining)
    assert cfg['userAgentData.architecture'] == 'x86'


def test_444_windows_x86_gpu_never_allows_arm_architecture():
    cfg = {
        'navigator.userAgent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
        'navigator.platform': 'Win32',
        'userAgentData.platform': 'Windows',
        'userAgentData.platformVersion': '15.0.0',
        'userAgentData.architecture': 'arm',
        'userAgentData.bitness': '64',
        'userAgentData.uaFullVersion': '158.0.8127.36',
        'webGl:renderer': 'ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 Direct3D11 vs_5_0 ps_5_0, D3D11)',
    }
    coherence.apply(cfg, 'win')
    assert cfg['userAgentData.architecture'] == 'x86'


# ---- #629: Reject loopback / private / link-local / CGNAT GeoIP egress -----


@pytest.mark.parametrize(
    'non_public_ip',
    [
        '127.0.0.1',
        '127.0.1.5',
        '10.0.0.1',
        '172.16.5.4',
        '192.168.1.10',
        '169.254.1.1',
        '100.64.0.1',
        '100.127.255.254',
        '0.0.0.0',
        '::1',
        '::',
        'fe80::1',
        'fc00::1',
        'fd12:3456::1',
        '::ffff:127.0.0.1',
        '::ffff:10.0.0.5',
    ],
)
def test_629_rejects_non_public_geoip_addresses(non_public_ip: str):
    assert utils.is_non_public_ip(non_public_ip) is True
    with pytest.raises(InvalidIP, match='non-public'):
        utils.reject_non_public_geoip(non_public_ip, via_proxy=True)


@pytest.mark.parametrize('public_ip', ['1.1.1.1', '8.8.8.8', '198.51.100.42', '203.0.113.9', '2606:4700:4700::1111'])
def test_629_allows_public_and_testnet_ips(public_ip: str):
    assert utils.is_non_public_ip(public_ip) is False
    utils.reject_non_public_geoip(public_ip, via_proxy=True)


def test_629_proxy_egress_loopback_fails_before_geoip_lookup(tmp_path: Path, monkeypatch):
    exe = _fake_bundle(tmp_path)
    monkeypatch.setattr(utils, 'geoip_allowed', lambda: None)
    monkeypatch.setattr(utils, 'public_ip', lambda _proxy=None: '127.0.0.1')
    monkeypatch.setattr(utils, 'ensure_browser_profile_dir', lambda _env=None: None)
    monkeypatch.setattr(utils, 'warn_if_package_outdated', lambda: None)

    with pytest.raises(InvalidIP, match=r'egress IP discovery.*non-public'):
        utils.launch_options(
            executable_path=exe,
            exclude_addons=[],
            os=utils.OS_NAMES[utils.OS_NAME],
            headless=True,
            fingerprint=_fake_fp(utils.OS_NAMES[utils.OS_NAME]),
            i_know_what_im_doing=True,
            proxy='http://127.0.0.1:8888',
            geoip=True,
            env={'HOME': str(tmp_path), 'PATH': '/usr/bin'},
        )


# ---- #591: Unmapped GeoIP territory falls back cleanly with warning --------


@pytest.mark.parametrize(
    'exc',
    [UnknownTerritory('Unknown territory: EU'), InvalidLocale("Invalid locale: 'sr-XK'")],
)
def test_591_unmapped_geoip_territory_warns_and_falls_back_to_en_us(tmp_path: Path, monkeypatch, exc):
    exe = _fake_bundle(tmp_path)
    target_os = utils.OS_NAMES[utils.OS_NAME]
    monkeypatch.setattr(utils, 'geoip_allowed', lambda: None)
    monkeypatch.setattr(utils, 'public_ip', lambda _proxy=None: '198.51.100.77')
    monkeypatch.setattr(utils, 'public_ipv6', lambda: None)
    monkeypatch.setattr(utils, 'get_geolocation', lambda _ip, geoip_db=None: (_ for _ in ()).throw(exc))
    monkeypatch.setattr(utils, 'ensure_browser_profile_dir', lambda _env=None: None)
    monkeypatch.setattr(utils, 'warn_if_package_outdated', lambda: None)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        opts = utils.launch_options(
            executable_path=exe,
            exclude_addons=[],
            os=target_os,
            headless=True,
            fingerprint=_fake_fp(target_os),
            i_know_what_im_doing=True,
            proxy='http://user:pass@198.51.100.5:8080',
            geoip=True,
            env={'HOME': str(tmp_path), 'PATH': '/usr/bin'},
        )

    assert any(issubclass(w.category, RuntimeWarning) and '198.51.100.77' in str(w.message) for w in caught)
    assert any(a == '--lang=en-US' for a in opts['args'])
    cfg = utils.launch_config(opts)
    assert cfg['webrtc:ipv4'] == '198.51.100.77'

    # Explicit caller locale is preserved instead of en-US fallback.
    with warnings.catch_warnings(record=True):
        warnings.simplefilter('always')
        opts_fr = utils.launch_options(
            executable_path=exe,
            exclude_addons=[],
            os=target_os,
            headless=True,
            fingerprint=_fake_fp(target_os),
            i_know_what_im_doing=True,
            proxy='http://user:pass@198.51.100.5:8080',
            geoip=True,
            locale='fr-FR',
            env={'HOME': str(tmp_path), 'PATH': '/usr/bin'},
        )
    assert any(a == '--lang=fr-FR' for a in opts_fr['args'])


# ---- #658: geoip=True works without a proxy --------------------------------


def test_658_geoip_true_without_proxy_resolves_public_ip(tmp_path: Path, monkeypatch):
    exe = _fake_bundle(tmp_path)
    target_os = utils.OS_NAMES[utils.OS_NAME]
    calls: list = []
    monkeypatch.setattr(utils, 'geoip_allowed', lambda: None)
    monkeypatch.setattr(utils, 'public_ip', lambda proxy=None: (calls.append(proxy), '198.51.100.99')[1])
    monkeypatch.setattr(utils, 'public_ipv6', lambda: None)
    monkeypatch.setattr(
        utils,
        'get_geolocation',
        lambda _ip, geoip_db=None: Geolocation(Locale('de', 'DE'), 13.4, 52.5, 'Europe/Berlin'),
    )
    monkeypatch.setattr(utils, 'ensure_browser_profile_dir', lambda _env=None: None)
    monkeypatch.setattr(utils, 'warn_if_package_outdated', lambda: None)

    opts = utils.launch_options(
        executable_path=exe,
        exclude_addons=[],
        os=target_os,
        headless=True,
        fingerprint=_fake_fp(target_os),
        i_know_what_im_doing=True,
        geoip=True,
        env={'HOME': str(tmp_path), 'PATH': '/usr/bin'},
    )
    assert calls == [None]
    cfg = utils.launch_config(opts)
    assert cfg['timezone'] == 'Europe/Berlin'
    assert '--lang=de-DE' in opts['args']


# ---- #579: One-time LeakWarning when context.request used with SOCKS5 auth --


def test_579_socks5_auth_warns_once_on_context_and_page_request():
    class _Req:
        def __init__(self) -> None:
            self.calls = 0

        def get(self, url: str) -> str:
            self.calls += 1
            return f'ok:{url}'

    class _Page:
        def __init__(self) -> None:
            self.request = _Req()

    class _Ctx:
        def __init__(self) -> None:
            self.request = _Req()
            self.pages = [_Page()]

        def on(self, _event: str, _fn) -> None:
            pass

    ctx = _Ctx()
    utils.attach_socks5_request_warning(
        ctx,
        {'proxy:socks5Credentials': {'203.0.113.5:1080': {'username': 'u', 'password': 'p'}}},
    )

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        assert ctx.request.get('https://example.com') == 'ok:https://example.com'
        assert ctx.request.get('https://example.com/2') == 'ok:https://example.com/2'
        assert ctx.pages[0].request.get('https://example.com/3') == 'ok:https://example.com/3'

    leak_warnings = [w for w in caught if issubclass(w.category, LeakWarning)]
    assert len(leak_warnings) == 1
    assert 'proxy:socks5Credentials' in str(leak_warnings[0].message)


# ---- #609: close(reason=...) forwarded cleanly and still cleans up ----------


def test_609_close_forwards_reason_and_still_kills_virtual_display():
    seen: list = []
    killed = [0]

    class _FakeVD:
        def kill(self) -> None:
            killed[0] += 1

    class _SyncBrowser:
        def close(self, *, reason=None):
            seen.append(reason)
            if reason == 'boom':
                raise RuntimeError('already gone')

    browser = utils.sync_attach_vd(_SyncBrowser(), _FakeVD())
    browser.close(reason='done')
    assert seen == ['done']
    assert killed[0] == 1

    with pytest.raises(RuntimeError, match='already gone'):
        browser.close(reason='boom')
    assert killed[0] == 2

    async def run_async() -> None:
        async_seen: list = []
        async_killed = [0]

        class _AsyncVD:
            def kill(self) -> None:
                async_killed[0] += 1

        class _AsyncBrowser:
            async def close(self, *, reason=None):
                async_seen.append(reason)

        ab = await utils.async_attach_vd(_AsyncBrowser(), _AsyncVD())
        await ab.close(reason='shutdown')
        assert async_seen == ['shutdown']
        assert async_killed[0] == 1

    asyncio.run(run_async())


# ---- #559: Linux persistent profile disables GTK Save-As prompt -------------


def test_559_linux_persistent_profile_disables_download_prompt(tmp_path: Path, monkeypatch):
    mgr = ProfileManager(
        tmp_path / 'profiles',
        fingerprint_fn=lambda *_a: _fake_fp('linux'),
    )
    profile = mgr.create('lin-prof', os='linux')

    monkeypatch.setattr(profiles_mod, 'OS_NAME', 'lin')
    kwargs = profile.launch_kwargs()
    assert kwargs['chromium_prefs']['download.prompt_for_download'] is False

    # Respects explicit caller override.
    custom = profile.launch_kwargs(chromium_prefs={'download.prompt_for_download': True})
    assert custom['chromium_prefs']['download.prompt_for_download'] is True


# ---- #651: --headless=false refused in strict mode, dropped otherwise -------


@pytest.mark.parametrize('flag', ['--headless=false', '--headless=False', '--headless=new', '--headless'])
def test_651_headless_switch_never_forwarded_to_chrome(flag: str):
    with pytest.raises(ValueError, match='--headless'):
        audit_switches([flag], strict=True)

    audit = audit_switches([flag, '--mute-audio'], strict=False)
    assert all(not a.startswith('--headless') for a in audit.args)
    assert '--mute-audio' in audit.args
    assert any(dropped_arg == flag for dropped_arg, _ in audit.dropped)
