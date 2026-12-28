"""Tests for extension_paths, inline proxy auth, geoip/WebRTC auto-injection,
native Windows GPU passthrough, and humanize actionability + per-call human_config."""

import asyncio
import json
import os
import warnings

import pytest
from playwright.sync_api import TimeoutError as PlaywrightTimeoutError

from crimson import DefaultAddons, _humanize_playwright as hp, sync_api, utils
from crimson.exceptions import InvalidAddonPath
from crimson.humanize import (
    CHANNELS,
    current_human_config,
    myuri,
    neuromotor,
    neuromotor_all,
    neuromotor_keyboard,
    raw,
)


@pytest.fixture(autouse=True)
def linux_host(monkeypatch):
    monkeypatch.setattr(utils, 'OS_NAME', 'lin')


def config_of(launch):
    return utils.launch_config(launch)


def _extension(path):
    path.mkdir(parents=True)
    (path / 'manifest.json').write_text(json.dumps({'manifest_version': 3, 'name': 'x', 'version': '1'}))
    return str(path)


# ---- extension_paths -------------------------------------------------------


def test_extension_paths_loads_single_and_multiple_alongside_addons(options, tmp_path):
    a = _extension(tmp_path / 'a')
    b = _extension(tmp_path / 'b')
    c = _extension(tmp_path / 'c')

    single = options(os='linux', extension_paths=a)
    assert f'--load-extension={a}' in single['args']
    disabled = next(arg for arg in single['args'] if arg.startswith('--disable-features='))
    assert 'DisableLoadExtensionCommandLineSwitch' in disabled

    combined = options(os='linux', addons=[a], extension_paths=[a, b, c])
    assert f'--load-extension={a},{b},{c}' in combined['args']


def test_extension_paths_refuses_invalid_directory(options, tmp_path):
    empty = tmp_path / 'empty'
    empty.mkdir()
    with pytest.raises(InvalidAddonPath):
        options(os='linux', extension_paths=[str(empty)])


# ---- inline SOCKS5 + HTTP proxy credentials --------------------------------


def test_inline_socks5_proxy_string_moves_credentials_to_config(options):
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        launch = options(os='linux', proxy='socks5://alice:p%40ss%20word@203.0.113.5:1080')
    assert launch['proxy'] == {'server': 'socks5://203.0.113.5:1080'}
    assert config_of(launch)['proxy:socks5Credentials'] == {
        '203.0.113.5:1080': {'username': 'alice', 'password': 'p@ss word'}
    }
    assert not any('p@ss' in arg for arg in launch['args'])


def test_inline_socks5h_ipv6_proxy_string_normalizes(options):
    launch = options(os='linux', proxy='socks5h://bob:pw@[0:0::1]:9050', i_know_what_im_doing=True)
    assert launch['proxy'] == {'server': 'socks5://[::1]:9050'}
    assert config_of(launch)['proxy:socks5Credentials'] == {
        '[::1]:9050': {'username': 'bob', 'password': 'pw'}
    }


def test_inline_http_proxy_string_splits_credentials_for_playwright(options):
    launch = options(os='linux', proxy='http://carol:s%40cret@127.0.0.1:3128')
    assert launch['proxy'] == {
        'server': 'http://127.0.0.1:3128',
        'username': 'carol',
        'password': 's@cret',
    }
    assert 'proxy:socks5Credentials' not in config_of(launch)


def test_inline_socks5_in_dict_server_is_extracted(options):
    launch = options(os='linux', proxy={'server': 'socks5://dave:pw@127.0.0.1:1080', 'bypass': 'localhost'})
    assert launch['proxy'] == {'server': 'socks5://127.0.0.1:1080', 'bypass': 'localhost'}
    assert config_of(launch)['proxy:socks5Credentials'] == {
        '127.0.0.1:1080': {'username': 'dave', 'password': 'pw'}
    }


# ---- geoip=True zero-extra-call WebRTC injection & webrtc_ip="auto" --------


def test_geoip_true_with_proxy_injects_webrtc_ip_with_single_lookup(options, monkeypatch):
    from camoucore.locales import Geolocation, Locale

    calls = []

    def fake_public_ip(proxy=None):
        calls.append(proxy)
        return '198.51.100.42'

    monkeypatch.setattr(utils, 'geoip_allowed', lambda: None)
    monkeypatch.setattr(utils, 'public_ip', fake_public_ip)
    monkeypatch.setattr(
        utils,
        'get_geolocation',
        lambda ip, geoip_db=None: Geolocation(
            locale=Locale(language='de', region='DE'),
            longitude=13.4,
            latitude=52.5,
            timezone='Europe/Berlin',
        ),
    )

    launch = options(
        os='linux',
        proxy='socks5://u:p@203.0.113.9:1080',
        geoip=True,
    )
    assert calls == ['socks5://u:p@203.0.113.9:1080']
    cfg = config_of(launch)
    assert cfg['webrtc:ipv4'] == '198.51.100.42'
    assert cfg['timezone'] == 'Europe/Berlin'
    assert launch['proxy'] == {'server': 'socks5://203.0.113.9:1080'}
    assert cfg['proxy:socks5Credentials'] == {'203.0.113.9:1080': {'username': 'u', 'password': 'p'}}


def test_webrtc_ip_auto_reuses_geoip_with_zero_extra_calls(options, monkeypatch):
    from camoucore.locales import Geolocation, Locale

    calls = []

    def fake_public_ip(proxy=None):
        calls.append(proxy)
        return '203.0.113.77'

    monkeypatch.setattr(utils, 'geoip_allowed', lambda: None)
    monkeypatch.setattr(utils, 'public_ip', fake_public_ip)
    monkeypatch.setattr(utils, 'public_ipv6', lambda: None)
    monkeypatch.setattr(
        utils,
        'get_geolocation',
        lambda ip, geoip_db=None: Geolocation(
            locale=Locale(language='en', region='US'),
            longitude=-74.0,
            latitude=40.7,
            timezone='America/New_York',
        ),
    )

    direct = options(os='linux', geoip=True, webrtc_ip='auto')
    assert len(calls) == 1
    assert config_of(direct)['webrtc:ipv4'] == '203.0.113.77'

    no_geoip = options(os='linux', webrtc_ip='auto')
    assert len(calls) == 2
    assert config_of(no_geoip)['webrtc:ipv4'] == '203.0.113.77'

    explicit_v6 = options(os='linux', webrtc_ip='2001:db8::9')
    assert len(calls) == 2
    assert config_of(explicit_v6)['webrtc:ipv6'] == '2001:db8::9'


def test_new_context_accepts_inline_socks5_proxy_string(bundle, monkeypatch):
    from camoucore.locales import Geolocation, Locale

    calls = []
    monkeypatch.setattr(utils, 'geoip_allowed', lambda: None)
    monkeypatch.setattr(utils, 'public_ip', lambda proxy=None: (calls.append(proxy), '198.51.100.88')[1])
    monkeypatch.setattr(
        utils,
        'get_geolocation',
        lambda ip, geoip_db=None: Geolocation(
            locale=Locale(language='fr', region='FR'),
            longitude=2.3,
            latitude=48.8,
            timezone='Europe/Paris',
        ),
    )
    launch = utils.launch_options(
        executable_path=bundle,
        exclude_addons=[DefaultAddons.UBO],
        os='linux',
        headless=True,
        locale='en-US',
    )
    identity, langs = utils.context_identity(launch, proxy='socks5://ctxu:ctxp@203.0.113.10:1080')
    assert calls == ['socks5://ctxu:ctxp@203.0.113.10:1080']
    assert identity['webrtc:ipv4'] == '198.51.100.88'
    assert identity['proxy:socks5Credentials'] == {'203.0.113.10:1080': {'username': 'ctxu', 'password': 'ctxp'}}
    assert langs[0] == 'fr-FR'

    ctx_opts = utils.new_context_options({}, identity, proxy='socks5://ctxu:ctxp@203.0.113.10:1080')
    assert ctx_opts['proxy'] == {'server': 'socks5://203.0.113.10:1080'}


# ---- native Windows GPU passthrough & license_key --------------------------


def test_native_gpu_passthrough_on_windows_omits_gpu_keys(options, monkeypatch):
    monkeypatch.setattr(utils, 'OS_NAME', 'win')
    monkeypatch.setattr(utils, 'host_gpu', lambda *a: pytest.fail('should not probe host GPU'))
    launch = options(os='windows', native_gpu=True)
    cfg = config_of(launch)
    assert not any(k.startswith(('webGl:', 'webGl2:', 'webGpu:')) for k in cfg)


def test_native_gpu_refused_on_non_windows_or_conflicting_options(options):
    with pytest.raises(ValueError, match='native Windows'):
        options(os='linux', native_gpu=True)
    with pytest.raises(ValueError, match='cannot be combined'):
        options(os='linux', native_gpu=True, block_webgl=True, i_know_what_im_doing=True)


def test_account_key_stays_in_launcher(options):
    from test_licensing import _make_signed_lease

    lease, _ = _make_signed_lease(os.urandom(32))
    launch = options(os='linux', license_key='test-key-123', lease=lease)
    assert 'CRIMSON_LICENSE_KEY' not in launch['env']
    assert launch['env']['CRIMSON_LEASE'] == lease


def test_network_profile_and_auto_rtt_coherence(options, monkeypatch):
    import orjson

    from crimson import utils

    def cfg_of(opt):
        raw = ''.join(opt['env'][k] for k in sorted(opt['env'], key=lambda k: int(k.split('_')[-1]) if k.startswith('CRIMSON_CONFIG_') else 0) if k.startswith('CRIMSON_CONFIG_'))
        return orjson.loads(raw)

    # 1. Explicit 4G network profile
    opt_4g = options(os='windows', network_profile='4g')
    c_4g = cfg_of(opt_4g)
    assert c_4g['connection.rtt'] == 110
    assert c_4g['connection.downlink'] == 8.5
    assert c_4g['connection.effectiveType'] == '4g'

    # 2. Explicit 3G network profile
    opt_3g = options(os='windows', network_profile='3g')
    c_3g = cfg_of(opt_3g)
    assert c_3g['connection.rtt'] == 300
    assert c_3g['connection.downlink'] == 1.4
    assert c_3g['connection.effectiveType'] == '3g'

    # 3. Unknown profile raises ValueError
    with pytest.raises(ValueError, match='network_profile'):
        options(os='windows', network_profile='invalid-net')

    # 4. Piggybacked proxy GeoIP RTT measurement sets coherent connection.* keys
    class _FakeGeo:
        def as_config(self):
            return {
                'timezone': 'America/New_York',
                'locale:language': 'en',
                'locale:region': 'US',
            }

    ticks = iter([10.0, 10.750])  # 750ms cold proxy tunnel (~5 RTTs) -> 150ms single-hop RTT (4G, 8.5 Mbps)
    monkeypatch.setattr(utils, 'geoip_allowed', lambda: None)
    monkeypatch.setattr(utils.time, 'monotonic', lambda: next(ticks, 10.750))
    monkeypatch.setattr(utils, 'public_ip', lambda proxy=None: '93.184.216.34')
    monkeypatch.setattr(utils, 'get_geolocation', lambda ip, geoip_db=None: _FakeGeo())
    opt_auto = options(
        os='windows',
        geoip=True,
        proxy='socks5://user:pass@198.51.100.1:1080',
        i_know_what_im_doing=True,
    )
    c_auto = cfg_of(opt_auto)
    assert c_auto['connection.rtt'] == 150
    assert c_auto['connection.downlink'] == 8.5
    assert c_auto['connection.effectiveType'] == '4g'

    # 5. Slow cold proxy probes (1350ms, 2200ms, 3500ms) on desktop NEVER poison effectiveType to 3g/2g/slow-2g
    for cold_sec in (1.350, 2.200, 3.500):
        slow_ticks = iter([20.0, 20.0 + cold_sec])
        monkeypatch.setattr(utils.time, 'monotonic', lambda it=slow_ticks, end=20.0 + cold_sec: next(it, end))
        opt_slow = options(
            os='windows',
            geoip=True,
            proxy='http://user:pass@198.51.100.1:8080',
            i_know_what_im_doing=True,
        )
        c_slow = cfg_of(opt_slow)
        assert c_slow['connection.effectiveType'] == '4g'
        assert 50 <= c_slow['connection.rtt'] <= 200
        assert c_slow['connection.rtt'] % 50 == 0
        assert c_slow['connection.downlink'] >= 5.5

    # 6. Explicit caller network_profile="2g" or "slow-2g" is still honored on desktop
    c_explicit_2g = cfg_of(options(os='windows', network_profile='2g'))
    assert c_explicit_2g['connection.effectiveType'] == '2g'
    assert c_explicit_2g['connection.downlink'] == 0.25


def test_rotate_identity_and_gpu_vendor_family_rotation(options, monkeypatch):
    import orjson

    from crimson import utils

    def cfg_of(opt):
        raw = ''.join(
            opt['env'][k]
            for k in sorted(
                opt['env'],
                key=lambda k: int(k.split('_')[-1]) if k.startswith('CRIMSON_CONFIG_') else 0,
            )
            if k.startswith('CRIMSON_CONFIG_')
        )
        return orjson.loads(raw)

    # rotate_identity=True skips host_gpu pinning and populates all 4 diversity tokens + cpu:pinCores
    monkeypatch.setattr(utils, 'host_gpu', lambda *a, **kw: pytest.fail('host_gpu must not be probed'))
    opt_rot = options(os='windows', rotate_identity=True)
    c_rot = cfg_of(opt_rot)
    assert len(c_rot['canvas:farblingToken']) == 32
    assert len(c_rot['webGl:farblingToken']) == 32
    assert len(c_rot['AudioContext:profileToken']) == 32
    assert len(c_rot['fonts:metricToken']) == 32
    assert c_rot['cpu:pinCores'] is True

    # webgl_config="nvidia" draws an NVIDIA GPU and activates multi-identity tokens
    opt_nv = options(os='windows', webgl_config='nvidia')
    c_nv = cfg_of(opt_nv)
    assert 'nvidia' in f"{c_nv['webGl:vendor']} {c_nv['webGl:renderer']}".lower()
    assert len(c_nv['webGl:farblingToken']) == 32

    # Invalid string preset raises ValueError
    with pytest.raises(ValueError, match='webgl_config'):
        options(os='windows', webgl_config='voodoo3dfx')

    # canvas_noise=False with rotate_identity=True omits client-side canvas/WebGL/TextMetrics readback noise
    opt_clean_rot = options(os='windows', webgl_config='nvidia', rotate_identity=True, canvas_noise=False, locale='en-US')
    c_clean_rot = cfg_of(opt_clean_rot)
    assert 'canvas:farblingToken' not in c_clean_rot
    assert 'webGl:farblingToken' not in c_clean_rot
    assert 'fonts:metricToken' not in c_clean_rot
    assert len(c_clean_rot['AudioContext:profileToken']) == 32
    assert c_clean_rot['cpu:pinCores'] is True

    # Contexts spawned from a canvas_noise=False rotated launch also keep readback unfarbled
    ctx_id, _ = utils.context_identity(opt_clean_rot)
    assert 'canvas:farblingToken' not in ctx_id
    assert 'webGl:farblingToken' not in ctx_id
    assert 'fonts:metricToken' not in ctx_id

    # native_gpu=True with rotate_identity=True on Windows host keeps native GPU & unfarbled readback
    monkeypatch.setattr(utils, 'OS_NAME', 'win')
    opt_nat_rot = options(os='windows', native_gpu=True, rotate_identity=True)
    c_nat_rot = cfg_of(opt_nat_rot)
    assert not any(k.startswith(('webGl:', 'webGl2:', 'webGpu:')) for k in c_nat_rot)
    assert 'canvas:farblingToken' not in c_nat_rot
    assert 'fonts:metricToken' not in c_nat_rot
    assert 'AudioContext:profileToken' not in c_nat_rot
    assert c_nat_rot['cpu:pinCores'] is True


# ---- humanize actionability + per-call human_config ------------------------


class _ActionableLocator:
    """Fake Playwright locator that implements wait_for, is_enabled, and bounding_box."""

    def __init__(self, page, selector):
        self._page = page
        self.selector = selector

    @property
    def page(self):
        return self._page

    @property
    def first(self):
        return self

    def wait_for(self, *, state='visible', timeout=None):
        self._page.log.append(('wait_for', self.selector, state))
        return self._page.ret()

    def is_enabled(self, *, timeout=None):
        self._page.log.append(('is_enabled', self.selector))
        val = self._page.enabled_seq.pop(0) if self._page.enabled_seq else True
        return self._page.ret(val)

    def bounding_box(self, *, timeout=None):
        self._page.log.append(('bounding_box', self.selector))
        box = self._page.box_seq.pop(0) if self._page.box_seq else {'x': 100, 'y': 100, 'width': 80, 'height': 30}
        return self._page.ret(box)

    def click(self, *, force=None, timeout=None, trial=None, position=None, button=None, click_count=None, modifiers=None):
        self._page.log.append(('raw_click', self.selector))
        return self._page.ret()

    def dblclick(self, *, force=None, timeout=None, trial=None, position=None, button=None, modifiers=None):
        self._page.log.append(('raw_dblclick', self.selector))
        return self._page.ret()

    def hover(self, *, force=None, timeout=None, trial=None, position=None, modifiers=None):
        self._page.log.append(('raw_hover', self.selector))
        return self._page.ret()

    def check(self, *, force=None, timeout=None, trial=None, position=None):
        self._page.log.append(('raw_check', self.selector))
        return self._page.ret()

    def uncheck(self, *, force=None, timeout=None, trial=None, position=None):
        self._page.log.append(('raw_uncheck', self.selector))
        return self._page.ret()

    def fill(self, value, *, force=None, timeout=None):
        self._page.log.append(('raw_fill', self.selector, value))
        return self._page.ret()

    def type(self, text, *, delay=None, timeout=None):
        self._page.log.append(('raw_type', self.selector, text))
        return self._page.ret()

    def press_sequentially(self, text, *, delay=None, timeout=None):
        self._page.log.append(('raw_press_sequentially', self.selector, text))
        return self._page.ret()

    def press(self, key, *, delay=None, timeout=None):
        self._page.log.append(('raw_press', self.selector, key))
        return self._page.ret()

    def scroll_into_view_if_needed(self, *, timeout=None):
        self._page.log.append(('raw_scroll', self.selector))
        return self._page.ret()

    def select_text(self, *, force=None, timeout=None):
        return self._page.ret()

    def focus(self, *, timeout=None):
        return self._page.ret()

    def is_checked(self, *, timeout=None):
        return self._page.ret(False)

    def evaluate(self, expr, arg=None, *, timeout=None):
        from myuri.page_functions import HIT_TEST_JS, SCROLL_PLAN_JS
        from crimson.driver_defaults import FILL_NEEDS_CLICK

        if expr == hp._FRAME_ORIGIN:
            return self._page.ret(None)
        if expr == HIT_TEST_JS:
            return self._page.ret(None)
        if expr == FILL_NEEDS_CLICK:
            return self._page.ret(False)
        if expr == SCROLL_PLAN_JS:
            box = {'x': 100, 'y': 100, 'width': 80, 'height': 30}
            return self._page.ret({
                'inView': True, 'deltaY': 0, 'hoverX': 500, 'hoverY': 350,
                'isPage': True, 'region': box, 'box': box, 'borders': [0, 0],
            })
        return self._page.ret(None)


def _make_actionable_page(humanize_setting, monkeypatch):
    clock = [0.0]

    def sleep(host, ms):
        clock[0] += ms
        return host.page.ret()

    monkeypatch.setattr(hp._Host, 'now', lambda host: clock[0])
    monkeypatch.setattr(hp._Host, 'sleep', sleep)

    class Page:
        def __init__(self):
            self.log = []
            self.enabled_seq = []
            self.box_seq = []
            self._impl_obj = type('I', (), {'_timeout_settings': type('T', (), {'timeout': lambda _: 5000})()})()
            self.main_frame = type('F', (), {
                'page': self,
                'locator': lambda _s, sel: self.locator(sel),
                **{name: (lambda _s, *a, **kw: None) for name in hp._PAGE_ROUTES},
            })()
            self.mouse = type('M', (), {
                'move': lambda _s, x, y, **kw: self.log.append(('mouse.move', x, y)),
                'down': lambda _s, **kw: self.log.append(('mouse.down',)),
                'up': lambda _s, **kw: self.log.append(('mouse.up',)),
                'wheel': lambda _s, dx, dy: self.log.append(('mouse.wheel', dx, dy)),
                'click': lambda _s, x, y, **kw: self.log.append(('mouse.click', x, y)),
                'dblclick': lambda _s, x, y, **kw: self.log.append(('mouse.dblclick', x, y)),
            })()
            self.keyboard = type('K', (), {
                'down': lambda _s, k: self.log.append(('keyboard.down', k)),
                'up': lambda _s, k: self.log.append(('keyboard.up', k)),
                'insert_text': lambda _s, t: self.log.append(('keyboard.insert_text', t)),
                'type': lambda _s, t, **kw: self.log.append(('keyboard.type', t)),
                'press': lambda _s, k, **kw: self.log.append(('keyboard.press', k)),
            })()
            for name in hp._PAGE_ROUTES:
                setattr(self, name, lambda selector, *a, **kw: None)

        def ret(self, v=None):
            return v

        def locator(self, selector):
            return _ActionableLocator(self, selector)

        def evaluate(self, expr, arg=None):
            return [1000, 700]

    page = Page()
    ctx = type('C', (), {'pages': [page], 'on': lambda _s, *a: None})()
    hp.attach(ctx, humanize_setting, 'linux', is_async=False)
    return page, clock


def test_actionability_waits_for_visible_enabled_and_stable(monkeypatch):
    page, clock = _make_actionable_page(neuromotor_all(seed=42), monkeypatch)
    # Disabled twice, then enabled; box moves once, then settles.
    page.enabled_seq = [False, False, True]
    page.box_seq = [
        {'x': 50, 'y': 100, 'width': 80, 'height': 30},
        {'x': 100, 'y': 100, 'width': 80, 'height': 30},
        {'x': 100, 'y': 100, 'width': 80, 'height': 30},
    ]

    page.locator('#btn').click()

    events = [e[0] for e in page.log]
    assert 'wait_for' in events
    assert events.count('is_enabled') == 3
    assert events.count('bounding_box') == 3
    assert events.index('wait_for') < events.index('is_enabled') < events.index('bounding_box') < events.index('mouse.down')


def test_actionability_times_out_when_element_stays_disabled(monkeypatch):
    page, _ = _make_actionable_page(neuromotor_all(seed=42), monkeypatch)
    page.enabled_seq = [False] * 50

    with pytest.raises(PlaywrightTimeoutError, match='element is not enabled'):
        page.locator('#btn').click(timeout=100)


def test_actionability_skipped_on_force_or_human_config_false(monkeypatch):
    page, _ = _make_actionable_page(neuromotor_all(seed=42), monkeypatch)
    page.enabled_seq = [False] * 10

    page.locator('#btn').click(force=True)
    assert not any(e[0] == 'wait_for' for e in page.log)

    page.log.clear()
    page.locator('#btn').click(human_config={'actionability': False})
    assert not any(e[0] == 'wait_for' for e in page.log)


def test_per_call_human_config_overrides_and_resets(monkeypatch):
    seen_configs = []

    def move(page, x, y, *, default, rng, play):
        seen_configs.append(dict(current_human_config() or {}))
        return play([('move', x, y, 1)])

    page, _ = _make_actionable_page(
        {'mouse': myuri(move=move), 'keyboard': neuromotor_keyboard(wpm=60, typo_prob=0.0), 'scroll': raw(), 'seed': 7},
        monkeypatch,
    )

    # 1. Per-call neuromotor / custom override is visible inside the part.
    page.mouse.move(100, 200, human_config={'overshoot_prob': 0.0, 'duration_scale': 0.5})
    assert seen_configs == [{'overshoot_prob': 0.0, 'duration_scale': 0.5}]
    assert current_human_config() is None

    # 2. Per-call human_config=False bypasses humanization for one call.
    page.log.clear()
    page.locator('#btn').click(human_config=False)
    assert ('raw_click', '#btn') in page.log

    # 3. Per-call channel override swaps mouse to raw() for one call only.
    page.log.clear()
    page.mouse.move(10, 20, human_config={'mouse': raw()})
    assert page.log == [('mouse.move', 10, 20)]
    assert len(seen_configs) == 1

    # 4. Subsequent call uses original humanized engine again.
    page.mouse.move(30, 40)
    assert len(seen_configs) == 2 and seen_configs[-1] == {}

    # 5. Unknown key raises ValueError.
    with pytest.raises(ValueError, match='unknown key'):
        page.mouse.move(30, 40, human_config={'bogus_key': 1})


def test_pin_cpu_cores_delegates_to_per_renderer_0080_without_driver_pin(monkeypatch):
    import asyncio
    from types import SimpleNamespace
    import orjson
    import camoucore.cpu_affinity as cpu_affinity
    from crimson import async_api, switches, sync_api, utils, widevine

    assert 'SpareRendererForSitePerProcess' not in switches.LAUNCHER_DISABLED_FEATURES

    monkeypatch.setattr(utils, 'OS_NAME', 'win')
    monkeypatch.setattr(utils, 'host_gpu', lambda *a, **kw: pytest.fail('skip'))
    monkeypatch.setattr(utils, 'resolve_version', lambda *a, **kw: '159.0.8154.112')
    monkeypatch.setattr(utils, 'build_product', lambda *a, **kw: 'chrome')
    monkeypatch.setattr(cpu_affinity, 'supported', lambda: True)
    monkeypatch.setattr(cpu_affinity, 'host_cores', lambda: list(range(20)))
    monkeypatch.setattr(widevine, 'maybe_ensure_widevine_for_launch', lambda *a, **kw: None)

    fake_opts = {
        'executable_path': '/fake/crimson',
        'args': [],
        'env': {
            'CRIMSON_CONFIG_1': orjson.dumps(
                {
                    'navigator.userAgent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36',
                    'navigator.hardwareConcurrency': 2,
                    'cpu:pinCores': True,
                }
            ).decode('utf-8'),
        },
    }

    pin_calls = []
    monkeypatch.setattr(cpu_affinity, 'pin', lambda pid, count: pin_calls.append((pid, count)))
    monkeypatch.setattr(cpu_affinity, 'restore', lambda *a: None)

    # explicit pin_cpu_cores=True without rotate_identity still writes cpu:pinCores
    drawn = utils.launch_options(
        os='windows',
        executable_path='/fake/crimson',
        native_gpu=True,
        pin_cpu_cores=True,
        exclude_addons=['UBO'],
        config={'navigator.hardwareConcurrency': 2},
        i_know_what_im_doing=True,
    )
    assert utils.launch_config(drawn)['cpu:pinCores'] is True

    # Neither sync nor async launch pins the Playwright driver when cpu:pinCores is True
    class _SyncBrowser:
        pass

    sync_pw = SimpleNamespace(
        chromium=SimpleNamespace(launch=lambda **kw: _SyncBrowser()),
        _impl_obj=SimpleNamespace(_connection=SimpleNamespace(_transport=SimpleNamespace(_proc=SimpleNamespace(pid=4242)))),
    )
    monkeypatch.setattr(sync_api, 'attach_context_defaults', lambda *a: None)
    monkeypatch.setattr(sync_api, 'warn_addons_without_profile', lambda *a: None)
    monkeypatch.setattr(sync_api, 'sync_attach_vd', lambda b, vd: b)
    sync_api._launch(sync_pw, None, True, fake_opts, False, False, {'pin_cpu_cores': True})
    assert pin_calls == []

    async def _async_launch(**kw):
        return _SyncBrowser()

    async_pw = SimpleNamespace(
        chromium=SimpleNamespace(launch=_async_launch),
        _impl_obj=SimpleNamespace(_connection=SimpleNamespace(_transport=SimpleNamespace(_proc=SimpleNamespace(pid=4242)))),
    )
    monkeypatch.setattr(async_api, 'attach_context_defaults', lambda *a: None)
    monkeypatch.setattr(async_api, 'warn_addons_without_profile', lambda *a: None)

    async def _async_vd(b, vd):
        return b

    monkeypatch.setattr(async_api, 'async_attach_vd', _async_vd)
    asyncio.run(async_api._new_browser(async_pw, None, True, fake_opts, False, False, {'pin_cpu_cores': True}))
    assert pin_calls == []

    # Legacy configs without cpu:pinCores still pin the driver
    legacy_opts = {
        'executable_path': '/fake/crimson',
        'args': [],
        'env': {
            'CRIMSON_CONFIG_1': orjson.dumps(
                {
                    'navigator.userAgent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36',
                    'navigator.hardwareConcurrency': 2,
                }
            ).decode('utf-8'),
        },
    }
    sync_api._launch(sync_pw, None, True, legacy_opts, False, False, {'pin_cpu_cores': True})
    assert pin_calls == [(4242, 2)]
