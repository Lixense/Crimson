"""Tests for first-class `crimson` package exports, `pyproject.toml` wiring,
`ContextPool` / `AsyncContextPool`, and covered-input keyboard focus."""

from __future__ import annotations

import asyncio
from pathlib import Path
import threading
import tomllib

import pytest

import crimson
from crimson import (
    AsyncContextPool,
    AsyncCrimson,
    AsyncNewBrowser,
    AsyncNewContext,
    ContextPool,
    Crimson,
    CrimsonChrome,
    DefaultAddons,
    NewBrowser,
    NewContext,
    Screen,
    build_selenium_options,
    build_selenium_spec,
    humanize_browser,
    launch_options,
    myuri,
    neuromotor,
    neuromotor_all,
    raw,
)
from crimson.async_api import AsyncCrimson as SubAsyncCrimson
from crimson.exceptions import IncoherentIdentity
from crimson.fingerprints import Screen as SubScreen
from crimson.humanize import neuromotor_all as sub_neuromotor_all
from crimson.pool import ContextPool as SubContextPool
from crimson.selenium import CrimsonChrome as SubCrimsonChrome
from crimson.sync_api import Crimson as SubCrimson


# ---- crimson brand exports & pyproject wiring ------------------------------


def test_crimson_package_exports_and_backwards_compat():
    from crimson import AsyncCrimson, Crimson

    assert issubclass(Crimson, Crimson)
    assert issubclass(AsyncCrimson, AsyncCrimson)
    assert SubCrimson is Crimson
    assert SubAsyncCrimson is AsyncCrimson
    assert SubContextPool is ContextPool
    assert SubCrimsonChrome is CrimsonChrome
    assert SubScreen is Screen
    assert sub_neuromotor_all is neuromotor_all
    assert callable(NewBrowser) and callable(AsyncNewBrowser)
    assert callable(NewContext) and callable(AsyncNewContext)
    assert callable(build_selenium_options) and callable(build_selenium_spec)
    assert callable(launch_options) and callable(humanize_browser)
    assert callable(myuri) and callable(raw) and callable(neuromotor)
    assert DefaultAddons.UBO is not None
    assert issubclass(IncoherentIdentity, ValueError)
    assert 'Crimson' in crimson.__all__ and 'ContextPool' in crimson.__all__


def test_pyproject_ships_crimson_and_crimson_packages_and_scripts():
    pyproject_path = Path(__file__).resolve().parents[1] / 'pyproject.toml'
    data = tomllib.loads(pyproject_path.read_text(encoding='utf-8'))
    poetry_cfg = data['tool']['poetry']
    assert poetry_cfg['name'] in ('crimson', 'crimsonbrowser')
    packages = poetry_cfg['packages']
    assert {'include': 'crimson', 'from': 'src'} in packages
    assert {'include': 'crimsonbrowser', 'from': 'src'} in packages
    scripts = poetry_cfg['scripts']
    assert scripts['crimson'] == 'crimson.__main__:cli'
    assert scripts['crimsonbrowser'] == 'crimsonbrowser.__main__:cli'


# ---- ContextPool (sync) ----------------------------------------------------


class _FakePage:
    def __init__(self, ctx: '_FakeCtx') -> None:
        self.ctx = ctx
        self.closed = False

    def close(self) -> None:
        self.closed = True
        if self in self.ctx.pages:
            self.ctx.pages.remove(self)


class _FakeCtx:
    def __init__(self, idx: int, options: dict) -> None:
        self.idx = idx
        self.options = options
        self.pages: list[_FakePage] = []
        self.cookies_cleared = 0
        self._closed = False

    def new_page(self) -> _FakePage:
        page = _FakePage(self)
        self.pages.append(page)
        return page

    def clear_cookies(self) -> None:
        self.cookies_cleared += 1

    def close(self) -> None:
        self._closed = True


def _sync_factory():
    created: list[_FakeCtx] = []
    lock = threading.Lock()

    def make(_browser, **opts):
        with lock:
            ctx = _FakeCtx(len(created), opts)
            created.append(ctx)
            return ctx

    return created, make


def test_sync_context_pool_reuse_max_uses_max_age_and_page_cleanup():
    now = [100.0]
    created, factory = _sync_factory()

    with ContextPool(
        object(),
        max_size=2,
        max_uses=2,
        max_age_seconds=30.0,
        clear_cookies_on_release=True,
        new_context_fn=factory,
        clock=lambda: now[0],
        locale='en-US',
    ) as pool:
        # Lease 1: creates ctx 0, opens a page.
        with pool.acquire() as ctx0:
            p0 = ctx0.new_page()
            assert ctx0.idx == 0 and ctx0.options == {'locale': 'en-US'}
            assert pool.in_use_count == 1 and pool.size == 1

        # Released after 1 use (< max_uses=2): open page closed, cookies cleared, kept idle.
        assert p0.closed is True
        assert ctx0.cookies_cleared == 1
        assert pool.idle_count == 1 and pool.total_rotated == 0

        # Lease 2: reuses warm ctx 0; on release uses == 2 == max_uses -> rotated!
        with pool.acquire() as ctx_reused:
            assert ctx_reused is ctx0
        assert ctx0._closed is True
        assert pool.idle_count == 0 and pool.total_rotated == 1

        # Lease 3: spawns ctx 1; advance clock past max_age_seconds while idle.
        with pool.acquire() as ctx1:
            assert ctx1.idx == 1
        assert pool.idle_count == 1 and not ctx1._closed

        now[0] += 35.0
        with pool.acquire() as ctx2:
            assert ctx1._closed is True
            assert ctx2.idx == 2
            assert pool.total_rotated == 2

    assert created[-1]._closed is True
    assert pool.closed is True
    with pytest.raises(RuntimeError, match='closed'):
        pool.acquire()


def test_sync_context_pool_dedicated_override_and_invalidate():
    created, factory = _sync_factory()
    pool = ContextPool(object(), max_size=1, new_context_fn=factory)

    with pool.acquire() as ctx0:
        assert ctx0.idx == 0
    assert pool.idle_count == 1

    # Per-acquire override evicts idle ctx0 to stay within max_size=1 and retires on exit.
    with pool.acquire(locale='fr-FR') as custom:
        assert ctx0._closed is True
        assert custom.options == {'locale': 'fr-FR'}
        assert pool.size == 1
    assert custom._closed is True
    assert pool.idle_count == 0

    # Explicit invalidate() forces rotation on exit.
    with pool.acquire() as ctx2:
        pool.invalidate(ctx2)
    assert ctx2._closed is True
    pool.close()
    assert len(created) == 3


def test_context_pool_validates_parameters():
    with pytest.raises(ValueError, match='max_size'):
        ContextPool(object(), max_size=0)
    with pytest.raises(ValueError, match='max_uses'):
        ContextPool(object(), max_uses=0)
    with pytest.raises(ValueError, match='max_age_seconds'):
        ContextPool(object(), max_age_seconds=-5)


# ---- AsyncContextPool / async ContextPool ----------------------------------


class _AsyncFakePage:
    def __init__(self, ctx: '_AsyncFakeCtx') -> None:
        self.ctx = ctx
        self.closed = False

    async def close(self) -> None:
        await asyncio.sleep(0)
        self.closed = True
        if self in self.ctx.pages:
            self.ctx.pages.remove(self)


class _AsyncFakeCtx:
    def __init__(self, idx: int, options: dict) -> None:
        self.idx = idx
        self.options = options
        self.pages: list[_AsyncFakePage] = []
        self._closed = False

    async def new_page(self) -> _AsyncFakePage:
        page = _AsyncFakePage(self)
        self.pages.append(page)
        return page

    async def close(self) -> None:
        await asyncio.sleep(0)
        self._closed = True


class _AsyncFakeBrowser:
    async def new_context(self, **kwargs):
        return kwargs


def test_async_context_pool_enforces_max_size_concurrency_and_recovers_errors():
    async def run() -> None:
        created: list[_AsyncFakeCtx] = []
        fail_next = [False]
        peak_active = 0
        current_active = 0

        async def make(_browser, **opts):
            await asyncio.sleep(0.005)
            if fail_next[0]:
                fail_next[0] = False
                raise RuntimeError('transient proxy error')
            ctx = _AsyncFakeCtx(len(created), opts)
            created.append(ctx)
            return ctx

        async with AsyncContextPool(_AsyncFakeBrowser(), max_size=3, max_uses=3, new_context_fn=make) as pool:
            # Verify failed creation frees the slot for later callers.
            fail_next[0] = True
            with pytest.raises(RuntimeError, match='transient proxy error'):
                async with pool.acquire():
                    pass
            assert pool.size == 0

            async def worker() -> int:
                nonlocal peak_active, current_active
                async with pool.acquire() as ctx:
                    current_active += 1
                    peak_active = max(peak_active, current_active)
                    assert pool.in_use_count <= 3
                    assert pool.size <= 3
                    await ctx.new_page()
                    await asyncio.sleep(0.008)
                    current_active -= 1
                    return ctx.idx

            results = await asyncio.gather(*(worker() for _ in range(9)))
            assert len(results) == 9
            assert peak_active == 3
            # 9 leases with max_uses=3 across max_size=3 contexts -> exactly 3 contexts created & rotated!
            assert pool.total_created == 3
            assert pool.total_rotated == 3
            assert pool.idle_count == 0

            # Also support `lease = await pool.acquire()` style:
            lease = await pool.acquire()
            assert lease.uses == 1
            await lease.release()
            assert pool.idle_count == 1

        assert all(c._closed for c in created)

    asyncio.run(run())


# ---- Covered input focus fallback on humanized fill() ----------------------


def test_covered_input_still_receives_dom_focus_before_humanized_typing():
    from crimson import _humanize_playwright as hp
    from crimson.driver_defaults import FILL_NEEDS_CLICK
    from myuri.page_functions import HIT_TEST_JS, SCROLL_PLAN_JS

    events: list[tuple] = []

    class CoveredLocator:
        def __init__(self, page, selector):
            self._page = page
            self.selector = selector

        @property
        def page(self):
            return self._page

        @property
        def first(self):
            return self

        def fill(self, value, *, timeout=None, force=None):
            events.append(('raw_fill', value))

        def type(self, text, *, delay=None, timeout=None):
            events.append(('raw_type', text))

        def press_sequentially(self, text, *, delay=None, timeout=None):
            events.append(('raw_press_seq', text))

        def press(self, key, *, delay=None, timeout=None):
            events.append(('raw_press', key))

        def click(self, **kw):
            events.append(('raw_click',))

        def dblclick(self, **kw):
            pass

        def hover(self, **kw):
            pass

        def check(self, **kw):
            pass

        def uncheck(self, **kw):
            pass

        def scroll_into_view_if_needed(self, *, timeout=None):
            events.append(('scroll',))

        def focus(self, *, timeout=None):
            events.append(('focus', self.selector))

        def select_text(self, *, force=None, timeout=None):
            events.append(('select_text', self.selector))

        def evaluate(self, expr, arg=None, *, timeout=None):
            if expr == FILL_NEEDS_CLICK:
                return True
            if expr == HIT_TEST_JS:
                return '<label> floating label intercepts pointer events'
            if expr == hp._FRAME_ORIGIN:
                return None
            if expr == SCROLL_PLAN_JS:
                box = {'x': 20, 'y': 20, 'width': 120, 'height': 28}
                return {
                    'inView': True, 'deltaY': 0, 'hoverX': 80, 'hoverY': 34,
                    'isPage': True, 'region': box, 'box': box, 'borders': [0, 0],
                }
            return None

    class Page:
        def __init__(self):
            self._impl_obj = type('I', (), {'_timeout_settings': type('T', (), {'timeout': lambda _: 5000})()})()
            self.main_frame = type('F', (), {
                'page': self,
                'locator': lambda _s, sel: self.locator(sel),
                **{n: (lambda _s, *a, **k: None) for n in hp._PAGE_ROUTES},
            })()
            self.mouse = type('M', (), {
                'move': lambda _s, x, y, **k: events.append(('move', x, y)),
                'down': lambda _s, **k: events.append(('down',)),
                'up': lambda _s, **k: events.append(('up',)),
                'wheel': lambda _s, dx, dy: None,
                'click': lambda _s, x, y, **k: None,
                'dblclick': lambda _s, x, y, **k: None,
            })()
            self.keyboard = type('K', (), {
                'down': lambda _s, k: events.append(('key_down', k)),
                'up': lambda _s, k: events.append(('key_up', k)),
                'insert_text': lambda _s, t: events.append(('insert_text', t)),
                'type': lambda _s, t, **kw: None,
                'press': lambda _s, k, **kw: None,
            })()
            for n in hp._PAGE_ROUTES:
                setattr(self, n, lambda sel, *a, **k: None)

        def locator(self, selector):
            return CoveredLocator(self, selector)

        def evaluate(self, expr, arg=None):
            return [1000, 700]

    page = Page()
    ctx = type('C', (), {'pages': [page], 'on': lambda _s, *a: None})()
    hp.attach(ctx, neuromotor_all(seed=11, typo_prob=0.0), 'linux', is_async=False)
    # Stub sleep on host so test finishes instantaneously.
    page._crimson_actions.host.sleep = lambda _ms: None

    page.locator('#email').fill('ok')
    names = [e[0] for e in events]
    assert 'focus' in names
    assert 'key_down' in names
    assert names.index('focus') < names.index('key_down')
