"""Comprehensive tests for all Humanization & Behavioral ML upgrades:
- locator.set_checked / page.set_checked / frame.set_checked
- locator.clear (Control+a / Meta+a on macOS -> Backspace)
- upgraded fill() (Control+a / Meta+a -> Backspace -> typing; empty "" stops after Backspace)
- locator.drag_to / page.drag_and_drop / frame.drag_and_drop (curved trajectory + pauses + finally mouse.up)
- always-wrapped PAGE_ROUTES (per-call human_config on raw() base channels)
- cross-origin iframe below-the-fold top-page wheel scroll (sync & async)
- explicit Selenium humanize guard (build_selenium_spec, build_selenium_options, CrimsonChrome)
"""

from __future__ import annotations

import asyncio
import math

import pytest
from myuri.page_functions import HIT_TEST_JS, SCROLL_PLAN_JS
from playwright.sync_api import TimeoutError as PlaywrightTimeoutError

from crimson import _humanize_playwright as hp
from crimson.driver_defaults import FILL_NEEDS_CLICK
from crimson.humanize import CHANNELS, myuri, neuromotor, neuromotor_all, raw
from crimson.selenium import CrimsonChrome, build_selenium_options, build_selenium_spec


VIEWPORT = (1000, 700)

LAYOUT = {
    '#near': {'x': 500, 'y': 300, 'width': 80, 'height': 32},
    '#src': {'x': 120, 'y': 200, 'width': 100, 'height': 60},
    '#dst': {'x': 680, 'y': 420, 'width': 120, 'height': 70},
    '#name': {'x': 40, 'y': 120, 'width': 220, 'height': 28},
    '#cb': {'x': 200, 'y': 260, 'width': 24, 'height': 24},
    '#fixed-in-scroller': {'x': 310, 'y': 146, 'width': 44, 'height': 44},
    '#truly-clipped': {'x': 310, 'y': 146, 'width': 44, 'height': 44},
    '#wide-right': {'x': 1400, 'y': 300, 'width': 120, 'height': 36},
    '#country': {'x': 180, 'y': 220, 'width': 180, 'height': 30},
}


class Recorder:
    def __init__(self, is_async: bool) -> None:
        self.is_async = is_async
        self.events: list[list] = []

    def ret(self, value=None):
        if not self.is_async:
            return value

        async def _done():
            return value

        return _done()


class FakeMouse:
    def __init__(self, page) -> None:
        self.page = page

    def _log(self, *ev):
        self.page.rec.events.append([*ev, self.page.clock[0]])
        return self.page.rec.ret()

    def move(self, x, y, *, steps=None):
        self.page.last_mouse = (x, y)
        return self._log('mouse.move', x, y)

    def down(self, *, button=None, click_count=None):
        return self._log('mouse.down', button or 'left', click_count or 1)

    def up(self, *, button=None, click_count=None):
        target = self.page.aimed
        if target is None and self.page.last_mouse is not None:
            mx, my = self.page.last_mouse
            for sel, b in LAYOUT.items():
                bx, by = b['x'] - self.page.scroll_x, b['y'] - self.page.scroll_y
                if bx <= mx <= bx + b['width'] and by <= my <= by + b['height']:
                    target = sel
                    break
        if target:
            self.page.checked ^= {target}
            self.page.focused = target
        self.page.aimed = None
        return self._log('mouse.up', button or 'left', click_count or 1)

    def wheel(self, delta_x, delta_y):
        self.page.scroll_y += delta_y
        self.page.scroll_x += delta_x
        return self._log('mouse.wheel', delta_x, delta_y)

    def click(self, x, y, *, delay=None, button=None, click_count=None):
        return self._log('mouse.click', x, y)

    def dblclick(self, x, y, *, delay=None, button=None):
        return self._log('mouse.dblclick', x, y)


class FakeKeyboard:
    def __init__(self, page) -> None:
        self.page = page

    def _log(self, *ev):
        self.page.rec.events.append([*ev, self.page.clock[0]])
        return self.page.rec.ret()

    def down(self, key):
        return self._log('keyboard.down', key)

    def up(self, key):
        return self._log('keyboard.up', key)

    def insert_text(self, text):
        return self._log('keyboard.insertText', text)

    def type(self, text, *, delay=None):
        return self._log('keyboard.type', text)

    def press(self, key, *, delay=None):
        return self._log('keyboard.press', key)


class FakeFrameElement:
    def __init__(self, page, doc_box) -> None:
        self.page = page
        self.doc_box = dict(doc_box)

    def bounding_box(self):
        return self.page.rec.ret({
            'x': self.doc_box['x'] - self.page.scroll_x,
            'y': self.doc_box['y'] - self.page.scroll_y,
            'width': self.doc_box['width'],
            'height': self.doc_box['height'],
        })

    def scroll_into_view_if_needed(self, *, timeout=None):
        box = {
            'x': self.doc_box['x'] - self.page.scroll_x,
            'y': self.doc_box['y'] - self.page.scroll_y,
            'width': self.doc_box['width'],
            'height': self.doc_box['height'],
        }
        if box['y'] < 0 or box['y'] + box['height'] > VIEWPORT[1]:
            self.page.scroll_y += box['y'] + box['height'] / 2 - VIEWPORT[1] / 2
        self.page.rec.events.append(['frameElement.scrollIntoViewIfNeeded', self.page.clock[0]])
        return self.page.rec.ret()


def make_locator_class():
    class FakeLocator:
        def __init__(self, page, selector, *, frame=None):
            self._page = page
            self.selector = selector
            self._frame = frame if frame is not None else page.main_frame

        @property
        def page(self):
            return self._page

        @property
        def first(self):
            return FakeLocator(self._page, self.selector, frame=self._frame)

        def _log(self, name, *args):
            self._page.rec.events.append([f'locator.{name}', self.selector, *args, self._page.clock[0]])
            return self._page.rec.ret()

        def _box_in_frame(self):
            if self.selector == '#missing':
                return None
            if self._frame is not self._page.main_frame:
                return dict(self._frame.elements[self.selector])
            box = dict(LAYOUT[self.selector])
            box['x'] -= self._page.scroll_x
            box['y'] -= self._page.scroll_y
            return box

        def _box_in_page(self):
            box = self._box_in_frame()
            if box is None:
                return None
            if self._frame is not self._page.main_frame:
                fbox = self._frame.top_doc_box()
                box['x'] += fbox['x'] - self._page.scroll_x
                box['y'] += fbox['y'] - self._page.scroll_y
            return box

        def click(self, *, modifiers=None, position=None, delay=None, button=None, click_count=None,
                  timeout=None, force=None, no_wait_after=None, trial=None, steps=None):
            if not trial:
                self._page.checked ^= {self.selector}
                self._page.focused = self.selector
            return self._log('click', position)

        def dblclick(self, *, modifiers=None, position=None, delay=None, button=None, timeout=None,
                     force=None, no_wait_after=None, trial=None, steps=None):
            return self._log('dblclick', position)

        def hover(self, *, modifiers=None, position=None, timeout=None, no_wait_after=None, force=None, trial=None):
            return self._log('hover', position)

        def check(self, *, position=None, timeout=None, force=None, no_wait_after=None, trial=None):
            return self._log('check', position)

        def uncheck(self, *, position=None, timeout=None, force=None, no_wait_after=None, trial=None):
            return self._log('uncheck', position)

        def set_checked(self, checked, *, position=None, timeout=None, force=None, no_wait_after=None, trial=None):
            return self._log('setChecked', checked, position)

        def clear(self, *, timeout=None, no_wait_after=None, force=None):
            return self._log('clear')

        def fill(self, value, *, timeout=None, no_wait_after=None, force=None):
            return self._log('fill', value)

        def type(self, text, *, delay=None, timeout=None, no_wait_after=None):
            return self._log('type', text)

        def press_sequentially(self, text, *, delay=None, timeout=None, no_wait_after=None):
            return self._log('pressSequentially', text)

        def press(self, key, *, delay=None, timeout=None, no_wait_after=None):
            return self._log('press', key)

        def drag_to(self, target, *, force=None, no_wait_after=None, timeout=None, trial=None,
                    source_position=None, target_position=None, steps=None):
            return self._log('dragTo', target.selector)

        def select_option(self, value=None, *, index=None, label=None, element=None,
                          timeout=None, no_wait_after=None, force=None):
            self._page.rec.events.append(['locator.selectOption', self.selector, value, timeout, self._page.clock[0]])
            chosen = [value] if isinstance(value, str) else list(value or [])
            return self._page.rec.ret(chosen)

        def scroll_into_view_if_needed(self, *, timeout=None):
            return self._log('scrollIntoViewIfNeeded')

        def select_text(self, *, force=None, timeout=None):
            return self._log('selectText')

        def focus(self, *, timeout=None):
            self._page.focused = self.selector
            return self._log('focus')

        def is_checked(self, *, timeout=None):
            return self._page.rec.ret(self.selector in self._page.checked)

        def bounding_box(self, *, timeout=None):
            return self._page.rec.ret(self._box_in_page())

        def evaluate(self, expression, arg=None, *, timeout=None):
            page = self._page
            if expression == hp._FRAME_ORIGIN:
                if self._frame is page.main_frame:
                    return page.rec.ret(None)
                fbox = self._box_in_frame()
                return page.rec.ret(None if fbox is None else [fbox['x'], fbox['y']])
            if expression == SCROLL_PLAN_JS:
                box = self._box_in_frame()
                if box is None:
                    return page.rec.ret(None)
                # CloakBrowser #593: simulate SCROLL_PLAN_JS clipping a fixed/absolute child against a scroller.
                if self.selector in ('#fixed-in-scroller', '#truly-clipped'):
                    return page.rec.ret({
                        'inView': False,
                        'deltaY': 0,
                        'hoverX': VIEWPORT[0] / 2,
                        'hoverY': VIEWPORT[1] / 2,
                        'isPage': False,
                        'region': None,
                        'box': dict(box),
                        'borders': [0, 0],
                    })
                # Inside a cross-origin iframe, the iframe's own viewport sees the element as inView=True!
                if self._frame is not page.main_frame:
                    return page.rec.ret({
                        'inView': True,
                        'deltaY': 0,
                        'hoverX': box['x'] + box['width'] / 2,
                        'hoverY': box['y'] + box['height'] / 2,
                        'isPage': True,
                        'region': dict(box),
                        'box': dict(box),
                        'borders': [0, 0],
                    })
                top, bottom = max(box['y'], 0), min(box['y'] + box['height'], VIEWPORT[1])
                left, right = max(box['x'], 0), min(box['x'] + box['width'], VIEWPORT[0])
                region = (
                    None
                    if (bottom <= top or right <= left)
                    else {'x': left, 'y': top, 'width': right - left, 'height': bottom - top}
                )
                return page.rec.ret({
                    'inView': region is not None and box['y'] >= 0 and box['y'] + box['height'] <= VIEWPORT[1],
                    'deltaY': box['y'] + box['height'] / 2 - VIEWPORT[1] * arg['finishPosition'] if (box['y'] < 0 or box['y'] + box['height'] > VIEWPORT[1]) else 0,
                    'hoverX': VIEWPORT[0] / 2,
                    'hoverY': VIEWPORT[1] / 2,
                    'isPage': True,
                    'region': region,
                    'box': dict(box),
                    'borders': [2, 3],
                })
            if expression == hp._CONTAINING_BLOCK_CLIP_JS:
                box = self._box_in_frame()
                if self.selector == '#fixed-in-scroller':
                    return page.rec.ret({'escaped': True, 'region': dict(box), 'inView': True})
                return page.rec.ret({'escaped': False})
            if expression == HIT_TEST_JS:
                page.aimed = self.selector
                return page.rec.ret(None)
            if expression == FILL_NEEDS_CLICK:
                return page.rec.ret(page.focused != self.selector)
            raise AssertionError(f'unexpected expression: {expression[:40]!r}')

    return FakeLocator


class SelectorMethods:
    def _selector_call(self, name, selector, *args):
        raise NotImplementedError

    def click(self, selector, *, strict=None, position=None, force=None, timeout=None, trial=None):
        return self._selector_call('click', selector)

    def dblclick(self, selector, *, strict=None, position=None, force=None, timeout=None, trial=None):
        return self._selector_call('dblclick', selector)

    def hover(self, selector, *, strict=None, position=None, force=None, timeout=None, trial=None):
        return self._selector_call('hover', selector)

    def check(self, selector, *, strict=None, position=None, force=None, timeout=None, trial=None):
        return self._selector_call('check', selector)

    def uncheck(self, selector, *, strict=None, position=None, force=None, timeout=None, trial=None):
        return self._selector_call('uncheck', selector)

    def set_checked(self, selector, checked, *, strict=None, position=None, force=None, timeout=None, trial=None):
        return self._selector_call('setChecked', selector, checked)

    def fill(self, selector, value, *, strict=None, force=None, timeout=None):
        return self._selector_call('fill', selector, value)

    def type(self, selector, text, *, strict=None, delay=None, timeout=None):
        return self._selector_call('type', selector, text)

    def press(self, selector, key, *, strict=None, delay=None, timeout=None):
        return self._selector_call('press', selector, key)

    def drag_and_drop(self, source, target, *, source_position=None, target_position=None,
                      force=None, no_wait_after=None, timeout=None, strict=None, trial=None, steps=None):
        return self._selector_call('dragAndDrop', source, target)

    def select_option(self, selector, value=None, *, index=None, label=None, element=None,
                      timeout=None, no_wait_after=None, force=None, strict=None):
        return self._selector_call('selectOption', selector, value)


def make_frame_class():
    class FakeFrame(SelectorMethods):
        def __init__(self, page, *, parent_frame=None, doc_box=None, elements=None):
            self.page = page
            self.parent_frame = parent_frame
            self._doc_box = doc_box
            self.elements = dict(elements or {})

        def top_doc_box(self):
            cur = self
            while cur.parent_frame is not None and cur.parent_frame is not self.page.main_frame:
                cur = cur.parent_frame
            return cur._doc_box

        def frame_element(self):
            if self._doc_box is None:
                return self.page.rec.ret(None)
            return self.page.rec.ret(FakeFrameElement(self.page, self._doc_box))

        def locator(self, selector):
            return self.page._locator_class(self.page, selector, frame=self)

        def _selector_call(self, name, selector, *args):
            return self.page._selector_call(f'frame.{name}', selector, *args)

    return FakeFrame


class FakePage(SelectorMethods):
    def __init__(self, rec, locator_class, frame_class, clock):
        self.rec = rec
        self.clock = clock
        self._locator_class = locator_class
        self._frame_class = frame_class
        self.main_frame = frame_class(self)
        self.frames = [self.main_frame]
        self.mouse = FakeMouse(self)
        self.keyboard = FakeKeyboard(self)
        self.checked: set[str] = set()
        self.aimed: str | None = None
        self.focused: str | None = None
        self.last_mouse: tuple[float, float] | None = None
        self.scroll_x = 0.0
        self.scroll_y = 0.0
        self.timeout = 5000
        self.viewport_size = {'width': VIEWPORT[0], 'height': VIEWPORT[1]}
        page = self
        self._impl_obj = type('Impl', (), {'_timeout_settings': type('T', (), {'timeout': lambda _: page.timeout})()})()

    def add_child_frame(self, doc_box, elements, *, parent=None):
        frame = self._frame_class(
            self,
            parent_frame=parent if parent is not None else self.main_frame,
            doc_box=doc_box,
            elements=elements,
        )
        self.frames.append(frame)
        return frame

    def locator(self, selector):
        return self._locator_class(self, selector, frame=self.main_frame)

    def evaluate(self, expression, arg=None):
        assert expression == hp._VIEWPORT
        return self.rec.ret(list(VIEWPORT))

    def _selector_call(self, name, selector, *args):
        self.rec.events.append([f'page.{name}', selector, *args, self.clock[0]])
        return self.rec.ret()


def make_page(monkeypatch, humanize_setting, *, os_name: str = 'linux', is_async: bool = False):
    clock = [0.0]

    def sleep(host, ms):
        clock[0] += ms
        return host.page.rec.ret()

    monkeypatch.setattr(hp._Host, 'now', lambda host: clock[0])
    monkeypatch.setattr(hp._Host, 'sleep', sleep)

    rec = Recorder(is_async)
    page = FakePage(rec, make_locator_class(), make_frame_class(), clock)
    ctx = type('Ctx', (), {'pages': [page], 'on': lambda _s, *a: None})()
    hp.attach(ctx, humanize_setting, os_name, is_async=is_async)
    return page, rec, clock


def run(rec: Recorder, value):
    return asyncio.run(value) if rec.is_async else value


# ---- 1. set_checked ---------------------------------------------------------


def test_set_checked_toggles_only_when_needed_and_respects_options(monkeypatch):
    page, rec, _ = make_page(monkeypatch, neuromotor_all(seed=7))
    # Initially unchecked -> set_checked(True) clicks once.
    page.locator('#cb').set_checked(True, position={'x': 6, 'y': 7}, force=True, timeout=2000)
    assert '#cb' in page.checked
    assert sum(1 for e in rec.events if e[0] == 'mouse.down') == 1
    moves = [e for e in rec.events if e[0] == 'mouse.move']
    # Padding-box position = (200 + 2 + 6, 260 + 3 + 7) = (208, 270)
    assert (moves[-1][1], moves[-1][2]) == (208.0, 270.0)

    # Already checked -> set_checked(True) is a no-op (zero clicks).
    before = len(rec.events)
    page.locator('#cb').set_checked(True)
    assert len(rec.events) == before

    # set_checked(False) via page route toggles off with humanized click.
    page.set_checked('#cb', False)
    assert '#cb' not in page.checked
    assert sum(1 for e in rec.events if e[0] == 'mouse.down') == 2

    # trial=True falls through to Playwright's raw set_checked.
    page.locator('#cb').set_checked(True, trial=True)
    assert any(e[0] == 'locator.setChecked' and e[1] == '#cb' for e in rec.events)


# ---- 2. clear & upgraded fill() ---------------------------------------------


@pytest.mark.parametrize('os_name, expected_mod', [('linux', 'Control'), ('windows', 'Control'), ('macos', 'Meta')])
def test_clear_and_fill_use_trusted_select_all_and_backspace(monkeypatch, os_name, expected_mod):
    page, rec, _ = make_page(monkeypatch, neuromotor_all(seed=11, typo_prob=0.0), os_name=os_name)

    # locator.clear() clicks to focus, presses Control/Meta+a, then Backspace.
    page.locator('#name').clear()
    kinds = [e[0] for e in rec.events]
    assert 'locator.clear' not in kinds
    assert 'mouse.down' in kinds
    mod_idx = next(i for i, e in enumerate(rec.events) if e[0] == 'keyboard.down' and e[1] == expected_mod)
    a_idx = next(i for i, e in enumerate(rec.events) if e[0] == 'keyboard.down' and e[1] == 'a')
    bs_idx = next(i for i, e in enumerate(rec.events) if e[0] == 'keyboard.down' and e[1] == 'Backspace')
    assert kinds.index('mouse.up') < mod_idx < a_idx < bs_idx

    # fill("ab") replaces via Control/Meta+a + Backspace + humanized typing (no selectText).
    rec.events.clear()
    page.focused = None
    page.fill('#name', 'ab')
    assert not any(e[0] == 'locator.selectText' for e in rec.events)
    assert not any(e[0] == 'locator.fill' for e in rec.events)
    bs2 = next(i for i, e in enumerate(rec.events) if e[0] == 'keyboard.down' and e[1] == 'Backspace')
    typed_chars = [e[1] for e in rec.events[bs2 + 1 :] if e[0] == 'keyboard.down']
    assert typed_chars == ['a', 'b']

    # fill("") stops right after Backspace and NEVER falls back to raw locator.fill("").
    rec.events.clear()
    page.main_frame.fill('#name', '')
    assert not any(e[0] == 'locator.fill' for e in rec.events)
    assert any(e[0] == 'keyboard.down' and e[1] == expected_mod for e in rec.events)
    assert any(e[0] == 'keyboard.down' and e[1] == 'Backspace' for e in rec.events)


# ---- 3. drag_to & drag_and_drop ---------------------------------------------


def test_drag_to_and_drag_and_drop_use_curved_trajectory_and_pauses(monkeypatch):
    page, rec, _ = make_page(monkeypatch, neuromotor_all(seed=19))
    page.drag_and_drop('#src', '#dst')

    down_idx = next(i for i, e in enumerate(rec.events) if e[0] == 'mouse.down')
    up_idx = next(i for i, e in enumerate(rec.events) if e[0] == 'mouse.up')
    before_moves = [e for e in rec.events[:down_idx] if e[0] == 'mouse.move']
    drag_moves = [e for e in rec.events[down_idx + 1 : up_idx] if e[0] == 'mouse.move']

    # Non-center source and target landing inside boxes.
    sx, sy = before_moves[-1][1], before_moves[-1][2]
    tx, ty = drag_moves[-1][1], drag_moves[-1][2]
    src_box, dst_box = LAYOUT['#src'], LAYOUT['#dst']
    assert src_box['x'] <= sx <= src_box['x'] + src_box['width']
    assert src_box['y'] <= sy <= src_box['y'] + src_box['height']
    assert not (sx == src_box['x'] + src_box['width'] / 2 and sy == src_box['y'] + src_box['height'] / 2)
    assert dst_box['x'] <= tx <= dst_box['x'] + dst_box['width']
    assert dst_box['y'] <= ty <= dst_box['y'] + dst_box['height']
    assert not (tx == dst_box['x'] + dst_box['width'] / 2 and ty == dst_box['y'] + dst_box['height'] / 2)

    # Pre-grab pause before mouse.down, multi-step curved drag, settle pause before mouse.up.
    assert rec.events[down_idx][-1] - before_moves[-1][-1] >= 35.0
    assert len(drag_moves) >= 10
    assert rec.events[up_idx][-1] - drag_moves[-1][-1] >= 45.0

    # Safety: if target is invisible/missing mid-drag, mouse.up is still fired in finally.
    rec.events.clear()
    with pytest.raises(PlaywrightTimeoutError, match='target element is not visible'):
        page.locator('#src').drag_to(page.locator('#missing'))
    assert sum(1 for e in rec.events if e[0] == 'mouse.down') == 1
    assert sum(1 for e in rec.events if e[0] == 'mouse.up') == 1


# ---- 4. Always-wrapped PAGE_ROUTES on raw() base channels -------------------


def test_page_routes_always_wrapped_for_per_call_human_config_on_raw_base(monkeypatch):
    all_raw = {ch: raw() for ch in CHANNELS}
    page, rec, _ = make_page(monkeypatch, all_raw)

    # Without human_config, page.click stays raw.
    page.click('#near')
    assert any(e[0] == 'locator.click' for e in rec.events)
    assert not any(e[0] == 'mouse.move' for e in rec.events)

    # With per-call human_config={'mouse': neuromotor()}, page.click runs humanized neuromotor!
    rec.events.clear()
    page.click('#near', human_config={'mouse': neuromotor(), 'seed': 5})
    moves = [e for e in rec.events if e[0] == 'mouse.move']
    assert len(moves) >= 5
    assert any(e[0] == 'mouse.down' for e in rec.events)
    assert not any(e[0] == 'locator.click' for e in rec.events)

    # Frame route also supports per-call human_config on raw() base.
    rec.events.clear()
    page.main_frame.drag_and_drop('#src', '#dst', human_config={'mouse': neuromotor(), 'seed': 9})
    assert sum(1 for e in rec.events if e[0] == 'mouse.down') == 1
    assert sum(1 for e in rec.events if e[0] == 'mouse.up') == 1
    assert len([e for e in rec.events if e[0] == 'mouse.move']) >= 10


# ---- 5. Cross-origin iframe below-the-fold scroll ---------------------------


@pytest.mark.parametrize('is_async', [False, True], ids=['sync', 'async'])
def test_cross_origin_iframe_below_fold_scrolls_top_page_first(monkeypatch, is_async):
    page, rec, _ = make_page(monkeypatch, neuromotor_all(seed=33), is_async=is_async)
    # Cross-origin iframe placed far below the 1000x700 viewport fold.
    iframe = page.add_child_frame(
        doc_box={'x': 120, 'y': 1500, 'width': 320, 'height': 100},
        elements={'#turnstile': {'x': 20, 'y': 25, 'width': 48, 'height': 36}},
    )

    run(rec, iframe.locator('#turnstile').click())

    wheels = [e for e in rec.events if e[0] == 'mouse.wheel']
    down_idx = next(i for i, e in enumerate(rec.events) if e[0] == 'mouse.down')
    first_wheel_idx = next(i for i, e in enumerate(rec.events) if e[0] == 'mouse.wheel')

    # Top page was scrolled with humanized wheel steps BEFORE clicking.
    assert len(wheels) >= 3
    assert first_wheel_idx < down_idx
    assert page.scroll_y > 800

    # Final click coordinates land inside the scrolled iframe button, never clamped to viewport edge (699).
    moves_before_down = [e for e in rec.events[:down_idx] if e[0] == 'mouse.move']
    click_x, click_y = moves_before_down[-1][1], moves_before_down[-1][2]
    expected_y_min = 1500 + 25 - page.scroll_y
    expected_y_max = expected_y_min + 36
    assert 140 <= click_x <= 188
    assert expected_y_min <= click_y <= expected_y_max
    assert click_y < VIEWPORT[1] - 50


def test_in_view_child_iframe_does_not_scroll_top_page(monkeypatch):
    page, rec, _ = make_page(monkeypatch, neuromotor_all(seed=44))
    iframe = page.add_child_frame(
        doc_box={'x': 100, 'y': 150, 'width': 300, 'height': 120},
        elements={'#btn': {'x': 20, 'y': 20, 'width': 60, 'height': 30}},
    )
    iframe.locator('#btn').click()
    assert not any(e[0] == 'mouse.wheel' for e in rec.events)
    assert page.scroll_y == 0.0


# ---- 6. Explicit Selenium humanize guard ------------------------------------


@pytest.mark.parametrize(
    'bad_humanize',
    [True, {}, neuromotor_all(), {'mouse': myuri()}, {'keyboard': myuri(wpm=70)}],
)
def test_selenium_rejects_truthy_humanize_explicitly(bad_humanize):
    with pytest.raises(ValueError, match='Playwright launcher'):
        build_selenium_spec(humanize=bad_humanize)
    with pytest.raises(ValueError, match='Playwright launcher'):
        build_selenium_options(humanize=bad_humanize)
    with pytest.raises(ValueError, match='Playwright launcher'):
        CrimsonChrome(humanize=bad_humanize)


def test_selenium_allows_false_none_or_all_raw_humanize(bundle, monkeypatch):
    from crimson import DefaultAddons, utils

    monkeypatch.setattr(utils, 'OS_NAME', 'lin')
    for ok in (None, False, {ch: raw() for ch in CHANNELS}):
        spec = build_selenium_spec(
            executable_path=bundle,
            exclude_addons=[DefaultAddons.UBO],
            os='linux',
            headless=True,
            humanize=ok,
        )
        assert spec.binary_location == str(bundle)


# ---- 7. CloakBrowser competitive hardening (#593, #521, #619, #580-#601) ----


def test_fixed_element_inside_scroll_container_clicks_without_timeout(monkeypatch):
    # CloakBrowser #593: position:fixed modal/button inside overflow:auto scroller
    # must bypass non-containing-block clipping and land the click.
    page, rec, _ = make_page(monkeypatch, neuromotor_all(seed=59))
    page.locator('#fixed-in-scroller').click(timeout=1500)
    down_idx = next(i for i, e in enumerate(rec.events) if e[0] == 'mouse.down')
    last_move = [e for e in rec.events[:down_idx] if e[0] == 'mouse.move'][-1]
    assert 310 <= last_move[1] <= 354
    assert 146 <= last_move[2] <= 190

    # A genuinely clipped element (escaped=False) must still time out cleanly.
    with pytest.raises(PlaywrightTimeoutError, match='outside of the viewport'):
        page.locator('#truly-clipped').click(timeout=200)


@pytest.mark.parametrize('is_async', [False, True], ids=['sync', 'async'])
def test_horizontal_overflow_scrolls_x_axis_before_clicking(monkeypatch, is_async):
    # CloakBrowser #521: element off the right edge must be scrolled horizontally
    # via humanized wheel(dx, 0) ticks before clicking.
    page, rec, _ = make_page(monkeypatch, neuromotor_all(seed=52), is_async=is_async)
    run(rec, page.locator('#wide-right').click())

    x_wheels = [e for e in rec.events if e[0] == 'mouse.wheel' and e[1] > 0 and e[2] == 0]
    down_idx = next(i for i, e in enumerate(rec.events) if e[0] == 'mouse.down')
    first_x_wheel = next(i for i, e in enumerate(rec.events) if e[0] == 'mouse.wheel' and e[1] > 0)
    assert len(x_wheels) >= 2
    assert first_x_wheel < down_idx
    assert page.scroll_x > 400
    last_move = [e for e in rec.events[:down_idx] if e[0] == 'mouse.move'][-1]
    assert 1400 - page.scroll_x <= last_move[1] <= 1520 - page.scroll_x
    assert 300 <= last_move[2] <= 336


def test_select_option_hovers_respects_timeout_and_avoids_popup_traps(monkeypatch):
    # CloakBrowser #619 / #580 / #581 / #597 / #601:
    # select_option moves humanized onto the <select>, forwards remaining timeout
    # to Playwright's native select_option (zero X11 popup clicks or arrow walks),
    # and returns chosen values directly without post-selection DOM readback.
    page, rec, _ = make_page(monkeypatch, neuromotor_all(seed=61))
    chosen = page.select_option('#country', 'US', timeout=2500)
    assert chosen == ['US']
    assert any(e[0] == 'mouse.move' for e in rec.events)
    assert not any(e[0] == 'mouse.down' for e in rec.events)
    assert not any(e[0] == 'keyboard.down' for e in rec.events)
    sel_event = next(e for e in rec.events if e[0] == 'locator.selectOption')
    assert sel_event[1] == '#country' and sel_event[2] == 'US'
    assert 0 < sel_event[3] <= 2500


def test_async_host_viewport_enforces_timeout_on_frozen_page(monkeypatch):
    # CloakBrowser #619: a frozen renderer hanging page.evaluate(_VIEWPORT) must
    # raise TimeoutError instead of blocking forever.
    page, rec, _ = make_page(monkeypatch, neuromotor_all(seed=62), is_async=True)

    async def hung_evaluate(expr, arg=None):
        await asyncio.sleep(5.0)
        return [1000, 700]

    page.evaluate = hung_evaluate
    with pytest.raises(PlaywrightTimeoutError, match='viewport evaluation timed out'):
        run(rec, page.locator('#near').click(timeout=50))


@pytest.mark.parametrize('is_async', [False, True], ids=['sync', 'async'])
def test_per_call_neuromotor_override_syncs_cursor_and_emits_clean_moves(monkeypatch, is_async):
    # Repeated per-call human_config={'mouse': neuromotor()} on a raw() base page
    # must update scoped active_actions.cursor (so click reachability succeeds on
    # subsequent calls), emit integer non-duplicate moves, and keep quiet stillness
    # before mousedown.
    all_raw = {ch: raw() for ch in CHANNELS}
    page, rec, _ = make_page(monkeypatch, all_raw, is_async=is_async)
    eng = neuromotor()

    run(rec, page.click('#src', human_config={'mouse': eng, 'seed': 11}))
    first_down = next(i for i, e in enumerate(rec.events) if e[0] == 'mouse.down')
    first_moves = [e for e in rec.events[:first_down] if e[0] == 'mouse.move']
    assert len(first_moves) >= 5
    first_end = (first_moves[-1][1], first_moves[-1][2])
    assert getattr(page._crimson_actions, '_placed', False) is True
    assert (page._crimson_actions.cursor.x, page._crimson_actions.cursor.y) == first_end

    # Second click starts from first_end (cursor synced!) and lands inside #dst.
    rec.events.clear()
    run(rec, page.click('#dst', human_config={'mouse': eng, 'seed': 12}))
    second_down = next(i for i, e in enumerate(rec.events) if e[0] == 'mouse.down')
    second_moves = [e for e in rec.events[:second_down] if e[0] == 'mouse.move']
    assert len(second_moves) >= 5
    assert math.hypot(second_moves[0][1] - first_end[0], second_moves[0][2] - first_end[1]) < 80.0
    # Integer coordinates and authentic pre-click stillness before mousedown.
    for m in second_moves:
        assert m[1] == round(m[1]) and m[2] == round(m[2])
    last_move = (second_moves[-1][1], second_moves[-1][2])
    assert rec.events[second_down][-1] - second_moves[-1][-1] >= 4.0
    dst = LAYOUT['#dst']
    assert dst['x'] <= last_move[0] <= dst['x'] + dst['width']
    assert dst['y'] <= last_move[1] <= dst['y'] + dst['height']

