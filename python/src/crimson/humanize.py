"""
Per-channel humanized input, run by the driver, never by the browser.

    from crimson.humanize import myuri, raw

    Crimson(humanize=True)                     # myuri on every channel
    Crimson(humanize={
        "mouse": myuri(move=my_move),
        "keyboard": myuri(wpm=70),
        "scroll": raw(),
        "seed": 1234,
    })

The browser has no humanization of its own: each Playwright input call reaches
the page as the one native-looking event (or click, or key) it asks for, when
it is sent (docs/input-dispatch.md). How a person moves, types and scrolls is
the driver's job. A channel (mouse, keyboard, scroll) is one of

    myuri()     myuri's smart actions (https://github.com/JWriter20/Myuri):
                paths, clicks, typing and wheel turns as the people it was
                fitted to make them on the identity's OS, and the decisions
                around a click (scroll into view, the point, whether it lands)
    raw()       Playwright's own calls, unchanged

cursory() is another name for myuri(), which runs cursory's paths.

`myuri(**parts)` replaces any of myuri's parts on its channel with a function
of yours; the rest stay myuri's (crimson._humanize_playwright).

`humanize` may be None / False (every channel raw), True (every channel myuri),
or a dict per channel plus an optional "seed"; an omitted channel is myuri.
Nothing about it reaches the browser's config.
"""

from __future__ import annotations

import asyncio
from contextvars import ContextVar
import inspect
import math
import random
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, Union
import weakref

CHANNELS = ('mouse', 'keyboard', 'scroll')

# The myuri parts each channel's myuri() may replace (myuri.PARTS).
CHANNEL_PARTS = {
    'mouse': ('move', 'press', 'point', 'reaches'),
    'keyboard': ('type', 'key'),
    'scroll': ('into_view', 'wheel'),
}

Engine = Dict[str, Any]
HumanizeSetting = Union[None, bool, Mapping[str, Any]]
HumanConfig = Union[None, bool, Mapping[str, Any]]

# Allowed keys in a per-call `human_config={...}` override.
HUMAN_CONFIG_KEYS = frozenset({
    'overshoot_prob',
    'tremor_amp',
    'target_width',
    'duration_scale',
    'settle_ms',
    'micro_drift',
    'edge_entry',
    'wpm',
    'typo_prob',
    'layout',
    'rollover',
    'thinking_pause_prob',
    'actionability',
    'stability_ms',
    'mouse',
    'keyboard',
    'scroll',
    'seed',
})

_ACTIVE_HUMAN_CONFIG: ContextVar[Optional[Mapping[str, Any]]] = ContextVar(
    'crimson_active_human_config', default=None
)
_PAGE_CURSOR_READER: Optional[Any] = None
_PAGE_OS_READER: Optional[Any] = None
_PENDING_CLICK_COUNTS: weakref.WeakKeyDictionary[Any, list[int]] = weakref.WeakKeyDictionary()
_FALLBACK_CLICK_COUNTS: Dict[int, list[int]] = {}


def _set_page_cursor_reader(reader: Any) -> None:
    global _PAGE_CURSOR_READER
    _PAGE_CURSOR_READER = reader


def _set_page_os_reader(reader: Any) -> None:
    global _PAGE_OS_READER
    _PAGE_OS_READER = reader


def _set_pending_click_counts(page: Any, counts: list[int]) -> None:
    try:
        _PENDING_CLICK_COUNTS[page] = list(counts)
    except TypeError:
        if len(_FALLBACK_CLICK_COUNTS) > 256:
            _FALLBACK_CLICK_COUNTS.clear()
        _FALLBACK_CLICK_COUNTS[id(page)] = list(counts)


def _consume_pending_click_count(page: Any) -> Optional[int]:
    try:
        queue = _PENDING_CLICK_COUNTS.get(page)
    except TypeError:
        queue = _FALLBACK_CLICK_COUNTS.get(id(page))
    if not queue:
        return None
    nxt = queue.pop(0)
    if not queue:
        _clear_pending_click_counts(page)
    return nxt


def _clear_pending_click_counts(page: Any) -> None:
    try:
        _PENDING_CLICK_COUNTS.pop(page, None)
    except TypeError:
        _FALLBACK_CLICK_COUNTS.pop(id(page), None)


def _run_play(
    play_call: Callable[[], Any],
    *,
    on_success: Optional[Callable[[], None]] = None,
    on_finally: Optional[Callable[[], None]] = None,
) -> Any:
    """Execute a sync or async `play(...)` call, running `on_success` strictly
    after playback succeeds and `on_finally` unconditionally on completion or error.
    """
    try:
        result = play_call()
    except BaseException:
        if on_finally is not None:
            on_finally()
        raise
    if inspect.isawaitable(result):
        async def _finish() -> Any:
            try:
                out = await result
                if on_success is not None:
                    on_success()
                return out
            finally:
                if on_finally is not None:
                    on_finally()

        return _finish()
    try:
        if on_success is not None:
            on_success()
        return result
    finally:
        if on_finally is not None:
            on_finally()


def current_human_config() -> Optional[Mapping[str, Any]]:
    """The per-call `human_config` active for the current humanized action, or None."""
    return _ACTIVE_HUMAN_CONFIG.get()


def validate_human_config(human_config: HumanConfig) -> Optional[Dict[str, Any]]:
    """Validate and normalize a per-call `human_config` override.

    Returns None when omitted/True (use defaults), or a dict when a mapping is
    passed. False is handled by callers to bypass humanization for that call.
    """
    if human_config is None or human_config is True or human_config is False:
        return None
    if not isinstance(human_config, Mapping):
        raise ValueError(f'human_config must be a bool or mapping, got {human_config!r}')
    unknown = sorted(set(human_config) - HUMAN_CONFIG_KEYS)
    if unknown:
        raise ValueError(
            f'human_config has unknown key {unknown[0]!r}; supported keys: {sorted(HUMAN_CONFIG_KEYS)}'
        )
    seed = human_config.get('seed')
    if seed is not None and (isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed < 2**32):
        raise ValueError(f'human_config["seed"] must be an integer in [0, 2**32), got {seed!r}')
    return dict(human_config)


def raw() -> Engine:
    """Playwright's own dispatch, byte for byte."""
    return {'engine': 'raw', 'options': {}}


def myuri(**options: Any) -> Engine:
    """
    myuri's smart actions on the channel. Each keyword names a part to replace
    with your function, called as `fn(page, *args, default, rng, play)`:

        mouse     move(x, y)  press(button, click_count)  point(box, attempt)
                  reaches(locator, x, y, pressing)
        keyboard  type(text)  key(key)
        scroll    into_view(locator)  wheel(dx, dy)

    `default(*args)` runs myuri's part (with the same arguments when given
    none), `rng()` draws from the humanize seed's stream, and `play(steps)`
    plays a timeline of input. With the async API each returns an awaitable,
    and the part may be async. `wpm` (keyboard) sets myuri's typing speed.
    """
    unknown = set(options) - {part for parts in CHANNEL_PARTS.values() for part in parts} - {'wpm'}
    if unknown:
        raise ValueError(f'myuri() has no part {sorted(unknown)[0]!r}; the parts are {CHANNEL_PARTS}, and wpm')
    for name, fn in options.items():
        if name != 'wpm' and not callable(fn):
            raise ValueError(f'myuri({name}=...) takes the function that replaces the part, got {fn!r}')
    return {'engine': 'myuri', 'options': dict(options)}


cursory = myuri


def _viewport_hint(page: Any) -> Optional[Tuple[float, float]]:
    vp = getattr(page, 'viewport_size', None)
    if callable(vp):
        try:
            vp = vp()
        except Exception:
            vp = None
    if isinstance(vp, Mapping) and 'width' in vp and 'height' in vp:
        return (float(vp['width']), float(vp['height']))
    return None


def neuromotor(
    *,
    overshoot_prob: float = 0.24,
    tremor_amp: float = 0.65,
    target_width: float = 40.0,
    micro_drift: bool = True,
    edge_entry: bool = True,
) -> Engine:
    """ML-resistant neuromotor mouse engine (Sigma-Lognormal + directional
    Fitts's Law + 1-3 corrective minimum-jerk submovements + OU colored tremor
    + Gaussian target landing + click settle/micro-drift/hold/drift).

    Use on the mouse channel: `Crimson(humanize={"mouse": neuromotor()})`.
    """
    from .neuromotor import (
        generate_idle_drift,
        generate_trajectory,
        sample_click_drift,
        sample_click_timings,
        sample_edge_entry_position,
        sample_rest_position,
        sample_target_point,
    )

    last_pos: weakref.WeakKeyDictionary[Any, Tuple[float, float]] = weakref.WeakKeyDictionary()
    fallback_pos: Dict[int, Tuple[float, float]] = {}
    last_box: weakref.WeakKeyDictionary[Any, Tuple[Any, float, float]] = weakref.WeakKeyDictionary()
    fallback_box: Dict[int, Tuple[Any, float, float]] = {}

    def _set_pos(page: Any, pos: Tuple[float, float]) -> None:
        try:
            last_pos[page] = pos
        except TypeError:
            if len(fallback_pos) > 256:
                fallback_pos.clear()
            fallback_pos[id(page)] = pos

    def _set_cached_box(page: Any, box: Any, px: float, py: float) -> None:
        entry = (box, px, py)
        try:
            last_box[page] = entry
        except TypeError:
            if len(fallback_box) > 256:
                fallback_box.clear()
            fallback_box[id(page)] = entry

    def _pop_matching_box(page: Any, tx: float, ty: float) -> Optional[Any]:
        try:
            entry = last_box.pop(page, None)
        except TypeError:
            entry = fallback_box.pop(id(page), None)
        if entry is None:
            return None
        box, px, py = entry
        if abs(tx - px) <= 2.0 and abs(ty - py) <= 2.0:
            return box
        return None

    def _get_pos(page: Any, rng: Any, target: Optional[Tuple[float, float]] = None) -> Tuple[float, float]:
        synced = _PAGE_CURSOR_READER(page) if callable(_PAGE_CURSOR_READER) else None
        if synced is not None:
            _set_pos(page, synced)
            return synced
        try:
            pos = last_pos.get(page)
        except TypeError:
            pos = fallback_pos.get(id(page))
        if pos is None:
            vp = _viewport_hint(page)
            override = current_human_config() or {}
            use_edge = bool(override.get('edge_entry', edge_entry))
            pos = sample_edge_entry_position(vp, rng=rng) if use_edge else sample_rest_position(vp, rng=rng)
            if target is not None:
                vw, vh = vp if vp is not None else (1280.0, 720.0)
                if math.hypot(pos[0] - target[0], pos[1] - target[1]) < 75.0:
                    if use_edge:
                        alt_x = round(vw * 0.76) if target[0] < vw * 0.5 else round(vw * 0.22)
                        pos = (max(16.0, float(alt_x)), float(1 + int(rng() * 3)))
                    else:
                        alt_x = round(vw * 0.76) if target[0] < vw * 0.5 else round(vw * 0.22)
                        alt_y = round(vh * 0.64) if target[1] < vh * 0.5 else round(vh * 0.20)
                        pos = (max(16.0, float(alt_x)), max(16.0, float(alt_y)))
            _set_pos(page, pos)
        return pos

    def _move(page: Any, x: float, y: float, *, default: Any, rng: Any, play: Any) -> Any:
        target = (float(round(x)), float(round(y)))
        start = _get_pos(page, rng, target=target)
        override = current_human_config() or {}
        vp = _viewport_hint(page)
        cached_box = None if 'target_width' in override else _pop_matching_box(page, target[0], target[1])
        steps = generate_trajectory(
            start,
            target,
            target_width=float(override.get('target_width', target_width)),
            target_box=cached_box,
            rng=rng,
            overshoot_prob=float(override.get('overshoot_prob', overshoot_prob)),
            tremor_amp=float(override.get('tremor_amp', tremor_amp)),
            duration_scale=float(override.get('duration_scale', 1.0)),
            viewport=vp,
        )
        final_pos = (steps[-1].x, steps[-1].y) if steps else target
        t = 0.0
        timeline = []
        for s in steps:
            t += s.dt_ms
            timeline.append(('move', s.x, s.y, round(t, 3)))
        return _run_play(
            lambda: play(timeline),
            on_success=lambda: _set_pos(page, final_pos),
        )

    def _point(page: Any, box: Any, attempt: int, *, default: Any, rng: Any, play: Any) -> Tuple[float, float]:
        px, py = sample_target_point(box, rng=rng)
        rx, ry = float(round(px)), float(round(py))
        _set_cached_box(page, box, rx, ry)
        return (rx, ry)

    def _press(page: Any, button: str, click_count: int, *, default: Any, rng: Any, play: Any) -> Any:
        cx, cy = _get_pos(page, rng)
        override = current_human_config() or {}
        settle_ms, hold_ms = sample_click_timings(rng=rng)
        if 'settle_ms' in override and override['settle_ms'] is not None:
            settle_ms = max(0.0, float(override['settle_ms']))
        eff_tremor = float(override.get('tremor_amp', tremor_amp))
        use_micro_drift = bool(override.get('micro_drift', micro_drift))
        steps: list[Any] = []
        # Emit subtle pre-click OU micro-drift on deliberate settles (>= 90 ms)
        # while strictly reserving >= 48 ms of quiet stillness before mousedown.
        if use_micro_drift and settle_ms >= 90.0 and eff_tremor > 0.0:
            vp = _viewport_hint(page)
            drift_window = settle_ms - 48.0
            drift_steps = generate_idle_drift(
                (cx, cy),
                duration_ms=drift_window,
                amplitude=min(2.0, max(0.8, eff_tremor * 1.5)),
                rng=rng,
            )
            drift_t = 0.0
            for ds in drift_steps:
                if drift_t + ds.dt_ms > settle_ms - 48.0 + 1e-6:
                    break
                drift_t += ds.dt_ms
                dx_pos, dy_pos = ds.x, ds.y
                if vp is not None and vp[0] > 0 and vp[1] > 0:
                    dx_pos = float(min(max(round(dx_pos), 0), max(0, int(vp[0]) - 1)))
                    dy_pos = float(min(max(round(dy_pos), 0), max(0, int(vp[1]) - 1)))
                steps.append(('move', dx_pos, dy_pos, round(drift_t, 3)))
                cx, cy = dx_pos, dy_pos
        t = float(settle_ms)
        total_clicks = max(1, int(click_count))
        for i in range(total_clicks):
            if i > 0:
                # Fresh inter-click gap and hold per click in double/triple clicks.
                t += 65.0 + 78.0 * rng()
                _, hold_ms = sample_click_timings(rng=rng)
            steps.append(('down', button, round(t, 3)))
            if total_clicks == 1:
                dx, dy = sample_click_drift(rng=rng)
                sx = max(-1, min(1, round(dx)))
                sy = 0 if sx != 0 else max(-1, min(1, round(dy)))
                nx = max(1.0, float(round(cx + sx)))
                ny = max(1.0, float(round(cy + sy)))
            else:
                nx, ny = cx, cy
            if nx != cx or ny != cy:
                split = 0.28 + 0.44 * rng()
                t += hold_ms * split
                steps.append(('move', nx, ny, round(t, 3)))
                t += hold_ms * (1.0 - split)
                steps.append(('up', button, round(t, 3)))
                cx, cy = nx, ny
            else:
                t += hold_ms
                steps.append(('up', button, round(t, 3)))
        final_pos = (cx, cy)
        if total_clicks > 1:
            _set_pending_click_counts(page, list(range(1, total_clicks + 1)))
        else:
            _clear_pending_click_counts(page)
        return _run_play(
            lambda: play(steps),
            on_success=lambda: _set_pos(page, final_pos),
            on_finally=lambda: _clear_pending_click_counts(page),
        )

    return myuri(move=_move, point=_point, press=_press)


def _key_events_to_steps(events: Any) -> List[Any]:
    steps: List[Any] = []
    for ev in events:
        if ev.action == 'text':
            steps.append(('text', ev.key, ev.t_ms))
        else:
            steps.append(('key', ev.key, ev.action, ev.t_ms))
    return steps


def neuromotor_keyboard(
    *,
    wpm: float = 68.0,
    typo_prob: float = 0.015,
    layout: Optional[str] = None,
    rollover: bool = True,
    thinking_pause_prob: float = 0.035,
) -> Engine:
    """Digraph-aware human typing and key-press engine with N-key rollover,
    continuous Shift-hold, cognitive pauses, AR(1) tempo drift, and typos.
    """
    from .neuromotor import generate_key_press_events, generate_typing_events

    def _type(page: Any, text: str, *, default: Any, rng: Any, play: Any) -> Any:
        override = current_human_config() or {}
        events = generate_typing_events(
            text,
            wpm=float(override.get('wpm', wpm)),
            typo_prob=float(override.get('typo_prob', typo_prob)),
            rng=rng,
            layout=override.get('layout', layout),
            rollover=bool(override.get('rollover', rollover)),
            thinking_pause_prob=float(override.get('thinking_pause_prob', thinking_pause_prob)),
        )
        return play(_key_events_to_steps(events))

    def _key(page: Any, key: str, *, default: Any, rng: Any, play: Any) -> Any:
        events = generate_key_press_events(key, rng=rng)
        return play(_key_events_to_steps(events))

    return myuri(type=_type, key=_key)


def neuromotor_scroll(os: Optional[str] = None) -> Engine:
    """Momentum-based wheel scrolling engine with non-periodic bursts and reading pauses."""
    from .neuromotor import generate_scroll_steps

    def _wheel(page: Any, dx: float, dy: float, *, default: Any, rng: Any, play: Any) -> Any:
        override = current_human_config() or {}
        resolved_os = os if os is not None else (_PAGE_OS_READER(page) if callable(_PAGE_OS_READER) else None)
        ticks = generate_scroll_steps(
            float(dx),
            float(dy),
            rng=rng,
            duration_scale=float(override.get('duration_scale', 1.0)),
            os=resolved_os,
        )
        t = 0.0
        timeline = []
        for tick in ticks:
            t += tick.dt_ms
            timeline.append(('wheel', tick.dx, tick.dy, round(t, 3)))
        return play(timeline)

    return myuri(wheel=_wheel)


def neuromotor_all(
    *,
    wpm: float = 68.0,
    typo_prob: float = 0.015,
    overshoot_prob: float = 0.24,
    tremor_amp: float = 0.65,
    layout: Optional[str] = None,
    rollover: bool = True,
    thinking_pause_prob: float = 0.035,
    seed: Optional[int] = None,
) -> Dict[str, Any]:
    """Full-channel ML-resistant humanization dict for `Crimson(humanize=neuromotor_all())`."""
    cfg: Dict[str, Any] = {
        'mouse': neuromotor(overshoot_prob=overshoot_prob, tremor_amp=tremor_amp),
        'keyboard': neuromotor_keyboard(
            wpm=wpm,
            typo_prob=typo_prob,
            layout=layout,
            rollover=rollover,
            thinking_pause_prob=thinking_pause_prob,
        ),
        'scroll': neuromotor_scroll(),
    }
    if seed is not None:
        cfg['seed'] = seed
    return cfg


# ---- high-level behavioral helpers (sync + async) ---------------------------


def _helper_rng(seed: Optional[int], rng: Optional[Any]) -> Callable[[], float]:
    from .neuromotor import _as_rng

    if rng is not None:
        return _as_rng(rng)
    if seed is not None:
        return random.Random(seed).random
    return random.random


def _is_async_page(page: Any) -> bool:
    actions = getattr(page, '_crimson_actions', None)
    host = getattr(actions, 'host', None) if actions is not None else None
    if host is not None and hasattr(host, 'is_async'):
        return bool(host.is_async)
    setup = getattr(page, '_crimson_humanize', None)
    if setup is not None and hasattr(setup, 'is_async'):
        return bool(setup.is_async)
    mouse = getattr(page, 'mouse', None)
    keyboard = getattr(page, 'keyboard', None)
    if inspect.iscoroutinefunction(getattr(mouse, 'move', None)) or inspect.iscoroutinefunction(
        getattr(keyboard, 'insert_text', None)
    ):
        return True
    try:
        from playwright._impl._async_base import AsyncBase

        return isinstance(page, AsyncBase)
    except Exception:
        return False


def _clamp_to_viewport(x: float, y: float, vp: Optional[Tuple[float, float]]) -> Tuple[float, float]:
    ix, iy = round(x), round(y)
    if vp is not None and vp[0] > 0 and vp[1] > 0:
        ix = min(max(ix, 0), max(0, int(math.floor(vp[0])) - 1))
        iy = min(max(iy, 0), max(0, int(math.floor(vp[1])) - 1))
    return (float(ix), float(iy))


def _sleep_sync(page: Any, ms: float) -> None:
    if ms <= 0.0:
        return
    actions = getattr(page, '_crimson_actions', None)
    host = getattr(actions, 'host', None) if actions is not None else None
    if host is not None and callable(getattr(host, 'sleep', None)):
        host.sleep(ms)
        return
    time.sleep(ms / 1000.0)


async def _sleep_async(page: Any, ms: float) -> None:
    if ms <= 0.0:
        return
    actions = getattr(page, '_crimson_actions', None)
    host = getattr(actions, 'host', None) if actions is not None else None
    if host is not None and callable(getattr(host, 'sleep', None)):
        res = host.sleep(ms)
        if inspect.isawaitable(res):
            await res
        return
    await asyncio.sleep(ms / 1000.0)


def _move_raw_sync(page: Any, x: float, y: float) -> None:
    actions = getattr(page, '_crimson_actions', None)
    host = getattr(actions, 'host', None) if actions is not None else None
    if host is not None and callable(getattr(host, 'move', None)):
        host.move(x, y)
        if callable(getattr(actions, 'moved', None)):
            actions.moved(x, y)
        return
    page.mouse.move(x, y)


async def _move_raw_async(page: Any, x: float, y: float) -> None:
    actions = getattr(page, '_crimson_actions', None)
    host = getattr(actions, 'host', None) if actions is not None else None
    if host is not None and callable(getattr(host, 'move', None)):
        res = host.move(x, y)
        if inspect.isawaitable(res):
            await res
        if callable(getattr(actions, 'moved', None)):
            actions.moved(x, y)
        return
    res = page.mouse.move(x, y)
    if inspect.isawaitable(res):
        await res


def _wheel_raw_sync(page: Any, dx: float, dy: float) -> None:
    actions = getattr(page, '_crimson_actions', None)
    host = getattr(actions, 'host', None) if actions is not None else None
    if host is not None and callable(getattr(host, 'wheel', None)):
        host.wheel(dx, dy)
        return
    page.mouse.wheel(dx, dy)


async def _wheel_raw_async(page: Any, dx: float, dy: float) -> None:
    actions = getattr(page, '_crimson_actions', None)
    host = getattr(actions, 'host', None) if actions is not None else None
    if host is not None and callable(getattr(host, 'wheel', None)):
        res = host.wheel(dx, dy)
        if inspect.isawaitable(res):
            await res
        return
    res = page.mouse.wheel(dx, dy)
    if inspect.isawaitable(res):
        await res


def _key_event_raw_sync(page: Any, action: str, key: str) -> None:
    actions = getattr(page, '_crimson_actions', None)
    host = getattr(actions, 'host', None) if actions is not None else None
    if host is not None:
        if action == 'down':
            host.key_down(key)
        elif action == 'up':
            host.key_up(key)
        else:
            host.insert_text(key)
        return
    if action == 'down':
        page.keyboard.down(key)
    elif action == 'up':
        page.keyboard.up(key)
    else:
        page.keyboard.insert_text(key)


async def _key_event_raw_async(page: Any, action: str, key: str) -> None:
    actions = getattr(page, '_crimson_actions', None)
    host = getattr(actions, 'host', None) if actions is not None else None
    if host is not None:
        res = (
            host.key_down(key)
            if action == 'down'
            else (host.key_up(key) if action == 'up' else host.insert_text(key))
        )
    else:
        res = (
            page.keyboard.down(key)
            if action == 'down'
            else (page.keyboard.up(key) if action == 'up' else page.keyboard.insert_text(key))
        )
    if inspect.isawaitable(res):
        await res


def _plan_idle(
    page: Any,
    duration_ms: Optional[float],
    min_ms: float,
    max_ms: float,
    amplitude: float,
    moves: bool,
    u: Callable[[], float],
) -> Tuple[float, List[Tuple[float, float, float]]]:
    from .neuromotor import generate_idle_drift, sample_rest_position

    lo = max(0.0, float(min_ms))
    hi = max(lo, float(max_ms))
    target_ms = max(0.0, float(duration_ms)) if duration_ms is not None else (lo + (hi - lo) * u())
    if target_ms <= 0.0 or not moves or amplitude <= 0.0:
        return target_ms, []
    vp = _viewport_hint(page)
    pos = _PAGE_CURSOR_READER(page) if callable(_PAGE_CURSOR_READER) else None
    if pos is None:
        pos = sample_rest_position(vp, rng=u)
    drift = generate_idle_drift(pos, duration_ms=target_ms, amplitude=float(amplitude), rng=u)
    steps: List[Tuple[float, float, float]] = []
    for ds in drift:
        mx, my = _clamp_to_viewport(ds.x, ds.y, vp)
        steps.append((mx, my, ds.dt_ms))
    return target_ms, steps


def human_idle(
    page: Any,
    *,
    duration_ms: Optional[float] = None,
    min_ms: float = 800.0,
    max_ms: float = 2500.0,
    amplitude: float = 3.5,
    moves: bool = True,
    seed: Optional[int] = None,
    rng: Optional[Any] = None,
) -> Any:
    """Pause with natural reading dwell and subtle OU cursor micro-wander.

    Auto-dispatches to ``async_human_idle`` when given an async Playwright page.
    """
    if _is_async_page(page):
        return async_human_idle(
            page,
            duration_ms=duration_ms,
            min_ms=min_ms,
            max_ms=max_ms,
            amplitude=amplitude,
            moves=moves,
            seed=seed,
            rng=rng,
        )
    u = _helper_rng(seed, rng)
    target_ms, steps = _plan_idle(page, duration_ms, min_ms, max_ms, amplitude, moves, u)
    if not steps:
        _sleep_sync(page, target_ms)
        return None
    elapsed = 0.0
    for mx, my, dt_ms in steps:
        _sleep_sync(page, dt_ms)
        elapsed += dt_ms
        _move_raw_sync(page, mx, my)
    if elapsed < target_ms:
        _sleep_sync(page, target_ms - elapsed)
    return None


async def async_human_idle(
    page: Any,
    *,
    duration_ms: Optional[float] = None,
    min_ms: float = 800.0,
    max_ms: float = 2500.0,
    amplitude: float = 3.5,
    moves: bool = True,
    seed: Optional[int] = None,
    rng: Optional[Any] = None,
) -> None:
    """Async variant of ``human_idle``."""
    u = _helper_rng(seed, rng)
    target_ms, steps = _plan_idle(page, duration_ms, min_ms, max_ms, amplitude, moves, u)
    if not steps:
        await _sleep_async(page, target_ms)
        return None
    elapsed = 0.0
    for mx, my, dt_ms in steps:
        await _sleep_async(page, dt_ms)
        elapsed += dt_ms
        await _move_raw_async(page, mx, my)
    if elapsed < target_ms:
        await _sleep_async(page, target_ms - elapsed)
    return None


def _plan_read_scroll(
    page: Any,
    distance: float,
    duration_scale: float,
    pause_prob: float,
    min_pause_ms: float,
    max_pause_ms: float,
    os: Optional[str],
    u: Callable[[], float],
) -> List[Tuple[str, float, float]]:
    """Build sequence of ('wheel', dx, dy) and ('sleep', ms, 0) actions."""
    from .neuromotor import generate_scroll_steps, scroll_notch_px

    if abs(distance) < 1.0:
        return []
    resolved_os = os if os is not None else (_PAGE_OS_READER(page) if callable(_PAGE_OS_READER) else None)
    notch = scroll_notch_px(resolved_os)
    sign = 1.0 if distance > 0 else -1.0
    total_notches = max(1, int(round(abs(distance) / notch)))
    remaining = total_notches
    chunks: List[float] = []
    if abs(distance) <= 450.0 or total_notches <= 4:
        chunks.append(sign * total_notches * notch)
    else:
        while remaining > 0:
            if remaining <= 4:
                take = remaining
            else:
                target_px = 220.0 + 300.0 * u()
                take = max(2, min(remaining, int(round(target_px / notch))))
                if 0 < remaining - take < 2:
                    take = remaining
            chunks.append(sign * take * notch)
            remaining -= take

    lo_p = max(0.0, float(min_pause_ms))
    hi_p = max(lo_p, float(max_pause_ms))
    ops: List[Tuple[str, float, float]] = []
    for idx, chunk_dy in enumerate(chunks):
        ticks = generate_scroll_steps(
            0.0, chunk_dy, rng=u, duration_scale=duration_scale, os=resolved_os
        )
        for tick in ticks:
            ops.append(('sleep', tick.dt_ms, 0.0))
            ops.append(('wheel', tick.dx, tick.dy))
        if idx < len(chunks) - 1 and u() < pause_prob:
            pause_ms = (lo_p + (hi_p - lo_p) * u()) * max(0.1, float(duration_scale))
            ops.append(('sleep', round(pause_ms, 3), 0.0))
    return ops


def human_read_scroll(
    page: Any,
    *,
    distance: float = 600.0,
    duration_scale: float = 1.0,
    pause_prob: float = 0.35,
    min_pause_ms: float = 450.0,
    max_pause_ms: float = 1600.0,
    os: Optional[str] = None,
    seed: Optional[int] = None,
    rng: Optional[Any] = None,
) -> Any:
    """Scroll through a page with non-periodic reading bursts and dwell pauses.

    Auto-dispatches to ``async_human_read_scroll`` when given an async page.
    """
    if _is_async_page(page):
        return async_human_read_scroll(
            page,
            distance=distance,
            duration_scale=duration_scale,
            pause_prob=pause_prob,
            min_pause_ms=min_pause_ms,
            max_pause_ms=max_pause_ms,
            os=os,
            seed=seed,
            rng=rng,
        )
    u = _helper_rng(seed, rng)
    for kind, a, b in _plan_read_scroll(
        page, distance, duration_scale, pause_prob, min_pause_ms, max_pause_ms, os, u
    ):
        if kind == 'sleep':
            _sleep_sync(page, a)
        else:
            _wheel_raw_sync(page, a, b)
    return None


async def async_human_read_scroll(
    page: Any,
    *,
    distance: float = 600.0,
    duration_scale: float = 1.0,
    pause_prob: float = 0.35,
    min_pause_ms: float = 450.0,
    max_pause_ms: float = 1600.0,
    os: Optional[str] = None,
    seed: Optional[int] = None,
    rng: Optional[Any] = None,
) -> None:
    """Async variant of ``human_read_scroll``."""
    u = _helper_rng(seed, rng)
    for kind, a, b in _plan_read_scroll(
        page, distance, duration_scale, pause_prob, min_pause_ms, max_pause_ms, os, u
    ):
        if kind == 'sleep':
            await _sleep_async(page, a)
        else:
            await _wheel_raw_async(page, a, b)
    return None


def _choose_paste_or_type(
    text: str,
    paste_threshold: int,
    paste_prob: float,
    mode: str,
    u: Callable[[], float],
) -> bool:
    if mode not in ('auto', 'type', 'paste'):
        raise ValueError(f'mode must be "auto", "type", or "paste", got {mode!r}')
    if mode == 'paste':
        return True
    if mode == 'type':
        return False
    return len(text) >= int(paste_threshold) and u() < float(paste_prob)


def _sample_paste_reaction_ms(u: Callable[[], float]) -> float:
    from .neuromotor import _gauss

    return round(max(80.0, min(260.0, math.exp(_gauss(u, math.log(145.0), 0.28)))), 3)


def human_paste_or_type(
    page: Any,
    text: str,
    *,
    paste_threshold: int = 80,
    paste_prob: float = 0.7,
    mode: str = 'auto',
    wpm: float = 68.0,
    typo_prob: float = 0.015,
    layout: Optional[str] = None,
    os: Optional[str] = None,
    seed: Optional[int] = None,
    rng: Optional[Any] = None,
) -> Any:
    """Realistically either paste (via reaction pause + ``insert_text``) or
    neuromotor-type ``text``, returning ``"paste"`` or ``"type"``.

    Auto-dispatches to ``async_human_paste_or_type`` when given an async page.
    """
    if _is_async_page(page):
        return async_human_paste_or_type(
            page,
            text,
            paste_threshold=paste_threshold,
            paste_prob=paste_prob,
            mode=mode,
            wpm=wpm,
            typo_prob=typo_prob,
            layout=layout,
            os=os,
            seed=seed,
            rng=rng,
        )
    from .neuromotor import generate_typing_events

    u = _helper_rng(seed, rng)
    use_paste = _choose_paste_or_type(text, paste_threshold, paste_prob, mode, u)
    if use_paste:
        _sleep_sync(page, _sample_paste_reaction_ms(u))
        if text:
            _key_event_raw_sync(page, 'text', text)
        return 'paste'
    events = generate_typing_events(text, wpm=wpm, typo_prob=typo_prob, rng=u, layout=layout)
    prev_t = 0.0
    for ev in events:
        dt = ev.t_ms - prev_t
        if dt > 0.0:
            _sleep_sync(page, dt)
        _key_event_raw_sync(page, ev.action, ev.key)
        prev_t = ev.t_ms
    return 'type'


async def async_human_paste_or_type(
    page: Any,
    text: str,
    *,
    paste_threshold: int = 80,
    paste_prob: float = 0.7,
    mode: str = 'auto',
    wpm: float = 68.0,
    typo_prob: float = 0.015,
    layout: Optional[str] = None,
    os: Optional[str] = None,
    seed: Optional[int] = None,
    rng: Optional[Any] = None,
) -> str:
    """Async variant of ``human_paste_or_type``."""
    from .neuromotor import generate_typing_events

    u = _helper_rng(seed, rng)
    use_paste = _choose_paste_or_type(text, paste_threshold, paste_prob, mode, u)
    if use_paste:
        await _sleep_async(page, _sample_paste_reaction_ms(u))
        if text:
            await _key_event_raw_async(page, 'text', text)
        return 'paste'
    events = generate_typing_events(text, wpm=wpm, typo_prob=typo_prob, rng=u, layout=layout)
    prev_t = 0.0
    for ev in events:
        dt = ev.t_ms - prev_t
        if dt > 0.0:
            await _sleep_async(page, dt)
        await _key_event_raw_async(page, ev.action, ev.key)
        prev_t = ev.t_ms
    return 'type'


_IN_BROWSER = (
    'the browser does not humanize input: each Playwright call is one event. '
    'Pass True, or myuri() or raw() per channel (crimson.humanize)'
)


def _as_engine(channel: str, value: Any) -> Engine:
    if not isinstance(value, Mapping) or value.get('engine') not in ('myuri', 'cursory', 'raw'):
        raise ValueError(f'humanize["{channel}"]={value!r} is not an engine; {_IN_BROWSER}')
    options = value.get('options') or {}
    if value['engine'] == 'raw':
        if options:
            raise ValueError(f'humanize["{channel}"]: raw() takes no options')
        return raw()
    engine = myuri(**options)
    allowed = CHANNEL_PARTS[channel] + (('wpm',) if channel == 'keyboard' else ())
    misplaced = sorted(set(options) - set(allowed))
    if misplaced:
        raise ValueError(f'humanize["{channel}"]: myuri({misplaced[0]}=...) is not a {channel} part; '
                         f'the {channel} parts are {allowed}')
    return engine


def normalize(humanize: HumanizeSetting) -> Tuple[Dict[str, Engine], Optional[int]]:
    """The engine per channel of a `humanize` setting, and the seed (None when
    not given)."""
    if humanize is None or humanize is False:
        return {channel: raw() for channel in CHANNELS}, None
    if humanize is True:
        return {channel: myuri() for channel in CHANNELS}, None
    if not isinstance(humanize, Mapping):
        raise ValueError(f'humanize={humanize!r}: {_IN_BROWSER}')
    unknown = set(humanize) - {*CHANNELS, 'seed'}
    if unknown:
        raise ValueError(f'humanize has no channel {sorted(unknown)}; the channels are {CHANNELS} and "seed"')
    seed = humanize.get('seed')
    if seed is not None and (isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed < 2**32):
        raise ValueError(f'humanize["seed"] must be an integer in [0, 2**32), got {seed!r}')
    engines = {channel: _as_engine(channel, humanize.get(channel, myuri())) for channel in CHANNELS}
    return engines, seed


def attach(
    target: Any, humanize: HumanizeSetting, os: str, i_know_what_im_doing: Optional[bool] = None
) -> Any:
    """
    Run the engines of `humanize` on a Browser or BrowserContext that crimson
    did not launch in this process, e.g. one from `connect()`. Launch that
    browser without humanize; `os` ('macos', 'windows' or 'linux') is its
    identity's. Crimson()/NewBrowser() call this themselves.
    """
    from ._humanize_playwright import attach as attach_engines

    return attach_engines(target, humanize, os, i_know_what_im_doing=i_know_what_im_doing)


def humanize_browser(
    target: Any,
    humanize: HumanizeSetting = True,
    *,
    os: Optional[str] = None,
    i_know_what_im_doing: Optional[bool] = None,
) -> Any:
    """Composable helper that attaches humanized input to any Playwright
    ``Browser`` or ``BrowserContext`` (Python twin of ``humanizeBrowser``).
    """
    target_os = os
    if target_os is None:
        from .fingerprints import OS_NAMES
        from .utils import OS_NAME, launch_options_of, launch_os

        try:
            target_os = launch_os(launch_options_of(target))
        except Exception:
            target_os = OS_NAMES[OS_NAME]
    return attach(target, humanize, target_os, i_know_what_im_doing=i_know_what_im_doing)


def driven_channels(humanize: HumanizeSetting) -> Tuple[str, ...]:
    """The channels of a `humanize` setting that an engine in this process drives."""
    engines, _seed = normalize(humanize)
    return tuple(channel for channel in CHANNELS if engines[channel]['engine'] != 'raw')
