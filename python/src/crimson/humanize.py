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

from contextvars import ContextVar
from typing import Any, Dict, Mapping, Optional, Tuple, Union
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


def neuromotor(
    *,
    overshoot_prob: float = 0.24,
    tremor_amp: float = 0.65,
    target_width: float = 40.0,
    micro_drift: bool = True,
    edge_entry: bool = True,
) -> Engine:
    """ML-resistant neuromotor mouse engine (Sigma-Lognormal + Fitts's Law +
    8-12 Hz physiological tremor + Gaussian target landing + click settle/hold/drift).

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
                import math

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

    def _set_pos(page: Any, pos: Tuple[float, float]) -> None:
        try:
            last_pos[page] = pos
        except TypeError:
            if len(fallback_pos) > 256:
                fallback_pos.clear()
            fallback_pos[id(page)] = pos

    def _move(page: Any, x: float, y: float, *, default: Any, rng: Any, play: Any) -> Any:
        target = (float(round(x)), float(round(y)))
        start = _get_pos(page, rng, target=target)
        override = current_human_config() or {}
        vp = _viewport_hint(page)
        steps = generate_trajectory(
            start,
            target,
            target_width=float(override.get('target_width', target_width)),
            rng=rng,
            overshoot_prob=float(override.get('overshoot_prob', overshoot_prob)),
            tremor_amp=float(override.get('tremor_amp', tremor_amp)),
            duration_scale=float(override.get('duration_scale', 1.0)),
            viewport=vp,
        )
        final_pos = (steps[-1].x, steps[-1].y) if steps else target
        _set_pos(page, final_pos)
        t = 0.0
        timeline = []
        for s in steps:
            t += s.dt_ms
            timeline.append(('move', s.x, s.y, round(t, 3)))
        return play(timeline)

    def _point(page: Any, box: Any, attempt: int, *, default: Any, rng: Any, play: Any) -> Tuple[float, float]:
        px, py = sample_target_point(box, rng=rng)
        return (float(round(px)), float(round(py)))

    def _press(page: Any, button: str, click_count: int, *, default: Any, rng: Any, play: Any) -> Any:
        cx, cy = _get_pos(page, rng)
        override = current_human_config() or {}
        settle_ms, hold_ms = sample_click_timings(rng=rng)
        if 'settle_ms' in override and override['settle_ms'] is not None:
            settle_ms = max(0.0, float(override['settle_ms']))
        eff_tremor = float(override.get('tremor_amp', tremor_amp))
        use_micro_drift = bool(override.get('micro_drift', micro_drift))
        steps: list[Any] = []
        if use_micro_drift and settle_ms > 120.0 and eff_tremor > 0.0:
            vp = _viewport_hint(page)
            drift_steps = generate_idle_drift(
                (cx, cy),
                duration_ms=settle_ms - 25.0,
                amplitude=min(2.0, max(0.8, eff_tremor * 1.5)),
                rng=rng,
            )
            drift_t = 0.0
            for ds in drift_steps:
                if drift_t + ds.dt_ms >= settle_ms - 5.0:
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
        _set_pos(page, (cx, cy))
        if total_clicks > 1:
            _set_pending_click_counts(page, list(range(1, total_clicks + 1)))
        else:
            _clear_pending_click_counts(page)
        return play(steps)

    return myuri(move=_move, point=_point, press=_press)


_SHIFTED_SYMBOLS = '~!@#$%^&*()_+{}|:"<>?'


def neuromotor_keyboard(*, wpm: float = 68.0, typo_prob: float = 0.015, layout: Optional[str] = None) -> Engine:
    """Digraph-aware human typing engine with hand-alternation timing and rare typos."""
    from .neuromotor import generate_typing_plan

    def _type(page: Any, text: str, *, default: Any, rng: Any, play: Any) -> Any:
        override = current_human_config() or {}
        plan = generate_typing_plan(
            text,
            wpm=float(override.get('wpm', wpm)),
            typo_prob=float(override.get('typo_prob', typo_prob)),
            rng=rng,
            layout=override.get('layout', layout),
        )
        t = 0.0
        steps: list[Any] = []
        for st in plan:
            t += st.flight_ms
            ch = st.char
            if ch in ('\n', '\r'):
                key_name = 'Enter'
            elif ch == '\t':
                key_name = 'Tab'
            else:
                key_name = ch
            if st.is_backspace or key_name in ('Enter', 'Tab') or (len(key_name) == 1 and 32 <= ord(key_name) <= 126):
                needs_shift = (
                    not st.is_backspace
                    and len(key_name) == 1
                    and (('A' <= key_name <= 'Z') or key_name in _SHIFTED_SYMBOLS)
                )
                if needs_shift:
                    steps.append(('key', 'Shift', 'down', round(t, 3)))
                    t += 22.0 + 38.0 * rng()
                steps.append(('key', key_name, 'down', round(t, 3)))
                t += st.hold_ms
                steps.append(('key', key_name, 'up', round(t, 3)))
                if needs_shift:
                    t += 12.0 + 28.0 * rng()
                    steps.append(('key', 'Shift', 'up', round(t, 3)))
            else:
                steps.append(('text', ch, round(t, 3)))
                t += st.hold_ms
        return play(steps)

    return myuri(type=_type)


def neuromotor_scroll(os: Optional[str] = None) -> Engine:
    """Momentum-based wheel scrolling engine with burst acceleration and reading pauses."""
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
    seed: Optional[int] = None,
) -> Dict[str, Any]:
    """Full-channel ML-resistant humanization dict for `Crimson(humanize=neuromotor_all())`."""
    cfg: Dict[str, Any] = {
        'mouse': neuromotor(overshoot_prob=overshoot_prob, tremor_amp=tremor_amp),
        'keyboard': neuromotor_keyboard(wpm=wpm, typo_prob=typo_prob),
        'scroll': neuromotor_scroll(),
    }
    if seed is not None:
        cfg['seed'] = seed
    return cfg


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
