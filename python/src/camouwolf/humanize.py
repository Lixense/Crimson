"""
Per-channel humanized input, run by the driver, never by the browser.

    from camouwolf.humanize import myuri, raw

    Camouwolf(humanize=True)                     # myuri on every channel
    Camouwolf(humanize={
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
of yours; the rest stay myuri's (camouwolf._humanize_playwright).

`humanize` may be None / False (every channel raw), True (every channel myuri),
or a dict per channel plus an optional "seed"; an omitted channel is myuri.
Nothing about it reaches the browser's config.
"""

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
) -> Engine:
    """ML-resistant neuromotor mouse engine (Sigma-Lognormal + Fitts's Law +
    8-12 Hz physiological tremor + Gaussian target landing + click settle/hold/drift).

    Use on the mouse channel: `Camouwolf(humanize={"mouse": neuromotor()})`.
    """
    from .neuromotor import (
        generate_trajectory,
        sample_click_drift,
        sample_click_timings,
        sample_target_point,
    )

    last_pos: weakref.WeakKeyDictionary[Any, Tuple[float, float]] = weakref.WeakKeyDictionary()
    fallback_pos: Dict[int, Tuple[float, float]] = {}

    def _get_pos(page: Any, rng: Any) -> Tuple[float, float]:
        try:
            pos = last_pos.get(page)
        except TypeError:
            pos = fallback_pos.get(id(page))
        if pos is None:
            # Start from a realistic interior viewport point rather than (0, 0).
            pos = (float(round(140.0 + 620.0 * rng())), float(round(95.0 + 410.0 * rng())))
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
        start = _get_pos(page, rng)
        target = (float(round(x)), float(round(y)))
        steps = generate_trajectory(
            start,
            target,
            target_width=target_width,
            rng=rng,
            overshoot_prob=overshoot_prob,
            tremor_amp=tremor_amp,
        )
        _set_pos(page, target)
        return play([('move', s.x, s.y, s.dt_ms) for s in steps])

    def _point(page: Any, box: Any, attempt: int, *, default: Any, rng: Any, play: Any) -> Tuple[float, float]:
        px, py = sample_target_point(box, rng=rng)
        return (float(round(px)), float(round(py)))

    def _press(page: Any, button: str, click_count: int, *, default: Any, rng: Any, play: Any) -> Any:
        cx, cy = _get_pos(page, rng)
        settle_ms, hold_ms = sample_click_timings(rng=rng)
        steps: list[Any] = [('sleep', round(settle_ms, 2))]
        total_clicks = max(1, int(click_count))
        for i in range(total_clicks):
            if i > 0:
                # Fresh inter-click gap and hold/drift per click in double/triple clicks.
                gap_ms = 65.0 + 80.0 * rng()
                steps.append(('sleep', round(gap_ms, 2)))
                _, hold_ms = sample_click_timings(rng=rng)
            dx, dy = sample_click_drift(rng=rng)
            steps.append(('down', button, 0))
            nx, ny = float(round(cx + dx)), float(round(cy + dy))
            if nx != cx or ny != cy:
                split = 0.25 + 0.50 * rng()
                steps.append(('move', nx, ny, round(hold_ms * split, 2)))
                steps.append(('up', button, round(hold_ms * (1.0 - split), 2)))
                cx, cy = nx, ny
            else:
                steps.append(('up', button, round(hold_ms, 2)))
        _set_pos(page, (cx, cy))
        return play(steps)

    return myuri(move=_move, point=_point, press=_press)


def neuromotor_keyboard(*, wpm: float = 68.0, typo_prob: float = 0.015) -> Engine:
    """Digraph-aware human typing engine with hand-alternation timing and rare typos."""
    from .neuromotor import generate_typing_plan

    def _type(page: Any, text: str, *, default: Any, rng: Any, play: Any) -> Any:
        plan = generate_typing_plan(text, wpm=wpm, typo_prob=typo_prob, rng=rng)
        steps: list[Any] = []
        for st in plan:
            steps.append(('sleep', st.flight_ms))
            steps.append(('key_down', st.char, 0))
            steps.append(('key_up', st.char, st.hold_ms))
        return play(steps)

    return myuri(type=_type)


def neuromotor_scroll() -> Engine:
    """Momentum-based wheel scrolling engine with burst acceleration and reading pauses."""
    from .neuromotor import generate_scroll_steps

    def _wheel(page: Any, dx: float, dy: float, *, default: Any, rng: Any, play: Any) -> Any:
        ticks = generate_scroll_steps(float(dx), float(dy), rng=rng)
        return play([('wheel', t.dx, t.dy, t.dt_ms) for t in ticks])

    return myuri(wheel=_wheel)


def neuromotor_all(
    *,
    wpm: float = 68.0,
    typo_prob: float = 0.015,
    overshoot_prob: float = 0.24,
    tremor_amp: float = 0.65,
    seed: Optional[int] = None,
) -> Dict[str, Any]:
    """Full-channel ML-resistant humanization dict for `Camouwolf(humanize=neuromotor_all())`."""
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
    'Pass True, or myuri() or raw() per channel (camouwolf.humanize)'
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
    Run the engines of `humanize` on a Browser or BrowserContext that camouwolf
    did not launch in this process, e.g. one from `connect()`. Launch that
    browser without humanize; `os` ('macos', 'windows' or 'linux') is its
    identity's. Camouwolf()/NewBrowser() call this themselves.
    """
    from ._humanize_playwright import attach as attach_engines

    return attach_engines(target, humanize, os, i_know_what_im_doing=i_know_what_im_doing)


def driven_channels(humanize: HumanizeSetting) -> Tuple[str, ...]:
    """The channels of a `humanize` setting that an engine in this process drives."""
    engines, _seed = normalize(humanize)
    return tuple(channel for channel in CHANNELS if engines[channel]['engine'] != 'raw')
