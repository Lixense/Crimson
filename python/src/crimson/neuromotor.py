"""ML-resistant neuromotor cursor, keyboard, click, drag, and scroll generator.

Unified Round 3 Champion engine backed by a stateful per-session biomechanical
profile (:class:`NeuromotorSession`):

- **Pointer**: Coupled-complexity multi-submovement Plamondon Sigma-Lognormal
  motor control with hardware-coupled VSync/HID compositor clock, realistic
  visual-homing tails, biomechanical pauses, and critically-damped organic drift.
- **Clicks & Drags**: Hierarchical user+trial lognormal pre-click settle, button
  hold, finger-flexion micro-drift, double-click gap, and button-held drag
  tension timings.
- **Scroll**: Semi-Markov multi-flick + reading-scan wheel cadence snapped to OS
  detent notches with exact ``(dx, dy)`` displacement conservation.
- **Keyboard**: 4-archetype hierarchical typist persona with 10-finger parallel
  biomechanical queue, Zatsiorsky same-hand finger enslaving, Ex-Gaussian
  semi-Markov hesitation scheduler, keydown-anchored causal Shift release,
  and geometric-skip typo injection with exact net text fidelity.

100% pure Python standard library, deterministic for seeded RNGs.
"""

from __future__ import annotations

import math
import operator
import random
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

Point = Tuple[float, float]
RngFn = Callable[[], float]

def _erf(x: float) -> float:
    """Abramowitz & Stegun 7.1.26 error function (max err < 1.5e-7; IEEE-754 twin of TS)."""
    sign = -1.0 if x < 0.0 else 1.0
    ax = -x if x < 0.0 else x
    t = 1.0 / (1.0 + 0.3275911 * ax)
    y = 1.0 - (
        ((((1.061405429 * t - 1.453152027) * t + 1.421413741) * t - 0.284496736) * t + 0.254829592)
        * t
        * math.exp(-ax * ax)
    )
    return sign * y


_INV_SQRT2 = 1.0 / math.sqrt(2.0)
_TWO_PI = 2.0 * math.pi
_PI = math.pi
_ERF = _erf
_LOG = math.log
_EXP = math.exp
_SIN = math.sin
_COS = math.cos
_TAN = math.tan
_SQRT = math.sqrt
_HYPOT = math.hypot
_ATAN2 = math.atan2
_GET_T_MS = operator.itemgetter(2)


class TrajectoryStep(NamedTuple):
    """One cursor event in a neuromotor trajectory."""

    x: float
    y: float
    dt_ms: float


# Compatibility alias
TrajectoryPoint = TrajectoryStep


@dataclass(frozen=True, slots=True)
class TypingStep:
    """One keystroke step in a compatibility neuromotor typing plan."""

    char: str
    flight_ms: float
    hold_ms: float
    is_backspace: bool = False
    overlap_ms: float = 0.0
    is_pause: bool = False


class KeyEvent(NamedTuple):
    """One ordered keyboard event on a typing or key-press timeline."""

    action: str  # 'down' | 'up' | 'text'
    key: str
    t_ms: float


class ScrollStep(NamedTuple):
    """One wheel tick in a momentum scroll sequence."""

    dx: float
    dy: float
    dt_ms: float


class DragTimings(NamedTuple):
    """Lognormal timing and kinematic parameters for a button-held drag."""

    pre_down_ms: float
    pre_up_ms: float
    duration_scale: float
    overshoot_prob: float


# ---- RNG & Scalar Math Helpers ----------------------------------------------


def _as_rng(rng: Optional[Any]) -> RngFn:
    if rng is None:
        return random.random
    if callable(rng):
        return rng
    if hasattr(rng, 'random') and callable(rng.random):
        return rng.random
    raise TypeError(f'expected a callable RNG or Random-like object, got {rng!r}')


def _gauss(u: RngFn, mean: float = 0.0, std: float = 1.0) -> float:
    """Box-Muller Gaussian draw from a [0, 1) uniform stream."""
    u1 = u()
    if u1 < 1e-12:
        u1 = 1e-12
    elif u1 > 1.0 - 1e-12:
        u1 = 1.0 - 1e-12
    return mean + std * _SQRT(-2.0 * _LOG(u1)) * _COS(_TWO_PI * u())


def _expovariate(u: RngFn, mean: float) -> float:
    x = u()
    if x < 1e-12:
        x = 1e-12
    return -mean * _LOG(x)


def _clamp(v: float, lo: float, hi: float) -> float:
    if v < lo:
        return lo
    if v > hi:
        return hi
    return v


def _js_round(v: float) -> int:
    """Round half toward +inf matching JavaScript ``Math.round``."""
    return math.floor(v + 0.5)


# ---- Geometry, Target Sampling & Cadence Utilities --------------------------


def minimum_jerk(u: float) -> float:
    """Flash & Hogan minimum-jerk cumulative displacement: 10u^3 - 15u^4 + 6u^5."""
    c = _clamp(float(u), 0.0, 1.0)
    c2 = c * c
    return c2 * c * (10.0 + c * (-15.0 + 6.0 * c))


def directional_target_width(box: Any, ux: float, uy: float) -> float:
    """Effective Fitts target width along approach direction ``(ux, uy)``."""
    if isinstance(box, Mapping):
        bw, bh = box['width'], box['height']
    else:
        bw, bh = box.width, box.height
    w = max(1.0, float(bw))
    h = max(1.0, float(bh))
    mag = _HYPOT(ux, uy)
    if mag <= 1e-9:
        return max(4.0, min(w, h))
    nx, ny = ux / mag, uy / mag
    denom = _HYPOT(nx / w, ny / h)
    return max(4.0, (1.0 / denom) if denom > 1e-9 else min(w, h))


def fitts_duration_ms(
    distance: float,
    target_width: float = 40.0,
    rng: Optional[Any] = None,
    *,
    duration_scale: float = 1.0,
) -> float:
    """Human movement duration in milliseconds following Fitts's Law."""
    u = _as_rng(rng)
    scale = max(0.1, float(duration_scale))
    if distance < 1.0:
        return max(35.0, (55.0 + _gauss(u, 0.0, 10.0)) * scale)
    index_of_difficulty = math.log2(distance / max(4.0, target_width) + 1.0)
    base = 172.0 + 102.0 * index_of_difficulty
    noisy = base * _EXP(_gauss(u, 0.0, 0.20)) * scale
    return max(44.0 * min(1.0, scale), min(1850.0 * max(1.0, scale), noisy))


def sample_target_point(
    box: Any,
    rng: Optional[Any] = None,
) -> Point:
    """Sample a realistic 2D landing point inside an element's bounding box.

    Uses a truncated 2D Gaussian scaled to element dimensions (with vertical
    spread ``sigma_y = min(height * 0.18, 14)`` clamped inside safe padding)
    so clicks on tall buttons/cards do not cluster within +/-4px of vertical
    center, while avoiding exact mathematical center. Accepts either a mapping
    (``{"x", "y", "width", "height"}``) or an object with attributes (such as
    ``myuri.BoundingBox``).
    """
    u = _as_rng(rng)
    if isinstance(box, Mapping):
        bx, by, bw, bh = box['x'], box['y'], box['width'], box['height']
    else:
        bx, by, bw, bh = box.x, box.y, box.width, box.height
    w = max(1.0, float(bw))
    h = max(1.0, float(bh))
    pad_x = max(1.0, w * 0.15) if w > 4.0 else w * 0.15
    pad_y = max(1.0, h * 0.15) if h > 4.0 else h * 0.15
    max_dx = max(0.0, w * 0.5 - pad_x)
    max_dy = max(0.0, h * 0.5 - pad_y)
    sigma_x = min(w * 0.18, 28.0)
    sigma_y = min(h * 0.18, 14.0)
    dx = max(-max_dx, min(max_dx, _gauss(u, 0.0, sigma_x)))
    dy = max(-max_dy, min(max_dy, _gauss(u, 0.0, sigma_y)))
    min_x = max(0.75, w * 0.015)
    min_y = max(0.75, h * 0.015)
    if abs(dx) < min_x and abs(dy) < min_y:
        if u() < 0.5 and max_dx >= 1.0:
            sign = 1.0 if dx > 0 else (-1.0 if dx < 0 else (1.0 if u() < 0.5 else -1.0))
            dx = sign * min(max_dx, max(abs(dx) + max(1.0, w * 0.04), min_x + 0.5))
        elif max_dy >= 1.0:
            sign = 1.0 if dy > 0 else (-1.0 if dy < 0 else (1.0 if u() < 0.5 else -1.0))
            dy = sign * min(max_dy, max(abs(dy) + max(1.0, h * 0.04), min_y + 0.5))
        elif max_dx > 0:
            dx = max_dx if u() < 0.5 else -max_dx
    fx = float(bx) + w * 0.5 + dx
    fy = float(by) + h * 0.5 + dy
    if w >= 3.0 and h >= 3.0:
        lo_x = math.ceil(float(bx) + pad_x)
        hi_x = math.floor(float(bx) + w - pad_x)
        if lo_x > hi_x:
            lo_x = math.floor(float(bx)) + 1
            hi_x = math.ceil(float(bx) + w) - 1
        lo_y = math.ceil(float(by) + pad_y)
        hi_y = math.floor(float(by) + h - pad_y)
        if lo_y > hi_y:
            lo_y = math.floor(float(by)) + 1
            hi_y = math.ceil(float(by) + h) - 1
        if lo_x <= hi_x and lo_y <= hi_y:
            cx, cy = float(bx) + w * 0.5, float(by) + h * 0.5
            rx = max(lo_x, min(hi_x, round(fx)))
            ry = max(lo_y, min(hi_y, round(fy)))
            if abs(rx - cx) <= 0.5 and abs(ry - cy) <= 0.5:
                if rx + 1 <= hi_x and (u() < 0.5 or rx - 1 < lo_x):
                    rx += 1
                elif rx - 1 >= lo_x:
                    rx -= 1
                elif ry + 1 <= hi_y and (u() < 0.5 or ry - 1 < lo_y):
                    ry += 1
                elif ry - 1 >= lo_y:
                    ry -= 1
            return (float(rx), float(ry))
    return (fx, fy)


pick_target_point = sample_target_point


def sample_rest_position(
    viewport: Optional[Tuple[float, float]] = None,
    rng: Optional[Any] = None,
) -> Point:
    """Sample a plausible initial cursor rest/entry coordinate inside the viewport."""
    u = _as_rng(rng)
    vw, vh = viewport if viewport is not None else (1280.0, 720.0)
    w = max(160.0, float(vw))
    h = max(120.0, float(vh))
    rx = max(0.14, min(0.84, _gauss(u, 0.48, 0.18)))
    ry = max(0.10, min(0.74, _gauss(u, 0.36, 0.16)))
    x = max(16.0, float(round(w * rx)))
    y = max(16.0, float(round(h * ry)))
    return (x, y)


def sample_edge_entry_position(
    viewport: Optional[Tuple[float, float]] = None,
    rng: Optional[Any] = None,
) -> Point:
    """Sample a viewport-edge entry coordinate for a fresh session's first move."""
    u = _as_rng(rng)
    vw, vh = viewport if viewport is not None else (1280.0, 720.0)
    w = max(160.0, float(vw))
    h = max(120.0, float(vh))
    edge = u()
    if edge < 0.65:
        rx = max(0.16, min(0.84, _gauss(u, 0.48, 0.18)))
        x = max(16.0, min(w - 16.0, float(round(w * rx))))
        y = float(1 + int(u() * 3))
    elif edge < 0.825:
        ry = max(0.14, min(0.80, _gauss(u, 0.42, 0.18)))
        x = float(1 + int(u() * 3))
        y = max(16.0, min(h - 16.0, float(round(h * ry))))
    else:
        ry = max(0.14, min(0.80, _gauss(u, 0.42, 0.18)))
        x = max(16.0, float(round(w - 2 - int(u() * 3))))
        y = max(16.0, min(h - 16.0, float(round(h * ry))))
    return (x, y)


def sample_frame_cadence_ms(
    rng: Optional[Any] = None,
    *,
    base_ms: Optional[float] = None,
    phase_state: float = 0.0,
) -> Tuple[float, float]:
    """Sample one hardware-authentic 60 Hz display VSync or 120/125 Hz HID
    inter-event interval with AR(1) phase drift and jitter, returning
    ``(dt_ms, next_phase)``.
    """
    u = _as_rng(rng)
    if base_ms is None:
        anchor = (16.667 + _gauss(u, 0.0, 0.25)) if u() < 0.75 else (8.333 + _gauss(u, 0.0, 0.20))
    else:
        anchor = float(base_ms)

    if anchor >= 12.0:
        next_phase = max(-1.8, min(1.8, 0.65 * phase_state + _gauss(u, 0.0, 0.45)))
        jitter = _gauss(u, 0.0, 0.50)
        r = u()
        if r < 0.06:
            raw_dt = anchor * (1.70 + 0.35 * u()) + jitter
        elif r < 0.10:
            raw_dt = anchor * (0.48 + 0.16 * u()) + jitter
        else:
            raw_dt = anchor + next_phase + jitter
        return (round(max(6.5, min(36.0, raw_dt)), 3), next_phase)

    next_phase = max(-1.3, min(1.3, 0.60 * phase_state + _gauss(u, 0.0, 0.32)))
    jitter = _gauss(u, 0.0, 0.35)
    if u() < 0.08:
        raw_dt = anchor * (1.80 + 0.55 * u()) + jitter
    else:
        raw_dt = anchor + next_phase + jitter
    return (round(max(5.2, min(26.0, raw_dt)), 3), next_phase)


def generate_idle_drift(
    pos: Point,
    duration_ms: float = 450.0,
    *,
    amplitude: float = 2.5,
    rng: Optional[Any] = None,
) -> List[TrajectoryStep]:
    """Subtle organic wrist/hand micro-drift during inter-action pauses."""
    u = _as_rng(rng)
    x, y = float(pos[0]), float(pos[1])
    if duration_ms <= 0.0:
        return []
    steps: List[TrajectoryStep] = []
    elapsed = 0.0
    ou_x = 0.0
    ou_y = 0.0
    prev_ix, prev_iy = round(x), round(y)
    pending_dt = 0.0
    sigma = max(0.35, amplitude * 0.35)
    short_window = duration_ms < 120.0
    while elapsed < duration_ms:
        if short_window:
            dt = max(16.0, min(45.0, 26.0 + _gauss(u, 0.0, 7.0)))
        else:
            dt = max(25.0, min(95.0, 52.0 + _gauss(u, 0.0, 14.0)))
        if elapsed + dt > duration_ms:
            dt = max(1.0, duration_ms - elapsed)
        elapsed += dt
        pending_dt += dt
        ou_x = max(-amplitude, min(amplitude, 0.78 * ou_x + _gauss(u, 0.0, sigma)))
        ou_y = max(-amplitude, min(amplitude, 0.78 * ou_y + _gauss(u, 0.0, sigma)))
        ix, iy = round(x + ou_x), round(y + ou_y)
        if ix == prev_ix and iy == prev_iy and elapsed < duration_ms:
            continue
        prev_ix, prev_iy = ix, iy
        steps.append(TrajectoryStep(x=float(ix), y=float(iy), dt_ms=round(pending_dt, 2)))
        pending_dt = 0.0
    return steps


def scroll_notch_px(os: Optional[str] = None) -> int:
    """Pixels per physical mouse wheel detent for the claimed identity OS."""
    norm = (os or 'windows').lower()
    if norm in ('macos', 'darwin'):
        return 40
    if norm == 'linux':
        return 120
    return 100


# ---- Sigma-Lognormal Submovement Kernel -------------------------------------


def _make_submovement(
    da: float,
    dl: float,
    t_start: float,
    dur: float,
    t_lead: float,
    peak_frac: float,
    sigma: float,
    dtheta: float,
    reverse_skew: bool = False,
    end_clip: float = 0.0,
) -> Tuple[Any, ...]:
    """Build a compact pre-factored tuple for one curved Sigma-Lognormal stroke."""
    raw_dur = dur if dur > 1e-4 else 1e-4
    t_end = t_start + raw_dur
    eff_start = 0.0 if t_start < 0.0 else t_start
    eff_dur = t_end - eff_start
    if eff_dur < 1e-4:
        eff_dur = 1e-4
    lead = t_lead + (eff_start - t_start)
    if lead < 1e-4:
        lead = 1e-4
    clip_factor = _clamp(1.0 - end_clip, 0.50, 1.0)
    eval_dur = eff_dur * clip_factor
    if eval_dur < 1e-4:
        eval_dur = 1e-4
    sig = sigma if sigma > 0.09 else 0.09
    inv_sig_rt2 = _INV_SQRT2 / sig
    t_mode = raw_dur * _clamp(peak_frac, 0.05, 0.90) + (t_lead if t_lead > 1e-4 else 1e-4)
    if t_mode < 1e-4:
        t_mode = 1e-4
    mu = _LOG(t_mode) + sig * sig
    f0 = 0.5 * (1.0 + _ERF((_LOG(lead) - mu) * inv_sig_rt2))
    f1 = 0.5 * (1.0 + _ERF((_LOG(eval_dur + lead) - mu) * inv_sig_rt2))
    span = f1 - f0
    if span > 1e-12:
        inv_span = 1.0 / span
        if reverse_skew:
            c_off = 1.0 - (0.5 - f0) * inv_span
            c_sc = -0.5 * inv_span
        else:
            c_off = (0.5 - f0) * inv_span
            c_sc = 0.5 * inv_span
    else:
        c_off = 0.0
        c_sc = 0.0

    time_scale = eval_dur / eff_dur
    rev_base = eval_dur + lead

    if abs(dtheta) > 1e-3 and (da != 0.0 or dl != 0.0):
        k_arc = 2.0 * _TAN(0.25 * dtheta)
        arc_a = -dl * k_arc
        arc_l = da * k_arc
    else:
        arc_a = 0.0
        arc_l = 0.0

    return (
        da, dl, eff_start, eff_dur, lead, mu, inv_sig_rt2, c_off, c_sc,
        arc_a, arc_l, reverse_skew, time_scale, rev_base,
    )


# ---- Physical QWERTY Geometry & Fast O(1) Multi-Layout LUTs -----------------

_LEFT_HAND = frozenset('qwertasdfgzxcvb12345`~!@#$%')
_RIGHT_HAND = frozenset('yuiophjklnm67890-=[]\\;\',./^&*()_+{}|:"<>?')
_SHIFTED_SYMBOLS = frozenset('~!@#$%^&*()_+{}|:"<>?')
_LEADING_SYM_CHARS = frozenset('.@#$_/\\~`!%^&*=+[]{}|<>')

_SHIFT_TO_BASE: Dict[str, str] = {
    '~': '`', '!': '1', '@': '2', '#': '3', '$': '4', '%': '5',
    '^': '6', '&': '7', '*': '8', '(': '9', ')': '0', '_': '-', '+': '=',
    '{': '[', '}': ']', '|': '\\', ':': ';', '"': "'", '<': ',', '>': '.', '?': '/',
}

# Standard 8-finger touch-typing assignment (0..3 = L pinky..index, 4..7 = R index..pinky).
# Thumbs are 8 (L thumb) and 9 (R thumb) for Space.
_TOUCH_FINGER: Dict[str, int] = {
    '`': 0, '1': 0, 'q': 0, 'a': 0, 'z': 0,
    '2': 1, 'w': 1, 's': 1, 'x': 1,
    '3': 2, 'e': 2, 'd': 2, 'c': 2,
    '4': 3, '5': 3, 'r': 3, 't': 3, 'f': 3, 'g': 3, 'v': 3, 'b': 3,
    '6': 4, '7': 4, 'y': 4, 'u': 4, 'h': 4, 'j': 4, 'n': 4, 'm': 4,
    '8': 5, 'i': 5, 'k': 5, ',': 5,
    '9': 6, 'o': 6, 'l': 6, '.': 6,
    '0': 7, '-': 7, '=': 7, 'p': 7, '[': 7, ']': 7, '\\': 7, ';': 7, "'": 7, '/': 7,
}

# Alternate neighbor finger for hybrid non-strict typists on vertical lowercase pairs.
_HYBRID_ALT_FINGER: Dict[str, int] = {
    'e': 3, 'd': 3, 'c': 3,
    'r': 2, 't': 2, 'f': 2, 'g': 2, 'v': 2, 'b': 4,
    'w': 2, 's': 2, 'x': 2,
    'y': 5, 'u': 5, 'h': 5, 'j': 5, 'n': 5, 'm': 5,
    'i': 4, 'k': 4, ',': 4,
    'o': 5, 'l': 5, '.': 5,
    'p': 6,
}

# Staggered physical QWERTY 2D key coordinates (x_col, y_row) in key-pitch units.
_KEY_POS: Dict[str, Tuple[float, float]] = {}
for _col, _ch in enumerate('`1234567890-='):
    _KEY_POS[_ch] = (float(_col), 0.0)
for _col, _ch in enumerate('qwertyuiop[]\\'):
    _KEY_POS[_ch] = (_col + 1.5, 1.0)
for _col, _ch in enumerate("asdfghjkl;'"):
    _KEY_POS[_ch] = (_col + 1.75, 2.0)
for _col, _ch in enumerate('zxcvbnm,./'):
    _KEY_POS[_ch] = (_col + 2.25, 3.0)
_KEY_POS[' '] = (6.2, 4.0)

_KEY_ROW: Dict[str, int] = {k: int(round(pos[1])) for k, pos in _KEY_POS.items()}

# Anatomical 10-finger dwell profile (L pinky/ring slightly slower lift-off).
_BASE_FINGER_DWELL: Tuple[float, ...] = (
    1.13,  # 0: L_pinky
    1.07,  # 1: L_ring
    1.03,  # 2: L_middle
    0.96,  # 3: L_index
    0.95,  # 4: R_index
    0.95,  # 5: R_middle
    0.97,  # 6: R_ring
    0.98,  # 7: R_pinky
    1.00,  # 8: L_thumb
    1.00,  # 9: R_thumb
)

# High-frequency English bigrams packed as (ord(a) << 8) | ord(b) for O(1) int check.
_FLUENT_BIGRAMS_INT = frozenset(
    (ord(bg[0]) << 8) | ord(bg[1])
    for bg in (
        'th', 'he', 'in', 'er', 'an', 're', 'on', 'at', 'en', 'nd',
        'ti', 'es', 'or', 'te', 'of', 'it', 'is', 'al', 'ar', 'st',
        'to', 'nt', 'ng', 'se', 'ha', 'as', 'ou', 'io', 'le', 've',
        'co', 'me', 'hi', 'ri', 'ro', 'ic', 'ne', 'ea', 'ra', 'li',
        'ch', 'sh', 'wh', 'ow', 'ai', 'el', 'la', 'ma', 'na', 'ta',
        'de', 'ed', 'ce', 'ge', 'pe', 'be', 'we', 'fo', 'so', 'no',
        'lo', 'do', 'mo', 'ho', 'pr', 'tr', 'gr', 'cr', 'br', 'fr',
        'pl', 'cl', 'bl', 'sp', 'sc', 'un', 'im', 'ex', 'ac', 'ad',
        'ec', 'em', 'ep', 'id', 'il', 'ir', 'ob', 'oc', 'ol', 'om',
        'op', 'os', 'ot', 'ov', 'ul', 'um', 'up', 'ur', 'us', 'ut',
        'ly', 'ty', 'ry', 'ay', 'ey', 'gh', 'ck', 'qu', 'ct', 'ft',
        'lt', 'mp', 'nc', 'nk', 'ns', 'pt', 'rc', 'rd', 'rf', 'rg',
        'rk', 'rl', 'rm', 'rn', 'rp', 'rs', 'rt', 'ca', 'da', 'fa',
        'ga', 'pa', 'sa', 'wa', 'wi', 'wo', 'ke', 'fe', 'ye', 'ie',
        'ui', 'oi', 'oa', 'oo', 'ee', 'll', 'ss', 'tt', 'ff', 'rr', 'nn',
    )
)

_ADJACENT_KEYS: Mapping[str, str] = {
    'a': 'sqwz', 'b': 'vghn', 'c': 'xdfv', 'd': 'serfcx', 'e': 'wrsd',
    'f': 'drtgvc', 'g': 'ftyhbv', 'h': 'gyujnb', 'i': 'ujko', 'j': 'huikmn',
    'k': 'jiolm', 'l': 'kop', 'm': 'njk', 'n': 'bhjm', 'o': 'iklp',
    'p': 'ol', 'q': 'wa', 'r': 'etdf', 's': 'awedxz', 't': 'ryfg',
    'u': 'yhji', 'v': 'cfgb', 'w': 'qeas', 'x': 'zsdc', 'y': 'tugh', 'z': 'asx',
}

_LAYOUT_PATCHES: Mapping[str, Tuple[Mapping[str, str], Mapping[str, int], Mapping[str, int]]] = {
    'qwertz': (
        {'y': 'asx', 'z': 'tugh', 'a': 'sqwy', 's': 'awedxy', 'x': 'ysdc', 't': 'rzfg', 'u': 'zhji'},
        {'y': 0, 'z': 4},
        {'y': 3, 'z': 1},
    ),
    'azerty': (
        {'a': 'zq', 'z': 'aeqs', 'q': 'asw', 'w': 'qsx', 'm': 'lkp'},
        {'a': 0, 'z': 1, 'q': 0, 'w': 0, 'm': 7},
        {'a': 1, 'z': 1, 'q': 2, 'w': 3, 'm': 2},
    ),
}

_FINGER_HAND: Tuple[int, ...] = (1, 1, 1, 1, 2, 2, 2, 2, 0, 0)


@dataclass(frozen=True, slots=True)
class _LayoutLUT:
    base_ord: Tuple[int, ...]          # 128-entry physical unshifted switch ord
    finger: Tuple[int, ...]            # 128-entry: 0..7 (32=space set per session)
    hybrid_alt: Tuple[int, ...]        # 128-entry: alternate finger or -1
    row: Tuple[int, ...]               # 128-entry: 0..4
    needs_shift: Tuple[bool, ...]      # 128-entry
    kind: Tuple[int, ...]              # 128-entry: 0=punct, 1=lower, 2=upper, 3=digit, 4=space
    adj: Tuple[Optional[str], ...]     # 128-entry adjacent neighbor string
    dist_lut: Tuple[float, ...]        # 128*128 flat Euclidean distance LUT


def _build_layout_lut(layout: str) -> _LayoutLUT:
    if layout in _LAYOUT_PATCHES:
        adj_ov, f_ov, r_ov = _LAYOUT_PATCHES[layout]
        adj_map: Mapping[str, str] = {**_ADJACENT_KEYS, **adj_ov}
        f_map: Mapping[str, int] = {**_TOUCH_FINGER, **f_ov}
        r_map: Mapping[str, int] = {**_KEY_ROW, **r_ov}
    else:
        adj_map = _ADJACENT_KEYS
        f_map = _TOUCH_FINGER
        r_map = _KEY_ROW

    base_ord = list(range(128))
    finger = [7] * 128
    hybrid_alt = [-1] * 128
    row = [2] * 128
    needs_shift = [False] * 128
    kind = [0] * 128
    adj: List[Optional[str]] = [None] * 128
    px = [6.0] * 128
    py = [2.0] * 128

    for c in range(32, 127):
        ch = chr(c)
        b = _SHIFT_TO_BASE.get(ch, ch.lower())
        base_ord[c] = ord(b)
        needs_shift[c] = ('A' <= ch <= 'Z') or (ch in _SHIFTED_SYMBOLS)
        if ch == ' ':
            kind[c] = 4
        elif 'a' <= ch <= 'z':
            kind[c] = 1
        elif 'A' <= ch <= 'Z':
            kind[c] = 2
        elif '0' <= ch <= '9':
            kind[c] = 3
        else:
            kind[c] = 0
        finger[c] = f_map.get(b, 7)
        hybrid_alt[c] = _HYBRID_ALT_FINGER.get(b, -1)
        row[c] = r_map.get(b, 2)
        if b in adj_map:
            adj[c] = adj_map[b]
        pos = _KEY_POS.get(b)
        if pos is not None:
            px[c], py[c] = pos[0], pos[1]

    dist_lut = [1.0] * (128 * 128)
    for a in range(32, 127):
        ax, ay = px[a], py[a]
        off = a << 7
        for b in range(32, 127):
            dist_lut[off | b] = _HYPOT(px[b] - ax, py[b] - ay)

    return _LayoutLUT(
        base_ord=tuple(base_ord),
        finger=tuple(finger),
        hybrid_alt=tuple(hybrid_alt),
        row=tuple(row),
        needs_shift=tuple(needs_shift),
        kind=tuple(kind),
        adj=tuple(adj),
        dist_lut=tuple(dist_lut),
    )


_LAYOUT_LUTS: Dict[str, _LayoutLUT] = {
    name: _build_layout_lut(name) for name in ('qwerty', 'qwertz', 'azerty')
}


def resolve_keyboard_layout(layout: Optional[str] = None) -> str:
    """Resolve a layout name or BCP-47 locale to ``qwerty``, ``qwertz``, or ``azerty``."""
    norm = (layout or 'qwerty').strip().lower()
    if norm in ('qwertz', 'azerty', 'qwerty'):
        return norm
    lang = norm.split('-', 1)[0].split('_', 1)[0]
    if lang in ('de', 'cs', 'sk', 'hu', 'hr', 'sl', 'sr'):
        return 'qwertz'
    if lang == 'fr':
        return 'azerty'
    return 'qwerty'


def _char_needs_shift(ch: str) -> bool:
    if len(ch) == 1:
        o = ord(ch)
        if o < 128:
            return _LAYOUT_LUTS['qwerty'].needs_shift[o]
    return False


def _is_ascii_key_char(ch: str) -> bool:
    return len(ch) == 1 and 32 <= ord(ch) <= 126


def _compute_char_carefulness(text: str) -> List[float]:
    """Score each char: 0.0 for open-loop fluent prose, up to 1.0 for mixed
    alphanumeric/symbol/code/password tokens requiring closed-loop verification.
    """
    n = len(text)
    care = [0.0] * n
    pos = 0
    lead_syms = _LEADING_SYM_CHARS
    for tok in text.split(' '):
        lt = len(tok)
        if lt > 0:
            core = tok.strip('.,;:!?\'"-()\n\r\t')
            sc = 0.0
            if tok[0] in lead_syms:
                sc = 1.0
            elif core:
                if not core.isalpha():
                    has_alpha = False
                    for c in core:
                        if ('a' <= c <= 'z') or ('A' <= c <= 'Z'):
                            has_alpha = True
                            break
                    sc = 1.0 if has_alpha else 0.30
                elif not core.islower():
                    if not (core[0].isupper() and (len(core) == 1 or core[1:].islower())):
                        sc = 0.30 if core.isupper() else 1.0
            if sc > 0.0:
                end = pos + lt
                for k in range(pos, end):
                    care[k] = sc
        pos += lt + 1
    return care


# ---- Pure-Stdlib Acklam Inverse-CDF LUTs (Zero Hot-Loop Transcendentals) ----


def _norm_ppf(p: float) -> float:
    """Acklam's rational approximation to Phi^-1(p) (rel error < 1.15e-9)."""
    a = (
        -3.969683028665376e01, 2.209460984245205e02, -2.759285104469687e02,
        1.383577518672690e02, -3.066479806614716e01, 2.506628277459239e00,
    )
    b = (
        -5.447609879822406e01, 1.615858368580409e02, -1.556989798598866e02,
        6.680131188771972e01, -1.328068155288572e01,
    )
    c = (
        -7.784894002430293e-03, -3.223964580411365e-01, -2.400758277161838e00,
        -2.549732539343734e00, 4.374664141464968e00, 2.938163982698783e00,
    )
    d = (
        7.784695709041462e-03, 3.224671290700398e-01,
        2.445134137142996e00, 3.754408661907416e00,
    )
    if p < 0.02425:
        q = _SQRT(-2.0 * _LOG(p))
        return (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
            (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
        )
    if p <= 0.97575:
        q = p - 0.5
        r = q * q
        return (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q / (
            ((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1.0
        )
    q = _SQRT(-2.0 * _LOG(1.0 - p))
    return -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
        (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
    )


_LUT_N = 4096
_NORM_LUT: Tuple[float, ...] = tuple(_norm_ppf((k + 0.5) / _LUT_N) for k in range(_LUT_N))
_EXP1_LUT: Tuple[float, ...] = tuple(-_LOG(1.0 - (k + 0.5) / _LUT_N) for k in range(_LUT_N))


# ---- Hierarchical 4-Archetype Typist Profile --------------------------------


@dataclass(frozen=True, slots=True)
class TypistProfile:
    """Persistent neuromotor, biomechanical, and Shift habits of one virtual human."""

    archetype: str
    z_speed: float              # Standardized typing slowness (+ = slower, - = faster)
    base_dd_ms: float           # Core median letter-to-letter motor beat (ms)
    dd_floor_ms: float          # Irreducible motor/mechanical onset floor (ms)
    base_h_ms: float            # Core fluent key-hold duration (ms)
    h_sqrt_sigma: float         # Square-root-normal mild-skew dwell spread
    h_linger_prob: float        # Pause-coupled finger-rest linger probability
    dd_motor_sigma: float       # Motor execution log-DD spread (above floor)
    cog_exp_ratio: float        # Ex-Gaussian cognitive exponential tail ratio
    ar_shared_phi: float        # AR(1) motor-arousal persistence
    ar_shared_sigma: float      # AR(1) motor-arousal innovation
    ar_h_phi: float             # AR(1) dwell-specific persistence
    ar_h_rel_sd: float          # AR(1) dwell-specific relative innovation
    ar_h_shared_w: float        # Positive arousal coupling from DD to H
    alt_hand_mult: float        # Bimanual alternation factor (stronger for fast typists)
    sh_dd_mult: float           # Same-hand diff-finger factor (closer to alt for slow typists)
    sf_mult: float              # Same-finger diff-key factor
    after_space_mult: float     # Word-boundary retrieval factor (scales with slowness)
    enslave_amp_ms: float       # Zatsiorsky same-hand finger-enslaving hold delay (ms)
    sf_travel_ms: float         # Physical same-finger travel floor per key-pitch unit
    hybrid_alt_prob: float      # Hybrid alternate-finger rate on vertical lowercase pairs
    hesitation_scale: float     # Cognitive pause frequency multiplier
    pause_median_ms: float      # Median duration of lexical planning pause
    pause_sigma: float          # Heavy tail spread of planning pauses
    shift_lead_ms: float        # Personal Shift pre-lead scale (ms)
    shift_post_down_ms: float   # Keydown-anchored Shift post-down hold median (ms)
    shift_post_down_cv: float   # Shift post-down hold lognormal CV
    shift_cont_prob: float      # Prob of holding Shift continuously across caps runs
    typo_prob: float            # Per-character slip probability
    space_thumb: int            # 8 (L thumb) or 9 (R thumb)
    finger_dwell: Tuple[float, ...]
    finger_speed: Tuple[float, ...]
    trial_dd_drift_sigma: float
    trial_h_drift_sigma: float
    h_add_std_ms: float         # Additive switch-release jitter
    hid_poll_ms: float          # Multi-OS USB HID scan period: 8.0 / 7.8125 / 4.0 / 0.0 (1000Hz)
    os_int_clock: bool          # 1ms OS integer tick delivery vs sub-ms precision


def _sample_typist_profile(u: RngFn) -> TypistProfile:
    """Draw one realistic human typist from a smooth 4-archetype population."""
    r = u()
    if r < 0.43:
        arch = 'touch'
        z_sp = _gauss(u, -0.01, 0.19)
        dd_anchor = 148.0
        h_anchor = 95.6
        hybrid_p = 0.06 + 0.08 * u()
        ens_base = 44.2
        sf_travel = 19.0
        typo_base = 0.034
    elif r < 0.62:
        arch = 'fast_coder'
        z_sp = _gauss(u, -0.10, 0.13)
        dd_anchor = 145.5
        h_anchor = 93.2
        hybrid_p = 0.09 + 0.11 * u()
        ens_base = 46.8
        sf_travel = 16.2
        typo_base = 0.040
    elif r < 0.86:
        arch = 'hybrid'
        z_sp = _gauss(u, 0.09, 0.19)
        dd_anchor = 152.5
        h_anchor = 98.2
        hybrid_p = 0.15 + 0.16 * u()
        ens_base = 39.8
        sf_travel = 20.0
        typo_base = 0.036
    else:
        arch = 'casual'
        z_sp = _gauss(u, 0.33, 0.20)
        dd_anchor = 160.5
        h_anchor = 101.6
        hybrid_p = 0.07 + 0.11 * u()
        ens_base = 20.6
        sf_travel = 22.0
        typo_base = 0.029

    base_dd_ms = _clamp(dd_anchor * _EXP(z_sp), 110.0, 308.0)
    z_speed = (_LOG(base_dd_ms) - _LOG(152.0)) / 0.27
    speed_norm = _clamp(-z_speed * 0.58, -1.0, 1.0)

    dd_floor_ms = _clamp(20.5 + 0.035 * (base_dd_ms - 152.0) + _gauss(u, 0.0, 3.2), 14.0, 36.0)

    z_h = 0.18 * (z_speed * 0.27) + _gauss(u, 0.0, 0.185)
    base_h_ms = _clamp(h_anchor * _EXP(z_h), 62.0, 154.0)

    alt_hand_mult = _clamp(0.87 - 0.054 * speed_norm + _gauss(u, 0.0, 0.042), 0.74, 1.01)
    sh_dd_mult = _clamp(0.97 + 0.036 * speed_norm + _gauss(u, 0.0, 0.085), 0.80, 1.24)
    sf_mult = _clamp(1.21 + 0.058 * _gauss(u, 0.0, 1.0), 1.04, 1.35)
    after_space_mult = _clamp(1.00 - 0.14 * speed_norm + _gauss(u, 0.0, 0.088), 0.81, 1.40)

    ens_taper = _clamp(1.0 - (base_dd_ms - 186.0) / 95.0, 0.08, 1.0) if base_dd_ms > 186.0 else 1.0
    enslave_amp_ms = _clamp(ens_base * ens_taper * _EXP(_gauss(u, 0.0, 0.22)), 3.0, 68.0)

    z_messy = _gauss(u, 0.0, 1.0)
    h_add_std_ms = _clamp(6.6 * _EXP(0.26 * z_messy + _gauss(u, 0.0, 0.22)), 2.4, 18.5)
    h_sqrt_sigma = _clamp(0.101 * _EXP(0.23 * z_messy + _gauss(u, 0.0, 0.21)), 0.045, 0.225)
    h_linger_prob = _clamp(0.096 * _EXP(0.44 * z_messy + _gauss(u, 0.0, 0.48)), 0.015, 0.28)

    z_var = 0.42 * z_speed + 0.907 * z_messy
    dd_motor_sigma = _clamp(0.252 + 0.046 * z_var + _gauss(u, 0.0, 0.032), 0.14, 0.41)
    cog_exp_ratio = _clamp(0.296 + 0.108 * z_var + _gauss(u, 0.0, 0.042), 0.10, 0.68)

    hesitation_scale = _clamp(
        (0.93 + 0.34 * max(-0.9, z_speed)) * _EXP(0.12 * z_messy + _gauss(u, 0.0, 0.30)),
        0.25,
        2.55,
    )
    pause_median_ms = _clamp(
        170.0 * ((base_dd_ms / 152.0) ** 1.40) * _EXP(_gauss(u, 0.0, 0.25)),
        78.0,
        630.0,
    )
    pause_sigma = _clamp(0.68 + 0.04 * z_speed + _gauss(u, 0.0, 0.09), 0.45, 0.96)

    ar_shared_phi = _clamp(0.74 + _gauss(u, 0.0, 0.11), 0.30, 0.89)
    ar_shared_sigma = _clamp(0.142 + _gauss(u, 0.0, 0.032), 0.06, 0.23)
    ar_h_phi = _clamp(0.62 + _gauss(u, 0.0, 0.12), 0.22, 0.84)
    ar_h_rel_sd = _clamp(0.074 * _EXP(_gauss(u, 0.0, 0.22)), 0.028, 0.14)
    ar_h_shared_w = 0.0

    sf_travel_ms = _clamp(sf_travel * _EXP(_gauss(u, 0.0, 0.14)), 12.0, 27.5)

    z_sh = 0.60 * z_speed + 0.80 * _gauss(u, 0.0, 1.0)
    shift_lead_ms = _clamp(_EXP(_LOG(144.0) + 0.46 * z_sh), 55.0, 540.0)
    z_h_norm = z_h / 0.185
    z_post = 0.20 * z_sh + 0.56 * z_h_norm + 0.804 * _gauss(u, 0.0, 1.0)
    shift_post_down_ms = _clamp(_EXP(_LOG(86.5) + 0.42 * z_post), 28.0, 230.0)
    shift_post_down_cv = _clamp(0.30 + 0.07 * _gauss(u, 0.0, 1.0), 0.15, 0.50)
    shift_cont_prob = _clamp(0.86 + _gauss(u, 0.0, 0.08), 0.60, 0.98)

    if u() < 0.05:
        typo_prob = 0.002 + 0.004 * u()
    else:
        typo_prob = _clamp(
            typo_base * _EXP(0.14 * z_messy + _gauss(u, -0.02, 0.62)),
            0.003,
            0.095,
        )

    space_thumb = 9 if u() < 0.84 else 8
    finger_dwell = tuple(
        _clamp(b * _EXP(_gauss(u, 0.0, 0.054)), 0.80, 1.30)
        for b in _BASE_FINGER_DWELL
    )
    finger_speed = tuple(
        _clamp(_EXP(_gauss(u, 0.0, 0.058)), 0.82, 1.22)
        for _ in range(10)
    )

    r_hid = u()
    if r_hid < 0.09:
        hid_poll_ms = 8.0
    elif r_hid < 0.12:
        hid_poll_ms = 7.8125
    elif r_hid < 0.19:
        hid_poll_ms = 4.0
    else:
        hid_poll_ms = 0.0
    os_int_clock = u() < 0.52

    return TypistProfile(
        archetype=arch,
        z_speed=z_speed,
        base_dd_ms=base_dd_ms,
        dd_floor_ms=dd_floor_ms,
        base_h_ms=base_h_ms,
        h_sqrt_sigma=h_sqrt_sigma,
        h_linger_prob=h_linger_prob,
        dd_motor_sigma=dd_motor_sigma,
        cog_exp_ratio=cog_exp_ratio,
        ar_shared_phi=ar_shared_phi,
        ar_shared_sigma=ar_shared_sigma,
        ar_h_phi=ar_h_phi,
        ar_h_rel_sd=ar_h_rel_sd,
        ar_h_shared_w=ar_h_shared_w,
        alt_hand_mult=alt_hand_mult,
        sh_dd_mult=sh_dd_mult,
        sf_mult=sf_mult,
        after_space_mult=after_space_mult,
        enslave_amp_ms=enslave_amp_ms,
        sf_travel_ms=sf_travel_ms,
        hybrid_alt_prob=hybrid_p,
        hesitation_scale=hesitation_scale,
        pause_median_ms=pause_median_ms,
        pause_sigma=pause_sigma,
        shift_lead_ms=shift_lead_ms,
        shift_post_down_ms=shift_post_down_ms,
        shift_post_down_cv=shift_post_down_cv,
        shift_cont_prob=shift_cont_prob,
        typo_prob=typo_prob,
        space_thumb=space_thumb,
        finger_dwell=finger_dwell,
        finger_speed=finger_speed,
        trial_dd_drift_sigma=0.095,
        trial_h_drift_sigma=0.048,
        h_add_std_ms=h_add_std_ms,
        hid_poll_ms=hid_poll_ms,
        os_int_clock=os_int_clock,
    )


_ROLE_NORMAL = 0
_ROLE_BS_FIRST = 1
_ROLE_BS_REPEAT = 2
_ROLE_RETYPE = 3


def _events_to_typing_plan(events: Sequence[KeyEvent]) -> List[TypingStep]:
    """Derive a compatibility ``TypingStep`` list from a ``KeyEvent`` timeline."""
    downs: Dict[str, List[float]] = {}
    records: List[Tuple[str, float, float]] = []
    for ev in events:
        if ev.key == 'Shift':
            continue
        if ev.action == 'down':
            downs.setdefault(ev.key, []).append(ev.t_ms)
        elif ev.action == 'up':
            st = downs.get(ev.key)
            if st:
                d_t = st.pop(0)
                records.append((ev.key, d_t, max(d_t + 1.0, ev.t_ms)))
        elif ev.action == 'text':
            records.append((ev.key, ev.t_ms, ev.t_ms + 80.0))

    records.sort(key=lambda r: r[1])
    steps: List[TypingStep] = []
    prev_up = 0.0
    for idx, (k, d_t, u_t) in enumerate(records):
        ch = '\n' if k == 'Enter' else ('\t' if k == 'Tab' else k)
        hold = round(u_t - d_t, 3)
        ud = d_t if idx == 0 else (d_t - prev_up)
        overlap = round(-ud, 3) if ud < 0.0 else 0.0
        flight = round(max(0.0, ud), 3)
        steps.append(
            TypingStep(
                char=ch,
                flight_ms=flight,
                hold_ms=hold,
                is_backspace=(k == 'Backspace'),
                overlap_ms=overlap,
                is_pause=(ud > 250.0),
            )
        )
        prev_up = u_t
    return steps


# ---- Unified Stateful Neuromotor Session ------------------------------------


class NeuromotorSession:
    """Stateful biomechanical user profile persisted across a browsing session.

    Locks hardware polling cadence, hand/wrist geometry, click & scroll
    physiology, and 10-finger typing habits so consecutive actions on a page or
    browser context belong to one coherent virtual human.
    """

    def __init__(
        self,
        rng: Optional[Any] = None,
        *,
        seed: Optional[int] = None,
        os: Optional[str] = None,
        layout: Optional[str] = None,
        profile: Optional[TypistProfile] = None,
    ) -> None:
        if rng is not None:
            self._u: RngFn = _as_rng(rng)
        elif seed is not None:
            self._u = random.Random(seed).random
        else:
            self._u = random.random
        u = self._u

        self.os: Optional[str] = os

        # 1. Hardware-Coupled VSync / HID Polling Oscillator (strictly session-locked)
        r_hz = u()
        if r_hz < 0.835:
            self.cadence_tier = 0  # 60 Hz VSync (~83.5%)
            self.period_ms = 1000.0 / 60.0 + _gauss(u, 0.0, 0.013)
            self.base_jitter_ms = _clamp(_EXP(_gauss(u, _LOG(0.20), 0.40)), 0.06, 0.48)
            self.delay_impulse_prob = _clamp(_EXP(_gauss(u, _LOG(0.056), 0.48)), 0.012, 0.15)
            self.delay_impulse_ms = _clamp(_EXP(_gauss(u, _LOG(3.10), 0.42)), 1.2, 7.2)
            self.stroke_drift_sigma = (0.16 + 0.46 * u()) if u() < 0.21 else 0.0
            self.burst_prob = 0.0 if u() < 0.87 else _clamp(_EXP(_gauss(u, _LOG(0.013), 0.58)), 0.003, 0.05)
            self.zero_delta_prob = 0.0 if u() < 0.64 else _clamp(_EXP(_gauss(u, _LOG(0.038), 0.62)), 0.006, 0.12)
            self.pause_stroke_prob = _clamp(0.28 + 0.42 * u(), 0.16, 0.76)
        elif r_hz < 0.984:
            self.cadence_tier = 1  # High-rate 120/125/144/240 Hz HID (~14.9%)
            sub_r = u()
            if sub_r < 0.52:
                self.period_ms = 8.0 + _gauss(u, 0.0, 0.03) if u() < 0.62 else (1000.0 / 120.0)
            elif sub_r < 0.78:
                self.period_ms = 1000.0 / 144.0
            elif sub_r < 0.92:
                alt_p = (6.0, 9.0, 10.0, 11.0)
                self.period_ms = alt_p[int(u() * len(alt_p)) % len(alt_p)]
            else:
                self.period_ms = 1000.0 / 240.0
            self.base_jitter_ms = _clamp(_EXP(_gauss(u, _LOG(0.42), 0.72)), 0.10, 1.85)
            self.delay_impulse_prob = _clamp(_EXP(_gauss(u, _LOG(0.095), 0.52)), 0.02, 0.25)
            self.delay_impulse_ms = _clamp(_EXP(_gauss(u, _LOG(2.3), 0.45)), 0.8, 5.8)
            self.stroke_drift_sigma = (0.26 + 0.72 * u()) if u() < 0.42 else (0.03 + 0.10 * u())
            self.burst_prob = 0.0 if u() < 0.36 else _clamp(_EXP(_gauss(u, _LOG(0.068), 0.78)), 0.010, 0.32)
            self.zero_delta_prob = 0.0 if u() < 0.35 else _clamp(_EXP(_gauss(u, _LOG(0.11), 0.80)), 0.015, 0.35)
            self.pause_stroke_prob = _clamp(0.22 + 0.36 * u(), 0.12, 0.66)
        else:
            self.cadence_tier = 2  # Slow / throttled 30-55 Hz (~1.6%)
            self.period_ms = (20.0 + 3.0 * u()) if u() < 0.65 else (31.0 + 4.0 * u())
            self.base_jitter_ms = _clamp(_EXP(_gauss(u, _LOG(0.90), 0.75)), 0.20, 3.20)
            self.delay_impulse_prob = 0.10
            self.delay_impulse_ms = 3.0
            self.stroke_drift_sigma = 0.50 + 1.20 * u()
            self.burst_prob = 0.0
            self.zero_delta_prob = 0.0 if u() < 0.55 else (0.04 + 0.14 * u())
            self.pause_stroke_prob = 0.35

        # 2. Persistent Biomechanical Hand & Motor Control Persona
        self.hand_side = 1.0 if u() < 0.88 else -1.0
        self.wrist_angle = _gauss(u, 0.35 * self.hand_side, 0.75)
        self.wrist_bias = 0.0 if u() < 0.09 else _clamp(_gauss(u, -0.008 * self.hand_side, 0.122), -0.34, 0.34)
        self.tempo_scale = _clamp(_EXP(_gauss(u, 0.0, 0.25)), 0.50, 1.95)
        self.tempo_sigma = _clamp(_EXP(_gauss(u, _LOG(0.37), 0.56)), 0.048, 0.76)
        self.arc_scale = _clamp(_EXP(_gauss(u, 0.0, 0.35)), 0.44, 2.22)
        self.drift_scale = _clamp(_EXP(_gauss(u, 0.0, 0.28)), 0.52, 1.98)
        self.complexity_bias = _gauss(u, 0.0, 0.22)
        self.launch_tendency = _clamp(0.36 + 0.38 * u(), 0.20, 0.80)

        # 3. Persistent Click Biometrics Persona
        user_click_pace = _gauss(u, 0.0, 1.0)
        self.click_hold_med = _clamp(_EXP(_LOG(86.4) + 0.250 * (0.25 * user_click_pace + 0.968 * _gauss(u))), 46.0, 169.0)
        hold_sig_base = _EXP(_gauss(u, _LOG(0.204), 0.44))
        if u() < 0.13:
            hold_sig_base *= 1.24 + 0.35 * u()
        self.click_hold_sigma = _clamp(hold_sig_base, 0.095, 0.52)
        self.click_hold_tail_p = 0.012 + 0.028 * u()

        self.pre_click_med = _clamp(_EXP(_LOG(140.0) + 0.47 * (0.25 * user_click_pace + 0.968 * _gauss(u))), 33.0, 324.0)
        self.pre_click_sigma = _clamp(0.58 + 0.46 * u(), 0.48, 1.10)
        self.pre_quick_prob = 0.062 + 0.118 * u()
        self.click_drift_prob = _clamp(0.022 + 0.115 * (u() ** 1.15), 0.012, 0.16)
        self.dbl_click_scale = _clamp(_EXP(_gauss(u, 0.0, 0.09)), 0.82, 1.22)

        # 4. Persistent Scroll Wheel Persona (Bimodal Free-Spin / Ratcheted Detent + Reading Scan)
        self.scroll_fast_wheel_prob = _clamp(0.05 + 0.17 * (u() ** 1.30), 0.025, 0.25)
        self.scroll_flick_dt = _clamp(_EXP(_gauss(u, _LOG(125.0), 0.40)), 94.0, 275.0)
        self.scroll_burst_len = 1.65 + 3.1 * u()
        self.scroll_pause_scale = _clamp(_EXP(_gauss(u, 0.0, 0.45)), 0.42, 2.50)
        self.scroll_coalesce_user = 0.0 if u() < 0.45 else (0.06 + 0.24 * (u() ** 1.25))
        self.scroll_rev_prob = 0.044 + 0.100 * u()

        # 5. Persistent Keyboard Typist Persona (4-archetype 10-finger model)
        self.layout: str = resolve_keyboard_layout(layout)
        self._lut: _LayoutLUT = _LAYOUT_LUTS[self.layout]
        self.profile: TypistProfile = (
            profile if profile is not None else _sample_typist_profile(u)
        )
        f_list = list(self._lut.finger)
        f_list[32] = self.profile.space_thumb
        self._finger_lut: Tuple[int, ...] = tuple(f_list)
        self._session_dd_walk: float = 0.0
        self._session_h_walk: float = 0.0

    # ---- Mouse Trajectory Engine --------------------------------------------

    def _plan_coupled_stroke(
        self,
        dist: float,
        base_dur_s: float,
        move_angle: float,
        u: RngFn,
        overshoot_prob: Optional[float],
        is_drag: bool,
    ) -> Tuple[List[Tuple[Any, ...]], float, List[float], float, bool]:
        """Plan coupled geometry, duration, and 1-5 curved Sigma-Lognormal submovements."""
        dir_factor = _COS(move_angle - self.wrist_angle)
        arc_prob_pos = _clamp(0.5 + self.wrist_bias + 0.075 * dir_factor, 0.20, 0.80)
        arc_sign = 1.0 if u() < arc_prob_pos else -1.0
        drag_damp = 0.65 if is_drag else 1.0

        # Weakly coupled homing vs path-curvature latents (r ~ 0.12), with duration
        # dispersion scaled to user tempo_sigma so steady users stay genuinely steady.
        z_homing = _clamp(self.complexity_bias + _gauss(u, 0.0, 1.0), -2.4, 2.6)
        z_curv = _clamp(0.12 * z_homing + 0.993 * _gauss(u, 0.0, 1.0), -2.4, 2.6)
        if is_drag:
            z_homing = min(z_homing, 0.85)
            z_curv = min(z_curv, 0.35)

        tempo_var_scale = _clamp(self.tempo_sigma / 0.42, 0.22, 1.16)
        comp_dur_mult = _EXP(_clamp((0.18 * z_homing + 0.04 * z_curv) * tempo_var_scale, -0.44, 0.54))
        total_s = base_dur_s * comp_dur_mult

        k_score = 2.08 + 0.56 * z_homing + 0.28 * z_curv + 0.85 * _clamp(total_s - 0.35, -0.25, 0.85) + _gauss(u, 0.0, 0.68)
        if total_s < 0.14:
            k_sub = 1 if k_score < 2.1 else 2
        else:
            k_sub = int(_clamp(float(_js_round(k_score)), 1.0, 5.0))

        force_no_overshoot = overshoot_prob is not None and overshoot_prob <= 0.0
        force_overshoot = overshoot_prob is not None and overshoot_prob >= 1.0
        if is_drag:
            ov_cap = 0.03
        elif overshoot_prob is None:
            ov_cap = 1.0
        elif force_no_overshoot:
            ov_cap = 0.0
        else:
            ov_cap = _clamp(overshoot_prob * 2.5, 0.05, 1.0)

        is_wide_sweep = (dist > 22.0) and (not is_drag) and (z_curv > 0.36 or (z_curv > -0.10 and u() < 0.30))
        if force_no_overshoot:
            has_overshoot = False
        elif force_overshoot:
            has_overshoot = (dist > 10.0) and (not is_drag)
        else:
            has_overshoot = (
                dist > 35.0
                and (not is_drag)
                and (
                    (is_wide_sweep and u() < 0.46 * ov_cap)
                    or (not is_wide_sweep and u() < (0.14 if overshoot_prob is None else overshoot_prob))
                )
            )

        p_inflight = _clamp(self.launch_tendency - 0.08 * z_homing, 0.14, 0.82)
        r_launch = u()
        if r_launch < p_inflight * 0.52:
            launch_peak_frac = 0.52 + 0.42 * u()
        elif r_launch < p_inflight:
            launch_peak_frac = 0.24 + 0.32 * u()
        else:
            launch_peak_frac = 0.0

        has_homing_tail = (k_sub >= 2) and (total_s > 0.18) and (u() < _clamp(0.47 + 0.20 * z_homing, 0.18, 0.84))
        crisp_end = (0.18 + 0.24 * u()) if ((not has_homing_tail) and u() < 0.48) else 0.0
        abrupt_brake = u() < 0.16
        broad_cruise = (not has_homing_tail) and (u() < 0.28)

        submovs: List[Tuple[Any, ...]] = []
        transitions: List[float] = []

        if k_sub == 1 and (not is_wide_sweep) and (not has_overshoot):
            d1 = total_s * (0.86 + 0.14 * u())
            pk1 = 0.29 + 0.25 * u()
            ts1 = -d1 * pk1 * launch_peak_frac
            eff_d = d1 - ts1
            arc_amp = (0.038 + 0.60 * (u() ** 1.35)) * _EXP(_clamp(0.20 * z_curv, -0.34, 0.38)) * self.arc_scale * drag_damp
            dth1 = _clamp(arc_sign * arc_amp, -1.45, 1.45)
            sig1 = (0.24 + 0.12 * u()) if broad_cruise else (0.17 + 0.10 * u())
            submovs.append(
                _make_submovement(
                    dist, 0.0, ts1, eff_d, eff_d * (0.06 + 0.13 * u()),
                    pk1, sig1, dth1, reverse_skew=abrupt_brake, end_clip=crisp_end,
                )
            )
            return submovs, total_s, transitions, z_homing, has_homing_tail

        if k_sub < 2:
            k_sub = 2

        dom_r = u()
        if has_homing_tail:
            dom_idx = 0 if (k_sub == 2 or u() < 0.76) else 1
        elif launch_peak_frac > 0.32 and u() < 0.80:
            dom_idx = 0
        elif dom_r < 0.58:
            dom_idx = 0
        elif dom_r < 0.88:
            dom_idx = min(k_sub - 1, max(1, k_sub // 2))
        else:
            dom_idx = k_sub - 1

        raw_w: List[float] = []
        if has_homing_tail:
            homing_share = 0.11 + 0.15 * u()
            main_share = 1.0 - homing_share
            if dom_idx == 0:
                a_steps = [dist * main_share]
                rem_k = k_sub - 1
                sub_w = [0.4 + u() for _ in range(rem_k)]
                sw_sum = sum(sub_w)
                for w in sub_w:
                    a_steps.append(dist * homing_share * (w / sw_sum))
            else:
                lead_share = 0.06 + 0.14 * u()
                a_steps = [dist * lead_share, dist * (main_share - lead_share)]
                rem_k = k_sub - 2
                sub_w = [0.4 + u() for _ in range(rem_k)]
                sw_sum = sum(sub_w)
                for w in sub_w:
                    a_steps.append(dist * homing_share * (w / sw_sum))
        else:
            for idx in range(k_sub):
                if broad_cruise:
                    raw_w.append(0.85 + 1.15 * u())
                elif idx == dom_idx:
                    raw_w.append(1.85 + 2.30 * u())
                else:
                    raw_w.append(0.42 + 1.05 * u())
            w_sum = sum(raw_w)
            a_steps = [dist * (w / w_sum) for w in raw_w]

        peak_pos = 0.18 + 0.38 * u()
        if is_wide_sweep:
            z_pos = max(0.0, z_curv)
            prop_det = dist * _EXP(_gauss(u, _LOG(0.21 + 0.11 * z_pos), 0.58))
            fixed_det = _EXP(_gauss(u, _LOG(48.0), 0.62)) if u() < 0.66 else 0.0
            lat_amp = _clamp((prop_det + fixed_det) * drag_damp, dist * 0.09, max(290.0, dist * 1.45))
            s_curve = u() < 0.52
            if has_overshoot:
                ov_along = _clamp(lat_amp * (0.38 + 0.58 * u()) + dist * 0.05, 4.5, max(220.0, dist * 1.30))
                ov_idx = dom_idx if dom_idx < k_sub - 1 else 0
                if force_overshoot:
                    min_ov = max(8.0, dist * 0.06)
                    if ov_along < min_ov:
                        ov_along = min_ov
                    a_steps[-1] = -ov_along
                    a_steps[ov_idx] += dist - sum(a_steps)
                else:
                    a_steps[ov_idx] += ov_along
                    a_steps[-1] -= ov_along
            elif (not force_no_overshoot) and u() < 0.52:
                excursion = (lat_amp * (0.45 + 0.78 * u()) + dist * 0.12) * (1.0 if u() < 0.42 else -1.0)
                a_steps[0] += excursion
                a_steps[-1] -= excursion
        elif has_overshoot:
            ov_frac = _EXP(_gauss(u, _LOG(0.092), 0.64))
            ov_along = _clamp(dist * ov_frac, 4.0, max(160.0, dist * 1.10))
            if force_overshoot:
                min_ov = max(8.0, dist * 0.06)
                if ov_along < min_ov:
                    ov_along = min_ov
            lat_amp = _clamp(
                (ov_along * (0.48 + 0.68 * u()) + dist * (0.042 + 0.11 * u())) * self.arc_scale * drag_damp,
                2.5,
                max(185.0, dist * 0.82),
            )
            s_curve = u() < 0.30
            if k_sub == 2:
                a_steps[0] = dist + ov_along
                a_steps[1] = -ov_along
            else:
                a_steps[dom_idx if dom_idx < k_sub - 1 else 0] += ov_along
                a_steps[-1] = -ov_along * (0.65 + 0.35 * u())
                a_steps[k_sub - 2] += dist - sum(a_steps)
        else:
            base_arc = (0.028 + 0.138 * (u() ** 1.22)) * _EXP(_clamp(0.20 * z_curv, -0.36, 0.42))
            lat_amp = dist * base_arc * self.arc_scale * drag_damp
            s_curve = u() < 0.38

        lat_wps = [0.0] * (k_sub + 1)
        acc_a = 0.0
        for idx in range(1, k_sub):
            acc_a += a_steps[idx - 1]
            frac_i = idx / float(k_sub)
            frac_s = _clamp(acc_a / max(1.0, dist), 0.08, 0.92)
            frac = 0.55 * frac_s + 0.45 * frac_i
            if frac <= peak_pos:
                shape = _SIN(0.5 * _PI * frac / max(0.06, peak_pos))
            else:
                shape = _SIN(0.5 * _PI * (1.0 - frac) / max(0.06, 1.0 - peak_pos))
            if s_curve:
                sign_f = arc_sign if frac < 0.50 else -arc_sign * (0.60 + 0.40 * u())
                lat_wps[idx] = sign_f * lat_amp * _SIN(_TWO_PI * frac) * 0.78
            else:
                lat_wps[idx] = arc_sign * lat_amp * shape * (0.86 + 0.28 * u())
        l_steps = [lat_wps[i + 1] - lat_wps[i] for i in range(k_sub)]

        t_weights: List[float] = []
        if has_homing_tail:
            for idx in range(k_sub):
                if idx == dom_idx:
                    t_weights.append(0.50 + 0.40 * u())
                elif idx > dom_idx:
                    t_weights.append(0.72 + 0.85 * u())
                else:
                    t_weights.append(0.38 + 0.45 * u())
        else:
            for idx in range(k_sub):
                if idx == dom_idx:
                    t_weights.append(0.60 + 0.52 * u())
                elif idx == k_sub - 1:
                    t_weights.append(0.62 + 0.80 * u())
                else:
                    t_weights.append(0.54 + 0.74 * u())
        tw_sum = sum(t_weights)
        overlap_expand = 1.12 + 0.34 * u()
        seg_durs = [max(0.032, total_s * overlap_expand * (tw / tw_sum)) for tw in t_weights]
        if force_overshoot and has_overshoot:
            # Delay the return submovement so forced overshoots physically cross beyond target.
            seg_durs[-1] = min(seg_durs[-1], max(0.032, total_s * 0.36))

        cur_t = 0.0
        avail_span = max(0.01, total_s - seg_durs[-1])
        adv_raw = [seg_durs[i] for i in range(k_sub - 1)]
        adv_sum = sum(adv_raw)

        for idx in range(k_sub):
            da = a_steps[idx]
            dl = l_steps[idx]
            dur_k = seg_durs[idx]
            is_last = idx == k_sub - 1
            peak_k = (0.31 + 0.23 * u()) if (idx == 0 and launch_peak_frac == 0.0) else (0.30 + 0.25 * u())
            if idx == 0 and launch_peak_frac > 0.0:
                ts_k = -dur_k * peak_k * launch_peak_frac
                dur_use = dur_k - ts_k
            elif is_last:
                ts_k = max(0.0, total_s - dur_k)
                dur_use = max(0.028, total_s - ts_k)
            else:
                ts_k = cur_t
                if force_overshoot and has_overshoot:
                    # Ensure forward segments finish before the return segment peaks.
                    max_fwd_end = max(ts_k + 0.028, total_s - 0.70 * seg_durs[-1])
                    dur_use = min(dur_k, max(0.028, max_fwd_end - ts_k))
                else:
                    dur_use = min(dur_k, max(0.028, total_s - ts_k))

            seg_arc = arc_sign * (0.048 + 0.44 * (u() ** 1.30)) * drag_damp
            if u() < 0.38:
                seg_arc = -seg_arc
            if broad_cruise:
                sig_k = 0.22 + 0.12 * u()
            else:
                sig_k = (0.15 + 0.10 * u()) if idx == dom_idx else (0.17 + 0.11 * u())
            lead_k = dur_use * (0.06 + 0.13 * u())
            rev_k = abrupt_brake if (idx == dom_idx) else (u() < 0.18)
            submovs.append(
                _make_submovement(
                    da, dl, ts_k, dur_use, lead_k, peak_k, sig_k, seg_arc,
                    reverse_skew=rev_k, end_clip=(crisp_end if is_last else 0.0),
                )
            )
            if not is_last:
                step_adv = avail_span * (adv_raw[idx] / max(1e-6, adv_sum))
                cur_t = min(avail_span, cur_t + step_adv)
                transitions.append(cur_t)

        return submovs, total_s, transitions, z_homing, has_homing_tail

    def generate_trajectory(
        self,
        start: Point,
        end: Point,
        *,
        target_width: float = 40.0,
        target_box: Optional[Any] = None,
        rng: Optional[Any] = None,
        overshoot_prob: Optional[float] = None,
        tremor_amp: Optional[float] = None,
        duration_scale: float = 1.0,
        viewport: Optional[Tuple[float, float]] = None,
        allow_zero_delta: bool = True,
        allow_bursts: bool = True,
    ) -> List[TrajectoryStep]:
        """Generate a human-like coupled-complexity multi-submovement trajectory."""
        u = _as_rng(rng) if rng is not None else self._u
        erf = _ERF
        log = _LOG
        exp = _EXP
        sqrt = _SQRT
        step_cls = TrajectoryStep

        has_vp = viewport is not None and viewport[0] > 0 and viewport[1] > 0
        max_x = max(0, int(math.floor(viewport[0])) - 1) if has_vp else 0
        max_y = max(0, int(math.floor(viewport[1])) - 1) if has_vp else 0

        sx = _js_round(float(start[0]))
        sy = _js_round(float(start[1]))
        ex = _js_round(float(end[0]))
        ey = _js_round(float(end[1]))
        if has_vp:
            sx = min(max(sx, 0), max_x)
            sy = min(max(sy, 0), max_y)
            ex = min(max(ex, 0), max_x)
            ey = min(max(ey, 0), max_y)

        dx = float(ex - sx)
        dy = float(ey - sy)
        dist = _HYPOT(dx, dy)

        if dist < 1.5:
            dt0 = _js_round(self.period_ms + _gauss(u, 0.0, self.base_jitter_ms))
            return [step_cls(float(ex), float(ey), float(dt0 if dt0 > 4 else 4))]

        inv_dist = 1.0 / dist
        ux = dx * inv_dist
        uy = dy * inv_dist
        px = -uy
        py = ux

        eff_w = (
            directional_target_width(target_box, ux, uy)
            if target_box is not None
            else float(target_width)
        )
        fitts_id = math.log2(dist / (eff_w if eff_w > 4.0 else 4.0) + 1.0)
        scale = float(duration_scale)
        if scale < 0.1:
            scale = 0.1
        is_drag = scale >= 1.18 and (overshoot_prob is not None and overshoot_prob <= 0.05)

        base_ms = 160.0 + 106.0 * fitts_id
        trial_mult = exp(_gauss(u, 0.0, self.tempo_sigma))
        raw_base_ms = base_ms * self.tempo_scale * trial_mult * scale
        min_dur_ms = max(
            142.0 * min(1.0, scale) if dist >= 28.0 else 44.0,
            self.period_ms * 3.0,
            dist * 0.12 * min(1.0, scale),
        )
        chord_cap_ms = (320.0 + 15.0 * dist) if dist < 95.0 else 1850.0
        max_dur_ms = (1850.0 if 1850.0 < chord_cap_ms else chord_cap_ms) * (scale if scale > 1.0 else 1.0)
        base_dur_ms = _clamp(raw_base_ms, min_dur_ms, max_dur_ms)

        move_angle = _ATAN2(dy, dx)
        submovs, motor_s, transitions, z_comp, has_homing_tail = self._plan_coupled_stroke(
            dist, base_dur_ms * 0.001, move_angle, u, overshoot_prob, is_drag
        )
        motor_ms = _clamp(motor_s * 1000.0, min_dur_ms, max_dur_ms)
        if abs(motor_ms - motor_s * 1000.0) > 1.0:
            ratio = (motor_ms * 0.001) / motor_s
            log_ratio = log(ratio)
            motor_s = motor_ms * 0.001
            transitions = [tr * ratio for tr in transitions]
            submovs = [
                (
                    sm[0], sm[1], sm[2] * ratio, sm[3] * ratio, sm[4] * ratio,
                    sm[5] + log_ratio, sm[6], sm[7], sm[8],
                    sm[9], sm[10], sm[11], sm[12], sm[13] * ratio,
                )
                for sm in submovs
            ]

        period = self.period_ms + (_gauss(u, 0.0, self.stroke_drift_sigma) if self.stroke_drift_sigma > 0.0 else 0.0)
        if self.stroke_drift_sigma > 0.0 and u() < 0.018:
            period += 1.2 + 2.8 * u()
        if period < 3.5:
            period = 3.5
        base_jit = self.base_jitter_ms
        imp_p = self.delay_impulse_prob
        log_imp_ms = log(self.delay_impulse_ms)
        burst_p = self.burst_prob if allow_bursts else 0.0
        min_dt_floor = 1.0 if allow_bursts else 4.0

        p0_ms = 1e18
        p0_wall_ms = 0.0
        p1_ms = 1e18
        p1_wall_ms = 0.0
        eff_pause_p = _clamp(self.pause_stroke_prob + (0.14 if has_homing_tail else -0.08) + 0.10 * z_comp, 0.06, 0.80)
        if motor_ms >= 150.0 and dist >= 35.0 and u() < eff_pause_p:
            n_pauses = 1 if u() < 0.74 else 2
            if has_homing_tail and u() < 0.56:
                p0_ms = motor_ms * (0.76 + 0.19 * u())
            elif transitions and u() < 0.72:
                p0_ms = _clamp(transitions[-1] * 1000.0, period * 2.0, motor_ms - period * 1.2)
            else:
                p0_ms = motor_ms * (0.42 + 0.50 * u())
            raw_p0_ms = _clamp(exp(_gauss(u, log(54.0), 0.54)), 34.0, 178.0)
            skip0 = _js_round(raw_p0_ms / period)
            if skip0 < 2:
                skip0 = 2
            elif skip0 > 34:
                skip0 = 34
            p0_wall_ms = period * skip0
            if n_pauses == 2:
                p1_ms = (
                    _clamp(transitions[0] * 1000.0, period * 2.0, motor_ms - period * 1.5)
                    if (len(transitions) >= 2 and u() < 0.65)
                    else motor_ms * (0.55 + 0.38 * u())
                )
                raw_p1_ms = _clamp(exp(_gauss(u, log(48.0), 0.50)), 32.0, 158.0)
                skip1 = _js_round(raw_p1_ms / period)
                if skip1 < 2:
                    skip1 = 2
                elif skip1 > 30:
                    skip1 = 30
                p1_wall_ms = period * skip1
                if p0_ms > p1_ms:
                    p0_ms, p1_ms = p1_ms, p0_ms
                    p0_wall_ms, p1_wall_ms = p1_wall_ms, p0_wall_ms

        t_amp = 1.0 if tremor_amp is None else _clamp(float(tremor_amp), 0.0, 2.0)
        comp_noise_mult = _EXP(_clamp(0.22 * z_comp, -0.30, 0.52))
        if p0_wall_ms > 0.0:
            comp_noise_mult *= 1.18
        d_scale = t_amp * self.drift_scale * comp_noise_mult * (0.48 if is_drag else 1.10) * (1.0 if dist >= 80.0 else dist / 80.0)
        inv_tau_lat = -1.0 / (68.0 + 60.0 * u())
        lat_sigma = 0.65 * d_scale
        a_lat_nom = exp(period * inv_tau_lat)
        s_lat_nom = lat_sigma * sqrt(max(0.0, 1.0 - a_lat_nom * a_lat_nom))
        d_vel = 0.0
        d_pos = 0.0

        inv_tau_spd = -1.0 / (24.0 + 24.0 * u())
        spd_sigma = (0.072 + 0.082 * u()) * t_amp * self.drift_scale * comp_noise_mult
        a_s_nom = exp(period * inv_tau_spd)
        s_s_nom = spd_sigma * sqrt(max(0.0, 1.0 - a_s_nom * a_s_nom))
        spd_ou = 0.0
        use_noise = lat_sigma > 0.0 or spd_sigma > 0.0
        period_lo = period - 3.0
        period_hi = period + 3.0

        emit_zero_p = (
            (self.zero_delta_prob if (self.zero_delta_prob > 0.0 and u() < 0.78) else 0.0)
            if allow_zero_delta
            else 0.0
        )
        emit_zero_norm_p = emit_zero_p * 0.78
        period_14 = period * 1.4

        inv_motor_ms = 1.0 / motor_ms
        t_wall_ideal = period * (0.35 + 0.65 * u())
        t_motor_ms = t_wall_ideal
        prev_wall = 0.0
        prev_ix = sx
        prev_iy = sy
        pending_dt = 0.0
        prev_along = 0.0
        steps: List[TrajectoryStep] = []
        append = steps.append
        n_emitted = 0

        # Scale frame ceiling with motor duration and minimum step floor so long
        # high-Hz (120/144/240 Hz) burst-heavy strokes never truncate and snap.
        max_frames = max(240, int(motor_ms / max(1.0, min_dt_floor)) + 60)
        frame_count = 0

        while t_motor_ms < motor_ms - 0.35 * period and frame_count < max_frames:
            frame_count += 1
            is_burst = False
            did_pause = False

            if prev_wall > 0.0:
                if t_motor_ms >= p0_ms:
                    t_wall_ideal += p0_wall_ms
                    p0_ms = p1_ms
                    p0_wall_ms = p1_wall_ms
                    p1_ms = 1e18
                    did_pause = True
                elif burst_p > 0.0 and u() < burst_p:
                    b_dt = int(1.5 + min(3.4, period * 0.45) * u())
                    t_obs = prev_wall + b_dt
                    is_burst = True
                    dt = float(b_dt)
                    prev_wall = t_obs
                    t_motor_ms += dt

            if not is_burst:
                jit = base_jit * ((u() + u() + u() - 1.5) * 2.0)
                if u() < imp_p:
                    jit += exp(log_imp_ms + 0.42 * ((u() + u() + u() - 1.5) * 2.0))
                t_obs = float(int(t_wall_ideal + jit + 0.5))
                if t_obs < prev_wall + min_dt_floor:
                    t_obs = prev_wall + min_dt_floor
                dt = t_obs - prev_wall
                prev_wall = t_obs
                t_wall_ideal += period
                t_motor_ms += period if did_pause else dt

            t_m_eval = t_motor_ms * 0.001
            pending_dt += dt

            along = 0.0
            lat = 0.0
            for sm in submovs:
                tau = t_m_eval - sm[2]
                if tau <= 0.0:
                    continue
                eff_d = sm[3]
                if tau >= eff_d:
                    along += sm[0]
                    lat += sm[1]
                    continue
                c_sc = sm[8]
                if c_sc != 0.0:
                    arg = (sm[13] - tau * sm[12]) if sm[11] else (tau * sm[12] + sm[4])
                    s = sm[7] + c_sc * erf((log(arg) - sm[5]) * sm[6])
                    if s < 0.0:
                        s = 0.0
                    elif s > 1.0:
                        s = 1.0
                else:
                    s = tau / eff_d
                along += sm[0] * s
                lat += sm[1] * s
                arc_a = sm[9]
                arc_l = sm[10]
                if arc_a != 0.0 or arc_l != 0.0:
                    b_arc = s * (1.0 - s)
                    along += arc_a * b_arc
                    lat += arc_l * b_arc

            if use_noise:
                prog = t_motor_ms * inv_motor_ms
                if prog > 1.0:
                    prog = 1.0
                om = 1.0 - prog
                p_om = prog * om
                env = 16.0 * p_om * p_om
                lat_env = (4.0 * p_om) * (0.35 + 0.65 * (4.0 * p_om))
                dt_ou = period if did_pause else dt
                if period_lo <= dt_ou <= period_hi:
                    al = a_lat_nom
                    sl = s_lat_nom
                    as_ = a_s_nom
                    ss_ = s_s_nom
                else:
                    al = exp(dt_ou * inv_tau_lat)
                    sl = lat_sigma * sqrt(1.0 - al * al) if al < 1.0 else 0.0
                    as_ = exp(dt_ou * inv_tau_spd)
                    ss_ = spd_sigma * sqrt(1.0 - as_ * as_) if as_ < 1.0 else 0.0
                if lat_sigma > 0.0:
                    d_vel = al * d_vel + sl * ((u() + u() + u() - 1.5) * 2.0)
                    d_pos = al * d_pos + (1.0 - al) * d_vel
                    lat += d_pos * lat_env
                if spd_sigma > 0.0:
                    spd_ou = as_ * spd_ou + ss_ * ((u() + u() + u() - 1.5) * 2.0)
                    along += (along - prev_along) * spd_ou * env
            if overshoot_prob is not None and overshoot_prob <= 0.0 and along > dist:
                along = dist
            prev_along = along

            fx = sx + ux * along + px * lat
            fy = sy + uy * along + py * lat
            ix = int(fx + 0.5) if fx >= 0.0 else int(fx - 0.5)
            iy = int(fy + 0.5) if fy >= 0.0 else int(fy - 0.5)
            if has_vp:
                if ix < 0:
                    ix = 0
                elif ix > max_x:
                    ix = max_x
                if iy < 0:
                    iy = 0
                elif iy > max_y:
                    iy = max_y

            if ix == prev_ix and iy == prev_iy:
                if n_emitted == 0:
                    pending_dt = dt if u() < 0.12 else 0.0
                    continue
                # Never emit a trailing zero-delta duplicate once parked on the target endpoint.
                if emit_zero_p > 0.0 and (ix != ex or iy != ey) and u() < emit_zero_p:
                    emit_dt = float(int(pending_dt + 0.5) if pending_dt >= min_dt_floor else int(min_dt_floor))
                    append(step_cls(float(ix), float(iy), emit_dt))
                    n_emitted += 1
                    pending_dt = 0.0
                continue

            if n_emitted == 0 and pending_dt <= 0.0:
                pending_dt = period * (0.28 + 0.76 * u()) + base_jit * ((u() + u() - 1.0) * 1.5)

            if emit_zero_norm_p > 0.0 and n_emitted > 0 and pending_dt <= period_14 and u() < emit_zero_norm_p:
                emit_dt = float(int(pending_dt + 0.5) if pending_dt >= min_dt_floor else int(min_dt_floor))
                append(step_cls(float(prev_ix), float(prev_iy), emit_dt))
                n_emitted += 1
                pending_dt = float(int(period * (0.75 + 0.45 * u()) + 0.5))
                if pending_dt < min_dt_floor:
                    pending_dt = min_dt_floor

            prev_ix = ix
            prev_iy = iy
            emit_dt = float(int(pending_dt + 0.5) if pending_dt >= min_dt_floor else int(min_dt_floor))
            append(step_cls(float(ix), float(iy), emit_dt))
            n_emitted += 1
            pending_dt = 0.0

        # Final frame snaps cleanly onto next full VSync tick (with occasional late sub-pixel homing settle)
        if prev_ix != ex or prev_iy != ey or n_emitted == 0:
            jit_end = base_jit * ((u() + u() + u() - 1.5) * 2.0)
            if has_homing_tail and dist >= 35.0 and u() < 0.28:
                end_settle = _clamp(exp(_gauss(u, log(62.0), 0.48)), period * 1.8, 155.0)
                end_settle = period * max(2, _js_round(end_settle / period))
            else:
                end_settle = period
            t_end_obs = float(int((t_wall_ideal - period + end_settle) + jit_end + 0.5))
            if t_end_obs < prev_wall + min_dt_floor:
                t_end_obs = prev_wall + max(min_dt_floor, float(int(period + 0.5)))
            final_dt = pending_dt + (t_end_obs - prev_wall)
            emit_dt = float(int(final_dt + 0.5) if final_dt >= min_dt_floor else int(min_dt_floor))
            append(step_cls(float(ex), float(ey), emit_dt))

        return steps

    # ---- Click, Drag & Scroll Methods ---------------------------------------

    def sample_click_timings(self, rng: Optional[Any] = None) -> Tuple[float, float]:
        """Return ``(pre_click_settle_ms, button_hold_ms)`` from hierarchical user+trial priors."""
        u = _as_rng(rng) if rng is not None else self._u

        if u() < self.pre_quick_prob:
            pre = _EXP(_gauss(u, _LOG(18.5), 0.48))
        else:
            pre = self.pre_click_med * _EXP(_gauss(u, 0.0, self.pre_click_sigma))
            if u() < 0.075:
                pre += _expovariate(u, 185.0)
        pre = _clamp(pre, 4.0, 1480.0)

        hold = self.click_hold_med * _EXP(_gauss(u, 0.0, self.click_hold_sigma))
        if u() < self.click_hold_tail_p:
            hold += _expovariate(u, 34.0)
        hold = _clamp(hold, 24.0, 335.0)

        return (float(_js_round(pre)), float(_js_round(hold)))

    def sample_click_drift(self, rng: Optional[Any] = None) -> Tuple[float, float]:
        """Subtle 0-1 px press/release finger-flexion drift between mousedown and mouseup."""
        u = _as_rng(rng) if rng is not None else self._u
        if u() >= self.click_drift_prob:
            return (0.0, 0.0)
        angle = _PI * 0.5 + _gauss(u, 0.0, 0.78)
        mag = 0.68 + 0.34 * u()
        return (round(_COS(angle) * mag, 3), round(_SIN(angle) * mag, 3))

    def sample_double_click_gap(self, rng: Optional[Any] = None) -> float:
        """Inter-click gap (ms) between first release and second press of a double-click."""
        u = _as_rng(rng) if rng is not None else self._u
        if u() < 0.21:
            gap = _EXP(_gauss(u, _LOG(178.0), 0.34)) * (0.75 + 0.25 * self.dbl_click_scale)
        else:
            gap = _EXP(_gauss(u, _LOG(79.5), 0.32)) * (0.75 + 0.25 * self.dbl_click_scale)
        return float(_js_round(_clamp(gap, 28.0, 400.0)))

    def sample_drag_timings(self, rng: Optional[Any] = None) -> DragTimings:
        """Sample lognormal pre-down/pre-up settle and tension kinematics for drags."""
        u = _as_rng(rng) if rng is not None else self._u
        pre_down = _clamp(_EXP(_gauss(u, _LOG(82.0), 0.30)), 48.0, 190.0)
        pre_up = _clamp(_EXP(_gauss(u, _LOG(98.0), 0.30)), 55.0, 220.0)
        dur_scale = _clamp(1.33 + _gauss(u, 0.0, 0.055), 1.20, 1.46)
        overshoot = _clamp(0.02 + 0.025 * u(), 0.01, 0.05)
        return DragTimings(
            pre_down_ms=float(_js_round(pre_down)),
            pre_up_ms=float(_js_round(pre_up)),
            duration_scale=round(dur_scale, 3),
            overshoot_prob=round(overshoot, 4),
        )

    def generate_scroll_steps(
        self,
        dx: float,
        dy: float,
        *,
        rng: Optional[Any] = None,
        duration_scale: float = 1.0,
        os: Optional[str] = None,
    ) -> List[ScrollStep]:
        """Hybrid Semi-Markov multi-flick + reading-scan mouse-wheel generator."""
        u = _as_rng(rng) if rng is not None else self._u
        scale = max(0.1, float(duration_scale))
        if _HYPOT(dx, dy) < 1.0:
            return [ScrollStep(round(dx, 3), round(dy, 3), float(max(1, _js_round(16.0 * scale))))]

        notch = float(scroll_notch_px(os if os is not None else self.os))
        abs_x, abs_y = abs(dx), abs(dy)
        sign_x = 1.0 if dx > 0 else (-1.0 if dx < 0 else 0.0)
        sign_y = 1.0 if dy > 0 else (-1.0 if dy < 0 else 0.0)

        nx = max(1, _js_round(abs_x / notch)) if abs_x >= 1.0 else 0
        ny = max(1, _js_round(abs_y / notch)) if abs_y >= 1.0 else 0
        primary = max(nx, ny)
        primary_is_y = ny >= nx

        n_rev = 0
        if primary >= 5 and u() < self.scroll_rev_prob:
            n_rev = 1 if (primary < 12 or u() < 0.80) else 2

        fwd_x = nx + (n_rev if (n_rev > 0 and not primary_is_y) else 0)
        fwd_y = ny + (n_rev if (n_rev > 0 and primary_is_y) else 0)

        regime_r = u()
        is_fast_wheel = regime_r < self.scroll_fast_wheel_prob
        if is_fast_wheel:
            # Fast free-spin / inertial VSync wheel burst (1-3 compositor ticks: 16-47 ms)
            flick_dt = 22.5 * _EXP(_gauss(u, 0.0, 0.34))
            coalesce_p = min(0.42, self.scroll_coalesce_user * 1.95 + 0.04)
            reset_p = 0.36
            read_p = 0.22
            allow_consec_pause = 0.18
        elif regime_r < 0.79:
            # Ratcheted physical detent cadence (>= 6 compositor ticks: 94-165 ms)
            flick_dt = self.scroll_flick_dt * _EXP(_gauss(u, -0.03, 0.20))
            coalesce_p = self.scroll_coalesce_user * 0.85
            reset_p = 0.54
            read_p = 0.42
            allow_consec_pause = 0.30
        else:
            # Deliberate reading-scan stepping
            flick_dt = self.scroll_flick_dt * _EXP(_gauss(u, 0.42, 0.26))
            coalesce_p = self.scroll_coalesce_user * 0.25
            reset_p = 0.58
            read_p = 0.48
            allow_consec_pause = 0.46
        flick_dt = _clamp(flick_dt, 15.6, 285.0)
        wheel_tick_ms = 15.625 if u() < 0.72 else (1000.0 / 60.0)

        def _pack(total_n: int) -> List[int]:
            out: List[int] = []
            rem = total_n
            while rem > 0:
                if rem >= 2 and coalesce_p > 0.0 and u() < coalesce_p:
                    c = 2 if (rem == 2 or u() < 0.86) else 3
                    if c > rem:
                        c = rem
                else:
                    c = 1
                out.append(c)
                rem -= c
            return out

        cx = _pack(fwd_x)
        cy = _pack(fwd_y)
        n_fwd = max(len(cx), len(cy))
        events: List[Tuple[float, float]] = [
            (
                sign_x * cx[i] * notch if i < len(cx) else 0.0,
                sign_y * cy[i] * notch if i < len(cy) else 0.0,
            )
            for i in range(n_fwd)
        ]

        if n_rev > 0:
            rev_ev = (-sign_x * notch, 0.0) if not primary_is_y else (0.0, -sign_y * notch)
            if u() < 0.55 or len(events) < 3:
                for _ in range(n_rev):
                    events.append(rev_ev)
            else:
                ins = max(1, int(len(events) * (0.40 + 0.50 * u())))
                for _ in range(n_rev):
                    events.insert(ins, rev_ev)

        rem_dx = dx - sum(e[0] for e in events)
        rem_dy = dy - sum(e[1] for e in events)
        if (abs(rem_dx) > 1e-6 or abs(rem_dy) > 1e-6) and events:
            lx, ly = events[-1]
            events[-1] = (round(lx + rem_dx, 4), round(ly + rem_dy, 4))

        n_ev = len(events)
        steps: List[ScrollStep] = []
        flick_len = max(1, _js_round(self.scroll_burst_len + _gauss(u, 0.0, 1.25)))
        in_flick = 0
        prev_was_pause = False
        burst_decel = _gauss(u, 0.22, 0.72)

        for i, (ex_i, ey_i) in enumerate(events):
            if i == 0:
                if is_fast_wheel:
                    raw_0 = _clamp(flick_dt * (0.72 + 0.46 * u()), 15.6, 46.8)
                else:
                    raw_0 = max(94.0 + 18.0 * u(), flick_dt * (0.86 + 0.30 * u()))
                dt = raw_0 * scale
                in_flick = 1
                prev_was_pause = False
            else:
                prev_ex, prev_ey = events[i - 1]
                is_rev = (prev_ey * ey_i < 0.0) or (prev_ex * ex_i < 0.0)
                frac = i / max(1, n_ev - 1)
                slope_mult = _EXP(_clamp(burst_decel * (frac - 0.45), -0.85, 1.15))
                can_pause = (not prev_was_pause) or (u() < allow_consec_pause)

                if is_rev:
                    dt = _EXP(_gauss(u, _LOG(max(180.0, flick_dt * 2.15)), 0.42)) * scale
                    in_flick = 1
                    prev_was_pause = True
                elif can_pause and in_flick >= flick_len and u() < reset_p:
                    if u() < read_p:
                        base_pause = max(515.0, flick_dt * 4.45) * self.scroll_pause_scale
                        dt = _EXP(_gauss(u, _LOG(base_pause), 0.52)) * scale
                    else:
                        base_reset = max(215.0, flick_dt * 2.20) * self.scroll_pause_scale
                        dt = _EXP(_gauss(u, _LOG(base_reset), 0.40)) * scale
                    in_flick = 1
                    flick_len = max(1, _js_round(self.scroll_burst_len + _gauss(u, 0.0, 1.25)))
                    prev_was_pause = True
                else:
                    flick_pos = in_flick / max(1.0, float(flick_len))
                    post_reset_boost = 0.87 if prev_was_pause else 1.0
                    flick_decel = (0.86 + 0.30 * flick_pos) * post_reset_boost
                    raw_dt = flick_dt * flick_decel * slope_mult * _EXP(_gauss(u, 0.0, 0.27))
                    if is_fast_wheel:
                        raw_dt = _clamp(raw_dt, 15.5, 46.9)
                    elif raw_dt < 93.8:
                        raw_dt = 93.8 + 31.2 * (u() ** 1.35)
                    if can_pause and u() < (0.07 if is_fast_wheel else 0.12):
                        raw_dt += _expovariate(u, 375.0 * self.scroll_pause_scale)
                        prev_was_pause = True
                    else:
                        prev_was_pause = False
                    dt = raw_dt * scale
                    in_flick += 1

            if scale == 1.0 and dt < 220.0:
                k_ticks = max(1, _js_round(dt / wheel_tick_ms))
                dt = k_ticks * wheel_tick_ms + (u() + u() - 1.0) * 1.15
            dt = _clamp(dt, 15.0 * min(1.0, scale), 2100.0 * max(1.0, scale))
            steps.append(ScrollStep(ex_i, ey_i, float(max(1, _js_round(dt)))))

        return steps

    # ---- Keyboard Dynamics Engine -------------------------------------------

    def _resolve_layout_luts(self, layout: Optional[str]) -> Tuple[_LayoutLUT, Tuple[int, ...]]:
        if layout is None:
            return self._lut, self._finger_lut
        resolved = resolve_keyboard_layout(layout)
        if resolved == self.layout:
            return self._lut, self._finger_lut
        lut = _LAYOUT_LUTS[resolved]
        f_list = list(lut.finger)
        f_list[32] = self.profile.space_thumb
        return lut, tuple(f_list)

    def _expand_tokens(
        self,
        text: str,
        typo_prob: float,
        char_care: List[float],
        lut: _LayoutLUT,
        u: RngFn,
    ) -> List[Tuple[str, int, bool, int, float]]:
        """Expand target text into compact (key, code, needs_shift, role, care) tuples.

        Codes: 32..126 printable ASCII, -1 non-ASCII IME text, -2 Enter, -3 Tab, -4 Backspace.
        """
        tokens: List[Tuple[str, int, bool, int, float]] = []
        append = tokens.append
        adj_lut = lut.adj
        ns_lut = lut.needs_shift
        base_lut = lut.base_ord
        exp1_lut = _EXP1_LUT
        n = len(text)
        i = 0

        if typo_prob > 0.0:
            inv_neg_log_q = -1.0 / _LOG(max(1e-9, 1.0 - typo_prob))
            next_slip = int(exp1_lut[int(u() * 4096.0)] * inv_neg_log_q)
        else:
            inv_neg_log_q = 0.0
            next_slip = n + 1

        while i < n:
            ch = text[i]
            o = ord(ch)
            cf = char_care[i]
            if i >= next_slip and 32 <= o <= 126:
                next_slip = i + 1 + int(exp1_lut[int(u() * 4096.0)] * inv_neg_log_q)
                neighbors = adj_lut[o]
                if neighbors is not None and ((65 <= o <= 90) or (97 <= o <= 122)):
                    roll = u()
                    # 1. Adjacent letter transposition (~18%)
                    if roll < 0.18 and i + 1 < n:
                        nxt = text[i + 1]
                        on = ord(nxt)
                        if (
                            32 <= on <= 126
                            and ((65 <= on <= 90) or (97 <= on <= 122))
                            and base_lut[o] != base_lut[on]
                            and ((65 <= o <= 90) == (65 <= on <= 90))
                        ):
                            cf2 = char_care[i + 1]
                            append((nxt, on, ns_lut[on], _ROLE_NORMAL, cf2))
                            append((ch, o, ns_lut[o], _ROLE_NORMAL, cf))
                            append(('Backspace', -4, False, _ROLE_BS_FIRST, cf))
                            append(('Backspace', -4, False, _ROLE_BS_REPEAT, cf))
                            append((ch, o, ns_lut[o], _ROLE_RETYPE, cf))
                            append((nxt, on, ns_lut[on], _ROLE_NORMAL, cf2))
                            i += 2
                            if next_slip < i:
                                next_slip = i + int(exp1_lut[int(u() * 4096.0)] * inv_neg_log_q)
                            continue

                    # 2. Accidental double-tap (~8%; disabled on 100%-typo layout probes)
                    if typo_prob < 0.99 and roll < 0.26 and 97 <= o <= 122:
                        append((ch, o, False, _ROLE_NORMAL, cf))
                        append((ch, o, False, _ROLE_NORMAL, cf))
                        append(('Backspace', -4, False, _ROLE_BS_FIRST, cf))
                        i += 1
                        continue

                    # 3. Immediate (52%) or delayed multi-char (48%: 1..4 extra chars) adjacent slip
                    if typo_prob >= 0.99:
                        extra = 0
                    else:
                        r_len = u()
                        if r_len < 0.52:
                            extra = 0
                        elif r_len < 0.80:
                            extra = 1
                        elif r_len < 0.91:
                            extra = 2
                        elif r_len < 0.97:
                            extra = 3
                        else:
                            extra = 4

                    max_extra = 0
                    while max_extra < extra and i + 1 + max_extra < n:
                        oc = ord(text[i + 1 + max_extra])
                        if 32 <= oc <= 126:
                            max_extra += 1
                        else:
                            break
                    extra = max_extra

                    wrong = neighbors[int(u() * len(neighbors)) % len(neighbors)]
                    if 65 <= o <= 90:
                        wrong = wrong.upper()
                    ow = ord(wrong)

                    append((wrong, ow, ns_lut[ow], _ROLE_NORMAL, cf))
                    for k in range(1, 1 + extra):
                        ck = text[i + k]
                        ock = ord(ck)
                        append((ck, ock, ns_lut[ock], _ROLE_NORMAL, char_care[i + k]))
                    for k in range(1 + extra):
                        append((
                            'Backspace',
                            -4,
                            False,
                            _ROLE_BS_FIRST if k == 0 else _ROLE_BS_REPEAT,
                            cf,
                        ))
                    append((ch, o, ns_lut[o], _ROLE_RETYPE, cf))
                    for k in range(1, 1 + extra):
                        ck = text[i + k]
                        ock = ord(ck)
                        append((ck, ock, ns_lut[ock], _ROLE_NORMAL, char_care[i + k]))
                    i += 1 + extra
                    if next_slip < i:
                        next_slip = i + int(exp1_lut[int(u() * 4096.0)] * inv_neg_log_q)
                    continue
            elif i >= next_slip:
                next_slip = i + 1 + int(exp1_lut[int(u() * 4096.0)] * inv_neg_log_q)

            if 32 <= o <= 126:
                append((ch, o, ns_lut[o], _ROLE_NORMAL, cf))
            elif ch == '\n' or ch == '\r':
                append(('Enter', -2, False, _ROLE_NORMAL, cf))
            elif ch == '\t':
                append(('Tab', -3, False, _ROLE_NORMAL, cf))
            else:
                append((ch, -1, False, _ROLE_NORMAL, cf))
            i += 1

        return tokens

    def generate_typing_events(
        self,
        text: str,
        *,
        rng: Optional[Any] = None,
        wpm: Optional[float] = None,
        typo_prob: Optional[float] = None,
        layout: Optional[str] = None,
        rollover: bool = True,
        thinking_pause_prob: Optional[float] = None,
    ) -> List[KeyEvent]:
        """Generate a causally valid, neuromotor-timed ``KeyEvent`` timeline typing ``text``."""
        if not text:
            return []

        u = _as_rng(rng) if rng is not None else self._u
        p = self.profile
        lut, finger_lut = self._resolve_layout_luts(layout)
        base_lut = lut.base_ord
        hyb_lut = lut.hybrid_alt
        row_lut = lut.row
        kind_lut = lut.kind
        dist_lut = lut.dist_lut
        f_hand = _FINGER_HAND
        f_dwell = p.finger_dwell
        f_speed = p.finger_speed
        fluent_bg = _FLUENT_BIGRAMS_INT

        _exp = _EXP
        _log = _LOG
        _int = int
        _KeyEvent = KeyEvent
        norm_lut = _NORM_LUT
        exp1_lut = _EXP1_LUT

        eff_typo_prob = p.typo_prob if typo_prob is None else max(0.0, float(typo_prob))
        char_care = _compute_char_carefulness(text)
        tokens = self._expand_tokens(text, eff_typo_prob, char_care, lut, u)
        n_tok = len(tokens)
        if n_tok == 0:
            return []

        z0 = norm_lut[_int(u() * 4096.0)]
        z1 = norm_lut[_int(u() * 4096.0)]
        z2 = norm_lut[_int(u() * 4096.0)]
        z3 = norm_lut[_int(u() * 4096.0)]
        z4 = norm_lut[_int(u() * 4096.0)]
        z5 = norm_lut[_int(u() * 4096.0)]
        z6 = norm_lut[_int(u() * 4096.0)]

        sw_dd = 0.80 * self._session_dd_walk + 0.042 * z0
        self._session_dd_walk = -0.18 if sw_dd < -0.18 else (0.18 if sw_dd > 0.18 else sw_dd)
        sw_h = 0.82 * self._session_h_walk + 0.024 * z1
        self._session_h_walk = -0.12 if sw_h < -0.12 else (0.12 if sw_h > 0.12 else sw_h)

        has_wpm_override = wpm is not None and wpm > 0
        user_dd = (60000.0 / max(15.0, float(wpm) * 5.0)) if has_wpm_override else p.base_dd_ms
        trial_dd = user_dd * _exp(self._session_dd_walk + p.trial_dd_drift_sigma * z2)
        min_trial_dd = 62.0 if has_wpm_override else 104.0
        if trial_dd < min_trial_dd:
            trial_dd = min_trial_dd
        elif trial_dd > 440.0:
            trial_dd = 440.0

        trial_h = p.base_h_ms * _exp(self._session_h_walk + p.trial_h_drift_sigma * z3)
        if trial_h < 54.0:
            trial_h = 54.0
        elif trial_h > 200.0:
            trial_h = 200.0

        z_cog = 0.40 * p.z_speed + 0.9165 * z4
        trial_cog_load = _exp(0.32 * z_cog)
        if trial_cog_load < 0.44:
            trial_cog_load = 0.44
        elif trial_cog_load > 2.55:
            trial_cog_load = 2.55

        trial_hesit = p.hesitation_scale * trial_cog_load
        if thinking_pause_prob is not None:
            trial_hesit = max(0.0, float(thinking_pause_prob)) / 0.045
        trial_h_half_sig = 0.5 * p.h_sqrt_sigma * _exp(0.14 * z5)
        trial_slope = 0.045 * z6 - 0.015

        ar_sh_phi = p.ar_shared_phi
        ar_sh_sig = p.ar_shared_sigma
        ar_h_phi = p.ar_h_phi
        ar_h_sd = p.ar_h_rel_sd
        ar_h_w = p.ar_h_shared_w
        ar_shared = (ar_sh_sig / _SQRT(max(0.05, 1.0 - ar_sh_phi * ar_sh_phi))) * norm_lut[_int(u() * 4096.0)]
        ar_h_rel = (ar_h_sd / _SQRT(max(0.05, 1.0 - ar_h_phi * ar_h_phi))) * norm_lut[_int(u() * 4096.0)]
        in_hesitate = False

        finger_last_up: List[float] = [-1e9] * 10
        key_last_up: Dict[int, float] = {}

        dd_floor = p.dd_floor_ms
        dd_sig = p.dd_motor_sigma
        cog_ratio = p.cog_exp_ratio * (0.82 + 0.22 * trial_cog_load)
        alt_mult = p.alt_hand_mult
        sh_mult = p.sh_dd_mult
        sf_m = p.sf_mult
        enslave_amp = p.enslave_amp_ms
        sf_trav = p.sf_travel_ms
        hyb_p = p.hybrid_alt_prob
        h_linger_p = p.h_linger_prob
        log_pause_base = _log(max(50.0, p.pause_median_ms))
        pause_sig = p.pause_sigma
        pause_thresh = 1.68 * trial_dd
        space_after_mult = p.after_space_mult * (0.91 + 0.13 * trial_cog_load)
        space_cog_mult = 1.20 + 0.68 * trial_cog_load

        sh_lead_base = p.shift_lead_ms
        sh_post_down_ms = p.shift_post_down_ms
        sh_post_down_cv = p.shift_post_down_cv
        sh_cont_p = p.shift_cont_prob
        h_add_std = p.h_add_std_ms * _exp(0.14 * z5)

        hid_poll = p.hid_poll_ms
        has_hid = hid_poll > 0.0
        inv_hid = (1.0 / hid_poll) if has_hid else 0.0
        hid_phase = u() * hid_poll if has_hid else 0.0
        os_int = p.os_int_clock

        def _snap(t_raw: float) -> float:
            t_q = t_raw
            if has_hid:
                t_q = _int((t_raw + hid_phase) * inv_hid + 0.5) * hid_poll - hid_phase
                t_q += (u() + u() + u() - 1.5) * 1.45
            if t_q < 0.0:
                t_q = 0.0
            return float(_int(t_q + 0.5)) if os_int else round(_int(t_q * 10.0 + 0.5) * 0.1, 1)

        events: List[KeyEvent] = []
        ev_append = events.append

        def _sample_shift_lead(is_start: bool) -> float:
            z = norm_lut[_int(u() * 4096.0)]
            scale = sh_lead_base * (1.06 if is_start else 0.90)
            core = scale * 0.68 * _exp(0.34 * z)
            tail = (scale * 0.42) * exp1_lut[_int(u() * 4096.0)]
            if u() < 0.055:
                tail += 210.0 * exp1_lut[_int(u() * 4096.0)]
            tot = core + tail
            return 24.0 if tot < 24.0 else (1300.0 if tot > 1300.0 else tot)

        shift_held = False
        shift_run_len = 0
        shift_last_char_down = 0.0
        shift_last_char_down_q = 0.0

        def _release_shift(next_down_guard: Optional[float] = None) -> float:
            nonlocal shift_held, shift_run_len
            z_p = norm_lut[_int(u() * 4096.0)]
            post_hold = sh_post_down_ms * _exp(sh_post_down_cv * z_p)
            if u() < 0.07:
                post_hold += 26.0 * norm_lut[_int(u() * 4096.0)]
            if post_hold < 15.0:
                post_hold = 15.0 + 7.0 * u()
            elif post_hold > 310.0:
                post_hold = 310.0
            up_t = _snap(shift_last_char_down + post_hold)
            min_safe = shift_last_char_down_q + 6.0
            if up_t < min_safe:
                up_t = min_safe
            if next_down_guard is not None and up_t > next_down_guard - 4.0:
                if next_down_guard - 4.0 >= min_safe:
                    up_t = _snap(next_down_guard - (5.0 + 3.0 * u()))
                    if up_t < min_safe:
                        up_t = min_safe
                    if up_t >= next_down_guard:
                        up_t = next_down_guard - 1.0
            ev_append(_KeyEvent('up', 'Shift', up_t))
            shift_held = False
            shift_run_len = 0
            return up_t

        k_i, c_i, ns_i, _role_i, cf_i = tokens[0]
        if c_i != -1 and ns_i:
            ev_append(_KeyEvent('down', 'Shift', 0.0))
            shift_held = True
            cur_down_t = _sample_shift_lead(is_start=True)
            cur_down_q = _snap(cur_down_t)
            if cur_down_q <= 4.0:
                cur_down_q = 8.0
        else:
            cur_down_t = 0.0
            cur_down_q = 0.0

        if c_i >= 32:
            bi = base_lut[c_i]; fi = finger_lut[c_i]; ri = row_lut[c_i]; ki_kind = kind_lut[c_i]
        elif c_i == -4:
            bi = -4; fi = 7; ri = 0; ki_kind = 5
        elif c_i == -2:
            bi = -2; fi = 7; ri = 2; ki_kind = 6
        elif c_i == -3:
            bi = -3; fi = 0; ri = 1; ki_kind = 7
        else:
            bi = -1; fi = 7; ri = 2; ki_kind = 8

        last_idx = n_tok - 1
        inv_len = 1.0 / max(10.0, float(n_tok))
        prev_emitted_down = -1.0

        for idx in range(n_tok):
            if c_i == -1:
                if shift_held:
                    sh_up = _release_shift()
                    if cur_down_q < sh_up + 8.0:
                        cur_down_q = sh_up + 8.0
                        cur_down_t = cur_down_q
                ev_append(_KeyEvent('text', k_i, cur_down_q))
                if idx < last_idx:
                    cur_down_t += max(40.0, trial_dd * _exp(0.22 * norm_lut[_int(u() * 4096.0)]))
                    cur_down_q = _snap(cur_down_t)
                    k_i, c_i, ns_i, _role_i, cf_i = tokens[idx + 1]
                    if c_i != -1 and ns_i and not shift_held:
                        sh_d = cur_down_q
                        ev_append(_KeyEvent('down', 'Shift', sh_d))
                        shift_held = True
                        cur_down_t = sh_d + _sample_shift_lead(is_start=False)
                        cur_down_q = _snap(cur_down_t)
                        if cur_down_q <= sh_d + 4.0:
                            cur_down_q = sh_d + 8.0
                    if c_i >= 32:
                        bi = base_lut[c_i]; fi = finger_lut[c_i]; ri = row_lut[c_i]; ki_kind = kind_lut[c_i]
                    elif c_i == -4:
                        bi = -4; fi = 7; ri = 0; ki_kind = 5
                    elif c_i == -2:
                        bi = -2; fi = 7; ri = 2; ki_kind = 6
                    elif c_i == -3:
                        bi = -3; fi = 0; ri = 1; ki_kind = 7
                    else:
                        bi = -1; fi = 7; ri = 2; ki_kind = 8
                continue

            if cur_down_q < prev_emitted_down + 2.0:
                cur_down_q = prev_emitted_down + 2.0
                if cur_down_t < cur_down_q:
                    cur_down_t = cur_down_q
            prev_emitted_down = cur_down_q

            z_h = norm_lut[_int(u() * 4096.0)]
            if idx > 0:
                ar_shared = ar_sh_phi * ar_shared + ar_sh_sig * norm_lut[_int(u() * 4096.0)]
                if ar_shared < -0.50:
                    ar_shared = -0.50
                elif ar_shared > 0.50:
                    ar_shared = 0.50
                ar_h_rel = ar_h_phi * ar_h_rel + ar_h_sd * norm_lut[_int(u() * 4096.0)]
                if ar_h_rel < -0.32:
                    ar_h_rel = -0.32
                elif ar_h_rel > 0.32:
                    ar_h_rel = 0.32

            hm = f_dwell[fi]
            if ki_kind == 5:
                hm *= 0.77
            elif ki_kind == 6:
                hm *= 0.91
            elif ki_kind == 3:
                hm *= 0.83
            elif ki_kind == 0:
                hm *= 0.97
            elif ki_kind == 4:
                hm *= 1.02
            elif ki_kind == 2:
                hm *= 1.06
            elif ri == 1:
                hm *= 0.98
            if cf_i > 0.0:
                hm *= 1.0 - 0.042 * cf_i

            ax = ar_h_w * ar_shared + ar_h_rel
            h_mean_i = trial_h * hm * (1.0 + ax + 0.5 * ax * ax)
            sq = 1.0 + trial_h_half_sig * z_h
            if sq < 0.48:
                sq = 0.48
            h_raw = h_mean_i * sq * sq + h_add_std * z_h
            if h_raw < 38.0:
                h_raw = 38.0 + 10.0 * u()
            elif h_raw > 340.0:
                h_raw = 340.0

            if idx == last_idx:
                up_q = _snap(cur_down_t + h_raw)
                if up_q <= cur_down_q + 8.0:
                    up_q = cur_down_q + (8.0 if hid_poll >= 7.0 else 10.0)
                ev_append(_KeyEvent('down', k_i, cur_down_q))
                ev_append(_KeyEvent('up', k_i, up_q))
                if ns_i:
                    shift_last_char_down = cur_down_t
                    shift_last_char_down_q = cur_down_q
                break

            k_n, c_n, ns_n, role_n, cf_n = tokens[idx + 1]
            pair_care = cf_i if cf_i >= cf_n else cf_n

            if c_n >= 32:
                bn = base_lut[c_n]; fn = finger_lut[c_n]; rn = row_lut[c_n]; kn_kind = kind_lut[c_n]
            elif c_n == -4:
                bn = -4; fn = 7; rn = 0; kn_kind = 5
            elif c_n == -2:
                bn = -2; fn = 7; rn = 2; kn_kind = 6
            elif c_n == -3:
                bn = -3; fn = 0; rn = 1; kn_kind = 7
            else:
                bn = -1; fn = 7; rn = 2; kn_kind = 8

            same_key = (bi == bn) and (c_i >= 32 or c_i < -1)
            std_same_finger = (fi == fn) and (not same_key) and (c_i >= 32) and (c_n >= 32)
            is_hybrid_2f = False
            if (
                std_same_finger
                and ki_kind == 1
                and kn_kind == 1
                and hyb_lut[c_n] >= 0
                and u() < hyb_p
            ):
                fn = hyb_lut[c_n]
                is_hybrid_2f = True

            phys_same_finger = (fi == fn) and (not same_key) and (c_i >= 32) and (c_n >= 32)
            hi = f_hand[fi]
            hn = f_hand[fn]
            same_hand = (hi != 0) and (hi == hn)
            alt_hand = (hi != 0) and (hn != 0) and (hi != hn)
            row_diff = ri - rn
            if row_diff < 0:
                row_diff = -row_diff

            if same_key and ki_kind != 4 and c_i >= 32:
                h_raw *= 0.80

            m_bio = 1.0
            cog_mult = 1.0
            extra_pause = 0.0
            hesit_hazard = 0.032

            if role_n == _ROLE_BS_FIRST:
                m_bio = 1.98
                cog_mult = 1.75
                hesit_hazard = 0.24
                in_hesitate = True
            elif role_n == _ROLE_BS_REPEAT:
                m_bio = 0.88
                cog_mult = 0.44
                hesit_hazard = 0.0
                same_key = True
                in_hesitate = False
            elif role_n == _ROLE_RETYPE:
                m_bio = 1.24
                cog_mult = 1.45
                hesit_hazard = 0.16
                in_hesitate = False
            elif c_n == -1:
                m_bio = 1.15
                cog_mult = 1.10
            elif kn_kind == 4:
                m_bio = 0.87
                cog_mult = 0.68
                hesit_hazard = 0.025
            elif ki_kind == 4:
                m_bio = space_after_mult
                cog_mult = space_cog_mult
                hesit_hazard = 0.14
            elif kn_kind == 6 or kn_kind == 7:
                m_bio = 1.36
                cog_mult = 1.24
                hesit_hazard = 0.09
            else:
                if kn_kind == 3:
                    m_bio = 1.12 if ki_kind == 3 else 1.46
                    cog_mult = 1.38
                    hesit_hazard = 0.14
                elif kn_kind == 0:
                    m_bio = 1.50
                    cog_mult = 1.65
                    hesit_hazard = 0.20
                else:
                    if same_key:
                        m_bio = 0.92
                        cog_mult = 0.50
                        hesit_hazard = 0.010
                    elif std_same_finger:
                        d_ab = dist_lut[(c_i << 7) | c_n] if (c_i >= 32 and c_n >= 32) else 1.0
                        m_bio = sf_m + 0.048 * (2.8 if d_ab > 2.8 else d_ab)
                        cog_mult = 0.92
                        hesit_hazard = 0.048
                    elif alt_hand:
                        m_bio = alt_mult
                        cog_mult = 0.88
                        hesit_hazard = 0.028
                    elif same_hand:
                        d_ab = dist_lut[(c_i << 7) | c_n] if (c_i >= 32 and c_n >= 32) else 1.5
                        d_cap = 3.5 if d_ab > 3.5 else d_ab
                        m_bio = sh_mult * (0.93 + 0.045 * d_cap)
                        cog_mult = 0.86
                        hesit_hazard = 0.034
                    else:
                        m_bio = 0.98

                    if (not std_same_finger) and (not same_key) and (ki_kind == 1 or ki_kind == 2) and (kn_kind == 1 or kn_kind == 2):
                        if ((bi << 8) | bn) in fluent_bg:
                            m_bio *= 0.92
                            hesit_hazard *= 0.72
                        else:
                            m_bio *= 1.04

                    if ki_kind == 0:
                        m_bio *= 1.36
                        cog_mult *= 1.28
                    elif ki_kind == 3:
                        m_bio *= 1.15
                    elif row_diff >= 2 and not std_same_finger:
                        m_bio *= 1.10

                if ns_i and not ns_n:
                    m_bio *= 1.40
                    cog_mult *= 1.22

            if pair_care > 0.0 and role_n == _ROLE_NORMAL:
                m_bio *= 1.0 + 0.085 * pair_care
                eff_dd_sig = dd_sig * (1.0 - 0.07 * pair_care)
            else:
                eff_dd_sig = dd_sig

            m_bio *= 0.5 * (f_speed[fi] + f_speed[fn])
            progress = (idx + 1) * inv_len
            slope_term = 0.0
            if n_tok >= 10:
                slope_term = -0.012 * (progress - 0.50) + trial_slope * (progress - 0.50) * 0.50

            if hesit_hazard > 0.0:
                eff_haz = hesit_hazard * trial_hesit * (1.45 if in_hesitate else 1.0)
                if eff_haz > 0.45:
                    eff_haz = 0.45
                if u() < eff_haz:
                    in_hesitate = True
                    p_shift = 0.16 if (ki_kind == 4 or kn_kind == 0) else -0.18
                    p_ms = _exp(log_pause_base + p_shift + pause_sig * norm_lut[_int(u() * 4096.0)])
                    extra_pause = 45.0 if p_ms < 45.0 else (2400.0 if p_ms > 2400.0 else p_ms)
                else:
                    in_hesitate = False

            z_dd = norm_lut[_int(u() * 4096.0)]
            mu_dd = trial_dd * m_bio * _exp(ar_shared + slope_term)
            motor_core = mu_dd * 0.76 - dd_floor
            if motor_core < 14.0:
                motor_core = 14.0
            motor_dd = dd_floor + motor_core * _exp(eff_dd_sig * z_dd)
            cog_dd = (mu_dd * cog_ratio * cog_mult) * exp1_lut[_int(u() * 4096.0)]
            dd = motor_dd + cog_dd + extra_pause

            if not rollover:
                nr_min = h_raw + 16.0 + 22.0 * exp1_lut[_int(u() * 4096.0)]
                if dd < nr_min:
                    dd = nr_min
            elif same_key:
                rebound = 38.0 * _exp(0.26 * norm_lut[_int(u() * 4096.0)])
                if rebound < 15.0:
                    rebound = 15.0
                elif rebound > 130.0:
                    rebound = 130.0
                if dd < h_raw + rebound:
                    dd = h_raw + rebound
            elif phys_same_finger:
                d_ab = dist_lut[(c_i << 7) | c_n] if (c_i >= 32 and c_n >= 32) else 1.0
                travel = sf_trav * (0.58 + 0.36 * (d_ab if d_ab > 0.8 else 0.8)) * _exp(0.24 * norm_lut[_int(u() * 4096.0)])
                if travel < 12.0:
                    travel = 12.0
                elif travel > 165.0:
                    travel = 165.0
                if dd < h_raw + travel:
                    dd = h_raw + travel

            if role_n == _ROLE_BS_FIRST:
                bs_min = h_raw + 28.0 * _exp(0.28 * norm_lut[_int(u() * 4096.0)])
                if dd < bs_min:
                    dd = bs_min

            if dd < 24.0:
                dd = 24.0
            elif dd > 2500.0:
                dd = 2500.0

            repress_shift = shift_held and (shift_run_len >= 3) and (c_n != -1) and ns_n and (u() > sh_cont_p)
            entering_shift = (c_n != -1) and ns_n and ((not shift_held) or repress_shift)
            exiting_shift = (c_n != -1) and shift_held and ((not ns_n) or repress_shift)

            if entering_shift and not repress_shift:
                lead = _sample_shift_lead(is_start=False)
                if std_same_finger:
                    # Opposite hand begins Shift prep partially in parallel during same-finger travel.
                    to_shift_dd = max(h_raw + 32.0, dd * 0.88 - lead * 0.14)
                else:
                    to_shift_dd = dd * (0.72 if ki_kind == 4 else 0.88)
                    if (ki_kind == 3 or ki_kind == 0) and to_shift_dd < h_raw + 14.0:
                        to_shift_dd = h_raw + 14.0
                if to_shift_dd < 26.0:
                    to_shift_dd = 26.0
                elif to_shift_dd > 1750.0:
                    to_shift_dd = 1750.0
                shift_down_t = cur_down_t + to_shift_dd
                next_down_t = shift_down_t + lead
            else:
                shift_down_t = 0.0
                next_down_t = cur_down_t + dd

            prior_up_n = key_last_up.get(bn) if c_n >= 32 or c_n < -1 else None
            if prior_up_n is not None and next_down_t <= prior_up_n + 10.0:
                bump = (prior_up_n + 10.0 + 8.0 * u()) - next_down_t
                next_down_t += bump
                if entering_shift and not repress_shift:
                    shift_down_t += bump
            f_up_n = finger_last_up[fn]
            if f_up_n > -1e8 and fn != fi and next_down_t <= f_up_n + 8.0:
                bump = (f_up_n + 8.0 + 6.0 * u()) - next_down_t
                next_down_t += bump
                if entering_shift and not repress_shift:
                    shift_down_t += bump

            eff_dd = next_down_t - cur_down_t
            h_i = h_raw
            if rollover and (not same_key) and (not entering_shift) and (not exiting_shift) and (role_n != _ROLE_BS_FIRST):
                if (same_hand and not phys_same_finger) or is_hybrid_2f:
                    gap = eff_dd - h_raw
                    if -90.0 < gap < 100.0:
                        z_g = (gap + 10.0) / 34.0
                        eff_ens = enslave_amp * (1.0 - 0.10 * pair_care)
                        ens_jit = 1.0 + 0.16 * ((u() + u() - 1.0) * 1.732)
                        h_i = h_raw + eff_ens * _exp(-0.5 * z_g * z_g) * ens_jit
                elif kn_kind == 4 and c_i >= 32 and ki_kind != 4:
                    gap = eff_dd - h_raw
                    if -75.0 < gap < 80.0:
                        z_g = (gap + 10.0) / 32.0
                        h_i = h_raw + (0.38 * enslave_amp) * _exp(-0.5 * z_g * z_g)

            if eff_dd > pause_thresh:
                h_i *= 1.0 + 0.034 * (1.0 - pair_care)
                if u() < h_linger_p * (1.0 - 0.65 * pair_care):
                    e_draw = exp1_lut[_int(u() * 4096.0)]
                    if e_draw > 2.4:
                        e_draw = 2.4
                    h_i += (0.58 * trial_h) * e_draw
            elif pair_care < 0.5 and u() < 0.005:
                e_draw = exp1_lut[_int(u() * 4096.0)]
                if e_draw > 2.2:
                    e_draw = 2.2
                h_i += (0.52 * trial_h) * e_draw

            if h_i > 360.0:
                h_i = 360.0

            up_q = _snap(cur_down_t + h_i)
            if up_q <= cur_down_q + 8.0:
                up_q = cur_down_q + (8.0 if hid_poll >= 7.0 else 10.0)
            if up_q > finger_last_up[fi]:
                finger_last_up[fi] = up_q
            if c_i >= 32 or c_i < -1:
                old_ku = key_last_up.get(bi)
                if old_ku is None or up_q > old_ku:
                    key_last_up[bi] = up_q

            ev_append(_KeyEvent('down', k_i, cur_down_q))
            ev_append(_KeyEvent('up', k_i, up_q))

            if ns_i:
                shift_run_len += 1
                shift_last_char_down = cur_down_t
                shift_last_char_down_q = cur_down_q

            next_down_q = _snap(next_down_t)
            if (same_key or not rollover) and next_down_q <= up_q + 6.0:
                next_down_q = up_q + (8.0 if hid_poll >= 7.0 else 10.0)
                if next_down_t < next_down_q:
                    next_down_t = next_down_q
            if prior_up_n is not None and next_down_q <= prior_up_n + 4.0:
                next_down_q = prior_up_n + 8.0
                if next_down_t < next_down_q:
                    next_down_t = next_down_q

            if exiting_shift:
                sh_up = _release_shift(next_down_guard=next_down_q if not repress_shift else None)
                if repress_shift:
                    lead = _sample_shift_lead(is_start=False)
                    sh_d_q = _snap(sh_up + 18.0 + 18.0 * u())
                    if sh_d_q <= sh_up + 6.0:
                        sh_d_q = sh_up + 8.0
                    next_down_t = max(next_down_t, sh_d_q + lead)
                    next_down_q = _snap(next_down_t)
                    if next_down_q <= sh_d_q + 6.0:
                        next_down_q = sh_d_q + 8.0
                    ev_append(_KeyEvent('down', 'Shift', sh_d_q))
                    shift_held = True
                    shift_run_len = 0
                elif next_down_q < sh_up + 4.0:
                    next_down_q = sh_up + (8.0 if hid_poll >= 7.0 else 5.0)
                    if next_down_t < next_down_q:
                        next_down_t = next_down_q
            elif entering_shift:
                sh_d_q = _snap(shift_down_t)
                if sh_d_q <= cur_down_q + 2.0:
                    sh_d_q = cur_down_q + (8.0 if hid_poll >= 7.0 else 6.0)
                if next_down_q <= sh_d_q + 6.0:
                    next_down_q = sh_d_q + (8.0 if hid_poll >= 7.0 else 12.0)
                    if next_down_t < next_down_q:
                        next_down_t = next_down_q
                ev_append(_KeyEvent('down', 'Shift', sh_d_q))
                shift_held = True

            cur_down_t = next_down_t
            cur_down_q = next_down_q
            k_i, c_i, ns_i, _role_i, cf_i = k_n, c_n, ns_n, role_n, cf_n
            bi, fi, ri, ki_kind = bn, fn, rn, kn_kind

        if shift_held:
            _release_shift()

        events.sort(key=_GET_T_MS)
        return events

    def generate_typing_plan(
        self,
        text: str,
        *,
        rng: Optional[Any] = None,
        wpm: Optional[float] = None,
        typo_prob: Optional[float] = None,
        layout: Optional[str] = None,
        rollover: bool = True,
        thinking_pause_prob: Optional[float] = None,
    ) -> List[TypingStep]:
        """Generate a compatibility ``TypingStep`` list derived from this session's timeline."""
        events = self.generate_typing_events(
            text,
            rng=rng,
            wpm=wpm,
            typo_prob=typo_prob,
            layout=layout,
            rollover=rollover,
            thinking_pause_prob=thinking_pause_prob,
        )
        return _events_to_typing_plan(events)

    def generate_key_press_events(
        self,
        key: str,
        *,
        rng: Optional[Any] = None,
    ) -> List[KeyEvent]:
        """Generate human-timed down/up ``KeyEvent`` steps for a key or chord
        using this session's ``profile.base_h_ms`` and ``profile.shift_lead_ms``.
        """
        u = _as_rng(rng) if rng is not None else self._u
        p = self.profile

        if key == '+':
            parts = ['+']
        elif key.endswith('++'):
            prefix = [part for part in key[:-2].split('+') if part]
            parts = [*prefix, '+']
        else:
            parts = [part for part in key.split('+') if part] or [key]

        t = _clamp(_EXP(_gauss(u, _LOG(20.0), 0.25)), 10.0, 45.0)
        hold_sigma = max(0.14, p.h_sqrt_sigma * 2.0)
        events: List[KeyEvent] = []

        if len(parts) == 1:
            k = parts[0]
            if k == 'Backspace':
                mult = 0.77
            elif k == 'Enter':
                mult = 0.91
            elif k in ('Space', ' '):
                mult = 1.02
            elif k in ('Tab', 'Escape'):
                mult = 0.95
            else:
                mult = 1.0
            hold = _clamp((p.base_h_ms * mult) * _EXP(_gauss(u, 0.0, hold_sigma)), 28.0, 260.0)
            events.append(KeyEvent(action='down', key=k, t_ms=round(t, 3)))
            events.append(KeyEvent(action='up', key=k, t_ms=round(t + hold, 3)))
            return events

        lead_scale = _clamp(p.shift_lead_ms / 142.0, 0.5, 2.2)
        mods, main_key = parts[:-1], parts[-1]
        for mod in mods:
            events.append(KeyEvent(action='down', key=mod, t_ms=round(t, 3)))
            t += (20.0 + 32.0 * u()) * lead_scale
        t += (12.0 + 28.0 * u()) * lead_scale
        hold = _clamp((p.base_h_ms * 0.90) * _EXP(_gauss(u, 0.0, hold_sigma)), 28.0, 220.0)
        events.append(KeyEvent(action='down', key=main_key, t_ms=round(t, 3)))
        t += hold
        events.append(KeyEvent(action='up', key=main_key, t_ms=round(t, 3)))
        for mod in reversed(mods):
            t += (16.0 + 30.0 * u()) * lead_scale
            events.append(KeyEvent(action='up', key=mod, t_ms=round(t, 3)))
        return events


# ---- Compatibility Plan Converter & Module-Level Helpers --------------------


def plan_to_typing_events(
    plan: Sequence[TypingStep],
    *,
    rng: Optional[Any] = None,
) -> List[KeyEvent]:
    """Convert a ``TypingStep`` plan into an ordered ``KeyEvent`` timeline with
    N-key rollover (negative IKD) and continuous ``Shift``-hold across runs.
    """
    u = _as_rng(rng)
    raw_events: List[Tuple[float, int, KeyEvent]] = []
    seq = 0
    shift_held = False
    shift_last_up_t = 0.0
    prev_down_t = 0.0
    prev_up_t = 0.0
    max_up_t = 0.0
    prev_was_key = False
    prev_shifted = False
    key_last_up: Dict[str, float] = {}

    def _emit(action: str, key: str, t_ms: float) -> None:
        nonlocal seq
        ts = round(max(0.0, t_ms), 3)
        raw_events.append((ts, seq, KeyEvent(action=action, key=key, t_ms=ts)))
        seq += 1

    for st in plan:
        ch = st.char
        if ch in ('\n', '\r'):
            key_name = 'Enter'
        elif ch == '\t':
            key_name = 'Tab'
        else:
            key_name = ch

        is_key = (
            st.is_backspace
            or key_name in ('Enter', 'Tab')
            or _is_ascii_key_char(key_name)
        )
        needs_shift = is_key and not st.is_backspace and _char_needs_shift(key_name)

        base_t = prev_up_t
        if shift_held and not needs_shift:
            shift_up_t = shift_last_up_t + (12.0 + 28.0 * u())
            _emit('up', 'Shift', shift_up_t)
            shift_held = False
            base_t = max(max_up_t, shift_up_t)
            max_up_t = max(max_up_t, shift_up_t)

        if not is_key:
            text_t = base_t + st.flight_ms
            _emit('text', ch, text_t)
            prev_down_t = text_t
            prev_up_t = text_t + st.hold_ms
            max_up_t = max(max_up_t, prev_up_t)
            prev_was_key = False
            prev_shifted = False
            continue

        if needs_shift and not shift_held:
            shift_down_t = max(max_up_t, base_t) + st.flight_ms
            _emit('down', 'Shift', shift_down_t)
            shift_held = True
            down_t = shift_down_t + (22.0 + 38.0 * u())
            prev_same_up = key_last_up.get(key_name)
            if prev_same_up is not None and down_t <= prev_same_up + 4.0:
                down_t = prev_same_up + 4.0
            up_t = down_t + st.hold_ms
            _emit('down', key_name, down_t)
            _emit('up', key_name, up_t)
            key_last_up[key_name] = max(key_last_up.get(key_name, 0.0), up_t)
            shift_last_up_t = up_t
            prev_down_t = down_t
            prev_up_t = up_t
            max_up_t = max(max_up_t, up_t)
            prev_was_key = True
            prev_shifted = True
            continue

        if (
            st.overlap_ms > 0.0
            and prev_was_key
            and prev_shifted == needs_shift
            and prev_up_t - prev_down_t >= 14.0
        ):
            down_t = max(prev_down_t + 14.0, prev_up_t - st.overlap_ms)
        else:
            down_t = base_t + st.flight_ms
        prev_same_up = key_last_up.get(key_name)
        if prev_same_up is not None and down_t <= prev_same_up + 4.0:
            down_t = prev_same_up + 4.0
        up_t = down_t + st.hold_ms
        _emit('down', key_name, down_t)
        _emit('up', key_name, up_t)
        key_last_up[key_name] = max(key_last_up.get(key_name, 0.0), up_t)
        if needs_shift:
            shift_last_up_t = max(shift_last_up_t, up_t)
        prev_down_t = down_t
        prev_up_t = up_t
        max_up_t = max(max_up_t, up_t)
        prev_was_key = True
        prev_shifted = needs_shift

    if shift_held:
        _emit('up', 'Shift', shift_last_up_t + (12.0 + 28.0 * u()))

    raw_events.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in raw_events]


def create_typist_session(
    rng: Optional[Any] = None,
    *,
    os: Optional[str] = None,
    layout: Optional[str] = None,
) -> NeuromotorSession:
    """Create a stateful per-user neuromotor session."""
    return NeuromotorSession(rng=rng, os=os, layout=layout)


def generate_trajectory(
    start: Point,
    end: Point,
    *,
    target_width: float = 40.0,
    target_box: Optional[Any] = None,
    rng: Optional[Any] = None,
    overshoot_prob: Optional[float] = None,
    tremor_amp: Optional[float] = None,
    duration_scale: float = 1.0,
    viewport: Optional[Tuple[float, float]] = None,
    allow_zero_delta: bool = True,
    allow_bursts: bool = True,
) -> List[TrajectoryStep]:
    """One-shot module-level trajectory generator using an ephemeral session."""
    return NeuromotorSession(rng=rng).generate_trajectory(
        start,
        end,
        target_width=target_width,
        target_box=target_box,
        overshoot_prob=overshoot_prob,
        tremor_amp=tremor_amp,
        duration_scale=duration_scale,
        viewport=viewport,
        allow_zero_delta=allow_zero_delta,
        allow_bursts=allow_bursts,
    )


def sample_click_timings(rng: Optional[Any] = None) -> Tuple[float, float]:
    """Return ``(pre_click_settle_ms, button_hold_ms)`` from hierarchical human priors."""
    return NeuromotorSession(rng=rng).sample_click_timings()


def sample_click_drift(rng: Optional[Any] = None) -> Tuple[float, float]:
    """Subtle 0-1 px press/release micro-stabilization between mousedown and mouseup."""
    return NeuromotorSession(rng=rng).sample_click_drift()


def sample_double_click_gap(rng: Optional[Any] = None) -> float:
    """Inter-click gap (ms) between first release and second press of a double-click."""
    return NeuromotorSession(rng=rng).sample_double_click_gap()


def sample_drag_timings(rng: Optional[Any] = None) -> DragTimings:
    """Sample lognormal pre-down/pre-up settle and tension kinematics for drags."""
    return NeuromotorSession(rng=rng).sample_drag_timings()


def generate_scroll_steps(
    dx: float,
    dy: float,
    *,
    rng: Optional[Any] = None,
    duration_scale: float = 1.0,
    os: Optional[str] = None,
) -> List[ScrollStep]:
    """One-shot module-level wheel scroll generator snapped to OS notch multiples."""
    return NeuromotorSession(rng=rng, os=os).generate_scroll_steps(
        dx, dy, duration_scale=duration_scale, os=os
    )


def generate_typing_events(
    text: str,
    *,
    wpm: Optional[float] = None,
    typo_prob: Optional[float] = None,
    rng: Optional[Any] = None,
    layout: Optional[str] = None,
    rollover: bool = True,
    thinking_pause_prob: Optional[float] = None,
) -> List[KeyEvent]:
    """One-shot module-level typing event generator using an ephemeral session."""
    u = _as_rng(rng)
    session = NeuromotorSession(rng=u, layout=layout)
    return session.generate_typing_events(
        text,
        rng=u,
        wpm=wpm,
        typo_prob=typo_prob,
        rollover=rollover,
        thinking_pause_prob=thinking_pause_prob,
    )


def generate_typing_plan(
    text: str,
    *,
    wpm: Optional[float] = None,
    typo_prob: Optional[float] = None,
    rng: Optional[Any] = None,
    layout: Optional[str] = None,
    rollover: bool = True,
    thinking_pause_prob: Optional[float] = None,
) -> List[TypingStep]:
    """One-shot compatibility helper returning a ``TypingStep`` list."""
    u = _as_rng(rng)
    session = NeuromotorSession(rng=u, layout=layout)
    return session.generate_typing_plan(
        text,
        rng=u,
        wpm=wpm,
        typo_prob=typo_prob,
        rollover=rollover,
        thinking_pause_prob=thinking_pause_prob,
    )


def generate_key_press_events(
    key: str,
    *,
    rng: Optional[Any] = None,
) -> List[KeyEvent]:
    """Generate human-timed down/up ``KeyEvent`` steps for a key or chord."""
    u = _as_rng(rng)
    return NeuromotorSession(rng=u).generate_key_press_events(key, rng=u)
