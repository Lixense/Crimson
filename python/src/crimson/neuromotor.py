"""ML-resistant neuromotor cursor trajectory generator.

Implements a Sigma-Lognormal kinematic model (Plamondon) combined with:
- Fitts's Law duration scaling: T = a + b * log2(D / W + 1) + noise
- Asymmetric ballistic impulse + optional corrective sub-movement (overshoot)
- Band-limited 8-12 Hz physiological hand micro-tremor
- Variable ~125 Hz (7-11 ms) USB polling cadence with OS scheduling jitter
- Truncated 2D Gaussian target landing and lognormal click dwell timing

Designed to plug directly into `crimson.humanize.myuri(move=..., point=..., press=...)`
via `crimson.humanize.neuromotor()`.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Any, Callable, List, Mapping, Optional, Tuple

Point = Tuple[float, float]
RngFn = Callable[[], float]


@dataclass(frozen=True)
class TrajectoryStep:
    """One cursor event in a neuromotor trajectory."""

    x: float
    y: float
    dt_ms: float


def _as_rng(rng: Optional[Any]) -> RngFn:
    if rng is None:
        return random.random
    if callable(rng):
        return rng
    if hasattr(rng, 'random') and callable(rng.random):
        return rng.random
    raise TypeError(f'expected a callable RNG or Random-like object, got {rng!r}')


def _gauss(u: RngFn, mean: float = 0.0, std: float = 1.0) -> float:
    """Box-Muller normal draw using a [0, 1) uniform stream."""
    u1 = max(1e-12, min(1.0 - 1e-12, u()))
    u2 = u()
    z = math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)
    return mean + std * z


def _lognormal_pdf(t: float, t0: float, mu: float, sigma: float) -> float:
    tau = t - t0
    if tau <= 1e-9:
        return 0.0
    z = (math.log(tau) - mu) / sigma
    return math.exp(-0.5 * z * z) / (tau * sigma * math.sqrt(2.0 * math.pi))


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
    # Empirical desktop mouse constants: ~115 ms base + ~125 ms/bit
    base = 115.0 + 125.0 * index_of_difficulty
    noisy = base * (1.0 + _gauss(u, 0.0, 0.11)) * scale
    return max(85.0 * min(1.0, scale), min(1450.0 * max(1.0, scale), noisy))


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
    return (float(bx) + w * 0.5 + dx, float(by) + h * 0.5 + dy)


pick_target_point = sample_target_point


def sample_click_timings(rng: Optional[Any] = None) -> Tuple[float, float]:
    """Return (pre_click_settle_ms, button_hold_ms) from lognormal human priors.

    Real humans decelerate onto a target and pause 35-115 ms confirming visual
    alignment before pressing the mouse button (never 0 ms on arrival).
    """
    u = _as_rng(rng)
    settle = math.exp(_gauss(u, math.log(64.0), 0.22))
    hold = math.exp(_gauss(u, math.log(82.0), 0.22))
    return (
        round(max(35.0, min(115.0, settle)), 3),
        round(max(42.0, min(175.0, hold)), 3),
    )


def sample_rest_position(
    viewport: Optional[Tuple[float, float]] = None,
    rng: Optional[Any] = None,
) -> Point:
    """Sample a plausible initial cursor rest/entry coordinate inside the viewport.

    Avoids (0, 0) and extreme outer corners, placing the initial pointer inside
    the central-upper reading/navigation region where a user's cursor naturally
    rests.
    """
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
    """Sample a viewport-edge entry coordinate for a fresh session's first move.

    Simulates the pointer entering from the top address bar / tab strip (65%)
    or side edges (35%) rather than teleporting into the interior of a fresh
    page, while strictly avoiding ``(0, 0)`` and staying inside ``[1, w-2] x [1, h-2]``.
    """
    u = _as_rng(rng)
    vw, vh = viewport if viewport is not None else (1280.0, 720.0)
    w = max(160.0, float(vw))
    h = max(120.0, float(vh))
    edge = u()
    if edge < 0.65:
        # Top edge (entering from browser chrome / address bar)
        rx = max(0.16, min(0.84, _gauss(u, 0.48, 0.18)))
        x = max(16.0, min(w - 16.0, float(round(w * rx))))
        y = float(1 + int(u() * 3))
    elif edge < 0.825:
        # Left edge
        ry = max(0.14, min(0.80, _gauss(u, 0.42, 0.18)))
        x = float(1 + int(u() * 3))
        y = max(16.0, min(h - 16.0, float(round(h * ry))))
    else:
        # Right edge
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
    """Sample one VSync-coalesced / HID-polled inter-frame interval (~6-17 ms)
    with lognormal/Gaussian jitter and occasional 1-2 ms USB/compositor
    variance, returning ``(dt_ms, next_phase)``.
    """
    u = _as_rng(rng)
    anchor = base_ms if base_ms is not None else ((7.5 + 2.1 * u()) if u() < 0.58 else (12.4 + 3.6 * u()))
    next_phase = 0.54 * phase_state + _gauss(u, 0.0, 0.95)
    lognorm_scale = math.exp(_gauss(u, 0.0, 0.075))
    # Occasional 1-2 ms USB polling / compositor scheduling jitter.
    usb_jitter = (1.0 + u()) if u() < 0.22 else 0.0
    coalesce_bump = (1.8 + 2.2 * u()) if u() < 0.12 else 0.0
    sub_ms = (u() - 0.5) * 0.48
    raw_dt = anchor * lognorm_scale + next_phase + usb_jitter + coalesce_bump + sub_ms
    return (round(max(6.0, min(17.2, raw_dt)), 3), next_phase)


def generate_trajectory(
    start: Point,
    end: Point,
    *,
    target_width: float = 40.0,
    rng: Optional[Any] = None,
    overshoot_prob: float = 0.24,
    tremor_amp: float = 0.65,
    duration_scale: float = 1.0,
    viewport: Optional[Tuple[float, float]] = None,
) -> List[TrajectoryStep]:
    """Generate a Sigma-Lognormal + physiological tremor cursor trajectory.

    Returns a list of TrajectoryStep(x, y, dt_ms) ending exactly at `end`.
    """
    u = _as_rng(rng)

    def _clamp_point(px: float, py: float) -> Tuple[int, int]:
        ix, iy = round(px), round(py)
        if viewport is None or viewport[0] <= 0 or viewport[1] <= 0:
            return (ix, iy)
        max_x = max(0, int(math.floor(viewport[0])) - 1)
        max_y = max(0, int(math.floor(viewport[1])) - 1)
        return (min(max(ix, 0), max_x), min(max(iy, 0), max_y))

    x0, y0 = float(start[0]), float(start[1])
    x1, y1 = float(end[0]), float(end[1])
    end_ix, end_iy = _clamp_point(x1, y1)
    dx, dy = x1 - x0, y1 - y0
    dist = math.hypot(dx, dy)

    if dist < 1.5:
        short_dt = max(6.0, min(17.2, math.exp(_gauss(u, math.log(9.5), 0.18)) + ((1.0 + u()) if u() < 0.2 else 0.0)))
        return [TrajectoryStep(x=float(end_ix), y=float(end_iy), dt_ms=round(short_dt, 3))]

    duration_ms = fitts_duration_ms(dist, target_width=target_width, rng=u, duration_scale=duration_scale)
    duration_s = duration_ms / 1000.0

    # Unit travel and perpendicular vectors for natural arc and tremor.
    ux, uy = dx / dist, dy / dist
    px, py = -uy, ux

    # Decide whether this movement includes a ballistic overshoot + corrective stroke.
    do_overshoot = dist > 90.0 and u() < overshoot_prob
    overshoot_px = (3.5 + 8.5 * u()) if do_overshoot else 0.0
    arc_sign = 1.0 if u() < 0.5 else -1.0
    arc_amp = arc_sign * min(55.0, dist * (0.04 + 0.09 * u()))

    # Primary ballistic lognormal stroke parameters (asymmetric positive skew).
    mu1 = math.log(duration_s * (0.28 + 0.08 * u())) if do_overshoot else math.log(duration_s * (0.36 + 0.10 * u()))
    sigma1 = 0.34 + 0.14 * u()

    # Optional secondary corrective stroke (starts after primary ballistic reach).
    t0_2 = duration_s * (0.66 + 0.10 * u())
    mu2 = math.log(max(0.02, duration_s * (0.14 + 0.05 * u())))
    sigma2 = 0.26 + 0.08 * u()

    # Build VSync-coalesced / HID-polled (~6-17 ms) non-uniform timestamps with sub-ms jitter.
    timestamps: List[float] = []
    dts: List[float] = []
    t_ms = 0.0
    base_cadence = (7.4 + 2.2 * u()) if u() < 0.60 else (11.8 + 3.4 * u())
    phase_state = 0.0
    while t_ms < duration_ms:
        dt, phase_state = sample_frame_cadence_ms(u, base_ms=base_cadence, phase_state=phase_state)
        t_ms += dt
        if t_ms > duration_ms:
            dt -= t_ms - duration_ms
            t_ms = duration_ms
        if dt > 0.5:
            timestamps.append(t_ms / 1000.0)
            dts.append(dt)

    if not timestamps:
        return [TrajectoryStep(x=float(end_ix), y=float(end_iy), dt_ms=round(7.5 + 3.2 * u(), 3))]

    # Integrate primary and corrective lognormal speed profiles.
    v1_vals = [_lognormal_pdf(t, 0.0, mu1, sigma1) for t in timestamps]
    cum1: List[float] = []
    acc = 0.0
    for v, dt in zip(v1_vals, dts):
        acc += v * (dt / 1000.0)
        cum1.append(acc)
    total1 = cum1[-1] if cum1[-1] > 1e-9 else 1.0
    s1 = [c / total1 for c in cum1]

    if do_overshoot:
        v2_vals = [_lognormal_pdf(t, t0_2, mu2, sigma2) for t in timestamps]
        cum2: List[float] = []
        acc2 = 0.0
        for v, dt in zip(v2_vals, dts):
            acc2 += v * (dt / 1000.0)
            cum2.append(acc2)
        total2 = cum2[-1] if cum2[-1] > 1e-9 else 1.0
        s2 = [c / total2 for c in cum2]
    else:
        s2 = [0.0] * len(timestamps)

    v1_max = max(v1_vals) if v1_vals else 1.0
    steps: List[TrajectoryStep] = []
    n = len(timestamps)
    # Ornstein-Uhlenbeck / AR(1) colored noise avoids the single-frequency FFT
    # spike of a pure sine wave that behavioral captchas flag as forged.
    ou_lat = 0.0
    ou_long = 0.0
    prev_ix, prev_iy = _clamp_point(x0, y0)
    pending_dt = 0.0
    for i, (t, dt) in enumerate(zip(timestamps, dts)):
        pending_dt += dt
        if i == n - 1:
            steps.append(TrajectoryStep(x=float(end_ix), y=float(end_iy), dt_ms=round(pending_dt, 3)))
            break

        along = (dist + overshoot_px) * s1[i] - overshoot_px * s2[i]
        # Smooth asymmetric lateral curve peaking slightly before midpoint.
        p_norm = s1[i]
        lateral_arc = arc_amp * math.sin(math.pi * (p_norm ** 0.85))

        # Band-limited stochastic micro-wander attenuated during peak velocity.
        speed_ratio = v1_vals[i] / v1_max if v1_max > 0 else 0.0
        tremor_env = (1.0 - 0.65 * speed_ratio) * math.sin(math.pi * p_norm)
        ou_lat = 0.72 * ou_lat + _gauss(u, 0.0, 0.45)
        ou_long = 0.72 * ou_long + _gauss(u, 0.0, 0.25)
        tremor_lat = tremor_amp * tremor_env * ou_lat
        tremor_long = tremor_amp * tremor_env * ou_long

        x = x0 + ux * (along + tremor_long) + px * (lateral_arc + tremor_lat)
        y = y0 + uy * (along + tremor_long) + py * (lateral_arc + tremor_lat)
        ix, iy = _clamp_point(x, y)
        # Coalesce unchanged integer pixels to match OS HID mouse event dispatch.
        if ix == prev_ix and iy == prev_iy:
            continue
        prev_ix, prev_iy = ix, iy
        steps.append(TrajectoryStep(x=float(ix), y=float(iy), dt_ms=round(pending_dt, 3)))
        pending_dt = 0.0

    return steps


@dataclass(frozen=True)
class TypingStep:
    """One keystroke event in a neuromotor typing plan."""

    char: str
    flight_ms: float
    hold_ms: float
    is_backspace: bool = False


@dataclass(frozen=True)
class ScrollStep:
    """One wheel tick in a momentum scroll sequence."""

    dx: float
    dy: float
    dt_ms: float


_LEFT_HAND = frozenset('qwertasdfgzxcvb12345`~!@#$%')
_RIGHT_HAND = frozenset('yuiophjklnm67890-=[]\\;\',./^&*()_+{}|:"<>?')
_ADJACENT_KEYS: Mapping[str, str] = {
    'a': 'sqw', 'b': 'vgn', 'c': 'xdfv', 'd': 'serfcx', 'e': 'wrsd',
    'f': 'drtgvc', 'g': 'ftyhbv', 'h': 'gyujnb', 'i': 'ujko', 'j': 'huikmn',
    'k': 'jiolm', 'l': 'kop', 'm': 'njk', 'n': 'bhjm', 'o': 'iklp',
    'p': 'ol', 'q': 'wa', 'r': 'etdf', 's': 'awedxz', 't': 'ryfg',
    'u': 'yhji', 'v': 'cfgb', 'w': 'qeas', 'x': 'zsdc', 'y': 'tugh', 'z': 'asx',
}

_LAYOUT_PATCHES: Mapping[str, Tuple[frozenset[str], frozenset[str], Mapping[str, str]]] = {
    'qwertz': (
        frozenset('qwertasdfgyxcvb12345'),
        frozenset('zuiophjklnm67890'),
        {'y': 'asx', 'z': 'tugh', 'a': 'sqwy', 's': 'awedxy', 'x': 'ysdc', 't': 'rzfg', 'u': 'zhji'},
    ),
    'azerty': (
        frozenset('azertqsdfgwxcvb12345'),
        frozenset('yuiophjklnm67890'),
        {'a': 'zq', 'z': 'aeqs', 'q': 'asw', 'w': 'qsx', 'm': 'lkp'},
    ),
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


def sample_click_drift(rng: Optional[Any] = None) -> Tuple[float, float]:
    """Subtle 0-1 px press/release micro-stabilization between mousedown and mouseup.

    Roughly two-thirds of human desktop mouse clicks stay motionless on the
    target pixel while the palm stabilizes the shell; the remainder exhibit at
    most a 1 px involuntary finger-flexion shift.
    """
    u = _as_rng(rng)
    if u() < 0.64:
        return (0.0, 0.0)
    angle = 2.0 * math.pi * u()
    mag = min(1.0, 0.52 + abs(_gauss(u, 0.0, 0.24)))
    return (round(math.cos(angle) * mag, 3), round(math.sin(angle) * mag, 3))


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
    steps: List[TrajectoryStep] = []
    elapsed = 0.0
    ou_x = 0.0
    ou_y = 0.0
    prev_ix, prev_iy = round(x), round(y)
    pending_dt = 0.0
    sigma = max(0.35, amplitude * 0.35)
    while elapsed < duration_ms:
        dt = max(25.0, min(95.0, 52.0 + _gauss(u, 0.0, 14.0)))
        elapsed += dt
        pending_dt += dt
        # Mean-reverting OU walk (avoids pure sinusoidal FFT peaks) clamped to amplitude.
        ou_x = max(-amplitude, min(amplitude, 0.78 * ou_x + _gauss(u, 0.0, sigma)))
        ou_y = max(-amplitude, min(amplitude, 0.78 * ou_y + _gauss(u, 0.0, sigma)))
        ix, iy = round(x + ou_x), round(y + ou_y)
        if ix == prev_ix and iy == prev_iy and elapsed < duration_ms:
            continue
        prev_ix, prev_iy = ix, iy
        steps.append(TrajectoryStep(x=float(ix), y=float(iy), dt_ms=round(pending_dt, 2)))
        pending_dt = 0.0
    return steps


def generate_typing_plan(
    text: str,
    *,
    wpm: float = 68.0,
    typo_prob: float = 0.015,
    rng: Optional[Any] = None,
    layout: Optional[str] = None,
) -> List[TypingStep]:
    """Digraph-aware human keystroke timing with optional typo + backspace."""
    u = _as_rng(rng)
    resolved_layout = resolve_keyboard_layout(layout)
    if resolved_layout in _LAYOUT_PATCHES:
        left_hand, right_hand, adj_overrides = _LAYOUT_PATCHES[resolved_layout]
        adjacent = {**_ADJACENT_KEYS, **adj_overrides}
    else:
        left_hand, right_hand, adjacent = _LEFT_HAND, _RIGHT_HAND, _ADJACENT_KEYS
    base_flight = 60000.0 / max(20.0, wpm * 5.0)
    plan: List[TypingStep] = []
    prev_ch = ''

    for ch in text:
        low = ch.lower()
        mult = 1.0
        if prev_ch:
            p_low = prev_ch.lower()
            same_left = p_low in left_hand and low in left_hand
            same_right = p_low in right_hand and low in right_hand
            alt_hand = (p_low in left_hand and low in right_hand) or (
                p_low in right_hand and low in left_hand
            )
            if alt_hand:
                mult *= 0.82
            elif same_left or same_right:
                mult *= 1.16
            if prev_ch == ' ':
                mult *= 1.22
        if ch.isupper() or ch in '!@#$%^&*()_+{}|:"<>?~':
            mult *= 1.24

        flight = max(28.0, min(520.0, math.exp(_gauss(u, math.log(base_flight * mult), 0.26))))
        hold = max(35.0, min(165.0, math.exp(_gauss(u, math.log(78.0), 0.22))))

        # Rare adjacent-key typo followed by human recognition pause + Backspace.
        if low in adjacent and u() < typo_prob:
            neighbors = adjacent[low]
            wrong = neighbors[int(u() * len(neighbors)) % len(neighbors)]
            if ch.isupper():
                wrong = wrong.upper()
            plan.append(TypingStep(char=wrong, flight_ms=round(flight, 3), hold_ms=round(hold, 3)))
            notice_ms = max(90.0, min(320.0, 165.0 + _gauss(u, 0.0, 42.0)))
            bs_hold = max(40.0, min(140.0, 74.0 + _gauss(u, 0.0, 16.0)))
            plan.append(TypingStep(char='Backspace', flight_ms=round(notice_ms, 3), hold_ms=round(bs_hold, 3), is_backspace=True))
            flight = max(45.0, min(260.0, 105.0 + _gauss(u, 0.0, 24.0)))

        plan.append(TypingStep(char=ch, flight_ms=round(flight, 3), hold_ms=round(hold, 3)))
        prev_ch = ch

    return plan


def scroll_notch_px(os: Optional[str] = None) -> int:
    """Pixels per physical mouse wheel notch for the claimed identity OS."""
    norm = (os or 'windows').lower()
    if norm in ('macos', 'darwin'):
        return 40
    if norm == 'linux':
        return 120
    return 100


def _distribute_notches(total_notches: int, n_ticks: int, weights: List[float]) -> List[int]:
    counts = [1] * n_ticks
    extra = total_notches - n_ticks
    if extra <= 0:
        return counts
    w_sum = sum(weights)
    raw = [(extra * w) / w_sum for w in weights]
    floors = [int(math.floor(v)) for v in raw]
    assigned = 0
    for i in range(n_ticks):
        counts[i] += floors[i]
        assigned += floors[i]
    rem = extra - assigned
    if rem > 0:
        order = sorted(range(n_ticks), key=lambda i: raw[i] - floors[i], reverse=True)
        for k in range(rem):
            counts[order[k]] += 1
    return counts


def generate_scroll_steps(
    dx: float,
    dy: float,
    *,
    rng: Optional[Any] = None,
    duration_scale: float = 1.0,
    os: Optional[str] = None,
) -> List[ScrollStep]:
    """Momentum-based wheel scroll ticks snapped to OS notch multiples."""
    u = _as_rng(rng)
    scale = max(0.1, float(duration_scale))
    total = math.hypot(dx, dy)
    if total < 1.0:
        return [ScrollStep(dx=round(dx, 2), dy=round(dy, 2), dt_ms=round(16.0 * scale, 2))]

    notch = scroll_notch_px(os)
    notches_x = max(1, int(round(abs(dx) / notch))) if abs(dx) >= 1.0 else 0
    notches_y = max(1, int(round(abs(dy) / notch))) if abs(dy) >= 1.0 else 0
    sign_x = 1.0 if dx > 0 else (-1.0 if dx < 0 else 0.0)
    sign_y = 1.0 if dy > 0 else (-1.0 if dy < 0 else 0.0)
    primary_notches = max(notches_x, notches_y)
    if primary_notches <= 6:
        n_ticks = primary_notches
    else:
        n_ticks = max(3, min(28, min(primary_notches, int(round(primary_notches * (0.55 + 0.35 * u()))))))

    weights = [math.sin(math.pi * (i + 0.5) / n_ticks) ** 1.3 + 0.15 for i in range(n_ticks)]
    counts_x = _distribute_notches(notches_x, min(n_ticks, notches_x), weights[: min(n_ticks, notches_x)]) if notches_x > 0 else []
    counts_y = _distribute_notches(notches_y, min(n_ticks, notches_y), weights[: min(n_ticks, notches_y)]) if notches_y > 0 else []
    steps: List[ScrollStep] = []
    burst_len = max(3, int(3 + 4 * u()))

    for i in range(n_ticks):
        sx = sign_x * counts_x[i] * notch if i < len(counts_x) else 0.0
        sy = sign_y * counts_y[i] * notch if i < len(counts_y) else 0.0
        if i > 0 and i % burst_len == 0:
            dt = max(120.0, min(420.0, 210.0 + _gauss(u, 0.0, 55.0))) * scale
        else:
            dt = max(14.0, min(68.0, 28.0 + _gauss(u, 0.0, 9.0))) * scale
        steps.append(ScrollStep(dx=sx, dy=sy, dt_ms=round(dt, 3)))

    return steps
