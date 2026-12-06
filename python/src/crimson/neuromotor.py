"""ML-resistant neuromotor cursor, keyboard, and scroll generator.

Implements a Plamondon Sigma-Lognormal kinematic model combined with:
- Directional Fitts's Law duration scaling: W_dir = 1 / hypot(ux/w, uy/h)
- Primary ballistic Sigma-Lognormal impulse + 1-3 overlapping corrective
  Flash & Hogan minimum-jerk submovements (both overshoot and homing)
- Band-limited AR(1)/OU colored physiological micro-tremor (zero FFT spikes)
- Variable ~125 Hz VSync-coalesced / HID-polled cadence with sub-ms jitter
- Truncated 2D Gaussian target landing, lognormal click/drag timings
- Next-gen keyboard biometrics: 8-finger layout-aware digraph timing, N-key
  rollover (negative IKD), continuous Shift-hold, AR(1) tempo drift, cognitive
  thinking & delimiter pauses, immediate/delayed/transposition typos
- Non-periodic scroll-reading cadence with random burst lengths, reading pauses,
  and rare 1-notch reverse overshoot correction on long scrolls
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Any, Callable, List, Mapping, Optional, Sequence, Tuple

Point = Tuple[float, float]
RngFn = Callable[[], float]


@dataclass(frozen=True)
class TrajectoryStep:
    """One cursor event in a neuromotor trajectory."""

    x: float
    y: float
    dt_ms: float


@dataclass(frozen=True)
class TypingStep:
    """One keystroke event in a neuromotor typing plan."""

    char: str
    flight_ms: float
    hold_ms: float
    is_backspace: bool = False
    overlap_ms: float = 0.0
    is_pause: bool = False


@dataclass(frozen=True)
class KeyEvent:
    """One ordered keyboard event on a typing or key-press timeline."""

    action: str  # 'down' | 'up' | 'text'
    key: str
    t_ms: float


@dataclass(frozen=True)
class ScrollStep:
    """One wheel tick in a momentum scroll sequence."""

    dx: float
    dy: float
    dt_ms: float


@dataclass(frozen=True)
class DragTimings:
    """Lognormal timing and kinematic parameters for a button-held drag."""

    pre_down_ms: float
    pre_up_ms: float
    duration_scale: float
    overshoot_prob: float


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


def minimum_jerk(u: float) -> float:
    """Flash & Hogan minimum-jerk cumulative displacement: 10u^3 - 15u^4 + 6u^5."""
    c = max(0.0, min(1.0, float(u)))
    c2 = c * c
    return c2 * c * (10.0 + c * (-15.0 + 6.0 * c))


def directional_target_width(box: Any, ux: float, uy: float) -> float:
    """Effective Fitts target width along approach direction ``(ux, uy)``.

    Computes ``max(4, 1 / hypot(ux / width, uy / height))`` so horizontal
    approaches onto wide buttons use width while vertical approaches use height.
    """
    if isinstance(box, Mapping):
        bw, bh = box['width'], box['height']
    else:
        bw, bh = box.width, box.height
    w = max(1.0, float(bw))
    h = max(1.0, float(bh))
    mag = math.hypot(ux, uy)
    if mag <= 1e-9:
        return max(4.0, min(w, h))
    nx, ny = ux / mag, uy / mag
    denom = math.hypot(nx / w, ny / h)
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

    Pre-click visual confirmation spans 35-175 ms (median ~76 ms), allowing
    deliberate settles >= 90 ms to emit subtle pre-click micro-drift while
    reserving a quiet stillness window before mousedown.
    """
    u = _as_rng(rng)
    settle = math.exp(_gauss(u, math.log(76.0), 0.28))
    hold = math.exp(_gauss(u, math.log(82.0), 0.22))
    return (
        round(max(35.0, min(175.0, settle)), 3),
        round(max(42.0, min(175.0, hold)), 3),
    )


def sample_drag_timings(rng: Optional[Any] = None) -> DragTimings:
    """Sample lognormal pre-down/pre-up settle and tension kinematics for drags."""
    u = _as_rng(rng)
    pre_down = max(38.0, min(145.0, math.exp(_gauss(u, math.log(68.0), 0.24))))
    pre_up = max(48.0, min(175.0, math.exp(_gauss(u, math.log(86.0), 0.24))))
    dur_scale = max(1.22, min(1.38, 1.30 + _gauss(u, 0.0, 0.04)))
    overshoot = max(0.02, min(0.04, 0.02 + 0.02 * u()))
    return DragTimings(
        pre_down_ms=round(pre_down, 3),
        pre_up_ms=round(pre_up, 3),
        duration_scale=round(dur_scale, 3),
        overshoot_prob=round(overshoot, 4),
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


def _pick_corrective_count(dist: float, do_overshoot: bool, u: RngFn) -> int:
    r = u()
    if do_overshoot:
        if r < 0.48:
            return 1
        if r < 0.85:
            return 2
        return 3
    if dist > 350.0:
        if r < 0.35:
            return 1
        if r < 0.78:
            return 2
        return 3
    if r < 0.52:
        return 1
    if r < 0.86:
        return 2
    return 3


def generate_trajectory(
    start: Point,
    end: Point,
    *,
    target_width: float = 40.0,
    target_box: Optional[Any] = None,
    rng: Optional[Any] = None,
    overshoot_prob: float = 0.24,
    tremor_amp: float = 0.65,
    duration_scale: float = 1.0,
    viewport: Optional[Tuple[float, float]] = None,
) -> List[TrajectoryStep]:
    """Generate a Sigma-Lognormal + 1-3 corrective minimum-jerk trajectory.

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

    # Unit travel and perpendicular vectors for directional Fitts, arc, and tremor.
    ux, uy = dx / dist, dy / dist
    px, py = -uy, ux

    eff_target_width = (
        directional_target_width(target_box, ux, uy) if target_box is not None else float(target_width)
    )
    do_overshoot = dist > 90.0 and u() < overshoot_prob
    base_duration_ms = fitts_duration_ms(
        dist, target_width=eff_target_width, rng=u, duration_scale=duration_scale
    )
    duration_ms = base_duration_ms * (1.08 + 0.08 * u()) if do_overshoot else base_duration_ms

    arc_sign = 1.0 if u() < 0.5 else -1.0
    arc_amp = arc_sign * min(55.0, dist * (0.04 + 0.09 * u()))
    corrective_count = _pick_corrective_count(dist, do_overshoot, u)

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

    total_s = timestamps[-1]

    # Primary Plamondon Sigma-Lognormal ballistic impulse + 1-3 overlapping
    # Flash & Hogan minimum-jerk corrective submovements.
    if do_overshoot:
        overshoot_px = max(6.0, min(32.0, dist * (0.025 + 0.04 * u())))
        overshoot_lat = (1.0 if u() < 0.5 else -1.0) * min(6.0, dist * 0.012 * u())
        primary_along = dist + overshoot_px
        primary_lat = overshoot_lat
        mu1 = math.log(max(0.015, total_s * (0.24 + 0.06 * u())))
        sigma1 = 0.30 + 0.10 * u()
        corr_start = total_s * (0.62 + 0.08 * u())
    else:
        primary_frac = (0.85 + 0.09 * u()) if dist >= 15.0 else 0.90
        lat_err = ((u() - 0.5) * min(10.0, dist * 0.035)) if dist >= 15.0 else 0.0
        primary_along = dist * primary_frac
        primary_lat = lat_err
        mu1 = math.log(max(0.015, total_s * (0.31 + 0.08 * u())))
        sigma1 = 0.34 + 0.13 * u()
        corr_start = total_s * (0.50 + 0.10 * u())

    corr_span = max(0.020, total_s - corr_start)
    rem_along = dist - primary_along
    rem_lat = -primary_lat
    submovements: List[Tuple[float, float, float, float]] = []
    for j in range(corrective_count):
        is_last = j == corrective_count - 1
        frac = 1.0 if is_last else (0.62 + 0.20 * u())
        lat_nudge = (
            0.0 if is_last else (u() - 0.5) * min(2.5, math.hypot(rem_along, rem_lat) * 0.15)
        )
        step_along = rem_along if is_last else rem_along * frac
        step_lat = rem_lat if is_last else (rem_lat * frac + lat_nudge)
        rem_along -= step_along
        rem_lat -= step_lat

        offset_frac = 0.0 if j == 0 else (j / corrective_count) * 0.45
        sub_start = corr_start + corr_span * offset_frac
        sub_end = (
            total_s
            if is_last
            else corr_start + corr_span * min(0.95, offset_frac + 0.65 + 0.20 * u())
        )
        submovements.append((sub_start, max(0.012, sub_end - sub_start), step_along, step_lat))

    # Integrate primary lognormal ballistic speed profile.
    v1_vals = [_lognormal_pdf(t, 0.0, mu1, sigma1) for t in timestamps]
    cum1: List[float] = []
    acc = 0.0
    for v, dt in zip(v1_vals, dts):
        acc += v * (dt / 1000.0)
        cum1.append(acc)
    total1 = cum1[-1] if cum1[-1] > 1e-9 else 1.0
    s1 = [c / total1 for c in cum1]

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

        along = primary_along * s1[i]
        corr_lat = primary_lat * s1[i]
        for sub_start, sub_dur, d_along, d_lat in submovements:
            if t <= sub_start:
                continue
            mj = minimum_jerk((t - sub_start) / sub_dur)
            along += d_along * mj
            corr_lat += d_lat * mj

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

        x = x0 + ux * (along + tremor_long) + px * (lateral_arc + corr_lat + tremor_lat)
        y = y0 + uy * (along + tremor_long) + py * (lateral_arc + corr_lat + tremor_lat)
        ix, iy = _clamp_point(x, y)
        # Coalesce unchanged integer pixels to match OS HID mouse event dispatch.
        if ix == prev_ix and iy == prev_iy:
            continue
        prev_ix, prev_iy = ix, iy
        steps.append(TrajectoryStep(x=float(ix), y=float(iy), dt_ms=round(pending_dt, 3)))
        pending_dt = 0.0

    return steps


_LEFT_HAND = frozenset('qwertasdfgzxcvb12345`~!@#$%')
_RIGHT_HAND = frozenset('yuiophjklnm67890-=[]\\;\',./^&*()_+{}|:"<>?')
_SHIFTED_SYMBOLS = frozenset('~!@#$%^&*()_+{}|:"<>?')
_ADJACENT_KEYS: Mapping[str, str] = {
    'a': 'sqw', 'b': 'vgn', 'c': 'xdfv', 'd': 'serfcx', 'e': 'wrsd',
    'f': 'drtgvc', 'g': 'ftyhbv', 'h': 'gyujnb', 'i': 'ujko', 'j': 'huikmn',
    'k': 'jiolm', 'l': 'kop', 'm': 'njk', 'n': 'bhjm', 'o': 'iklp',
    'p': 'ol', 'q': 'wa', 'r': 'etdf', 's': 'awedxz', 't': 'ryfg',
    'u': 'yhji', 'v': 'cfgb', 'w': 'qeas', 'x': 'zsdc', 'y': 'tugh', 'z': 'asx',
}

# 8-finger touch-typing assignment (0..3 = L pinky..index, 4..7 = R index..pinky).
_KEY_FINGER: Mapping[str, int] = {
    '`': 0, '~': 0, '1': 0, '!': 0, 'q': 0, 'a': 0, 'z': 0,
    '2': 1, '@': 1, 'w': 1, 's': 1, 'x': 1,
    '3': 2, '#': 2, 'e': 2, 'd': 2, 'c': 2,
    '4': 3, '$': 3, '5': 3, '%': 3, 'r': 3, 't': 3, 'f': 3, 'g': 3, 'v': 3, 'b': 3,
    '6': 4, '^': 4, '7': 4, '&': 4, 'y': 4, 'u': 4, 'h': 4, 'j': 4, 'n': 4, 'm': 4,
    '8': 5, '*': 5, 'i': 5, 'k': 5, ',': 5, '<': 5,
    '9': 6, '(': 6, 'o': 6, 'l': 6, '.': 6, '>': 6,
    '0': 7, ')': 7, '-': 7, '_': 7, '=': 7, '+': 7, 'p': 7, '[': 7, '{': 7,
    ']': 7, '}': 7, '\\': 7, '|': 7, ';': 7, ':': 7, "'": 7, '"': 7, '/': 7, '?': 7,
}

# Keyboard row index: 0=number/symbol, 1=top, 2=home, 3=bottom.
_KEY_ROW: Mapping[str, int] = {
    **{k: 0 for k in '`~1!2@3#4$5%6^7&8*9(0)-_=+'},
    **{k: 1 for k in 'qwertyuiop[]\\{}|'},
    **{k: 2 for k in 'asdfghjkl;\':"'},
    **{k: 3 for k in 'zxcvbnm,./<>?'},
}

# High-frequency muscle-memory digraphs (strictly excluding same-finger pairs).
_COMMON_DIGRAPHS = frozenset({
    'th', 'he', 'in', 'er', 'an', 're', 'on', 'at', 'en', 'nd',
    'ti', 'es', 'or', 'te', 'of', 'it', 'is', 'al', 'ar', 'st',
    'to', 'nt', 'ng', 'se', 'ha', 'as', 'ou', 'io', 'le', 've',
    'co', 'me', 'hi', 'ri', 'ro', 'ic', 'ne', 'ea', 'ra', 'li',
    'ch', 'sh', 'wh', 'ow', 'ai', 'el', 'la', 'ma', 'na', 'ta',
})

_LAYOUT_PATCHES: Mapping[
    str,
    Tuple[frozenset[str], frozenset[str], Mapping[str, str], Mapping[str, int], Mapping[str, int]],
] = {
    'qwertz': (
        frozenset('qwertasdfgyxcvb12345`~!@#$%'),
        frozenset('zuiophjklnm67890-=[]\\;\',./^&*()_+{}|:"<>?'),
        {'y': 'asx', 'z': 'tugh', 'a': 'sqwy', 's': 'awedxy', 'x': 'ysdc', 't': 'rzfg', 'u': 'zhji'},
        {'y': 0, 'z': 4},
        {'y': 3, 'z': 1},
    ),
    'azerty': (
        frozenset('azertqsdfgwxcvb12345`~!@#$%'),
        frozenset('yuiophjklnm67890-=[]\\;\',./^&*()_+{}|:"<>?'),
        {'a': 'zq', 'z': 'aeqs', 'q': 'asw', 'w': 'qsx', 'm': 'lkp'},
        {'a': 0, 'z': 1, 'q': 0, 'w': 0, 'm': 7},
        {'a': 1, 'z': 1, 'q': 2, 'w': 3, 'm': 2},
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


def _char_needs_shift(ch: str) -> bool:
    return len(ch) == 1 and (('A' <= ch <= 'Z') or ch in _SHIFTED_SYMBOLS)


def _is_ascii_key_char(ch: str) -> bool:
    return len(ch) == 1 and 32 <= ord(ch) <= 126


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
    rollover: bool = True,
    thinking_pause_prob: float = 0.035,
) -> List[TypingStep]:
    """Digraph-aware human keystroke timing with cognitive pauses, AR(1) tempo
    drift, N-key rollover metadata, and immediate/delayed/transposition typos.
    """
    u = _as_rng(rng)
    resolved_layout = resolve_keyboard_layout(layout)
    if resolved_layout in _LAYOUT_PATCHES:
        left_hand, right_hand, adj_overrides, finger_overrides, row_overrides = _LAYOUT_PATCHES[resolved_layout]
        adjacent = {**_ADJACENT_KEYS, **adj_overrides}
        finger_map = {**_KEY_FINGER, **finger_overrides}
        row_map = {**_KEY_ROW, **row_overrides}
    else:
        left_hand, right_hand = _LEFT_HAND, _RIGHT_HAND
        adjacent = _ADJACENT_KEYS
        finger_map = _KEY_FINGER
        row_map = _KEY_ROW

    base_flight = 60000.0 / max(20.0, float(wpm) * 5.0)
    rollover_prob = (
        max(0.16, min(0.34, 0.16 + (float(wpm) - 45.0) * 0.0036))
        if (rollover and wpm >= 45.0)
        else 0.0
    )
    pause_prob = max(0.0, min(1.0, float(thinking_pause_prob)))

    plan: List[TypingStep] = []
    prev_ch = ''
    prev_hold = 0.0
    prev_was_bs = False
    tempo_state = 0.0
    char_idx = 0

    def _is_alt_hand(a_low: str, b_low: str) -> bool:
        return (a_low in left_hand and b_low in right_hand) or (
            a_low in right_hand and b_low in left_hand
        )

    def _sample_hold() -> float:
        return round(max(35.0, min(165.0, math.exp(_gauss(u, math.log(78.0), 0.22)))), 3)

    def _sample_keystroke(
        ch: str,
        *,
        allow_pauses: bool = True,
        allow_rollover: bool = True,
        flight_override: Optional[float] = None,
        pause_override: bool = False,
    ) -> TypingStep:
        nonlocal prev_ch, prev_hold, prev_was_bs, tempo_state, char_idx
        char_idx += 1
        # Slow AR(1) tempo drift + subtle long-form fatigue.
        tempo_state = max(-0.30, min(0.34, 0.92 * tempo_state + _gauss(u, 0.0, 0.062)))
        fatigue = min(0.10, char_idx * 0.0007)
        eff_base = base_flight * math.exp(tempo_state + fatigue)

        low = ch.lower()
        mult = 1.0
        extra_pause = 0.0
        is_pause = pause_override
        alt_hand = False

        if prev_ch and not prev_was_bs:
            p_low = prev_ch.lower()
            pf = finger_map.get(p_low, -1)
            cf = finger_map.get(low, -1)
            pr = row_map.get(p_low, -1)
            cr = row_map.get(low, -1)
            alt_hand = _is_alt_hand(p_low, low)
            same_hand = (p_low in left_hand and low in left_hand) or (
                p_low in right_hand and low in right_hand
            )

            if p_low == low and low.isalnum():
                # Double-letter repeat speedup (0.78-0.85x).
                mult *= 0.78 + 0.07 * u()
            elif pf >= 0 and pf == cf and p_low != low:
                # Same-finger different-key penalty (1.35-1.55x).
                mult *= 1.35 + 0.20 * u()
            else:
                if alt_hand:
                    mult *= 0.82
                elif same_hand:
                    mult *= 1.12
                if (p_low + low) in _COMMON_DIGRAPHS:
                    # Common-digraph muscle-memory speedup (0.76-0.86x).
                    mult *= 0.76 + 0.10 * u()

            # Row-jump penalty (home/bottom <-> number/symbol row or >=2 row leap).
            if pr >= 0 and cr >= 0 and abs(pr - cr) >= 2:
                mult *= 1.25 + 0.15 * u()

            if prev_ch == ' ':
                mult *= 1.18
                if allow_pauses and ch != ' ' and pause_prob > 0.0 and u() < pause_prob:
                    extra_pause += max(
                        250.0, min(900.0, math.exp(_gauss(u, math.log(460.0), 0.34)))
                    )
                    is_pause = True
            elif allow_pauses and prev_ch in '.,;:!?@\n\r' and ch != prev_ch:
                if prev_ch in '.!?\n\r':
                    extra_pause += max(
                        180.0, min(420.0, math.exp(_gauss(u, math.log(275.0), 0.24)))
                    )
                else:
                    extra_pause += max(
                        120.0, min(320.0, math.exp(_gauss(u, math.log(190.0), 0.24)))
                    )
                is_pause = True

        # Shift engagement overhead when transitioning into shifted state.
        cur_shifted = _char_needs_shift(ch)
        prev_shifted = _char_needs_shift(prev_ch) if prev_ch and not prev_was_bs else False
        if cur_shifted and not prev_shifted:
            mult *= 1.22
        elif cur_shifted and prev_shifted:
            mult *= 1.04

        if flight_override is not None:
            flight = max(28.0, float(flight_override))
        else:
            raw_flight = math.exp(_gauss(u, math.log(max(18.0, eff_base * mult)), 0.20))
            flight = max(28.0, min(520.0, raw_flight)) + extra_pause
            if extra_pause > 0.0:
                flight = min(1250.0, flight)

        hold = _sample_hold()
        overlap = 0.0
        if (
            allow_rollover
            and rollover_prob > 0.0
            and not is_pause
            and not prev_was_bs
            and prev_ch
            and alt_hand
            and prev_ch != ' '
            and ch != ' '
            and prev_ch.lower() != low
            and _is_ascii_key_char(prev_ch)
            and _is_ascii_key_char(ch)
            and prev_shifted == cur_shifted
            and u() < rollover_prob
        ):
            max_ov = prev_hold - 14.0
            if max_ov >= 10.0:
                overlap = round(min(max_ov, 10.0 + 25.0 * u()), 3)

        step = TypingStep(
            char=ch,
            flight_ms=round(flight, 3),
            hold_ms=hold,
            is_backspace=False,
            overlap_ms=overlap,
            is_pause=is_pause,
        )
        prev_ch = ch
        prev_hold = hold
        prev_was_bs = False
        return step

    def _emit_backspace(first_notice: bool, *, delayed: bool = False) -> TypingStep:
        nonlocal prev_ch, prev_hold, prev_was_bs
        if first_notice:
            if delayed:
                bs_flight = max(140.0, min(380.0, math.exp(_gauss(u, math.log(230.0), 0.24))))
            else:
                bs_flight = max(90.0, min(320.0, 165.0 + _gauss(u, 0.0, 42.0)))
        else:
            bs_flight = max(60.0, min(145.0, math.exp(_gauss(u, math.log(88.0), 0.18))))
        bs_hold = round(max(40.0, min(140.0, 74.0 + _gauss(u, 0.0, 16.0))), 3)
        step = TypingStep(
            char='Backspace',
            flight_ms=round(bs_flight, 3),
            hold_ms=bs_hold,
            is_backspace=True,
            overlap_ms=0.0,
            is_pause=first_notice,
        )
        prev_ch = ''
        prev_hold = bs_hold
        prev_was_bs = True
        return step

    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        low = ch.lower()

        if low in adjacent and typo_prob > 0.0 and u() < typo_prob:
            kind_roll = u()
            nxt = text[i + 1] if i + 1 < n else ''

            # 1. Adjacent letter transposition (~20% of typos): e.g. 'he' -> 'eh' -> 2x BS -> 'he'.
            can_transpose = (
                kind_roll < 0.20
                and bool(nxt)
                and ch.isascii()
                and nxt.isascii()
                and ch.isalpha()
                and nxt.isalpha()
                and low != nxt.lower()
                and ch.isupper() == nxt.isupper()
            )
            # 2. Delayed multi-char detection (~25%): wrong char + 1-2 extra chars -> 2-3x BS -> retype.
            # Requires nxt.lower() != low so single-char repeated layout probes stay immediate.
            can_delay = (
                not can_transpose
                and kind_roll < 0.45
                and bool(nxt)
                and nxt not in '\n\r\t'
                and nxt.lower() != low
                and _is_ascii_key_char(nxt)
            )

            if can_transpose:
                plan.append(_sample_keystroke(nxt))
                plan.append(_sample_keystroke(ch, allow_pauses=False, flight_override=max(32.0, base_flight * (0.62 + 0.25 * u()))))
                plan.append(_emit_backspace(True, delayed=True))
                plan.append(_emit_backspace(False))
                retype_flight = max(45.0, min(260.0, 105.0 + _gauss(u, 0.0, 24.0)))
                plan.append(_sample_keystroke(ch, allow_pauses=False, allow_rollover=False, flight_override=retype_flight))
                plan.append(_sample_keystroke(nxt, allow_pauses=False))
                i += 2
                continue

            if can_delay:
                extra = 1
                if (
                    i + 2 < n
                    and text[i + 2] not in '\n\r\t'
                    and _is_ascii_key_char(text[i + 2])
                    and u() < 0.45
                ):
                    extra = 2
                neighbors = adjacent[low]
                wrong = neighbors[int(u() * len(neighbors)) % len(neighbors)]
                if ch.isupper():
                    wrong = wrong.upper()
                plan.append(_sample_keystroke(wrong))
                for k in range(1, 1 + extra):
                    plan.append(_sample_keystroke(text[i + k], allow_pauses=False))
                for k in range(1 + extra):
                    plan.append(_emit_backspace(k == 0, delayed=True))
                retype_flight = max(45.0, min(260.0, 105.0 + _gauss(u, 0.0, 24.0)))
                plan.append(_sample_keystroke(ch, allow_pauses=False, allow_rollover=False, flight_override=retype_flight))
                for k in range(1, 1 + extra):
                    plan.append(_sample_keystroke(text[i + k], allow_pauses=False))
                i += 1 + extra
                continue

            # 3. Immediate single-char adjacent typo (~55% / fallback).
            neighbors = adjacent[low]
            wrong = neighbors[int(u() * len(neighbors)) % len(neighbors)]
            if ch.isupper():
                wrong = wrong.upper()
            plan.append(_sample_keystroke(wrong))
            plan.append(_emit_backspace(True, delayed=False))
            retype_flight = max(45.0, min(260.0, 105.0 + _gauss(u, 0.0, 24.0)))
            plan.append(_sample_keystroke(ch, allow_pauses=False, allow_rollover=False, flight_override=retype_flight))
            i += 1
            continue

        plan.append(_sample_keystroke(ch))
        i += 1

    return plan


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
    key_last_up: dict[str, float] = {}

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

        # Either continuing a Shift-hold run or typing an unshifted key.
        if (
            st.overlap_ms > 0.0
            and prev_was_key
            and prev_shifted == needs_shift
            and prev_up_t - prev_down_t >= 14.0
        ):
            down_t = max(prev_down_t + 14.0, prev_up_t - st.overlap_ms)
        else:
            down_t = base_t + st.flight_ms
        # Never press the same physical key down again before its previous keyup.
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


def generate_typing_events(
    text: str,
    *,
    wpm: float = 68.0,
    typo_prob: float = 0.015,
    rng: Optional[Any] = None,
    layout: Optional[str] = None,
    rollover: bool = True,
    thinking_pause_prob: float = 0.035,
) -> List[KeyEvent]:
    """Generate an ordered ``KeyEvent`` timeline with rollover and Shift-hold."""
    u = _as_rng(rng)
    plan = generate_typing_plan(
        text,
        wpm=wpm,
        typo_prob=typo_prob,
        rng=u,
        layout=layout,
        rollover=rollover,
        thinking_pause_prob=thinking_pause_prob,
    )
    return plan_to_typing_events(plan, rng=u)


def generate_key_press_events(
    key: str,
    *,
    rng: Optional[Any] = None,
) -> List[KeyEvent]:
    """Generate human-timed down/up ``KeyEvent`` steps for a key or chord."""
    u = _as_rng(rng)
    if key == '+':
        parts = ['+']
    elif key.endswith('++'):
        prefix = [p for p in key[:-2].split('+') if p]
        parts = [*prefix, '+']
    else:
        parts = [p for p in key.split('+') if p] or [key]

    t = max(10.0, min(45.0, math.exp(_gauss(u, math.log(20.0), 0.25))))
    events: List[KeyEvent] = []
    if len(parts) == 1:
        k = parts[0]
        median_hold = 88.0 if k in ('Enter', 'Space', ' ', 'Tab', 'Backspace', 'Escape') else 76.0
        hold = max(40.0, min(155.0, math.exp(_gauss(u, math.log(median_hold), 0.22))))
        events.append(KeyEvent(action='down', key=k, t_ms=round(t, 3)))
        events.append(KeyEvent(action='up', key=k, t_ms=round(t + hold, 3)))
        return events

    mods, main_key = parts[:-1], parts[-1]
    for mod in mods:
        events.append(KeyEvent(action='down', key=mod, t_ms=round(t, 3)))
        t += 18.0 + 30.0 * u()
    t += 10.0 + 25.0 * u()
    hold = max(40.0, min(140.0, math.exp(_gauss(u, math.log(74.0), 0.22))))
    events.append(KeyEvent(action='down', key=main_key, t_ms=round(t, 3)))
    t += hold
    events.append(KeyEvent(action='up', key=main_key, t_ms=round(t, 3)))
    for mod in reversed(mods):
        t += 14.0 + 28.0 * u()
        events.append(KeyEvent(action='up', key=mod, t_ms=round(t, 3)))
    return events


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
    """Non-periodic momentum wheel scroll ticks snapped to OS notch multiples.

    Uses randomized per-burst lengths (2-6 ticks), lognormal inter-tick
    intervals, occasional longer reading pauses (400-1400 ms), and a rare
    1-notch reverse overshoot correction on long scrolls (>= 900 px and >= 8
    notches) while preserving exact net displacement and notch alignment.
    """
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

    # Rare (~18%) 1-notch reverse overshoot correction on long scrolls.
    do_reverse_overshoot = max(abs(dx), abs(dy)) >= 900.0 and primary_notches >= 8 and u() < 0.18
    overshoot_axis_y = notches_y >= notches_x
    fwd_notches_x = notches_x + (1 if (do_reverse_overshoot and not overshoot_axis_y) else 0)
    fwd_notches_y = notches_y + (1 if (do_reverse_overshoot and overshoot_axis_y) else 0)
    fwd_primary = max(fwd_notches_x, fwd_notches_y)

    if fwd_primary <= 6:
        n_ticks = fwd_primary
    else:
        n_ticks = max(3, min(28, min(fwd_primary, int(round(fwd_primary * (0.55 + 0.35 * u()))))))

    weights = [math.sin(math.pi * (i + 0.5) / n_ticks) ** 1.3 + 0.15 for i in range(n_ticks)]
    counts_x = (
        _distribute_notches(fwd_notches_x, min(n_ticks, fwd_notches_x), weights[: min(n_ticks, fwd_notches_x)])
        if fwd_notches_x > 0
        else []
    )
    counts_y = (
        _distribute_notches(fwd_notches_y, min(n_ticks, fwd_notches_y), weights[: min(n_ticks, fwd_notches_y)])
        if fwd_notches_y > 0
        else []
    )

    steps: List[ScrollStep] = []
    current_burst_len = 2 + int(u() * 5)  # random burst length in [2, 6]
    ticks_in_burst = 0

    for i in range(n_ticks):
        sx = sign_x * counts_x[i] * notch if i < len(counts_x) else 0.0
        sy = sign_y * counts_y[i] * notch if i < len(counts_y) else 0.0
        if i > 0 and ticks_in_burst >= current_burst_len:
            if n_ticks >= 6 and u() < 0.22:
                # Occasional longer reading pause (400-1400 ms).
                dt = max(400.0, min(1400.0, math.exp(_gauss(u, math.log(680.0), 0.34)))) * scale
            else:
                # Finger-reposition pause between scroll bursts.
                dt = max(115.0, min(390.0, math.exp(_gauss(u, math.log(205.0), 0.26)))) * scale
            ticks_in_burst = 1
            current_burst_len = 2 + int(u() * 5)
        else:
            # Lognormal inter-tick cadence (14-78 ms).
            dt = max(14.0, min(78.0, math.exp(_gauss(u, math.log(30.0), 0.28)))) * scale
            ticks_in_burst += 1
        steps.append(ScrollStep(dx=sx, dy=sy, dt_ms=round(dt, 3)))

    if do_reverse_overshoot:
        corr_dt = max(180.0, min(460.0, math.exp(_gauss(u, math.log(285.0), 0.24)))) * scale
        corr_x = -sign_x * notch if not overshoot_axis_y else 0.0
        corr_y = -sign_y * notch if overshoot_axis_y else 0.0
        steps.append(ScrollStep(dx=corr_x, dy=corr_y, dt_ms=round(corr_dt, 3)))

    return steps
