"""ML-resistant neuromotor cursor trajectory generator.

Implements a Sigma-Lognormal kinematic model (Plamondon) combined with:
- Fitts's Law duration scaling: T = a + b * log2(D / W + 1) + noise
- Asymmetric ballistic impulse + optional corrective sub-movement (overshoot)
- Band-limited 8-12 Hz physiological hand micro-tremor
- Variable ~125 Hz (7-11 ms) USB polling cadence with OS scheduling jitter
- Truncated 2D Gaussian target landing and lognormal click dwell timing

Designed to plug directly into `camouwolf.humanize.myuri(move=..., point=..., press=...)`
via `camouwolf.humanize.neuromotor()`.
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
) -> float:
    """Human movement duration in milliseconds following Fitts's Law."""
    u = _as_rng(rng)
    if distance < 1.0:
        return max(35.0, 55.0 + _gauss(u, 0.0, 10.0))
    index_of_difficulty = math.log2(distance / max(4.0, target_width) + 1.0)
    # Empirical desktop mouse constants: ~115 ms base + ~125 ms/bit
    base = 115.0 + 125.0 * index_of_difficulty
    noisy = base * (1.0 + _gauss(u, 0.0, 0.11))
    return max(85.0, min(1450.0, noisy))


def sample_target_point(
    box: Mapping[str, float],
    rng: Optional[Any] = None,
) -> Point:
    """Sample a realistic landing point inside an element's bounding box.

    Uses a truncated 2D Gaussian slightly biased toward center, avoiding exact
    mathematical center (0.5, 0.5) and outer 15% borders.
    """
    u = _as_rng(rng)
    w = max(1.0, float(box['width']))
    h = max(1.0, float(box['height']))
    rx = max(0.15, min(0.85, _gauss(u, 0.5, 0.16)))
    ry = max(0.15, min(0.85, _gauss(u, 0.5, 0.16)))
    if abs(rx - 0.5) < 0.015 and abs(ry - 0.5) < 0.015:
        rx = min(0.85, rx + (0.04 if u() < 0.5 else -0.04))
    return (float(box['x']) + w * rx, float(box['y']) + h * ry)


def sample_click_timings(rng: Optional[Any] = None) -> Tuple[float, float]:
    """Return (pre_click_settle_ms, button_hold_ms) from lognormal human priors."""
    u = _as_rng(rng)
    settle = math.exp(_gauss(u, math.log(62.0), 0.28))
    hold = math.exp(_gauss(u, math.log(84.0), 0.24))
    return (max(25.0, min(180.0, settle)), max(38.0, min(190.0, hold)))


def generate_trajectory(
    start: Point,
    end: Point,
    *,
    target_width: float = 40.0,
    rng: Optional[Any] = None,
    overshoot_prob: float = 0.24,
    tremor_amp: float = 0.65,
) -> List[TrajectoryStep]:
    """Generate a Sigma-Lognormal + physiological tremor cursor trajectory.

    Returns a list of TrajectoryStep(x, y, dt_ms) ending exactly at `end`.
    """
    u = _as_rng(rng)
    x0, y0 = float(start[0]), float(start[1])
    x1, y1 = float(end[0]), float(end[1])
    dx, dy = x1 - x0, y1 - y0
    dist = math.hypot(dx, dy)

    if dist < 1.5:
        return [TrajectoryStep(x=x1, y=y1, dt_ms=round(8.0 + 4.0 * u(), 2))]

    duration_ms = fitts_duration_ms(dist, target_width=target_width, rng=u)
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

    # Physiological 8-12 Hz micro-tremor frequency and phase.
    tremor_freq = 8.0 + 4.0 * u()
    tremor_phase = 2.0 * math.pi * u()

    # Build variable ~125 Hz (7-11 ms) polling timestamps.
    timestamps: List[float] = []
    dts: List[float] = []
    t_ms = 0.0
    while t_ms < duration_ms:
        dt = max(5.5, min(14.5, 8.0 + _gauss(u, 0.0, 1.35)))
        t_ms += dt
        if t_ms > duration_ms:
            dt -= t_ms - duration_ms
            t_ms = duration_ms
        if dt > 0.5:
            timestamps.append(t_ms / 1000.0)
            dts.append(dt)

    if not timestamps:
        return [TrajectoryStep(x=x1, y=y1, dt_ms=8.0)]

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
    for i, (t, dt) in enumerate(zip(timestamps, dts)):
        if i == n - 1:
            steps.append(TrajectoryStep(x=x1, y=y1, dt_ms=round(dt, 2)))
            break

        along = (dist + overshoot_px) * s1[i] - overshoot_px * s2[i]
        # Smooth asymmetric lateral curve peaking slightly before midpoint.
        p_norm = s1[i]
        lateral_arc = arc_amp * math.sin(math.pi * (p_norm ** 0.85))

        # 8-12 Hz hand tremor, attenuated during peak ballistic velocity.
        speed_ratio = v1_vals[i] / v1_max if v1_max > 0 else 0.0
        tremor_env = (1.0 - 0.65 * speed_ratio) * math.sin(math.pi * p_norm)
        tremor = tremor_amp * tremor_env * math.sin(2.0 * math.pi * tremor_freq * t + tremor_phase)

        x = x0 + ux * along + px * (lateral_arc + tremor)
        y = y0 + uy * along + py * (lateral_arc + tremor)
        steps.append(TrajectoryStep(x=round(x, 2), y=round(y, 2), dt_ms=round(dt, 2)))

    return steps
