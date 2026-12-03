"""Tests for the ML-resistant neuromotor cursor trajectory generator."""

from __future__ import annotations

import math
import random

from camouwolf.humanize import neuromotor, normalize
from camouwolf.neuromotor import (
    fitts_duration_ms,
    generate_trajectory,
    sample_click_timings,
    sample_target_point,
)


def test_trajectory_starts_near_origin_and_lands_exact():
    rng = random.Random(42)
    steps = generate_trajectory((10.0, 20.0), (510.0, 320.0), rng=rng)
    assert len(steps) >= 15
    assert steps[-1].x == 510.0 and steps[-1].y == 320.0
    assert all(s.dt_ms > 0 for s in steps)


def test_seeded_trajectory_is_deterministic():
    a = generate_trajectory((0.0, 0.0), (400.0, 250.0), rng=random.Random(1337))
    b = generate_trajectory((0.0, 0.0), (400.0, 250.0), rng=random.Random(1337))
    assert a == b


def test_path_is_nonlinear_with_variable_cadence():
    rng = random.Random(7)
    steps = generate_trajectory((0.0, 0.0), (600.0, 0.0), rng=rng)
    # Non-linear: lateral arc + tremor deviates from y == 0.
    max_lateral = max(abs(s.y) for s in steps[:-1])
    assert max_lateral > 5.0
    # Non-uniform polling intervals (not fixed sleep).
    dts = {s.dt_ms for s in steps[:-1]}
    assert len(dts) > 3


def test_fitts_law_duration_scales_with_distance():
    short = sum(fitts_duration_ms(40.0, rng=random.Random(i)) for i in range(20)) / 20
    long = sum(fitts_duration_ms(800.0, rng=random.Random(i)) for i in range(20)) / 20
    assert long > short * 1.5


def test_overshoot_occurs_when_enabled():
    # With overshoot_prob=1.0 on a long horizontal move, trajectory passes target x.
    steps = generate_trajectory((0.0, 0.0), (500.0, 0.0), rng=random.Random(9), overshoot_prob=1.0)
    assert max(s.x for s in steps) > 500.0
    assert steps[-1].x == 500.0


def test_target_point_stays_inside_box_and_avoids_exact_center():
    box = {'x': 100.0, 'y': 200.0, 'width': 80.0, 'height': 40.0}
    rng = random.Random(123)
    pts = [sample_target_point(box, rng=rng) for _ in range(50)]
    for x, y in pts:
        assert 100.0 <= x <= 180.0
        assert 200.0 <= y <= 240.0
        assert not (math.isclose(x, 140.0, abs_tol=0.5) and math.isclose(y, 220.0, abs_tol=0.5))


def test_click_timings_are_in_human_bounds():
    rng = random.Random(99)
    for _ in range(30):
        settle, hold = sample_click_timings(rng=rng)
        assert 25.0 <= settle <= 180.0
        assert 38.0 <= hold <= 190.0


def test_neuromotor_engine_normalizes_cleanly():
    engines, seed = normalize({'mouse': neuromotor(), 'seed': 42})
    assert seed == 42
    assert engines['mouse']['engine'] == 'myuri'
    assert 'move' in engines['mouse']['options']
    assert 'point' in engines['mouse']['options']
