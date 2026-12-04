"""Tests for the ML-resistant neuromotor cursor trajectory generator."""

from __future__ import annotations

import math
import random

from camouwolf.humanize import neuromotor, neuromotor_all, normalize
from camouwolf.neuromotor import (
    fitts_duration_ms,
    generate_idle_drift,
    generate_scroll_steps,
    generate_trajectory,
    generate_typing_plan,
    sample_click_drift,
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
    engines, seed = normalize(neuromotor_all(seed=42))
    assert seed == 42
    assert engines['mouse']['engine'] == 'myuri'
    assert {'move', 'point', 'press'} <= set(engines['mouse']['options'])
    assert 'type' in engines['keyboard']['options']
    assert 'wheel' in engines['scroll']['options']


def test_click_drift_and_idle_drift():
    rng = random.Random(55)
    for _ in range(30):
        dx, dy = sample_click_drift(rng=rng)
        assert math.hypot(dx, dy) <= 1.55
    drift = generate_idle_drift((100.3, 200.7), duration_ms=400.0, rng=random.Random(55))
    assert len(drift) >= 1
    assert all(s.x == round(s.x) and s.y == round(s.y) for s in drift)
    assert all(abs(s.x - 100.0) <= 5.0 and abs(s.y - 201.0) <= 5.0 for s in drift)


def test_short_move_snaps_to_integers():
    steps = generate_trajectory((100.2, 100.3), (100.6, 100.9), rng=random.Random(3))
    assert len(steps) == 1
    assert steps[0].x == 101.0 and steps[0].y == 101.0


def test_double_click_has_inter_click_gap_and_distinct_holds():
    from myuri.actions import validate_steps

    class DummyPage:
        pass

    eng = neuromotor()
    page = DummyPage()
    recorded = []
    eng['options']['press'](page, 'left', 2, default=None, rng=random.Random(7).random, play=recorded.extend)
    # Must be a valid myuri timeline with non-decreasing cumulative timestamps.
    validate_steps(recorded)
    downs = [s[2] for s in recorded if s[0] == 'down']
    ups = [s[2] for s in recorded if s[0] == 'up']
    assert len(downs) == 2 and len(ups) == 2
    assert 25.0 <= downs[0] <= 180.0
    gap = downs[1] - ups[0]
    assert 65.0 <= gap <= 145.0
    hold0 = ups[0] - downs[0]
    hold1 = ups[1] - downs[1]
    assert hold0 != hold1


def test_typing_plan_handles_digraphs_and_typos():
    plan = generate_typing_plan('Hello World!', wpm=70.0, typo_prob=0.5, rng=random.Random(11))
    assert any(s.is_backspace for s in plan)
    assert all(s.flight_ms >= 28.0 and s.hold_ms >= 35.0 for s in plan)


def test_scroll_steps_sum_to_total_delta():
    ticks = generate_scroll_steps(0.0, 600.0, rng=random.Random(21))
    assert len(ticks) >= 3
    assert math.isclose(sum(t.dy for t in ticks), 600.0, abs_tol=0.1)
    assert all(t.dt_ms >= 14.0 for t in ticks)


def test_neuromotor_avoids_origin_start_and_snaps_to_integers():
    class DummyPage:
        pass

    eng = neuromotor()
    page = DummyPage()
    recorded = []
    rng = random.Random(42).random

    def play(steps):
        recorded.extend(steps)

    eng['options']['move'](page, 420.4, 310.7, default=None, rng=rng, play=play)
    assert recorded
    first_x, first_y = recorded[0][1], recorded[0][2]
    assert first_x > 0 and first_y > 0
    assert all(s[1] == round(s[1]) and s[2] == round(s[2]) for s in recorded)
    assert recorded[-1][1] == 420.0 and recorded[-1][2] == 311.0
