"""Tests for the ML-resistant neuromotor cursor trajectory generator."""

from __future__ import annotations

import math
import random

from crimson.humanize import neuromotor, neuromotor_all, neuromotor_keyboard, normalize
from crimson.neuromotor import (
    fitts_duration_ms,
    generate_idle_drift,
    generate_scroll_steps,
    generate_trajectory,
    generate_typing_plan,
    resolve_keyboard_layout,
    sample_click_drift,
    sample_click_timings,
    sample_edge_entry_position,
    sample_frame_cadence_ms,
    sample_rest_position,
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
    for _ in range(100):
        settle, hold = sample_click_timings(rng=rng)
        assert 35.0 <= settle <= 115.0
        assert 42.0 <= hold <= 175.0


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


def test_vsync_frame_cadence_has_sub_ms_monotonic_jitter():
    rng = random.Random(2026).random
    phase = 0.0
    samples = []
    for _ in range(80):
        dt, phase = sample_frame_cadence_ms(rng, phase_state=phase)
        assert 6.0 <= dt <= 17.2
        samples.append(dt)
    assert len(set(samples)) > 40
    # Sub-millisecond fractional variance rather than integer-only steps.
    assert any(round(dt, 2) != round(dt, 3) for dt in samples)


def test_single_click_settle_and_zero_to_one_pixel_micro_stabilization():
    from myuri.actions import validate_steps

    class ViewportPage:
        viewport_size = {'width': 1440, 'height': 900}

    rng = random.Random(314).random
    for _ in range(40):
        rx, ry = sample_rest_position((1440, 900), rng=rng)
        assert 16.0 <= rx <= 1440.0 and 16.0 <= ry <= 900.0

    eng = neuromotor()
    page = ViewportPage()
    moves = []
    eng['options']['move'](page, 300.0, 220.0, default=None, rng=rng, play=moves.extend)
    validate_steps(moves)
    assert moves[-1][1] == 300.0 and moves[-1][2] == 220.0

    cur_x, cur_y = 300.0, 220.0
    for seed in range(25):
        press_steps = []
        eng['options']['press'](
            page, 'left', 1, default=None, rng=random.Random(seed).random, play=press_steps.extend
        )
        validate_steps(press_steps)
        down_step = next(s for s in press_steps if s[0] == 'down')
        # Settle dwell before mousedown is strictly in [35, 115] ms (never 0 ms).
        assert 35.0 <= down_step[2] <= 115.0
        hold_moves = [s for s in press_steps if s[0] == 'move']
        assert len(hold_moves) <= 1
        if hold_moves:
            _, mx, my, _ = hold_moves[0]
            assert abs(mx - cur_x) + abs(my - cur_y) <= 1.0
            cur_x, cur_y = mx, my


def test_neuromotor_keyboard_handles_unicode_and_newlines():
    from myuri.actions import validate_steps

    eng = neuromotor_keyboard(wpm=80.0, typo_prob=0.0)
    recorded = []
    eng['options']['type'](None, 'Aé\n\t', default=None, rng=random.Random(5).random, play=recorded.extend)
    validate_steps(recorded)
    assert ('text', 'é') in [(s[0], s[1]) for s in recorded]
    assert ('key', 'Enter', 'down') in [(s[0], s[1], s[2]) for s in recorded]
    assert ('key', 'Tab', 'down') in [(s[0], s[1], s[2]) for s in recorded]
    keys = [(s[0], s[1], s[2]) for s in recorded if s[0] == 'key']
    assert keys.index(('key', 'Shift', 'down')) < keys.index(('key', 'A', 'down'))
    assert keys.index(('key', 'A', 'down')) < keys.index(('key', 'A', 'up'))
    assert keys.index(('key', 'A', 'up')) < keys.index(('key', 'Shift', 'up'))


def test_trajectory_viewport_clamping_and_os_notch_scroll():
    for start, end, seed in [((5.0, 5.0), (2.0, 2.0), 9), ((10.0, 10.0), (799.0, 2.0), 13)]:
        steps = generate_trajectory(
            start, end, rng=random.Random(seed), overshoot_prob=1.0, viewport=(800.0, 600.0)
        )
        for s in steps:
            assert 0.0 <= s.x < 800.0
            assert 0.0 <= s.y < 600.0

    for os_name, notch in [('windows', 100), ('linux', 120), ('macos', 40)]:
        ticks = generate_scroll_steps(0.0, 600.0, rng=random.Random(21), os=os_name)
        assert len(ticks) >= 3
        for tick in ticks:
            assert tick.dx == 0.0
            assert tick.dy > 0 and tick.dy % notch == 0
        assert sum(t.dy for t in ticks) == 600.0


def test_tall_element_vertical_target_spread_scales_with_height():
    # On a tall 200x160 button/card, sigma_y = min(160 * 0.18, 14) = 14px;
    # clicks must spread well beyond +/-4px of vertical center while respecting 15% safe padding.
    tall_box = {'x': 50.0, 'y': 100.0, 'width': 200.0, 'height': 160.0}
    center_y = 180.0
    rng = random.Random(2026)
    pts = [sample_target_point(tall_box, rng=rng) for _ in range(120)]
    dys = [y - center_y for _, y in pts]
    for x, y in pts:
        assert 50.0 + 30.0 <= x <= 250.0 - 30.0
        assert 100.0 + 24.0 <= y <= 260.0 - 24.0
    outside_4px = sum(1 for dy in dys if abs(dy) > 4.0)
    assert outside_4px > 75
    assert max(abs(dy) for dy in dys) > 15.0


def test_polling_jitter_is_non_constant_and_not_robotic_16_7ms():
    steps = generate_trajectory((20.0, 40.0), (680.0, 390.0), rng=random.Random(77))
    dts = [s.dt_ms for s in steps[:-1]]
    assert len(dts) >= 15
    assert len(set(dts)) > len(dts) * 0.6
    # Must not cluster robotically at constant 16.7ms
    mean_dt = sum(dts) / len(dts)
    var_dt = sum((d - mean_dt) ** 2 for d in dts) / len(dts)
    assert math.sqrt(var_dt) > 0.75
    assert not all(abs(d - 16.7) < 0.25 for d in dts)


def test_micro_drift_fires_during_long_settle_when_tremor_positive():
    from crimson.humanize import _ACTIVE_HUMAN_CONFIG
    from myuri.actions import validate_steps

    class DummyPage:
        viewport_size = {'width': 1280, 'height': 720}

    eng = neuromotor(tremor_amp=0.8)
    page = DummyPage()
    eng['options']['move'](page, 400.0, 300.0, default=None, rng=random.Random(1).random, play=lambda _: None)

    # Long settle (>120ms) with tremor_amp > 0 emits idle micro-drift moves before mousedown.
    token = _ACTIVE_HUMAN_CONFIG.set({'settle_ms': 280.0})
    try:
        steps_long = []
        eng['options']['press'](page, 'left', 1, default=None, rng=random.Random(42).random, play=steps_long.extend)
    finally:
        _ACTIVE_HUMAN_CONFIG.reset(token)
    validate_steps(steps_long)
    down_idx = next(i for i, s in enumerate(steps_long) if s[0] == 'down')
    pre_down_moves = [s for s in steps_long[:down_idx] if s[0] == 'move']
    assert len(pre_down_moves) >= 1
    assert steps_long[down_idx][2] == 280.0

    # Disabled via micro_drift=False or tremor_amp=0 emits zero pre-down moves.
    for cfg in ({'settle_ms': 280.0, 'micro_drift': False}, {'settle_ms': 280.0, 'tremor_amp': 0.0}):
        token = _ACTIVE_HUMAN_CONFIG.set(cfg)
        try:
            steps_off = []
            eng['options']['press'](page, 'left', 1, default=None, rng=random.Random(42).random, play=steps_off.extend)
        finally:
            _ACTIVE_HUMAN_CONFIG.reset(token)
        down_i = next(i for i, s in enumerate(steps_off) if s[0] == 'down')
        assert [s for s in steps_off[:down_i] if s[0] == 'move'] == []


def test_edge_entry_starts_from_viewport_edge_without_origin_jump():
    # CloakBrowser #660: fresh page enters from a viewport edge, never (0, 0).
    rng = random.Random(660)
    for _ in range(60):
        x, y = sample_edge_entry_position((1280.0, 720.0), rng=rng)
        assert x >= 1.0 and y >= 1.0
        on_edge = y <= 3.0 or x <= 3.0 or x >= 1276.0
        assert on_edge

    class ViewportPage:
        viewport_size = {'width': 1280, 'height': 720}

    eng = neuromotor(edge_entry=True)
    recorded = []
    eng['options']['move'](
        ViewportPage(), 640.0, 360.0, default=None, rng=random.Random(10).random, play=recorded.extend
    )
    assert len(recorded) >= 10
    fx, fy = recorded[0][1], recorded[0][2]
    assert fx > 0 and fy > 0
    # First trajectory step originates near a viewport edge, not teleporting to center.
    assert fy < 60.0 or fx < 60.0 or fx > 1220.0


def test_keyboard_layout_parameterizes_qwertz_and_azerty_neighbors():
    # CloakBrowser #661: layout/locale maps QWERTZ (de-DE) and AZERTY (fr-FR) neighbors.
    assert resolve_keyboard_layout('de-DE') == 'qwertz'
    assert resolve_keyboard_layout('fr-FR') == 'azerty'
    assert resolve_keyboard_layout('en-US') == 'qwerty'

    qwertz_plan = generate_typing_plan('yyyyyy', wpm=70.0, typo_prob=1.0, rng=random.Random(1), layout='de-DE')
    typos = [s.char for i, s in enumerate(qwertz_plan) if i + 1 < len(qwertz_plan) and qwertz_plan[i + 1].is_backspace]
    assert typos and all(ch in 'asx' for ch in typos)

    azerty_plan = generate_typing_plan('aaaaaa', wpm=70.0, typo_prob=1.0, rng=random.Random(2), layout='fr-FR')
    az_typos = [s.char for i, s in enumerate(azerty_plan) if i + 1 < len(azerty_plan) and azerty_plan[i + 1].is_backspace]
    assert az_typos and all(ch in 'zq' for ch in az_typos)



