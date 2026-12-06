"""Tests for the ML-resistant neuromotor cursor, keyboard, and scroll engine."""

from __future__ import annotations

import asyncio
import math
import random

import pytest

import crimson
from crimson import (
    async_human_idle,
    async_human_paste_or_type,
    async_human_read_scroll,
    human_idle,
    human_paste_or_type,
    human_read_scroll,
)
from crimson.humanize import (
    _ACTIVE_HUMAN_CONFIG,
    _consume_pending_click_count,
    neuromotor,
    neuromotor_all,
    neuromotor_keyboard,
    normalize,
)
from crimson.neuromotor import (
    directional_target_width,
    fitts_duration_ms,
    generate_idle_drift,
    generate_key_press_events,
    generate_scroll_steps,
    generate_trajectory,
    generate_typing_events,
    generate_typing_plan,
    minimum_jerk,
    resolve_keyboard_layout,
    sample_click_drift,
    sample_click_timings,
    sample_drag_timings,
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


def test_directional_target_width_and_minimum_jerk_submovements():
    box = {'x': 400.0, 'y': 300.0, 'width': 220.0, 'height': 18.0}
    assert math.isclose(directional_target_width(box, 1.0, 0.0), 220.0, rel_tol=1e-6)
    assert math.isclose(directional_target_width(box, 0.0, 1.0), 18.0, rel_tol=1e-6)
    diag_w = directional_target_width(box, 1.0, 1.0)
    assert 18.0 < diag_w < 30.0
    assert directional_target_width({'width': 2.0, 'height': 2.0}, 1.0, 0.0) == 4.0

    # Flash & Hogan minimum-jerk boundary & monotonicity properties.
    assert minimum_jerk(-0.2) == 0.0
    assert minimum_jerk(0.0) == 0.0
    assert math.isclose(minimum_jerk(0.5), 0.5, abs_tol=1e-9)
    assert minimum_jerk(1.0) == 1.0
    assert minimum_jerk(1.5) == 1.0
    samples = [minimum_jerk(i / 20.0) for i in range(21)]
    assert all(samples[i] <= samples[i + 1] for i in range(20))

    # Approaching a wide thin button vertically takes longer than horizontally over equal 300px distance.
    horiz_ms = []
    vert_ms = []
    for seed in range(40):
        h_steps = generate_trajectory(
            (210.0, 309.0), (510.0, 309.0), target_box=box, overshoot_prob=0.0, rng=random.Random(seed)
        )
        v_steps = generate_trajectory(
            (510.0, 9.0), (510.0, 309.0), target_box=box, overshoot_prob=0.0, rng=random.Random(seed)
        )
        horiz_ms.append(sum(s.dt_ms for s in h_steps))
        vert_ms.append(sum(s.dt_ms for s in v_steps))
    assert sum(vert_ms) / len(vert_ms) > (sum(horiz_ms) / len(horiz_ms)) * 1.25


def test_overshoot_occurs_when_enabled():
    # With overshoot_prob=1.0 on a long horizontal move, trajectory passes target x and homes back.
    for seed in (9, 17, 42, 99):
        steps = generate_trajectory((0.0, 0.0), (500.0, 0.0), rng=random.Random(seed), overshoot_prob=1.0)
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
    settles = []
    for _ in range(200):
        settle, hold = sample_click_timings(rng=rng)
        assert 35.0 <= settle <= 175.0
        assert 42.0 <= hold <= 175.0
        settles.append(settle)
    # Deliberate visual-confirmation settles (>= 90 ms) are naturally reachable for pre-click micro-drift.
    assert any(s >= 90.0 for s in settles)
    assert any(s < 90.0 for s in settles)


def test_neuromotor_engine_normalizes_cleanly():
    engines, seed = normalize(neuromotor_all(seed=42))
    assert seed == 42
    assert engines['mouse']['engine'] == 'myuri'
    assert {'move', 'point', 'press'} <= set(engines['mouse']['options'])
    assert {'type', 'key'} <= set(engines['keyboard']['options'])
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
    # Short drift window (< 120 ms) adapts step cadence so pre-click micro-drift produces steps.
    short_drift = generate_idle_drift((100.0, 200.0), duration_ms=50.0, amplitude=1.2, rng=random.Random(55))
    assert len(short_drift) >= 1
    assert sum(s.dt_ms for s in short_drift) <= 50.01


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
    assert 35.0 <= downs[0] <= 175.0
    gap = downs[1] - ups[0]
    assert 65.0 <= gap <= 145.0
    hold0 = ups[0] - downs[0]
    hold1 = ups[1] - downs[1]
    assert hold0 != hold1


def test_parity_fixes_last_pos_after_play_and_pending_click_cleanup_in_finally():
    class DummyPage:
        viewport_size = {'width': 1280, 'height': 720}

    eng = neuromotor()
    page = DummyPage()

    # Initial move succeeds and establishes cursor at (200, 150).
    eng['options']['move'](page, 200.0, 150.0, default=None, rng=random.Random(1).random, play=lambda _s: None)

    # Sync: if play() raises during move, last_pos MUST NOT be updated to the failed target (900, 500).
    def failing_play(_steps):
        raise RuntimeError('move aborted')

    with pytest.raises(RuntimeError, match='move aborted'):
        eng['options']['move'](page, 900.0, 500.0, default=None, rng=random.Random(2).random, play=failing_play)

    next_moves = []
    eng['options']['move'](page, 260.0, 180.0, default=None, rng=random.Random(3).random, play=next_moves.extend)
    # First move starts near (200, 150), NOT near failed (900, 500).
    assert math.hypot(next_moves[0][1] - 200.0, next_moves[0][2] - 150.0) < 80.0

    # Sync: if play() raises during double-click press, pending click counts MUST be cleared in finally.
    with pytest.raises(RuntimeError, match='move aborted'):
        eng['options']['press'](page, 'left', 2, default=None, rng=random.Random(4).random, play=failing_play)
    assert _consume_pending_click_count(page) is None

    # Async: pending click counts stay queued UNTIL awaited play runs, and clear in finally on error.
    async def run_async_checks():
        seen_counts = []

        async def async_ok_play(_steps):
            seen_counts.append(_consume_pending_click_count(page))
            seen_counts.append(_consume_pending_click_count(page))

        await eng['options']['press'](
            page, 'left', 2, default=None, rng=random.Random(5).random, play=async_ok_play
        )
        assert seen_counts == [1, 2]
        assert _consume_pending_click_count(page) is None

        async def async_fail_play(_steps):
            assert _consume_pending_click_count(page) == 1
            raise RuntimeError('async press failed')

        with pytest.raises(RuntimeError, match='async press failed'):
            await eng['options']['press'](
                page, 'left', 2, default=None, rng=random.Random(6).random, play=async_fail_play
            )
        assert _consume_pending_click_count(page) is None

        async def async_fail_move(_steps):
            raise RuntimeError('async move failed')

        with pytest.raises(RuntimeError, match='async move failed'):
            await eng['options']['move'](
                page, 1100.0, 600.0, default=None, rng=random.Random(7).random, play=async_fail_move
            )
        recorded = []
        await eng['options']['move'](
            page, 310.0, 210.0, default=None, rng=random.Random(8).random, play=lambda s: _async_collect(recorded, s)
        )
        assert math.hypot(recorded[0][1] - 260.0, recorded[0][2] - 180.0) < 80.0

    async def _async_collect(buf, steps):
        buf.extend(steps)

    asyncio.run(run_async_checks())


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


def test_single_click_settle_micro_drift_and_hold_stabilization():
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

    pre_drift_clicks = 0
    cur_x, cur_y = 300.0, 220.0
    for seed in range(30):
        press_steps = []
        eng['options']['press'](
            page, 'left', 1, default=None, rng=random.Random(seed).random, play=press_steps.extend
        )
        validate_steps(press_steps)
        down_idx = next(i for i, s in enumerate(press_steps) if s[0] == 'down')
        up_idx = next(i for i, s in enumerate(press_steps) if s[0] == 'up')
        down_t = press_steps[down_idx][2]
        assert 35.0 <= down_t <= 175.0

        pre_down_moves = [s for s in press_steps[:down_idx] if s[0] == 'move']
        if pre_down_moves:
            pre_drift_clicks += 1
            # Quiet stillness window >= 48 ms before mousedown.
            assert down_t - pre_down_moves[-1][3] >= 48.0 - 1e-6
            cur_x, cur_y = pre_down_moves[-1][1], pre_down_moves[-1][2]

        hold_moves = [s for s in press_steps[down_idx + 1 : up_idx] if s[0] == 'move']
        assert len(hold_moves) <= 1
        if hold_moves:
            _, mx, my, _ = hold_moves[0]
            assert abs(mx - cur_x) + abs(my - cur_y) <= 1.0
            cur_x, cur_y = mx, my

    # Pre-click micro-drift is no longer dead code under default click timings!
    assert pre_drift_clicks >= 3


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


def test_n_key_rollover_negative_ikd_and_wpm_threshold():
    from myuri.actions import validate_steps

    # Alternating-hand rich text at 78 WPM produces 15-35% negative IKD overlaps.
    sample_text = 'the world of typing rhythms and hand alternations ' * 6
    events = generate_typing_events(
        sample_text, wpm=78.0, typo_prob=0.0, rollover=True, thinking_pause_prob=0.0, rng=random.Random(42)
    )
    # Validate compatible with myuri timeline.
    validate_steps([('text', e.key, e.t_ms) if e.action == 'text' else ('key', e.key, e.action, e.t_ms) for e in events])

    # Pair each keydown with its matching keyup (ignoring Shift) and compute IKD = next_down - prev_up.
    downs = []
    pending_up: dict[str, list[float]] = {}
    for ev in events:
        if ev.key == 'Shift' or ev.action == 'text':
            continue
        if ev.action == 'down':
            downs.append([ev.key, ev.t_ms, None])
            pending_up.setdefault(ev.key, []).append(len(downs) - 1)
        elif ev.action == 'up':
            idx = pending_up[ev.key].pop(0)
            downs[idx][2] = ev.t_ms

    left = set('qwertasdfgzxcvb12345')
    right = set('yuiophjklnm67890')
    alt_total = 0
    neg_ikd = 0
    for i in range(1, len(downs)):
        pk, pd, pu = downs[i - 1]
        ck, cd, _cu = downs[i]
        assert cd > pd  # Keydown order strictly preserved.
        if (pk in left and ck in right) or (pk in right and ck in left):
            alt_total += 1
            ikd = cd - pu
            if ikd < 0:
                neg_ikd += 1
                assert -35.5 <= ikd <= -9.5
                assert cd - pd >= 13.9
    rate = neg_ikd / alt_total
    assert 0.15 <= rate <= 0.35

    # Alternating-triplet stress test ("thththth"): same physical key never double-downs before keyup.
    triplet_events = generate_typing_events(
        'thththththththth', wpm=95.0, typo_prob=0.0, rollover=True, thinking_pause_prob=0.0, rng=random.Random(7)
    )
    active_keys: set[str] = set()
    for ev in triplet_events:
        if ev.action == 'down':
            assert ev.key not in active_keys
            active_keys.add(ev.key)
        elif ev.action == 'up':
            assert ev.key in active_keys
            active_keys.remove(ev.key)
    assert active_keys == set()

    # Below 45 WPM or rollover=False -> zero negative IKD.
    for kw in ({'wpm': 38.0, 'rollover': True}, {'wpm': 80.0, 'rollover': False}):
        ev_off = generate_typing_events(
            sample_text[:120], typo_prob=0.0, thinking_pause_prob=0.0, rng=random.Random(42), **kw
        )
        last_up = -1.0
        for ev in ev_off:
            if ev.key == 'Shift':
                continue
            if ev.action == 'down':
                assert ev.t_ms >= last_up - 1e-6
            elif ev.action == 'up':
                last_up = max(last_up, ev.t_ms)


def test_continuous_shift_hold_across_consecutive_shifted_runs():
    from myuri.actions import validate_steps

    for text, expected_shift_presses in [('USA', 1), ('API_KEY', 1), ('!? ', 1), ('Hello World', 2)]:
        events = generate_typing_events(text, wpm=72.0, typo_prob=0.0, rng=random.Random(19))
        validate_steps([('text', e.key, e.t_ms) if e.action == 'text' else ('key', e.key, e.action, e.t_ms) for e in events])
        shift_downs = [e for e in events if e.key == 'Shift' and e.action == 'down']
        shift_ups = [e for e in events if e.key == 'Shift' and e.action == 'up']
        assert len(shift_downs) == expected_shift_presses
        assert len(shift_ups) == expected_shift_presses

    # For "!? ", Shift must release strictly before Space is pressed.
    sym_events = generate_typing_events('!? ', wpm=72.0, typo_prob=0.0, rng=random.Random(19))
    shift_up_t = next(e.t_ms for e in sym_events if e.key == 'Shift' and e.action == 'up')
    space_down_t = next(e.t_ms for e in sym_events if e.key == ' ' and e.action == 'down')
    assert shift_up_t < space_down_t


def test_digraph_biomechanics_same_finger_double_common_and_row_jump():
    def mean_second_flight(pairs: list[str]) -> float:
        vals = []
        for s in range(120):
            rng = random.Random(1000 + s)
            for pair in pairs:
                plan = generate_typing_plan(
                    pair, wpm=70.0, typo_prob=0.0, rollover=False, thinking_pause_prob=0.0, rng=rng
                )
                vals.append(plan[1].flight_ms)
        return sum(vals) / len(vals)

    same_finger = mean_second_flight(['ed', 'de', 'ju', 'ik', 'fr'])
    common_digraph = mean_second_flight(['th', 'he', 'in', 'an', 'on'])
    double_letter = mean_second_flight(['tt', 'ee', 'ss', 'll'])
    same_hand_diff_finger = mean_second_flight(['as', 'df', 'kl', 'ew'])
    row_jump = mean_second_flight(['f5', 'j7', 'k8', 'd3'])
    same_row = mean_second_flight(['fj', 'jf', 'kd', 'dk'])

    assert same_finger > common_digraph * 1.45
    assert double_letter < same_hand_diff_finger * 0.85
    assert row_jump > same_row * 1.25


def test_cognitive_pauses_delimiter_pauses_and_ar1_tempo_drift():
    # Punctuation / delimiter / newline pauses elevate subsequent flight time and flag is_pause.
    plain_flights = []
    delim_flights = []
    for seed in range(40):
        p = generate_typing_plan(
            'hello. world, test@example\nnext',
            wpm=70.0,
            typo_prob=0.0,
            rollover=False,
            thinking_pause_prob=0.0,
            rng=random.Random(seed),
        )
        for i in range(1, len(p)):
            if p[i - 1].char in '.,@\n':
                delim_flights.append(p[i].flight_ms)
                assert p[i].is_pause is True
            elif p[i - 1].char.isalpha() and p[i].char.isalpha():
                plain_flights.append(p[i].flight_ms)
    assert (sum(delim_flights) / len(delim_flights)) - (sum(plain_flights) / len(plain_flights)) > 140.0

    # Word-boundary thinking pauses fire when thinking_pause_prob > 0.
    words = 'alpha beta gamma delta epsilon zeta eta theta iota kappa ' * 5
    p_think = generate_typing_plan(words, wpm=70.0, typo_prob=0.0, thinking_pause_prob=0.18, rng=random.Random(77))
    thinking_pauses = [p_think[i].flight_ms for i in range(1, len(p_think)) if p_think[i - 1].char == ' ' and p_think[i].is_pause]
    assert len(thinking_pauses) >= 3
    assert all(ms >= 250.0 for ms in thinking_pauses)

    # AR(1) tempo drift produces positive lag-1 autocorrelation across a long uniform sequence.
    long_seq = 'fj' * 160
    p_drift = generate_typing_plan(
        long_seq, wpm=70.0, typo_prob=0.0, rollover=False, thinking_pause_prob=0.0, rng=random.Random(2026)
    )
    xs = [math.log(st.flight_ms) for st in p_drift[2:]]
    mean_x = sum(xs) / len(xs)
    num = sum((xs[i] - mean_x) * (xs[i - 1] - mean_x) for i in range(1, len(xs)))
    den = sum((x - mean_x) ** 2 for x in xs)
    assert num / den > 0.15


def test_delayed_typos_and_transpositions_reconstruct_exact_text():
    def replay_events(events):
        buf = []
        shift_depth = 0
        for ev in events:
            if ev.key == 'Shift':
                shift_depth += 1 if ev.action == 'down' else -1
                assert shift_depth in (0, 1)
                continue
            if ev.action == 'text':
                buf.append(ev.key)
            elif ev.action == 'down':
                if ev.key == 'Backspace':
                    if buf:
                        buf.pop()
                elif ev.key == 'Enter':
                    buf.append('\n')
                elif ev.key == 'Tab':
                    buf.append('\t')
                else:
                    buf.append(ev.key)
        assert shift_depth == 0
        return ''.join(buf)

    seen_single_bs = False
    seen_multi_bs = False
    seen_transposition = False

    corpus = [
        'the quick brown fox jumps over the lazy dog',
        'Hello World! API_KEY=42, test@example.com\nNext\tLine',
        'USA café 2026: behavioral biometrics & timing!',
    ]
    for seed in range(25):
        for text in corpus:
            plan = generate_typing_plan(text, wpm=74.0, typo_prob=0.16, rng=random.Random(seed))
            events = generate_typing_events(text, wpm=74.0, typo_prob=0.16, rng=random.Random(seed))
            assert replay_events(events) == text

            # Inspect Backspace runs to verify all 3 typo classes occur.
            i = 0
            while i < len(plan):
                if plan[i].is_backspace:
                    j = i
                    while j < len(plan) and plan[j].is_backspace:
                        j += 1
                    run_len = j - i
                    if run_len == 1:
                        seen_single_bs = True
                    elif run_len >= 2:
                        seen_multi_bs = True
                        if run_len == 2 and i >= 2 and j + 1 < len(plan):
                            wrong_pair = plan[i - 2].char + plan[i - 1].char
                            fixed_pair = plan[j].char + plan[j + 1].char
                            if wrong_pair == fixed_pair[::-1] and wrong_pair[0] != wrong_pair[1]:
                                seen_transposition = True
                    i = j
                else:
                    i += 1

    assert seen_single_bs
    assert seen_multi_bs
    assert seen_transposition


def test_neuromotor_keyboard_key_part_handles_single_keys_and_chords():
    from myuri.actions import validate_steps

    eng = neuromotor_keyboard()
    assert 'key' in eng['options']

    for key in ('Enter', 'Tab', 'Escape', '+'):
        rec = []
        eng['options']['key'](None, key, default=None, rng=random.Random(12).random, play=rec.extend)
        validate_steps(rec)
        assert len(rec) == 2
        assert rec[0][:3] == ('key', key, 'down')
        assert rec[1][:3] == ('key', key, 'up')
        hold = rec[1][3] - rec[0][3]
        assert 40.0 <= hold <= 155.0

    for chord, expected_downs, expected_ups in [
        ('Control+a', ['Control', 'a'], ['a', 'Control']),
        ('Meta+Shift+z', ['Meta', 'Shift', 'z'], ['z', 'Shift', 'Meta']),
        ('Control++', ['Control', '+'], ['+', 'Control']),
    ]:
        ev = generate_key_press_events(chord, rng=random.Random(33))
        rec = []
        eng['options']['key'](None, chord, default=None, rng=random.Random(33).random, play=rec.extend)
        validate_steps(rec)
        assert [e.key for e in ev if e.action == 'down'] == expected_downs
        assert [e.key for e in ev if e.action == 'up'] == expected_ups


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


def test_non_periodic_scroll_bursts_reading_pauses_and_reverse_overshoot():
    burst_lengths: set[int] = set()
    saw_reading_pause = False
    saw_reverse_overshoot = False

    for seed in range(35):
        ticks = generate_scroll_steps(0.0, 2400.0, rng=random.Random(seed), os='windows')
        assert math.isclose(sum(t.dy for t in ticks), 2400.0, abs_tol=1e-6)
        assert all(t.dy != 0.0 and t.dy % 100 == 0 for t in ticks)

        if any(t.dy < 0 for t in ticks):
            saw_reverse_overshoot = True
            # Reverse overshoot correction is a single -1 notch final tick.
            assert ticks[-1].dy == -100.0
            assert all(t.dy > 0 for t in ticks[:-1])

        forward_ticks = ticks[:-1] if ticks[-1].dy < 0 else ticks
        run = 0
        for idx, t in enumerate(forward_ticks):
            if idx > 0 and t.dt_ms >= 115.0:
                burst_lengths.add(run)
                if t.dt_ms >= 400.0:
                    saw_reading_pause = True
                run = 1
            else:
                run += 1

    # Burst lengths span [2, 6] instead of a constant periodic modulo!
    assert len(burst_lengths) >= 4
    assert min(burst_lengths) >= 2 and max(burst_lengths) <= 6
    assert saw_reading_pause
    assert saw_reverse_overshoot


def test_drag_timings_bounds_and_tension_slowdown():
    rng = random.Random(2026)
    for _ in range(100):
        dt = sample_drag_timings(rng=rng)
        assert 38.0 <= dt.pre_down_ms <= 145.0
        assert 48.0 <= dt.pre_up_ms <= 175.0
        assert 1.22 <= dt.duration_scale <= 1.38
        assert 0.02 <= dt.overshoot_prob <= 0.04

    # Under drag tension (~1.3x duration_scale, <= 0.04 overshoot_prob), trajectories are slower
    # and overshoot dramatically less often than free reaches.
    free_durs = []
    drag_durs = []
    drag_overshoots = 0
    for seed in range(60):
        free_steps = generate_trajectory((50.0, 200.0), (550.0, 200.0), rng=random.Random(seed))
        dt = sample_drag_timings(rng=random.Random(seed))
        drag_steps = generate_trajectory(
            (50.0, 200.0),
            (550.0, 200.0),
            duration_scale=dt.duration_scale,
            overshoot_prob=dt.overshoot_prob,
            rng=random.Random(seed),
        )
        free_durs.append(sum(s.dt_ms for s in free_steps))
        drag_durs.append(sum(s.dt_ms for s in drag_steps))
        if max(s.x for s in drag_steps) > 553.0:
            drag_overshoots += 1
    assert sum(drag_durs) / len(drag_durs) > (sum(free_durs) / len(free_durs)) * 1.18
    assert drag_overshoots <= 6


def test_drag_to_flow_scopes_tension_duration_scale_and_low_overshoot(monkeypatch):
    from crimson import _humanize_playwright as hp
    from crimson.humanize import current_human_config, myuri
    from myuri.page_functions import SCROLL_PLAN_JS

    seen_move_cfgs: list[dict] = []
    sleeps: list[float] = []

    def capture_move(page, x, y, *, default, rng, play):
        seen_move_cfgs.append(dict(current_human_config() or {}))
        return play([('move', x, y, 1)])

    monkeypatch.setattr(hp._Host, 'now', lambda _h: sum(sleeps))
    monkeypatch.setattr(hp._Host, 'sleep', lambda _h, ms: sleeps.append(ms))

    boxes = {
        '#s': {'x': 100.0, 'y': 100.0, 'width': 80.0, 'height': 40.0},
        '#d': {'x': 500.0, 'y': 300.0, 'width': 90.0, 'height': 50.0},
    }

    class DragLoc:
        def __init__(self, page, sel):
            self._page, self.selector = page, sel

        @property
        def page(self):
            return self._page

        @property
        def first(self):
            return self

        def drag_to(self, target, *, force=None, no_wait_after=None, timeout=None, trial=None,
                    source_position=None, target_position=None, steps=None):
            return None

        def evaluate(self, expr, arg=None, *, timeout=None):
            if expr == hp._FRAME_ORIGIN:
                return None
            if expr == SCROLL_PLAN_JS:
                b = boxes[self.selector]
                return {'inView': True, 'deltaY': 0, 'hoverX': 500, 'hoverY': 350, 'isPage': True, 'region': b, 'box': b, 'borders': [0, 0]}
            return None

    class DragPage:
        def __init__(self):
            self._impl_obj = type('I', (), {'_timeout_settings': type('T', (), {'timeout': lambda _: 5000})()})()
            self.main_frame = type('F', (), {'page': self, 'locator': lambda _s, sel: DragLoc(self, sel)})()
            self.mouse = type('M', (), {
                'move': lambda _s, *a, **kw: None,
                'down': lambda _s, **kw: None,
                'up': lambda _s, **kw: None,
                'wheel': lambda _s, *a: None,
                'click': lambda _s, *a, **kw: None,
                'dblclick': lambda _s, *a, **kw: None,
            })()
            self.keyboard = type('K', (), {
                'down': lambda _s, k: None,
                'up': lambda _s, k: None,
                'insert_text': lambda _s, t: None,
                'type': lambda _s, t, **kw: None,
                'press': lambda _s, k, **kw: None,
            })()

        def locator(self, sel):
            return DragLoc(self, sel)

        def evaluate(self, expr, arg=None):
            return [1000, 700]

    page = DragPage()
    ctx = type('C', (), {'pages': [page], 'on': lambda _s, *a: None})()
    hp.attach(ctx, {'mouse': myuri(move=capture_move), 'seed': 17}, 'linux', is_async=False)
    page.locator('#s').drag_to(page.locator('#d'))

    assert len(seen_move_cfgs) == 2
    # Approach to source has default config; button-held drag move has ~1.3x duration_scale & <= 0.04 overshoot_prob.
    assert 'duration_scale' not in seen_move_cfgs[0]
    assert 1.22 <= seen_move_cfgs[1]['duration_scale'] <= 1.38
    assert 0.02 <= seen_move_cfgs[1]['overshoot_prob'] <= 0.04
    # Pre-down and pre-up lognormal settle pauses are in [38, 145] and [48, 175].
    assert any(38.0 <= ms <= 145.0 for ms in sleeps)
    assert any(48.0 <= ms <= 175.0 for ms in sleeps)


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
    from myuri.actions import validate_steps

    class DummyPage:
        viewport_size = {'width': 1280, 'height': 720}

    eng = neuromotor(tremor_amp=0.8)
    page = DummyPage()
    eng['options']['move'](page, 400.0, 300.0, default=None, rng=random.Random(1).random, play=lambda _: None)

    # Long settle (> 90 ms) with tremor_amp > 0 emits idle micro-drift moves before mousedown.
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
    assert 280.0 - pre_down_moves[-1][3] >= 48.0 - 1e-6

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


def test_human_idle_read_scroll_and_paste_or_type_sync_and_async():
    # Top-level exports are present.
    for name in (
        'human_idle',
        'async_human_idle',
        'human_read_scroll',
        'async_human_read_scroll',
        'human_paste_or_type',
        'async_human_paste_or_type',
    ):
        assert hasattr(crimson, name)

    def make_fake_page(is_async: bool):
        log = []
        clock = [0.0]

        def ret(val=None):
            if not is_async:
                return val

            async def _done():
                return val

            return _done()

        class FakeHost:
            def __init__(self):
                self.is_async = is_async

            def sleep(self, ms):
                clock[0] += ms
                return ret()

            def move(self, x, y):
                log.append(('move', x, y, clock[0]))
                return ret()

            def wheel(self, dx, dy):
                log.append(('wheel', dx, dy, clock[0]))
                return ret()

            def key_down(self, k):
                log.append(('down', k, clock[0]))
                return ret()

            def key_up(self, k):
                log.append(('up', k, clock[0]))
                return ret()

            def insert_text(self, text):
                log.append(('text', text, clock[0]))
                return ret()

        class FakeActions:
            def __init__(self):
                self.host = FakeHost()
                self.placed = True
                self.cursor = (400.0, 300.0)

            def moved(self, x, y):
                self.cursor = (x, y)

        class FakePage:
            viewport_size = {'width': 1280, 'height': 720}

            def __init__(self):
                self._crimson_actions = FakeActions()

        return FakePage(), log, clock

    # 1. Sync helpers.
    sync_page, log, clock = make_fake_page(False)
    assert human_idle(sync_page, duration_ms=500.0, amplitude=3.0, seed=11) is None
    assert clock[0] >= 500.0 - 1e-3
    idle_moves = [e for e in log if e[0] == 'move']
    assert len(idle_moves) >= 2
    assert all(abs(m[1] - 400.0) <= 5.0 and abs(m[2] - 300.0) <= 5.0 for m in idle_moves)

    log.clear()
    clock[0] = 0.0
    human_idle(sync_page, duration_ms=300.0, moves=False, seed=12)
    assert log == [] and clock[0] == 300.0

    log.clear()
    clock[0] = 0.0
    assert human_read_scroll(sync_page, distance=1000.0, pause_prob=1.0, os='windows', seed=13) is None
    wheels = [e for e in log if e[0] == 'wheel']
    assert len(wheels) >= 4
    assert math.isclose(sum(w[2] for w in wheels), 1000.0, abs_tol=1e-6)
    assert all(w[2] % 100 == 0 for w in wheels)
    assert clock[0] >= 450.0

    log.clear()
    clock[0] = 0.0
    res_paste = human_paste_or_type(sync_page, 'x' * 100, paste_threshold=80, paste_prob=1.0, seed=14)
    assert res_paste == 'paste'
    assert 80.0 <= clock[0] <= 260.0
    assert log == [('text', 'x' * 100, clock[0])]

    log.clear()
    clock[0] = 0.0
    res_type = human_paste_or_type(sync_page, 'USA', mode='type', typo_prob=0.0, seed=15)
    assert res_type == 'type'
    assert sum(1 for e in log if e[0] == 'down' and e[1] == 'Shift') == 1
    assert [e[1] for e in log if e[0] == 'down' and e[1] != 'Shift'] == ['U', 'S', 'A']

    with pytest.raises(ValueError, match='mode must be'):
        human_paste_or_type(sync_page, 'hi', mode='invalid')

    # 2. Async helpers (both auto-dispatched and explicit async_*).
    async def run_async():
        apage, alog, aclock = make_fake_page(True)
        assert await human_idle(apage, duration_ms=400.0, seed=21) is None
        assert aclock[0] >= 400.0 - 1e-3
        assert any(e[0] == 'move' for e in alog)

        alog.clear()
        aclock[0] = 0.0
        assert await async_human_idle(apage, duration_ms=250.0, moves=False, seed=22) is None
        assert alog == [] and aclock[0] == 250.0

        alog.clear()
        aclock[0] = 0.0
        assert await human_read_scroll(apage, distance=800.0, os='linux', seed=23) is None
        awheels = [e for e in alog if e[0] == 'wheel']
        assert awheels and all(w[2] % 120 == 0 for w in awheels)

        alog.clear()
        aclock[0] = 0.0
        assert await async_human_read_scroll(apage, distance=400.0, os='macos', seed=24) is None
        awheels2 = [e for e in alog if e[0] == 'wheel']
        assert awheels2 and math.isclose(sum(w[2] for w in awheels2), 400.0, abs_tol=1e-6)
        assert all(w[2] % 40 == 0 for w in awheels2)

        alog.clear()
        assert await human_paste_or_type(apage, 'short', paste_threshold=80, seed=25) == 'type'
        assert any(e[0] == 'down' for e in alog)

        alog.clear()
        assert await async_human_paste_or_type(apage, 'token-value', mode='paste', seed=26) == 'paste'
        assert any(e[0] == 'text' and e[1] == 'token-value' for e in alog)

    asyncio.run(run_async())
