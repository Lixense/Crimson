"""Unit tests for crimson.gpu_adapter."""

from __future__ import annotations

import re

import pytest

import crimson
import crimsonbrowser
from crimson import (
    GpuPersona,
    ProfileManager,
    apply_gpu_persona,
    coherence,
    list_gpu_personas,
    select_gpu_persona,
)
from crimson.exceptions import InvalidOS
from crimson.fingerprints import OS_KEYS, OS_NAMES, from_fpgen, is_software_renderer
from crimson.pkgman import OS_NAME
from crimson.utils import draw_fingerprint
from crimson.webgl import backend_matches_os, chrome_gpus, usable_gpu


def test_public_exports() -> None:
    for name in ('GpuPersona', 'list_gpu_personas', 'select_gpu_persona', 'apply_gpu_persona'):
        assert hasattr(crimson, name)
        assert hasattr(crimsonbrowser, name)
        assert name in crimson.__all__


@pytest.mark.parametrize('target_os', ('windows', 'macos', 'linux'))
def test_catalog_matches_recorded_chrome_gpus_strictly(target_os: str) -> None:
    personas = list_gpu_personas(os=target_os)
    recorded = chrome_gpus(target_os)
    assert len(personas) == len(recorded)
    assert len(personas) > 0

    seen_pairs = set()
    for persona in personas:
        assert isinstance(persona, GpuPersona)
        assert persona.os == target_os
        assert persona.webgl_config == (persona.vendor, persona.renderer)
        assert persona.webgl_config in recorded
        assert usable_gpu({'vendor': persona.vendor, 'renderer': persona.renderer}, target_os)
        assert backend_matches_os(persona.renderer, target_os)
        assert not is_software_renderer(persona.renderer)
        assert persona.tier in ('discrete', 'integrated')
        assert persona.cpu_arch in ('x86', 'arm')
        assert persona.weight >= 0.0
        seen_pairs.add(persona.webgl_config)

    assert seen_pairs == recorded

    # Sorted by descending frequency, tie-broken by (vendor, renderer).
    sort_keys = [(-p.weight, p.vendor, p.renderer) for p in personas]
    assert sort_keys == sorted(sort_keys)


def test_default_os_matches_host() -> None:
    personas = list_gpu_personas()
    expected_os = OS_NAMES[OS_NAME]
    assert personas
    assert all(p.os == expected_os for p in personas)


def test_invalid_inputs_raise() -> None:
    with pytest.raises(InvalidOS):
        list_gpu_personas(os='Windows')
    with pytest.raises(InvalidOS):
        list_gpu_personas(os='freebsd')
    with pytest.raises(ValueError, match='tier'):
        list_gpu_personas(os='windows', tier='hybrid')
    with pytest.raises(ValueError, match='vendor'):
        list_gpu_personas(os='windows', vendor='   ')
    with pytest.raises(ValueError, match='family'):
        list_gpu_personas(os='windows', family='')
    with pytest.raises(ValueError, match='renderer'):
        list_gpu_personas(os='windows', renderer='  ')
    with pytest.raises(TypeError, match='renderer'):
        list_gpu_personas(os='windows', renderer=123)  # type: ignore[arg-type]


def test_vendor_tier_family_and_renderer_filters() -> None:
    win_nvidia = list_gpu_personas(os='windows', vendor='nvidia', tier='discrete')
    assert win_nvidia
    assert all(p.vendor_family == 'nvidia' and p.tier == 'discrete' for p in win_nvidia)

    # Full vendor string also filters cleanly.
    win_nvidia_exact = list_gpu_personas(os='windows', vendor='Google Inc. (NVIDIA)')
    assert len(win_nvidia_exact) == len(win_nvidia)

    # Intel discrete Arc A/B vs Intel integrated UHD/Iris/Arc 140V.
    win_intel_discrete = list_gpu_personas(os='windows', vendor='intel', tier='discrete')
    win_intel_integrated = list_gpu_personas(os='windows', vendor='intel', tier='integrated')
    assert win_intel_discrete
    assert win_intel_integrated
    assert all('arc' in p.renderer.lower() for p in win_intel_discrete)
    assert any('uhd' in p.renderer.lower() or 'iris' in p.renderer.lower() for p in win_intel_integrated)

    # AMD discrete RX vs AMD integrated Vega/APU.
    win_amd_discrete = list_gpu_personas(os='windows', vendor='amd', tier='discrete')
    win_amd_integrated = list_gpu_personas(os='windows', vendor='amd', tier='integrated')
    assert win_amd_discrete and win_amd_integrated
    assert any('rx ' in p.renderer.lower() for p in win_amd_discrete)
    assert any('vega' in p.renderer.lower() or '780m' in p.renderer.lower() or 'radeon(tm) graphics' in p.renderer.lower() for p in win_amd_integrated)

    # macOS Apple Silicon integrated ARM GPUs.
    mac_apple = list_gpu_personas(os='macos', vendor='apple')
    assert mac_apple
    assert all(p.tier == 'integrated' and p.cpu_arch == 'arm' and p.family == 'apple-m' for p in mac_apple)

    # Family exact and renderer/family substring match + unified Py/TS labels.
    rtx_exact = list_gpu_personas(os='windows', family='geforce-rtx')
    rtx_short = list_gpu_personas(os='windows', family='rtx')
    assert rtx_exact
    assert set(rtx_exact).issubset(set(rtx_short))
    assert all('rtx' in p.renderer.lower() for p in rtx_short)
    rtx_40 = list_gpu_personas(os='windows', family='rtx 40')
    assert rtx_40
    assert all('rtx 40' in p.renderer.lower() for p in rtx_40)

    # Verify workstation RTX Ada & Quadro vs consumer GeForce & AMD/Intel families.
    quadros = list_gpu_personas(os='windows', family='quadro')
    assert any('RTX 1000 Ada' in p.renderer for p in quadros)
    assert any('Quadro' in p.renderer for p in quadros)
    mac_pro = list_gpu_personas(os='macos', family='radeon-pro')
    assert mac_pro and all('Radeon Pro' in p.renderer for p in mac_pro)
    win_arc_discrete = list_gpu_personas(os='windows', vendor='intel', tier='discrete', family='intel-arc')
    win_arc_igpu = list_gpu_personas(os='windows', vendor='intel', tier='integrated', family='intel-arc')
    assert win_arc_discrete and win_arc_igpu

    # Renderer substring & regex filters.
    sub_matches = list_gpu_personas(os='windows', renderer='RTX 4060')
    assert sub_matches
    assert all('rtx 4060' in p.renderer.lower() for p in sub_matches)

    rx_matches = list_gpu_personas(os='macos', renderer=re.compile(r'Apple M[34]\b'))
    assert rx_matches
    assert all(re.search(r'Apple M[34]\b', p.renderer) for p in rx_matches)


def test_select_gpu_persona_seeded_and_unseeded() -> None:
    p1 = select_gpu_persona(os='windows', vendor='nvidia', seed='worker-42')
    p2 = select_gpu_persona(os='windows', vendor='nvidia', seed='worker-42')
    assert p1 == p2
    assert p1.os == 'windows'
    assert p1.vendor_family == 'nvidia'

    # Integer and string seeds with identical str() produce the exact same pick.
    assert select_gpu_persona(os='windows', seed=1337) == select_gpu_persona(os='windows', seed='1337')

    # Distinct seeds diversify across the Windows GPU catalog.
    picks = {select_gpu_persona(os='windows', seed=f'seed-{i}').renderer for i in range(40)}
    assert len(picks) > 5

    # Unseeded draw always returns a valid recorded persona.
    random_pick = select_gpu_persona(os='linux', tier='integrated')
    assert random_pick.os == 'linux'
    assert random_pick.tier == 'integrated'
    assert random_pick.webgl_config in chrome_gpus('linux')


def test_select_gpu_persona_zero_matches_raises() -> None:
    with pytest.raises(ValueError, match='No recorded Chrome GPU persona'):
        select_gpu_persona(os='windows', vendor='apple')
    with pytest.raises(ValueError, match='No recorded Chrome GPU persona'):
        select_gpu_persona(os='macos', vendor='nvidia', tier='integrated')
    with pytest.raises(ValueError, match='No recorded Chrome GPU persona'):
        select_gpu_persona(os='linux', renderer='NonExistentCard 9999')


def test_apply_gpu_persona_returns_copy_and_validates_conflicts() -> None:
    win_nvidia = select_gpu_persona(os='windows', vendor='nvidia', seed='apply-test')
    original = {'headless': True, 'locale': 'en-US'}
    applied = apply_gpu_persona(original, win_nvidia)

    assert original == {'headless': True, 'locale': 'en-US'}
    assert applied['os'] == 'windows'
    assert applied['webgl_config'] == win_nvidia.webgl_config
    assert applied['headless'] is True
    assert applied['locale'] == 'en-US'

    # Matching string or list os is accepted and pinned to persona.os.
    assert apply_gpu_persona({'os': 'windows'}, win_nvidia)['os'] == 'windows'
    assert apply_gpu_persona({'os': ['linux', 'windows']}, win_nvidia)['os'] == 'windows'

    # Conflicting os raises loudly.
    with pytest.raises(ValueError, match='conflicts'):
        apply_gpu_persona({'os': 'macos'}, win_nvidia)
    with pytest.raises(ValueError, match='does not include'):
        apply_gpu_persona({'os': ['linux', 'macos']}, win_nvidia)

    # Conflicting GPU / fingerprint flags raise loudly.
    with pytest.raises(ValueError, match='native_gpu'):
        apply_gpu_persona({'native_gpu': True}, win_nvidia)
    with pytest.raises(ValueError, match='block_webgl'):
        apply_gpu_persona({'block_webgl': True}, win_nvidia)
    with pytest.raises(ValueError, match='fingerprint'):
        apply_gpu_persona({'fingerprint': {'navigator': {}}}, win_nvidia)

    # CPU coherence check: ARM CPU on x86 NVIDIA GPU raises; Apple ARM on Apple M-series succeeds.
    with pytest.raises(ValueError, match='cpu='):
        apply_gpu_persona({'cpu': {'arch': 'arm'}}, win_nvidia)

    mac_apple = select_gpu_persona(os='macos', vendor='apple', seed='mac-arm')
    mac_opts = apply_gpu_persona({'cpu': {'arch': 'arm', 'manufacturer': 'apple'}}, mac_apple)
    assert mac_opts['os'] == 'macos'
    assert mac_opts['webgl_config'] == mac_apple.webgl_config

    with pytest.raises(ValueError, match='cpu='):
        apply_gpu_persona({'cpu': {'arch': 'x86', 'manufacturer': 'intel'}}, mac_apple)


def test_apply_gpu_persona_rejects_invented_gpu() -> None:
    fake = GpuPersona(
        os='windows',
        vendor='Google Inc. (FakeVendor)',
        renderer='ANGLE (FakeVendor, Fake RTX 99999 Direct3D11 vs_5_0 ps_5_0, D3D11)',
        webgl_config=(
            'Google Inc. (FakeVendor)',
            'ANGLE (FakeVendor, Fake RTX 99999 Direct3D11 vs_5_0 ps_5_0, D3D11)',
        ),
        vendor_family='other',
        tier='discrete',
        family='other',
        cpu_arch='x86',
        weight=0.01,
    )
    with pytest.raises(ValueError, match='not a recorded Chrome device'):
        apply_gpu_persona({}, fake)


def test_persona_integrates_with_draw_fingerprint_and_profile_manager(tmp_path) -> None:
    persona = select_gpu_persona(os='windows', vendor='intel', tier='integrated', seed='e2e-win')
    opts = apply_gpu_persona({}, persona)

    fp = draw_fingerprint(opts['os'], None, None, opts['webgl_config'])
    assert fp['gpu']['vendor'] == persona.vendor
    assert fp['gpu']['renderer'] == persona.renderer

    cfg = from_fpgen(fp, chrome_version=158)
    assert cfg['webGl:vendor'] == persona.vendor
    assert cfg['webGl:renderer'] == persona.renderer
    # Check GPU-vs-OS coherence passes cleanly.
    gpu_violations = [
        v for v in coherence.validate(cfg, OS_KEYS[persona.os])
        if v.rule in ('gpu-matches-os', 'architecture')
    ]
    assert gpu_violations == []

    # ProfileManager.create accepts apply_gpu_persona options directly.
    mgr = ProfileManager(tmp_path / 'profiles')
    profile = mgr.create('gpu-prof-1', **opts)
    assert profile.os == 'windows'
    assert profile.fingerprint is not None
    assert profile.fingerprint['gpu']['renderer'] == persona.renderer
