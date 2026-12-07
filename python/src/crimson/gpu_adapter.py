"""Real-device GPU persona adapter backed by Crimson's recorded fpgen catalog.

Every persona returned here comes strictly from the Chrome devices recorded in
fpgen (via ``crimson.webgl._trace_gpus`` / ``crimson.webgl.chrome_gpus``) and
already validated against the target OS's ANGLE backend. No GPU vendor or
renderer string is ever invented.

Returned :class:`GpuPersona` objects carry ``webgl_config = (vendor, renderer)``
ready to pass directly into :func:`crimson.launch_options`,
:class:`crimson.Crimson`, :class:`crimson.AsyncCrimson`,
:func:`crimson.NewContext`, :func:`crimson.AsyncNewContext`, or
:meth:`crimson.ProfileManager.create` via :func:`apply_gpu_persona`.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import hashlib
import re
import secrets
from typing import Any, Dict, List, Literal, Mapping, Optional, Pattern, Tuple, Union

from . import coherence
from .fingerprints import OS_KEYS, OS_NAMES
from .pkgman import OS_NAME
from .utils import check_valid_os
from .webgl import _trace_gpus, chrome_gpus, usable_gpu

TargetOS = Literal['windows', 'macos', 'linux']
VendorFamily = Literal['nvidia', 'amd', 'intel', 'apple', 'qualcomm', 'other']
GpuTier = Literal['discrete', 'integrated']
CpuArch = Literal['x86', 'arm']

_VALID_TIERS = frozenset({'discrete', 'integrated'})

# Intel discrete Arc A/B-series cards (e.g. Arc A750, Arc B580).
# Integrated Arc 140T/140V/Pro 140T and generic "Arc(TM) Graphics" stay integrated.
_INTEL_DISCRETE_RE = re.compile(r'\barc(?:\s*\(tm\))?\s+(?:pro\s+)?[ab]\d{2,3}\b', re.I)

# AMD integrated APUs across Windows D3D11 and Linux Mesa drivers.
_AMD_INTEGRATED_PATTERNS: Tuple[Pattern[str], ...] = (
    re.compile(r'radeon(?:\s*\(tm\))?\s+graphics\b', re.I),
    re.compile(r'\bvega\b', re.I),
    re.compile(r'\b[678]\d0m\b', re.I),
    re.compile(r'\b(?:renoir|rembrandt|raven|phoenix)\b', re.I),
    re.compile(r'radeon(?:\s*\(tm\))?\s+r[245]\s+graphics\b', re.I),
)

_VENDOR_APPLE_RE = re.compile(r'\bapple\b', re.I)
_VENDOR_NVIDIA_RE = re.compile(r'\b(?:nvidia|geforce|quadro|tesla)\b', re.I)
_VENDOR_AMD_RE = re.compile(r'\b(?:amd|ati|radeon|renoir|rembrandt|navi\d+)\b', re.I)
_VENDOR_INTEL_RE = re.compile(r'\bintel\b', re.I)
_VENDOR_QUALCOMM_RE = re.compile(r'\b(?:qualcomm|adreno)\b', re.I)

_QUADRO_RE = re.compile(r'\bquadro\b', re.I)
_NVIDIA_WORKSTATION_RTX_RE = re.compile(r'\brtx\s+(?:a\d{3,4}|\d{4}\b)', re.I)
_TESLA_RE = re.compile(r'\btesla\b', re.I)
_RTX_RE = re.compile(r'\brtx\b', re.I)
_GTX_RE = re.compile(r'\bgtx\b', re.I)
_MX_RE = re.compile(r'\bmx\d{2,3}\b', re.I)
_GT_RE = re.compile(r'\bgt\s+\d|\bgeforce\s+gt\b', re.I)
_NVIDIA_T_RE = re.compile(r'\bnvidia\s+t\d{3,4}\b', re.I)
_GEFORCE_RE = re.compile(r'\bgeforce\b', re.I)
_RADEON_PRO_RE = re.compile(r'\bradeon\s+pro\b', re.I)
_VEGA_RE = re.compile(r'\bvega\b', re.I)
_RADEON_RX_RE = re.compile(r'\bradeon(?:\s*\(tm\))?\s+rx\b|\bnavi\d+\b', re.I)
_RADEON_RE = re.compile(r'\bradeon\b', re.I)
_ARC_RE = re.compile(r'\barc\b', re.I)
_IRIS_RE = re.compile(r'\biris\b', re.I)
_XE_GRAPHICS_RE = re.compile(r'\bxe\s+graphics\b', re.I)
_UHD_RE = re.compile(r'\buhd\b', re.I)
_HD_GRAPHICS_RE = re.compile(r'\bhd\s+graphics\b', re.I)
_APPLE_M_RE = re.compile(r'\bapple\s+m\d', re.I)
_ADRENO_RE = re.compile(r'\badreno\b', re.I)


@dataclass(frozen=True)
class GpuPersona:
    """A real recorded Chrome GPU identity for one OS."""

    os: TargetOS
    vendor: str
    renderer: str
    webgl_config: Tuple[str, str]
    vendor_family: VendorFamily
    tier: GpuTier
    family: str
    cpu_arch: CpuArch
    weight: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            'os': self.os,
            'vendor': self.vendor,
            'renderer': self.renderer,
            'webgl_config': list(self.webgl_config),
            'vendor_family': self.vendor_family,
            'tier': self.tier,
            'family': self.family,
            'cpu_arch': self.cpu_arch,
            'weight': self.weight,
        }


def classify_gpu_vendor_family(vendor: str, renderer: str) -> VendorFamily:
    """Normalize the vendor family from real WebGL vendor and renderer strings."""
    haystack = f'{vendor} {renderer}'.lower()
    if _VENDOR_APPLE_RE.search(haystack):
        return 'apple'
    if _VENDOR_NVIDIA_RE.search(haystack):
        return 'nvidia'
    if _VENDOR_AMD_RE.search(haystack):
        return 'amd'
    if _VENDOR_INTEL_RE.search(haystack):
        return 'intel'
    if _VENDOR_QUALCOMM_RE.search(haystack):
        return 'qualcomm'
    return 'other'


def classify_gpu_tier(vendor_family: VendorFamily, renderer: str) -> GpuTier:
    """Classify a real GPU renderer as discrete or integrated."""
    if vendor_family in ('apple', 'qualcomm'):
        return 'integrated'
    if vendor_family == 'nvidia':
        return 'discrete'
    if vendor_family == 'intel':
        return 'discrete' if _INTEL_DISCRETE_RE.search(renderer) else 'integrated'
    if vendor_family == 'amd':
        if any(pattern.search(renderer) for pattern in _AMD_INTEGRATED_PATTERNS):
            return 'integrated'
        return 'discrete'
    return 'integrated'


def classify_gpu_family(vendor_family: VendorFamily, renderer: str) -> str:
    """Classify a real GPU renderer into a normalized product family label."""
    lowered = renderer.lower()
    if vendor_family == 'nvidia':
        if _QUADRO_RE.search(lowered) or (
            not _GEFORCE_RE.search(lowered) and _NVIDIA_WORKSTATION_RTX_RE.search(lowered)
        ):
            return 'quadro'
        if _TESLA_RE.search(lowered):
            return 'tesla'
        if _RTX_RE.search(lowered):
            return 'geforce-rtx'
        if _GTX_RE.search(lowered):
            return 'geforce-gtx'
        if _MX_RE.search(lowered):
            return 'geforce-mx'
        if _GT_RE.search(lowered):
            return 'geforce-gt'
        if _NVIDIA_T_RE.search(lowered):
            return 'nvidia-t'
        if _GEFORCE_RE.search(lowered):
            return 'geforce'
        return 'other'
    if vendor_family == 'amd':
        if _RADEON_PRO_RE.search(lowered):
            return 'radeon-pro'
        if _VEGA_RE.search(lowered):
            return 'radeon-vega'
        if _RADEON_RX_RE.search(lowered):
            return 'radeon-rx'
        if classify_gpu_tier('amd', renderer) == 'integrated':
            return 'radeon-integrated'
        if _RADEON_RE.search(lowered):
            return 'radeon'
        return 'other'
    if vendor_family == 'intel':
        if _ARC_RE.search(lowered):
            return 'intel-arc'
        if _IRIS_RE.search(lowered) or _XE_GRAPHICS_RE.search(lowered):
            return 'intel-iris'
        if _UHD_RE.search(lowered):
            return 'intel-uhd'
        if _HD_GRAPHICS_RE.search(lowered):
            return 'intel-hd'
        if _VENDOR_INTEL_RE.search(lowered):
            return 'intel-graphics'
        return 'other'
    if vendor_family == 'apple':
        return 'apple-m' if _APPLE_M_RE.search(lowered) else 'other'
    if vendor_family == 'qualcomm':
        return 'adreno' if _ADRENO_RE.search(lowered) else 'other'
    return 'other'


def _resolve_target_os(os: Optional[str]) -> TargetOS:
    target = OS_NAMES[OS_NAME] if os is None else os
    check_valid_os(target)
    return target  # type: ignore[return-value]


@lru_cache(maxsize=None)
def _catalog_for_os(target_os: TargetOS) -> Tuple[GpuPersona, ...]:
    os_key = OS_KEYS[target_os]
    weights: Dict[Tuple[str, str], float] = {}
    for result in _trace_gpus(os_key):
        if not usable_gpu(result.value, os_key):
            continue
        pair = (str(result.value['vendor']), str(result.value['renderer']))
        prob = float(getattr(result, 'probability', 0.0) or 0.0)
        weights[pair] = weights.get(pair, 0.0) + max(0.0, prob)

    personas: List[GpuPersona] = []
    for (vendor, renderer), weight in weights.items():
        v_family = classify_gpu_vendor_family(vendor, renderer)
        tier = classify_gpu_tier(v_family, renderer)
        family = classify_gpu_family(v_family, renderer)
        arch_raw, _ = coherence.gpu_cpu(renderer, os_key)
        cpu_arch: CpuArch = 'arm' if arch_raw == 'arm' else 'x86'
        personas.append(
            GpuPersona(
                os=target_os,
                vendor=vendor,
                renderer=renderer,
                webgl_config=(vendor, renderer),
                vendor_family=v_family,
                tier=tier,
                family=family,
                cpu_arch=cpu_arch,
                weight=weight,
            )
        )
    personas.sort(key=lambda p: (-p.weight, p.vendor, p.renderer))
    return tuple(personas)


def _seed_unit_float(seed: Union[int, str]) -> float:
    """Deterministic IEEE-754 float in [0, 1) matching TypeScript's SHA-256 draw."""
    digest = hashlib.sha256(str(seed).encode('utf-8')).digest()
    bits53 = int.from_bytes(digest[:8], 'big') >> 11
    return bits53 / float(1 << 53)


def list_gpu_personas(
    os: Optional[str] = None,
    vendor: Optional[str] = None,
    tier: Optional[str] = None,
    family: Optional[str] = None,
    renderer: Optional[Union[str, Pattern[str]]] = None,
) -> List[GpuPersona]:
    """List recorded Chrome GPU personas for ``os``, sorted by descending frequency.

    Defaults ``os`` to the current host's Crimson OS (``windows``, ``macos``,
    or ``linux``). Filters compose with logical AND.
    """
    target_os = _resolve_target_os(os)

    normalized_vendor: Optional[str] = None
    if vendor is not None:
        normalized_vendor = str(vendor).strip().lower()
        if not normalized_vendor:
            raise ValueError('vendor filter must be a non-empty string')

    normalized_tier: Optional[str] = None
    if tier is not None:
        normalized_tier = str(tier).strip().lower()
        if normalized_tier not in _VALID_TIERS:
            raise ValueError(
                f"Invalid GPU tier {tier!r}: expected 'discrete' or 'integrated'."
            )

    normalized_family: Optional[str] = None
    if family is not None:
        normalized_family = str(family).strip().lower()
        if not normalized_family:
            raise ValueError('family filter must be a non-empty string')

    renderer_pattern: Optional[Pattern[str]] = None
    renderer_substr: Optional[str] = None
    if renderer is not None:
        if isinstance(renderer, re.Pattern):
            renderer_pattern = renderer
        elif isinstance(renderer, str):
            if not renderer.strip():
                raise ValueError('renderer filter must be a non-empty string')
            renderer_substr = renderer.lower()
        else:
            raise TypeError(
                f'renderer filter must be a str, re.Pattern, or None, got {type(renderer).__name__}'
            )

    results: List[GpuPersona] = []
    for persona in _catalog_for_os(target_os):
        if normalized_vendor is not None:
            if (
                persona.vendor_family != normalized_vendor
                and normalized_vendor not in persona.vendor.lower()
            ):
                continue
        if normalized_tier is not None and persona.tier != normalized_tier:
            continue
        if normalized_family is not None:
            if (
                persona.family != normalized_family
                and normalized_family not in persona.family
                and normalized_family not in persona.renderer.lower()
            ):
                continue
        if renderer_pattern is not None and not renderer_pattern.search(persona.renderer):
            continue
        if renderer_substr is not None and renderer_substr not in persona.renderer.lower():
            continue
        results.append(persona)
    return results


def select_gpu_persona(
    os: Optional[str] = None,
    vendor: Optional[str] = None,
    tier: Optional[str] = None,
    family: Optional[str] = None,
    renderer: Optional[Union[str, Pattern[str]]] = None,
    seed: Optional[Union[int, str]] = None,
) -> GpuPersona:
    """Select one coherent, recorded Chrome GPU persona matching the filters.

    Weighted by fpgen's real-world recorded probability distribution. Passing
    ``seed`` (int or str) makes the draw deterministic and bit-identical across
    the Python and TypeScript SDKs. Raises ``ValueError`` when no recorded GPU
    matches the filters.
    """
    target_os = _resolve_target_os(os)
    matches = list_gpu_personas(
        os=target_os,
        vendor=vendor,
        tier=tier,
        family=family,
        renderer=renderer,
    )
    if not matches:
        catalog = _catalog_for_os(target_os)
        available_vendors = sorted({p.vendor_family for p in catalog})
        available_tiers = sorted({p.tier for p in catalog})
        raise ValueError(
            f'No recorded Chrome GPU persona on {target_os!r} matched '
            f'(vendor={vendor!r}, tier={tier!r}, family={family!r}, renderer={renderer!r}). '
            f'Available vendor families: {available_vendors}; tiers: {available_tiers}.'
        )

    # Sort deterministically by (vendor, renderer) ASCII order before sampling
    # so seeded draws select the exact same device in Python and TypeScript.
    pool = sorted(matches, key=lambda p: (p.vendor, p.renderer))
    u = _seed_unit_float(seed) if seed is not None else (secrets.randbits(53) / float(1 << 53))

    total_weight = sum(p.weight for p in pool if p.weight > 0)
    if total_weight <= 0:
        idx = min(int(u * len(pool)), len(pool) - 1)
        return pool[idx]

    threshold = u * total_weight
    cumulative = 0.0
    for persona in pool:
        if persona.weight <= 0:
            continue
        cumulative += persona.weight
        if threshold < cumulative:
            return persona
    return pool[-1]


def apply_gpu_persona(
    options: Optional[Mapping[str, Any]],
    persona: GpuPersona,
) -> Dict[str, Any]:
    """Return a shallow copy of launch/context/profile options bound to ``persona``.

    Sets ``os`` and ``webgl_config`` without mutating ``options``. Raises
    ``ValueError`` if ``options`` conflicts with ``persona`` (different ``os``,
    ``native_gpu=True``, ``block_webgl=True``, explicit ``fingerprint``, or an
    incoherent ``cpu`` claim) or if ``persona`` is not in Crimson's recorded
    Chrome GPU catalog.
    """
    if not isinstance(persona, GpuPersona):
        raise TypeError(f'persona must be a GpuPersona, got {type(persona).__name__}')
    check_valid_os(persona.os)
    if (persona.vendor, persona.renderer) not in chrome_gpus(persona.os):
        raise ValueError(
            f'GPU persona ({persona.vendor!r}, {persona.renderer!r}) is not a recorded '
            f'Chrome device on {persona.os!r}.'
        )

    merged: Dict[str, Any] = dict(options or {})

    if merged.get('native_gpu'):
        raise ValueError('apply_gpu_persona cannot be combined with native_gpu=True')
    if merged.get('block_webgl'):
        raise ValueError('apply_gpu_persona cannot be combined with block_webgl=True')
    if merged.get('fingerprint') is not None:
        raise ValueError(
            'apply_gpu_persona sets webgl_config and cannot be combined with a fixed fingerprint'
        )

    existing_os = merged.get('os')
    if existing_os is not None:
        if isinstance(existing_os, str):
            check_valid_os(existing_os)
            if existing_os != persona.os:
                raise ValueError(
                    f'Option os={existing_os!r} conflicts with GPU persona os={persona.os!r}'
                )
        else:
            os_list = list(existing_os)
            check_valid_os(os_list)
            if persona.os not in os_list:
                raise ValueError(
                    f'Option os={os_list!r} does not include GPU persona os={persona.os!r}'
                )

    cpu_opt = merged.get('cpu')
    if cpu_opt is not None:
        os_key = OS_KEYS[persona.os]
        arch, maker = coherence.resolve_cpu(cpu_opt, os_key)
        misfit = coherence.cpu_misfit(persona.renderer, None, os_key, arch, maker)
        if misfit:
            raise ValueError(f'cpu={cpu_opt!r} conflicts with GPU persona: no machine has {misfit}')

    merged['os'] = persona.os
    merged['webgl_config'] = persona.webgl_config
    return merged


__all__ = [
    'CpuArch',
    'GpuPersona',
    'GpuTier',
    'TargetOS',
    'VendorFamily',
    'apply_gpu_persona',
    'classify_gpu_family',
    'classify_gpu_tier',
    'classify_gpu_vendor_family',
    'list_gpu_personas',
    'select_gpu_persona',
]
