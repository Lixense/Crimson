"""CrimsonBrowser Python SDK alias for ``crimson``.

Re-exports the full public API of :mod:`crimson` so installations of
``crimsonbrowser`` work identically via ``import crimson`` or
``import crimsonbrowser``.
"""

from __future__ import annotations

import crimson as _crimson
from crimson import *  # noqa: F401, F403
from crimson.humanize import neuromotor  # noqa: F401 -- preserve public function if crimson.neuromotor submodule was imported

__all__: list[str] = list(_crimson.__all__)


def __getattr__(name: str):
    return getattr(_crimson, name)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(dir(_crimson)))
