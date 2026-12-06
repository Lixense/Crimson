"""Crimson Python SDK — first-class entry point for the Crimson anti-detect browser.

Re-exports the full sync, async, ProfileManager, ContextPool, SessionManager,
doctor, humanize, and Selenium APIs::

    from crimson import (
        Crimson,
        AsyncCrimson,
        NewContext,
        ContextPool,
        ProfileManager,
        SessionManager,
        CrimsonChrome,
    )
"""

# Preload the `crimson.neuromotor` submodule before binding the `neuromotor`
# function below so a later `import crimson.neuromotor` never shadows the export.
from . import neuromotor as _neuromotor_module  # noqa: F401
from .addons import DefaultAddons
from .async_api import AsyncCrimson, AsyncNewBrowser, AsyncNewContext
from .doctor import DoctorCheck, DoctorReport, run_doctor
from .fingerprints import Screen
from .humanize import (
    async_human_idle,
    async_human_paste_or_type,
    async_human_read_scroll,
    cursory,
    human_idle,
    human_paste_or_type,
    human_read_scroll,
    humanize_browser,
    myuri,
    neuromotor,
    neuromotor_all,
    neuromotor_keyboard,
    neuromotor_scroll,
    raw,
)
from .licensing import (
    LeaseRefresher,
    LeaseResult,
    LicenseClient,
    LicenseError,
    SeatLimitError,
    acquire_lease,
    machine_fingerprint,
    seal_config_chunks,
    unseal_config_chunks,
    verify_lease_locally,
)
from .pool import (
    AsyncContextPool,
    AsyncPooledContext,
    AsyncSessionManager,
    ContextPool,
    PooledContext,
    SessionManager,
)
from .profiles import (
    CrimsonProfile,
    ProfileLock,
    ProfileLockedError,
    ProfileManager,
    validate_profile_id,
)
from .selenium import (
    CrimsonChrome,
    SeleniumLaunchSpec,
    build_selenium_options,
    build_selenium_spec,
)
from .sync_api import Crimson, NewBrowser, NewContext
from .utils import launch_options

__all__ = [
    "Crimson",
    "AsyncCrimson",
    "NewBrowser",
    "AsyncNewBrowser",
    "NewContext",
    "AsyncNewContext",
    "ContextPool",
    "AsyncContextPool",
    "PooledContext",
    "AsyncPooledContext",
    "SessionManager",
    "AsyncSessionManager",
    "ProfileManager",
    "CrimsonProfile",
    "ProfileLock",
    "ProfileLockedError",
    "validate_profile_id",
    "run_doctor",
    "DoctorCheck",
    "DoctorReport",
    "CrimsonChrome",
    "SeleniumLaunchSpec",
    "build_selenium_options",
    "build_selenium_spec",
    "DefaultAddons",
    "Screen",
    "launch_options",
    "LicenseClient",
    "LicenseError",
    "SeatLimitError",
    "LeaseRefresher",
    "LeaseResult",
    "acquire_lease",
    "verify_lease_locally",
    "seal_config_chunks",
    "unseal_config_chunks",
    "machine_fingerprint",
    "humanize_browser",
    "human_idle",
    "async_human_idle",
    "human_read_scroll",
    "async_human_read_scroll",
    "human_paste_or_type",
    "async_human_paste_or_type",
    "myuri",
    "cursory",
    "raw",
    "neuromotor",
    "neuromotor_keyboard",
    "neuromotor_scroll",
    "neuromotor_all",
]
