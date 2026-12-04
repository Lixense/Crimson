"""Crimson Python SDK — first-class entry point for the Crimson anti-detect browser.

Re-exports the full sync, async, ContextPool, humanize, and Selenium APIs so user
code never needs legacy package names::

    from crimson import Crimson, AsyncCrimson, NewContext, ContextPool, CrimsonChrome
"""

from camouwolf.addons import DefaultAddons
from camouwolf.async_api import AsyncCrimson, AsyncNewBrowser, AsyncNewContext
from camouwolf.fingerprints import Screen
from camouwolf.humanize import (
    cursory,
    humanize_browser,
    myuri,
    neuromotor,
    neuromotor_all,
    neuromotor_keyboard,
    neuromotor_scroll,
    raw,
)
from camouwolf.pool import AsyncContextPool, AsyncPooledContext, ContextPool, PooledContext
from camouwolf.selenium import (
    CrimsonChrome,
    SeleniumLaunchSpec,
    build_selenium_options,
    build_selenium_spec,
)
from camouwolf.sync_api import Crimson, NewBrowser, NewContext
from camouwolf.utils import launch_options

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
    "CrimsonChrome",
    "SeleniumLaunchSpec",
    "build_selenium_options",
    "build_selenium_spec",
    "DefaultAddons",
    "Screen",
    "launch_options",
    "humanize_browser",
    "myuri",
    "cursory",
    "raw",
    "neuromotor",
    "neuromotor_keyboard",
    "neuromotor_scroll",
    "neuromotor_all",
]
