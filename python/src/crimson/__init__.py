from .addons import DefaultAddons
from .async_api import AsyncCrimson, AsyncNewBrowser, AsyncNewContext
from .humanize import humanize_browser
from .pool import AsyncContextPool, ContextPool
from .selenium import CrimsonChrome, build_selenium_options
from .sync_api import Crimson, NewBrowser, NewContext
from .utils import launch_options

__all__ = [
    "Crimson",
    "AsyncCrimson",
    "NewBrowser",
    "NewContext",
    "AsyncNewBrowser",
    "AsyncNewContext",
    "ContextPool",
    "AsyncContextPool",
    "DefaultAddons",
    "CrimsonChrome",
    "build_selenium_options",
    "humanize_browser",
    "launch_options",
]
