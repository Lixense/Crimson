"""Crimson sync Playwright API."""

from camouwolf.pool import ContextPool, PooledContext
from camouwolf.sync_api import Camouwolf, Crimson, NewBrowser, NewContext

__all__ = [
    "Crimson",
    "Camouwolf",
    "NewBrowser",
    "NewContext",
    "ContextPool",
    "PooledContext",
]
