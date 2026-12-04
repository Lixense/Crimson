"""Session-multiplexing pool around ``NewContext()`` / ``AsyncNewContext()`` (0034).

Multiplexes isolated browser contexts across a single Chromium process so
concurrent workers each get a distinct C++-enforced device identity (headers,
Client Hints, WebGL/WebGPU, fonts, timezone, locale, WebRTC, and proxy) at a
fraction of the RAM cost of launching separate browsers.

Works with both the sync API (``Crimson`` / ``Camouwolf``) and the async API
(``AsyncCrimson`` / ``AsyncCamouwolf``)::

    with Crimson(os="windows", headless="virtual") as browser:
        with ContextPool(browser, max_size=8, max_uses=25, max_age_seconds=600) as pool:
            with pool.acquire() as context:
                page = context.new_page()
                page.goto("https://example.com")

    async with AsyncCrimson(os="windows", headless="virtual") as browser:
        async with ContextPool(browser, max_size=8, max_uses=25, max_age_seconds=600) as pool:
            async with pool.acquire() as context:
                page = await context.new_page()
                await page.goto("https://example.com")
"""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass
import inspect
import threading
import time
from typing import Any, Callable, Deque, Dict, Optional, Set


def _is_async_browser(browser: Any) -> bool:
    try:
        from playwright._impl._async_base import AsyncBase

        if isinstance(browser, AsyncBase):
            return True
    except ImportError:
        pass
    return inspect.iscoroutinefunction(getattr(browser, 'new_context', None))


def _is_context_closed(context: Any) -> bool:
    impl = getattr(context, '_impl_obj', context)
    if getattr(impl, '_closing_or_closed', False):
        return True
    return bool(getattr(context, '_closed', False))


@dataclass(eq=False)
class _PoolEntry:
    context: Any
    created_at: float
    uses: int = 0
    dedicated: bool = False
    invalidated: bool = False


class PooledContext:
    """Sync context lease returned by ``ContextPool.acquire()`` on a sync browser."""

    def __init__(self, pool: 'ContextPool', entry: _PoolEntry) -> None:
        self._pool = pool
        self._entry = entry
        self._released = False

    @property
    def context(self) -> Any:
        return self._entry.context

    @property
    def uses(self) -> int:
        return self._entry.uses

    @property
    def created_at(self) -> float:
        return self._entry.created_at

    def invalidate(self) -> None:
        """Mark this context to be retired and replaced on release."""
        self._entry.invalidated = True

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        self._pool._release_sync(self._entry)

    def __enter__(self) -> Any:
        return self._entry.context

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


class AsyncPooledContext:
    """Async context lease returned when awaiting ``pool.acquire()``."""

    def __init__(self, pool: 'ContextPool', entry: _PoolEntry) -> None:
        self._pool = pool
        self._entry = entry
        self._released = False

    @property
    def context(self) -> Any:
        return self._entry.context

    @property
    def uses(self) -> int:
        return self._entry.uses

    @property
    def created_at(self) -> float:
        return self._entry.created_at

    def invalidate(self) -> None:
        """Mark this context to be retired and replaced on release."""
        self._entry.invalidated = True

    async def release(self) -> None:
        if self._released:
            return
        self._released = True
        await self._pool._release_async(self._entry)

    async def __aenter__(self) -> Any:
        return self._entry.context

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.release()


class _AsyncAcquireHandle:
    """Dual-mode handle supporting both ``async with pool.acquire() as ctx:``
    and ``lease = await pool.acquire()``."""

    def __init__(self, pool: 'ContextPool', overrides: Dict[str, Any]) -> None:
        self._pool = pool
        self._overrides = overrides
        self._lease: Optional[AsyncPooledContext] = None

    async def _acquire_lease(self) -> AsyncPooledContext:
        if self._lease is None:
            entry = await self._pool._acquire_async(self._overrides)
            self._lease = AsyncPooledContext(self._pool, entry)
        return self._lease

    def __await__(self):
        return self._acquire_lease().__await__()

    async def __aenter__(self) -> Any:
        lease = await self._acquire_lease()
        return lease.context

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._lease is not None:
            await self._lease.release()


class ContextPool:
    """Bounded pool of isolated ``NewContext`` / ``AsyncNewContext`` identities.

    Parameters:
        browser: A ``Browser`` launched by ``Crimson`` / ``Camouwolf`` (sync) or
            ``AsyncCrimson`` / ``AsyncCamouwolf`` (async).
        max_size: Maximum number of concurrent browser contexts held by the pool.
        max_uses: Retire and rotate a context after this many leases (``None``
            disables count-based rotation).
        max_age_seconds: Retire and rotate a context once its age in seconds
            reaches this threshold (``None`` disables age-based rotation).
        close_pages_on_release: Close any open ``Page`` tabs before returning a
            context to the idle pool so idle contexts hold zero renderer tabs.
        clear_cookies_on_release: Clear cookies before returning a context to
            the idle pool.
        new_context_fn: Optional custom context factory (defaults to
            ``NewContext`` or ``AsyncNewContext``).
        clock: Optional monotonic clock callable returning seconds (defaults to
            ``time.monotonic``).
        **context_options: Default keyword options forwarded to ``NewContext``
            when creating pooled contexts (e.g. ``locale``, ``timezone_id``,
            ``proxy``).
    """

    def __init__(
        self,
        browser: Any,
        *,
        max_size: int = 4,
        max_uses: Optional[int] = None,
        max_age_seconds: Optional[float] = None,
        close_pages_on_release: bool = True,
        clear_cookies_on_release: bool = False,
        new_context_fn: Optional[Callable[..., Any]] = None,
        clock: Optional[Callable[[], float]] = None,
        _force_async: Optional[bool] = None,
        **context_options: Any,
    ) -> None:
        if isinstance(max_size, bool) or not isinstance(max_size, int) or max_size < 1:
            raise ValueError(f'max_size must be an integer >= 1, got {max_size!r}')
        if max_uses is not None and (isinstance(max_uses, bool) or not isinstance(max_uses, int) or max_uses < 1):
            raise ValueError(f'max_uses must be an integer >= 1 or None, got {max_uses!r}')
        if max_age_seconds is not None and (
            isinstance(max_age_seconds, bool)
            or not isinstance(max_age_seconds, (int, float))
            or max_age_seconds <= 0
        ):
            raise ValueError(f'max_age_seconds must be a positive number or None, got {max_age_seconds!r}')

        self.browser = browser
        self.max_size = max_size
        self.max_uses = max_uses
        self.max_age_seconds = float(max_age_seconds) if max_age_seconds is not None else None
        self.close_pages_on_release = bool(close_pages_on_release)
        self.clear_cookies_on_release = bool(clear_cookies_on_release)
        self._default_options = dict(context_options)
        self._clock = clock or time.monotonic
        self._is_async = _is_async_browser(browser) if _force_async is None else _force_async
        if new_context_fn is not None:
            self._new_context = new_context_fn
        elif self._is_async:
            from .async_api import AsyncNewContext

            self._new_context = AsyncNewContext
        else:
            from .sync_api import NewContext

            self._new_context = NewContext

        self._idle: Deque[_PoolEntry] = deque()
        self._active: Set[_PoolEntry] = set()
        self._creating = 0
        self._closed = False
        self._total_created = 0
        self._total_rotated = 0

        # Sync coordination
        self._cond = threading.Condition()
        # Async FIFO waiters
        self._waiters: Deque[asyncio.Future[None]] = deque()

    @property
    def is_async(self) -> bool:
        return self._is_async

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def idle_count(self) -> int:
        return len(self._idle)

    @property
    def in_use_count(self) -> int:
        return len(self._active)

    @property
    def size(self) -> int:
        return len(self._idle) + len(self._active)

    @property
    def total_created(self) -> int:
        return self._total_created

    @property
    def total_rotated(self) -> int:
        return self._total_rotated

    def stats(self) -> Dict[str, Any]:
        return {
            'max_size': self.max_size,
            'size': self.size,
            'idle': self.idle_count,
            'in_use': self.in_use_count,
            'creating': self._creating,
            'total_created': self._total_created,
            'total_rotated': self._total_rotated,
            'closed': self._closed,
        }

    def invalidate(self, context: Any) -> None:
        """Mark an active ``BrowserContext`` for rotation when its lease ends."""
        for entry in list(self._active):
            if entry.context is context:
                entry.invalidated = True
                return

    def _is_expired(self, entry: _PoolEntry) -> bool:
        if entry.invalidated or entry.dedicated or _is_context_closed(entry.context):
            return True
        if self.max_uses is not None and entry.uses >= self.max_uses:
            return True
        if self.max_age_seconds is not None and (self._clock() - entry.created_at) >= self.max_age_seconds:
            return True
        return False

    def acquire(self, **overrides: Any) -> Any:
        """Acquire an isolated ``BrowserContext`` lease from the pool.

        Any keyword ``overrides`` (such as ``proxy=...`` or ``locale=...``) spawn
        a dedicated context within ``max_size`` that is automatically closed on
        release so per-lease identities never leak back into the shared pool.
        """
        if self._is_async:
            return _AsyncAcquireHandle(self, overrides)
        entry = self._acquire_sync(overrides)
        return PooledContext(self, entry)

    # ---- sync implementation ---------------------------------------------------

    def _close_context_sync(self, context: Any) -> None:
        try:
            context.close()
        except Exception:
            pass

    def _prepare_reuse_sync(self, context: Any) -> bool:
        try:
            if self.close_pages_on_release:
                pages = getattr(context, 'pages', None)
                if pages:
                    for page in list(pages() if callable(pages) else pages):
                        page.close()
            if self.clear_cookies_on_release and hasattr(context, 'clear_cookies'):
                context.clear_cookies()
            return True
        except Exception:
            return False

    def _acquire_sync(self, overrides: Dict[str, Any]) -> _PoolEntry:
        dedicated = bool(overrides)
        to_close: list[Any] = []
        chosen: Optional[_PoolEntry] = None

        while chosen is None:
            with self._cond:
                if self._closed:
                    raise RuntimeError('ContextPool is closed')

                if not dedicated:
                    while self._idle:
                        candidate = self._idle.popleft()
                        if self._is_expired(candidate):
                            self._total_rotated += 1
                            to_close.append(candidate.context)
                            continue
                        candidate.uses += 1
                        self._active.add(candidate)
                        chosen = candidate
                        break

                if chosen is None and len(self._active) + self._creating < self.max_size:
                    while len(self._idle) + len(self._active) + self._creating >= self.max_size and self._idle:
                        evicted = self._idle.popleft()
                        self._total_rotated += 1
                        to_close.append(evicted.context)
                    self._creating += 1
                    create_now = True
                else:
                    create_now = False

                if chosen is None and not create_now and not to_close:
                    self._cond.wait()
                    continue

            while to_close:
                self._close_context_sync(to_close.pop())

            if chosen is not None:
                return chosen

            if create_now:
                merged = {**self._default_options, **overrides}
                try:
                    ctx = self._new_context(self.browser, **merged)
                except BaseException:
                    with self._cond:
                        self._creating -= 1
                        self._cond.notify()
                    raise
                with self._cond:
                    self._creating -= 1
                    if self._closed:
                        self._cond.notify_all()
                        should_abort = True
                    else:
                        should_abort = False
                        entry = _PoolEntry(
                            context=ctx,
                            created_at=self._clock(),
                            uses=1,
                            dedicated=dedicated,
                        )
                        self._total_created += 1
                        self._active.add(entry)
                        return entry
                if should_abort:
                    self._close_context_sync(ctx)
                    raise RuntimeError('ContextPool is closed')

        return chosen

    def _release_sync(self, entry: _PoolEntry) -> None:
        with self._cond:
            if entry not in self._active:
                return
            self._active.remove(entry)
            retire = self._closed or self._is_expired(entry)

        if not retire and not self._prepare_reuse_sync(entry.context):
            retire = True

        if not retire:
            with self._cond:
                if self._closed or self._is_expired(entry):
                    retire = True
                else:
                    self._idle.append(entry)
                    self._cond.notify()
                    return

        with self._cond:
            if not self._closed:
                self._total_rotated += 1
        try:
            self._close_context_sync(entry.context)
        finally:
            with self._cond:
                self._cond.notify()

    # ---- async implementation --------------------------------------------------

    def _wake_next_waiter(self) -> None:
        while self._waiters:
            fut = self._waiters.popleft()
            if not fut.done():
                fut.set_result(None)
                return

    async def _close_context_async(self, context: Any) -> None:
        try:
            res = context.close()
            if inspect.isawaitable(res):
                await res
        except Exception:
            pass

    async def _prepare_reuse_async(self, context: Any) -> bool:
        try:
            if self.close_pages_on_release:
                pages_attr = getattr(context, 'pages', None)
                pages = pages_attr() if callable(pages_attr) else pages_attr
                if pages:
                    for page in list(pages):
                        res = page.close()
                        if inspect.isawaitable(res):
                            await res
            if self.clear_cookies_on_release and hasattr(context, 'clear_cookies'):
                res = context.clear_cookies()
                if inspect.isawaitable(res):
                    await res
            return True
        except Exception:
            return False

    async def _acquire_async(self, overrides: Dict[str, Any]) -> _PoolEntry:
        dedicated = bool(overrides)

        while True:
            if self._closed:
                raise RuntimeError('ContextPool is closed')

            to_close: list[Any] = []
            chosen: Optional[_PoolEntry] = None

            if not dedicated:
                while self._idle:
                    candidate = self._idle.popleft()
                    if self._is_expired(candidate):
                        self._total_rotated += 1
                        to_close.append(candidate.context)
                        continue
                    candidate.uses += 1
                    self._active.add(candidate)
                    chosen = candidate
                    break

            create_now = False
            if chosen is None and len(self._active) + self._creating < self.max_size:
                while len(self._idle) + len(self._active) + self._creating >= self.max_size and self._idle:
                    evicted = self._idle.popleft()
                    self._total_rotated += 1
                    to_close.append(evicted.context)
                self._creating += 1
                create_now = True

            for stale in to_close:
                await self._close_context_async(stale)

            if chosen is not None:
                return chosen

            if create_now:
                merged = {**self._default_options, **overrides}
                try:
                    res = self._new_context(self.browser, **merged)
                    ctx = (await res) if inspect.isawaitable(res) else res
                except BaseException:
                    self._creating -= 1
                    self._wake_next_waiter()
                    raise
                self._creating -= 1
                if self._closed:
                    await self._close_context_async(ctx)
                    raise RuntimeError('ContextPool is closed')
                entry = _PoolEntry(
                    context=ctx,
                    created_at=self._clock(),
                    uses=1,
                    dedicated=dedicated,
                )
                self._total_created += 1
                self._active.add(entry)
                return entry

            loop = asyncio.get_running_loop()
            fut: asyncio.Future[None] = loop.create_future()
            self._waiters.append(fut)
            try:
                await fut
            except BaseException:
                try:
                    self._waiters.remove(fut)
                except ValueError:
                    self._wake_next_waiter()
                raise

    async def _release_async(self, entry: _PoolEntry) -> None:
        if entry not in self._active:
            return
        self._active.remove(entry)
        retire = self._closed or self._is_expired(entry)

        if not retire and not await self._prepare_reuse_async(entry.context):
            retire = True

        if not retire and not self._closed and not self._is_expired(entry):
            self._idle.append(entry)
            self._wake_next_waiter()
            return

        if not self._closed:
            self._total_rotated += 1
        try:
            await self._close_context_async(entry.context)
        finally:
            self._wake_next_waiter()

    # ---- lifecycle / teardown --------------------------------------------------

    def close(self) -> Any:
        """Close all pooled contexts and reject new acquisitions."""
        if self._is_async:
            return self._close_async()
        self._close_sync()
        return None

    def _close_sync(self) -> None:
        with self._cond:
            self._closed = True
            contexts = [e.context for e in self._idle] + [e.context for e in self._active]
            self._idle.clear()
            self._active.clear()
            self._cond.notify_all()
        for ctx in contexts:
            self._close_context_sync(ctx)

    async def _close_async(self) -> None:
        self._closed = True
        while self._waiters:
            fut = self._waiters.popleft()
            if not fut.done():
                fut.set_exception(RuntimeError('ContextPool is closed'))
        contexts = [e.context for e in self._idle] + [e.context for e in self._active]
        self._idle.clear()
        self._active.clear()
        for ctx in contexts:
            await self._close_context_async(ctx)

    def __enter__(self) -> 'ContextPool':
        if self._is_async:
            raise TypeError('Use `async with` with an async Browser ContextPool')
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._close_sync()

    async def __aenter__(self) -> 'ContextPool':
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._is_async:
            await self._close_async()
        else:
            self._close_sync()


class AsyncContextPool(ContextPool):
    """Explicit async twin of ``ContextPool`` for ``AsyncCrimson`` / ``AsyncCamouwolf``."""

    def __init__(self, browser: Any, **kwargs: Any) -> None:
        super().__init__(browser, _force_async=True, **kwargs)


__all__ = [
    'AsyncContextPool',
    'AsyncPooledContext',
    'ContextPool',
    'PooledContext',
]
