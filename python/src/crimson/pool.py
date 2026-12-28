"""Concurrent session-multiplexing pool and multi-profile session manager.

Provides two layers of concurrent session orchestration:

1. ``ContextPool`` / ``AsyncContextPool`` — multiplexes isolated ``NewContext``
   / ``AsyncNewContext`` identities (patch 0034) across a single Chromium
   process with bounded concurrency (``max_concurrent`` / ``max_size``), acquire
   ``timeout``, per-lease ``proxy`` overrides, proxy list rotation (round-robin
   or sticky-per-key), automatic recycling (``max_leases_per_context`` /
   ``max_uses``, ``max_age_seconds``), unhealthy/closed context auto-replacement,
   and rich ``.stats()``.
2. ``SessionManager`` / ``AsyncSessionManager`` — orchestrates concurrent
   persistent-profile browser sessions backed by :class:`ProfileManager` with
   bounded ``max_concurrent`` slots, acquire timeouts, per-profile exclusive
   locks, and proxy assignment.
"""

from __future__ import annotations

import asyncio
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, contextmanager
import copy
from dataclasses import dataclass
import hashlib
import inspect
from pathlib import Path
import threading
import time
from typing import (
    Any,
    AsyncIterator,
    Callable,
    Deque,
    Dict,
    Iterator,
    List,
    Literal,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from .profiles import ProfileManager
from .utils import ProxyInput, normalize_proxy

_UNSET = object()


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


def _sticky_proxy_index(key: str, count: int) -> int:
    digest = hashlib.sha256(key.encode('utf-8')).digest()
    return int.from_bytes(digest[:4], 'big') % count


def _validate_positive_timeout(value: Any, name: str) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise ValueError(f'{name} must be a positive number or None, got {value!r}')
    return float(value)


@dataclass(eq=False)
class _PoolEntry:
    context: Any
    created_at: float
    uses: int = 0
    dedicated: bool = False
    invalidated: bool = False
    proxy_slot: Optional[int] = None
    proxy: Optional[ProxyInput] = None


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

    @property
    def proxy(self) -> Optional[ProxyInput]:
        return copy.deepcopy(self._entry.proxy)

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

    @property
    def proxy(self) -> Optional[ProxyInput]:
        return copy.deepcopy(self._entry.proxy)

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

    def __init__(
        self,
        pool: 'ContextPool',
        overrides: Dict[str, Any],
        timeout: Optional[float],
        sticky_key: Optional[str],
    ) -> None:
        self._pool = pool
        self._overrides = overrides
        self._timeout = timeout
        self._sticky_key = sticky_key
        self._lease: Optional[AsyncPooledContext] = None

    async def _acquire_lease(self) -> AsyncPooledContext:
        if self._lease is None:
            entry = await self._pool._acquire_async(
                self._overrides,
                timeout=self._timeout,
                sticky_key=self._sticky_key,
            )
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
        browser: A ``Browser`` launched by ``Crimson`` (sync) or
            ``AsyncCrimson`` (async).
        max_size: Maximum number of concurrent browser contexts held by the pool.
        max_concurrent: Alias for ``max_size`` (defaults to ``4`` when neither is set).
        max_uses: Retire and recycle a context after this many leases.
        max_leases_per_context: Alias for ``max_uses``.
        max_age_seconds: Retire and recycle a context once its age in seconds
            reaches this threshold (``None`` disables age-based rotation).
        acquire_timeout: Default maximum seconds to wait for a free slot in
            ``acquire()`` before raising ``TimeoutError`` (``None`` waits indefinitely).
        proxies: Optional list of proxy URLs or Playwright proxy dicts to rotate
            across contexts (round-robin by default, or sticky when ``sticky_key``
            / ``proxy_key`` is supplied to ``acquire()``).
        proxy_strategy: ``"round_robin"`` (default) or ``"sticky"``.
        health_check: Optional callable ``(context) -> bool`` (sync or async)
            invoked before reusing or returning a context to idle; returning
            ``False`` or raising marks the context unhealthy and replaces it.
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

    @classmethod
    def for_playwright(cls, browser: Any, **options: Any) -> 'ContextPool':
        """Pool ordinary Playwright contexts without automatic location lookups."""
        def create(owner: Any, **kwargs: Any) -> Any:
            if kwargs.get('proxy') is not None:
                kwargs['proxy'] = normalize_proxy(kwargs['proxy'])
            return owner.new_context(**kwargs)

        return cls(browser, new_context_fn=create, **options)

    def __init__(
        self,
        browser: Any,
        *,
        max_size: Optional[int] = None,
        max_concurrent: Optional[int] = None,
        max_uses: Optional[int] = None,
        max_leases_per_context: Optional[int] = None,
        max_age_seconds: Optional[float] = None,
        acquire_timeout: Optional[float] = None,
        proxies: Optional[Sequence[ProxyInput]] = None,
        proxy_strategy: Literal['round_robin', 'sticky'] = 'round_robin',
        health_check: Optional[Callable[[Any], Any]] = None,
        close_pages_on_release: bool = True,
        clear_cookies_on_release: bool = False,
        new_context_fn: Optional[Callable[..., Any]] = None,
        clock: Optional[Callable[[], float]] = None,
        _force_async: Optional[bool] = None,
        **context_options: Any,
    ) -> None:
        if max_size is not None and max_concurrent is not None and max_size != max_concurrent:
            raise ValueError(
                f'max_size ({max_size!r}) and max_concurrent ({max_concurrent!r}) cannot disagree'
            )
        resolved_max_size = max_concurrent if max_concurrent is not None else (4 if max_size is None else max_size)
        if isinstance(resolved_max_size, bool) or not isinstance(resolved_max_size, int) or resolved_max_size < 1:
            raise ValueError(f'max_size must be an integer >= 1, got {resolved_max_size!r}')

        if (
            max_uses is not None
            and max_leases_per_context is not None
            and max_uses != max_leases_per_context
        ):
            raise ValueError(
                f'max_uses ({max_uses!r}) and max_leases_per_context ({max_leases_per_context!r}) cannot disagree'
            )
        resolved_max_uses = max_leases_per_context if max_leases_per_context is not None else max_uses
        if resolved_max_uses is not None and (
            isinstance(resolved_max_uses, bool) or not isinstance(resolved_max_uses, int) or resolved_max_uses < 1
        ):
            raise ValueError(f'max_uses must be an integer >= 1 or None, got {resolved_max_uses!r}')

        if max_age_seconds is not None and (
            isinstance(max_age_seconds, bool)
            or not isinstance(max_age_seconds, (int, float))
            or max_age_seconds <= 0
        ):
            raise ValueError(f'max_age_seconds must be a positive number or None, got {max_age_seconds!r}')

        resolved_timeout = _validate_positive_timeout(acquire_timeout, 'acquire_timeout')

        if proxy_strategy not in ('round_robin', 'sticky'):
            raise ValueError(f"proxy_strategy must be 'round_robin' or 'sticky', got {proxy_strategy!r}")

        self.browser = browser
        self.max_size = resolved_max_size
        self.max_concurrent = resolved_max_size
        self.max_uses = resolved_max_uses
        self.max_leases_per_context = resolved_max_uses
        self.max_age_seconds = float(max_age_seconds) if max_age_seconds is not None else None
        self.acquire_timeout = resolved_timeout
        self.proxy_strategy = proxy_strategy
        self._proxies: List[ProxyInput] = [copy.deepcopy(p) for p in (proxies or [])]
        self._proxy_cursor = 0
        self._health_check = health_check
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
        self._waiting = 0
        self._closed = False
        self._total_created = 0
        self._total_leases = 0
        self._recycled = 0
        self._replaced_unhealthy = 0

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
    def active_count(self) -> int:
        return len(self._active)

    @property
    def waiting_count(self) -> int:
        return self._waiting

    @property
    def size(self) -> int:
        return len(self._idle) + len(self._active)

    @property
    def total_created(self) -> int:
        return self._total_created

    @property
    def total_leases(self) -> int:
        return self._total_leases

    @property
    def recycled(self) -> int:
        return self._recycled

    @property
    def replaced_unhealthy(self) -> int:
        return self._replaced_unhealthy

    @property
    def total_rotated(self) -> int:
        return self._recycled + self._replaced_unhealthy

    def stats(self) -> Dict[str, Any]:
        return {
            'max_size': self.max_size,
            'max_concurrent': self.max_concurrent,
            'size': self.size,
            'active': self.in_use_count,
            'in_use': self.in_use_count,
            'idle': self.idle_count,
            'waiting': self._waiting,
            'creating': self._creating,
            'total_created': self._total_created,
            'total_leases': self._total_leases,
            'total_rotated': self.total_rotated,
            'recycled': self._recycled,
            'replaced_unhealthy': self._replaced_unhealthy,
            'closed': self._closed,
        }

    def invalidate(self, context: Any) -> None:
        """Mark an active ``BrowserContext`` for unhealthy replacement when its lease ends."""
        for entry in list(self._active):
            if entry.context is context:
                entry.invalidated = True
                return

    def _select_proxy_slot(
        self,
        overrides: Dict[str, Any],
        sticky_key: Optional[str],
    ) -> Tuple[Optional[int], Optional[ProxyInput]]:
        if 'proxy' in overrides or not self._proxies:
            return None, overrides.get('proxy', self._default_options.get('proxy'))
        if sticky_key is not None:
            slot = _sticky_proxy_index(sticky_key, len(self._proxies))
            return slot, copy.deepcopy(self._proxies[slot])
        slot = self._proxy_cursor % len(self._proxies)
        self._proxy_cursor = (self._proxy_cursor + 1) % len(self._proxies)
        return slot, copy.deepcopy(self._proxies[slot])

    def _retirement_reason(self, entry: _PoolEntry) -> Optional[Literal['unhealthy', 'recycled']]:
        if entry.invalidated or _is_context_closed(entry.context):
            return 'unhealthy'
        if entry.dedicated:
            return 'recycled'
        if self.max_uses is not None and entry.uses >= self.max_uses:
            return 'recycled'
        if self.max_age_seconds is not None and (self._clock() - entry.created_at) >= self.max_age_seconds:
            return 'recycled'
        return None

    def _record_retirement(self, reason: Literal['unhealthy', 'recycled']) -> None:
        if reason == 'unhealthy':
            self._replaced_unhealthy += 1
        else:
            self._recycled += 1

    def _pop_idle_candidate(self, proxy_slot: Optional[int]) -> Optional[_PoolEntry]:
        if proxy_slot is None:
            return self._idle.popleft() if self._idle else None
        for idx, entry in enumerate(self._idle):
            if entry.proxy_slot == proxy_slot:
                del self._idle[idx]
                return entry
        return None

    def acquire(
        self,
        *,
        timeout: Any = _UNSET,
        sticky_key: Optional[str] = None,
        proxy_key: Optional[str] = None,
        **overrides: Any,
    ) -> Any:
        """Acquire an isolated ``BrowserContext`` lease from the pool.

        Keyword ``overrides`` (such as ``proxy=...`` or ``locale=...``) spawn
        a dedicated context within ``max_concurrent`` that is automatically
        closed on release so per-lease identities never leak back into the pool.
        Pass ``sticky_key`` (or ``proxy_key``) when ``proxies=[...]`` is
        configured to bind leases deterministically to one proxy slot.
        """
        effective_timeout = (
            self.acquire_timeout
            if timeout is _UNSET
            else _validate_positive_timeout(timeout, 'timeout')
        )
        effective_key = sticky_key if sticky_key is not None else proxy_key
        if effective_key is not None:
            effective_key = str(effective_key)
        if self._is_async:
            return _AsyncAcquireHandle(self, overrides, effective_timeout, effective_key)
        entry = self._acquire_sync(overrides, timeout=effective_timeout, sticky_key=effective_key)
        return PooledContext(self, entry)

    # ---- sync implementation ---------------------------------------------------

    def _close_context_sync(self, context: Any) -> None:
        try:
            context.close()
        except Exception:
            pass

    def _check_health_sync(self, context: Any) -> bool:
        if _is_context_closed(context):
            return False
        if self._health_check is None:
            return True
        try:
            return bool(self._health_check(context))
        except Exception:
            return False

    def _prepare_reuse_sync(self, context: Any) -> bool:
        try:
            if self.close_pages_on_release:
                pages = getattr(context, 'pages', None)
                if pages:
                    for page in list(pages() if callable(pages) else pages):
                        page.close()
            if self.clear_cookies_on_release and hasattr(context, 'clear_cookies'):
                context.clear_cookies()
            return self._check_health_sync(context)
        except Exception:
            return False

    def _acquire_sync(
        self,
        overrides: Dict[str, Any],
        *,
        timeout: Optional[float],
        sticky_key: Optional[str],
    ) -> _PoolEntry:
        dedicated = bool(overrides)
        deadline = (self._clock() + timeout) if timeout is not None else None
        selected_slot: Optional[int] = None
        selected_proxy: Optional[ProxyInput] = None
        slot_chosen = False

        while True:
            to_close: list[Any] = []
            chosen: Optional[_PoolEntry] = None
            create_now = False

            with self._cond:
                if self._closed:
                    raise RuntimeError('ContextPool is closed')
                if not slot_chosen:
                    selected_slot, selected_proxy = self._select_proxy_slot(overrides, sticky_key)
                    slot_chosen = True

                if not dedicated:
                    while True:
                        candidate = self._pop_idle_candidate(selected_slot)
                        if candidate is None:
                            break
                        reason = self._retirement_reason(candidate)
                        if reason is not None:
                            self._record_retirement(reason)
                            to_close.append(candidate.context)
                            continue
                        chosen = candidate
                        self._active.add(candidate)
                        break

                if chosen is None and len(self._active) + self._creating < self.max_size:
                    while len(self._idle) + len(self._active) + self._creating >= self.max_size and self._idle:
                        evicted = self._idle.popleft()
                        evict_reason = self._retirement_reason(evicted) or 'recycled'
                        self._record_retirement(evict_reason)
                        to_close.append(evicted.context)
                    self._creating += 1
                    create_now = True

                if chosen is None and not create_now and not to_close:
                    if deadline is not None:
                        remaining = deadline - self._clock()
                        if remaining <= 0:
                            raise TimeoutError(
                                f'Timed out after {timeout}s waiting for a free context '
                                f'(max_concurrent={self.max_concurrent})'
                            )
                    else:
                        remaining = None
                    self._waiting += 1
                    try:
                        self._cond.wait(timeout=remaining)
                    finally:
                        self._waiting -= 1
                    continue

            while to_close:
                self._close_context_sync(to_close.pop())

            if chosen is not None:
                if not self._check_health_sync(chosen.context):
                    with self._cond:
                        self._active.discard(chosen)
                        self._replaced_unhealthy += 1
                        self._cond.notify()
                    self._close_context_sync(chosen.context)
                    continue
                with self._cond:
                    chosen.uses += 1
                    self._total_leases += 1
                return chosen

            if create_now:
                merged = {**self._default_options, **overrides}
                if selected_slot is not None and 'proxy' not in overrides:
                    merged['proxy'] = copy.deepcopy(selected_proxy)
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
                            proxy_slot=selected_slot if not dedicated else None,
                            proxy=copy.deepcopy(merged.get('proxy')),
                        )
                        self._total_created += 1
                        self._total_leases += 1
                        self._active.add(entry)
                        return entry
                if should_abort:
                    self._close_context_sync(ctx)
                    raise RuntimeError('ContextPool is closed')

    def _release_sync(self, entry: _PoolEntry) -> None:
        with self._cond:
            if entry not in self._active:
                return
            self._active.remove(entry)
            reason = self._retirement_reason(entry)
            retire = self._closed or (reason is not None)

        if not retire and not self._prepare_reuse_sync(entry.context):
            retire = True
            reason = 'unhealthy'

        if not retire:
            with self._cond:
                recheck = self._retirement_reason(entry)
                if self._closed or recheck is not None:
                    retire = True
                    reason = recheck or reason
                else:
                    self._idle.append(entry)
                    self._cond.notify()
                    return

        with self._cond:
            if not self._closed:
                self._record_retirement(reason or 'recycled')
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

    async def _check_health_async(self, context: Any) -> bool:
        if _is_context_closed(context):
            return False
        if self._health_check is None:
            return True
        try:
            res = self._health_check(context)
            if inspect.isawaitable(res):
                res = await res
            return bool(res)
        except Exception:
            return False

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
            return await self._check_health_async(context)
        except Exception:
            return False

    async def _acquire_async(
        self,
        overrides: Dict[str, Any],
        *,
        timeout: Optional[float],
        sticky_key: Optional[str],
    ) -> _PoolEntry:
        dedicated = bool(overrides)
        deadline = (self._clock() + timeout) if timeout is not None else None
        selected_slot, selected_proxy = self._select_proxy_slot(overrides, sticky_key)

        while True:
            if self._closed:
                raise RuntimeError('ContextPool is closed')

            to_close: list[Any] = []
            chosen: Optional[_PoolEntry] = None

            if not dedicated:
                while True:
                    candidate = self._pop_idle_candidate(selected_slot)
                    if candidate is None:
                        break
                    reason = self._retirement_reason(candidate)
                    if reason is not None:
                        self._record_retirement(reason)
                        to_close.append(candidate.context)
                        continue
                    self._active.add(candidate)
                    chosen = candidate
                    break

            create_now = False
            if chosen is None and len(self._active) + self._creating < self.max_size:
                while len(self._idle) + len(self._active) + self._creating >= self.max_size and self._idle:
                    evicted = self._idle.popleft()
                    evict_reason = self._retirement_reason(evicted) or 'recycled'
                    self._record_retirement(evict_reason)
                    to_close.append(evicted.context)
                self._creating += 1
                create_now = True

            for stale in to_close:
                await self._close_context_async(stale)

            if chosen is not None:
                if not await self._check_health_async(chosen.context):
                    self._active.discard(chosen)
                    self._replaced_unhealthy += 1
                    await self._close_context_async(chosen.context)
                    self._wake_next_waiter()
                    continue
                chosen.uses += 1
                self._total_leases += 1
                return chosen

            if create_now:
                merged = {**self._default_options, **overrides}
                if selected_slot is not None and 'proxy' not in overrides:
                    merged['proxy'] = copy.deepcopy(selected_proxy)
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
                    proxy_slot=selected_slot if not dedicated else None,
                    proxy=copy.deepcopy(merged.get('proxy')),
                )
                self._total_created += 1
                self._total_leases += 1
                self._active.add(entry)
                return entry

            if deadline is not None:
                remaining = deadline - self._clock()
                if remaining <= 0:
                    raise TimeoutError(
                        f'Timed out after {timeout}s waiting for a free context '
                        f'(max_concurrent={self.max_concurrent})'
                    )
            else:
                remaining = None

            loop = asyncio.get_running_loop()
            fut: asyncio.Future[None] = loop.create_future()
            self._waiters.append(fut)
            self._waiting += 1
            try:
                if remaining is not None:
                    await asyncio.wait_for(fut, timeout=remaining)
                else:
                    await fut
            except TimeoutError:
                try:
                    self._waiters.remove(fut)
                except ValueError:
                    self._wake_next_waiter()
                raise TimeoutError(
                    f'Timed out after {timeout}s waiting for a free context '
                    f'(max_concurrent={self.max_concurrent})'
                ) from None
            except BaseException:
                try:
                    self._waiters.remove(fut)
                except ValueError:
                    self._wake_next_waiter()
                raise
            finally:
                self._waiting -= 1

    async def _release_async(self, entry: _PoolEntry) -> None:
        if entry not in self._active:
            return
        self._active.remove(entry)
        reason = self._retirement_reason(entry)
        retire = self._closed or (reason is not None)

        if not retire and not await self._prepare_reuse_async(entry.context):
            retire = True
            reason = 'unhealthy'

        recheck = self._retirement_reason(entry) if not retire else reason
        if not retire and not self._closed and recheck is None:
            self._idle.append(entry)
            self._wake_next_waiter()
            return

        if not self._closed:
            self._record_retirement(recheck or reason or 'recycled')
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
    """Explicit async twin of ``ContextPool`` for ``AsyncCrimson``."""

    def __init__(self, browser: Any, **kwargs: Any) -> None:
        super().__init__(browser, _force_async=True, **kwargs)


class _SessionManagerBase:
    """Shared configuration, proxy assignment, and accounting for SessionManager twins."""

    def __init__(
        self,
        *,
        profile_manager: Optional[ProfileManager] = None,
        profiles_dir: Optional[Union[str, Path]] = None,
        max_concurrent: int = 4,
        acquire_timeout: Optional[float] = None,
        proxies: Optional[Sequence[ProxyInput]] = None,
        proxy_strategy: Literal['sticky', 'round_robin'] = 'sticky',
        default_launch_options: Optional[Dict[str, Any]] = None,
        launcher: Optional[Callable[..., Any]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        if isinstance(max_concurrent, bool) or not isinstance(max_concurrent, int) or max_concurrent < 1:
            raise ValueError(f'max_concurrent must be an integer >= 1, got {max_concurrent!r}')
        if proxy_strategy not in ('sticky', 'round_robin'):
            raise ValueError(f"proxy_strategy must be 'sticky' or 'round_robin', got {proxy_strategy!r}")

        self.profile_manager = profile_manager or ProfileManager(profiles_dir)
        self.max_concurrent = max_concurrent
        self.acquire_timeout = _validate_positive_timeout(acquire_timeout, 'acquire_timeout')
        self.proxy_strategy = proxy_strategy
        self._proxies: List[ProxyInput] = [copy.deepcopy(p) for p in (proxies or [])]
        self._proxy_cursor = 0
        self._proxy_lock = threading.Lock()
        self._default_launch_options = dict(default_launch_options or {})
        self._launcher = launcher
        self._clock = clock or time.monotonic

        self._active_profiles: Set[str] = set()
        self._active = 0
        self._waiting = 0
        self._total_sessions = 0
        self._failed_sessions = 0
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def _pick_proxy_for_profile(self, profile_id: str) -> Optional[ProxyInput]:
        if not self._proxies:
            return None
        if self.proxy_strategy == 'sticky':
            return copy.deepcopy(self._proxies[_sticky_proxy_index(profile_id, len(self._proxies))])
        with self._proxy_lock:
            proxy = self._proxies[self._proxy_cursor % len(self._proxies)]
            self._proxy_cursor = (self._proxy_cursor + 1) % len(self._proxies)
            return copy.deepcopy(proxy)

    def _prepare_launch_options(
        self,
        profile_id: str,
        profile_proxy: Optional[ProxyInput],
        launch_overrides: Dict[str, Any],
    ) -> Dict[str, Any]:
        merged = {**self._default_launch_options, **launch_overrides}
        if 'proxy' not in merged and not profile_proxy:
            assigned = self._pick_proxy_for_profile(profile_id)
            if assigned is not None:
                merged['proxy'] = assigned
        return merged

    def stats(self) -> Dict[str, Any]:
        return {
            'max_concurrent': self.max_concurrent,
            'active': self._active,
            'waiting': self._waiting,
            'total_sessions': self._total_sessions,
            'failed_sessions': self._failed_sessions,
            'active_profiles': sorted(self._active_profiles),
            'closed': self._closed,
        }


class SessionManager(_SessionManagerBase):
    """Sync orchestrator for concurrent multi-profile persistent browser sessions."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._cond = threading.Condition()

    def _acquire_slot(self, timeout: Optional[float]) -> None:
        deadline = (self._clock() + timeout) if timeout is not None else None
        with self._cond:
            while True:
                if self._closed:
                    raise RuntimeError('SessionManager is closed')
                if self._active < self.max_concurrent:
                    self._active += 1
                    return
                if deadline is not None:
                    remaining = deadline - self._clock()
                    if remaining <= 0:
                        raise TimeoutError(
                            f'Timed out after {timeout}s waiting for a session slot '
                            f'(max_concurrent={self.max_concurrent})'
                        )
                else:
                    remaining = None
                self._waiting += 1
                try:
                    self._cond.wait(timeout=remaining)
                finally:
                    self._waiting -= 1

    def _release_slot(self, profile_id: Optional[str] = None) -> None:
        with self._cond:
            self._active = max(0, self._active - 1)
            if profile_id is not None:
                self._active_profiles.discard(profile_id)
            self._cond.notify()

    @contextmanager
    def open_profile(
        self,
        profile_id: str,
        *,
        create_if_missing: bool = True,
        timeout: Any = _UNSET,
        profile_options: Optional[Dict[str, Any]] = None,
        **launch_overrides: Any,
    ) -> Iterator[Any]:
        """Acquire a concurrency slot and launch ``profile_id`` as a persistent context."""
        effective_timeout = (
            self.acquire_timeout
            if timeout is _UNSET
            else _validate_positive_timeout(timeout, 'timeout')
        )
        self._acquire_slot(effective_timeout)
        try:
            if create_if_missing:
                profile = self.profile_manager.get_or_create(profile_id, **(profile_options or {}))
            else:
                profile = self.profile_manager.get(profile_id)
                if profile is None:
                    raise FileNotFoundError(f"Profile '{profile_id}' does not exist")
            merged_overrides = self._prepare_launch_options(profile_id, profile.proxy, launch_overrides)
            with self._cond:
                self._active_profiles.add(profile_id)
                self._total_sessions += 1
            with profile.launch(launcher=self._launcher, **merged_overrides) as context:
                yield context
        except BaseException:
            with self._cond:
                self._failed_sessions += 1
            raise
        finally:
            self._release_slot(profile_id)

    def run_profiles(
        self,
        profile_ids: Sequence[str],
        worker_fn: Callable[[str, Any], Any],
        *,
        max_workers: Optional[int] = None,
        **open_kwargs: Any,
    ) -> List[Any]:
        """Run ``worker_fn(profile_id, context)`` across ``profile_ids`` bounded by ``max_concurrent``."""
        ids = list(profile_ids)
        if not ids:
            return []
        pool_workers = max(1, min(max_workers or self.max_concurrent, len(ids)))

        def _run_one(pid: str) -> Any:
            with self.open_profile(pid, **open_kwargs) as context:
                return worker_fn(pid, context)

        with ThreadPoolExecutor(max_workers=pool_workers) as executor:
            return list(executor.map(_run_one, ids))

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    def __enter__(self) -> 'SessionManager':
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class AsyncSessionManager(_SessionManagerBase):
    """Async orchestrator for concurrent multi-profile persistent browser sessions."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._waiters: Deque[asyncio.Future[None]] = deque()

    def _wake_next_waiter(self) -> None:
        while self._waiters:
            fut = self._waiters.popleft()
            if not fut.done():
                fut.set_result(None)
                return

    async def _acquire_slot(self, timeout: Optional[float]) -> None:
        deadline = (self._clock() + timeout) if timeout is not None else None
        while True:
            if self._closed:
                raise RuntimeError('AsyncSessionManager is closed')
            if self._active < self.max_concurrent:
                self._active += 1
                return
            if deadline is not None:
                remaining = deadline - self._clock()
                if remaining <= 0:
                    raise TimeoutError(
                        f'Timed out after {timeout}s waiting for a session slot '
                        f'(max_concurrent={self.max_concurrent})'
                    )
            else:
                remaining = None
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[None] = loop.create_future()
            self._waiters.append(fut)
            self._waiting += 1
            try:
                if remaining is not None:
                    await asyncio.wait_for(fut, timeout=remaining)
                else:
                    await fut
            except TimeoutError:
                try:
                    self._waiters.remove(fut)
                except ValueError:
                    self._wake_next_waiter()
                raise TimeoutError(
                    f'Timed out after {timeout}s waiting for a session slot '
                    f'(max_concurrent={self.max_concurrent})'
                ) from None
            except BaseException:
                try:
                    self._waiters.remove(fut)
                except ValueError:
                    self._wake_next_waiter()
                raise
            finally:
                self._waiting -= 1

    def _release_slot(self, profile_id: Optional[str] = None) -> None:
        self._active = max(0, self._active - 1)
        if profile_id is not None:
            self._active_profiles.discard(profile_id)
        self._wake_next_waiter()

    @asynccontextmanager
    async def open_profile(
        self,
        profile_id: str,
        *,
        create_if_missing: bool = True,
        timeout: Any = _UNSET,
        profile_options: Optional[Dict[str, Any]] = None,
        **launch_overrides: Any,
    ) -> AsyncIterator[Any]:
        """Acquire a concurrency slot and launch ``profile_id`` as an async persistent context."""
        effective_timeout = (
            self.acquire_timeout
            if timeout is _UNSET
            else _validate_positive_timeout(timeout, 'timeout')
        )
        await self._acquire_slot(effective_timeout)
        try:
            if create_if_missing:
                profile = await asyncio.to_thread(
                    self.profile_manager.get_or_create, profile_id, **(profile_options or {})
                )
            else:
                profile = await asyncio.to_thread(self.profile_manager.get, profile_id)
                if profile is None:
                    raise FileNotFoundError(f"Profile '{profile_id}' does not exist")
            merged_overrides = self._prepare_launch_options(profile_id, profile.proxy, launch_overrides)
            self._active_profiles.add(profile_id)
            self._total_sessions += 1
            async with profile.async_launch(launcher=self._launcher, **merged_overrides) as context:
                yield context
        except BaseException:
            self._failed_sessions += 1
            raise
        finally:
            self._release_slot(profile_id)

    async def run_profiles(
        self,
        profile_ids: Sequence[str],
        worker_fn: Callable[[str, Any], Any],
        **open_kwargs: Any,
    ) -> List[Any]:
        """Run ``worker_fn(profile_id, context)`` concurrently across ``profile_ids``."""

        async def _run_one(pid: str) -> Any:
            async with self.open_profile(pid, **open_kwargs) as context:
                res = worker_fn(pid, context)
                return (await res) if inspect.isawaitable(res) else res

        return list(await asyncio.gather(*(_run_one(pid) for pid in profile_ids)))

    async def close(self) -> None:
        self._closed = True
        while self._waiters:
            fut = self._waiters.popleft()
            if not fut.done():
                fut.set_exception(RuntimeError('AsyncSessionManager is closed'))

    async def __aenter__(self) -> 'AsyncSessionManager':
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()


__all__ = [
    'AsyncContextPool',
    'AsyncPooledContext',
    'AsyncSessionManager',
    'ContextPool',
    'PooledContext',
    'SessionManager',
]
