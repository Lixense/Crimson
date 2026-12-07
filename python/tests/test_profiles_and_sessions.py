"""Tests for ProfileManager, CrimsonProfile, exclusive locking, zip export/import,
upgraded ContextPool/AsyncContextPool, and SessionManager/AsyncSessionManager."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, contextmanager
import json
import os
from pathlib import Path
import socket
import threading
import time
import zipfile

import pytest

import crimson
from crimson import (
    AsyncContextPool,
    AsyncSessionManager,
    ContextPool,
    CrimsonProfile,
    ProfileLockedError,
    ProfileManager,
    SessionManager,
    run_doctor,
)
from crimson.fingerprints import Screen
from crimson.profiles import validate_profile_id


def _fake_fp(os_name: str = 'windows', seed: int = 1) -> dict:
    if os_name == 'linux':
        ua = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36'
        platform = 'Linux x86_64'
    elif os_name == 'macos':
        ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36'
        platform = 'MacIntel'
    else:
        ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36'
        platform = 'Win32'
    return {
        'navigator': {'userAgent': ua, 'platform': platform, 'hardwareConcurrency': 8},
        'screen': {'width': 1920, 'height': 1080, 'availWidth': 1920, 'availHeight': 1040, 'colorDepth': 24, 'devicePixelRatio': 1},
        'gpu': {'vendor': 'Google Inc. (NVIDIA)', 'renderer': f'ANGLE (NVIDIA, Fake GPU {seed}, D3D11)'},
    }


def _make_manager(tmp_path: Path) -> ProfileManager:
    counter = [0]

    def draw_fn(target_os, screen, window, webgl_config, language, cpu):
        counter[0] += 1
        os_str = target_os if isinstance(target_os, str) else 'windows'
        return _fake_fp(os_str, counter[0])

    return ProfileManager(tmp_path / 'profiles', fingerprint_fn=draw_fn)


# ---- Public exports --------------------------------------------------------


def test_public_exports_include_profiles_sessions_and_doctor():
    for symbol in (
        'ProfileManager',
        'CrimsonProfile',
        'ProfileLockedError',
        'SessionManager',
        'AsyncSessionManager',
        'run_doctor',
    ):
        assert symbol in crimson.__all__
        assert getattr(crimson, symbol) is not None
    assert callable(run_doctor)


# ---- ProfileManager & CrimsonProfile ---------------------------------------


@pytest.mark.parametrize(
    'bad_id',
    [
        '',
        '.',
        '..',
        '../escape',
        '..\\escape',
        'nested/id',
        'nested\\id',
        'has space',
        '-leading-dash',
        'null\x00byte',
        'CON',
        'nul.txt',
        'COM1',
        'a' * 129,
    ],
)
def test_profile_id_rejects_traversal_and_invalid_names(tmp_path: Path, bad_id: str):
    mgr = _make_manager(tmp_path)
    with pytest.raises(ValueError):
        validate_profile_id(bad_id)
    with pytest.raises(ValueError):
        mgr.create(bad_id)
    with pytest.raises(ValueError):
        mgr.get(bad_id)


def test_profile_lifecycle_identity_pinning_clone_and_update(tmp_path: Path):
    mgr = _make_manager(tmp_path)

    p1 = mgr.create(
        'acc-01',
        os='windows',
        screen=Screen(min_width=1280, max_width=1920, min_height=720, max_height=1080),
        window=(1366, 768),
        locale='en-US',
        proxy='socks5://alice:pw@198.51.100.10:1080',
        tags=['ecom', 'us'],
        notes='Primary storefront account',
    )
    assert p1.profile_id == 'acc-01'
    assert p1.metadata_path.is_file()
    assert p1.user_data_dir.is_dir()
    assert p1.last_used_at is None

    # Re-opening across restarts returns identical pinned identity.
    reopened = mgr.get('acc-01')
    assert reopened is not None
    assert reopened.fingerprint == p1.fingerprint
    assert reopened.os == 'windows'
    assert reopened.window == (1366, 768)
    assert reopened.locale == 'en-US'
    assert reopened.proxy == 'socks5://alice:pw@198.51.100.10:1080'
    assert reopened.tags == ['ecom', 'us']
    assert reopened.notes == 'Primary storefront account'

    # get_or_create returns existing without regenerating fingerprint.
    same = mgr.get_or_create('acc-01', os='linux')
    assert same.fingerprint == p1.fingerprint
    assert same.os == 'windows'

    # Persist cookie data inside user_data and clone to acc-02.
    (p1.user_data_dir / 'Default').mkdir(parents=True, exist_ok=True)
    (p1.user_data_dir / 'Default' / 'Cookies').write_bytes(b'sqlite-cookie-blob')
    (p1.user_data_dir / 'SingletonLock').write_text('transient', encoding='utf-8')

    cloned = mgr.clone('acc-01', 'acc-02', tags=['backup'], notes='Cloned account')
    assert cloned.profile_id == 'acc-02'
    assert cloned.fingerprint == p1.fingerprint
    assert (cloned.user_data_dir / 'Default' / 'Cookies').read_bytes() == b'sqlite-cookie-blob'
    assert not (cloned.user_data_dir / 'SingletonLock').exists()
    assert not cloned.lock_path.exists()
    assert cloned.tags == ['backup']

    # Update metadata & list filtering.
    cloned.update(notes='Updated note', tags=['backup', 'eu'])
    assert [p.profile_id for p in mgr.list()] == ['acc-01', 'acc-02']
    assert [p.profile_id for p in mgr.list(tag='eu')] == ['acc-02']

    assert mgr.delete('acc-02') is True
    assert mgr.delete('acc-02') is False
    assert mgr.get('acc-02') is None


def test_profile_exclusive_lock_in_process_cross_process_and_stale_recovery(tmp_path: Path):
    mgr = _make_manager(tmp_path)
    profile = mgr.create('acc-lock', os='windows')

    # In-process double acquisition fails immediately.
    with profile.acquire_lock() as lock:
        assert lock.acquired is True
        assert profile.is_locked() is True
        lock_data = json.loads(profile.lock_path.read_text(encoding='utf-8'))
        assert lock_data['pid'] == os.getpid()
        assert lock_data['host'] == socket.gethostname()
        assert 'acquired_at' in lock_data

        with pytest.raises(ProfileLockedError) as exc_info:
            profile.acquire_lock()
        assert exc_info.value.profile_id == 'acc-lock'
        assert exc_info.value.owner_pid == os.getpid()

        # Deleting a locked profile is refused unless force=True.
        with pytest.raises(ProfileLockedError):
            mgr.delete('acc-lock')

    assert profile.is_locked() is False
    assert not profile.lock_path.exists()

    # Cross-process live PID lock file raises ProfileLockedError.
    profile.lock_path.write_text(
        json.dumps({'pid': os.getpid(), 'host': socket.gethostname(), 'acquired_at': '2026-01-01T00:00:00Z'}),
        encoding='utf-8',
    )
    assert profile.is_locked() is True
    with pytest.raises(ProfileLockedError):
        profile.acquire_lock()

    # Remote host lock file cannot be verified as dead -> raises ProfileLockedError.
    profile.lock_path.write_text(
        json.dumps({'pid': 99999999, 'host': 'other-vps-node', 'acquired_at': '2026-01-01T00:00:00Z'}),
        encoding='utf-8',
    )
    assert profile.is_locked() is True
    with pytest.raises(ProfileLockedError):
        profile.acquire_lock()

    # Dead local PID lock file is automatically recovered!
    profile.lock_path.write_text(
        json.dumps({'pid': 99999999, 'host': socket.gethostname(), 'acquired_at': '2026-01-01T00:00:00Z'}),
        encoding='utf-8',
    )
    assert profile.is_locked() is False
    with profile.acquire_lock() as recovered:
        assert recovered.acquired is True
        assert recovered.pid == os.getpid()
    assert not profile.lock_path.exists()


def test_profile_launch_and_async_launch_auto_geoip_and_lock_release(tmp_path: Path):
    mgr = _make_manager(tmp_path)
    profile = mgr.create(
        'acc-launch',
        os='windows',
        locale='de-DE',
        proxy='http://u:p@198.51.100.20:8080',
    )

    seen_calls: list[dict] = []

    @contextmanager
    def fake_sync_launcher(**kwargs):
        seen_calls.append(kwargs)
        assert profile.is_locked() is True
        yield {'fake_context': True, 'kwargs': kwargs}

    with profile.launch(launcher=fake_sync_launcher, headless=True) as ctx:
        assert ctx['fake_context'] is True
        assert seen_calls[-1]['persistent_context'] is True
        assert seen_calls[-1]['user_data_dir'] == str(profile.user_data_dir)
        assert seen_calls[-1]['proxy'] == 'http://u:p@198.51.100.20:8080'
        assert seen_calls[-1]['geoip'] is True
        assert seen_calls[-1]['fingerprint'] == profile.fingerprint
        assert profile.last_used_at is not None

    # Lock cleanly released after context exit.
    assert profile.is_locked() is False
    persisted = mgr.get('acc-launch')
    assert persisted is not None and persisted.last_used_at == profile.last_used_at

    # Explicit geoip=False is respected even when proxy is set.
    with profile.launch(launcher=fake_sync_launcher, geoip=False):
        assert seen_calls[-1]['geoip'] is False

    # Failed launch still releases lock cleanly.
    @contextmanager
    def failing_launcher(**_kwargs):
        raise RuntimeError('launch boom')
        yield  # pragma: no cover

    with pytest.raises(RuntimeError, match='launch boom'):
        with profile.launch(launcher=failing_launcher):
            pass
    assert profile.is_locked() is False

    # Async launch mirrors sync behavior identically.
    async def run_async() -> None:
        @asynccontextmanager
        async def fake_async_launcher(**kwargs):
            seen_calls.append(kwargs)
            assert profile.is_locked() is True
            yield {'async_context': True, 'kwargs': kwargs}

        async with mgr.async_launch('acc-launch', launcher=fake_async_launcher) as ctx:
            assert ctx['async_context'] is True
            assert seen_calls[-1]['persistent_context'] is True
            assert seen_calls[-1]['geoip'] is True

        assert profile.is_locked() is False

    asyncio.run(run_async())


def test_profile_export_import_archive_and_zip_slip_guard(tmp_path: Path):
    mgr_src = _make_manager(tmp_path / 'node-a')
    profile = mgr_src.create('acc-vps', os='windows', tags=['prod'], notes='Move me')
    (profile.user_data_dir / 'Default').mkdir(parents=True, exist_ok=True)
    (profile.user_data_dir / 'Default' / 'Local Storage.dat').write_bytes(b'persisted-ls-data')
    (profile.user_data_dir / 'SingletonLock').write_text('ignore-me', encoding='utf-8')

    archive = tmp_path / 'exports' / 'acc-vps.zip'
    out_path = mgr_src.export_archive('acc-vps', archive)
    assert out_path == archive and archive.is_file()

    with zipfile.ZipFile(archive, 'r') as zf:
        names = set(zf.namelist())
        assert 'profile.json' in names
        assert 'user_data/Default/Local Storage.dat' in names
        assert 'profile.lock' not in names
        assert 'user_data/SingletonLock' not in names

    # Import onto another node under a new profile ID.
    mgr_dst = _make_manager(tmp_path / 'node-b')
    imported = mgr_dst.import_archive(archive, profile_id='acc-vps-copy')
    assert imported.profile_id == 'acc-vps-copy'
    assert imported.fingerprint == profile.fingerprint
    assert imported.tags == ['prod']
    assert (imported.user_data_dir / 'Default' / 'Local Storage.dat').read_bytes() == b'persisted-ls-data'

    # Duplicate import fails without overwrite=True.
    with pytest.raises(FileExistsError):
        mgr_dst.import_archive(archive, profile_id='acc-vps-copy')
    overwritten = mgr_dst.import_archive(archive, profile_id='acc-vps-copy', overwrite=True)
    assert overwritten.profile_id == 'acc-vps-copy'

    # Malicious Zip Slip archive is rejected before writing anything.
    evil_zip = tmp_path / 'evil.zip'
    with zipfile.ZipFile(evil_zip, 'w') as zf:
        zf.writestr('profile.json', json.dumps(profile.to_dict()))
        zf.writestr('../escaped.txt', 'pwned')
    with pytest.raises(ValueError, match='traversal'):
        mgr_dst.import_archive(evil_zip, profile_id='evil-test')
    assert not (tmp_path / 'node-b' / 'profiles' / 'escaped.txt').exists()


# ---- Upgraded ContextPool & AsyncContextPool -------------------------------


class _FakeCtx:
    def __init__(self, idx: int, options: dict) -> None:
        self.idx = idx
        self.options = options
        self.pages: list = []
        self._closed = False
        self.healthy = True

    async def close(self) -> None:
        self._closed = True


class _SyncFakeCtx:
    def __init__(self, idx: int, options: dict) -> None:
        self.idx = idx
        self.options = options
        self.pages: list = []
        self._closed = False
        self.healthy = True

    def close(self) -> None:
        self._closed = True


class _AsyncFakeBrowser:
    async def new_context(self, **kwargs):
        return kwargs


def test_async_context_pool_high_concurrency_timeout_proxies_and_health():
    async def run() -> None:
        created: list[_FakeCtx] = []

        async def make(_browser, **opts):
            await asyncio.sleep(0.002)
            ctx = _FakeCtx(len(created), opts)
            created.append(ctx)
            return ctx

        # 1. Multiplex 40 concurrent tasks across max_concurrent=4 with max_leases_per_context=4.
        async with AsyncContextPool(
            _AsyncFakeBrowser(),
            max_concurrent=4,
            max_leases_per_context=4,
            new_context_fn=make,
        ) as pool:
            active = 0
            peak = 0
            saw_waiting = False

            async def task(i: int) -> int:
                nonlocal active, peak, saw_waiting
                if pool.waiting_count > 0:
                    saw_waiting = True
                async with pool.acquire() as ctx:
                    active += 1
                    peak = max(peak, active)
                    if pool.stats()['waiting'] > 0:
                        saw_waiting = True
                    await asyncio.sleep(0.004)
                    active -= 1
                    return ctx.idx

            results = await asyncio.gather(*(task(i) for i in range(40)))
            assert len(results) == 40
            assert peak == 4
            assert saw_waiting is True
            st = pool.stats()
            assert st['max_concurrent'] == 4
            assert st['total_leases'] == 40
            assert st['recycled'] >= 7
            assert st['total_created'] == st['recycled'] + st['idle']
            assert st['replaced_unhealthy'] == 0
            assert st['active'] == 0 and st['waiting'] == 0
            # No context ever exceeded max_leases_per_context=4.
            from collections import Counter
            assert max(Counter(results).values()) <= 4

        # 2. Acquire timeout raises TimeoutError cleanly without leaking waiters.
        async with AsyncContextPool(
            _AsyncFakeBrowser(),
            max_concurrent=1,
            acquire_timeout=0.04,
            new_context_fn=make,
        ) as pool:
            lease = await pool.acquire()
            with pytest.raises(TimeoutError):
                await pool.acquire(timeout=0.03)
            assert pool.stats()['waiting'] == 0
            await lease.release()
            # Pool remains healthy after timeout.
            async with pool.acquire() as ctx:
                assert ctx is lease.context

        # 3. Proxy rotation (round-robin & sticky-per-key) + per-lease override.
        proxies = ['http://p1:8080', 'http://p2:8080', 'http://p3:8080']
        async with AsyncContextPool(
            _AsyncFakeBrowser(),
            max_concurrent=3,
            proxies=proxies,
            new_context_fn=make,
        ) as pool:
            seen_rr = []
            for _ in range(6):
                lease = await pool.acquire()
                seen_rr.append(lease.proxy)
                await lease.release()
            assert seen_rr == [*proxies, *proxies]
            # Warm contexts per proxy slot were reused (only 3 created for 6 leases).
            assert pool.total_created == 3

            # Sticky key always selects the exact same proxy.
            l_a1 = await pool.acquire(sticky_key='tenant-alpha')
            p_a1 = l_a1.proxy
            await l_a1.release()
            l_a2 = await pool.acquire(sticky_key='tenant-alpha')
            assert l_a2.proxy == p_a1
            await l_a2.release()

            # Explicit per-lease proxy override spawns dedicated context and retires on release.
            override_lease = await pool.acquire(proxy='socks5://special:1080')
            assert override_lease.proxy == 'socks5://special:1080'
            assert override_lease.context.options['proxy'] == 'socks5://special:1080'
            await override_lease.release()
            assert override_lease.context._closed is True

        # 4. Unhealthy / unexpectedly closed context is auto-replaced.
        async with AsyncContextPool(
            _AsyncFakeBrowser(),
            max_concurrent=2,
            health_check=lambda ctx: ctx.healthy,
            new_context_fn=make,
        ) as pool:
            async with pool.acquire() as ctx0:
                first_ctx = ctx0
            # Simulate crash while idle.
            first_ctx._closed = True
            async with pool.acquire() as ctx1:
                assert ctx1 is not first_ctx
                assert pool.stats()['replaced_unhealthy'] == 1
                # Mark unhealthy during lease so release retires it.
                ctx1.healthy = False
            assert ctx1._closed is True
            assert pool.stats()['replaced_unhealthy'] == 2
            assert pool.stats()['idle'] == 0

    asyncio.run(run())


def test_sync_context_pool_timeout_and_unhealthy_replacement():
    created: list[_SyncFakeCtx] = []

    def make(_browser, **opts):
        ctx = _SyncFakeCtx(len(created), opts)
        created.append(ctx)
        return ctx

    with ContextPool(
        object(),
        max_concurrent=1,
        acquire_timeout=0.05,
        new_context_fn=make,
    ) as pool:
        lease = pool.acquire()
        err: list[BaseException] = []

        def contender():
            try:
                pool.acquire(timeout=0.03)
            except BaseException as exc:
                err.append(exc)

        t = threading.Thread(target=contender)
        t.start()
        t.join(timeout=2)
        assert len(err) == 1 and isinstance(err[0], TimeoutError)
        assert pool.stats()['waiting'] == 0

        # Simulate closed context during lease -> replaced_unhealthy.
        lease.context._closed = True
        lease.release()
        assert pool.stats()['replaced_unhealthy'] == 1

        with pool.acquire() as fresh:
            assert fresh is not lease.context


# ---- SessionManager & AsyncSessionManager ----------------------------------


def test_session_manager_sync_and_async_concurrency_locks_and_proxies(tmp_path: Path):
    mgr = _make_manager(tmp_path)

    @contextmanager
    def sync_launcher(**kwargs):
        time.sleep(0.01)
        yield {'kwargs': kwargs}

    with SessionManager(
        profile_manager=mgr,
        max_concurrent=2,
        acquire_timeout=1.0,
        proxies=['http://p1:8080', 'http://p2:8080'],
        proxy_strategy='sticky',
        default_launch_options={'headless': True},
        launcher=sync_launcher,
    ) as sm:
        profile_ids = [f'acc-{i:02d}' for i in range(6)]
        active = 0
        peak = 0
        lock = threading.Lock()

        def worker(pid: str, ctx: dict):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.015)
            with lock:
                active -= 1
            return (pid, ctx['kwargs']['proxy'], ctx['kwargs']['geoip'], ctx['kwargs']['persistent_context'])

        results = sm.run_profiles(profile_ids, worker)
        assert [r[0] for r in results] == profile_ids
        assert peak <= 2
        assert all(r[2] is True and r[3] is True for r in results)

        # Sticky proxy assignment gives the same profile the same proxy on reopen.
        with sm.open_profile('acc-00') as ctx_again:
            assert ctx_again['kwargs']['proxy'] == results[0][1]

        # Concurrent duplicate open of the SAME profile fails with ProfileLockedError
        # without leaking the concurrency slot.
        with sm.open_profile('acc-00'):
            with pytest.raises(ProfileLockedError):
                with sm.open_profile('acc-00'):
                    pass
            assert sm.stats()['active'] == 1

        assert sm.stats()['active'] == 0
        assert sm.stats()['failed_sessions'] >= 1

    # AsyncSessionManager tests
    async def run_async() -> None:
        @asynccontextmanager
        async def async_launcher(**kwargs):
            await asyncio.sleep(0.005)
            yield {'kwargs': kwargs}

        async with AsyncSessionManager(
            profile_manager=mgr,
            max_concurrent=2,
            acquire_timeout=0.5,
            proxies=['http://pa:8080', 'http://pb:8080'],
            launcher=async_launcher,
        ) as asm:
            active = 0
            peak = 0

            async def async_worker(pid: str, ctx: dict):
                nonlocal active, peak
                active += 1
                peak = max(peak, active)
                await asyncio.sleep(0.01)
                active -= 1
                return (pid, ctx['kwargs']['user_data_dir'])

            out = await asm.run_profiles(['a1', 'a2', 'a3', 'a4', 'a5'], async_worker)
            assert [row[0] for row in out] == ['a1', 'a2', 'a3', 'a4', 'a5']
            assert peak == 2
            assert asm.stats()['active'] == 0
            assert asm.stats()['total_sessions'] == 5

            # Timeout when all slots are occupied.
            async with asm.open_profile('a1'):
                async with asm.open_profile('a2'):
                    with pytest.raises(TimeoutError):
                        async with asm.open_profile('a3', timeout=0.03):
                            pass

    asyncio.run(run_async())


def test_legacy_saved_profile_with_avast_gls_ua_is_sanitized_on_launch(tmp_path: Path):
    mgr = _make_manager(tmp_path)
    legacy_fp = _fake_fp('windows', 7)
    legacy_fp['navigator']['userAgent'] = (
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
        '(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 GLS/100.10.9939.100'
    )
    profile = mgr.create(
        'legacy-avast',
        os='windows',
        fingerprint=legacy_fp,
        config={
            'navigator.userAgent': (
                'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                '(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 GLS/100.10.9939.100'
            )
        },
    )
    kwargs = profile.launch_kwargs()
    assert kwargs['fingerprint']['navigator']['userAgent'] == (
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
        '(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36'
    )
    assert kwargs['config']['navigator.userAgent'] == (
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
        '(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36'
    )
