"""Persistent anti-detect browser profile management with cross-process locking.

Stores named profiles on disk (``<INSTALL_DIR>/profiles/<profile_id>/`` by
default, or a caller-chosen ``profiles_dir``). Each profile pairs:

- ``profile.json`` — the pinned machine identity (``os``, ``screen``, ``window``,
  ``locale``, drawn ``fingerprint``, pinned ``config`` keys), default ``proxy``,
  ``tags``, ``notes``, and timestamps so reopening ``"acc-01"`` across restarts
  keeps one coherent machine identity.
- ``user_data/`` — the Chromium persistent profile directory passed to
  ``persistent_context=True`` (persisting cookies, IndexedDB, localStorage, and
  HTTP cache, avoiding ephemeral incognito detection).
- ``profile.lock`` — an exclusive cross-process + in-process lock recording
  ``{pid, host, acquired_at}`` with dead-process recovery so concurrent workers
  never corrupt the same ``user_data/`` directory.
"""

from __future__ import annotations

from contextlib import asynccontextmanager, contextmanager
import copy
import ctypes
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sys
import tempfile
import threading
import time
from typing import Any, AsyncIterator, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union
import zipfile

from .clienthints import non_chrome_ua_token, retarget_user_agent
from .fingerprints import OS_KEYS, OS_NAMES, Screen, fingerprint_os
from .pkgman import INSTALL_DIR, OS_NAME
from .utils import ProxyInput, check_valid_os, draw_fingerprint

_SCHEMA_VERSION = 1
_PROFILE_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        'CON',
        'PRN',
        'AUX',
        'NUL',
        *(f'COM{i}' for i in range(1, 10)),
        *(f'LPT{i}' for i in range(1, 10)),
    }
)
_TRANSIENT_USER_DATA_FILES = frozenset(
    {
        'SingletonLock',
        'SingletonCookie',
        'SingletonSocket',
        'lockfile',
        'LOCK',
    }
)
_UNSET = object()

# In-process lock registry so two threads/tasks in the same process cannot open
# the same profile concurrently even though os.getpid() is alive.
_IN_PROCESS_GUARD = threading.Lock()
_ACTIVE_LOCKS: Dict[str, str] = {}


class ProfileLockedError(RuntimeError):
    """Raised when a profile is already locked by an active local or remote worker."""

    def __init__(
        self,
        profile_id: str,
        lock_path: Path,
        *,
        owner_pid: Optional[int] = None,
        owner_host: Optional[str] = None,
        acquired_at: Optional[str] = None,
        message: Optional[str] = None,
    ) -> None:
        self.profile_id = profile_id
        self.lock_path = lock_path
        self.owner_pid = owner_pid
        self.owner_host = owner_host
        self.acquired_at = acquired_at
        if message is None:
            owner_parts = []
            if owner_pid is not None:
                owner_parts.append(f'pid={owner_pid}')
            if owner_host:
                owner_parts.append(f'host={owner_host}')
            if acquired_at:
                owner_parts.append(f'acquired_at={acquired_at}')
            suffix = f" ({', '.join(owner_parts)})" if owner_parts else ''
            message = f"Profile '{profile_id}' is already locked{suffix}: {lock_path}"
        super().__init__(message)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_key(path: Path) -> str:
    try:
        resolved = path.resolve()
    except OSError:
        resolved = Path(os.path.abspath(str(path)))
    key = str(resolved)
    return key.lower() if sys.platform == 'win32' else key


def validate_profile_id(profile_id: str) -> str:
    """Validate a profile identifier against path traversal and reserved names."""
    if not isinstance(profile_id, str):
        raise ValueError(f'profile_id must be a string, got {type(profile_id).__name__}')
    if (
        not profile_id
        or profile_id in ('.', '..')
        or '/' in profile_id
        or '\\' in profile_id
        or '\x00' in profile_id
        or not _PROFILE_ID_RE.fullmatch(profile_id)
    ):
        raise ValueError(
            f'Invalid profile_id {profile_id!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$ '
            'with no path separators or traversal segments.'
        )
    stem = profile_id.split('.', 1)[0].upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        raise ValueError(f'Invalid profile_id {profile_id!r}: reserved OS filename.')
    return profile_id


def _resolve_profile_dir(profiles_dir: Path, profile_id: str) -> Path:
    validate_profile_id(profile_id)
    root = profiles_dir.resolve()
    candidate = (root / profile_id).resolve()
    if candidate.parent != root or candidate.name != profile_id:
        raise ValueError(f'Invalid profile_id {profile_id!r}: resolves outside profiles_dir.')
    return candidate


def _is_pid_alive(pid: int) -> bool:
    """Return True if ``pid`` refers to a live OS process on the current host."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    if sys.platform == 'win32':
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        process_query_limited_info = 0x1000
        still_active = 259
        error_access_denied = 5
        handle = kernel32.OpenProcess(process_query_limited_info, False, pid)
        if not handle:
            return ctypes.get_last_error() == error_access_denied
        try:
            exit_code = ctypes.c_ulong(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == still_active
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _read_lock_metadata(lock_path: Path) -> Optional[Dict[str, Any]]:
    try:
        raw = lock_path.read_text(encoding='utf-8').strip()
    except OSError:
        return None
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _is_lock_stale(meta: Optional[Dict[str, Any]], lock_path: Path) -> bool:
    """Determine whether an on-disk lock file belongs to a dead local process."""
    if meta is None:
        # An empty/corrupt file could be mid-write; wait briefly before recovering.
        try:
            age = time.time() - lock_path.stat().st_mtime
        except OSError:
            return True
        return age >= 0.5
    host = meta.get('host')
    pid = meta.get('pid')
    local_host = socket.gethostname()
    if host and host != local_host:
        return False
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return True
    return not _is_pid_alive(pid)


def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.', suffix='.tmp', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write('\n')
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _serialize_screen(screen: Optional[Union[Screen, Dict[str, Any]]]) -> Optional[Dict[str, Optional[int]]]:
    if screen is None:
        return None
    if isinstance(screen, Screen):
        return {
            'min_width': screen.min_width,
            'max_width': screen.max_width,
            'min_height': screen.min_height,
            'max_height': screen.max_height,
        }
    if isinstance(screen, dict):
        return {
            'min_width': screen.get('min_width', screen.get('minWidth')),
            'max_width': screen.get('max_width', screen.get('maxWidth')),
            'min_height': screen.get('min_height', screen.get('minHeight')),
            'max_height': screen.get('max_height', screen.get('maxHeight')),
        }
    raise TypeError(f'screen must be a Screen, dict, or None, got {type(screen).__name__}')


def _deserialize_screen(data: Optional[Dict[str, Any]]) -> Optional[Screen]:
    if not data:
        return None
    return Screen(
        min_width=data.get('min_width', data.get('minWidth')),
        max_width=data.get('max_width', data.get('maxWidth')),
        min_height=data.get('min_height', data.get('minHeight')),
        max_height=data.get('max_height', data.get('maxHeight')),
    )


def _normalize_window(window: Optional[Sequence[int]]) -> Optional[Tuple[int, int]]:
    if window is None:
        return None
    if len(window) != 2:
        raise ValueError(f'window must be a (width, height) pair, got {window!r}')
    w, h = int(window[0]), int(window[1])
    if w <= 0 or h <= 0:
        raise ValueError(f'window dimensions must be positive, got {window!r}')
    return (w, h)


class ProfileLock:
    """Exclusive cross-process + in-process lock backed by ``profile.lock``."""

    def __init__(self, profile_id: str, lock_path: Path) -> None:
        self.profile_id = profile_id
        self.lock_path = lock_path
        self._key = _canonical_key(lock_path)
        self._token = secrets.token_hex(16)
        self._acquired = False
        self.pid: Optional[int] = None
        self.host: Optional[str] = None
        self.acquired_at: Optional[str] = None

    @property
    def acquired(self) -> bool:
        return self._acquired

    def acquire(self) -> 'ProfileLock':
        if self._acquired:
            return self
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        with _IN_PROCESS_GUARD:
            if self._key in _ACTIVE_LOCKS:
                meta = _read_lock_metadata(self.lock_path) or {}
                raise ProfileLockedError(
                    self.profile_id,
                    self.lock_path,
                    owner_pid=meta.get('pid', os.getpid()),
                    owner_host=meta.get('host', socket.gethostname()),
                    acquired_at=meta.get('acquired_at'),
                )
            _ACTIVE_LOCKS[self._key] = self._token

        try:
            pid = os.getpid()
            host = socket.gethostname()
            acquired_at = _utc_now_iso()
            payload = json.dumps(
                {
                    'pid': pid,
                    'host': host,
                    'acquired_at': acquired_at,
                    'token': self._token,
                },
                sort_keys=True,
            ).encode('utf-8')

            for attempt in range(4):
                try:
                    fd = os.open(
                        str(self.lock_path),
                        os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                        0o600,
                    )
                except FileExistsError:
                    meta = _read_lock_metadata(self.lock_path)
                    if meta is None and attempt == 0:
                        time.sleep(0.02)
                        meta = _read_lock_metadata(self.lock_path)
                    if _is_lock_stale(meta, self.lock_path):
                        try:
                            self.lock_path.unlink()
                        except FileNotFoundError:
                            pass
                        except OSError as err:
                            raise ProfileLockedError(
                                self.profile_id,
                                self.lock_path,
                                owner_pid=meta.get('pid') if meta else None,
                                owner_host=meta.get('host') if meta else None,
                                acquired_at=meta.get('acquired_at') if meta else None,
                            ) from err
                        continue
                    raise ProfileLockedError(
                        self.profile_id,
                        self.lock_path,
                        owner_pid=meta.get('pid') if meta else None,
                        owner_host=meta.get('host') if meta else None,
                        acquired_at=meta.get('acquired_at') if meta else None,
                    )
                try:
                    os.write(fd, payload)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                self.pid = pid
                self.host = host
                self.acquired_at = acquired_at
                self._acquired = True
                return self

            meta = _read_lock_metadata(self.lock_path) or {}
            raise ProfileLockedError(
                self.profile_id,
                self.lock_path,
                owner_pid=meta.get('pid'),
                owner_host=meta.get('host'),
                acquired_at=meta.get('acquired_at'),
            )
        except BaseException:
            with _IN_PROCESS_GUARD:
                if _ACTIVE_LOCKS.get(self._key) == self._token:
                    del _ACTIVE_LOCKS[self._key]
            raise

    def release(self) -> None:
        if not self._acquired:
            return
        self._acquired = False
        try:
            meta = _read_lock_metadata(self.lock_path)
            if meta is None or meta.get('token') == self._token:
                try:
                    self.lock_path.unlink()
                except FileNotFoundError:
                    pass
        finally:
            with _IN_PROCESS_GUARD:
                if _ACTIVE_LOCKS.get(self._key) == self._token:
                    del _ACTIVE_LOCKS[self._key]

    def __enter__(self) -> 'ProfileLock':
        return self.acquire()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


@dataclass
class CrimsonProfile:
    """A persistent anti-detect browser profile stored on disk."""

    profile_id: str
    profile_dir: Path
    os: Optional[str] = None
    screen: Optional[Dict[str, Optional[int]]] = None
    window: Optional[Tuple[int, int]] = None
    locale: Optional[Union[str, List[str]]] = None
    proxy: Optional[ProxyInput] = None
    fingerprint: Optional[Dict[str, Any]] = None
    config: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    notes: str = ''
    created_at: str = field(default_factory=_utc_now_iso)
    last_used_at: Optional[str] = None
    schema_version: int = _SCHEMA_VERSION

    @property
    def user_data_dir(self) -> Path:
        return self.profile_dir / 'user_data'

    @property
    def metadata_path(self) -> Path:
        return self.profile_dir / 'profile.json'

    @property
    def lock_path(self) -> Path:
        return self.profile_dir / 'profile.lock'

    def to_dict(self) -> Dict[str, Any]:
        return {
            'schema_version': self.schema_version,
            'profile_id': self.profile_id,
            'os': self.os,
            'screen': copy.deepcopy(self.screen),
            'window': list(self.window) if self.window is not None else None,
            'locale': copy.deepcopy(self.locale),
            'proxy': copy.deepcopy(self.proxy),
            'fingerprint': copy.deepcopy(self.fingerprint),
            'config': copy.deepcopy(self.config),
            'tags': list(self.tags),
            'notes': self.notes,
            'created_at': self.created_at,
            'last_used_at': self.last_used_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any], profile_dir: Path) -> 'CrimsonProfile':
        if not isinstance(data, dict):
            raise ValueError('profile.json must contain a JSON object')
        profile_id = validate_profile_id(str(data.get('profile_id') or profile_dir.name))
        window_raw = data.get('window')
        window = _normalize_window(window_raw) if window_raw is not None else None
        tags_raw = data.get('tags') or []
        config_raw = data.get('config') or {}
        if not isinstance(config_raw, dict):
            raise ValueError('profile.json config must be an object')
        return cls(
            profile_id=profile_id,
            profile_dir=profile_dir,
            os=data.get('os'),
            screen=_serialize_screen(data.get('screen')) if data.get('screen') is not None else None,
            window=window,
            locale=copy.deepcopy(data.get('locale')),
            proxy=copy.deepcopy(data.get('proxy')),
            fingerprint=copy.deepcopy(data.get('fingerprint')),
            config=copy.deepcopy(config_raw),
            tags=[str(t) for t in tags_raw],
            notes=str(data.get('notes') or ''),
            created_at=str(data.get('created_at') or _utc_now_iso()),
            last_used_at=data.get('last_used_at'),
            schema_version=int(data.get('schema_version') or _SCHEMA_VERSION),
        )

    def save(self) -> None:
        self.profile_dir.mkdir(parents=True, exist_ok=True)
        self.user_data_dir.mkdir(parents=True, exist_ok=True)
        _atomic_write_json(self.metadata_path, self.to_dict())

    def update(
        self,
        *,
        proxy: Any = _UNSET,
        tags: Any = _UNSET,
        notes: Any = _UNSET,
        locale: Any = _UNSET,
        config: Any = _UNSET,
    ) -> 'CrimsonProfile':
        """Update mutable profile metadata and persist to ``profile.json``."""
        if proxy is not _UNSET:
            self.proxy = copy.deepcopy(proxy)
        if tags is not _UNSET:
            self.tags = [str(t) for t in (tags or [])]
        if notes is not _UNSET:
            self.notes = str(notes or '')
        if locale is not _UNSET:
            self.locale = copy.deepcopy(locale)
        if config is not _UNSET:
            self.config = dict(config or {})
        self.save()
        return self

    def is_locked(self) -> bool:
        """Return True if this profile currently has a live exclusive lock."""
        key = _canonical_key(self.lock_path)
        with _IN_PROCESS_GUARD:
            if key in _ACTIVE_LOCKS:
                return True
        if not self.lock_path.exists():
            return False
        meta = _read_lock_metadata(self.lock_path)
        return not _is_lock_stale(meta, self.lock_path)

    def acquire_lock(self) -> ProfileLock:
        """Acquire and return an exclusive :class:`ProfileLock` for this profile."""
        return ProfileLock(self.profile_id, self.lock_path).acquire()

    def launch_kwargs(self, **overrides: Any) -> Dict[str, Any]:
        """Build kwargs for ``Crimson`` / ``AsyncCrimson`` with pinned identity and persistence."""
        opts = dict(overrides)
        kwargs: Dict[str, Any] = {
            'persistent_context': True,
            'user_data_dir': str(self.user_data_dir),
        }

        if 'os' in opts:
            if opts['os'] is not None:
                kwargs['os'] = opts.pop('os')
            else:
                opts.pop('os')
        elif self.os is not None:
            kwargs['os'] = self.os

        if 'fingerprint' in opts:
            fp = opts.pop('fingerprint')
            if fp is not None:
                kwargs['fingerprint'] = copy.deepcopy(fp)
        elif self.fingerprint is not None:
            saved_fp = copy.deepcopy(self.fingerprint)
            nav = saved_fp.get('navigator') if isinstance(saved_fp, dict) else None
            saved_ua = nav.get('userAgent') if isinstance(nav, dict) else None
            if isinstance(saved_ua, str) and non_chrome_ua_token(saved_ua):
                nav['userAgent'] = retarget_user_agent(saved_ua)
            kwargs['fingerprint'] = saved_fp

        if 'window' in opts:
            win = opts.pop('window')
            if win is not None:
                kwargs['window'] = _normalize_window(win)
        elif self.window is not None:
            kwargs['window'] = self.window

        if 'screen' in opts:
            scr = opts.pop('screen')
            if scr is not None:
                kwargs['screen'] = scr
        elif self.screen is not None and 'fingerprint' not in kwargs:
            kwargs['screen'] = _deserialize_screen(self.screen)

        if 'locale' in opts:
            loc = opts.pop('locale')
            if loc is not None:
                kwargs['locale'] = loc
        elif self.locale is not None:
            kwargs['locale'] = copy.deepcopy(self.locale)

        merged_config = copy.deepcopy(self.config)
        saved_cfg_ua = merged_config.get('navigator.userAgent')
        if isinstance(saved_cfg_ua, str) and non_chrome_ua_token(saved_cfg_ua):
            merged_config['navigator.userAgent'] = retarget_user_agent(saved_cfg_ua)
        override_config = opts.pop('config', None)
        if override_config:
            merged_config.update(copy.deepcopy(override_config))
        if merged_config:
            kwargs['config'] = merged_config

        has_proxy_override = 'proxy' in opts
        effective_proxy = opts.pop('proxy') if has_proxy_override else self.proxy
        if effective_proxy:
            kwargs['proxy'] = copy.deepcopy(effective_proxy)
            if 'geoip' not in opts or opts['geoip'] is None:
                opts.pop('geoip', None)
                kwargs['geoip'] = True

        # On Linux, disable the native Save-As GTK file chooser on persistent
        # profiles so minimal hosts/containers without GSettings schemas never
        # abort Chromium (SIGABRT) during downloads.
        if OS_NAME == 'lin':
            prefs = copy.deepcopy(opts.pop('chromium_prefs', None) or {})
            dl = prefs.get('download')
            has_prompt_pref = 'download.prompt_for_download' in prefs or (
                isinstance(dl, dict) and 'prompt_for_download' in dl
            )
            if not has_prompt_pref:
                prefs['download.prompt_for_download'] = False
            kwargs['chromium_prefs'] = prefs

        # Caller overrides (headless, humanize, executable_path, explicit geoip=False, etc.)
        opts.pop('persistent_context', None)
        opts.pop('user_data_dir', None)
        kwargs.update(opts)
        return kwargs

    @contextmanager
    def launch(
        self,
        *,
        launcher: Optional[Callable[..., Any]] = None,
        **overrides: Any,
    ) -> Iterator[Any]:
        """Acquire exclusive lock, launch persistent ``Crimson`` context, and release on exit."""
        from .sync_api import Crimson

        lock = self.acquire_lock()
        try:
            self.user_data_dir.mkdir(parents=True, exist_ok=True)
            kwargs = self.launch_kwargs(**overrides)
            launch_cls = launcher or Crimson
            with launch_cls(**kwargs) as context:
                self.last_used_at = _utc_now_iso()
                self.save()
                yield context
        finally:
            lock.release()

    @asynccontextmanager
    async def async_launch(
        self,
        *,
        launcher: Optional[Callable[..., Any]] = None,
        **overrides: Any,
    ) -> AsyncIterator[Any]:
        """Acquire exclusive lock, launch persistent ``AsyncCrimson`` context, and release on exit."""
        from .async_api import AsyncCrimson

        lock = self.acquire_lock()
        try:
            self.user_data_dir.mkdir(parents=True, exist_ok=True)
            kwargs = self.launch_kwargs(**overrides)
            launch_cls = launcher or AsyncCrimson
            async with launch_cls(**kwargs) as context:
                self.last_used_at = _utc_now_iso()
                self.save()
                yield context
        finally:
            lock.release()


def _copy_user_data(src: Path, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    if not src.exists():
        return
    for root, dirs, files in os.walk(src):
        rel_root = Path(root).relative_to(src)
        target_root = dst / rel_root
        target_root.mkdir(parents=True, exist_ok=True)
        for dirname in dirs:
            (target_root / dirname).mkdir(parents=True, exist_ok=True)
        for filename in files:
            if filename in _TRANSIENT_USER_DATA_FILES:
                continue
            src_file = Path(root) / filename
            if src_file.is_symlink():
                continue
            shutil.copy2(src_file, target_root / filename)


def _validate_archive_member(member: zipfile.ZipInfo) -> Optional[Path]:
    raw_name = member.filename.replace('\\', '/')
    if raw_name.startswith('/') or re.match(r'^[A-Za-z]:', raw_name):
        raise ValueError(f'Unsafe archive entry path: {member.filename!r}')
    # Reject symlinks stored inside zip archives (Unix mode S_IFLNK = 0o120000).
    if (member.external_attr >> 16) & 0o170000 == 0o120000:
        raise ValueError(f'Symlink entry not permitted in profile archive: {member.filename!r}')
    parts = [part for part in raw_name.split('/') if part and part != '.']
    if not parts:
        return None
    if any(part == '..' for part in parts):
        raise ValueError(f'Path traversal in archive entry: {member.filename!r}')
    if parts[0] == 'profile.lock':
        return None
    if parts[0] == 'profile.json' and len(parts) == 1:
        return Path('profile.json')
    if parts[0] == 'user_data':
        if parts[-1] in _TRANSIENT_USER_DATA_FILES:
            return None
        return Path(*parts)
    raise ValueError(f'Unexpected entry in profile archive: {member.filename!r}')


class ProfileManager:
    """Manage persistent anti-detect Crimson profiles on disk."""

    def __init__(
        self,
        profiles_dir: Optional[Union[str, Path]] = None,
        *,
        fingerprint_fn: Optional[Callable[..., Dict[str, Any]]] = None,
    ) -> None:
        self.profiles_dir = Path(profiles_dir) if profiles_dir is not None else (INSTALL_DIR / 'profiles')
        self._fingerprint_fn = fingerprint_fn

    def _draw_profile_fingerprint(
        self,
        *,
        target_os: str,
        screen: Optional[Screen],
        window: Optional[Tuple[int, int]],
        webgl_config: Optional[Tuple[str, str]],
        locale: Optional[Union[str, List[str]]],
        cpu: Optional[Dict[str, str]],
    ) -> Dict[str, Any]:
        primary_lang: Optional[str] = None
        if isinstance(locale, str) and locale:
            primary_lang = locale
        elif isinstance(locale, (list, tuple)) and locale:
            primary_lang = str(locale[0])
        generator = self._fingerprint_fn or draw_fingerprint
        return generator(
            target_os,
            screen,
            window,
            webgl_config,
            primary_lang,
            cpu,
        )

    def create(
        self,
        profile_id: str,
        *,
        os: Optional[str] = None,
        screen: Optional[Union[Screen, Dict[str, Any]]] = None,
        window: Optional[Sequence[int]] = None,
        locale: Optional[Union[str, List[str]]] = None,
        proxy: Optional[ProxyInput] = None,
        fingerprint: Optional[Dict[str, Any]] = None,
        config: Optional[Dict[str, Any]] = None,
        webgl_config: Optional[Tuple[str, str]] = None,
        cpu: Optional[Dict[str, str]] = None,
        tags: Optional[Sequence[str]] = None,
        notes: str = '',
        overwrite: bool = False,
    ) -> CrimsonProfile:
        """Create and persist a new named profile with a pinned coherent identity."""
        self.profiles_dir.mkdir(parents=True, exist_ok=True)
        profile_dir = _resolve_profile_dir(self.profiles_dir, profile_id)
        metadata_path = profile_dir / 'profile.json'

        lock: Optional[ProfileLock] = None
        if metadata_path.exists():
            if not overwrite:
                raise FileExistsError(f"Profile '{profile_id}' already exists at {profile_dir}")
            lock = ProfileLock(profile_id, profile_dir / 'profile.lock').acquire()

        try:
            target_os = os or OS_NAMES[OS_NAME]
            check_valid_os(target_os)
            serialized_screen = _serialize_screen(screen)
            screen_obj = _deserialize_screen(serialized_screen)
            normalized_window = _normalize_window(window)

            if fingerprint is not None:
                pinned_fp = copy.deepcopy(fingerprint)
            else:
                pinned_fp = self._draw_profile_fingerprint(
                    target_os=target_os,
                    screen=screen_obj,
                    window=normalized_window,
                    webgl_config=webgl_config,
                    locale=locale,
                    cpu=cpu,
                )

            drawn_os_key = fingerprint_os(pinned_fp) if isinstance(pinned_fp, dict) else None
            resolved_os = OS_NAMES.get(drawn_os_key, target_os) if drawn_os_key else target_os

            pinned_config = copy.deepcopy(config) if config else {}
            if OS_KEYS.get(resolved_os) != OS_NAME and 'canvas:farblingToken' not in pinned_config:
                # Keep cross-OS canvas farbling deterministic for this profile across restarts.
                pinned_config['canvas:farblingToken'] = secrets.token_hex(16)

            profile = CrimsonProfile(
                profile_id=profile_id,
                profile_dir=profile_dir,
                os=resolved_os,
                screen=serialized_screen,
                window=normalized_window,
                locale=copy.deepcopy(locale),
                proxy=copy.deepcopy(proxy),
                fingerprint=pinned_fp,
                config=pinned_config,
                tags=[str(t) for t in (tags or [])],
                notes=str(notes or ''),
                created_at=_utc_now_iso(),
                last_used_at=None,
            )
            profile.save()
            return profile
        finally:
            if lock is not None:
                lock.release()

    def get(self, profile_id: str) -> Optional[CrimsonProfile]:
        """Load an existing profile by ID, or return ``None`` if not found."""
        profile_dir = _resolve_profile_dir(self.profiles_dir, profile_id)
        metadata_path = profile_dir / 'profile.json'
        if not metadata_path.is_file():
            return None
        data = json.loads(metadata_path.read_text(encoding='utf-8'))
        return CrimsonProfile.from_dict(data, profile_dir)

    def get_or_create(self, profile_id: str, **create_kwargs: Any) -> CrimsonProfile:
        """Return an existing profile or create it with ``create_kwargs``."""
        existing = self.get(profile_id)
        if existing is not None:
            return existing
        return self.create(profile_id, **create_kwargs)

    def list(self, *, tag: Optional[str] = None) -> List[CrimsonProfile]:
        """List all persisted profiles, optionally filtered by tag."""
        if not self.profiles_dir.is_dir():
            return []
        profiles: List[CrimsonProfile] = []
        for entry in sorted(self.profiles_dir.iterdir(), key=lambda p: p.name):
            if not entry.is_dir():
                continue
            metadata_path = entry / 'profile.json'
            if not metadata_path.is_file():
                continue
            try:
                validate_profile_id(entry.name)
                data = json.loads(metadata_path.read_text(encoding='utf-8'))
                profile = CrimsonProfile.from_dict(data, entry)
            except (OSError, ValueError):
                continue
            if tag is not None and tag not in profile.tags:
                continue
            profiles.append(profile)
        return profiles

    def delete(self, profile_id: str, *, force: bool = False) -> bool:
        """Delete a profile directory. Refuses if locked unless ``force=True``."""
        profile_dir = _resolve_profile_dir(self.profiles_dir, profile_id)
        if not profile_dir.exists():
            return False
        lock: Optional[ProfileLock] = None
        if not force:
            lock = ProfileLock(profile_id, profile_dir / 'profile.lock').acquire()
        try:
            shutil.rmtree(profile_dir)
            return True
        finally:
            if lock is not None:
                lock.release()

    def clone(
        self,
        source_id: str,
        target_id: str,
        *,
        proxy: Any = _UNSET,
        tags: Any = _UNSET,
        notes: Any = _UNSET,
        include_user_data: bool = True,
        regenerate_fingerprint: bool = False,
    ) -> CrimsonProfile:
        """Clone an existing profile (metadata + optional ``user_data/``) to ``target_id``."""
        source = self.get(source_id)
        if source is None:
            raise FileNotFoundError(f"Profile '{source_id}' does not exist")
        target_dir = _resolve_profile_dir(self.profiles_dir, target_id)
        if (target_dir / 'profile.json').exists():
            raise FileExistsError(f"Profile '{target_id}' already exists at {target_dir}")

        with source.acquire_lock():
            if regenerate_fingerprint:
                new_fp = self._draw_profile_fingerprint(
                    target_os=source.os or OS_NAMES[OS_NAME],
                    screen=_deserialize_screen(source.screen),
                    window=source.window,
                    webgl_config=None,
                    locale=source.locale,
                    cpu=None,
                )
            else:
                new_fp = copy.deepcopy(source.fingerprint)

            cloned = CrimsonProfile(
                profile_id=target_id,
                profile_dir=target_dir,
                os=source.os,
                screen=copy.deepcopy(source.screen),
                window=source.window,
                locale=copy.deepcopy(source.locale),
                proxy=copy.deepcopy(source.proxy) if proxy is _UNSET else copy.deepcopy(proxy),
                fingerprint=new_fp,
                config=copy.deepcopy(source.config),
                tags=list(source.tags) if tags is _UNSET else [str(t) for t in (tags or [])],
                notes=source.notes if notes is _UNSET else str(notes or ''),
                created_at=_utc_now_iso(),
                last_used_at=None,
            )
            target_dir.mkdir(parents=True, exist_ok=True)
            if include_user_data:
                _copy_user_data(source.user_data_dir, cloned.user_data_dir)
            else:
                cloned.user_data_dir.mkdir(parents=True, exist_ok=True)
            cloned.save()
            return cloned

    def export_archive(
        self,
        profile_id: str,
        archive_path: Union[str, Path],
        *,
        include_user_data: bool = True,
    ) -> Path:
        """Export a profile to a portable ``.zip`` archive (never including lock files)."""
        profile = self.get(profile_id)
        if profile is None:
            raise FileNotFoundError(f"Profile '{profile_id}' does not exist")
        dest = Path(archive_path)
        dest.parent.mkdir(parents=True, exist_ok=True)

        with profile.acquire_lock():
            fd, tmp_name = tempfile.mkstemp(prefix='.profile-export-', suffix='.zip', dir=str(dest.parent))
            os.close(fd)
            try:
                with zipfile.ZipFile(tmp_name, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.write(profile.metadata_path, arcname='profile.json')
                    if include_user_data and profile.user_data_dir.is_dir():
                        for root, _dirs, files in os.walk(profile.user_data_dir):
                            for filename in sorted(files):
                                if filename in _TRANSIENT_USER_DATA_FILES:
                                    continue
                                full = Path(root) / filename
                                if full.is_symlink():
                                    continue
                                rel = full.relative_to(profile.profile_dir).as_posix()
                                zf.write(full, arcname=rel)
                os.replace(tmp_name, dest)
            except BaseException:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
        return dest

    def import_archive(
        self,
        archive_path: Union[str, Path],
        *,
        profile_id: Optional[str] = None,
        overwrite: bool = False,
    ) -> CrimsonProfile:
        """Import a portable ``.zip`` profile archive, validating against Zip Slip."""
        src = Path(archive_path)
        if not src.is_file():
            raise FileNotFoundError(f'Profile archive not found: {src}')
        self.profiles_dir.mkdir(parents=True, exist_ok=True)

        with zipfile.ZipFile(src, 'r') as zf:
            members = zf.infolist()
            validated: List[Tuple[zipfile.ZipInfo, Path]] = []
            meta_info: Optional[zipfile.ZipInfo] = None
            for info in members:
                if info.is_dir():
                    # Still validate directory entries against traversal.
                    _validate_archive_member(info)
                    continue
                rel = _validate_archive_member(info)
                if rel is None:
                    continue
                if rel == Path('profile.json'):
                    meta_info = info
                validated.append((info, rel))

            if meta_info is None:
                raise ValueError('Profile archive is missing profile.json')
            raw_meta = json.loads(zf.read(meta_info).decode('utf-8'))
            if not isinstance(raw_meta, dict):
                raise ValueError('profile.json in archive must be a JSON object')

            resolved_id = validate_profile_id(profile_id if profile_id is not None else str(raw_meta.get('profile_id') or ''))
            target_dir = _resolve_profile_dir(self.profiles_dir, resolved_id)

            existing_lock: Optional[ProfileLock] = None
            if (target_dir / 'profile.json').exists():
                if not overwrite:
                    raise FileExistsError(f"Profile '{resolved_id}' already exists at {target_dir}")
                existing_lock = ProfileLock(resolved_id, target_dir / 'profile.lock').acquire()

            staging_dir = Path(tempfile.mkdtemp(prefix=f'.import-{resolved_id}-', dir=str(self.profiles_dir)))
            try:
                (staging_dir / 'user_data').mkdir(parents=True, exist_ok=True)
                staging_root = staging_dir.resolve()
                for info, rel in validated:
                    dest_file = (staging_root / rel).resolve()
                    if not dest_file.is_relative_to(staging_root):
                        raise ValueError(f'Unsafe archive entry path: {info.filename!r}')
                    dest_file.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info, 'r') as src_fh, open(dest_file, 'wb') as dst_fh:
                        shutil.copyfileobj(src_fh, dst_fh)

                raw_meta['profile_id'] = resolved_id
                imported = CrimsonProfile.from_dict(raw_meta, staging_dir)
                imported.save()

                if target_dir.exists():
                    shutil.rmtree(target_dir)
                os.replace(str(staging_dir), str(target_dir))
                imported.profile_dir = target_dir
                return imported
            except BaseException:
                shutil.rmtree(staging_dir, ignore_errors=True)
                raise
            finally:
                if existing_lock is not None:
                    existing_lock.release()

    def launch(self, profile_id: str, **overrides: Any):
        """Sync context manager launching a stored profile by ID."""
        profile = self.get(profile_id)
        if profile is None:
            raise FileNotFoundError(f"Profile '{profile_id}' does not exist")
        return profile.launch(**overrides)

    def async_launch(self, profile_id: str, **overrides: Any):
        """Async context manager launching a stored profile by ID."""
        profile = self.get(profile_id)
        if profile is None:
            raise FileNotFoundError(f"Profile '{profile_id}' does not exist")
        return profile.async_launch(**overrides)


__all__ = [
    'CrimsonProfile',
    'ProfileLock',
    'ProfileLockedError',
    'ProfileManager',
    'validate_profile_id',
]
