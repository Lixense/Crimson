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
from typing import Any, AsyncIterator, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple, Union
import zipfile

from . import clienthints, coherence
from .clienthints import non_chrome_ua_token, retarget_user_agent
from .fingerprints import OS_KEYS, OS_NAMES, Screen, fingerprint_os, from_fpgen
from .pkgman import INSTALL_DIR, OS_NAME
from .support import (
    ENCRYPTED_SESSION_FORMAT,
    IDENTITY_SNAPSHOT_FORMAT,
    SESSION_STATE_FORMAT,
    async_export_session,
    async_import_session,
    decrypt_session_state,
    encrypt_session_state,
    export_identity,
    export_session,
    import_identity,
    import_session,
)
from .utils import (
    NETWORK_PROFILE_PRESETS,
    ProxyInput,
    _parse_webgl_config_input,
    check_valid_os,
    draw_fingerprint,
)

_SCHEMA_VERSION = 1
PROFILE_ARCHIVE_FORMAT = 'crimson-profile-archive-v1'
_PROFILE_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        'CON',
        'PRN',
        'AUX',
        'NUL',
        *(f'COM{i}' for i in range(1, 10)),
        *(f'LPT{i}' for i in range(1, 10)),
        *(f'{prefix}{digit}' for prefix in ('COM', 'LPT') for digit in '\u00b9\u00b2\u00b3'),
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
        or profile_id.endswith('.')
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
    raw_candidate = profiles_dir / profile_id
    if raw_candidate.is_symlink():
        raise ValueError(f'Invalid profile_id {profile_id!r}: profile directory may not be a symlink.')
    root = profiles_dir.resolve()
    candidate = (root / profile_id).resolve()
    if _canonical_key(candidate.parent) != _canonical_key(profiles_dir.resolve()) or candidate.name != profile_id:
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
            if os.name != 'nt':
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


def _normalize_webgl_metadata(
    webgl_config: Optional[Union[Sequence[str], str]],
) -> Optional[Union[Tuple[str, str], str]]:
    if webgl_config is None:
        return None
    if isinstance(webgl_config, str):
        _, _, _ = _parse_webgl_config_input(webgl_config)
        return webgl_config.strip().lower()
    if isinstance(webgl_config, (list, tuple)) and len(webgl_config) == 2:
        pair = (str(webgl_config[0]), str(webgl_config[1]))
        _parse_webgl_config_input(pair)
        return pair
    raise ValueError(
        f'webgl_config={webgl_config!r}: expected (vendor, renderer) tuple or one of '
        "'random', 'nvidia', 'amd', 'intel', 'apple'"
    )


def _normalize_network_profile(network_profile: Optional[str]) -> Optional[str]:
    if network_profile is None:
        return None
    cleaned = str(network_profile).strip().lower()
    if not cleaned:
        return None
    if cleaned != 'auto' and cleaned not in NETWORK_PROFILE_PRESETS:
        raise ValueError(
            f"network_profile={network_profile!r}: expected 'auto' or one of "
            f"{', '.join(sorted(NETWORK_PROFILE_PRESETS))}"
        )
    return cleaned


def _prepare_session_state(
    session_state: Optional[Union[Mapping[str, Any], str, bytes, Path]],
    passphrase: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    if session_state is None:
        return None
    if isinstance(session_state, Path):
        parsed = json.loads(session_state.read_text(encoding='utf-8'))
    elif isinstance(session_state, bytes):
        parsed = json.loads(session_state.decode('utf-8'))
    elif isinstance(session_state, str):
        stripped = session_state.strip()
        if stripped.startswith('{'):
            parsed = json.loads(stripped)
        elif Path(session_state).is_file():
            parsed = json.loads(Path(session_state).read_text(encoding='utf-8'))
        else:
            raise ValueError('session_state string is neither JSON nor an existing file path')
    elif isinstance(session_state, Mapping):
        parsed = copy.deepcopy(dict(session_state))
    else:
        raise TypeError(f'session_state must be a mapping, JSON string/bytes, or Path, got {type(session_state).__name__}')

    if not isinstance(parsed, dict):
        raise ValueError('session_state must decode to a JSON object')
    if parsed.get('encrypted') or parsed.get('format') == ENCRYPTED_SESSION_FORMAT:
        if passphrase is not None:
            decrypt_session_state(parsed, passphrase)
        return parsed
    if 'format' not in parsed:
        parsed = {
            'schema_version': 1,
            'format': SESSION_STATE_FORMAT,
            'exported_at': _utc_now_iso(),
            'cookies': list(parsed.get('cookies') or []),
            'origins': list(parsed.get('origins') or []),
        }
    if passphrase is not None:
        return encrypt_session_state(parsed, passphrase)
    return parsed


def _build_persona_snapshot_from_fp(
    *,
    resolved_os: str,
    fingerprint: Optional[Mapping[str, Any]],
    pinned_config: Mapping[str, Any],
    rotate_identity: bool,
) -> Optional[Dict[str, Any]]:
    os_key = OS_KEYS.get(resolved_os, OS_NAME)
    cfg: Dict[str, Any] = {}
    if isinstance(fingerprint, Mapping) and fingerprint:
        cfg.update(from_fpgen(dict(fingerprint), chrome_version=158, network_voices=True))
    cfg.setdefault(
        'navigator.userAgent',
        clienthints.build_user_agent(
            clienthints.ChromeIdentity(milestone=158, full_version='158.0.0.0', os=os_key)
        ),
    )
    cfg.setdefault('navigator.platform', clienthints.NAV_PLATFORM[os_key])
    clienthints.fill_client_hints(cfg, os_key, '158.0.0.0')
    cfg.update(copy.deepcopy(dict(pinned_config)))
    coherence.apply(cfg, os_key, keep=set(pinned_config))
    try:
        snap = export_identity(cfg)
    except ValueError:
        return None
    snap['os'] = resolved_os
    if rotate_identity:
        snap['rotate_identity'] = True
    return snap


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
    webgl_config: Optional[Union[Tuple[str, str], str]] = None
    network_profile: Optional[str] = None
    fingerprint: Optional[Dict[str, Any]] = None
    identity: Optional[Dict[str, Any]] = None
    session_state: Optional[Dict[str, Any]] = None
    config: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    notes: str = ''
    created_at: str = field(default_factory=_utc_now_iso)
    last_used_at: Optional[str] = None
    schema_version: int = _SCHEMA_VERSION
    display_name: Optional[str] = None

    @property
    def name(self) -> str:
        return self.display_name or self.profile_id

    @property
    def user_data_dir(self) -> Path:
        return self.profile_dir / 'user_data'

    @property
    def metadata_path(self) -> Path:
        return self.profile_dir / 'profile.json'

    @property
    def lock_path(self) -> Path:
        return self.profile_dir / 'profile.lock'

    @property
    def gpu_summary(self) -> Optional[str]:
        if isinstance(self.identity, Mapping) and isinstance(self.identity.get('config'), Mapping):
            rend = self.identity['config'].get('webGl:renderer')
            if isinstance(rend, str) and rend:
                return rend
        if isinstance(self.fingerprint, Mapping):
            gpu = self.fingerprint.get('gpu')
            if isinstance(gpu, Mapping) and isinstance(gpu.get('renderer'), str):
                return gpu['renderer']
        if isinstance(self.webgl_config, tuple):
            return f'{self.webgl_config[0]} / {self.webgl_config[1]}'
        if isinstance(self.webgl_config, str):
            return self.webgl_config
        return None

    def to_dict(self) -> Dict[str, Any]:
        serialized_webgl: Any
        if isinstance(self.webgl_config, tuple):
            serialized_webgl = list(self.webgl_config)
        else:
            serialized_webgl = self.webgl_config
        return {
            'schema_version': self.schema_version,
            'profile_id': self.profile_id,
            'name': self.name,
            'os': self.os,
            'screen': copy.deepcopy(self.screen),
            'window': list(self.window) if self.window is not None else None,
            'locale': copy.deepcopy(self.locale),
            'proxy': copy.deepcopy(self.proxy),
            'webgl_config': copy.deepcopy(serialized_webgl),
            'network_profile': self.network_profile,
            'fingerprint': copy.deepcopy(self.fingerprint),
            'identity': copy.deepcopy(self.identity),
            'session_state': copy.deepcopy(self.session_state),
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
        raw_id = data.get('profile_id') or data.get('name') or profile_dir.name
        profile_id = validate_profile_id(str(raw_id))
        window_raw = data.get('window')
        window = _normalize_window(window_raw) if window_raw is not None else None
        tags_raw = data.get('tags') or []
        config_raw = data.get('config') or {}
        if not isinstance(config_raw, dict):
            raise ValueError('profile.json config must be an object')
        webgl_raw = data.get('webgl_config')
        webgl_norm = _normalize_webgl_metadata(webgl_raw) if webgl_raw is not None else None
        net_raw = data.get('network_profile')
        net_norm = _normalize_network_profile(net_raw) if net_raw is not None else None
        identity_raw = data.get('identity')
        session_raw = data.get('session_state')
        raw_name = data.get('name')
        display_name = str(raw_name) if isinstance(raw_name, str) and raw_name and raw_name != profile_id else None
        return cls(
            profile_id=profile_id,
            profile_dir=profile_dir,
            os=data.get('os'),
            screen=_serialize_screen(data.get('screen')) if data.get('screen') is not None else None,
            window=window,
            locale=copy.deepcopy(data.get('locale')),
            proxy=copy.deepcopy(data.get('proxy')),
            webgl_config=webgl_norm,
            network_profile=net_norm,
            fingerprint=copy.deepcopy(data.get('fingerprint')),
            identity=copy.deepcopy(identity_raw) if isinstance(identity_raw, dict) else None,
            session_state=copy.deepcopy(session_raw) if isinstance(session_raw, dict) else None,
            config=copy.deepcopy(config_raw),
            tags=[str(t) for t in tags_raw],
            notes=str(data.get('notes') or ''),
            created_at=str(data.get('created_at') or _utc_now_iso()),
            last_used_at=data.get('last_used_at'),
            schema_version=int(data.get('schema_version') or _SCHEMA_VERSION),
            display_name=display_name,
        )

    def save(self) -> None:
        self.profile_dir.mkdir(parents=True, exist_ok=True)
        self.user_data_dir.mkdir(parents=True, exist_ok=True)
        _atomic_write_json(self.metadata_path, self.to_dict())

    def update(
        self,
        *,
        proxy: Any = _UNSET,
        webgl_config: Any = _UNSET,
        network_profile: Any = _UNSET,
        tags: Any = _UNSET,
        notes: Any = _UNSET,
        locale: Any = _UNSET,
        config: Any = _UNSET,
        session_state: Any = _UNSET,
        session_passphrase: Optional[str] = None,
    ) -> 'CrimsonProfile':
        """Update mutable profile metadata and persist to ``profile.json``."""
        if proxy is not _UNSET:
            self.proxy = copy.deepcopy(proxy)
        if webgl_config is not _UNSET:
            self.webgl_config = _normalize_webgl_metadata(webgl_config)
        if network_profile is not _UNSET:
            self.network_profile = _normalize_network_profile(network_profile)
        if tags is not _UNSET:
            self.tags = [str(t) for t in (tags or [])]
        if notes is not _UNSET:
            self.notes = str(notes or '')
        if locale is not _UNSET:
            self.locale = copy.deepcopy(locale)
        if config is not _UNSET:
            self.config = dict(config or {})
        if session_state is not _UNSET:
            self.session_state = _prepare_session_state(session_state, passphrase=session_passphrase)
        self.save()
        return self

    def save_session(
        self,
        context_or_state: Any,
        *,
        passphrase: Optional[str] = None,
        include_session_storage: bool = True,
    ) -> Dict[str, Any]:
        """Export or store session state (cookies + localStorage/sessionStorage) on this profile."""
        if isinstance(context_or_state, (Mapping, str, bytes, Path)):
            stored = _prepare_session_state(context_or_state, passphrase=passphrase)
        else:
            stored = export_session(
                context_or_state,
                passphrase=passphrase,
                include_session_storage=include_session_storage,
            )
        assert stored is not None
        self.session_state = copy.deepcopy(stored)
        self.save()
        return copy.deepcopy(stored)

    async def async_save_session(
        self,
        context_or_state: Any,
        *,
        passphrase: Optional[str] = None,
        include_session_storage: bool = True,
    ) -> Dict[str, Any]:
        """Async counterpart of :meth:`save_session`."""
        if isinstance(context_or_state, (Mapping, str, bytes, Path)):
            stored = _prepare_session_state(context_or_state, passphrase=passphrase)
        else:
            stored = await async_export_session(
                context_or_state,
                passphrase=passphrase,
                include_session_storage=include_session_storage,
            )
        assert stored is not None
        self.session_state = copy.deepcopy(stored)
        self.save()
        return copy.deepcopy(stored)

    def hydrate_session(self, context: Any, *, passphrase: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Hydrate ``self.session_state`` onto a sync Playwright ``BrowserContext`` if present."""
        if not self.session_state:
            return None
        if not (hasattr(context, 'add_cookies') or hasattr(context, 'add_init_script')):
            return None
        return import_session(context, self.session_state, passphrase=passphrase)

    async def async_hydrate_session(
        self,
        context: Any,
        *,
        passphrase: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Hydrate ``self.session_state`` onto an async Playwright ``BrowserContext`` if present."""
        if not self.session_state:
            return None
        if not (hasattr(context, 'add_cookies') or hasattr(context, 'add_init_script')):
            return None
        return await async_import_session(context, self.session_state, passphrase=passphrase)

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
        opts.pop('session_passphrase', None)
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

        has_webgl_override = 'webgl_config' in opts and opts['webgl_config'] is not None

        if 'fingerprint' in opts:
            fp = opts.pop('fingerprint')
            if fp is not None:
                kwargs['fingerprint'] = copy.deepcopy(fp)
        elif self.fingerprint is not None and not has_webgl_override:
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

        merged_config: Dict[str, Any] = {}
        if (
            'fingerprint' not in kwargs
            and not has_webgl_override
            and isinstance(self.identity, Mapping)
            and self.identity.get('format') == IDENTITY_SNAPSHOT_FORMAT
        ):
            merged_config.update(import_identity(self.identity, as_config=True))
            opts.setdefault('i_know_what_im_doing', True)

        merged_config.update(copy.deepcopy(self.config))
        override_os = kwargs.get('os')
        os_changed = bool(
            override_os is not None
            and self.os is not None
            and OS_KEYS.get(str(override_os).lower()) != OS_KEYS.get(self.os.lower())
        )
        if has_webgl_override or os_changed:
            _strip_stale_config_keys(merged_config, strip_gpu=True, strip_os=os_changed)
        saved_cfg_ua = merged_config.get('navigator.userAgent')
        if isinstance(saved_cfg_ua, str) and non_chrome_ua_token(saved_cfg_ua):
            merged_config['navigator.userAgent'] = retarget_user_agent(saved_cfg_ua)
        override_config = opts.pop('config', None)
        if override_config:
            merged_config.update(copy.deepcopy(override_config))
        if merged_config:
            kwargs['config'] = merged_config

        if 'rotate_identity' in opts:
            rot = opts.pop('rotate_identity')
            if rot is not None:
                kwargs['rotate_identity'] = bool(rot)
        elif (
            isinstance(self.identity, Mapping) and bool(self.identity.get('rotate_identity'))
        ) or isinstance(self.webgl_config, str):
            kwargs['rotate_identity'] = True

        if 'network_profile' in opts:
            np = opts.pop('network_profile')
            if np is not None:
                kwargs['network_profile'] = _normalize_network_profile(np)
        elif self.network_profile is not None:
            kwargs['network_profile'] = self.network_profile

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

    def context_kwargs(self, **overrides: Any) -> Dict[str, Any]:
        """Build kwargs for ``NewContext(browser, **...)`` / ``AsyncNewContext`` to replay
        this profile's pinned hardware persona inside an isolated browser context."""
        opts = dict(overrides)
        opts.pop('session_passphrase', None)
        if isinstance(self.identity, Mapping) and self.identity.get('format') == IDENTITY_SNAPSHOT_FORMAT:
            kwargs = import_identity(self.identity)
        else:
            kwargs = {}
            if self.os is not None:
                kwargs['os'] = self.os
            if self.fingerprint is not None:
                kwargs['fingerprint'] = copy.deepcopy(self.fingerprint)
            if self.config:
                kwargs['config'] = copy.deepcopy(self.config)
            if isinstance(self.webgl_config, str):
                kwargs['rotate_identity'] = True

        if self.locale is not None and 'locale' not in opts:
            kwargs['locale'] = copy.deepcopy(self.locale)
        if self.proxy is not None and 'proxy' not in opts:
            kwargs['proxy'] = copy.deepcopy(self.proxy)
        if self.network_profile is not None and 'network_profile' not in opts:
            kwargs['network_profile'] = self.network_profile

        override_cfg = opts.pop('config', None)
        if override_cfg:
            base_cfg = dict(kwargs.get('config') or {})
            base_cfg.update(copy.deepcopy(dict(override_cfg)))
            kwargs['config'] = base_cfg

        kwargs.update(opts)
        return kwargs

    @contextmanager
    def launch(
        self,
        *,
        launcher: Optional[Callable[..., Any]] = None,
        session_passphrase: Optional[str] = None,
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
                if self.session_state is not None:
                    self.hydrate_session(context, passphrase=session_passphrase)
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
        session_passphrase: Optional[str] = None,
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
                if self.session_state is not None:
                    await self.async_hydrate_session(context, passphrase=session_passphrase)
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


_MAX_ARCHIVE_JSON_BYTES = 16 * 1024 * 1024
_MAX_ZIP_ENTRIES = 10_000
_MAX_ZIP_ENTRY_BYTES = 64 * 1024 * 1024
_MAX_ZIP_TOTAL_BYTES = 256 * 1024 * 1024
_MAX_ZIP_PROFILE_JSON_BYTES = 16 * 1024 * 1024
_MAX_ZIP_COMPRESSION_RATIO = 100
_GPU_CONFIG_PREFIXES = ('webGl:', 'webGl2:', 'webGpu:')
_OS_CONFIG_KEYS = frozenset({'navigator.userAgent', 'navigator.platform', 'fonts', 'voices'})


def _strip_stale_config_keys(cfg: Dict[str, Any], *, strip_gpu: bool, strip_os: bool) -> None:
    if not strip_gpu and not strip_os:
        return
    for key in list(cfg):
        if strip_gpu and key.startswith(_GPU_CONFIG_PREFIXES):
            del cfg[key]
        elif strip_os and (key in _OS_CONFIG_KEYS or key.startswith('userAgentData.')):
            del cfg[key]


def _swap_dir_atomic(staging_dir: Path, target_dir: Path) -> None:
    backup_dir: Optional[Path] = None
    if target_dir.exists() or target_dir.is_symlink():
        if target_dir.is_symlink():
            raise ValueError(f'Refusing to overwrite symlink profile directory: {target_dir}')
        backup_dir = target_dir.parent / f'.backup-{target_dir.name}-{secrets.token_hex(4)}'
        os.replace(str(target_dir), str(backup_dir))
    try:
        os.replace(str(staging_dir), str(target_dir))
    except BaseException:
        if backup_dir is not None and backup_dir.exists() and not target_dir.exists():
            os.replace(str(backup_dir), str(target_dir))
        raise
    if backup_dir is not None:
        shutil.rmtree(backup_dir, ignore_errors=True)


def _validate_archive_member(member: zipfile.ZipInfo) -> Optional[Path]:
    raw_name = member.filename.replace('\\', '/')
    if '\x00' in raw_name or ':' in raw_name:
        raise ValueError(f'Unsafe archive entry path: {member.filename!r}')
    if raw_name.startswith('/') or re.match(r'^[A-Za-z]:', raw_name):
        raise ValueError(f'Unsafe archive entry path: {member.filename!r}')
    if member.flag_bits & 0x1:
        raise ValueError(f'Encrypted entry not permitted in profile archive: {member.filename!r}')
    # Reject symlinks stored inside zip archives (Unix mode S_IFLNK = 0o120000).
    if (member.external_attr >> 16) & 0o170000 == 0o120000:
        raise ValueError(f'Symlink entry not permitted in profile archive: {member.filename!r}')
    parts = [part for part in raw_name.split('/') if part and part != '.']
    if not parts:
        return None
    if any(part == '..' for part in parts):
        raise ValueError(f'Path traversal in archive entry: {member.filename!r}')
    # Profiles are portable. Reject aliases and device names before extraction on any OS.
    if any(part.endswith(('.', ' ')) or re.search(r'[<>:"|?*\x00-\x1f]', part)
           or part.split('.', 1)[0].upper() in _WINDOWS_RESERVED_NAMES for part in parts):
        raise ValueError(f'Unsafe archive entry path: {member.filename!r}')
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
        webgl_config: Optional[Union[Tuple[str, str], str]],
        locale: Optional[Union[str, List[str]]],
        cpu: Optional[Dict[str, str]],
    ) -> Dict[str, Any]:
        primary_lang: Optional[str] = None
        if isinstance(locale, str) and locale:
            primary_lang = locale
        elif isinstance(locale, (list, tuple)) and locale:
            primary_lang = str(locale[0])
        webgl_pair, gpu_vendor, _ = _parse_webgl_config_input(webgl_config)
        if self._fingerprint_fn is not None:
            return self._fingerprint_fn(
                target_os,
                screen,
                window,
                webgl_pair,
                primary_lang,
                cpu,
            )
        return draw_fingerprint(
            target_os,
            screen,
            window,
            webgl_pair,
            primary_lang,
            cpu,
            gpu_vendor=gpu_vendor,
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
        network_profile: Optional[str] = None,
        fingerprint: Optional[Dict[str, Any]] = None,
        identity: Optional[Union[Mapping[str, Any], str, bytes]] = None,
        session_state: Optional[Union[Mapping[str, Any], str, bytes, Path]] = None,
        session_passphrase: Optional[str] = None,
        config: Optional[Dict[str, Any]] = None,
        webgl_config: Optional[Union[Sequence[str], str]] = None,
        rotate_identity: Optional[bool] = None,
        canvas_noise: Optional[bool] = None,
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
            normalized_webgl = _normalize_webgl_metadata(webgl_config)
            normalized_net = _normalize_network_profile(network_profile)
            serialized_screen = _serialize_screen(screen)
            screen_obj = _deserialize_screen(serialized_screen)
            normalized_window = _normalize_window(window)
            _, _, implies_rotate = _parse_webgl_config_input(normalized_webgl)
            effective_rotate = bool(rotate_identity) if rotate_identity is not None else implies_rotate

            pinned_fp: Optional[Dict[str, Any]]
            pinned_identity: Optional[Dict[str, Any]] = None

            if identity is not None:
                imported = import_identity(identity)
                imported_os = str(imported['os'])
                if os is not None and OS_KEYS.get(os.lower()) != OS_KEYS.get(imported_os.lower()):
                    raise ValueError(
                        f"Profile os={os!r} conflicts with imported identity os={imported_os!r}"
                    )
                resolved_os = os or imported_os
                check_valid_os(resolved_os)
                effective_rotate = effective_rotate or bool(imported.get('rotate_identity'))
                pinned_fp = copy.deepcopy(fingerprint) if fingerprint is not None else None
                base_id_cfg = dict(imported['config'])
                if config:
                    base_id_cfg.update(copy.deepcopy(config))
                fatal_violations = [
                    v for v in coherence.validate(base_id_cfg, OS_KEYS[resolved_os])
                    if v.rule in coherence.FATAL_RULES
                ]
                if fatal_violations:
                    raise ValueError(
                        f"Imported identity violates coherence for os={resolved_os!r}: {fatal_violations[0].detail}"
                    )
                pinned_identity = export_identity(base_id_cfg)
                pinned_identity['os'] = resolved_os
                if effective_rotate:
                    pinned_identity['rotate_identity'] = True
                pinned_config = copy.deepcopy(config) if config else {}
            else:
                target_os = os or OS_NAMES[OS_NAME]
                check_valid_os(target_os)
                if fingerprint is not None:
                    pinned_fp = copy.deepcopy(fingerprint)
                else:
                    pinned_fp = self._draw_profile_fingerprint(
                        target_os=target_os,
                        screen=screen_obj,
                        window=normalized_window,
                        webgl_config=normalized_webgl,
                        locale=locale,
                        cpu=cpu,
                    )

                drawn_os_key = fingerprint_os(pinned_fp) if isinstance(pinned_fp, dict) else None
                resolved_os = OS_NAMES.get(drawn_os_key, target_os) if drawn_os_key else target_os
                pinned_config = copy.deepcopy(config) if config else {}

                effective_canvas_noise = (
                    bool(canvas_noise)
                    if canvas_noise is not None
                    else (OS_KEYS.get(resolved_os) != OS_NAME or effective_rotate)
                )
                if effective_canvas_noise and 'canvas:farblingToken' not in pinned_config:
                    pinned_config['canvas:farblingToken'] = secrets.token_hex(16)
                if effective_rotate:
                    if effective_canvas_noise:
                        pinned_config.setdefault('webGl:farblingToken', secrets.token_hex(16))
                    pinned_config.setdefault('AudioContext:profileToken', secrets.token_hex(16))
                    if effective_canvas_noise:
                        pinned_config.setdefault('fonts:metricToken', secrets.token_hex(16))

                pinned_identity = _build_persona_snapshot_from_fp(
                    resolved_os=resolved_os,
                    fingerprint=pinned_fp,
                    pinned_config=pinned_config,
                    rotate_identity=effective_rotate,
                )

            prepared_session = _prepare_session_state(session_state, passphrase=session_passphrase)

            profile = CrimsonProfile(
                profile_id=profile_id,
                profile_dir=profile_dir,
                os=resolved_os,
                screen=serialized_screen,
                window=normalized_window,
                locale=copy.deepcopy(locale),
                proxy=copy.deepcopy(proxy),
                webgl_config=normalized_webgl,
                network_profile=normalized_net,
                fingerprint=pinned_fp,
                identity=pinned_identity,
                session_state=prepared_session,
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

    def update(
        self,
        profile_id: str,
        *,
        proxy: Any = _UNSET,
        webgl_config: Any = _UNSET,
        network_profile: Any = _UNSET,
        tags: Any = _UNSET,
        notes: Any = _UNSET,
        locale: Any = _UNSET,
        config: Any = _UNSET,
        session_state: Any = _UNSET,
        session_passphrase: Optional[str] = None,
    ) -> CrimsonProfile:
        """Update mutable fields of a stored profile under an exclusive lock."""
        profile = self.get(profile_id)
        if profile is None:
            raise FileNotFoundError(f"Profile '{profile_id}' does not exist")
        with profile.acquire_lock():
            return profile.update(
                proxy=proxy,
                webgl_config=webgl_config,
                network_profile=network_profile,
                tags=tags,
                notes=notes,
                locale=locale,
                config=config,
                session_state=session_state,
                session_passphrase=session_passphrase,
            )

    def list(self, *, tag: Optional[str] = None, search: Optional[str] = None) -> List[CrimsonProfile]:
        """List all persisted profiles, optionally filtered by tag or search query."""
        if not self.profiles_dir.is_dir():
            return []
        needle = search.strip().lower() if isinstance(search, str) and search.strip() else None
        profiles: List[CrimsonProfile] = []
        for entry in sorted(self.profiles_dir.iterdir(), key=lambda p: p.name):
            if entry.is_symlink() or not entry.is_dir():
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
            if needle is not None:
                haystack = ' '.join(
                    [
                        profile.profile_id,
                        profile.name,
                        profile.os or '',
                        profile.notes,
                        ' '.join(profile.tags),
                        profile.network_profile or '',
                        profile.gpu_summary or '',
                    ]
                ).lower()
                if needle not in haystack:
                    continue
            profiles.append(profile)
        return profiles

    def delete(self, profile_id: str, *, force: bool = False) -> bool:
        """Delete a profile directory. Refuses if locked unless ``force=True``."""
        profile_dir = _resolve_profile_dir(self.profiles_dir, profile_id)
        if not profile_dir.exists() and not profile_dir.is_symlink():
            return False
        if profile_dir.is_symlink():
            raise ValueError(f'Refusing to delete symlink profile directory: {profile_dir}')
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
            cloned_config = copy.deepcopy(source.config)
            if regenerate_fingerprint:
                _strip_stale_config_keys(cloned_config, strip_gpu=True, strip_os=False)
                new_fp = self._draw_profile_fingerprint(
                    target_os=source.os or OS_NAMES[OS_NAME],
                    screen=_deserialize_screen(source.screen),
                    window=source.window,
                    webgl_config=source.webgl_config,
                    locale=source.locale,
                    cpu=None,
                )
                is_rot = bool(source.identity and source.identity.get('rotate_identity')) or isinstance(source.webgl_config, str)
                if is_rot:
                    cloned_config['canvas:farblingToken'] = secrets.token_hex(16)
                    cloned_config['webGl:farblingToken'] = secrets.token_hex(16)
                    cloned_config['AudioContext:profileToken'] = secrets.token_hex(16)
                    cloned_config['fonts:metricToken'] = secrets.token_hex(16)
                new_identity = _build_persona_snapshot_from_fp(
                    resolved_os=source.os or OS_NAMES[OS_NAME],
                    fingerprint=new_fp,
                    pinned_config=cloned_config,
                    rotate_identity=is_rot,
                )
            else:
                new_fp = copy.deepcopy(source.fingerprint)
                new_identity = copy.deepcopy(source.identity)

            cloned = CrimsonProfile(
                profile_id=target_id,
                profile_dir=target_dir,
                os=source.os,
                screen=copy.deepcopy(source.screen),
                window=source.window,
                locale=copy.deepcopy(source.locale),
                proxy=copy.deepcopy(source.proxy) if proxy is _UNSET else copy.deepcopy(proxy),
                webgl_config=copy.deepcopy(source.webgl_config),
                network_profile=source.network_profile,
                fingerprint=new_fp,
                identity=new_identity,
                session_state=copy.deepcopy(source.session_state) if include_user_data else None,
                config=cloned_config,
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

    def build_portable_bundle(
        self,
        profile_id: str,
        *,
        passphrase: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Build an in-memory portable single-file JSON bundle (profile + identity + session)."""
        profile = self.get(profile_id)
        if profile is None:
            raise FileNotFoundError(f"Profile '{profile_id}' does not exist")
        meta = profile.to_dict()
        sess = meta.get('session_state')
        if isinstance(sess, dict) and passphrase is not None and not sess.get('encrypted'):
            sess = encrypt_session_state(sess, passphrase)
            meta['session_state'] = sess
        return {
            'schema_version': 1,
            'format': PROFILE_ARCHIVE_FORMAT,
            'exported_at': _utc_now_iso(),
            'profile': meta,
            'identity': copy.deepcopy(meta.get('identity')),
            'session_state': copy.deepcopy(sess),
        }

    def export_archive(
        self,
        profile_id: str,
        archive_path: Union[str, Path],
        *,
        include_user_data: bool = True,
        passphrase: Optional[str] = None,
    ) -> Path:
        """Export a profile to a portable single-file ``.json`` bundle or ``.zip`` archive."""
        profile = self.get(profile_id)
        if profile is None:
            raise FileNotFoundError(f"Profile '{profile_id}' does not exist")
        dest = Path(archive_path)
        dest.parent.mkdir(parents=True, exist_ok=True)

        with profile.acquire_lock():
            if dest.suffix.lower() == '.json':
                bundle = self.build_portable_bundle(profile_id, passphrase=passphrase)
                _atomic_write_json(dest, bundle)
                return dest

            meta_dict = profile.to_dict()
            if isinstance(meta_dict.get('session_state'), dict) and passphrase is not None:
                if not meta_dict['session_state'].get('encrypted'):
                    meta_dict['session_state'] = encrypt_session_state(meta_dict['session_state'], passphrase)

            fd, tmp_name = tempfile.mkstemp(prefix='.profile-export-', suffix='.zip', dir=str(dest.parent))
            os.close(fd)
            try:
                with zipfile.ZipFile(tmp_name, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr('profile.json', json.dumps(meta_dict, indent=2, sort_keys=True) + '\n')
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

    def _import_json_bundle(
        self,
        raw_obj: Mapping[str, Any],
        *,
        profile_id: Optional[str] = None,
        overwrite: bool = False,
        passphrase: Optional[str] = None,
    ) -> CrimsonProfile:
        if raw_obj.get('format') == PROFILE_ARCHIVE_FORMAT:
            prof_raw = raw_obj.get('profile')
            if not isinstance(prof_raw, Mapping):
                raise ValueError('Portable profile archive is missing profile object')
            meta: Dict[str, Any] = copy.deepcopy(dict(prof_raw))
            if raw_obj.get('identity') is not None and meta.get('identity') is None:
                meta['identity'] = copy.deepcopy(raw_obj['identity'])
            if raw_obj.get('session_state') is not None:
                meta['session_state'] = copy.deepcopy(raw_obj['session_state'])
        else:
            meta = copy.deepcopy(dict(raw_obj))

        resolved_id = validate_profile_id(
            profile_id
            if profile_id is not None
            else str(meta.get('profile_id') or meta.get('name') or '')
        )
        if isinstance(meta.get('identity'), Mapping):
            import_identity(meta['identity'])
        if isinstance(meta.get('session_state'), Mapping):
            sess = meta['session_state']
            if (sess.get('encrypted') or sess.get('format') == ENCRYPTED_SESSION_FORMAT) and passphrase is not None:
                decrypt_session_state(sess, passphrase)

        target_dir = _resolve_profile_dir(self.profiles_dir, resolved_id)
        existing_lock: Optional[ProfileLock] = None
        if (target_dir / 'profile.json').exists():
            if not overwrite:
                raise FileExistsError(f"Profile '{resolved_id}' already exists at {target_dir}")
            existing_lock = ProfileLock(resolved_id, target_dir / 'profile.lock').acquire()

        staging_dir = Path(tempfile.mkdtemp(prefix=f'.import-{resolved_id}-', dir=str(self.profiles_dir)))
        try:
            meta['profile_id'] = resolved_id
            imported = CrimsonProfile.from_dict(meta, staging_dir)
            imported.save()
            _swap_dir_atomic(staging_dir, target_dir)
            imported.profile_dir = target_dir
            return imported
        except BaseException:
            shutil.rmtree(staging_dir, ignore_errors=True)
            raise
        finally:
            if existing_lock is not None:
                existing_lock.release()

    def import_archive(
        self,
        archive_path: Union[str, Path, Mapping[str, Any]],
        profile_id: Optional[str] = None,
        *,
        overwrite: bool = False,
        passphrase: Optional[str] = None,
    ) -> CrimsonProfile:
        """Import a portable ``.json`` bundle or ``.zip`` profile archive."""
        self.profiles_dir.mkdir(parents=True, exist_ok=True)
        if isinstance(archive_path, Mapping):
            return self._import_json_bundle(
                archive_path,
                profile_id=profile_id,
                overwrite=overwrite,
                passphrase=passphrase,
            )

        src = Path(archive_path)
        if not src.is_file():
            raise FileNotFoundError(f'Profile archive not found: {src}')

        with open(src, 'rb') as fh:
            head = fh.read(4)
        if head != b'PK\x03\x04' and head != b'PK\x05\x06':
            if src.stat().st_size > _MAX_ARCHIVE_JSON_BYTES:
                raise ValueError(f'JSON profile archive exceeds {_MAX_ARCHIVE_JSON_BYTES} bytes')
            raw_json = json.loads(src.read_text(encoding='utf-8'))
            if not isinstance(raw_json, Mapping):
                raise ValueError('JSON profile archive must contain a JSON object')
            return self._import_json_bundle(
                raw_json,
                profile_id=profile_id,
                overwrite=overwrite,
                passphrase=passphrase,
            )

        if src.stat().st_size > _MAX_ZIP_TOTAL_BYTES:
            raise ValueError(f'Profile archive exceeds maximum size ({_MAX_ZIP_TOTAL_BYTES} bytes)')

        with zipfile.ZipFile(src, 'r') as zf:
            members = zf.infolist()
            if len(members) > _MAX_ZIP_ENTRIES:
                raise ValueError(f'Profile archive exceeds maximum entry count ({_MAX_ZIP_ENTRIES})')
            validated: List[Tuple[zipfile.ZipInfo, Path]] = []
            seen_paths: set[str] = set()
            total_declared_bytes = 0
            meta_info: Optional[zipfile.ZipInfo] = None
            for info in members:
                if info.is_dir():
                    # Still validate directory entries against traversal.
                    _validate_archive_member(info)
                    continue
                rel = _validate_archive_member(info)
                if rel is None:
                    continue
                rel_key = rel.as_posix().lower()
                if rel_key in seen_paths:
                    raise ValueError(f'Duplicate entry in profile archive: {info.filename!r}')
                seen_paths.add(rel_key)
                if info.file_size < 0 or info.file_size > _MAX_ZIP_ENTRY_BYTES:
                    raise ValueError(f'Archive entry exceeds size limit: {info.filename!r}')
                if info.file_size > 1024 * 1024:
                    if info.compress_size <= 0 or info.file_size > info.compress_size * _MAX_ZIP_COMPRESSION_RATIO:
                        raise ValueError(f'Archive entry exceeds compression ratio limit: {info.filename!r}')
                total_declared_bytes += info.file_size
                if total_declared_bytes > _MAX_ZIP_TOTAL_BYTES:
                    raise ValueError(f'Profile archive exceeds maximum extracted size ({_MAX_ZIP_TOTAL_BYTES} bytes)')
                if rel == Path('profile.json'):
                    if info.file_size > _MAX_ZIP_PROFILE_JSON_BYTES:
                        raise ValueError(f'profile.json exceeds {_MAX_ZIP_PROFILE_JSON_BYTES} bytes')
                    meta_info = info
                validated.append((info, rel))

            if meta_info is None:
                raise ValueError('Profile archive is missing profile.json')
            with zf.open(meta_info, 'r') as meta_fh:
                meta_bytes = meta_fh.read(_MAX_ZIP_PROFILE_JSON_BYTES + 1)
            if len(meta_bytes) > _MAX_ZIP_PROFILE_JSON_BYTES:
                raise ValueError(f'profile.json exceeds {_MAX_ZIP_PROFILE_JSON_BYTES} bytes')
            raw_meta = json.loads(meta_bytes.decode('utf-8'))
            if not isinstance(raw_meta, dict):
                raise ValueError('profile.json in archive must be a JSON object')

            if isinstance(raw_meta.get('identity'), Mapping):
                import_identity(raw_meta['identity'])
            if isinstance(raw_meta.get('session_state'), Mapping):
                sess = raw_meta['session_state']
                if (sess.get('encrypted') or sess.get('format') == ENCRYPTED_SESSION_FORMAT) and passphrase is not None:
                    decrypt_session_state(sess, passphrase)

            resolved_id = validate_profile_id(
                profile_id if profile_id is not None else str(raw_meta.get('profile_id') or '')
            )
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
                total_extracted = 0
                for info, rel in validated:
                    dest_file = (staging_root / rel).resolve()
                    if not dest_file.is_relative_to(staging_root):
                        raise ValueError(f'Unsafe archive entry path: {info.filename!r}')
                    dest_file.parent.mkdir(parents=True, exist_ok=True)
                    entry_written = 0
                    with zf.open(info, 'r') as src_fh, open(dest_file, 'wb') as dst_fh:
                        while True:
                            chunk = src_fh.read(65536)
                            if not chunk:
                                break
                            entry_written += len(chunk)
                            total_extracted += len(chunk)
                            if entry_written > _MAX_ZIP_ENTRY_BYTES or total_extracted > _MAX_ZIP_TOTAL_BYTES:
                                raise ValueError(f'Profile archive exceeded extracted size limit on {info.filename!r}')
                            dst_fh.write(chunk)

                raw_meta['profile_id'] = resolved_id
                imported = CrimsonProfile.from_dict(raw_meta, staging_dir)
                imported.save()

                _swap_dir_atomic(staging_dir, target_dir)
                imported.profile_dir = target_dir
                return imported
            except BaseException:
                shutil.rmtree(staging_dir, ignore_errors=True)
                raise
            finally:
                if existing_lock is not None:
                    existing_lock.release()

    def launch_kwargs(self, profile_id: str, **overrides: Any) -> Dict[str, Any]:
        """Return 1-line ``Crimson(**mgr.launch_kwargs(name))`` kwargs for a stored profile."""
        profile = self.get(profile_id)
        if profile is None:
            raise FileNotFoundError(f"Profile '{profile_id}' does not exist")
        return profile.launch_kwargs(**overrides)

    def context_kwargs(self, profile_id: str, **overrides: Any) -> Dict[str, Any]:
        """Return ``NewContext(browser, **mgr.context_kwargs(name))`` kwargs for a stored profile."""
        profile = self.get(profile_id)
        if profile is None:
            raise FileNotFoundError(f"Profile '{profile_id}' does not exist")
        return profile.context_kwargs(**overrides)

    def open_context(
        self,
        browser: Any,
        profile_id: str,
        *,
        session_passphrase: Optional[str] = None,
        new_context_fn: Optional[Callable[..., Any]] = None,
        **overrides: Any,
    ) -> Any:
        """Create an isolated ``NewContext`` replaying ``profile_id``'s pinned persona and session."""
        from .sync_api import NewContext

        profile = self.get(profile_id)
        if profile is None:
            raise FileNotFoundError(f"Profile '{profile_id}' does not exist")
        factory = new_context_fn or NewContext
        ctx = factory(browser, **profile.context_kwargs(**overrides))
        if profile.session_state is not None:
            profile.hydrate_session(ctx, passphrase=session_passphrase)
        profile.last_used_at = _utc_now_iso()
        profile.save()
        return ctx

    async def async_open_context(
        self,
        browser: Any,
        profile_id: str,
        *,
        session_passphrase: Optional[str] = None,
        new_context_fn: Optional[Callable[..., Any]] = None,
        **overrides: Any,
    ) -> Any:
        """Async counterpart of :meth:`open_context` using ``AsyncNewContext``."""
        from .async_api import AsyncNewContext

        profile = self.get(profile_id)
        if profile is None:
            raise FileNotFoundError(f"Profile '{profile_id}' does not exist")
        factory = new_context_fn or AsyncNewContext
        ctx = await factory(browser, **profile.context_kwargs(**overrides))
        if profile.session_state is not None:
            await profile.async_hydrate_session(ctx, passphrase=session_passphrase)
        profile.last_used_at = _utc_now_iso()
        profile.save()
        return ctx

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


ProfileStore = ProfileManager


__all__ = [
    'CrimsonProfile',
    'PROFILE_ARCHIVE_FORMAT',
    'ProfileLock',
    'ProfileLockedError',
    'ProfileManager',
    'ProfileStore',
    'validate_profile_id',
]
