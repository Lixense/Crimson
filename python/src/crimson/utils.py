import base64
import hashlib
import inspect
import ipaddress
import json
import math
import os
import platform
import re
import secrets
import subprocess  # nosec
import time
import warnings
from contextlib import ExitStack
from functools import partial, wraps
from os import environ
from os.path import abspath
from pathlib import Path
from pprint import pprint
from typing import Any, Callable, Dict, List, Literal, NamedTuple, Optional, Sequence, Tuple, Union
from urllib.parse import unquote, urlsplit

import orjson
from typing_extensions import TypeAlias

from . import clienthints, coherence, driver_defaults
from ._warnings import WARNINGS_DATA, LeakWarning, _warn_from_caller
from .addons import DefaultAddons, add_default_addons, confirm_paths
from camoucore.display import has_display, largest_display
from .exceptions import (
    IncoherentIdentity,
    InvalidIP,
    InvalidLocale,
    InvalidOS,
    InvalidPropertyType,
    NonChromeFingerprint,
    UnknownIPLocation,
    UnknownProperty,
    UnknownTerritory,
    UnsupportedOSSpoof,
)
from .fingerprints import (
    DEFAULT_MEDIA_DEVICES,
    ESSENTIAL_FONTS,
    OS_KEYS,
    OS_NAMES,
    Screen,
    clamp_screen_to_display,
    clamp_window_dimensions,
    clamp_window_position,
    fingerprint_os,
    fix_hardware_concurrency,
    fix_screen_no_taskbar,
    from_fpgen,
    generate_fingerprint,
    handle_window_size,
    raise_screen_to_modern_floor,
    snap_window_to_device_pixels,
    window_switch_bounds,
)
from camoucore.geolocation import geoip_allowed, get_geolocation
from .gpudisplay import GPU_SWITCHES, GpuDisplay, async_prove_gpu, prove_gpu, select_gpu
from .host_rendering import host_gpu
from .humanize import HumanizeSetting
from .humanize import normalize as normalize_humanize
from .licensing import (
    DEFAULT_LICENSE_URL,
    LeaseHeartbeatPlan,
    LeaseResult,
    LicenseClient,
    LicenseError,
    acquire_lease,
    browser_environment,
    compute_device_id,
    create_temp_lease_file,
    load_activated_license,
    terminal_login,
    parse_lease,
    register_lease_heartbeat_plan,
    seal_config_chunks,
    unseal_config_chunks,
    write_lease_file_atomic,
)
from camoucore.ip import Proxy, public_ip, public_ipv6, valid_ipv4, valid_ipv6
from camoucore.locales import handle_locales
from .product import PRODUCT
from .pkgman import (
    INSTALL_DIR,
    LOCAL_DATA,
    OS_NAME,
    build_file,
    ensure_browser_profile_dir,
    installed_verstr,
    launch_path,
    selected_launch_path,
    warn_if_package_outdated,
)
from .switches import (
    DESKTOP_OS_IGNORED_DEFAULT_ARGS,
    IGNORED_DEFAULT_ARGS,
    LAUNCHER_DISABLED_FEATURES,
    PLAYWRIGHT_DISABLED_FEATURES,
    PLAYWRIGHT_ENABLED_FEATURES,
    PLAYWRIGHT_HEADLESS_IGNORED_ARGS,
    SOCKS5_HTTPS_SVCB_FEATURE,
    audit_switches,
    merge_list_switches,
)
from camoucore.virtdisplay import VirtualDisplay
from .tunnels import (
    WireGuardConfig,
    WireGuardTunnel,
    extract_tunnel_spec,
    is_active_tunnel_proxy,
    is_masque_proxy,
    is_tunnel_proxy,
    register_tunnel_plan,
)
from .webgl import chrome_gpus, readout_names, usable_gpu

ListOrString: TypeAlias = Union[Tuple[str, ...], List[str], str]
ProxyInput: TypeAlias = Union[str, Path, Dict[str, Any], WireGuardTunnel, WireGuardConfig]
ExtensionPathsInput: TypeAlias = Union[str, Path, Sequence[Union[str, Path]]]

_GPU_CONFIG_PREFIXES: Tuple[str, ...] = ('webGl:', 'webGl2:', 'webGpu:')

# The schema of the config the browser reads: every key, with its type.
PROPERTIES_FILE: Path = LOCAL_DATA / 'data' / 'properties.json'
SYSTEM_COLORS: Dict[str, Dict[str, int]] = orjson.loads((LOCAL_DATA / 'data' / 'system-colors.json').read_bytes())
CHROME_LANGUAGES: Dict[str, Any] = orjson.loads((LOCAL_DATA / 'data' / 'chrome-languages.json').read_bytes())

# What this host can pass for. A Linux build can render as Windows (the bundled
# Windows fonts, the UCRT math replica, patches 0019 and 0022); nothing makes a
# Linux or Windows host render as macOS, or a Windows or macOS host as Linux.
ALLOWED_OS_TARGETS: Dict[str, Tuple[str, ...]] = {
    'win': ('windows',),
    'lin': ('linux', 'windows'),
    'mac': ('macos',),
}

# How many fingerprints to draw before giving up on one whose GPU the identity
# can claim. fpgen's GPU condition already excludes software renderers, so a
# redraw only happens for a record whose ANGLE backend its own OS never uses.
MAX_FINGERPRINT_DRAWS = 20

FONT_FILE_SUFFIXES = ('.ttf', '.otf', '.ttc', '.woff', '.woff2', '.pfb')


"""
Environment: the identity travels in CRIMSON_CONFIG_<n>, never in argv.
"""


def _font_scan_dirs(fonts_dir: str, os_dir: str) -> List[str]:
    """The bundled font directories an identity on `os_dir` may see.

    fontconfig scans a <dir> recursively, so the parent is never named when the
    bundle is split by OS: it would make every other OS's files candidates for
    glyph fallback.
    """
    groups_path = os.path.join(fonts_dir, 'groups.json')
    os_key = OS_KEYS.get(os_dir)
    if os_key and os.path.exists(groups_path):
        try:
            with open(groups_path, 'rb') as fh:
                read_by = json.loads(fh.read()).get('readBy', {}).get(os_key, [])
        except (OSError, ValueError):
            read_by = []
        dirs = [os.path.join(fonts_dir, g) for g in read_by if os.path.isdir(os.path.join(fonts_dir, g))]
        if dirs:
            return dirs
    if os.path.isdir(os.path.join(fonts_dir, os_dir)):
        return [os.path.join(fonts_dir, os_dir)]
    return [fonts_dir]


def _has_fonts(directories: List[str]) -> bool:
    for directory in directories:
        for _root, _dirs, files in os.walk(directory):
            if any(name.lower().endswith(FONT_FILE_SUFFIXES) for name in files):
                return True
    return False


def generate_fontconfig(executable_path: Union[str, Path], os_dir: str) -> Optional[str]:
    """
    A runtime fontconfig for an identity on `os_dir` ('linux', 'macos',
    'windows'), from the bundle beside the binary; None when the bundle ships
    no fonts for that OS.

    The bundled fonts.conf names its font directory relative to the working
    directory, which breaks when the launcher runs anywhere else, so a copy
    with absolute paths is written to the cache directory (not into the
    bundle, which is commonly read-only at launch). Loaded through
    FONTCONFIG_FILE it is the only config: the host's /etc/fonts rules, and so
    the host's fonts, are not read.
    """
    fonts_conf = build_file(executable_path, os.path.join('fontconfig', os_dir, 'fonts.conf'))
    fonts_dir = str(build_file(executable_path, 'fonts'))
    if not fonts_conf.exists():
        return None
    scan_dirs = _font_scan_dirs(fonts_dir, os_dir)
    # A bundle whose fonts were not restored still ships fonts.conf. Loading it
    # would leave the browser with no fonts at all.
    if not _has_fonts(scan_dirs):
        return None

    content = fonts_conf.read_text(encoding='utf-8').replace(
        '<dir prefix="cwd">fonts</dir>',
        '\n\t'.join(f'<dir>{d}</dir>' for d in scan_dirs),
    )
    cache_dir = INSTALL_DIR / 'fontconfig'
    cache_dir.mkdir(parents=True, exist_ok=True)
    runtime_conf = cache_dir / f'fonts-{hashlib.sha256(content.encode()).hexdigest()[:12]}.conf'
    if not runtime_conf.exists():
        runtime_conf.write_text(content, encoding='utf-8')
    return str(runtime_conf)


def config_env_vars(config_map: Dict[str, Any], chunk_size: Optional[int] = None) -> Dict[str, str]:
    """The config as CRIMSON_CONFIG_1..N environment variables.

    Windows limits one variable to 32767 characters and, through some launch
    paths, to 2047, so the JSON is split there; elsewhere at 32767.
    """
    try:
        config_str = orjson.dumps(config_map).decode('utf-8')
    except (orjson.JSONEncodeError, TypeError) as e:
        raise InvalidPropertyType(f"The config cannot be serialized to JSON: {e}") from e
    if chunk_size is None:
        chunk_size = 2047 if OS_NAME == 'win' else 32767
    return {
        f'CRIMSON_CONFIG_{(i // chunk_size) + 1}': config_str[i : i + chunk_size]
        for i in range(0, len(config_str), chunk_size)
    }


def get_env_vars(
    config_map: Dict[str, Any],
    user_agent_os: str,
    path: Optional[Union[str, Path]] = None,
) -> Dict[str, Union[str, float, bool]]:
    """
    Gets a dictionary of environment variables for Crimson: the config, and
    what the identity's OS needs from the process environment.

    `path` is the executable about to launch; its bundle's fontconfig is used.
    """
    env_vars: Dict[str, Union[str, float, bool]] = dict(config_env_vars(config_map))

    # Windows resolves the sin/cos/atan2 behind DOMMatrix.rotate and canvas
    # ctx.rotate to ucrtbase; every other host resolves them to its own libm,
    # which disagrees by 1 ULP. The browser carries a bit-exact replica behind
    # this variable (browser/patches/0018-ucrt-math.patch). An environment
    # variable because every process needs the answer, before any config exists.
    if user_agent_os == 'win' and OS_NAME != 'win':
        env_vars['CRIMSON_UCRT_MATH'] = '1'

    # The browser installs `timezone` as its renderers' host zone (patch 0006).
    # TZ says the same to every other process of the browser, and to ICU before
    # any config is parsed, so no process can answer with the host's zone.
    # Windows does not read TZ.
    timezone = config_map.get('timezone')
    if timezone and OS_NAME != 'win':
        env_vars['TZ'] = timezone

    if OS_NAME == 'lin' and path:
        fontconfig = generate_fontconfig(path, OS_NAMES[user_agent_os])
        if fontconfig:
            env_vars['FONTCONFIG_FILE'] = fontconfig

    return env_vars


"""
Config validation
"""


def _load_properties(path: Optional[Union[str, Path]] = None) -> Dict[str, Dict[str, str]]:
    """
    Loads the config schema: property -> its entry. A build that ships its own
    properties.json beside the binary is validated against that one; otherwise
    the schema packaged with this library is used.
    """
    prop_file = PROPERTIES_FILE
    if path:
        shipped = build_file(path, 'properties.json')
        if shipped.exists():
            prop_file = shipped
    with open(prop_file, 'rb') as f:
        prop_list = orjson.loads(f.read())
    return {prop['property']: prop for prop in prop_list}


def validate_config(config_map: Dict[str, Any], path: Optional[Union[str, Path]] = None) -> None:
    """
    Validates the config map: every key must be one the browser reads, with a
    value of its type. An unknown key raises UnknownProperty.
    """
    properties = _load_properties(path=path)

    for key, value in config_map.items():
        entry = properties.get(key)
        if not entry:
            raise UnknownProperty(
                f"Unknown property '{key}': this Crimson build reads no such config key. "
                f'Known properties: {", ".join(sorted(properties))}'
            )
        expected_type = entry['type']
        if not validate_type(value, expected_type):
            raise InvalidPropertyType(
                f"Invalid type for property {key}. Expected {expected_type}, got {type(value).__name__}"
            )
        if expected_type == 'array' and not all(isinstance(item, str) for item in value):
            raise InvalidPropertyType(f'Invalid type for property {key}. Expected an array of strings.')
        if key in ('webGl:parameters', 'webGl2:parameters'):
            validate_webgl_parameters(key, value)
        if key == 'systemColors':
            if not all(isinstance(v, int) and not isinstance(v, bool) for v in value.values()):
                raise InvalidPropertyType('Invalid systemColors: every value must be an 0xRRGGBB integer.')
        if key == 'connection.effectiveType' and value not in ('slow-2g', '2g', '3g', '4g'):
            raise InvalidPropertyType(
                "Invalid connection.effectiveType: expected one of 'slow-2g', '2g', '3g', '4g'."
            )


def validate_webgl_parameters(key: str, parameters: Dict[str, Any]) -> None:
    """Every entry is a decimal pname and a scalar, or a list of 2 to 4 numbers
    (the typed arrays getParameter returns); the browser reads nothing else."""
    for pname, value in parameters.items():
        if not str(pname).isdigit():
            raise InvalidPropertyType(f'Invalid {key} key {pname!r}: expected a decimal GLenum.')
        is_array = isinstance(value, list) and 2 <= len(value) <= 4 and all(
            isinstance(v, (int, float)) and not isinstance(v, bool) for v in value
        )
        if not is_array and not isinstance(value, (bool, int, float, str)):
            raise InvalidPropertyType(
                f'Invalid {key}[{pname}]: expected a number, boolean, string or a list of 2 to 4 numbers, '
                f'got {type(value).__name__}.'
            )


def validate_type(value: Any, expected_type: str) -> bool:
    """
    Validates the type of the value.
    """
    if expected_type == 'bool':
        return isinstance(value, bool)
    if isinstance(value, bool):
        return False
    if expected_type == 'str':
        return isinstance(value, str)
    if expected_type == 'int':
        return isinstance(value, int) or (isinstance(value, float) and value.is_integer())
    if expected_type == 'uint':
        return (isinstance(value, int) or (isinstance(value, float) and value.is_integer())) and value >= 0
    if expected_type == 'double':
        return isinstance(value, (float, int))
    if expected_type == 'array':
        return isinstance(value, list)
    if expected_type == 'dict':
        return isinstance(value, dict)
    return False


"""
Identity helpers
"""


def get_target_os(config: Dict[str, Any]) -> Literal['mac', 'win', 'lin']:
    """
    Gets the OS from the config if the user agent is set,
    otherwise returns the OS of the current system.
    """
    user_agent = config.get('navigator.userAgent')
    if user_agent:
        target = clienthints.ua_os(user_agent)
        if not target:
            raise ValueError('Could not determine OS from user agent')
        return target  # type: ignore[return-value]
    return OS_NAME


def check_valid_os(os: ListOrString) -> None:
    """
    Checks if the target OS is valid.
    """
    if not isinstance(os, str):
        for os_name in os:
            check_valid_os(os_name)
        return
    # Assert that the OS is lowercase
    if not os.islower():
        raise InvalidOS(f"OS values must be lowercase: '{os}'")
    # Assert that the OS is supported by Crimson
    if os not in ('windows', 'macos', 'linux'):
        raise InvalidOS(f"Crimson does not support the OS: '{os}'")


def check_os_policy(names: List[str], allow_os_mismatch: Optional[bool]) -> None:
    """Refuse an identity on an OS this host cannot pass for."""
    if allow_os_mismatch:
        return
    allowed = ALLOWED_OS_TARGETS[OS_NAME]
    bad = [name for name in names if name not in allowed]
    if bad:
        raise UnsupportedOSSpoof(
            f"Crimson cannot pass a {OS_NAMES[OS_NAME]} host off as: {', '.join(bad)}. "
            'Supported host -> identity pairs: windows -> windows, linux -> linux, '
            'linux -> windows, macos -> macos. Pass allow_os_mismatch=True to override.'
        )


def merge_into(target: Dict[str, Any], source: Dict[str, Any]) -> None:
    """
    Merges new keys/values from the source dictionary into the target dictionary.
    Given that the key does not exist in the target dictionary.
    """
    for key, value in source.items():
        if key not in target:
            target[key] = value


def is_domain_set(config: Dict[str, Any], *properties: str) -> bool:
    """
    Checks if a domain is set in the config.
    """
    for prop in properties:
        # A trailing . or : makes it a prefix
        if prop[-1] in ('.', ':'):
            if any(key.startswith(prop) for key in config):
                return True
        elif prop in config:
            return True
    return False


def warn_kept_incoherent(violations: List[coherence.Violation]) -> None:
    """
    Warns for each coherence violation the launch left in place because the
    caller set the values involved. Crimson does not overwrite what the caller
    passed, but an identity no real machine presents is detectable.
    """
    for violation in violations:
        if violation.kept:
            _warn_from_caller(
                WARNINGS_DATA['caller_value_incoherent'].format(
                    keys=', '.join(violation.kept), detail=violation.detail
                ),
                LeakWarning,
            )


def warn_manual_config(config: Dict[str, Any]) -> None:
    """
    Warns the user if they are manually setting properties that Crimson already sets internally.
    """
    if is_domain_set(config, 'navigator.languages'):
        LeakWarning.warn(WARNINGS_DATA['locale'], False)
    if is_domain_set(config, 'geolocation:', 'timezone'):
        LeakWarning.warn(WARNINGS_DATA['geolocation'], False)
    if any(key.startswith(('navigator.', 'userAgentData.')) and key != 'navigator.languages' for key in config):
        LeakWarning.warn(WARNINGS_DATA['navigator'], False)
    if is_domain_set(config, 'screen.', 'window.'):
        LeakWarning.warn(WARNINGS_DATA['viewport'], False)


def check_custom_fingerprint(fingerprint: Dict[str, Any]) -> None:
    """
    Asserts that the passed fingerprint is a Chrome fingerprint, and warns the
    user that passing their own fingerprint is not recommended.
    """
    user_agent = (fingerprint.get('navigator') or {}).get('userAgent') or ''
    if (
        'Chrome/' not in user_agent
        or re.search(r'Edg/|OPR/|Firefox/', user_agent)
        or clienthints.non_chrome_ua_token(user_agent)
    ):
        raise NonChromeFingerprint(
            'This fingerprint is not from Chrome '
            f'(user agent: {user_agent or "none"!r}). Crimson is Chromium; a fingerprint from another '
            'browser WILL lead to detection. Generate one with fpgen and browser="Chrome".'
        )
    LeakWarning.warn(WARNINGS_DATA['custom_fingerprint'], False)


def resolve_version(executable_path: Optional[Union[str, Path]] = None) -> str:
    """The Chromium version ('152.0.7977.42') of the build about to launch.

    The named executable's own version.json, or what the binary answers to
    --version; the installed release when no executable is named. A build that
    states no version raises, since claiming another build's would leak in the
    user agent and the client hints.
    """
    if not executable_path:
        return installed_verstr().split('-', 1)[0]
    version_file = build_file(executable_path, 'version.json')
    if version_file.exists():
        version = orjson.loads(version_file.read_bytes()).get('version')
        if isinstance(version, str) and re.fullmatch(r'\d+(\.\d+){1,3}', version):
            return version
    try:
        out = subprocess.run(  # nosec
            [str(executable_path), '--version'], capture_output=True, text=True, timeout=30, check=False
        ).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError(f'Could not read the Chromium version of {executable_path}: {error}') from error
    match = re.search(r'\d+\.\d+\.\d+\.\d+', out)
    if not match:
        raise ValueError(
            f'{executable_path} states no Chromium version: it has no version.json beside it and '
            'answered --version with nothing recognisable.'
        )
    return match.group(0)


def build_product(executable_path: Union[str, Path]) -> str:
    """What the build claims to be: 'chromium' for the public build, 'chrome'
    for one built with Chrome emulation (version.json's `product`)."""
    version_file = build_file(executable_path, 'version.json')
    if not version_file.exists():
        return 'chromium'
    return orjson.loads(version_file.read_bytes()).get('product', 'chromium')


def keyboard_layout_map(target_os: str) -> Optional[List[str]]:
    """The navigator.keyboard.getLayoutMap() of a US QWERTY keyboard on the
    target OS, as "code=key" entries. None on macOS, where the host's map is
    left as it is."""
    if target_os == 'mac':
        return None
    entries = [f'Key{c.upper()}={c}' for c in 'abcdefghijklmnopqrstuvwxyz']
    entries += [f'Digit{d}={d}' for d in '0123456789']
    entries += [
        'Backquote=`', 'Minus=-', 'Equal==', 'BracketLeft=[', 'BracketRight=]', 'Backslash=\\',
        'Semicolon=;', "Quote='", 'Comma=,', 'Period=.', 'Slash=/',
        'IntlBackslash=\\' if target_os == 'win' else 'IntlBackslash=<',
    ]
    return entries


def languages_for(locale_config: Dict[str, Any]) -> Optional[List[str]]:
    """The language list for a resolved locale: every listed locale, or Chrome's
    own default list for the primary one (data/chrome-languages.json).

    The default is the list an off-the-record profile serves whatever the user
    set, so a Playwright context and a persistent one claim the same list."""
    listed = locale_config.get('locale:all')
    if listed:
        return [tag.strip() for tag in listed.split(',') if tag.strip()]
    language, region = locale_config.get('locale:language'), locale_config.get('locale:region')
    if not language:
        return None
    primary = f'{language}-{region}' if region else language
    # language_prefs.cc GetIncognitoLanguageList: a first language the table
    # lacks is followed by the en-US list.
    return list(CHROME_LANGUAGES['lists'].get(primary) or [primary, *CHROME_LANGUAGES['lists'][CHROME_LANGUAGES['fallback']]])


def write_chromium_prefs(user_data_dir: Union[str, Path], prefs: Dict[str, Any]) -> Path:
    """Merge `prefs` into the profile's Default/Preferences file.

    Keys are Chromium's dotted pref paths ("credentials_enable_service",
    "profile.default_content_setting_values.notifications") or nested dicts; a
    dotted key is expanded into the nested form Chromium stores.
    """
    path = Path(user_data_dir) / 'Default' / 'Preferences'
    try:
        current = orjson.loads(path.read_bytes())
    except (OSError, orjson.JSONDecodeError):
        current = {}

    def merge(target: Dict[str, Any], source: Dict[str, Any]) -> None:
        for key, value in source.items():
            if isinstance(value, dict) and isinstance(target.get(key), dict):
                merge(target[key], value)
            else:
                target[key] = value

    for key, value in prefs.items():
        nested: Any = value
        for part in reversed(str(key).split('.')):
            nested = {part: nested}
        merge(current, nested)

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(orjson.dumps(current))
    return path


"""
What a set of launch options carries
"""


def _crimson_config_blob(from_options: Dict[str, Any]) -> str:
    env = from_options.get('env') or {}
    chunks = [(int(k.rsplit('_', 1)[1]), v) for k, v in env.items() if re.fullmatch(r'CRIMSON_CONFIG_\d+', k)]
    return ''.join(v for _, v in sorted(chunks))


def launch_config(from_options: Dict[str, Any]) -> Dict[str, Any]:
    """The config a set of launch options carries in its environment."""
    blob = _crimson_config_blob(from_options)
    if blob:
        try:
            config = orjson.loads(blob)
        except orjson.JSONDecodeError:
            return {}
        return config if isinstance(config, dict) else {}

    env = from_options.get('env') or {}
    if not any(re.fullmatch(r'CRIMSON_CONFIG_SEALED_\d+', str(k)) for k in env):
        return {}
    raw_lease = str(env.get('CRIMSON_LEASE') or '').strip()
    if not raw_lease:
        lease_file = str(env.get('CRIMSON_LEASE_FILE') or '').strip()
        if lease_file:
            try:
                raw_lease = Path(lease_file).read_text(encoding='utf-8').strip()
            except OSError:
                raw_lease = ''
    if not raw_lease:
        return {}
    try:
        lease_payload, _, _ = parse_lease(raw_lease)
        sealed_key = str(lease_payload.get('sealed_key') or '')
        nonce = str(lease_payload.get('nonce') or '')
        if not sealed_key or not nonce:
            return {}
        return unseal_config_chunks(env, sealed_key=sealed_key, nonce=nonce)
    except (LicenseError, ValueError, TypeError):
        return {}


def launch_os(from_options: Dict[str, Any]) -> str:
    """The OS ('macos', 'windows' or 'linux') of the identity these launch
    options claim, the host's when they claim no user agent."""
    return OS_NAMES[get_target_os(launch_config(from_options))]


def launch_geolocation(from_options: Dict[str, Any]) -> Optional[Dict[str, float]]:
    """The position these launch options place the browser at, as Playwright's
    `geolocation` option, or None."""
    return geolocation_of(launch_config(from_options))


def geolocation_of(config: Dict[str, Any]) -> Optional[Dict[str, float]]:
    """The position an identity places its browser at, as Playwright's
    `geolocation` option, or None."""
    latitude, longitude = config.get('geolocation:latitude'), config.get('geolocation:longitude')
    if latitude is None or longitude is None:
        return None
    geolocation = {'latitude': latitude, 'longitude': longitude}
    if config.get('geolocation:accuracy'):
        geolocation['accuracy'] = config['geolocation:accuracy']
    return geolocation


def pinned_core_count(from_options: Dict[str, Any]) -> Optional[int]:
    """The core count the browser must be pinned to for these launch options,
    or None: the identity's navigator.hardwareConcurrency when this host can
    honour it (see cpu_affinity), so a page measuring parallelism sees the
    reported number."""
    from camoucore.cpu_affinity import host_cores, supported

    if not supported():
        return None
    value = launch_config(from_options).get('navigator.hardwareConcurrency')
    cores = host_cores()
    if isinstance(value, int) and cores and 1 <= value < len(cores):
        return value
    return None


def driver_pid(playwright: Any) -> Optional[int]:
    """PID of the Playwright driver that will spawn the browser (its children
    inherit the CPU affinity we set on it)."""
    try:
        impl = getattr(playwright, '_impl_obj', playwright)
        return int(impl._connection._transport._proc.pid)
    except Exception:
        return None


"""
Context defaults
"""

# Playwright emulates four media features on every context it creates, whether
# or not the caller asked: `colorScheme` defaults to "light" and reducedMotion /
# forcedColors / contrast to their no-preference values. That is an override,
# not a passthrough: the page then reports it whatever the host is set to.
# "no-override" is Playwright's own opt-out: it sends no emulation at all and
# the browser answers for itself.
STOCK_MEDIA_DEFAULTS = {
    'color_scheme': 'no-override',
    'reduced_motion': 'no-override',
    'forced_colors': 'no-override',
    'contrast': 'no-override',
}

# Playwright context options that would make one context's pages a different
# machine from its workers and request headers, which answer from the
# context's identity whatever Playwright emulates in a page.
PER_CONTEXT_IDENTITY_OPTIONS: Dict[str, str] = {
    'user_agent': "navigator.userAgent comes from the identity; NewContext draws a context's own",
    'is_mobile': 'Crimson only has desktop identities',
    'device_scale_factor': 'it changes the device pixel ratio without the screen the identity claims',
    'screen': 'the screen comes from the launch identity; use the `screen` launch option',
    'has_touch': 'the launch identity reports no touchscreen',
}


def _wrap_context_factories(target: Any, adjust: Any) -> Any:
    """Run `adjust(kwargs)` before every new_page()/new_context() call on `target`."""
    for name in ('new_page', 'new_context'):
        original = getattr(target, name, None)
        if original is None:
            continue

        def wrap(original: Any) -> Any:
            @wraps(original)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                adjust(kwargs)
                # Works for both sync and async: async returns the coroutine
                # unawaited, and the caller awaits it as usual.
                return original(*args, **kwargs)

            return wrapper

        setattr(target, name, wrap(original))
    return target


def per_context_identity_problems(kwargs: Dict[str, Any]) -> List[str]:
    """The context options in `kwargs` that would make a context's pages
    disagree with its identity, each with the reason."""
    return [
        f'{option}= cannot be set per context: {why}'
        for option, why in PER_CONTEXT_IDENTITY_OPTIONS.items()
        if kwargs.get(option) is not None
    ]


def refuse_per_context_identity(kwargs: Dict[str, Any]) -> None:
    """Raise IncoherentIdentity for a context option that would make a
    context's pages disagree with its identity."""
    problems = per_context_identity_problems(kwargs)
    if problems:
        raise IncoherentIdentity(
            '; '.join(problems)
            + ". Workers and request headers would still answer as the context's identity. "
            'NewContext draws a context its own.'
        )


def context_defaults(geolocation: Optional[Dict[str, float]]) -> Any:
    """The adjustment every new_page()/new_context() of a Crimson browser gets.

    - no_viewport: Playwright's default 1280x720 viewport is a device-metrics
      override, which replaces the window size the identity launched with and
      reports the viewport as the screen. Without it the page reads the real
      window. A caller's viewport= or no_viewport= wins.
    - the host's own media features instead of Playwright's emulated ones.
    - the launch's geolocation (geoip, or geolocation:* in config), granted, as
      a browser whose user chose "Always allow" has it.
    - a LeakWarning for an option that gives the context another identity than
      the browser's (NewContext refuses those outright).
    """

    def adjust(kwargs: Dict[str, Any]) -> None:
        for problem in per_context_identity_problems(kwargs):
            _warn_from_caller(WARNINGS_DATA['per_context_identity'].format(problem=problem), LeakWarning)
        if 'viewport' not in kwargs and 'no_viewport' not in kwargs:
            kwargs['no_viewport'] = True
        for option, value in STOCK_MEDIA_DEFAULTS.items():
            kwargs.setdefault(option, value)
        if geolocation and 'geolocation' not in kwargs:
            kwargs['geolocation'] = dict(geolocation)
            permissions = list(kwargs.get('permissions') or [])
            if 'geolocation' not in permissions:
                permissions.append('geolocation')
            kwargs['permissions'] = permissions

    return adjust


_LAUNCH_OPTIONS = '_crimson_launch_options'

# Patch 0031 sends a proxied context's WebRTC through the proxy; this keeps it to
# TCP there, with no UDP at all.
WEBRTC_BLOCK_SWITCH = '--force-webrtc-ip-handling-policy=disable_non_proxied_udp'

# Camoufox's NewContext options that would name another browser build than the
# one running, which every context shares.
OTHER_BUILD_OPTIONS = ('preset', 'ff_version', 'chrome_version')


def keeps_ipv6(geo_config: Dict[str, Any], geoip_db: Optional[str], i_know_what_im_doing: Optional[bool]) -> bool:
    """Whether this host has a public IPv6 address that geolocates where the
    IPv4 identity does. Warns when it has one that does not."""
    ipv6 = public_ipv6()
    if ipv6 is None:
        return False
    try:
        ipv6_config = get_geolocation(ipv6, geoip_db=geoip_db).as_config()
    except (UnknownIPLocation, UnknownTerritory, InvalidLocale):
        ipv6_config = {}
    if all(ipv6_config.get(key) == geo_config.get(key) for key in ('timezone', 'locale:region')):
        return True
    LeakWarning.warn(WARNINGS_DATA['ipv6_elsewhere'], i_know_what_im_doing)
    return False


_RFC1918_NETS = (
    ipaddress.IPv4Network('10.0.0.0/8'),
    ipaddress.IPv4Network('172.16.0.0/12'),
    ipaddress.IPv4Network('192.168.0.0/16'),
)
_CGNAT_NET = ipaddress.IPv4Network('100.64.0.0/10')
_ULA_NET = ipaddress.IPv6Network('fc00::/7')


def is_non_public_ip(ip: str) -> bool:
    """Return True for loopback, RFC 1918 / ULA private, link-local,
    unspecified, or CGNAT (100.64.0.0/10) addresses. RFC 5737 TEST-NET
    documentation ranges are permitted so offline tests remain valid."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified:
        return True
    if isinstance(addr, ipaddress.IPv4Address):
        return any(addr in net for net in _RFC1918_NETS) or addr in _CGNAT_NET
    return addr in _ULA_NET


def reject_non_public_geoip(ip: str, *, via_proxy: bool = False) -> None:
    """Fail loudly if GeoIP resolved or received a loopback/private/CGNAT address."""
    if not is_non_public_ip(ip):
        return
    if via_proxy:
        raise InvalidIP(
            f"GeoIP resolution failed: egress IP discovery through the proxy returned a non-public "
            f"address '{ip}' (loopback/private/CGNAT). Verify the proxy forwards outbound traffic."
        )
    raise InvalidIP(
        f"GeoIP resolution failed: '{ip}' is a non-public address (loopback/private/CGNAT) "
        'and cannot be geolocated.'
    )


_SOCKS5_REQUEST_WARNING = (
    "Playwright's context.request / page.request runs outside the browser and does not carry "
    'SOCKS5 credentials from proxy:socks5Credentials. Make proxied requests from inside the '
    'page with page.evaluate("() => fetch(...)") instead.'
)
_REQUEST_METHODS = ('fetch', 'get', 'post', 'put', 'patch', 'delete', 'head')


def attach_socks5_request_warning(target: Any, config: Dict[str, Any]) -> None:
    """Emit a one-time LeakWarning if context.request / page.request is called
    while authenticated SOCKS5 credentials live only inside the browser."""
    if not config or not config.get('proxy:socks5Credentials'):
        return
    warned = [False]

    def wrap_request(api_req: Any) -> None:
        if api_req is None or getattr(api_req, '_crimson_socks5_req_wrapped', False):
            return
        try:
            setattr(api_req, '_crimson_socks5_req_wrapped', True)
        except Exception:
            return
        for method_name in _REQUEST_METHODS:
            orig = getattr(api_req, method_name, None)
            if not callable(orig):
                continue

            @wraps(orig)
            def _wrapped(*args: Any, __orig: Any = orig, **kwargs: Any) -> Any:
                if not warned[0]:
                    warned[0] = True
                    _warn_from_caller(_SOCKS5_REQUEST_WARNING, LeakWarning)
                return __orig(*args, **kwargs)

            try:
                setattr(api_req, method_name, _wrapped)
            except Exception:
                pass

    def wrap_context(ctx: Any) -> None:
        if ctx is None:
            return
        wrap_request(getattr(ctx, 'request', None))
        pages = getattr(ctx, 'pages', None)
        if pages:
            for page in list(pages() if callable(pages) else pages):
                wrap_request(getattr(page, 'request', None))
        on = getattr(ctx, 'on', None)
        if callable(on):
            try:
                on('page', lambda page: wrap_request(getattr(page, 'request', None)))
            except Exception:
                pass

    if hasattr(target, 'request'):
        wrap_context(target)
    for factory_name in ('new_context', 'new_page'):
        orig_factory = getattr(target, factory_name, None)
        if not callable(orig_factory):
            continue
        if inspect.iscoroutinefunction(orig_factory):

            @wraps(orig_factory)
            async def _async_factory(
                *args: Any,
                __orig: Any = orig_factory,
                __name: str = factory_name,
                **kwargs: Any,
            ) -> Any:
                res = await __orig(*args, **kwargs)
                if __name == 'new_page':
                    wrap_request(getattr(res, 'request', None))
                    wrap_context(getattr(res, 'context', None))
                else:
                    wrap_context(res)
                return res

            try:
                setattr(target, factory_name, _async_factory)
            except Exception:
                pass
        else:

            @wraps(orig_factory)
            def _sync_factory(
                *args: Any,
                __orig: Any = orig_factory,
                __name: str = factory_name,
                **kwargs: Any,
            ) -> Any:
                res = __orig(*args, **kwargs)
                if __name == 'new_page':
                    wrap_request(getattr(res, 'request', None))
                    wrap_context(getattr(res, 'context', None))
                else:
                    wrap_context(res)
                return res

            try:
                setattr(target, factory_name, _sync_factory)
            except Exception:
                pass


def refuse_context_options(context_kwargs: Dict[str, Any]) -> None:
    """Raise for a NewContext option a context cannot take: NotImplementedError
    for a Camoufox one naming another browser build than the one every context
    runs in, IncoherentIdentity for one its pages would contradict."""
    for option in OTHER_BUILD_OPTIONS:
        if context_kwargs.get(option) is not None:
            raise NotImplementedError(
                f'NewContext({option}=) is not implemented in Crimson: a context runs in the '
                "browser's own Chromium build. Launch another browser for another build."
            )
    refuse_per_context_identity(context_kwargs)


def launch_languages(from_options: Dict[str, Any]) -> List[str]:
    """Use the requested language list or Chromium's recorded default for a new context."""
    for arg in from_options.get('args') or []:
        if str(arg).startswith('--accept-lang='):
            return str(arg).split('=', 1)[1].split(',')
    return list(CHROME_LANGUAGES['lists'][CHROME_LANGUAGES['fallback']])


def launch_full_version(from_options: Dict[str, Any]) -> str:
    """The Chromium version the launch's identity claims: the binary's, or the
    chrome_version milestone the launch was given."""
    full_version = resolve_version(from_options.get('executable_path'))
    claimed = re.search(r'Chrome/(\d+)', launch_config(from_options).get('navigator.userAgent') or '')
    if claimed and int(claimed[1]) != int(full_version.split('.', 1)[0]):
        return f'{int(claimed[1])}.0.0.0'
    return full_version


# Keys of the browser rather than of a machine, which a context keeps from the
# launch: its renderers read the context's config in place of the launch's.
BROWSER_KEYS = ('network:ipv4Only', 'allowAddonNewtab', 'instantAnimations', 'showcursor')


NETWORK_PROFILE_PRESETS: Dict[str, Tuple[int, float, str]] = {
    'wifi': (40, 10.0, '4g'),
    'broadband': (25, 10.0, '4g'),
    '5g': (50, 10.0, '4g'),
    '4g': (110, 8.5, '4g'),
    '3g': (300, 1.4, '3g'),
    '2g': (850, 0.25, '2g'),
    'slow-2g': (1800, 0.05, 'slow-2g'),
}


def estimate_tunnel_rtt_ms(
    cold_probe_ms: Union[int, float],
    *,
    single_rtt_ms: Optional[Union[int, float]] = None,
) -> int:
    """Estimate single-hop RTT (quantized to Chrome's 50ms steps).

    Prefers a directly measured single-round-trip latency (`single_rtt_ms`,
    such as STUN UDP or TLS handshake RTT) when available; otherwise divides a
    cold multi-step proxy probe (~5 RTTs) by 5.
    """
    if single_rtt_ms is not None and not isinstance(single_rtt_ms, bool):
        val = float(single_rtt_ms)
        if math.isfinite(val) and val > 0:
            return max(50, int(round(val / 50.0)) * 50)
    return max(50, int(round(float(cold_probe_ms) / 250.0)) * 50)


def apply_network_profile_or_rtt(
    config: Dict[str, Any],
    *,
    network_profile: Optional[str],
    measured_rtt_ms: Optional[int],
    single_rtt_ms: Optional[Union[int, float]] = None,
) -> None:
    """Populate `connection.rtt`, `connection.downlink`, and `connection.effectiveType`
    from an explicit `network_profile`, a single-hop RTT, or a cold proxy GeoIP RTT."""
    if network_profile is not None:
        key = str(network_profile).strip().lower()
        if key != 'auto':
            preset = NETWORK_PROFILE_PRESETS.get(key)
            if preset is None:
                raise ValueError(
                    f"network_profile={network_profile!r}: expected 'auto' or one of "
                    f"{', '.join(sorted(NETWORK_PROFILE_PRESETS))}"
                )
            rtt_ms, downlink_mbps, ect = preset
            config.setdefault('connection.rtt', rtt_ms)
            config.setdefault('connection.downlink', downlink_mbps)
            config.setdefault('connection.effectiveType', ect)
            return

    if measured_rtt_ms is None and single_rtt_ms is None:
        return
    raw_rtt = estimate_tunnel_rtt_ms(
        measured_rtt_ms if measured_rtt_ms is not None else 0,
        single_rtt_ms=single_rtt_ms,
    )
    if not config.get('userAgentData.mobile'):
        # Desktop Chrome on broadband/Wi-Fi reports effectiveType="4g"; clamping
        # auto RTT to <= 200ms keeps Chrome's per-origin RoundRtt(±20%) < 270ms
        # so rtt, downlink, and effectiveType="4g" stay coherent on every origin.
        est_rtt = min(200, raw_rtt)
        if est_rtt >= 200:
            dl = 5.5
        elif est_rtt >= 150:
            dl = 8.5
        else:
            dl = 10.0
        ect = '4g'
    else:
        est_rtt = min(2000, raw_rtt)
        if est_rtt >= 1400:
            dl, ect = 0.05, 'slow-2g'
        elif est_rtt >= 450:
            dl, ect = 0.25, '2g'
        elif est_rtt >= 270:
            dl, ect = 1.4, '3g'
        elif est_rtt >= 200:
            dl, ect = 5.5, '4g'
        elif est_rtt >= 150:
            dl, ect = 8.5, '4g'
        else:
            dl, ect = 10.0, '4g'
    config.setdefault('connection.rtt', est_rtt)
    config.setdefault('connection.downlink', dl)
    config.setdefault('connection.effectiveType', ect)


def context_identity(
    from_options: Dict[str, Any],
    *,
    proxy: Optional[ProxyInput] = None,
    os: Optional[str] = None,
    fingerprint: Optional[Dict[str, Any]] = None,
    config: Optional[Dict[str, Any]] = None,
    webgl_config: Optional[Union[Tuple[str, str], str]] = None,
    webrtc_ip: Optional[str] = None,
    network_profile: Optional[str] = None,
    rotate_identity: Optional[bool] = None,
    canvas_noise: Optional[bool] = None,
    fonts: Optional[List[str]] = None,
    custom_fonts_only: Optional[bool] = None,
    locale: Optional[Union[str, List[str]]] = None,
    timezone_id: Optional[str] = None,
    i_know_what_im_doing: Optional[bool] = None,
) -> Tuple[Dict[str, Any], List[str]]:
    """A context's own identity and language list, drawn for the browser that
    `from_options` launched.

    The machine is drawn afresh on the launch's OS, screen, window and core
    count, which one browser process cannot vary. A proxied context is placed
    where the proxy exits, looked up through it; any other leaves from the
    browser's address and so keeps the launch's place and languages.
    """
    launch = launch_config(from_options)
    if not launch:
        raise ValueError('NewContext needs a browser launched by Crimson: a context identity is drawn to fit it')
    target_os = launch_os(from_options)
    if os is not None and os != target_os:
        raise ValueError(
            f'NewContext(os={os!r}): the browser launched as {target_os!r}, and its contexts share the '
            'fonts and maths library it launched with. Launch another browser for another OS.'
        )
    normalized_proxy = normalize_proxy(proxy)
    _, socks5_credentials = split_socks5_credentials(normalized_proxy)
    config = dict(config or {})
    if not i_know_what_im_doing:
        warn_manual_config(config)
    if timezone_id:
        config['timezone'] = timezone_id
    if not normalized_proxy:
        for key, value in launch.items():
            if key == 'timezone' or key.startswith(('geolocation:', 'webrtc:', 'connection.')):
                config.setdefault(key, value)
        locale = locale or launch_languages(from_options)
    launch_canvas_noise = 'canvas:farblingToken' in launch
    launch_rotated = any(
        k in launch for k in ('webGl:farblingToken', 'AudioContext:profileToken', 'fonts:metricToken')
    )
    launch_native_gpu = (
        'webGl:vendor' not in launch and 'webGl:renderer' not in launch and webgl_config is None
    )
    effective_rotate = bool(rotate_identity) if rotate_identity is not None else (launch_rotated or isinstance(webgl_config, str))
    if canvas_noise is not None:
        effective_canvas_noise = bool(canvas_noise)
    elif launch_rotated or launch_native_gpu:
        effective_canvas_noise = launch_canvas_noise
    elif effective_rotate:
        effective_canvas_noise = True
    else:
        effective_canvas_noise = launch_canvas_noise
    # An unfarbled canvas is the host's, so a context claims the launch's GPU
    # (the host's, where fpgen has it) unless multi-identity rotation is active.
    launch_gpu = (launch.get('webGl:vendor'), launch.get('webGl:renderer'))
    identity, languages, _ = draw_identity(
        config,
        os=target_os,
        webgl_config=webgl_config,
        geoip=bool(normalized_proxy),
        geoip_db=None,
        proxy=normalized_proxy,
        block_webrtc=WEBRTC_BLOCK_SWITCH in (from_options.get('args') or []),
        webrtc_ip=webrtc_ip,
        native_gpu=True if launch_native_gpu else None,
        network_profile=network_profile,
        rotate_identity=effective_rotate,
        locale=locale,
        fingerprint=fingerprint,
        screen=None,
        window=None,
        fonts=fonts,
        custom_fonts_only=custom_fonts_only,
        pin_cpu_cores=None,
        full_version=launch_full_version(from_options),
        # The launch's OS already passed the policy.
        allow_os_mismatch=True,
        i_know_what_im_doing=i_know_what_im_doing,
        browser_binary=from_options['executable_path'],
        launch=launch,
        canvas_noise=effective_canvas_noise,
        host_canvas=None if (effective_canvas_noise or effective_rotate or launch_native_gpu) else (lambda: launch_gpu),
    )
    identity.update({k: launch[k] for k in BROWSER_KEYS if k in launch})
    if socks5_credentials:
        merged_creds = dict(launch.get('proxy:socks5Credentials') or {})
        merged_creds.update(socks5_credentials)
        identity['proxy:socks5Credentials'] = merged_creds
    # The browser serves navigator.languages from the context's language pref.
    identity.pop('navigator.languages', None)
    if not languages:
        raise ValueError('NewContext needs a locale: neither it nor the launch names one')
    return identity, languages


def new_context_options(
    context_kwargs: Dict[str, Any],
    identity: Dict[str, Any],
    proxy: Optional[ProxyInput] = None,
    geolocation: Optional[Dict[str, float]] = None,
) -> Dict[str, Any]:
    """The new_context() options NewContext passes for a context with
    `identity`: the caller's, placed where the identity is."""
    storage_state = context_kwargs.get('storage_state')
    if isinstance(storage_state, (str, Path)):
        storage_state = orjson.loads(Path(storage_state).read_bytes())
    if storage_state and storage_state.get('origins'):
        # Playwright writes them from a page, and a context takes its identity
        # before its first renderer.
        raise ValueError(
            "NewContext(storage_state=) with origins' localStorage is not supported: set it from a "
            'page of the new context instead. Cookies alone are.'
        )
    options = dict(context_kwargs)
    normalized_proxy = normalize_proxy(proxy)
    browser_proxy, _ = split_socks5_credentials(normalized_proxy)
    if browser_proxy:
        options['proxy'] = browser_proxy
    geolocation = geolocation or geolocation_of(identity)
    if geolocation:
        options['geolocation'] = geolocation
        permissions = list(options.get('permissions') or [])
        if 'geolocation' not in permissions:
            permissions.append('geolocation')
        options['permissions'] = permissions
    return options


def set_context_identity_params(context_id: str, identity: Dict[str, Any], languages: List[str]) -> Dict[str, Any]:
    """Target.setBrowserContextIdentity's parameters (patch 0034)."""
    return {
        'browserContextId': context_id,
        'identity': orjson.dumps(identity).decode('utf-8'),
        'languages': languages,
    }


def created_context_id(before: Dict[str, Any], after: Dict[str, Any]) -> str:
    """The one browser context Target.getBrowserContexts lists in `after` and
    not in `before`."""
    new = set(after['browserContextIds']) - set(before['browserContextIds'])
    if len(new) != 1:
        raise RuntimeError(f'Expected one new browser context, found {len(new)}: was another made at the same time?')
    return new.pop()


def launch_command_args(from_options: Dict[str, Any]) -> List[str]:
    """Chromium CLI flags corresponding to a ``launch_options()`` dict.

    Playwright passes ``headless``, ``proxy``, and ``user_data_dir`` outside
    ``args``; standalone process launches and Selenium need them as switches.
    """
    arguments: List[str] = list(from_options.get('args') or [])
    if from_options.get('headless') is True and not any(a.startswith('--headless') for a in arguments):
        arguments.append('--headless=new')
    proxy = from_options.get('proxy')
    if isinstance(proxy, dict) and proxy.get('server'):
        arguments.append(f"--proxy-server={proxy['server']}")
        if proxy.get('bypass'):
            arguments.append(f"--proxy-bypass-list={proxy['bypass']}")
    resolved_user_data_dir = from_options.get('user_data_dir')
    if resolved_user_data_dir and not any(a.startswith('--user-data-dir=') for a in arguments):
        arguments.append(f'--user-data-dir={resolved_user_data_dir}')
    return arguments


def persistent_context_options(from_options: Dict[str, Any]) -> Dict[str, Any]:
    """Launch options for launch_persistent_context(). The launch itself creates
    the context, so the defaults new_context() would get go into the options."""
    options = dict(from_options)
    context_defaults(launch_geolocation(from_options))(options)
    return options


def warn_addons_without_profile(from_options: Dict[str, Any]) -> None:
    """Warn that a non-persistent launch carries extensions its contexts will
    not run."""
    if any(str(arg).startswith('--load-extension=') for arg in from_options.get('args') or []):
        _warn_from_caller(WARNINGS_DATA['addons_need_persistent_context'], RuntimeWarning)


def attach_context_defaults(browser: Any, from_options: Dict[str, Any]) -> None:
    """Give every new_page()/new_context() of `browser` Crimson's defaults,
    and keep the launch options NewContext draws a context's identity to fit."""
    _wrap_context_factories(browser, context_defaults(launch_geolocation(from_options)))
    attach_socks5_request_warning(browser, launch_config(from_options))
    driver_defaults.mark(browser)
    setattr(getattr(browser, '_impl_obj', browser), _LAUNCH_OPTIONS, from_options)


def launch_options_of(browser: Any) -> Dict[str, Any]:
    """The launch options a Crimson browser was launched with."""
    from_options = getattr(getattr(browser, '_impl_obj', browser), _LAUNCH_OPTIONS, None)
    if from_options is None:
        raise ValueError('NewContext needs a browser from NewBrowser or Crimson: a context identity is drawn to fit it')
    return from_options


"""
Virtual displays
"""


def start_virtual_display(
    headless: Any, debug: Optional[bool], kwargs: Dict[str, Any]
) -> Tuple[Optional[VirtualDisplay], Any]:
    """Start the display headless='virtual' or 'virtual-gpu' asks for.

    Pops the display's own options from `kwargs` and points the launch at the
    display. Returns the display, or None, and the headless value to launch with.
    """
    gpu = kwargs.pop('gpu', None)
    require_gpu = kwargs.pop('require_gpu', None)
    if headless == 'virtual-gpu':
        display: VirtualDisplay = GpuDisplay(
            select_gpu(gpu), debug=bool(debug), require_gpu=require_gpu is not False
        )
        # The caller's own switches come after, and win.
        kwargs['args'] = [*GPU_SWITCHES, *(kwargs.get('args') or [])]
    elif gpu is not None or require_gpu is not None:
        raise ValueError("gpu and require_gpu apply to headless='virtual-gpu' only")
    elif headless == 'virtual':
        display = VirtualDisplay(PRODUCT, debug=bool(debug))
    else:
        return None, headless
    # launch_options sizes the display to the identity and starts it.
    kwargs['virtual_display'] = display
    return display, False


async def async_attach_vd(browser: Any, virtual_display: Optional[VirtualDisplay] = None) -> Any:
    """
    Attaches the virtual display to the async browser cleanup, and on a GPU
    display checks the browser renders on the GPU.
    """
    if not virtual_display:  # Skip if no virtual display is provided
        return browser

    _close = browser.close

    async def new_close(*args: Any, **kwargs: Any):
        try:
            await _close(*args, **kwargs)
        finally:
            virtual_display.kill()

    browser.close = new_close

    if isinstance(virtual_display, GpuDisplay):
        try:
            await async_prove_gpu(browser, virtual_display)
        except BaseException:
            await browser.close()
            raise

    return browser


def sync_attach_vd(browser: Any, virtual_display: Optional[VirtualDisplay] = None) -> Any:
    """
    Attaches the virtual display to the sync browser cleanup, and on a GPU
    display checks the browser renders on the GPU.
    """
    if not virtual_display:  # Skip if no virtual display is provided
        return browser

    _close = browser.close

    def new_close(*args: Any, **kwargs: Any):
        try:
            _close(*args, **kwargs)
        finally:
            virtual_display.kill()

    browser.close = new_close

    if isinstance(virtual_display, GpuDisplay):
        try:
            prove_gpu(browser, virtual_display)
        except BaseException:
            browser.close()
            raise

    return browser


"""
The launch
"""


class PresetIdentity(NamedTuple):
    os: str
    webgl_config: Tuple[str, str]
    config: Dict[str, Any]


# A preset's fields and the config keys they set; the rest of the identity is
# drawn from an fpgen record of a machine with the preset's GPU.
_PRESET_KEYS = {
    'navigator': {'hardwareConcurrency': 'navigator.hardwareConcurrency', 'maxTouchPoints': 'navigator.maxTouchPoints'},
    'screen': {
        'width': 'screen.width', 'height': 'screen.height', 'colorDepth': 'screen.colorDepth',
        'availWidth': 'screen.availWidth', 'availHeight': 'screen.availHeight',
        'devicePixelRatio': 'window.devicePixelRatio',
    },
}


def preset_identity(preset: Dict[str, Any]) -> PresetIdentity:
    """The OS, GPU and recorded values of a Camoufox-format preset recorded
    from Chrome. Its user agent names only the OS: the version is the binary's."""
    if not isinstance(preset, dict):
        raise ValueError(f'fingerprint_preset must be a dict, not {type(preset).__name__}')
    user_agent = str((preset.get('navigator') or {}).get('userAgent') or '')
    if 'Chrome/' not in user_agent or 'Firefox/' in user_agent or clienthints.non_chrome_ua_token(user_agent):
        raise NonChromeFingerprint(
            f'fingerprint_preset was not recorded from Chrome (its user agent is {user_agent!r}); '
            'a Firefox preset describes a browser Crimson is not'
        )
    target_os = clienthints.ua_os(user_agent)
    if target_os is None:
        raise ValueError(f'fingerprint_preset user agent {user_agent!r} names no desktop OS')
    webgl = preset.get('webgl') or {}
    if not (webgl.get('unmaskedVendor') and webgl.get('unmaskedRenderer')):
        raise ValueError('fingerprint_preset needs webgl.unmaskedVendor and webgl.unmaskedRenderer')
    config = {
        key: preset[section][field]
        for section, fields in _PRESET_KEYS.items()
        for field, key in fields.items()
        if preset.get(section, {}).get(field) is not None
    }
    if preset.get('timezone'):
        config['timezone'] = preset['timezone']
    return PresetIdentity(OS_NAMES[target_os], (webgl['unmaskedVendor'], webgl['unmaskedRenderer']), config)


def oses_for_cpu(cpu: Any, os: ListOrString) -> ListOrString:
    """The OSes in `os` that have `cpu`; ValueError when none does."""
    names = [os] if isinstance(os, str) else list(os)
    fits, errors = [], []
    for name in names:
        try:
            coherence.resolve_cpu(cpu, OS_KEYS.get(name, name))
            fits.append(name)
        except ValueError as e:
            errors.append(str(e))
    if not fits:
        raise ValueError(f'cpu={cpu!r}: ' + '; '.join(errors))
    return os if isinstance(os, str) else fits


SOCKS5_DEFAULT_PORT = 1080


def normalize_proxy(proxy: Optional[ProxyInput]) -> Optional[Dict[str, str]]:
    """Normalize a proxy URL string or Playwright dict, extracting inline
    `user:pass@` credentials into `username`/`password` cleanly.

    Supports `socks5://user:pass@host:port`, `socks5h://user:pass@host:port`,
    `http://user:pass@host:port`, `https://user:pass@host:port`,
    `quic://host:port` (MASQUE CONNECT-UDP), `masque://host:port` (normalized
    to `quic://`), and pass-through of managed tunnel specs (`WireGuardTunnel`,
    `wg://`, `wireguard://`, `awg://`, `amneziawg://`, or `.conf` paths).
    """
    if not proxy:
        return None
    launch_proxy_fn = getattr(proxy, 'launch_proxy', None)
    if callable(launch_proxy_fn) and not isinstance(proxy, (str, Path, dict)):
        return normalize_proxy(launch_proxy_fn())
    if isinstance(proxy, WireGuardTunnel):
        return normalize_proxy(proxy.proxy)
    if isinstance(proxy, WireGuardConfig):
        return {'server': 'wg://inline'}
    if isinstance(proxy, Path):
        return {'server': str(proxy)}
    if is_tunnel_proxy(proxy):
        if isinstance(proxy, str):
            return {'server': proxy.strip()}
        return dict(proxy)  # type: ignore[arg-type]
    if isinstance(proxy, str):
        result: Dict[str, str] = {'server': proxy.strip()}
    else:
        result = dict(proxy)
    server = str(result.get('server') or '').strip()
    if not server:
        return result
    low_server = server.lower()
    if low_server.startswith('socks5h://'):
        server = 'socks5://' + server[len('socks5h://'):]
        result['server'] = server
    elif low_server.startswith('masque://'):
        server = 'quic://' + server[len('masque://'):]
        result['server'] = server
    if '@' in server:
        has_scheme = '://' in server
        parsed = urlsplit(server if has_scheme else f'http://{server}')
        if parsed.username is not None or parsed.password is not None:
            scheme = parsed.scheme if has_scheme else ''
            host = parsed.hostname or ''
            if ':' in host:
                try:
                    host = f'[{ipaddress.ip_address(host.strip("[]")).compressed}]'
                except ValueError:
                    if not host.startswith('['):
                        host = f'[{host}]'
            port = f':{parsed.port}' if parsed.port is not None else ''
            result['server'] = f'{scheme}://{host}{port}' if scheme else f'{host}{port}'
            if parsed.username is not None and not result.get('username'):
                result['username'] = unquote(parsed.username)
            if parsed.password is not None and not result.get('password'):
                result['password'] = unquote(parsed.password)
    return result


def resolve_launch_proxy(
    proxy: Optional[ProxyInput] = None,
    wireguard_config: Optional[Union[WireGuardConfig, str, Path, Dict[str, Any]]] = None,
) -> Tuple[Optional[Dict[str, str]], Optional[WireGuardTunnel]]:
    """Resolve ``proxy`` and/or ``wireguard_config`` into a browser-ready proxy
    dict and an optional Crimson-owned :class:`WireGuardTunnel` to tear down on
    close or launch failure."""
    if proxy is not None and wireguard_config is not None:
        raise ValueError('Pass either `proxy` or `wireguard_config`, not both.')

    target: Any = wireguard_config if wireguard_config is not None else proxy
    if not target:
        return None, None

    if isinstance(target, WireGuardTunnel):
        if target.is_running:
            return normalize_proxy(target.proxy), None
        target.start()
        return normalize_proxy(target.proxy), target

    if wireguard_config is not None or is_tunnel_proxy(target):
        wg_cfg, tunnel_opts = extract_tunnel_spec(target)
        tunnel_opts.pop('prefer_amneziawg', None)
        tunnel = WireGuardTunnel(wg_cfg, **tunnel_opts)
        tunnel.start()
        return normalize_proxy(tunnel.proxy), tunnel

    return normalize_proxy(target), None


def socks5_proxy_key(server: str) -> str:
    """The "host:port" the browser looks a SOCKS5 proxy's credentials up by:
    the proxy's canonical host and port, as net::HostPortPair prints them."""
    _, host, port = Proxy.parse_server(server)
    host = host.strip('[]').lower()
    try:
        host = ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    host = f'[{host}]' if ':' in host else host
    return f'{host}:{port or SOCKS5_DEFAULT_PORT}'


def split_socks5_credentials(
    proxy: Optional[Dict[str, str]],
) -> Tuple[Optional[Dict[str, str]], Optional[Dict[str, Dict[str, str]]]]:
    """A socks5 proxy without its credentials, for Playwright (which refuses
    them for Chromium), and the credentials as proxy:socks5Credentials, which
    the browser reads from its config rather than from argv."""
    if not proxy or not proxy.get('username') or Proxy.parse_server(proxy['server'])[0] != 'socks5':
        return proxy, None
    username, password = proxy['username'], proxy.get('password') or ''
    for field, value in (('username', username), ('password', password)):
        if not 1 <= len(value.encode()) <= 255:
            raise ValueError(f'A SOCKS5 {field} is 1 to 255 bytes (RFC 1929)')
    stripped = {k: v for k, v in proxy.items() if k not in ('username', 'password')}
    return stripped, {socks5_proxy_key(proxy['server']): {'username': username, 'password': password}}


def masked_config(config: Dict[str, Any]) -> Dict[str, Any]:
    """The config with proxy credentials masked, for printing."""
    credentials = config.get('proxy:socks5Credentials')
    if not credentials:
        return config
    return {
        **config,
        'proxy:socks5Credentials': {key: {'username': entry['username'], 'password': '***'}
                                    for key, entry in credentials.items()},
    }


_PEM_CERTIFICATE = re.compile(r'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', re.S)


def read_certificate_paths(config: Dict[str, Any]) -> None:
    """Move certificatePaths into certificates: each file's certificates, PEM
    or DER, as the base64 DER the browser trusts."""
    paths = config.pop('certificatePaths', None) or []
    certificates = [_PEM_CERTIFICATE.sub(lambda m: m[1], c) for c in config.get('certificates') or []]
    for path in paths:
        data = Path(path).read_bytes()
        bodies = _PEM_CERTIFICATE.findall(data.decode('latin-1'))
        certificates.extend(bodies or [base64.b64encode(data).decode()])
    if certificates:
        config['certificates'] = [re.sub(r'\s+', '', c) for c in certificates]


def speaks(language: str) -> Callable[[Any], bool]:
    """An fpgen condition on navigator.languages: the first is `language`'s."""
    wanted = language.split('-')[0].lower()

    def condition(value: Any) -> bool:
        return isinstance(value, (list, tuple)) and bool(value) and str(value[0]).split('-')[0].lower() == wanted

    return condition


# What fpgen raises when no recorded machine fits the constraints.
NO_RECORDED_MACHINE = (ValueError, RuntimeError)

_GPU_VENDOR_KEYWORDS: Dict[str, Tuple[str, ...]] = {
    'nvidia': ('nvidia',),
    'amd': ('amd', 'radeon'),
    'intel': ('intel',),
    'apple': ('apple',),
}
_GPU_RANDOM_KEYWORDS = frozenset({'random', 'any', 'rotate'})


def _is_loopback_proxy(server: str) -> bool:
    raw = str(server or '').strip()
    if not raw:
        return False
    parsed = urlsplit(raw if '://' in raw else f'http://{raw}')
    host = (parsed.hostname or '').strip().lower()
    if host == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _parse_webgl_config_input(
    webgl_config: Optional[Union[Tuple[str, str], str]],
) -> Tuple[Optional[Tuple[str, str]], Optional[str], bool]:
    """Normalize webgl_config into (pair, vendor_family, implies_rotate)."""
    if webgl_config is None:
        return None, None, False
    if isinstance(webgl_config, str):
        key = webgl_config.strip().lower()
        if key in _GPU_RANDOM_KEYWORDS:
            return None, None, True
        if key in _GPU_VENDOR_KEYWORDS:
            return None, key, True
        raise ValueError(
            f'webgl_config={webgl_config!r}: expected (vendor, renderer) tuple or one of '
            "'random', 'nvidia', 'amd', 'intel', 'apple'"
        )
    if (
        isinstance(webgl_config, (bytes, bytearray))
        or not isinstance(webgl_config, Sequence)
        or len(webgl_config) != 2
        or not all(isinstance(part, str) and part.strip() for part in webgl_config)
    ):
        raise ValueError(
            f'webgl_config={webgl_config!r}: expected a 2-tuple of non-empty (vendor, renderer) strings '
            "or one of 'random', 'nvidia', 'amd', 'intel', 'apple'"
        )
    return (webgl_config[0], webgl_config[1]), None, False


def _gpu_matches_vendor_family(vendor: str, renderer: str, family: str) -> bool:
    haystack = f'{vendor} {renderer}'.lower()
    return any(tok in haystack for tok in _GPU_VENDOR_KEYWORDS[family])


def draw_fingerprint(
    os: Optional[ListOrString],
    screen: Optional[Screen],
    window: Optional[Tuple[int, int]],
    webgl_config: Optional[Tuple[str, str]],
    language: Optional[str] = None,
    cpu: Optional[Dict[str, str]] = None,
    host_canvas: Optional[Callable[[], Optional[Tuple[str, str]]]] = None,
    gpu_vendor: Optional[str] = None,
) -> Dict[str, Any]:
    """Draw an fpgen Chrome fingerprint whose GPU the identity may claim.

    With `cpu`, a record of a machine that has that CPU (see launch_options).

    With `language`, a record of Chrome in that language where fpgen has one:
    a machine's voices and fonts follow the language its OS was installed in.

    Without `webgl_config`, any recorded hardware GPU on a backend its OS uses.
    With it, a record of exactly that device: its limits, screen and fonts are
    then the ones a machine with that GPU reported.

    `host_canvas` reads the GPU this host's canvas renders on. A draw on this
    host's OS then claims it where fpgen recorded it beside the other
    constraints, so the canvas is the claimed machine's and needs no farbling
    (draw_identity).
    """
    if host_canvas and not webgl_config and not gpu_vendor:
        fingerprint = draw_fingerprint(os, screen, window, None, language, cpu)
        host = host_canvas() if fingerprint_os(fingerprint) == OS_NAME else None
        if host not in chrome_gpus(OS_NAMES[OS_NAME]):
            return fingerprint
        # fpgen may have the host's GPU but no machine with it that also fits
        # the screen, window or CPU; the first draw then stands, farbled.
        try:
            return draw_fingerprint(OS_NAMES[OS_NAME], screen, window, host, language, cpu)
        except NO_RECORDED_MACHINE:
            return fingerprint
    names = [os] if isinstance(os, str) else list(os or [])
    if webgl_config:
        vendor, renderer = webgl_config
        if not any((vendor, renderer) in chrome_gpus(name) for name in names):
            possible = sorted(pair for name in names for pair in chrome_gpus(name))
            raise ValueError(
                f'No recorded Chrome device with vendor {vendor!r} and renderer {renderer!r} on '
                f'{", ".join(names)}. Possible pairs: {possible}'
            )

        # fpgen hands a predicate the recorded value lowercased.
        wanted = (vendor.lower(), renderer.lower())

        def gpu(value: Any) -> bool:
            return isinstance(value, dict) and (
                str(value.get('vendor')).lower(), str(value.get('renderer')).lower()
            ) == wanted

    elif gpu_vendor:
        if names and not any(
            _gpu_matches_vendor_family(v, r, gpu_vendor)
            for name in names
            for (v, r) in chrome_gpus(name)
        ):
            raise ValueError(
                f'No recorded Chrome GPU matching vendor family {gpu_vendor!r} on {", ".join(names)}'
            )

        def gpu(value: Any) -> bool:
            return (
                usable_gpu(value)
                and (not names or any(usable_gpu(value, name) for name in names))
                and isinstance(value, dict)
                and _gpu_matches_vendor_family(
                    str(value.get('vendor') or ''), str(value.get('renderer') or ''), gpu_vendor
                )
            )

    else:
        gpu = usable_gpu

    if cpu is not None:
        claims = [(OS_KEYS[name], coherence.resolve_cpu(cpu, OS_KEYS[name])) for name in names]
        if webgl_config:
            misfits = [coherence.cpu_misfit(webgl_config[1], None, os_key, *claim) for os_key, claim in claims]
            if all(misfits):
                raise ValueError(f'cpu={cpu!r}: no machine has {misfits[0]}')
        any_gpu = gpu

        def gpu(value: Any) -> bool:
            return any_gpu(value) and any(
                not coherence.cpu_misfit(value.get('renderer'), None, os_key, *claim) for os_key, claim in claims
            )

    conditions: Dict[str, Any] = {'gpu': gpu}
    if language:
        conditions['languages'] = speaks(language)
    for _ in range(MAX_FINGERPRINT_DRAWS):
        try:
            fingerprint = generate_fingerprint(window=window, screen=screen, os=os or None, **conditions)
        except (ValueError, StopIteration):
            if 'languages' not in conditions:
                raise
            # fpgen has no record of Chrome in this language on these machines
            # (its sampler raises StopIteration on a pairing it never recorded).
            # The draw is then a machine installed in another language.
            del conditions['languages']
            continue
        drawn_os = fingerprint_os(fingerprint)
        # Crimson builds are x86-64 desktops. fpgen also records Chrome on ARM
        # Linux ("Linux armv81", "Linux aarch64"), whose platform a build that
        # computes as x86-64 cannot back up, and Chromium-fork UAs (e.g. Avast
        # GLS/...) that contradict Crimson's "Google Chrome" brand list.
        drawn_nav = fingerprint.get('navigator') or {}
        drawn_ua = drawn_nav.get('userAgent')
        if not isinstance(drawn_ua, str) or clienthints.non_chrome_ua_token(drawn_ua):
            continue
        platform = drawn_nav.get('platform')
        if platform != clienthints.NAV_PLATFORM.get(drawn_os):
            continue
        if not usable_gpu(fingerprint.get('gpu'), drawn_os):
            continue
        if not readout_names(fingerprint, fingerprint['gpu']['renderer']):
            continue
        if coherence.machine_misfit(
            fingerprint['gpu']['renderer'], drawn_os, (fingerprint.get('navigator') or {}).get('hardwareConcurrency'),
            (fingerprint.get('screen') or {}).get('width'), (fingerprint.get('screen') or {}).get('height'),
        ):
            continue
        if cpu is not None and coherence.cpu_misfit(
            fingerprint['gpu']['renderer'], (fingerprint.get('navigator') or {}).get('hardwareConcurrency'),
            drawn_os, *coherence.resolve_cpu(cpu, drawn_os),
        ):
            continue
        return fingerprint
    raise RuntimeError(
        f'fpgen drew no desktop Chrome fingerprint with a usable GPU for os={os!r} in '
        f'{MAX_FINGERPRINT_DRAWS} draws'
    )


# The keys a context's identity takes from the launch's. The window is one
# window and its pixel ratio the display's, whichever context draws in it.
LAUNCH_GEOMETRY = ('screen.', 'window.')


def draw_identity(
    config: Dict[str, Any],
    *,
    os: Optional[ListOrString],
    webgl_config: Optional[Union[Tuple[str, str], str]],
    geoip: Optional[Union[str, bool]],
    geoip_db: Optional[str],
    proxy: Optional[Dict[str, str]],
    block_webrtc: Optional[bool],
    locale: Optional[Union[str, List[str]]],
    fingerprint: Optional[Dict[str, Any]],
    screen: Optional[Screen],
    window: Optional[Tuple[int, int]],
    fonts: Optional[List[str]],
    custom_fonts_only: Optional[bool],
    pin_cpu_cores: Optional[bool],
    full_version: str,
    allow_os_mismatch: Optional[bool],
    i_know_what_im_doing: Optional[bool],
    browser_binary: str,
    display_bound: Optional[Screen] = None,
    virtual_display: bool = False,
    launch: Optional[Dict[str, Any]] = None,
    cpu: Optional[Dict[str, str]] = None,
    recorded: Optional[Dict[str, Any]] = None,
    canvas_noise: Optional[bool] = None,
    host_canvas: Optional[Callable[[], Optional[Tuple[str, str]]]] = None,
    webrtc_ip: Optional[str] = None,
    native_gpu: Optional[bool] = None,
    network_profile: Optional[str] = None,
    rotate_identity: Optional[bool] = None,
    is_remote_tunnel: bool = False,
) -> Tuple[Dict[str, Any], Optional[List[str]], str]:
    """A whole identity: the config, its language list, and its OS.

    `config` holds the caller's keys, which win over drawn ones. With `launch`
    (the browser's own config) it is a context's identity: the screen, window
    and core count are the launch's, which one browser process cannot vary.
    `recorded` holds a preset's values, which stand as a caller's would except
    the core count.

    The canvas is farbled when `canvas_noise` says so or, left None, when the
    identity is on another OS than this host. `host_canvas` reads the host's
    GPU, which an identity on the host's OS claims where fpgen recorded it.
    """
    _caller_keys = frozenset(config)
    _user_set_screen_window = is_domain_set(config, 'screen.', 'window.')
    milestone = int(full_version.split('.', 1)[0])

    # ---- place: geoip, locale ---------------------------------------------
    locale_config: Dict[str, Any] = {}
    resolved_ip: Optional[str] = None
    measured_rtt_ms: Optional[int] = None
    if geoip:
        geoip_allowed()  # Assert that geoip is allowed
        if geoip is True:
            if proxy and is_masque_proxy(proxy):
                raise ValueError(
                    'geoip=True cannot probe exit IP directly through a quic:// MASQUE proxy. '
                    'Pass geoip=False with explicit locale/timezone/webrtc_ip, or use a local '
                    'WireGuard/SOCKS5 bridge.'
                )
            t_ip = time.monotonic()
            geoip = public_ip(Proxy(**proxy).as_string()) if proxy else public_ip()
            elapsed_ms = int(round((time.monotonic() - t_ip) * 1000))
            if proxy and elapsed_ms >= 20:
                measured_rtt_ms = elapsed_ms
        reject_non_public_geoip(geoip, via_proxy=bool(proxy))
        resolved_ip = geoip
        try:
            geo_config = get_geolocation(geoip, geoip_db=geoip_db).as_config()
        except (UnknownTerritory, InvalidLocale) as err:
            warnings.warn(
                f"GeoIP lookup for {geoip} resolved an unmapped territory ({err}); "
                + (
                    'using caller-supplied locale instead.'
                    if locale
                    else 'falling back to en-US locale.'
                ),
                RuntimeWarning,
                stacklevel=2,
            )
            geo_config = {}
            if not locale:
                handle_locales('en-US', locale_config)
        for key, value in geo_config.items():
            if key.startswith('locale:'):
                locale_config[key] = value
            elif key == 'timezone':
                config.setdefault(key, value)
            else:
                config[key] = value
        # Without a proxy, a site that has an IPv6 address sees this host's,
        # not the IPv4 address the identity was drawn from. Keep IPv6 only when
        # it places the host where the identity does.
        if (
            launch is None
            and not proxy
            and valid_ipv4(geoip)
            and geo_config
            and not keeps_ipv6(geo_config, geoip_db, i_know_what_im_doing)
        ):
            config['network:ipv4Only'] = True
        # Behind a proxy, WebRTC sees the network of a machine at the exit
        # (patch 0031): its one adapter has the exit's address (zero extra call).
        if proxy and not block_webrtc:
            config.setdefault('webrtc:ipv4' if valid_ipv4(geoip) else 'webrtc:ipv6', geoip)
    elif (
        proxy
        and (
            is_remote_tunnel
            or is_active_tunnel_proxy(proxy.get('server', ''))
            or not _is_loopback_proxy(proxy.get('server', ''))
        )
        and not is_domain_set(config, 'geolocation:')
    ):
        # This is a very bad idea; the warning cannot be silenced.
        LeakWarning.warn(WARNINGS_DATA['proxy_without_geoip'])

    if webrtc_ip is not None:
        if str(webrtc_ip).lower() == 'auto':
            if not block_webrtc and not is_domain_set(config, 'webrtc:'):
                auto_ip = resolved_ip
                if auto_ip is None:
                    if proxy and is_masque_proxy(proxy):
                        raise ValueError(
                            'webrtc_ip="auto" cannot probe exit IP directly through a quic:// MASQUE proxy. '
                            'Pass an explicit IP address, geoip=False, or use a local WireGuard/SOCKS5 bridge.'
                        )
                    auto_ip = public_ip(Proxy(**proxy).as_string()) if proxy else public_ip()
                reject_non_public_geoip(auto_ip, via_proxy=bool(proxy))
                config.setdefault('webrtc:ipv4' if valid_ipv4(auto_ip) else 'webrtc:ipv6', auto_ip)
        else:
            if not (isinstance(webrtc_ip, str) and (valid_ipv4(webrtc_ip) or valid_ipv6(webrtc_ip))):
                raise ValueError(f'webrtc_ip must be a valid IPv4/IPv6 address or "auto", got {webrtc_ip!r}')
            config['webrtc:ipv4' if valid_ipv4(webrtc_ip) else 'webrtc:ipv6'] = webrtc_ip

    if locale:
        locale_config = {}
        handle_locales(locale, locale_config)
    # Chrome serves navigator.languages and Accept-Language from one pref, which
    # --accept-lang sets, so the config does not repeat it: an off-the-record
    # context swaps the pref's list, and a pinned copy would then disagree.
    languages = config.get('navigator.languages') or languages_for(locale_config)

    webgl_pair, gpu_vendor, implies_rotate = _parse_webgl_config_input(webgl_config)
    effective_rotate = bool(rotate_identity) if rotate_identity is not None else implies_rotate
    if effective_rotate:
        host_canvas = None
        if launch is None and pin_cpu_cores is None:
            pin_cpu_cores = True

    # A caller who names the user agent themselves has pinned the identity.
    if launch is not None:
        # The window, and so the screen it sits on, is the browser's: a
        # context's machine is drawn with the launch's screen where fpgen has
        # one. A screen rescaled from a zoomed ratio (repair_device_pixel_ratio)
        # may be no record's, and any machine then stands under that geometry.
        screen = Screen(
            min_width=launch.get('screen.width'), max_width=launch.get('screen.width'),
            min_height=launch.get('screen.height'), max_height=launch.get('screen.height'),
        )
        window = None
    if fingerprint is None and 'navigator.userAgent' not in config:
        draw = partial(
            draw_fingerprint, os, window=window, webgl_config=webgl_pair,
            language=languages[0] if languages else None, cpu=cpu, host_canvas=host_canvas,
            gpu_vendor=gpu_vendor,
        )
        try:
            fingerprint = draw(screen or display_bound)
        except NO_RECORDED_MACHINE:
            if launch is None:
                raise
            fingerprint = draw(None)
    elif fingerprint is not None:
        if webgl_config:
            raise ValueError('webgl_config draws the fingerprint; it cannot be combined with `fingerprint`')
        if not i_know_what_im_doing:
            check_custom_fingerprint(fingerprint)
        if window:
            fingerprint = {
                **fingerprint,
                'screen': dict(fingerprint.get('screen') or {}),
                'window': dict(fingerprint.get('window') or {}),
            }
            handle_window_size(fingerprint, *window)
    elif webgl_config:
        raise ValueError('webgl_config draws the fingerprint; it cannot be combined with a user agent in `config`')

    if fingerprint is not None:
        merge_into(
            config,
            from_fpgen(
                fingerprint, chrome_version=milestone, network_voices=build_product(browser_binary) == 'chrome'
            ),
        )
    if recorded:
        recorded = {k: v for k, v in recorded.items() if k not in _caller_keys}
        config.update(recorded)
        _caller_keys |= set(recorded) - {'navigator.hardwareConcurrency'}
        _user_set_screen_window = _user_set_screen_window or is_domain_set(recorded, 'screen.', 'window.')
    # Patch 0012 shows the host's voices only when the key is absent, so it is
    # always sent: the recorded list, or none, never the host's.
    config.setdefault('voices', [])

    target_os = get_target_os(config)
    check_os_policy([OS_NAMES[target_os]], allow_os_mismatch)

    config.setdefault(
        'navigator.userAgent',
        clienthints.build_user_agent(
            clienthints.ChromeIdentity(milestone=milestone, full_version=full_version, os=target_os)
        ),
    )
    config.setdefault('navigator.platform', clienthints.NAV_PLATFORM[target_os])
    cpu_claim = coherence.resolve_cpu(cpu, target_os) if cpu is not None else None
    if cpu_claim:
        config.setdefault('userAgentData.architecture', cpu_claim[0])
    clienthints.fill_client_hints(config, target_os, full_version)
    apply_network_profile_or_rtt(
        config,
        network_profile=network_profile,
        measured_rtt_ms=measured_rtt_ms,
    )

    # The core count a page can measure is the host's, unless the browser is
    # pinned to the drawn one.
    if launch is not None:
        # Measurable parallelism is the process's, pinned or not.
        config['navigator.hardwareConcurrency'] = launch.get('navigator.hardwareConcurrency')
    elif 'navigator.hardwareConcurrency' not in _caller_keys:
        fix_hardware_concurrency(config, can_pin=bool(pin_cpu_cores))
    if cpu_claim:
        misfit = coherence.cpu_misfit(
            config.get('webGl:renderer'), config.get('navigator.hardwareConcurrency'), target_os, *cpu_claim
        )
        if misfit:
            raise ValueError(f'cpu={cpu!r}: no machine has {misfit}')

    # ---- fonts -------------------------------------------------------------
    if custom_fonts_only:
        if not fonts:
            raise ValueError('custom_fonts_only=True needs `fonts`')
        LeakWarning.warn(WARNINGS_DATA['custom_fonts_only'], i_know_what_im_doing)
        config['fonts'] = list(dict.fromkeys(fonts))
    elif fonts:
        base = config.get('fonts') or ESSENTIAL_FONTS[target_os]
        config['fonts'] = list(dict.fromkeys([*base, *fonts]))

    # ---- devices, keyboard, colours ---------------------------------------
    config.setdefault('mediaDevices:enumerated', list(DEFAULT_MEDIA_DEVICES[target_os]))
    # A desktop on mains power, as Chrome reports one with no battery. A frozen
    # discharging level would be the tell; a caller can still claim one.
    config.setdefault('battery:charging', True)
    config.setdefault('battery:level', 1)
    layout = keyboard_layout_map(target_os)
    if layout:
        config.setdefault('keyboard.layoutMap', layout)
    colors = SYSTEM_COLORS.get(OS_NAMES[target_os])
    if colors:
        config.setdefault('systemColors', dict(colors))

    # ---- canvas & multi-identity profiles ----------------------------------
    # Canvas pixels are the host's rendering. On another OS Brave's farbling
    # (patch 0047) hides the host's hash; on the host's OS farbling is itself
    # the tell a page can see (ci/tribal-rules.yml: no-readback-noise) unless
    # the caller explicitly opted into multi-identity rotation.
    if canvas_noise is None:
        if effective_rotate and not native_gpu:
            canvas_noise = True
        else:
            canvas_noise = target_os != OS_NAME
            if canvas_noise:
                LeakWarning.warn(WARNINGS_DATA['canvas_noise'], i_know_what_im_doing)
    if canvas_noise:
        config.setdefault('canvas:farblingToken', secrets.token_hex(16))
    if effective_rotate:
        if canvas_noise and not native_gpu:
            config.setdefault('webGl:farblingToken', secrets.token_hex(16))
        if not native_gpu:
            config.setdefault('AudioContext:profileToken', secrets.token_hex(16))
        if canvas_noise and not native_gpu:
            config.setdefault('fonts:metricToken', secrets.token_hex(16))
    if launch is None and pin_cpu_cores:
        config.setdefault('cpu:pinCores', True)

    # ---- geometry ----------------------------------------------------------
    if launch is not None:
        for key in [k for k in config if k.startswith(LAUNCH_GEOMETRY)]:
            del config[key]
        config.update({k: v for k, v in launch.items() if k.startswith(LAUNCH_GEOMETRY)})
    elif not _user_set_screen_window:
        coherence.repair_device_pixel_ratio(
            config, target_os, keep=('window.outerWidth', 'window.outerHeight') if window else ()
        )
        raise_screen_to_modern_floor(config)
        coherence.repair_screen_orientation(config)
        if display_bound is not None:
            # A virtual display is measured in device pixels, and the window
            # renders at the identity's ratio.
            scale = float(config.get('window.devicePixelRatio') or 1) if virtual_display else 1.0
            clamp_screen_to_display(
                config, int(display_bound.max_width / scale), int(display_bound.max_height / scale)
            )
        fix_screen_no_taskbar(config, target_os)
        clamp_window_dimensions(config)
        clamp_window_position(config)
        snap_window_to_device_pixels(config)

    # ---- native GPU passthrough -------------------------------------------
    if native_gpu:
        if target_os != OS_NAME and not i_know_what_im_doing:
            raise ValueError(
                f'native_gpu=True requires matching host OS ({OS_NAMES[OS_NAME]!r}), got {OS_NAMES[target_os]!r}'
            )
        # Omitting webGl:*, webGl2:*, and webGpu:* lets patches 0007/0008
        # expose the native hardware adapter directly.
        for key in [k for k in config if k.startswith(_GPU_CONFIG_PREFIXES) and k not in _caller_keys]:
            del config[key]

    # ---- coherence ---------------------------------------------------------
    kept = _caller_keys
    if launch is not None:
        kept |= {k for k in config if k.startswith(LAUNCH_GEOMETRY)} | {'navigator.hardwareConcurrency'}
    violations = coherence.apply(config, target_os, keep=kept)
    warn_kept_incoherent(violations)
    fatal = [v for v in violations if v.rule in coherence.FATAL_RULES]
    if fatal and not i_know_what_im_doing:
        raise IncoherentIdentity(
            'Crimson refuses to launch an identity that contradicts itself:\n  - '
            + '\n  - '.join(v.detail for v in fatal)
            + '\nFix `config`, or pass i_know_what_im_doing=True to launch anyway.'
        )

    identity_cpu = coherence.cpu_identity(
        config.get('webGl:renderer'), config.get('navigator.hardwareConcurrency'), target_os,
        config.get('userAgentData.architecture'), cpu_claim[1] if cpu_claim else None,
    )
    if identity_cpu:
        config.setdefault('cpu:identity', identity_cpu)
    if config.get('cpu:identity') in ('intel', 'amd') and platform.machine().lower() in ('arm64', 'aarch64'):
        LeakWarning.warn(WARNINGS_DATA['x86_identity_on_arm'], i_know_what_im_doing)

    validate_config(config, path=browser_binary)

    return config, languages, target_os


def launch_options(
    *,
    config: Optional[Dict[str, Any]] = None,
    os: Optional[ListOrString] = None,
    block_images: Optional[bool] = None,
    block_webrtc: Optional[bool] = None,
    block_webgl: Optional[bool] = None,
    disable_coop: Optional[bool] = None,
    instant_animations: Optional[bool] = None,
    show_cursor: Optional[bool] = None,
    webgl_config: Optional[Union[Tuple[str, str], str]] = None,
    cpu: Optional[Dict[str, str]] = None,
    geoip: Optional[Union[str, bool]] = None,
    geoip_db: Optional[str] = None,
    humanize: HumanizeSetting = None,
    locale: Optional[Union[str, List[str]]] = None,
    addons: Optional[List[str]] = None,
    extension_paths: Optional[ExtensionPathsInput] = None,
    fonts: Optional[List[str]] = None,
    custom_fonts_only: Optional[bool] = None,
    exclude_addons: Optional[List[DefaultAddons]] = None,
    screen: Optional[Screen] = None,
    window: Optional[Tuple[int, int]] = None,
    fingerprint: Optional[Dict[str, Any]] = None,
    fingerprint_preset: Optional[Union[bool, Dict[str, Any]]] = None,
    chrome_version: Optional[int] = None,
    ff_version: Optional[int] = None,
    headless: Optional[bool] = None,
    main_world_eval: Optional[bool] = None,
    allow_addon_new_tab: Optional[bool] = None,
    executable_path: Optional[Union[str, Path]] = None,
    browser: Optional[str] = None,
    chromium_prefs: Optional[Dict[str, Any]] = None,
    firefox_user_prefs: Optional[Dict[str, Any]] = None,
    proxy: Optional[ProxyInput] = None,
    wireguard_config: Optional[Union[WireGuardConfig, str, Path, Dict[str, Any]]] = None,
    webrtc_ip: Optional[str] = None,
    native_gpu: Optional[bool] = None,
    network_profile: Optional[str] = None,
    rotate_identity: Optional[bool] = None,
    license_key: Optional[str] = None,
    license_url: Optional[str] = None,
    lease: Optional[str] = None,
    lease_file: Optional[Union[str, Path]] = None,
    seal_config: Optional[bool] = None,
    auto_heartbeat: bool = True,
    enable_cache: Optional[bool] = None,
    args: Optional[List[str]] = None,
    env: Optional[Dict[str, Union[str, float, bool]]] = None,
    i_know_what_im_doing: Optional[bool] = None,
    debug: Optional[bool] = None,
    virtual_display: Optional[Union[str, VirtualDisplay]] = None,
    virtual_display_size: Optional[Tuple[int, int]] = None,
    pin_cpu_cores: Optional[bool] = None,
    canvas_noise: Optional[bool] = None,
    allow_os_mismatch: Optional[bool] = None,
    **launch_options: Any,
) -> Dict[str, Any]:
    """
    Builds the Playwright launch options for a Crimson browser.
    Accepts all Playwright Chromium launch options, along with the following:

    Parameters:
        config (Optional[Dict[str, Any]]):
            Crimson properties to use; they win over generated values. An
            unknown key raises UnknownProperty (see data/properties.json).
        os (Optional[ListOrString]):
            Operating system of the identity: "windows", "macos", "linux", or a
            list to choose from. Defaults to what this host can pass for: its
            own OS, and Windows on a Linux host. Another OS raises
            UnsupportedOSSpoof unless `allow_os_mismatch=True`.
        block_images (Optional[bool]):
            Whether to block all images.
        block_webrtc (Optional[bool]):
            Keep WebRTC to TCP through the proxy, with no UDP. Without it, a
            proxied launch's WebRTC is a machine's at the proxy's exit: UDP
            goes through a SOCKS5 proxy's relay, and through no other proxy.
        block_webgl (Optional[bool]):
            Whether to block WebGL. To prevent leaks, only use this for special cases.
        disable_coop (Optional[bool]):
            Ignore Cross-Origin-Opener-Policy headers, so a popup a COOP page
            opens keeps its opener. A COOP page is then not crossOriginIsolated,
            which it can read, so it warns.
        instant_animations (Optional[bool]):
            Finish every finite CSS and Web Animation at once. A page reads the
            zero duration back, so it warns.
        show_cursor (Optional[bool]):
            Show where automation clicks, with DevTools' click visualization:
            a ripple at each mouse or pointer press, painted in the overlay a
            page cannot read. Screenshots and a watched window show it.
        geoip (Optional[Union[str, bool]]):
            Calculate longitude, latitude, timezone, country, & locale based on the IP address.
            Pass the target IP address to use, or `True` to find the IP address automatically.
        geoip_db (Optional[str]):
            Name of the GeoIP database to use (e.g., "GeoIP AIO by daijro").
        humanize (Optional[Union[bool, dict]]):
            Driver-side humanization. True runs Neuromotor v3 (`neuromotor_all()`) on
            every channel; a dict takes `neuromotor()`, `myuri()`, or `raw()` from
            `crimson.humanize` per channel.
            Applied by Crimson()/NewBrowser(); only validated here.
        locale (Optional[Union[str, List[str]]]):
            Locale(s) to use. The first is the browser's UI and Intl locale; all
            of them are navigator.languages and the Accept-Language header. One
            locale claims Chrome's default list for it ("de-DE" is de-DE, de,
            en-US, en). A non-persistent context serves that default for the
            first of a longer list, as Chrome does off the record.
        addons (Optional[List[str]]):
            Unpacked Chrome extensions (directories holding a manifest.json) to load.
            Chromium runs extensions in the browser's own profile only: use
            persistent_context=True. Contexts of a non-persistent launch are
            incognito-like and run none (the launch warns).
        fonts (Optional[List[str]]):
            Font families to report installed, in addition to the identity's own.
        custom_fonts_only (Optional[bool]):
            Report only `fonts` installed, without the identity's own.
        exclude_addons (Optional[List[DefaultAddons]]):
            Default addons to exclude. Passed as a list of crimson.DefaultAddons enums.
        screen (Optional[Screen]):
            Constrains the screen dimensions of the generated fingerprint.
        window (Optional[Tuple[int, int]]):
            Set a fixed outer window size instead of the fingerprint's.
        fingerprint (Optional[Dict[str, Any]]):
            An fpgen Chrome fingerprint to use instead of drawing one.
        fingerprint_preset (Optional[Union[bool, Dict[str, Any]]]):
            A device recorded from real Chrome, in Camoufox's preset format:
            {"navigator": {"userAgent", "hardwareConcurrency", "maxTouchPoints"},
            "screen": {"width", "height", "colorDepth", "availWidth",
            "availHeight", "devicePixelRatio"}, "webgl": {"unmaskedVendor",
            "unmaskedRenderer"}, "timezone"}. The rest is drawn from an fpgen
            record of a machine with that GPU, and the version is the binary's.
            True raises ValueError: no Chrome presets are bundled.
        chrome_version (Optional[int]):
            Chromium milestone to claim. Defaults to the browser's own; another
            one disagrees with what the binary can do, and warns.
        ff_version (Optional[int]):
            Camoufox's option; raises NotImplementedError naming chrome_version.
        headless (Optional[bool]):
            Whether to run Chromium's own headless mode. Defaults to False.
            On Linux, passing headless='virtual' to Crimson, AsyncCrimson or
            launch_server runs a headed browser on Xvfb, and
            headless='virtual-gpu' on a headless Xorg server bound to one GPU.
        main_world_eval (Optional[bool]):
            Accepted for Camoufox compatibility. Playwright evaluates in the
            page's main world on Chromium, with or without the "mw:" prefix,
            which JavaScript reads as a label.
        allow_addon_new_tab (Optional[bool]):
            Let extensions open tabs and windows of their own (chrome.tabs.create,
            chrome.windows.create, an options page). Off by default, so
            automation sees only the pages it opened.
        executable_path (Optional[Union[str, Path]]):
            Custom Crimson browser executable path. CRIMSON_EXECUTABLE_PATH
            in the environment does the same.
        browser (Optional[str]):
            Select a specific installed browser version ("official/alpha.1", ...).
        chromium_prefs (Optional[Dict[str, Any]]):
            Chromium preferences, merged into the profile's Preferences file
            before launch. Needs a persistent context (`user_data_dir`);
            without one it raises ValueError.
        firefox_user_prefs (Optional[Dict[str, Any]]):
            Camoufox's option; raises NotImplementedError naming chromium_prefs and args.
        proxy (Optional[Dict[str, str]]):
            Proxy to use for the browser.
            Note: If geoip is True, a request will be sent through this proxy to find the target IP.
            A socks5:// proxy may carry a username and password: the browser
            answers the proxy's RFC 1929 challenge with them. They travel in
            the config's environment variables, never on the command line.
        enable_cache (Optional[bool]):
            Keep the HTTP cache. On by default: every real browser has one, and
            a page sees a missing cache in what it re-fetches and revalidates.
        args (Optional[List[str]]):
            Arguments to pass to the browser. Automation markers and switches
            that change web-visible behaviour are dropped; a switch that would
            contradict the identity (--user-agent, --lang, --window-size, ...)
            raises ValueError.
        env (Optional[Dict[str, Union[str, float, bool]]]):
            Environment variables to set.
        debug (Optional[bool]):
            Prints the config being sent to Crimson, with proxy credentials
            masked, and has the browser log to stderr (--enable-logging=stderr).
        virtual_display (Optional[Union[str, VirtualDisplay]]):
            Virtual display number. Ex: ':99'. This is handled by Crimson & AsyncCrimson,
            which pass a display not yet started; it is sized to the identity and started here.
        virtual_display_size (Optional[Tuple[int, int]]):
            The virtual display's size in device pixels; the identity's screen,
            at its devicePixelRatio, is kept within it.
        pin_cpu_cores (Optional[bool]):
            Keep the fingerprint's own core count by pinning the browser to that
            many cores. Off by default: the host's count is reported.
        webgl_config (Optional[Tuple[str, str]]):
            Use a specific WebGL vendor/renderer pair. It must be one fpgen has
            recorded from Chrome on `os` (crimson.webgl.chrome_gpus); the
            whole identity is then drawn from a machine with that GPU.
        cpu (Optional[Dict[str, str]]):
            The CPU the identity claims: {'arch': 'x86' or 'arm', 'manufacturer':
            ...}, either key optional (a manufacturer implies its arch). It is
            Sec-CH-UA-Arch, and the GPU is drawn from machines with that CPU.
            Manufacturers: windows x86 intel or amd, arm qualcomm; macos x86
            intel, arm apple; linux x86 intel or amd. The browser still computes
            as the host's x86-64 CPU does.
        canvas_noise (Optional[bool]):
            Farble canvas readback as Brave does (canvas:farblingToken). Left
            None, it is on, with a warning, only when the identity is on
            another OS than this host. On the host's OS the identity claims
            the host's GPU where fpgen recorded it, which the launcher reads
            by starting the browser once (not for a headless='virtual' or
            'virtual-gpu' display, which starts only after the draw).
        allow_os_mismatch (Optional[bool]):
            Allow an identity on an OS this host cannot pass for.
        i_know_what_im_doing (Optional[bool]):
            Silence warnings, and drop conflicting switches instead of refusing them.
        **launch_options (Dict[str, Any]):
            Additional Playwright Chromium launch options.
    """
    # ---- options with no Chromium equivalent ------------------------------
    if firefox_user_prefs:
        raise NotImplementedError(
            'firefox_user_prefs has no Chromium equivalent. Pass command-line switches in `args`, or '
            'Chromium preferences in `chromium_prefs` together with persistent_context=True and a user_data_dir.'
        )
    if ff_version is not None:
        raise NotImplementedError("ff_version is Camoufox's option. Use chrome_version (a Chromium milestone).")
    if fingerprint_preset is True:
        raise ValueError(
            'fingerprint_preset=True picks a bundled preset, and Crimson bundles none: Camoufox\'s '
            'presets are recorded from Firefox. Pass a preset recorded from Chrome as a dict, or leave '
            'it unset to draw an fpgen fingerprint.'
        )
    preset = preset_identity(fingerprint_preset) if fingerprint_preset else None
    # main_world_eval: nothing to switch on. See the docstring.

    # The launch fills these in, so it works on copies: a caller's mapping
    # reused for a second launch would otherwise carry the first identity's
    # values in, as if the caller had set them.
    config = dict(config or {})
    addons = list(addons or [])
    if extension_paths is not None:
        extra_paths = [extension_paths] if isinstance(extension_paths, (str, Path)) else list(extension_paths)
        seen_addons = {abspath(str(p)) for p in addons}
        for ext_path in extra_paths:
            ext_str = str(ext_path)
            resolved_ext = abspath(ext_str)
            if resolved_ext not in seen_addons:
                seen_addons.add(resolved_ext)
                addons.append(ext_str)
    args = list(args or [])
    normalized_proxy, owned_tunnel = resolve_launch_proxy(proxy, wireguard_config)
    with ExitStack() as rollback:
        if owned_tunnel is not None:
            rollback.callback(owned_tunnel.stop)
        result = _build_launch_options_body(
            rollback=rollback,
            config=config,
            os=os,
            block_images=block_images,
            block_webrtc=block_webrtc,
            block_webgl=block_webgl,
            disable_coop=disable_coop,
            instant_animations=instant_animations,
            show_cursor=show_cursor,
            webgl_config=webgl_config,
            cpu=cpu,
            geoip=geoip,
            geoip_db=geoip_db,
            humanize=humanize,
            locale=locale,
            addons=addons,
            fonts=fonts,
            custom_fonts_only=custom_fonts_only,
            exclude_addons=exclude_addons,
            screen=screen,
            window=window,
            fingerprint=fingerprint,
            preset=preset,
            chrome_version=chrome_version,
            headless=headless,
            allow_addon_new_tab=allow_addon_new_tab,
            executable_path=executable_path,
            browser=browser,
            chromium_prefs=chromium_prefs,
            normalized_proxy=normalized_proxy,
            owned_tunnel=owned_tunnel,
            webrtc_ip=webrtc_ip,
            native_gpu=native_gpu,
            network_profile=network_profile,
            rotate_identity=rotate_identity,
            license_key=license_key,
            license_url=license_url,
            lease=lease,
            lease_file=lease_file,
            seal_config=seal_config,
            auto_heartbeat=auto_heartbeat,
            enable_cache=enable_cache,
            args=args,
            env=env,
            i_know_what_im_doing=i_know_what_im_doing,
            debug=debug,
            virtual_display=virtual_display,
            virtual_display_size=virtual_display_size,
            pin_cpu_cores=pin_cpu_cores,
            canvas_noise=canvas_noise,
            allow_os_mismatch=allow_os_mismatch,
            launch_options=launch_options,
        )
        rollback.pop_all()
        return result


def _build_launch_options_body(
    *,
    rollback: ExitStack,
    config: Dict[str, Any],
    os: Optional[ListOrString],
    block_images: Optional[bool],
    block_webrtc: Optional[bool],
    block_webgl: Optional[bool],
    disable_coop: Optional[bool],
    instant_animations: Optional[bool],
    show_cursor: Optional[bool],
    webgl_config: Optional[Union[Tuple[str, str], str]],
    cpu: Optional[Dict[str, str]],
    geoip: Optional[Union[str, bool]],
    geoip_db: Optional[str],
    humanize: HumanizeSetting,
    locale: Optional[Union[str, List[str]]],
    addons: List[str],
    fonts: Optional[List[str]],
    custom_fonts_only: Optional[bool],
    exclude_addons: Optional[List[DefaultAddons]],
    screen: Optional[Screen],
    window: Optional[Tuple[int, int]],
    fingerprint: Optional[Dict[str, Any]],
    preset: Optional[PresetIdentity],
    chrome_version: Optional[int],
    headless: Optional[bool],
    allow_addon_new_tab: Optional[bool],
    executable_path: Optional[Union[str, Path]],
    browser: Optional[str],
    chromium_prefs: Optional[Dict[str, Any]],
    normalized_proxy: Optional[Dict[str, str]],
    owned_tunnel: Optional[WireGuardTunnel],
    webrtc_ip: Optional[str],
    native_gpu: Optional[bool],
    network_profile: Optional[str],
    rotate_identity: Optional[bool],
    license_key: Optional[str],
    license_url: Optional[str],
    lease: Optional[str],
    lease_file: Optional[Union[str, Path]],
    seal_config: Optional[bool],
    auto_heartbeat: bool,
    enable_cache: Optional[bool],
    args: List[str],
    env: Optional[Dict[str, Union[str, float, bool]]],
    i_know_what_im_doing: Optional[bool],
    debug: Optional[bool],
    virtual_display: Optional[Union[str, VirtualDisplay]],
    virtual_display_size: Optional[Tuple[int, int]],
    pin_cpu_cores: Optional[bool],
    canvas_noise: Optional[bool],
    allow_os_mismatch: Optional[bool],
    launch_options: Dict[str, Any],
) -> Dict[str, Any]:
    browser_proxy, socks5_credentials = split_socks5_credentials(normalized_proxy)
    read_certificate_paths(config)

    if headless is None:
        headless = False
    if i_know_what_im_doing is None:
        i_know_what_im_doing = False
    if native_gpu:
        if webgl_config or block_webgl:
            raise ValueError('native_gpu=True cannot be combined with webgl_config or block_webgl')
        if OS_NAME != 'win' and not i_know_what_im_doing:
            raise ValueError(
                'native_gpu=True is only supported on native Windows hosts. '
                'Pass i_know_what_im_doing=True to force native GPU passthrough on this host.'
            )
    normalize_humanize(humanize)

    # Keep per-launch overrides isolated from the process environment and from
    # mappings supplied by callers. In particular, DISPLAY must not outlive the
    # virtual display that owns it.
    launcher_env = dict(environ) if env is None else dict(env)
    env = browser_environment(launcher_env, inherited=env is None or env is environ)
    if not (lease or lease_file or executable_path or environ.get('CRIMSON_EXECUTABLE_PATH')
            or env.get('CRIMSON_LEASE') or env.get('CRIMSON_LEASE_FILE')
            or license_key or license_url
            or launcher_env.get('CRIMSON_LICENSE_KEY') or launcher_env.get('CRIMSON_LICENSE_URL')):
        terminal_login(first_launch=True)
    ensure_browser_profile_dir(env)

    # ---- the binary --------------------------------------------------------
    # CRIMSON_EXECUTABLE_PATH points every launch at a specific build without
    # threading the path through each call site.
    _env_executable = environ.get('CRIMSON_EXECUTABLE_PATH', '').strip()
    if browser:
        if executable_path or _env_executable:
            raise ValueError(
                f'browser={browser!r} selects an installed build, but '
                f'{"executable_path" if executable_path else "CRIMSON_EXECUTABLE_PATH"} '
                'names a binary too. Pass one of them.'
            )
        executable_path = selected_launch_path(browser)
    elif executable_path is None and _env_executable:
        executable_path = _env_executable
    if executable_path is not None:
        executable_path = Path(abspath(str(executable_path)))
    # launch_path() downloads the browser when none is installed.
    browser_binary = str(executable_path) if executable_path else launch_path()
    warn_if_package_outdated()

    # ---- display -----------------------------------------------------------
    owned_display = virtual_display if isinstance(virtual_display, VirtualDisplay) else None
    if owned_display and owned_display.fixed:
        virtual_display_size = owned_display.size
    if virtual_display:
        if not owned_display:
            env['DISPLAY'] = virtual_display
        # The virtual display is X11. A host session that exports
        # WAYLAND_DISPLAY would otherwise send the window to the real desktop.
        env['GDK_BACKEND'] = 'x11'
        env.pop('WAYLAND_DISPLAY', None)
        args.insert(0, '--ozone-platform=x11')

    # ---- the identity ------------------------------------------------------
    if not i_know_what_im_doing:
        warn_manual_config(config)
    if preset:
        if os or webgl_config or fingerprint is not None:
            raise ValueError('fingerprint_preset names the OS and GPU; it cannot be combined with os, '
                             'webgl_config or fingerprint')
        os, webgl_config = preset.os, preset.webgl_config
    if cpu is not None:
        os = oses_for_cpu(cpu, os or list(ALLOWED_OS_TARGETS[OS_NAME]))
    if os:
        check_valid_os(os)
        check_os_policy([os] if isinstance(os, str) else list(os), allow_os_mismatch)
    elif webgl_config and not isinstance(webgl_config, str):
        raise ValueError('OS must be set when using webgl_config')
    elif not allow_os_mismatch:
        os = list(ALLOWED_OS_TARGETS[OS_NAME])

    # The identity has to match the Chromium that actually runs.
    full_version = resolve_version(browser_binary)
    if chrome_version is not None and int(chrome_version) != int(full_version.split('.', 1)[0]):
        LeakWarning.warn(WARNINGS_DATA['chrome_version'], i_know_what_im_doing)
        full_version = f'{int(chrome_version)}.0.0.0'

    # ---- early lease acquisition (must precede host_gpu probe in draw_identity) ----
    activated_lic = load_activated_license(install_dir=INSTALL_DIR) or {}
    active_lease = (lease or str(env.get('CRIMSON_LEASE') or '')).strip()
    effective_license_key = (
        license_key or str(launcher_env.get('CRIMSON_LICENSE_KEY') or activated_lic.get('license_key') or '')
    ).strip()
    effective_license_url = (
        license_url or str(launcher_env.get('CRIMSON_LICENSE_URL') or activated_lic.get('license_url') or '')
    ).strip() or (DEFAULT_LICENSE_URL if effective_license_key else '')
    effective_pubkey = (
        str(launcher_env.get('CRIMSON_LICENSE_PUBKEY') or activated_lic.get('pubkey_hex') or '').strip() or None
    )
    if effective_license_key and 'CRIMSON_DEVICE_ID' not in env:
        env['CRIMSON_DEVICE_ID'] = compute_device_id(effective_license_key)

    # Online activations represent an account. A cached session belongs to a single browser.
    saved_file = None if effective_license_key else activated_lic.get('lease_file')
    target_lease_file = (
        lease_file
        if lease_file is not None
        else (env.get('CRIMSON_LEASE_FILE') or saved_file)
    )
    if not active_lease and target_lease_file:
        lf_candidate = Path(str(target_lease_file))
        if lf_candidate.is_file():
            try:
                candidate_lease = lf_candidate.read_text(encoding='utf-8').strip()
            except OSError:
                candidate_lease = ''
            # Discard an expired/corrupt cached lease on disk when we have a
            # license key + URL so the launcher acquires a fresh lease instead
            # of passing a stale activated.lease and crashing with exit 77.
            if candidate_lease and effective_license_key and effective_license_url:
                try:
                    c_payload, _, _ = parse_lease(candidate_lease)
                    c_exp = float(c_payload.get('exp') or 0)
                    c_grace = max(0.0, float(c_payload.get('grace') or 0))
                    if time.time() <= c_exp + c_grace:
                        active_lease = candidate_lease
                except (LicenseError, ValueError, TypeError):
                    active_lease = ''
            else:
                active_lease = candidate_lease

    lease_result: Optional[LeaseResult] = None
    if not active_lease and effective_license_key and effective_license_url:
        acquire_kwargs: Dict[str, Any] = {
            'license_key': effective_license_key,
            'license_url': effective_license_url,
        }
        if effective_pubkey:
            acquire_kwargs['pubkey_hex'] = effective_pubkey
        lease_result = acquire_lease(**acquire_kwargs)
        client = LicenseClient(**acquire_kwargs)
        rollback.callback(lambda: client.release_lease(lease_result.session_id) if lease_result else None)
        active_lease = lease_result.lease
        env.pop('CRIMSON_LEASE_FILE', None)
    if active_lease:
        env['CRIMSON_LEASE'] = active_lease

    helper_ran = False

    def read_host():
        nonlocal helper_ran
        helper_ran = True
        return host_gpu(browser_binary, headless is True, env, args)

    # A real display bounds the screen the identity may claim; so does a
    # virtual one of fixed size, which the real window has to fit on. One the
    # launcher sizes is fitted to the identity instead.
    display_bound: Optional[Screen] = None
    if headless is not True:
        if virtual_display_size:
            display_bound = Screen(max_width=virtual_display_size[0], max_height=virtual_display_size[1])
        elif not virtual_display and has_display(env):
            display = largest_display()
            if display:
                display_bound = Screen(max_width=display.width, max_height=display.height)

    config, languages, target_os = draw_identity(
        config,
        os=os,
        webgl_config=webgl_config,
        geoip=geoip,
        geoip_db=geoip_db,
        proxy=normalized_proxy,
        block_webrtc=block_webrtc,
        webrtc_ip=webrtc_ip,
        native_gpu=native_gpu,
        network_profile=network_profile,
        rotate_identity=rotate_identity,
        locale=locale,
        fingerprint=fingerprint,
        screen=screen,
        window=window,
        fonts=fonts,
        custom_fonts_only=custom_fonts_only,
        pin_cpu_cores=pin_cpu_cores,
        full_version=full_version,
        allow_os_mismatch=allow_os_mismatch,
        i_know_what_im_doing=i_know_what_im_doing,
        browser_binary=browser_binary,
        display_bound=display_bound,
        virtual_display=bool(virtual_display),
        cpu=cpu,
        recorded=preset.config if preset else None,
        canvas_noise=canvas_noise,
        # A display the launcher owns is sized to the identity, so it cannot
        # render the probe before the draw. Native GPU passthrough needs no probe.
        host_canvas=None if canvas_noise is not None or owned_display or native_gpu or rotate_identity or isinstance(webgl_config, str) else (
            read_host
        ),
        is_remote_tunnel=owned_tunnel is not None,
    )

    # An online reservation belongs to one process, even after the helper exits.
    if helper_ran and lease_result and lease_result.payload.get('context'):
        if not client.release_lease(lease_result.session_id):
            raise LicenseError('Failed to release the temporary browser session.')
        lease_result = None
        lease_result = acquire_lease(**acquire_kwargs)
        active_lease = lease_result.lease
        env['CRIMSON_LEASE'] = active_lease
    if target_lease_file:
        target_lease_path = str(target_lease_file)
        # Never publish a helper grant or replace an inherited file with a one-off lease.
        if active_lease and (lease_file is not None or lease_result is not None):
            write_lease_file_atomic(target_lease_path, active_lease)
        env['CRIMSON_LEASE_FILE'] = target_lease_path

    # ---- browser behaviour ------------------------------------------------
    config.setdefault('allowAddonNewtab', bool(allow_addon_new_tab))
    if instant_animations:
        LeakWarning.warn(WARNINGS_DATA['instant_animations'], i_know_what_im_doing)
        config['instantAnimations'] = True
    if show_cursor:
        config['showcursor'] = True
    if socks5_credentials:
        config['proxy:socks5Credentials'] = socks5_credentials

    # ---- switches ----------------------------------------------------------
    if block_images:
        LeakWarning.warn(WARNINGS_DATA['block_images'], i_know_what_im_doing)
        args.append('--blink-settings=imagesEnabled=false')
    # A proxied context's WebRTC already leaves through the proxy (patch 0031);
    # this keeps it to TCP through the proxy, with no UDP at all.
    if block_webrtc:
        args.append(WEBRTC_BLOCK_SWITCH)
    if block_webgl:
        LeakWarning.warn(WARNINGS_DATA['block_webgl'], i_know_what_im_doing)
        args.extend(['--disable-webgl', '--disable-webgl2'])
    if enable_cache is False:
        args.append('--disk-cache-size=1')

    socks5_host: Optional[str] = None
    if (
        browser_proxy
        and browser_proxy.get('server')
        and Proxy.parse_server(browser_proxy['server'])[0] == 'socks5'
        and (
            owned_tunnel is not None
            or is_active_tunnel_proxy(browser_proxy['server'])
            or not _is_loopback_proxy(browser_proxy['server'])
        )
    ):
        socks5_host = socks5_proxy_key(browser_proxy['server']).rsplit(':', 1)[0]

    add_default_addons(addons, exclude_addons)
    if addons:
        confirm_paths(addons)
        args.append('--load-extension=' + ','.join(abspath(path) for path in addons))
    if socks5_host:
        args.append('--enable-features=' + ','.join([*PLAYWRIGHT_ENABLED_FEATURES, SOCKS5_HTTPS_SVCB_FEATURE]))
    # A repeated --disable-features replaces Playwright's own list (Chromium
    # reads the last one), so that list is restated with the launcher's.
    disabled = [*PLAYWRIGHT_DISABLED_FEATURES, *LAUNCHER_DISABLED_FEATURES]
    if disable_coop:
        LeakWarning.warn(WARNINGS_DATA['disable_coop'], i_know_what_im_doing)
        disabled.append('CrossOriginOpenerPolicy')
    if debug:
        args.append('--enable-logging=stderr')
    if addons:
        # Chrome 137+ ignores --load-extension unless this feature is off.
        disabled.append('DisableLoadExtensionCommandLineSwitch')
    args.append('--disable-features=' + ','.join(disabled))

    audit = audit_switches(args, strict=not i_know_what_im_doing)
    launch_args = audit.args
    if debug:
        for arg, reason in audit.dropped:
            print(f'[crimson] dropped {arg}: {reason}')

    # The switches the audit refuses from a caller are the ones the launcher
    # derives from the identity, so the window, the UI language and the
    # Accept-Language header cannot disagree with it.
    # Chrome rounds the window through device pixels, so the switches carry the
    # input it reads back as the claimed window.
    dpr = float(config.get('window.devicePixelRatio') or 1)
    outer_width, outer_height = config.get('window.outerWidth'), config.get('window.outerHeight')
    screen_x, screen_y = config.get('window.screenX'), config.get('window.screenY')
    if outer_width and outer_height:
        (x, width), (y, height) = (
            window_switch_bounds(int(screen_x or 0), int(outer_width), dpr),
            window_switch_bounds(int(screen_y or 0), int(outer_height), dpr),
        )
        launch_args.append(f'--window-size={width},{height}')
        if screen_x is not None and screen_y is not None:
            launch_args.append(f'--window-position={x},{y}')
    elif screen_x is not None and screen_y is not None:
        launch_args.append(f'--window-position={int(screen_x)},{int(screen_y)}')
    if languages:
        launch_args.append(f'--lang={languages[0]}')
        launch_args.append(f'--accept-lang={",".join(languages)}')
        if OS_NAME == 'lin':
            # Chromium on Linux takes its UI locale from the environment.
            env['LANGUAGE'] = languages[0].replace('-', '_')
    launch_args = merge_list_switches(launch_args)

    # ---- chromium_prefs ----------------------------------------------------
    if chromium_prefs:
        user_data_dir = launch_options.get('user_data_dir')
        if not user_data_dir:
            raise ValueError(
                'chromium_prefs are written to the profile, so they need a persistent context: pass '
                'persistent_context=True and user_data_dir=. For a non-persistent launch, use `args` '
                '(command-line switches) instead.'
            )
        write_chromium_prefs(user_data_dir, chromium_prefs)

    # ---- environment -------------------------------------------------------
    if owned_display:
        dpr = float(config.get('window.devicePixelRatio') or 1)
        width = config.get('screen.width') or config.get('window.outerWidth')
        height = config.get('screen.height') or config.get('window.outerHeight')
        if width and height:
            owned_display.fit(math.ceil(width * dpr), math.ceil(height * dpr))
        env['DISPLAY'] = owned_display.get()
    if debug:
        print('[DEBUG] Config:')
        pprint(masked_config(config))
    env.update(get_env_vars(config, target_os, path=browser_binary))

    # ---- config sealing ----------------------------------------------------
    env_seal_flag = str(launcher_env.get('CRIMSON_SEAL_CONFIG', '')).strip().lower() in ('1', 'true', 'yes')
    should_seal = seal_config if seal_config is not None else (env_seal_flag or bool(active_lease))
    if should_seal:
        if not active_lease:
            raise LicenseError(
                'seal_config=True requires an active lease (pass lease=, set CRIMSON_LEASE, '
                'or provide both license_key and license_url).'
            )
        lease_payload, _, _ = parse_lease(active_lease)
        sealed_key = str(lease_payload.get('sealed_key') or '')
        nonce = str(lease_payload.get('nonce') or '')
        sealed_env = seal_config_chunks(config, sealed_key=sealed_key, nonce=nonce)
        for key in [k for k in list(env) if re.fullmatch(r'CRIMSON_CONFIG_\d+', k)]:
            del env[key]
        env.update(sealed_env)

    # ---- automatic heartbeat plan (no background thread started here) ------
    if auto_heartbeat is not False and lease_result is not None and active_lease:
        if target_lease_file:
            resolved_lease_file = Path(str(target_lease_file))
            owns_lease_file = False
        else:
            resolved_lease_file = create_temp_lease_file(active_lease)
            env['CRIMSON_LEASE_FILE'] = str(resolved_lease_file)
            owns_lease_file = True
        register_lease_heartbeat_plan(
            LeaseHeartbeatPlan(
                license_key=effective_license_key,
                license_url=effective_license_url,
                lease_result=lease_result,
                lease_file=resolved_lease_file,
                owns_lease_file=owns_lease_file,
                pubkey_hex=effective_pubkey,
            )
        )

    ignored = launch_options.pop('ignore_default_args', None)
    if ignored is True:
        ignore_default_args: Any = True
    else:
        desktop_ignored: List[str] = []
        if OS_NAME in ('win', 'mac'):
            explicit_no_sandbox = (
                launch_options.get('chromium_sandbox') is False
                or launch_options.get('chromiumSandbox') is False
                or '--no-sandbox' in launch_args
            )
            for flag in DESKTOP_OS_IGNORED_DEFAULT_ARGS:
                if flag == '--no-sandbox' and explicit_no_sandbox:
                    continue
                if flag not in launch_args:
                    desktop_ignored.append(flag)
            # Platform-specific keyring switches unused on this OS.
            unused_keyring = (
                ('--password-store=basic', '--use-mock-keychain')
                if OS_NAME == 'win'
                else ('--password-store=basic',)
            )
            desktop_ignored.extend(flag for flag in unused_keyring if flag not in launch_args)
        socks5_ignored: List[str] = []
        if socks5_host:
            for rule in (
                f'--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE {socks5_host}"',
                f'--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE {socks5_host}',
            ):
                if rule not in launch_args:
                    socks5_ignored.append(rule)
        ignore_default_args = list(dict.fromkeys([
            *IGNORED_DEFAULT_ARGS,
            *([*PLAYWRIGHT_HEADLESS_IGNORED_ARGS] if headless is True else []),
            *desktop_ignored,
            *socks5_ignored,
            *(ignored or []),
        ]))

    if owned_tunnel is not None and browser_proxy and browser_proxy.get('server'):
        register_tunnel_plan(browser_proxy['server'], owned_tunnel)

    return {
        'executable_path': browser_binary,
        'args': launch_args,
        'env': env,
        'headless': headless,
        'ignore_default_args': ignore_default_args,
        **({'proxy': browser_proxy} if browser_proxy else {}),
        **launch_options,
    }
