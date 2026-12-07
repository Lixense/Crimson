"""User-Agent Client Hints: the surface Firefox does not have.

A Chrome identity is a set of values that must agree:

    navigator.userAgent            "...Windows NT 10.0; Win64; x64...Chrome/158.0.0.0..."
    navigator.userAgentData.brands [{Chromium 158}, {GREASE}], built by Chromium itself
    Sec-CH-UA                      the same brand list, on every request
    Sec-CH-UA-Platform             "Windows"
    Sec-CH-UA-Mobile               ?0
    Sec-CH-UA-Arch / -Bitness / -Platform-Version / -Full-Version-List (high entropy)

The low-entropy hints go out on every request with no opt-in, so a server sees
them before any script runs. `--user-agent` moves the UA string and not the
hints, which is why crimson.switches refuses it and everything here is derived
from one identity. The keys are read by browser/patches/0003-user-agent-client-hints.patch.
"""

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

OsKey = str  # 'win' | 'mac' | 'lin'

# Sec-CH-UA-Platform values.
CH_PLATFORM: Dict[str, str] = {'win': 'Windows', 'mac': 'macOS', 'lin': 'Linux'}

# navigator.platform values, which are not the Sec-CH-UA-Platform ones.
NAV_PLATFORM: Dict[str, str] = {'win': 'Win32', 'mac': 'MacIntel', 'lin': 'Linux x86_64'}

# The parenthesised part of the UA string. Frozen by Chrome's UA reduction since
# M100: macOS stays "10_15_7", Windows "10.0; Win64; x64" from 10 through 11,
# Linux "X11; Linux x86_64". The real OS version is in Sec-CH-UA-Platform-Version.
UA_PLATFORM_TOKEN: Dict[str, str] = {
    'win': 'Windows NT 10.0; Win64; x64',
    'mac': 'Macintosh; Intel Mac OS X 10_15_7',
    'lin': 'X11; Linux x86_64',
}

# Sec-CH-UA-Platform-Version values Chrome reports, per OS. assert_coherent
# refuses any other.
#   win: the UniversalApiContract ladder, not the marketing version: every
#        Windows 10 reports 10.0.0, Windows 11 21H2/22H2 13.0.0/14.0.0/15.0.0,
#        and 19.0.0 was measured on build 26200. 16-18 have not been seen on a
#        shipping build, so they are absent.
#   mac: macOS Sonoma and Sequoia point releases.
#   lin: the kernel version.
PLATFORM_VERSIONS: Dict[str, List[str]] = {
    'win': ['10.0.0', '13.0.0', '14.0.0', '15.0.0', '19.0.0'],
    'mac': ['14.5.0', '14.6.1', '15.1.0', '15.2.0', '15.3.1'],
    'lin': ['6.8.0', '6.11.0', '6.12.0'],
}

# The version a generated identity claims when nothing names one.
DEFAULT_PLATFORM_VERSION: Dict[str, str] = {'win': '15.0.0', 'mac': '15.3.1', 'lin': '6.12.0'}

_CHROME_VERSION = re.compile(r'(?:Headless)?Chrome/(\d+)(?:\.\d+)*')
_UA_MOBILE = re.compile(r'Android|Mobile')
# Non-Chrome Chromium-fork markers that contradict Crimson's "Google Chrome"
# Sec-CH-UA brand list (0003): trailing tokens after Safari/537.36 (Avast
# GLS/..., Edg/..., OPR/...), extra product tokens before Safari/537.36
# (YaBrowser/...), HeadlessChrome, and non-Chrome platform parens markers.
_UA_TRAILING_TOKEN = re.compile(r'Safari/537\.36\s+(\S.*)$')
_UA_MIDDLE_TOKEN = re.compile(
    r'Chrome/\d+(?:\.\d+)*(?:\s+Mobile)?\s+((?!Mobile\b)(?!Safari/537\.36\b)\S.*?)\s+(?:Mobile\s+)?Safari/537\.36'
)
_UA_PARENS_FORK = re.compile(r'\([^)]*\b(Chromium\s+GOST|CrOS)\b[^)]*\)', re.IGNORECASE)
_CHROME_MID_STRIP = re.compile(
    r'(Chrome/\d+(?:\.\d+)*(?:\s+Mobile)?)\s+(?!Mobile\b)(?!Safari/537\.36\b)\S.*?\s+((?:Mobile\s+)?Safari/537\.36)'
)
_CHROME_TAIL_STRIP = re.compile(r'(Safari/537\.36)\s+\S.*$')


def non_chrome_ua_token(user_agent: str) -> Optional[str]:
    """Return the first non-Google-Chrome browser token in `user_agent`, or None."""
    if 'HeadlessChrome/' in user_agent:
        return 'HeadlessChrome'
    trailing = _UA_TRAILING_TOKEN.search(user_agent)
    if trailing:
        return trailing.group(1).strip()
    middle = _UA_MIDDLE_TOKEN.search(user_agent)
    if middle:
        return middle.group(1).strip()
    parens = _UA_PARENS_FORK.search(user_agent)
    if parens:
        return parens.group(1)
    return None


@dataclass
class ChromeIdentity:
    milestone: int
    full_version: str
    os: OsKey
    platform_version: Optional[str] = None
    arch: Optional[str] = None  # 'x86' | 'arm'
    bitness: str = '64'
    model: str = ''
    wow64: bool = False
    mobile: bool = False


def ua_os(user_agent: str) -> Optional[OsKey]:
    """The OS a user agent claims, or None."""
    if 'Windows NT' in user_agent:
        return 'win'
    if 'Mac OS X' in user_agent:
        return 'mac'
    if re.search(r'Linux|X11|CrOS', user_agent):
        return 'lin'
    return None


def build_user_agent(identity: ChromeIdentity) -> str:
    return (
        f'Mozilla/5.0 ({UA_PLATFORM_TOKEN[identity.os]}) '
        'AppleWebKit/537.36 (KHTML, like Gecko) '
        f'Chrome/{identity.milestone}.0.0.0 Safari/537.36'
    )


def retarget_user_agent(user_agent: str, milestone: Optional[Any] = None) -> str:
    """Normalize a Chrome user agent to stock Google Chrome at `milestone`.0.0.0.

    fpgen's fingerprints were recorded on whatever Chromium build the machine
    ran, including outdated milestones, unreduced desktop OS tokens, and
    Chromium forks that append third-party tokens such as Avast's `GLS/...`
    after `Safari/537.36`. Crimson emits the "Google Chrome" brand list (0003),
    so desktop UAs are canonicalized to Chrome's reduced desktop string and
    mobile UAs have fork tokens stripped.
    """
    match = _CHROME_VERSION.search(user_agent)
    if not match:
        return user_agent
    target_milestone = int(milestone) if milestone is not None else int(match.group(1))
    os_key = ua_os(user_agent)
    if os_key is not None and not _UA_MOBILE.search(user_agent):
        return build_user_agent(ChromeIdentity(milestone=target_milestone, full_version='', os=os_key))
    rewritten = _CHROME_VERSION.sub(f'Chrome/{target_milestone}.0.0.0', user_agent)
    rewritten = _CHROME_MID_STRIP.sub(r'\1 \2', rewritten)
    rewritten = _CHROME_TAIL_STRIP.sub(r'\1', rewritten)
    return rewritten


def client_hint_config(identity: ChromeIdentity) -> Dict[str, Any]:
    """Every client-hint config key for one identity."""
    return {
        'navigator.userAgent': build_user_agent(identity),
        'navigator.platform': NAV_PLATFORM[identity.os],
        'userAgentData.platform': CH_PLATFORM[identity.os],
        'userAgentData.platformVersion': identity.platform_version or DEFAULT_PLATFORM_VERSION[identity.os],
        'userAgentData.architecture': identity.arch or ('arm' if identity.os == 'mac' else 'x86'),
        'userAgentData.bitness': identity.bitness,
        # Desktop Chrome sends an empty model; a populated one means Android.
        'userAgentData.model': identity.model,
        'userAgentData.uaFullVersion': identity.full_version,
        # 32-bit Chrome on 64-bit Windows; false whenever bitness is 64.
        'userAgentData.wow64': identity.wow64,
        'userAgentData.mobile': identity.mobile,
    }


def fill_client_hints(config: Dict[str, Any], target_os: OsKey, full_version: str) -> None:
    """Set the client hints the identity's user agent implies, keeping any the
    config already holds."""
    identity = ChromeIdentity(
        milestone=int(full_version.split('.', 1)[0]), full_version=full_version, os=target_os
    )
    for key, value in client_hint_config(identity).items():
        if key not in ('navigator.userAgent', 'navigator.platform'):
            config.setdefault(key, value)


def assert_coherent(config: Dict[str, Any]) -> List[str]:
    """The ways this config's user agent and client hints contradict each other.

    Run on every launch: the hints are derived from one identity, but a caller
    can set any of them through `config`. Empty means coherent.
    """
    problems: List[str] = []
    ua = config.get('navigator.userAgent')
    if not ua or not isinstance(ua, str):
        return problems
    ch_platform = config.get('userAgentData.platform')
    nav_platform = config.get('navigator.platform')
    os_key = ua_os(ua)

    if os_key and ch_platform and CH_PLATFORM[os_key] != ch_platform:
        problems.append(
            f'navigator.userAgent claims {CH_PLATFORM[os_key]} but Sec-CH-UA-Platform says '
            f'"{ch_platform}"; every request carries this hint.'
        )
    if os_key and nav_platform and NAV_PLATFORM[os_key] != nav_platform:
        problems.append(
            f'navigator.userAgent claims {CH_PLATFORM[os_key]} but navigator.platform is '
            f'"{nav_platform}" (expected "{NAV_PLATFORM[os_key]}").'
        )

    platform_version = config.get('userAgentData.platformVersion')
    if os_key and platform_version and platform_version not in PLATFORM_VERSIONS[os_key]:
        problems.append(
            f'Sec-CH-UA-Platform-Version "{platform_version}" is not a value Chrome reports on '
            f'{CH_PLATFORM[os_key]} (one of {", ".join(PLATFORM_VERSIONS[os_key])}). On Windows '
            'this is the UA-CH ladder, not the marketing version.'
        )

    if config.get('userAgentData.mobile') is True and 'Mobile' not in ua:
        problems.append("Sec-CH-UA-Mobile is ?1 but the user agent has no 'Mobile' token.")

    if config.get('userAgentData.wow64') is True and config.get('userAgentData.bitness') == '64':
        problems.append(
            'Sec-CH-UA-WoW64 is ?1 with 64-bit bitness; WoW64 is a 32-bit Chrome on 64-bit '
            'Windows, so bitness must be "32".'
        )

    model = config.get('userAgentData.model')
    if model and not re.search(r'Android|Mobile', ua):
        problems.append(f'Sec-CH-UA-Model is "{model}" on a desktop user agent; desktop Chrome sends "".')

    full_version = config.get('userAgentData.uaFullVersion')
    ua_major = re.search(r'Chrome/(\d+)', ua)
    if full_version and ua_major and str(full_version).split('.', 1)[0] != ua_major.group(1):
        problems.append(
            f'navigator.userAgent says Chrome/{ua_major.group(1)} but '
            f'Sec-CH-UA-Full-Version-List says {full_version}.'
        )

    fork_token = non_chrome_ua_token(ua)
    if fork_token:
        problems.append(
            f'navigator.userAgent contains non-Chrome token "{fork_token}", which contradicts '
            'the "Google Chrome" Sec-CH-UA brand list.'
        )

    return problems
