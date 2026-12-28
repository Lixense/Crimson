"""Managed userspace L3-to-SOCKS5 tunnels (WireGuard, AmneziaWG) and
multi-transport proxy helpers (MASQUE ``quic://``, ``wireproxy``, ``sing-box``,
``xray``, ``mihomo``).

Runs completely unprivileged without OS TUN drivers or root/admin rights: each
managed tunnel binds strictly to ``127.0.0.1:<ephemeral_port>`` with random
RFC 1929 authentication, keeps its temporary config file at ``0o600``, and
terminates cleanly on close, startup failure, or interpreter exit.
"""

from __future__ import annotations

import atexit
import base64
from dataclasses import dataclass, field
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess  # nosec
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Literal, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import parse_qs, unquote, urlsplit

TunnelBackend = Literal['auto', 'wireproxy', 'sing-box', 'xray', 'mihomo', 'amneziawg']

TUNNEL_SCHEMES: Tuple[str, ...] = ('wg', 'wireguard', 'awg', 'amneziawg')
ANYTLS_SCHEMES: Tuple[str, ...] = ('anytls',)
MASQUE_SCHEMES: Tuple[str, ...] = ('quic', 'masque')
SUPPORTED_PROXY_SCHEMES: Tuple[str, ...] = (
    'http',
    'https',
    'socks5',
    'socks5h',
    *ANYTLS_SCHEMES,
    *MASQUE_SCHEMES,
    *TUNNEL_SCHEMES,
)
TUNNEL_BACKENDS: Tuple[str, ...] = ('auto', 'wireproxy', 'sing-box', 'xray', 'mihomo', 'amneziawg')
AMNEZIAWG_INTERFACE_KEYS: Tuple[str, ...] = ('jc', 'jmin', 'jmax', 's1', 's2', 'h1', 'h2', 'h3', 'h4')
_AMNEZIAWG_CANONICAL_NAMES: Dict[str, str] = {
    'jc': 'Jc',
    'jmin': 'Jmin',
    'jmax': 'Jmax',
    's1': 'S1',
    's2': 'S2',
    'h1': 'H1',
    'h2': 'H2',
    'h3': 'H3',
    'h4': 'H4',
}

_BACKEND_ENV_VARS: Dict[str, str] = {
    'wireproxy': 'CRIMSON_WIREPROXY_PATH',
    'sing-box': 'CRIMSON_SINGBOX_PATH',
    'xray': 'CRIMSON_XRAY_PATH',
    'mihomo': 'CRIMSON_MIHOMO_PATH',
    'amneziawg': 'CRIMSON_AWG_PATH',
}

_BACKEND_CANDIDATES: Dict[str, Tuple[str, ...]] = {
    'wireproxy': ('wireproxy',),
    'sing-box': ('sing-box',),
    'xray': ('xray',),
    'mihomo': ('mihomo', 'clash-meta'),
    'amneziawg': ('wireproxy-awg', 'awgproxy', 'mihomo'),
}

_DEFAULT_WG_ALLOWED_IPS: Tuple[str, ...] = ('0.0.0.0/0', '::/0')
_LOOPBACK_HOSTS = frozenset({'127.0.0.1', '::1', 'localhost'})

_ACTIVE_TUNNELS_LOCK = threading.Lock()
_ACTIVE_TUNNELS: List['WireGuardTunnel'] = []
_TUNNEL_PLANS_LOCK = threading.Lock()
_TUNNEL_PLANS: Dict[str, 'WireGuardTunnel'] = {}
_MAX_TUNNEL_PLANS = 256


class TunnelError(RuntimeError):
    """Raised when a managed userspace tunnel fails to start or validate."""


class TunnelBinaryNotFoundError(TunnelError):
    """Raised when no compatible userspace tunnel binary is installed."""


class WireGuardConfigError(ValueError):
    """Raised when a WireGuard, AmneziaWG, or AnyTLS configuration is malformed."""


@dataclass(frozen=True)
class AnyTlsConfig:
    """Validated AnyTLS proxy configuration for ``sing-box`` or ``mihomo``."""

    server: str
    port: int
    password: str
    sni: Optional[str] = None
    insecure: bool = False
    alpn: Tuple[str, ...] = ()
    client_fingerprint: Optional[str] = 'chrome'
    min_idle_session: int = 2
    idle_session_check_interval: int = 30
    idle_session_timeout: int = 60
    udp: bool = False

    @property
    def is_amneziawg(self) -> bool:
        return False

    def to_dict(self, *, redact: bool = True) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            'type': 'anytls',
            'server': self.server,
            'port': self.port,
            'password': '[REDACTED]' if redact else self.password,
            'insecure': self.insecure,
            'min_idle_session': self.min_idle_session,
            'idle_session_check_interval': self.idle_session_check_interval,
            'idle_session_timeout': self.idle_session_timeout,
            'udp': self.udp,
        }
        if self.sni:
            out['sni'] = self.sni
        if self.alpn:
            out['alpn'] = list(self.alpn)
        if self.client_fingerprint:
            out['client_fingerprint'] = self.client_fingerprint
        return out


@dataclass(frozen=True)
class WireGuardPeer:
    """Validated WireGuard ``[Peer]`` section."""

    public_key: str
    endpoint: str
    allowed_ips: Tuple[str, ...] = _DEFAULT_WG_ALLOWED_IPS
    preshared_key: Optional[str] = None
    persistent_keepalive: Optional[int] = None

    @property
    def endpoint_host(self) -> str:
        host, _ = split_endpoint_host_port(self.endpoint)
        return host

    @property
    def endpoint_port(self) -> int:
        _, port = split_endpoint_host_port(self.endpoint)
        return port

    def to_dict(self, *, redact: bool = True) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            'public_key': self.public_key,
            'endpoint': self.endpoint,
            'allowed_ips': list(self.allowed_ips),
        }
        if self.preshared_key:
            out['preshared_key'] = '[REDACTED]' if redact else self.preshared_key
        if self.persistent_keepalive is not None:
            out['persistent_keepalive'] = self.persistent_keepalive
        return out


@dataclass(frozen=True)
class WireGuardConfig:
    """Validated WireGuard / AmneziaWG configuration."""

    private_key: str
    addresses: Tuple[str, ...]
    peers: Tuple[WireGuardPeer, ...]
    dns: Tuple[str, ...] = ()
    mtu: Optional[int] = None
    amnezia_params: Dict[str, int] = field(default_factory=dict)

    @property
    def is_amneziawg(self) -> bool:
        return bool(self.amnezia_params)

    def to_dict(self, *, redact: bool = True) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            'private_key': '[REDACTED]' if redact else self.private_key,
            'addresses': list(self.addresses),
            'peers': [peer.to_dict(redact=redact) for peer in self.peers],
            'is_amneziawg': self.is_amneziawg,
        }
        if self.dns:
            out['dns'] = list(self.dns)
        if self.mtu is not None:
            out['mtu'] = self.mtu
        if self.amnezia_params:
            out['amnezia_params'] = dict(self.amnezia_params)
        return out


def _validate_wg_key(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned or any(ch in cleaned for ch in '\r\n'):
        raise WireGuardConfigError(f'WireGuard {field_name} is empty or contains invalid characters.')
    if not re.fullmatch(r'[A-Za-z0-9+/]{43}=', cleaned):
        raise WireGuardConfigError(f'WireGuard {field_name} must be valid base64 (32 bytes).')
    try:
        raw = base64.b64decode(cleaned.encode('ascii'), validate=True)
    except Exception as exc:
        raise WireGuardConfigError(f'WireGuard {field_name} must be valid base64 (32 bytes).') from exc
    if len(raw) != 32 or base64.b64encode(raw).decode('ascii') != cleaned:
        raise WireGuardConfigError(
            f'WireGuard {field_name} must decode to exactly 32 bytes, got {len(raw)}.'
        )
    return cleaned


def _validate_cidr(value: str, field_name: str) -> str:
    cleaned = value.strip()
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise WireGuardConfigError(f'Invalid CIDR in WireGuard {field_name}: {cleaned!r}.') from exc
    if '/' not in cleaned:
        suffix = 32 if isinstance(net, ipaddress.IPv4Network) else 128
        return f'{cleaned}/{suffix}'
    return cleaned


def split_endpoint_host_port(endpoint: str) -> Tuple[str, int]:
    """Parse ``host:port`` or ``[ipv6]:port`` and validate TCP/UDP port range."""
    cleaned = endpoint.strip()
    if not cleaned or any(ch in cleaned for ch in '\r\n'):
        raise WireGuardConfigError(f'Invalid WireGuard Endpoint: {endpoint!r}.')
    if cleaned.startswith('['):
        if ']:' not in cleaned:
            raise WireGuardConfigError(f'Invalid IPv6 WireGuard Endpoint (expected [addr]:port): {cleaned!r}.')
        host_part, port_str = cleaned[1:].rsplit(']:', 1)
        host = host_part.strip()
    else:
        if ':' not in cleaned:
            raise WireGuardConfigError(f'WireGuard Endpoint must include host:port, got {cleaned!r}.')
        host_part, port_str = cleaned.rsplit(':', 1)
        host = host_part.strip()
        if ':' in host:
            raise WireGuardConfigError(f'IPv6 WireGuard Endpoint must bracket the address: {cleaned!r}.')
    if not host:
        raise WireGuardConfigError(f'WireGuard Endpoint is missing a hostname: {cleaned!r}.')
    if not port_str.isdigit():
        raise WireGuardConfigError(f'WireGuard Endpoint port must be numeric: {cleaned!r}.')
    port = int(port_str)
    if not (1 <= port <= 65535):
        raise WireGuardConfigError(f'WireGuard Endpoint port out of range (1 to 65535): {port}.')
    return host, port


def _split_csv(raw: str) -> List[str]:
    return [part.strip() for part in raw.split(',') if part.strip()]


def _extract_scheme(value: str) -> Optional[str]:
    if '://' not in value:
        return None
    return value.split('://', 1)[0].strip().lower()


def is_masque_proxy(proxy: Any) -> bool:
    """Return True if ``proxy`` names a MASQUE (``quic://`` or ``masque://``) endpoint."""
    if isinstance(proxy, str):
        scheme = _extract_scheme(proxy.strip())
        return scheme in MASQUE_SCHEMES
    if isinstance(proxy, Mapping):
        server = str(proxy.get('server') or '').strip()
        scheme = _extract_scheme(server)
        return scheme in MASQUE_SCHEMES
    return False


def is_anytls_proxy(proxy: Any) -> bool:
    """Return True if ``proxy`` specifies an ``anytls://`` endpoint or config."""
    if isinstance(proxy, AnyTlsConfig):
        return True
    if isinstance(proxy, str):
        return _extract_scheme(proxy.strip()) in ANYTLS_SCHEMES
    if isinstance(proxy, Mapping):
        t_type = str(proxy.get('type') or '').strip().lower()
        if t_type == 'anytls':
            return True
        server = str(proxy.get('server') or '').strip()
        return _extract_scheme(server) in ANYTLS_SCHEMES
    return False


def is_tunnel_proxy(proxy: Any) -> bool:
    """Return True if ``proxy`` specifies a managed WireGuard / AmneziaWG / AnyTLS tunnel."""
    if isinstance(proxy, (WireGuardTunnel, WireGuardConfig, AnyTlsConfig)):
        return True
    if is_anytls_proxy(proxy):
        return True
    if isinstance(proxy, Path):
        return proxy.suffix.lower() == '.conf' and proxy.is_file()
    if isinstance(proxy, str):
        raw = proxy.strip()
        if not raw:
            return False
        scheme = _extract_scheme(raw)
        if scheme in TUNNEL_SCHEMES:
            return True
        if scheme is None and raw.lower().endswith('.conf'):
            try:
                return Path(raw).is_file()
            except OSError:
                return False
        return False
    if isinstance(proxy, Mapping):
        t_type = str(proxy.get('type') or '').strip().lower()
        if t_type in ('wireguard', 'wg', 'awg', 'amneziawg'):
            return True
        if any(k in proxy for k in ('wireguard_config', 'wireguardConfig', 'config_path', 'configPath')):
            return True
        if ('private_key' in proxy or 'privateKey' in proxy or 'interface' in proxy) and (
            'peers' in proxy or 'peer' in proxy
        ):
            return True
        server = str(proxy.get('server') or '').strip()
        if server and _extract_scheme(server) in TUNNEL_SCHEMES:
            return True
    return False


def is_amneziawg_config(cfg: Union[WireGuardConfig, Mapping[str, Any], str, Path]) -> bool:
    """Return True when a WireGuard configuration carries AmneziaWG obfuscation keys."""
    parsed = cfg if isinstance(cfg, WireGuardConfig) else parse_wireguard_config(cfg)
    return parsed.is_amneziawg


def _parse_tunnel_url(url: str) -> Tuple[str, Dict[str, Any]]:
    """Extract a ``.conf`` file path (or inline config text) and query options
    from ``wg://``, ``wireguard://``, ``awg://``, or ``amneziawg://`` URLs."""
    scheme = (_extract_scheme(url) or '').lower()
    if scheme not in TUNNEL_SCHEMES:
        raise WireGuardConfigError(f'Unsupported tunnel URL scheme: {scheme!r}.')
    rest = url.split('://', 1)[1]
    query_str = ''
    if '?' in rest:
        rest, query_str = rest.split('?', 1)
    if '#' in query_str:
        query_str = query_str.split('#', 1)[0]
    qs = parse_qs(query_str, keep_blank_values=False)
    opts: Dict[str, Any] = {}
    if qs.get('backend'):
        opts['backend'] = qs['backend'][0].strip().lower()
    if qs.get('binary_path') or qs.get('binaryPath'):
        opts['binary_path'] = (qs.get('binary_path') or qs.get('binaryPath'))[0]
    if qs.get('healthcheck_url') or qs.get('healthcheckUrl'):
        opts['healthcheck_url'] = (qs.get('healthcheck_url') or qs.get('healthcheckUrl'))[0]
    if scheme in ('awg', 'amneziawg'):
        opts['prefer_amneziawg'] = True

    if qs.get('config'):
        return unquote(qs['config'][0]), opts

    raw_path = unquote(rest.strip())
    # Handle URL forms like wg:///C:/path/to/wg.conf on Windows.
    if re.match(r'^/[A-Za-z]:[/\\]', raw_path):
        raw_path = raw_path[1:]
    if not raw_path:
        raise WireGuardConfigError(
            f'Tunnel URL {scheme}:// is missing a .conf path or ?config= parameter.'
        )
    return raw_path, opts


def _parse_wg_ini(text: str) -> WireGuardConfig:
    iface: Dict[str, str] = {}
    peers_raw: List[Dict[str, str]] = []
    current_section: Optional[str] = None
    current_peer: Optional[Dict[str, str]] = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#') or line.startswith(';'):
            continue
        if line.startswith('[') and line.endswith(']'):
            sec = line[1:-1].strip().lower()
            if sec == 'interface':
                current_section = 'interface'
                current_peer = None
            elif sec == 'peer':
                current_section = 'peer'
                current_peer = {}
                peers_raw.append(current_peer)
            else:
                current_section = 'other'
                current_peer = None
            continue
        if '=' not in line:
            raise WireGuardConfigError(f'Malformed WireGuard config line (missing "="): {line!r}.')
        key, val = line.split('=', 1)
        k_low = key.strip().lower()
        v_clean = val.strip()
        if current_section == 'interface':
            iface[k_low] = v_clean
        elif current_section == 'peer' and current_peer is not None:
            current_peer[k_low] = v_clean

    if not iface:
        raise WireGuardConfigError('WireGuard config is missing an [Interface] section.')
    if 'privatekey' not in iface:
        raise WireGuardConfigError('WireGuard [Interface] is missing PrivateKey.')
    if 'address' not in iface:
        raise WireGuardConfigError('WireGuard [Interface] is missing Address.')
    if not peers_raw:
        raise WireGuardConfigError('WireGuard config must define at least one [Peer] section.')

    private_key = _validate_wg_key(iface['privatekey'], 'PrivateKey')
    addresses = tuple(_validate_cidr(a, 'Address') for a in _split_csv(iface['address']))
    if not addresses:
        raise WireGuardConfigError('WireGuard [Interface] Address must list at least one CIDR.')

    dns_list: List[str] = []
    if 'dns' in iface and iface['dns']:
        for item in _split_csv(iface['dns']):
            try:
                ipaddress.ip_address(item)
            except ValueError as exc:
                raise WireGuardConfigError(f'Invalid WireGuard DNS address: {item!r}.') from exc
            dns_list.append(item)

    mtu_val: Optional[int] = None
    if 'mtu' in iface and iface['mtu']:
        if not iface['mtu'].isdigit():
            raise WireGuardConfigError(f"WireGuard MTU must be an integer, got {iface['mtu']!r}.")
        mtu_val = int(iface['mtu'])
        if not (576 <= mtu_val <= 9000):
            raise WireGuardConfigError(f'WireGuard MTU out of range (576 to 9000): {mtu_val}.')

    amnezia_params: Dict[str, int] = {}
    for awg_key in AMNEZIAWG_INTERFACE_KEYS:
        if awg_key in iface and iface[awg_key] != '':
            raw_num = iface[awg_key]
            if not raw_num.isdigit():
                raise WireGuardConfigError(
                    f'AmneziaWG parameter {_AMNEZIAWG_CANONICAL_NAMES[awg_key]} must be a non-negative integer.'
                )
            amnezia_params[_AMNEZIAWG_CANONICAL_NAMES[awg_key]] = int(raw_num)
    if 'Jmin' in amnezia_params and 'Jmax' in amnezia_params:
        if amnezia_params['Jmin'] > amnezia_params['Jmax']:
            raise WireGuardConfigError('AmneziaWG Jmin must be less than or equal to Jmax.')

    peers: List[WireGuardPeer] = []
    for idx, p in enumerate(peers_raw):
        if 'publickey' not in p:
            raise WireGuardConfigError(f'WireGuard [Peer] #{idx + 1} is missing PublicKey.')
        if 'endpoint' not in p:
            raise WireGuardConfigError(f'WireGuard [Peer] #{idx + 1} is missing Endpoint.')
        pub_key = _validate_wg_key(p['publickey'], f'Peer #{idx + 1} PublicKey')
        endpoint = p['endpoint'].strip()
        split_endpoint_host_port(endpoint)
        psk = _validate_wg_key(p['presharedkey'], f'Peer #{idx + 1} PresharedKey') if p.get('presharedkey') else None
        allowed_raw = _split_csv(p['allowedips']) if p.get('allowedips') else list(_DEFAULT_WG_ALLOWED_IPS)
        allowed_ips = tuple(_validate_cidr(a, f'Peer #{idx + 1} AllowedIPs') for a in allowed_raw)
        keepalive: Optional[int] = None
        if p.get('persistentkeepalive'):
            ka_raw = p['persistentkeepalive']
            if not ka_raw.isdigit():
                raise WireGuardConfigError(
                    f'WireGuard Peer #{idx + 1} PersistentKeepalive must be an integer, got {ka_raw!r}.'
                )
            keepalive = int(ka_raw)
            if not (0 <= keepalive <= 65535):
                raise WireGuardConfigError(
                    f'WireGuard Peer #{idx + 1} PersistentKeepalive out of range (0 to 65535): {keepalive}.'
                )
        peers.append(
            WireGuardPeer(
                public_key=pub_key,
                endpoint=endpoint,
                allowed_ips=allowed_ips,
                preshared_key=psk,
                persistent_keepalive=keepalive,
            )
        )

    return WireGuardConfig(
        private_key=private_key,
        addresses=addresses,
        peers=tuple(peers),
        dns=tuple(dns_list),
        mtu=mtu_val,
        amnezia_params=amnezia_params,
    )


def _parse_wg_mapping(data: Mapping[str, Any]) -> WireGuardConfig:
    if 'config_path' in data or 'configPath' in data:
        path_val = data.get('config_path') or data.get('configPath')
        return parse_wireguard_config(Path(str(path_val)))
    if 'wireguard_config' in data or 'wireguardConfig' in data:
        inner = data.get('wireguard_config') or data.get('wireguardConfig')
        return parse_wireguard_config(inner)  # type: ignore[arg-type]
    if 'config' in data and isinstance(data.get('config'), (str, Path, Mapping)):
        return parse_wireguard_config(data['config'])  # type: ignore[arg-type]
    if 'server' in data and isinstance(data.get('server'), str) and _extract_scheme(data['server']) in TUNNEL_SCHEMES:
        target, _ = _parse_tunnel_url(data['server'])
        return parse_wireguard_config(target)

    iface_raw = data.get('interface')
    if isinstance(iface_raw, Mapping):
        iface = {str(k).lower(): v for k, v in iface_raw.items()}
    else:
        iface = {str(k).lower(): v for k, v in data.items()}

    priv = str(iface.get('private_key') or iface.get('privatekey') or '')
    if not priv:
        raise WireGuardConfigError('WireGuard config mapping is missing private_key.')
    addr_raw = iface.get('addresses') or iface.get('address')
    if isinstance(addr_raw, str):
        addr_list = _split_csv(addr_raw)
    elif isinstance(addr_raw, Sequence):
        addr_list = [str(a).strip() for a in addr_raw if str(a).strip()]
    else:
        addr_list = []
    if not addr_list:
        raise WireGuardConfigError('WireGuard config mapping is missing address/addresses.')

    dns_raw = iface.get('dns')
    if isinstance(dns_raw, str):
        dns_list = _split_csv(dns_raw)
    elif isinstance(dns_raw, Sequence):
        dns_list = [str(d).strip() for d in dns_raw if str(d).strip()]
    else:
        dns_list = []

    peers_in = data.get('peers')
    if not peers_in and isinstance(data.get('peer'), Mapping):
        peers_in = [data['peer']]
    if not isinstance(peers_in, Sequence) or not peers_in or isinstance(peers_in, (str, bytes)):
        raise WireGuardConfigError('WireGuard config mapping must define at least one peer.')

    lines: List[str] = ['[Interface]', f'PrivateKey = {priv}', f"Address = {', '.join(addr_list)}"]
    if dns_list:
        lines.append(f"DNS = {', '.join(dns_list)}")
    if iface.get('mtu') is not None:
        lines.append(f"MTU = {iface['mtu']}")
    awg_sub = iface.get('amnezia_params') or iface.get('amneziaparams')
    awg_src: Dict[str, Any] = dict(iface)
    if isinstance(awg_sub, Mapping):
        awg_src.update({str(k).lower(): v for k, v in awg_sub.items()})
    for awg_key in AMNEZIAWG_INTERFACE_KEYS:
        if awg_src.get(awg_key) is not None:
            lines.append(f'{_AMNEZIAWG_CANONICAL_NAMES[awg_key]} = {awg_src[awg_key]}')

    for peer in peers_in:
        if not isinstance(peer, Mapping):
            raise WireGuardConfigError('Each WireGuard peer entry must be a mapping.')
        p_norm = {str(k).lower(): v for k, v in peer.items()}
        lines.append('')
        lines.append('[Peer]')
        if p_norm.get('public_key') or p_norm.get('publickey'):
            lines.append(f"PublicKey = {p_norm.get('public_key') or p_norm.get('publickey')}")
        if p_norm.get('preshared_key') or p_norm.get('presharedkey'):
            lines.append(f"PresharedKey = {p_norm.get('preshared_key') or p_norm.get('presharedkey')}")
        if p_norm.get('endpoint'):
            lines.append(f"Endpoint = {p_norm['endpoint']}")
        allowed = p_norm.get('allowed_ips') or p_norm.get('allowedips')
        if isinstance(allowed, str) and allowed.strip():
            lines.append(f'AllowedIPs = {allowed}')
        elif isinstance(allowed, Sequence) and not isinstance(allowed, (str, bytes)):
            lines.append(f"AllowedIPs = {', '.join(str(x).strip() for x in allowed if str(x).strip())}")
        ka = p_norm.get('persistent_keepalive')
        if ka is None:
            ka = p_norm.get('persistentkeepalive')
        if ka is not None:
            lines.append(f'PersistentKeepalive = {ka}')

    return _parse_wg_ini('\n'.join(lines))


def parse_wireguard_config(
    source: Union[WireGuardConfig, str, Path, Mapping[str, Any]],
) -> WireGuardConfig:
    """Parse and strictly validate a WireGuard or AmneziaWG configuration from
    raw INI text, a ``.conf`` file path, a ``wg://``/``awg://`` URL, or a dict."""
    if isinstance(source, WireGuardConfig):
        return source
    if isinstance(source, Mapping):
        return _parse_wg_mapping(source)
    if isinstance(source, Path):
        if not source.is_file():
            raise WireGuardConfigError(f'WireGuard config file not found: {source}.')
        return _parse_wg_ini(source.read_text(encoding='utf-8'))
    if isinstance(source, str):
        stripped = source.strip()
        if not stripped:
            raise WireGuardConfigError('WireGuard config is empty.')
        scheme = _extract_scheme(stripped)
        if scheme in TUNNEL_SCHEMES:
            target, _ = _parse_tunnel_url(stripped)
            return parse_wireguard_config(target)
        if '[interface]' in stripped.lower():
            return _parse_wg_ini(stripped)
        candidate = Path(stripped)
        if candidate.is_file():
            return _parse_wg_ini(candidate.read_text(encoding='utf-8'))
        raise WireGuardConfigError(
            f'WireGuard config string is neither INI text containing [Interface] nor an existing file: {stripped!r}.'
        )
    raise TypeError(f'Unsupported WireGuard config type: {type(source).__name__}.')


def _parse_bool_flag(raw: Any, field_name: str) -> bool:
    if isinstance(raw, bool):
        return raw
    text = str(raw).strip().lower()
    if text in ('1', 'true', 'yes', 'on'):
        return True
    if text in ('0', 'false', 'no', 'off', ''):
        return False
    raise WireGuardConfigError(f'Invalid boolean value for AnyTLS {field_name}: {raw!r}.')


def _parse_positive_int(raw: Any, field_name: str, *, allow_zero: bool = False) -> int:
    text = str(raw).strip()
    if not text.isdigit():
        raise WireGuardConfigError(f'AnyTLS {field_name} must be an integer, got {raw!r}.')
    val = int(text)
    if val < (0 if allow_zero else 1):
        raise WireGuardConfigError(f'AnyTLS {field_name} out of range: {val}.')
    return val


def _default_anytls_sni(server: str) -> Optional[str]:
    try:
        ipaddress.ip_address(server.strip('[]'))
        return None
    except ValueError:
        return server


def parse_anytls_config(
    source: Union[AnyTlsConfig, str, Mapping[str, Any]],
) -> Tuple[AnyTlsConfig, Dict[str, Any]]:
    """Parse and validate an ``anytls://`` URL or mapping into ``(AnyTlsConfig, opts)``."""
    if isinstance(source, AnyTlsConfig):
        return source, {}
    opts: Dict[str, Any] = {}
    if isinstance(source, Mapping):
        if source.get('backend'):
            opts['backend'] = str(source['backend']).strip().lower()
        bp = source.get('binary_path') or source.get('binaryPath')
        if bp:
            opts['binary_path'] = str(bp)
        hc_to = source.get('healthcheck_timeout')
        if hc_to is None:
            hc_to = source.get('healthcheckTimeout')
        if hc_to is not None:
            opts['healthcheck_timeout'] = float(hc_to)
        hc_url = source.get('healthcheck_url') or source.get('healthcheckUrl')
        if hc_url:
            opts['healthcheck_url'] = str(hc_url)
        raw_server = str(source.get('server') or '').strip()
        if _extract_scheme(raw_server) in ANYTLS_SCHEMES:
            cfg, url_opts = parse_anytls_config(raw_server)
            return cfg, {**url_opts, **opts}
        server = _assert_no_newlines(raw_server.strip('[]'), 'AnyTLS server')
        if not server:
            raise WireGuardConfigError('AnyTLS mapping is missing server.')
        port = _parse_positive_int(source.get('port', 443), 'port')
        if port > 65535:
            raise WireGuardConfigError(f'AnyTLS port out of range (1 to 65535): {port}.')
        password = _assert_no_newlines(str(source.get('password') or ''), 'AnyTLS password')
        if not password:
            raise WireGuardConfigError('AnyTLS mapping is missing password.')
        raw_sni = source.get('sni')
        sni = _assert_no_newlines(str(raw_sni).strip(), 'AnyTLS sni') if raw_sni else _default_anytls_sni(server)
        insecure_raw = source.get('insecure')
        if insecure_raw is None:
            insecure_raw = source.get('skip_cert_verify', source.get('skip-cert-verify', False))
        insecure = _parse_bool_flag(insecure_raw, 'insecure')
        alpn_raw = source.get('alpn')
        if isinstance(alpn_raw, str):
            alpn = tuple(_assert_no_newlines(a, 'AnyTLS alpn') for a in _split_csv(alpn_raw))
        elif isinstance(alpn_raw, Sequence):
            alpn = tuple(_assert_no_newlines(str(a).strip(), 'AnyTLS alpn') for a in alpn_raw if str(a).strip())
        else:
            alpn = ()
        fp_raw = source.get('client_fingerprint', source.get('client-fingerprint', source.get('fp', 'chrome')))
        fp = _assert_no_newlines(str(fp_raw).strip(), 'AnyTLS client_fingerprint') if fp_raw else None
        min_idle = _parse_positive_int(source.get('min_idle_session', 2), 'min_idle_session', allow_zero=True)
        check_int = _parse_positive_int(source.get('idle_session_check_interval', 30), 'idle_session_check_interval')
        idle_to = _parse_positive_int(source.get('idle_session_timeout', 60), 'idle_session_timeout')
        udp = _parse_bool_flag(source.get('udp', False), 'udp')
        return (
            AnyTlsConfig(
                server=server,
                port=port,
                password=password,
                sni=sni,
                insecure=insecure,
                alpn=alpn,
                client_fingerprint=fp,
                min_idle_session=min_idle,
                idle_session_check_interval=check_int,
                idle_session_timeout=idle_to,
                udp=udp,
            ),
            opts,
        )
    if not isinstance(source, str):
        raise TypeError(f'Unsupported AnyTLS config type: {type(source).__name__}.')
    raw = source.strip()
    if _extract_scheme(raw) not in ANYTLS_SCHEMES:
        raise WireGuardConfigError(f'Expected an anytls:// URL, got {raw!r}.')
    parsed = urlsplit(raw)
    server = _assert_no_newlines((parsed.hostname or '').strip('[]'), 'AnyTLS server')
    if not server:
        raise WireGuardConfigError('AnyTLS URL is missing a server hostname.')
    try:
        port = parsed.port if parsed.port is not None else 443
    except ValueError as exc:
        raise WireGuardConfigError(f'Invalid AnyTLS URL port: {exc}.') from exc
    if not (1 <= port <= 65535):
        raise WireGuardConfigError(f'AnyTLS port out of range (1 to 65535): {port}.')
    raw_pw = unquote(parsed.username or '')
    if parsed.password is not None:
        raw_pw = f'{raw_pw}:{unquote(parsed.password)}' if raw_pw else unquote(parsed.password)
    password = _assert_no_newlines(raw_pw, 'AnyTLS password')
    if not password:
        raise WireGuardConfigError('AnyTLS URL is missing a password in userinfo (anytls://password@host:port).')
    qs = parse_qs(parsed.query, keep_blank_values=False)
    if qs.get('backend'):
        opts['backend'] = qs['backend'][0].strip().lower()
    if qs.get('binary_path') or qs.get('binaryPath'):
        opts['binary_path'] = (qs.get('binary_path') or qs.get('binaryPath'))[0]
    if qs.get('healthcheck_url') or qs.get('healthcheckUrl'):
        opts['healthcheck_url'] = (qs.get('healthcheck_url') or qs.get('healthcheckUrl'))[0]
    sni_vals = qs.get('sni')
    sni = _assert_no_newlines(sni_vals[0].strip(), 'AnyTLS sni') if sni_vals and sni_vals[0].strip() else _default_anytls_sni(server)
    ins_vals = qs.get('insecure') or qs.get('skip-cert-verify') or qs.get('skip_cert_verify')
    insecure = _parse_bool_flag(ins_vals[0], 'insecure') if ins_vals else False
    alpn_vals = qs.get('alpn')
    alpn = tuple(_assert_no_newlines(a, 'AnyTLS alpn') for a in _split_csv(alpn_vals[0])) if alpn_vals else ()
    fp_vals = qs.get('client_fingerprint') or qs.get('client-fingerprint') or qs.get('fp')
    if fp_vals is None:
        fp: Optional[str] = 'chrome'
    else:
        fp_clean = fp_vals[0].strip()
        fp = _assert_no_newlines(fp_clean, 'AnyTLS client_fingerprint') if fp_clean else None
    min_idle = _parse_positive_int(qs['min_idle_session'][0], 'min_idle_session', allow_zero=True) if qs.get('min_idle_session') else 2
    check_int = _parse_positive_int(qs['idle_session_check_interval'][0], 'idle_session_check_interval') if qs.get('idle_session_check_interval') else 30
    idle_to = _parse_positive_int(qs['idle_session_timeout'][0], 'idle_session_timeout') if qs.get('idle_session_timeout') else 60
    udp = _parse_bool_flag(qs['udp'][0], 'udp') if qs.get('udp') else False
    return (
        AnyTlsConfig(
            server=server,
            port=port,
            password=password,
            sni=sni,
            insecure=insecure,
            alpn=alpn,
            client_fingerprint=fp,
            min_idle_session=min_idle,
            idle_session_check_interval=check_int,
            idle_session_timeout=idle_to,
            udp=udp,
        ),
        opts,
    )


def extract_tunnel_spec(proxy: Any) -> Tuple[Union[WireGuardConfig, AnyTlsConfig], Dict[str, Any]]:
    """Extract a validated :class:`WireGuardConfig` or :class:`AnyTlsConfig` and
    tunnel runtime options from a ``wg://``/``awg://``/``anytls://`` URL, ``.conf``
    path, or dict."""
    if is_anytls_proxy(proxy):
        return parse_anytls_config(proxy)
    opts: Dict[str, Any] = {}
    if isinstance(proxy, str):
        scheme = _extract_scheme(proxy.strip())
        if scheme in TUNNEL_SCHEMES:
            target, url_opts = _parse_tunnel_url(proxy.strip())
            opts.update(url_opts)
            return parse_wireguard_config(target), opts
        return parse_wireguard_config(proxy), opts
    if isinstance(proxy, Mapping):
        if proxy.get('backend'):
            opts['backend'] = str(proxy['backend']).strip().lower()
        bp = proxy.get('binary_path') or proxy.get('binaryPath')
        if bp:
            opts['binary_path'] = str(bp)
        hc_to = proxy.get('healthcheck_timeout')
        if hc_to is None:
            hc_to = proxy.get('healthcheckTimeout')
        if hc_to is not None:
            opts['healthcheck_timeout'] = float(hc_to)
        hc_url = proxy.get('healthcheck_url') or proxy.get('healthcheckUrl')
        if hc_url:
            opts['healthcheck_url'] = str(hc_url)
        server = str(proxy.get('server') or '').strip()
        if server and _extract_scheme(server) in TUNNEL_SCHEMES:
            target, url_opts = _parse_tunnel_url(server)
            merged_opts = {**url_opts, **opts}
            return parse_wireguard_config(target), merged_opts
        return _parse_wg_mapping(proxy), opts
    return parse_wireguard_config(proxy), opts


def _assert_no_newlines(value: str, label: str) -> str:
    if '\r' in value or '\n' in value:
        raise WireGuardConfigError(f'{label} must not contain newline characters.')
    return value


def render_wireproxy_config(
    cfg: WireGuardConfig,
    *,
    bind_host: str = '127.0.0.1',
    bind_port: int,
    username: str,
    password: str,
) -> str:
    """Render a ``wireproxy`` INI configuration exposing an authenticated
    localhost SOCKS5 listener backed by a userspace gVisor WireGuard stack."""
    _assert_no_newlines(username, 'SOCKS5 username')
    _assert_no_newlines(password, 'SOCKS5 password')
    lines: List[str] = [
        '[Interface]',
        f'PrivateKey = {cfg.private_key}',
        f"Address = {', '.join(cfg.addresses)}",
    ]
    if cfg.dns:
        lines.append(f"DNS = {', '.join(cfg.dns)}")
    if cfg.mtu is not None:
        lines.append(f'MTU = {cfg.mtu}')
    for key in ('Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'H1', 'H2', 'H3', 'H4'):
        if key in cfg.amnezia_params:
            lines.append(f'{key} = {cfg.amnezia_params[key]}')

    for peer in cfg.peers:
        lines.extend(
            [
                '',
                '[Peer]',
                f'PublicKey = {peer.public_key}',
            ]
        )
        if peer.preshared_key:
            lines.append(f'PresharedKey = {peer.preshared_key}')
        lines.append(f'Endpoint = {peer.endpoint}')
        lines.append(f"AllowedIPs = {', '.join(peer.allowed_ips)}")
        if peer.persistent_keepalive is not None:
            lines.append(f'PersistentKeepalive = {peer.persistent_keepalive}')

    bind_addr = f'[{bind_host}]:{bind_port}' if ':' in bind_host else f'{bind_host}:{bind_port}'
    lines.extend(
        [
            '',
            '[Socks5]',
            f'BindAddress = {bind_addr}',
            f'Username = {username}',
            f'Password = {password}',
            '',
        ]
    )
    return '\n'.join(lines)


def render_singbox_wireguard_config(
    cfg: WireGuardConfig,
    *,
    bind_host: str = '127.0.0.1',
    bind_port: int,
    username: str,
    password: str,
) -> str:
    """Render a ``sing-box`` JSON configuration with a local authenticated
    SOCKS5 inbound routed entirely through a userspace WireGuard outbound."""
    _assert_no_newlines(username, 'SOCKS5 username')
    _assert_no_newlines(password, 'SOCKS5 password')
    primary = cfg.peers[0]
    host, port = split_endpoint_host_port(primary.endpoint)
    wg_out: Dict[str, Any] = {
        'type': 'wireguard',
        'tag': 'wg-out',
        'server': host,
        'server_port': port,
        'local_address': list(cfg.addresses),
        'private_key': cfg.private_key,
        'peer_public_key': primary.public_key,
    }
    if cfg.mtu is not None:
        wg_out['mtu'] = cfg.mtu
    if primary.preshared_key:
        wg_out['pre_shared_key'] = primary.preshared_key
    if len(cfg.peers) > 1:
        peers_block: List[Dict[str, Any]] = []
        for peer in cfg.peers:
            p_host, p_port = split_endpoint_host_port(peer.endpoint)
            entry: Dict[str, Any] = {
                'server': p_host,
                'server_port': p_port,
                'public_key': peer.public_key,
                'allowed_ips': list(peer.allowed_ips),
            }
            if peer.preshared_key:
                entry['pre_shared_key'] = peer.preshared_key
            peers_block.append(entry)
        wg_out['peers'] = peers_block

    dns_server = cfg.dns[0] if cfg.dns else '1.1.1.1'
    payload = {
        'log': {'level': 'error'},
        'dns': {
            'servers': [
                {
                    'tag': 'wg-dns',
                    'address': dns_server,
                    'detour': 'wg-out',
                }
            ]
        },
        'inbounds': [
            {
                'type': 'socks',
                'tag': 'socks-in',
                'listen': bind_host,
                'listen_port': int(bind_port),
                'users': [{'username': username, 'password': password}],
            }
        ],
        'outbounds': [wg_out],
        'route': {'final': 'wg-out'},
    }
    return json.dumps(payload, indent=2) + '\n'


def render_xray_wireguard_config(
    cfg: WireGuardConfig,
    *,
    bind_host: str = '127.0.0.1',
    bind_port: int,
    username: str,
    password: str,
) -> str:
    """Render an ``xray-core`` JSON configuration with a local authenticated
    SOCKS5 inbound routed through a userspace WireGuard outbound."""
    _assert_no_newlines(username, 'SOCKS5 username')
    _assert_no_newlines(password, 'SOCKS5 password')
    peers_out: List[Dict[str, Any]] = []
    for peer in cfg.peers:
        entry: Dict[str, Any] = {
            'publicKey': peer.public_key,
            'endpoint': peer.endpoint,
            'allowedIPs': list(peer.allowed_ips),
        }
        if peer.preshared_key:
            entry['preSharedKey'] = peer.preshared_key
        if peer.persistent_keepalive is not None:
            entry['keepAlive'] = peer.persistent_keepalive
        peers_out.append(entry)
    wg_settings: Dict[str, Any] = {
        'secretKey': cfg.private_key,
        'address': list(cfg.addresses),
        'peers': peers_out,
    }
    if cfg.mtu is not None:
        wg_settings['mtu'] = cfg.mtu
    payload = {
        'log': {'loglevel': 'error'},
        'inbounds': [
            {
                'tag': 'socks-in',
                'protocol': 'socks',
                'listen': bind_host,
                'port': int(bind_port),
                'settings': {
                    'auth': 'password',
                    'accounts': [{'user': username, 'pass': password}],
                    'udp': True,
                },
            }
        ],
        'outbounds': [
            {
                'tag': 'wg-out',
                'protocol': 'wireguard',
                'settings': wg_settings,
            }
        ],
    }
    return json.dumps(payload, indent=2) + '\n'


def render_mihomo_wireguard_config(
    cfg: WireGuardConfig,
    *,
    bind_host: str = '127.0.0.1',
    bind_port: int,
    username: str,
    password: str,
) -> str:
    """Render a ``mihomo`` (Clash.Meta) YAML configuration exposing a local
    authenticated SOCKS5 port backed by WireGuard (with AmneziaWG options when present)."""
    _assert_no_newlines(username, 'SOCKS5 username')
    _assert_no_newlines(password, 'SOCKS5 password')
    primary = cfg.peers[0]
    host, port = split_endpoint_host_port(primary.endpoint)
    ipv4_addr = next((a.split('/', 1)[0] for a in cfg.addresses if ':' not in a), None)
    ipv6_addr = next((a.split('/', 1)[0] for a in cfg.addresses if ':' in a), None)

    proxy_entry: Dict[str, Any] = {
        'name': 'wg-0',
        'type': 'wireguard',
        'server': host,
        'port': port,
        'private-key': cfg.private_key,
        'public-key': primary.public_key,
        'allowed-ips': list(primary.allowed_ips),
        'udp': True,
        'remote-dns-resolve': True,
    }
    if ipv4_addr:
        proxy_entry['ip'] = ipv4_addr
    if ipv6_addr:
        proxy_entry['ipv6'] = ipv6_addr
    if primary.preshared_key:
        proxy_entry['pre-shared-key'] = primary.preshared_key
    if cfg.mtu is not None:
        proxy_entry['mtu'] = cfg.mtu
    if cfg.dns:
        proxy_entry['dns'] = list(cfg.dns)
    if cfg.amnezia_params:
        proxy_entry['amnezia-wg-option'] = {k.lower(): v for k, v in cfg.amnezia_params.items()}

    # JSON objects/arrays are valid YAML 1.2 flow syntax, avoiding extra dependencies.
    lines = [
        f'bind-address: {json.dumps(bind_host)}',
        f'socks-port: {int(bind_port)}',
        'allow-lan: false',
        'mode: rule',
        'log-level: error',
        f'authentication: [{json.dumps(f"{username}:{password}")}]',
        'proxies:',
        f'  - {json.dumps(proxy_entry)}',
        'rules:',
        '  - "MATCH,wg-0"',
        '',
    ]
    return '\n'.join(lines)


def render_singbox_anytls_config(
    cfg: AnyTlsConfig,
    *,
    bind_host: str = '127.0.0.1',
    bind_port: int,
    username: str,
    password: str,
) -> str:
    """Render a ``sing-box`` JSON configuration with an authenticated localhost
    SOCKS5 inbound routed entirely through a pooled AnyTLS outbound."""
    _assert_no_newlines(username, 'SOCKS5 username')
    _assert_no_newlines(password, 'SOCKS5 password')
    tls_cfg: Dict[str, Any] = {
        'enabled': True,
        'insecure': bool(cfg.insecure),
    }
    if cfg.sni:
        tls_cfg['server_name'] = cfg.sni
    if cfg.alpn:
        tls_cfg['alpn'] = list(cfg.alpn)
    if cfg.client_fingerprint:
        tls_cfg['utls'] = {'enabled': True, 'fingerprint': cfg.client_fingerprint}
    route_cfg: Dict[str, Any] = {'final': 'anytls-out'}
    if not cfg.udp:
        route_cfg['rules'] = [{'network': 'udp', 'action': 'reject'}]
    payload = {
        'log': {'level': 'error'},
        'inbounds': [
            {
                'type': 'socks',
                'tag': 'socks-in',
                'listen': bind_host,
                'listen_port': int(bind_port),
                'users': [{'username': username, 'password': password}],
            }
        ],
        'outbounds': [
            {
                'type': 'anytls',
                'tag': 'anytls-out',
                'server': cfg.server,
                'server_port': int(cfg.port),
                'password': cfg.password,
                'min_idle_session': int(cfg.min_idle_session),
                'idle_session_check_interval': f'{int(cfg.idle_session_check_interval)}s',
                'idle_session_timeout': f'{int(cfg.idle_session_timeout)}s',
                'tls': tls_cfg,
            }
        ],
        'route': route_cfg,
    }
    return json.dumps(payload, indent=2) + '\n'


def render_mihomo_anytls_config(
    cfg: AnyTlsConfig,
    *,
    bind_host: str = '127.0.0.1',
    bind_port: int,
    username: str,
    password: str,
) -> str:
    """Render a ``mihomo`` (Clash.Meta v1.19+) YAML configuration exposing a local
    authenticated SOCKS5 listener backed by an AnyTLS node."""
    _assert_no_newlines(username, 'SOCKS5 username')
    _assert_no_newlines(password, 'SOCKS5 password')
    proxy_entry: Dict[str, Any] = {
        'name': 'anytls-0',
        'type': 'anytls',
        'server': cfg.server,
        'port': int(cfg.port),
        'password': cfg.password,
        'skip-cert-verify': bool(cfg.insecure),
        'udp': bool(cfg.udp),
        'idle-session-check-interval': int(cfg.idle_session_check_interval),
        'idle-session-timeout': int(cfg.idle_session_timeout),
    }
    if cfg.sni:
        proxy_entry['sni'] = cfg.sni
    if cfg.alpn:
        proxy_entry['alpn'] = list(cfg.alpn)
    if cfg.client_fingerprint:
        proxy_entry['client-fingerprint'] = cfg.client_fingerprint
    lines = [
        f'bind-address: {json.dumps(bind_host)}',
        f'socks-port: {int(bind_port)}',
        'allow-lan: false',
        'mode: rule',
        'log-level: error',
        f'authentication: [{json.dumps(f"{username}:{password}")}]',
        'proxies:',
        f'  - {json.dumps(proxy_entry)}',
        'rules:',
        '  - "MATCH,anytls-0"',
        '',
    ]
    return '\n'.join(lines)


def _which_tunnel_binary(candidate: str) -> Optional[str]:
    from .pkgman import INSTALL_DIR

    suffixes = ('.exe', '') if os.name == 'nt' else ('',)
    cache_dir = INSTALL_DIR / 'tunnels'
    for suffix in suffixes:
        bundled = cache_dir / f'{candidate}{suffix}'
        if bundled.is_file():
            return str(bundled)
    return shutil.which(candidate)


def _infer_backend_from_path(binary_path: str, *, amneziawg: bool = False) -> str:
    stem = Path(binary_path).stem.lower()
    if 'sing-box' in stem or 'singbox' in stem:
        return 'sing-box'
    if 'xray' in stem:
        return 'xray'
    if 'mihomo' in stem or 'clash' in stem:
        return 'mihomo'
    if 'awg' in stem:
        return 'amneziawg'
    return 'amneziawg' if amneziawg else 'wireproxy'


def find_tunnel_binary(
    backend: str = 'auto',
    *,
    binary_path: Optional[Union[str, Path]] = None,
    amneziawg: bool = False,
    anytls: bool = False,
) -> Tuple[str, str]:
    """Locate a compatible userspace WireGuard/AmneziaWG/AnyTLS tunnel binary.

    Returns ``(resolved_backend, executable_path)``. Raises
    :class:`TunnelBinaryNotFoundError` loudly if none is available.
    """
    req = str(backend or 'auto').strip().lower()
    if req not in TUNNEL_BACKENDS:
        raise ValueError(f"Unsupported tunnel backend {backend!r}; expected one of {', '.join(TUNNEL_BACKENDS)}.")
    if anytls and req not in ('auto', 'sing-box', 'mihomo'):
        raise ValueError(
            f"AnyTLS requires backend 'auto', 'sing-box', or 'mihomo', got {backend!r}."
        )

    if binary_path is not None:
        resolved_path = Path(str(binary_path))
        if not resolved_path.is_file():
            raise TunnelBinaryNotFoundError(f'Specified tunnel binary does not exist: {resolved_path}.')
        resolved_backend = _infer_backend_from_path(str(resolved_path), amneziawg=amneziawg) if req == 'auto' else req
        if anytls and resolved_backend not in ('sing-box', 'mihomo'):
            raise ValueError(
                f"AnyTLS requires a 'sing-box' or 'mihomo' binary, got {resolved_backend!r} ({resolved_path})."
            )
        return resolved_backend, str(resolved_path)

    if req == 'auto':
        if anytls:
            search_order: Tuple[str, ...] = ('sing-box', 'mihomo')
        elif amneziawg:
            search_order = ('amneziawg', 'mihomo')
        else:
            search_order = ('wireproxy', 'sing-box', 'xray', 'mihomo')
    else:
        search_order = (req,)

    for name in search_order:
        env_var = _BACKEND_ENV_VARS.get(name)
        if env_var:
            env_val = os.environ.get(env_var, '').strip()
            if env_val and Path(env_val).is_file():
                resolved_name = _infer_backend_from_path(env_val, amneziawg=amneziawg) if name == 'amneziawg' else name
                return resolved_name, env_val
        for candidate in _BACKEND_CANDIDATES[name]:
            found = _which_tunnel_binary(candidate)
            if found:
                resolved_name = 'mihomo' if candidate in ('mihomo', 'clash-meta') else name
                return resolved_name, found

    if anytls:
        raise TunnelBinaryNotFoundError(
            'AnyTLS proxy detected, but no AnyTLS-capable binary (sing-box or mihomo) was found. '
            'Install one on PATH, pass binary_path=, or set CRIMSON_SINGBOX_PATH / CRIMSON_MIHOMO_PATH.'
        )
    if amneziawg:
        raise TunnelBinaryNotFoundError(
            'AmneziaWG config detected, but no AmneziaWG-capable userspace tunnel binary '
            '(wireproxy-awg, awgproxy, or mihomo) was found. Install one on PATH, pass binary_path=, '
            'or set CRIMSON_AWG_PATH / CRIMSON_MIHOMO_PATH.'
        )
    raise TunnelBinaryNotFoundError(
        f'No userspace WireGuard tunnel binary found for backend={req!r}. '
        'Install wireproxy (recommended), sing-box, xray, or mihomo on PATH, '
        'pass binary_path=, or set CRIMSON_WIREPROXY_PATH / CRIMSON_SINGBOX_PATH.'
    )


def _assert_loopback_host(bind_host: str) -> str:
    clean = bind_host.strip().strip('[]').lower()
    if clean in _LOOPBACK_HOSTS:
        return clean
    try:
        if ipaddress.ip_address(clean).is_loopback:
            return clean
    except ValueError:
        pass
    raise ValueError(f'Managed tunnel bind_host must be loopback (127.0.0.1 / ::1), got {bind_host!r}.')


def _allocate_loopback_port(bind_host: str) -> int:
    family = socket.AF_INET6 if ':' in bind_host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.bind((bind_host, 0))
        return int(sock.getsockname()[1])


def _recv_exact_bytes(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError('Unexpected EOF during local SOCKS5 healthcheck')
        buf.extend(chunk)
    return bytes(buf)


def verify_local_socks5_auth(
    host: str,
    port: int,
    username: str,
    password: str,
    timeout: float = 1.0,
) -> bool:
    """Verify the managed local SOCKS5 listener is accepting connections and
    enforcing the expected RFC 1929 username/password credentials."""
    u_bytes = username.encode('utf-8')
    p_bytes = password.encode('utf-8')
    try:
        with socket.create_connection((host, int(port)), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b'\x05\x02\x00\x02')
            ver, method = _recv_exact_bytes(sock, 2)
            if ver != 0x05 or method != 0x02:
                return False
            auth_req = bytes([0x01, len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes
            sock.sendall(auth_req)
            auth_ver, status = _recv_exact_bytes(sock, 2)
            return auth_ver == 0x01 and status == 0x00
    except OSError:
        return False
    except EOFError:
        return False


def _redact_secrets(text: str, secret_values: Sequence[Optional[str]]) -> str:
    redacted = text
    for secret in secret_values:
        if secret and len(secret) >= 4:
            redacted = redacted.replace(secret, '[REDACTED]')
    return redacted


def _write_private_config(temp_dir: Path, filename: str, content: str) -> Path:
    if os.name == 'posix':
        try:
            os.chmod(temp_dir, 0o700)
        except OSError:
            pass
    cfg_path = temp_dir / filename
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    fd = os.open(str(cfg_path), flags, 0o600)
    try:
        if os.name == 'posix':
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(content)
            fh.flush()
    except BaseException:
        try:
            cfg_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return cfg_path


def _build_backend_command(
    backend: str,
    binary_path: str,
    cfg: Union[WireGuardConfig, AnyTlsConfig],
    temp_dir: Path,
    *,
    bind_host: str,
    bind_port: int,
    username: str,
    password: str,
) -> Tuple[List[str], Path]:
    if isinstance(cfg, AnyTlsConfig):
        if backend == 'sing-box':
            cfg_path = _write_private_config(
                temp_dir,
                'sing-box.json',
                render_singbox_anytls_config(
                    cfg, bind_host=bind_host, bind_port=bind_port, username=username, password=password
                ),
            )
            return [binary_path, 'run', '-c', str(cfg_path)], cfg_path
        if backend == 'mihomo':
            cfg_path = _write_private_config(
                temp_dir,
                'mihomo.yaml',
                render_mihomo_anytls_config(
                    cfg, bind_host=bind_host, bind_port=bind_port, username=username, password=password
                ),
            )
            return [binary_path, '-f', str(cfg_path), '-d', str(temp_dir)], cfg_path
        raise ValueError(f'AnyTLS requires sing-box or mihomo backend, got {backend!r}.')
    if backend == 'sing-box':
        cfg_path = _write_private_config(
            temp_dir,
            'sing-box.json',
            render_singbox_wireguard_config(
                cfg, bind_host=bind_host, bind_port=bind_port, username=username, password=password
            ),
        )
        return [binary_path, 'run', '-c', str(cfg_path)], cfg_path
    if backend == 'xray':
        cfg_path = _write_private_config(
            temp_dir,
            'xray.json',
            render_xray_wireguard_config(
                cfg, bind_host=bind_host, bind_port=bind_port, username=username, password=password
            ),
        )
        return [binary_path, 'run', '-config', str(cfg_path)], cfg_path
    if backend == 'mihomo':
        cfg_path = _write_private_config(
            temp_dir,
            'mihomo.yaml',
            render_mihomo_wireguard_config(
                cfg, bind_host=bind_host, bind_port=bind_port, username=username, password=password
            ),
        )
        return [binary_path, '-f', str(cfg_path), '-d', str(temp_dir)], cfg_path
    # wireproxy and wireproxy-awg / awgproxy
    cfg_path = _write_private_config(
        temp_dir,
        'wireproxy.conf',
        render_wireproxy_config(
            cfg, bind_host=bind_host, bind_port=bind_port, username=username, password=password
        ),
    )
    return [binary_path, '-c', str(cfg_path)], cfg_path


def _close_proc_pipes(proc: Any) -> None:
    for attr in ('stdout', 'stderr'):
        stream = getattr(proc, attr, None)
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _terminate_process(proc: Any, timeout: float = 3.0) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is not None:
            _close_proc_pipes(proc)
            return
    except Exception:
        pass
    try:
        proc.terminate()
    except OSError:
        pass
    try:
        proc.wait(timeout=timeout)
    except Exception:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=1.0)
        except Exception:
            pass
    finally:
        _close_proc_pipes(proc)


def _shred_file(path: Path) -> None:
    for attempt in range(4):
        try:
            if not path.is_file():
                return
            size = path.stat().st_size
            if size > 0:
                with open(path, 'r+b') as fh:
                    remaining = size
                    zeros = b'\x00' * min(remaining, 4096)
                    while remaining > 0:
                        chunk_len = min(remaining, len(zeros))
                        fh.write(zeros[:chunk_len])
                        remaining -= chunk_len
                    fh.flush()
                    os.fsync(fh.fileno())
            path.unlink(missing_ok=True)
            return
        except OSError:
            if attempt < 3:
                time.sleep(0.05)


def _shred_and_remove_dir(temp_dir: Optional[Path], cfg_path: Optional[Path]) -> None:
    if cfg_path is not None:
        _shred_file(cfg_path)
    if temp_dir is not None:
        for attempt in range(4):
            shutil.rmtree(temp_dir, ignore_errors=True)
            if not temp_dir.exists():
                return
            if attempt < 3:
                time.sleep(0.05)


def _start_drain_threads(
    proc: Any,
    tail_buf: List[str],
    tail_lock: threading.Lock,
) -> List[threading.Thread]:
    """Continuously drain stdout and stderr pipes so OS 64 KB buffers never
    fill and deadlock the tunnel process under sustained logging."""
    threads: List[threading.Thread] = []

    def _drain(stream: Any) -> None:
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    break
                text = chunk.decode('utf-8', errors='replace') if isinstance(chunk, bytes) else str(chunk)
                with tail_lock:
                    tail_buf.append(text)
                    joined = ''.join(tail_buf)
                    if len(joined) > 1200:
                        tail_buf[:] = [joined[-1200:]]
        except Exception:
            pass

    for attr in ('stdout', 'stderr'):
        stream = getattr(proc, attr, None)
        if stream is not None:
            t = threading.Thread(target=_drain, args=(stream,), daemon=True)
            t.start()
            threads.append(t)
    return threads


def is_active_tunnel_proxy(server: Optional[str]) -> bool:
    """Return True if ``server`` matches a currently running managed WireGuardTunnel."""
    if not server:
        return False
    clean = str(server).strip().lower()
    with _ACTIVE_TUNNELS_LOCK:
        for tunnel in _ACTIVE_TUNNELS:
            if tunnel.port is None:
                continue
            host_fmt = f'[{tunnel.host}]' if ':' in tunnel.host else tunnel.host
            if clean == f'socks5://{host_fmt}:{tunnel.port}':
                return True
    return False


class WireGuardTunnel:
    """Managed unprivileged userspace WireGuard / AmneziaWG -> localhost SOCKS5 bridge.

    Supports both sync (``with``) and async (``async with``) context managers.
    Exposes a private ``127.0.0.1:<port>`` SOCKS5 endpoint protected by random
    RFC 1929 credentials so zero admin rights or OS TUN interfaces are needed.
    """

    def __init__(
        self,
        config: Union[WireGuardConfig, AnyTlsConfig, str, Path, Mapping[str, Any]],
        *,
        backend: str = 'auto',
        binary_path: Optional[Union[str, Path]] = None,
        bind_host: str = '127.0.0.1',
        port: int = 0,
        username: Optional[str] = None,
        password: Optional[str] = None,
        healthcheck_timeout: float = 10.0,
        healthcheck_url: Optional[str] = None,
        _spawn_fn: Optional[Callable[[List[str], Path], Any]] = None,
        _healthcheck_fn: Optional[Callable[[str, int, str, str, float], bool]] = None,
    ) -> None:
        if is_anytls_proxy(config):
            parsed_anytls, _ = parse_anytls_config(config)  # type: ignore[arg-type]
            self.config: Union[WireGuardConfig, AnyTlsConfig] = parsed_anytls
        else:
            self.config = parse_wireguard_config(config)  # type: ignore[arg-type]
        self.requested_backend: str = str(backend or 'auto').strip().lower()
        if self.requested_backend not in TUNNEL_BACKENDS:
            raise ValueError(
                f"Unsupported tunnel backend {backend!r}; expected one of {', '.join(TUNNEL_BACKENDS)}."
            )
        self._explicit_binary_path = str(binary_path) if binary_path is not None else None
        self.host: str = _assert_loopback_host(bind_host)
        if not (isinstance(port, int) and not isinstance(port, bool) and 0 <= port <= 65535):
            raise ValueError(f'port must be an integer between 0 and 65535, got {port!r}.')
        self._requested_port: int = port
        self.port: Optional[int] = None
        self._username: str = _assert_no_newlines(username or f'cw_{secrets.token_hex(8)}', 'username')
        self._password: str = _assert_no_newlines(password or secrets.token_hex(24), 'password')
        if not (1 <= len(self._username.encode('utf-8')) <= 255) or not (
            1 <= len(self._password.encode('utf-8')) <= 255
        ):
            raise ValueError('SOCKS5 tunnel credentials must be 1 to 255 UTF-8 bytes (RFC 1929).')
        if healthcheck_timeout <= 0:
            raise ValueError(f'healthcheck_timeout must be positive, got {healthcheck_timeout!r}.')
        self.healthcheck_timeout: float = float(healthcheck_timeout)
        self.healthcheck_url: Optional[str] = healthcheck_url
        self._spawn_fn = _spawn_fn
        self._healthcheck_fn = _healthcheck_fn
        self._lock = threading.Lock()
        self._tail_lock = threading.Lock()
        self._output_tail: List[str] = []
        self._drain_threads: List[threading.Thread] = []
        self._proc: Any = None
        self._temp_dir: Optional[Path] = None
        self.config_path: Optional[Path] = None
        self.backend: Optional[str] = None

    @property
    def is_amneziawg(self) -> bool:
        return self.config.is_amneziawg

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    @property
    def pid(self) -> Optional[int]:
        with self._lock:
            if self._proc is None:
                return None
            return getattr(self._proc, 'pid', None)

    @property
    def proxy(self) -> Dict[str, str]:
        if self.port is None:
            raise TunnelError('WireGuardTunnel is not running; call start() first.')
        host_fmt = f'[{self.host}]' if ':' in self.host else self.host
        return {
            'server': f'socks5://{host_fmt}:{self.port}',
            'username': self._username,
            'password': self._password,
        }

    @property
    def proxy_url(self) -> str:
        p = self.proxy
        host_part = p['server'].split('://', 1)[1]
        return f'socks5://{p["username"]}:{p["password"]}@{host_part}'

    @property
    def redacted_proxy_url(self) -> str:
        if self.port is None:
            return 'socks5://[REDACTED]@<stopped>'
        host_fmt = f'[{self.host}]' if ':' in self.host else self.host
        return f'socks5://[REDACTED]@{host_fmt}:{self.port}'

    def _secret_values(self) -> List[Optional[str]]:
        if isinstance(self.config, AnyTlsConfig):
            return [self.config.password, self._password]
        secrets_out: List[Optional[str]] = [self.config.private_key, self._password]
        for peer in self.config.peers:
            if peer.preshared_key:
                secrets_out.append(peer.preshared_key)
        return secrets_out

    def _cleanup_unlocked(self) -> None:
        proc = self._proc
        temp_dir = self._temp_dir
        cfg_path = self.config_path
        self._proc = None
        self._temp_dir = None
        self.config_path = None
        self.port = None
        self._drain_threads = []
        _terminate_process(proc)
        _shred_and_remove_dir(temp_dir, cfg_path)
        with _ACTIVE_TUNNELS_LOCK:
            if self in _ACTIVE_TUNNELS:
                _ACTIVE_TUNNELS.remove(self)

    def start(self) -> 'WireGuardTunnel':
        """Spawn the userspace tunnel subprocess and wait until local SOCKS5
        auth healthcheck succeeds."""
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return self

            resolved_backend, exe_path = find_tunnel_binary(
                self.requested_backend,
                binary_path=self._explicit_binary_path,
                amneziawg=self.config.is_amneziawg,
                anytls=isinstance(self.config, AnyTlsConfig),
            )
            self.backend = resolved_backend
            port = self._requested_port or _allocate_loopback_port(self.host)
            temp_dir = Path(tempfile.mkdtemp(prefix='crimson-wg-'))
            self._temp_dir = temp_dir
            self.port = port

            try:
                cmd, cfg_path = _build_backend_command(
                    resolved_backend,
                    exe_path,
                    self.config,
                    temp_dir,
                    bind_host=self.host,
                    bind_port=port,
                    username=self._username,
                    password=self._password,
                )
                self.config_path = cfg_path

                if self._spawn_fn is not None:
                    proc = self._spawn_fn(cmd, cfg_path)
                else:
                    popen_kwargs: Dict[str, Any] = {
                        'stdin': subprocess.DEVNULL,
                        'stdout': subprocess.PIPE,
                        'stderr': subprocess.STDOUT,
                        'close_fds': os.name == 'posix',
                    }
                    if os.name == 'nt':
                        popen_kwargs['creationflags'] = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
                    proc = subprocess.Popen(cmd, **popen_kwargs)  # nosec
                self._proc = proc
                with self._tail_lock:
                    self._output_tail.clear()
                self._drain_threads = _start_drain_threads(proc, self._output_tail, self._tail_lock)
                with _ACTIVE_TUNNELS_LOCK:
                    if self not in _ACTIVE_TUNNELS:
                        _ACTIVE_TUNNELS.append(self)

                hc = self._healthcheck_fn or verify_local_socks5_auth
                deadline = time.monotonic() + self.healthcheck_timeout
                ready = False
                while time.monotonic() < deadline:
                    rc = proc.poll()
                    if rc is not None:
                        for t in self._drain_threads:
                            t.join(timeout=0.2)
                        with self._tail_lock:
                            stderr_tail = ''.join(self._output_tail)
                        safe_err = _redact_secrets(stderr_tail.strip()[-600:], self._secret_values())
                        detail = f': {safe_err}' if safe_err else ''
                        raise TunnelError(
                            f'Tunnel backend {resolved_backend!r} exited early with code {rc}{detail}'
                        )
                    remaining = max(0.05, min(0.5, deadline - time.monotonic()))
                    if hc(self.host, port, self._username, self._password, remaining):
                        ready = True
                        break
                    time.sleep(0.05)

                if not ready:
                    raise TunnelError(
                        f'Tunnel backend {resolved_backend!r} did not pass local SOCKS5 auth healthcheck '
                        f'within {self.healthcheck_timeout:.1f}s.'
                    )
                return self
            except BaseException:
                self._cleanup_unlocked()
                raise

    def stop(self) -> None:
        """Stop the tunnel process and remove its temporary config directory (idempotent)."""
        with self._lock:
            self._cleanup_unlocked()

    def close(self) -> None:
        self.stop()

    def __enter__(self) -> 'WireGuardTunnel':
        return self.start()

    def __exit__(self, *_exc: Any) -> None:
        self.stop()

    async def __aenter__(self) -> 'WireGuardTunnel':
        return self.start()

    async def __aexit__(self, *_exc: Any) -> None:
        self.stop()

    def __repr__(self) -> str:
        state = 'running' if self.is_running else 'stopped'
        return f'WireGuardTunnel(backend={self.backend or self.requested_backend!r}, state={state}, proxy={self.redacted_proxy_url!r})'


def _stop_all_active_tunnels() -> None:
    with _ACTIVE_TUNNELS_LOCK:
        active = list(_ACTIVE_TUNNELS)
    for tunnel in active:
        try:
            tunnel.stop()
        except Exception:
            pass


atexit.register(_stop_all_active_tunnels)


def register_tunnel_plan(proxy_server: str, tunnel: WireGuardTunnel) -> None:
    """Register a Crimson-owned :class:`WireGuardTunnel` keyed by its local
    ``socks5://127.0.0.1:<port>`` server URL so ``launch_options()`` stays pure."""
    evicted: Optional[WireGuardTunnel] = None
    with _TUNNEL_PLANS_LOCK:
        if len(_TUNNEL_PLANS) >= _MAX_TUNNEL_PLANS:
            oldest_key = next(iter(_TUNNEL_PLANS))
            evicted = _TUNNEL_PLANS.pop(oldest_key, None)
        _TUNNEL_PLANS[proxy_server] = tunnel
    if evicted is not None and evicted is not tunnel:
        evicted.stop()


def take_tunnel_plan(from_options: Optional[Mapping[str, Any]]) -> Optional[WireGuardTunnel]:
    """Pop and return the pending Crimson-owned tunnel associated with ``from_options``."""
    if not isinstance(from_options, Mapping):
        return None
    proxy = from_options.get('proxy')
    if not isinstance(proxy, Mapping):
        return None
    server = str(proxy.get('server') or '').strip()
    if not server:
        return None
    with _TUNNEL_PLANS_LOCK:
        return _TUNNEL_PLANS.pop(server, None)


def discard_tunnel_plan(tunnel: Optional[WireGuardTunnel]) -> None:
    """Stop a pending tunnel if browser/context launch failed before attaching close."""
    if tunnel is not None:
        tunnel.stop()


def stop_tunnel(target: Any) -> None:
    """Stop a tunnel previously attached to ``target`` via sync/async attach helpers."""
    tunnel = getattr(target, '_crimson_tunnel', None)
    if tunnel is not None:
        try:
            tunnel.stop()
        except Exception:
            pass


def sync_attach_tunnel(target: Any, tunnel: Optional[WireGuardTunnel], *, close_method: str = 'close') -> Any:
    """Bind ``tunnel.stop()`` to ``target.<close_method>()`` (idempotent)."""
    if tunnel is None:
        return target
    orig_close = getattr(target, close_method, None)
    if not callable(orig_close):
        return target

    def _wrapped_close(*args: Any, **kwargs: Any) -> Any:
        try:
            return orig_close(*args, **kwargs)
        finally:
            tunnel.stop()

    setattr(target, close_method, _wrapped_close)
    try:
        setattr(target, '_crimson_tunnel', tunnel)
    except Exception:
        pass
    return target


def async_attach_tunnel(target: Any, tunnel: Optional[WireGuardTunnel], *, close_method: str = 'close') -> Any:
    """Bind ``tunnel.stop()`` to async ``target.<close_method>()`` (idempotent)."""
    if tunnel is None:
        return target
    orig_close = getattr(target, close_method, None)
    if not callable(orig_close):
        return target

    async def _wrapped_close(*args: Any, **kwargs: Any) -> Any:
        try:
            return await orig_close(*args, **kwargs)
        finally:
            tunnel.stop()

    setattr(target, close_method, _wrapped_close)
    try:
        setattr(target, '_crimson_tunnel', tunnel)
    except Exception:
        pass
    return target


__all__ = [
    'TUNNEL_SCHEMES',
    'ANYTLS_SCHEMES',
    'MASQUE_SCHEMES',
    'SUPPORTED_PROXY_SCHEMES',
    'TUNNEL_BACKENDS',
    'AMNEZIAWG_INTERFACE_KEYS',
    'TunnelBackend',
    'TunnelError',
    'TunnelBinaryNotFoundError',
    'WireGuardConfigError',
    'WireGuardPeer',
    'WireGuardConfig',
    'AnyTlsConfig',
    'WireGuardTunnel',
    'is_anytls_proxy',
    'is_masque_proxy',
    'is_tunnel_proxy',
    'is_active_tunnel_proxy',
    'is_amneziawg_config',
    'split_endpoint_host_port',
    'parse_wireguard_config',
    'parse_anytls_config',
    'extract_tunnel_spec',
    'render_wireproxy_config',
    'render_singbox_wireguard_config',
    'render_singbox_anytls_config',
    'render_xray_wireguard_config',
    'render_mihomo_wireguard_config',
    'render_mihomo_anytls_config',
    'find_tunnel_binary',
    'verify_local_socks5_auth',
    'register_tunnel_plan',
    'take_tunnel_plan',
    'discard_tunnel_plan',
    'stop_tunnel',
    'sync_attach_tunnel',
    'async_attach_tunnel',
]
