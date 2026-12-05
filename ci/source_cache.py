"""Pre-synced Chromium source snapshot cache on GitHub Releases.

Eliminates the ~35-40 minute `gclient sync` on every GitHub Actions build stage
by packing a clean, unpatched post-sync `$CRIMSON_BUILD_DIR` (open-source
`depot_tools` + `chromium` at the tag pinned in `browser/upstream.sh`) into
split `<= 1900 MiB` `.tar.zst.partNN` archives with `SHA256SUMS` and metadata
JSON, published to a GitHub Release tagged `src-cache-<version>`.

CRITICAL LICENSING INVARIANT:
Microsoft Visual Studio / Windows SDK files (`vs_files`, `vs_files.ciopfs`,
`win_toolchain.json`) and Apple Xcode SDK files (`xcode_binaries`,
`MacOSX*.sdk`, `macsdk`) are NEVER included in any public snapshot. `pack`
enforces both a pre-pack directory audit (failing immediately if any SDK file
or symlink is present) and explicit tar `--exclude` patterns, archiving only
the `depot_tools` and `chromium` trees. On Windows restore, only the fast local
`build/vs_toolchain.py update --force` hook runs against the job's encrypted
`CRIMSON_WIN_TOOLCHAIN_ZIP`; on macOS restore, `build.sh` symlinks the job's
decrypted `CRIMSON_MAC_SDK_DIR`.

Any missing release, missing asset, checksum error, or extraction error falls
back cleanly to normal `ci.run_prepare` (`sync` + `patch`) — never fails a run.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from ._util import REPO_ROOT, read_upstream_sh, set_output
from . import targets as target_mod

SCHEMA_VERSION = 1
MAX_PART_BYTES = 1900 * 1024 * 1024  # 1900 MiB, safely under GitHub's 2 GiB release asset limit
DEFAULT_PART_MB = 1850
STREAM_CHUNK_BYTES = 4 * 1024 * 1024

# Tar exclude patterns applied unconditionally during pack.
# Both exact paths and wildcard patterns are listed so GNU and BSD tar both
# block every proprietary Windows/macOS SDK layout at any depth.
PROPRIETARY_EXCLUDES: Tuple[str, ...] = (
    # Microsoft Visual Studio & Windows SDK (FUSE mount + ciopfs backing store)
    "depot_tools/win_toolchain/vs_files",
    "depot_tools/win_toolchain/vs_files/*",
    "depot_tools/win_toolchain/vs_files.ciopfs",
    "depot_tools/win_toolchain/vs_files.ciopfs/*",
    "chromium/src/third_party/depot_tools/win_toolchain/vs_files",
    "chromium/src/third_party/depot_tools/win_toolchain/vs_files/*",
    "chromium/src/third_party/depot_tools/win_toolchain/vs_files.ciopfs",
    "chromium/src/third_party/depot_tools/win_toolchain/vs_files.ciopfs/*",
    "*/win_toolchain/vs_files",
    "*/win_toolchain/vs_files/*",
    "*/win_toolchain/vs_files.ciopfs",
    "*/win_toolchain/vs_files.ciopfs/*",
    "chromium/src/build/win_toolchain.json",
    "win_toolchain.json",
    # Apple Xcode / macOS SDK (hermetic layout, symlinks, and unpacked SDKs)
    "chromium/src/build/mac_files/xcode_binaries",
    "chromium/src/build/mac_files/xcode_binaries/*",
    "*/xcode_binaries",
    "*/xcode_binaries/*",
    "xcode_binaries",
    "*/MacOSX*.sdk",
    "*/MacOSX*.sdk/*",
    "MacOSX*.sdk",
    "macsdk",
    "macsdk/*",
    # Encrypted toolchain staging directories if ever placed under work
    "toolchain-enc",
    "toolchain-enc/*",
)

TRANSIENT_EXCLUDES: Tuple[str, ...] = (
    "chromium/src/out",
    "chromium/src/out/*",
    "tmp",
    "tmp/*",
    "chromium/src/.crimson-patched",
    "chromium/src/.crimson-patched-files",
    "chromium/src/.crimson-created-files",
)

PACK_EXCLUDES: Tuple[str, ...] = PROPRIETARY_EXCLUDES + TRANSIENT_EXCLUDES
PACK_TOP_DIRS: Tuple[str, ...] = ("depot_tools", "chromium")

REQUIRED_TREE_MARKERS: Tuple[str, ...] = (
    "depot_tools/python3_bin_reldir.txt",
    "chromium/.gclient",
    "chromium/src/DEPS",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_TOOLCHAIN_HASH_RE = re.compile(r"^TOOLCHAIN_HASH\s*=\s*['\"]([0-9a-fA-F]+)['\"]", re.M)


def release_tag(version: str) -> str:
    return f"src-cache-{version}"


def asset_prefix(version: str, target: str, arch: str) -> str:
    return f"crimson-src-{version}-{target}-{arch}"


def meta_asset_name(prefix: str) -> str:
    return f"{prefix}.meta.json"


def checksums_asset_name(prefix: str) -> str:
    return f"{prefix}.SHA256SUMS"


def part_asset_name(prefix: str, index: int) -> str:
    return f"{prefix}.tar.zst.part{index:02d}"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(STREAM_CHUNK_BYTES), b""):
            h.update(chunk)
    return h.hexdigest()


def is_forbidden_tar_member(member_path: str) -> bool:
    """Return True if a tar member path could belong to a proprietary Windows or macOS SDK."""
    norm = member_path.replace("\\", "/").lstrip("./").rstrip("/")
    if not norm:
        return False
    parts = norm.split("/")
    for i, part in enumerate(parts):
        if part in ("vs_files", "vs_files.ciopfs"):
            if i > 0 and parts[i - 1] == "win_toolchain":
                return True
        if part in ("xcode_binaries", "macsdk", "toolchain-enc", "win_toolchain.json"):
            return True
        if fnmatch.fnmatch(part, "MacOSX*.sdk"):
            return True
    if norm.endswith(".enc") and len(parts) <= 2:
        return True
    return False


def _path_has_content(path: Path) -> bool:
    """True if path is a symlink, file, or non-empty directory."""
    if path.is_symlink() or path.is_file():
        return True
    if path.is_dir():
        try:
            next(path.iterdir())
            return True
        except StopIteration:
            return False
    return False


def find_proprietary_sdk_paths(work: Path) -> List[str]:
    """Audit `$CRIMSON_BUILD_DIR` for any Microsoft VS/Windows SDK or Apple Xcode SDK files.

    Returns a sorted list of relative violating paths; empty means safe to pack.
    """
    violations: List[str] = []

    # Direct known locations (fast O(1) checks)
    direct_must_be_absent = (
        "depot_tools/win_toolchain/vs_files.ciopfs",
        "chromium/src/third_party/depot_tools/win_toolchain/vs_files.ciopfs",
        "chromium/src/build/win_toolchain.json",
        "chromium/src/build/mac_files/xcode_binaries",
        "macsdk",
        "toolchain-enc",
    )
    for rel in direct_must_be_absent:
        p = work / rel
        if p.exists() or p.is_symlink():
            violations.append(rel)

    # vs_files mountpoints: forbid if non-empty, file, or symlink
    for rel in (
        "depot_tools/win_toolchain/vs_files",
        "chromium/src/third_party/depot_tools/win_toolchain/vs_files",
    ):
        p = work / rel
        if _path_has_content(p):
            violations.append(rel)

    # Check mac_files for any unpacked MacOSX*.sdk or xcode* entries
    mac_files = work / "chromium" / "src" / "build" / "mac_files"
    if mac_files.is_dir():
        for child in mac_files.iterdir():
            if child.name == "xcode_binaries" or fnmatch.fnmatch(child.name, "MacOSX*.sdk"):
                rel = child.relative_to(work).as_posix()
                if rel not in violations:
                    violations.append(rel)

    # Check top-level work directory for any encrypted/raw toolchain archives
    if work.is_dir():
        for child in work.iterdir():
            if child.name.endswith(".enc") or fnmatch.fnmatch(child.name, "MacOSX*.sdk"):
                rel = child.relative_to(work).as_posix()
                if rel not in violations:
                    violations.append(rel)

    return sorted(set(violations))


def check_required_tree_markers(work: Path) -> List[str]:
    """Return missing required post-sync markers inside `work`."""
    missing: List[str] = []
    for rel in REQUIRED_TREE_MARKERS:
        if not (work / rel).is_file():
            missing.append(rel)
    return missing


def build_tar_pack_command(work: Path) -> List[str]:
    """Construct the GNU/BSD-compatible tar command for packing `depot_tools` and `chromium`."""
    cmd = ["tar", "-C", str(work)]
    for pat in PACK_EXCLUDES:
        cmd.append(f"--exclude={pat}")
    cmd.extend(["-cf", "-", *PACK_TOP_DIRS])
    return cmd


def write_split_stream(
    stream,
    out_dir: Path,
    prefix: str,
    part_max_bytes: int,
) -> List[Dict[str, object]]:
    """Read raw bytes from `stream` and write `<= part_max_bytes` part files with inline SHA-256."""
    if part_max_bytes <= 0 or part_max_bytes > MAX_PART_BYTES:
        raise ValueError(f"part_max_bytes must be in (0, {MAX_PART_BYTES}], got {part_max_bytes}")

    out_dir.mkdir(parents=True, exist_ok=True)
    parts: List[Dict[str, object]] = []
    index = 0
    fh = None
    hasher = None
    part_size = 0
    current_name = ""

    def _open_next() -> None:
        nonlocal fh, hasher, part_size, current_name, index
        current_name = part_asset_name(prefix, index)
        fh = (out_dir / current_name).open("wb")
        hasher = hashlib.sha256()
        part_size = 0
        index += 1

    def _close_current() -> None:
        nonlocal fh, hasher, part_size
        if fh is not None:
            fh.close()
            parts.append(
                {
                    "name": current_name,
                    "size": part_size,
                    "sha256": hasher.hexdigest(),
                }
            )
            fh = None
            hasher = None
            part_size = 0

    try:
        while True:
            chunk = stream.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            view = memoryview(chunk)
            offset = 0
            while offset < len(view):
                if fh is None:
                    _open_next()
                remaining = part_max_bytes - part_size
                piece = view[offset : offset + remaining]
                fh.write(piece)
                hasher.update(piece)
                part_size += len(piece)
                offset += len(piece)
                if part_size >= part_max_bytes:
                    _close_current()
        _close_current()
    except BaseException:
        if fh is not None:
            fh.close()
        for p in parts:
            (out_dir / str(p["name"])).unlink(missing_ok=True)
        if current_name:
            (out_dir / current_name).unlink(missing_ok=True)
        raise

    if not parts:
        raise RuntimeError("packed source archive stream produced 0 bytes")
    return parts


def format_sha256sums(parts: Sequence[Dict[str, object]]) -> str:
    return "".join(f"{p['sha256']}  {p['name']}\n" for p in parts)


def parse_sha256sums(text: str) -> Dict[str, str]:
    """Parse standard `sha256sum` text into `{filename: sha256_hex}`."""
    result: Dict[str, str] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        fields = line.split(None, 1)
        if len(fields) != 2:
            raise ValueError(f"SHA256SUMS line {lineno}: malformed entry")
        digest = fields[0].lower()
        name = fields[1].lstrip("*").strip()
        if not _HEX64_RE.fullmatch(digest):
            raise ValueError(f"SHA256SUMS line {lineno}: invalid sha256 digest {digest!r}")
        if not name or "/" in name or "\\" in name or ".." in name:
            raise ValueError(f"SHA256SUMS line {lineno}: unsafe filename {name!r}")
        if name in result:
            raise ValueError(f"SHA256SUMS line {lineno}: duplicate filename {name!r}")
        result[name] = digest
    return result


def validate_snapshot_metadata(
    meta: object,
    sums: Dict[str, str],
    *,
    version: str,
    target: str,
    arch: str,
    release_assets: Optional[Dict[str, Dict[str, object]]] = None,
) -> List[Dict[str, object]]:
    """Cross-check metadata JSON, SHA256SUMS, and (optionally) GitHub release assets."""
    if not isinstance(meta, dict):
        raise ValueError("metadata JSON is not an object")
    if meta.get("schema") != SCHEMA_VERSION:
        raise ValueError(f"unsupported metadata schema {meta.get('schema')!r}")
    if meta.get("version") != version or meta.get("target") != target or meta.get("arch") != arch:
        raise ValueError(
            f"metadata mismatch (got {meta.get('version')}/{meta.get('target')}/{meta.get('arch')}, "
            f"expected {version}/{target}/{arch})"
        )

    prefix = asset_prefix(version, target, arch)
    part_re = re.compile(rf"^{re.escape(prefix)}\.tar\.zst\.part\d{{2,}}$")
    raw_parts = meta.get("parts")
    if not isinstance(raw_parts, list) or not raw_parts:
        raise ValueError("metadata has no parts")

    validated: List[Dict[str, object]] = []
    seen_names = set()
    for item in raw_parts:
        if not isinstance(item, dict):
            raise ValueError("metadata part entry is not an object")
        name = str(item.get("name", ""))
        size = item.get("size")
        digest = str(item.get("sha256", "")).lower()
        if not part_re.fullmatch(name):
            raise ValueError(f"invalid part filename {name!r}")
        if name in seen_names:
            raise ValueError(f"duplicate part filename {name!r}")
        seen_names.add(name)
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0 or size > MAX_PART_BYTES:
            raise ValueError(f"invalid part size for {name}: {size!r}")
        if not _HEX64_RE.fullmatch(digest):
            raise ValueError(f"invalid sha256 in metadata for {name}")
        if sums.get(name) != digest:
            raise ValueError(f"SHA256SUMS mismatch for {name}")
        if release_assets is not None:
            asset = release_assets.get(name)
            if asset is None:
                raise ValueError(f"release missing asset {name}")
            asset_size = int(asset.get("size", -1))
            if asset_size != size:
                raise ValueError(f"release asset {name} size {asset_size} != metadata {size}")
        validated.append({"name": name, "size": size, "sha256": digest})

    if set(sums.keys()) != seen_names:
        extra = sorted(set(sums.keys()) - seen_names)
        raise ValueError(f"SHA256SUMS contains unexpected entries: {extra}")

    return validated


def _zstd_pack_cmd(zstd_level: int) -> List[str]:
    if shutil.which("zstd") is None:
        raise RuntimeError("zstd is not installed on PATH")
    return ["zstd", "-T0", f"-{zstd_level}", "-c"]


def _zstd_unpack_cmd() -> List[str]:
    if shutil.which("zstd") is None:
        raise RuntimeError("zstd is not installed on PATH")
    return ["zstd", "-dc"]


def pack_source_snapshot(
    work: Path,
    out_dir: Path,
    target: str,
    arch: str,
    *,
    version: Optional[str] = None,
    part_mb: int = DEFAULT_PART_MB,
    zstd_level: int = 3,
) -> Dict[str, object]:
    """Pack a clean, unpatched `$CRIMSON_BUILD_DIR` into split `.tar.zst.partNN` files."""
    target_mod.get(target, arch)
    ver = version or read_upstream_sh()["version"]

    missing = check_required_tree_markers(work)
    if missing:
        raise RuntimeError(f"source tree at {work} is incomplete; missing: {', '.join(missing)}")

    if (work / "chromium" / "src" / ".crimson-patched").exists():
        raise RuntimeError(
            f"refusing to pack patched tree ({work / 'chromium/src/.crimson-patched'} exists); "
            "source snapshots must be clean unpatched post-sync checkouts"
        )

    violations = find_proprietary_sdk_paths(work)
    if violations:
        raise RuntimeError(
            "REFUSING TO PACK: proprietary Windows/macOS SDK paths detected inside work dir: "
            + ", ".join(violations)
        )

    part_max_bytes = part_mb * 1024 * 1024
    if part_max_bytes <= 0 or part_max_bytes > MAX_PART_BYTES:
        raise ValueError(f"part_mb={part_mb} exceeds max {MAX_PART_BYTES // (1024 * 1024)} MiB")
    if not (1 <= zstd_level <= 19):
        raise ValueError(f"zstd_level must be 1..19, got {zstd_level}")

    prefix = asset_prefix(ver, target, arch)
    tar_cmd = build_tar_pack_command(work)
    zstd_cmd = _zstd_pack_cmd(zstd_level)

    print(f"[source-cache] packing {prefix} (part_mb={part_mb}, zstd=-{zstd_level})", flush=True)
    with tempfile.TemporaryFile() as tar_err_fh, tempfile.TemporaryFile() as zstd_err_fh:
        tar_proc = subprocess.Popen(tar_cmd, stdout=subprocess.PIPE, stderr=tar_err_fh)
        assert tar_proc.stdout is not None
        zstd_proc = subprocess.Popen(
            zstd_cmd,
            stdin=tar_proc.stdout,
            stdout=subprocess.PIPE,
            stderr=zstd_err_fh,
        )
        tar_proc.stdout.close()
        assert zstd_proc.stdout is not None

        try:
            parts = write_split_stream(zstd_proc.stdout, out_dir, prefix, part_max_bytes)
        finally:
            zstd_proc.stdout.close()

        zstd_rc = zstd_proc.wait()
        tar_rc = tar_proc.wait()
        if tar_rc != 0 or zstd_rc != 0:
            tar_err_fh.seek(0)
            zstd_err_fh.seek(0)
            tar_err = tar_err_fh.read().decode("utf-8", "replace")[-8192:]
            zstd_err = zstd_err_fh.read().decode("utf-8", "replace")[-8192:]
            for p in parts:
                (out_dir / str(p["name"])).unlink(missing_ok=True)
            raise RuntimeError(
                f"pack pipeline failed (tar={tar_rc}, zstd={zstd_rc}):\n"
                f"tar stderr: {tar_err.strip()}\nzstd stderr: {zstd_err.strip()}"
            )

    total_bytes = sum(int(p["size"]) for p in parts)
    meta: Dict[str, object] = {
        "schema": SCHEMA_VERSION,
        "version": ver,
        "target": target,
        "arch": arch,
        "tag": release_tag(ver),
        "prefix": prefix,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "part_max_bytes": part_max_bytes,
        "total_bytes": total_bytes,
        "parts": parts,
        "excludes": list(PACK_EXCLUDES),
    }
    (out_dir / checksums_asset_name(prefix)).write_text(format_sha256sums(parts), encoding="utf-8")
    (out_dir / meta_asset_name(prefix)).write_text(
        json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        f"[source-cache] packed {len(parts)} part(s), {total_bytes / (1024 * 1024):.1f} MiB total -> {out_dir}",
        flush=True,
    )
    return meta


def verify_local_snapshot(
    snapshot_dir: Path,
    target: str,
    arch: str,
    *,
    version: Optional[str] = None,
) -> Dict[str, object]:
    """Verify metadata, SHA256SUMS, and every part file on disk."""
    ver = version or read_upstream_sh()["version"]
    prefix = asset_prefix(ver, target, arch)
    meta_path = snapshot_dir / meta_asset_name(prefix)
    sums_path = snapshot_dir / checksums_asset_name(prefix)
    if not meta_path.is_file() or not sums_path.is_file():
        raise FileNotFoundError(f"missing {meta_path.name} or {sums_path.name} in {snapshot_dir}")

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    sums = parse_sha256sums(sums_path.read_text(encoding="utf-8"))
    parts = validate_snapshot_metadata(meta, sums, version=ver, target=target, arch=arch)

    for p in parts:
        part_path = snapshot_dir / str(p["name"])
        if not part_path.is_file():
            raise FileNotFoundError(f"missing part {part_path.name}")
        actual_size = part_path.stat().st_size
        if actual_size != int(p["size"]):
            raise ValueError(f"{part_path.name}: size {actual_size} != expected {p['size']}")
        actual_sha = _sha256_file(part_path)
        if actual_sha != str(p["sha256"]):
            raise ValueError(f"{part_path.name}: sha256 {actual_sha} != expected {p['sha256']}")

    return meta


def _origin_of(url: str) -> Tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    return (scheme, host, port)


class _CrossHostStripAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip Authorization and Accept on cross-origin 3xx redirects.

    GitHub Release asset API endpoints redirect from `api.github.com` to
    `objects.githubusercontent.com` (Azure Blob SAS URLs). Stdlib urllib
    forwards `Authorization` across hosts, which both leaks the bearer token
    and causes Azure Blob Storage to reject the request with HTTP 400.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        if _origin_of(req.full_url) != _origin_of(new_req.full_url):
            for hdr_map in (new_req.headers, new_req.unredirected_hdrs):
                for key in list(hdr_map.keys()):
                    if key.lower() in ("authorization", "accept"):
                        del hdr_map[key]
        return new_req


def _safe_urlopen(req: urllib.request.Request, *, timeout: int = 30):
    opener = urllib.request.build_opener(_CrossHostStripAuthRedirectHandler())
    return opener.open(req, timeout=timeout)


def _github_headers(token: str, accept: str = "application/vnd.github+json") -> Dict[str, str]:
    headers = {"Accept": accept, "User-Agent": "crimson-source-cache"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def fetch_release_by_tag(repo: str, tag: str, token: str = "") -> Optional[Dict[str, object]]:
    """Fetch GitHub release metadata by tag; returns None on 404 or network error."""
    url = f"https://api.github.com/repos/{repo}/releases/tags/{tag}"
    req = urllib.request.Request(url, headers=_github_headers(token))
    try:
        with _safe_urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data if isinstance(data, dict) else None
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            print(f"[source-cache] release {tag} not found; falling back to full sync", flush=True)
        else:
            print(f"[source-cache] release lookup failed (HTTP {exc.code}); falling back to full sync", flush=True)
        return None
    except Exception as exc:
        print(f"[source-cache] release lookup failed ({exc}); falling back to full sync", flush=True)
        return None


def _download_asset_to_file(asset: Dict[str, object], dest: Path, token: str = "") -> None:
    """Download a GitHub release asset using curl (supports both public and private repos)."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "curl",
        "-fsSL",
        "--retry",
        "3",
        "--retry-delay",
        "5",
        "-H",
        "User-Agent: crimson-source-cache",
    ]
    if token and asset.get("url"):
        url = str(asset["url"])
        cmd.extend(["-H", f"Authorization: Bearer {token}", "-H", "Accept: application/octet-stream"])
    else:
        url = str(asset["browser_download_url"])
    cmd.extend(["-o", str(dest), url])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not dest.is_file():
        dest.unlink(missing_ok=True)
        raise RuntimeError(f"download failed for {asset.get('name')}: {proc.stderr.strip()}")


def _download_asset_text(asset: Dict[str, object], token: str = "") -> str:
    """Fetch a small text/JSON release asset in memory, stripping auth on cross-host redirects."""
    if token and asset.get("url"):
        url = str(asset["url"])
        headers = _github_headers(token, accept="application/octet-stream")
    else:
        url = str(asset["browser_download_url"])
        headers = {"User-Agent": "crimson-source-cache"}
    req = urllib.request.Request(url, headers=headers)
    with _safe_urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8")


def remote_snapshot_ready(
    repo: str,
    target: str,
    arch: str,
    *,
    version: Optional[str] = None,
    token: str = "",
) -> bool:
    """Return True if a complete, metadata-consistent snapshot already exists on `src-cache-<version>`."""
    ver = version or read_upstream_sh()["version"]
    tag = release_tag(ver)
    release = fetch_release_by_tag(repo, tag, token=token)
    if release is None:
        return False
    assets = {str(a.get("name", "")): a for a in release.get("assets", []) if isinstance(a, dict)}
    prefix = asset_prefix(ver, target, arch)
    meta_asset = assets.get(meta_asset_name(prefix))
    sums_asset = assets.get(checksums_asset_name(prefix))
    if not meta_asset or not sums_asset:
        return False
    try:
        meta = json.loads(_download_asset_text(meta_asset, token=token))
        sums = parse_sha256sums(_download_asset_text(sums_asset, token=token))
        validate_snapshot_metadata(meta, sums, version=ver, target=target, arch=arch, release_assets=assets)
        return True
    except Exception as exc:
        print(f"[source-cache] remote snapshot invalid ({exc})", flush=True)
        return False


def extract_verified_parts(
    part_paths: Sequence[Path],
    work: Path,
    *,
    delete_parts_as_streamed: bool = True,
) -> None:
    """Stream verified `.tar.zst.partNN` files into `zstd -dc | tar -C <work> -xf -`.

    Deleting each part immediately after feeding it into the pipe reduces peak
    disk usage on hosted runners where disk space is tight.
    """
    zstd_cmd = _zstd_unpack_cmd()
    work.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryFile() as zstd_err_fh, tempfile.TemporaryFile() as tar_err_fh:
        zstd_proc = subprocess.Popen(
            zstd_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=zstd_err_fh,
        )
        assert zstd_proc.stdin is not None and zstd_proc.stdout is not None
        tar_proc = subprocess.Popen(
            ["tar", "-C", str(work), "-xf", "-"],
            stdin=zstd_proc.stdout,
            stderr=tar_err_fh,
        )
        zstd_proc.stdout.close()

        stream_err: Optional[Exception] = None
        try:
            for part in part_paths:
                with part.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(STREAM_CHUNK_BYTES), b""):
                        zstd_proc.stdin.write(chunk)
                zstd_proc.stdin.flush()
                if delete_parts_as_streamed:
                    part.unlink(missing_ok=True)
        except Exception as exc:
            stream_err = exc
        finally:
            try:
                zstd_proc.stdin.close()
            except Exception:
                pass

        zstd_rc = zstd_proc.wait()
        tar_rc = tar_proc.wait()

        if stream_err is not None or zstd_rc != 0 or tar_rc != 0:
            zstd_err_fh.seek(0)
            tar_err_fh.seek(0)
            zstd_err = zstd_err_fh.read().decode("utf-8", "replace")[-8192:]
            tar_err = tar_err_fh.read().decode("utf-8", "replace")[-8192:]
            raise RuntimeError(
                f"extract failed (stream={stream_err}, zstd={zstd_rc}, tar={tar_rc}):\n"
                f"zstd stderr: {zstd_err.strip()}\ntar stderr: {tar_err.strip()}"
            )


def parse_vs_toolchain_hash(vs_toolchain_py: Path) -> str:
    """Read `TOOLCHAIN_HASH = '...'` from Chromium's `build/vs_toolchain.py`."""
    text = vs_toolchain_py.read_text(encoding="utf-8", errors="replace")
    match = _TOOLCHAIN_HASH_RE.search(text)
    if not match:
        raise ValueError(f"TOOLCHAIN_HASH not found in {vs_toolchain_py}")
    return match.group(1)


def setup_win_toolchain(work: Path, win_toolchain_zip: Path) -> Path:
    """Unpack the job's local Windows VS/SDK zip via Chromium's vs_toolchain hook.

    Runs only `build/vs_toolchain.py update --force` (mounting ciopfs and
    extracting the local zip) — never triggers a 350-repo `gclient sync`.
    """
    if not win_toolchain_zip.is_file():
        raise FileNotFoundError(f"Windows toolchain zip not found: {win_toolchain_zip}")

    src = work / "chromium" / "src"
    vs_py = src / "build" / "vs_toolchain.py"
    if not vs_py.is_file():
        raise FileNotFoundError(f"missing {vs_py}")

    pin = parse_vs_toolchain_hash(vs_py)
    zip_hash = win_toolchain_zip.name[:-4] if win_toolchain_zip.name.endswith(".zip") else win_toolchain_zip.stem

    env = dict(os.environ)
    depot_tools = work / "depot_tools"
    env["PATH"] = f"{depot_tools}{os.pathsep}{env.get('PATH', '')}"
    env["DEPOT_TOOLS_UPDATE"] = "0"
    env["DEPOT_TOOLS_WIN_TOOLCHAIN"] = "1"
    env["DEPOT_TOOLS_WIN_TOOLCHAIN_BASE_URL"] = str(win_toolchain_zip.parent.resolve())
    env[f"GYP_MSVS_HASH_{pin}"] = zip_hash

    print(
        f"[source-cache] unpacking Windows toolchain ({zip_hash} -> pin {pin}) via vs_toolchain.py",
        flush=True,
    )
    proc = subprocess.run(
        [sys.executable, str(vs_py), "update", "--force"],
        cwd=src,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"vs_toolchain.py update --force exited {proc.returncode}")

    tc_json = src / "build" / "win_toolchain.json"
    if not tc_json.is_file():
        raise RuntimeError(f"vs_toolchain.py did not create {tc_json}")
    return tc_json


def _cleanup_partial_work(work: Path) -> None:
    if shutil.which("fusermount"):
        for rel in (
            "depot_tools/win_toolchain/vs_files",
            "chromium/src/third_party/depot_tools/win_toolchain/vs_files",
        ):
            mp = work / rel
            if mp.is_dir():
                subprocess.run(["fusermount", "-u", str(mp)], capture_output=True, check=False)
    for d in PACK_TOP_DIRS:
        shutil.rmtree(work / d, ignore_errors=True)


def restore_source_snapshot(
    work: Path,
    target: str,
    arch: str,
    *,
    repo: str,
    token: str = "",
    version: Optional[str] = None,
    cache_dir: Optional[Path] = None,
    workers: int = 4,
    win_toolchain_zip: Optional[Path] = None,
) -> bool:
    """Download, verify, and extract a pre-synced source snapshot into `work`.

    Returns True on full verified restore (including Windows SDK local unpack
    when `target == "windows"`). Returns False on any missing snapshot,
    checksum error, or extraction failure so the caller falls back cleanly to
    normal `gclient sync`.
    """
    target_mod.get(target, arch)
    ver = version or read_upstream_sh()["version"]
    tag = release_tag(ver)
    prefix = asset_prefix(ver, target, arch)

    if not repo:
        print("[source-cache] GITHUB_REPOSITORY unset; falling back to full sync", flush=True)
        return False

    release = fetch_release_by_tag(repo, tag, token=token)
    if release is None:
        return False

    assets = {str(a.get("name", "")): a for a in release.get("assets", []) if isinstance(a, dict)}
    meta_asset = assets.get(meta_asset_name(prefix))
    sums_asset = assets.get(checksums_asset_name(prefix))
    if not meta_asset or not sums_asset:
        print(
            f"[source-cache] release {tag} has no snapshot for {target}-{arch}; falling back to full sync",
            flush=True,
        )
        return False

    try:
        meta = json.loads(_download_asset_text(meta_asset, token=token))
        sums = parse_sha256sums(_download_asset_text(sums_asset, token=token))
        parts = validate_snapshot_metadata(meta, sums, version=ver, target=target, arch=arch, release_assets=assets)
    except Exception as exc:
        print(f"[source-cache] snapshot metadata/checksum manifest invalid ({exc}); falling back to full sync", flush=True)
        return False

    total_mib = sum(int(p["size"]) for p in parts) / (1024 * 1024)
    print(
        f"[source-cache] restoring {prefix} from {tag} ({len(parts)} part(s), {total_mib:.1f} MiB)",
        flush=True,
    )

    tmp_owned = cache_dir is None
    dl_dir = cache_dir if cache_dir is not None else Path(tempfile.mkdtemp(prefix="crimson-src-cache-"))
    dl_dir.mkdir(parents=True, exist_ok=True)
    part_paths: List[Path] = []
    try:
        def _fetch_and_verify(part_info: Dict[str, object]) -> Path:
            name = str(part_info["name"])
            expected_size = int(part_info["size"])
            expected_sha = str(part_info["sha256"])
            dest = dl_dir / name
            _download_asset_to_file(assets[name], dest, token=token)
            actual_size = dest.stat().st_size
            if actual_size != expected_size:
                dest.unlink(missing_ok=True)
                raise ValueError(f"{name}: size {actual_size} != expected {expected_size}")
            actual_sha = _sha256_file(dest)
            if actual_sha != expected_sha:
                dest.unlink(missing_ok=True)
                raise ValueError(f"{name}: sha256 {actual_sha} != expected {expected_sha}")
            return dest

        max_workers = max(1, min(workers, len(parts)))
        verified: Dict[str, Path] = {}
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(_fetch_and_verify, p): str(p["name"]) for p in parts}
            for fut in as_completed(futures):
                name = futures[fut]
                verified[name] = fut.result()

        part_paths = [verified[str(p["name"])] for p in parts]
        print(f"[source-cache] all {len(part_paths)} part(s) verified (SHA-256 OK); extracting...", flush=True)

        _cleanup_partial_work(work)
        extract_verified_parts(part_paths, work, delete_parts_as_streamed=True)

        missing = check_required_tree_markers(work)
        if missing:
            raise RuntimeError(f"extracted snapshot missing markers: {', '.join(missing)}")

        if target == "windows":
            tc_zip = win_toolchain_zip
            if tc_zip is None:
                raw_env = os.environ.get("CRIMSON_WIN_TOOLCHAIN_ZIP", "").strip()
                if raw_env:
                    tc_zip = Path(raw_env)
            if tc_zip is None:
                raise RuntimeError("CRIMSON_WIN_TOOLCHAIN_ZIP is not set for Windows restore")
            setup_win_toolchain(work, tc_zip)

        print(f"[source-cache] restored clean Chromium {ver} ({target}-{arch}) into {work}", flush=True)
        return True
    except Exception as exc:
        print(f"[source-cache] restore failed ({exc}); cleaning up and falling back to full sync", flush=True)
        _cleanup_partial_work(work)
        return False
    finally:
        if tmp_owned:
            shutil.rmtree(dl_dir, ignore_errors=True)
        else:
            for p in parts:
                (dl_dir / str(p["name"])).unlink(missing_ok=True)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pack = sub.add_parser("pack", help="Pack a clean post-sync $CRIMSON_BUILD_DIR into split .tar.zst parts")
    p_pack.add_argument("--work", required=True, type=Path)
    p_pack.add_argument("--out-dir", required=True, type=Path)
    p_pack.add_argument("--target", required=True)
    p_pack.add_argument("--arch", required=True)
    p_pack.add_argument("--version", default="")
    p_pack.add_argument("--part-mb", type=int, default=DEFAULT_PART_MB)
    p_pack.add_argument("--zstd-level", type=int, default=3)

    p_verify = sub.add_parser("verify", help="Verify local snapshot metadata, SHA256SUMS, and parts")
    p_verify.add_argument("--dir", required=True, type=Path)
    p_verify.add_argument("--target", required=True)
    p_verify.add_argument("--arch", required=True)
    p_verify.add_argument("--version", default="")

    p_check = sub.add_parser("check-remote", help="Check whether src-cache-<version> already has this target")
    p_check.add_argument("--target", required=True)
    p_check.add_argument("--arch", required=True)
    p_check.add_argument("--version", default="")

    p_restore = sub.add_parser("restore", help="Download, verify, and extract a source snapshot (falls back on miss)")
    p_restore.add_argument("--work", required=True, type=Path)
    p_restore.add_argument("--target", required=True)
    p_restore.add_argument("--arch", required=True)
    p_restore.add_argument("--version", default="")
    p_restore.add_argument("--cache-dir", type=Path, default=None)
    p_restore.add_argument("--workers", type=int, default=4)
    p_restore.add_argument("--win-toolchain-zip", type=Path, default=None)

    args = parser.parse_args(argv)
    ver = getattr(args, "version", "") or None

    if args.cmd == "pack":
        pack_source_snapshot(
            args.work,
            args.out_dir,
            args.target,
            args.arch,
            version=ver,
            part_mb=args.part_mb,
            zstd_level=args.zstd_level,
        )
        return 0

    if args.cmd == "verify":
        verify_local_snapshot(args.dir, args.target, args.arch, version=ver)
        print("[source-cache] local snapshot verified OK", flush=True)
        return 0

    if args.cmd == "check-remote":
        repo = os.environ.get("GITHUB_REPOSITORY", "")
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
        exists = bool(repo) and remote_snapshot_ready(repo, args.target, args.arch, version=ver, token=token)
        set_output("exists", "true" if exists else "false")
        print(f"exists={'true' if exists else 'false'}", flush=True)
        return 0

    if args.cmd == "restore":
        repo = os.environ.get("GITHUB_REPOSITORY", "")
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
        ok = restore_source_snapshot(
            args.work,
            args.target,
            args.arch,
            repo=repo,
            token=token,
            version=ver,
            cache_dir=args.cache_dir,
            workers=args.workers,
            win_toolchain_zip=args.win_toolchain_zip,
        )
        set_output("restored", "true" if ok else "false")
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
