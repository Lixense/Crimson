"""Warm out/ cache for GitHub Actions hosted builds.

A finished build already packs out/ into out.tar.zst (~2.5 GB) between stages.
This module reuses the latest finished out-<target>-<arch> (or
out-fast-<target>-<arch> when CRIMSON_FAST_LINK=1 / --fast-link) artifact on
Stage 1: it records a SHA-256 manifest of every patched, added, and branded
file plus gn_args_sha256 inside out/.crimson-warm-manifest.json, restores the
newest matching artifact for the same Chromium version and GN configuration,
and touches ONLY the files whose content changed so ninja recompiles only what
changed (~20-30 min instead of ~9 hours).

Any missing artifact, version/GN mismatch, or network error falls back cleanly
to a cold build — never fails a run.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from ._util import REPO_ROOT, read_upstream_sh

MANIFEST_REL = Path("out") / ".crimson-warm-manifest.json"
_DIFF_RE = re.compile(r"^diff --git a/(\S+)", re.M)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _resolve_fast_link(fast_link: Optional[bool] = None) -> bool:
    if fast_link is not None:
        return bool(fast_link)
    return os.environ.get("CRIMSON_FAST_LINK") == "1"


def artifact_name(target: str, arch: str, *, fast_link: Optional[bool] = None) -> str:
    """Return the GitHub Actions artifact name for this target/arch/link mode.

    Dev fast-link caches (use_thin_lto=false) use `out-fast-<target>-<arch>`
    so they never clobber or mix with official ThinLTO `out-<target>-<arch>`
    artifacts.
    """
    prefix = "out-fast" if _resolve_fast_link(fast_link) else "out"
    return f"{prefix}-{target}-{arch}"


def tracked_chromium_paths(src: Path, repo_root: Path = REPO_ROOT) -> Set[str]:
    """Every Chromium-relative path modified by patches, additions, or branding."""
    paths: Set[str] = set()

    patched_list = src / ".crimson-patched-files"
    if patched_list.is_file():
        for line in patched_list.read_text(encoding="utf-8", errors="replace").splitlines():
            p = line.strip()
            if p:
                paths.add(p)
    else:
        patches_dir = repo_root / "browser" / "patches"
        series = patches_dir / "series"
        if series.is_file():
            for line in series.read_text(encoding="utf-8").splitlines():
                name = line.strip()
                if not name or name.startswith("#"):
                    continue
                pf = patches_dir / name
                if pf.is_file():
                    paths.update(_DIFF_RE.findall(pf.read_text(encoding="utf-8", errors="replace")))

    additions = repo_root / "browser" / "additions"
    mapping = [
        ("crimsoncfg/crimson_config.h", "base/crimson_config.h"),
        ("crimsoncfg/crimson_config.cc", "base/crimson_config.cc"),
        ("crimsoncfg/crimson_license.h", "base/crimson_license.h"),
        ("crimsoncfg/crimson_license.cc", "base/crimson_license.cc"),
        ("crimsonucrt/crimson_ucrt_math.h", "base/crimson/crimson_ucrt_math.h"),
        ("crimsonucrt/crimson_ucrt_atan2_tables.h", "base/crimson/crimson_ucrt_atan2_tables.h"),
        ("crimsonucrt/crimson_ucrt_pow_tables.h", "base/crimson/crimson_ucrt_pow_tables.h"),
        ("crimsonp2p/crimson_proxied_p2p.h", "services/network/p2p/crimson_proxied_p2p.h"),
        ("crimsonp2p/crimson_proxied_p2p.cc", "services/network/p2p/crimson_proxied_p2p.cc"),
    ]
    for src_rel, dst_rel in mapping:
        if (additions / src_rel).is_file():
            paths.add(dst_rel)
    for lib in ("skia", "opus"):
        lib_dir = additions / f"crimson{lib}"
        if lib_dir.is_dir():
            for f in lib_dir.rglob("*"):
                if f.is_file():
                    rel = f.relative_to(lib_dir).as_posix()
                    paths.add(f"third_party/{lib}/{rel}")

    branding = repo_root / "browser" / "branding"
    if branding.is_dir():
        for f in branding.rglob("*"):
            if f.is_file() and f.name != "README.md":
                rel = f.relative_to(branding).as_posix()
                paths.add(f"chrome/app/theme/{rel}")

    return paths


def compute_gn_args_sha256(
    target: str,
    arch: str,
    repo_root: Path = REPO_ROOT,
    *,
    fast_link: Optional[bool] = None,
) -> str:
    """Hash the exact GN args output for (target, arch, fast_link)."""
    gn_script = repo_root / "browser" / "scripts" / "gn-args.sh"
    if not gn_script.is_file():
        return ""
    env = dict(os.environ)
    env["CRIMSON_FAST_LINK"] = "1" if _resolve_fast_link(fast_link) else "0"
    # Licensing args only change //base defines (0058), not global compiler
    # flags — strip CRIMSON_LICENSE_PUBKEY here so toggling or rotating the
    # Ed25519 key reuses the warm out/ cache (~15-25 min) instead of cold-rebuilding.
    env.pop("CRIMSON_LICENSE_PUBKEY", None)
    proc = subprocess.run(
        ["bash", str(gn_script), target, arch],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return ""
    return hashlib.sha256(proc.stdout.encode("utf-8")).hexdigest()


def compute_manifest(
    src: Path,
    target: str,
    arch: str,
    repo_root: Path = REPO_ROOT,
    *,
    fast_link: Optional[bool] = None,
) -> Dict[str, object]:
    is_fast = _resolve_fast_link(fast_link)
    up = read_upstream_sh()
    files: Dict[str, str] = {}
    for rel in sorted(tracked_chromium_paths(src, repo_root)):
        full = src / rel
        if full.is_file():
            files[rel] = _sha256_file(full)

    gn_hash = compute_gn_args_sha256(target, arch, repo_root, fast_link=is_fast)

    win_tc_hash = ""
    if target == "windows":
        tc_json = src / "build" / "win_toolchain.json"
        if tc_json.is_file():
            win_tc_hash = _sha256_file(tc_json)

    mac_sdk_hash = ""
    if target == "macos":
        sdk_dir = os.environ.get("CRIMSON_MAC_SDK_DIR", "").strip()
        plist = (
            Path(sdk_dir) / "Contents" / "version.plist"
            if sdk_dir
            else src / "build" / "mac_files" / "xcode_binaries" / "Contents" / "version.plist"
        )
        if plist.is_file():
            mac_sdk_hash = _sha256_file(plist)

    pubkey_val = os.environ.get("CRIMSON_LICENSE_PUBKEY", "").strip()
    license_pubkey_hash = hashlib.sha256(pubkey_val.encode("utf-8")).hexdigest() if pubkey_val else ""

    return {
        "version": up["version"],
        "target": target,
        "arch": arch,
        "fast_link": is_fast,
        "gn_args_sha256": gn_hash,
        "license_pubkey_sha256": license_pubkey_hash,
        "win_toolchain_sha256": win_tc_hash,
        "mac_sdk_sha256": mac_sdk_hash,
        "files": files,
    }


def write_manifest(
    src: Path,
    target: str,
    arch: str,
    repo_root: Path = REPO_ROOT,
    *,
    fast_link: Optional[bool] = None,
) -> Path:
    manifest = compute_manifest(src, target, arch, repo_root, fast_link=fast_link)
    dest = src / MANIFEST_REL
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return dest


def dirty_paths_from_manifests(old_files: Dict[str, str], new_files: Dict[str, str]) -> Set[str]:
    """Paths that were added, changed, or reverted since the cached build."""
    dirty: Set[str] = set()
    for path in set(old_files) | set(new_files):
        if old_files.get(path) != new_files.get(path):
            dirty.add(path)
    return dirty


def dirty_paths_from_git(old_sha: str, repo_root: Path = REPO_ROOT) -> Optional[Tuple[str, Set[str]]]:
    """Bootstrap warm diff against a pre-manifest artifact using its workflow head_sha."""
    up_proc = subprocess.run(
        ["git", "show", f"{old_sha}:browser/upstream.sh"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if up_proc.returncode != 0:
        return None
    old_version = ""
    for line in up_proc.stdout.splitlines():
        if line.startswith("version="):
            old_version = line.split("=", 1)[1].strip()
            break
    if not old_version:
        return None

    # Refuse pre-manifest bootstrap if GN args changed between old_sha and HEAD.
    gn_diff = subprocess.run(
        [
            "git",
            "diff",
            "--name-only",
            old_sha,
            "HEAD",
            "--",
            "browser/args.gn",
            "browser/args/",
            "browser/scripts/gn-args.sh",
        ],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if gn_diff.returncode != 0 or gn_diff.stdout.strip():
        return None

    diff_proc = subprocess.run(
        ["git", "diff", "--name-only", old_sha, "HEAD", "--", "browser/patches/", "browser/additions/", "browser/branding/"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if diff_proc.returncode != 0:
        return None

    dirty: Set[str] = set()
    for changed in diff_proc.stdout.splitlines():
        changed = changed.strip()
        if not changed:
            continue
        if changed.startswith("browser/patches/") and changed.endswith(".patch"):
            p = repo_root / changed
            if p.is_file():
                dirty.update(_DIFF_RE.findall(p.read_text(encoding="utf-8", errors="replace")))
            old_p = subprocess.run(
                ["git", "show", f"{old_sha}:{changed}"],
                cwd=repo_root,
                capture_output=True,
                text=True,
                check=False,
            )
            if old_p.returncode == 0:
                dirty.update(_DIFF_RE.findall(old_p.stdout))
        elif changed.startswith("browser/additions/"):
            # Map known additions to their destination in chromium/src.
            rel = changed[len("browser/additions/"):]
            if rel.startswith("crimsoncfg/"):
                dirty.add("base/" + rel.split("/", 1)[1])
            elif rel.startswith("crimsonucrt/"):
                dirty.add("base/crimson/" + rel.split("/", 1)[1])
            elif rel.startswith("crimsonp2p/"):
                dirty.add("services/network/p2p/" + rel.split("/", 1)[1])
            elif rel.startswith("crimsonskia/"):
                dirty.add("third_party/skia/" + rel.split("/", 1)[1])
            elif rel.startswith("crimsonopus/"):
                dirty.add("third_party/opus/" + rel.split("/", 1)[1])
        elif changed.startswith("browser/branding/") and not changed.endswith("README.md"):
            dirty.add("chrome/app/theme/" + changed[len("browser/branding/"):])
    return old_version, dirty


def touch_paths(src: Path, rel_paths: Iterable[str]) -> int:
    touched = 0
    for rel in sorted(set(rel_paths)):
        target = src / rel
        if target.is_file():
            os.utime(target, None)
            touched += 1
    return touched


def apply_warm_timestamps(
    src: Path,
    target: str,
    arch: str,
    *,
    artifact_sha: str = "",
    repo_root: Path = REPO_ROOT,
    fast_link: Optional[bool] = None,
) -> bool:
    """Validate restored out/ against current version, GN args, and toolchain, then touch dirty inputs.

    Returns True if the restored out/ is valid and kept; False if out/ was discarded.
    """
    is_fast = _resolve_fast_link(fast_link)
    out_dir = src / "out" / "Crimson"
    if not out_dir.is_dir():
        print("[warm-cache] restored out/ missing out/Crimson; discarding cached out/", flush=True)
        shutil.rmtree(src / "out", ignore_errors=True)
        return False
    if (out_dir / ".crimson-unfinished").exists():
        print("[warm-cache] restored out/Crimson is unfinished; discarding cached out/", flush=True)
        shutil.rmtree(src / "out", ignore_errors=True)
        return False

    current = compute_manifest(src, target, arch, repo_root, fast_link=is_fast)
    manifest_file = src / MANIFEST_REL

    if manifest_file.is_file():
        try:
            old = json.loads(manifest_file.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"[warm-cache] unreadable manifest ({exc}); discarding cached out/", flush=True)
            shutil.rmtree(src / "out", ignore_errors=True)
            return False
        if not isinstance(old, dict):
            print("[warm-cache] malformed manifest; discarding cached out/", flush=True)
            shutil.rmtree(src / "out", ignore_errors=True)
            return False
        if old.get("version") != current["version"] or old.get("target") != target or old.get("arch") != arch:
            print(
                f"[warm-cache] version/target mismatch (cached={old.get('version')}/{old.get('target')}/{old.get('arch')} "
                f"vs current={current['version']}/{target}/{arch}); running cold build",
                flush=True,
            )
            shutil.rmtree(src / "out", ignore_errors=True)
            return False
        if bool(old.get("fast_link", False)) != is_fast:
            print(
                f"[warm-cache] fast_link mismatch (cached={bool(old.get('fast_link', False))} "
                f"vs current={is_fast}); discarding cached out/",
                flush=True,
            )
            shutil.rmtree(src / "out", ignore_errors=True)
            return False
        old_gn = str(old.get("gn_args_sha256") or "")
        cur_gn = str(current.get("gn_args_sha256") or "")
        if not old_gn or not cur_gn or old_gn != cur_gn:
            print(
                f"[warm-cache] gn_args_sha256 mismatch (cached={old_gn[:12] or 'missing'} "
                f"vs current={cur_gn[:12] or 'missing'}); discarding cached out/",
                flush=True,
            )
            shutil.rmtree(src / "out", ignore_errors=True)
            return False
        if target == "windows":
            old_tc = str(old.get("win_toolchain_sha256") or "")
            cur_tc = str(current.get("win_toolchain_sha256") or "")
            if (old_tc or cur_tc) and old_tc != cur_tc:
                print(
                    f"[warm-cache] Windows toolchain mismatch (cached={old_tc[:12] or 'missing'} "
                    f"vs current={cur_tc[:12] or 'missing'}); discarding cached out/",
                    flush=True,
                )
                shutil.rmtree(src / "out", ignore_errors=True)
                return False
        if target == "macos":
            old_sdk = str(old.get("mac_sdk_sha256") or "")
            cur_sdk = str(current.get("mac_sdk_sha256") or "")
            if (old_sdk or cur_sdk) and old_sdk != cur_sdk:
                print(
                    f"[warm-cache] macOS SDK mismatch (cached={old_sdk[:12] or 'missing'} "
                    f"vs current={cur_sdk[:12] or 'missing'}); discarding cached out/",
                    flush=True,
                )
                shutil.rmtree(src / "out", ignore_errors=True)
                return False
        old_files = old.get("files")
        if not isinstance(old_files, dict):
            print("[warm-cache] manifest missing files map; discarding cached out/", flush=True)
            shutil.rmtree(src / "out", ignore_errors=True)
            return False
        dirty = dirty_paths_from_manifests(old_files, current["files"])  # type: ignore[arg-type]
        if str(old.get("license_pubkey_sha256") or "") != str(current.get("license_pubkey_sha256") or ""):
            dirty.update(
                {
                    "base/BUILD.gn",
                    "base/crimson_license.h",
                    "base/crimson_license.cc",
                    "base/crimson_config.cc",
                    "chrome/app/chrome_main_delegate.cc",
                    "content/browser/browser_main_loop.cc",
                }
            )
        count = touch_paths(src, dirty)
        print(
            f"[warm-cache] manifest matched {current['version']} (gn={cur_gn[:12]}, fast_link={is_fast}); "
            f"touched {count} changed file(s)",
            flush=True,
        )
        return True

    if artifact_sha and not is_fast:
        git_info = dirty_paths_from_git(artifact_sha, repo_root)
        if git_info is not None:
            old_version, dirty = git_info
            if old_version == current["version"]:
                count = touch_paths(src, dirty)
                print(
                    f"[warm-cache] bootstrapped from pre-manifest commit {artifact_sha[:7]} "
                    f"({old_version}); touched {count} changed file(s)",
                    flush=True,
                )
                return True

    print("[warm-cache] no matching manifest or git ancestor; discarding cached out/", flush=True)
    shutil.rmtree(src / "out", ignore_errors=True)
    return False


def _artifact_retention_days(artifact: Dict[str, object]) -> Optional[float]:
    """Return an artifact's retention window in days, or None if unparseable."""
    created = artifact.get("created_at")
    expires = artifact.get("expires_at")
    if not isinstance(created, str) or not isinstance(expires, str):
        return None
    try:
        t0 = datetime.fromisoformat(created.replace("Z", "+00:00"))
        t1 = datetime.fromisoformat(expires.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (t1 - t0).total_seconds() / 86400.0


def _artifact_created_ts(artifact: Dict[str, object]) -> float:
    created = artifact.get("created_at")
    if not isinstance(created, str):
        return 0.0
    try:
        return datetime.fromisoformat(created.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def select_warm_artifact(
    artifacts: List[Dict[str, object]],
    *,
    exclude_run_id: str = "",
) -> Optional[Dict[str, object]]:
    """Pick the newest finished warm out/ artifact.

    build-stage/action.yml sets retention-days=7 only when finished==true and
    retention-days=1 on every unfinished intermediate stage. Requiring >=2 days
    of retention prevents Stage 1 from ever pulling a half-built cache from an
    in-progress or cancelled run.
    """
    ordered = sorted(artifacts, key=_artifact_created_ts, reverse=True)
    for a in ordered:
        if a.get("expired"):
            continue
        run_info = a.get("workflow_run")
        run_id = run_info.get("id", "") if isinstance(run_info, dict) else ""
        if exclude_run_id and str(run_id) == str(exclude_run_id):
            continue
        if int(a.get("size_in_bytes", 0) or 0) <= 10_000_000:
            continue
        retention = _artifact_retention_days(a)
        if retention is not None and retention < 2.0:
            continue
        return a
    return None


def download_latest_artifact(
    repo: str,
    token: str,
    target: str,
    arch: str,
    dest_dir: Path,
    *,
    exclude_run_id: str = "",
    fast_link: Optional[bool] = None,
) -> Optional[Tuple[Path, str]]:
    """Fetch the newest non-expired finished warm out/ artifact zip from GitHub Actions."""
    name = artifact_name(target, arch, fast_link=fast_link)
    url = f"https://api.github.com/repos/{repo}/actions/artifacts?name={name}&per_page=30"
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "crimson-warm-cache",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        print(f"[warm-cache] artifact list failed ({exc}); running cold build", flush=True)
        return None

    chosen = select_warm_artifact(data.get("artifacts", []), exclude_run_id=exclude_run_id)
    if chosen is None:
        print(f"[warm-cache] no finished warm {name} artifact found; running cold build", flush=True)
        return None
    art_id = chosen["id"]
    head_sha = str(chosen.get("workflow_run", {}).get("head_sha", ""))
    size_mb = int(chosen["size_in_bytes"]) / (1024 * 1024)
    print(
        f"[warm-cache] downloading {name} (id={art_id}, {size_mb:.1f} MB, sha={head_sha[:7]})",
        flush=True,
    )

    dest_dir.mkdir(parents=True, exist_ok=True)
    zip_path = dest_dir / "warm-artifact.zip"
    dl_url = f"https://api.github.com/repos/{repo}/actions/artifacts/{art_id}/zip"
    proc = subprocess.run(
        [
            "curl",
            "-fsSL",
            "--retry",
            "3",
            "--retry-delay",
            "5",
            "-H",
            f"Authorization: Bearer {token}",
            "-H",
            "Accept: application/vnd.github+json",
            "-o",
            str(zip_path),
            dl_url,
        ],
        check=False,
    )
    if proc.returncode != 0 or not zip_path.is_file():
        print("[warm-cache] artifact download failed; running cold build", flush=True)
        zip_path.unlink(missing_ok=True)
        return None

    try:
        with zipfile.ZipFile(zip_path) as zf:
            zf.extractall(dest_dir)
    except Exception as exc:
        print(f"[warm-cache] invalid artifact zip ({exc}); running cold build", flush=True)
        zip_path.unlink(missing_ok=True)
        return None
    zip_path.unlink(missing_ok=True)

    tar_path = dest_dir / "out.tar.zst"
    if not tar_path.is_file():
        print("[warm-cache] out.tar.zst missing from artifact; running cold build", flush=True)
        return None
    return tar_path, head_sha


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_write = sub.add_parser("write-manifest")
    p_write.add_argument("--src", required=True, type=Path)
    p_write.add_argument("--target", required=True)
    p_write.add_argument("--arch", required=True)
    p_write.add_argument("--fast-link", action="store_true", help="record a fast-link (use_thin_lto=false) manifest")

    p_restore = sub.add_parser("restore")
    p_restore.add_argument("--src", required=True, type=Path)
    p_restore.add_argument("--target", required=True)
    p_restore.add_argument("--arch", required=True)
    p_restore.add_argument("--dest-dir", required=True, type=Path)
    p_restore.add_argument("--fast-link", action="store_true", help="restore out-fast-<target>-<arch> artifact")

    p_apply = sub.add_parser("apply-timestamps")
    p_apply.add_argument("--src", required=True, type=Path)
    p_apply.add_argument("--target", required=True)
    p_apply.add_argument("--arch", required=True)
    p_apply.add_argument("--artifact-sha", default="")
    p_apply.add_argument("--fast-link", action="store_true", help="validate against fast-link GN args")

    args = parser.parse_args(argv)
    fast_link = True if args.fast_link else None

    if args.cmd == "write-manifest":
        dest = write_manifest(args.src, args.target, args.arch, fast_link=fast_link)
        print(f"[warm-cache] wrote {dest}", flush=True)
        return 0

    if args.cmd == "restore":
        token = os.environ.get("GITHUB_TOKEN", "")
        repo = os.environ.get("GITHUB_REPOSITORY", "")
        run_id = os.environ.get("GITHUB_RUN_ID", "")
        if not token or not repo:
            print("[warm-cache] GITHUB_TOKEN/GITHUB_REPOSITORY unset; running cold build", flush=True)
            return 0
        found = download_latest_artifact(
            repo,
            token,
            args.target,
            args.arch,
            args.dest_dir,
            exclude_run_id=run_id,
            fast_link=fast_link,
        )
        if found is None:
            return 0
        _, head_sha = found
        (args.dest_dir / "warm-sha.txt").write_text(head_sha, encoding="utf-8")
        return 0

    if args.cmd == "apply-timestamps":
        apply_warm_timestamps(
            args.src,
            args.target,
            args.arch,
            artifact_sha=args.artifact_sha,
            fast_link=fast_link,
        )
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
