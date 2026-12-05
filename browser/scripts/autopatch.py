#!/usr/bin/env python3
"""Automated C++ patch management CLI for the Crimson patch series.

Wraps the mirror (browser/.pristine/<version>), work tree (browser/.work/<version>),
mkpatch.py, series/patched-files.txt registration, and ci.run_patch_guards into a
single workflow that handles both standalone and stacked patches cleanly.

Subcommands:
    list                    List patches in series with touched files and status
    stage <target...>       Prepare browser/.work/<ver> from .pristine/<ver> with
                            prior patches applied up to a target patch or files
    save <name> <files...>  Generate a pure-LF patch via mkpatch.py and update
                            patched-files.txt and series if new
    check                   Run ci.run_patch_guards and report drift/conflicts
    clean                   Remove browser/.work
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import Any

DEFAULT_REPO = pathlib.Path(__file__).resolve().parents[2]
FILE_RE = re.compile(r"^diff --git a/(\S+) b/\S+", re.M)
CREATED_RE = re.compile(r"^diff --git a/(\S+) b/\S+\nnew file mode ", re.M)
DEFAULT_CHECK_GUARDS = (
    "series-complete",
    "series-applies",
    "patch-apis",
    "config-keys",
)
META_FILENAME = ".autopatch-meta.json"
BASE_DIRNAME = ".autopatch-base"


@dataclass(frozen=True)
class RepoLayout:
    root: pathlib.Path

    @property
    def browser(self) -> pathlib.Path:
        return self.root / "browser"

    @property
    def patches(self) -> pathlib.Path:
        return self.browser / "patches"

    @property
    def series_file(self) -> pathlib.Path:
        return self.patches / "series"

    @property
    def scripts(self) -> pathlib.Path:
        return self.browser / "scripts"

    @property
    def patched_files(self) -> pathlib.Path:
        return self.scripts / "patched-files.txt"

    @property
    def mkpatch(self) -> pathlib.Path:
        return self.scripts / "mkpatch.py"

    @property
    def fetch_sources(self) -> pathlib.Path:
        return self.scripts / "fetch-sources.sh"

    @property
    def upstream_sh(self) -> pathlib.Path:
        return self.browser / "upstream.sh"

    @property
    def work_root(self) -> pathlib.Path:
        return self.browser / ".work"

    def pinned_version(self) -> str:
        for line in self.upstream_sh.read_text(encoding="utf-8").splitlines():
            if line.startswith("version="):
                return line.split("=", 1)[1].strip()
        raise SystemExit(f"no version= in {self.upstream_sh}")

    def pristine(self, version: str | None = None) -> pathlib.Path:
        return self.browser / ".pristine" / (version or self.pinned_version())

    def work(self, version: str | None = None) -> pathlib.Path:
        return self.work_root / (version or self.pinned_version())


def _load_module(name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read_series(layout: RepoLayout) -> list[str]:
    if not layout.series_file.is_file():
        return []
    out: list[str] = []
    for line in layout.series_file.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            out.append(stripped)
    return out


def read_patched_files(layout: RepoLayout) -> list[str]:
    if not layout.patched_files.is_file():
        return []
    out: list[str] = []
    for line in layout.patched_files.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            out.append(stripped)
    return out


def patch_touched_files(patch_path: pathlib.Path) -> tuple[list[str], set[str]]:
    text = patch_path.read_text(encoding="utf-8", errors="replace")
    touched = FILE_RE.findall(text)
    created = set(CREATED_RE.findall(text))
    return touched, created


def has_crlf(path: pathlib.Path) -> bool:
    return b"\r\n" in path.read_bytes()


def normalize_rel(path_str: str) -> str:
    rel = path_str.replace("\\", "/").strip()
    while rel.startswith("./"):
        rel = rel[2:]
    return rel


def normalize_patch_name(raw: str) -> str:
    name = pathlib.Path(raw).name
    return name if name.endswith(".patch") else f"{name}.patch"


def resolve_series_patch(target: str, series: list[str]) -> str | None:
    """Resolve an exact patch name, stem, or numeric prefix (e.g. '0052') in series."""
    exact = normalize_patch_name(target)
    if exact in series:
        return exact
    if re.fullmatch(r"\d{4}", target):
        matches = [p for p in series if p.startswith(f"{target}-")]
        if len(matches) == 1:
            return matches[0]
    return None


def _isolated_git_env(cwd: pathlib.Path) -> dict[str, str]:
    """Prevent `git apply` inside browser/.work from climbing into the outer repo's .git."""
    env = os.environ.copy()
    env.pop("GIT_DIR", None)
    env.pop("GIT_WORK_TREE", None)
    env["GIT_CEILING_DIRECTORIES"] = str(cwd.resolve().parent)
    return env


def _git(cwd: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=_isolated_git_env(cwd),
        capture_output=True,
        text=True,
    )


def _apply_patch(cwd: pathlib.Path, patch_path: pathlib.Path) -> subprocess.CompletedProcess[str]:
    return _git(cwd, "apply", "-p1", "--whitespace=nowarn", str(patch_path))


def _check_patch_fwd_rev(
    base_dir: pathlib.Path, work_dir: pathlib.Path, patch_path: pathlib.Path
) -> tuple[bool, str]:
    fwd = _git(base_dir, "apply", "--check", "-p1", str(patch_path))
    if fwd.returncode != 0:
        return False, f"forward apply failed: {fwd.stderr.strip()}"
    rev = _git(work_dir, "apply", "--check", "--reverse", "-p1", str(patch_path))
    if rev.returncode != 0:
        return False, f"reverse apply failed: {rev.stderr.strip()}"
    return True, "ok"


def _copy_files_from_pristine(
    pristine: pathlib.Path, dest: pathlib.Path, files: set[str]
) -> list[str]:
    missing: list[str] = []
    for rel in sorted(files):
        src = pristine / rel
        if not src.is_file():
            missing.append(rel)
            continue
        dst = dest / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return missing


def _ensure_pristine(layout: RepoLayout, version: str, no_fetch: bool) -> pathlib.Path:
    pristine = layout.pristine(version)
    if pristine.is_dir() and any(pristine.iterdir()):
        return pristine
    if no_fetch:
        raise SystemExit(
            f"!! missing pristine mirror at {pristine} (drop --no-fetch or run "
            f"bash browser/scripts/fetch-sources.sh)"
        )
    proc = subprocess.run(
        ["bash", str(layout.fetch_sources), str(pristine)],
        cwd=layout.root,
    )
    if proc.returncode != 0:
        raise SystemExit(f"!! fetch-sources.sh failed with exit {proc.returncode}")
    return pristine


def _verify_series_against_pristine(
    layout: RepoLayout, series: list[str], version: str
) -> dict[str, tuple[str, str]]:
    """Run forward/reverse apply checks in series order on a throwaway copy."""
    pristine = layout.pristine(version)
    if not pristine.is_dir():
        return {}
    checker = _load_module("crimson_dead_patches", layout.root / "scripts" / "check-dead-patches.py")
    touched: set[str] = set()
    for name in series:
        p = layout.patches / name
        if p.is_file():
            files, _ = patch_touched_files(p)
            touched.update(files)
    with tempfile.TemporaryDirectory(prefix="crimson-autopatch-check-") as tmp:
        src = pathlib.Path(tmp) / "src"
        src.mkdir(parents=True, exist_ok=True)
        _copy_files_from_pristine(pristine, src, touched)
        _git(src, "init", "-q")
        _git(src, "add", "-A", "-f")
        _git(src, "-c", "user.email=k@k", "-c", "user.name=k", "commit", "-qm", "base")
        results = checker.check_series(src, series, layout.patches)
    return {name: (verdict, detail) for name, verdict, detail in results}


# ---------------------------------------------------------------------------
# Subcommand: list
# ---------------------------------------------------------------------------


def cmd_list(layout: RepoLayout, args: argparse.Namespace) -> int:
    version = layout.pinned_version()
    series = read_series(layout)
    on_disk = sorted(p.name for p in layout.patches.glob("*.patch")) if layout.patches.is_dir() else []
    unlisted = [name for name in on_disk if name not in series]
    verified = (
        _verify_series_against_pristine(layout, series, version)
        if args.verify
        else {}
    )

    entries: list[dict[str, Any]] = []
    for idx, name in enumerate(series, start=1):
        patch_path = layout.patches / name
        if not patch_path.is_file():
            status = "MISSING"
            detail = "listed in series, missing on disk"
            files: list[str] = []
        else:
            files, _ = patch_touched_files(patch_path)
            if has_crlf(patch_path):
                status = "CRLF"
                detail = "contains CRLF line endings"
            elif name in verified:
                status, detail = verified[name]
            else:
                status = "OK"
                detail = f"{len(files)} file(s)"
        entries.append(
            {
                "index": idx,
                "patch": name,
                "status": status,
                "detail": detail,
                "files": files,
            }
        )

    for name in unlisted:
        patch_path = layout.patches / name
        files, _ = patch_touched_files(patch_path)
        entries.append(
            {
                "index": None,
                "patch": name,
                "status": "UNLISTED",
                "detail": "on disk, not in series",
                "files": files,
            }
        )

    if args.json:
        print(
            json.dumps(
                {
                    "version": version,
                    "series_count": len(series),
                    "on_disk_count": len(on_disk),
                    "mirror_present": layout.pristine(version).is_dir(),
                    "patches": entries,
                },
                indent=2,
            )
        )
    else:
        print(f"== Crimson patch series ({len(series)} in series, Chromium {version})\n")
        for entry in entries:
            idx_label = f"{entry['index']:>2}." if entry["index"] is not None else " - "
            status = entry["status"]
            mark = "  " if status == "OK" else "!!"
            file_summary = ", ".join(entry["files"]) if entry["files"] else "(none)"
            if len(entry["files"]) > 2 and len(file_summary) > 90 and not args.verbose:
                shown = ", ".join(entry["files"][:2])
                file_summary = f"{shown}, ... (+{len(entry['files']) - 2} more)"
            print(f"{mark} {idx_label} [{status:<8}] {entry['patch']:<42} {file_summary}")
            if status != "OK":
                print(f"       -> {entry['detail']}")

    has_problems = any(e["status"] != "OK" for e in entries)
    return 1 if has_problems else 0


# ---------------------------------------------------------------------------
# Subcommand: stage
# ---------------------------------------------------------------------------


def _looks_like_patch_name(token: str) -> bool:
    if "/" in token or "\\" in token:
        return False
    return bool(re.match(r"^\d{4}(-|$)", token) or token.endswith(".patch"))


def cmd_stage(layout: RepoLayout, args: argparse.Namespace) -> int:
    version = layout.pinned_version()
    pristine = _ensure_pristine(layout, version, args.no_fetch)
    work_dir = layout.work(version)

    if work_dir.exists():
        if not args.force:
            print(
                f"!! work tree already exists: {work_dir}\n"
                "   Pass --force to recreate it, or run `autopatch.py clean` first.",
                file=sys.stderr,
            )
            return 1
        shutil.rmtree(work_dir)

    series = read_series(layout)
    targets: list[str] = args.targets

    mode: str
    target_patch: str | None = None
    prior_patches: list[str]
    focus_files: list[str] = []

    if len(targets) == 1 and _looks_like_patch_name(targets[0]):
        resolved = resolve_series_patch(targets[0], series)
        if resolved is not None:
            mode = "existing-patch"
            target_patch = resolved
            cut = series.index(resolved)
            prior_patches = series[:cut]
            focus_files, _ = patch_touched_files(layout.patches / resolved)
        else:
            mode = "new-patch"
            target_patch = normalize_patch_name(targets[0])
            prior_patches = list(series)
    else:
        mode = "files"
        focus_files = [normalize_rel(t) for t in targets]
        prior_patches = list(series)

    # Copy all pristine files needed by prior patches + explicitly requested files.
    files_to_copy: set[str] = set(focus_files)
    for pname in prior_patches:
        ppath = layout.patches / pname
        if ppath.is_file():
            touched, created = patch_touched_files(ppath)
            files_to_copy.update(f for f in touched if f not in created)
    if target_patch and (layout.patches / target_patch).is_file():
        touched, created = patch_touched_files(layout.patches / target_patch)
        files_to_copy.update(f for f in touched if f not in created)

    work_dir.mkdir(parents=True, exist_ok=True)
    missing = _copy_files_from_pristine(pristine, work_dir, files_to_copy)
    if missing:
        shutil.rmtree(work_dir, ignore_errors=True)
        print(
            "!! file(s) missing from pristine mirror:\n  - "
            + "\n  - ".join(missing)
            + "\n   Add them to browser/scripts/patched-files.txt and run fetch-sources.sh.",
            file=sys.stderr,
        )
        return 1

    # Apply prior patches cleanly in series order.
    applied: list[str] = []
    for pname in prior_patches:
        ppath = layout.patches / pname
        if not ppath.is_file():
            shutil.rmtree(work_dir, ignore_errors=True)
            print(f"!! prior patch missing on disk: {pname}", file=sys.stderr)
            return 1
        proc = _apply_patch(work_dir, ppath)
        if proc.returncode != 0:
            shutil.rmtree(work_dir, ignore_errors=True)
            print(
                f"!! failed applying prior patch {pname} while staging:\n"
                f"{proc.stderr.strip()}",
                file=sys.stderr,
            )
            return 1
        applied.append(pname)

    # Snapshot the pre-target base so `save` can diff stacked patches accurately.
    base_dir = work_dir / BASE_DIRNAME
    base_files = sorted(
        p.relative_to(work_dir).as_posix()
        for p in work_dir.rglob("*")
        if p.is_file() and BASE_DIRNAME not in p.parts and p.name != META_FILENAME
    )
    for rel in base_files:
        dst = base_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(work_dir / rel, dst)

    target_applied = False
    if args.apply_target and target_patch and (layout.patches / target_patch).is_file():
        proc = _apply_patch(work_dir, layout.patches / target_patch)
        if proc.returncode != 0:
            print(
                f"!! warning: target patch {target_patch} did not apply cleanly onto "
                f"staged base (ready for manual rebase):\n{proc.stderr.strip()}",
                file=sys.stderr,
            )
        else:
            target_applied = True

    meta = {
        "version": version,
        "mode": mode,
        "target": target_patch,
        "prior_patches": applied,
        "target_applied": target_applied,
        "focus_files": focus_files,
    }
    (work_dir / META_FILENAME).write_text(
        json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    print(f"==> staged {work_dir.relative_to(layout.root)} (Chromium {version})")
    print(f"    applied {len(applied)} prior patch(es)")
    if target_patch:
        extra = " (target applied for editing)" if target_applied else ""
        print(f"    target: {target_patch}{extra}")
    if focus_files:
        print("    focus file(s):")
        for f in focus_files:
            print(f"      - {(work_dir / f).relative_to(layout.root).as_posix()}")
    return 0


# ---------------------------------------------------------------------------
# Subcommand: save
# ---------------------------------------------------------------------------


def _append_unique_lines_lf(path: pathlib.Path, entries: list[str], header_comment: str = "") -> list[str]:
    existing_text = path.read_text(encoding="utf-8") if path.is_file() else ""
    existing_lines = [
        line.strip()
        for line in existing_text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    existing_set = set(existing_lines)
    added = [e for e in entries if e not in existing_set]
    if not added:
        return []
    normalized = existing_text.replace("\r\n", "\n")
    if normalized and not normalized.endswith("\n"):
        normalized += "\n"
    if header_comment:
        normalized += f"\n# --- {header_comment} ---\n"
    for item in added:
        normalized += f"{item}\n"
    path.write_text(normalized, encoding="utf-8", newline="\n")
    return added


def _prior_patches_touching(
    layout: RepoLayout, series: list[str], patch_filename: str, files: list[str]
) -> list[str]:
    cut = series.index(patch_filename) if patch_filename in series else len(series)
    prior = series[:cut]
    file_set = set(files)
    overlapping: list[str] = []
    for pname in prior:
        ppath = layout.patches / pname
        if not ppath.is_file():
            continue
        touched, _ = patch_touched_files(ppath)
        if file_set.intersection(touched):
            overlapping.append(pname)
    return overlapping


def _build_prior_base(
    layout: RepoLayout,
    version: str,
    series: list[str],
    patch_filename: str,
    files: list[str],
    tmp_dir: pathlib.Path,
) -> pathlib.Path:
    """Reconstruct pristine + prior patches in series order for stacked diffs."""
    cut = series.index(patch_filename) if patch_filename in series else len(series)
    prior = series[:cut]
    needed = set(files)
    for pname in prior:
        ppath = layout.patches / pname
        if ppath.is_file():
            touched, created = patch_touched_files(ppath)
            needed.update(f for f in touched if f not in created)
    pristine = layout.pristine(version)
    _copy_files_from_pristine(pristine, tmp_dir, needed)
    for pname in prior:
        proc = _apply_patch(tmp_dir, layout.patches / pname)
        if proc.returncode != 0:
            raise RuntimeError(f"failed applying prior patch {pname}: {proc.stderr.strip()}")
    return tmp_dir


def cmd_save(layout: RepoLayout, args: argparse.Namespace) -> int:
    version = layout.pinned_version()
    name = args.patch_name.removesuffix(".patch")
    patch_filename = f"{name}.patch"
    rel_files = [normalize_rel(f) for f in args.files]
    if not rel_files:
        print("!! specify at least one file to include in the patch", file=sys.stderr)
        return 2

    work_ver = layout.work(version)
    pristine = layout.pristine(version)

    # Resolve where each edited file lives: prefer browser/.work/<ver>/<rel>,
    # falling back to browser/.work/<rel> (legacy mkpatch.py layout).
    edited_sources: dict[str, pathlib.Path] = {}
    for rel in rel_files:
        in_ver = work_ver / rel
        in_flat = layout.work_root / rel
        if in_ver.is_file():
            edited_sources[rel] = in_ver
        elif in_flat.is_file():
            edited_sources[rel] = in_flat
        else:
            print(
                f"!! edited file not found in {work_ver / rel} or {in_flat}",
                file=sys.stderr,
            )
            return 1

    series = read_series(layout)
    overlapping = _prior_patches_touching(layout, series, patch_filename, rel_files)
    out_patch = layout.patches / patch_filename

    if not overlapping and layout.mkpatch.is_file():
        # Unstacked patch: delegate directly to mkpatch.py so all formatting and
        # self-check semantics stay single-sourced.
        mirrored: list[pathlib.Path] = []
        try:
            for rel, src_path in edited_sources.items():
                flat_dst = layout.work_root / rel
                if src_path.resolve() != flat_dst.resolve():
                    flat_dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src_path, flat_dst)
                    mirrored.append(flat_dst)
            proc = subprocess.run(
                [sys.executable, str(layout.mkpatch), name, *rel_files],
                cwd=layout.root,
                env=_isolated_git_env(layout.work_root),
                capture_output=True,
                text=True,
            )
            if proc.stdout:
                print(proc.stdout.rstrip())
            if proc.stderr:
                print(proc.stderr.rstrip(), file=sys.stderr)
            if proc.returncode != 0:
                return proc.returncode
        finally:
            for p in mirrored:
                if p.exists():
                    p.unlink()
    else:
        # Stacked patch (an earlier patch in series already touches >= 1 file):
        # reuse mkpatch.unified/added against the pre-target patched base!
        mkpatch_mod = _load_module("crimson_mkpatch", layout.mkpatch)
        staged_base = work_ver / BASE_DIRNAME
        with tempfile.TemporaryDirectory(prefix="crimson-autopatch-base-") as tmp:
            tmp_path = pathlib.Path(tmp)
            if staged_base.is_dir() and all(
                (staged_base / rel).is_file() or not (pristine / rel).is_file()
                for rel in rel_files
            ):
                base_root = staged_base
            else:
                try:
                    base_root = _build_prior_base(
                        layout, version, series, patch_filename, rel_files, tmp_path / "base"
                    )
                except RuntimeError as exc:
                    print(f"!! {exc}", file=sys.stderr)
                    return 1

            # Build a clean work mirror containing only the edited files for reverse-check.
            work_check_root = tmp_path / "work"
            chunks: list[str] = []
            for rel in rel_files:
                work_file = edited_sources[rel]
                work_copy = work_check_root / rel
                work_copy.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(work_file, work_copy)
                base_file = base_root / rel
                if not base_file.exists():
                    print(f"   (new file) {rel}", file=sys.stderr)
                    chunks.append(mkpatch_mod.added(rel, work_file))
                else:
                    chunk = mkpatch_mod.unified(rel, base_file, work_file)
                    if not chunk:
                        print(f"   (unchanged) {rel}", file=sys.stderr)
                        continue
                    chunks.append(chunk)

            if not chunks:
                print("!! nothing to emit — edited files match staged base", file=sys.stderr)
                return 1

            out_patch.parent.mkdir(parents=True, exist_ok=True)
            out_patch.write_text("".join(chunks), encoding="utf-8", newline="\n")
            print(
                f"-> {out_patch.relative_to(layout.root).as_posix()} "
                f"({len(chunks)} file(s), stacked after {', '.join(overlapping)})"
            )
            ok, msg = _check_patch_fwd_rev(base_root, work_check_root, out_patch)
            if not ok:
                print(f"!! self-check FAILED: {msg}", file=sys.stderr)
                return 1
            print("   self-check ok (applies forward onto staged base & reverse against work)")

    # Guarantee pure LF even if an external tool produced CRLF.
    raw = out_patch.read_bytes()
    if b"\r\n" in raw:
        out_patch.write_bytes(raw.replace(b"\r\n", b"\n"))

    if not args.no_register:
        upstream_files = [rel for rel in rel_files if (pristine / rel).is_file()]
        added_pf = _append_unique_lines_lf(
            layout.patched_files,
            upstream_files,
            header_comment=args.comment if upstream_files else "",
        )
        if added_pf:
            print(f"   registered in patched-files.txt: {', '.join(added_pf)}")

        added_series = _append_unique_lines_lf(
            layout.series_file,
            [patch_filename],
            header_comment=args.comment or "",
        )
        if added_series:
            print(f"   registered in series: {patch_filename}")

    if args.clean and layout.work_root.exists():
        shutil.rmtree(layout.work_root)
        print(f"   cleaned {layout.work_root.relative_to(layout.root).as_posix()}")

    return 0


# ---------------------------------------------------------------------------
# Subcommand: check
# ---------------------------------------------------------------------------


def cmd_check(layout: RepoLayout, args: argparse.Namespace) -> int:
    guards = list(args.only) if args.only else ([] if args.all else list(DEFAULT_CHECK_GUARDS))
    cmd = [sys.executable, "-m", "ci.run_patch_guards"]
    if guards:
        cmd.extend(["--only", *guards])
    if args.no_fetch:
        cmd.append("--no-fetch")
    if args.offline:
        cmd.append("--offline")

    proc = subprocess.run(cmd, cwd=layout.root, capture_output=True, text=True)
    if proc.stdout:
        print(proc.stdout.rstrip())
    if proc.stderr:
        print(proc.stderr.rstrip(), file=sys.stderr)

    if proc.returncode != 0:
        version = layout.pinned_version()
        series = read_series(layout)
        if layout.pristine(version).is_dir() and (not guards or "series-applies" in guards):
            verified = _verify_series_against_pristine(layout, series, version)
            broken = [
                (name, verdict, detail)
                for name, (verdict, detail) in verified.items()
                if verdict != "OK"
            ]
            if broken:
                print("\n== Drift / rebase conflicts detected:", file=sys.stderr)
                for name, verdict, detail in broken:
                    print(f"  !! {verdict:<8} {name}: {detail}", file=sys.stderr)
                    print(
                        f"     fix: python3 browser/scripts/autopatch.py stage {name} --force",
                        file=sys.stderr,
                    )
    return proc.returncode


# ---------------------------------------------------------------------------
# Subcommand: clean
# ---------------------------------------------------------------------------


def cmd_clean(layout: RepoLayout, _args: argparse.Namespace) -> int:
    if layout.work_root.exists():
        shutil.rmtree(layout.work_root)
        print(f"==> removed {layout.work_root.relative_to(layout.root).as_posix()}")
    else:
        print("==> nothing to clean (browser/.work does not exist)")
    return 0


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="autopatch.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--repo",
        type=pathlib.Path,
        default=DEFAULT_REPO,
        help="Repository root (default: auto-detected from script location)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="List all patches in series with touched files and status")
    p_list.add_argument(
        "--verify",
        action="store_true",
        help="Verify every patch applies cleanly against browser/.pristine/<ver>",
    )
    p_list.add_argument("--verbose", action="store_true", help="Show all touched file paths")
    p_list.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    p_stage = sub.add_parser(
        "stage",
        help="Prepare browser/.work/<ver> from .pristine/<ver> with prior patches applied",
    )
    p_stage.add_argument(
        "targets",
        nargs="+",
        help="Target patch name/number (e.g. 0056-foo or 0052) or upstream file path(s)",
    )
    p_stage.add_argument(
        "--apply-target",
        action="store_true",
        help="Also apply the target patch onto .work/<ver> for incremental edits",
    )
    p_stage.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing browser/.work/<ver> directory",
    )
    p_stage.add_argument(
        "--no-fetch",
        action="store_true",
        help="Fail instead of running fetch-sources.sh when .pristine/<ver> is absent",
    )

    p_save = sub.add_parser(
        "save",
        help="Emit pure-LF patch via mkpatch.py and update patched-files.txt & series",
    )
    p_save.add_argument("patch_name", help="Patch name (e.g. 0056-cdp-exception-stealth)")
    p_save.add_argument("files", nargs="+", help="Relative Chromium file path(s) modified")
    p_save.add_argument(
        "--comment",
        default="",
        help="Optional section comment when appending a new entry to series / patched-files.txt",
    )
    p_save.add_argument(
        "--no-register",
        action="store_true",
        help="Do not modify browser/patches/series or browser/scripts/patched-files.txt",
    )
    p_save.add_argument(
        "--clean",
        action="store_true",
        help="Remove browser/.work after saving the patch",
    )

    p_check = sub.add_parser(
        "check",
        help="Run ci.run_patch_guards and report any drift or rebase conflicts",
    )
    p_check.add_argument(
        "--all",
        action="store_true",
        help="Run all 7 patch guards (default runs series-complete, series-applies, patch-apis, config-keys)",
    )
    p_check.add_argument("--only", nargs="+", help="Run only the named guards")
    p_check.add_argument("--no-fetch", action="store_true", help="Pass --no-fetch to run_patch_guards")
    p_check.add_argument("--offline", action="store_true", help="Pass --offline to run_patch_guards")

    sub.add_parser("clean", help="Remove browser/.work scratch directory")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    layout = RepoLayout(args.repo.resolve())
    handlers = {
        "list": cmd_list,
        "stage": cmd_stage,
        "save": cmd_save,
        "check": cmd_check,
        "clean": cmd_clean,
    }
    return handlers[args.command](layout, args)


if __name__ == "__main__":
    raise SystemExit(main())
