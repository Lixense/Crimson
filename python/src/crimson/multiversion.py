"""
Manager for handling multiple Crimson versions side by side
"""

import os
import shlex
import shutil
import stat
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO, Dict, List, Optional

if TYPE_CHECKING:
    from .pkgman import AvailableVersion

import orjson
import rich_click as click

from .pkgman import (
    INSTALL_DIR,
    OS_NAME,
    Version,
    download_lock,
    enforce_min_safe_version,
    ensure_fonts_installed,
    fetch_sha256_sidecar,
    flatten_single_root,
    rprint,
    unzip,
    verify_sha256,
    write_atomic,
)

BROWSERS_DIR: Path = INSTALL_DIR / "browsers"
CONFIG_FILE: Path = INSTALL_DIR / "config.json"
REPO_CACHE_FILE: Path = INSTALL_DIR / "repo_cache.json"
COMPAT_FLAG: Path = INSTALL_DIR / ".0.5_FLAG"


def load_config() -> Dict:
    """
    Load user config from disk, or return empty dict
    """
    if CONFIG_FILE.exists():
        try:
            return orjson.loads(CONFIG_FILE.read_bytes())
        except orjson.JSONDecodeError:
            pass
    return {}


def get_default_channel() -> str:
    """
    Get the default repo's stable channel string (like official/stable)
    """
    from .pkgman import RepoConfig

    return f"{RepoConfig.get_default_name().lower()}/stable"


def save_config(config: Dict) -> None:
    """
    Save user config to disk atomically
    """
    INSTALL_DIR.mkdir(parents=True, exist_ok=True)
    write_atomic(CONFIG_FILE, orjson.dumps(config, option=orjson.OPT_INDENT_2))


def load_repo_cache() -> Dict:
    """
    Load cached repo data from disk
    """
    if REPO_CACHE_FILE.exists():
        try:
            return orjson.loads(REPO_CACHE_FILE.read_bytes())
        except orjson.JSONDecodeError:
            pass
    return {}


def save_repo_cache(cache: Dict) -> None:
    """
    Save repo cache to disk atomically
    """
    INSTALL_DIR.mkdir(parents=True, exist_ok=True)
    write_atomic(REPO_CACHE_FILE, orjson.dumps(cache, option=orjson.OPT_INDENT_2))


def latest_per_build(versions: List[Dict]) -> List[Dict]:
    """
    Keep one cache dict per version-build, the newest by created_at
    """
    best: Dict[str, Dict] = {}
    for v in versions:
        key = f"{v['version']}-{v['build']}"
        cur = best.get(key)
        if cur is None or (v.get('created_at') or "") > (cur.get('created_at') or ""):
            best[key] = v
    return sorted(
        best.values(),
        key=lambda v: (v['version'], v.get('created_at') or ""),
        reverse=True,
    )


def get_repo_name(github_repo: str) -> str:
    """
    Get display name for a repo from repos.yml, lowercased
    """
    from .pkgman import RepoConfig

    for repo in RepoConfig.load_repos():
        if github_repo in repo.repos:
            return repo.name.lower()
    return github_repo.split('/')[0].lower()


@dataclass
class InstalledVersion:
    """
    Information about an installed Crimson version
    """

    repo_name: str
    version: Version
    path: Path
    is_active: bool = False
    is_prerelease: bool = False
    asset_id: Optional[int] = None
    asset_size: Optional[int] = None
    asset_updated_at: Optional[str] = None
    sha256: Optional[str] = None
    created_at: Optional[str] = None

    @property
    def relative_path(self) -> str:
        """
        Path relative to INSTALL_DIR like browsers/jwriter20/150.0.2-beta.25-8020db3b
        """
        return f"browsers/{self.repo_name}/{self.path.name}"

    @property
    def channel_path(self) -> str:
        """
        Channel display string (like official/stable/134.0.2-beta.20)
        """
        ctype = "prerelease" if self.is_prerelease else "stable"
        return f"{self.repo_name}/{ctype}/{self.version.full_string}"

    def get_changes(self, available: 'AvailableVersion') -> List[str]:
        """
        Compare with an available version and return change indicators
        """
        changes: List[str] = []
        if self.is_prerelease and not available.is_prerelease:
            changes.append("prerelease -> stable")
        elif not self.is_prerelease and available.is_prerelease:
            changes.append("stable -> prerelease")

        if self.asset_updated_at and available.asset_updated_at:
            if self.asset_updated_at != available.asset_updated_at:
                changes.append("asset updated")
        elif self.asset_size and available.asset_size:
            if self.asset_size != available.asset_size:
                changes.append("asset updated")

        return changes


def version_folder_name(version: str, build: str, sha8: str = "") -> str:
    """
    Install folder name with an optional sha8 suffix
    """
    base = f"{version}-{build}"
    return f"{base}-{sha8}" if sha8 else base


def _match_install(
    full: str, sha256: Optional[str], by_folder: Dict[str, 'InstalledVersion'], count: int
) -> Optional['InstalledVersion']:
    """
    Get the installed folder for a catalog item
    Falls back to version-build/ (without the sha8) for backwards compatibility
    """
    sha8 = (sha256 or "")[:8]
    if sha8:
        exact = by_folder.get(f"{full}-{sha8}")
        if exact is not None:
            return exact
    legacy = by_folder.get(full)
    if legacy is None:
        return None
    if legacy.sha256:
        return legacy if legacy.sha256 == sha256 else None
    return legacy if count <= 1 else None


def find_install(
    version_build: str, sha256: Optional[str], installed: List['InstalledVersion'], count: int = 1
) -> Optional['InstalledVersion']:
    """
    Installed version for a single version-build and sha, legacy folder allowed
    """
    return _match_install(version_build, sha256, {iv.path.name: iv for iv in installed}, count)


def find_installed_by_build(
    build: str, repo_name: Optional[str] = None
) -> Optional[InstalledVersion]:
    """
    Find an installed version by its build string
    """
    for v in list_installed():
        if v.version.build == build:
            if repo_name is None or v.repo_name == repo_name:
                return v
    return None


def list_installed() -> List[InstalledVersion]:
    """
    Scan browsers/ for installed versions, sorted by repo then version descending
    """
    installed: List[InstalledVersion] = []
    config = load_config()
    active = config.get('active_version')

    if not BROWSERS_DIR.exists():
        return installed

    for repo_dir in BROWSERS_DIR.iterdir():
        if not repo_dir.is_dir() or repo_dir.name.startswith('.'):
            continue

        for version_dir in repo_dir.iterdir():
            if not version_dir.is_dir() or version_dir.name.startswith('.'):
                continue

            version_json = version_dir / 'version.json'
            if not version_json.exists():
                continue

            try:
                ver = Version.from_path(version_dir)
                with open(version_json, 'rb') as f:
                    version_data = orjson.loads(f.read())
                rel_path = f"browsers/{repo_dir.name}/{version_dir.name}"
                installed.append(
                    InstalledVersion(
                        repo_name=repo_dir.name,
                        version=ver,
                        path=version_dir,
                        is_active=(rel_path == active),
                        is_prerelease=version_data.get('prerelease', False),
                        asset_id=version_data.get('asset_id'),
                        asset_size=version_data.get('asset_size'),
                        asset_updated_at=version_data.get('asset_updated_at'),
                        sha256=version_data.get('sha256'),
                        created_at=version_data.get('created_at'),
                    )
                )
            except (FileNotFoundError, orjson.JSONDecodeError):
                continue

    installed.sort(key=lambda x: (x.repo_name, x.version), reverse=True)
    return installed


def get_active_path() -> Optional[Path]:
    """
    Get path to active version, or None if no version is active
    """
    config = load_config()
    active = config.get('active_version')

    # A released library launches the build it was released with, whatever
    # happens to be marked active, unless the user explicitly chose otherwise.
    from .browser_pin import effective_pin, matches

    pin = effective_pin(config)
    if pin:
        for inst in list_installed():
            if matches(pin, inst.repo_name, inst.version.version or '', inst.version.build):
                if active != inst.relative_path:
                    config['active_version'] = inst.relative_path
                    save_config(config)
                return inst.path
        return None

    if active:
        path = INSTALL_DIR / active
        if path.exists() and (path / 'version.json').exists():
            return path

    # Only auto-select if user didnt set a channel or pin
    if not config.get('channel') and not config.get('pinned'):
        installed = list_installed()
        if installed:
            config['active_version'] = installed[0].relative_path
            save_config(config)
            return installed[0].path

    return None


def set_active(relative_path: str) -> None:
    """
    Set the active version by its relative path
    """
    config = load_config()
    config['active_version'] = relative_path
    save_config(config)


def find_installed_version(specifier: str) -> Optional[Path]:
    """
    Find an installed version by path, build, full version, or repo/build
    """
    installed = list_installed()
    if not installed:
        return None

    specifier_lower = specifier.lower()

    for v in installed:
        if v.relative_path == specifier or v.relative_path == f"browsers/{specifier}":
            return v.path
        if f"browsers/{v.repo_name}/{v.version.full_string}".endswith(specifier):
            return v.path
        if f"{v.repo_name}/{v.version.build}".lower() == specifier_lower:
            return v.path
        if v.version.build.lower() == specifier_lower:
            return v.path
        if v.version.full_string.lower() == specifier_lower:
            return v.path
        if v.version.version and v.version.version.lower() == specifier_lower:
            return v.path

    return None


def _extract_mac_app(source: BinaryIO, staging: Path, version: str) -> None:
    """Restore the verified macOS archive inside a fresh, private staging directory."""
    wrapper = f"crimson-{version}/"
    app = staging / "Crimson.app"
    launcher = app / "Contents/MacOS/crimson"
    links: dict[Path, str] = {}
    directories: dict[Path, int] = {}
    with zipfile.ZipFile(source) as archive:
        for entry in archive.infolist():
            if entry.filename == wrapper and entry.is_dir():
                continue
            name = entry.orig_filename.removeprefix(wrapper).removesuffix("/")
            parts = name.split("/")
            if (parts[0] != app.name or any(part in ("", ".", "..") for part in parts)
                    or any(char in name for char in "\\:\x00")):
                raise ValueError("Invalid macOS bundle path")
            dest = staging.joinpath(*parts)
            mode = entry.external_attr >> 16
            kind = stat.S_IFMT(mode)
            if dest in links or dest in directories or (dest == app and not entry.is_dir()):
                raise ValueError("Invalid or duplicate macOS bundle entry")
            if entry.is_dir() and kind in (0, stat.S_IFDIR):
                dest.mkdir(parents=True, exist_ok=True)
                directories[dest] = mode & 0o777
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            if entry.is_dir() or dest.exists():
                raise ValueError("Conflicting macOS bundle entry")
            if kind == stat.S_IFLNK:
                if not 0 < entry.file_size <= 4096:
                    raise ValueError("Invalid framework link length")
                target = archive.read(entry).decode("utf-8")
                if target.startswith("/") or any(char in target for char in "\\:\x00"):
                    raise ValueError("Invalid framework link target")
                links[dest] = target
            elif kind in (0, stat.S_IFREG):
                if dest == launcher and not (mode & stat.S_IXUSR):
                    raise ValueError("macOS launcher is not executable")
                with archive.open(entry) as member, dest.open("xb") as output:
                    shutil.copyfileobj(member, output)
                dest.chmod(mode & 0o777)
            else:
                raise ValueError("Unsupported macOS bundle entry")

    if not launcher.is_file():
        raise ValueError("Missing macOS launcher")

    # Resolve against the staged tree before creating any link. A parent component
    # after Versions/Current must apply to its actual target, not to the alias.
    for link, target in links.items():
        if link.exists():
            raise ValueError("A framework link cannot contain archive entries")
        path = link.parent
        pending = target.split("/")[::-1]
        hops = 0
        while pending:
            part = pending.pop()
            if not path.is_dir() or (part == ".." and path == app):
                raise ValueError("Framework link leaves the application or is broken")
            path = path.parent if part == ".." else path / part
            if path in links:
                hops += 1
                if hops > 32:
                    raise ValueError("Cyclic or excessively deep framework link")
                pending.extend(reversed(links[path].split("/")))
                path = path.parent
        if not path.exists():
            raise ValueError("Broken framework link")

    for link, target in links.items():
        os.symlink(target, link)
    for directory in sorted(directories, reverse=True):
        directory.chmod(directories[directory])


def install_versioned(fetcher, replace: bool = False) -> bool:
    """
    Install to browsers/{repo_name}/{version}-{build}-{sha8}, suffix omitted when no sha.

    Uses a cross-process download lock, optional ``.sha256`` sidecar verification,
    and an atomic same-filesystem staging directory swap so interrupted downloads
    never leave a half-extracted installation behind.
    """
    with download_lock(INSTALL_DIR):
        repo_name = get_repo_name(fetcher.github_repo)
        if fetcher._selected_version and fetcher._selected_version.sha256:
            sha8 = fetcher._selected_version.sha8
        else:
            sha8 = getattr(fetcher, "installed_sha8", "")
        version_folder = version_folder_name(fetcher.version, fetcher.build, sha8)
        parent_dir = BROWSERS_DIR / repo_name
        install_path = parent_dir / version_folder

        if install_path.exists() and (install_path / 'version.json').exists():
            if not replace:
                installed_v = find_installed_by_build(fetcher.build, repo_name)
                change_msg = ""
                if installed_v and fetcher._selected_version:
                    changes = installed_v.get_changes(fetcher._selected_version)
                    if changes:
                        change_msg = f" ({', '.join(changes)})"

                rprint(f"Version v{fetcher.verstr} already installed{change_msg}.", fg="yellow")
                if change_msg:
                    rprint("Use --replace to update with the new release.", fg="yellow")
                else:
                    rprint("Use --replace to reinstall.", fg="yellow")
                if not load_config().get('active_version'):
                    set_active(f"browsers/{repo_name}/{version_folder}")
                return False
            rprint(f"Replacing: {install_path}", fg="yellow")

        parent_dir.mkdir(parents=True, exist_ok=True)
        enforce_min_safe_version(
            fetcher.version,
            fetcher.build,
            min_safe_version=getattr(fetcher, "min_safe_version", None),
            approved_versions=getattr(fetcher, "approved_versions", None),
        )
        staging_dir = Path(tempfile.mkdtemp(prefix=f".{version_folder}.staging-", dir=parent_dir))
        part_path = parent_dir / f".{version_folder}.part"
        backup_dir: Optional[Path] = None

        try:
            mode = "r+b" if part_path.is_file() else "w+b"
            with open(part_path, mode) as temp_file:
                try:
                    fetcher.download_file(temp_file, fetcher.url, resume_path=part_path)
                except TypeError:
                    # Backwards compatibility for test subclasses overriding download_file(buf, url).
                    temp_file.seek(0)
                    temp_file.truncate(0)
                    fetcher.download_file(temp_file, fetcher.url)
                temp_file.flush()

                expected_sha = (
                    fetcher._selected_version.sha256
                    if fetcher._selected_version
                    else getattr(fetcher, "installed_sha256", None)
                )
                if not expected_sha:
                    sha256_url = (
                        fetcher._selected_version.sha256_url
                        if fetcher._selected_version
                        else getattr(fetcher, "installed_sha256_url", None)
                    )
                    asset_name = (
                        fetcher._selected_version.asset_name
                        if fetcher._selected_version
                        else getattr(fetcher, "installed_asset_name", None)
                    )
                    if sha256_url:
                        expected_sha = fetch_sha256_sidecar(sha256_url, asset_name=asset_name)
                try:
                    verify_sha256(temp_file, expected_sha, desc=f"Crimson v{fetcher.verstr}")
                except Exception:
                    # Corrupt partial download: remove .part safely so next run starts clean.
                    temp_file.close()
                    part_path.unlink(missing_ok=True)
                    raise

                rprint(f'Extracting Crimson: {install_path}')
                if OS_NAME == "mac":
                    _extract_mac_app(temp_file, staging_dir, fetcher.verstr)
                else:
                    unzip(temp_file, str(staging_dir))
                    flatten_single_root(staging_dir)

                # Preserve build-time metadata (product, split_fonts, fonts_asset, etc.)
                # written into the archive's own version.json by release-crimson.sh.
                archive_meta: Dict = {}
                staged_version_json = staging_dir / 'version.json'
                if not staged_version_json.is_file():
                    mac_vj = staging_dir / 'Crimson.app' / 'Contents' / 'Resources' / 'version.json'
                    if mac_vj.is_file():
                        staged_version_json = mac_vj
                if staged_version_json.is_file():
                    try:
                        archive_meta = orjson.loads(staged_version_json.read_bytes())
                    except orjson.JSONDecodeError:
                        archive_meta = {}

                if fetcher._selected_version:
                    metadata = {**archive_meta, **fetcher._selected_version.to_metadata()}
                    if expected_sha and not metadata.get('sha256'):
                        metadata['sha256'] = expected_sha
                else:
                    metadata = {
                        **archive_meta,
                        'version': fetcher.version,
                        'build': fetcher.build,
                        'prerelease': fetcher.is_prerelease,
                        'sha256': expected_sha or getattr(fetcher, "installed_sha256", None),
                        'created_at': getattr(fetcher, "installed_created_at", None),
                        'interface': getattr(fetcher, "installed_interface", 1),
                    }
                write_atomic(staging_dir / 'version.json', orjson.dumps(metadata))

            part_path.unlink(missing_ok=True)

            if OS_NAME == 'lin':
                os.system(f'chmod -R 755 {shlex.quote(str(staging_dir))}')  # nosec

            # A failed font download must leave the active installation untouched.
            if metadata.get('split_fonts') or (
                (staging_dir / 'fontconfig').is_dir() and not (staging_dir / 'fonts').is_dir()
            ):
                ensure_fonts_installed(staging_dir, release=getattr(fetcher, 'release', None))

            # Atomic same-filesystem directory swap.
            if install_path.exists():
                backup_dir = parent_dir / f".{version_folder}.old-{os.getpid()}"
                if backup_dir.exists():
                    shutil.rmtree(backup_dir)
                os.replace(install_path, backup_dir)
            try:
                os.replace(staging_dir, install_path)
            except Exception:
                if backup_dir is not None and backup_dir.exists() and not install_path.exists():
                    os.replace(backup_dir, install_path)
                raise
            if backup_dir is not None and backup_dir.exists():
                shutil.rmtree(backup_dir, ignore_errors=True)

            set_active(f"browsers/{repo_name}/{version_folder}")

            # Mark the install dir as compatible with this version
            COMPAT_FLAG.touch()

            rprint(f'\nCrimson v{fetcher.verstr} installed.', fg="green")
            rprint(f'Path: {install_path}', fg="green")
            return True

        except Exception as e:
            rprint(f"Error: {e}", fg="red")
            raise
        finally:
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)


def remove_version(path: Path) -> bool:
    """
    Remove a specific version installation
    """
    if not path.exists():
        return False

    rprint(f'Removing: {path}')
    shutil.rmtree(path)

    parent = path.parent
    if parent.exists() and parent != BROWSERS_DIR and not any(parent.iterdir()):
        parent.rmdir()
    if BROWSERS_DIR.exists() and not any(BROWSERS_DIR.iterdir()):
        BROWSERS_DIR.rmdir()

    config = load_config()
    try:
        rel_path = str(path.relative_to(INSTALL_DIR))
        if config.get('active_version') == rel_path:
            remaining = list_installed()
            config['active_version'] = remaining[0].relative_path if remaining else None
            save_config(config)
    except ValueError:
        pass  # Path not relative to INSTALL_DIR

    return True


def installed_label(iv: 'InstalledVersion') -> str:
    """
    Short tag to tell coexisting installs apart, date or sha8
    """
    from .pkgman import format_asset_date

    if iv.created_at:
        date = format_asset_date(iv.created_at)
        if date:
            return date
    sha8 = (iv.sha256 or "")[:8]
    return sha8 or ""


def print_tree(show_header: bool = True, show_paths: bool = False) -> None:
    """
    Print installed versions as a tree
    """
    installed = list_installed()

    if not installed:
        rprint("No versions installed.", fg="yellow")
        rprint("Run `crimson fetch` to install.", fg="yellow")
        return

    if show_header:
        rprint("Installed versions:\n", fg="yellow")

    current_repo = None
    for i, v in enumerate(installed):
        is_last = (i == len(installed) - 1) or (installed[i + 1].repo_name != v.repo_name)

        if v.repo_name != current_repo:
            current_repo = v.repo_name
            click.secho(f"{current_repo}/", fg="cyan", bold=True, nl=False)
            if show_paths:
                click.secho(f" -> {BROWSERS_DIR / current_repo}", fg="bright_black")
            else:
                click.echo()

        branch = "└── " if is_last else "├── "
        color = "green" if v.is_active else None

        click.echo(f"    {branch}", nl=False)
        click.secho(f"v{v.version.full_string}", fg=color, bold=v.is_active, nl=False)
        if v.is_prerelease:
            click.secho(" (prerelease)", fg="yellow", nl=False)
        else:
            click.secho(" (stable)", fg="blue", nl=False)
        tag = installed_label(v)
        if tag:
            click.secho(f" ({tag})", fg="bright_black", nl=False)
        if v.is_active:
            click.secho(" (active)", fg="green", bold=True, nl=False)
        click.echo()
