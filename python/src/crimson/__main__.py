"""
CLI package manager for Crimson
"""

import re
from collections import Counter
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as pkg_version
from os import environ
from pathlib import Path
from typing import Any, List, NoReturn, Optional, Tuple

import requests
import rich_click as click

from camoucore.fpgen_model import ensure_fpgen_model
from camoucore.geolocation import (
    ALLOW_GEOIP,
    GEOIP_DIR,
    _load_geoip_repos,
    download_mmdb,
    get_mmdb_path,
    load_geoip_config,
    save_geoip_config,
    warn_if_deprecated,
)
from .multiversion import (
    BROWSERS_DIR,
    CONFIG_FILE,
    REPO_CACHE_FILE,
    InstalledVersion,
    find_install,
    get_default_channel,
    latest_per_build,
    list_installed,
    load_config,
    load_repo_cache,
    print_tree,
    remove_version,
    save_config,
    save_repo_cache,
)
from .browser_pin import BrowserPin, effective_pin, load_pin
from .pkgman import (
    INSTALL_DIR,
    LAUNCHER_CONSTANTS,
    OS_NAME,
    AvailableVersion,
    CrimsonFetcher,
    RepoConfig,
    Version,
    download_archives,
    format_asset_date,
    incompatible_message,
    installed_verstr,
    interface_supported,
    list_available_versions,
    rprint,
    tagged_versions,
    upgrade_message,
)


def _inquirer_select(
    choices: List[Tuple[str, Any]],
    message: str,
) -> Optional[Any]:
    """
    Generic inquirer selection. Returns selected value or None
    """
    import inquirer
    from inquirer.themes import GreenPassion

    try:
        result = inquirer.prompt(
            [inquirer.List("item", message=message, choices=choices, carousel=True)],
            theme=GreenPassion(),
        )
        return result["item"] if result else None
    except KeyboardInterrupt:
        return None


def _find_installed(specifier: str) -> Optional[InstalledVersion]:
    """
    Find installed version by channel path, build, or full version string
    """
    spec = specifier.lower()
    installed = list_installed()

    parts = spec.split("/")

    for v in installed:
        if any(
            [
                v.channel_path.lower() == spec,
                v.relative_path.lower() == spec,
                v.version.build.lower() == spec,
                v.version.full_string.lower() == spec,
            ]
        ):
            return v
        # Match repo/version without channel for example official/134.0.2-beta.20
        if len(parts) == 2:
            repo, ver = parts
            if v.repo_name == repo and v.version.full_string.lower() == ver:
                return v

    # Match repo/channel for example official/stable gets latest installed for that channel
    if len(parts) == 2:
        repo, ctype = parts
        if ctype in ("stable", "prerelease"):
            is_pre = ctype == "prerelease"
            for v in installed:
                if v.repo_name == repo and v.is_prerelease == is_pre:
                    return v

    return None


def _get_geoip_source_name() -> str:
    """
    Get the name of the active GeoIP source
    """
    try:
        return load_geoip_config().get("name", "Default")
    except Exception:
        return "Default"


def _do_sync(spoof_os=None, spoof_arch=None) -> bool:
    """
    Sync available versions from remote repositories. Returns True on success
    """
    rprint("Syncing repositories...", fg="yellow")

    cache = {"repos": [], "incompatible": [], "spoof_os": spoof_os, "spoof_arch": spoof_arch}

    for repo_config in RepoConfig.load_repos():
        rprint(f"  {repo_config.name}...", fg="cyan", nl=False)
        try:
            listed = list_available_versions(
                repo_config=repo_config,
                include_prerelease=True,
                spoof_os=spoof_os,
                spoof_arch=spoof_arch,
                include_incompatible=True,
            )
            versions = [v for v in listed if interface_supported(v.interface)]
            cache["incompatible"] += [
                {
                    "repo": repo_config.name,
                    "version": v.version.version,
                    "build": v.version.build,
                    "interface": v.interface,
                }
                for v in listed
                if not interface_supported(v.interface)
            ]
            repo_data = {
                "name": repo_config.name,
                "repo": repo_config.repo,
                "versions": [
                    {
                        "version": v.version.version,
                        "build": v.version.build,
                        "url": v.url,
                        "is_prerelease": v.is_prerelease,
                        "asset_id": v.asset_id,
                        "asset_size": v.asset_size,
                        "asset_updated_at": v.asset_updated_at,
                        "sha256": v.sha256,
                        "created_at": v.asset_created_at,
                        "interface": v.interface,
                    }
                    for v in versions
                ],
            }
            cache["repos"].append(repo_data)
            rprint(f" {len(versions)} versions", fg="green")
        except Exception as e:
            rprint(f" Error: {e}", fg="red")

    save_repo_cache(cache)
    if cache["incompatible"]:
        newest = max(cache["incompatible"], key=lambda v: Version(v["build"], v["version"]))
        rprint(upgrade_message(Version(newest["build"], newest["version"]), newest["interface"]), fg="yellow")
    total = sum(len(r["versions"]) for r in cache["repos"])
    platform_str = f" ({spoof_os}/{spoof_arch})" if spoof_os else ""
    rprint(
        f"\nSynced {total} versions from {len(cache['repos'])} repos{platform_str}.",
        fg="green",
    )

    return True


def _ensure_synced() -> bool:
    """
    Ensure repo cache exists. Returns True if synced, False if not
    """
    if not REPO_CACHE_FILE.exists():
        rprint("No repo cache found. Run 'crimson sync' first.", fg="red")
        return False
    return True


class CrimsonUpdate(CrimsonFetcher):
    """
    Checks & updates Crimson
    """

    def __init__(
        self,
        repo_config: Optional[RepoConfig] = None,
        selected_version: Optional[AvailableVersion] = None,
    ) -> None:
        super().__init__(repo_config=repo_config, selected_version=selected_version)
        try:
            self.current_verstr = installed_verstr()
        except FileNotFoundError:
            self.current_verstr = None

    def is_updated_needed(self) -> bool:
        return self.current_verstr is None or self.current_verstr != self.verstr

    def update(self, replace: bool = False, i_know_what_im_doing: bool = False) -> None:
        if not self.is_updated_needed() and not replace:
            rprint("Crimson binaries up to date!", fg="green")
            rprint(f"Current version: v{self.current_verstr}", fg="green")
            return

        if self.is_prerelease and not i_know_what_im_doing:
            rprint(f"Warning: v{self.verstr} is a prerelease version!", fg="yellow")
            try:
                confirmed = click.confirm("Continue with prerelease installation?")
            except click.Abort:
                confirmed = False
            if not confirmed:
                _fail("Installation cancelled.")

        action = "Installing" if self.current_verstr else "Fetching"
        rprint(f"{action} Crimson v{self.verstr}...", fg="yellow")
        self.install(replace=replace)


@click.group()
@click.version_option(package_name="crimsonbrowser", prog_name="crimson")
def cli() -> None:
    pass


@cli.command(name="login")
def login():
    """Activate a key or sign up for an email-verified free trial."""
    from .licensing import LicenseError, terminal_login

    try:
        terminal_login()
    except LicenseError as exc:
        _fail(str(exc))


@cli.command(name="sync")
@click.option(
    "--spoof-os",
    type=click.Choice(["auto", "mac", "win", "lin"]),
    help="Spoof OS (auto = native)",
)
@click.option(
    "--spoof-arch",
    type=click.Choice(["auto", "x86_64", "i686", "arm64"]),
    help="Spoof architecture (auto = native)",
)
def sync(spoof_os, spoof_arch):
    """
    Sync available versions from remote repositories
    """
    if spoof_os == "auto":
        spoof_os = None
    if spoof_arch == "auto":
        spoof_arch = None
    _do_sync(spoof_os=spoof_os, spoof_arch=spoof_arch)


def _install_browser(version: Optional[str] = None) -> None:
    config = load_config()
    pin = None if version else effective_pin(config)

    repo_name = spec = tag = None
    if version:
        parts = version.lower().split("/")
        if len(parts) == 1:
            repo_name, spec = RepoConfig.get_default_name(), parts[0]
        elif len(parts) in (2, 3):
            repo_name, spec = parts[0], parts[-1]
        else:
            _fail("Format: version-build, repo/version-build, or repo/channel/version-build")
        spec = spec.lstrip("v")
        tag = f"v{spec}"
    elif pin:
        # This library release pairs with exactly one browser build.
        repo_name, spec, tag = pin.repo_name, pin.spec, pin.tag

    repo_config, selected = (tag and _tagged_build(repo_name, tag, spec)) or _synced_build(
        config, repo_name, spec, pin
    )
    try:
        # The paired build is what this release was tested with; installing it
        # needs no "this is a prerelease" confirmation even when it is one.
        CrimsonUpdate(repo_config=repo_config, selected_version=selected).update(
            i_know_what_im_doing=pin is not None
        )
    except Exception as e:
        msg = str(e)
        if "404" in msg or "Not Found" in msg:
            rprint("Release not found (404). Asset may have been removed.", fg="red")
            _fail("Run 'crimson sync' to refresh available versions.")
        _fail(f"Error: {msg}")


def _installed_languages(active: Path) -> List[str]:
    # macOS stores Chromium strings inside versioned framework resources.
    tags = {p.stem for p in (active / "locales").glob("*.pak") if p.is_file()}
    frameworks = active / "Crimson.app/Contents/Frameworks"
    tags.update(
        p.parent.stem
        for p in frameworks.glob("*.framework/Versions/*/Resources/*.lproj/locale.pak")
        if p.is_file()
    )
    return sorted({
        "en-US" if tag == "en" else tag.replace("_", "-")
        for tag in tags
        if re.fullmatch(r"[a-z]{2,3}(?:[-_](?:[A-Z]{2}|[0-9]{3}))?", tag)
    })


@cli.command(name="download")
@click.argument("target", required=False, type=click.Choice([*LAUNCHER_CONSTANTS["downloadTargets"], "language"]))
@click.argument("locale", required=False)
@click.option("--output", "-o", type=click.Path(file_okay=False, path_type=Path), help="Save verified ZIPs without installing.")
@click.option("--core-only", is_flag=True, help="Export only the browser ZIP, without the separate font pack.")
def download(target, locale, output, core_only):
    """Install locally, export another platform, or check bundled languages."""
    from .multiversion import get_active_path

    if locale and target != "language":
        raise click.UsageError("A locale goes after 'download language'.")
    if target == "language":
        if output or core_only:
            raise click.UsageError("Language resources are part of the local browser.")
        active = get_active_path()
        languages = _installed_languages(active) if active else LAUNCHER_CONSTANTS["browserLocales"]
        if not active:
            click.echo("Paired browser not installed. Run 'crimson download' to install it.")
        if not languages:
            _fail("No bundled language resources found.")
        if not locale:
            click.echo("Bundled languages: " + ", ".join(languages))
            return
        requested = locale.replace("_", "-").lower()
        match = next((tag for tag in languages if tag.lower() == requested), None)
        if not match:
            _fail("Unknown language. Run 'crimson download language' to list bundled languages.")
        label = "Already bundled" if active else "Included in the paired build"
        click.echo(f"{label}: {match}. Use locale='{match}' at launch.")
        return

    host = (OS_NAME, RepoConfig.get_default().get_arch())
    os_short, arch = LAUNCHER_CONSTANTS["downloadTargets"][target] if target else host
    if not output and not core_only and (os_short, arch) == host:
        _install_browser()
        return
    try:
        download_archives(os_short, arch, output or Path("crimson-downloads"), core_only)
    except Exception as exc:
        _fail(f"Download failed: {exc}")


cli.add_command(download, "install")


@cli.command(name="fetch")
@click.argument("version", default=None, required=False)
def fetch(version):
    """Install a browser version and provision optional runtime components."""
    _install_browser(version)
    if ALLOW_GEOIP:
        download_mmdb()
    ensure_fpgen_model()
    from .widevine import _resolve_default_executable, maybe_ensure_widevine_for_launch

    maybe_ensure_widevine_for_launch(_resolve_default_executable(INSTALL_DIR))
    # The default addons are not part of the browser bundle: each is downloaded
    # from the release pinned in data/, and verified against its sha256.
    from .addons import fetch_default_addons

    try:
        fetch_default_addons()
    except Exception as e:
        _fail(f"Error installing the default addons: {e}")


def _fail(message: str) -> NoReturn:
    """
    Print an error and exit non-zero, so a script or CI step stops here
    """
    rprint(message, fg="red")
    raise SystemExit(1)


def _tagged_build(
    repo_name: str, tag: str, spec: str
) -> Optional[Tuple[RepoConfig, AvailableVersion]]:
    """
    The build `spec` names, read from its own release with one API call. None
    when the source has no such tag: early builds were published under others.
    """
    repo_config = RepoConfig.find_by_name(repo_name)
    if repo_config is None:
        return None
    try:
        versions = tagged_versions(repo_config, tag)
    except requests.RequestException as e:
        _fail(f"Error: {e}")
    match = next((v for v in versions if v.version.full_string == spec), None)
    return (repo_config, match) if match else None


def _synced_build(
    config: dict, repo_name: Optional[str], spec: Optional[str], pin: Optional[BrowserPin]
) -> Tuple[Optional[RepoConfig], AvailableVersion]:
    """
    Sync every source, then resolve against the cache the build fetch was
    asked for: `spec`, the release's pin, or the user's pin or channel
    """
    _do_sync()
    cache = load_repo_cache()

    repo_data = None
    ver_data = None
    if pin:
        repo_data = _repo_data(cache, repo_name)
        if repo_data is not None:
            ver_data = _pin_target(repo_data, spec, None)
        if ver_data is None:
            _fail(f"{pin.tag}, the browser this crimson release pairs with, is not in "
                  f"{repo_name}'s releases. Run 'crimson sync' and try again.")
    elif spec:
        repo_data = _repo_data(cache, repo_name)
        if repo_data is not None:
            ver_data, _ = _resolve_spec(repo_data, spec)
    elif config.get("pinned"):
        channel = config.get("channel", "")
        repo_name = channel.split("/")[0] if "/" in channel else channel
        repo_data = _repo_data(cache, repo_name)
        if repo_data is not None:
            ver_data = _pin_target(repo_data, config["pinned"], config.get("pinned_sha"))
    else:
        channel = config.get("channel") or get_default_channel()
        repo_name, ctype = (channel.split("/", 1) + ["stable"])[:2]
        repo_data = _repo_data(cache, repo_name)
        if repo_data is not None:
            is_pre = ctype == "prerelease"
            latest = [
                v
                for v in latest_per_build(repo_data.get("versions", []))
                if v.get("is_prerelease", False) == is_pre
            ]
            if not latest and not config.get("channel") and not is_pre:
                latest = latest_per_build(repo_data.get("versions", []))
            ver_data = latest[0] if latest else None

    if ver_data is None:
        if spec:
            for v in cache.get("incompatible", []):
                if v["repo"].lower() == (repo_name or "").lower() and \
                        f"{v['version']}-{v['build']}" == spec:
                    _fail(incompatible_message(Version(v["build"], v["version"]), v["interface"]))
        _fail(f"Version '{spec or repo_name}' not found in cache. Run 'crimson sync'.")

    selected = AvailableVersion(
        version=Version(ver_data["build"], ver_data["version"]),
        url=ver_data["url"],
        is_prerelease=ver_data.get("is_prerelease", False),
        sha256=ver_data.get("sha256"),
        asset_created_at=ver_data.get("created_at"),
        interface=ver_data.get("interface", 1),
    )
    return RepoConfig.find_by_name(repo_data["name"]), selected


def _set_channel(repo_name: str, channel_type: str):
    """
    Set to track a channel (fetches latest on fetch)
    """
    config = load_config()
    config["channel"] = f"{repo_name}/{channel_type}"
    config.pop("pinned", None)
    config.pop("pinned_sha", None)

    # Check if latest for this channel is already installed
    is_pre = channel_type == "prerelease"
    cache = load_repo_cache()
    for repo_data in cache.get("repos", []):
        if repo_data["name"].lower() != repo_name.lower():
            continue
        versions = repo_data.get("versions", [])
        candidates = [v for v in versions if v.get("is_prerelease", False) == is_pre]
        if candidates:
            latest_build = candidates[0]["build"]
            for inst in list_installed():
                if inst.version.build == latest_build and inst.repo_name == repo_name.lower():
                    config["active_version"] = inst.relative_path
                    save_config(config)
                    click.secho(
                        f"Channel: {repo_name.lower()}/{channel_type}", fg="cyan", bold=True
                    )
                    click.secho(f"Using latest: {inst.channel_path} (installed)", fg="green")
                    return
        break

    config.pop("active_version", None)
    save_config(config)
    click.secho(f"Channel: {repo_name.lower()}/{channel_type}", fg="cyan", bold=True)
    click.secho("Run 'crimson fetch' to install latest.", fg="yellow")


def _repo_data(cache: dict, repo_name: str) -> Optional[dict]:
    """
    Cache block for a repo by name
    """
    return next((r for r in cache.get("repos", []) if r["name"].lower() == repo_name.lower()), None)


def _resolve_spec(repo_data: dict, spec: str) -> Tuple[Optional[dict], Optional[str]]:
    """
    Resolve a version-build or version-build-sha8 spec against cache entries.
    Returns (asset, sha) for a specific date, (latest, None) to follow the latest,
    or (None, None) when the spec is unknown.
    """
    versions = repo_data.get("versions", [])
    for v in versions:
        sha = v.get("sha256") or ""
        if sha and spec == f"{v['version']}-{v['build']}-{sha[:8]}":
            return v, sha
    for v in latest_per_build(versions):
        if spec == f"{v['version']}-{v['build']}":
            return v, None
    return None, None


def _pin_target(repo_data: dict, pinned: str, pinned_sha: Optional[str]) -> Optional[dict]:
    """
    Cache entry a pin resolves to, the specific sha asset or the latest of the build
    """
    versions = repo_data.get("versions", [])
    if pinned_sha:
        return next((v for v in versions if v.get("sha256") == pinned_sha), None)
    return next(
        (v for v in latest_per_build(versions) if f"{v['version']}-{v['build']}" == pinned), None
    )


def _set_pinned(repo_name: str, channel_type: str, ver_data: dict, inst, sha: Optional[str] = None):
    """
    Pin a version-build, optionally to a specific dated asset by sha
    """
    config = load_config()
    config["channel"] = f"{repo_name.lower()}/{channel_type}"
    config["pinned"] = f"{ver_data['version']}-{ver_data['build']}"
    if sha:
        config["pinned_sha"] = sha
    else:
        config.pop("pinned_sha", None)
    tag = f" ({sha[:8]})" if sha else ""
    display = f"{repo_name.lower()}/{channel_type}/{ver_data['version']}-{ver_data['build']}{tag}"
    if inst:
        config["active_version"] = inst.relative_path
        save_config(config)
        click.secho(f"Pinned: {display} (installed)", fg="green")
    else:
        config.pop("active_version", None)
        save_config(config)
        click.secho(f"Pinned: {display}", fg="cyan", bold=True)
        click.secho("Run 'crimson fetch' to install.", fg="yellow")


@cli.command(name="set")
@click.argument("specifier", required=False)
@click.option("--geoip", is_flag=True, help="Select GeoIP source instead")
@click.option(
    "--release", "paired", is_flag=True,
    help="Forget any explicit choice and use the browser this crimson release pairs with",
)
def set_cmd(specifier, geoip, paired):
    """
    \b
    Set the active Crimson version to use & fetch.
    By default, this opens an interactive selector for versions and settings.
    You can also pass a specifier to activate directly:
    Pin version:
        crimson set official/stable/134.0.2-beta.20
    Automatically find latest in a channel source:
        crimson set official/stable
    """
    if geoip:
        _select_geoip_source()
        return

    if paired:
        pin = load_pin()
        if pin is None:
            rprint("This crimson is a development copy; it pairs with no particular browser.", fg="yellow")
            return
        config = load_config()
        for key in ("channel", "pinned", "pinned_sha", "active_version"):
            config.pop(key, None)
        save_config(config)
        click.secho(f"Using the paired browser: {pin.repo_name} {pin.spec} ({pin.tag})", fg="green")
        click.secho("Run 'crimson fetch' if it is not installed.", fg="yellow")
        return

    if specifier:
        parts = specifier.lower().split("/")

        # 2-part sets a channel like official/stable
        if len(parts) == 2:
            repo_name, ctype = parts
            if ctype not in ("stable", "prerelease"):
                rprint(f"Unknown channel type '{ctype}'. Use 'stable' or 'prerelease'.", fg="red")
                return
            _set_channel(repo_name, ctype)
            return

        # 1-part pins in the default repo, 3-part names the repo and channel
        if len(parts) == 1:
            repo_name, spec = RepoConfig.get_default_name(), parts[0]
        elif len(parts) == 3:
            repo_name, ctype, spec = parts
            if ctype not in ("stable", "prerelease"):
                rprint(f"Unknown channel type '{ctype}'. Use 'stable' or 'prerelease'.", fg="red")
                return
        else:
            rprint(f"Invalid specifier '{specifier}'.", fg="red")
            rprint("Use: version-build, repo/channel, or repo/channel/version-build", fg="yellow")
            return

        if not _ensure_synced():
            return
        repo_data = _repo_data(load_repo_cache(), repo_name)
        if repo_data is None:
            rprint(f"Repo '{repo_name.lower()}' not in cache. Run 'crimson sync'.", fg="red")
            return
        ver_data, sha = _resolve_spec(repo_data, spec.lstrip("v"))
        if ver_data is None:
            rprint(f"Version '{spec}' not found in {repo_name.lower()}.", fg="red")
            return
        ctype = "prerelease" if ver_data.get("is_prerelease") else "stable"
        vb = f"{ver_data['version']}-{ver_data['build']}"
        count = sum(1 for x in repo_data.get("versions", []) if f"{x['version']}-{x['build']}" == vb)
        inst = find_install(vb, ver_data.get("sha256"), list_installed(), count)
        _set_pinned(repo_data["name"], ctype, ver_data, inst, sha=sha)
        return

    if not _ensure_synced():
        return

    import inquirer
    from inquirer.themes import GreenPassion

    cache = load_repo_cache()
    installed_list = list_installed()

    if not cache.get("repos"):
        rprint("No versions in cache. Run 'crimson sync' first.", fg="red")
        return

    channels = []
    for repo_data in cache["repos"]:
        name = repo_data["name"]
        versions = repo_data.get("versions", [])
        stable = latest_per_build([v for v in versions if not v.get("is_prerelease")])
        prereleases = latest_per_build([v for v in versions if v.get("is_prerelease")])
        if stable:
            channels.append((name, "stable", stable[0]))
        if prereleases:
            channels.append((name, "prerelease", prereleases[0]))

    config = load_config()
    channel = config.get("channel") or get_default_channel()
    pinned = config.get("pinned")
    pinned_sha = config.get("pinned_sha")

    if pinned:
        click.secho(f"Pinned: {channel.lower()}/{pinned}", fg="cyan")
    else:
        click.secho(f"Channel: {channel.lower()}", fg="cyan")
    click.echo()

    # full dated lists so the pin picker can show every date, not just the latest
    channel_versions = {}
    for repo_data in cache["repos"]:
        name = repo_data["name"]
        versions = repo_data.get("versions", [])
        stable = [v for v in versions if not v.get("is_prerelease")]
        prereleases = [v for v in versions if v.get("is_prerelease")]
        if stable:
            channel_versions[(name, "stable")] = stable
        if prereleases:
            channel_versions[(name, "prerelease")] = prereleases

    while True:
        choices = [("Set channel", "channel")]
        for (name, ctype), versions in channel_versions.items():
            label = f"Pin version: {click.style(f'{name.lower()}/{ctype}', fg='cyan', bold=True)}"
            choices.append((label, ("pin", name, ctype, versions)))
        choices.append((click.style("Exit", fg="bright_black"), "exit"))

        answer = inquirer.prompt(
            [inquirer.List("action", message="Select", choices=choices, carousel=True)],
            theme=GreenPassion(),
        )
        if not answer:
            return

        action = answer["action"]

        if action == "exit":
            return

        elif action == "channel":
            ch_choices = []
            for name, ctype, latest in channels:
                ver_str = f"v{latest['version']}-{latest['build']}"
                is_current = channel == f"{name}/{ctype}"
                label = f"{name.lower()}/{ctype} (latest: {ver_str})"
                if is_current:
                    label = click.style(label, fg="green", bold=True) + " (current)"
                ch_choices.append((label, (name, ctype, latest)))
            ch_choices.append((click.style("Back", fg="bright_black"), None))

            ch_answer = inquirer.prompt(
                [
                    inquirer.List(
                        "channel",
                        message="Set channel",
                        choices=ch_choices,
                        carousel=True,
                    )
                ],
                theme=GreenPassion(),
            )
            if not ch_answer or ch_answer["channel"] is None:
                continue

            repo_name, ctype, _ = ch_answer["channel"]
            _set_channel(repo_name, ctype)
            return

        elif isinstance(action, tuple) and action[0] == "pin":
            _, rname, ctype, versions = action
            vb_counts = Counter(f"{x['version']}-{x['build']}" for x in versions)

            v_choices = []
            for v in versions:
                vb = f"{v['version']}-{v['build']}"
                sha = v.get("sha256") or ""
                date = format_asset_date(v.get("created_at"))
                inst = find_install(vb, v.get("sha256"), installed_list, vb_counts[vb])
                is_pinned = pinned == vb and pinned_sha == (sha or None)
                if is_pinned:
                    color, bold, status = "green", True, "(pinned)"
                elif inst:
                    color, bold, status = None, False, "(installed)"
                else:
                    color, bold, status = "bright_black", False, ""
                cells = [c for c in (date, f"({sha[:8]})" if sha else "", status) if c]
                meta = ("  " + "  ".join(cells)) if cells else ""
                v_choices.append((click.style(f"v{vb}", fg=color, bold=bold) + meta, v))

            v_choices.append((click.style("Back", fg="bright_black"), None))

            v_answer = inquirer.prompt(
                [
                    inquirer.List(
                        "version",
                        message=f"Pin version ({rname.lower()}/{ctype})",
                        choices=v_choices,
                        carousel=True,
                    )
                ],
                theme=GreenPassion(),
            )
            if not v_answer or v_answer["version"] is None:
                continue

            ver_data = v_answer["version"]
            vb = f"{ver_data['version']}-{ver_data['build']}"
            inst = find_install(vb, ver_data.get("sha256"), installed_list, vb_counts[vb])
            _set_pinned(rname, ctype, ver_data, inst, sha=ver_data.get("sha256"))
            return


def _select_geoip_source():
    """
    Interactive selection of GeoIP source
    """
    repos, _ = _load_geoip_repos()
    if not repos:
        rprint("No GeoIP sources configured.", fg="red")
        return

    current = load_geoip_config().get("name", "")
    choices = [
        (
            r["name"]
            + (" (deprecated)" if r.get("deprecated") else "")
            + (" [active]" if r.get("name") == current else ""),
            r,
        )
        for r in repos
    ]

    selected = _inquirer_select(choices, "Select GeoIP source")
    if not selected:
        return

    save_geoip_config(selected, explicit=True)
    rprint(f"GeoIP source: {selected['name']}", fg="green")
    warn_if_deprecated(selected)


@cli.command(name="list")
@click.argument("mode", default="installed", type=click.Choice(["installed", "all"]))
@click.option("--path", "show_paths", is_flag=True, help="Show full paths")
def list_cmd(mode, show_paths):
    """
    List Crimson versions

    installed  Show installed versions (default)
    all        Show all available versions from synced repos
    """
    if mode == "all":
        _list_all(show_paths)
    else:
        _list_installed(show_paths)


def _list_installed(show_paths: bool):
    """
    List installed versions
    """
    print_tree(show_paths=show_paths)

    click.echo()
    click.secho("geoip/", fg="cyan", bold=True, nl=False)
    if show_paths and GEOIP_DIR.exists():
        click.secho(f" -> {GEOIP_DIR}", fg="bright_black")
    else:
        click.echo()

    if GEOIP_DIR.exists():
        mmdb = get_mmdb_path()
        if mmdb.exists():
            click.echo(f"    └── {mmdb.name} ", nl=False)
            click.secho(f"({_get_geoip_source_name()})", fg="green")
        else:
            rprint("    └── Not downloaded", fg="yellow")
    else:
        rprint("    └── Not configured", fg="yellow")


def _list_all(show_paths: bool):
    """
    List all available versions from synced repos
    """
    if not _ensure_synced():
        return

    cache = load_repo_cache()
    installed = {v.version.build: v for v in list_installed()}

    rprint("Available versions:\n", fg="yellow")

    for repo_data in cache.get("repos", []):
        rname = repo_data["name"]
        versions = latest_per_build(repo_data.get("versions", []))

        click.secho(f"{rname}/", fg="cyan", bold=True)

        for i, v in enumerate(versions):
            build = v["build"]
            full_ver = f"{v['version']}-{build}"
            inst = installed.get(build)
            is_last = i == len(versions) - 1

            prefix = "└── " if is_last else "├── "
            color = "green" if inst and inst.is_active else None

            click.echo(f"    {prefix}", nl=False)
            click.secho(f"v{full_ver}", fg=color, bold=inst and inst.is_active, nl=False)

            if v.get("is_prerelease"):
                click.secho(" (prerelease)", fg="yellow", nl=False)
            else:
                click.secho(" (stable)", fg="blue", nl=False)

            if inst:
                if inst.is_active:
                    click.secho(" (installed, active)", fg="green", bold=True, nl=False)
                else:
                    click.secho(" (installed)", fg="green", nl=False)
                if show_paths:
                    click.secho(f" -> {inst.path}", fg="bright_black", nl=False)

            click.echo()

        click.echo()


@cli.command(name="remove")
@click.argument("version_path", required=False)
@click.option("--select", is_flag=True, help="Interactively select a version to remove")
@click.option("--yes", "-y", is_flag=True, help="Skip confirmation prompts")
def remove(version_path, select, yes):
    """
    \b
    Remove downloaded data. By default, this removes everything.
    Pass --select to pick a browser version to remove.
    """
    import shutil

    # Select mode: interactively pick a single version
    if select:
        installed = list_installed()
        if not installed:
            rprint("No browser versions installed.", fg="yellow")
            return
        from .multiversion import installed_label

        choices = []
        for v in installed:
            tag = installed_label(v)
            suffix = f" ({tag})" if tag else ""
            choices.append((v.channel_path + suffix + (" [active]" if v.is_active else ""), v))
        target = _inquirer_select(choices, "Select version to remove")
        if not target:
            rprint("Cancelled.", fg="yellow")
            return
        if yes or click.confirm(f"Remove {target.channel_path}?"):
            remove_version(target.path)
            rprint(f"Removed {target.channel_path}", fg="green")
        return

    # Specific version: remove just that one
    if version_path:
        target = _find_installed(version_path)
        if not target:
            rprint(f"Version '{version_path}' not found.", fg="red")
            return
        if yes or click.confirm(f"Remove {target.channel_path}?"):
            remove_version(target.path)
            rprint(f"Removed {target.channel_path}", fg="green")
        return

    # Default: remove everything
    if not INSTALL_DIR.exists() or not any(INSTALL_DIR.iterdir()):
        rprint("Nothing to remove.", fg="yellow")
        return

    if yes or click.confirm(f"Remove the crimson data directory ({INSTALL_DIR})?"):
        shutil.rmtree(INSTALL_DIR)
        rprint("Removed crimson data directory.", fg="green")


@cli.command(name="test")
@click.option("--executable-path", help="Path to the Crimson executable", default=None)
@click.argument("url", default=None, required=False)
def test(url: Optional[str] = None, executable_path: Optional[str] = None) -> None:
    """
    Open the Playwright inspector
    """
    from .sync_api import Crimson

    with Crimson(
        headless=False,
        env=environ,
        executable_path=executable_path,
    ) as browser:
        page = browser.new_page()
        if url:
            page.goto(url)
        page.pause()


@cli.command(name="open")
@click.option("--executable-path", default=None, help="Path to the Crimson executable")
@click.option("--lease-file", default=None, help="Path to a Crimson license lease file")
@click.option("--proxy", default=None, help="Proxy URL (http/https/socks5/anytls/wg/awg)")
@click.option("--geoip/--no-geoip", default=False, help="Derive timezone/locale/geolocation/WebRTC from proxy exit IP")
@click.option("--os", "target_os", default=None, type=click.Choice(["windows", "macos", "linux"]), help="Target OS identity")
@click.option("--locale", default=None, help="Explicit locale tag(s), e.g. en-US")
@click.option("--user-data-dir", default=None, help="Persistent profile directory")
@click.option("--exclude-addon", "exclude_addons", multiple=True, help="Default addon name to exclude (repeatable)")
@click.option("--humanize", is_flag=True, help="Enable humanized input hooks (Playwright mode only)")
@click.option("--standalone", is_flag=True, help="Spawn Crimson directly without Playwright CDP pipe")
@click.option("--headless", is_flag=True, help="Launch headless")
@click.option("--debug", is_flag=True, help="Enable verbose browser logging")
@click.argument("urls", nargs=-1)
def open_cmd(
    urls: Tuple[str, ...],
    executable_path: Optional[str],
    lease_file: Optional[str],
    proxy: Optional[str],
    geoip: bool,
    target_os: Optional[str],
    locale: Optional[str],
    user_data_dir: Optional[str],
    exclude_addons: Tuple[str, ...],
    humanize: bool,
    standalone: bool,
    headless: bool,
    debug: bool,
) -> None:
    """
    Launch an interactive Crimson session and clean up any managed tunnel on close
    """
    import shutil
    import subprocess
    import tempfile

    from .licensing import (
        discard_lease_heartbeat_plan,
        start_lease_heartbeat,
        take_lease_heartbeat_plan,
    )
    from .sync_api import Crimson, wait_until_closed
    from .tunnels import discard_tunnel_plan, take_tunnel_plan
    from .utils import launch_command_args, launch_options

    temp_profile_dir: Optional[str] = None
    if not user_data_dir:
        # Avoid ChromeProcessSingleton IPC delegation in --standalone mode and
        # ensure Playwright exits cleanly when the human closes the last tab.
        temp_profile_dir = tempfile.mkdtemp(prefix="crimson-open-")
        user_data_dir = temp_profile_dir

    opts_kwargs: dict[str, Any] = {
        "headless": headless,
        "debug": debug,
        "env": dict(environ),
        "user_data_dir": user_data_dir,
    }
    if executable_path:
        opts_kwargs["executable_path"] = executable_path
    if lease_file:
        opts_kwargs["lease_file"] = lease_file
    if proxy:
        opts_kwargs["proxy"] = proxy
    if geoip:
        opts_kwargs["geoip"] = True
    if target_os:
        opts_kwargs["os"] = target_os
    if locale:
        opts_kwargs["locale"] = locale
    if exclude_addons:
        opts_kwargs["exclude_addons"] = list(exclude_addons)

    try:
        if standalone:
            if humanize:
                _fail("--humanize requires Playwright mode (omit --standalone).")
            built = launch_options(**opts_kwargs)
            tunnel_plan = take_tunnel_plan(built)
            heartbeat_plan = take_lease_heartbeat_plan(built)
            heartbeat_cleanup = None
            proc: Optional[subprocess.Popen[bytes]] = None
            try:
                cmd = [str(built["executable_path"]), *launch_command_args(built), *urls]
                proc_env = {str(k): str(v) for k, v in (built.get("env") or {}).items() if v is not None}
                if heartbeat_plan is not None:
                    _, heartbeat_cleanup = start_lease_heartbeat(heartbeat_plan)
                proc = subprocess.Popen(cmd, env=proc_env)  # nosec
                try:
                    rc = proc.wait()
                except KeyboardInterrupt:
                    proc.terminate()
                    try:
                        rc = proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        rc = proc.wait()
                if rc:
                    raise SystemExit(rc)
            finally:
                if heartbeat_cleanup is not None:
                    heartbeat_cleanup()
                elif heartbeat_plan is not None:
                    discard_lease_heartbeat_plan(heartbeat_plan)
                discard_tunnel_plan(tunnel_plan)
            return

        if humanize:
            opts_kwargs["humanize"] = True
        opts_kwargs["persistent_context"] = True

        with Crimson(**opts_kwargs) as handle:
            page = handle.pages[0] if handle.pages else handle.new_page()
            for idx, url in enumerate(urls):
                p = page if idx == 0 else handle.new_page()
                p.goto(url)
            try:
                wait_until_closed(handle, exit_when_no_pages=True)
            except KeyboardInterrupt:
                pass
    finally:
        if temp_profile_dir:
            shutil.rmtree(temp_profile_dir, ignore_errors=True)


@cli.command(name="server")
def server():
    """
    Launch a Playwright server
    """
    from .server import launch_server

    launch_server()


@cli.command(name="gpu-xorg-config")
@click.argument("gpu", required=False)
def gpu_xorg_config(gpu: Optional[str] = None) -> None:
    """
    Print the Xorg config headless="virtual-gpu" needs for GPU
    """
    from .exceptions import GpuDisplayError
    from .gpudisplay import select_gpu, xorg_config

    try:
        click.echo(xorg_config(select_gpu(gpu)), nl=False)
    except GpuDisplayError as e:
        raise click.ClickException(str(e)) from e


@cli.command(name="gpu-setup")
@click.argument("gpu", required=False)
def gpu_setup(gpu: Optional[str] = None) -> None:
    """
    Print a root script that sets this machine up for headless="virtual-gpu" on GPU
    """
    from .exceptions import GpuDisplayError
    from .gpudisplay import select_gpu, setup_script

    try:
        click.echo(setup_script(select_gpu(gpu)), nl=False)
    except GpuDisplayError as e:
        raise click.ClickException(str(e)) from e


class VersionInfo:
    def __init__(self):
        from rich.table import Table
        from rich.text import Text

        from .pkgman import console

        self.Text = Text
        self.console = console
        self.t = Table.grid(padding=(0, 2))

    def _row(self, label, value, style="green"):
        """
        Print a row to the table
        """
        self.t.add_row(self.Text(f"  {label}", style="dim"), self.Text(value, style=style))

    def _header(self, title):
        """
        Print a section title to the table
        """
        self.t.add_row(self.Text(title, style="bold"), self.Text(""))

    def _pkg(self, label, pkg_name):
        names = (pkg_name,) if isinstance(pkg_name, str) else pkg_name
        for name in names:
            try:
                self._row(label, f"v{pkg_version(name)}")
                return
            except PackageNotFoundError:
                continue
        self._row(label, "?", style="dim")

    def packages(self):
        """
        Add installed package version rows to the table
        """
        self._header("Python Packages")
        self._pkg("Crimson", ("crimsonbrowser", "crimson"))
        self._pkg("fpgen", "fpgen")
        self._pkg("Playwright", "playwright")

    def browser(self):
        """
        Add active browser, installed version, and sync status rows to the table
        """
        from datetime import datetime, timezone

        self._header("Browser")

        config = load_config()
        pinned = config.get("pinned")
        channel = config.get("channel") or get_default_channel()

        # Active: what was set (channel or pinned version)
        if pinned:
            self._row("Active", f"{channel.lower()}/{pinned}")
        else:
            self._row("Active", channel.lower())

        # Find the active installed version
        active_v = None
        for v in list_installed():
            if v.is_active:
                active_v = v
                break

        # Browser version
        if active_v:
            self._row("Current browser", f"v{active_v.version.full_string}")
        else:
            self._row("Current browser", "Not installed", style="dim")

        if active_v and active_v.created_at:
            from .pkgman import format_asset_date

            self._row("Build date", format_asset_date(active_v.created_at), style="dim")
        if active_v and active_v.sha256:
            self._row("SHA256", active_v.sha256[:12], style="dim")

        # Is installed?
        if active_v:
            self._row("Installed", "Yes", style="green")
        else:
            self._row("Installed", "No", style="red")

        # Check if installed version is the latest in its own channel
        if active_v:
            ctype = "prerelease" if active_v.is_prerelease else "stable"
            repo_ch = f"{active_v.repo_name}/{ctype}"
            is_latest = False
            cache = load_repo_cache()
            for repo_data in cache.get("repos", []):
                if repo_data["name"].lower() != active_v.repo_name.lower():
                    continue
                candidates = [
                    v
                    for v in repo_data.get("versions", [])
                    if v.get("is_prerelease", False) == active_v.is_prerelease
                ]
                if candidates and active_v.version.build == candidates[0]["build"]:
                    is_latest = True
                break
            self._row(
                f"Latest in {repo_ch}?",
                "Yes" if is_latest else "No",
                style="green" if is_latest else "red",
            )

        # Last repo sync time from cache file mtime
        if REPO_CACHE_FILE.exists():
            mtime = REPO_CACHE_FILE.stat().st_mtime
            dt = datetime.fromtimestamp(mtime, tz=timezone.utc).astimezone()
            self._row("Last Sync", dt.strftime("%Y-%m-%d %H:%M"), style="dim")
        else:
            self._row("Last Sync", "Never", style="red")

    def geoip(self):
        """
        Add GeoIP database info rows to the table
        """
        from datetime import datetime, timezone

        self._header("GeoIP")
        if not ALLOW_GEOIP:
            # maxminddb not installed
            self._row("Status", "Not supported (install crimson[geoip])", style="dim")
        else:
            mmdb_path = get_mmdb_path()
            if mmdb_path.exists():
                # Show active database name and last update time
                geoip_cfg = load_geoip_config()
                self._row("Database", geoip_cfg.get("name", "Unknown"))
                mtime = mmdb_path.stat().st_mtime
                dt = datetime.fromtimestamp(mtime, tz=timezone.utc).astimezone()
                self._row("Updated", dt.strftime("%Y-%m-%d %H:%M"), style="dim")
            else:
                self._row("Database", "Not installed", style="dim")

    def _dir_size(self, path) -> str:
        if not path.exists():
            return "Nothing here"
        total = sum(f.stat().st_size for f in path.rglob("*") if f.is_file())
        for unit in ("B", "KB", "MB"):
            if total < 1024:
                return f"{total:.1f} {unit}" if unit != "B" else f"{total} B"
            total /= 1024
        return f"{total:.1f} GB"

    def storage(self):
        """
        Get paths and directory sizes
        """
        self._header("Storage")
        self._row("Install path", str(INSTALL_DIR), style="cyan")
        self._row("Browser(s) directory size", self._dir_size(BROWSERS_DIR), style="dim")
        if ALLOW_GEOIP:
            self._row("GeoIP database size", self._dir_size(GEOIP_DIR), style="dim")
        self._row("Config file", str(CONFIG_FILE), style="cyan")
        self._row("Repo cache", str(REPO_CACHE_FILE), style="cyan")

    def print_all(self):
        self.packages()
        self.browser()
        self.geoip()
        self.storage()
        self.console.print(self.t)


@cli.command(name="version")
def version():
    """
    Display version, package, browser, and storage info
    """
    VersionInfo().print_all()


@cli.command(name="active")
def active_cmd():
    """
    Print the current active version
    """
    config = load_config()
    pinned = config.get("pinned")
    channel = config.get("channel") or get_default_channel()
    installed = list_installed()

    def _label(v):
        sha8 = (v.sha256 or "")[:8]
        return f"{v.channel_path} ({sha8})" if sha8 else v.channel_path

    pin = effective_pin(config)
    if pin:
        target = _find_installed(f"{pin.repo_name}/{pin.spec}")
        if target:
            click.echo(f"{_label(target)} (paired with this release)")
        else:
            click.echo(f"{pin.repo_name}/{pin.spec} (paired with this release) ", nl=False)
            rprint("(not fetched)", fg="yellow")
        return

    if pinned:
        pinned_sha = config.get("pinned_sha")
        if pinned_sha:
            target = next((v for v in installed if v.sha256 == pinned_sha), None)
        else:
            target = _find_installed(f"{channel.lower()}/{pinned}")
        if target:
            click.echo(_label(target))
        else:
            click.echo(f"{channel.lower()}/{pinned} ", nl=False)
            rprint("(not fetched)", fg="yellow")
    else:
        for v in installed:
            if v.is_active:
                click.echo(_label(v))
                return
        click.echo(f"{channel.lower()} ", nl=False)
        rprint("(not fetched)", fg="yellow")


@cli.command(name="path")
def path_cmd():
    """
    Print the install directory path
    """
    click.echo(INSTALL_DIR)


@cli.command(name="widevine")
@click.option("--force", is_flag=True, help="Re-provision Widevine CDM even if already installed")
@click.option("--refresh-manifest", is_flag=True, help="Query official remote Widevine manifest before pinned metadata")
@click.option("--executable-path", default=None, help="Provision beside a specific Crimson executable")
@click.option("--json", "as_json", is_flag=True, help="Output status as JSON")
def widevine_cmd(
    force: bool,
    refresh_manifest: bool,
    executable_path: Optional[str],
    as_json: bool,
) -> None:
    """
    Automatically discover or download & verify Google Widevine CDM
    """
    import json

    from .widevine import ensure_widevine_cdm, read_widevine_version, widevine_platform_key

    try:
        cdm_dir = ensure_widevine_cdm(
            executable_path,
            auto_download=True,
            refresh_manifest=refresh_manifest,
            force=force,
            quiet=as_json,
        )
    except Exception as exc:
        if as_json:
            click.echo(
                json.dumps(
                    {
                        "ok": False,
                        "platform": widevine_platform_key(),
                        "error": str(exc),
                    },
                    indent=2,
                )
            )
            raise SystemExit(1)
        _fail(f"Error provisioning Widevine CDM: {exc}")

    pkey = widevine_platform_key()
    if cdm_dir is None:
        if as_json:
            click.echo(
                json.dumps(
                    {
                        "ok": True,
                        "installed": False,
                        "platform": pkey,
                        "path": None,
                        "version": None,
                    },
                    indent=2,
                )
            )
            return
        rprint(
            f"No desktop Widevine CDM binary available for {pkey}; built-in capability responder remains active.",
            fg="yellow",
        )
        return

    ver = read_widevine_version(cdm_dir)
    if as_json:
        click.echo(
            json.dumps(
                {
                    "ok": True,
                    "installed": True,
                    "platform": pkey,
                    "path": str(cdm_dir),
                    "version": ver,
                },
                indent=2,
            )
        )
        return
    rprint(f"Widevine CDM v{ver} ready at {cdm_dir}", fg="green")


@cli.command(name="doctor")
@click.option("--json", "as_json", is_flag=True, help="Output diagnostics as JSON")
@click.option(
    "--support-bundle",
    "as_support_bundle",
    is_flag=True,
    help="Output redacted customer-support diagnostic bundle as JSON",
)
@click.option("--proxy", default=None, help="Optional proxy URL to preflight in --support-bundle")
@click.option("--executable-path", default=None, help="Inspect a specific Crimson executable")
def doctor_cmd(
    as_json: bool,
    as_support_bundle: bool,
    proxy: Optional[str],
    executable_path: Optional[str],
) -> None:
    """
    Run environment, binary, font, display, commercial CDN, and fpgen diagnostics
    """
    from .doctor import print_doctor_report, print_support_bundle, run_doctor, support_bundle

    if as_support_bundle:
        bundle = support_bundle(executable_path=executable_path, proxy=proxy)
        print_support_bundle(bundle, as_json=True)
        return

    report = run_doctor(executable_path=executable_path)
    print_doctor_report(report, as_json=as_json)
    if not report.ok:
        raise SystemExit(1)


def _print_license_summary(summary: dict, *, as_json: bool = False) -> None:
    import json

    if as_json:
        click.echo(json.dumps(summary, indent=2))
        return
    status_str = str(summary.get("status") or "unknown").upper()
    color = "green" if summary.get("valid") else ("yellow" if status_str == "NOT_CONFIGURED" else "red")
    rprint(f"License Status: {status_str}", fg=color)
    click.echo(f"  Configured:       {'yes' if summary.get('configured') else 'no'}")
    click.echo(f"  Source:           {summary.get('source') or '-'}")
    click.echo(f"  Tier:             {summary.get('tier') or '-'}")
    click.echo(f"  Seats:            {summary.get('seats') if summary.get('seats') is not None else '-'}")
    click.echo(f"  Lease Valid:      {'yes' if summary.get('valid') else 'no'}")
    click.echo(f"  Expiry Countdown: {summary.get('expiry_countdown') or '-'}")
    pub_status = (
        "verified (Ed25519)"
        if summary.get("signature_verified") is True
        else ("signature invalid" if summary.get("signature_verified") is False else ("configured" if summary.get("pubkey_configured") else "not configured"))
    )
    click.echo(f"  Pubkey Status:    {pub_status}")
    if summary.get("error"):
        rprint(f"  Error:            {summary['error']}", fg="red")


@cli.group(name="license", invoke_without_command=True)
@click.pass_context
def license_group(ctx) -> None:
    """
    Inspect or activate Crimson license keys and Ed25519 seat leases
    """
    if ctx.invoked_subcommand is None:
        ctx.invoke(license_status_cmd)


@license_group.command(name="status")
@click.option("--json", "as_json", is_flag=True, help="Output redacted license status as JSON")
@click.option("--pubkey", default=None, help="Optional 64-hex Ed25519 public key to verify signature against")
def license_status_cmd(as_json: bool, pubkey: Optional[str]) -> None:
    """
    Show local key configuration and any saved lease details without contacting the issuer.
    """
    from .licensing import license_status

    summary = license_status(pubkey_hex=pubkey)
    _print_license_summary(summary, as_json=as_json)
    if summary.get("configured") and not summary.get("valid"):
        raise SystemExit(1)


@license_group.command(name="activate")
@click.argument("key_or_lease_path")
@click.option("--license-url", default=None, help="Optional license server URL for online lease exchange")
@click.option("--pubkey", default=None, help="Optional 64-hex Ed25519 public key for signature verification")
@click.option("--json", "as_json", is_flag=True, help="Output activation status as JSON")
def license_activate_cmd(
    key_or_lease_path: str,
    license_url: Optional[str],
    pubkey: Optional[str],
    as_json: bool,
) -> None:
    """
    Activate a license key or local signed .lease file for future launches
    """
    import json

    from .licensing import LicenseError, activate_license

    try:
        summary = activate_license(
            key_or_lease_path,
            license_url=license_url,
            pubkey_hex=pubkey,
        )
    except LicenseError as exc:
        if as_json:
            click.echo(json.dumps({"ok": False, "error": str(exc), "code": exc.code}, indent=2))
            raise SystemExit(1)
        _fail(f"License activation failed: {exc}")
    _print_license_summary(summary, as_json=as_json)


@cli.group(name="profiles")
def profiles_group() -> None:
    """
    Manage persistent anti-detect customer profiles (identity + cookies + storage)
    """


@profiles_group.command(name="list")
@click.option("--tag", default=None, help="Filter profiles by tag")
@click.option("--search", default=None, help="Search profiles by name, OS, GPU, tag, or notes")
@click.option("--profiles-dir", default=None, help="Custom profiles directory")
@click.option("--json", "as_json", is_flag=True, help="Output profiles as JSON")
def profiles_list_cmd(
    tag: Optional[str],
    search: Optional[str],
    profiles_dir: Optional[str],
    as_json: bool,
) -> None:
    """
    List persistent customer profiles
    """
    import json

    from .manager_server import _serialize_profile_summary
    from .profiles import ProfileManager

    mgr = ProfileManager(profiles_dir)
    items = [_serialize_profile_summary(p) for p in mgr.list(tag=tag, search=search)]
    if as_json:
        click.echo(json.dumps({"ok": True, "profiles": items}, indent=2))
        return
    if not items:
        rprint("No profiles found.", fg="yellow")
        return
    for item in items:
        tags_str = f" [{', '.join(item['tags'])}]" if item["tags"] else ""
        lock_str = " (LOCKED)" if item["is_locked"] else ""
        click.echo(
            f"{item['profile_id']}{lock_str}  os={item['os'] or '-'}  "
            f"gpu={item['gpu_summary'] or 'default'}  net={item['network_profile'] or '-'}{tags_str}"
        )


@profiles_group.command(name="create")
@click.argument("name")
@click.option("--os", "target_os", default=None, help="Target OS (windows, macos, linux)")
@click.option("--gpu", default=None, help="GPU family (random, nvidia, amd, intel, apple)")
@click.option("--proxy", default=None, help="Default proxy URL (socks5://... or http://...)")
@click.option("--network-profile", default=None, help="Network profile (4g, 5g, wifi, broadband, 3g, 2g, slow-2g, auto)")
@click.option("--locale", default=None, help="Primary locale tag (e.g. en-US, de-DE)")
@click.option("--tag", "tags", multiple=True, help="Tag to attach (repeatable)")
@click.option("--notes", default="", help="Profile notes")
@click.option("--overwrite", is_flag=True, help="Overwrite if profile already exists")
@click.option("--profiles-dir", default=None, help="Custom profiles directory")
@click.option("--json", "as_json", is_flag=True, help="Output created profile as JSON")
def profiles_create_cmd(
    name: str,
    target_os: Optional[str],
    gpu: Optional[str],
    proxy: Optional[str],
    network_profile: Optional[str],
    locale: Optional[str],
    tags: Tuple[str, ...],
    notes: str,
    overwrite: bool,
    profiles_dir: Optional[str],
    as_json: bool,
) -> None:
    """
    Create a named persistent profile with a pinned hardware identity
    """
    import json

    from .manager_server import _serialize_profile_summary
    from .profiles import ProfileManager

    mgr = ProfileManager(profiles_dir)
    try:
        created = mgr.create(
            name,
            os=target_os,
            webgl_config=gpu,
            proxy=proxy,
            network_profile=network_profile,
            locale=locale,
            tags=list(tags),
            notes=notes,
            overwrite=overwrite,
        )
    except Exception as exc:
        if as_json:
            click.echo(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            raise SystemExit(1)
        _fail(f"Error creating profile '{name}': {exc}")

    summary = _serialize_profile_summary(created)
    if as_json:
        click.echo(json.dumps({"ok": True, "profile": summary}, indent=2))
        return
    rprint(f"Created profile '{created.profile_id}' ({created.os}, {created.gpu_summary or 'default GPU'})", fg="green")


@profiles_group.command(name="show")
@click.argument("name")
@click.option("--profiles-dir", default=None, help="Custom profiles directory")
@click.option("--json", "as_json", is_flag=True, help="Output profile details as JSON")
def profiles_show_cmd(name: str, profiles_dir: Optional[str], as_json: bool) -> None:
    """
    Show details and launch snippet for a stored profile
    """
    import json

    from .manager_server import _serialize_profile_summary
    from .profiles import ProfileManager

    mgr = ProfileManager(profiles_dir)
    profile = mgr.get(name)
    if profile is None:
        if as_json:
            click.echo(json.dumps({"ok": False, "error": f"Profile '{name}' not found"}, indent=2))
            raise SystemExit(1)
        _fail(f"Profile '{name}' not found.")

    summary = _serialize_profile_summary(profile)
    if as_json:
        click.echo(json.dumps({"ok": True, "profile": summary}, indent=2))
        return
    click.echo(f"Profile:         {summary['profile_id']}")
    click.echo(f"OS:              {summary['os'] or '-'}")
    click.echo(f"GPU Persona:     {summary['gpu_summary'] or 'default'}")
    click.echo(f"Network Profile: {summary['network_profile'] or '-'}")
    click.echo(f"Proxy:           {summary['proxy'] or '-'}")
    click.echo(f"Tags:            {', '.join(summary['tags']) if summary['tags'] else '-'}")
    click.echo(f"Notes:           {summary['notes'] or '-'}")
    click.echo(f"Created At:      {summary['created_at']}")
    click.echo(f"Last Used At:    {summary['last_used_at'] or 'never'}")


@profiles_group.command(name="delete")
@click.argument("name")
@click.option("--force", is_flag=True, help="Delete even if a stale lock exists")
@click.option("--profiles-dir", default=None, help="Custom profiles directory")
@click.option("--json", "as_json", is_flag=True, help="Output deletion result as JSON")
def profiles_delete_cmd(name: str, force: bool, profiles_dir: Optional[str], as_json: bool) -> None:
    """
    Delete a stored profile and its user_data directory
    """
    import json

    from .profiles import ProfileManager

    mgr = ProfileManager(profiles_dir)
    try:
        deleted = mgr.delete(name, force=force)
    except Exception as exc:
        if as_json:
            click.echo(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            raise SystemExit(1)
        _fail(f"Error deleting profile '{name}': {exc}")

    if not deleted:
        if as_json:
            click.echo(json.dumps({"ok": False, "error": f"Profile '{name}' not found"}, indent=2))
            raise SystemExit(1)
        _fail(f"Profile '{name}' not found.")

    if as_json:
        click.echo(json.dumps({"ok": True, "deleted": True, "profile_id": name}, indent=2))
        return
    rprint(f"Deleted profile '{name}'.", fg="green")


@profiles_group.command(name="export")
@click.argument("name")
@click.argument("out_path")
@click.option("--passphrase", default=None, help="Optional passphrase to encrypt session state")
@click.option("--no-user-data", is_flag=True, help="Exclude user_data directory when exporting a .zip archive")
@click.option("--profiles-dir", default=None, help="Custom profiles directory")
@click.option("--json", "as_json", is_flag=True, help="Output export result as JSON")
def profiles_export_cmd(
    name: str,
    out_path: str,
    passphrase: Optional[str],
    no_user_data: bool,
    profiles_dir: Optional[str],
    as_json: bool,
) -> None:
    """
    Export a profile to a portable .json bundle or .zip archive
    """
    import json

    from .profiles import ProfileManager

    mgr = ProfileManager(profiles_dir)
    try:
        dest = mgr.export_archive(
            name,
            out_path,
            include_user_data=not no_user_data,
            passphrase=passphrase,
        )
    except Exception as exc:
        if as_json:
            click.echo(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            raise SystemExit(1)
        _fail(f"Error exporting profile '{name}': {exc}")

    if as_json:
        click.echo(json.dumps({"ok": True, "profile_id": name, "path": str(dest)}, indent=2))
        return
    rprint(f"Exported profile '{name}' to {dest}", fg="green")


@profiles_group.command(name="import")
@click.argument("in_path")
@click.option("--name", "target_name", default=None, help="Override imported profile ID")
@click.option("--overwrite", is_flag=True, help="Overwrite existing profile if present")
@click.option("--passphrase", default=None, help="Optional passphrase to verify encrypted session state")
@click.option("--profiles-dir", default=None, help="Custom profiles directory")
@click.option("--json", "as_json", is_flag=True, help="Output imported profile as JSON")
def profiles_import_cmd(
    in_path: str,
    target_name: Optional[str],
    overwrite: bool,
    passphrase: Optional[str],
    profiles_dir: Optional[str],
    as_json: bool,
) -> None:
    """
    Import a portable .json bundle or .zip profile archive
    """
    import json

    from .manager_server import _serialize_profile_summary
    from .profiles import ProfileManager

    mgr = ProfileManager(profiles_dir)
    try:
        imported = mgr.import_archive(
            in_path,
            profile_id=target_name,
            overwrite=overwrite,
            passphrase=passphrase,
        )
    except Exception as exc:
        if as_json:
            click.echo(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            raise SystemExit(1)
        _fail(f"Error importing profile archive '{in_path}': {exc}")

    summary = _serialize_profile_summary(imported)
    if as_json:
        click.echo(json.dumps({"ok": True, "profile": summary}, indent=2))
        return
    rprint(f"Imported profile '{imported.profile_id}'", fg="green")


@cli.command(name="proxy-check")
@click.argument("proxy_or_file", required=False, default=None)
@click.option("--pool", "pool_path", default=None, help="Rank a .txt proxy pool file concurrently and pick the cleanest exit")
@click.option("--concurrency", default=8, show_default=True, type=int, help="Max concurrent probes in --pool mode")
@click.option(
    "--min-grade",
    type=click.Choice(["A+", "A", "B", "C"]),
    default="B",
    show_default=True,
    help="Minimum acceptable stealth grade in --pool mode",
)
@click.option("--top", default=None, type=int, help="Limit output to the top N ranked proxies in --pool mode")
@click.option("--best", is_flag=True, help="Output only the single best eligible proxy in --pool mode")
@click.option("--require-quic", is_flag=True, help="Require verified UDP/STUN QUIC relay support in --pool mode")
@click.option(
    "--os",
    "target_os",
    type=click.Choice(["windows", "macos", "linux"]),
    default=None,
    help="Target browser identity OS to verify against exit TCP stack (JA4T)",
)
@click.option("--country", "expected_country", default=None, help="Expected 2-letter ISO exit country (e.g. US, DE)")
@click.option("--timeout", default=10.0, show_default=True, type=float, help="Probe timeout in seconds")
@click.option("--probe-url", default=None, help="Custom exit-IP probe URL")
@click.option("--stealth-url", default=None, help="Custom passive TCP/TLS fingerprint telemetry URL")
@click.option("--no-stealth", is_flag=True, help="Skip passive TCP/TLS JA4T and split-RTT telemetry probe")
@click.option("--no-intel", is_flag=True, help="Skip direct HTTPS IP reputation checks")
@click.option("--ipapi-key", default=None, envvar="CRIMSON_IPAPI_IS_KEY", help="Optional ipapi.is API key (or CRIMSON_IPAPI_IS_KEY env var)")
@click.option("--spur-token", default=None, envvar="CRIMSON_SPUR_TOKEN", help="Optional Spur v2 API token (or CRIMSON_SPUR_TOKEN env var)")
@click.option("--synthient-key", default=None, envvar="CRIMSON_SYNTHIENT_KEY", help="Optional Synthient v4 API key (or CRIMSON_SYNTHIENT_KEY env var)")
@click.option("--stun", "probe_udp_stun", is_flag=True, help="Also verify end-to-end UDP relay reachability via STUN")
@click.option("--json", "as_json", is_flag=True, help="Output redacted diagnostic report as JSON")
def proxy_check_cmd(
    proxy_or_file: Optional[str],
    pool_path: Optional[str],
    concurrency: int,
    min_grade: str,
    top: Optional[int],
    best: bool,
    require_quic: bool,
    target_os: Optional[str],
    expected_country: Optional[str],
    timeout: float,
    probe_url: Optional[str],
    stealth_url: Optional[str],
    no_stealth: bool,
    no_intel: bool,
    ipapi_key: Optional[str],
    spur_token: Optional[str],
    synthient_key: Optional[str],
    probe_udp_stun: bool,
    as_json: bool,
) -> None:
    """
    Grade a proxy URL or .txt proxy list for SOCKS5/UDP, JA4T OS match, and RTT ratio
    """
    import json
    from pathlib import Path

    from .support import parse_proxy_list_text, preflight_proxy, rank_proxies
    from .tunnels import is_tunnel_proxy

    if pool_path:
        p_file = Path(pool_path.strip())
        if not p_file.is_file():
            if as_json:
                click.echo(json.dumps({"ok": False, "error": f"Proxy pool file not found: {pool_path}"}, indent=2))
                raise SystemExit(1)
            _fail(f"Proxy pool file not found: {pool_path}")
        try:
            ranked = rank_proxies(
                p_file,
                target_os=target_os,
                expected_country=expected_country,
                min_grade=min_grade,  # type: ignore[arg-type]
                require_quic=require_quic,
                max_concurrency=max(1, concurrency),
                top=1 if best else top,
                timeout=timeout,
                probe_url=probe_url,
                stealth_probe_url=stealth_url,
                probe_stealth=not no_stealth,
                probe_udp_stun=bool(probe_udp_stun or require_quic),
                probe_ip_intel=not no_intel,
                ipapi_is_key=ipapi_key,
                spur_token=spur_token,
                synthient_key=synthient_key,
            )
        except Exception as exc:
            if as_json:
                click.echo(json.dumps({"ok": False, "error": str(exc)}, indent=2))
                raise SystemExit(1)
            _fail(f"Failed to rank proxy pool '{pool_path}': {exc}")

        if best:
            eligible_entries = [e for e in ranked if e.eligible]
            winner = eligible_entries[0] if eligible_entries else None
            if as_json:
                click.echo(
                    json.dumps(
                        {
                            "ok": winner is not None,
                            "best": winner.to_dict() if winner is not None else None,
                        },
                        indent=2,
                    )
                )
            elif winner is not None:
                click.secho(
                    f"[{winner.stealth_grade} {winner.stealth_score}/100] ",
                    fg="green",
                    bold=True,
                    nl=False,
                )
                click.echo(f"{winner.proxy} (scheme={winner.recommended_scheme}, rtt~{winner.result.estimated_rtt_ms}ms)")
            else:
                rprint("No eligible proxies matched pool criteria.", fg="red")
            if winner is None:
                raise SystemExit(1)
            return

        eligible_count = sum(1 for e in ranked if e.eligible)
        if as_json:
            grade_counts: Counter[str] = Counter(e.stealth_grade for e in ranked)
            click.echo(
                json.dumps(
                    {
                        "ok": eligible_count > 0,
                        "total": len(ranked),
                        "eligible": eligible_count,
                        "rejected": len(ranked) - eligible_count,
                        "grades": dict(grade_counts),
                        "results": [e.to_dict() for e in ranked],
                    },
                    indent=2,
                )
            )
        else:
            for e in ranked:
                color = "green" if e.eligible and e.stealth_grade in ("A+", "A") else ("yellow" if e.eligible else "red")
                status_tag = "ELIGIBLE" if e.eligible else f"REJECT:{','.join(e.reject_reasons)}"
                click.secho(f"#{e.rank} [{e.stealth_grade} {e.stealth_score}/100] ", fg=color, bold=True, nl=False)
                click.echo(
                    f"{e.proxy} | {status_tag} | rtt~{e.result.estimated_rtt_ms or '-'}ms | "
                    f"quic={'yes' if e.result.supports_quic is True else ('no' if e.result.supports_quic is False else '-')}"
                )
        if eligible_count == 0:
            raise SystemExit(1)
        return

    if not proxy_or_file or not proxy_or_file.strip():
        _fail("Provide a proxy URL, a .txt proxy list file, or --pool <path>.")

    raw_arg = proxy_or_file.strip()
    candidate_path = Path(raw_arg)
    is_file = False
    if "://" not in raw_arg and not is_tunnel_proxy(raw_arg) and (candidate_path.is_file() or raw_arg.lower().endswith(".txt")):
        if not candidate_path.is_file():
            if as_json:
                click.echo(json.dumps({"ok": False, "error": f"Proxy list file not found: {raw_arg}"}, indent=2))
                raise SystemExit(1)
            _fail(f"Proxy list file not found: {raw_arg}")
        is_file = True
        try:
            proxies = parse_proxy_list_text(candidate_path.read_text(encoding="utf-8"))
        except Exception as exc:
            if as_json:
                click.echo(json.dumps({"ok": False, "error": str(exc)}, indent=2))
                raise SystemExit(1)
            _fail(f"Failed to read proxy list '{raw_arg}': {exc}")
        if not proxies:
            if as_json:
                click.echo(json.dumps({"ok": False, "error": "Proxy list file contains no proxy entries", "results": []}, indent=2))
                raise SystemExit(1)
            _fail("Proxy list file contains no proxy entries.")
    else:
        proxies = [raw_arg]

    results = []
    for item in proxies:
        res = preflight_proxy(
            item,
            timeout=timeout,
            expected_country=expected_country,
            probe_url=probe_url,
            probe_socks5=True,
            probe_stealth=not no_stealth,
            target_os=target_os,
            stealth_probe_url=stealth_url,
            probe_udp_stun=probe_udp_stun,
            probe_ip_intel=not no_intel,
            ipapi_is_key=ipapi_key,
            spur_token=spur_token,
            synthient_key=synthient_key,
        )
        results.append(res.to_dict())

    all_ok = all(bool(r.get("ok")) for r in results)
    if as_json:
        if not is_file and len(results) == 1:
            click.echo(json.dumps(results[0], indent=2))
        else:
            grade_counts: Counter[str] = Counter(str(r.get("stealth_grade") or "ungraded") for r in results)
            click.echo(
                json.dumps(
                    {
                        "ok": all_ok,
                        "total": len(results),
                        "passed": sum(1 for r in results if r.get("ok")),
                        "failed": sum(1 for r in results if not r.get("ok")),
                        "grades": dict(grade_counts),
                        "results": results,
                    },
                    indent=2,
                )
            )
        if not all_ok:
            raise SystemExit(1)
        return

    for idx, r in enumerate(results):
        if idx > 0:
            click.echo()
        grade = r.get("stealth_grade") or ("OK" if r.get("ok") else "F")
        grade_color = (
            "green"
            if grade in ("A+", "A", "OK")
            else ("yellow" if grade == "B" else "red")
        )
        click.secho(f"[{grade}] ", fg=grade_color, bold=True, nl=False)
        click.echo(f"{r.get('proxy') or '(invalid proxy)'}")
        if r.get("ok"):
            loc = r.get("country") or "-"
            if r.get("timezone"):
                loc = f"{loc} ({r['timezone']})"
            udp_state = (
                "yes"
                if r.get("supports_udp") is True
                else ("no" if r.get("supports_udp") is False else "untested")
            )
            s5_state = (
                "yes"
                if r.get("supports_socks5") is True
                else ("no" if r.get("supports_socks5") is False else "untested")
            )
            click.echo(
                f"  Exit IP: {r.get('exit_ip')} | Location: {loc} | Latency: {r.get('latency_ms')}ms "
                f"(network_profile={r.get('network_profile')})"
            )
            click.echo(
                f"  Transport: scheme={r.get('scheme')} | SOCKS5={s5_state} | UDP ASSOCIATE={udp_state}"
                + (f" | QUIC/STUN={'yes' if r.get('supports_quic') else 'no'}" if r.get("supports_quic") is not None else "")
            )
            if not no_stealth:
                ratio_txt = f"{r['rtt_ratio']:.2f}" if isinstance(r.get("rtt_ratio"), (int, float)) else "-"
                tcp_txt = f"{r['tcp_rtt_ms']}ms" if r.get("tcp_rtt_ms") is not None else "-"
                tls_txt = f"{r['tls_rtt_ms']}ms" if r.get("tls_rtt_ms") is not None else "-"
                mismatch_txt = (
                    "MISMATCH"
                    if r.get("ja4t_mismatch") is True
                    else ("match" if r.get("ja4t_mismatch") is False else "unknown")
                )
                click.echo(
                    f"  Stealth: exit_tcp_os={r.get('exit_tcp_os') or 'unknown'} "
                    f"(target_os={r.get('target_os') or '-'}, {mismatch_txt}) | "
                    f"TCP RTT={tcp_txt}, TLS RTT={tls_txt}, Ratio={ratio_txt}"
                )
            rep = r.get("ip_reputation")
            if isinstance(rep, dict) and rep.get("sources"):
                flags_txt = ",".join(rep.get("flags") or []) or "clean"
                risk_txt = f"{rep['risk_score']}/100" if rep.get("risk_score") is not None else "-"
                click.echo(
                    f"  Intel: {flags_txt} | risk={risk_txt} | sources={','.join(rep['sources'])}"
                )
            for rec in r.get("recommendations") or []:
                rprint(f"  Action: {rec}", fg="yellow")
        else:
            rprint(f"  Error ({r.get('error_code')}): {r.get('diagnosis')}", fg="red")
            if r.get("remediation"):
                click.echo(f"  Action: {r['remediation']}")

    if not all_ok:
        raise SystemExit(1)


@cli.command(name="manager")
@click.option("--host", default="127.0.0.1", show_default=True, help="Bind address (loopback by default)")
@click.option("--port", default=8765, show_default=True, type=int, help="TCP port to listen on")
@click.option("--profiles-dir", default=None, help="Custom profiles directory")
@click.option("--allow-remote", is_flag=True, help="Allow binding to a non-loopback network interface")
@click.option("--open", "open_browser", is_flag=True, help="Open the dashboard URL in the default browser")
def manager_cmd(
    host: str,
    port: int,
    profiles_dir: Optional[str],
    allow_remote: bool,
    open_browser: bool,
) -> None:
    """
    Launch the localhost Customer & Profile Manager Web UI and REST API
    """
    import webbrowser

    from .manager_server import CrimsonManagerServer

    try:
        server = CrimsonManagerServer(
            host=host,
            port=port,
            profiles_dir=profiles_dir,
            allow_remote=allow_remote,
        )
    except Exception as exc:
        _fail(f"Failed to start Crimson Manager: {exc}")

    if allow_remote:
        rprint(
            "Warning: --allow-remote exposes the Manager UI without TLS or user auth; "
            "place it behind a reverse proxy with authentication.",
            fg="yellow",
        )
    rprint(f"Crimson Customer & Profile Manager listening on {server.url}", fg="green")
    click.echo("Press Ctrl+C to stop.")
    if open_browser:
        webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.close()


@cli.command(name="record")
@click.argument("url", required=False, default=None)
@click.option("-o", "--output", default=None, help="Output JSON path (defaults to recording.json when --bundle-dir is omitted)")
@click.option("--bundle-dir", default=None, help="Optional AutomatiQ-style directory bundle path")
@click.option("--executable-path", default=None, help="Path to the Crimson executable")
@click.option("--lease-file", default=None, help="Path to a Crimson license lease file")
@click.option("--proxy", default=None, help="Proxy URL (http/https/socks5/anytls/wg/awg)")
@click.option("--geoip/--no-geoip", default=False, help="Derive timezone/locale/geolocation/WebRTC from proxy exit IP")
@click.option("--os", "target_os", default=None, type=click.Choice(["windows", "macos", "linux"]), help="Target OS identity")
@click.option("--locale", default=None, help="Explicit locale tag(s), e.g. en-US")
@click.option("--user-data-dir", default=None, help="Persistent profile directory")
@click.option("--headless", is_flag=True, help="Launch headless")
@click.option("--no-redact-passwords", is_flag=True, help="Store raw password input values instead of [REDACTED]")
@click.option("--no-redact-secrets", is_flag=True, help="Store raw Authorization/Cookie headers and secret JSON/form keys")
@click.option("--max-body-bytes", default=262_144, show_default=True, type=int, help="Maximum captured HTTP/WS payload bytes per entry")
def record_cmd(
    url: Optional[str],
    output: Optional[str],
    bundle_dir: Optional[str],
    executable_path: Optional[str],
    lease_file: Optional[str],
    proxy: Optional[str],
    geoip: bool,
    target_os: Optional[str],
    locale: Optional[str],
    user_data_dir: Optional[str],
    headless: bool,
    no_redact_passwords: bool,
    no_redact_secrets: bool,
    max_body_bytes: int,
) -> None:
    """
    Record user actions, correlated HTTP requests, and WebSockets to JSON (crimson.recording.v1)
    """
    import shutil
    import tempfile

    from .recorder import CrimsonRecorder
    from .sync_api import Crimson, wait_until_closed

    out_path = output if (output is not None or bundle_dir is not None) else "recording.json"
    temp_profile_dir: Optional[str] = None
    if not user_data_dir:
        temp_profile_dir = tempfile.mkdtemp(prefix="crimson-record-")
        user_data_dir = temp_profile_dir

    opts_kwargs: dict[str, Any] = {
        "headless": headless,
        "env": dict(environ),
        "user_data_dir": user_data_dir,
        "persistent_context": True,
    }
    if executable_path:
        opts_kwargs["executable_path"] = executable_path
    if lease_file:
        opts_kwargs["lease_file"] = lease_file
    if proxy:
        opts_kwargs["proxy"] = proxy
    if geoip:
        opts_kwargs["geoip"] = True
    if target_os:
        opts_kwargs["os"] = target_os
    if locale:
        opts_kwargs["locale"] = locale

    data: Optional[dict[str, Any]] = None
    try:
        with Crimson(**opts_kwargs) as handle:
            recorder = CrimsonRecorder(
                handle,
                output=out_path,
                bundle_dir=bundle_dir,
                redact_passwords=not no_redact_passwords,
                redact_secrets=not no_redact_secrets,
                max_body_bytes=max_body_bytes,
                target_os=target_os,
            )
            try:
                if url:
                    recorder.start_page().goto(url)
                else:
                    recorder.start()
                rprint("Recording started. Close the browser window or press Ctrl+C to save.", fg="green")
                try:
                    wait_until_closed(handle, exit_when_no_pages=True)
                except KeyboardInterrupt:
                    pass
            finally:
                data = recorder.stop()
    except KeyboardInterrupt:
        pass
    finally:
        if temp_profile_dir:
            shutil.rmtree(temp_profile_dir, ignore_errors=True)

    if data is not None:
        summary = data.get("summary") or {}
        dest_parts = []
        if out_path:
            dest_parts.append(out_path)
        if bundle_dir:
            dest_parts.append(bundle_dir)
        rprint(
            f"Saved recording ({summary.get('total_steps', 0)} steps, "
            f"{summary.get('total_requests', 0)} requests, "
            f"{summary.get('websocket_frames', 0)} WS frames) -> {', '.join(dest_parts)}",
            fg="green",
        )


def _read_workflow(path: str) -> Tuple[dict[str, Any], dict[str, Any]]:
    import json

    from .recorder import inspect_recording, load_recording

    try:
        data = load_recording(path)
        return data, inspect_recording(data)
    except OSError:
        _fail("Cannot read the recording. Choose a readable JSON file or a bundle containing recording.json.")
    except (UnicodeError, RecursionError):
        _fail("Cannot decode the recording. Choose a valid UTF-8 JSON file.")
    except json.JSONDecodeError as exc:
        _fail(f"Invalid recording JSON at line {exc.lineno}. Check that the file was saved completely.")
    except ValueError as exc:
        _fail(str(exc))


@cli.command(name="inspect")
@click.argument("recording_path")
@click.option("--json", "as_json", is_flag=True, help="Print a machine-readable summary.")
def inspect_cmd(recording_path: str, as_json: bool) -> None:
    """Check a recording or bundle offline and show counts without recorded content."""
    import json

    _, info = _read_workflow(recording_path)
    if as_json:
        click.echo(json.dumps(info, indent=2))
        return
    def counted(n: int, label: str) -> str:
        return f"{n} {label}{'' if n == 1 else 's'}"

    labels = (counted(info['total_steps'], 'step'), counted(info['total_requests'], 'request'),
              counted(info['websocket_frames'], 'WebSocket frame'), counted(info['redacted_steps'], 'redacted step'))
    click.echo(info['format'] + "  " + ", ".join(labels))
    click.echo(", ".join(f"{kind} {count}" for kind, count in info["actions"].items())
               or "No steps recorded. Record an interaction before replaying.")


@cli.command(name="replay")
@click.argument("recording_path")
@click.option("--executable-path", default=None, help="Path to the Crimson executable")
@click.option("--lease-file", default=None, help="Path to a Crimson license lease file")
@click.option("--proxy", default=None, help="Proxy URL (http/https/socks5/anytls/wg/awg)")
@click.option("--geoip/--no-geoip", default=False, help="Derive timezone/locale/geolocation/WebRTC from proxy exit IP")
@click.option("--os", "target_os", default=None, type=click.Choice(["windows", "macos", "linux"]), help="Target OS identity")
@click.option("--locale", default=None, help="Explicit locale tag(s), e.g. en-US")
@click.option("--headless", is_flag=True, help="Launch headless")
@click.option("--no-humanize", is_flag=True, help="Disable humanized input during replay")
@click.option("--var", "vars_kv", multiple=True, help="Override template/redacted variable as KEY=VALUE (repeatable)")
@click.option("--timeout-ms", default=10_000, show_default=True, type=click.IntRange(min=0), help="Per-step locator timeout in milliseconds")
@click.option("--step-delay-ms", default=150, show_default=True, type=click.IntRange(min=0), help="Delay between replayed steps in milliseconds")
@click.option("--strict", is_flag=True, help="Fail immediately on the first missing selector or redacted variable")
def replay_cmd(
    recording_path: str,
    executable_path: Optional[str],
    lease_file: Optional[str],
    proxy: Optional[str],
    geoip: bool,
    target_os: Optional[str],
    locale: Optional[str],
    headless: bool,
    no_humanize: bool,
    vars_kv: Tuple[str, ...],
    timeout_ms: int,
    step_delay_ms: int,
    strict: bool,
) -> None:
    """
    Replay a crimson.recording.v1 JSON file or bundle directory
    """
    import json

    from .recorder import replay_recording
    from .sync_api import Crimson

    recording, _ = _read_workflow(recording_path)
    variables: dict[str, str] = {}
    for item in vars_kv:
        if "=" not in item or item.startswith("="):
            _fail("Invalid --var entry. Expected KEY=VALUE.")
        k, v = item.split("=", 1)
        variables[k] = v

    opts_kwargs: dict[str, Any] = {
        "headless": headless,
        "env": dict(environ),
        "humanize": not no_humanize,
    }
    if executable_path:
        opts_kwargs["executable_path"] = executable_path
    if lease_file:
        opts_kwargs["lease_file"] = lease_file
    if proxy:
        opts_kwargs["proxy"] = proxy
    if geoip:
        opts_kwargs["geoip"] = True
    if target_os:
        opts_kwargs["os"] = target_os
    if locale:
        opts_kwargs["locale"] = locale

    with Crimson(**opts_kwargs) as browser:
        context = browser.new_context()
        result = replay_recording(
            context,
            recording,
            humanize=not no_humanize,
            variables=variables,
            timeout_ms=timeout_ms,
            step_delay_ms=step_delay_ms,
            strict=strict,
        )
    click.echo(json.dumps(result, indent=2))
    if not result.get("ok"):
        raise SystemExit(1)


@cli.command(name="codegen")
@click.argument("recording_path")
@click.option("--lang", type=click.Choice(["python", "typescript"]), default="python", show_default=True, help="Target language")
@click.option("-o", "--output", default=None, help="Write generated script to this path (prints to stdout when omitted)")
def codegen_cmd(
    recording_path: str,
    lang: str,
    output: Optional[str],
) -> None:
    """
    Compile a crimson.recording.v1 recording into a standalone crimsonbrowser script
    """
    from pathlib import Path

    from .recorder import generate_script

    recording, _ = _read_workflow(recording_path)
    try:
        code = generate_script(recording, lang=lang)  # type: ignore[arg-type]
    except Exception as exc:
        _fail(f"Codegen failed: {exc}")

    if output:
        dest = Path(output)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(code, encoding="utf-8")
        rprint(f"Generated {lang} script -> {dest}", fg="green")
    else:
        click.echo(code, nl=False)


if __name__ == "__main__":
    cli()
