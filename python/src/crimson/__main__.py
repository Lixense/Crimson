"""
CLI package manager for Crimson
"""

from collections import Counter
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as pkg_version
from os import environ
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
    remove_incompatible_data,
    remove_version,
    save_config,
    save_repo_cache,
)
from .browser_pin import BrowserPin, effective_pin, load_pin
from .pkgman import (
    INSTALL_DIR,
    AvailableVersion,
    CrimsonFetcher,
    RepoConfig,
    Version,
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
def cli() -> None:
    pass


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


@cli.command(name="fetch")
@click.argument("version", default=None, required=False)
def fetch(version):
    """
    Install the active version, or a specific version

    \b
    Examples:
      crimson fetch                         # install active version
      crimson fetch official/152.0.7977.42-alpha.1  # install specific version
    """
    remove_incompatible_data()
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
    Show active license tier, seats, lease validity, expiry countdown, and pubkey status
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


if __name__ == "__main__":
    cli()
