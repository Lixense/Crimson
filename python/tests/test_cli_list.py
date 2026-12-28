"""`crimson list --path` shows install paths in both listing modes."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from crimson import __main__ as cli
from crimson.multiversion import InstalledVersion
from crimson.pkgman import Version


def test_version_option_reports_sdk_version_without_a_browser():
    result = CliRunner().invoke(cli.cli, ["--version"])
    assert result.exit_code == 0, result.output
    assert result.output.strip() == f"crimson, version {cli.pkg_version('crimsonbrowser')}"


def test_login_never_prompts_a_pipeline():
    result = CliRunner().invoke(cli.cli, ["login"])
    assert result.exit_code != 0
    assert "CRIMSON_LICENSE_KEY" in result.output


def test_first_launch_offers_login_before_binary_download(tmp_path, monkeypatch):
    from crimson import utils

    events = []
    monkeypatch.delenv("CRIMSON_EXECUTABLE_PATH", raising=False)
    monkeypatch.setattr(utils, "terminal_login", lambda *, first_launch: events.append(first_launch))
    monkeypatch.setattr(utils, "ensure_browser_profile_dir", lambda env: None)

    def before_download():
        events.append("download")
        raise RuntimeError("stop before download")

    monkeypatch.setattr(utils, "launch_path", before_download)
    for settings in ({}, {"CRIMSON_LICENSE_KEY": "provided"}, {"CRIMSON_LEASE_FILE": str(tmp_path / "test.lease")}):
        events.clear()
        with pytest.raises(RuntimeError, match="stop before download"):
            utils.launch_options(env=settings, headless=True)
        assert events == (["download"] if settings else [True, "download"])


def test_first_launch_trial_then_reuse(tmp_path, monkeypatch):
    from crimson import licensing, pkgman

    key = "crim_trial_" + "a" * 48
    prompts = []
    def ask(message, *, secret=False):
        prompts.append((message, secret))
        return ["", "test@example.org", "yes", key][len(prompts) - 1]

    calls = []
    def api(path, body=None):
        calls.append((path, body))
        if body is None:
            return {"trial": {"enabled": True, "policy_version": "fixture"}, "novelcaptcha_enabled": False}
        return {"verification_required": True, "email_sent": True}

    monkeypatch.setattr(licensing, "_terminal_input", ask)
    monkeypatch.setattr(licensing, "_trial_api", api)
    monkeypatch.setattr(licensing, "_interactive", lambda: True)
    monkeypatch.setattr(licensing, "INSTALL_DIR", tmp_path)
    monkeypatch.setattr(pkgman, "INSTALL_DIR", tmp_path)
    monkeypatch.delenv("CRIMSON_LICENSE_KEY", raising=False)
    def activate(value, **opts):
        assert value == key
        assert opts["license_url"] == licensing.DEFAULT_LICENSE_URL
        (tmp_path / "license.json").write_text(json.dumps({"license_key": value, "license_url": opts["license_url"]}))
    monkeypatch.setattr(licensing, "activate_license", activate)
    licensing.terminal_login()
    assert calls[-1] == ("/v1/trial", {"email": "test@example.org", "accepted_policies": "fixture"})
    assert prompts[0][1] and prompts[-1][1]
    assert pkgman.auth_headers(licensing.DEFAULT_LICENSE_URL + "/v1/releases")["Authorization"] == "Bearer " + key
    assert not pkgman.auth_headers("https://unrelated.invalid/asset")
    licensing.terminal_login(first_launch=True)
    assert len(prompts) == 4


def test_trial_confirmation_required_before_sending_email(monkeypatch):
    from crimson import licensing

    replies = iter(["", "trial@example.org", "no"])
    monkeypatch.setattr(licensing, "_terminal_input", lambda *a, **kw: next(replies))
    monkeypatch.setattr(licensing, "_interactive", lambda: True)

    def plans_only(path):
        assert path == "/v1/plans"
        return {"trial": {"enabled": True, "policy_version": "fixture"}, "novelcaptcha_enabled": False}

    monkeypatch.setattr(licensing, "_trial_api", plans_only)
    with pytest.raises(licensing.LicenseError, match="cancelled"):
        licensing.terminal_login()


def test_trial_with_human_check_uses_the_hosted_page(monkeypatch, capsys):
    from crimson import licensing

    replies = iter(["", ""])
    monkeypatch.setattr(licensing, "_terminal_input", lambda *a, **kw: next(replies))
    monkeypatch.setattr(licensing, "_interactive", lambda: True)
    monkeypatch.setattr(licensing, "_trial_api", lambda path: {
        "trial": {"enabled": True, "policy_version": "fixture"}, "novelcaptcha_enabled": True,
    })
    with pytest.raises(licensing.LicenseError, match="Expected"):
        licensing.terminal_login()
    assert "https://www.crimsonbrowser.com/?trial=1" in capsys.readouterr().err


def test_foreign_architecture_exports_instead_of_installing(monkeypatch):
    calls = []
    monkeypatch.setattr(cli, "download_archives", lambda *args: calls.append(args))
    monkeypatch.setattr(cli, "OS_NAME", "lin")
    monkeypatch.setattr(cli.RepoConfig, "get_arch", lambda self: "x86_64")
    for target in ("linux-arm64", "macos-intel"):
        result = CliRunner().invoke(cli.cli, ["download", target])
        assert result.exit_code == 0, result.output
    assert [pair[:2] for pair in calls] == [("lin", "arm64"), ("mac", "x86_64")]


def test_download_language_reads_installed_resources(tmp_path, monkeypatch):
    from crimson import multiversion

    monkeypatch.setattr(multiversion, "get_active_path", lambda: tmp_path)
    packs = tmp_path / "locales"
    packs.mkdir()
    for name in ("en-US.pak", "fr.pak", "fr_NEUTER.pak", "es.pak.info"):
        (packs / name).write_bytes(b"fixture")
    runner = CliRunner()
    listing = runner.invoke(cli.cli, ["download", "language"])
    assert listing.exit_code == 0, listing.output
    assert "en-US" in listing.output and "fr" in listing.output
    assert "NEUTER" not in listing.output and "es.pak" not in listing.output
    assert runner.invoke(cli.cli, ["download", "language", "en_us"]).exit_code == 0
    assert runner.invoke(cli.cli, ["download", "language", "zz"]).exit_code != 0
    assert runner.invoke(cli.cli, ["download", "linux", "fr"]).exit_code != 0


def test_download_language_handles_mac_bundle(tmp_path, monkeypatch):
    from crimson import multiversion

    monkeypatch.setattr(multiversion, "get_active_path", lambda: tmp_path)
    base = tmp_path / "Crimson.app/Contents/Frameworks/Crimson Framework.framework/Versions/159/Resources"
    for name in ("en", "pt_BR", "pt_BR_MASCULINE"):
        pack = base / (name + ".lproj") / "locale.pak"
        pack.parent.mkdir(parents=True)
        pack.write_bytes(b"fixture")
    result = CliRunner().invoke(cli.cli, ["download", "language"])
    assert result.exit_code == 0, result.output
    assert "en-US" in result.output and "pt-BR" in result.output and "MASCULINE" not in result.output


def test_download_language_before_install_never_fetches(monkeypatch):
    from crimson import multiversion

    def unexpected_install():
        raise AssertionError("language checks must work offline")

    monkeypatch.setattr(multiversion, "get_active_path", lambda: None)
    monkeypatch.setattr(cli, "_install_browser", unexpected_install)
    result = CliRunner().invoke(cli.cli, ["download", "language", "pt-br"])
    assert result.exit_code == 0, result.exception
    assert "pt-BR" in result.output and "crimson download" in result.output


def test_list_all_shows_the_path_of_an_installed_build(monkeypatch):
    install = Path("/cache/browsers/official/152.0.4-beta.30")
    installed = InstalledVersion(
        repo_name="official", version=Version(build="beta.30", version="152.0.4"), path=install
    )
    cache = {"repos": [{"name": "official", "versions": [{"version": "152.0.4", "build": "beta.30"}]}]}
    monkeypatch.setattr(cli, "_ensure_synced", lambda: True)
    monkeypatch.setattr(cli, "load_repo_cache", lambda: cache)
    monkeypatch.setattr(cli, "list_installed", lambda: [installed])

    result = CliRunner().invoke(cli.cli, ["list", "all", "--path"])

    assert result.exit_code == 0, result.output
    assert str(install) in result.output
