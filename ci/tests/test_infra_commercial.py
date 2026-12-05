"""Tests for commercial infrastructure: 30-day warm cache retention, Docker image,
.NET 8 CrimsonBrowser SDK structure/syntax, and commercial documentation.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

from ci import warm_cache
from ci._util import REPO_ROOT


def _strip_csharp_strings_and_comments(source: str) -> str:
    """Strip C# comments, char literals, and regular/verbatim string literals for delimiter balance checks."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        # Line comment
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        # Block comment
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                i += 1
            i += 2
            continue
        # Verbatim string @"..." or $@"..." / @$"..."
        if (ch == "@" and nxt == '"') or (ch == "$" and nxt == "@" and i + 2 < n and source[i + 2] == '"'):
            i += 3 if ch == "$" else 2
            while i < n:
                if source[i] == '"':
                    if i + 1 < n and source[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        # Normal or interpolated string (strip escaped quotes; keep interpolation braces simple by skipping literal)
        if ch == '"':
            i += 1
            while i < n:
                if source[i] == "\\":
                    i += 2
                    continue
                if source[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        # Char literal
        if ch == "'":
            i += 1
            while i < n:
                if source[i] == "\\":
                    i += 2
                    continue
                if source[i] == "'":
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _assert_balanced_delimiters(path: Path) -> None:
    cleaned = _strip_csharp_strings_and_comments(path.read_text(encoding="utf-8"))
    pairs = {"{": "}", "(": ")", "[": "]"}
    closing = set(pairs.values())
    stack: list[str] = []
    for ch in cleaned:
        if ch in pairs:
            stack.append(pairs[ch])
        elif ch in closing:
            assert stack and stack[-1] == ch, f"Unbalanced '{ch}' in {path.name}"
            stack.pop()
    assert not stack, f"Unclosed delimiter(s) {stack} in {path.name}"


# ------------------------------------------------------------ 30-day warm cache


def test_build_stage_action_uses_30_day_warm_retention() -> None:
    action_path = REPO_ROOT / ".github" / "actions" / "build-stage" / "action.yml"
    data = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    upload = next(s for s in data["runs"]["steps"] if s.get("name") == "Hand out/ to the next job")
    assert upload["with"]["retention-days"] == "${{ steps.build.outputs.finished == 'true' && 30 || 1 }}"

    # Verify warm_cache.select_warm_artifact selects 30-day finished artifacts over 1-day intermediates.
    artifacts = [
        {
            "id": 1,
            "expired": False,
            "size_in_bytes": 1_500_000_000,
            "created_at": "2026-12-20T00:00:00Z",
            "expires_at": "2026-12-21T00:00:00Z",
            "workflow_run": {"id": 10, "head_sha": "wip"},
        },
        {
            "id": 2,
            "expired": False,
            "size_in_bytes": 2_400_000_000,
            "created_at": "2026-12-01T00:00:00Z",
            "expires_at": "2026-12-31T00:00:00Z",
            "workflow_run": {"id": 9, "head_sha": "fin"},
        },
    ]
    chosen = warm_cache.select_warm_artifact(artifacts)
    assert chosen is not None and chosen["id"] == 2


# -------------------------------------------------------- production Dockerfile


def test_production_dockerfile_and_dockerignore() -> None:
    dockerfile = REPO_ROOT / "Dockerfile"
    dockerignore = REPO_ROOT / ".dockerignore"
    assert dockerfile.is_file(), "Dockerfile missing"
    assert dockerignore.is_file(), ".dockerignore missing"

    raw_bytes = dockerfile.read_bytes()
    assert b"\r\n" not in raw_bytes, "Dockerfile must use pure LF line endings"
    text = raw_bytes.decode("utf-8")

    assert re.search(r"(?m)^FROM ubuntu:24\.04\b", text)

    required_apt_packages = (
        "xvfb",
        "xauth",
        "libgbm1",
        "libnss3",
        "libasound2t64",
        "libatk-bridge2.0-0",
        "libgtk-3-0",
        "libdrm2",
        "libxkbcommon0",
        "fonts-liberation",
        "ca-certificates",
        "python3",
        "python3-venv",
    )
    for pkg in required_apt_packages:
        assert re.search(rf"\b{re.escape(pkg)}\b", text), f"Dockerfile missing apt package {pkg}"

    assert "NODE_VERSION=22." in text
    assert "COPY python/" in text
    assert "COPY typescript/" in text
    assert "pnpm build" in text
    assert "useradd" in text and "USER crimson" in text
    assert "/data/profiles" in text
    assert "VOLUME" in text
    assert "CRIMSON_LICENSE_KEY" in text
    assert "CRIMSON_DOWNLOAD_URL" in text
    assert "ENTRYPOINT" in text
    assert "crimson doctor" in text or 'CMD ["doctor"]' in text

    ignore_lines = {line.strip() for line in dockerignore.read_text(encoding="utf-8").splitlines() if line.strip() and not line.strip().startswith("#")}
    for expected_ignore in (".git", "browser", "typescript/node_modules", "typescript/dist"):
        assert expected_ignore in ignore_lines, f".dockerignore should exclude {expected_ignore}"
    assert "python" not in ignore_lines
    assert "typescript" not in ignore_lines
    assert "*.md" not in ignore_lines, "Do not ignore python/README.md required by poetry build"


# --------------------------------------------------------------- .NET 8 SDK


def test_dotnet_csproj_and_sources() -> None:
    dotnet_dir = REPO_ROOT / "dotnet" / "Crimson"
    csproj = dotnet_dir / "Crimson.csproj"
    launcher_cs = dotnet_dir / "CrimsonLauncher.cs"
    options_cs = dotnet_dir / "LaunchOptions.cs"
    readme_md = dotnet_dir / "README.md"

    for p in (csproj, launcher_cs, options_cs, readme_md):
        assert p.is_file(), f"Missing {p}"

    tree = ET.parse(csproj)
    root = tree.getroot()
    assert root.tag == "Project"
    assert root.findtext(".//PackageId") == "CrimsonBrowser"
    assert root.findtext(".//RootNamespace") == "Crimson"
    assert root.findtext(".//AssemblyName") == "Crimson"
    assert root.findtext(".//TargetFramework") == "net8.0"
    assert root.findtext(".//IsPackable") == "true"
    assert root.findtext(".//PackageReadmeFile") == "README.md"

    _assert_balanced_delimiters(launcher_cs)
    _assert_balanced_delimiters(options_cs)

    launcher_text = launcher_cs.read_text(encoding="utf-8")
    options_text = options_cs.read_text(encoding="utf-8")

    assert "namespace Crimson;" in launcher_text
    assert "namespace Crimson;" in options_text
    assert 'LicenseKeyEnvVar = "CRIMSON_LICENSE_KEY"' in launcher_text
    assert 'DownloadUrlEnvVar = "CRIMSON_DOWNLOAD_URL"' in launcher_text
    assert "ResolveLicenseKey" in launcher_text
    assert "ResolveDownloadUrl" in launcher_text
    assert "EnsureInstalledAsync" in launcher_text
    assert "FindInstalledBinary" in launcher_text
    assert ".crimson-download.lock" in launcher_text
    assert "AllowAutoRedirect = false" in launcher_text
    assert "public string? LicenseKey" in options_text
    assert "public string? DownloadUrl" in options_text

    # Run real dotnet build when the .NET SDK is available in the environment.
    if shutil.which("dotnet"):
        proc = subprocess.run(
            ["dotnet", "build", str(csproj), "--nologo", "-v", "minimal"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr


# ---------------------------------------------------- commercial documentation


def test_commercial_docs_cover_packages_apis_and_hygiene() -> None:
    root_readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    py_readme = (REPO_ROOT / "python" / "README.md").read_text(encoding="utf-8")
    commercial_doc = (REPO_ROOT / "docs" / "COMMERCIAL.md").read_text(encoding="utf-8")
    dotnet_readme = (REPO_ROOT / "dotnet" / "Crimson" / "README.md").read_text(encoding="utf-8")

    legacy_brand = "camou" + "wolf"
    for name, content in (
        ("README.md", root_readme),
        ("python/README.md", py_readme),
        ("docs/COMMERCIAL.md", commercial_doc),
        ("dotnet/Crimson/README.md", dotnet_readme),
    ):
        assert legacy_brand not in content.lower(), f"Legacy brand string leaked into {name}"

    for doc_name, content in (
        ("README.md", root_readme),
        ("python/README.md", py_readme),
        ("docs/COMMERCIAL.md", commercial_doc),
    ):
        for token in (
            "crimsonbrowser",
            "CRIMSON_LICENSE_KEY",
            "CRIMSON_DOWNLOAD_URL",
            "ProfileManager",
            "ContextPool",
            "max_concurrent",
            "neuromotor",
            "crimson doctor",
            "Docker",
        ):
            assert token in content, f"{doc_name} missing required documentation for '{token}'"

    for token in (
        "CrimsonProfile",
        "AsyncContextPool",
        "autopatch.py",
        "cache-chromium-source.yml",
        "build-custom.yml",
        "30 days",
    ):
        assert token in commercial_doc, f"docs/COMMERCIAL.md missing '{token}'"

    assert "autopatch.py" in root_readme
    assert "cache-chromium-source.yml" in root_readme
    assert "build-custom.yml" in root_readme
    assert "dotnet add package CrimsonBrowser" in dotnet_readme
