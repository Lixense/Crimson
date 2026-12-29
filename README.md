# CrimsonBrowser

CrimsonBrowser SDKs for Python, TypeScript and .NET 8.

CrimsonBrowser injects coherent device fingerprints directly inside the Chromium C++ engine via `CRIMSON_CONFIG_n` environment variables rather than JavaScript shims, pairs with automatic Google Widevine CDM provisioning, includes Neuromotor v3 humanization by default (`humanize=True`), and supports Ed25519 seat-enforced licensing with automatic background heartbeats.

## Packages

| Runtime | Package | Supported Automation Drivers |
|---|---|---|
| Python 3.11+ | `crimsonbrowser` (imports as `crimsonbrowser` or `crimson`) | Playwright (sync & async), Selenium (`CrimsonChrome`, `CrimsonWebDriver`) |
| Node.js 22.15+ / TypeScript | `crimsonbrowser` | Playwright (`playwright-core`), Puppeteer (`launchPuppeteer`, `connectPuppeteer`), Selenium (`CrimsonWebDriver`) |
| .NET 8 | `CrimsonBrowser` | [Launch options for Microsoft.Playwright](dotnet/Crimson/README.md) |

This branch prepares a prerelease. Browser launch requires the matching browser build and an activated license. Check the available versions in your package registry before installing. The npm version `0.0.0-stage` is a placeholder.

## Alpha 5 SDK previews

### Python

```bash
python -m pip install "crimsonbrowser[geoip]==0.2.0.dev4" "playwright==1.62.0"
python -m crimsonbrowser login
python -m crimsonbrowser download
crimson doctor
```

### TypeScript / Node.js

```bash
npm install crimsonbrowser@0.2.0-dev.4 playwright-core@1.62.0
npx crimsonbrowser login
npx crimsonbrowser download
npx crimsonbrowser doctor
```

`crimson fetch` installs the paired browser binary, fingerprint model, GeoIP database, default addon, and automatically provisions Google Widevine CDM (`WidevineCdm/`). On first launch, the SDK also auto-downloads missing binaries under a cross-process lockfile and automatically provisions Widevine CDM (from a local Chrome install or verified official Google `.crx3` with SHA-512 verification).

### .NET 8

```sh
dotnet add package CrimsonBrowser --version 0.2.0-dev.4
dotnet add package Microsoft.Playwright --version 1.62.0
```

Follow the [.NET setup guide](dotnet/Crimson/README.md) to activate your license. All three previews verify the signed browser release using the public key included in the package. Keep account and license credentials out of source code.

To review a saved recording offline, use `crimson inspect flow.json --json` or `npx crimsonbrowser inspect flow.json --json`. The summary contains counts and omits recorded field values and addresses.

## Drop-in Quickstarts

### Playwright (Python)

```python
from crimsonbrowser import Crimson

with Crimson(
    os="windows",
    headless=True,
    proxy="socks5://user:pass@proxy.example:1080",
    geoip=True,
    humanize=True,  # Neuromotor v3 mouse, keyboard, and scroll by default
) as browser:
    page = browser.new_page()
    page.goto("https://example.com")
    page.click("a")
```

Async Playwright uses `AsyncCrimson`:

```python
from crimsonbrowser import AsyncCrimson

async with AsyncCrimson(os="windows", humanize=True) as browser:
    page = await browser.new_page()
    await page.goto("https://example.com")
```

### Playwright (TypeScript)

```ts
import { Crimson } from "crimsonbrowser";

const browser = await Crimson({
  os: "windows",
  headless: true,
  proxy: "socks5://user:pass@proxy.example:1080",
  geoip: true,
  humanize: true,
});

try {
  const page = await browser.newPage();
  await page.goto("https://example.com");
  await page.click("a");
} finally {
  await browser.close();
}
```

### Puppeteer (TypeScript)

```ts
import puppeteer from "puppeteer-core";
import { launchPuppeteer } from "crimsonbrowser";

const browser = await launchPuppeteer(puppeteer, {
  os: "windows",
  headless: true,
  proxy: "http://user:pass@proxy.example:8080",
  geoip: true,
});

try {
  const page = await browser.newPage();
  await page.goto("https://example.com");
} finally {
  await browser.close();
}
```

### Selenium (Python)

```python
from crimsonbrowser import CrimsonChrome

with CrimsonChrome(
    os="windows",
    headless=True,
    proxy="socks5://user:pass@proxy.example:1080",
    geoip=True,
) as driver:
    driver.get("https://example.com")
```

## Licensing & Automatic Heartbeats

Licensed Crimson binaries enforce Ed25519 leases at runtime. Pass `license_key` and `license_url` (or export `CRIMSON_LICENSE_KEY` and `CRIMSON_LICENSE_URL`), and the SDK automatically:

1. Acquires a signed Ed25519 lease from `POST /v1/lease`.
2. Seals `CRIMSON_CONFIG_*` into AES-256-GCM encrypted `CRIMSON_CONFIG_SEALED_*` chunks.
3. Starts a background `LeaseRefresher` heartbeat (`auto_heartbeat=True` / `autoHeartbeat: true` by default) that keeps `CRIMSON_LEASE_FILE` refreshed via `POST /v1/heartbeat` for long-running sessions.
4. Stops the refresher and removes the temporary lease file cleanly when the browser closes.

```python
from crimsonbrowser import Crimson

with Crimson(
    license_key="crm_live_...",
    license_url="https://license.example.com",
    humanize=True,
) as browser:
    page = browser.new_page()
    page.goto("https://example.com")
```

## Widevine CDM Auto-Provisioning

Both SDKs automatically provision Google Widevine CDM (`WidevineCdm/`) beside the Crimson binary on `crimson fetch` and before launch:

- Copies from a local Google Chrome install on matching OS/arch when available (zero download).
- Otherwise downloads Google's official Widevine `.crx3` component, verifies its exact SHA-512 digest, validates the CRX3 envelope, strips quarantine/MOTW attributes, and installs atomically.
- Disable automatic downloads with `CRIMSON_AUTO_WIDEVINE=0`, or inspect/refresh explicitly with `crimson widevine [--force] [--json]`.

## Profile Manager & Portable Personas

`ProfileManager` persists named customer profiles with pinned hardware/OS personas (`export_identity`), GPU vendor preferences (`webgl_config`), proxy and `network_profile` presets, tags, notes, and optional AES-256-GCM encrypted session state:

```python
from crimsonbrowser import Crimson, ProfileManager

pm = ProfileManager()
pm.create("acct-us-01", os="windows", webgl_config="nvidia", network_profile="wifi", tags=["prod"])
pm.export_archive("acct-us-01", "acct-us-01.json")

with Crimson(**pm.launch_kwargs("acct-us-01", headless=True)) as browser:
    page = browser.new_page()
    page.goto("https://example.com")
```

## CLI Commands

- `crimson fetch` - Download and verify the active Crimson browser release, fpgen model, GeoIP database, default addon, and Widevine CDM.
- `crimson doctor [--support-bundle <out.zip>] [--json]` - Run environment, binary, platform, font, Widevine, display, commercial CDN, and fpgen coherence diagnostics (or export a redacted support bundle).
- `crimson license status [--json]` / `crimson license activate <key_or_lease_path>` - Inspect active lease tier, seats, and expiry countdown, or activate a license key/lease file.
- `crimson profiles <list|create|show|delete|export|import>` - Manage persistent customer personas and portable single-file profile archives from the terminal.
- `crimson manager [--host 127.0.0.1] [--port 8765] [--open]` - Start the localhost Customer & Profile Manager dashboard and REST API (`127.0.0.1`-bound with `X-Crimson-Token` CSRF protection).
- `crimson widevine [--force] [--json]` - Provision or inspect Widevine CDM status.
- `crimson version` - Show installed library and browser versions.

## License

The Python and TypeScript SDK wrappers in this repository are licensed under the [MIT License](LICENSE).
