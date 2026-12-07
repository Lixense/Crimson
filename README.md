# CrimsonBrowser

Anti-detect Chromium browser with Python and TypeScript SDKs for Playwright, Puppeteer, and Selenium.

CrimsonBrowser injects coherent device fingerprints directly inside the Chromium C++ engine via `CRIMSON_CONFIG_n` environment variables rather than JavaScript shims, pairs with automatic Google Widevine CDM provisioning, includes Neuromotor v3 humanization by default (`humanize=True`), and supports Ed25519 seat-enforced licensing with automatic background heartbeats.

## Packages

| Runtime | Package | Supported Automation Drivers |
|---|---|---|
| Python 3.11+ | `crimsonbrowser` (imports as `crimsonbrowser` or `crimson`) | Playwright (sync & async), Selenium (`CrimsonChrome`) |
| Node.js 22.15+ / TypeScript | `crimsonbrowser` | Playwright (`playwright-core`), Puppeteer (`puppeteer` / `puppeteer-core`) |

Prebuilt Ed25519-licensed browser binaries for Windows, Linux, and macOS are published on [GitHub Releases](https://github.com/Lixense/Crimson/releases) and downloaded automatically on first launch or via `crimson fetch`.

## Installation

### Python

```bash
pip install -U "crimsonbrowser[geoip]"
crimson fetch
crimson doctor
```

### TypeScript / Node.js

```bash
npm install crimsonbrowser playwright-core
npx crimson fetch
npx crimson doctor
```

`crimson fetch` installs the paired browser binary, fingerprint model, GeoIP database, default addon, and automatically provisions Google Widevine CDM (`WidevineCdm/`). On first launch, the SDK also auto-downloads missing binaries under a cross-process lockfile and automatically provisions Widevine CDM (from a local Chrome install or verified official Google `.crx3` with SHA-512 verification).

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

## CLI Commands

- `crimson fetch` - Download and verify the active Crimson browser release, fpgen model, GeoIP database, default addon, and Widevine CDM.
- `crimson doctor [--json]` - Run environment, binary, platform, font, Widevine, display, commercial CDN, and fpgen coherence diagnostics.
- `crimson widevine [--force] [--json]` - Provision or inspect Widevine CDM status.
- `crimson version` - Show installed library and browser versions.

## License

The Python and TypeScript SDK wrappers in this repository are licensed under the [MIT License](LICENSE).
