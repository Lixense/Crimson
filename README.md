<p align="center">
  <img src="browser/assets/CrimsonBanner.png" alt="Lixense — CrimsonBrowser" width="640">
</p>

<h1 align="center">CrimsonBrowser</h1>

<h4 align="center">Engine-level anti-detect Chromium v158 with full Google Chrome identity, Widevine CDM plumbing, persistent profiles, concurrent session pooling, and ML-resistant neuromotor humanization.</h4>

---

## Highlights

- **Full Google Chrome v158 Identity:** Emits the exact 3-brand `Google Chrome` + `Chromium` + GREASE list in `Sec-CH-UA`, `Sec-CH-UA-Full-Version-List`, and `navigator.userAgentData`, sets `product=chrome` so Google network speech voices are enabled, compiles Chrome proprietary codecs (`H.264`, `AAC`, `HEVC`), and enables Widevine CDM (`com.widevine.alpha`) plumbing.
- **C++ Engine-Level Spoofing (No JS Injection):** Every fingerprint surface — Navigator, Client Hints, Screen/Window/DPR, Locale/Intl, Timezone, WebGL/WebGPU real-device profiles, Canvas farbling, Skia/Opus CPU arithmetic, UCRT math, AudioContext, Fonts & `system-ui`, Speech Synthesis, MediaDevices, Keyboard Layout, WebRTC SOCKS5 UDP relay, Closed Shadow Roots, CDP stealth, and Trusted Events — is answered directly in C++.
- **Zero-Friction Auto-Download & Commercial CDN:** `pip install crimsonbrowser` / `npm install crimsonbrowser` / `dotnet add package CrimsonBrowser` automatically fetch the matching Crimson binary on first launch with cross-process lockfiles, SHA-256 verification, and `CRIMSON_LICENSE_KEY` + `CRIMSON_DOWNLOAD_URL` commercial CDN support.
- **Persistent Profiles & Concurrent Session Pool:** Pin coherent device identities on disk with `ProfileManager` / `CrimsonProfile` (eliminating `incognito: true` signals with exclusive `profile.lock` safety and `.zip` node migration), or multiplex dozens of isolated C++ identities inside one process using `ContextPool` / `AsyncContextPool` / `SessionManager` (~10× RAM savings).
- **ML-Resistant Neuromotor Humanization:** Sigma-Lognormal cursor trajectories (`neuromotor()` / `neuromotor_all()`) with Fitts's Law duration scaling, ballistic overshoot + corrective strokes, 8–12 Hz physiological tremor, realistic polling jitter, 2D Gaussian target landing, `Shift`/rollover typing, OS-notched wheel ticks, cross-origin iframe auto-scrolling, and complete Playwright action coverage (`click`, `fill`, `clear`, `set_checked`, `drag_to`).
- **Linux VPS, Docker & Kubernetes Ready:** Cross-compiles on GitHub Actions (`linux x86_64/arm64`, `windows x86_64/i686`, `macos arm64/x86_64`) with free `rcodesign` macOS ad-hoc signing, GitHub OIDC build provenance attestations, 30-day warm build caches, and a production `Dockerfile` running headed via `headless="virtual"` / `"virtual-gpu"`.

---

## Install

### Python (`>= 3.11`)

```bash
pip install -U "crimsonbrowser[geoip]"
crimson doctor   # or: crimsonbrowser doctor
```

Both `import crimsonbrowser` and `import crimson` work identically (and both `crimson` and `crimsonbrowser` CLI commands are installed).

### TypeScript / Node.js (`>= 22.15`)

```bash
npm install crimsonbrowser playwright-core
npx crimsonbrowser doctor
```

### .NET 8 (C#)

```bash
dotnet add package CrimsonBrowser
```

See [`dotnet/Crimson/README.md`](dotnet/Crimson/README.md) for C# usage (`using Crimson;`).

---

## Quick Start

### Python — Auto-Download + Neuromotor Humanization

```python
from crimsonbrowser import Crimson
from crimsonbrowser.humanize import neuromotor_all

with Crimson(
    os="windows",
    headless="virtual",
    proxy="socks5://user:pass@proxy.example:1080",
    geoip=True,
    humanize=neuromotor_all(),
) as browser:
    page = browser.new_page()
    page.goto("https://example.com")
    page.click("button[type=submit]")
```

### Python — Persistent Anti-Detect Profiles (`ProfileManager`)

```python
from crimsonbrowser import ProfileManager
from crimsonbrowser.humanize import neuromotor_all

profiles = ProfileManager("/data/profiles")
profile = profiles.get_or_create(
    "account-01",
    os="windows",
    proxy="socks5://user:pass@proxy.example:1080",
)

with profiles.launch(profile.profile_id, headless="virtual", humanize=neuromotor_all()) as context:
    page = context.new_page()
    page.goto("https://example.com")
```

### Python — Concurrent Session Pool (`AsyncContextPool`)

```python
import asyncio
from crimsonbrowser import AsyncCrimson, AsyncContextPool

async def main():
    async with AsyncCrimson(os="windows", headless="virtual", humanize=True) as browser:
        async with AsyncContextPool(
            browser,
            max_concurrent=10,
            proxies=[
                "socks5://user:pass@exit-1.example:1080",
                "socks5://user:pass@exit-2.example:1080",
            ],
            max_leases_per_context=25,
            max_age_seconds=600,
        ) as pool:
            async with pool.acquire() as context:
                page = await context.new_page()
                await page.goto("https://example.com")

asyncio.run(main())
```

### TypeScript — Launch, Profiles & Session Pool

```ts
import { ContextPool, launchCrimson, neuromotorAll } from "crimsonbrowser";

const browser = await launchCrimson({
  os: "windows",
  headless: "virtual",
  proxy: "socks5://user:pass@proxy.example:1080",
  geoip: true,
  humanize: neuromotorAll(),
});

const pool = new ContextPool(browser, { maxConcurrent: 10, maxUses: 25, maxAgeSeconds: 600 });
await pool.use(async (context) => {
  const page = await context.newPage();
  await page.goto("https://example.com");
});
await pool.close();
await browser.close();
```

---

## Commercial CDN, Diagnostics & Docker

Configure commercial distribution with two environment variables (supported identically across Python, TypeScript, .NET, and Docker):

```bash
export CRIMSON_LICENSE_KEY="crm_live_..."
export CRIMSON_DOWNLOAD_URL="https://cdn.example.com/crimson/releases/latest"
crimson doctor --json
```

Run in production Docker (Ubuntu 24.04, Python 3.12 + Node 22, non-root `crimson` user, `/data/profiles` volume):

```bash
docker build -t crimsonbrowser:latest .
docker run --rm --shm-size=2g \
  -e CRIMSON_LICENSE_KEY="$CRIMSON_LICENSE_KEY" \
  -e CRIMSON_DOWNLOAD_URL="$CRIMSON_DOWNLOAD_URL" \
  -v crimson_profiles:/data/profiles \
  -v crimson_cache:/data/cache \
  crimsonbrowser:latest doctor
```

For full production architecture, Kubernetes StatefulSet manifests, profile migration, CDN auth contract, `autopatch.py`, and CI caching internals, see **[`docs/COMMERCIAL.md`](docs/COMMERCIAL.md)** and **[`python/README.md`](python/README.md)**.

---

## Fast C++ Patching & 15–25 Min Warm CI Rebuilds

Author `.cc`-only C++ patches cleanly with `browser/scripts/autopatch.py`:

```bash
python3 browser/scripts/autopatch.py list
python3 browser/scripts/autopatch.py stage 0055-cdp-stack-capture-stealth.patch
# edit files in browser/.work/<version>/
python3 browser/scripts/autopatch.py save 0056-my-patch path/to/file.cc
python3 browser/scripts/autopatch.py check
```

Build binaries on GitHub Actions using the two-tier cache pipeline (pre-synced clean open-source Chromium source snapshots + 30-day warm `out/` caches):

```bash
# 1. One-time per Chromium pin: snapshot clean open-source Chromium source (zero proprietary SDKs)
gh workflow run cache-chromium-source.yml -f targets=linux-x86_64

# 2. Fast 15–25 min warm incremental rebuild (use fast_link=true for rapid dev links)
gh workflow run build-custom.yml -f target=linux -f arch=x86_64 -f fast_link=true
```

---

## Documentation

| Guide | Contents |
|---|---|
| [`docs/COMMERCIAL.md`](docs/COMMERCIAL.md) | Commercial CDN setup, persistent profiles, concurrent pooling, `crimson doctor`, Docker/Kubernetes deployment, `autopatch.py`, and 15–25m warm CI builds |
| [`python/README.md`](python/README.md) | Complete Python & TypeScript SDK option reference, CLI commands, and differences from Camoufox |
| [`dotnet/Crimson/README.md`](dotnet/Crimson/README.md) | .NET 8 (`CrimsonBrowser`) SDK usage and cross-SDK parity matrix |
| [`docs/PATCHES.md`](docs/PATCHES.md) | Complete C++ patch series reference |
| [`docs/CROSS-COMPILING.md`](docs/CROSS-COMPILING.md) | Cross-compiling Linux, Windows, and macOS binaries from Linux |

## License

See [`LICENSE.md`](LICENSE.md).
