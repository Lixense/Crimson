<div align="center">

# CrimsonBrowser (`crimsonbrowser` / `crimson`) — Python & TypeScript SDK Reference

#### Launcher, persistent profile manager, and concurrent session multiplexer for the Crimson anti-detect Chromium browser.

</div>

The Python package (`crimsonbrowser` on PyPI, PEP 561 typed via `py.typed`) ships both **`crimsonbrowser`** (`from crimsonbrowser import Crimson, AsyncCrimson, NewContext, ContextPool, AsyncContextPool, ProfileManager, CrimsonProfile, SessionManager, CrimsonChrome`) and **`crimson`** (`from crimson import ...`) as identical, first-class namespaces. The TypeScript package (`crimsonbrowser` on npm) mirrors the same API in camelCase.

On every launch it draws a coherent Chrome device identity from [fpgen](https://github.com/scrapfly/fingerprint-generator), validates cross-surface coherence, and passes the identity to the C++ browser engine via `CRIMSON_CONFIG_n` environment variables (zero injected JavaScript).

## Install

These preview versions target Chromium `159.0.8154.112-alpha.5`. Use Python
3.11 or newer in a dedicated virtual environment, or Node.js 22.15 or newer.
Keep Playwright below 1.63.

### Python

```bash
python -m pip install "crimsonbrowser==0.2.0.dev4" "playwright==1.62.0"
python -m crimsonbrowser login
python -m crimsonbrowser download
crimson doctor         # verify binary, fonts, Xvfb, CDN config, and fpgen coherence
```

For GeoIP support, use `"crimsonbrowser[geoip]==0.2.0.dev4"` in the install command.

On macOS the Python installer restores framework symlinks and Unix permissions
from the verified archive. It rejects links that leave `Crimson.app` and keeps
downloaded fonts outside signed applications.

### TypeScript / Node.js

Install the explicit preview version below. The default npm tag is a placeholder.
This preview includes the public key for the official release catalog. The SDK
verifies the signed manifest and checks the downloaded files before installation.

```bash
npm install crimsonbrowser@0.2.0-dev.4 playwright-core@1.62.0
npx crimsonbrowser login
npx crimsonbrowser download
npx crimsonbrowser doctor
```

### First launch

With an interactive terminal, a standard launch without credentials prompts
for a key before downloading. Press Enter for a free trial. If the service
requires human verification, use the link in the terminal. Otherwise enter
your email and confirm the current policies. Verify your email and paste
the key at the hidden prompt. The SDK checks the key, releases the verification
slot and saves the activation in the local Crimson cache. Protect that directory.

For CI, supply `CRIMSON_LICENSE_KEY` from a secret manager. Redirected input
and `CI=1` never prompt. Set `CRIMSON_NONINTERACTIVE=1` for unattended runs.
Custom issuers can continue using `crimson license activate`.

### Local downloads

The SDK and browser ship separately. The Python SDK verifies the official licensed
release feed with its packaged Ed25519 trust root before downloading. A private
release mirror needs an explicitly provisioned `CRIMSON_MANIFEST_PUBKEY`.
Keep license keys out of command arguments. `crimson install` is an alias for
`crimson download`.

```sh
crimson download
crimson download language
crimson download language fr
crimson download macos --output ./mac-release
crimson download linux --core-only --output ./linux-release
```

A matching platform installs locally. A different target saves verified ZIPs
in `crimson-downloads` without switching your active browser. Use `--output`
to export even on a matching host. Export targets are `windows` and `linux`
on x64 and `macos` on Apple Silicon. The additional selectors `linux-arm64`
and `macos-intel` require a release containing those builds. Export uses the SDK's paired release.
The default export includes the font pack. A core-only ZIP by itself is
incomplete. A repeated export verifies existing files and adds missing ones.

Language resources ship inside the browser. The language command works offline.
It checks the installed interface packs or lists the paired build's languages
before installation.
It does not change your settings. Pass `locale="fr"` at launch for French.
ZIP export does not change platform signing requirements.

`crimson fetch` (alias `crimsonbrowser fetch`) installs the browser release, the fpgen model, the GeoIP database, the default addon (uBlock Origin Lite, pinned in `src/crimson/data/ubo.json`), and automatically provisions Google's Widevine CDM (`WidevineCdm/`, pinned in `src/crimson/data/widevine.json` with SHA-512 verification or copied from a local Google Chrome install). Every browser launch (`Crimson`, `AsyncCrimson`, `NewBrowser`, `CrimsonChrome`, `launchPuppeteer`, `launchServer`) also auto-provisions `WidevineCdm` on first run if missing (disable with `CRIMSON_AUTO_WIDEVINE=0`, or run `crimson widevine` explicitly).

On first launch (`auto_download=True` / `autoDownload: true` by default when no custom `executable_path` is provided), the SDK automatically downloads and installs the matching binary using a cross-process lockfile (`<install_root>/.crimson-download.lock`) so concurrent workers starting on a fresh server wait cleanly on a single download instead of racing.

The parts that do not depend on the browser engine — locales, GeoIP, proxy lookup, the fpgen model pin, the virtual display — come from [camoucore](https://github.com/CamouBrowser/camoucore). The GeoIP database and fpgen model are shared once per machine.

| Requirement | Value |
|---|---|
| Python | 3.11 or newer |
| Node.js (TypeScript SDK) | 22.15 or newer |
| Playwright | below 1.63 (installed as a dependency) |

Set `CRIMSON_CACHE_ROOT` before starting the process to install browsers under
`<root>/crimson`. Use a private directory for each independent install.
`crimson fetch` leaves unrelated files and existing profiles in place. The
official `license.crimsonbrowser.com` catalog uses the release public key
packaged with the Python SDK. For a private release mirror, set
`CRIMSON_MANIFEST_PUBKEY` to its trusted Ed25519 public key in hex and point
`CRIMSON_DOWNLOAD_URL` at the release feed. Catalog installs require a signed
manifest and verify the browser and font pack against its SHA-256 digests.
Keep the lease verification key in `CRIMSON_LICENSE_PUBKEY` separate from the
release key.

## Ed25519 Network Licensing & Automatic Heartbeats

Each online browser acquires its own session. Saving a key with the activation
command verifies the account when a service URL is supplied, then returns that seat.
Keep the saved configuration private. If you provide a lease file directly, dedicate
it to one browser. Close browsers and pools when work ends.

Point launches and `crimson fetch` at a commercial CDN or Ed25519 license worker with environment variables (or per-launch kwargs):

```bash
export CRIMSON_LICENSE_KEY="crm_live_..."
export CRIMSON_LICENSE_URL="https://license.example.com"
export CRIMSON_DOWNLOAD_URL="https://cdn.example.com/crimson/releases/latest"
```

- **Dynamic leases & automatic heartbeats (`auto_heartbeat=True` / `autoHeartbeat: true` by default):** When `license_key` + `license_url` (or `CRIMSON_LICENSE_KEY` + `CRIMSON_LICENSE_URL`) are active without a static `lease` / `CRIMSON_LEASE`, every launcher (`Crimson`, `AsyncCrimson`, `NewBrowser`, `AsyncNewBrowser`, `CrimsonChrome`, `launchPuppeteer`, `launch_server` / `launchServer`) acquires a signed Ed25519 lease from `POST /v1/lease`, creates a private temporary `CRIMSON_LEASE_FILE` (`0o600` on POSIX) if no `lease_file` was given, starts a background `LeaseRefresher` calling `POST /v1/heartbeat` at `refresh_after_sec` to atomically rotate the file, and stops the refresher + deletes the temporary file on `close()` / `quit()` / disconnect (caller-supplied `lease_file` paths are never deleted).
- **AES-256-GCM sealed config (`seal_config=True`):** Active leases automatically encrypt `CRIMSON_CONFIG_*` chunks into `CRIMSON_CONFIG_SEALED_1..N` bound to the lease's `sealed_key` and `nonce`.
- **Manual lease management:** Pass `auto_heartbeat=False` / `autoHeartbeat: false` if you manage your own `LeaseRefresher`, or pass a pre-signed static `lease` / `CRIMSON_LEASE`.
- **Commercial CDN downloads:** `CRIMSON_DOWNLOAD_URL` overrides the base release API or direct `.zip` archive URL. `CRIMSON_LICENSE_KEY` sends `Authorization: Bearer <key>` to your origin and automatically strips `Authorization` on cross-host redirects (S3, R2, GCS, Azure Blob). Archives are verified against `.sha256` sidecars when published and installed atomically.

## Quickstart (`crimsonbrowser` / `crimson`)

### Playwright (Python)

```python
from crimsonbrowser import Crimson

with Crimson(
    os="windows",
    headless="virtual",
    proxy="socks5://user:pass@proxy.example:1080",
    geoip=True,
    humanize=True,  # Neuromotor v3 (mouse + keyboard + scroll) by default
) as browser:
    page = browser.new_page()
    page.goto("https://example.com")
    # Per-call human_config override (or human_config=False for raw Playwright dispatch):
    page.click("button[type=submit]", human_config={"overshoot_prob": 0.15, "duration_scale": 0.9})
```

`AsyncCrimson` (`from crimsonbrowser import AsyncCrimson`) is the async counterpart with `async with`. `NewBrowser(playwright, ...)` / `AsyncNewBrowser` launch on a Playwright instance you own, `humanize_browser(browser)` attaches Neuromotor v3 humanized input to an existing Playwright browser, and `launch_options(...)` builds pure Playwright launch options (without starting background heartbeat threads). Both `from crimson import ...` and `from crimson.sync_api import Crimson` remain 100% supported.

### Interactive Sessions (`crimson open` & `wait_until_closed`)

Never keep a `sync_playwright` browser open with `time.sleep()` — it blocks Playwright's greenlet dispatcher and stalls `on("page")`, route/auth handlers, `humanize` hooks, and cross-origin iframe target attachment. Use `wait_until_closed(browser_or_context)` (async: `async_wait_until_closed`, TS: `waitUntilClosed`), or the CLI:

```bash
crimson open --proxy "anytls://..." --geoip https://example.com
crimson open --standalone --proxy "anytls://..." --geoip https://example.com
```

`crimson open` allocates a temporary profile directory when `--user-data-dir` is omitted (avoiding `ChromeProcessSingleton` delegation in `--standalone` mode and exiting cleanly when the last window closes in Playwright mode), then tears down any managed tunnel and lease heartbeat on exit.

### Crimson Recorder

Call `start_page()` when the script acts immediately after opening a tab. It
uses the first page in the context or creates one, then finishes attaching
the recorder before returning the page. The async version uses
`page = await recorder.start_page()`. Call `stop()` when capture is complete.

Start your own test app and substitute its address below. Record one task with
synthetic data. Close the browser or press Ctrl+C and wait for the save message.
The JSON file holds the complete workflow. The optional bundle also contains a
timeline, individual transactions and WebSocket logs.

```bash
crimson record http://127.0.0.1:8000 -o flow.json --bundle-dir ./my_flow
crimson replay flow.json --strict
crimson codegen flow.json --lang python -o automate.py
crimson codegen flow.json --lang typescript -o automate.ts
```

Keep the files private. Default redaction covers common sensitive fields, but
URLs, page content and network data can still identify people. Keep secrets
out of command arguments. Review the steps and destination before replaying
or running generated code, since forms can submit real changes.

Run `crimson inspect flow.json` for a readable summary
or `crimson inspect ./my_flow --json` for machine-readable counts. The Python
equivalent is `crimsonbrowser.inspect_recording("flow.json")`. Both recompute
counts without printing recorded values or opening a browser. A step error
reports its position starting at 1. Check that step in your private recording.
Replay and code generation check the same structure before they start.

In Python:

```python
from crimsonbrowser import (
    Crimson,
    CrimsonRecorder,
    generate_script,
    replay_recording,
    save_bundle,
)

with Crimson(headless=True) as browser:
    ctx = browser.new_context()
    rec = CrimsonRecorder(ctx, output="flow.json")
    page = rec.start_page()
    try:
        page.goto("https://example.com")
        expected_title = page.title()
    finally:
        rec.stop()
        ctx.close()
    save_bundle(rec.recording, "./my_flow")
    fresh = browser.new_page()
    result = replay_recording(fresh, "flow.json", strict=True)
    assert result["ok"] and fresh.title() == expected_title
    print(fresh.title())

script = generate_script("flow.json", lang="python")
```

Use `--max-body-bytes` to cap individual payload sizes. For a shorter test
loop, record only the interactions you intend to verify.

### Playwright (TypeScript)

```ts
import { Crimson } from "crimsonbrowser";

const browser = await Crimson({
  os: "windows",
  headless: "virtual",
  proxy: "socks5://user:pass@proxy.example:1080",
  geoip: true,
  humanize: true, // Neuromotor v3 (mouse + keyboard + scroll) by default
});
const page = await browser.newPage();
await page.goto("https://example.com");
await page.click("button[type=submit]", { humanConfig: { settleMs: 65 } } as any);
await browser.close();
```

### Automatic Widevine CDM

`crimson fetch` (and every browser launch when `CRIMSON_AUTO_WIDEVINE` is not `"0"`) automatically ensures Google's Widevine CDM (`WidevineCdm/`) is installed beside the binary — reusing a local Google Chrome install when available or downloading the SHA-512-pinned release declared in `src/crimson/data/widevine.json`. Run `crimson widevine` to provision or verify it explicitly, or set `CRIMSON_AUTO_WIDEVINE=0` to disable automatic provisioning.

### Options

| Option | What it does |
|---|---|
| `os` | `"windows"`, `"macos"`, `"linux"`, or a list. Default: what the host can pass for (its own OS; on Linux also Windows). Another pairing raises `UnsupportedOSSpoof` unless `allow_os_mismatch=True`. |
| `screen`, `window` | Constrain the drawn screen (`crimson.fingerprints.Screen`); fix the outer window size. |
| `fingerprint` | An fpgen Chrome fingerprint to use instead of drawing one. |
| `webgl_config` | A `(vendor, renderer)` pair fpgen has recorded from Chrome on `os`; the identity is drawn from a machine with that GPU. |
| `fingerprint_preset` | A device recorded from real Chrome, in Camoufox's preset format (user agent, cores, touch points, screen, GPU, timezone); the rest is drawn from a machine fpgen recorded with that GPU. |
| `cpu` | `{"arch": "x86" \| "arm", "manufacturer": "intel" \| "amd" \| "apple" \| "qualcomm"}`, either key optional. Narrows the drawn machine: the GPU it comes with, the OS, and `userAgentData`'s architecture; a CPU no machine has with the GPU raises `ValueError`. The drawn CPU also sets `cpu:identity`, so Skia and Opus compute as that CPU does (0048); an x86 identity on an ARM host can only be the host's arithmetic and warns. |
| `config` | Config keys set directly; they win over drawn values. An unknown key raises `UnknownProperty`. |
| `locale` | The UI and `Intl` locale (`--lang`), `navigator.languages`, and the `Accept-Language` header. One locale claims Chrome's default list for it (`de-DE` is `de-DE, de, en-US, en`); a non-persistent context serves that default for the first of a longer list, as Chrome does off the record. The identity is drawn from a machine set up in that language where fpgen records one, so its voices and fonts follow it; with `geoip`, the place's language does the same. |
| `geoip`, `proxy`, `webrtc_ip` | `proxy` accepts Playwright proxy dicts or inline URLs (`"socks5://user:pass@host:1080"`, `"http://user:pass@host:8080"`). SOCKS5 credentials go inside `CRIMSON_CONFIG_n` (`proxy:socks5Credentials`, RFC 1929), never on the command line. `geoip=True` resolves the exit IP once and sets timezone, locale, geolocation, WebRTC exit IP (`webrtc:ipv4` / `webrtc:ipv6`), and desktop-coherent `navigator.connection` (`4g`) with zero extra network calls; `webrtc_ip="auto"` does the same when `geoip` is omitted. `grade_proxy_stealth(proxy, target_os="windows")` (or `preflight_proxy(proxy, probe_stealth=True)`) grades Layer 4 `JA4T` TCP OS match, `TLS/TCP` split-relay RTT ratio, and `socks5://` + `UDP ASSOCIATE` readiness (`upgrade_proxy_scheme(proxy, "socks5")`). |
| `headless` | `True` (Chromium headless), `False`, `"virtual"` (headed on Xvfb), `"virtual-gpu"` (headed on a headless Xorg bound to `gpu`; `require_gpu`). |
| `humanize` | `True` runs calibrated Neuromotor v3 (`neuromotor_all()`: multi-submovement Sigma-Lognormal + Fitts's Law + VSync/HID compositor clock + geometry-scaled 2D Gaussian landing + 10-finger rollover typing + OS-notched momentum wheel ticks) on every channel by default. Pass a per-channel dict (`{"mouse": myuri(), "keyboard": neuromotor_keyboard(wpm=70), "scroll": raw(), "seed": 42}`) to mix engines or select `myuri()` / `raw()` explicitly. Covers `click`, `dblclick`, `fill`, `clear`, `set_checked`, `drag_to`, `drag_and_drop`, cross-origin iframe auto-scrolling, and per-call `human_config={...}` (or `human_config=False`). |
| `fonts`, `custom_fonts_only` | Extra font families to report installed; or only those. |
| `extension_paths`, `addons`, `exclude_addons` | Load unpacked Chrome extension directories (`extension_paths=["/path/to/ext"]` or a single path string) alongside `addons`; `DefaultAddons.UBO` is uBlock Origin Lite. Extensions run with `persistent_context=True`. |
| `native_gpu` | On Windows hosts (`os="windows"`), `native_gpu=True` omits `webGl:*` / `webGpu:*` spoofing keys so native hardware values pass through directly. |
| `license_key`, `license_url`, `lease`, `lease_file`, `seal_config`, `auto_heartbeat` | Ed25519 network licensing and AES-256-GCM config sealing. When `license_key` + `license_url` are set without a static `lease`, `auto_heartbeat=True` (default) writes a private `CRIMSON_LEASE_FILE` and runs a background `LeaseRefresher` until browser close. |
| `auto_download` | Automatically fetch and install the Crimson binary on first launch if absent (default `True` when `executable_path` is omitted). |
| `block_images`, `block_webrtc`, `block_webgl`, `enable_cache` | As named. `enable_cache` is on by default; `False` leaves the browser with no usable HTTP cache, which a page can see. `block_webrtc` keeps WebRTC to TCP through the proxy. Without it, a proxied launch's WebRTC looks like a machine's at the proxy's exit: UDP goes through a SOCKS5 proxy's relay and through no other proxy, and with `geoip` its address is the exit's. |
| `instant_animations`, `show_cursor` | Finish every finite animation at once (a page reads the zero duration back, so it warns); show a ripple where automation clicks, in the overlay a page cannot read. |
| `disable_coop`, `allow_addon_new_tab` | Ignore `Cross-Origin-Opener-Policy` (warns); let extensions open tabs and windows of their own, which they cannot by default. |
| `config={"certificates": [...]}`, `config={"certificatePaths": [...]}` | CA certificates (base64 DER, or PEM or DER files) trusted for this launch, for a proxy that terminates TLS. |
| `chromium_prefs` | Merged into the profile's `Preferences`; needs `persistent_context=True` and `user_data_dir`. |
| `chrome_version` | Claim another Chromium milestone than the browser's (warns). |
| `canvas_noise` | Brave's canvas farbling. Unset, it is on (with a warning) only when the identity is on another OS than this host (or when `rotate_identity=True` without `native_gpu=True`). On the host's OS the launcher claims the host's GPU where fpgen recorded it and leaves the canvas alone. `True` or `False` forces it (`canvas_noise=False` also suppresses rotated WebGL/TextMetrics readback perturbation). |
| `pin_cpu_cores` | Pin the browser to as many cores as the identity reports. |
| `args`, `env` | Extra switches and environment. |
| `executable_path` | A specific build; `CRIMSON_EXECUTABLE_PATH` does the same. |
| `persistent_context`, `from_options`, `debug`, `i_know_what_im_doing` | As in Camoufox. `debug` also sends Chromium's log to stderr, and prints the config with proxy passwords masked. |

### How the identity reaches the browser

The identity is JSON in the environment variables `CRIMSON_CONFIG_1..N`, never on the command line: argv is readable in `/proc/<pid>/cmdline` and Chromium copies much of it to its renderers. The keys and their types are in [`src/crimson/data/properties.json`](src/crimson/data/properties.json). Keys marked `"carriedBy": "launcher"` are not read by the browser: the launcher turns them into `--window-size` / `--window-position` and the context's geolocation.

`crimson.switches` audits the command line: automation markers (`--enable-automation`) and switches a page can measure (`--disable-web-security`) are dropped, and a switch that would contradict the identity (`--user-agent`, `--lang`, `--window-size`, ...) raises, naming the option to use instead. `crimson.clienthints` derives the user agent and every `Sec-CH-UA-*` value from one identity and refuses a launch where they disagree.

### Persistent Anti-Detect Profiles (`ProfileManager` / `CrimsonProfile`)

`ProfileManager` stores named profiles under `<INSTALL_DIR>/profiles/<profile_id>/` (or a custom directory such as `/data/profiles`), persisting both `profile.json` (pinned coherent fingerprint options, proxy, tags, timestamps) and `user_data/` (Playwright `persistent_context=True` cookies, IndexedDB, localStorage — eliminating `incognito: true` detection).

```python
from crimsonbrowser import ProfileManager, ProfileLockedError

mgr = ProfileManager("/data/profiles")
profile = mgr.get_or_create(
    "shop-us-01",
    os="windows",
    proxy="socks5://user:pass@us-exit.example:1080",
    tags=["us", "tier-1"],
)

# Exclusive cross-process profile.lock prevents two workers from corrupting user_data/
with mgr.launch("shop-us-01", headless="virtual", humanize=True) as context:
    page = context.new_page()
    page.goto("https://example.com")

# Portable .zip export/import across VPS or Kubernetes nodes:
archive = mgr.export_archive("shop-us-01", "/tmp/shop-us-01.zip")
mgr.import_archive(archive, "shop-us-01-replica")
```

Async callers use `async with mgr.async_launch("shop-us-01", ...) as context:`.

### Reusing Playwright code and changing routes

Pass an existing Playwright instance to `NewBrowser(pw, headless=True)` or use
`Crimson(headless=True)` as a context manager. The pool's `for_playwright`
constructor works with either a standard Playwright browser or Crimson. It calls
the browser's own `new_context` method and performs no external location lookup.
Use it with two HTTP test proxies you control. The async API has the same
constructor on `AsyncContextPool`. Close each context before switching routes.

```python
import os
from crimsonbrowser import Crimson, ContextPool

with Crimson(headless=True) as browser:
    with ContextPool.for_playwright(browser, max_concurrent=2, max_uses=1) as pool:
        for label in ("A", "B"):
            proxy = os.environ["CUSTOMER_ROUTE_" + label]
            with pool.acquire(proxy=proxy) as context:
                page = context.new_page()
                page.goto("https://example.com")
                print(page.title())
```

### Saving preferences across profile launches

Keep the profile folder out of source control. Close the first browser before
reopening its named profile.

```python
from crimsonbrowser import ProfileManager

profiles = ProfileManager("./private-profiles")
profile = profiles.get_or_create("cinema")
with profile.launch(headless=True) as context:
    page = context.new_page()
    page.goto("https://example.com")
    page.evaluate("localStorage.setItem('theme', 'dark')")
    page.evaluate("document.cookie = 'theme=dark; Max-Age=3600; Path=/'")

with profile.launch(headless=True) as context:
    page = context.new_page()
    page.goto("https://example.com")
    print(page.evaluate("localStorage.getItem('theme')"))
    print(page.evaluate("document.cookie.includes('theme=dark')"))
```

### ContextPool and AsyncContextPool

The pool size controls demand from your application. All browsers on one license
share the live context allowance. An idle pooled context still counts. Closing it
returns capacity. Additional tabs in that context share its cookies and storage.
Keep the license service reachable for context creation and renewal.

The default pool expects a browser launched by Crimson. With no locale option,
new contexts use Chromium's recorded language list. A per-context proxy in
this mode needs the GeoIP extra. Use `max_uses=1` when unrelated tasks must
not share cookies or local storage.

`new_context()` and `new_page()` keep the launch's identity, and default to `no_viewport=True` and to the host's own media features.

`NewContext(browser, ...)` makes a context that is another machine: its pages, workers, request headers, client hints, WebRTC addresses, GPU and fonts answer with an identity drawn for it (`Target.setBrowserContextIdentity`, patch `0034`). A context with its own `proxy` is placed where that proxy exits (timezone, locale, position, and WebRTC address via `geoip`).

`ContextPool` and `AsyncContextPool` wrap `NewContext()` with bounded concurrency (`max_concurrent` / `max_size` with acquire `timeout`), per-lease `proxy` override and `proxies=[...]` rotation, automatic recycling (`max_leases_per_context` / `max_uses`, `max_age_seconds`), automatic unhealthy-context replacement, and live `.stats()`:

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
            print(pool.stats())

asyncio.run(main())
```

For multi-profile / multi-browser fleets, use `SessionManager` / `AsyncSessionManager`.

### Selenium (`CrimsonChrome`) & TypeScript / Puppeteer

Drop-in Selenium WebDriver in Python (`selenium` optional):

```python
from crimsonbrowser import CrimsonChrome

with CrimsonChrome(
    os="windows",
    proxy="socks5://user:pass@proxy.example:1080",
    geoip=True,
    extension_paths=["/path/to/unpacked-extension"],
) as driver:
    driver.get("https://example.com")
```

> **Note:** Input humanization runs in the Playwright driver layer. Passing truthy `humanize` to `CrimsonChrome` (Selenium) or `launchPuppeteer` raises a clear error rather than silently running unhumanized input.

TypeScript Playwright, `ProfileManager`, `ContextPool`, `humanize: true` (Neuromotor v3), composable helpers (`buildLaunchOptions`, `humanizeBrowser`), and Puppeteer (`launchPuppeteer`):

```ts
import {
  ContextPool,
  ProfileManager,
  launchCrimson,
  launchPuppeteer,
} from "crimsonbrowser";

const browser = await launchCrimson({
  os: "windows",
  headless: "virtual",
  proxy: "socks5://user:pass@proxy.example:1080",
  geoip: true,
  extensionPaths: ["/path/to/unpacked-extension"],
  humanize: true,
});

const pool = new ContextPool(browser, {
  maxConcurrent: 10,
  proxies: ["socks5://user:pass@exit-1.example:1080"],
  maxUses: 25,
  maxAgeSeconds: 600,
});
await pool.use(async (context) => {
  const page = await context.newPage();
  await page.goto("https://example.com");
  await page.click("#submit", { humanConfig: { settleMs: 65 } } as any);
});
console.log(pool.stats());
await pool.close();
await browser.close();

// Persistent profile in TypeScript:
const profiles = new ProfileManager("/data/profiles");
await profiles.getOrCreate("acct-01", { os: "windows" });

// Or launch via Puppeteer with full CRIMSON_CONFIG_n stealth + proxy auth:
const pptrBrowser = await launchPuppeteer({
  os: "windows",
  proxy: "http://user:pass@proxy.example:8080",
  geoip: true,
});
await pptrBrowser.close();
```

### Differences from Camoufox

| Camoufox | CrimsonBrowser |
|---|---|
| `firefox_user_prefs` | Raises `NotImplementedError`; use `args`, or `chromium_prefs` with a persistent context. |
| `ff_version` | Raises `NotImplementedError`; use `chrome_version`. |
| `fingerprint_preset=True` picks a bundled Firefox preset | Raises `ValueError`: no Chrome presets are bundled. A preset dict works. |
| `cpu` | As in Camoufox, except that a Linux identity has no `arm` CPU: fpgen records no Chrome on Linux ARM. |
| `showcursor` draws the pointer | `show_cursor` shows where clicks land, not where the pointer is: Chromium's DevTools click visualization. |
| `memorysaver` | Not ported: Camoufox removed it. |
| `main_world_eval` | Accepted, nothing to enable: Playwright evaluates in the main world on Chromium, and an isolated-world `evaluate` is not available. |
| `addons` take `.xpi`-style extracted Firefox addons; uBlock Origin is bundled | Unpacked Chrome extensions; uBlock Origin Lite, installed by `crimson fetch`. |
| `NewContext()` draws an identity per context | The same, on the browser's OS, screen, window and core count. `preset`, `ff_version` and `chrome_version` raise `NotImplementedError`: every context runs the browser's own build. |
| SOCKS5 proxy authentication | Supported (RFC 1929), for page traffic and WebRTC's UDP relay. A per-context `proxy` takes no SOCKS5 password. |
| Xvfb screen `1x1` | The identity's screen in device pixels (screen × `devicePixelRatio`): the browser's real window renders at that ratio. `CRIMSON_VIRTUAL_DISPLAY_SIZE` fixes the size instead, and the screen is then kept within it. |

## CLI

Both `crimson` and `crimsonbrowser` invoke the same CLI:

```
crimson doctor [--json]     verify binary, OS/arch, fonts, Xvfb, CDN env, and fpgen coherence
crimson proxy-check <target> grade a proxy URL or .txt list (JA4T OS, TLS/TCP RTT ratio, SOCKS5 UDP)
crimson license [status]    inspect local activation and details of any saved signed lease
crimson license activate    activate a license key or signed .lease file
crimson profiles ...        list, create, show, delete, export, or import persistent profiles
crimson manager             start the 127.0.0.1 Customer & Profile Manager Web UI + REST API
crimson widevine [--json]   discover or provision Google Widevine CDM
crimson fetch [version]     install the browser, fpgen model, GeoIP data, default addon
crimson sync                refresh the list of available releases
crimson set [specifier]     choose a channel or pin a build (--geoip for the GeoIP source)
crimson active | list | remove | version | path
crimson test [url]          open a browser with the Playwright inspector
crimson open [url]         open an interactive session with event pumping (or --standalone)
crimson record [url]       record Step A to Step B into crimson.recording.v1 JSON or --bundle-dir
crimson inspect <flow>     check a file or bundle offline and print counts (source version)
crimson replay <flow.json> replay a recorded workflow with Neuromotor v3 input and fallbacks
crimson codegen <flow>     generate a standalone Python or TypeScript crimsonbrowser script
crimson server              launch a Playwright server and print its endpoint
crimson gpu-setup | gpu-xorg-config [gpu]
```

A client that connects to `crimson server` gets Playwright's context defaults; pass `no_viewport=True` to `new_context()` there.

## Docker Deployment

See the root [`Dockerfile`](../Dockerfile) and [`docs/COMMERCIAL.md`](../docs/COMMERCIAL.md) for Linux VPS, Docker Compose, and Kubernetes StatefulSet deployments.

## Tests

```bash
python -m pytest python/tests -q
```

## License

MIT. Derived from the Camoufox Python launcher by daijro and the Camoufox contributors; see [LICENSE](LICENSE).
