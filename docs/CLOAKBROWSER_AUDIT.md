# CloakBrowser vs. CrimsonBrowser Competitive Issue Audit

Audit of real-world stealth, persona, humanization, proxy/GeoIP, and launcher defects reported against `CloakHQ/CloakBrowser` (issues inspected via GitHub), compared directly against CrimsonBrowser (Chromium `158.0.8127.36`, patches `0001`–`0057`, Python & TypeScript launchers).

## Summary

| Category | Audited Issues | Already Immune | Fixed Now | Not Applicable |
|---|---|---|---|---|
| **C++ Stealth & OS Personas (Win/Linux/macOS)** | 11 | 8 | 1 (`0057`) | 2 |
| **Input Humanization & Behavioral ML** | 9 | 4 (+1 half, +1 enhanced) | 5 (`#660` edge entry, `#593`, `#521`, `#619`, `#661` layouts) | 0 |
| **Launcher, Proxy, GeoIP & OS Persona Coherence** | 9 | 4 (+1 base) | 5 (`#444` Linux/no-GPU arch, `#629`, `#591`, `#579`, `#559`) | 0 |

---

## 1. C++ Stealth, Fingerprinting & OS Personas

| CloakBrowser Issue | Symptom | Crimson Status | Evidence / Fix |
|---|---|---|---|
| **#659** | `LanguageDetector.availability()` returns `"unavailable"` in secure contexts (Playwright disables `OptimizationHints`; ephemeral contexts omit `LanguageDetectionModelService`) | **Fixed Now** | [`browser/patches/0057-language-detector-availability.patch`](../browser/patches/0057-language-detector-availability.patch) (`.cc`-only in `components/language_detection/content/browser/content_language_detection_driver.cc`): returns `kAfterDownload` (`"downloadable"`) instead of `kNotAvailable` (`"unavailable"`) when `language_detection_model_provider_` is null, preserving `kSupportedLanguages`, `Permissions-Policy`, and `"available"` when loaded. |
| **#614** | Fingerprint.com detects `ChromiumAutomation` in standalone launches | **Already Immune** *(hardened by `0057`)* | Covered by `0002` (`navigator.webdriver = false`), `0017` (`AutomationControlled` disabled + infobar suppressed), `0049` (`console.*` stealth), `0055` (0-frame `Runtime.enable` stack capture), `0056` (`Runtime.exceptionThrown` prototype-getter / `Proxy` & `Error.prepareStackTrace` stealth), and `0057` (`LanguageDetector.availability()`). |
| **#669** | `window.chrome.runtime` missing on `https://example.com` (`[true, false]`) | **N/A** | Stock Chrome 158 returns `[true, false]` unless an extension declares `externally_connectable` for that origin; synthesizing `chrome.runtime` breaks stock Chrome parity and triggers detectors. |
| **#674** | macOS arm64 Chromium 158 MV3 service worker crash + 120s main-thread hang (`license_runtime.cc`) | **Already Immune** | Crimson has zero C++ license/network blocking, never patches `embedded_worker_instance.cc`, and `0034` wraps `service_worker_version.cc` UA/UA-CH reads synchronously via `ScopedIdentity`. |
| **#536** | WebRTC leaks direct STUN UDP despite `disable_non_proxied_udp` | **Already Immune** | `0030-webrtc-ip-handling-switch.patch` enforces `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` (clearing per-URL overrides) and `0031-webrtc-proxied-exit.patch` routes SOCKS5 UDP through `UDP ASSOCIATE` and drops non-SOCKS5 UDP (`tests/native/test_webrtc_policy.py`, `test_webrtc_proxied.py`). |
| **#626** | Canvas `getImageData`, cropped reads, `toDataURL`, and `toBlob` disagree / swap R&B | **Already Immune** | Zero readback noise on host-OS launches (`ci/tribal-rules.yml`: `no-readback-noise`), `0037-canvas-cpu-unpremultiply.patch` fixes GPU/CPU first-read divergence (`tests/native/test_canvas_readback.py`), and cross-OS `0047-canvas-farbling.patch` farbles a copy (`CrimsonPerturbedCopy`) across all readback APIs without mutating backing pixels. |
| **#594** | Canvas 2D / WebGL noise flagged by BrowserScan / RealFP | **Already Immune** | Enforced by `ci/tribal-rules.yml` (`no-readback-noise`): no noise injected on host-OS canvas, WebGL `readPixels`, audio, or text metrics. |
| **#444** | Windows/Linux persona on ARM64 host leaks `navigator.userAgentData.architecture = "arm"` | **Already Immune** *(+ launcher gap fixed below)* | `0003-user-agent-client-hints.patch` overrides `architecture`, `bitness`, `platform`, `platform_version`, `model`, `wow64`, `mobile`, and `form_factors` in C++; `0048-cpu-arithmetic.patch` aligns Skia + Opus math. |
| **#538 / #541 / #524 / #480** | Linux/Docker Windows persona missing Windows fonts / metrics (`tampering: true`) | **Already Immune** | Per-OS bundled fonts + fontconfig (`browser/bundle/`), `0021-font-list-spoofing.patch`, `0022-system-ui-font.patch`, `0020` headless system colors, and `0018` Windows `ucrtbase` geometry math. |
| **#398** | macOS Apple Silicon `tampering: true` (Windows normalization bleeding onto macOS) | **Already Immune** | `0003` claims `"Google Chrome"` (`pro-build-claims-chrome`), `0022` keeps `LayoutThemeMac` untouched, and `0029`/`0038`/`0054` (`screen_mac_headless.mm`) isolate macOS paths. |
| **#575** | macOS arm64 renderer crash on Google Maps (CloakBrowser v154) | **N/A** | CloakBrowser v154-specific regression; Crimson targets Chromium `158.0.8127.36` and does not modify ANGLE/Metal shader pipelines. |

---

## 2. Humanization & Behavioral ML (Python & TypeScript)

| CloakBrowser Issue | Symptom | Crimson Status | Evidence / Fix |
|---|---|---|---|
| **#660** | 60 Hz single-sample `getCoalescedEvents().length === 1` + initial cursor jump inside viewport | **Fixed Now** *(coalescing already immune)* | `neuromotor.{py,ts}` already samples at ~125 Hz (6–17.2 ms jittered cadence so Chromium coalesces multiple points per 16.67 ms VSync). Fixed initial jump by adding `sample_edge_entry_position` / `sampleEdgeEntryPosition` + `edge_entry` / `edgeEntry` (default `true`) in `neuromotor.{py,ts}` and `humanize.{py,ts}` so a fresh page enters smoothly from a viewport edge rather than teleporting inside. |
| **#661** | Hardcoded US-QWERTY / Windows keycodes + `isTrusted = false` fallback | **Already Immune** *(enhanced)* | `_humanize_playwright.{py,ts}` never dispatches synthetic `new KeyboardEvent`; all typing goes through native Playwright `keyboard.down`/`up`/`insert_text` (`isTrusted === true`). Added `resolve_keyboard_layout` / `resolveKeyboardLayout` (`qwerty`, `qwertz`, `azerty`, auto-mapped from `de-*`/`fr-*` locales) to `neuromotor.{py,ts}` and `humanize.{py,ts}`. |
| **#593** | Click on `position: fixed` (or `position: absolute`) inside a scroll container times out as outside viewport | **Fixed Now** | Added byte-identical CSS containing-block repair `_CONTAINING_BLOCK_CLIP_JS` / `CONTAINING_BLOCK_CLIP_JS` in `_humanize_playwright.{py,ts}`, invoked only when `SCROLL_PLAN_JS` clips an element whose bounding box overlaps the viewport. |
| **#521** | `humanScrollIntoView` never scrolls horizontally on X-overflowing pages | **Fixed Now** | Added `_scroll_horizontal_if_needed` / `scrollHorizontalIfNeeded` in `_humanize_playwright.{py,ts}`: after vertical scrolling, checks `box.x` against `[0, vw]` and sends humanized horizontal `wheel(deltaX, 0)` ticks (up to 3 passes, bailing at scroll limits). |
| **#619** | Humanized `select_option()` / actions ignore `timeout=` when page stops answering | **Fixed Now** | Bounded `_Host.viewport()` / `host.viewport()` with the active action deadline (`asyncio.wait_for` / `viewport_size` fast-path / `Promise.race` with `clearTimeout`), and hooked `select_option` / `selectOption` (`locator`/`page`/`frame`) with strict monotonic deadline enforcement across scroll, hover, and selection. |
| **#580** | Headed Linux `select_option` picks wrong row when X pointer sits over popup | **Already Immune** | Crimson's `select_option` / `selectOption` hook scrolls and hovers humanized onto `<select>`, then delegates option selection to Playwright natively instead of walking an X11 OS popup with `ArrowDown`. |
| **#581** | 196-option dropdown arrow walk takes 5–27s and ignores `timeout=` | **Already Immune** | O(1) native selection after humanized arrival, strictly bounded by `timeout=`. |
| **#597** | `select_option` raises `StaleElement` when `onchange` triggers navigation | **Already Immune** | No post-selection DOM readback; returns Playwright's selected values directly. |
| **#601** | Multi-browser headed Linux on shared Xvfb steals focus and closes `<select>` | **Already Immune** | No OS `<select>` popup opened during selection, and `virtualDisplay` / `ci.browser.private_display()` isolates each headed browser on its own Xvfb display. |

---

## 3. Launcher, Proxy, GeoIP & OS Persona Coherence (Python & TypeScript)

| CloakBrowser Issue | Symptom | Crimson Status | Evidence / Fix |
|---|---|---|---|
| **#444** (+ `#480`, `#398`, `#524`) | Persona arch/font/GPU coherence gaps (ARM64 host leaking `arm` on Win/Linux persona) | **Fixed Now** *(base already immune)* | `clienthints.{py,ts}` derives `userAgentData.architecture` from target OS; `utils.{py,ts}` bundles per-OS fonts via `FONTCONFIG_FILE`. Hardened `coherence.{py,ts}` (`_check_architecture` / `_repair_architecture`) to also check `CPU_MANUFACTURERS[target_os]` when `webGl:renderer` is absent or software, catching and repairing `architecture: "arm"` on Linux (`Linux x86_64`) to `"x86"`. |
| **#629** | GeoIP falls back to loopback proxy address (`127.0.0.1`) after egress discovery failure | **Fixed Now** | Added `is_non_public_ip` / `reject_non_public_geoip` (`isNonPublicIp` / `rejectNonPublicGeoip`) in `utils.{py,ts}`, rejecting loopback, RFC 1918, ULA, link-local, unspecified, CGNAT, and IPv4-mapped non-public addresses with `InvalidIP` before GeoIP lookup or `webrtc:ipv4` injection (while preserving RFC 5737 TEST-NET addresses for offline tests). |
| **#591** | Unmapped GeoIP country (`EU`, `AP`, `A1`, `XK`, `None`) aborts browser creation | **Fixed Now** | `camoucore` already maps CLDR territories like `SC`, and `utils.{py,ts}` now catches `UnknownTerritory` / `InvalidLocale` on special/regional MaxMind codes, emits a `RuntimeWarning`, preserves explicit caller `locale` (or falls back to `en-US`), keeps proxy `webrtc:ipv4`/`ipv6` intact, and still raises loudly on `UnknownIPLocation` / `InvalidIP` / `NotInstalledGeoIPExtra`. |
| **#658** | `geoip=true` ignored when there is no proxy | **Already Immune** | `utils.{py,ts}`, `server.{py,ts}`, and `profiles.{py,ts}` resolve host public IP via `public_ip()` whenever `geoip=True` even without a proxy (pinned by regression tests). |
| **#579** | `context.request` / `page.request` bypass proxy when passed via `--proxy-server` | **Fixed Now** *(authenticated SOCKS5)* | HTTP/HTTPS proxies and unauthenticated SOCKS5 travel via Playwright's native `proxy` dict (so `context.request` is proxied). For authenticated SOCKS5 (`proxy:socks5Credentials`), added `attach_socks5_request_warning` / `attachSocks5RequestWarning` in `utils.{py,ts}` (`sync_api.{py,ts}`, `async_api.py`) emitting a one-time `LeakWarning` on first `context.request` / `page.request` call recommending in-page `fetch()`. |
| **#609** | `context.close(reason=...)` raises `TypeError` and leaves browser running | **Already Immune** | All `.close` wrappers in `utils.{py,ts}`, `profiles.{py,ts}`, and `pool.{py,ts}` forward `*args, **kwargs` / `...args` inside `try/finally` so `reason` reaches Playwright and locks/displays always clean up. |
| **#559** | Linux browser aborts (`SIGABRT`) when download opens GTK file chooser | **Fixed Now** *(persistent profiles)* | `CrimsonProfile.launch_kwargs()` / `launchOptions()` (`profiles.{py,ts}`) now default `chromium_prefs["download.prompt_for_download"] = False` on Linux unless explicitly overridden by the caller. |
| **#538** | Docker + persistent context reports `tampering: true` on Fingerprint Pro Playground | **Already Immune** | Zero readback noise, bundled per-OS fonts + `FONTCONFIG_FILE`, and coherent pinned identities in `ProfileManager` with `persistent_context=True`. |
| **#651** | `--headless=false` switches Chrome into headless mode | **Already Immune** | `switches.{py,ts}` classifies `--headless` in `CONFLICTING_SWITCHES` (`flag_name("--headless=false") == "--headless"`), rejecting or stripping it before Chrome sees it. |

---

## 4. Verification Artifacts

- **C++ Patch**: [`browser/patches/0057-language-detector-availability.patch`](../browser/patches/0057-language-detector-availability.patch) (`.cc`-only, zero header/`base/crimson_config.h` changes; documented in [`docs/PATCHES.md`](PATCHES.md))
- **Python Tests**: `python/tests/test_cloakbrowser_hardening.py`, `python/tests/test_humanize_complete.py`, `python/tests/test_neuromotor.py`, `python/tests/test_coherence.py`, `python/tests/test_profiles_and_sessions.py`, `ci/tests/test_autopatch.py`, `tests/native/test_tribal_rules.py`
- **TypeScript Tests**: `typescript/tests/cloakbrowser-hardening.test.ts`, `typescript/tests/humanize-complete.test.ts`, `typescript/tests/neuromotor.test.ts`, `typescript/tests/humanize-playwright.test.ts`, `typescript/tests/coherence.test.ts`, `typescript/tests/profiles-and-sessions.test.ts`
