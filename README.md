<p align="center">
  <img src="browser/assets/CrimsonBanner.png" alt="Lixense — Crimson" width="640">
</p>

<h1 align="center">Crimson</h1>

<h4 align="center">Engine-level anti-detect Chromium v158 with full Google Chrome identity, Widevine CDM plumbing, and ML-resistant neuromotor humanization.</h4>

---

## Highlights

- **Full Google Chrome v158 Identity:** Emits the exact 3-brand `Google Chrome` + `Chromium` + GREASE list in `Sec-CH-UA`, `Sec-CH-UA-Full-Version-List`, and `navigator.userAgentData`, sets `product=chrome` so Google network speech voices are enabled, compiles Chrome proprietary codecs (`H.264`, `AAC`, `HEVC`), and enables Widevine CDM (`com.widevine.alpha`) plumbing.
- **C++ Engine-Level Spoofing (No JS Injection):** Every fingerprint surface — Navigator, Client Hints, Screen/Window/DPR, Locale/Intl, Timezone, WebGL/WebGPU real-device profiles, Canvas farbling, Skia/Opus CPU arithmetic, UCRT math, AudioContext, Fonts & `system-ui`, Speech Synthesis, MediaDevices, Keyboard Layout, WebRTC SOCKS5 UDP relay, Closed Shadow Roots, and Trusted Events — is answered directly in C++.
- **ML-Resistant Neuromotor Humanization:** Includes a Sigma-Lognormal cursor trajectory engine (`neuromotor()`) with Fitts's Law duration scaling, asymmetric ballistic overshoot + corrective strokes, 8–12 Hz physiological hand tremor, variable ~125 Hz polling cadence, and truncated 2D Gaussian target landing.
- **Linux VPS Ready:** Cross-compiles on GitHub Actions (`linux x86_64`, `windows x86_64`, `macos arm64/x86_64`) and runs headed on Linux servers via `headless="virtual"` / `"virtual-gpu"` while spoofing Windows, macOS, or Linux personas.

---

## Quick Start (Python)

```python
from camouwolf.sync_api import Camouwolf
from camouwolf.humanize import neuromotor

with Camouwolf(
    os="windows",
    headless="virtual",
    geoip=True,
    humanize={"mouse": neuromotor()},
) as browser:
    page = browser.new_page()
    page.goto("https://example.com")
```

## Building on GitHub Actions

Trigger **Build Custom Binary** (`.github/workflows/build-custom.yml`) from the Actions tab or via CLI:

```bash
gh workflow run build-custom.yml -f target=linux -f arch=x86_64
```

## License

See [`LICENSE.md`](LICENSE.md).
