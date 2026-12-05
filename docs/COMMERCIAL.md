# CrimsonBrowser — Commercial Deployment & Operations Guide

This guide covers everything needed to operate **CrimsonBrowser** in production across Python, TypeScript, .NET 8, Docker, Kubernetes, and GitHub Actions.

---

## 1. Packages & Dual Imports

| Ecosystem | Package | Import / Namespace | CLI |
|---|---|---|---|
| Python (`>= 3.11`) | `pip install "crimsonbrowser[geoip]"` | `import crimsonbrowser` or `import crimson` (identical, PEP 561 `py.typed`) | `crimson` / `crimsonbrowser` |
| TypeScript / Node (`>= 22.15`) | `npm install crimsonbrowser playwright-core` | `import { ... } from "crimsonbrowser"` | `npx crimson` / `npx crimsonbrowser` |
| .NET 8 (C#) | `dotnet add package CrimsonBrowser` | `using Crimson;` | — |

---

## 2. Auto Binary Download & Commercial CDN Setup

CrimsonBrowser automatically downloads and installs the matching platform binary (`lin.x86_64`, `lin.arm64`, `win.x86_64`, `win.i686`, `mac.arm64`, `mac.x86_64`) on first launch whenever `executable_path` is omitted and `auto_download` is not `False`.

### Commercial Environment Variables

| Variable | Purpose |
|---|---|
| `CRIMSON_LICENSE_KEY` | Commercial license token. Sent as `Authorization: Bearer <key>` on API/custom CDN origin requests and propagated into the browser environment. **Automatically stripped on cross-host redirects** so tokens never leak to presigned S3, Cloudflare R2, GCS, or Azure Blob storage URLs. |
| `CRIMSON_DOWNLOAD_URL` | Overrides the release API base URL or points directly to a commercial CDN `.zip` asset. |
| `CRIMSON_EXECUTABLE_PATH` | Optional explicit path to a pre-installed Crimson binary (skips download). |
| `CRIMSON_PROFILES_DIR` | Default root directory for persistent profiles in containerized deployments (e.g., `/data/profiles`). |

### Safety & Concurrency Guarantees

- **Cross-Process Download Lock:** `<install_root>/.crimson-download.lock` (recording PID with stale-lock recovery) ensures that 20+ workers booting simultaneously on a cold container wait cleanly on a single download instead of racing or corrupting files.
- **Integrity & Atomic Install:** Prefers standalone slim `crimson-*.zip` archives when published, verifies `.sha256` sidecar digests when available, unpacks into a staging directory on the same filesystem, and atomically moves into place.
- **OS Gatekeeper & MOTW Hygiene:** Automatically strips macOS `com.apple.quarantine` xattrs (`xattr -dr`) and Windows NTFS `:Zone.Identifier` alternate data streams on extracted `.exe`/`.dll` files.
- **Signing & Provenance:** Every macOS CI release bundle is ad-hoc signed (`rcodesign` / `codesign`), and every release archive ships with GitHub OIDC Build Provenance Attestations (`actions/attest-build-provenance`).

```bash
export CRIMSON_LICENSE_KEY="crm_live_..."
export CRIMSON_DOWNLOAD_URL="https://cdn.example.com/crimson/releases/latest"

# Pre-warm cache on image startup or provisioning:
crimson fetch
crimson doctor --json
```

---

## 3. Persistent Anti-Detect Profiles (`ProfileManager` / `CrimsonProfile`)

Ephemeral Playwright contexts (`browser.new_page()`) run off-the-record with a 10 GB storage quota cap, which detectors flag as `incognito: true`. For accounts, logins, and long-lived sessions, use `ProfileManager`:

- Persists `<profiles_dir>/<profile_id>/profile.json` (pinned coherent fingerprint options: `os`, `screen`, `window`, `locale`, pinned identity `config`, default `proxy`, tags, timestamps) alongside `user_data/` for Playwright `persistent_context=True`.
- Enforces an **exclusive cross-process lock** (`profile.lock` with PID + dead-process recovery), raising `ProfileLockedError` if another worker currently owns the profile.
- Automatically enables `geoip=True` when `proxy` is configured (unless explicitly disabled with `geoip=False`).
- Supports portable `.zip` snapshots (`export_archive` / `import_archive`) to migrate warm profiles across VPS or Kubernetes nodes without losing cookies, IndexedDB, or identity coherence.

### Python Example

```python
from crimsonbrowser import ProfileManager, ProfileLockedError
from crimsonbrowser.humanize import neuromotor_all

profiles = ProfileManager("/data/profiles")

profile = profiles.get_or_create(
    "acct-de-01",
    os="windows",
    proxy="socks5://user:pass@de-exit.example:1080",
    tags=["eu", "checkout"],
)

try:
    with profiles.launch(
        profile.profile_id,
        headless="virtual",
        humanize=neuromotor_all(),
    ) as context:
        page = context.new_page()
        page.goto("https://example.com")
except ProfileLockedError:
    print("Profile is currently active on another worker")

# Migrate profile to another node:
zip_path = profiles.export_archive("acct-de-01", "/tmp/acct-de-01.zip")
profiles.import_archive(zip_path, "acct-de-01-node2")
```

### TypeScript Example

```ts
import { ProfileManager, neuromotorAll } from "crimsonbrowser";

const profiles = new ProfileManager("/data/profiles");
await profiles.getOrCreate("acct-de-01", {
  os: "windows",
  proxy: "socks5://user:pass@de-exit.example:1080",
});

await profiles.launch(
  "acct-de-01",
  { headless: "virtual", humanize: neuromotorAll() },
  async (context) => {
    const page = await context.newPage();
    await page.goto("https://example.com");
  },
);
```

---

## 4. Concurrent Session Pooling (`ContextPool` / `AsyncContextPool` / `SessionManager`)

For high-concurrency scraping and multi-tenant workers, `ContextPool` / `AsyncContextPool` multiplexes isolated C++ identities (`Target.setBrowserContextIdentity`, patch `0034`) inside a single browser process — cutting memory overhead by ~10× compared to spawning a Chromium process per task.

### Capabilities

- **Bounded Concurrency:** `max_concurrent` (with acquire `timeout`) lets hundreds of coroutines share `N` active browser contexts without OOM.
- **Proxy Rotation & Per-Lease Overrides:** Pass `proxies=[...]` for round-robin / sticky-key proxy rotation, or override `proxy` per `acquire()` lease.
- **Automatic Recycling & Self-Healing:** Retires contexts after `max_leases_per_context` / `max_uses` or `max_age_seconds`, and transparently replaces crashed or closed contexts.
- **Observability:** Call `pool.stats()` for live `active`, `idle`, `waiting`, `total_leases`, `recycled`, `replaced_unhealthy`, and `max_concurrent` counters.

```python
import asyncio
from crimsonbrowser import AsyncCrimson, AsyncContextPool
from crimsonbrowser.humanize import neuromotor_all

async def scrape_batch(urls: list[str]) -> None:
    async with AsyncCrimson(
        os="windows",
        headless="virtual",
        humanize=neuromotor_all(),
    ) as browser:
        async with AsyncContextPool(
            browser,
            max_concurrent=12,
            proxies=[
                "socks5://user:pass@exit-1.example:1080",
                "socks5://user:pass@exit-2.example:1080",
                "socks5://user:pass@exit-3.example:1080",
            ],
            max_leases_per_context=30,
            max_age_seconds=900,
            timeout=60.0,
        ) as pool:
            async def worker(url: str) -> str:
                async with pool.acquire() as context:
                    page = await context.new_page()
                    await page.goto(url, wait_until="domcontentloaded")
                    return await page.title()

            titles = await asyncio.gather(*(worker(u) for u in urls))
            print(f"Scraped {len(titles)} pages; pool stats: {pool.stats()}")
```

For workloads combining multiple persistent profiles or multiple Chromium processes with bounded concurrency, use `SessionManager` / `AsyncSessionManager`.

---

## 5. ML-Resistant Neuromotor Humanization

CrimsonBrowser ships both `humanize=True` (`myuri()` defaults) and the ML-resistant **`neuromotor()` / `neuromotor_all()`** engine across Python and TypeScript:

- **Cursor Trajectories (`neuromotor()`):** Sigma-Lognormal velocity profiles, Fitts's Law duration scaling, asymmetric ballistic overshoot + corrective sub-movements, 8–12 Hz physiological tremor, realistic inter-event polling jitter (`dt` variance instead of constant 16.7 ms intervals), geometry-scaled 2D Gaussian landing (`dx` & `dy`), and settle micro-drift.
- **Keyboard (`neuromotor_keyboard()`):** Bigram/hold/flight timing, explicit `Shift` press/release sequences, natural key rollover, and optional realistic typos with `Backspace` correction.
- **Wheel (`neuromotor_scroll()`):** Momentum bursts with OS-matched notch deltas (100 px Windows / 120 px Linux / 40 px macOS).
- **Complete Playwright Coverage:** Automatically hooks `click`, `dblclick`, `fill` (click-to-focus + `Ctrl/Cmd+A` + `Backspace` + typing), `clear`, `set_checked`, `drag_to`, `drag_and_drop`, cross-origin iframe below-the-fold scrolling, and per-call `human_config={...}` overrides.

```python
from crimsonbrowser import Crimson
from crimsonbrowser.humanize import neuromotor_all

with Crimson(os="windows", headless="virtual", humanize=neuromotor_all(wpm=72)) as browser:
    page = browser.new_page()
    page.goto("https://example.com/login")
    page.locator("#email").fill("user@example.com")
    page.locator("#remember").set_checked(True)
    page.locator("#submit").click(human_config={"overshoot_prob": 0.2, "settle_ms": 65})
```

---

## 6. `crimson doctor` Diagnostics

Run `crimson doctor` (or `crimsonbrowser doctor`) on any workstation, VPS, or container to validate the full runtime stack before starting workers:

```bash
crimson doctor
crimson doctor --json
```

Checks performed:
1. Installed Crimson binary path, executability, and version metadata.
2. Host OS and CPU architecture compatibility.
3. Bundled cross-OS font and fontconfig presence.
4. Linux `DISPLAY` / `Xvfb` availability for `headless="virtual"`.
5. `CRIMSON_LICENSE_KEY` and `CRIMSON_DOWNLOAD_URL` configuration status (values redacted).
6. Live `fpgen` fingerprint draw and cross-surface coherence smoke test.

---

## 7. Production Docker & Kubernetes Deployment

The root [`Dockerfile`](../Dockerfile) builds an `ubuntu:24.04` image with Chromium/X11/Xvfb runtime libraries, Python 3.12 (`crimsonbrowser[geoip]`), Node 22 + pnpm (`crimsonbrowser`), a non-root `crimson` user (UID `10001`), `/data/profiles` + `/data/cache` volumes, `tini` zombie-process reaping, and a smart entrypoint that runs `crimson doctor` by default or `exec`s your worker command directly.

### Build & Run Locally

```bash
docker build -t crimsonbrowser:latest .

# Verify container health
docker run --rm --shm-size=2g crimsonbrowser:latest doctor --json

# Pre-fetch binary into persistent cache volume
docker run --rm --shm-size=2g \
  -e CRIMSON_LICENSE_KEY="$CRIMSON_LICENSE_KEY" \
  -e CRIMSON_DOWNLOAD_URL="$CRIMSON_DOWNLOAD_URL" \
  -v crimson_cache:/data/cache \
  crimsonbrowser:latest fetch

# Run a concurrent Python worker
docker run --rm --shm-size=2g \
  -e CRIMSON_LICENSE_KEY="$CRIMSON_LICENSE_KEY" \
  -e CRIMSON_DOWNLOAD_URL="$CRIMSON_DOWNLOAD_URL" \
  -v crimson_profiles:/data/profiles \
  -v crimson_cache:/data/cache \
  -v "$PWD/worker.py:/app/worker.py:ro" \
  crimsonbrowser:latest python /app/worker.py
```

### Kubernetes StatefulSet Pattern

Use a `StatefulSet` (or `Deployment` with `ReadWriteOnce` per pod) with an in-memory `/dev/shm` volume (`emptyDir.medium: Memory`, `sizeLimit: 2Gi`) and persistent volumes for `/data/profiles` and `/data/cache`:

```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: crimson-worker
spec:
  serviceName: crimson-worker
  replicas: 3
  selector:
    matchLabels:
      app: crimson-worker
  template:
    metadata:
      labels:
        app: crimson-worker
    spec:
      containers:
        - name: worker
          image: ghcr.io/your-org/crimsonbrowser:latest
          args: ["python", "/app/worker.py"]
          env:
            - name: CRIMSON_LICENSE_KEY
              valueFrom:
                secretKeyRef:
                  name: crimson-secrets
                  key: license-key
            - name: CRIMSON_DOWNLOAD_URL
              value: "https://cdn.example.com/crimson/releases/latest"
            - name: CRIMSON_PROFILES_DIR
              value: "/data/profiles"
          resources:
            requests:
              cpu: "2"
              memory: "4Gi"
            limits:
              cpu: "4"
              memory: "8Gi"
          livenessProbe:
            exec:
              command: ["crimson", "doctor", "--json"]
            initialDelaySeconds: 30
            periodSeconds: 120
          volumeMounts:
            - name: dshm
              mountPath: /dev/shm
            - name: profiles
              mountPath: /data/profiles
            - name: cache
              mountPath: /data/cache
      volumes:
        - name: dshm
          emptyDir:
            medium: Memory
            sizeLimit: 2Gi
  volumeClaimTemplates:
    - metadata:
        name: profiles
      spec:
        accessModes: ["ReadWriteOnce"]
        resources:
          requests:
            storage: 20Gi
    - metadata:
        name: cache
      spec:
        accessModes: ["ReadWriteOnce"]
        resources:
          requests:
            storage: 10Gi
```

---

## 8. Automated C++ Patching (`autopatch.py`) & 15–25 Min Warm CI Builds

### Patch Authoring CLI (`browser/scripts/autopatch.py`)

Never hand-edit `.patch` files. Use `autopatch.py` to manage the patch series against the pinned Chromium tag:

```bash
# List all patches in browser/patches/series with touched Chromium files
python3 browser/scripts/autopatch.py list

# Stage browser/.work/<version> from .pristine with prior patches applied cleanly
python3 browser/scripts/autopatch.py stage 0055-cdp-stack-capture-stealth.patch

# Edit Chromium C++ files inside browser/.work/<version>/...
# Prefer .cc-only changes (avoiding base/crimson_config.h) to preserve warm CI rebuild speed.

# Save pure-LF patch via mkpatch.py and register in patched-files.txt + series
python3 browser/scripts/autopatch.py save 0056-my-stealth-fix path/to/file.cc

# Run all patch guards (series-complete, series-applies, patch-apis, config-keys, branding)
python3 browser/scripts/autopatch.py check
```

### Two-Tier Fast CI Build Pipeline (`cache-chromium-source.yml` + `build-custom.yml`)

A cold Chromium cross-compile on hosted GitHub Actions runners takes several chained 6-hour stages. Crimson eliminates that bottleneck with two composable caches:

1. **Tier 1 — Pre-Synced Clean Source Snapshots (`.github/workflows/cache-chromium-source.yml`):**
   - Runs once per Chromium pin in `browser/upstream.sh`.
   - Syncs clean, unpatched open-source Chromium (`CRIMSON_SKIP_WIN_TOOLCHAIN=1`, `DEPOT_TOOLS_WIN_TOOLCHAIN=0`, zero proprietary Windows/macOS SDKs — verified by 4 independent guard layers) and publishes split `<= 1900 MiB` `.tar.zst.partNN` archives + `.SHA256SUMS` + `.meta.json` under GitHub Release `src-cache-<version>`.
   - Stage 1 restores the verified snapshot in minutes instead of repeating a ~35–40 minute `gclient sync`.

   ```bash
   gh workflow run cache-chromium-source.yml -f targets=linux-x86_64
   gh workflow run cache-chromium-source.yml -f targets=windows-x86_64
   gh workflow run cache-chromium-source.yml -f targets=macos-arm64
   ```

2. **Tier 2 — 30-Day Warm `out/` Incremental Rebuilds (`.github/workflows/build-custom.yml` + `.github/actions/build-stage/action.yml`):**
   - Finished `out-<target>-<arch>` (ThinLTO release) and `out-fast-<target>-<arch>` (`fast_link=true`, `use_thin_lto = false`) build caches are retained for **30 days** (`retention-days: 30` when `finished == 'true'`, `1` day for intermediate stages).
   - `ci/warm_cache.py` records a SHA-256 manifest (`out/.crimson-warm-manifest.json`) of every patched/added/branded file plus `gn_args_sha256` and Windows/macOS SDK hashes.
   - On Stage 1 of the next build, `warm_cache` restores the latest finished artifact, validates version/GN/toolchain hashes, and touches **only the files whose content changed** — so Ninja recompiles only modified `.cc` units and relinks in **~15–25 minutes** (`fast_link=true`) instead of hours!

   ```bash
   # Rapid dev rebuild (~15-25 min on warm cache, isolated out-fast-* cache):
   gh workflow run build-custom.yml -f target=linux -f arch=x86_64 -f fast_link=true

   # Production ThinLTO rebuild (warm out-* cache, signed + attested):
   gh workflow run build-custom.yml -f target=linux -f arch=x86_64
   gh workflow run build-custom.yml -f target=windows -f arch=x86_64
   gh workflow run build-custom.yml -f target=macos -f arch=arm64
   ```
