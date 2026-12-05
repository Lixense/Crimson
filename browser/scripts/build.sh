#!/usr/bin/env bash
# Full Crimson browser build: depot_tools, sync to the pinned tag, apply the patch
# series, configure, compile.
#
# Usage:  bash browser/scripts/build.sh [workdir]
#   workdir defaults to $CRIMSON_BUILD_DIR or ./.crimson-build
#
# Needs ~100 GB free and, cold, several hours. Warm rebuilds after a patch edit
# are ~10-20 min (see scripts/build-crimson-incremental.sh).
#
# Env:
#   CHROMIUM_VERSION  override the pin in browser/upstream.sh
#   CRIMSON_BUILD_DIR   where the checkout lives
#   CRIMSON_TARGET  linux (default), windows or macos; always built on a
#                     Linux host (docs/CROSS-COMPILING.md). windows needs
#                     CRIMSON_WIN_TOOLCHAIN_ZIP, the <hash>.zip that
#                     browser/scripts/pack-win-toolchain.sh writes; macos needs
#                     CRIMSON_MAC_SDK_DIR, an Xcode.app-shaped directory holding
#                     Contents/version.plist and the MacOSX.sdk
#                     (browser/scripts/pack-mac-sdk.sh).
#   CRIMSON_ARCH    x86_64 (default), arm64 or i686 (windows only)
#   CRIMSON_OUT     the out/ directory name (default Crimson)
#   CRIMSON_BUILD_SECONDS  stop the compile after this long and exit 0 with
#                     out/<dir>/.crimson-unfinished in place: a hosted CI job
#                     has a time limit, so a release build is a chain of jobs,
#                     each resuming the previous one's out/ directory.
#   TMPDIR            point at real disk; a tmpfs /tmp WILL fill and fail the link
#
# Resource caps — for building on a box that is doing something else:
#   CRIMSON_NINJA_JOBS  cap ninja parallelism (default: all cores)
#   CRIMSON_NICE=1      run the compile under `nice -n 19` + `ionice -c3`
#   CRIMSON_START_FREE_GB refuse to start with less free than this (default 130)
#   CRIMSON_MIN_FREE_GB abort if free space on the work volume drops below this
#                     (default 40). A Chromium link that runs the disk to zero
#                     takes the whole machine's other tenants down with it, so
#                     this is checked continuously, not just at startup.
#
# Network:
#   CRIMSON_INSTALL_DEPS=1  run Chromium's install-build-deps.sh (uses sudo)
#   CRIMSON_RATE_LIMIT_MB  cap the whole sync's download speed, in MB/s.
#                     gclient, git, cipd and gsutil have no limit of their own;
#                     this routes them through browser/scripts/ratecap-proxy.py.
#
# Stages:
#   CRIMSON_STAGES  space-separated subset of "sync patch build" (default:
#                     all three). "sync" alone prepares a checkout while the
#                     patch series is still being worked on.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=/dev/null
source "$REPO/browser/upstream.sh"

WORK="${1:-${CRIMSON_BUILD_DIR:-$REPO/.crimson-build}}"
VER="${CHROMIUM_VERSION:-$version}"
OUT="${CRIMSON_OUT:-Crimson}"
TARGET="${CRIMSON_TARGET:-linux}"
ARCH="${CRIMSON_ARCH:-x86_64}"
case "$TARGET" in
  linux) GCLIENT_OS="" ;;
  windows) GCLIENT_OS="win" ;;
  macos) GCLIENT_OS="mac" ;;
  *) echo "!! CRIMSON_TARGET must be linux, windows or macos, not $TARGET" >&2; exit 2 ;;
esac
# GCLIENT_CPU is Chromium's name for the CPU; empty for the host's own.
case "$ARCH" in
  x86_64) GCLIENT_CPU="" ;;
  arm64) GCLIENT_CPU="arm64" ;;
  i686) GCLIENT_CPU="x86" ;;
  *) echo "!! CRIMSON_ARCH must be x86_64, arm64 or i686, not $ARCH" >&2; exit 2 ;;
esac
export TMPDIR="${TMPDIR:-$WORK/tmp}"
mkdir -p "$WORK" "$TMPDIR"

# ------------------------------------------------------------- resource caps
NPROC="$(nproc)"
JOBS="${CRIMSON_NINJA_JOBS:-$NPROC}"
MIN_FREE_GB="${CRIMSON_MIN_FREE_GB:-40}"
START_FREE_GB="${CRIMSON_START_FREE_GB:-130}"

# nice/ionice are applied to the COMPILE only, not to the sync. `gclient sync`
# is network-bound and already polite; niceing it just makes the slowest phase
# slower without freeing anything a co-tenant wants.
NICE=()
if [ "${CRIMSON_NICE:-0}" = 1 ]; then
  NICE=(nice -n 19)
  command -v ionice >/dev/null && NICE+=(ionice -c3)
fi

free_gb() { df -BG --output=avail "$WORK" | tail -1 | tr -dc '0-9'; }

STAGES=" ${CRIMSON_STAGES:-sync patch build} "
stage() { case "$STAGES" in *" $1 "*) return 0 ;; esac; return 1; }

# The startup check. Cold, a Chromium checkout plus an official build lands
# around 100-120 GB, so refuse before syncing rather than discovering it three
# hours in. For non-sync stages (patch or build on an already-synced/restored
# tree, which may also hold an extracted warm out/), only MIN_FREE_GB is needed.
AVAIL="$(free_gb)"
if stage sync; then
  NEED_FREE_GB="$START_FREE_GB"
else
  NEED_FREE_GB="$MIN_FREE_GB"
fi
if [ "$AVAIL" -lt "$NEED_FREE_GB" ]; then
  echo "!! only ${AVAIL}G free on $(df --output=target "$WORK" | tail -1) (need >= ${NEED_FREE_GB}G for stages:${STAGES})." >&2
  echo "   A cold Chromium checkout + official build needs ~120G." >&2
  echo "   Point CRIMSON_BUILD_DIR at a bigger volume." >&2
  exit 1
fi

echo "==> Crimson $release | Chromium $VER | $TARGET $ARCH | out/$OUT | $WORK"
echo "    ${JOBS}/${NPROC} jobs${NICE:+ | niced}| ${AVAIL}G free | abort below ${MIN_FREE_GB}G"

# ----------------------------------------------------------- disk watchdog
# Runs for the life of the build. ninja will happily fill a disk and then fail
# with a link error that says nothing about space; on a shared box it takes the
# other tenants down first. This kills the build while there is still room to
# clean up, and says why.
watchdog() {
  while :; do
    sleep 60
    local now; now="$(free_gb)"
    if [ "$now" -lt "$MIN_FREE_GB" ]; then
      echo "!! DISK WATCHDOG: ${now}G free (< ${MIN_FREE_GB}G) — killing the build." >&2
      pkill -P $$ -f 'ninja|autoninja|clang' 2>/dev/null
      kill -TERM $$ 2>/dev/null
      return
    fi
  done
}
watchdog &
WATCHDOG_PID=$!
trap 'kill "$WATCHDOG_PID" 2>/dev/null || true' EXIT

# ----------------------------------------------------------------- rate limit
if [ -n "${CRIMSON_RATE_LIMIT_MB:-}" ] && stage sync; then
  PORT_FILE="$TMPDIR/ratecap-port.$$"
  rm -f "$PORT_FILE"
  python3 "$REPO/browser/scripts/ratecap-proxy.py" \
    --mb-per-s "$CRIMSON_RATE_LIMIT_MB" --port-file "$PORT_FILE" &
  RATECAP_PID=$!
  trap 'kill "$WATCHDOG_PID" "$RATECAP_PID" 2>/dev/null || true' EXIT
  for _ in $(seq 50); do [ -s "$PORT_FILE" ] && break; sleep 0.1; done
  [ -s "$PORT_FILE" ] || { echo "!! the rate-limit proxy did not start" >&2; exit 1; }
  export https_proxy="http://127.0.0.1:$(cat "$PORT_FILE")"
  export http_proxy="$https_proxy" HTTPS_PROXY="$https_proxy" HTTP_PROXY="$https_proxy"
  export no_proxy="localhost,127.0.0.1" NO_PROXY="localhost,127.0.0.1"
  echo "    downloads capped at ${CRIMSON_RATE_LIMIT_MB} MB/s"
fi

# ---------------------------------------------------------------- depot_tools
if [ ! -d "$WORK/depot_tools" ]; then
  git clone --depth 1 \
    https://chromium.googlesource.com/chromium/tools/depot_tools.git \
    "$WORK/depot_tools"
fi
export PATH="$WORK/depot_tools:$PATH"

# depot_tools vendors its own Python and CIPD binaries, and several of its
# wrappers — `gn` among them — refuse to run until that has happened, with:
#
#   python3_bin_reldir.txt not found. need to initialize depot_tools by
#   running gclient, update_depot_tools or ensure_bootstrap.
#
# DEPOT_TOOLS_UPDATE=0 suppresses exactly the step that creates it, so setting
# the pin before the first bootstrap gets you a sync that works (gclient falls
# back to system python) followed by a `gn gen` that dies — after the sync, the
# dep install, and the patches, which is a maximally annoying place to fail.
#
# Bootstrap explicitly, then pin. The pin is worth keeping: an auto-updating
# toolchain means two builds of the same Chromium tag can use different
# depot_tools, which is the opposite of what a reproducible build wants.
if [ ! -f "$WORK/depot_tools/python3_bin_reldir.txt" ]; then
  echo "--> bootstrapping depot_tools (one-time)"
  ( cd "$WORK/depot_tools" && ./ensure_bootstrap )
fi
export DEPOT_TOOLS_UPDATE=0

# ------------------------------------------------------------- fetch and sync
if [ ! -d "$WORK/chromium/src" ]; then
  mkdir -p "$WORK/chromium"
  ( cd "$WORK/chromium" && fetch --nohooks --no-history chromium )
fi
cd "$WORK/chromium/src"

if stage sync; then

# `git checkout -f` before syncing: it also discards a previous run's applied
# patches, which is what makes a rebuild reproducible rather than cumulative.
git fetch --depth 1 origin "refs/tags/$VER:refs/tags/$VER"
git checkout -f "tags/$VER"
rm -f .crimson-patched

# A cross build needs the target's DEPS (its toolchain hooks, the deps gated on
# checkout_win/checkout_mac/checkout_arm64, such as the arm64 Linux sysroot) on
# top of the Linux host's own.
sed -i '/^target_os *=/d; /^target_cpu *=/d' ../.gclient
[ -z "$GCLIENT_OS" ] || echo "target_os = ['$GCLIENT_OS']" >> ../.gclient
[ -z "$GCLIENT_CPU" ] || echo "target_cpu = ['$GCLIENT_CPU']" >> ../.gclient

# The sync's win_toolchain hook unpacks the Visual Studio zip named for this
# tag's TOOLCHAIN_HASH; GYP_MSVS_HASH_<that> maps it to the zip packed here.
# CRIMSON_SKIP_WIN_TOOLCHAIN=1 is used only when packing a clean public source
# snapshot so no Microsoft Visual Studio / Windows SDK files are ever unpacked.
if [ "$TARGET" = windows ]; then
  if [ "${CRIMSON_SKIP_WIN_TOOLCHAIN:-0}" = 1 ]; then
    export DEPOT_TOOLS_WIN_TOOLCHAIN=0
  else
    ZIP="${CRIMSON_WIN_TOOLCHAIN_ZIP:?windows needs CRIMSON_WIN_TOOLCHAIN_ZIP}"
    [ -f "$ZIP" ] || { echo "!! no toolchain zip at $ZIP" >&2; exit 1; }
    PIN="$(sed -nE "s/^TOOLCHAIN_HASH = '(.*)'/\1/p" build/vs_toolchain.py)"
    export DEPOT_TOOLS_WIN_TOOLCHAIN=1
    export DEPOT_TOOLS_WIN_TOOLCHAIN_BASE_URL="$(cd "$(dirname "$ZIP")" && pwd)"
    export "GYP_MSVS_HASH_$PIN=$(basename "$ZIP" .zip)"
  fi
fi

# `-j` capped deliberately. gclient defaults to one job per core, and Chromium's
# DEPS has ~350 entries — on a many-core box that means hundreds of concurrent
# git fetches against chromium.googlesource.com. That gets the host rate-limited:
# a first cold sync died on `HTTP 429` at third_party/neon_2_sse after ~40
# minutes and 43 GB, having logged 19 backoff retries first. A lower parallelism
# is both faster (no backoff tail) and kinder to a shared host's network budget.
#
# The retry loop exists because a 429 is TRANSIENT and a sync failure otherwise
# throws away the whole run. gclient sync is incremental — already-fetched repos
# are kept — so each attempt resumes rather than restarting, and the backoff
# halves parallelism each time to climb back under whatever limit was tripped.
SYNC_JOBS="${CRIMSON_SYNC_JOBS:-16}"
SYNC_OK=0
for attempt in 1 2 3 4; do
  echo "--> gclient sync (attempt $attempt, -j $SYNC_JOBS)"
  if gclient sync -D --no-history --with_branch_heads --reset -j "$SYNC_JOBS"; then
    SYNC_OK=1
    break
  fi
  if [ "$attempt" -lt 4 ]; then
    SYNC_JOBS=$(( SYNC_JOBS / 2 )); [ "$SYNC_JOBS" -lt 1 ] && SYNC_JOBS=1
    BACKOFF=$(( attempt * 120 ))
    echo "!! sync failed — retrying in ${BACKOFF}s at -j ${SYNC_JOBS}" >&2
    echo "   (a 429 from googlesource is the usual cause and clears on its own)" >&2
    sleep "$BACKOFF"
  fi
done
if [ "$SYNC_OK" != 1 ]; then
  echo "!! gclient sync failed after 4 attempts — not a transient throttle." >&2
  exit 1
fi

# Installs system packages with sudo, so it is opt-in: a build box that serves
# other work should not have its packages changed by a browser build.
if [ "${CRIMSON_INSTALL_DEPS:-0}" = 1 ]; then
  ./build/install-build-deps.sh --no-prompt
fi
fi  # sync

# ------------------------------------------------------------------- patch it
stage patch && bash "$REPO/browser/scripts/apply-patches.sh" "$WORK/chromium/src" --force

# ------------------------------------------------------------ configure, build
stage build || { echo "==> stages done:$STAGES"; exit 0; }

# The hermetic Xcode layout Chromium reads on a non-mac host. GN picks the SDK
# directory name from the Xcode version (mac_sdk.gni), so both names it can
# ask for point at the one SDK.
if [ "$TARGET" = macos ]; then
  XCODE="build/mac_files/xcode_binaries"
  [ -f "${CRIMSON_MAC_SDK_DIR:?macos needs CRIMSON_MAC_SDK_DIR}/Contents/version.plist" ] \
    || { echo "!! $CRIMSON_MAC_SDK_DIR has no Contents/version.plist" >&2; exit 1; }
  rm -rf "$XCODE" && mkdir -p "$(dirname "$XCODE")" && ln -s "$CRIMSON_MAC_SDK_DIR" "$XCODE"
  touch -h -r "$CRIMSON_MAC_SDK_DIR/Contents/version.plist" "$XCODE"
  SDKS="$XCODE/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs"
  for v in $(sed -nE 's/^ *mac_sdk_official(_universal)?_version = "(.*)"/\2/p' build/config/mac/mac_sdk.gni); do
    if [ ! -e "$SDKS/MacOSX$v.sdk" ]; then
      ln -s MacOSX.sdk "$SDKS/MacOSX$v.sdk"
      touch -h -r "$CRIMSON_MAC_SDK_DIR/Contents/version.plist" "$SDKS/MacOSX$v.sdk"
    fi
  done
fi

# Skip `gn gen` when out/$OUT already has a matching build.ninja + args.gn so
# warm restores and stage resumes never rewrite args.gn/build.ninja with newer
# mtimes and invalidate unchanged targets. Edited BUILD.gn files are still
# picked up automatically by ninja's built-in `gn --regeneration` rule.
ARGS_STAMP="out/$OUT/.crimson-args-sha"
GN_ARGS="$(bash "$REPO/browser/scripts/gn-args.sh" "$TARGET" "$ARCH")"
STAMP_INPUT="$GN_ARGS"$'\n'"$(pwd)"
if [ "$TARGET" = windows ] && [ -f build/win_toolchain.json ]; then
  STAMP_INPUT+=$'\n'"$(cat build/win_toolchain.json)"
fi
if [ "$TARGET" = macos ] && [ -f "$CRIMSON_MAC_SDK_DIR/Contents/version.plist" ]; then
  STAMP_INPUT+=$'\n'"$(cat "$CRIMSON_MAC_SDK_DIR/Contents/version.plist")"
fi
NEW_SHA="$(printf '%s' "$STAMP_INPUT" | sha256sum | cut -d' ' -f1)"
if [ ! -f "out/$OUT/build.ninja" ] || [ ! -f "out/$OUT/args.gn" ] \
   || [ ! -f "$ARGS_STAMP" ] || [ "$(cat "$ARGS_STAMP")" != "$NEW_SHA" ]; then
  gn gen "out/$OUT" --args="$GN_ARGS"
  printf '%s\n' "$NEW_SHA" > "$ARGS_STAMP"
else
  echo "==> GN args unchanged — reusing out/$OUT/build.ninja"
fi

# On Linux the crash handler is its own executable; on Windows and macOS
# `chrome` already contains or bundles it.
NINJA_TARGETS=(chrome)
[ "$TARGET" = linux ] && NINJA_TARGETS+=(chrome_crashpad_handler)

# `ninja -j`, not `autoninja`. autoninja recomputes its own job count from the
# machine (and from reclient/goma when configured), which silently overrides the
# cap — the whole point of CRIMSON_NINJA_JOBS on a shared box.
#
# With CRIMSON_BUILD_SECONDS, SIGINT at the deadline: ninja stops starting
# steps, lets the running ones finish or removes their partial outputs, and
# saves its log, so the next job resumes exactly where this one stopped.
UNFINISHED="out/$OUT/.crimson-unfinished"
touch "$UNFINISHED"
LIMIT=()
[ -n "${CRIMSON_BUILD_SECONDS:-}" ] && LIMIT=(timeout --signal=INT --kill-after=600 "$CRIMSON_BUILD_SECONDS")
set +e
"${LIMIT[@]}" "${NICE[@]}" ninja -C "out/$OUT" -j "$JOBS" "${NINJA_TARGETS[@]}"
code=$?
set -e
if [ "$code" = 124 ] && [ ${#LIMIT[@]} -gt 0 ]; then
  echo "==> stopped at the ${CRIMSON_BUILD_SECONDS}s limit; the next stage resumes out/$OUT"
  exit 0
fi
[ "$code" = 0 ] || exit "$code"
rm -f "$UNFINISHED"

# A cross-compiled binary cannot be run here; ci.run_install and the stages
# after it run it on its own OS.
[ "$TARGET" = linux ] && [ "$ARCH" = x86_64 ] || { echo "==> built out/$OUT ($TARGET $ARCH)"; exit 0; }

BIN="$WORK/chromium/src/out/$OUT/chrome"
echo "==> built: $BIN"
"$BIN" --version

# A build that reports its own version but cannot start under CRIMSON_CONFIG is
# worse than one that fails to link, because it looks fine. Smoke it.
# --no-sandbox as Playwright launches it: a host that restricts unprivileged
# user namespaces otherwise aborts before the config is read.
echo "==> config smoke test"
if [ -n "${CRIMSON_LICENSE_PUBKEY:-}" ]; then
  # Licensed build (patch 0058): an unlicensed launch must be rejected by
  # chrome_main_delegate rather than silently running without a lease.
  set +e
  smoke_err="$(CRIMSON_CONFIG_1='{"navigator.platform":"Win32"}' \
    "$BIN" --headless=new --disable-gpu --no-sandbox --dump-dom about:blank 2>&1 >/dev/null)"
  smoke_rc=$?
  set -e
  if [ "$smoke_rc" -ne 0 ] && printf '%s' "$smoke_err" | grep -q '\[crimson-license\] fatal'; then
    echo "    ok (unlicensed launch rejected by patch 0058)"
  else
    echo "    FAILED: licensed build did not reject unlicensed launch (rc=$smoke_rc)" >&2
    printf '%s\n' "$smoke_err" >&2
    exit 1
  fi
else
  CRIMSON_CONFIG_1='{"navigator.platform":"Win32"}' \
    "$BIN" --headless=new --disable-gpu --no-sandbox --dump-dom about:blank >/dev/null \
    && echo "    ok" \
    || { echo "    FAILED to start with CRIMSON_CONFIG set" >&2; exit 1; }
fi
