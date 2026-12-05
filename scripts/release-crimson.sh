#!/usr/bin/env bash
# Build, package and release the Crimson browser.
#
# Usage:
#   bash scripts/release-crimson.sh [--target linux|macos|windows]
#                                 [--arch x86_64|arm64|i686]
#                                 [--skip-build] [--no-release]
#
# Env:
#   CRIMSON_BUILD_DIR       checkout location (default .crimson-build)
#   CRIMSON_OUT             the out/ directory name (default Crimson)
#   CRIMSON_RELEASE_TAG     pin the tag (default v<version>-<YYYYMMDD>)
#   CRIMSON_REQUIRE_MAC_SIGN=1  fail if macOS ad-hoc signing tool is missing
#   GITHUB_TOKEN            needed unless --no-release
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/browser/upstream.sh"

TARGET=linux
ARCH=x86_64
SKIP_BUILD=0
NO_RELEASE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)     TARGET="$2"; shift 2 ;;
    --arch)       ARCH="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --no-release) NO_RELEASE=1; shift ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

BUILD_DIR="${CRIMSON_BUILD_DIR:-$ROOT/.crimson-build}"
SRC="$BUILD_DIR/chromium/src"
OUT="$SRC/out/${CRIMSON_OUT:-Crimson}"
DIST="$ROOT/browser/dist"
PREFIX="crimson-${version}-${release}"

# One tag for every platform in a release. Deriving it per-invocation from the
# local date splits a multi-platform release across two tags when the builds
# land on either side of midnight — pin it once, here.
TAG="${CRIMSON_RELEASE_TAG:-v${version}-$(date +%Y%m%d)}"

# BIN is what the build writes; the archive names follow the launchers'
# OS_ARCH_MATRIX (ci/targets.py archive_name).
case "$TARGET" in
  linux)   OS_SHORT=lin; BIN="$OUT/chrome" ;;
  macos)   OS_SHORT=mac; BIN="$OUT/Crimson.app/Contents/MacOS/Crimson" ;;
  windows) OS_SHORT=win; BIN="$OUT/chrome.exe" ;;
  *) echo "unknown target: $TARGET" >&2; exit 2 ;;
esac
case "$ARCH" in
  x86_64|arm64|i686) ;;
  *) echo "unknown arch: $ARCH" >&2; exit 2 ;;
esac
ARCHIVE="${PREFIX}-${OS_SHORT}.${ARCH}.zip"

echo "==> Crimson $release on Chromium $version | target=$TARGET $ARCH | tag=$TAG"

# ------------------------------------------------------------------ 1. build
if [ "$SKIP_BUILD" = 0 ]; then
  CRIMSON_TARGET="$TARGET" CRIMSON_ARCH="$ARCH" bash "$ROOT/browser/scripts/build.sh" "$BUILD_DIR"
else
  echo "--> --skip-build: reusing $OUT"
fi
MAC_APP_NAME="Crimson"
if [ "$TARGET" = macos ] && [ -f "$OUT/Crimson.app/Contents/MacOS/Crimson" ]; then
  # 0023-product-name.patch brands the macOS app bundle as Crimson.app.
  MAC_APP_NAME="Crimson"
  BIN="$OUT/Crimson.app/Contents/MacOS/Crimson"
fi
[ -f "$BIN" ] || { echo "!! no binary at $BIN" >&2; exit 1; }
[ ! -e "$OUT/.crimson-unfinished" ] || { echo "!! $OUT is an unfinished build" >&2; exit 1; }

# ---------------------------------------------------------------- 2. package
echo "--> packaging"
# Stage on REAL DISK, next to the output, not in $TMPDIR.
#
# A bare `mktemp -d` lands in /tmp, and /tmp is a tmpfs on plenty of desktops —
# 31 GB here, and usually most of the way full. The payload is a ~530 MB binary
# plus the font bundle (~2 GB unpacked), which overruns it and
# fails mid-copy with "Disk quota exceeded" on a random font file. That reads as
# a corrupt font cache rather than as a full ramdisk. browser/scripts/build.sh
# already warns about exactly this trap for the link step; packaging has it too.
mkdir -p "$DIST"
STAGE="$(mktemp -d -p "$DIST" .stage-XXXXXXXX)"
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/$PREFIX"
mkdir -p "$PKG"

# The runtime payload. The executable is renamed `crimson` so a `ps` listing
# on a scraping box does not advertise a bare `chrome` alongside a pile of
# automation; the launchers look for that name (pkgman.py LAUNCH_FILE).
# RES is where the launchers look for the files the package adds.
case "$TARGET" in
  linux|windows)
    RES="$PKG"
    EXE=crimson; [ "$TARGET" = windows ] && EXE=crimson.exe
    cp "$BIN" "$PKG/$EXE"
    # Windows: chrome.exe loads chrome.dll and chrome_elf.dll from its own
    # directory, and its manifest names the <version>.manifest beside it.
    for f in chrome_crashpad_handler chrome_100_percent.pak chrome_200_percent.pak \
             resources.pak icudtl.dat v8_context_snapshot.bin snapshot_blob.bin \
             libEGL.so libGLESv2.so libvulkan.so.1 libvk_swiftshader.so \
             vk_swiftshader_icd.json "$version.manifest" \
             chrome.dll chrome_elf.dll chrome_wer.dll libEGL.dll libGLESv2.dll \
             vk_swiftshader.dll vulkan-1.dll d3dcompiler_47.dll dxcompiler.dll dxil.dll; do
      [ -e "$OUT/$f" ] && cp -a "$OUT/$f" "$PKG/" || true
    done
    [ -d "$OUT/locales" ] && cp -a "$OUT/locales" "$PKG/"
    ;;
  macos)
    # The bundle as built, with its executable renamed in Info.plist too: the
    # framework, helpers and resources are found relative to the bundle.
    cp -a "$OUT/${MAC_APP_NAME}.app" "$PKG/Crimson.app"
    mv "$PKG/Crimson.app/Contents/MacOS/${MAC_APP_NAME}" "$PKG/Crimson.app/Contents/MacOS/crimson"
    python3 - "$PKG/Crimson.app/Contents/Info.plist" <<'PY'
import plistlib, sys
path = sys.argv[1]
with open(path, "rb") as fh:
    info = plistlib.load(fh)
info["CFBundleExecutable"] = "crimson"
with open(path, "wb") as fh:
    plistlib.dump(info, fh)
PY
    RES="$PKG/Crimson.app/Contents/Resources"
    ;;
esac

# The launcher reads version.json to decide which milestone the identity should
# claim and to enforce the CONSTRAINTS range. A bundle without it launches with
# the launcher's pinned fallback, which is right only by luck. `product` is
# "chromium" unless an overlay that emulates Chrome set it in upstream.sh; the
# launcher claims Chrome's network voices only for "chrome".
cat > "$RES/version.json" <<JSON
{
  "version": "${version}",
  "release": "${release}",
  "milestone": ${milestone},
  "target": "${TARGET}",
  "arch": "${ARCH}",
  "product": "${product:-chromium}"
}
JSON

# Desktop launcher, Linux only. The zip cannot ship a system .desktop entry —
# Exec/Icon can't be known until someone unzips it — so ship the template plus
# the hicolor icons and let install-desktop.sh resolve the paths in place.
# Without this the bundle still has the right window icon (that is compiled into
# the .pak) but nothing in the dock or the app grid.
if [ "$TARGET" = linux ]; then
  cp -a "$ROOT/browser/settings/linux-desktop" "$PKG/linux-desktop"
  chmod +x "$PKG/linux-desktop/install-desktop.sh"
fi

# Ad-hoc sign a finalized macOS .app bundle deeply so Apple Silicon does not
# SIGKILL the binary with "Code Signature Invalid". Must run AFTER all edits to
# Info.plist, Contents/MacOS/, and Contents/Resources/ (so CodeResources seals
# the exact bundle contents) and BEFORE zipping.
sign_macos_bundle() {
  local app="$1"
  if [ "$(uname -s)" = Darwin ] && command -v codesign >/dev/null 2>&1; then
    echo "--> ad-hoc signing $app (codesign)"
    codesign --force --deep --sign - "$app"
  elif command -v rcodesign >/dev/null 2>&1; then
    echo "--> ad-hoc signing $app (rcodesign)"
    rcodesign sign "$app"
  elif [ "${CRIMSON_REQUIRE_MAC_SIGN:-0}" = 1 ]; then
    echo "!! CRIMSON_REQUIRE_MAC_SIGN=1 but neither codesign nor rcodesign is on PATH" >&2
    exit 1
  else
    echo "--> warning: rcodesign/codesign not found; leaving $app unsigned" >&2
  fi
}

# -------------------------------------------------------- 2b. slim Crimson zip
# Clean native binary (~200 MB compressed) with Crimson branding only and NO
# 2.1 GB cross-OS font packs. Placed under browser/dist/crimson/ so CI gates
# that expect $DIST/$ARCHIVE stay untouched while builds also ship a clean,
# standalone Crimson binary for Linux, Windows, and macOS.
CRIMSON_DIST="$DIST/crimson"
mkdir -p "$CRIMSON_DIST"
CRIMSON_PREFIX="crimson-${version}-${release}"
CRIMSON_ARCHIVE="${CRIMSON_PREFIX}-${OS_SHORT}.${ARCH}.zip"
SLIM_STAGE="$STAGE/.slim"
mkdir -p "$SLIM_STAGE"
CRIMSON_PKG="$SLIM_STAGE/$CRIMSON_PREFIX"
cp -a "$PKG" "$CRIMSON_PKG"
case "$TARGET" in
  linux)
    rm -rf "$CRIMSON_PKG/linux-desktop"
    ;;
  windows)
    ;;
  macos)
    python3 - "$CRIMSON_PKG/Crimson.app/Contents/Info.plist" <<'PY'
import plistlib, sys
path = sys.argv[1]
with open(path, "rb") as fh:
    info = plistlib.load(fh)
info["CFBundleExecutable"] = "crimson"
info["CFBundleName"] = "Crimson"
info["CFBundleDisplayName"] = "Crimson"
with open(path, "wb") as fh:
    plistlib.dump(info, fh)
PY
    sign_macos_bundle "$CRIMSON_PKG/Crimson.app"
    ;;
esac
( cd "$SLIM_STAGE" && zip -qry "$CRIMSON_DIST/$CRIMSON_ARCHIVE" "$CRIMSON_PREFIX" )
( cd "$CRIMSON_DIST" && sha256sum "$CRIMSON_ARCHIVE" > "$CRIMSON_ARCHIVE.sha256" )
echo "--> $CRIMSON_DIST/$CRIMSON_ARCHIVE ($(du -h "$CRIMSON_DIST/$CRIMSON_ARCHIVE" | cut -f1))"

# Font bundle + fontconfig. Required: the launcher claims fonts on the
# understanding that this exact bundle ships beside the binary, so a package
# without it would claim fonts it cannot render.
if ! python3 "$ROOT/browser/scripts/fetch-fonts.py" --check; then
  echo "!! browser/bundle/fonts/ is not the pinned font bundle."
  echo "   Fetch it with: python3 browser/scripts/fetch-fonts.py --extract"
  exit 1
fi
cp -a "$ROOT/browser/bundle/fonts" "$RES/fonts"
cp -a "$ROOT/browser/bundle/fontconfig" "$RES/fontconfig"

# Sign the full macOS bundle AFTER fonts/fontconfig land in Contents/Resources/
# so _CodeSignature/CodeResources covers the complete bundle.
if [ "$TARGET" = macos ]; then
  sign_macos_bundle "$PKG/Crimson.app"
fi

# -y keeps symlinks as symlinks: a macOS framework is built from them, and
# following them would store the framework twice and break its layout.
( cd "$STAGE" && zip -qry "$DIST/$ARCHIVE" "$PREFIX" )
( cd "$DIST" && sha256sum "$ARCHIVE" > "$ARCHIVE.sha256" )
echo "--> $DIST/$ARCHIVE ($(du -h "$DIST/$ARCHIVE" | cut -f1))"

# ----------------------------------------------------------------- 3. release
if [ "$NO_RELEASE" = 1 ]; then
  echo "==> --no-release: stopping before publish"
  exit 0
fi

command -v gh >/dev/null || { echo "!! gh CLI not found" >&2; exit 1; }
if ! gh release view "$TAG" >/dev/null 2>&1; then
  gh release create "$TAG" \
    --title "Crimson $version-$release" \
    --notes "Crimson $release on Chromium $version." \
    --draft=false
fi
gh release upload "$TAG" "$DIST/$ARCHIVE" "$DIST/$ARCHIVE.sha256" --clobber
echo "==> released $TAG"
