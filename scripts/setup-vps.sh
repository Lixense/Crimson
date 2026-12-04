#!/usr/bin/env bash
# Deploy Crimson (linux x86_64) + genuine Google Chrome Widevine CDM on a Linux VPS.
#
# Usage (on your Ubuntu/Debian Linux VPS):
#   bash scripts/setup-vps.sh [RUN_ID] [INSTALL_DIR]
#
# Defaults:
#   RUN_ID=47099740693
#   INSTALL_DIR="$HOME/crimson-browser"
set -euo pipefail

RUN_ID="${1:-47099740693}"
INSTALL_DIR="${2:-$HOME/crimson-browser}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "==> 1. Installing system dependencies (xvfb, unzip, curl, wget)"
sudo apt-get update -qq
sudo apt-get install -y -qq xvfb unzip curl wget ca-certificates libnss3 libatk1.0-0 \
  libatk-bridge2.0-0 libcups2 libdrm2 libxkbcommon0 libxcomposite1 libxdamage1 \
  libxfixes3 libxrandr2 libgbm1 libasound2t64 || \
sudo apt-get install -y -qq xvfb unzip curl wget ca-certificates libnss3 libatk1.0-0 \
  libatk-bridge2.0-0 libcups2 libdrm2 libxkbcommon0 libxcomposite1 libxdamage1 \
  libxfixes3 libxrandr2 libgbm1 libasound2

echo "==> 2. Downloading Crimson linux x86_64 build (run $RUN_ID)"
mkdir -p "$INSTALL_DIR/dl"
gh run download "$RUN_ID" -R Lixense/Crimson -n Crimson-linux-x86_64 -D "$INSTALL_DIR/dl" || \
  gh run download "$RUN_ID" -R Lixense/Crimson -n CamouwolfBuilds-linux-x86_64 -D "$INSTALL_DIR/dl"
ZIP_FILE="$(find "$INSTALL_DIR/dl" -maxdepth 2 -name '*.zip' | head -n 1)"
[ -n "$ZIP_FILE" ] || { echo "!! No zip found in $INSTALL_DIR/dl" >&2; exit 1; }

rm -rf "$INSTALL_DIR/app"
mkdir -p "$INSTALL_DIR/app"
unzip -q "$ZIP_FILE" -d "$INSTALL_DIR/app"
BIN_PATH="$(find "$INSTALL_DIR/app" -maxdepth 2 -type f \( -name 'crimson' -o -name 'camouwolf' \) | head -n 1)"
[ -n "$BIN_PATH" ] || { echo "!! crimson binary not found after unzip" >&2; exit 1; }
BIN_DIR="$(dirname "$BIN_PATH")"
chmod +x "$BIN_PATH"
echo "    Binary: $BIN_PATH"
cat "$BIN_DIR/version.json"

echo "==> 3. Installing genuine Google Chrome and copying WidevineCdm"
if [ ! -d /opt/google/chrome/WidevineCdm ]; then
  TMP_DEB="$(mktemp --suffix=.deb)"
  curl -fsSL -o "$TMP_DEB" https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb
  sudo apt-get install -y -qq "$TMP_DEB"
  rm -f "$TMP_DEB"
fi
cp -a /opt/google/chrome/WidevineCdm "$BIN_DIR/WidevineCdm"
echo "    Copied WidevineCdm -> $BIN_DIR/WidevineCdm"
ls -la "$BIN_DIR/WidevineCdm"

echo "==> 4. Installing Crimson Python launcher"
python3 -m pip install -q --upgrade pip
python3 -m pip install -q -e "$REPO_ROOT/python[geoip]"

echo "==> 5. Running local Chrome v158 + Widevine + Voices verification"
python3 - "$BIN_PATH" <<'PY'
import json, sys
from camouwolf.sync_api import Camouwolf
from camouwolf.humanize import neuromotor_all

binary = sys.argv[1]
with Camouwolf(
    executable_path=binary,
    os="windows",
    headless="virtual",
    humanize=neuromotor_all(),
) as browser:
    page = browser.new_page()
    page.goto("https://example.com", wait_until="domcontentloaded")
    info = page.evaluate("""async () => {
        const brands = navigator.userAgentData ? navigator.userAgentData.brands : [];
        const high = navigator.userAgentData
            ? await navigator.userAgentData.getHighEntropyValues(["platform", "platformVersion", "fullVersionList"])
            : null;
        let widevine = false;
        try {
            await navigator.requestMediaKeySystemAccess("com.widevine.alpha", [{
                initDataTypes: ["cenc"],
                videoCapabilities: [{ contentType: 'video/mp4; codecs="avc1.42E01E"' }],
            }]);
            widevine = true;
        } catch (e) {
            widevine = String(e);
        }
        const voices = speechSynthesis.getVoices().map(v => ({name: v.name, local: v.localService}));
        return {
            userAgent: navigator.userAgent,
            webdriver: navigator.webdriver,
            brands,
            high,
            widevine,
            googleVoices: voices.filter(v => v.name.includes("Google")).length,
            totalVoices: voices.length,
        };
    }""")
    print(json.dumps(info, indent=2))
PY

echo "==> Done! Launch Crimson with:"
echo "    executable_path='$BIN_PATH'"
