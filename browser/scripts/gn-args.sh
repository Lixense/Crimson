#!/usr/bin/env bash
# The GN args for one target: browser/args.gn, then its OS's and its CPU's
# fragment from browser/args/. Every build of every target reads them here.
#
# Env:
#   CRIMSON_FAST_LINK=1            append `use_thin_lto = false` for faster
#                                  dev/custom links (official releases and
#                                  tests keep ThinLTO).
#   CRIMSON_LICENSE_PUBKEY=<64hex> enable compile-time Ed25519 network
#                                  licensing with the given 32-byte public key.
#
# Usage:  bash browser/scripts/gn-args.sh <linux|windows|macos> <x86_64|arm64|i686>
set -euo pipefail
ARGS="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cat "$ARGS/args.gn" "$ARGS/args/${1:?target}.gn" "$ARGS/args/${2:?arch}.gn"
if [ "${CRIMSON_FAST_LINK:-0}" = 1 ]; then
  # Official Linux x86_64 builds enable is_cfi = true, and compiler.gni asserts
  # assert(!is_cfi || use_thin_lto, "CFI requires ThinLTO").
  printf '\nuse_thin_lto = false\nis_cfi = false\n'
fi
if [ -n "${CRIMSON_LICENSE_PUBKEY:-}" ]; then
  if ! [[ "${CRIMSON_LICENSE_PUBKEY}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    printf 'error: CRIMSON_LICENSE_PUBKEY must be 64 hex chars (got %d chars)\n' \
      "${#CRIMSON_LICENSE_PUBKEY}" >&2
    exit 1
  fi
  printf '\ncrimson_enable_licensing = true\ncrimson_license_pubkey_hex = "%s"\n' \
    "${CRIMSON_LICENSE_PUBKEY}"
fi
