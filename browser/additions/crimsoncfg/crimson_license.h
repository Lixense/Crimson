// Copyright 2026 The Crimson Authors.
// Use of this source code is governed by a BSD-style license.
//
// CrimsonLicense — compile-time-gated Ed25519 network lease verification and
// AES-256-GCM config unsealing. When CRIMSON_ENABLE_LICENSING is 0 (default
// CI/developer builds), every entry point is a fast no-op.

#ifndef BASE_CRIMSON_LICENSE_H_
#define BASE_CRIMSON_LICENSE_H_

#include <cstdint>
#include <optional>
#include <string>

#include "base/base_export.h"

namespace base {

class BASE_EXPORT CrimsonLicense {
 public:
  // True only when built with crimson_enable_licensing = true.
  static bool IsLicensingEnabled();

  // Verifies compile-time split-key shard table integrity. Always true when
  // licensing is disabled.
  static bool VerifyIntegrity();

  // Verifies the Ed25519-signed lease from CRIMSON_LEASE / CRIMSON_LEASE_FILE,
  // enforces wall-clock + monotonic TimeTicks anti-rollback expiry, and
  // derives a non-zero runtime token mixed with `salt`. Returns std::nullopt
  // on any verification or integrity failure.
  static std::optional<uint64_t> VerifyAndDeriveToken(uint64_t salt);

  // Enforces a valid lease and integrity check at `site`. On failure when
  // licensing is enabled, writes a clear diagnostic to stderr and exits with
  // code 77.
  static void EnforceOrExit(uint64_t salt, const char* site);

  // Returns true when CRIMSON_CONFIG_SEALED_1 is present in the environment.
  static bool HasSealedConfig();

  // Decrypts CRIMSON_CONFIG_SEALED_1..N using the verified lease's sealed_key
  // and nonce (AES-256-GCM, SHA-256 derived key and per-chunk 12-byte IV).
  // Returns std::nullopt on missing lease, bad tag, or malformed chunks.
  static std::optional<std::string> UnsealConfigChunks();

  // Fast, throttled runtime re-check for hot paths (e.g. CrimsonConfig::Get).
  // Re-evaluates monotonic budget and hot-reloads CRIMSON_LEASE_FILE when
  // approaching expiry. Returns true if licensed (or licensing is disabled).
  static bool RecheckIfDue(uint64_t salt);
};

}  // namespace base

#endif  // BASE_CRIMSON_LICENSE_H_
