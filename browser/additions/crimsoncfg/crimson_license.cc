// Copyright 2026 The Crimson Authors.
// Use of this source code is governed by a BSD-style license.

#include "base/crimson_license.h"

#ifndef CRIMSON_ENABLE_LICENSING
#define CRIMSON_ENABLE_LICENSING 0
#endif

#if CRIMSON_ENABLE_LICENSING

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "base/base64url.h"
#include "base/environment.h"
#include "base/files/file_path.h"
#include "base/json/json_reader.h"
#include "base/no_destructor.h"
#include "base/strings/strcat.h"
#include "base/strings/string_number_conversions.h"
#include "base/synchronization/lock.h"
#include "base/time/time.h"
#include "base/values.h"
#include "build/build_config.h"
#include "third_party/boringssl/src/include/openssl/aead.h"
#include "third_party/boringssl/src/include/openssl/curve25519.h"
#include "third_party/boringssl/src/include/openssl/mem.h"
#include "third_party/boringssl/src/include/openssl/sha.h"

#if BUILDFLAG(IS_WIN)
#include <stdlib.h>
#else
#include <unistd.h>
#endif

#ifndef CRIMSON_LICENSE_PUBKEY_HEX
#error "CRIMSON_ENABLE_LICENSING=1 requires CRIMSON_LICENSE_PUBKEY_HEX"
#endif

namespace base {

namespace {

constexpr int kExitCodeLicenseError = 77;
constexpr size_t kMaxLeaseBytes = 65536u;
constexpr int64_t kMaxClockSkewSec = 300;
constexpr int64_t kRecheckIntervalSec = 30;
constexpr int64_t kHotReloadWindowSec = 60;
constexpr size_t kAesGcmNonceLen = 12u;
constexpr size_t kAesGcmTagLen = 16u;

// Four per-shard compile-time XOR masks so the 32-byte Ed25519 public key
// never appears contiguously or in plaintext in .rodata.
constexpr std::array<std::array<uint8_t, 8>, 4> kShardMasks = {{
    {0x5A, 0xC3, 0x19, 0xE7, 0x42, 0x8D, 0xF1, 0x06},
    {0xB4, 0x2F, 0x78, 0x91, 0xD6, 0x3A, 0x0E, 0x65},
    {0x31, 0xA8, 0x6C, 0x04, 0xE9, 0x57, 0xC2, 0xBD},
    {0x8F, 0x14, 0xDA, 0x53, 0x27, 0xBE, 0x49, 0x70},
}};

consteval int HexNibbleConsteval(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return 10 + (c - 'a');
  }
  if (c >= 'A' && c <= 'F') {
    return 10 + (c - 'A');
  }
  return -1;
}

consteval bool ValidatePubkeyHex(std::string_view hex) {
  if (hex.size() != 64u) {
    return false;
  }
  for (char c : hex) {
    if (HexNibbleConsteval(c) < 0) {
      return false;
    }
  }
  return true;
}

static_assert(
    ValidatePubkeyHex(CRIMSON_LICENSE_PUBKEY_HEX),
    "CRIMSON_LICENSE_PUBKEY_HEX must be exactly 64 hex characters (32 bytes)");

template <size_t ShardIndex>
consteval std::array<uint8_t, 8> BuildMaskedShard(std::string_view hex) {
  std::array<uint8_t, 8> shard{};
  for (size_t i = 0; i < 8u; ++i) {
    const size_t byte_idx = i * 4u + ShardIndex;
    const int hi = HexNibbleConsteval(hex[byte_idx * 2u]);
    const int lo = HexNibbleConsteval(hex[byte_idx * 2u + 1u]);
    const uint8_t raw = static_cast<uint8_t>((hi << 4) | lo);
    shard[i] = static_cast<uint8_t>(raw ^ kShardMasks[ShardIndex][i]);
  }
  return shard;
}

// Separate interleaved 8-byte masked shards — never contiguous in .rodata.
constexpr std::array<uint8_t, 8> kPubkeyShard0 =
    BuildMaskedShard<0>(CRIMSON_LICENSE_PUBKEY_HEX);
constexpr std::array<uint8_t, 8> kPubkeyShard1 =
    BuildMaskedShard<1>(CRIMSON_LICENSE_PUBKEY_HEX);
constexpr std::array<uint8_t, 8> kPubkeyShard2 =
    BuildMaskedShard<2>(CRIMSON_LICENSE_PUBKEY_HEX);
constexpr std::array<uint8_t, 8> kPubkeyShard3 =
    BuildMaskedShard<3>(CRIMSON_LICENSE_PUBKEY_HEX);

constexpr uint64_t FnvMixByte(uint64_t hash, uint8_t b) {
  hash ^= static_cast<uint64_t>(b);
  hash *= 1099511628211ULL;
  return hash;
}

consteval uint64_t ComputeExpectedShardDigest() {
  uint64_t h = 14695981039346656037ULL ^ 0x4352494D534F4E56ULL;
  const std::array<const std::array<uint8_t, 8>*, 4> shards = {
      &kPubkeyShard0, &kPubkeyShard1, &kPubkeyShard2, &kPubkeyShard3};
  for (size_t s = 0; s < 4u; ++s) {
    for (size_t i = 0; i < 8u; ++i) {
      h = FnvMixByte(h, kShardMasks[s][i]);
      h = FnvMixByte(h, (*shards[s])[i]);
    }
  }
  return h;
}

constexpr uint64_t kExpectedShardDigest = ComputeExpectedShardDigest();

void ReconstructPubkey(std::array<uint8_t, 32>& out) {
  const std::array<const std::array<uint8_t, 8>*, 4> shards = {
      &kPubkeyShard0, &kPubkeyShard1, &kPubkeyShard2, &kPubkeyShard3};
  for (size_t s = 0; s < 4u; ++s) {
    for (size_t i = 0; i < 8u; ++i) {
      const volatile uint8_t masked = (*shards[s])[i];
      const volatile uint8_t mask = kShardMasks[s][i];
      out[i * 4u + s] = static_cast<uint8_t>(masked ^ mask);
    }
  }
}

bool IsLowerHex64(std::string_view s) {
  if (s.size() != 64u) {
    return false;
  }
  for (char c : s) {
    const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    if (!ok) {
      return false;
    }
  }
  return true;
}

std::string_view TrimAsciiWhitespace(std::string_view input) {
  auto is_ws = [](char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
  };
  while (!input.empty() && is_ws(input.front())) {
    input.remove_prefix(1u);
  }
  while (!input.empty() && is_ws(input.back())) {
    input.remove_suffix(1u);
  }
  return input;
}

std::optional<int64_t> ExtractInt64Field(const DictValue& dict,
                                         std::string_view key) {
  if (std::optional<int> iv = dict.FindInt(key)) {
    return static_cast<int64_t>(*iv);
  }
  if (std::optional<double> dv = dict.FindDouble(key)) {
    if (!std::isfinite(*dv)) {
      return std::nullopt;
    }
    constexpr double kMaxExactInt = 9007199254740991.0;
    if (*dv < -kMaxExactInt || *dv > kMaxExactInt || std::trunc(*dv) != *dv) {
      return std::nullopt;
    }
    return static_cast<int64_t>(*dv);
  }
  return std::nullopt;
}

int64_t NowUnixSeconds() {
  return (Time::Now() - Time::UnixEpoch()).InSeconds();
}

std::array<uint8_t, SHA256_DIGEST_LENGTH> ComputeSha256(
    std::string_view data) {
  std::array<uint8_t, SHA256_DIGEST_LENGTH> digest{};
  SHA256(reinterpret_cast<const uint8_t*>(data.data()), data.size(),
         digest.data());
  return digest;
}

// Bounded local-file read that avoids base::ScopedBlockingCall assertions on
// the browser UI thread and works before ThreadPool initialization.
bool ReadLeaseFileBounded(const std::string& path_utf8,
                          std::string* out,
                          bool* access_denied) {
  *access_denied = false;
  out->clear();
  const FilePath path = FilePath::FromUTF8Unsafe(path_utf8);
  if (path.empty()) {
    return false;
  }
#if BUILDFLAG(IS_WIN)
  FILE* fp = _wfopen(path.value().c_str(), L"rb");
#else
  FILE* fp = std::fopen(path.value().c_str(), "rb");
#endif
  if (!fp) {
    *access_denied = (errno == EACCES || errno == EPERM);
    return false;
  }
  std::string buf;
  std::array<char, 4096> chunk{};
  while (buf.size() < kMaxLeaseBytes) {
    const size_t want =
        std::min(chunk.size(), kMaxLeaseBytes - buf.size());
    const size_t got = std::fread(chunk.data(), 1u, want, fp);
    if (got == 0u) {
      break;
    }
    buf.append(chunk.data(), got);
  }
  const bool hit_eof = std::feof(fp) != 0;
  std::fclose(fp);
  if (!hit_eof && buf.size() >= kMaxLeaseBytes) {
    return false;
  }
  *out = std::move(buf);
  return true;
}

struct ParsedLease {
  int64_t iat = 0;
  int64_t exp = 0;
  int64_t grace = 0;
  int64_t seats = 0;
  std::string sub;
  std::string tier;
  std::string nonce;
  std::string sealed_key;
  std::string raw_trimmed;
};

bool VerifyLeaseString(std::string_view raw,
                       ParsedLease* out,
                       std::string* err) {
  const std::string_view trimmed = TrimAsciiWhitespace(raw);
  if (trimmed.empty() || trimmed.size() > kMaxLeaseBytes) {
    *err = "lease is empty or exceeds size limit";
    return false;
  }
  const size_t dot = trimmed.find('.');
  if (dot == std::string_view::npos || dot == 0u ||
      dot + 1u >= trimmed.size() ||
      trimmed.find('.', dot + 1u) != std::string_view::npos) {
    *err = "lease format invalid (expected <payload_b64url>.<sig_b64url>)";
    return false;
  }

  const std::string_view payload_b64 = trimmed.substr(0u, dot);
  const std::string_view sig_b64 = trimmed.substr(dot + 1u);

  std::optional<std::vector<uint8_t>> payload_bytes =
      Base64UrlDecode(payload_b64, Base64UrlDecodePolicy::IGNORE_PADDING);
  if (!payload_bytes.has_value() || payload_bytes->empty()) {
    *err = "lease payload base64url decode failed";
    return false;
  }
  std::optional<std::vector<uint8_t>> sig_bytes =
      Base64UrlDecode(sig_b64, Base64UrlDecodePolicy::IGNORE_PADDING);
  if (!sig_bytes.has_value() || sig_bytes->size() != ED25519_SIGNATURE_LEN) {
    *err = StrCat({"lease signature must decode to 64 bytes (got ",
                   sig_bytes.has_value() ? NumberToString(sig_bytes->size())
                                         : std::string("invalid_b64"),
                   ")"});
    return false;
  }

  std::array<uint8_t, 32> pubkey{};
  ReconstructPubkey(pubkey);
  const int sig_ok =
      ED25519_verify(payload_bytes->data(), payload_bytes->size(),
                     sig_bytes->data(), pubkey.data());
  OPENSSL_cleanse(pubkey.data(), pubkey.size());
  if (sig_ok != 1) {
    *err = "Ed25519 signature verification failed";
    return false;
  }

  const std::string_view payload_json(
      reinterpret_cast<const char*>(payload_bytes->data()),
      payload_bytes->size());
  std::optional<Value> parsed = JSONReader::Read(payload_json, JSON_PARSE_RFC);
  if (!parsed.has_value() || !parsed->is_dict()) {
    *err = "lease payload is not a JSON object";
    return false;
  }
  const DictValue& dict = parsed->GetDict();

  const std::optional<int64_t> version = ExtractInt64Field(dict, "v");
  if (!version.has_value() || *version != 1) {
    *err = "unsupported lease version (expected v=1)";
    return false;
  }

  const std::string* sub = dict.FindString("sub");
  const std::string* tier = dict.FindString("tier");
  const std::string* nonce = dict.FindString("nonce");
  const std::string* sealed_key = dict.FindString("sealed_key");
  if (!sub || sub->empty() || !tier || tier->empty()) {
    *err = "lease missing required sub/tier fields";
    return false;
  }
  if (!nonce || !IsLowerHex64(*nonce)) {
    *err = "lease nonce must be 64 lowercase hex characters";
    return false;
  }
  if (!sealed_key || !IsLowerHex64(*sealed_key)) {
    *err = "lease sealed_key must be 64 lowercase hex characters";
    return false;
  }
  if (const Value* machine_val = dict.Find("machine")) {
    if (!machine_val->is_string()) {
      *err = "lease machine field must be a string when present";
      return false;
    }
  }

  const std::optional<int64_t> iat = ExtractInt64Field(dict, "iat");
  const std::optional<int64_t> exp = ExtractInt64Field(dict, "exp");
  const std::optional<int64_t> grace = ExtractInt64Field(dict, "grace");
  const std::optional<int64_t> seats = ExtractInt64Field(dict, "seats");
  if (!iat.has_value() || !exp.has_value() || !grace.has_value() ||
      !seats.has_value() || *iat <= 0 || *exp <= *iat || *grace < 0 ||
      *seats < 1) {
    *err = "lease timing or seats fields are invalid";
    return false;
  }

  const int64_t now_sec = NowUnixSeconds();
  if (*iat > now_sec + kMaxClockSkewSec) {
    *err = "system clock precedes lease issuance (possible clock rollback)";
    return false;
  }
  if (now_sec > *exp + *grace) {
    *err = "lease has expired";
    return false;
  }

  out->iat = *iat;
  out->exp = *exp;
  out->grace = *grace;
  out->seats = *seats;
  out->sub = *sub;
  out->tier = *tier;
  out->nonce = *nonce;
  out->sealed_key = *sealed_key;
  out->raw_trimmed = std::string(trimmed);
  return true;
}

struct LicenseState {
  Lock lock;
  bool initialized = false;
  bool valid = false;
  bool has_lease_file = false;
  int64_t iat = 0;
  int64_t exp = 0;
  int64_t grace = 0;
  int64_t remaining_budget_sec = 0;
  TimeTicks anchor_ticks;
  std::string nonce;
  std::string sealed_key;
  std::string last_error;
};

LicenseState& State() {
  static NoDestructor<LicenseState> state;
  return *state;
}

std::atomic<int64_t>& LastRecheckTickSec() {
  static std::atomic<int64_t> tick{-1};
  return tick;
}

std::atomic<bool>& LastValidFlag() {
  static std::atomic<bool> valid{false};
  return valid;
}

void ApplyLeaseLocked(LicenseState& st, const ParsedLease& lease) {
  const int64_t now_sec = NowUnixSeconds();
  const int64_t wall_remaining = (lease.exp + lease.grace) - now_sec;
  const int64_t max_span = (lease.exp - lease.iat) + lease.grace;
  st.iat = lease.iat;
  st.exp = lease.exp;
  st.grace = lease.grace;
  st.remaining_budget_sec = std::max<int64_t>(0, std::min(wall_remaining, max_span));
  st.anchor_ticks = TimeTicks::Now();
  st.nonce = lease.nonce;
  st.sealed_key = lease.sealed_key;
  st.valid = true;
  st.initialized = true;
  st.last_error.clear();
}

bool CheckBudgetLocked(const LicenseState& st) {
  if (!st.initialized || !st.valid) {
    return false;
  }
  const int64_t now_sec = NowUnixSeconds();
  const int64_t elapsed_sec = (TimeTicks::Now() - st.anchor_ticks).InSeconds();
  if (elapsed_sec < 0 || elapsed_sec > st.remaining_budget_sec) {
    return false;
  }
  if (now_sec > st.exp + st.grace) {
    return false;
  }
  return true;
}

bool RefreshLocked(LicenseState& st, bool force_reload) {
  if (!CrimsonLicense::VerifyIntegrity()) {
    st.valid = false;
    st.last_error = "license key-table integrity check failed";
    return false;
  }

  std::unique_ptr<Environment> env = Environment::Create();
  const std::optional<std::string> env_lease = env->GetVar("CRIMSON_LEASE");
  const std::optional<std::string> lease_file_path =
      env->GetVar("CRIMSON_LEASE_FILE");
  st.has_lease_file = lease_file_path.has_value() && !lease_file_path->empty();

  const bool budget_ok = CheckBudgetLocked(st);
  const int64_t now_sec = NowUnixSeconds();
  const bool near_expiry =
      !budget_ok || (st.exp - now_sec <= kHotReloadWindowSec) ||
      ((TimeTicks::Now() - st.anchor_ticks).InSeconds() + kHotReloadWindowSec >=
       st.remaining_budget_sec);

  if (!st.initialized || !st.valid || force_reload || near_expiry) {
    std::optional<ParsedLease> best;
    bool best_from_file = false;
    bool file_access_denied = false;
    std::string last_err;

    if (st.has_lease_file) {
      std::string file_contents;
      if (ReadLeaseFileBounded(*lease_file_path, &file_contents,
                               &file_access_denied)) {
        ParsedLease candidate;
        std::string err;
        if (VerifyLeaseString(file_contents, &candidate, &err)) {
          best = std::move(candidate);
          best_from_file = true;
        } else {
          last_err = StrCat({"CRIMSON_LEASE_FILE: ", err});
        }
      } else if (!file_access_denied) {
        last_err = "CRIMSON_LEASE_FILE could not be read";
      }
    }

    if (env_lease.has_value() && !env_lease->empty()) {
      ParsedLease candidate;
      std::string err;
      if (VerifyLeaseString(*env_lease, &candidate, &err)) {
        if (!best.has_value() || candidate.exp > best->exp) {
          best = std::move(candidate);
          best_from_file = false;
        }
      } else if (last_err.empty()) {
        last_err = StrCat({"CRIMSON_LEASE: ", err});
      }
    }

    if (best.has_value()) {
      // Never downgrade an already verified lease to an older expiration.
      if (!st.initialized || !st.valid || best->exp >= st.exp) {
        if (!st.initialized || !st.valid || best->exp > st.exp ||
            best->nonce != st.nonce) {
          ApplyLeaseLocked(st, *best);
        }
        // Propagate fresh file-backed lease into CRIMSON_LEASE so newly
        // spawned sandboxed child processes inherit it without disk access.
        if (best_from_file &&
            (!env_lease.has_value() || *env_lease != best->raw_trimmed)) {
          env->SetVar("CRIMSON_LEASE", best->raw_trimmed);
        }
      }
    } else if (st.initialized && st.valid && file_access_denied) {
      // Sandboxed child process cannot open CRIMSON_LEASE_FILE after rotation;
      // browser process enforces CRIMSON_LEASE_FILE expiry for the tree.
      return true;
    } else if (!budget_ok) {
      st.valid = false;
      st.last_error = last_err.empty()
                          ? "no valid CRIMSON_LEASE or CRIMSON_LEASE_FILE found"
                          : last_err;
      return false;
    }
  }

  if (!CheckBudgetLocked(st)) {
    st.valid = false;
    st.last_error = "lease expired (monotonic or wall-clock budget exhausted)";
    return false;
  }
  return true;
}

}  // namespace

// static
bool CrimsonLicense::IsLicensingEnabled() {
  return true;
}

// static
bool CrimsonLicense::VerifyIntegrity() {
  uint64_t h = 14695981039346656037ULL ^ 0x4352494D534F4E56ULL;
  const std::array<const std::array<uint8_t, 8>*, 4> shards = {
      &kPubkeyShard0, &kPubkeyShard1, &kPubkeyShard2, &kPubkeyShard3};
  for (size_t s = 0; s < 4u; ++s) {
    for (size_t i = 0; i < 8u; ++i) {
      const volatile uint8_t m = kShardMasks[s][i];
      const volatile uint8_t b = (*shards[s])[i];
      h = FnvMixByte(h, m);
      h = FnvMixByte(h, b);
    }
  }
  if (h != kExpectedShardDigest) {
    return false;
  }
  std::array<uint8_t, 32> pubkey{};
  ReconstructPubkey(pubkey);
  uint8_t nonzero = 0u;
  for (uint8_t byte : pubkey) {
    nonzero |= byte;
  }
  OPENSSL_cleanse(pubkey.data(), pubkey.size());
  return nonzero != 0u;
}

// static
std::optional<uint64_t> CrimsonLicense::VerifyAndDeriveToken(uint64_t salt) {
  LicenseState& st = State();
  AutoLock lock(st.lock);
  if (!RefreshLocked(st, /*force_reload=*/false)) {
    LastValidFlag().store(false, std::memory_order_relaxed);
    return std::nullopt;
  }
  LastValidFlag().store(true, std::memory_order_relaxed);
  LastRecheckTickSec().store(TimeTicks::Now().since_origin().InSeconds(),
                             std::memory_order_relaxed);

  std::string token_input =
      StrCat({"crimson-tok-v1|", st.nonce, "|", NumberToString(st.exp), "|",
              NumberToString(salt)});
  std::array<uint8_t, SHA256_DIGEST_LENGTH> digest = ComputeSha256(token_input);
  OPENSSL_cleanse(token_input.data(), token_input.size());

  uint64_t token = 0ULL;
  for (size_t i = 0; i < 8u; ++i) {
    token |= static_cast<uint64_t>(digest[i]) << (i * 8u);
  }
  OPENSSL_cleanse(digest.data(), digest.size());
  return token != 0ULL ? token : 1ULL;
}

// static
void CrimsonLicense::EnforceOrExit(uint64_t salt, const char* site) {
  const std::optional<uint64_t> token = VerifyAndDeriveToken(salt);
  if (token.has_value() && *token != 0ULL && VerifyIntegrity()) {
    return;
  }

  std::string reason;
  {
    LicenseState& st = State();
    AutoLock lock(st.lock);
    reason = st.last_error.empty() ? "license verification failed"
                                   : st.last_error;
  }
  std::unique_ptr<Environment> env = Environment::Create();
  const std::optional<std::string> lease_env = env->GetVar("CRIMSON_LEASE");
  const std::optional<std::string> lease_file =
      env->GetVar("CRIMSON_LEASE_FILE");
  std::fprintf(
      stderr,
      "[crimson-license] fatal at %s: %s (CRIMSON_LEASE len=%zu, "
      "CRIMSON_LEASE_FILE=%s)\n",
      site ? site : "unknown", reason.c_str(),
      lease_env.has_value() ? lease_env->size() : 0u,
      (lease_file.has_value() && !lease_file->empty()) ? "set" : "unset");
  std::fflush(stderr);
  _exit(kExitCodeLicenseError);
}

// static
bool CrimsonLicense::HasSealedConfig() {
  std::unique_ptr<Environment> env = Environment::Create();
  std::optional<std::string> first = env->GetVar("CRIMSON_CONFIG_SEALED_1");
  return first.has_value() && !first->empty();
}

// static
std::optional<std::string> CrimsonLicense::UnsealConfigChunks() {
  std::string sealed_key;
  std::string nonce;
  {
    LicenseState& st = State();
    AutoLock lock(st.lock);
    if (!RefreshLocked(st, /*force_reload=*/false)) {
      return std::nullopt;
    }
    sealed_key = st.sealed_key;
    nonce = st.nonce;
  }

  std::string key_material =
      StrCat({"crimson-seal-v1|", sealed_key, "|", nonce});
  std::array<uint8_t, SHA256_DIGEST_LENGTH> key = ComputeSha256(key_material);
  OPENSSL_cleanse(key_material.data(), key_material.size());
  OPENSSL_cleanse(sealed_key.data(), sealed_key.size());

  bssl::ScopedEVP_AEAD_CTX aead_ctx;
  if (!EVP_AEAD_CTX_init(aead_ctx.get(), EVP_aead_aes_256_gcm(), key.data(),
                         key.size(), EVP_AEAD_DEFAULT_TAG_LENGTH, nullptr)) {
    OPENSSL_cleanse(key.data(), key.size());
    OPENSSL_cleanse(nonce.data(), nonce.size());
    return std::nullopt;
  }

  std::unique_ptr<Environment> env = Environment::Create();
  std::string joined;
  int chunk_idx = 1;
  for (;; ++chunk_idx) {
    const std::string var_name =
        StrCat({"CRIMSON_CONFIG_SEALED_", NumberToString(chunk_idx)});
    std::optional<std::string> encoded = env->GetVar(var_name);
    if (!encoded.has_value()) {
      break;
    }
    std::optional<std::vector<uint8_t>> ct =
        Base64UrlDecode(*encoded, Base64UrlDecodePolicy::IGNORE_PADDING);
    if (!ct.has_value() || ct->size() < kAesGcmTagLen) {
      OPENSSL_cleanse(key.data(), key.size());
      OPENSSL_cleanse(nonce.data(), nonce.size());
      OPENSSL_cleanse(joined.data(), joined.size());
      return std::nullopt;
    }

    std::string iv_material =
        StrCat({"crimson-iv-v1|", nonce, "|", NumberToString(chunk_idx)});
    std::array<uint8_t, SHA256_DIGEST_LENGTH> iv_hash =
        ComputeSha256(iv_material);
    OPENSSL_cleanse(iv_material.data(), iv_material.size());

    std::vector<uint8_t> pt(ct->size());
    size_t pt_len = 0u;
    const int open_ok = EVP_AEAD_CTX_open(
        aead_ctx.get(), pt.data(), &pt_len, pt.size(), iv_hash.data(),
        kAesGcmNonceLen, ct->data(), ct->size(), nullptr, 0u);
    OPENSSL_cleanse(iv_hash.data(), iv_hash.size());

    if (open_ok != 1) {
      OPENSSL_cleanse(key.data(), key.size());
      OPENSSL_cleanse(nonce.data(), nonce.size());
      OPENSSL_cleanse(pt.data(), pt.size());
      OPENSSL_cleanse(joined.data(), joined.size());
      return std::nullopt;
    }
    joined.append(reinterpret_cast<const char*>(pt.data()), pt_len);
    OPENSSL_cleanse(pt.data(), pt.size());
  }

  OPENSSL_cleanse(key.data(), key.size());
  OPENSSL_cleanse(nonce.data(), nonce.size());
  if (chunk_idx == 1) {
    return std::nullopt;
  }
  return joined;
}

// static
bool CrimsonLicense::RecheckIfDue(uint64_t salt) {
  const int64_t now_tick = TimeTicks::Now().since_origin().InSeconds();
  const int64_t prev_tick =
      LastRecheckTickSec().load(std::memory_order_relaxed);
  if (prev_tick >= 0 && now_tick >= prev_tick &&
      (now_tick - prev_tick) < kRecheckIntervalSec) {
    return LastValidFlag().load(std::memory_order_relaxed);
  }
  return VerifyAndDeriveToken(salt).has_value();
}

}  // namespace base

#else  // !CRIMSON_ENABLE_LICENSING

namespace base {

// static
bool CrimsonLicense::IsLicensingEnabled() {
  return false;
}

// static
bool CrimsonLicense::VerifyIntegrity() {
  return true;
}

// static
std::optional<uint64_t> CrimsonLicense::VerifyAndDeriveToken(uint64_t salt) {
  const uint64_t token = salt ^ 0x5A3C96E1B472D80FULL;
  return token != 0ULL ? token : 1ULL;
}

// static
void CrimsonLicense::EnforceOrExit(uint64_t /*salt*/, const char* /*site*/) {}

// static
bool CrimsonLicense::HasSealedConfig() {
  return false;
}

// static
std::optional<std::string> CrimsonLicense::UnsealConfigChunks() {
  return std::nullopt;
}

// static
bool CrimsonLicense::RecheckIfDue(uint64_t /*salt*/) {
  return true;
}

}  // namespace base

#endif  // CRIMSON_ENABLE_LICENSING
