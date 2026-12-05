// Copyright 2026 The Crimson Authors.
// Use of this source code is governed by a BSD-style license.

#include "base/crimson_config.h"
#include "base/crimson_license.h"

#include <algorithm>
#include <map>
#include <utility>

#include "base/check.h"
#include "base/cpu.h"
#include "base/environment.h"
#include "base/json/json_reader.h"
#include "base/logging.h"
#include "base/memory/ptr_util.h"
#include "base/no_destructor.h"
#include "base/rand_util.h"
#include "base/strings/strcat.h"
#include "base/strings/string_number_conversions.h"
#include "base/synchronization/lock.h"
#include "build/build_config.h"

namespace base {

namespace {

// Reassemble CRIMSON_CONFIG_1, CRIMSON_CONFIG_2, ... in order and stop at the first
// gap. The launcher chunks at 2047 chars on Windows and 32767 elsewhere; the
// chunk boundary can fall mid-token, so the pieces are concatenated BEFORE
// parsing rather than parsed individually.
std::string ReadChunkedConfig() {
  std::unique_ptr<Environment> env = Environment::Create();
  std::string joined;
  for (int index = 1;; ++index) {
    const std::string name = StrCat({"CRIMSON_CONFIG_", NumberToString(index)});
    std::optional<std::string> chunk = env->GetVar(name);
    if (!chunk.has_value()) {
      break;
    }
    joined += chunk.value();
  }
  if (joined.empty()) {
    // Single-variable fallback, for hand-driving the binary in a shell.
    if (std::optional<std::string> whole = env->GetVar("CRIMSON_CONFIG")) {
      joined = whole.value();
    }
  }
  return joined;
}

std::optional<DictValue> ParseObject(std::string_view json) {
  std::optional<Value> parsed = JSONReader::Read(json, JSON_PARSE_RFC);
  if (!parsed.has_value() || !parsed->is_dict()) {
    return std::nullopt;
  }
  return std::move(*parsed).TakeDict();
}

// The identities given to browser contexts. Entries are read on the UI thread
// and erased only as their context is destroyed there, so a reference handed
// out stays valid for as long as its caller can hold the context.
struct ContextIdentities {
  Lock lock;
  std::map<const content::BrowserContext*, std::unique_ptr<CrimsonConfig>> by_context;
};

ContextIdentities& Contexts() {
  static NoDestructor<ContextIdentities> contexts;
  return *contexts;
}

constinit thread_local const CrimsonConfig* g_scoped = nullptr;

uint64_t GenerateSessionSeed() {
  const uint64_t seed = RandUint64();
  return seed != 0 ? seed : 1;
}

// Safe stealth defaults active automatically on a zero-flag standalone launch
// (no CRIMSON_CONFIG_* env vars). Only universal values matching real desktop
// hardware on every OS belong here; host-tied surfaces (OS, GPU, screen,
// fonts, readbacks) remain native so nothing contradicts the host machine.
void ApplyStandaloneDefaults(DictValue& dict) {
  dict.Set("battery:charging", true);
  dict.Set("battery:level", 1.0);
}

}  // namespace

CrimsonConfig::CrimsonConfig() : session_seed_(GenerateSessionSeed()) {
#if defined(CRIMSON_ENABLE_LICENSING) && CRIMSON_ENABLE_LICENSING
  // Site 3: require a verified Ed25519 license token before activating stealth
  // or unsealing CRIMSON_CONFIG_SEALED_*. Failing closed leaves dict_ empty
  // (no standalone defaults) so bypassing startup exit(77) leaves stealth inert.
  const std::optional<uint64_t> license_token =
      CrimsonLicense::VerifyAndDeriveToken(0x4352494D534F4E03ULL);
  if (!license_token.has_value() || *license_token == 0ULL ||
      !CrimsonLicense::VerifyIntegrity()) {
    LOG(ERROR) << "CRIMSON_LICENSE verification failed — stealth config inert.";
    return;
  }
  std::string json;
  if (CrimsonLicense::HasSealedConfig()) {
    std::optional<std::string> unsealed = CrimsonLicense::UnsealConfigChunks();
    if (!unsealed.has_value()) {
      LOG(ERROR) << "CRIMSON_CONFIG_SEALED_* failed decryption — stealth "
                    "config inert.";
      return;
    }
    json = std::move(*unsealed);
  } else {
    json = ReadChunkedConfig();
  }
#else
  const std::string json = ReadChunkedConfig();
#endif
  if (json.empty()) {
    ApplyStandaloneDefaults(dict_);
    return;
  }
  std::optional<Value> parsed = JSONReader::Read(json, JSON_PARSE_RFC);
  if (!parsed.has_value() || !parsed->is_dict()) {
    // Loud, once, on stderr. Silently degrading to "no config" would ship a
    // stock-Chromium fingerprint under a stealth launch, which is the single
    // worst failure mode this project has: it looks like it worked.
    LOG(ERROR) << "CRIMSON_CONFIG is not a valid JSON object — the launch will "
                  "run with standalone defaults.";
    ApplyStandaloneDefaults(dict_);
    return;
  }
  dict_ = std::move(*parsed).TakeDict();
  active_ = true;
}

CrimsonConfig::CrimsonConfig(DictValue dict, std::string json)
    : dict_(std::move(dict)),
      active_(true),
      session_seed_(GenerateSessionSeed()),
      json_(std::move(json)) {}

CrimsonConfig::~CrimsonConfig() = default;

// static
CrimsonConfig& CrimsonConfig::Launch() {
  static NoDestructor<CrimsonConfig> instance;
  return *instance;
}

// static
const CrimsonConfig& CrimsonConfig::Get() {
#if defined(CRIMSON_ENABLE_LICENSING) && CRIMSON_ENABLE_LICENSING
  if (!CrimsonLicense::RecheckIfDue(0x4352494D534F4E03ULL)) {
    static const NoDestructor<std::unique_ptr<CrimsonConfig>> inert([] {
      auto cfg = WrapUnique(new CrimsonConfig(DictValue(), std::string()));
      cfg->active_ = false;
      return cfg;
    }());
    return **inert;
  }
#endif
  return g_scoped ? *g_scoped : Launch();
}

// static
const CrimsonConfig& CrimsonConfig::ForContext(const content::BrowserContext* context) {
  ContextIdentities& contexts = Contexts();
  AutoLock lock(contexts.lock);
  auto it = contexts.by_context.find(context);
  return it == contexts.by_context.end() ? Launch() : *it->second;
}

// static
bool CrimsonConfig::SetForContext(const content::BrowserContext* context,
                                    std::string_view json) {
#if defined(CRIMSON_ENABLE_LICENSING) && CRIMSON_ENABLE_LICENSING
  if (!CrimsonLicense::RecheckIfDue(0x4352494D534F4E03ULL)) {
    return false;
  }
#endif
  std::optional<DictValue> dict = ParseObject(json);
  if (!dict) {
    return false;
  }
  ContextIdentities& contexts = Contexts();
  AutoLock lock(contexts.lock);
  contexts.by_context[context] =
      WrapUnique(new CrimsonConfig(std::move(*dict), std::string(json)));
  return true;
}

// static
void CrimsonConfig::EraseContext(const content::BrowserContext* context) {
  ContextIdentities& contexts = Contexts();
  AutoLock lock(contexts.lock);
  contexts.by_context.erase(context);
}

// static
void CrimsonConfig::AdoptForProcess(std::string_view json) {
  std::optional<DictValue> dict = ParseObject(json);
  // The browser parsed this same JSON before accepting it, so a failure here
  // is a broken handoff; running on with the launch's identity would put the
  // renderer in a different identity from its context's network requests.
  CHECK(dict) << "context identity is not a JSON object";
  CrimsonConfig& launch = Launch();
  launch.dict_ = std::move(*dict);
  launch.active_ = true;
  launch.session_seed_ = GenerateSessionSeed();
  launch.json_ = std::string(json);
}

CrimsonConfig::ScopedIdentity::ScopedIdentity(const content::BrowserContext* context)
    : previous_(g_scoped) {
  g_scoped = &ForContext(context);
}

CrimsonConfig::ScopedIdentity::~ScopedIdentity() {
  g_scoped = previous_;
}

bool CrimsonConfig::Has(std::string_view key) const {
  return dict_.Find(key) != nullptr;
}

std::optional<std::string> CrimsonConfig::GetString(std::string_view key) const {
  const std::string* value = dict_.FindString(key);
  if (!value) {
    return std::nullopt;
  }
  return *value;
}

std::optional<int> CrimsonConfig::GetInt(std::string_view key) const {
  if (std::optional<int> value = dict_.FindInt(key)) {
    return value;
  }
  // A JSON number that arrived as a double (the launcher emits devicePixelRatio
  // and the integers through the same serializer) still answers here.
  if (std::optional<double> value = dict_.FindDouble(key)) {
    return static_cast<int>(*value);
  }
  return std::nullopt;
}

std::optional<uint32_t> CrimsonConfig::GetUint32(std::string_view key) const {
  if (std::optional<double> value = dict_.FindDouble(key)) {
    if (*value < 0.0) {
      return std::nullopt;
    }
    return static_cast<uint32_t>(*value);
  }
  if (std::optional<int> value = dict_.FindInt(key)) {
    return *value < 0 ? std::nullopt
                      : std::optional<uint32_t>(static_cast<uint32_t>(*value));
  }
  return std::nullopt;
}

std::optional<double> CrimsonConfig::GetDouble(std::string_view key) const {
  return dict_.FindDouble(key);
}

std::optional<bool> CrimsonConfig::GetBool(std::string_view key) const {
  return dict_.FindBool(key);
}

bool CrimsonConfig::CheckBool(std::string_view key) const {
  return dict_.FindBool(key).value_or(false);
}

CrimsonConfig::Cpu CrimsonConfig::EmulatedCpu() const {
  const std::optional<std::string> claim = GetString("cpu:identity");
  if (!claim) {
    return Cpu::kHost;
  }
  // The launcher writes only these; anything else is a config no real machine
  // has, and running it as the host would hide that.
  CHECK(*claim == "intel" || *claim == "amd" || *claim == "arm64") << "cpu:identity " << *claim;
#if defined(ARCH_CPU_X86_FAMILY)
  const Cpu claimed = *claim == "intel" ? Cpu::kIntel : *claim == "amd" ? Cpu::kAmd : Cpu::kArm64;
  static const Cpu host = [] {
    const std::string vendor = base::CPU().vendor_name();
    return vendor == "GenuineIntel" ? Cpu::kIntel : vendor == "AuthenticAMD" ? Cpu::kAmd : Cpu::kHost;
  }();
  return claimed == host ? Cpu::kHost : claimed;
#else
  return Cpu::kHost;
#endif
}

std::vector<std::string> CrimsonConfig::GetStringList(
    std::string_view key) const {
  std::vector<std::string> result;
  const ListValue* list = dict_.FindList(key);
  if (!list) {
    return result;
  }
  result.reserve(list->size());
  for (const Value& item : *list) {
    if (item.is_string()) {
      result.push_back(item.GetString());
    }
  }
  return result;
}

std::vector<std::string> CrimsonConfig::GetStringListLower(
    std::string_view key) const {
  std::vector<std::string> result = GetStringList(key);
  for (std::string& item : result) {
    std::transform(item.begin(), item.end(), item.begin(), [](unsigned char c) {
      return static_cast<char>(std::tolower(c));
    });
  }
  return result;
}

std::optional<bool> CrimsonConfig::ListContains(
    std::string_view key,
    std::string_view item) const {
  const ListValue* list = dict_.FindList(key);
  if (!list) {
    return std::nullopt;
  }
  for (const Value& entry : *list) {
    if (entry.is_string() && entry.GetString() == item) {
      return true;
    }
  }
  return false;
}

const Value* CrimsonConfig::GetNested(std::string_view domain,
                                    std::string_view key) const {
  const DictValue* nested = dict_.FindDict(domain);
  if (!nested) {
    return nullptr;
  }
  return nested->Find(key);
}

const ListValue* CrimsonConfig::GetList(std::string_view key) const {
  return dict_.FindList(key);
}

const DictValue* CrimsonConfig::GetDict(std::string_view key) const {
  return dict_.FindDict(key);
}

std::optional<std::array<int, 4>> CrimsonConfig::GetIntRect(
    std::string_view key) const {
  const ListValue* list = dict_.FindList(key);
  if (!list || list->size() != 4u) {
    return std::nullopt;
  }
  std::array<int, 4> rect{};
  for (size_t i = 0; i < 4u; ++i) {
    const Value& item = (*list)[i];
    if (item.is_int()) {
      rect[i] = item.GetInt();
    } else if (item.is_double()) {
      rect[i] = static_cast<int>(item.GetDouble());
    } else {
      return std::nullopt;
    }
  }
  return rect;
}

}  // namespace base
