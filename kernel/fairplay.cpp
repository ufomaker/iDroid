// SPDX-License-Identifier: GPL-3.0-or-later

#include "fairplay.h"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef IDROID_FAIRPLAY_HOST_TEST
#include "log.h"
#include "path.h"
#endif

namespace idroid::fairplay {
namespace {

constexpr uint32_t kShaK[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

void sha256_block(uint32_t h[8], const uint8_t b[64]) {
  uint32_t w[64];
  for (int i = 0; i < 16; ++i) {
    w[i] = (static_cast<uint32_t>(b[4 * i]) << 24) | (static_cast<uint32_t>(b[4 * i + 1]) << 16) |
           (static_cast<uint32_t>(b[4 * i + 2]) << 8) | static_cast<uint32_t>(b[4 * i + 3]);
  }
  for (int i = 16; i < 64; ++i) {
    uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = h[0], b0 = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], h0 = h[7];
  for (int i = 0; i < 64; ++i) {
    uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t t1 = h0 + S1 + ch + kShaK[i] + w[i];
    uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
    uint32_t maj = (a & b0) ^ (a & c) ^ (b0 & c);
    uint32_t t2 = S0 + maj;
    h0 = g; g = f; f = e; e = d + t1;
    d = c; c = b0; b0 = a; a = t1 + t2;
  }
  h[0] += a; h[1] += b0; h[2] += c; h[3] += d;
  h[4] += e; h[5] += f; h[6] += g; h[7] += h0;
}

void sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
  uint32_t h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                   0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
  size_t off = 0;
  while (off + 64 <= len) {
    sha256_block(h, data + off);
    off += 64;
  }
  uint8_t tail[128] = {};
  size_t rem = len - off;
  if (rem) memcpy(tail, data + off, rem);
  tail[rem] = 0x80;
  size_t total = (rem < 56) ? 64 : 128;
  uint64_t bits = static_cast<uint64_t>(len) * 8u;
  for (int i = 0; i < 8; ++i) tail[total - 8 + i] = static_cast<uint8_t>(bits >> (56 - 8 * i));
  sha256_block(h, tail);
  if (total == 128) sha256_block(h, tail + 64);
  for (int i = 0; i < 8; ++i) {
    out[4 * i]     = static_cast<uint8_t>(h[i] >> 24);
    out[4 * i + 1] = static_cast<uint8_t>(h[i] >> 16);
    out[4 * i + 2] = static_cast<uint8_t>(h[i] >> 8);
    out[4 * i + 3] = static_cast<uint8_t>(h[i]);
  }
}

void hmac_sha256(const uint8_t* key, size_t klen, const uint8_t* msg, size_t mlen, uint8_t out[32]) {
  uint8_t kbuf[64] = {};
  if (klen > 64) {
    sha256(key, klen, kbuf);
  } else if (klen > 0) {
    memcpy(kbuf, key, klen);
  }
  uint8_t ipad[64], opad[64];
  for (int i = 0; i < 64; ++i) {
    ipad[i] = kbuf[i] ^ 0x36u;
    opad[i] = kbuf[i] ^ 0x5cu;
  }
  std::vector<uint8_t> inner(64 + mlen);
  memcpy(inner.data(), ipad, 64);
  if (mlen) memcpy(inner.data() + 64, msg, mlen);
  uint8_t ih[32];
  sha256(inner.data(), inner.size(), ih);

  uint8_t outer[96];
  memcpy(outer, opad, 64);
  memcpy(outer + 64, ih, 32);
  sha256(outer, sizeof outer, out);
}

constexpr uint32_t kIdentityMagic    = 0x3150464fu;
constexpr uint32_t kScopedMagic      = 0x3153464fu;
constexpr uint32_t kHwInfoMagic      = 0x3157484fu;
constexpr uint32_t kIdentityVersion  = 1u;
constexpr uint32_t kSoftwareDevType  = 1u;
constexpr uint32_t kMaxLabel         = 64u;
constexpr uint32_t kHwInfoKindMin    = 1u;
constexpr uint32_t kHwInfoKindMax    = 20u;
constexpr uint32_t kHwInfoKindDef    = 1u;
constexpr uint32_t kProvisioningHead = 32u;

constexpr uint32_t kSelKeySeed        = 7u;
constexpr uint32_t kSelVerifyIdentity = 8u;
constexpr uint32_t kSelScopedSign     = 21u;
constexpr uint32_t kSelDeviceIdentity = 22u;
constexpr uint32_t kSelHwInfo         = 23u;
constexpr uint32_t kSelDeviceType     = 26u;
constexpr uint32_t kSelCryptoRpc      = 40u;
constexpr uint32_t kSelProvisioning   = 100u;

struct __attribute__((packed)) IdentityBlob {
  uint32_t magic;
  uint32_t version;
  uint8_t  device_id[32];
  uint8_t  pub_key[32];
  uint8_t  sig[32];
};
static_assert(sizeof(IdentityBlob) == kIdentitySize, "IdentityBlob size");

struct __attribute__((packed)) ScopedBlob {
  uint32_t magic;
  uint32_t version;
  uint32_t mode;
  uint8_t  device_id[32];
  uint8_t  scope_hash[32];
  uint8_t  request_hash[32];
  uint8_t  sig[32];
};
static_assert(sizeof(ScopedBlob) == kScopedSize, "ScopedBlob size");

struct __attribute__((packed)) HwInfoBlob {
  uint32_t magic;
  uint32_t kind;
  uint64_t value;
  uint32_t flags;
  uint32_t reserved;
};
static_assert(sizeof(HwInfoBlob) == kHwInfoSize, "HwInfoBlob size");

struct DeviceIdentity {
  uint8_t root[32] = {};
  uint8_t identity_key[32] = {};
  uint8_t device_id[32] = {};
  uint8_t pub_key[32] = {};
  bool store_keyed = false;
  bool keyed = false;
};

DeviceIdentity g_dev;
char g_model[32] = "iPhone14,7";
bool g_model_valid = true;
std::atomic<bool> g_inited{false};
std::atomic<uint32_t> g_stage{0};
std::atomic<uint32_t> g_calls{0};
std::atomic<uint32_t> g_identity{0};
std::atomic<uint32_t> g_keys{0};
std::atomic<uint32_t> g_verifies{0};
std::atomic<uint32_t> g_types{0};
std::atomic<uint32_t> g_scoped{0};
std::atomic<uint32_t> g_hwinfo{0};
std::atomic<uint32_t> g_provisions{0};

constexpr uint8_t kFallbackRoot[32] = {
    'i','D','r','o','i','d',' ','F','a','i','r','P','l','a','y',':',
    ' ','s','o','f','t','w','a','r','e','-','b','r','i','d','g','e'
};

bool derive_key(const uint8_t root[32], uint8_t slot, const uint8_t* label, size_t llen, uint8_t out[32]) {
  if (llen > kMaxLabel) return false;
  uint8_t msg[1 + kMaxLabel];
  msg[0] = slot;
  if (llen) memcpy(msg + 1, label, llen);
  hmac_sha256(root, 32, msg, 1 + llen, out);
  return true;
}

void sign_identity_with(IdentityBlob* b, const DeviceIdentity& dev) {
  b->magic = kIdentityMagic;
  b->version = kIdentityVersion;
  memcpy(b->device_id, dev.device_id, 32);
  memcpy(b->pub_key, dev.pub_key, 32);
  hmac_sha256(dev.identity_key, 32, reinterpret_cast<const uint8_t*>(b),
              sizeof(IdentityBlob) - sizeof(b->sig), b->sig);
}

bool verify_identity(const IdentityBlob* b) {
  if (b->magic != kIdentityMagic || b->version != kIdentityVersion) return false;
  uint8_t expect[32];
  hmac_sha256(g_dev.identity_key, 32, reinterpret_cast<const uint8_t*>(b),
              sizeof(IdentityBlob) - sizeof(b->sig), expect);
  return memcmp(expect, b->sig, 32) == 0;
}

void sign_scoped_with(ScopedBlob* b, uint32_t mode, const uint8_t* scope, size_t slen,
                      const uint8_t* req, size_t rlen, const DeviceIdentity& dev) {
  memset(b, 0, sizeof *b);
  b->magic = kScopedMagic;
  b->version = kIdentityVersion;
  b->mode = mode;
  memcpy(b->device_id, dev.device_id, 32);
  std::vector<uint8_t> sm(5 + slen);
  memcpy(sm.data(), "scope", 5);
  if (slen) memcpy(sm.data() + 5, scope, slen);
  sha256(sm.data(), sm.size(), b->scope_hash);
  if (rlen) sha256(req, rlen, b->request_hash);
  hmac_sha256(dev.identity_key, 32, reinterpret_cast<const uint8_t*>(b),
              sizeof(ScopedBlob) - sizeof(b->sig), b->sig);
}

bool verify_scoped(const ScopedBlob* b) {
  if (b->magic != kScopedMagic || b->version != kIdentityVersion || b->mode > 1u) return false;
  uint8_t expect[32];
  hmac_sha256(g_dev.identity_key, 32, reinterpret_cast<const uint8_t*>(b),
              sizeof(ScopedBlob) - sizeof(b->sig), expect);
  return memcmp(expect, b->sig, 32) == 0;
}

void fill_hw_info(uint32_t kind, HwInfoBlob* out) {
  memset(out, 0, sizeof *out);
  out->magic = kHwInfoMagic;
  out->kind = kind;
  switch (kind) {
    case 1:
      out->value = kSoftwareDevType;
      out->flags = (g_dev.store_keyed ? 1u : 0u) | (g_dev.keyed ? 2u : 0u);
      break;
    case 2:  out->value = kSoftwareDevType; break;
    case 3:  out->value = 0x3u; break;
    case 4:  out->value = kMaxLabel; break;
    case 5:  out->value = kIdentitySize; break;
    case 6:  out->value = kScopedSize; break;
    case 7:  out->value = 0x3u; break;
    case 8:  out->value = g_stage.load(std::memory_order_relaxed); break;
    case 9:  out->value = 1; break;
    case 10: out->value = g_calls.load(std::memory_order_relaxed); break;
    case 11: out->value = g_identity.load(std::memory_order_relaxed); break;
    case 12: out->value = g_keys.load(std::memory_order_relaxed); break;
    case 13: out->value = g_verifies.load(std::memory_order_relaxed); break;
    case 14: out->value = g_types.load(std::memory_order_relaxed); break;
    case 15: out->value = g_scoped.load(std::memory_order_relaxed); break;
    case 16: out->value = g_hwinfo.load(std::memory_order_relaxed); break;
    case 17: out->value = 0; break;
    case 18: out->value = g_model_valid ? 1 : 0; break;
    case 19: out->value = g_dev.store_keyed ? 1 : 0; break;
    case 20: out->value = g_provisions.load(std::memory_order_relaxed); break;
    default: out->value = 0; break;
  }
}

bool try_userspace_relay(uint32_t selector, const std::vector<uint8_t>& inband,
                         uint32_t out_cap, uint32_t* out_ret, std::vector<uint8_t>* obytes) {
#ifdef IDROID_FAIRPLAY_HOST_TEST
  (void)selector; (void)inband; (void)out_cap; (void)out_ret; (void)obytes;
  return false;
#else
  char hp[path::kMax];
  path::resolve("/var/run/idroid-fairplay.sock", true, hp);
  struct stat st;
  if (stat(hp, &st) != 0 || !S_ISSOCK(st.st_mode)) return false;

  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return false;
  struct timeval tv{0, 250000};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

  struct sockaddr_un sun{};
  sun.sun_family = AF_UNIX;
  if (strlen(hp) >= sizeof sun.sun_path) { close(fd); return false; }
  memcpy(sun.sun_path, hp, strlen(hp) + 1);
  if (connect(fd, reinterpret_cast<struct sockaddr*>(&sun), sizeof sun) != 0) {
    close(fd);
    return false;
  }
  uint32_t hdr[3] = {selector, static_cast<uint32_t>(inband.size()), out_cap};
  if (send(fd, hdr, sizeof hdr, MSG_NOSIGNAL) != sizeof hdr ||
      (!inband.empty() && send(fd, inband.data(), inband.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(inband.size()))) {
    close(fd);
    return false;
  }
  uint32_t rhdr[2] = {};
  if (recv(fd, rhdr, sizeof rhdr, MSG_WAITALL) != sizeof rhdr) {
    close(fd);
    return false;
  }
  uint32_t rlen = rhdr[1];
  if (rlen > out_cap) rlen = out_cap;
  obytes->assign(rlen, 0);
  if (rlen > 0 && recv(fd, obytes->data(), rlen, MSG_WAITALL) != static_cast<ssize_t>(rlen)) {
    close(fd);
    return false;
  }
  close(fd);
  *out_ret = rhdr[0];
  return true;
#endif
}

bool host_file_exists(const char* guest_path) {
#ifdef IDROID_FAIRPLAY_HOST_TEST
  (void)guest_path;
  return false;
#else
  char hp[path::kMax];
  path::resolve(guest_path, true, hp);
  struct stat st;
  return stat(hp, &st) == 0 && S_ISREG(st.st_mode);
#endif
}

}

bool self_test() {

  uint8_t k[20];
  memset(k, 0x0b, sizeof k);
  static const uint8_t expect[32] = {
      0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
      0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7
  };
  uint8_t mac[32];
  hmac_sha256(k, sizeof k, reinterpret_cast<const uint8_t*>("Hi There"), 8, mac);
  if (memcmp(mac, expect, 32) != 0) return false;

  IdentityBlob ib{}, ib_bad{};
  sign_identity_with(&ib, g_dev);
  if (!verify_identity(&ib)) return false;
  ib_bad = ib;
  ib_bad.pub_key[0] ^= 1;
  if (verify_identity(&ib_bad)) return false;

  ScopedBlob sb{}, sb_bad{};
  static const char sc[] = "com.apple.appstore/sign";
  static const char rq[] = "request-bytes";
  sign_scoped_with(&sb, 0, reinterpret_cast<const uint8_t*>(sc), sizeof sc - 1,
                   reinterpret_cast<const uint8_t*>(rq), sizeof rq - 1, g_dev);
  if (!verify_scoped(&sb)) return false;
  sb_bad = sb;
  sb_bad.scope_hash[0] ^= 1;
  if (verify_scoped(&sb_bad)) return false;
  sb_bad = sb;
  sb_bad.mode = 2;
  if (verify_scoped(&sb_bad)) return false;

  for (uint32_t kind = kHwInfoKindMin; kind <= kHwInfoKindMax; ++kind) {
    HwInfoBlob hw{};
    fill_hw_info(kind, &hw);
    if (hw.magic != kHwInfoMagic || hw.kind != kind || hw.reserved != 0) return false;
  }
  return true;
}

bool init(const char* model) {
  if (g_inited.load(std::memory_order_acquire)) return g_dev.keyed;
  if (model && model[0]) {
    snprintf(g_model, sizeof g_model, "%s", model);
    g_model_valid = true;
  }
  memcpy(g_dev.root, kFallbackRoot, 32);
  g_dev.store_keyed = false;
  static const char id_lbl[] = "identity", did_lbl[] = "device-id", pub_lbl[] = "pub-half";
  derive_key(g_dev.root, 0, reinterpret_cast<const uint8_t*>(id_lbl), sizeof id_lbl - 1, g_dev.identity_key);
  derive_key(g_dev.root, 1, reinterpret_cast<const uint8_t*>(did_lbl), sizeof did_lbl - 1, g_dev.device_id);
  derive_key(g_dev.root, 1, reinterpret_cast<const uint8_t*>(pub_lbl), sizeof pub_lbl - 1, g_dev.pub_key);
  g_dev.keyed = self_test();
  g_stage.store(g_dev.keyed ? 3u : 0x82u, std::memory_order_relaxed);
  g_inited.store(true, std::memory_order_release);
  return g_dev.keyed;
}

uint32_t call(uint32_t selector, const std::vector<uint8_t>& inband,
              uint32_t* inband_out, std::vector<uint8_t>* obytes) {
  if (!g_inited.load(std::memory_order_acquire)) init();
  g_calls.fetch_add(1, std::memory_order_relaxed);
  uint32_t cap = inband_out ? *inband_out : 0;

  if (selector <= 5) {
    if (inband_out) *inband_out = 0;
    obytes->clear();
    return kIOReturnSuccess;
  }

  switch (selector) {
    case kSelKeySeed: {
      if (cap < 32) return kIOReturnNoSpace;
      static const char def_lbl[] = "keyseed";
      const uint8_t* lbl = inband.empty() ? reinterpret_cast<const uint8_t*>(def_lbl) : inband.data();
      size_t llen = inband.empty() ? (sizeof def_lbl - 1) : inband.size();
      if (llen > kMaxLabel) return kIOReturnBadArgument;
      obytes->assign(32, 0);
      derive_key(g_dev.root, 2, lbl, llen, obytes->data());
      *inband_out = 32;
      g_keys.fetch_add(1, std::memory_order_relaxed);
      return kIOReturnSuccess;
    }

    case kSelVerifyIdentity: {
      g_verifies.fetch_add(1, std::memory_order_relaxed);
      bool ok = false;
      if (inband.size() == sizeof(IdentityBlob)) {
        IdentityBlob b{};
        memcpy(&b, inband.data(), sizeof b);
        ok = verify_identity(&b);
      } else if (inband.size() == sizeof(ScopedBlob)) {
        ScopedBlob b{};
        memcpy(&b, inband.data(), sizeof b);
        ok = verify_scoped(&b);
      }
      if (inband_out) *inband_out = 0;
      obytes->clear();
      return ok ? kIOReturnSuccess : kIOReturnUnsupported;
    }

    case kSelDeviceIdentity: {
      if (cap < kStatusWordSize) return kIOReturnNoSpace;
      g_identity.fetch_add(1, std::memory_order_relaxed);
      if (cap < kIdentitySize) {
        uint32_t word = (kIdentityVersion << 24) | (g_dev.store_keyed ? 1u : 0u);
        obytes->resize(kStatusWordSize);
        memcpy(obytes->data(), &word, kStatusWordSize);
        *inband_out = kStatusWordSize;
        return kIOReturnSuccess;
      }
      IdentityBlob b{};
      sign_identity_with(&b, g_dev);
      obytes->resize(sizeof b);
      memcpy(obytes->data(), &b, sizeof b);
      *inband_out = sizeof b;
      return kIOReturnSuccess;
    }

    case kSelHwInfo: {
      if (cap < kStatusWordSize) return kIOReturnNoSpace;
      uint32_t kind = kHwInfoKindDef;
      if (inband.size() == 4) {
        memcpy(&kind, inband.data(), 4);
      } else if (!inband.empty()) {
        return kIOReturnBadArgument;
      }
      if (kind < kHwInfoKindMin || kind > kHwInfoKindMax) return kIOReturnBadArgument;
      g_hwinfo.fetch_add(1, std::memory_order_relaxed);
      HwInfoBlob hw{};
      fill_hw_info(kind, &hw);
      if (cap < kHwInfoSize) {
        uint32_t word = static_cast<uint32_t>(hw.value);
        obytes->resize(kStatusWordSize);
        memcpy(obytes->data(), &word, kStatusWordSize);
        *inband_out = kStatusWordSize;
        return kIOReturnSuccess;
      }
      obytes->resize(sizeof hw);
      memcpy(obytes->data(), &hw, sizeof hw);
      *inband_out = sizeof hw;
      return kIOReturnSuccess;
    }

    case kSelDeviceType: {
      if (cap < kStatusWordSize) return kIOReturnNoSpace;
      g_types.fetch_add(1, std::memory_order_relaxed);
      if (cap < kDeviceTypeWireSize) {
        uint32_t t = kSoftwareDevType;
        obytes->resize(kStatusWordSize);
        memcpy(obytes->data(), &t, kStatusWordSize);
        *inband_out = kStatusWordSize;
        return kIOReturnSuccess;
      }
      obytes->assign(kDeviceTypeWireSize, 0);
      uint32_t t = kSoftwareDevType;
      memcpy(obytes->data(), &t, 4);
      size_t mlen = strlen(g_model);
      if (mlen > kDeviceTypeWireSize - 4) mlen = kDeviceTypeWireSize - 4;
      memcpy(obytes->data() + 4, g_model, mlen);
      *inband_out = kDeviceTypeWireSize;
      return kIOReturnSuccess;
    }

    case kSelScopedSign: {
      if (inband.size() >= 2 && inband[0] <= 1u) {
        uint32_t mode = inband[0];
        uint32_t slen = inband[1];
        if (slen > kMaxLabel || 2u + slen > inband.size()) return kIOReturnBadArgument;
        if (cap < kScopedSize) return kIOReturnNoSpace;
        const uint8_t* scope = inband.data() + 2;
        const uint8_t* req = inband.data() + 2 + slen;
        size_t rlen = inband.size() - (2 + slen);
        ScopedBlob sb{};
        sign_scoped_with(&sb, mode, scope, slen, req, rlen, g_dev);
        obytes->resize(sizeof sb);
        memcpy(obytes->data(), &sb, sizeof sb);
        *inband_out = sizeof sb;
        g_scoped.fetch_add(1, std::memory_order_relaxed);
        return kIOReturnSuccess;
      }
      uint32_t relay_ret = kIOReturnUnsupported;
      if (try_userspace_relay(selector, inband, cap, &relay_ret, obytes)) {
        if (inband_out) *inband_out = static_cast<uint32_t>(obytes->size());
        return relay_ret;
      }
      if (inband_out) *inband_out = 0;
      obytes->clear();
      return kIOReturnUnsupported;
    }

    case kSelProvisioning: {
      if (cap < kStatusWordSize) return kIOReturnNoSpace;
      g_provisions.fetch_add(1, std::memory_order_relaxed);
      if (cap < kProvisioningFrame) {
        uint32_t word = (kIdentityVersion << 24) | (g_dev.store_keyed ? 1u : 0u);
        obytes->resize(kStatusWordSize);
        memcpy(obytes->data(), &word, kStatusWordSize);
        *inband_out = kStatusWordSize;
        return kIOReturnSuccess;
      }
      obytes->assign(kProvisioningFrame, 0);
      size_t hcopy = inband.size() < kProvisioningHead ? inband.size() : kProvisioningHead;
      if (hcopy) memcpy(obytes->data(), inband.data(), hcopy);
      IdentityBlob b{};
      sign_identity_with(&b, g_dev);
      memcpy(obytes->data() + kProvisioningHead, &b, sizeof b);
      uint32_t plen = sizeof b;
      int32_t status = 0;
      memcpy(obytes->data() + kProvisioningHead + sizeof b, &plen, 4);
      memcpy(obytes->data() + kProvisioningHead + sizeof b + 4, &status, 4);
      *inband_out = kProvisioningFrame;
      return kIOReturnSuccess;
    }

    case kSelCryptoRpc:
    default: {
      uint32_t relay_ret = kIOReturnUnsupported;
      if (try_userspace_relay(selector, inband, cap, &relay_ret, obytes)) {
        if (inband_out) *inband_out = static_cast<uint32_t>(obytes->size());
        return relay_ret;
      }
      if (inband_out) *inband_out = 0;
      obytes->clear();
      return kIOReturnUnsupported;
    }
  }
}

bool is_fairplay_daemon(const char* base) {
  return strcmp(base, "fairplayd.H2") == 0 || strcmp(base, "fairplayd.A2") == 0;
}

bool is_appleid_target(const char* base) {
  static const char* const kTargets[] = {
      "akd", "adid", "accountsd", "appstored", "appstored.real", "itunesstored",
      "amsaccountsd", "AppStore", "appleaccountd", "Preferences",
  };
  for (const char* t : kTargets) {
    if (strcmp(base, t) == 0) return true;
  }
  return false;
}

bool is_store_target(const char* base) {
  static const char* const kTargets[] = {
      "accountsd", "appstored", "appstored.real", "amsaccountsd",
      "itunesstored", "AppStore",
  };
  for (const char* t : kTargets) {
    if (strcmp(base, t) == 0) return true;
  }
  return false;
}

bool is_apple_services_binary(const char* guest_path) {
  if (!guest_path || !guest_path[0]) return false;
  const char* base = strrchr(guest_path, '/');
  base = base ? base + 1 : guest_path;
  if (strcmp(base, "sapd-ios") == 0) return false;
  static const char* const kTargets[] = {
      "accountsd", "appstored", "appstored.real", "akd", "amsaccountsd", "itunesstored",
      "itunescloudd", "jetpackassetd", "storekitd", "storekitagent", "gamed", "musicd",
      "networkserviceproxy", "AppStore", "MobileStore", "Preferences", "Weather", "weatherd",
      "weatherservicesd", "WeatherWidget", "weatherkitd", "WeatherKitAuthService",
      "com.apple.weatherkit.authservice", "Stocks", "StocksWidget", "StocksKitAuthService",
      "Music", "MusicWidgets", "amsengagementd", "appstorecomponentsd", "StoreKitUIService",
  };
  for (const char* t : kTargets) {
    if (strcmp(base, t) == 0) return true;
  }
  return false;
}

bool find_dyld_inject(const char* guest_path, std::string* out_libs) {
  if (!guest_path || !guest_path[0]) return false;
  const char* base = strrchr(guest_path, '/');
  base = base ? base + 1 : guest_path;
  if (strcmp(base, "sapd-ios") == 0) return false;

  std::string libs;
  auto add_if_present = [&](const std::string& p) {
    if (!host_file_exists(p.c_str())) return;
    if (!libs.empty()) libs.push_back(':');
    libs += p;
  };

  if (is_fairplay_daemon(base)) {
    add_if_present("/usr/libexec/liboneios-fairplay.dylib");
  }

  if (strcmp(base, "mobileactivationd") == 0) {
    add_if_present("/usr/libexec/liboneios-activation.dylib");
  }

  if (is_apple_services_binary(guest_path)) {
    add_if_present("/usr/libexec/libhakios-mescal.dylib");
  }

  if (is_appleid_target(base)) {
    add_if_present("/usr/libexec/liboneios-appleid.dylib");
  }

  if (is_store_target(base)) {
    add_if_present("/usr/libexec/libhakios-store.dylib");
  }

  add_if_present(std::string("/var/local/idroid/inject/") + base + ".dylib");

  if (libs.empty()) return false;
  if (out_libs) *out_libs = std::move(libs);
  return true;
}

}
