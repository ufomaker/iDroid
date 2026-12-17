// SPDX-License-Identifier: GPL-3.0-or-later

// Code signatures of guest executables: the identifier, team ID and entitlements from the
// Mach-O's embedded signature (LC_CODE_SIGNATURE superblob), for csops. Nothing is
// verified; the firmware's binaries are all platform binaries.
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>

#include "codesign_parse.h"
#include "darwin.h"
#include "log.h"
#include "path.h"
#include "pidfd.h"
#include "proc.h"
#include "fairplay.h"
#include "trap.h"

namespace idroid::trap {
namespace {

namespace d = idroid::darwin;

// Which file a signature was read from. A binary replaced at its path (an app reinstalled
// into its container) is another file, with a signature of its own; as on XNU, a process
// still running the old one keeps the old one's (proc::ExecImage).
struct FileId {
  uint64_t dev, ino, size;
  int64_t mtime_ns;
  bool operator==(const FileId& o) const {
    return dev == o.dev && ino == o.ino && size == o.size && mtime_ns == o.mtime_ns;
  }
};

FileId file_id(const struct stat& st) {
  return {static_cast<uint64_t>(st.st_dev), static_cast<uint64_t>(st.st_ino),
          static_cast<uint64_t>(st.st_size),
          static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec};
}

struct Sig : codesign_parse::ParsedSig {
  uint32_t hash;
  char path[path::kMax];
  FileId file;  // zero: nothing at the path
};

constexpr int kCache = 512;
std::mutex g_sig_mu;
Sig g_cache[kCache];
int g_next;
int g_count;

uint32_t path_hash(const char* s) {
  uint32_t h = 2166136261u;
  for (const auto* p = reinterpret_cast<const unsigned char*>(s); *p; ++p)
    h = (h ^ *p) * 16777619u;
  return h;
}

// A descriptor on the file a process runs (img), now that its path names another: the one
// the process holds (proc.cpp: record_exec_image), taken over with pidfd_getfd or reopened through
// /proc. -1 when neither is allowed, or the process holds no such file.
int open_image(const proc::ExecImage& img, const FileId& want) {
  if (img.fd < 0 || img.host_pid <= 0) return -1;
  int fd = -1;
  if (img.host_pid == getpid()) {
    fd = fcntl(img.fd, F_DUPFD_CLOEXEC, 0);
  } else {
    fd = pidfd::duplicate(img.host_pid, img.fd);
    if (fd < 0) {
      char p[64];
      snprintf(p, sizeof p, "/proc/%d/fd/%d", img.host_pid, img.fd);
      fd = open(p, O_RDONLY | O_CLOEXEC);
    }
  }
  struct stat st;
  if (fd >= 0 && (fstat(fd, &st) != 0 || !(file_id(st) == want))) {
    close(fd);
    fd = -1;
  }
  return fd;
}

Sig* find(uint32_t h, const char* guest_path, const FileId& file) {
  for (int i = 0; i < g_count; ++i) {
    Sig& c = g_cache[i];
    if (c.hash == h && c.file == file && strcmp(c.path, guest_path) == 0) return &c;
  }
  return nullptr;
}

// The signature of the executable at guest_path, or, given img, of the file a process
// started from it runs (which may since have been replaced at that path).
Sig* sig_of(const char* guest_path, const proc::ExecImage* img = nullptr) {
  const uint32_t h = path_hash(guest_path);
  const FileId ran = img ? FileId{img->dev, img->ino, img->size, img->mtime_ns} : FileId{};
  if (ran.ino)
    if (Sig* c = find(h, guest_path, ran)) return c;
  char hp[path::kMax];
  const bool resolved = path::resolve(guest_path, true, hp) == 0;
  struct stat st;
  FileId now = {};
  if (resolved && stat(hp, &st) == 0) now = file_id(st);
  int fd = -1;
  if (ran.ino && !(ran == now)) {
    fd = open_image(*img, ran);
    if (fd >= 0) now = ran;
    else  // answered from the file now at the path, as before images were tracked
      ILOG(kMissing, "csops: %s was replaced, and the old file host pid %d runs cannot be read",
           guest_path, img->host_pid);
  }
  if (fd < 0) {
    if (Sig* c = find(h, guest_path, now)) return c;
    if (resolved) fd = open(hp, O_RDONLY | O_CLOEXEC);
    if (fd >= 0 && fstat(fd, &st) == 0) now = file_id(st);
  }
  const int idx = g_next++ % kCache;
  if (g_count < kCache) ++g_count;
  Sig& s = g_cache[idx];
  codesign_parse::free_parsed_sig(&s);
  s = {};
  s.hash = h;
  snprintf(s.path, sizeof s.path, "%s", guest_path);
  s.file = now;
  if (fd >= 0) {
    codesign_parse::parse_macho_signature(fd, &s, /*eager_cdhash=*/false);
    close(fd);
  }
  return &s;
}

int copy_token(const void* start, uint32_t length, uint64_t usize, uint64_t uaddr) {
  uint8_t fake[8] = {};
  if (usize < 8) return d::ERANGE_;
  if (!start) {
    memcpy(reinterpret_cast<void*>(uaddr), fake, 8);
    return 0;
  }
  if (usize < length) {
    uint32_t l = __builtin_bswap32(length);
    memcpy(fake + 4, &l, 4);
    memcpy(reinterpret_cast<void*>(uaddr), fake, 8);
    return d::ERANGE_;
  }
  memcpy(reinterpret_cast<void*>(uaddr), start, length);
  return 0;
}

}  // namespace

// The value of an entitlement in a program's signature, read from the XML form
// (<key>NAME</key> followed by the value): "" when the entitlement is absent or false, the
// text of its first string when it is a string or a list of strings, "true" otherwise.
bool entitlement(const char* guest_path, const char* key, char* out, size_t cap) {
  out[0] = 0;
  // Asked of this process's own executable (its exec, its MIG calls): the file it runs.
  proc::ExecImage img;
  char own[path::kMax];
  const bool self = proc::image_of(proc::self_pid(), own, sizeof own, &img) && strcmp(own, guest_path) == 0;
  std::lock_guard<std::mutex> lock(g_sig_mu);
  const Sig* s = sig_of(guest_path, self ? &img : nullptr);
  if (!s->ents || s->ents_len <= 8) return false;
  char want[200];
  int n = snprintf(want, sizeof want, "<key>%s</key>", key);
  const char* p = static_cast<const char*>(memmem(s->ents + 8, s->ents_len - 8, want, static_cast<size_t>(n)));
  if (!p) return false;
  const char* end = reinterpret_cast<const char*>(s->ents) + s->ents_len;
  p += n;
  auto skip = [&](const char* tag) {
    while (p < end && (*p == ' ' || *p == '\n' || *p == '\t' || *p == '\r')) ++p;
    size_t len = strlen(tag);
    if (static_cast<size_t>(end - p) < len || memcmp(p, tag, len)) return false;
    p += len;
    return true;
  };
  if (skip("<false/>")) return false;
  skip("<array>");
  if (skip("<string>")) {
    const char* e = static_cast<const char*>(memmem(p, static_cast<size_t>(end - p), "</string>", 9));
    size_t len = e ? static_cast<size_t>(e - p) : 0;
    if (len >= cap) len = cap - 1;
    memcpy(out, p, len);
    out[len] = 0;
  } else {
    snprintf(out, cap, "true");
  }
  return true;
}

// csops(pid, ops, useraddr, usersize) / csops_audittoken(..., token)
Sys csops(Ctx&, const uint64_t* a) {
  int32_t pid = static_cast<int32_t>(a[0]);
  uint32_t ops = static_cast<uint32_t>(a[1]);
  uint64_t uaddr = a[2], usize = a[3];
  char gpath[path::kMax];
  proc::ExecImage img;
  if (!proc::image_of(pid ? pid : proc::self_pid(), gpath, sizeof gpath, &img)) return Sys::fail(d::ESRCH_);
  switch (ops) {
    case 0: {  // STATUS: as a hardened, validated platform binary: CS_VALID, HARD, KILL,
               // RESTRICT, ENFORCEMENT, REQUIRE_LV, ENTITLEMENTS_VALIDATED, DYLD_PLATFORM,
               // PLATFORM_BINARY, SIGNED (daemons trust entitlements only when validated)
      uint32_t flags = 0x1 | 0x100 | 0x200 | 0x800 | 0x1000 | 0x2000 | 0x4000 | 0x2000000 | 0x4000000 | 0x20000000;
      if (fairplay::find_dyld_inject(gpath, nullptr) || getenv("IDROID_ALLOW_DYLD_INSERT")) {
        flags = (flags & ~(0x800u | 0x2000u)) | 0x4u;
      }
      if (usize >= 4) memcpy(reinterpret_cast<void*>(uaddr), &flags, 4);
      return Sys::ok();
    }
    case 5: {  // CDHASH
      if (usize < 20) return Sys::fail(d::ERANGE_);
      std::lock_guard<std::mutex> lock(g_sig_mu);
      Sig* s = sig_of(gpath, &img);
      if (codesign_parse::ensure_cdhash(s)) memcpy(reinterpret_cast<void*>(uaddr), s->cdhash, 20);
      else memset(reinterpret_cast<void*>(uaddr), 0, 20);
      return Sys::ok();
    }
    case 6: {  // PIDOFFSET: Mach-O slice offset inside a fat binary (off_t)
      if (usize < 8) return Sys::fail(d::ERANGE_);
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      uint64_t off = s->slice_offset;
      memcpy(reinterpret_cast<void*>(uaddr), &off, 8);
      return Sys::ok();
    }
    case 10: {  // BLOB: embedded CS_SuperBlob (0xfade0cc0)
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      if (!s->superblob) return Sys::fail(d::ENOENT_);
      int e = copy_token(s->superblob, s->superblob_len, usize, uaddr);
      return e ? Sys::fail(e) : Sys::ok();
    }
    case 7: case 16: {  // ENTITLEMENTS_BLOB, DER_ENTITLEMENTS_BLOB
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      int e = ops == 7 ? copy_token(s->ents, s->ents_len, usize, uaddr) : copy_token(s->der, s->der_len, usize, uaddr);
      return e ? Sys::fail(e) : Sys::ok();
    }
    case 11: case 14: {  // IDENTITY, TEAMID
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      const char* id = ops == 11 ? s->ident : s->team;
      if (!id[0]) return Sys::fail(d::ENOENT_);
      if (usize < 8) return Sys::fail(d::ERANGE_);
      uint32_t idlen = static_cast<uint32_t>(strlen(id)) + 1, len = idlen + 8;
      uint8_t fake[8] = {};
      uint32_t l = __builtin_bswap32(len);
      memcpy(fake + 4, &l, 4);
      memcpy(reinterpret_cast<void*>(uaddr), fake, 8);
      if (usize < len) return Sys::fail(d::ERANGE_);
      memcpy(reinterpret_cast<uint8_t*>(uaddr) + 8, id, idlen);
      return Sys::ok();
    }
    case 17: {  // VALIDATION_CATEGORY: platform
      uint32_t cat = 1;
      if (usize >= 4) memcpy(reinterpret_cast<void*>(uaddr), &cat, 4);
      return Sys::ok();
    }
    case 1: case 2: case 3: case 8: case 9: case 12: case 13: case 15:
      return Sys::ok();  // mark/clear operations
    default:
      ILOG(kMissing, "csops op %u", ops);
      return Sys::fail(d::EINVAL_);
  }
}

}  // namespace idroid::trap
