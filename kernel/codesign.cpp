// SPDX-License-Identifier: GPL-3.0-or-later

// Code signatures of guest executables: the identifier, team ID and entitlements from the
// Mach-O's embedded signature (LC_CODE_SIGNATURE superblob), for csops. Nothing is
// verified; the firmware's binaries are all platform binaries.
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>

#include "codesign_parse.h"
#include "darwin.h"
#include "lock.h"
#include "log.h"
#include "path.h"
#include "pidfd.h"
#include "proc.h"
#include "trap.h"

#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#endif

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
  char* path;
  FileId file;  // zero: nothing at the path
};

constexpr int kCache = 512;
struct CacheState {
  int next;
  int count;
  Sig slots[kCache];
};

Lock g_sig_mu;
CacheState* g_state;
bool g_cache_wipe_on_fork;

CacheState* ensure_cache() {
  if (g_state) return g_state;
  const size_t bytes = (sizeof(CacheState) + 4095u) & ~size_t{4095};
  void* p = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p != MAP_FAILED) {
    g_cache_wipe_on_fork = (madvise(p, bytes, MADV_WIPEONFORK) == 0);
    g_state = static_cast<CacheState*>(p);
    return g_state;
  }
  g_cache_wipe_on_fork = false;
  g_state = static_cast<CacheState*>(calloc(1, sizeof(CacheState)));
  return g_state;
}

void free_sig_slot(Sig* s) {
  if (!s) return;
  free(s->path);
  s->path = nullptr;
  codesign_parse::free_parsed_sig(s);
}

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

Sig* find(CacheState* st, uint32_t h, const char* guest_path, const FileId& file) {
  for (int i = 0; i < st->count; ++i) {
    Sig& c = st->slots[i];
    if (c.hash == h && c.file == file && c.path && strcmp(c.path, guest_path) == 0) return &c;
  }
  return nullptr;
}

// Opens the file matching `want` (re-resolving guest_path, or falling back to img when replaced).
int open_sig_fd(const char* guest_path, const proc::ExecImage* img, const FileId& want) {
  char hp[path::kMax];
  if (path::resolve(guest_path, true, hp) == 0) {
    int fd = open(hp, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
      struct stat st;
      if (want.ino == 0 || (fstat(fd, &st) == 0 && file_id(st) == want)) return fd;
      close(fd);
    }
  }
  if (img && want.ino) return open_image(*img, want);
  return -1;
}

// The signature of the executable at guest_path, or, given img, of the file a process
// started from it runs (which may since have been replaced at that path).
Sig* sig_of(const char* guest_path, const proc::ExecImage* img = nullptr) {
  CacheState* cache = ensure_cache();
  const uint32_t h = path_hash(guest_path);
  const FileId ran = img ? FileId{img->dev, img->ino, img->size, img->mtime_ns} : FileId{};
  if (ran.ino)
    if (Sig* c = find(cache, h, guest_path, ran)) return c;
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
    if (Sig* c = find(cache, h, guest_path, now)) return c;
    if (resolved) fd = open(hp, O_RDONLY | O_CLOEXEC);
    if (fd >= 0 && fstat(fd, &st) == 0) now = file_id(st);
  }
  const int idx = cache->next++ % kCache;
  if (cache->count < kCache) ++cache->count;
  Sig& s = cache->slots[idx];
  free_sig_slot(&s);
  s = {};
  s.hash = h;
  s.path = strdup(guest_path);
  s.file = now;
  if (fd >= 0) {
    codesign_parse::parse_macho_signature(fd, &s, /*eager_cdhash=*/false, /*keep_superblob=*/false);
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

void codesign_before_fork() { g_sig_mu.lock(); }

void codesign_after_fork(bool child) {
  if (!child) {
    g_sig_mu.unlock();
    return;
  }
  new (&g_sig_mu) Lock();
  if (!g_cache_wipe_on_fork) g_state = nullptr;
}

// The value of an entitlement in a program's signature, read from the XML form
// (<key>NAME</key> followed by the value): "" when the entitlement is absent or false, the
// text of its first string when it is a string or a list of strings, "true" otherwise.
bool entitlement(const char* guest_path, const char* key, char* out, size_t cap) {
  out[0] = 0;
  // Asked of this process's own executable (its exec, its MIG calls): the file it runs.
  proc::ExecImage img;
  char own[path::kMax];
  const bool self = proc::image_of(proc::self_pid(), own, sizeof own, &img) && strcmp(own, guest_path) == 0;
  Hold lock(g_sig_mu);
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
      if (usize >= 4) memcpy(reinterpret_cast<void*>(uaddr), &flags, 4);
      return Sys::ok();
    }
    case 5: {  // CDHASH
      if (usize < 20) return Sys::fail(d::ERANGE_);
      Hold lock(g_sig_mu);
      Sig* s = sig_of(gpath, &img);
      bool ok = s->has_cdhash;
      if (!ok && s->cd_pending) {
        int fd = open_sig_fd(gpath, &img, s->file);
        ok = codesign_parse::ensure_cdhash(s, fd);
        if (fd >= 0) close(fd);
      }
      if (ok) memcpy(reinterpret_cast<void*>(uaddr), s->cdhash, 20);
      else memset(reinterpret_cast<void*>(uaddr), 0, 20);
      return Sys::ok();
    }
    case 6: {  // PIDOFFSET: Mach-O slice offset inside a fat binary (off_t)
      if (usize < 8) return Sys::fail(d::ERANGE_);
      Hold lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      uint64_t off = s->slice_offset;
      memcpy(reinterpret_cast<void*>(uaddr), &off, 8);
      return Sys::ok();
    }
    case 10: {  // BLOB: embedded CS_SuperBlob (0xfade0cc0)
      Hold lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      if (s->superblob_len == 0) return Sys::fail(d::ENOENT_);
      if (usize < 8) return Sys::fail(d::ERANGE_);
      if (usize < s->superblob_len) {
        uint8_t fake[8] = {};
        uint32_t l = __builtin_bswap32(s->superblob_len);
        memcpy(fake + 4, &l, 4);
        memcpy(reinterpret_cast<void*>(uaddr), fake, 8);
        return Sys::fail(d::ERANGE_);
      }
      int fd = open_sig_fd(gpath, &img, s->file);
      uint8_t* blob = nullptr;
      bool ok = codesign_parse::read_superblob(fd, *s, &blob);
      if (fd >= 0) close(fd);
      if (!ok) return Sys::fail(d::ENOENT_);
      int e = copy_token(blob, s->superblob_len, usize, uaddr);
      free(blob);
      return e ? Sys::fail(e) : Sys::ok();
    }
    case 7: case 16: {  // ENTITLEMENTS_BLOB, DER_ENTITLEMENTS_BLOB
      Hold lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      int e = ops == 7 ? copy_token(s->ents, s->ents_len, usize, uaddr) : copy_token(s->der, s->der_len, usize, uaddr);
      return e ? Sys::fail(e) : Sys::ok();
    }
    case 11: case 14: {  // IDENTITY, TEAMID
      Hold lock(g_sig_mu);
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
