// SPDX-License-Identifier: GPL-3.0-or-later

// Finds in the text of /proc/self/maps, taken in pieces, the first mapping that ends above an
// address, is not PROT_NONE and meets [guest_lo, guest_hi).
#pragma once
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <atomic>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef PROCMAP_QUERY
#define PROCFS_IOCTL_MAGIC 'f'
#define PROCMAP_QUERY _IOWR(PROCFS_IOCTL_MAGIC, 17, struct procmap_query)
enum procmap_query_flags {
  PROCMAP_QUERY_VMA_READABLE = 0x01,
  PROCMAP_QUERY_VMA_WRITABLE = 0x02,
  PROCMAP_QUERY_VMA_EXECUTABLE = 0x04,
  PROCMAP_QUERY_VMA_SHARED = 0x08,
  PROCMAP_QUERY_COVERING_OR_NEXT_VMA = 0x10,
  PROCMAP_QUERY_FILE_BACKED_VMA = 0x20,
};
struct procmap_query {
  uint64_t size;
  uint64_t query_flags;
  uint64_t query_addr;
  uint64_t vma_start;
  uint64_t vma_end;
  uint64_t vma_flags;
  uint64_t vma_page_size;
  uint64_t vma_offset;
  uint64_t inode;
  uint32_t dev_major;
  uint32_t dev_minor;
  uint32_t vma_name_size;
  uint32_t build_id_size;
  uint64_t vma_name_addr;
  uint64_t build_id_addr;
};
#endif

namespace idroid::memobj {

inline uint64_t parse_hex_u64(const char*& p, const char* e) {
  uint64_t v = 0;
  for (; p < e; ++p) {
    unsigned char c = static_cast<unsigned char>(*p);
    if (c >= '0' && c <= '9') v = (v << 4) | static_cast<uint64_t>(c - '0');
    else if (c >= 'a' && c <= 'f') v = (v << 4) | static_cast<uint64_t>(c - 'a' + 10);
    else if (c >= 'A' && c <= 'F') v = (v << 4) | static_cast<uint64_t>(c - 'A' + 10);
    else break;
  }
  return v;
}

// Parses one `/proc/*/maps` line span `[p, e)` without sscanf. If `hi <= min_hi`, returns
// false immediately after reading only the address range so lines below the target address
// are skipped without parsing permissions, offset, or path.
inline bool parse_maps_span(const char* p, const char* e, uint64_t min_hi, uint64_t* lo_out,
                            uint64_t* hi_out, int* prot_out, bool* shared_out, uint64_t* off_out,
                            const char** path_begin_out, const char** path_end_out) {
  while (e > p && (e[-1] == '\r' || e[-1] == '\n')) --e;
  const char* s = p;
  uint64_t lo = parse_hex_u64(p, e);
  if (p == s || p >= e || *p++ != '-') return false;
  s = p;
  uint64_t hi = parse_hex_u64(p, e);
  if (p == s || p >= e || *p++ != ' ') return false;
  if (hi <= min_hi) return false;
  if (e - p < 5) return false;
  const char* perm = p;
  int prot = (perm[0] == 'r' ? PROT_READ : 0) | (perm[1] == 'w' ? PROT_WRITE : 0) |
             (perm[2] == 'x' ? PROT_EXEC : 0);
  bool shared = (perm[3] == 's');
  p += 4;
  if (p >= e || *p++ != ' ') return false;
  s = p;
  uint64_t off = parse_hex_u64(p, e);
  if (p == s) return false;
  // Skip dev and inode fields.
  for (int skip = 0; skip < 2; ++skip) {
    while (p < e && *p == ' ') ++p;
    if (p >= e) break;
    while (p < e && *p != ' ' && *p != '\t') ++p;
  }
  while (p < e && (*p == ' ' || *p == '\t')) ++p;
  *lo_out = lo;
  *hi_out = hi;
  *prot_out = prot;
  *shared_out = shared;
  *off_out = off;
  *path_begin_out = p;
  *path_end_out = e;
  return true;
}

// Parses one NUL-terminated `/proc/*/maps` line without sscanf:
// "LO-HI PERM OFFSET DEV INODE [PATH]"
inline bool parse_maps_line(const char* line, uint64_t* lo_out, uint64_t* hi_out, int* prot_out,
                            bool* shared_out, uint64_t* off_out, const char** path_out) {
  const char* pe = nullptr;
  return parse_maps_span(line, line + strlen(line), 0, lo_out, hi_out, prot_out, shared_out,
                         off_out, path_out, &pe);
}

inline std::atomic<bool>& procmap_query_enabled() {
  static std::atomic<bool> enabled{true};
  return enabled;
}

// Streams VMAs on an open `/proc/*/maps` fd starting at the VMA covering or following `addr`.
// Uses Linux 6.11+ PROCMAP_QUERY ioctl (O(log VMA) maple-tree lookup in kernel) when
// available and permitted by SELinux, falling back automatically to fast text scanning.
// Returns true if PROCMAP_QUERY handled the query (whether or not a VMA matched); false
// means the caller should scan the fd as text from offset 0.
template <typename Visit>
bool try_procmap_query(int fd, uint64_t addr, Visit&& visit, uint64_t extra_flags = 0,
                       bool need_name = true) {
  if (!procmap_query_enabled().load(std::memory_order_relaxed)) return false;
  static thread_local char name_buf[4160];
  uint64_t cur = addr;
  bool any_ok = false;
  for (;;) {
    struct procmap_query q{};
    q.size = sizeof(q);
    q.query_flags = PROCMAP_QUERY_COVERING_OR_NEXT_VMA | extra_flags;
    q.query_addr = cur;
    if (need_name) {
      q.vma_name_addr = reinterpret_cast<uint64_t>(name_buf);
      q.vma_name_size = static_cast<uint32_t>(sizeof(name_buf));
      name_buf[0] = '\0';
    }
    int r;
    do {
      r = ioctl(fd, PROCMAP_QUERY, &q);
    } while (r < 0 && errno == EINTR);
    if (r < 0) {
      if (errno == ENOENT) return true;
      if (errno == ENOTTY || errno == ENOSYS || errno == EOPNOTSUPP || errno == EINVAL ||
          errno == EACCES || errno == EPERM) {
        procmap_query_enabled().store(false, std::memory_order_relaxed);
      }
      // If a later iteration hit E2BIG after already visiting earlier VMAs, do not replay
      // earlier VMAs via text fallback; only fall back cleanly before any visit.
      return any_ok;
    }
    any_ok = true;
    const char* name = "";
    if (need_name) {
      const size_t nsz = q.vma_name_size;
      if (nsz == 0) {
        name_buf[0] = '\0';
      } else if (nsz < sizeof(name_buf)) {
        name_buf[nsz] = '\0';
      } else {
        name_buf[sizeof(name_buf) - 1] = '\0';
      }
      name = name_buf;
    }
    const int prot = ((q.vma_flags & PROCMAP_QUERY_VMA_READABLE) ? PROT_READ : 0) |
                     ((q.vma_flags & PROCMAP_QUERY_VMA_WRITABLE) ? PROT_WRITE : 0) |
                     ((q.vma_flags & PROCMAP_QUERY_VMA_EXECUTABLE) ? PROT_EXEC : 0);
    const bool shared = (q.vma_flags & PROCMAP_QUERY_VMA_SHARED) != 0;
    if (!visit(q.vma_start, q.vma_end, q.vma_offset, prot, shared, name)) return true;
    if (q.vma_end <= cur) return true;
    cur = q.vma_end;
  }
}

// Fast text scan of an open `/proc/*/maps` fd, skipping lines with `hi <= min_hi` after
// parsing only the address range and using memchr('\n') over 32 KiB reads.
template <typename Visit>
void scan_maps_text(int fd, uint64_t min_hi, Visit&& visit, bool need_name = true) {
  static thread_local char chunk[32 << 10];
  static thread_local char line_buf[4160];
  static thread_local char name_buf[4160];
  size_t carried = 0;
  bool done = false;

  auto handle_span = [&](const char* p, const char* e) {
    uint64_t lo = 0, hi = 0, off = 0;
    int prot = 0;
    bool shared = false;
    const char *pb = nullptr, *pe = nullptr;
    if (!parse_maps_span(p, e, min_hi, &lo, &hi, &prot, &shared, &off, &pb, &pe)) return;
    const char* path = "";
    if (need_name && pe > pb) {
      size_t plen = static_cast<size_t>(pe - pb);
      if (plen >= sizeof(name_buf)) plen = sizeof(name_buf) - 1;
      memcpy(name_buf, pb, plen);
      name_buf[plen] = '\0';
      path = name_buf;
    }
    if (!visit(lo, hi, off, prot, shared, path)) done = true;
  };

  while (!done) {
    ssize_t got = read(fd, chunk, sizeof(chunk));
    if (got < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (got == 0) break;
    const char* cur = chunk;
    const char* end = chunk + got;
    if (carried) {
      const char* nl = static_cast<const char*>(memchr(cur, '\n', static_cast<size_t>(end - cur)));
      const size_t piece = nl ? static_cast<size_t>(nl - cur) : static_cast<size_t>(end - cur);
      const size_t room = sizeof(line_buf) - 1 - carried;
      const size_t copy = piece < room ? piece : room;
      if (copy) {
        memcpy(line_buf + carried, cur, copy);
        carried += copy;
      }
      if (!nl) continue;
      handle_span(line_buf, line_buf + carried);
      carried = 0;
      cur = nl + 1;
    }
    while (!done && cur < end) {
      const char* nl = static_cast<const char*>(memchr(cur, '\n', static_cast<size_t>(end - cur)));
      if (!nl) {
        const size_t rem = static_cast<size_t>(end - cur);
        const size_t copy = rem < sizeof(line_buf) - 1 ? rem : sizeof(line_buf) - 1;
        memcpy(line_buf, cur, copy);
        carried = copy;
        break;
      }
      handle_span(cur, nl);
      cur = nl + 1;
    }
  }
  if (!done && carried) handle_span(line_buf, line_buf + carried);
}

// Queries an open `/proc/*/maps` fd for VMAs ending above `min_hi`, using PROCMAP_QUERY
// when available and falling back to fast memchr-based text scanning otherwise.
template <typename Visit>
void scan_maps_fd(int fd, uint64_t min_hi, Visit&& visit, uint64_t extra_flags = 0,
                  bool need_name = true) {
  if (try_procmap_query(fd, min_hi, visit, extra_flags, need_name)) return;
  scan_maps_text(fd, min_hi, visit, need_name);
}

class MapsReader {
 public:
  MapsReader(uint64_t at, uint64_t guest_lo, uint64_t guest_hi) : at_(at), glo_(guest_lo), ghi_(guest_hi) {}

  // The next `n` bytes of the text; true once the mapping is found (the fields below).
  bool take(const char* text, size_t n) {
    const char* end = text + n;
    // The line the last piece ended in.
    if (kept_) {
      const char* nl = static_cast<const char*>(memchr(text, '\n', n));
      const size_t more = nl ? static_cast<size_t>(nl - text) : n;
      keep(text, more);
      if (!nl) return false;
      const size_t len = kept_;
      kept_ = 0;
      if (line(line_, line_ + len)) return true;
      text = nl + 1;
    }
    while (text < end) {
      const char* nl = static_cast<const char*>(memchr(text, '\n', static_cast<size_t>(end - text)));
      if (!nl) {
        keep(text, static_cast<size_t>(end - text));
        return false;
      }
      if (line(text, nl)) return true;
      text = nl + 1;
    }
    return false;
  }

  // Streams every non-PROT_NONE mapping in [guest_lo, guest_hi) ending above `at` to `fn()`,
  // returning true once a line at or past `guest_hi` is reached so reading can stop early.
  template <typename Fn>
  bool take_all(const char* text, size_t n, Fn&& fn) {
    const char* end = text + n;
    if (kept_) {
      const char* nl = static_cast<const char*>(memchr(text, '\n', n));
      const size_t more = nl ? static_cast<size_t>(nl - text) : n;
      keep(text, more);
      if (!nl) return false;
      const size_t len = kept_;
      kept_ = 0;
      if (past_hi(line_, line_ + len)) return true;
      if (line(line_, line_ + len)) fn(lo, hi, offset, prot, shared);
      text = nl + 1;
    }
    while (text < end) {
      const char* nl = static_cast<const char*>(memchr(text, '\n', static_cast<size_t>(end - text)));
      if (!nl) {
        keep(text, static_cast<size_t>(end - text));
        return false;
      }
      if (past_hi(text, nl)) return true;
      if (line(text, nl)) fn(lo, hi, offset, prot, shared);
      text = nl + 1;
    }
    return false;
  }

  uint64_t lo = 0, hi = 0, offset = 0;
  int prot = 0;  // as PROT_READ 1, PROT_WRITE 2, PROT_EXEC 4
  bool shared = false;

 private:
  void keep(const char* p, size_t n) {
    const size_t room = sizeof line_ - kept_;
    if (n > room) n = room;  // (a long path's end, which nothing here reads)
    memcpy(line_ + kept_, p, n);
    kept_ += n;
  }
  static uint64_t hex(const char*& p, const char* e) {
    uint64_t v = 0;
    for (; p < e; ++p) {
      if (*p >= '0' && *p <= '9') v = v << 4 | static_cast<uint64_t>(*p - '0');
      else if (*p >= 'a' && *p <= 'f') v = v << 4 | static_cast<uint64_t>(*p - 'a' + 10);
      else break;
    }
    return v;
  }
  bool past_hi(const char* p, const char* e) const {
    const uint64_t a = hex(p, e);
    return p < e && *p == '-' && a >= ghi_;
  }
  // "LO-HI PERM OFFSET ..."
  bool line(const char* p, const char* e) {
    const uint64_t a = hex(p, e);
    if (p == e || *p++ != '-') return false;
    const uint64_t b = hex(p, e);
    if (b <= at_ || b <= glo_ || a >= ghi_) return false;
    if (e - p < 7 || *p++ != ' ') return false;
    const char* perm = p;
    if (perm[0] == '-' && perm[1] == '-' && perm[2] == '-') return false;
    p += 5;
    lo = a < glo_ ? glo_ : a;
    hi = b;
    prot = (perm[0] == 'r' ? 1 : 0) | (perm[1] == 'w' ? 2 : 0) | (perm[2] == 'x' ? 4 : 0);
    shared = perm[3] == 's';
    offset = hex(p, e);
    return true;
  }

  const uint64_t at_, glo_, ghi_;
  char line_[256];
  size_t kept_ = 0;
};

}  // namespace idroid::memobj
