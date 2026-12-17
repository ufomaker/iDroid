// SPDX-License-Identifier: GPL-3.0-or-later

#include "vm.h"

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <mutex>
#include <new>

#include "commpage.h"
#include "identity.h"
#include "lock.h"
#include "log.h"
#include "maps_reader.h"
#include "memobj.h"
#include "shm.h"

namespace idroid::vm {
namespace {

struct ReclaimRing {
  uint64_t addr = 0;
  uint64_t size = 0;
  uint32_t len = 0;
  uint32_t max_len = 0;
};
ReclaimRing g_reclaim;
Lock g_reclaim_lock;

constexpr uint64_t kMaxPages = (kGuestHiMax - kGuestLo) / kPage;
uint64_t g_bits[kMaxPages / 64];  // 1 = used
Lock g_lock;
uint64_t g_alloc_cur = 0;  // next-fit page cursor for kAllocHint
uint64_t g_heap_cur = 0;   // next-fit page cursor for kHeapRangeLo
std::atomic<uint64_t> g_used_pages{0};  // total 1-bits in g_bits (includes nesting range)

constexpr int kMaxRoRanges = 256;
Range g_ro_ranges[kMaxRoRanges];
int g_nro_ranges = 0;
uint64_t g_ro_lo = 0, g_ro_hi = 0;
std::atomic<bool> g_ro_dirty{false};

bool overlaps_ro_cache(uint64_t addr, uint64_t len) {
  int n = g_nro_ranges;
  if (!n || !len) return false;
  uint64_t end = addr + len;
  if (end <= g_ro_lo || addr >= g_ro_hi) return false;
  int lo = 0, hi = n;
  while (lo < hi) {
    int mid = (lo + hi) >> 1;
    if (g_ro_ranges[mid].hi <= addr) lo = mid + 1;
    else hi = mid;
  }
  return lo < n && g_ro_ranges[lo].lo < end;
}

bool any_used(uint64_t lo_addr, uint64_t hi_addr) {
  if (hi_addr <= lo_addr) return false;
  uint64_t p = (lo_addr - kGuestLo) / kPage;
  uint64_t end = (hi_addr - kGuestLo) / kPage;
  uint64_t w = p >> 6, w_end = end >> 6;
  if (w == w_end) {
    uint64_t mask = ((1ull << (end - p)) - 1) << (p & 63);
    return (g_bits[w] & mask) != 0;
  }
  if (p & 63) {
    if (g_bits[w] & (~0ull << (p & 63))) return true;
    ++w;
  }
  for (; w < w_end; ++w)
    if (g_bits[w]) return true;
  if (end & 63) {
    if (g_bits[w_end] & ((1ull << (end & 63)) - 1)) return true;
  }
  return false;
}

struct Guard {
  Hold h{g_lock};
};

// Returns the first used page index in [p, p + n), or UINT64_MAX if all n pages are free.
uint64_t first_used_in_range(uint64_t p, uint64_t n) {
  uint64_t end = p + n;
  uint64_t w = p >> 6, w_end = end >> 6;
  if (w == w_end) {
    uint64_t mask = ((1ull << n) - 1) << (p & 63);
    uint64_t v = g_bits[w] & mask;
    return v ? (w << 6) + static_cast<uint64_t>(__builtin_ctzll(v)) : UINT64_MAX;
  }
  if (p & 63) {
    uint64_t mask = ~0ull << (p & 63);
    uint64_t v = g_bits[w] & mask;
    if (v) return (w << 6) + static_cast<uint64_t>(__builtin_ctzll(v));
    ++w;
  }
  for (; w < w_end; ++w) {
    if (g_bits[w]) return (w << 6) + static_cast<uint64_t>(__builtin_ctzll(g_bits[w]));
  }
  if (end & 63) {
    uint64_t mask = (1ull << (end & 63)) - 1;
    uint64_t v = g_bits[w_end] & mask;
    if (v) return (w_end << 6) + static_cast<uint64_t>(__builtin_ctzll(v));
  }
  return UINT64_MAX;
}

void set_range_bits(uint64_t p, uint64_t n, bool v) {
  if (!n) return;
  uint64_t end = p + n;
  uint64_t w = p >> 6, w_end = end >> 6;
  uint64_t delta = 0;
  auto apply = [&](uint64_t idx, uint64_t mask) {
    uint64_t old = g_bits[idx];
    if (v) {
      uint64_t added = mask & ~old;
      if (added) {
        g_bits[idx] = old | mask;
        delta += static_cast<uint64_t>(__builtin_popcountll(added));
      }
    } else {
      uint64_t removed = mask & old;
      if (removed) {
        g_bits[idx] = old & ~mask;
        delta += static_cast<uint64_t>(__builtin_popcountll(removed));
      }
    }
  };
  if (w == w_end) {
    apply(w, ((1ull << (end - p)) - 1) << (p & 63));
  } else {
    if (p & 63) {
      apply(w, ~0ull << (p & 63));
      ++w;
    }
    const uint64_t fill = v ? ~0ull : 0ull;
    for (; w < w_end; ++w) {
      uint64_t old = g_bits[w];
      if (old != fill) {
        g_bits[w] = fill;
        delta += static_cast<uint64_t>(__builtin_popcountll(v ? ~old : old));
      }
    }
    if (end & 63) apply(w_end, (1ull << (end & 63)) - 1);
  }
  if (delta) {
    if (v) g_used_pages.fetch_add(delta, std::memory_order_relaxed);
    else g_used_pages.fetch_sub(delta, std::memory_order_relaxed);
  }
}

void set_range(uint64_t p, uint64_t n, bool v) { set_range_bits(p, n, v); }

// Clears allocator bits in [lo, hi) while leaving [kNestingStart, kNestingEnd) marked used,
// keeping the nesting range's bitmap pages untouched and shared across forks.
void clear_outside_nesting(uint64_t lo, uint64_t hi) {
  if (lo < kNestingStart) {
    uint64_t end = hi < kNestingStart ? hi : kNestingStart;
    set_range((lo - kGuestLo) / kPage, (end - lo) / kPage, false);
  }
  if (hi > kNestingEnd) {
    uint64_t start = lo > kNestingEnd ? lo : kNestingEnd;
    set_range((start - kGuestLo) / kPage, (hi - start) / kPage, false);
  }
}

}  // namespace

void reserve_all() {
  if (identity::mac()) g_guest_hi = kGuestHiMac;
  void* r = mmap(reinterpret_cast<void*>(kGuestLo), g_guest_hi - kGuestLo, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
  if (r != reinterpret_cast<void*>(kGuestLo))
    fatal("cannot reserve the guest range %#llx..%#llx: %s", (unsigned long long)kGuestLo,
          (unsigned long long)g_guest_hi, strerror(errno));
  // Keep the commpage nesting area out of the allocator.
  set_range((kNestingStart - kGuestLo) / kPage, (kNestingEnd - kNestingStart) / kPage, true);
  memobj::bump_maps_gen();
}

void reset() {
  memobj::reset_local();
  mmap(reinterpret_cast<void*>(kGuestLo), g_guest_hi - kGuestLo, PROT_NONE,
       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0);
  // (Not memset: untouched pages of the map stay shared with the parent.)
  clear_outside_nesting(kGuestLo, g_guest_hi);
  set_range((kNestingStart - kGuestLo) / kPage, (kNestingEnd - kNestingStart) / kPage, true);
  g_alloc_cur = 0;
  g_heap_cur = 0;
  new (&g_lock) Lock();
  g_reclaim = {};
  new (&g_reclaim_lock) Lock();
  memobj::bump_maps_gen();
}

void reset_keeping(const Range* kept, int nkept) {
  memobj::reset_local();
  uint64_t cur = kGuestLo;
  for (int i = 0; i < nkept; ++i) {
    if (kept[i].lo > cur) {
      if (any_used(cur, kept[i].lo)) {
        mmap(reinterpret_cast<void*>(cur), kept[i].lo - cur, PROT_NONE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0);
      }
      clear_outside_nesting(cur, kept[i].lo);
    }
    if (kept[i].hi > cur) cur = kept[i].hi;
  }
  if (cur < g_guest_hi) {
    if (any_used(cur, g_guest_hi)) {
      mmap(reinterpret_cast<void*>(cur), g_guest_hi - cur, PROT_NONE,
           MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0);
    }
    clear_outside_nesting(cur, g_guest_hi);
  }
  g_alloc_cur = 0;
  g_heap_cur = 0;
  new (&g_lock) Lock();
  g_reclaim = {};
  new (&g_reclaim_lock) Lock();
  set_range((kNestingStart - kGuestLo) / kPage, (kNestingEnd - kNestingStart) / kPage, true);
  for (int i = 0; i < nkept; ++i)
    set_range((kept[i].lo - kGuestLo) / kPage, (kept[i].hi - kept[i].lo) / kPage, true);
  memobj::bump_maps_gen();
}

void set_ro_cache_ranges(const Range* ranges, int nranges) {
  g_nro_ranges = nranges > kMaxRoRanges ? 0 : nranges;
  for (int i = 0; i < g_nro_ranges; ++i) g_ro_ranges[i] = ranges[i];
  g_ro_lo = g_nro_ranges ? g_ro_ranges[0].lo : 0;
  g_ro_hi = g_nro_ranges ? g_ro_ranges[g_nro_ranges - 1].hi : 0;
  g_ro_dirty.store(false, std::memory_order_relaxed);
}

void note_ro_cache_write(uint64_t addr, uint64_t len) {
  if (overlaps_ro_cache(addr, len)) g_ro_dirty.store(true, std::memory_order_relaxed);
}

bool ro_cache_dirty() { return g_ro_dirty.load(std::memory_order_relaxed); }
void clear_ro_cache_dirty() { g_ro_dirty.store(false, std::memory_order_relaxed); }

void mark(uint64_t addr, uint64_t len, bool v) {
  Guard g;
  uint64_t p = (addr - kGuestLo) / kPage, n = round_up(len) / kPage;
  set_range(p, n, v);
  if (!v) {
    if (g_alloc_cur == p + n) g_alloc_cur = p;
    if (g_heap_cur == p + n) g_heap_cur = p;
  }
}

bool is_free(uint64_t addr, uint64_t len) {
  if (!range_in_guest(addr, len)) return false;
  Guard g;
  uint64_t p = (addr - kGuestLo) / kPage, n = round_up(len) / kPage;
  return n == 0 || first_used_in_range(p, n) == UINT64_MAX;
}

uint64_t mapped_bytes() {
  constexpr uint64_t kNestingPages = (kNestingEnd - kNestingStart) / kPage;
  uint64_t used = g_used_pages.load(std::memory_order_relaxed);
  return (used > kNestingPages ? used - kNestingPages : 0) * kPage;
}

uint64_t allocate(uint64_t len, uint64_t hint, uint64_t align) {
  if (len == 0 || len > UINT64_MAX - (kPage - 1)) return 0;
  uint64_t n = round_up(len) / kPage;
  uint64_t top = (g_guest_hi - kGuestLo) / kPage;
  if (n == 0 || n > top) return 0;
  if (align < kPage) align = kPage;
  if ((align & (align - 1)) != 0 || align >= g_guest_hi) return 0;
  uint64_t step = align / kPage;
  constexpr uint64_t kBasePage = kGuestLo / kPage;
  auto align_up = [step](uint64_t x) -> uint64_t {
    if (step == 1) return x;
    uint64_t rem = (kBasePage + x) & (step - 1);
    return rem ? x + (step - rem) : x;
  };
  Guard g;
  auto search = [&](uint64_t from, uint64_t to) -> uint64_t {
    uint64_t p = align_up(from);
    while (p <= to && n <= to - p) {
      uint64_t w = p >> 6;
      uint64_t bit = p & 63;
      uint64_t rem = g_bits[w] >> bit;
      if (rem == (~0ull >> bit)) {
        uint64_t next_p = (w + 1) << 6;
        while (next_p <= to && n <= to - next_p && g_bits[next_p >> 6] == ~0ull) next_p += 64;
        p = align_up(next_p);
        continue;
      }
      if (rem & 1) {
        uint64_t next_p = p + static_cast<uint64_t>(__builtin_ctzll(~rem));
        p = align_up(next_p);
        continue;
      }
      uint64_t hit = first_used_in_range(p, n);
      if (hit == UINT64_MAX) {
        set_range(p, n, true);
        return kGuestLo + p * kPage;
      }
      uint64_t next_p = hit + 1;
      p = align_up(next_p);
    }
    return UINT64_MAX;
  };
  uint64_t h = hint < kGuestLo ? 0 : (round_down(hint) - kGuestLo) / kPage;
  if (h > top) h = top;
  uint64_t* cur = hint == kAllocHint ? &g_alloc_cur : (hint == kHeapRangeLo ? &g_heap_cur : nullptr);
  // Keep default-range allocations in [kAllocHint, kDefaultRangeEnd) before spilling above,
  // and heap-range allocations in [kHeapRangeLo, kHeapRangeHi) before spilling.
  uint64_t pref_hi = hint == kAllocHint ? (kDefaultRangeEnd - kGuestLo) / kPage
                   : (hint == kHeapRangeLo ? (kHeapRangeHi - kGuestLo) / kPage : top);
  uint64_t r = UINT64_MAX;
  if (cur && *cur >= h && *cur < pref_hi) {
    r = search(*cur, pref_hi);
    if (r == UINT64_MAX && *cur > h) {
      uint64_t wrap_hi = *cur + n < pref_hi ? *cur + n : pref_hi;
      r = search(h, wrap_hi);
    }
  } else {
    r = search(h, pref_hi);
  }
  // For default-range requests (hint == kAllocHint), search [kGuestLo, kAllocHint) before
  // spilling above kDefaultRangeEnd: [kGuestLo, kAllocHint) lies inside [kGuestLo, kDefaultRangeEnd)
  // and keeps map_anon() from failing with KERN_NO_SPACE (or do_mmap() from invading
  // vm.malloc_ranges / memobj remote slots at 0x400000000..0x500000000) once [kAllocHint,
  // kDefaultRangeEnd) fragments in large apps.
  if (r == UINT64_MAX && hint == kAllocHint && h) {
    uint64_t lo_hi = h + n < pref_hi ? h + n : pref_hi;
    r = search(0, lo_hi);
  }
  if (r == UINT64_MAX && pref_hi < top) r = search(pref_hi, top);
  if (r == UINT64_MAX && h) r = search(0, h + n < top ? h + n : top);
  if (r == UINT64_MAX) return 0;
  if (cur) {
    uint64_t end_p = (r - kGuestLo) / kPage + n;
    if (end_p >= h && end_p <= pref_hi) *cur = end_p;
  }
  return r;
}

void release(uint64_t addr, uint64_t len) {
  len = round_up(len);
  memobj::on_unmap(addr, len);
  note_ro_cache_write(addr, len);
  ILOG(kVm, "release %#llx+%#llx", (unsigned long long)addr, (unsigned long long)len);
  mmap(reinterpret_cast<void*>(addr), len, PROT_NONE,
       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0);
  mark(addr, len, false);
  memobj::bump_maps_gen();
}

bool is_heap_tag(uint32_t tag) {
  switch (tag) {
    case 2: case 3: case 4: case 7: case 9: case 12: case 13: case 42: case 43: case 45:
    case 51: case 53: case 70: case 88: case 89: case 100:
      return true;
    default:
      return false;
  }
}

int map_anon(uint64_t* addr_io, uint64_t size, uint64_t mask, uint32_t flags, int prot) {
  if (size == 0 || size > UINT64_MAX - (kPage - 1)) return 4;  // KERN_INVALID_ARGUMENT
  uint64_t len = round_up(size);
  if (!len) return 4;
  uint64_t addr = *addr_io;
  uint64_t align = kPage;
  if ((flags & 1) && mask >= kPage) {  // only the allocator needs an alignment
    const uint64_t addr_bits = (1ull << (64 - __builtin_clzll(g_guest_hi - 1))) - 1;
    const uint64_t eff_mask = mask & addr_bits;
    if (eff_mask >= kPage) {
      align = 1ull << (64 - __builtin_clzll(eff_mask));
      if (align >= g_guest_hi) return 3;  // KERN_NO_SPACE
    }
  }
  if (flags & 1) {  // VM_FLAGS_ANYWHERE
    bool heap = is_heap_tag(flags >> 24);
    uint64_t lo = heap ? kHeapRangeLo : kGuestLo, hi = heap ? kHeapRangeHi : kDefaultRangeEnd;
    uint64_t hint = (addr >= lo && addr < hi) ? addr : (heap ? kHeapRangeLo : kAllocHint);
    addr = allocate(len, hint, align);
    if (addr && (addr < lo || addr + len > hi)) {  // spilled out of its range
      mark(addr, len, false);
      addr = 0;
    }
    if (!addr) return 3;  // KERN_NO_SPACE
  } else if (addr < kGuestLo || (addr & (kPage - 1)) || (addr & mask)) {
    return 1;  // KERN_INVALID_ADDRESS
  } else if (!range_in_guest(addr, len)) {
    return 3;  // KERN_NO_SPACE (e.g. macOS libmalloc 40-bit fixed pointer-range probe)
  } else if (!(flags & 0x4000) && !is_free(addr, len)) {
    return 3;
  }
  if (!(flags & 1)) note_ro_cache_write(addr, len);
  memobj::on_unmap(addr, len);
  int lflags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
  if (len >= (256ull << 20)) lflags |= MAP_NORESERVE;
  if (mmap(reinterpret_cast<void*>(addr), len, prot, lflags, -1, 0) == MAP_FAILED) {
    if (flags & 1) mark(addr, len, false);
    return 3;
  }
  mark(addr, len, true);
  memobj::bump_maps_gen();
  *addr_io = addr;
  ILOG(kVm, "vm_map anon %#llx+%#llx flags %#x prot %d", (unsigned long long)addr,
       (unsigned long long)len, flags, prot);
  return 0;
}

namespace {

// Promotes a private file-backed [addr, addr + len) range into an anonymous private mapping
// with `target_prot` in one atomic mremap step so concurrent threads executing in the same
// 16 KiB page never fault and Android SELinux FILE__EXECMOD denials on dirtied app_data_file
// pages are avoided. Never used on MAP_SHARED mappings so shared alias coherence is preserved.
bool promote_private_exec_anon(void* at, uint64_t addr, uint64_t len, int target_prot) {
  void* copy = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (copy == MAP_FAILED) return false;
  memcpy(copy, at, len);
  if (mprotect(copy, len, target_prot) != 0 ||
      mremap(copy, len, len, MREMAP_MAYMOVE | MREMAP_FIXED, at) == MAP_FAILED) {
    munmap(copy, len);
    return false;
  }
  __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(addr + len));
  return true;
}

}  // namespace

int protect(uint64_t a, uint64_t size, int prot) {
  if (size == 0) return 0;
  uint64_t end;
  if (__builtin_add_overflow(a, size, &end) || end > UINT64_MAX - (kPage - 1)) return 1;
  uint64_t addr = round_down(a), len = round_up(end) - addr;
  if (!len) return 0;
  if (!range_in_guest(addr, len)) return 1;
  const bool ro_hit = overlaps_ro_cache(addr, len);
  if (prot & PROT_WRITE) note_ro_cache_write(addr, len);
  const bool check_exec_ro = ro_hit && (prot & PROT_WRITE) && !(prot & PROT_EXEC) && len <= (4ull << 20);
  memobj::Region cur_reg{};
  const bool was_exec_ro = check_exec_ro && memobj::region(addr, &cur_reg) && cur_reg.lo <= addr &&
                           addr + len <= cur_reg.hi && !cur_reg.shared && (cur_reg.prot & PROT_EXEC);
  memobj::on_protect(addr, len, prot);
  struct BumpOnExit {
    ~BumpOnExit() { memobj::bump_maps_gen(); }
  } bump;
  void* at = reinterpret_cast<void*>(addr);
  if (was_exec_ro) {
    // Keep PROT_EXEC intact while a live private dyld_shared_cache code page is made writable
    // so concurrent threads executing in the same 16 KiB page do not fault.
    int rwx = prot | PROT_EXEC;
    if (mprotect(at, len, rwx) == 0 || promote_private_exec_anon(at, addr, len, rwx)) return 0;
  }
  if (mprotect(at, len, prot) == 0) return 0;
  // Recover from Android SELinux EACCES (FILE__EXECMOD) when restoring PROT_EXEC on a dirtied
  // private file-backed mapping. Query /proc/self/maps lazily only on actual EACCES failure.
  if (errno == EACCES && (prot & PROT_EXEC) && len <= (16ull << 20) &&
      memobj::region(addr, &cur_reg) && cur_reg.lo <= addr && addr + len <= cur_reg.hi &&
      !cur_reg.shared) {
    if (cur_reg.prot & PROT_READ) {
      if (promote_private_exec_anon(at, addr, len, prot)) return 0;
    } else if (mprotect(at, len, PROT_READ) == 0) {
      if (promote_private_exec_anon(at, addr, len, prot)) return 0;
      mprotect(at, len, cur_reg.prot);
    }
  }
  return 2;  // KERN_PROTECTION_FAILURE
}

int deallocate(uint64_t a, uint64_t size) {
  if (size == 0) return 0;
  uint64_t end;
  if (__builtin_add_overflow(a, size, &end) || end > UINT64_MAX - (kPage - 1)) return 0;
  uint64_t addr = round_down(a), len = round_up(end) - addr;
  if (len && range_in_guest(addr, len)) release(addr, len);
  return 0;
}

bool write_code(uint64_t addr, const void* bytes, size_t n, bool cache_kept) {
  uint64_t page = round_down(addr), len = round_up(addr + n) - page;
  memobj::prepare_write(page, len);
  if (!cache_kept) note_ro_cache_write(page, len);
  void* at = reinterpret_cast<void*>(page);
  if (mprotect(at, len, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
    memcpy(reinterpret_cast<void*>(addr), bytes, n);
    mprotect(at, len, PROT_READ | PROT_EXEC);
  } else {
    void* copy = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (copy == MAP_FAILED) return false;
    memcpy(copy, at, len);
    memcpy(static_cast<char*>(copy) + (addr - page), bytes, n);
    if (mprotect(copy, len, PROT_READ | PROT_EXEC) != 0 ||
        mremap(copy, len, len, MREMAP_MAYMOVE | MREMAP_FIXED, at) == MAP_FAILED) {
      munmap(copy, len);
      return false;
    }
  }
  __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(addr + n));
  memobj::bump_maps_gen();
  return true;
}

// ---- memory mapped twice -------------------------------------------------------------------------

namespace {

// The range whose writers make_shareable holds, and when it let them go: a write fault
// taken while it held may reach its handler after.
std::mutex g_share_lock;  // one make_shareable at a time
std::atomic<uint64_t> g_held_lo{0}, g_held_hi{0};
std::atomic<uint32_t> g_holding{0};  // 1 while the range is held
std::atomic<int64_t> g_released_ns{0};

int64_t monotonic_ns() {
  timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1000000000ll + ts.tv_nsec;
}

bool pwrite_all(int fd, const uint8_t* buf, size_t len, uint64_t off) {
  size_t done = 0;
  while (done < len) {
    ssize_t n = pwrite(fd, buf + done, len - done, static_cast<off_t>(off + done));
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    done += static_cast<size_t>(n);
  }
  return true;
}

enum class ShareSource { kAlreadyShared, kPrivateAnon, kOther };

// Inspects /proc/self/maps under g_share_lock to verify what backs [addr, addr + len) right now:
// another concurrent remap may already have turned the range into a shared memfd mapping (whose
// fresh PTEs are not faulted in yet, so skipping absent PTEs would lose data), or part of the
// range may be file-backed.
ShareSource classify_share_source(uint64_t addr, uint64_t len) {
  int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return ShareSource::kOther;
  const uint64_t end = addr + len;
  uint64_t covered = addr;
  bool all_private_anon = true;
  bool already_shared = false;
  auto check_vma = [&](uint64_t lo, uint64_t hi, uint64_t, int prot, bool shared, const char* p) -> bool {
    if (hi <= covered) return true;
    if (lo > covered) {
      all_private_anon = false;
      return false;
    }
    if (lo <= addr && end <= hi && shared && (prot & PROT_READ)) {
      already_shared = true;
      return false;
    }
    while (*p == ' ' || *p == '\t') ++p;
    const bool anon = (*p == '\0' || *p == '[');
    if (shared || !(prot & PROT_READ) || !anon) {
      all_private_anon = false;
      return false;
    }
    covered = hi < end ? hi : end;
    return covered < end;
  };
  memobj::scan_maps_fd(fd, addr, check_vma);
  close(fd);
  if (already_shared) return ShareSource::kAlreadyShared;
  return (all_private_anon && covered >= end) ? ShareSource::kPrivateAnon : ShareSource::kOther;
}

// Copies only populated (present or swap-backed) host pages of private anonymous [addr, addr+len)
// into `fd` via /proc/self/pagemap so untouched pages stay sparse in the memfd while zram-swapped
// pages are still faulted in and preserved. Returns false if pagemap cannot be read.
bool copy_populated_pages(int fd, uint64_t addr, uint64_t len) {
  const long hpage_raw = sysconf(_SC_PAGESIZE);
  const uint64_t hpage = hpage_raw > 0 ? static_cast<uint64_t>(hpage_raw) : 4096ull;
  if (len < 4 * kPage || ((addr | len) & (hpage - 1)) != 0) return false;
  int pm = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
  if (pm < 0) return false;

  constexpr size_t kBatch = 2048;
  constexpr uint64_t kPresentOrSwap = (1ull << 63) | (1ull << 62);
  uint64_t entries[kBatch];
  const uint64_t total_pages = len / hpage;

  for (uint64_t base = 0; base < total_pages;) {
    const size_t batch = static_cast<size_t>(total_pages - base < kBatch ? total_pages - base : kBatch);
    const size_t want_bytes = batch * sizeof(uint64_t);
    const uint64_t pm_off = ((addr / hpage) + base) * sizeof(uint64_t);
    size_t got_bytes = 0;
    while (got_bytes < want_bytes) {
      ssize_t r = pread(pm, reinterpret_cast<uint8_t*>(entries) + got_bytes, want_bytes - got_bytes,
                        static_cast<off_t>(pm_off + got_bytes));
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) {
        close(pm);
        return false;
      }
      got_bytes += static_cast<size_t>(r);
    }

    size_t i = 0;
    while (i < batch) {
      if ((entries[i] & kPresentOrSwap) == 0) {
        ++i;
        continue;
      }
      size_t j = i + 1;
      while (j < batch && (entries[j] & kPresentOrSwap) != 0) ++j;
      const uint64_t off = (base + i) * hpage;
      const size_t chunk = (j - i) * static_cast<size_t>(hpage);
      if (!pwrite_all(fd, reinterpret_cast<const uint8_t*>(addr + off), chunk, off)) {
        for (uint64_t o = off; o < off + chunk; o += hpage)
          (void)!pwrite(fd, reinterpret_cast<const void*>(addr + o), static_cast<size_t>(hpage),
                        static_cast<off_t>(o));
      }
      i = j;
    }
    base += batch;
  }
  close(pm);
  return true;
}

}  // namespace

bool make_shareable(uint64_t addr, uint64_t len, int prot) {
  memobj::prepare_write(addr, len);
  memobj::forget_region(addr, len);
  note_ro_cache_write(addr, len);
  std::lock_guard<std::mutex> hold(g_share_lock);
  const ShareSource kind = classify_share_source(addr, len);
  if (kind == ShareSource::kAlreadyShared) return true;
  int fd = static_cast<int>(syscall(SYS_memfd_create, "ikernel-twice", 1 /*MFD_CLOEXEC*/));
  if (fd < 0) return false;
  if (ftruncate(fd, static_cast<off_t>(len)) != 0) {
    close(fd);
    return false;
  }
  void* at = reinterpret_cast<void*>(addr);
  g_held_lo = addr;
  g_held_hi = addr + len;
  g_holding = 1;
  // Read-only while its bytes move, so they are the same in the file as in the memory it
  // replaces.
  mprotect(at, len, PROT_READ);
  const bool sparse_ok = (kind == ShareSource::kPrivateAnon) && copy_populated_pages(fd, addr, len);
  if (!sparse_ok &&
      !pwrite_all(fd, static_cast<const uint8_t*>(at), static_cast<size_t>(len), 0)) {
    // Some of it cannot be read: page by page, and such a page stays zero.
    for (uint64_t o = 0; o < len; o += kPage)
      (void)!pwrite(fd, reinterpret_cast<void*>(addr + o), kPage, static_cast<off_t>(o));
  }
  const bool ok = mmap(at, len, prot, MAP_SHARED | MAP_FIXED, fd, 0) != MAP_FAILED;
  if (!ok) mprotect(at, len, prot);
  memobj::bump_maps_gen();
  close(fd);
  g_released_ns = monotonic_ns();
  g_holding = 0;
  syscall(SYS_futex, &g_holding, FUTEX_WAKE, INT_MAX, nullptr, nullptr, 0);
  return ok;
}

bool share_at(uint64_t src, uint64_t len, uint64_t dst) {
  memobj::on_unmap(dst, len);
  note_ro_cache_write(dst, len);
  // An old size of 0 maps a shared mapping's pages again and leaves the mapping where it is.
  bool ok = mremap(reinterpret_cast<void*>(src), 0, len, MREMAP_MAYMOVE | MREMAP_FIXED,
                   reinterpret_cast<void*>(dst)) != MAP_FAILED;
  memobj::bump_maps_gen();
  return ok;
}

bool write_held(uint64_t addr) {
  if (addr < g_held_lo.load() || addr >= g_held_hi.load()) return false;
  while (g_holding.load() == 1) shm::wait(&g_holding, 1, 100 * 1000000ll);
  // One taken while the range was held; a fault there long after it is another matter.
  return monotonic_ns() - g_released_ns.load() < 2 * 1000000000ll;
}

namespace {

struct ReclaimGuard {
  Hold h{g_reclaim_lock};
};

bool all_used(uint64_t addr, uint64_t len) {
  if (!range_in_guest(addr, len) || !len) return false;
  Guard g;
  uint64_t p = (addr - kGuestLo) / kPage, n = round_up(len) / kPage;
  for (uint64_t i = p; i < p + n; ++i) {
    if (!(g_bits[i >> 6] & (1ull << (i & 63)))) return false;
  }
  return true;
}

// Shared ring layout in iOS / macOS 27.2.1 libsystem_kernel (LP64):
//   offset  16 (0x10): uint32_t len, uint32_t max_len
//   offset  56 (0x38): atomic uint64_t last_sample_time
//   offset  64 (0x40): atomic uint64_t kernel_accounting_ts
//   offset  72 (0x48): atomic uint64_t bytes_reclaimable
//   offset  80 (0x50): atomic uint64_t min_bytes
//   offset  88 (0x58): atomic uint64_t head
//   offset  96 (0x60): atomic uint64_t busy
//   offset 104 (0x68): atomic uint64_t tail
//   offset 128 (0x80): entries[] (16 bytes each: address, size, behavior, pad[3])
constexpr uint64_t kReclaimMaxBufferSize = 128ull << 20;
constexpr uint64_t kReclaimHeaderSize = 128;
constexpr uint64_t kReclaimEntrySize = 16;
constexpr uint64_t kReclaimHeadOff = 88;
constexpr uint64_t kReclaimBusyOff = 96;
constexpr uint64_t kReclaimTailOff = 104;
constexpr uint8_t kReclaimActionFree = 1;
constexpr uint8_t kReclaimActionDeallocate = 2;
constexpr int kReclaimResourceShortage = static_cast<int>((0x8u << 26) | (1u << 14) | 6u);

struct ReclaimEntry {
  uint64_t address;
  uint32_t size;
  uint8_t behavior;
  uint8_t pad[3];
};
static_assert(sizeof(ReclaimEntry) == kReclaimEntrySize);

int reclaim_flush_locked(uint32_t max_entries, uint64_t* bytes_reclaimed_out) {
  *bytes_reclaimed_out = 0;
  if (!g_reclaim.addr || !g_reclaim.len) return 4;  // KERN_INVALID_ARGUMENT
  if (!all_used(g_reclaim.addr, g_reclaim.size)) return 1;  // KERN_INVALID_ADDRESS
  auto* base = reinterpret_cast<uint8_t*>(g_reclaim.addr);
  auto* head_p = reinterpret_cast<std::atomic<uint64_t>*>(base + kReclaimHeadOff);
  auto* busy_p = reinterpret_cast<std::atomic<uint64_t>*>(base + kReclaimBusyOff);
  auto* tail_p = reinterpret_cast<std::atomic<uint64_t>*>(base + kReclaimTailOff);
  auto* entries = reinterpret_cast<ReclaimEntry*>(base + kReclaimHeaderSize);

  uint64_t total_bytes = 0;
  uint32_t done = 0;
  int retries = 0;
  while (done < max_entries) {
    uint64_t head = head_p->load(std::memory_order_relaxed);
    uint64_t tail = tail_p->load(std::memory_order_acquire);
    if (head >= tail) break;
    if (tail - head > g_reclaim.len) return 4;  // corrupted ring indices
    uint64_t want = tail - head;
    if (want > max_entries - done) want = max_entries - done;
    if (want > 64) want = 64;
    uint64_t target = head + want;

    // Dekker handshake with userspace mach_vm_reclaim_try_cancel / try_enter.
    busy_p->store(target, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_seq_cst);
    uint64_t tail2 = tail_p->load(std::memory_order_relaxed);
    if (tail2 < target) {
      if (tail2 <= head) {
        busy_p->store(head, std::memory_order_release);
        if (++retries >= 4) break;
        continue;
      }
      target = tail2;
      busy_p->store(target, std::memory_order_relaxed);
      std::atomic_thread_fence(std::memory_order_seq_cst);
    }
    retries = 0;

    for (uint64_t id = head; id < target; ++id) {
      ReclaimEntry& slot = entries[id % g_reclaim.len];
      uint64_t addr = slot.address;
      uint32_t sz = slot.size;
      uint8_t act = slot.behavior;
      slot = {};
      if (!addr || !sz) continue;
      if (!range_in_guest(addr, sz)) continue;
      // Never reclaim the ring buffer itself or the commpage/nesting region.
      if (addr < g_reclaim.addr + g_reclaim.size && addr + sz > g_reclaim.addr) continue;
      if (addr < kNestingEnd && addr + sz > kNestingStart) continue;
      if (act == kReclaimActionFree) {
        uint64_t lo = round_up(addr), hi = round_down(addr + sz);
        if (hi > lo && !overlaps_ro_cache(lo, hi - lo) &&
            madvise(reinterpret_cast<void*>(lo), hi - lo, MADV_DONTNEED) == 0) {
          total_bytes += hi - lo;
        }
      } else if (act == kReclaimActionDeallocate) {
        uint64_t lo = round_down(addr), hi = round_up(addr + sz);
        if (hi > lo && !overlaps_ro_cache(lo, hi - lo) && deallocate(addr, sz) == 0) {
          total_bytes += hi - lo;
        }
      }
    }
    head_p->store(target, std::memory_order_release);
    done += static_cast<uint32_t>(target - head);
  }
  *bytes_reclaimed_out = total_bytes;
  return 0;
}

}  // namespace

int reclaim_allocate(uint32_t len, uint32_t max_len, uint64_t* addr_out,
                     uint64_t* timestamp_out) {
  if (!len || !max_len || max_len < len) return 4;  // KERN_INVALID_ARGUMENT
  constexpr uint64_t kMaxCap = (kReclaimMaxBufferSize - kReclaimHeaderSize) / kReclaimEntrySize;
  if (max_len > kMaxCap) return 3;  // KERN_NO_SPACE
  uint64_t bytes = round_up(kReclaimHeaderSize + static_cast<uint64_t>(max_len) * kReclaimEntrySize);
  if (!bytes || bytes > kReclaimMaxBufferSize) return 3;  // KERN_NO_SPACE
  ReclaimGuard g;
  if (g_reclaim.addr) return kReclaimResourceShortage;
  uint64_t addr = 0;
  int kr = map_anon(&addr, bytes, 0, 1 /*VM_FLAGS_ANYWHERE*/, PROT_READ | PROT_WRITE);
  if (kr) return kr;
  g_reclaim = {addr, bytes, len, max_len};
  *addr_out = addr;
  *timestamp_out = commpage::absolute_time();
  return 0;
}

int reclaim_flush(uint32_t max_entries, uint64_t* bytes_reclaimed_out,
                  uint64_t* timestamp_out) {
  ReclaimGuard g;
  int kr = reclaim_flush_locked(max_entries, bytes_reclaimed_out);
  if (!kr && timestamp_out) *timestamp_out = commpage::absolute_time();
  return kr;
}

int reclaim_resize(uint32_t new_len, uint64_t* bytes_reclaimed_out,
                   uint64_t* timestamp_out) {
  *bytes_reclaimed_out = 0;
  if (timestamp_out) *timestamp_out = 0;
  if (!new_len) return 4;  // KERN_INVALID_ARGUMENT
  ReclaimGuard g;
  if (!g_reclaim.addr) return 16;  // KERN_INVALID_TASK
  if (new_len > g_reclaim.max_len) return 3;  // KERN_NO_SPACE
  uint64_t new_size = round_up(kReclaimHeaderSize + static_cast<uint64_t>(new_len) * kReclaimEntrySize);
  if (!new_size || new_size > g_reclaim.size) return 3;  // KERN_NO_SPACE
  int kr = reclaim_flush_locked(UINT32_MAX, bytes_reclaimed_out);
  if (kr) return kr;
  g_reclaim.len = new_len;
  if (timestamp_out) *timestamp_out = commpage::absolute_time();
  return 0;
}

int reclaim_query(uint64_t* addr_out, uint64_t* size_out) {
  ReclaimGuard g;
  *addr_out = g_reclaim.addr;
  *size_out = g_reclaim.size;
  return 0;
}

// Accounting updates currently report 0 reclaimed bytes; actual reclamation is driven
// synchronously by explicit flush and resize calls.
int reclaim_update_accounting(uint64_t* bytes_reclaimed_out, uint64_t* timestamp_out) {
  ReclaimGuard g;
  if (!g_reclaim.addr) return 56;  // KERN_NOT_FOUND
  *bytes_reclaimed_out = 0;
  if (timestamp_out) *timestamp_out = commpage::absolute_time();
  return 0;
}

void before_fork() { g_lock.lock(); }

void after_fork() { g_lock.unlock(); }

void reset_reclaim_lock_after_fork() { new (&g_reclaim_lock) Lock(); }

}  // namespace idroid::vm
