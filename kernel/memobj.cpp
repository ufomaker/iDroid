// SPDX-License-Identifier: GPL-3.0-or-later

#include "memobj.h"

#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <vector>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <vector>

#include "entry_maps.h"
#include "ipc.h"
#include "isa_compat.h"
#include "lock.h"
#include "log.h"
#include "maps_reader.h"
#include "path.h"
#include "proc.h"
#include "region_notes.h"
#include "shm.h"
#include "signals.h"
#include "vm.h"

namespace idroid::memobj {
namespace {

// An entry (a VM object, in XNU's terms) lives while a port names it or a process has it
// mapped. Ports are counted here; mappings are not (they end with munmap and with a
// process's death), so entries no port names are looked for in the processes' maps from
// time to time and the unmapped ones freed (collect()).
struct Entry {
  bool used;
  bool immutable;  // true => CoW snapshot (VM_COPY / vm_copy); clients always map MAP_PRIVATE
  int32_t owner;   // host pid of the process that made it
  int32_t ports;   // kernel-object ports naming it (and 1 while it is being made)
  int32_t backing; // > 0: sub-range view into g->entries[backing] (+1 in backing.ports); 0: owns mem-<i>
  uint64_t base;   // byte offset into backing's file (0 when backing == 0)
  uint64_t size;
  Ledger ledger;   // what mach_memory_entry_ownership may give away (memobj.h)
  uint32_t gen;    // slot generation; incremented on reuse/free for lock-free collect()
};

constexpr int kEntries = 4096;
constexpr int kRemoteMaps = 512;
constexpr uint64_t kRemoteLo = 0x410000000ull;  // inside unused [kDefaultRangeEnd, kHeapRangeLo) gap
constexpr uint64_t kRemoteHi = 0x4f0000000ull;
constexpr uint64_t kCowMinSize = 64 * 1024;  // minimum size for zero-copy CoW snapshots
constexpr uint64_t kHostPage = 4096;

struct RemoteMap {
  // 0 = free, 1 = pending (holds +1 ref on entry_id), 2 = busy (realizing/cancelling/trimming),
  // 3 = initializing under g->lock.
  std::atomic<uint32_t> state;
  std::atomic<int32_t> target_task;
  int32_t entry_id;
  int32_t prot;
  std::atomic<uint64_t> addr;
  std::atomic<uint64_t> end;  // exclusive upper bound (addr + len); trim updates only one endpoint
  uint64_t offset;
  bool copy;
  bool immutable;
};

struct Table {
  shm::Lock lock;
  int32_t used;        // entries in use
  int32_t collect_at;  // collect when `used` reaches this
  int32_t collect_owner_pid;
  int64_t collect_started_ns;
  uint64_t collect_token;
  uint64_t remote_cursor;
  int32_t remote_hint;
  Entry entries[kEntries];
  RemoteMap remote[kRemoteMaps];
};

Table* g;

// Per-process cache of memory-entry mappings and write-protected CoW snapshot ranges.
// Protected by a futex Lock that is never held across guest memory dereferences, so
// synchronous SIGSEGV fault handlers on the same thread cannot re-enter it.
struct LocalMap {
  uint64_t lo, hi;
  int entry_id;       // > 0: mem-<entry_id>; 0: transient write-guard during snapshot copy
  uint64_t file_off;  // offset into mem-<entry_id>
  int orig_prot;      // logical guest protection
  bool cow_ro;        // true => host mapping is write-protected (orig_prot & ~PROT_WRITE)
  bool shared;        // true => MAP_SHARED on mutable mem-<entry_id>
  bool immutable;     // true => entry_id is an immutable CoW snapshot
};

RegionNotes g_regions;

constexpr int kLocalMaps = 512;
LocalMap g_local[kLocalMaps];
int g_local_used = 0;
Lock g_local_lock;
std::atomic<uint32_t> g_local_count{0};
std::atomic<uint32_t> g_cow_count{0};

struct LocalGuard {
  Hold h{g_local_lock};
};

// Recently realized remote mappings and CoW ranges made writable. Allows a peer thread whose first-access
// SIGSEGV arrived before realization completed to retry once even after the pending slot is freed,
// while still letting genuine protection faults report SIGSEGV on the immediate second fault.
struct CompletedMapping {
  uint64_t lo, hi;
  uint64_t gen;  // 0 = empty
  int access;    // PROT_READ for a remote realization, PROT_WRITE for a CoW writer
};

constexpr int kCompletedMapping = 64;
CompletedMapping g_completed[kCompletedMapping];
uint32_t g_completed_next = 0;
uint64_t g_completed_gen = 0;
Lock g_completed_lock;
std::atomic<uint32_t> g_completed_count{0};

struct CompletedGuard {
  Hold h{g_completed_lock};
};

void record_completed_mapping(uint64_t lo, uint64_t hi, int access) {
  CompletedGuard cg;
  uint64_t gen = ++g_completed_gen;
  CompletedMapping& slot = g_completed[g_completed_next++ % kCompletedMapping];
  if (slot.gen == 0) g_completed_count.fetch_add(1, std::memory_order_relaxed);
  slot = {lo, hi, gen, access};
}

void invalidate_completed_mapping(uint64_t u0, uint64_t u1, int prot = PROT_NONE) {
  if (g_completed_count.load(std::memory_order_relaxed) == 0) return;
  CompletedGuard cg;
  for (int i = 0; i < kCompletedMapping; ++i) {
    CompletedMapping& s = g_completed[i];
    if (s.gen == 0 || (s.access & prot) || s.hi <= u0 || s.lo >= u1) continue;
    if (u0 <= s.lo && u1 >= s.hi) {
      s = {};
      g_completed_count.fetch_sub(1, std::memory_order_relaxed);
    } else if (u0 <= s.lo) {
      s.lo = u1;
    } else if (u1 >= s.hi) {
      s.hi = u0;
    } else {
      uint64_t right_hi = s.hi;
      uint64_t gen = s.gen;
      s.hi = u0;
      int idx = static_cast<int>(g_completed_next++ % kCompletedMapping);
      if (idx == i) idx = static_cast<int>(g_completed_next++ % kCompletedMapping);
      CompletedMapping& right = g_completed[idx];
      if (right.gen == 0) g_completed_count.fetch_add(1, std::memory_order_relaxed);
      right = {u1, right_hi, gen, s.access};
    }
  }
}

bool retry_completed_mapping(uint64_t fault_addr, int access) {
  if (g_completed_count.load(std::memory_order_relaxed) == 0) return false;
  uint64_t best_gen = 0;
  {
    CompletedGuard cg;
    for (int i = 0; i < kCompletedMapping; ++i) {
      const CompletedMapping& s = g_completed[i];
      if (s.access == access && s.gen > best_gen && fault_addr >= s.lo && fault_addr < s.hi) best_gen = s.gen;
    }
  }
  if (best_gen == 0) return false;
  static thread_local uint64_t tls_retry_page = 0;
  static thread_local uint64_t tls_retry_gen = 0;
  uint64_t page = fault_addr & ~(vm::kPage - 1);
  if (tls_retry_page == page && tls_retry_gen == best_gen) return false;
  tls_retry_page = page;
  tls_retry_gen = best_gen;
  return true;
}

// Async-signal-safe bounded wait for a peer thread realizing or trimming a pending remote slot.
bool wait_remote_slot(const RemoteMap& rm) {
  struct timespec ts {
    0, 100000  // 100 us
  };
  for (int spin = 0; spin < 2000; ++spin) {
    if (rm.state.load(std::memory_order_acquire) != 2) return true;
    nanosleep(&ts, nullptr);
  }
  return rm.state.load(std::memory_order_acquire) != 2;
}

inline void erase_slot_locked(int i) {
  if (i < 0 || i >= g_local_used) return;
  if (g_local[i].cow_ro) g_cow_count.fetch_sub(1, std::memory_order_relaxed);
  --g_local_used;
  if (i < g_local_used) g_local[i] = g_local[g_local_used];
  g_local[g_local_used] = {};
  g_local_count.store(static_cast<uint32_t>(g_local_used), std::memory_order_relaxed);
}

bool insert_slot_locked(const LocalMap& m) {
  if (g_local_used >= kLocalMaps) {
    // Evict a non-write-protected entry (safe: only loses fast-path reuse hint).
    int victim = -1;
    for (int i = 0; i < g_local_used; ++i) {
      if (!g_local[i].cow_ro) {
        victim = i;
        break;
      }
    }
    if (victim < 0) return false;
    erase_slot_locked(victim);
  }
  g_local[g_local_used++] = m;
  g_local_count.store(static_cast<uint32_t>(g_local_used), std::memory_order_relaxed);
  if (m.cow_ro) g_cow_count.fetch_add(1, std::memory_order_relaxed);
  return true;
}

// Removes or splits any LocalMap overlapping [lo, hi). If splitting a cow_ro entry cannot
// allocate a slot for the surviving right tail, unprotects that tail so no writable page
// is ever left write-protected without a LocalMap entry.
void remove_overlap_locked(uint64_t lo, uint64_t hi) {
  g_regions.forget(lo, hi);  // (what comes there instead is mapped over it directly)
  if (hi <= lo || g_local_used == 0) return;
  for (int i = g_local_used - 1; i >= 0; --i) {
    if (i >= g_local_used) continue;
    LocalMap& m = g_local[i];
    if (m.hi <= lo || m.lo >= hi) continue;
    if (lo <= m.lo && hi >= m.hi) {
      erase_slot_locked(i);
    } else if (lo <= m.lo) {
      uint64_t delta = hi - m.lo;
      m.lo = hi;
      m.file_off += delta;
    } else if (hi >= m.hi) {
      m.hi = lo;
    } else {
      LocalMap right = m;
      right.lo = hi;
      right.file_off += (hi - m.lo);
      m.hi = lo;
      if (!insert_slot_locked(right) && right.cow_ro && (right.orig_prot & PROT_WRITE)) {
        mprotect(reinterpret_cast<void*>(right.lo), right.hi - right.lo, right.orig_prot);
        bump_maps_gen();
      }
    }
  }
}

void ensure_table() {
  // The first use happens in the first process (launchd) before any fork that needs it;
  // creating it later in a child would not be seen by the others.
  static bool done = false;
  if (done) return;
  done = true;
  if (!g) g = shm::make<Table>();
}

// Entries live in files beside the guest root, so every process can open them by name
// (another process's memfd cannot be reopened through /proc under Android's policy).
void file_of(int i, char* out, size_t cap) {
  path::format_shm_mem(out, cap, path::shm_dir(), i);
}

// An fd for entry i in this process.
int fd_for(int i, bool rdonly = false) {
  Entry e;
  {
    shm::Hold h(g->lock);
    e = g->entries[i];
  }
  if (!e.used) return -1;
  int file_id = e.backing > 0 ? e.backing : i;
  char p[path::kMax + 64];
  file_of(file_id, p, sizeof p);
  int fd = open(p, (rdonly ? O_RDONLY : O_RDWR) | O_CLOEXEC);
  if (fd < 0) logf("ikernel: memory entry %d: open %s: %s", file_id, p, strerror(errno));
  return fd;
}

// Frees entry i: its file goes; pages still mapped somewhere stay with those mappings.
// Lock held.
void free_entry(int i) {
  int32_t b = g->entries[i].backing;
  if (b > 0 && b < kEntries) {
    __atomic_sub_fetch(&g->entries[b].ports, 1, __ATOMIC_ACQ_REL);
  } else {
    char p[path::kMax + 64];
    file_of(i, p, sizeof p);
    unlink(p);
  }
  g->entries[i].used = false;
  g->entries[i].backing = 0;
  g->entries[i].base = 0;
  ++g->entries[i].gen;
  g->used--;
}

bool scan_mapped_entries(bool (&mapped)[kEntries]) {
  int32_t pids[1024];
  int n = proc::host_pids(pids, 1024);
  bool complete = true;
  for (int k = 0; k < n && complete; ++k) {
    char p[64];
    path::format_proc_pid(p, sizeof p, pids[k], "/maps");
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
      // Gone is fine; a process that cannot be looked at may map anything.
      if (errno != ENOENT && errno != ESRCH) complete = false;
      continue;
    }
    complete = mark_mapped_entries(mapped, [fd](char* buf, size_t n) { return read(fd, buf, n); });
    close(fd);
  }
  return complete;
}

// Frees the entries that no port names and no process maps, scanning /proc/<pid>/maps outside
// the global cross-process g->lock.
void collect_unlocked(uint64_t claim_token = 0) {
  bool cand[kEntries] = {};
  uint32_t cand_gen[kEntries] = {};
  {
    shm::Hold h(g->lock);
    for (int i = 1; i < kEntries; ++i) {
      if (g->entries[i].used && g->entries[i].backing == 0 &&
          __atomic_load_n(&g->entries[i].ports, __ATOMIC_ACQUIRE) <= 0) {
        cand[i] = true;
        cand_gen[i] = g->entries[i].gen;
      }
    }
  }
  bool mapped[kEntries] = {};
  const bool complete = scan_mapped_entries(mapped);
  int freed = 0;
  int used = 0;
  {
    shm::Hold h(g->lock);
    if (complete) {
      // Free unreferenced sub-range views first so their backing refs drop in the same pass.
      for (int i = 1; i < kEntries; ++i)
        if (g->entries[i].used && g->entries[i].backing > 0 &&
            __atomic_load_n(&g->entries[i].ports, __ATOMIC_ACQUIRE) <= 0) {
          free_entry(i);
          ++freed;
        }
      for (int i = 1; i < kEntries; ++i)
        if (cand[i] && g->entries[i].used && g->entries[i].gen == cand_gen[i] &&
            g->entries[i].backing == 0 &&
            __atomic_load_n(&g->entries[i].ports, __ATOMIC_ACQUIRE) <= 0 && !mapped[i]) {
          free_entry(i);
          ++freed;
        }
    }
    // Next time when as many again have been made (a scan reads every process's maps).
    g->collect_at = g->used * 2 < 1024 ? 1024 : g->used * 2;
    if (g->collect_at > kEntries - 64) g->collect_at = kEntries - 64;
    if (claim_token != 0 && g->collect_token == claim_token) g->collect_owner_pid = 0;
    used = g->used;
  }
  ILOG(kVm, "memory entries: %d freed, %d in use%s", freed, used, complete ? "" : " (a process could not be read)");
}

uint64_t claim_threshold_collect() {
  struct timespec ts {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  const int64_t now_ns = static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
  const int32_t self = static_cast<int32_t>(getpid());
  shm::Hold h(g->lock);
  if (g->collect_at == 0) g->collect_at = 1024;
  if (g->used < g->collect_at) return 0;
  const int32_t owner = g->collect_owner_pid;
  if (owner != 0 &&
      (kill(owner, 0) == 0 || errno == EPERM) &&
      now_ns - g->collect_started_ns < 500000000LL) {
    return 0;
  }
  g->collect_owner_pid = self;
  g->collect_started_ns = now_ns;
  if (++g->collect_token == 0) ++g->collect_token;
  return g->collect_token;
}

// One more port names entry i. False if there is no such entry (any more).
bool retain(int i, bool* is_immutable = nullptr) {
  shm::Hold h(g->lock);
  if (i <= 0 || i >= kEntries || !g->entries[i].used) return false;
  __atomic_add_fetch(&g->entries[i].ports, 1, __ATOMIC_ACQ_REL);
  ++g->entries[i].gen;
  if (is_immutable) *is_immutable = g->entries[i].immutable;
  return true;
}

uint32_t port_for(int i) { return ipc::kobject_port(mig::Kobj::kMemEntry, static_cast<uint64_t>(i)); }

void reclaim_dead_remote() {
  if (!g) return;
  for (int i = 0; i < kRemoteMaps; ++i) {
    RemoteMap& rm = g->remote[i];
    if (rm.state.load(std::memory_order_acquire) != 1) continue;
    int target = rm.target_task.load(std::memory_order_relaxed);
    if (ipc::pid_of_task(target) >= 0) continue;
    uint32_t exp = 1;
    if (rm.state.compare_exchange_strong(exp, 2, std::memory_order_acq_rel)) {
      if (rm.target_task.load(std::memory_order_relaxed) == target) {
        int32_t eid = rm.entry_id;
        rm.state.store(0, std::memory_order_release);
        if (eid > 0 && eid < kEntries)
          __atomic_sub_fetch(&g->entries[eid].ports, 1, __ATOMIC_ACQ_REL);
      } else {
        rm.state.store(1, std::memory_order_release);
      }
    }
  }
}

// Private/immutable fallback when Android SELinux denies PROT_EXEC on an app_data_file
// backing file (/.ikernel-shm/mem-*). Restricted strictly to private (copy or immutable)
// mappings so mutable shared mappings never silently lose alias coherence.
bool map_private_exec_from_fd(int fd, uint64_t addr, uint64_t len, uint64_t offset, int prot) {
  void* staging = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (staging == MAP_FAILED) return false;
  for (uint64_t done = 0; done < len;) {
    ssize_t got = pread(fd, static_cast<uint8_t*>(staging) + done, len - done,
                        static_cast<off_t>(offset + done));
    if (got == 0) break;
    if (got < 0) {
      if (errno == EINTR) continue;
      munmap(staging, len);
      return false;
    }
    done += static_cast<uint64_t>(got);
  }
  __builtin___clear_cache(static_cast<char*>(staging), static_cast<char*>(staging) + len);
  if (mprotect(staging, len, prot) != 0) {
    munmap(staging, len);
    return false;
  }
  void* moved = mremap(staging, len, len, MREMAP_MAYMOVE | MREMAP_FIXED,
                       reinterpret_cast<void*>(addr));
  if (moved == MAP_FAILED) {
    munmap(staging, len);
    return false;
  }
  {
    LocalGuard lg;
    remove_overlap_locked(addr, addr + len);
  }
  bump_maps_gen();
  __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(addr + len));
  return true;
}

bool realize_remote_map(int32_t eid, uint64_t addr, uint64_t len, uint64_t offset, int prot,
                        bool copy, bool imm) {
  const bool use_private = copy || imm;
  char p[path::kMax + 64];
  file_of(eid, p, sizeof p);
  int fd = open(p, use_private ? (O_RDONLY | O_CLOEXEC) : (O_RDWR | O_CLOEXEC));
  if (fd < 0 && !use_private) fd = open(p, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  if (copy && !imm && (prot & PROT_EXEC)) {
    bool ok = map_private_exec_from_fd(fd, addr, len, offset, prot);
    close(fd);
    if (!ok) return false;
    vm::mark(addr, len, true);
    return true;
  }
  void* r = mmap(reinterpret_cast<void*>(addr), len, prot,
                 (use_private ? MAP_PRIVATE : MAP_SHARED) | MAP_FIXED, fd,
                 static_cast<off_t>(offset));
  if (r != MAP_FAILED) {
    close(fd);
    if (prot & PROT_EXEC)
      __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(addr + len));
    vm::mark(addr, len, true);
    bump_maps_gen();
    return true;
  }
  if (use_private && (prot & PROT_EXEC) && errno == EACCES) {
    bool ok = map_private_exec_from_fd(fd, addr, len, offset, prot);
    close(fd);
    if (!ok) return false;
    vm::mark(addr, len, true);
    return true;
  }
  close(fd);
  return false;
}

// Publishes a new pending slot for the right surviving half of a split remote mapping, retaining
// +1 reference on eid under g->lock (caller holds state == 2 on the original slot so eid is live).
bool publish_split_remote(int target_task, int32_t eid, int32_t prot, uint64_t addr, uint64_t len,
                          uint64_t offset, bool copy, bool imm) {
  for (int pass = 0; pass < 2; ++pass) {
    if (pass == 1) reclaim_dead_remote();
    shm::Hold h(g->lock);
    int start_idx = g->remote_hint % kRemoteMaps;
    if (start_idx < 0) start_idx = 0;
    for (int j = 0; j < kRemoteMaps; ++j) {
      int cand = (start_idx + j) % kRemoteMaps;
      if (g->remote[cand].state.load(std::memory_order_acquire) != 0) continue;
      g->remote_hint = (cand + 1) % kRemoteMaps;
      __atomic_add_fetch(&g->entries[eid].ports, 1, __ATOMIC_ACQ_REL);
      RemoteMap& nrm = g->remote[cand];
      nrm.state.store(3, std::memory_order_relaxed);
      nrm.target_task.store(target_task, std::memory_order_relaxed);
      nrm.entry_id = eid;
      nrm.prot = prot;
      nrm.addr.store(addr, std::memory_order_relaxed);
      nrm.end.store(addr + len, std::memory_order_relaxed);
      nrm.offset = offset;
      nrm.copy = copy;
      nrm.immutable = imm;
      nrm.state.store(1, std::memory_order_release);
      return true;
    }
  }
  return false;
}

int new_backing(uint64_t len, int* index, bool immutable, Ledger ledger = Ledger::kNone) {
  if (g->collect_at && g->used >= g->collect_at) {
    reclaim_dead_remote();
    if (uint64_t tok = claim_threshold_collect()) collect_unlocked(tok);
  }
  int idx = -1;
  for (int pass = 0; pass < 2 && idx < 0; ++pass) {
    if (pass == 1) collect_unlocked();
    shm::Hold h(g->lock);
    if (g->collect_at == 0) g->collect_at = 1024;
    for (int i = 1; i < kEntries; ++i)
      if (!g->entries[i].used) {
        uint32_t gen = g->entries[i].gen + 1;
        g->entries[i] = {true, immutable, static_cast<int32_t>(getpid()), 1, 0, 0, len, ledger, gen};
        idx = i;
        break;
      }
    if (idx >= 0) g->used++;
  }
  if (idx < 0) {
    logf("ikernel: out of memory entries");
    return -1;
  }
  char p[path::kMax + 64];
  mkdir(path::shm_dir(), 0777);
  file_of(idx, p, sizeof p);
  int fd = open(p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0 || ftruncate(fd, static_cast<off_t>(len)) != 0) {
    logf("ikernel: memory entry %d of %llu bytes: %s", idx, (unsigned long long)len, strerror(errno));
    if (fd >= 0) close(fd);
    shm::Hold h(g->lock);
    free_entry(idx);
    return -1;
  }
  *index = idx;
  return fd;
}

// Copy readable spans in bulk. The caller decides which faults leave zero-filled pages: the
// rest of the page src + off is in (src need not be page-aligned) is then zeros in dst.
template <typename Fault>
int read_guest_bytes(void* dst, uint64_t src, uint64_t len, Fault fault) {
  const pid_t self = getpid();
  uint64_t off = 0;
  while (off < len) {
    uint64_t rem = len - off;
    struct iovec local{static_cast<uint8_t*>(dst) + off, rem};
    struct iovec remote{reinterpret_cast<void*>(src + off), rem};
    ssize_t got = process_vm_readv(self, &local, 1, &remote, 1, 0);
    if (got > 0) {
      off += static_cast<uint64_t>(got);
      continue;
    }
    if (int kr = fault(src + off, got < 0 ? errno : EFAULT); kr) return kr;
    const uint64_t skip = std::min(len - off, kHostPage - ((src + off) & (kHostPage - 1)));
    memset(static_cast<uint8_t*>(dst) + off, 0, skip);
    off += skip;
  }
  return 0;
}

void safe_copy_from_guest(void* dst, uint64_t src, uint64_t len, int log_idx) {
  read_guest_bytes(dst, src, len, [&](uint64_t addr, int) {
    ILOG(kVm, "memory entry %d: page %#llx unreadable, left zero", log_idx,
         (unsigned long long)addr);
    return 0;
  });
}

// One line of /proc/self/maps: the host mapping containing an address.
struct MapInfo {
  uint64_t lo, hi, offset;
  int prot;
  bool shared;
  char path[path::kMax];
};

thread_local char g_maps_chunk[64 << 10];

// Streams host mappings from the first one intersecting or following addr.
template <typename Visit>
void visit_maps(uint64_t addr, Visit visit, bool need_name = true) {
  int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return;
  scan_maps_fd(fd, addr, visit, 0, need_name);
  close(fd);
}

bool map_info(uint64_t addr, MapInfo* out) {
  bool found = false;
  visit_maps(addr, [&](uint64_t lo, uint64_t hi, uint64_t off, int prot, bool shared, const char* p) {
    if (lo <= addr) {
      out->lo = lo;
      out->hi = hi;
      out->offset = off;
      out->prot = prot;
      out->shared = shared;
      while (*p == ' ') ++p;
      size_t plen = strlen(p);
      if (plen >= sizeof out->path) plen = sizeof out->path - 1;
      memcpy(out->path, p, plen);
      out->path[plen] = '\0';
      found = true;
    }
    return false;
  });
  return found;
}

// Fast lookup of a local memory-entry mapping covering [addr, addr + len).
bool find_local_covering(uint64_t addr, uint64_t len, LocalMap* out) {
  if (g_local_count.load(std::memory_order_relaxed) == 0) return false;
  LocalGuard lg;
  for (int i = 0; i < g_local_used; ++i) {
    const LocalMap& m = g_local[i];
    if (m.entry_id > 0 && m.lo <= addr && addr + len <= m.hi) {
      *out = m;
      return true;
    }
  }
  return false;
}

// A host VMA can cover multiple adjacent CoW records. Every byte must be logically writable.
bool writable_cow_range(uint64_t addr, uint64_t end) {
  if (g_cow_count.load(std::memory_order_relaxed) == 0) return false;
  LocalGuard lg;
  while (addr < end) {
    uint64_t next = addr;
    for (int i = 0; i < g_local_used; ++i) {
      const LocalMap& m = g_local[i];
      if (m.cow_ro && (m.orig_prot & PROT_WRITE) && m.lo <= addr && m.hi > addr) {
        next = m.hi;
        break;
      }
    }
    if (next == addr) return false;
    addr = next;
  }
  return true;
}

// What mach_vm_copy returns (kern_return_t).
constexpr int kKernInvalidAddress = 1;
constexpr int kKernProtectionFailure = 2;
constexpr int kKernResourceShortage = 6;
constexpr int kKernNoAccess = 8;

// kSnapshot: one private mapping, readable and writable, covers the destination, which a
// CoW snapshot may replace. kBytes: the bytes are copied into the mappings that are there.
enum class CopyTarget { kBytes, kSnapshot };

int mapping_access_failure(uint64_t addr, int prot) {
  // Free guest pages appear in the host's reserved range as PROT_NONE.
  if (prot == PROT_NONE && vm::is_free(vm::round_down(addr), vm::kPage)) return kKernInvalidAddress;
  return kKernProtectionFailure;
}

// A snapshot is a read-only private mapping of a memory entry's file until it is written:
// not for memory that cannot be read, nor code (a file in the app's data cannot be mapped
// executable there).
bool snapshot_prot(int prot) { return (prot & PROT_READ) && !(prot & PROT_EXEC); }

// Checks that every byte of the destination is mapped and writable (as XNU does before it
// overwrites any of it), and picks how a large aligned copy takes the bytes. *prot is the
// guest's protection of a kSnapshot destination.
int classify_copy_target(uint64_t dst, uint64_t size, CopyTarget* target, int* prot) {
  LocalMap local;
  if (find_local_covering(dst, size, &local)) {
    if (!(local.orig_prot & PROT_WRITE)) return kKernProtectionFailure;
    *target = local.shared || !snapshot_prot(local.orig_prot) ? CopyTarget::kBytes : CopyTarget::kSnapshot;
    *prot = local.orig_prot;
    return 0;
  }

  const uint64_t end = dst + size;
  for (int attempt = 0;; ++attempt) {
    uint64_t addr = dst, denied = 0;
    int kr = kKernInvalidAddress;  // if no mapping covers the next byte
    visit_maps(dst, [&](uint64_t lo, uint64_t hi, uint64_t, int host_prot, bool shared, const char*) {
      if (lo > addr) return false;
      const uint64_t next = std::min(hi, end);
      // A CoW snapshot keeps its pages read-only until they are written.
      const bool writable = (host_prot & PROT_WRITE) || writable_cow_range(addr, next);
      if (!writable) {
        denied = addr;
        kr = mapping_access_failure(addr, host_prot);
        return false;
      }
      if (next < end) {
        addr = next;
        return true;
      }
      // Only a whole private mapping, with its protection on the host, takes a snapshot.
      const bool whole = addr == dst && !shared && (host_prot & PROT_WRITE) && snapshot_prot(host_prot);
      *target = whole ? CopyTarget::kSnapshot : CopyTarget::kBytes;
      *prot = host_prot;
      kr = 0;
      return false;
    }, /*need_name=*/false);
    // make_shareable holds its range read-only while it moves the bytes: wait, then look again.
    if (kr == kKernProtectionFailure && attempt < 2 && vm::write_held(denied)) continue;
    return kr;
  }
}

// Reads the guest's [src, src + size) into bytes. Pages of a readable file mapping that lie
// past the file's end read as zeros; any other fault fails the copy.
int stage_source(void* bytes, uint64_t src, uint64_t size) {
  // Reuse the mapping lookup for repeated page faults in the same file-backed VMA.
  uint64_t file_end = 0;
  return read_guest_bytes(bytes, src, size, [&](uint64_t addr, int error) {
    if (error != EFAULT) return error == ENOMEM ? kKernResourceShortage : kKernInvalidAddress;
    if (addr < file_end) return 0;

    MapInfo mi;
    if (!map_info(addr, &mi)) return kKernInvalidAddress;
    if (!(mi.prot & PROT_READ)) return mapping_access_failure(addr, mi.prot);
    // Retain the existing zero-fill for faults within readable file mappings, including EOF.
    if (mi.path[0] != '/') return kKernInvalidAddress;
    file_end = mi.hi;
    return 0;
  });
}

// Why a write at addr faulted, as mach_vm_copy reports it.
int write_fault_reason(uint64_t addr) {
  MapInfo mi;
  if (!map_info(addr, &mi) || mi.lo > addr) return kKernInvalidAddress;
  // A writable mapping faults where its file no longer covers it.
  if (logical_prot(addr, mi.prot) & PROT_WRITE) return kKernInvalidAddress;
  return mapping_access_failure(addr, mi.prot);
}

// Writes [from, from + size) of ikernel's memory at the guest's dst, without faulting the
// host: a page that cannot be written ends it with the reason.
int write_guest_bytes(uint64_t dst, const void* from, uint64_t size) {
  const pid_t self = getpid();
  uint64_t off = 0;
  int retries = 0;
  while (off < size) {
    struct iovec target{reinterpret_cast<void*>(dst + off), size - off};
    struct iovec source{const_cast<uint8_t*>(static_cast<const uint8_t*>(from) + off), size - off};
    ssize_t got = process_vm_readv(self, &target, 1, &source, 1, 0);
    if (got > 0) {
      off += static_cast<uint64_t>(got);
      retries = 0;
      continue;
    }
    if (got < 0 && errno == ENOMEM) return kKernResourceShortage;
    // Where a guest store would have faulted into on_write_fault or make_shareable's wait:
    // a CoW guard taken since prepare_write, or a range make_shareable holds read-only.
    if (retries++ < 3 && (prepare_write(dst + off, size - off) || vm::write_held(dst + off))) continue;
    return write_fault_reason(dst + off);
  }
  return 0;
}

// Whether a store to every page of [addr, addr + len) would succeed now, asked of the host
// without storing anything: it faults the pages in for writing (Linux 5.14), which changes
// no byte and needs no read access. False where the host cannot say (an older kernel), or a
// page cannot be written: the mappings then tell which, and why.
bool writable_now(uint64_t addr, uint64_t len) {
  constexpr int kMadvPopulateWrite = 23;
  const uint64_t lo = addr & ~(kHostPage - 1);
  const uint64_t hi = (addr + len + kHostPage - 1) & ~(kHostPage - 1);
  const int saved_errno = errno;
  const bool ok = madvise(reinterpret_cast<void*>(lo), hi - lo, kMadvPopulateWrite) == 0;
  errno = saved_errno;
  return ok;
}

// Whether a store at addr would succeed now: the word there is put back as it is, in one step
// with reading it, so no byte changes and another thread's store is not undone. A write that
// on_write_fault or make_shareable's wait answers is one that succeeds.
bool can_store(uint64_t addr) {
  auto* word = reinterpret_cast<uint32_t*>(addr);
  uint32_t seen = 0;
  for (int faults = 0;;) {
    const int r = idroid_guest_cas32(word, &seen, seen);
    if (r > 0) return true;
    // Once more: another thread may have made it writable right before our fault was looked at.
    if (r < 0 && ++faults >= 2) return false;
  }
}

// The first byte of [lo, hi) that is in a copy nobody has written to yet; hi if none is.
uint64_t unwritten_copy(uint64_t lo, uint64_t hi) {
  if (g_cow_count.load(std::memory_order_relaxed) == 0) return hi;
  LocalGuard lg;
  for (int i = 0; i < g_local_used; ++i) {
    const LocalMap& m = g_local[i];
    if (m.cow_ro && (m.orig_prot & PROT_WRITE) && m.lo < hi && m.hi > lo) hi = std::max(m.lo, lo);
  }
  return hi;
}

// Why XNU does not zero the mapping at addr (a kern_return_t), or 0 if it does: it leaves a
// file as it is, whether the mapping is shared with it or private.
int zero_refusal(uint64_t addr, int prot, bool shared, const char* path) {
  if (!(logical_prot(addr, prot) & PROT_WRITE)) return mapping_access_failure(addr, prot);
  while (*path == ' ') ++path;
  if (*path != '/') return 0;  // anonymous
  // What is a file on the host only: shared anonymous memory, memory mapped twice, surfaces,
  // shared memory objects and memory entries (a copy too, once it is written to).
  if (!strncmp(path, "/dev/", 5) || !strncmp(path, "/memfd:", 7) || !strncmp(path, "/dmabuf", 7) ||
      strstr(path, "/.ikernel-shm/"))
    return 0;
  return shared ? kKernProtectionFailure : kKernNoAccess;
}

int zero_refused_at(uint64_t addr) {
  MapInfo mi;
  if (!map_info(addr, &mi)) return kKernInvalidAddress;
  const int kr = zero_refusal(addr, mi.prot, mi.shared, mi.path);
  return kr ? kr : kKernInvalidAddress;  // writable, and past the end of what it maps
}

// zero() for the writable pages [lo, hi) of whatever mappings are there, in order: each is
// written over, up to the first that is not to be zeroed.
int zero_mappings(uint64_t lo, uint64_t hi) {
  static const uint8_t zeroes[vm::kPage] = {};
  uint64_t at = lo;
  int kr = kKernInvalidAddress;
  visit_maps(lo, [&](uint64_t map_lo, uint64_t map_hi, uint64_t, int prot, bool shared, const char* path) {
    kr = map_lo > at ? kKernInvalidAddress : zero_refusal(at, prot, shared, path);
    const uint64_t end = std::min(map_hi, hi);
    while (!kr && at < end) {
      const uint64_t n = std::min(vm::round_down(at) + vm::kPage, end) - at;
      // All of the guest page or none of it: what it maps may end inside.
      for (uint64_t o = 0; !kr && o < n; o += kHostPage)
        if (!can_store(at + o)) kr = kKernInvalidAddress;
      if (!kr) kr = write_guest_bytes(at, zeroes, n);
      at += n;
    }
    return !kr && at < hi;
  });
  return kr;
}

// Reuse already faulted-in pages for repeated image copies. One buffer per process,
// with independent mappings for larger or concurrent copies so no caller waits.
alignas(kHostPage) uint8_t g_copy_stage[512 << 10];
std::atomic_flag g_copy_busy = ATOMIC_FLAG_INIT;

// Copies through a staging buffer: the whole source is read before any destination byte is
// written, since it may overlap or alias the destination, or fault. A destination the caller
// has not checked is checked here once the source is known to be good, unless it lies in one
// host page: a write there is whole or not at all. So a copy that cannot finish writes nothing.
int copy_bytes(uint64_t src, uint64_t size, uint64_t dst, bool dst_checked) {
  // A small copy stages on the stack: a mapping made and unmade per call costs more than it.
  constexpr uint64_t kStackStage = 16 << 10;
  alignas(16) uint8_t on_stack[kStackStage];
  uint8_t* bytes;
  if (size <= kStackStage) {
    bytes = on_stack;
  } else if (size <= sizeof g_copy_stage && !g_copy_busy.test_and_set(std::memory_order_acquire)) {
    bytes = g_copy_stage;
  } else {
    void* m = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return kKernResourceShortage;
    bytes = static_cast<uint8_t*>(m);
  }
  int kr = stage_source(bytes, src, size);
  const bool one_page = !((dst ^ (dst + size - 1)) & ~(kHostPage - 1));
  if (!kr) prepare_write(dst, size);
  if (!kr && !dst_checked && !one_page && !writable_now(dst, size)) {
    CopyTarget target;
    int prot;
    kr = classify_copy_target(dst, size, &target, &prot);
  }
  if (!kr) kr = write_guest_bytes(dst, bytes, size);
  if (bytes == g_copy_stage) g_copy_busy.clear(std::memory_order_release);
  else if (bytes != on_stack) munmap(bytes, size);
  return kr;
}

// Atomically registers a transient write-guard for [addr, addr + len) so any concurrent
// write while snapshotting flips the guard off (via on_write_fault). Returns true if the
// guard was installed and the range is now read-only.
bool begin_cow_guard(uint64_t addr, uint64_t len, int orig_prot) {
  if (orig_prot & PROT_EXEC) return false;
  LocalGuard lg;
  remove_overlap_locked(addr, addr + len);
  LocalMap m{addr, addr + len, 0, 0, orig_prot, true, false, true};
  if (!insert_slot_locked(m)) return false;
  if (orig_prot & PROT_WRITE) {
    if (mprotect(reinterpret_cast<void*>(addr), len, orig_prot & ~PROT_WRITE) != 0) {
      remove_overlap_locked(addr, addr + len);
      return false;
    }
  }
  bump_maps_gen();
  return true;
}

// Finalizes a cow_guard into a real MAP_PRIVATE | PROT_READ mapping on mem-<idx> if no
// concurrent write invalidated the guard during the snapshot copy.
void commit_cow_guard(uint64_t addr, uint64_t len, int idx, int fd, int orig_prot) {
  LocalGuard lg;
  int slot = -1;
  for (int i = 0; i < g_local_used; ++i) {
    if (g_local[i].lo == addr && g_local[i].hi == addr + len && g_local[i].entry_id == 0 && g_local[i].cow_ro) {
      slot = i;
      break;
    }
  }
  if (slot < 0) return;  // Concurrent writer already dirtied and unprotected the range.
  int ro_prot = orig_prot & ~PROT_WRITE;
  void* r = mmap(reinterpret_cast<void*>(addr), len, ro_prot, MAP_PRIVATE | MAP_FIXED, fd, 0);
  if (r == MAP_FAILED) {
    erase_slot_locked(slot);
    if (orig_prot & PROT_WRITE) mprotect(reinterpret_cast<void*>(addr), len, orig_prot);
    bump_maps_gen();
    return;
  }
  g_local[slot].entry_id = idx;
  g_local[slot].file_off = 0;
  g_local[slot].immutable = true;
  bump_maps_gen();
}

void abort_cow_guard(uint64_t addr, uint64_t len) {
  LocalGuard lg;
  for (int i = 0; i < g_local_used; ++i) {
    if (g_local[i].lo == addr && g_local[i].hi == addr + len && g_local[i].entry_id == 0 && g_local[i].cow_ro) {
      int orig = g_local[i].orig_prot;
      erase_slot_locked(i);
      if (orig & PROT_WRITE) mprotect(reinterpret_cast<void*>(addr), len, orig);
      bump_maps_gen();
      return;
    }
  }
}

// Allocates a sub-range view (or retains the root entry directly when whole-object)
// sharing the same backing file. imm_filter: -1 = any, 0 = mutable only, 1 = immutable only.
int new_view(int backing_id, uint64_t base_off, uint64_t len, int imm_filter) {
  if (g->collect_at && g->used >= g->collect_at) reclaim_dead_remote();
  int root_id = -1;
  uint64_t root_off = 0;
  bool root_immutable = false;
  Ledger root_ledger = Ledger::kNone;
  bool need_collect = false;
  {
    shm::Hold h(g->lock);
    if (backing_id <= 0 || backing_id >= kEntries || !g->entries[backing_id].used) return -1;
    const Entry& src = g->entries[backing_id];
    if (len == 0 || base_off > src.size || len > src.size - base_off) return -1;
    if (src.base > UINT64_MAX - base_off) return -1;
    root_id = src.backing > 0 ? src.backing : backing_id;
    root_off = src.base + base_off;
    if (root_id <= 0 || root_id >= kEntries || !g->entries[root_id].used) return -1;
    const Entry& root = g->entries[root_id];
    if (root_off > root.size || len > root.size - root_off) return -1;
    if (imm_filter == 0 && root.immutable) return -1;
    if (imm_filter == 1 && !root.immutable) return -1;
    // Pin root_id before collect_unlocked() may run so it cannot be reclaimed underneath us.
    __atomic_add_fetch(&g->entries[root_id].ports, 1, __ATOMIC_ACQ_REL);
    ++g->entries[root_id].gen;
    if (root_off == 0 && len == root.size) return root_id;
    root_immutable = root.immutable;
    root_ledger = root.ledger;
    if (g->collect_at == 0) g->collect_at = 1024;
    need_collect = g->used >= g->collect_at;
  }
  if (need_collect) {
    if (uint64_t tok = claim_threshold_collect()) collect_unlocked(tok);
  }
  int idx = -1;
  for (int pass = 0; pass < 2 && idx < 0; ++pass) {
    if (pass == 1) collect_unlocked();
    shm::Hold h(g->lock);
    for (int i = 1; i < kEntries; ++i)
      if (!g->entries[i].used) {
        uint32_t gen = g->entries[i].gen + 1;
        g->entries[i] = {true, root_immutable, static_cast<int32_t>(getpid()), 1, root_id, root_off,
                         len, root_ledger, gen};
        idx = i;
        break;
      }
    if (idx >= 0) g->used++;
  }
  if (idx < 0) {
    __atomic_sub_fetch(&g->entries[root_id].ports, 1, __ATOMIC_ACQ_REL);
    logf("ikernel: out of memory entries");
    return -1;
  }
  return idx;
}

}  // namespace

void init() { ensure_table(); }

namespace {

// The first mapping of the guest's that ends above `at`, from the host's map (the PROT_NONE
// reservation counts as unmapped). Uses Linux 6.11+ PROCMAP_QUERY for point probes so single
// queries after mmap/mprotect do not serialize the whole /proc/self/maps, and falls back to
// a per-thread full snapshot (invalidated via g_maps_gen) for multi-region walks or older kernels.
bool host_region(uint64_t at, Region* out) {
  struct MapsSnap {
    uint64_t gen = 0;
    uint64_t single_gen = 0;
    uint64_t ghi = 0;
    pid_t pid = 0;
    int single_probes = 0;
    std::vector<Region> regs;
  };
  thread_local MapsSnap snap;

  const uint64_t glo = vm::kGuestLo;
  const uint64_t ghi = vm::guest_hi();
  const uint64_t gen = g_maps_gen.load(std::memory_order_acquire);
  const pid_t pid = getpid();

  if (snap.gen != gen || snap.pid != pid || snap.ghi != ghi) {
    const int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    if (procmap_query_enabled().load(std::memory_order_relaxed)) {
      if (snap.single_gen == gen && snap.pid == pid && snap.ghi == ghi) {
        ++snap.single_probes;
      } else {
        snap.gen = 0;
        snap.single_gen = gen;
        snap.pid = pid;
        snap.ghi = ghi;
        snap.single_probes = 1;
      }
      if (snap.single_probes <= 4) {
        bool found = false;
        const uint64_t start = at > glo ? at : glo;
        if (try_procmap_query(
                fd, start,
                [&](uint64_t lo, uint64_t hi, uint64_t off, int prot, bool shared, const char*) {
                  if (lo >= ghi) return false;
                  if (prot == 0) return true;
                  const uint64_t clo = lo < glo ? glo : lo;
                  *out = {clo, hi, off, logical_prot(clo, prot), shared};
                  found = true;
                  return false;
                },
                0, /*need_name=*/false)) {
          close(fd);
          return found;
        }
      }
    }
    snap.regs.clear();
    MapsReader reader(0, glo, ghi);
    bool done = false;
    bool read_err = false;
    while (!done) {
      const ssize_t got = read(fd, g_maps_chunk, sizeof g_maps_chunk);
      if (got < 0) {
        if (errno == EINTR) continue;
        read_err = true;
        break;
      }
      if (got == 0) break;
      done = reader.take_all(g_maps_chunk, static_cast<size_t>(got),
                             [&](uint64_t lo, uint64_t hi, uint64_t off, int prot, bool shared) {
                               snap.regs.push_back({lo, hi, off, prot, shared});
                             });
    }
    close(fd);
    if (read_err) {
      snap.gen = 0;
      snap.regs.clear();
      return false;
    }
    snap.gen = gen;
    snap.ghi = ghi;
    snap.pid = pid;
  }

  auto it = std::upper_bound(snap.regs.begin(), snap.regs.end(), at,
                             [](uint64_t addr, const Region& r) { return addr < r.hi; });
  if (it == snap.regs.end()) return false;
  *out = {it->lo, it->hi, it->offset, logical_prot(it->lo, it->prot), it->shared};
  return true;
}

bool noted_region(uint64_t at, Region* out) {
  Region r{};
  if (!g_regions.find(at, &r.lo, &r.hi)) return false;
  r.prot = PROT_READ | PROT_WRITE;
  *out = r;
  return true;
}

}  // namespace

bool region(uint64_t at, Region* out) {
  if (noted_region(at, out)) return true;
  if (!host_region(at, out)) return false;
  // The host may have joined a noted block with its neighbours: the rest of that mapping is a region
  // of its own, or the blocks would be met twice by who goes from region to region.
  if (out->lo > at && noted_region(out->lo, out)) return true;
  g_regions.clip(out->lo > at ? out->lo : at, &out->lo, &out->hi);
  return true;
}

// Called with the IPC lock held: takes no lock of its own (an entry a port names is not
// freed under it, so the count is all that changes).
void port_gone(uint64_t index) {
  if (!g || index == 0 || index >= kEntries) return;
  __atomic_sub_fetch(&g->entries[index].ports, 1, __ATOMIC_ACQ_REL);
}

bool on_write_fault(uint64_t addr) {
  // Several threads can have taken the same protection fault before any
  // handler runs. Check for a completed change under the same lock as the
  // first writer, even when it removed the very last CoW guard.
  LocalGuard lg;
  for (int i = 0; i < g_local_used; ++i) {
    LocalMap& m = g_local[i];
    if (m.cow_ro && addr >= m.lo && addr < m.hi) {
      if (!(m.orig_prot & PROT_WRITE)) return false;
      uint64_t lo = m.lo, hi = m.hi;
      int prot = m.orig_prot;
      if (mprotect(reinterpret_cast<void*>(lo), hi - lo, prot) != 0) return false;
      record_completed_mapping(lo, hi, PROT_WRITE);
      erase_slot_locked(i);
      bump_maps_gen();
      return true;
    }
  }
  return retry_completed_mapping(addr, PROT_WRITE);
}

bool handle_write_fault(int sig, int si_code, uint64_t pc, uint64_t addr) {
  if (sig != SIGSEGV) return false;
  // Android 4.19 kernels with CONFIG_SPECULATIVE_PAGE_FAULT report multi-threaded write
  // permission faults as SEGV_MAPERR instead of SEGV_ACCERR. A delayed fault on a
  // recently restored mapping can retry once. Unmap invalidates that record.
  if (si_code != SEGV_ACCERR && si_code != SEGV_MAPERR) return false;
  if (pc == addr) return false;
  return on_write_fault(addr);
}

bool prepare_write(uint64_t addr, uint64_t len) {
  if (!len || g_cow_count.load(std::memory_order_relaxed) == 0) return false;
  uint64_t hi = addr + len;
  if (hi < addr) return false;
  bool changed = false;
  LocalGuard lg;
  for (int i = g_local_used - 1; i >= 0; --i) {
    LocalMap& m = g_local[i];
    if (m.cow_ro && (m.orig_prot & PROT_WRITE) && m.lo < hi && m.hi > addr) {
      uint64_t mlo = m.lo, mhi = m.hi;
      int prot = m.orig_prot;
      if (mprotect(reinterpret_cast<void*>(mlo), mhi - mlo, prot) != 0) continue;
      record_completed_mapping(mlo, mhi, PROT_WRITE);
      erase_slot_locked(i);
      changed = true;
    }
  }
  if (changed) bump_maps_gen();
  return changed;
}

void note_region(uint64_t addr, uint64_t len) { g_regions.add(addr, addr + vm::round_up(len)); }
void forget_region(uint64_t addr, uint64_t len) { g_regions.forget(addr, addr + len); }

void on_unmap(uint64_t addr, uint64_t len) {
  if (!len) return;
  bump_maps_gen();
  g_regions.forget(addr, addr + len);
  isa_compat::forget(addr, len);
  uint64_t u0 = addr, u1 = addr + len;
  if (g && u0 < kRemoteHi && u1 > kRemoteLo) {
    int self_task = ipc::current_task();
    int waited_slot = -1;
    for (int i = 0; i < kRemoteMaps; ++i) {
      RemoteMap& rm = g->remote[i];
      uint32_t st = rm.state.load(std::memory_order_acquire);
      if (st != 1 && st != 2) continue;
      if (rm.target_task.load(std::memory_order_relaxed) != self_task) continue;
      uint64_t m0 = rm.addr.load(std::memory_order_relaxed);
      uint64_t m1 = rm.end.load(std::memory_order_relaxed);
      if (m1 <= u0 || m0 >= u1) continue;
      if (st == 2) {
        if (wait_remote_slot(rm) && waited_slot != i) {
          waited_slot = i;
          --i;
        }
        continue;
      }
      uint32_t exp = 1;
      if (!rm.state.compare_exchange_strong(exp, 2, std::memory_order_acq_rel)) {
        if (exp == 2 && wait_remote_slot(rm) && waited_slot != i) {
          waited_slot = i;
          --i;
        }
        continue;
      }
      m0 = rm.addr.load(std::memory_order_relaxed);
      m1 = rm.end.load(std::memory_order_relaxed);
      if (rm.target_task.load(std::memory_order_relaxed) != self_task || m1 <= u0 || m0 >= u1) {
        rm.state.store(1, std::memory_order_release);
        continue;
      }
      int32_t eid = rm.entry_id;
      uint64_t offset = rm.offset;
      int32_t prot = rm.prot;
      bool copy = rm.copy;
      bool imm = rm.immutable;
      if (u0 <= m0 && u1 >= m1) {
        // Unmap covers the entire pending range.
        rm.state.store(0, std::memory_order_release);
        port_gone(static_cast<uint64_t>(eid));
      } else if (u0 <= m0) {
        // Prefix unmap: trim leading pages and advance backing offset (end stays constant).
        rm.addr.store(u1, std::memory_order_relaxed);
        rm.offset = offset + (u1 - m0);
        rm.state.store(1, std::memory_order_release);
      } else if (u1 >= m1) {
        // Suffix unmap: shrink upper bound, keeping leading addr and offset unchanged.
        rm.end.store(u0, std::memory_order_relaxed);
        rm.state.store(1, std::memory_order_release);
      } else {
        // Interior hole: split into [m0, u0) and [u1, m1) preserving both backing offsets.
        // If the pending table is full, realize [m0, m1) now so the caller's subsequent
        // PROT_NONE/MAP_FIXED overwrite leaves both surviving halves mapped at exact offsets.
        if (publish_split_remote(self_task, eid, prot, u1, m1 - u1, offset + (u1 - m0), copy, imm)) {
          rm.end.store(u0, std::memory_order_relaxed);
          rm.state.store(1, std::memory_order_release);
        } else {
          if (realize_remote_map(eid, m0, m1 - m0, offset, prot, copy, imm))
            record_completed_mapping(m0, m1, PROT_READ);
          rm.state.store(0, std::memory_order_release);
          port_gone(static_cast<uint64_t>(eid));
        }
      }
    }
  }
  invalidate_completed_mapping(u0, u1);
  if (g_local_count.load(std::memory_order_relaxed) == 0) return;
  LocalGuard lg;
  remove_overlap_locked(u0, u1);
}

void on_protect(uint64_t addr, uint64_t len, int new_prot) {
  if (!len) return;
  bump_maps_gen();
  g_regions.forget(addr, addr + len);  // (the host may yet refuse it: its map answers from now on)
  // write_code restores RX. Stop rewriting as soon as a mapping requests
  // any other protection, even if there are no CoW mappings to update.
  if (new_prot != (PROT_READ | PROT_EXEC)) isa_compat::forget(addr, len);
  if (!(new_prot & PROT_READ) || !(new_prot & PROT_WRITE))
    invalidate_completed_mapping(addr, addr + len, new_prot);
  if (g_local_count.load(std::memory_order_relaxed) == 0) return;
  uint64_t lo = addr, hi = addr + len;
  LocalGuard lg;
  if ((new_prot & PROT_WRITE) || !(new_prot & PROT_READ)) {
    // Becoming writable (may be dirtied without faulting) or unreadable: drop CoW/shared tracking.
    remove_overlap_locked(lo, hi);
    return;
  }
  // Remaining read-only (PROT_READ or PROT_READ|PROT_EXEC): keep cow_ro clean, update orig_prot.
  for (int i = g_local_used - 1; i >= 0; --i) {
    if (i >= g_local_used) continue;
    LocalMap& m = g_local[i];
    if (m.hi <= lo || m.lo >= hi) continue;
    if (lo <= m.lo && hi >= m.hi) {
      m.orig_prot = new_prot;
    } else {
      // Partial protect: remove and re-insert split pieces with updated orig_prot.
      LocalMap orig = m;
      erase_slot_locked(i);
      if (orig.lo < lo) {
        LocalMap left = orig;
        left.hi = lo;
        if (!insert_slot_locked(left) && left.cow_ro && (left.orig_prot & PROT_WRITE))
          mprotect(reinterpret_cast<void*>(left.lo), left.hi - left.lo, left.orig_prot);
      }
      LocalMap mid = orig;
      mid.lo = std::max(orig.lo, lo);
      mid.hi = std::min(orig.hi, hi);
      mid.file_off += (mid.lo - orig.lo);
      mid.orig_prot = new_prot;
      insert_slot_locked(mid);
      if (hi < orig.hi) {
        LocalMap right = orig;
        right.lo = hi;
        right.file_off += (hi - orig.lo);
        if (!insert_slot_locked(right) && right.cow_ro && (right.orig_prot & PROT_WRITE))
          mprotect(reinterpret_cast<void*>(right.lo), right.hi - right.lo, right.orig_prot);
      }
    }
  }
}

void reset_local() {
  bump_maps_gen();
  // Called during exec (single-threaded after fork): clear the spinlocks directly in case
  // another parent thread held them at the moment of fork(), matching vm::reset().
  isa_compat::forget_all();
  g_regions.reset(false);
  g_copy_busy.clear(std::memory_order_relaxed);
  new (&g_local_lock) Lock();
  memset(g_local, 0, sizeof g_local);
  g_local_used = 0;
  g_local_count.store(0, std::memory_order_relaxed);
  g_cow_count.store(0, std::memory_order_relaxed);
  new (&g_completed_lock) Lock();
  memset(g_completed, 0, sizeof g_completed);
  g_completed_next = 0;
  g_completed_gen = 0;
  g_completed_count.store(0, std::memory_order_relaxed);
}

void reset_lock_after_fork() {
  isa_compat::reset_after_fork();
  g_regions.reset(true);
  g_copy_busy.clear(std::memory_order_relaxed);
  new (&g_local_lock) Lock();
  new (&g_completed_lock) Lock();
  memset(g_completed, 0, sizeof g_completed);
  g_completed_next = 0;
  g_completed_gen = 0;
  g_completed_count.store(0, std::memory_order_relaxed);
}

int logical_prot(uint64_t addr, int host_prot) {
  if (g_cow_count.load(std::memory_order_relaxed) == 0) return host_prot;
  LocalGuard lg;
  for (int i = 0; i < g_local_used; ++i) {
    const LocalMap& m = g_local[i];
    if (m.cow_ro && addr >= m.lo && addr < m.hi) return m.orig_prot;
  }
  return host_prot;
}

bool uniform_logical_prot(uint64_t lo, uint64_t hi, int host_prot, int* out_prot) {
  if (g_cow_count.load(std::memory_order_relaxed) == 0) {
    *out_prot = host_prot;
    return true;
  }
  LocalGuard lg;
  bool seen_cow = false;
  int prot = host_prot;
  for (int i = 0; i < g_local_used; ++i) {
    const LocalMap& m = g_local[i];
    if (!m.cow_ro || m.hi <= lo || m.lo >= hi) continue;
    if (m.lo <= lo && hi <= m.hi) {
      *out_prot = m.orig_prot;
      return true;
    }
    if (!seen_cow) {
      prot = m.orig_prot;
      seen_cow = true;
    } else if (m.orig_prot != prot) {
      return false;
    }
  }
  if (seen_cow && prot != host_prot) return false;
  *out_prot = host_prot;
  return true;
}

int zero(uint64_t addr, uint64_t size) {
  // In steps: can_store brings memory in that nobody touched yet, and the step gives it back.
  constexpr uint64_t kStep = 256 * vm::kPage;
  const uint64_t end = addr + size;
  for (uint64_t at = addr; at < end;) {
    const uint64_t stop = std::min(end, at + kStep);
    const uint64_t copy = unwritten_copy(at, stop);
    uint64_t good = at;
    while (good < copy && can_store(good)) good += vm::kPage;
    // Private anonymous memory gives its pages back and reads as zeroes. The host refuses
    // MADV_FREE on any other, changing nothing of it: what that is decides.
    if (good > at && (madvise(reinterpret_cast<void*>(at), good - at, MADV_FREE) != 0 ||
                      madvise(reinterpret_cast<void*>(at), good - at, MADV_DONTNEED) != 0))
      if (int kr = zero_mappings(at, good)) return kr;
    if (good < stop) return good == copy ? kKernNoAccess : zero_refused_at(good);
    at = good;
  }
  return 0;
}

int vm_copy(uint64_t src, uint64_t size, uint64_t dst) {
  if (!size) return 0;
  if (!vm::range_in_guest(src, size) || !vm::range_in_guest(dst, size)) return kKernInvalidAddress;

  // Small, unaligned, or overlapping copies take the bytes.
  if (size < kCowMinSize || ((src | dst | size) & (vm::kPage - 1)) ||
      (src < dst + size && dst < src + size))
    return copy_bytes(src, size, dst, /*dst_checked=*/false);

  CopyTarget target;
  int dst_prot;
  if (int kr = classify_copy_target(dst, size, &target, &dst_prot); kr) return kr;
  if (target == CopyTarget::kBytes) return copy_bytes(src, size, dst, /*dst_checked=*/true);
  // The snapshot keeps the destination's protection, write-protected until it is written.
  const int snap_prot = dst_prot & ~PROT_WRITE;

  ensure_table();

  // Fast path 1: src is already backed by a clean immutable CoW snapshot in LocalMap.
  LocalMap sm;
  if (find_local_covering(src, size, &sm) && sm.cow_ro && sm.immutable) {
    bool imm = false;
    if (retain(sm.entry_id, &imm) && imm) {
      int fd = fd_for(sm.entry_id, /*rdonly=*/true);
      if (fd >= 0) {
        uint64_t foff = sm.file_off + (src - sm.lo);
        bool mapped_ok = false;
        {
          LocalGuard lg;
          remove_overlap_locked(dst, dst + size);
          LocalMap dm{dst, dst + size, sm.entry_id, foff, dst_prot, true, false, true};
          if (insert_slot_locked(dm)) {
            vm::note_ro_cache_write(dst, size);
            void* r = mmap(reinterpret_cast<void*>(dst), size, snap_prot, MAP_PRIVATE | MAP_FIXED,
                           fd, static_cast<off_t>(foff));
            if (r != MAP_FAILED) {
              mapped_ok = true;
            } else {
              remove_overlap_locked(dst, dst + size);
            }
          }
        }
        close(fd);
        port_gone(static_cast<uint64_t>(sm.entry_id));
        if (mapped_ok) {
          bump_maps_gen();
          ILOG(kVm, "vm_copy zero-copy %#llx+%#llx -> %#llx (entry %d)",
               (unsigned long long)src, (unsigned long long)size, (unsigned long long)dst, sm.entry_id);
          return 0;
        }
      } else {
        port_gone(static_cast<uint64_t>(sm.entry_id));
      }
    }
  }

  // Fast path 2: first large copy of a private readable mapping -> create ONE immutable
  // snapshot entry, remap both src (if private) and dst as MAP_PRIVATE|PROT_READ CoW.
  MapInfo mi;
  if (map_info(src, &mi) && mi.lo <= src && src + size <= mi.hi) {
    int src_prot = mi.prot;
    const bool uniform_src = uniform_logical_prot(src, src + size, mi.prot, &src_prot);
    const bool readable = uniform_src ? ((src_prot & PROT_READ) != 0) : ((mi.prot & PROT_READ) != 0);
    if (readable) {
      int idx = -1;
      int fd = new_backing(size, &idx, /*immutable=*/true);
      if (fd >= 0) {
        bool guarded = uniform_src && !mi.shared && begin_cow_guard(src, size, src_prot);
        void* tmp = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (tmp != MAP_FAILED) {
          safe_copy_from_guest(tmp, src, size, idx);
          munmap(tmp, size);

          if (guarded) commit_cow_guard(src, size, idx, fd, src_prot);

          bool dst_ok = false;
          {
            LocalGuard lg;
            remove_overlap_locked(dst, dst + size);
            LocalMap dm{dst, dst + size, idx, 0, dst_prot, true, false, true};
            if (insert_slot_locked(dm)) {
              vm::note_ro_cache_write(dst, size);
              void* r = mmap(reinterpret_cast<void*>(dst), size, snap_prot, MAP_PRIVATE | MAP_FIXED, fd, 0);
              if (r != MAP_FAILED) {
                dst_ok = true;
              } else {
                remove_overlap_locked(dst, dst + size);
              }
            }
          }
          close(fd);
          port_gone(static_cast<uint64_t>(idx));
          if (dst_ok) {
            bump_maps_gen();
            ILOG(kVm, "vm_copy snapshot %#llx+%#llx -> %#llx (new entry %d)",
                 (unsigned long long)src, (unsigned long long)size, (unsigned long long)dst, idx);
            return 0;
          }
        } else {
          if (guarded) abort_cow_guard(src, size);
          close(fd);
          port_gone(static_cast<uint64_t>(idx));
        }
      }
    }
  }

  return copy_bytes(src, size, dst, /*dst_checked=*/true);
}

int make_entry(uint64_t* size, uint64_t offset, uint32_t permission, uint32_t parent, uint32_t* name) {
  ensure_table();
  uint64_t len = vm::round_up(*size);
  if (!len) return 4;
  if (parent) {
    uint64_t pidx = 0;
    if (ipc::kobject_of(parent, &pidx) != mig::Kobj::kMemEntry) return 4;
    int idx = new_view(static_cast<int>(pidx), vm::round_down(offset), len, /*imm_filter=*/-1);
    if (idx < 0) return 4;
    *size = len;
    *name = port_for(idx);
    return 0;
  }

  const bool named_create = (permission & 0x020000 /*NAMED_CREATE*/) != 0;
  const bool want_copy = (permission & 0x200000 /*VM_COPY*/) != 0;
  uint64_t addr = 0;

  struct ShareSlice {
    uint64_t lo;
    uint64_t hi;
    int prot;
  };
  std::vector<ShareSlice> slices;
  bool any_exec_slice = false;
  bool need_exec_rw = false;

  if (!named_create) {
    addr = vm::round_down(offset);
    if (!vm::range_in_guest(addr, len)) return 1;

    // Check LocalMap FIRST (O(1), no /proc/self/maps scan, no throwaway backing file!).
    // Supports both whole-entry reuse and sub-range views into an existing shared/CoW entry.
    LocalMap lm;
    if (find_local_covering(addr, len, &lm)) {
      uint64_t sub_off = lm.file_off + (addr - lm.lo);
      if (want_copy && lm.cow_ro && lm.immutable) {
        int idx = new_view(lm.entry_id, sub_off, len, /*imm_filter=*/1);
        if (idx > 0) {
          *size = len;
          *name = port_for(idx);
          ILOG(kVm, "memory entry from %#llx: zero-copy shares immutable entry %d (+%#llx) as %d",
               (unsigned long long)offset, lm.entry_id, (unsigned long long)sub_off, idx);
          return 0;
        }
      } else if (!want_copy && lm.shared && !lm.immutable) {
        int idx = new_view(lm.entry_id, sub_off, len, /*imm_filter=*/0);
        if (idx > 0) {
          *size = len;
          *name = port_for(idx);
          ILOG(kVm, "memory entry from %#llx: shares entry %d (+%#llx) as %d",
               (unsigned long long)offset, lm.entry_id, (unsigned long long)sub_off, idx);
          return 0;
        }
      }
    }

    // Single /proc/self/maps pass for non-copy shared entries: simultaneously checks whether
    // [addr, addr + len) is already backed by a contiguous shared mem-* mapping (avoiding a
    // throwaway backing file) and collects VMA slices for the fallback share path.
    if (!want_copy) {
      prepare_write(addr, len);
      uint64_t cursor = addr;
      const uint64_t end = addr + len;
      bool covered = true;
      bool shared_ok = true;
      int shared_id = -1;
      uint64_t base_off = 0;
      visit_maps(addr, [&](uint64_t lo, uint64_t hi, uint64_t off, int host_prot, bool shared,
                           const char* p) {
        if (lo > cursor) {
          covered = false;
          shared_ok = false;
          return false;
        }
        if (hi <= cursor) return true;
        const uint64_t s_hi = std::min(hi, end);
        if (shared_ok) {
          const char* m = shared ? strstr(p, "/.ikernel-shm/mem-") : nullptr;
          if (!m || strstr(m, "(deleted)")) {
            shared_ok = false;
          } else {
            const int id = atoi(m + strlen("/.ikernel-shm/mem-"));
            const uint64_t slice_off = off + (cursor - lo);
            if (id <= 0) {
              shared_ok = false;
            } else if (shared_id < 0) {
              shared_id = id;
              base_off = slice_off;
            } else if (id != shared_id || slice_off != base_off + (cursor - addr)) {
              shared_ok = false;
            }
          }
        }
        if (host_prot == PROT_NONE) {
          for (uint64_t pg = cursor; pg < s_hi; pg += vm::kPage) {
            if (vm::is_free(pg, vm::kPage)) {
              covered = false;
              shared_ok = false;
              return false;
            }
          }
        }
        const int vprot = logical_prot(cursor, host_prot);
        const bool is_exec = (vprot & PROT_EXEC) != 0;
        const int sprot = is_exec ? (vprot | PROT_READ) : (PROT_READ | PROT_WRITE);
        if (is_exec) {
          any_exec_slice = true;
          if (sprot & PROT_WRITE) need_exec_rw = true;
        }
        if (!slices.empty() && slices.back().hi == cursor && slices.back().prot == sprot) {
          slices.back().hi = s_hi;
        } else {
          slices.push_back({cursor, s_hi, sprot});
        }
        cursor = s_hi;
        return cursor < end;
      });
      if (shared_ok && cursor >= end && shared_id > 0) {
        int idx = new_view(shared_id, base_off, len, /*imm_filter=*/0);
        if (idx > 0) {
          *size = len;
          *name = port_for(idx);
          ILOG(kVm, "memory entry from %#llx: shares mapped entry %d (+%#llx) as %d",
               (unsigned long long)offset, shared_id, (unsigned long long)base_off, idx);
          return 0;
        }
      }
      if (!covered || cursor < end || slices.empty()) return 1;  // KERN_INVALID_ADDRESS
    }
  }

  int idx = -1;
  const Ledger ledger = !named_create                    ? Ledger::kNone
                        : (permission & 0x040000 /*PURGABLE*/) ? Ledger::kPurgeable
                        : (permission & 0x002000 /*LEDGER_TAGGED*/) ? Ledger::kTagged
                                                                    : Ledger::kNone;
  int fd = new_backing(len, &idx, /*immutable=*/!named_create && want_copy, ledger);
  if (fd < 0) return 6;  // KERN_RESOURCE_SHORTAGE

  if (!named_create) {
    if (!want_copy && any_exec_slice) {
      // Probe shared executable mapping support on fd before modifying any caller VMA so
      // SELinux EACCES fails cleanly without partially replacing a multi-VMA range.
      bool allow_exec_rw = false;
      if (need_exec_rw) {
        void* p = mmap(nullptr, vm::kPage, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_SHARED, fd, 0);
        if (p != MAP_FAILED) {
          munmap(p, vm::kPage);
          allow_exec_rw = true;
        }
      }
      bool allow_exec_rx = allow_exec_rw;
      int probe_err = 0;
      if (!allow_exec_rx) {
        void* p = mmap(nullptr, vm::kPage, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
        if (p != MAP_FAILED) {
          munmap(p, vm::kPage);
          allow_exec_rx = true;
        } else {
          probe_err = errno;
        }
      }
      if (!allow_exec_rx) {
        close(fd);
        port_gone(static_cast<uint64_t>(idx));
        return probe_err == EACCES ? 2 : 1;
      }
      if (!allow_exec_rw) {
        for (auto& s : slices) {
          if (s.prot & PROT_EXEC) s.prot &= ~PROT_WRITE;
        }
      }
    }

    // If making a large VM_COPY snapshot from a private mapping, also CoW-guard src so any
    // repeat VM_COPY on the same unmodified buffer hits zero-copy too. Small VM_COPY
    // requests (< kCowMinSize) skip /proc/self/maps entirely.
    bool guarded = false;
    int orig_prot = PROT_READ | PROT_WRITE;
    if (want_copy && len >= kCowMinSize) {
      MapInfo src_mi{};
      if (map_info(addr, &src_mi) && src_mi.lo <= addr) {
        orig_prot = src_mi.prot;
        if (!(src_mi.prot & PROT_EXEC) && addr + len <= src_mi.hi &&
            !src_mi.shared && (src_mi.prot & PROT_READ)) {
          guarded = begin_cow_guard(addr, len, orig_prot);
        }
      }
    }

    void* tmp = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (tmp == MAP_FAILED) {
      if (guarded) abort_cow_guard(addr, len);
      close(fd);
      port_gone(static_cast<uint64_t>(idx));
      return 6;
    }
    safe_copy_from_guest(tmp, addr, len, idx);
    munmap(tmp, len);

    if (want_copy) {
      if (guarded) commit_cow_guard(addr, len, idx, fd, orig_prot);
    } else {
      // Shared extract (VM_SHARE or plain named entry): replace each VMA slice of the owner's
      // range with MAP_SHARED onto fd at its relative offset, preserving per-VMA PROT_EXEC.
      for (const auto& s : slices) {
        void* sr = mmap(reinterpret_cast<void*>(s.lo), s.hi - s.lo, s.prot,
                        MAP_SHARED | MAP_FIXED, fd, static_cast<off_t>(s.lo - addr));
        if (sr == MAP_FAILED) {
          const int err = errno;
          bump_maps_gen();
          close(fd);
          port_gone(static_cast<uint64_t>(idx));
          return err == EACCES ? 2 : 1;
        }
        if (s.prot & PROT_EXEC) {
          __builtin___clear_cache(reinterpret_cast<char*>(s.lo), reinterpret_cast<char*>(s.hi));
        }
      }
      vm::note_ro_cache_write(addr, len);
      LocalGuard lg;
      remove_overlap_locked(addr, addr + len);
      for (const auto& s : slices) {
        insert_slot_locked({s.lo, s.hi, idx, s.lo - addr, s.prot, false, true, false});
      }
      bump_maps_gen();
    }
  }

  close(fd);
  *size = len;
  *name = port_for(idx);  // takes over the reference the entry was made with
  ILOG(kVm, "memory entry %d: %#llx bytes (flags %#x) from %#llx", idx, (unsigned long long)len, permission,
       (unsigned long long)offset);
  return 0;
}

Ledger ledger_of(uint64_t index) {
  ensure_table();
  shm::Hold h(g->lock);
  if (index == 0 || index >= kEntries || !g->entries[index].used) return Ledger::kNone;
  return g->entries[index].ledger;
}

int map_entry(uint64_t index, uint64_t* addr_io, uint64_t size, uint64_t mask, uint32_t flags,
              uint64_t offset, bool copy, int cur_prot) {
  ensure_table();
  Entry e{};
  int file_id = static_cast<int>(index);
  uint64_t backing_size = 0;
  struct FilePin {
    int id = 0;
    void release() {
      if (id > 0) {
        __atomic_sub_fetch(&g->entries[id].ports, 1, __ATOMIC_ACQ_REL);
        id = 0;
      }
    }
    ~FilePin() { release(); }
  } file_pin;
  {
    shm::Hold h(g->lock);
    if (index == 0 || index >= kEntries) return 4;
    e = g->entries[index];
    if (e.used) {
      if (e.backing > 0) {
        file_id = e.backing;
        if (file_id >= kEntries || !g->entries[file_id].used) return 4;
        backing_size = g->entries[file_id].size;
      } else {
        backing_size = e.size;
      }
      // Pin file_id across lock drop + mmap installation so collect_unlocked() cannot unlink
      // or reclaim mem-<file_id> before the mapping is visible in /proc/<pid>/maps.
      __atomic_add_fetch(&g->entries[file_id].ports, 1, __ATOMIC_ACQ_REL);
      ++g->entries[file_id].gen;
      file_pin.id = file_id;
    }
  }
  if (!e.used) return 4;
  if (size > UINT64_MAX - (vm::kPage - 1)) return 4;
  if (!size) size = e.size > offset ? e.size - offset : 0;
  uint64_t len = vm::round_up(size);
  if (!len) return 4;
  if (e.backing > 0) {
    if (offset > e.size || len > e.size - offset || e.base > UINT64_MAX - offset) return 4;
  } else if (offset > UINT64_MAX - len) {
    return 4;
  }

  const uint64_t file_off = e.base + offset;
  const bool use_private = copy || e.immutable;
  const bool need_grow = e.backing == 0 && file_off + len > backing_size;
  int fd = fd_for(file_id, /*rdonly=*/use_private && !need_grow);
  if (fd < 0) return 4;
  // The mapping may reach past the object's end (rounded sizes, offsets into it): grow
  // the file so those pages read as zeros instead of raising SIGBUS.
  if (need_grow) {
    struct stat st;
    if (fstat(fd, &st) == 0 && static_cast<uint64_t>(st.st_size) < file_off + len)
      (void)ftruncate(fd, static_cast<off_t>(file_off + len));
  }
  uint64_t addr = *addr_io;
  // Reserve the range like an anonymous allocation, then put the object there.
  int kr = vm::map_anon(&addr, len, mask, flags, PROT_NONE);
  if (kr) { close(fd); return kr; }
  int prot = cur_prot ? cur_prot : PROT_READ;
  // A copy=true mapping of a mutable (!e.immutable) entry must not share page-cache pages
  // with MAP_SHARED writers (Linux MAP_PRIVATE on a file observes MAP_SHARED writes to
  // clean RX pages); materialize copy=true executable snapshots into anonymous pages up front,
  // and also fall back to anonymous pages when SELinux refuses MAP_PRIVATE PROT_EXEC on
  // immutable app_data_file entries with EACCES.
  if (copy && !e.immutable && (prot & PROT_EXEC)) {
    bool ok = map_private_exec_from_fd(fd, addr, len, file_off, prot);
    close(fd);
    if (!ok) {
      vm::release(addr, len);
      return 2;  // KERN_PROTECTION_FAILURE
    }
    *addr_io = addr;
    return 0;
  }
  // For immutable CoW snapshots >= kCowMinSize, map write-protected initially and track in
  // LocalMap so immediate client `mach_vm_copy` stays zero-copy; hold LocalGuard across
  // insertion and mmap so a concurrent write fault cannot consume the slot before mmap.
  bool track_cow = e.immutable && len >= kCowMinSize && (prot & PROT_READ);
  int map_prot = track_cow ? (prot & ~PROT_WRITE) : prot;
  void* r = MAP_FAILED;
  int err = 0;
  {
    LocalGuard lg;
    remove_overlap_locked(addr, addr + len);
    bool tracked = false;
    if (track_cow) {
      tracked = insert_slot_locked({addr, addr + len, file_id, file_off, prot, true, false, true});
      if (!tracked) map_prot = prot;
    }
    r = mmap(reinterpret_cast<void*>(addr), len, map_prot,
             (use_private ? MAP_PRIVATE : MAP_SHARED) | MAP_FIXED, fd, static_cast<off_t>(file_off));
    if (r == MAP_FAILED) {
      err = errno;
      if (tracked) remove_overlap_locked(addr, addr + len);
    } else if (!tracked) {
      if (!use_private) {
        insert_slot_locked({addr, addr + len, file_id, file_off, prot, false, true, false});
      } else if (e.immutable && !(prot & PROT_WRITE)) {
        insert_slot_locked({addr, addr + len, file_id, file_off, prot, true, false, true});
      }
    }
  }
  if (r == MAP_FAILED) {
    if (use_private && (prot & PROT_EXEC) && err == EACCES) {
      bool ok = map_private_exec_from_fd(fd, addr, len, file_off, prot);
      close(fd);
      if (!ok) {
        vm::release(addr, len);
        return 2;  // KERN_PROTECTION_FAILURE
      }
      *addr_io = addr;
      ILOG(kVm, "map private exec memory entry %llu (file %d+%#llx) at %#llx+%#llx",
           (unsigned long long)index, file_id, (unsigned long long)file_off,
           (unsigned long long)addr, (unsigned long long)len);
      return 0;
    }
    close(fd);
    vm::release(addr, len);
    return (!use_private && (prot & PROT_EXEC) && (err == EACCES || err == EPERM)) ? 2 : 3;
  }
  close(fd);
  if (prot & PROT_EXEC)
    __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(addr + len));
  bump_maps_gen();
  *addr_io = addr;
  ILOG(kVm, "map memory entry %llu (file %d+%#llx) at %#llx+%#llx", (unsigned long long)index, file_id,
       (unsigned long long)file_off, (unsigned long long)addr, (unsigned long long)len);
  return 0;
}

namespace {

// mach_vm_remap without copy: the pages at [start, start + len) at dst too, so that a
// write at either address is read at the other (AttributeGraph grows its table so and keeps
// using pointers into the old one: with a copy, every SwiftUI program stopped at
// "attribute failed to set an initial value" once its table had grown). Shared memory is
// mapped again; private anonymous memory first becomes shared memory of this process. False,
// with dst to be filled another way, where part of the range is neither.
bool share_range(uint64_t start, uint64_t len, uint64_t dst, const MapInfo* first_mi) {
  for (uint64_t p = start; p < start + len;) {
    MapInfo mi;
    if (p == start && first_mi) {
      mi = *first_mi;
    } else if (!map_info(p, &mi)) {
      return false;
    }
    const uint64_t n = (mi.hi < start + len ? mi.hi : start + len) - p;
    if (!mi.shared) {
      const bool anonymous = mi.path[0] == 0 || mi.path[0] == '[';
      if (!anonymous || (mi.prot & PROT_EXEC) || !vm::make_shareable(p, n, mi.prot)) return false;
    }
    if (!vm::share_at(p, n, dst + (p - start))) return false;
    p += n;
  }
  return true;
}

}  // namespace

int remap(uint64_t* addr_io, uint64_t size, uint64_t mask, uint32_t flags, uint64_t src, bool copy,
          int* cur, int* max) {
  uint64_t off_in_page = src & (vm::kPage - 1);
  uint64_t start = vm::round_down(src);
  uint64_t len = vm::round_up(size + off_in_page);
  if (!vm::range_in_guest(start, len)) return 1;
  // Unprotect CoW src before shared remap so share_range sees the real private/shared state,
  // and preserve logical guest protection for both copy and shared paths.
  if (!copy) prepare_write(start, len);
  MapInfo mi;
  if (!map_info(start, &mi)) return 1;
  mi.prot = logical_prot(start, mi.prot);
  uint64_t addr = *addr_io;
  int kr = vm::map_anon(&addr, len, mask, flags, PROT_NONE);
  if (kr) return kr;
  bool whole = start + len <= mi.hi;
  bool done = false;
  const bool shared = !copy && share_range(start, len, addr, &mi);
  if (shared) {
    done = true;
  } else if (whole && mi.path[0] == '/') {
    // File-backed (shared cache, a memory entry): map the same file pages, shared for a
    // memory entry without copy, private otherwise; code stays executable.
    int fd = open(mi.path, (mi.prot & PROT_WRITE) && mi.shared ? O_RDWR | O_CLOEXEC : O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
      int mf = (mi.shared && !copy ? MAP_SHARED : MAP_PRIVATE) | MAP_FIXED;
      int prot = mi.prot;
      if (!mi.shared) prot |= mi.prot & PROT_WRITE;
      void* r = mmap(reinterpret_cast<void*>(addr), len, prot, mf, fd,
                     static_cast<off_t>(mi.offset + (start - mi.lo)));
      close(fd);
      done = r != MAP_FAILED;
      // Private writable data may differ from the file: copy the current bytes.
      if (done && !mi.shared && (mi.prot & PROT_WRITE)) {
        safe_copy_from_guest(reinterpret_cast<void*>(addr), start, len, -1);
      }
    }
  }
  if (!done) {
    // Anonymous memory: a copy (sharing would need the source moved into a file).
    if (!copy) ILOG(kMissing, "mach_vm_remap %#llx: shared remap of anonymous memory done as a copy",
                    (unsigned long long)src);
    mmap(reinterpret_cast<void*>(addr), len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    safe_copy_from_guest(reinterpret_cast<void*>(addr), start, len, -1);
    mprotect(reinterpret_cast<void*>(addr), len, mi.prot);
  }
  if (!shared) bump_maps_gen();
  *addr_io = addr + off_in_page;
  *cur = mi.prot;
  *max = 7;
  ILOG(kVm, "remap %#llx+%#llx -> %#llx (%s)", (unsigned long long)src, (unsigned long long)size,
       (unsigned long long)*addr_io, shared ? "the same pages" : done ? mi.path : "copy");
  return 0;
}

void task_gone(int task) {
  if (!g || task < 0) return;
  for (int i = 0; i < kRemoteMaps; ++i) {
    RemoteMap& rm = g->remote[i];
    if (rm.state.load(std::memory_order_acquire) != 1 ||
        rm.target_task.load(std::memory_order_relaxed) != task) continue;
    uint32_t exp = 1;
    if (rm.state.compare_exchange_strong(exp, 2, std::memory_order_acq_rel)) {
      if (rm.target_task.load(std::memory_order_relaxed) == task) {
        int32_t eid = rm.entry_id;
        rm.state.store(0, std::memory_order_release);
        port_gone(static_cast<uint64_t>(eid));
      } else {
        rm.state.store(1, std::memory_order_release);
      }
    }
  }
}

int map_entry_remote(int target_task, uint64_t index, uint64_t* addr_io, uint64_t size, uint64_t mask,
                     uint32_t flags, uint64_t offset, bool copy, int cur_prot) {
  ensure_table();
  if (ipc::pid_of_task(target_task) < 0) return 4;
  Entry e{};
  int file_id = 0;
  uint64_t backing_size = 0;
  bool imm = false;
  {
    shm::Hold h(g->lock);
    if (index == 0 || index >= kEntries || !g->entries[index].used) return 4;
    e = g->entries[index];
    file_id = e.backing > 0 ? e.backing : static_cast<int>(index);
    if (file_id <= 0 || file_id >= kEntries || !g->entries[file_id].used) return 4;
    __atomic_add_fetch(&g->entries[file_id].ports, 1, __ATOMIC_ACQ_REL);
    backing_size = g->entries[file_id].size;
    imm = g->entries[file_id].immutable;
  }
  if (size > UINT64_MAX - (vm::kPage - 1)) {
    port_gone(static_cast<uint64_t>(file_id));
    return 4;
  }
  if (!size) size = e.size > offset ? e.size - offset : 0;
  uint64_t len = vm::round_up(size);
  if (!len || (e.backing > 0 ? (offset > e.size || len > e.size - offset || e.base > UINT64_MAX - offset)
                             : (offset > UINT64_MAX - len))) {
    port_gone(static_cast<uint64_t>(file_id));
    return 4;
  }
  const int eff_prot = cur_prot ? (cur_prot & 7) : (PROT_READ | PROT_WRITE);
  if (!copy && !imm && (eff_prot & PROT_EXEC)) {
    int pfd = fd_for(file_id, /*rdonly=*/!(eff_prot & PROT_WRITE));
    if (pfd < 0) {
      port_gone(static_cast<uint64_t>(file_id));
      return 4;
    }
    void* probe = mmap(nullptr, vm::kPage, eff_prot, MAP_SHARED, pfd, 0);
    const int err = probe == MAP_FAILED ? errno : 0;
    if (probe != MAP_FAILED) munmap(probe, vm::kPage);
    close(pfd);
    if (probe == MAP_FAILED) {
      port_gone(static_cast<uint64_t>(file_id));
      return (err == EACCES || err == EPERM) ? 2 : 3;
    }
  }
  const uint64_t file_off = e.base + offset;
  if (e.backing == 0 && file_off + len > backing_size) {
    int fd = fd_for(file_id, false);
    if (fd >= 0) {
      struct stat st;
      if (fstat(fd, &st) == 0 && static_cast<uint64_t>(st.st_size) < file_off + len)
        (void)ftruncate(fd, static_cast<off_t>(file_off + len));
      close(fd);
    }
  }
  uint64_t align = vm::kPage;
  if (mask && (mask & (mask + 1)) == 0 && mask + 1 > align) align = mask + 1;
  uint64_t addr = 0;
  int slot = -1;
  for (int pass = 0; pass < 2 && slot < 0; ++pass) {
    if (pass == 1) reclaim_dead_remote();
    shm::Hold h(g->lock);
    int start_idx = g->remote_hint % kRemoteMaps;
    if (start_idx < 0) start_idx = 0;
    for (int j = 0; j < kRemoteMaps; ++j) {
      int cand = (start_idx + j) % kRemoteMaps;
      if (g->remote[cand].state.load(std::memory_order_acquire) == 0) {
        slot = cand;
        g->remote_hint = (cand + 1) % kRemoteMaps;
        break;
      }
    }
    if (slot < 0) continue;
    if (g->remote_cursor < kRemoteLo || g->remote_cursor >= kRemoteHi) g->remote_cursor = kRemoteLo;
    uint64_t cur = (g->remote_cursor + align - 1) & ~(align - 1);
    if (cur + len > kRemoteHi) cur = kRemoteLo;
    addr = cur;
    g->remote_cursor = cur + len;
    RemoteMap& rm = g->remote[slot];
    rm.state.store(3, std::memory_order_relaxed);
    rm.target_task.store(target_task, std::memory_order_relaxed);
    rm.entry_id = file_id;
    rm.prot = eff_prot;
    rm.addr.store(addr, std::memory_order_relaxed);
    rm.end.store(addr + len, std::memory_order_relaxed);
    rm.offset = file_off;
    rm.copy = copy;
    rm.immutable = imm;
    rm.state.store(1, std::memory_order_release);
  }
  if (slot < 0) {
    port_gone(static_cast<uint64_t>(file_id));
    ILOG(kVm, "remote map entry %llu into task %d failed: pending table full",
         (unsigned long long)index, target_task);
    return 3;  // KERN_NO_SPACE
  }
  // If the target exited while we were setting up the slot, cancel its pending mappings now.
  if (ipc::pid_of_task(target_task) < 0) {
    task_gone(target_task);
    return 4;
  }
  (void)flags;
  *addr_io = addr;
  ILOG(kVm, "remote map entry %llu into task %d -> %#llx+%#llx prot %d copy %d",
       (unsigned long long)index, target_task, (unsigned long long)addr, (unsigned long long)len,
       cur_prot, copy ? 1 : 0);
  return 0;
}

int remap_remote(int target_task, uint64_t* addr_io, uint64_t size, uint64_t mask, uint32_t flags,
                 uint64_t src, bool copy, int* cur, int* max) {
  uint64_t off_in_page = src & (vm::kPage - 1);
  uint64_t start = vm::round_down(src);
  uint64_t len = vm::round_up(size + off_in_page);
  if (!vm::range_in_guest(start, len)) return 1;
  if (!copy) prepare_write(start, len);
  MapInfo mi;
  if (!map_info(start, &mi)) return 1;
  int prot = logical_prot(start, mi.prot);
  // Promote source range to a shared/copy memobj backing entry, then publish into target_task.
  uint64_t msz = len;
  uint32_t perm = static_cast<uint32_t>(prot & 7) | (copy ? 0x200000u /*VM_COPY*/ : 0u);
  uint32_t mport = 0;
  int kr = make_entry(&msz, start, perm, 0, &mport);
  if (kr) return kr;
  uint64_t idx = 0;
  if (ipc::kobject_of(mport, &idx) != mig::Kobj::kMemEntry) {
    ipc::port_deallocate(mport);
    return 4;
  }
  uint64_t addr = *addr_io;
  kr = map_entry_remote(target_task, idx, &addr, len, mask, flags, 0, copy, prot);
  // Release our temporary port (map_entry_remote retained idx for the pending slot).
  ipc::port_deallocate(mport);
  if (kr) return kr;
  *addr_io = addr + off_in_page;
  *cur = prot;
  *max = 7;
  return 0;
}

bool on_remote_fault(uint64_t fault_addr) {
  if (!g || fault_addr < kRemoteLo || fault_addr >= kRemoteHi) return false;
  int self_task = ipc::current_task();
  for (int pass = 0; pass < 2; ++pass) {
    bool waited = false;
    for (int i = 0; i < kRemoteMaps; ++i) {
      RemoteMap& rm = g->remote[i];
      uint32_t st = rm.state.load(std::memory_order_acquire);
      if (st != 1 && st != 2) continue;
      if (rm.target_task.load(std::memory_order_relaxed) != self_task) continue;
      uint64_t m0 = rm.addr.load(std::memory_order_relaxed);
      uint64_t m1 = rm.end.load(std::memory_order_relaxed);
      if (fault_addr < m0 || fault_addr >= m1) continue;
      if (st == 2) {
        // Another thread in this task is realizing or trimming this exact mapping.
        if (!wait_remote_slot(rm)) return false;
        waited = true;
        break;
      }
      uint32_t exp = 1;
      if (!rm.state.compare_exchange_strong(exp, 2, std::memory_order_acq_rel)) {
        if (exp == 2) {
          if (!wait_remote_slot(rm)) return false;
          waited = true;
          break;
        }
        continue;
      }
      // Re-verify ownership and range after winning state == 2 (slot may have been trimmed
      // or reused between our initial load and the CAS).
      m0 = rm.addr.load(std::memory_order_relaxed);
      m1 = rm.end.load(std::memory_order_relaxed);
      if (rm.target_task.load(std::memory_order_relaxed) != self_task || fault_addr < m0 || fault_addr >= m1) {
        rm.state.store(1, std::memory_order_release);
        continue;
      }
      int32_t eid = rm.entry_id;
      uint64_t len = m1 - m0;
      uint64_t offset = rm.offset;
      int prot = rm.prot;
      bool ok = realize_remote_map(eid, m0, len, offset, prot, rm.copy, rm.immutable);
      if (ok) record_completed_mapping(m0, m1, PROT_READ);
      // Release the pending slot's reference now that the live VMA (or failure) owns the outcome.
      rm.state.store(0, std::memory_order_release);
      port_gone(static_cast<uint64_t>(eid));
      return ok;
    }
    if (!waited) break;
  }
  // A peer thread may have finished realizing the mapping and cleared its pending slot before
  // we entered this handler. Allow a single retry for that completed mapping generation; a second
  // fault on the same page and generation is a genuine protection fault and returns false.
  return retry_completed_mapping(fault_addr, PROT_READ);
}

}  // namespace idroid::memobj
