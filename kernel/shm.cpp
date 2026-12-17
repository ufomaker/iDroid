// SPDX-License-Identifier: GPL-3.0-or-later

#include "shm.h"

#include <fcntl.h>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstddef>
#include <climits>
#include <cstring>
#include <new>
#include <ctime>

#include "commpage.h"
#include "log.h"

namespace idroid::shm {
namespace {

// Arena: a header, then memory handed out in size classes (powers of two from 32 bytes to
// 1 MiB, each with a free list) and, above that, whole runs of pages from a bump pointer
// (large blocks are kept on their own free list by exact page count).
constexpr uint64_t kArenaSize = 8ull << 30;  // virtual; pages are allocated on touch
constexpr int kClasses = 16;                 // 32 << 0 .. 32 << 15 (1 MiB)
// Low bit of Block::size on a queued large block marks that MADV_REMOVE already
// punched its pages past the first 4 KiB header page back to zero holes.
constexpr uint64_t kPunchedBit = 1;

struct Block {  // header in front of every allocation
  uint64_t size;  // class size or page-run size
  Block* next;    // free list link
};

struct alignas(64) SizeClass {
  Lock lock;
  Block* head;
};

struct Header {
  Lock lock;
  uint64_t bump;  // offset of the first unused byte
  SizeClass classes[kClasses];
  Block* free_large;
};

Header* g_hdr;
uint8_t* g_base;

int class_of(size_t n) {
  size_t c = 32;
  for (int i = 0; i < kClasses; ++i, c <<= 1)
    if (n <= c) return i;
  return -1;
}

}  // namespace

namespace {

constexpr uint32_t kWaiters = FUTEX_WAITERS, kTid = FUTEX_TID_MASK;
// How long a locker sleeps before it looks whether the owner still exists.
constexpr long kOwnerCheckNs = 100 * 1000 * 1000;
constexpr uint64_t kLookUs = 4;  // brief spin for short critical sections without starving preempted holders

#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#endif

// Process-local exit quiescing: bit 31 marks that a thread in this process is exiting;
// the low 31 bits count threads currently inside an outermost shm::Lock acquisition or
// critical section. Siblings already holding an outer lock are allowed nested shm::Locks
// (e.g. shm::alloc under ipc::g->lock) so they can unwind and park cleanly on unlock.
constexpr uint32_t kStopping = 1u << 31;
constexpr uint32_t kActiveMask = kStopping - 1;
constexpr int64_t kQuiesceTimeoutNs = 50ll * 1000 * 1000;

struct alignas(64) QuiesceState {
  std::atomic<uint32_t> quiesce{0};
  std::atomic<int> stopper_tid{0};
  // Non-zero once initialized in this process; MADV_WIPEONFORK zeroes it across any
  // fork() or non-CLONE_VM clone(), automatically invalidating thread-local TID caches
  // even when callers do not invoke reset_after_fork().
  std::atomic<int> owner_pid{0};
};

QuiesceState g_quiesce_fallback;
QuiesceState* g_q = &g_quiesce_fallback;
thread_local uint32_t t_lock_depth = 0;
thread_local int t_tid = 0;
thread_local int t_pid = 0;

int refresh_tid() {
  const int tid = static_cast<int>(gettid());
  if (g_q == &g_quiesce_fallback) return tid;
  int qpid = g_q->owner_pid.load(std::memory_order_relaxed);
  if (qpid == 0) {
    const int pid = static_cast<int>(getpid());
    int zero = 0;
    if (g_q->owner_pid.compare_exchange_strong(zero, pid, std::memory_order_relaxed)) {
      qpid = pid;
    } else {
      qpid = zero;
    }
  }
  if (t_pid != 0 && t_pid != qpid) t_lock_depth = 0;
  t_pid = qpid;
  t_tid = tid;
  return tid;
}

inline int cached_tid() {
  const int qpid = g_q->owner_pid.load(std::memory_order_relaxed);
  const int tid = t_tid;
  if (__builtin_expect(tid != 0 && qpid != 0 && qpid == t_pid, 1)) return tid;
  return refresh_tid();
}

[[noreturn]] void park_forever() {
  while (true) pause();
}

void wake_quiescer_if_low(uint32_t prev) {
  if ((prev & kActiveMask) <= 2) {
    syscall(SYS_futex, &g_q->quiesce, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
  }
}

bool try_enter_lock(int tid, std::atomic<uint32_t>* relay_word = nullptr) {
  if (t_lock_depth > 0) {
    ++t_lock_depth;
    return true;
  }
  uint32_t prev = g_q->quiesce.fetch_add(1, std::memory_order_acq_rel);
  if (__builtin_expect((prev & kStopping) != 0, 0)) {
    if (tid != g_q->stopper_tid.load(std::memory_order_acquire)) {
      // Relay a consumed FUTEX_WAKE while still counted in g_q->quiesce so quiesce_others()
      // cannot return and let _exit() terminate this thread before the wake is delivered.
      if (relay_word) syscall(SYS_futex, relay_word, FUTEX_WAKE, 1, nullptr, nullptr, 0);
      uint32_t before = g_q->quiesce.fetch_sub(1, std::memory_order_acq_rel);
      wake_quiescer_if_low(before);
      return false;
    }
  }
  t_lock_depth = 1;
  return true;
}

bool leave_outer_lock() {
  t_lock_depth = 0;
  uint32_t prev = g_q->quiesce.fetch_sub(1, std::memory_order_acq_rel);
  if (__builtin_expect((prev & kStopping) != 0, 0)) {
    if (cached_tid() != g_q->stopper_tid.load(std::memory_order_acquire)) {
      wake_quiescer_if_low(prev);
      return true;
    }
  }
  return false;
}

inline uint64_t ticks() {
  uint64_t t;
  asm volatile("mrs %0, cntvct_el0" : "=r"(t));
  return t;
}
inline uint64_t tick_rate() { return commpage::host_frequency(); }

// Does thread `tid` (of any process) still run? /proc/<tid>/stat: "pid (comm) state ...";
// a zombie (a main thread that ended, a process nobody has reaped yet) holds nothing.
bool thread_alive(uint32_t tid) {
  char path[40], buf[256];
  snprintf(path, sizeof path, "/proc/%u/stat", tid);
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return errno != ENOENT && errno != ESRCH;  // cannot tell: assume it runs
  ssize_t n = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (n <= 0) return false;
  buf[n] = 0;
  const char* paren = strrchr(buf, ')');
  return !(paren && paren[1] == ' ' && (paren[2] == 'Z' || paren[2] == 'X'));
}

}  // namespace

void Lock::lock() {
  const int tid_i = cached_tid();
  const uint32_t tid = static_cast<uint32_t>(tid_i);
  if (!try_enter_lock(tid_i)) park_forever();
  bool waited = false, looked = false;
  while (true) {
    uint32_t v = s_.load(std::memory_order_relaxed);
    if ((v & kTid) == 0) {
      // Free: take it. After a wait keep the waiters bit, others may still sleep on it.
      uint32_t nv = tid | (waited || (v & kWaiters) ? kWaiters : 0);
      if (s_.compare_exchange_weak(v, nv, std::memory_order_acquire)) return;
      continue;
    }
    if (!looked) {
      // Short spin for uncontended-microsecond critical sections; sleep quickly if the
      // holder is preempted or doing heavier work.
      looked = true;
      static const uint64_t kLimit = [] {
        uint64_t l = tick_rate() * kLookUs / 1000000;
        return l ? l : 1;
      }();
      uint64_t t0 = ticks();
      do {
        asm volatile("yield");
        v = s_.load(std::memory_order_relaxed);
      } while ((v & kTid) != 0 && ticks() - t0 < kLimit);
      continue;
    }
    if (!(v & kWaiters)) {
      if (!s_.compare_exchange_weak(v, v | kWaiters, std::memory_order_relaxed)) continue;
      v |= kWaiters;
    }
    // While waiting on an outermost lock this thread holds no shm::Lock yet: drop out of
    // g_q->quiesce across FUTEX_WAIT so an exiting sibling does not wait on a lock held by
    // another process, then re-enter (or park) before trying to take or recover s_.
    const bool drop_quiesce = (t_lock_depth == 1) &&
                              tid_i != g_q->stopper_tid.load(std::memory_order_acquire);
    if (drop_quiesce && leave_outer_lock()) park_forever();
    struct timespec ts = {0, kOwnerCheckNs};
    long r = syscall(SYS_futex, &s_, FUTEX_WAIT, v, &ts, nullptr, 0);
    const int wait_errno = errno;
    if (drop_quiesce && !try_enter_lock(tid_i, r == 0 ? &s_ : nullptr)) {
      park_forever();
    }
    waited = true;
    if (r < 0 && wait_errno == ETIMEDOUT && !thread_alive(v & kTid)) {
      // The owner died holding it (SIGKILL from launchd, a crash inside the kernel):
      // whoever replaces the dead owner's word has the lock.
      if (s_.compare_exchange_strong(v, tid | kWaiters, std::memory_order_acquire)) {
        logf("ikernel: recovered a lock whose owner (thread %u) died", v & kTid);
        return;
      }
    }
  }
}

void Lock::unlock() {
  uint32_t v = s_.exchange(0, std::memory_order_release);
  if (v & kWaiters) syscall(SYS_futex, &s_, FUTEX_WAKE, 1, nullptr, nullptr, 0);
  if (t_lock_depth > 0) {
    if (t_lock_depth > 1) {
      --t_lock_depth;
    } else if (leave_outer_lock()) {
      park_forever();
    }
  }
}

QuiesceGuard::QuiesceGuard() {
  if (!try_enter_lock(cached_tid())) park_forever();
}

QuiesceGuard::~QuiesceGuard() {
  if (t_lock_depth > 0) {
    if (t_lock_depth > 1) {
      --t_lock_depth;
    } else if (leave_outer_lock()) {
      park_forever();
    }
  }
}

void quiesce_others() {
  const int tid = cached_tid();
  int none = 0;
  if (!g_q->stopper_tid.compare_exchange_strong(none, tid, std::memory_order_acq_rel)) {
    if (none != tid) {
      if (t_lock_depth == 0) park_forever();
      return;
    }
  }
  uint32_t v = g_q->quiesce.fetch_or(kStopping, std::memory_order_acq_rel) | kStopping;
  const uint32_t self_active = t_lock_depth > 0 ? 1u : 0u;
  if ((v & kActiveMask) <= self_active) return;

  struct timespec deadline{};
  clock_gettime(CLOCK_MONOTONIC, &deadline);
  deadline.tv_nsec += kQuiesceTimeoutNs;
  if (deadline.tv_nsec >= 1000000000L) {
    deadline.tv_sec += deadline.tv_nsec / 1000000000L;
    deadline.tv_nsec %= 1000000000L;
  }

  while ((v & kActiveMask) > self_active) {
    struct timespec now{};
    clock_gettime(CLOCK_MONOTONIC, &now);
    int64_t rem_ns = (static_cast<int64_t>(deadline.tv_sec) - now.tv_sec) * 1000000000LL +
                     (deadline.tv_nsec - now.tv_nsec);
    if (rem_ns <= 0) break;
    struct timespec ts{static_cast<time_t>(rem_ns / 1000000000LL),
                       static_cast<long>(rem_ns % 1000000000LL)};
    long r = syscall(SYS_futex, &g_q->quiesce, FUTEX_WAIT_PRIVATE, v, &ts, nullptr, 0);
    if (r < 0 && errno == ETIMEDOUT) break;
    v = g_q->quiesce.load(std::memory_order_acquire);
  }
}

void clear_tid_cache() { t_tid = 0; }

void reset_after_fork() {
  g_q->quiesce.store(0, std::memory_order_relaxed);
  g_q->stopper_tid.store(0, std::memory_order_relaxed);
  g_q->owner_pid.store(0, std::memory_order_relaxed);
  t_lock_depth = 0;
  t_tid = 0;
  t_pid = 0;
}

void futex_wake_one(std::atomic<uint32_t>* w) {
  syscall(SYS_futex, w, FUTEX_WAKE, 1, nullptr, nullptr, 0);
}

void futex_wake_all(std::atomic<uint32_t>* w) {
  syscall(SYS_futex, w, FUTEX_WAKE, INT_MAX, nullptr, nullptr, 0);
}

void wake_all(std::atomic<uint32_t>* w) {
  w->fetch_add(1, std::memory_order_release);
  futex_wake_all(w);
}

bool wait(std::atomic<uint32_t>* w, uint32_t expect, int64_t timeout_ns, bool* interrupted) {
  struct timespec ts, *tp = nullptr;
  if (timeout_ns >= 0) {
    ts = {static_cast<time_t>(timeout_ns / 1000000000), static_cast<long>(timeout_ns % 1000000000)};
    tp = &ts;
  }
  long r = syscall(SYS_futex, w, FUTEX_WAIT, expect, tp, nullptr, 0);
  if (interrupted) *interrupted = r < 0 && errno == EINTR;
  return !(r < 0 && errno == ETIMEDOUT);
}

void init() {
  // Keep per-process quiesce atomics on a MADV_WIPEONFORK page so launchd's worker
  // threads do not take COW page faults + TLB shootdowns after every fork().
  void* qp = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (qp != MAP_FAILED) {
    if (madvise(qp, 4096, MADV_WIPEONFORK) == 0) {
      g_q = new (qp) QuiesceState();
    } else {
      munmap(qp, 4096);
    }
  }
  int fd = static_cast<int>(syscall(SYS_memfd_create, "ikernel-shared", 1 /*MFD_CLOEXEC*/));
  if (fd < 0 || ftruncate(fd, static_cast<off_t>(kArenaSize)) != 0) fatal("shared arena: memfd");
  void* p = mmap(nullptr, kArenaSize, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_NORESERVE, fd, 0);
  if (p == MAP_FAILED) fatal("shared arena: mmap");
  close(fd);
  g_base = static_cast<uint8_t*>(p);
  g_hdr = reinterpret_cast<Header*>(g_base);
  new (g_hdr) Header();
  g_hdr->bump = (sizeof(Header) + 63) & ~63ull;
}

namespace {

void* alloc_impl(size_t n, bool zero_fill) {
  if (n > SIZE_MAX - sizeof(Block) - 4096) fatal("shared arena allocation overflow");
  int c = class_of(n + sizeof(Block));
  Block* b = nullptr;
  bool fresh = false;    // fresh arena memory is already zero (memfd pages)
  bool punched = false;  // MADV_REMOVE already cleared pages >= 4096 of a reused large block
  if (c >= 0) {
    uint64_t size = 32ull << c;
    {
      Hold h(g_hdr->classes[c].lock);
      if ((b = g_hdr->classes[c].head)) {
        g_hdr->classes[c].head = b->next;
      }
    }
    if (!b) {
      const int batch = (size <= 1024) ? 4 : 1;
      Hold h(g_hdr->lock);
      uint64_t total = size * static_cast<uint64_t>(batch);
      if (g_hdr->bump + total > kArenaSize) total = size;
      if (g_hdr->bump + total <= kArenaSize) {
        uint64_t off = g_hdr->bump;
        g_hdr->bump += total;
        b = reinterpret_cast<Block*>(g_base + off);
        b->size = size;
        fresh = true;
        Block* extra_head = nullptr;
        Block* extra_tail = nullptr;
        for (uint64_t cur = off + size; cur < off + total; cur += size) {
          Block* e = reinterpret_cast<Block*>(g_base + cur);
          e->size = size;
          e->next = extra_head;
          if (!extra_tail) extra_tail = e;
          extra_head = e;
        }
        if (extra_head) {
          // Publish spares before dropping g_hdr->lock so a concurrent refiller seeing
          // bump exhausted is guaranteed to find any spares already on the class list.
          Hold ch(g_hdr->classes[c].lock);
          extra_tail->next = g_hdr->classes[c].head;
          g_hdr->classes[c].head = extra_head;
        }
      } else {
        Hold ch(g_hdr->classes[c].lock);
        if ((b = g_hdr->classes[c].head)) {
          g_hdr->classes[c].head = b->next;
        }
      }
      if (!b) fatal("shared arena exhausted");
    }
    b->size = size;
  } else {
    Hold h(g_hdr->lock);
    uint64_t size = (n + sizeof(Block) + 4095) & ~4095ull;
    Block** prev = &g_hdr->free_large;
    for (b = g_hdr->free_large; b; prev = &b->next, b = b->next) {
      if ((b->size & ~kPunchedBit) == size) {
        *prev = b->next;
        punched = (b->size & kPunchedBit) != 0;
        break;
      }
    }
    if (!b) {
      fresh = true;
      g_hdr->bump = (g_hdr->bump + 4095) & ~4095ull;
      if (g_hdr->bump + size > kArenaSize) fatal("shared arena exhausted");
      b = reinterpret_cast<Block*>(g_base + g_hdr->bump);
      g_hdr->bump += size;
    }
    b->size = size;
  }
  // The block is the caller's alone by now: cleared without the arena's lock, which every
  // message of every process takes.
  b->next = nullptr;
  void* r = b + 1;
  if (zero_fill && !fresh && n > 0) {
    if (punched) {
      constexpr size_t kHeadZero = 4096 - sizeof(Block);
      memset(r, 0, n < kHeadZero ? n : kHeadZero);
    } else {
      memset(r, 0, n);
    }
  }
  return r;
}

}  // namespace

void* alloc(size_t n) { return alloc_impl(n, true); }
void* alloc_raw(size_t n) { return alloc_impl(n, false); }

void zero(void* p, size_t len) {
  uintptr_t a = reinterpret_cast<uintptr_t>(p), e = a + len;
  uintptr_t pa = (a + 4095) & ~uintptr_t{4095}, pe = e & ~uintptr_t{4095};
  if (pe <= pa) { memset(p, 0, len); return; }
  memset(p, 0, pa - a);
  if (madvise(reinterpret_cast<void*>(pa), pe - pa, MADV_REMOVE) != 0)
    memset(reinterpret_cast<void*>(pa), 0, pe - pa);
  memset(reinterpret_cast<void*>(pe), 0, e - pe);
}

void free(void* p) {
  if (!p) return;
  Block* b = static_cast<Block*>(p) - 1;
  int c = class_of(b->size);
  const bool small = c >= 0 && (32ull << c) == b->size;
  // Give a large block's pages back to the memfd (before the lock: it is still the
  // caller's alone); the block stays reusable without re-faulting zeroed pages.
  bool punched = false;
  if (!small && b->size > 4096) {
    punched = madvise(reinterpret_cast<uint8_t*>(b) + 4096, b->size - 4096, MADV_REMOVE) == 0;
  }
  if (small) {
    Hold h(g_hdr->classes[c].lock);
    b->next = g_hdr->classes[c].head;
    g_hdr->classes[c].head = b;
  } else {
    Hold h(g_hdr->lock);
    if (punched) b->size |= kPunchedBit;
    b->next = g_hdr->free_large;
    g_hdr->free_large = b;
  }
}

}  // namespace idroid::shm
