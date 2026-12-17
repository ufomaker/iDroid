// SPDX-License-Identifier: GPL-3.0-or-later

// Kernel memory shared by every guest process: one memfd mapped by the first ikernel
// process before anything else and inherited by fork at the same address, so pointers
// into it are valid in every process. Holds the IPC tables, messages and the process
// table. Locks and futexes in it are process-shared.
#pragma once
#include <cstddef>
#include <cstdint>

#include <atomic>

namespace idroid::shm {

// Maps the arena (call once, in the first process).
void init();

// Allocation from the arena (zeroed). Thread- and process-safe.
void* alloc(size_t size);
// Uninitialized arena allocation for callers that immediately overwrite all `size` bytes.
void* alloc_raw(size_t size);
void free(void* p);
// Zeroes [p, p+len) of arena memory, giving whole pages back to the system.
void zero(void* p, size_t len);
template <typename T>
T* make(size_t count = 1) { return static_cast<T*>(alloc(sizeof(T) * count)); }

// A futex lock that works across processes (shared, not private, futexes). The word
// holds the owner's thread id: if a process dies holding the lock (SIGKILL from launchd,
// a crash inside the kernel), a locker that has waited a while finds the owner gone and
// takes it. (Not Linux's robust futex list: Android's seccomp filter for app processes
// rejects set_robust_list.)
class Lock {
 public:
  void lock();
  void unlock();

  std::atomic<uint32_t> s_{0};
};

struct Hold {
  explicit Hold(Lock& l) : l_(l) { l_.lock(); }
  ~Hold() { l_.unlock(); }
  Hold(const Hold&) = delete;
  Hold& operator=(const Hold&) = delete;
  Lock& l_;
};

// Process-local exit coordination: blocks sibling threads in this host process from
// acquiring a new outermost shm::Lock and waits briefly for any sibling currently inside
// a shm::Lock to finish and park on unlock, so _exit() does not abandon shared locks
// mid-critical-section.
void quiesce_others();
// Clears process-local quiesce state in a forked child before it takes any shm::Lock.
void reset_after_fork();
// Invalidates the calling thread's cached TID (used around CLONE_VM|CLONE_VFORK helpers).
void clear_tid_cache();

// Retains process-local quiescence participation across post-unlock shared-state work
// (such as flushing deferred IPC futex wakes and handles after releasing ipc::g->lock).
struct QuiesceGuard {
  QuiesceGuard();
  ~QuiesceGuard();
  QuiesceGuard(const QuiesceGuard&) = delete;
  QuiesceGuard& operator=(const QuiesceGuard&) = delete;
};

// Shared futex helpers.
void wake_all(std::atomic<uint32_t>* word);
// Wakes waiters on *word without modifying *word (for unlock-before-wake after incrementing under lock).
void futex_wake_one(std::atomic<uint32_t>* word);
void futex_wake_all(std::atomic<uint32_t>* word);
// Waits while *word == expect; timeout_ns < 0: forever. Returns false on timeout.
// interrupted, when given, says a signal ended the wait (futex EINTR) rather than a
// wake: the caller decides whether to re-enter or report it, as XNU's abortable waits do.
bool wait(std::atomic<uint32_t>* word, uint32_t expect, int64_t timeout_ns,
          bool* interrupted = nullptr);

}  // namespace idroid::shm
