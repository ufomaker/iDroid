// SPDX-License-Identifier: GPL-3.0-or-later

// Guest paths: the guest's "/" is the rootfs directory on the host. Symbolic links are
// resolved here, component by component, so that absolute link targets stay inside the
// root (the firmware has many: /var -> private/var, /System/Cryptexes/OS -> ...).
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

struct stat;

namespace idroid::path {

inline constexpr size_t kMax = 4096;

// Fast decimal formatters for hot /proc and shm paths (avoids __vfprintf overhead).
inline char* append_u64(char* dst, char* end, uint64_t v) {
  char tmp[24];
  int n = 0;
  do {
    tmp[n++] = static_cast<char>('0' + (v % 10));
    v /= 10;
  } while (v);
  while (n > 0 && dst < end) *dst++ = tmp[--n];
  return dst;
}

inline char* append_int(char* dst, char* end, int v) {
  if (v < 0) {
    if (dst < end) *dst++ = '-';
    return append_u64(dst, end, static_cast<uint64_t>(-static_cast<int64_t>(v)));
  }
  return append_u64(dst, end, static_cast<uint64_t>(v));
}

inline char* append_str(char* dst, char* end, const char* s, size_t len) {
  const size_t room = dst < end ? static_cast<size_t>(end - dst) : 0;
  const size_t n = len < room ? len : room;
  if (n) memcpy(dst, s, n);
  return dst + n;
}

inline void format_proc_self_fd(char* dst, size_t cap, int fd) {
  if (!cap) return;
  char* end = dst + cap - 1;
  char* p = append_str(dst, end, "/proc/self/fd/", 14);
  p = append_int(p, end, fd);
  *p = '\0';
}

inline void format_proc_self_fdinfo(char* dst, size_t cap, int fd) {
  if (!cap) return;
  char* end = dst + cap - 1;
  char* p = append_str(dst, end, "/proc/self/fdinfo/", 18);
  p = append_int(p, end, fd);
  *p = '\0';
}

inline void format_proc_pid(char* dst, size_t cap, int pid, const char* suffix) {
  if (!cap) return;
  char* end = dst + cap - 1;
  char* p = append_str(dst, end, "/proc/", 6);
  p = append_int(p, end, pid);
  p = append_str(p, end, suffix, strlen(suffix));
  *p = '\0';
}

inline void format_proc_pid_fd(char* dst, size_t cap, int pid, int fd) {
  if (!cap) return;
  char* end = dst + cap - 1;
  char* p = append_str(dst, end, "/proc/", 6);
  p = append_int(p, end, pid);
  p = append_str(p, end, "/fd/", 4);
  p = append_int(p, end, fd);
  *p = '\0';
}

inline void format_shm_mem(char* dst, size_t cap, const char* shm, int id) {
  if (!cap) return;
  char* end = dst + cap - 1;
  char* p = append_str(dst, end, shm, strlen(shm));
  p = append_str(p, end, "/mem-", 5);
  p = append_int(p, end, id);
  *p = '\0';
}

// True when a guest path carries Darwin's "/.nofollow/" prefix (XNU CN_NOFOLLOW_ANY).
inline bool has_nofollow_prefix(const char* guest) {
  return guest && strncmp(guest, "/.nofollow/", 11) == 0;
}

void set_root(const char* host_root);
const char* root();
size_t root_len();
// The host directory of this boot's shared memory files (POSIX shared memory and
// semaphores, IOSurfaces, memory entries): .ikernel-shm beside the root, where the guest
// cannot list or clean it. A boot empties it. set_shm_parent puts it in another directory
// (--scratch), so that a program can run beside a system booted on the same root.
void set_shm_parent(const char* host_dir);
const char* shm_dir();
// The calling thread's working directory (a resolved guest path): its own, or else the
// process's.
const char* cwd();
// The process-wide working directory, ignoring any calling-thread override.
const char* process_cwd();
// Changes the process's working directory, or with thread the calling thread's own
// (__pthread_chdir); returns 0 or a Darwin errno.
int chdir(const char* guest, bool thread = false);
// The calling thread goes back to the process's working directory (__pthread_fchdir(-1)).
void thread_cwd_clear();
// In a child just forked: the forking thread's own directory becomes the process's.
void fork_child();

// Resolves a guest path (relative to cwd or dirfd_guest_path if not null) to a host path.
// follow_last: resolve a symbolic link in the last component. Returns 0 or a Darwin
// errno (ELOOP, ENAMETOOLONG). A missing component is not an error here: the host call
// on the result reports it. A path that begins "/.nofollow/" loses that prefix and forbids
// traversing any symbolic link (ELOOP for intermediate links, and for the last component
// when follow_last is true), matching XNU's lookup_check_for_resolve_prefix / CN_NOFOLLOW_ANY.
// no_link_anywhere, when true, applies the same restriction for explicit flags such as
// FSOPT_NOFOLLOW_ANY.
int resolve(const char* guest, bool follow_last, char* host_out, char* guest_out = nullptr,
            const char* base_guest = nullptr, bool no_link_anywhere = false);
// Like resolve(), and also gives the final component's lstat metadata, where the walk took
// one that is not a link, so the caller need not stat the same file again. have_st says
// whether it did.
int resolve_stat(const char* guest, bool follow_last, char* host_out, struct stat* st_out,
                 bool* have_st, const char* base_guest = nullptr);

// Resolved host paths. After link fails, return the Linux errno or zero for
// a shared WebKit cache body (NetworkCache on iOS, WebKitCache on macOS).
// unlink_file follows unlink(2)'s return convention.
int link_fallback(const char* src, const char* dst, int error);
int unlink_file(const char* name);

}  // namespace idroid::path
