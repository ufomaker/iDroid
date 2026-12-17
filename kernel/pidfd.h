// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once
#ifdef __ANDROID__
#include <android/api-level.h>
#endif
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>

namespace idroid::pidfd {

inline bool kernel_at_least(int req_maj, int req_min) {
  static int maj = -1, min = -1;
  if (maj < 0) {
    struct utsname u{};
    if (uname(&u) == 0) {
      int a = 0, b = 0;
      if (sscanf(u.release, "%d.%d", &a, &b) == 2) { maj = a; min = b; }
    }
    if (maj < 0) { maj = 0; min = 0; }
  }
  return maj > req_maj || (maj == req_maj && min >= req_min);
}

// Android's app filter can deliver SIGSYS instead of ENOSYS. The two calls
// became available to apps in different releases. A static Android build
// running on ordinary Linux reports a negative API level.
inline bool allowed(int since) {
  if (since >= 31 && !kernel_at_least(5, 6)) return false;
  if (since >= 30 && !kernel_at_least(5, 3)) return false;
#ifdef __ANDROID__
  static const int api = android_get_device_api_level();
  return api < 0 || api >= since;
#else
  return true;
#endif
}

inline int open(pid_t pid) {
  if (!allowed(30)) {
    errno = ENOSYS;
    return -1;
  }
  return static_cast<int>(syscall(SYS_pidfd_open, pid, 0u));
}

inline int duplicate(pid_t pid, int fd) {
  if (!allowed(31)) {
    errno = ENOSYS;
    return -1;
  }
  int pfd = open(pid);
  if (pfd < 0) return -1;
  int copy = static_cast<int>(syscall(SYS_pidfd_getfd, pfd, fd, 0u));
  int err = errno;
  close(pfd);
  errno = err;
  return copy;
}

}  // namespace idroid::pidfd
