// SPDX-License-Identifier: GPL-3.0-or-later

// proc_info: the queries about this process that libSystem, libdispatch and Foundation
// make about themselves.
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <vector>

#include "commpage.h"
#include "darwin.h"
#include "fileport.h"
#include "identity.h"
#include "kevent.h"
#include "loader.h"
#include "log.h"
#include "maps_reader.h"
#include "path.h"
#include "trap.h"
#include "proc.h"
#include "vm.h"
#include "wifi.h"

namespace idroid {
extern char g_exe_path[1024];
}

namespace idroid::trap {
namespace {

namespace d = idroid::darwin;

const char* exe_name(const char* path) {
  const char* s = strrchr(path, '/');
  return s ? s + 1 : path;
}

time_t g_start = time(nullptr);

bool next_stat_tok(const char*& p, const char* e, const char** s_out, const char** e_out) {
  while (p < e && (*p == ' ' || *p == '\t')) ++p;
  if (p >= e || *p == '\n' || *p == '\r') return false;
  *s_out = p;
  while (p < e && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') ++p;
  *e_out = p;
  return true;
}

bool parse_u64_tok(const char* s, const char* e, uint64_t* out) {
  if (s >= e) return false;
  uint64_t v = 0;
  for (; s < e; ++s) {
    if (*s < '0' || *s > '9') return false;
    v = v * 10 + static_cast<uint64_t>(*s - '0');
  }
  *out = v;
  return true;
}

bool parse_i64_tok(const char* s, const char* e, int64_t* out) {
  if (s >= e) return false;
  bool neg = false;
  if (*s == '-') {
    neg = true;
    ++s;
  }
  uint64_t v = 0;
  if (!parse_u64_tok(s, e, &v)) return false;
  *out = neg ? -static_cast<int64_t>(v) : static_cast<int64_t>(v);
  return true;
}

}  // namespace

// Darwin sys/proc_info.h, proc_taskinfo. Linux /proc/PID/stat fields 14,
// 15, 20 and 24 are CPU ticks, thread count and resident pages. Skip comm
// through its last ')' since executable names may contain spaces and ')'.
void task_counters(int hp, uint8_t (&b)[96], bool want_vsize) {
  if (hp <= 0) return;
  static const long clk_tck = sysconf(_SC_CLK_TCK);
  static const long page_size = sysconf(_SC_PAGESIZE);
  if (clk_tck <= 0 || page_size <= 0) return;
  char path[64], line[1024];
  path::format_proc_pid(path, sizeof path, hp, "/stat");
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return;
  ssize_t nr = read(fd, line, sizeof line - 1);
  close(fd);
  if (nr <= 0) return;
  line[nr] = '\0';
  const char* end = strrchr(line, ')');
  if (!end) return;
  uint64_t user = 0, system = 0, size = 0, minor = 0, major = 0;
  int64_t pages = 0;
  int threads = 0;
  const char* p = end + 1;
  const char* lim = line + nr;
  for (int field = 3; field <= 24; ++field) {
    const char *ts = nullptr, *te = nullptr;
    if (!next_stat_tok(p, lim, &ts, &te)) return;
    switch (field) {
      case 10: if (!parse_u64_tok(ts, te, &minor)) return; break;
      case 12: if (!parse_u64_tok(ts, te, &major)) return; break;
      case 14: if (!parse_u64_tok(ts, te, &user)) return; break;
      case 15: if (!parse_u64_tok(ts, te, &system)) return; break;
      case 20: {
        int64_t t = 0;
        if (!parse_i64_tok(ts, te, &t)) return;
        threads = static_cast<int>(t);
        break;
      }
      case 23: if (!parse_u64_tok(ts, te, &size)) return; break;
      case 24: if (!parse_i64_tok(ts, te, &pages)) return; break;
      default: break;
    }
  }
  if (pages < 0) pages = 0;
  if (threads < 0) threads = 0;
  const uint64_t hz = static_cast<uint64_t>(clk_tck);
  const uint64_t freq = commpage::frequency();
  uint64_t rsz = static_cast<uint64_t>(pages) * static_cast<uint64_t>(page_size);
  uint64_t gv = want_vsize ? proc::guest_vsize(hp) : 0;
  uint64_t values[] = {gv ? gv : rsz, rsz, user * freq / hz, system * freq / hz};
  memcpy(b, values, sizeof values);
  uint32_t faults[] = {static_cast<uint32_t>(minor + major), static_cast<uint32_t>(major)};
  memcpy(b + 52, faults, sizeof faults);
  memcpy(b + 84, &threads, 4);
}

namespace {
Sys copy_out(uint64_t buf, uint64_t cap, const void* src, size_t len) {
  int32_t bufsize = static_cast<int32_t>(cap);
  if (bufsize < 0 || static_cast<size_t>(bufsize) < len) return Sys::fail(d::ENOMEM_);
  if (!idroid::trap::copy_out(buf, src, len)) return Sys::fail(d::EFAULT_);
  return Sys::ok(len);
}

bool can_inspect(int32_t target, int32_t caller) {
  if (target == caller || proc::cred().euid == 0) return true;
  if (identity::ios()) return false;
  proc::Cred tc{};
  return proc::cred_of_pid(target, &tc) && tc.euid == proc::cred().euid;
}

// XNU's cansignal(): init may not be signalled even by root; root may signal anything
// else; a non-root sender's real or effective UID must match the target's real or saved
// UID. (SIGCONT's same-session exception does not apply to proc_terminate.)
bool can_signal(int32_t target, int32_t caller) {
  if (target == caller) return true;
  if (target == 1) return false;
  const proc::Cred cc = proc::cred();
  if (cc.euid == 0) return true;
  proc::Cred tc{};
  return proc::cred_of_pid(target, &tc) &&
         (cc.ruid == tc.ruid || cc.ruid == tc.svuid ||
          cc.euid == tc.ruid || cc.euid == tc.svuid);
}

void fill_vinfo_stat(uint8_t* dst, const struct stat& st) {
  uint32_t dev = static_cast<uint32_t>(st.st_dev);
  uint16_t mode = static_cast<uint16_t>(st.st_mode);
  uint16_t nlink = static_cast<uint16_t>(st.st_nlink);
  uint64_t ino = static_cast<uint64_t>(st.st_ino);
  uint32_t uid = st.st_uid, gid = st.st_gid;
  int64_t at = st.st_atim.tv_sec, an = st.st_atim.tv_nsec;
  int64_t mt = st.st_mtim.tv_sec, mn = st.st_mtim.tv_nsec;
  int64_t ct = st.st_ctim.tv_sec, cn = st.st_ctim.tv_nsec;
  int64_t sz = st.st_size, blks = st.st_blocks;
  int32_t bsz = static_cast<int32_t>(st.st_blksize);
  uint32_t rdev = static_cast<uint32_t>(st.st_rdev);
  memcpy(dst + 0, &dev, 4);
  memcpy(dst + 4, &mode, 2);
  memcpy(dst + 6, &nlink, 2);
  memcpy(dst + 8, &ino, 8);
  memcpy(dst + 16, &uid, 4);
  memcpy(dst + 20, &gid, 4);
  memcpy(dst + 24, &at, 8);
  memcpy(dst + 32, &an, 8);
  memcpy(dst + 40, &mt, 8);
  memcpy(dst + 48, &mn, 8);
  memcpy(dst + 56, &ct, 8);
  memcpy(dst + 64, &cn, 8);
  memcpy(dst + 72, &ct, 8);
  memcpy(dst + 80, &cn, 8);
  memcpy(dst + 88, &sz, 8);
  memcpy(dst + 96, &blks, 8);
  memcpy(dst + 104, &bsz, 4);
  memcpy(dst + 116, &rdev, 4);
}

int vnode_type_of(mode_t m) {
  if (S_ISREG(m)) return 1;
  if (S_ISDIR(m)) return 2;
  if (S_ISBLK(m)) return 3;
  if (S_ISCHR(m)) return 4;
  if (S_ISLNK(m)) return 5;
  if (S_ISSOCK(m)) return 6;
  if (S_ISFIFO(m)) return 7;
  return 0;
}

uint32_t fd_type_of(const struct stat& st) {
  if (S_ISSOCK(st.st_mode)) return 2;  // PROX_FDTYPE_SOCKET
  if (S_ISFIFO(st.st_mode)) return 6;  // PROX_FDTYPE_PIPE
  if (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode) || S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode))
    return 1;  // PROX_FDTYPE_VNODE
  return 5;    // PROX_FDTYPE_KQUEUE / anon
}

bool host_to_guest_path(const char* hpath, char* out, size_t cap) {
  const char* root = path::root();
  size_t rlen = path::root_len();
  if (rlen && strncmp(hpath, root, rlen) == 0 && (hpath[rlen] == 0 || hpath[rlen] == '/')) {
    const char* tail = hpath + rlen;
    snprintf(out, cap, "%s", *tail ? tail : "/");
    return true;
  }
  snprintf(out, cap, "/");
  return false;
}

bool is_hidden_fd(int32_t target, int32_t caller, int fd, int self_dir_fd = -1) {
  if (fd < 0 || fd == self_dir_fd || fd == kLogFd) return true;
  if (target == caller) {
    return is_open_receiver(fd) || fileport::is_internal_fd(fd) || proc::is_image_fd(fd) ||
           kevent::is_internal_fd(fd) || net_is_internal_fd(fd) || wifi::is_internal_fd(fd);
  }
  return fd >= fileport::kPrivate;
}

}  // namespace

// proc_info_extended_id(callnum, pid, flavor, flags, ext_id, arg, buffer, buffersize): the
// same queries, answered only if the pid still names the process the caller means
// (PIF_COMPARE_IDVERSION 1: ext_id is its idversion; PIF_COMPARE_UNIQUEID 2: its unique
// id). Here every process has idversion 1 and its pid as unique id.
Sys proc_info(Ctx&, const uint64_t* a);
Sys proc_info_extended_id(Ctx& c, const uint64_t* a) {
  uint32_t flags = static_cast<uint32_t>(a[3]);
  if ((flags & 3) == 3) return Sys::fail(d::EINVAL_);
  if (static_cast<int>(a[0]) == 2) {
    int32_t pid = static_cast<int32_t>(a[1]) ? static_cast<int32_t>(a[1]) : proc::self_pid();
    if (((flags & 1) && a[4] != 1) || ((flags & 2) && a[4] != static_cast<uint64_t>(pid))) return Sys::fail(d::ESRCH_);
  }
  const uint64_t b[6] = {a[0], a[1], a[2], a[5], a[6], a[7]};
  return proc_info(c, b);
}

// proc_info(callnum, pid, flavor, arg, buffer, buffersize)
Sys proc_info(Ctx&, const uint64_t* a) {
  int call = static_cast<int>(a[0]);
  int pid = static_cast<int>(a[1]);
  int flavor = static_cast<int>(a[2]);
  uint64_t buf = a[4], cap = a[5];
  const int32_t caller = proc::self_pid();
  int self = caller;
  int32_t target_ppid = 0;
  char target_path[path::kMax] = {};
  if (call == 2) {
    // Any process in the table: answers are about it (`self` below means the target).
    int32_t t = pid ? pid : self;
    if (!proc::path_of(t, target_path, sizeof target_path)) return Sys::fail(d::ESRCH_);
    target_ppid = proc::ppid_of(t);
    self = t;
    pid = t;
  }
  switch (call) {
    case 1: {  // LISTPIDS
      int32_t bufsize = static_cast<int32_t>(cap);
      // proc_listpids passes the selection type in the pid argument and value in flavor.
      // Keep non-root iOS callers restricted to themselves, matching iOS sandboxing.
      if ((!identity::ios() || proc::cred().euid == 0) &&
          (pid == 1 || pid == 2 || pid == 4 || pid == 5 || pid == 6)) {
        int32_t pids[proc::kMaxProcs];
        int count = proc::filter_pids(pid, static_cast<uint32_t>(flavor), pids);
        if (!buf) return Sys::ok((count + 20) * sizeof(int32_t));
        if (bufsize < static_cast<int32_t>(sizeof(int32_t))) return Sys::fail(d::ENOMEM_);
        size_t fit = static_cast<size_t>(bufsize) / sizeof(int32_t);
        if (fit < static_cast<size_t>(count)) count = static_cast<int>(fit);
        size_t bytes = static_cast<size_t>(count) * sizeof(int32_t);
        if (bytes && !idroid::trap::copy_out(buf, pids, bytes)) return Sys::fail(d::EFAULT_);
        return Sys::ok(bytes);
      }
      if (!buf) return Sys::ok(4 * 64);
      int32_t p = caller;
      return copy_out(buf, cap, &p, 4);
    }
    case 2: {  // PIDINFO
      if (pid != self && pid != 0) return Sys::fail(d::ESRCH_);
      proc::Cred cr{};
      proc::cred_of_pid(pid, &cr);  // the target's ids
      // struct proc_bsdinfo (136 bytes) and struct proc_taskinfo (96 bytes), as XNU lays them
      // out; PROC_PIDTASKALLINFO is the one followed by the other.
      auto bsdinfo = [&](uint8_t* b) {
        uint32_t v[12] = {0x10 /*LP64*/, 2 /*SRUN*/, 0, static_cast<uint32_t>(self),
                          static_cast<uint32_t>(target_ppid), cr.euid, cr.egid, cr.ruid, cr.rgid, cr.svuid,
                          cr.svgid};
        memcpy(b, v, 48);
        strncpy(reinterpret_cast<char*>(b + 48), exe_name(target_path), 16);
        strncpy(reinterpret_cast<char*>(b + 64), exe_name(target_path), 32);
        uint32_t pgid = static_cast<uint32_t>(self);
        memcpy(b + 100, &pgid, 4);
        uint64_t start = static_cast<uint64_t>(g_start);
        memcpy(b + 120, &start, 8);
      };
      auto taskinfo = [pid](uint8_t* b) {
        uint8_t task[96] = {};
        uint64_t vsz = 1ull << 32, rsz = 64ull << 20;
        memcpy(task, &vsz, 8);
        memcpy(task + 8, &rsz, 8);
        int hp = proc::host_pid_of(pid);
        task_counters(hp, task);
        proc::Memory m{};
        if (proc::memory(hp, m)) {
          uint32_t csw = static_cast<uint32_t>(m.csw);
          memcpy(task + 80, &csw, 4);  // pti_csw
        }
        memcpy(b, task, sizeof task);
      };
      switch (flavor) {
        case 1: {  // PROC_PIDLISTFDS: array of { int32_t proc_fd; uint32_t proc_fdtype; }
          int hp = proc::host_pid_of(pid);
          if (hp <= 0) return Sys::fail(d::ESRCH_);
          if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
          int32_t bufsize = static_cast<int32_t>(cap);
          if (buf && bufsize < 0) return Sys::fail(d::ENOMEM_);
          char dirpath[64];
          path::format_proc_pid(dirpath, sizeof dirpath, hp, "/fd");
          DIR* dir = opendir(dirpath);
          if (!dir) return Sys::ok(0);
          struct FdEnt { int32_t fd; uint32_t type; };
          std::vector<FdEnt> fds;
          const int self_dir_fd = (pid == caller) ? dirfd(dir) : -1;
          while (dirent* ent = readdir(dir)) {
            if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
            int fd = atoi(ent->d_name);
            if (is_hidden_fd(pid, caller, fd, self_dir_fd)) continue;
            char fpath[96];
            path::format_proc_pid_fd(fpath, sizeof fpath, hp, fd);
            struct stat st{};
            if (stat(fpath, &st) != 0) continue;
            fds.push_back({fd, fd_type_of(st)});
          }
          closedir(dir);
          size_t total = fds.size() * sizeof(FdEnt);
          if (!buf) return Sys::ok(total);
          size_t fit = (static_cast<size_t>(bufsize) / sizeof(FdEnt)) * sizeof(FdEnt);
          if (fit > total) fit = total;
          if (fit && !idroid::trap::copy_out(buf, fds.data(), fit)) return Sys::fail(d::EFAULT_);
          return Sys::ok(fit);
        }
        case 2: {  // PROC_PIDTASKALLINFO: proc_bsdinfo, then proc_taskinfo
          if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
          uint8_t b[136 + 96] = {};
          bsdinfo(b);
          taskinfo(b + 136);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 3: {  // PROC_PIDTBSDINFO
          uint8_t b[136] = {};
          bsdinfo(b);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 13: {  // PROC_PIDT_SHORTBSDINFO
          uint8_t b[64] = {};
          uint32_t v[4] = {static_cast<uint32_t>(self), static_cast<uint32_t>(target_ppid),
                           static_cast<uint32_t>(self), 2};
          memcpy(b, v, 16);
          strncpy(reinterpret_cast<char*>(b + 16), exe_name(target_path), 16);
          uint32_t tail[7] = {0x10 /*LP64*/, cr.euid, cr.egid, cr.ruid, cr.rgid, cr.svuid, cr.svgid};
          memcpy(b + 32, tail, sizeof tail);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 11: {  // PROC_PIDPATHINFO: copies the NUL-terminated path and returns 0
          size_t len = strlen(target_path) + 1;
          int32_t bufsize = static_cast<int32_t>(cap);
          if (bufsize < 0 || static_cast<size_t>(bufsize) < len) return Sys::fail(d::ENOMEM_);
          if (!idroid::trap::copy_out(buf, target_path, len)) return Sys::fail(d::EFAULT_);
          return Sys::ok(0);
        }
        case 18: {  // PROC_PIDT_BSDINFOWITHUNIQID: proc_bsdinfo + proc_uniqidentifierinfo
          uint8_t b[192] = {};
          bsdinfo(b);
          uint64_t uniq = static_cast<uint64_t>(self);
          uint64_t parent = target_ppid > 0 ? static_cast<uint64_t>(target_ppid) : 0;
          int32_t version = 1;
          memcpy(b + 136 + 16, &uniq, 8);
          memcpy(b + 136 + 24, &parent, 8);
          memcpy(b + 136 + 32, &version, 4);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 17: {  // PROC_PIDUNIQIDENTIFIERINFO: uuid, uniqueid, puniqueid, idversion
          uint8_t b[56] = {};
          uint64_t uniq = static_cast<uint64_t>(self);
          uint64_t puniq = target_ppid > 0 ? static_cast<uint64_t>(target_ppid) : 0;
          memcpy(b + 16, &uniq, 8);
          memcpy(b + 24, &puniq, 8);
          int32_t idv = 1;
          memcpy(b + 32, &idv, 4);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 4: {  // PROC_PIDTASKINFO
          if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
          uint8_t b[96] = {};
          taskinfo(b);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 8: case 22: case 23: {  // PROC_PIDREGIONPATHINFO[2|3]: proc_regioninfo (96) + vnode_info_path (1176)
          // bsd/sys/proc_info.h: flavors 8/22 take a starting guest address in arg; flavor 23
          // searches mapped vnodes matching the guest filesystem identifier (dev_t) in arg.
          int hp = proc::host_pid_of(pid);
          if (hp <= 0) return Sys::fail(d::ESRCH_);
          if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
          uint64_t want = a[3];
          char mpath[64];
          path::format_proc_pid(mpath, sizeof mpath, hp, "/maps");
          int fd = open(mpath, O_RDONLY | O_CLOEXEC);
          if (fd < 0) return Sys::fail(d::ESRCH_);
          uint8_t b[96 + 1176] = {};
          bool found = false;
          const uint64_t glo = vm::kGuestLo, ghi = vm::guest_hi();
          auto check_vma = [&](uint64_t lo, uint64_t hi, uint64_t off, int prot, bool shared,
                               const char* p) -> bool {
            if (lo >= ghi) return false;
            if (hi <= glo) return true;
            if (flavor != 23 && hi <= want) return true;
            if (prot == 0) return true;
            while (*p == ' ' || *p == '\t') ++p;
            char fpath[512] = {};
            if (*p == '/') {
              size_t len = strcspn(p, "\r\n");
              if (len >= sizeof fpath) len = sizeof fpath - 1;
              memcpy(fpath, p, len);
              fpath[len] = 0;
            }
            if (!fpath[0] && (flavor == 22 || flavor == 23)) return true;
            struct stat st{};
            bool have_stat = fpath[0] && stat(fpath, &st) == 0;
            if (flavor == 23) {
              if (!have_stat) return true;
              int32_t dev = volume_dev(fpath);
              if (dev < 0 || static_cast<uint64_t>(static_cast<uint32_t>(dev)) != want) return true;
            }
            uint32_t uprot = static_cast<uint32_t>(prot);
            uint32_t max_prot = 7, inh = 1;
            uint32_t flags = shared ? 1u : 0u;
            uint64_t sz = hi - lo;
            uint32_t share_mode = shared ? 4u : 2u;
            memcpy(b + 0, &uprot, 4);
            memcpy(b + 4, &max_prot, 4);
            memcpy(b + 8, &inh, 4);
            memcpy(b + 12, &flags, 4);
            memcpy(b + 16, &off, 8);
            memcpy(b + 60, &share_mode, 4);  // pri_share_mode
            memcpy(b + 80, &lo, 8);          // pri_address
            memcpy(b + 88, &sz, 8);          // pri_size
            if (fpath[0]) {
              if (have_stat) {
                fill_vinfo_stat(b + 96, st);
                int vtype = vnode_type_of(st.st_mode);
                memcpy(b + 96 + 136, &vtype, 4);
              }
              host_to_guest_path(fpath, reinterpret_cast<char*>(b + 96 + 152), 1024);
            }
            found = true;
            return false;
          };
          const uint64_t start = (flavor == 23) ? glo : (want > glo ? want : glo);
          const uint64_t qflags = (flavor == 22 || flavor == 23) ? PROCMAP_QUERY_FILE_BACKED_VMA : 0;
          memobj::scan_maps_fd(fd, start, check_vma, qflags);
          close(fd);
          if (!found) return Sys::fail(d::EINVAL_);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 9: {  // PROC_PIDVNODEPATHINFO: pvi_cdir (1176) + pvi_rdir (1176)
          int hp = proc::host_pid_of(pid);
          if (hp <= 0) return Sys::fail(d::ESRCH_);
          if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
          uint8_t b[1176 * 2] = {};
          auto fill_stat = [](uint8_t* dst, const char* hpath) {
            struct stat st{};
            if (hpath && stat(hpath, &st) == 0) {
              fill_vinfo_stat(dst, st);
              int vtype = vnode_type_of(st.st_mode);
              memcpy(dst + 136, &vtype, 4);
            }
          };
          char gcwd[512] = "/";
          if (pid == caller) {
            snprintf(gcwd, sizeof gcwd, "%s", path::process_cwd());
          } else {
            proc::cwd_of(pid, gcwd, sizeof gcwd);
          }
          snprintf(reinterpret_cast<char*>(b + 152), 1024, "%s", gcwd);
          char hcwd[path::kMax];
          if (path::resolve(gcwd, true, hcwd) == 0) fill_stat(b, hcwd);
          else fill_stat(b, path::root());
          snprintf(reinterpret_cast<char*>(b + 1176 + 152), 1024, "/");
          fill_stat(b + 1176, path::root());
          return copy_out(buf, cap, b, sizeof b);
        }
        case 30: {  // PROC_PIDPLATFORMINFO: the platform the binary was built for
          uint32_t platform = loader::g_platform;
          return copy_out(buf, cap, &platform, 4);
        }
        case 20: {  // PROC_PIDCOALITIONINFO: resource and jetsam coalition ids, then reserved
          uint64_t ids[2] = {1, 2};
          proc::coalition_of_pid(pid, ids);
          uint64_t b[5] = {ids[0], ids[1], 0, 0, 0};
          return copy_out(buf, cap, b, sizeof b);
        }
        default:
          if (flavor == 24 || flavor == 25) return Sys::fail(d::ESRCH_);  // no exit reason yet
          ILOG(kMissing, "proc_info pidinfo flavor %d", flavor);
          return Sys::fail(d::ENOTSUP_);
      }
    }
    case 3: {  // PROC_INFO_CALL_PIDFDINFO(pid, flavor, fd, buffer, buffersize)
      int32_t t = pid ? pid : caller;
      int hp = proc::host_pid_of(t);
      if (hp <= 0) return Sys::fail(d::ESRCH_);
      if (!can_inspect(t, caller)) return Sys::fail(d::EPERM_);
      int fd = static_cast<int>(a[3]);
      if (is_hidden_fd(t, caller, fd))
        return Sys::fail(d::EBADF_);
      char fpath[96];
      path::format_proc_pid_fd(fpath, sizeof fpath, hp, fd);
      struct stat st{};
      if (stat(fpath, &st) != 0) return Sys::fail(d::EBADF_);
      uint32_t actual_type = fd_type_of(st);
      if (flavor == 1 || flavor == 2) {  // PROC_PIDFDVNODEINFO / PROC_PIDFDVNODEPATHINFO
        if (actual_type != 1) return Sys::fail(d::EBADF_);
        uint8_t b[24 + 152 + 1024] = {};
        memcpy(b + 16, &actual_type, 4);
        fill_vinfo_stat(b + 24, st);
        int vtype = vnode_type_of(st.st_mode);
        memcpy(b + 24 + 136, &vtype, 4);
        if (flavor == 2) {
          char link[path::kMax];
          ssize_t n = readlink(fpath, link, sizeof link - 1);
          if (n > 0) {
            link[n] = 0;
            host_to_guest_path(link, reinterpret_cast<char*>(b + 24 + 152), 1024);
          }
        }
        size_t sz = flavor == 1 ? (24 + 152) : (24 + 152 + 1024);
        return copy_out(buf, cap, b, sz);
      }
      if (flavor == 3) {  // PROC_PIDFDSOCKETINFO: proc_fileinfo (24) + socket_info (768) = 792 (bsd/sys/proc_info.h)
        if (!S_ISSOCK(st.st_mode)) return Sys::fail(d::ENOTSOCK_);
        uint8_t b[24 + 768] = {};
        uint32_t ftype = 2;
        memcpy(b + 16, &ftype, 4);
        fill_vinfo_stat(b + 24, st);
        uint64_t handle = static_cast<uint64_t>(st.st_ino);
        memcpy(b + 24 + 136, &handle, 8);  // soi_so
        int family = 0;                    // AF_UNSPEC when remote metadata is unavailable
        int stype = 0, proto = 0, kind = 0;  // SOCKINFO_GENERIC
        if (t == caller) {
          int hdom = 0;
          socklen_t slen = sizeof hdom;
          if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &hdom, &slen) == 0) {
            if (hdom == AF_UNIX) { family = 1; kind = 3 /*SOCKINFO_UN*/; }
            else if (hdom == AF_INET) { family = 2; kind = 1 /*SOCKINFO_IN*/; }
            else if (hdom == AF_INET6) { family = 30; kind = 1 /*SOCKINFO_IN*/; }
          }
          slen = sizeof stype;
          if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) != 0) stype = 0;
          slen = sizeof proto;
          if (getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &proto, &slen) != 0) proto = 0;
          if (kind == 1 && stype == SOCK_STREAM) kind = 2;  // SOCKINFO_TCP
        }
        memcpy(b + 24 + 152, &stype, 4);   // soi_type
        memcpy(b + 24 + 156, &proto, 4);   // soi_protocol
        memcpy(b + 24 + 160, &family, 4);  // soi_family
        memcpy(b + 24 + 232, &kind, 4);    // soi_kind
        return copy_out(buf, cap, b, sizeof b);
      }
      if (flavor == 6) {  // PROC_PIDFDPIPEINFO: proc_fileinfo (24) + pipe_info (160)
        if (!S_ISFIFO(st.st_mode)) return Sys::fail(d::EBADF_);
        uint8_t b[24 + 160] = {};
        uint32_t ftype = 6;
        memcpy(b + 16, &ftype, 4);
        fill_vinfo_stat(b + 24, st);
        uint64_t handle = static_cast<uint64_t>(st.st_ino);
        memcpy(b + 24 + 136, &handle, 8);
        return copy_out(buf, cap, b, sizeof b);
      }
      if (flavor == 7) {  // PROC_PIDFDKQUEUEINFO: proc_fileinfo (24) + kqueue_info (144)
        if (actual_type != 5) return Sys::fail(d::EBADF_);
        uint8_t b[24 + 144] = {};
        uint32_t ftype = 5;
        memcpy(b + 16, &ftype, 4);
        fill_vinfo_stat(b + 24, st);
        return copy_out(buf, cap, b, sizeof b);
      }
      return Sys::fail(d::ENOTSUP_);
    }
    case 9: {  // PIDRUSAGE: each rusage_info version extends the preceding one.
      static const uint32_t kSizes[7] = {96, 144, 160, 248, 296, 304, 464};
      if (flavor < 0 || flavor > 6) return Sys::fail(d::EINVAL_);
      if (pid <= 0) return Sys::fail(d::ESRCH_);
      int hp = proc::host_pid_of(pid);
      if (hp <= 0) return Sys::fail(d::ESRCH_);
      if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
      uint64_t usage[58] = {};
      uint8_t task[96] = {};
      task_counters(hp, task, false);
      memcpy(usage + 2, task + 16, 16);  // user and system time in Mach ticks
      memcpy(usage + 6, task + 56, 4);   // pageins
      proc::Memory m{};
      if (proc::memory(hp, m)) {
        usage[7] = m.locked;
        usage[8] = m.resident;
        usage[9] = m.footprint();
      }
      usage[10] = proc::start_abstime_of(pid);  // ri_proc_start_abstime
      if (flavor >= 2) {
        auto io = proc::disk_io(hp);
        usage[18] = io.read;
        usage[19] = io.written;
        if (flavor >= 3) {
          uint64_t u = 0, s = 0;
          memcpy(&u, task + 16, 8);
          memcpy(&s, task + 24, 8);
          usage[20] = u + s;  // ri_cpu_time_qos_default
          if (flavor >= 4) {
            usage[29] = io.written;    // ri_logical_writes
            usage[30] = m.peak;        // ri_lifetime_max_phys_footprint
            usage[33] = (u + s) * 40;  // ri_billed_energy (nanojoules)
          }
        }
      }
      return idroid::trap::copy_out(buf, usage, kSizes[flavor]) ? Sys::ok() : Sys::fail(d::EFAULT_);
    }
    case 0xb: {  // PROC_INFO_CALL_LISTCOALITIONS: pid=flavor (1=all, 2=single), flavor=coaltype
      const uint32_t euid = proc::cred().euid;
      if (identity::ios() && euid != 0) return Sys::fail(d::EPERM_);
      int coal_type = (pid == 1) ? -1 : (pid == 2 ? flavor : -2);
      if (coal_type == -2) return Sys::fail(d::EINVAL_);
      int32_t bufsize = static_cast<int32_t>(cap);
      if (buf && bufsize < 0) return Sys::fail(d::ENOMEM_);
      proc::CoalitionEntry entries[proc::kMaxProcs * 2];
      int count = proc::list_coalitions(coal_type, euid != 0, euid, entries, proc::kMaxProcs * 2);
      size_t total = static_cast<size_t>(count) * sizeof(proc::CoalitionEntry);
      if (!buf || !bufsize) return Sys::ok(total);
      size_t fit = (static_cast<size_t>(bufsize) / sizeof(proc::CoalitionEntry)) * sizeof(proc::CoalitionEntry);
      if (fit > total) fit = total;
      if (fit && !idroid::trap::copy_out(buf, entries, fit)) return Sys::fail(d::EFAULT_);
      return Sys::ok(fit);
    }
    case 7: {  // PROC_INFO_CALL_TERMINATE: libproc's proc_terminate
      // XNU chooses SIGKILL for a tracked, clean process and SIGTERM otherwise, sends the
      // signal, and returns it as proc_info's result. iDroid does not track memorystatus
      // dirty state, so take the clean-process path launchd expects for the prelogin jobs.
      if (pid <= 0) return Sys::fail(d::EINVAL_);
      if (pid == caller) return Sys::fail(d::EPERM_);
      // XNU finds the process before checking whether the caller may signal it.
      if (proc::host_pid_of(pid) <= 0) return Sys::fail(d::ESRCH_);
      if (!can_signal(pid, caller)) return Sys::fail(d::EPERM_);
      int error = proc::terminate_process(pid);
      if (error) return Sys::fail(error);
      return Sys::ok(SIGKILL);
    }
    case 5:   // SETCONTROL
    case 8:   // DIRTYCONTROL
    case 0xe: // UDATA_INFO
      return Sys::ok();
    case 0xf:  // PROC_INFO_CALL_SET_DYLD_IMAGES (XNU bsd/kern/proc_info.c)
      // Record the caller's address as an opaque value, including NULL. No copyin.
      if (pid != self || !proc::update_dyld_info(buf, static_cast<uint32_t>(cap)))
        return Sys::fail(d::EINVAL_);
      return Sys::ok();
    default:
      ILOG(kMissing, "proc_info call %d flavor %d", call, flavor);
      return Sys::fail(d::ENOTSUP_);
  }
}

}  // namespace idroid::trap
