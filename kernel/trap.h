// SPDX-License-Identifier: GPL-3.0-or-later

// Trap dispatch: every guest `svc #0x80` arrives here (SIGSYS from seccomp).
//
// x16 selects the call, as XNU's handle_svc does:
//   0x80000000      platform call (x3 = code: 2 set cthread, 3 get cthread)
//   negative        Mach trap -x16; result (kern_return_t) in x0
//   0               indirect BSD syscall, number in x0, arguments from x1
//   positive        BSD syscall; on error PSTATE.C is set and x0 = errno
#pragma once
#include <cstddef>
#include <cstdint>
#include <ucontext.h>

namespace idroid {
struct ThreadHost;
}

namespace idroid::trap {

struct Ctx {
  ucontext_t* uc;
  ThreadHost* th;
  uint64_t* x() { return reinterpret_cast<uint64_t*>(uc->uc_mcontext.regs); }
};

// A BSD result: err == 0 -> v0 (and v1 for the calls that return two values).
struct Sys {
  int err = 0;
  uint64_t v0 = 0, v1 = 0;
  static Sys ok(uint64_t v = 0, uint64_t v1 = 0) { return {0, v, v1}; }
  static Sys fail(int e) { return {e, 0, 0}; }
};

void dispatch(ucontext_t* uc);
[[noreturn]] void guest_crashed(int sig);

// The guest's memory as XNU's copyin/copyout reach it (bsd_sysctl.cpp): false where the
// bytes are not the guest's or not mapped, which is EFAULT for the caller.
bool copy_in(void* dst, uint64_t src, size_t n);
bool copy_out(uint64_t dst, const void* src, size_t n);

// Implemented per family.
Sys bsd(Ctx& c, int num, const uint64_t* a);
void task_counters(int host_pid, uint8_t (&task)[96], bool want_vsize = true);
uint64_t mach(Ctx& c, int num, const uint64_t* a);

// In a forked child: forget the parent's psynch mutex handoffs.
void reset_sync_after_fork();
bool synthetic_device(const char* host_path);
bool is_anonymous_pipe(int fd);

// NECP result readiness and lifetime (bsd_net.cpp) and effective en0 IPv4 (bsd_if.cpp).
uint32_t net_ipv4_source();
bool net_en0_ipv4(uint32_t* addr, uint32_t* mask);
void necp_route_event();
bool necp_has_route_watch();
void necp_route_tick();
void necp_duplicated(int from, int to, bool clofork = false, bool fileport = false);
int necp_clofork(int fd, int flags = -1);
void net_fd_closed(int fd);
bool net_is_internal_fd(int fd);
bool icmp_poll_err_is_readable(int fd);
ssize_t icmp_format_errqueue_packet(int fd, uint8_t ee_type, uint8_t ee_code, uint32_t offender_ip,
                                    uint32_t orig_dst_ip, const uint8_t* err_payload,
                                    size_t err_payload_len, bool peek, uint8_t* dst_buf,
                                    size_t dst_cap, bool* truncated_out = nullptr);
uint32_t net_guest_ifindex_to_host(uint32_t gif);
uint32_t net_host_ifindex_to_guest(uint32_t hif);
void necp_before_fork();
void necp_after_fork();
enum class NecpReset { Fork, Spawn, Exec };
void necp_reset(NecpReset how);

// The value of an entitlement in a program's code signature (codesign.cpp): false when it
// is absent or false; otherwise out gets its first string, or "true".
bool entitlement(const char* guest_path, const char* key, char* out, size_t cap);
void codesign_before_fork();
void codesign_after_fork(bool child);

// Shared lock for file status flag changes, initialized before the first fork.
void init_status_lock();
int spawn_open(const char* name, int flags, unsigned mode);
Sys checked_truncate(const char* name, int64_t length);
bool is_open_receiver(int fd);
bool begin_open_exec();
void end_open_exec();
void open_before_fork();
void open_after_fork(bool child);

// Serialize close and replacement against file range operations.
void reset_fd_slots_after_fork();
int close_guest_slot(int fd);
int replace_guest_slot(int from, int to, int flags);

// Shared (fsid, inode) -> guest path cache in shm (bsd_fs.cpp), used by fsgetpath /
// openbyid_np to resolve file-reference URLs and bookmarks across processes.
void init_ino_cache();
void record_inode_path(int32_t fsid, uint64_t ino, const char* guest_path, bool listed = false);
void note_inode_path(int32_t fsid, uint64_t ino, const char* guest_path);
bool lookup_inode_path(int32_t fsid, uint64_t ino, char* out, size_t cap);
bool lookup_local_inode_path(int32_t fsid, uint64_t ino, char* out, size_t cap);
bool find_inode_path(int32_t fsid, uint64_t ino, char* out, size_t cap,
                     const char* stale = nullptr);

// The device number of the volume a file is on (bsd_fs.cpp): what stat's st_dev, the
// first word of an fsid (statfs, getattrlist) and dyld's file identities all are, one per
// guest mount. By host path (resolved, as path::resolve leaves it) or descriptor; -1 when
// the file is outside the guest's root (pipes, sockets, the host's device nodes).
int32_t volume_dev(const char* host_path);
int32_t volume_dev(int fd);

// The audit user id (auid) for an audit session id (bsd_misc.cpp), or -1 (AU_DEFAUDITID).
int32_t audit_auid_of(int32_t asid);

// Snapshot membership and metadata across session adoption/reclamation. Call outside
// the IPC lock; message construction already pins its lookup with that lock.
struct AuditIdentity { int32_t asid, auid; };
AuditIdentity audit_identity_of_pid(int32_t pid);

// fchmod_extended(fd, uid, gid, mode, xsecurity) (bsd_fs.cpp): the owner and the mode of a
// descriptor together, an id or a mode of -1 leaving it alone, ACLs not kept; the superuser
// moves the owner and the owner moves the group to one of its own. 0 or an errno.
int fchmod_extended(int fd, uint32_t uid, uint32_t gid, int32_t mode);

const char* bsd_name(int num);
const char* mach_name(int num);

}  // namespace idroid::trap
