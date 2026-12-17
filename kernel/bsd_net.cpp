// SPDX-License-Identifier: GPL-3.0-or-later

// Darwin Internet sockets and Network.framework's network path queries.
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/errqueue.h>
#include <linux/tcp.h>
#include <net/if.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <climits>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "commpage.h"
#include "darwin.h"
#include "gen/trap_names.inc"
#include "identity.h"
#include "kevent.h"
#include "log.h"
#include "proc.h"
#include "torch.h"
#include "wifi.h"
#include "memobj.h"
#include "path.h"
#include "shm.h"
#include "trap.h"
#include "vm.h"

namespace idroid { extern char g_exe_path[1024]; }

namespace idroid::trap {
bool net_route_fd(int fd);
bool net_lo_reconnect(int fd);
bool net_ctl_fd(int fd);
Sys net_ctl_write(int fd, const void* buf, size_t len);

// NetworkLink writes Inet6Address.getHostAddress(), whose zone can be a
// decimal host interface index or an interface name.
uint32_t dns_scope_id(const char* zone) {
  const char* end = zone + strlen(zone);
  unsigned index = 0;
  auto [ptr, ec] = std::from_chars(zone, end, index);
  if (ptr != end) return if_nametoindex(zone);
  return ec == std::errc{} && index <= INT_MAX ? index : 0;
}

namespace {
using namespace idroid::gen;
namespace d = idroid::darwin;

template <typename T>
T* gp(uint64_t addr) { return reinterpret_cast<T*>(addr); }
Sys host(long r) { return r < 0 ? Sys::fail(d::err(errno)) : Sys::ok(static_cast<uint64_t>(r)); }

constexpr uint32_t kInterfaceIndex = 4;
constexpr int kIpOutIf = 0x25e0;

// Darwin ancillary / socket-option flags tracked per open socket description (shared across dup).
// Origins: XNU bsd/sys/socket.h, bsd/netinet/in.h, bsd/netinet6/in6.h, bsd/netinet/icmp6.h.
constexpr uint8_t kRecvIpPktInfo = 1u << 0;      // IP_PKTINFO (26)
constexpr uint8_t kRecvIpDstAddr = 1u << 1;      // IP_RECVDSTADDR (7)
constexpr uint8_t kRecvIpIf = 1u << 2;           // IP_RECVIF (20)
constexpr uint8_t kRecvIpv6PktInfo = 1u << 3;    // IPV6_RECVPKTINFO (61) / IPV6_PKTINFO (46)
constexpr uint8_t kRecvIpv62292Pkt = 1u << 4;    // IPV6_2292PKTINFO (19)
constexpr uint8_t kRecvIpv6HopLimit = 1u << 5;   // IPV6_RECVHOPLIMIT (37)
constexpr uint8_t kRecvIpv62292Hop = 1u << 6;    // IPV6_2292HOPLIMIT (20)

constexpr uint8_t kGuestReuseAddr = 1u << 0;     // SO_REUSEADDR (0x0004)
constexpr uint8_t kGuestReusePort = 1u << 1;     // SO_REUSEPORT (0x0200)
constexpr uint8_t kGuestReuseTracked = 1u << 2;  // reuse bits initialized for this fd

constexpr int kInertBits = 65536;
constexpr uint32_t kNstatCtlId = 2;
std::atomic<uint64_t> g_inert_ctl[kInertBits / 64];

struct IcmpProbe {
  uint64_t order = 0;
  uint16_t guest_id = 0;       // network byte order as sent by guest
  uint16_t seq = 0;            // network byte order as sent by guest
  uint32_t dst_ip = 0;         // network byte order IPv4 destination
  uint8_t dst_ip6[16]{};       // network byte order IPv6 destination
  uint16_t orig_icmp_len = 8;  // original ICMP Echo length (>= 8)
  uint8_t ttl = 64;            // per-probe TTL
  uint8_t data_len = 0;        // prefix bytes stored in data[]
  uint8_t data[24]{};          // Echo payload prefix after 8-byte ICMP header
  bool is_v6 = false;
  bool active = false;
};

struct IcmpState {
  uint16_t guest_id = 0;
  uint16_t last_seq = 0;
  uint32_t last_dst_ip = 0;
  uint8_t last_ttl = 64;
  uint64_t next_order = 1;
  IcmpProbe probes[32]{};
  // Cached error-queue packet preserved across MSG_PEEK (Linux ip_recv_error dequeues on peek).
  bool has_peeked_err = false;
  bool has_peeked_err_peer = false;
  uint8_t peeked_err_pkt[56]{};
  size_t peeked_err_len = 0;
  sockaddr_in peeked_err_peer{};
};

struct SocketMeta {
  std::atomic<uint8_t> recv_cmsg_mask{0};
  std::atomic<uint8_t> reuse_mask{0};
  std::atomic<bool> is_icmp_v4{false};
  std::atomic<bool> is_icmp_v6{false};
  std::atomic<bool> hdrincl{false};
  // Allocated only for ICMPv4/ICMPv6 sockets; guarded by g_meta_lock (also held across fork).
  std::unique_ptr<IcmpState> icmp;
};

std::mutex g_meta_lock;
std::vector<std::shared_ptr<SocketMeta>> g_fd_meta;
std::atomic<bool> g_has_meta{false};

std::shared_ptr<SocketMeta> socket_meta(int fd, bool create) {
  if (fd < 0 || fd >= kInertBits) return nullptr;
  if (!create && !g_has_meta.load(std::memory_order_acquire)) return nullptr;
  std::lock_guard<std::mutex> hold(g_meta_lock);
  if (static_cast<size_t>(fd) >= g_fd_meta.size()) {
    if (!create) return nullptr;
    g_fd_meta.resize(static_cast<size_t>(fd) + 1);
  }
  if (!g_fd_meta[fd] && create) {
    g_fd_meta[fd] = std::make_shared<SocketMeta>();
    g_has_meta.store(true, std::memory_order_release);
  }
  return g_fd_meta[fd];
}

std::shared_ptr<SocketMeta> meta_install_fresh(int fd, bool create) {
  if (fd < 0 || fd >= kInertBits) return nullptr;
  if (!create && !g_has_meta.load(std::memory_order_acquire)) return nullptr;
  std::lock_guard<std::mutex> hold(g_meta_lock);
  if (static_cast<size_t>(fd) >= g_fd_meta.size()) {
    if (!create) return nullptr;
    g_fd_meta.resize(static_cast<size_t>(fd) + 1);
  }
  if (create) {
    auto m = std::make_shared<SocketMeta>();
    g_fd_meta[fd] = m;
    g_has_meta.store(true, std::memory_order_release);
    return m;
  }
  g_fd_meta[fd].reset();
  return nullptr;
}

void meta_close(int fd) {
  if (!g_has_meta.load(std::memory_order_acquire) || fd < 0) return;
  std::lock_guard<std::mutex> hold(g_meta_lock);
  if (static_cast<size_t>(fd) < g_fd_meta.size()) g_fd_meta[fd].reset();
}

void meta_duplicate(int from, int to) {
  if (from == to || from < 0 || to < 0 || from >= kInertBits || to >= kInertBits) return;
  std::lock_guard<std::mutex> hold(g_meta_lock);
  size_t need = static_cast<size_t>(std::max(from, to)) + 1;
  if (g_fd_meta.size() < need) g_fd_meta.resize(need);
  if (!g_fd_meta[from]) {
    g_fd_meta[from] = std::make_shared<SocketMeta>();
  }
  g_fd_meta[to] = g_fd_meta[from];
  g_has_meta.store(true, std::memory_order_release);
}

bool is_icmp_v4_fd(int fd) {
  auto m = socket_meta(fd, false);
  return m && m->is_icmp_v4.load(std::memory_order_acquire);
}

bool is_icmp_v6_fd(int fd) {
  auto m = socket_meta(fd, false);
  return m && m->is_icmp_v6.load(std::memory_order_acquire);
}

void icmp_set_hdrincl(int fd, bool on) {
  if (auto m = socket_meta(fd, true)) m->hdrincl.store(on, std::memory_order_release);
}

bool icmp_get_hdrincl(int fd) {
  auto m = socket_meta(fd, false);
  return m && m->hdrincl.load(std::memory_order_acquire);
}

uint8_t get_recv_cmsg_mask(int fd) {
  auto m = socket_meta(fd, false);
  return m ? m->recv_cmsg_mask.load(std::memory_order_relaxed) : 0;
}

void set_recv_cmsg_bit(int fd, uint8_t bit, bool on) {
  if (auto m = socket_meta(fd, true)) {
    if (on) m->recv_cmsg_mask.fetch_or(bit, std::memory_order_relaxed);
    else m->recv_cmsg_mask.fetch_and(static_cast<uint8_t>(~bit), std::memory_order_relaxed);
  }
}

uint8_t get_reuse_mask(int fd) {
  if (auto m = socket_meta(fd, false)) {
    uint8_t cur = m->reuse_mask.load(std::memory_order_acquire);
    if (cur & kGuestReuseTracked) return cur;
  }
  // Descriptor was not opened via open_socket (e.g. received via SCM_RIGHTS) or not yet set:
  // seed tracked reuse state from the live host socket so SO_REUSEADDR is preserved.
  int h_addr = 0, h_port = 0;
  socklen_t hl = sizeof h_addr;
  (void)getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &h_addr, &hl);
  hl = sizeof h_port;
  (void)getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &h_port, &hl);
  uint8_t seeded = kGuestReuseTracked |
                   (h_addr ? kGuestReuseAddr : 0) |
                   (h_port ? kGuestReusePort : 0);
  if (auto m = socket_meta(fd, false)) {
    uint8_t expected = m->reuse_mask.load(std::memory_order_acquire);
    while (!(expected & kGuestReuseTracked)) {
      if (m->reuse_mask.compare_exchange_weak(expected, seeded, std::memory_order_acq_rel))
        return seeded;
    }
    return expected;
  }
  return seeded;
}

void set_reuse_mask(int fd, uint8_t mask) {
  if (auto m = socket_meta(fd, true)) {
    m->reuse_mask.store(static_cast<uint8_t>(mask | kGuestReuseTracked), std::memory_order_release);
  }
}

IcmpState& ensure_icmp_locked(SocketMeta& m) {
  if (!m.icmp) m.icmp = std::make_unique<IcmpState>();
  return *m.icmp;
}

uint16_t rfc1071_checksum(const uint8_t* data, size_t len) {
  uint32_t sum = 0;
  size_t i = 0;
  for (; i + 1 < len; i += 2) {
    uint16_t word = 0;
    memcpy(&word, data + i, 2);
    sum += word;
  }
  if (i < len) {
    uint16_t tail = data[i];
    sum += tail;
  }
  while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
  return static_cast<uint16_t>(~sum);
}

// RFC 1624 incremental ones'-complement checksum update when replacing old_w with new_w.
uint16_t rfc1624_update(uint16_t old_csum, uint16_t old_w, uint16_t new_w) {
  uint32_t sum = static_cast<uint16_t>(~old_csum);
  sum += static_cast<uint16_t>(~old_w);
  sum += new_w;
  while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
  uint16_t res = static_cast<uint16_t>(~sum);
  return res == 0 ? 0xffffu : res;
}

void icmp6_note_send(int fd, const uint8_t* buf, size_t len,
                     const sockaddr* dst, socklen_t dst_len) {
  // XNU bsd/netinet/icmp6.h: ICMP6_ECHO_REQUEST == 128, icmp6_id at +4, icmp6_seq at +6.
  if (len < 8 || !buf || buf[0] != 128) return;
  uint16_t gid = 0, gseq = 0;
  memcpy(&gid, buf + 4, 2);
  memcpy(&gseq, buf + 6, 2);
  uint8_t dst6[16]{};
  bool have_dst6 = false;
  if (dst && dst_len >= sizeof(sockaddr_in6) && dst->sa_family == AF_INET6) {
    memcpy(dst6, &reinterpret_cast<const sockaddr_in6*>(dst)->sin6_addr, 16);
    have_dst6 = true;
  } else {
    sockaddr_in6 peer{};
    socklen_t pl = sizeof peer;
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &pl) == 0 && peer.sin6_family == AF_INET6) {
      memcpy(dst6, &peer.sin6_addr, 16);
      have_dst6 = true;
    }
  }
  if (auto m = socket_meta(fd, false)) {
    std::lock_guard<std::mutex> hold(g_meta_lock);
    IcmpState& st = ensure_icmp_locked(*m);
    st.guest_id = gid;
    size_t slot = 0;
    uint64_t oldest = UINT64_MAX;
    for (size_t i = 0; i < std::size(st.probes); ++i) {
      if (!st.probes[i].active) { slot = i; break; }
      if (st.probes[i].order < oldest) { oldest = st.probes[i].order; slot = i; }
    }
    IcmpProbe& pr = st.probes[slot];
    pr = IcmpProbe{};
    pr.order = st.next_order++;
    pr.guest_id = gid;
    pr.seq = gseq;
    pr.is_v6 = true;
    if (have_dst6) memcpy(pr.dst_ip6, dst6, 16);
    pr.active = true;
  }
}

void icmp6_fixup_reply_header(int fd, uint8_t hdr[8],
                              const sockaddr* peer, socklen_t peer_len, int flags) {
  // XNU bsd/netinet/icmp6.h: ICMP6_ECHO_REPLY == 129, icmp6_cksum at +2, icmp6_id at +4, icmp6_seq at +6.
  if (hdr[0] != 129) return;
  auto m = socket_meta(fd, false);
  if (!m) return;
  uint16_t rseq = 0;
  memcpy(&rseq, hdr + 6, 2);
  uint8_t src6[16]{};
  bool have_src6 = false;
  if (peer && peer_len >= sizeof(sockaddr_in6) && peer->sa_family == AF_INET6) {
    memcpy(src6, &reinterpret_cast<const sockaddr_in6*>(peer)->sin6_addr, 16);
    have_src6 = true;
  } else {
    sockaddr_in6 p6{};
    socklen_t pl = sizeof p6;
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&p6), &pl) == 0 && p6.sin6_family == AF_INET6) {
      memcpy(src6, &p6.sin6_addr, 16);
      have_src6 = true;
    }
  }
  uint16_t want_id = 0;
  {
    std::lock_guard<std::mutex> hold(g_meta_lock);
    if (!m->icmp) return;
    IcmpState& st = *m->icmp;
    want_id = st.guest_id;
    int best = -1;
    int best_rank = 0;  // 2: seq + peer addr, 1: seq
    uint64_t best_order = UINT64_MAX;
    for (size_t i = 0; i < std::size(st.probes); ++i) {
      const IcmpProbe& pr = st.probes[i];
      if (!pr.active || !pr.is_v6 || pr.seq != rseq) continue;
      bool addr_ok = have_src6 && memcmp(pr.dst_ip6, src6, 16) == 0;
      int rank = addr_ok ? 2 : 1;
      if (rank > best_rank || (rank == best_rank && pr.order < best_order)) {
        best = static_cast<int>(i);
        best_rank = rank;
        best_order = pr.order;
      }
    }
    if (best >= 0) {
      want_id = st.probes[best].guest_id;
      if (!(flags & MSG_PEEK)) st.probes[best].active = false;
    }
  }
  uint16_t old_csum = 0, old_id = 0;
  memcpy(&old_csum, hdr + 2, 2);
  memcpy(&old_id, hdr + 4, 2);
  if (old_id != want_id) {
    uint16_t new_csum = rfc1624_update(old_csum, old_id, want_id);
    memcpy(hdr + 2, &new_csum, 2);
    memcpy(hdr + 4, &want_id, 2);
  }
}

void write_ipv4_hdr(uint8_t* hdr, uint16_t total_len, uint8_t ttl, uint32_t src_be, uint32_t dst_be) {
  memset(hdr, 0, 20);
  hdr[0] = 0x45;
  uint16_t tot_be = htons(total_len);
  memcpy(hdr + 2, &tot_be, 2);
  hdr[8] = ttl ? ttl : 64;
  hdr[9] = IPPROTO_ICMP;
  memcpy(hdr + 12, &src_be, 4);
  memcpy(hdr + 16, &dst_be, 4);
  uint16_t csum = rfc1071_checksum(hdr, 20);
  memcpy(hdr + 10, &csum, 2);
}

ssize_t icmp_send_packet(int fd, const uint8_t* buf, size_t len, int flags,
                         const sockaddr* dst, socklen_t dst_len,
                         const std::vector<uint8_t>* extra_cmsg = nullptr) {
  const uint8_t* payload = buf;
  size_t plen = len;
  bool stripped_ip = false;
  uint8_t hdr_ttl = 0;
  uint32_t hdr_dst_ip = 0;
  if (plen >= 28 && (payload[0] & 0xf0) == 0x40) {
    size_t ihl = static_cast<size_t>(payload[0] & 0x0f) * 4;
    if (ihl >= 20 && ihl + 8 <= plen && payload[9] == IPPROTO_ICMP) {
      hdr_ttl = payload[8];
      memcpy(&hdr_dst_ip, payload + 16, 4);
      payload += ihl;
      plen -= ihl;
      stripped_ip = true;
    }
  }
  sockaddr_in synth_dst{};
  if ((!dst || dst_len < sizeof(sockaddr_in)) && hdr_dst_ip != 0) {
    synth_dst.sin_family = AF_INET;
    synth_dst.sin_addr.s_addr = hdr_dst_ip;
    dst = reinterpret_cast<const sockaddr*>(&synth_dst);
    dst_len = sizeof synth_dst;
  }
  uint32_t dst_ip = 0;
  if (dst && dst_len >= sizeof(sockaddr_in) && dst->sa_family == AF_INET) {
    dst_ip = reinterpret_cast<const sockaddr_in*>(dst)->sin_addr.s_addr;
  } else {
    sockaddr_in peer{};
    socklen_t pl = sizeof peer;
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &pl) == 0 && peer.sin_family == AF_INET)
      dst_ip = peer.sin_addr.s_addr;
  }
  std::vector<uint8_t> cbuf;
  bool has_ttl_cmsg = false;
  uint8_t cmsg_ttl = 0;
  if (extra_cmsg && !extra_cmsg->empty()) {
    cbuf = *extra_cmsg;
    msghdr tmp{};
    tmp.msg_control = cbuf.data();
    tmp.msg_controllen = cbuf.size();
    for (cmsghdr* c = CMSG_FIRSTHDR(&tmp); c; c = CMSG_NXTHDR(&tmp, c)) {
      if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL) {
        has_ttl_cmsg = true;
        if (c->cmsg_len >= CMSG_LEN(sizeof(int))) {
          int t = 0;
          memcpy(&t, CMSG_DATA(c), sizeof t);
          if (t > 0 && t <= 255) cmsg_ttl = static_cast<uint8_t>(t);
        }
      }
    }
  }
  uint8_t effective_ttl = cmsg_ttl ? cmsg_ttl : hdr_ttl;
  if (!effective_ttl) {
    int sock_ttl = 64;
    socklen_t sl = sizeof sock_ttl;
    if (getsockopt(fd, IPPROTO_IP, IP_TTL, &sock_ttl, &sl) == 0 && sock_ttl > 0 && sock_ttl <= 255)
      effective_ttl = static_cast<uint8_t>(sock_ttl);
    else
      effective_ttl = 64;
  }
  if (plen >= 8) {
    uint16_t gid = 0, gseq = 0;
    memcpy(&gid, payload + 4, 2);
    memcpy(&gseq, payload + 6, 2);
    if (auto m = socket_meta(fd, false)) {
      std::lock_guard<std::mutex> hold(g_meta_lock);
      IcmpState& st = ensure_icmp_locked(*m);
      st.guest_id = gid;
      st.last_seq = gseq;
      st.last_ttl = effective_ttl;
      if (dst_ip) st.last_dst_ip = dst_ip;
      size_t slot = 0;
      uint64_t oldest = UINT64_MAX;
      for (size_t i = 0; i < std::size(st.probes); ++i) {
        if (!st.probes[i].active) { slot = i; break; }
        if (st.probes[i].order < oldest) { oldest = st.probes[i].order; slot = i; }
      }
      IcmpProbe& pr = st.probes[slot];
      pr = IcmpProbe{};
      pr.order = st.next_order++;
      pr.guest_id = gid;
      pr.seq = gseq;
      pr.dst_ip = dst_ip;
      pr.orig_icmp_len = static_cast<uint16_t>(std::min<size_t>(plen, 65507u));
      pr.ttl = effective_ttl;
      pr.data_len = static_cast<uint8_t>(std::min<size_t>(plen - 8, sizeof pr.data));
      if (pr.data_len) memcpy(pr.data, payload + 8, pr.data_len);
      pr.is_v6 = false;
      pr.active = true;
    }
  }

  iovec iov{const_cast<uint8_t*>(payload), plen};
  if (stripped_ip && hdr_ttl > 0 && !has_ttl_cmsg) {
    size_t old_sz = cbuf.size();
    cbuf.resize(old_sz + CMSG_SPACE(sizeof(int)), 0);
    auto* c = reinterpret_cast<cmsghdr*>(cbuf.data() + old_sz);
    c->cmsg_level = IPPROTO_IP;
    c->cmsg_type = IP_TTL;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    int ttl_val = hdr_ttl;
    memcpy(CMSG_DATA(c), &ttl_val, sizeof ttl_val);
  }
  msghdr msg{};
  msg.msg_name = const_cast<sockaddr*>(dst);
  msg.msg_namelen = dst ? dst_len : 0;
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  if (!cbuf.empty()) {
    msg.msg_control = cbuf.data();
    msg.msg_controllen = cbuf.size();
  }
  ssize_t r = sendmsg(fd, &msg, flags);
  if (r >= 0 && stripped_ip) return static_cast<ssize_t>(len);
  return r;
}

ssize_t synthesize_icmp_err_packet(int fd, uint8_t ee_type, uint8_t ee_code, uint32_t off_ip,
                                   uint32_t orig_dst_ip, const uint8_t* err_payload,
                                   size_t err_payload_len, bool peek, uint8_t* dst_buf,
                                   size_t dst_cap, bool* truncated_out) {
  uint16_t match_id = 0, match_seq = 0, match_icmp_len = 8;
  uint32_t match_dst = orig_dst_ip;
  uint8_t match_ttl = 1;
  // Linux ping_err passes the original 8-byte ICMP Echo header followed by any quoted payload.
  const bool has_quoted_hdr =
      (err_payload && err_payload_len >= 8 && err_payload[0] == 8 /*ICMP_ECHO*/ && err_payload[1] == 0);
  uint16_t quoted_seq = 0;
  const uint8_t* quoted_data = nullptr;
  size_t quoted_data_len = 0;
  if (has_quoted_hdr) {
    memcpy(&quoted_seq, err_payload + 6, 2);
    quoted_data = err_payload + 8;
    quoted_data_len = err_payload_len - 8;
  } else if (err_payload && err_payload_len > 0) {
    quoted_data = err_payload;
    quoted_data_len = err_payload_len;
  }
  if (auto m = socket_meta(fd, false)) {
    std::lock_guard<std::mutex> hold(g_meta_lock);
    if (m->icmp) {
      IcmpState& st = *m->icmp;
      match_id = st.guest_id;
      match_seq = has_quoted_hdr ? quoted_seq : st.last_seq;
      if (!match_dst) match_dst = st.last_dst_ip;
      match_ttl = st.last_ttl ? st.last_ttl : 1;

      // Match the oldest outstanding probe consistent with the error queue's quoted ICMP header,
      // payload, and destination.
      int best = -1;
      int best_rank = 0;
      uint64_t best_order = UINT64_MAX;
      for (size_t i = 0; i < std::size(st.probes); ++i) {
        const IcmpProbe& pr = st.probes[i];
        if (!pr.active || pr.is_v6) continue;
        bool seq_ok = has_quoted_hdr && (pr.seq == quoted_seq);
        bool dst_ok = (!orig_dst_ip || pr.dst_ip == orig_dst_ip);
        bool pay_ok = false;
        if (quoted_data && quoted_data_len > 0 && pr.data_len > 0) {
          size_t cmp_n = std::min<size_t>(quoted_data_len, pr.data_len);
          pay_ok = (memcmp(pr.data, quoted_data, cmp_n) == 0);
        }
        int rank = 0;
        if (seq_ok && dst_ok && pay_ok) rank = 6;
        else if (seq_ok && pay_ok) rank = 5;
        else if (seq_ok && dst_ok && (quoted_data_len == 0 || pr.data_len == 0)) rank = 4;
        else if (seq_ok && dst_ok) rank = 3;
        else if (seq_ok) rank = 2;
        else if (!has_quoted_hdr && pay_ok && dst_ok) rank = 2;
        else if (!has_quoted_hdr && (pay_ok || (dst_ok && (quoted_data_len == 0 || pr.data_len == 0)))) rank = 1;
        if (rank > best_rank || (rank == best_rank && rank > 0 && pr.order < best_order)) {
          best = static_cast<int>(i);
          best_rank = rank;
          best_order = pr.order;
        }
      }
      if (best < 0) {
        for (size_t i = 0; i < std::size(st.probes); ++i) {
          if (st.probes[i].active && !st.probes[i].is_v6 && st.probes[i].order < best_order) {
            best = static_cast<int>(i);
            best_order = st.probes[i].order;
          }
        }
      }
      if (best >= 0) {
        IcmpProbe& pr = st.probes[best];
        match_id = pr.guest_id;
        match_seq = pr.seq;
        if (!match_dst) match_dst = pr.dst_ip;
        match_ttl = pr.ttl ? pr.ttl : 1;
        match_icmp_len = pr.orig_icmp_len >= 8 ? pr.orig_icmp_len : 8;
        if (!peek) pr.active = false;
      }
    }
  }
  uint32_t local_ip = (ntohl(off_ip) >> 24) == 127 ? htonl(0x7f000001u) : net_ipv4_source();
  if (!local_ip) local_ip = htonl(0x7f000001u);
  uint8_t pkt[56] = {};
  write_ipv4_hdr(pkt, 56, 64, off_ip, local_ip);
  pkt[20] = ee_type;
  pkt[21] = ee_code;
  uint16_t inner_tot = static_cast<uint16_t>(std::min<uint32_t>(20u + match_icmp_len, 65535u));
  write_ipv4_hdr(pkt + 28, inner_tot, match_ttl, local_ip, match_dst ? match_dst : off_ip);
  pkt[48] = 8;  // original ICMP Echo Request
  pkt[49] = 0;
  memcpy(pkt + 52, &match_id, 2);
  memcpy(pkt + 54, &match_seq, 2);
  uint16_t inner_csum = rfc1071_checksum(pkt + 48, 8);
  memcpy(pkt + 50, &inner_csum, 2);
  uint16_t outer_csum = rfc1071_checksum(pkt + 20, 36);
  memcpy(pkt + 22, &outer_csum, 2);
  if (truncated_out && sizeof(pkt) > dst_cap) *truncated_out = true;
  size_t copy_n = std::min<size_t>(dst_cap, sizeof pkt);
  if (copy_n && dst_buf) memcpy(dst_buf, pkt, copy_n);
  return static_cast<ssize_t>(copy_n);
}

ssize_t icmp_recv_packet(int fd, uint8_t* dst_buf, size_t dst_cap, int flags,
                         sockaddr_storage* peer_out, socklen_t* peer_len_out,
                         bool* truncated_out = nullptr) {
  if (truncated_out) *truncated_out = false;
  const bool peek = (flags & MSG_PEEK) != 0;

  // Serve any ICMP error packet previously cached by MSG_PEEK before reading from the kernel,
  // since Linux ip_recv_error() dequeues MSG_ERRQUEUE entries even when MSG_PEEK is set.
  if (auto m = socket_meta(fd, false)) {
    std::lock_guard<std::mutex> hold(g_meta_lock);
    if (m->icmp && m->icmp->has_peeked_err) {
      IcmpState& st = *m->icmp;
      if (st.has_peeked_err_peer && peer_out && peer_len_out) {
        memset(peer_out, 0, sizeof *peer_out);
        memcpy(peer_out, &st.peeked_err_peer, sizeof st.peeked_err_peer);
        *peer_len_out = sizeof st.peeked_err_peer;
      }
      if (truncated_out && st.peeked_err_len > dst_cap) *truncated_out = true;
      size_t copy_n = std::min<size_t>(dst_cap, st.peeked_err_len);
      if (copy_n && dst_buf) memcpy(dst_buf, st.peeked_err_pkt, copy_n);
      if (!peek) st.has_peeked_err = false;
      return static_cast<ssize_t>(copy_n);
    }
  }

  std::vector<uint8_t> raw(65536);
  sockaddr_storage src_sa{};
  iovec iov{raw.data(), raw.size()};
  alignas(cmsghdr) uint8_t cbuf[128] = {};
  msghdr msg{};
  msg.msg_name = &src_sa;
  msg.msg_namelen = sizeof src_sa;
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cbuf;
  msg.msg_controllen = sizeof cbuf;

  ssize_t r = recvmsg(fd, &msg, flags | MSG_TRUNC);
  int saved_err = r < 0 ? errno : 0;
  // When IP_RECVERR is enabled, an intermediate router's ICMP Time Exceeded sits in MSG_ERRQUEUE
  // and may also leave a pending socket error on normal recvmsg; check MSG_ERRQUEUE first.
  if (r < 0) {
    sockaddr_storage err_sa{};
    uint8_t err_payload[256];
    iovec eiov{err_payload, sizeof err_payload};
    alignas(cmsghdr) uint8_t ecbuf[256] = {};
    msghdr emsg{};
    emsg.msg_name = &err_sa;
    emsg.msg_namelen = sizeof err_sa;
    emsg.msg_iov = &eiov;
    emsg.msg_iovlen = 1;
    emsg.msg_control = ecbuf;
    emsg.msg_controllen = sizeof ecbuf;
    ssize_t er = recvmsg(fd, &emsg, MSG_ERRQUEUE | MSG_DONTWAIT);
    if (er >= 0) {
      uint32_t orig_dst_ip = 0;
      if (emsg.msg_namelen >= sizeof(sockaddr_in) && err_sa.ss_family == AF_INET) {
        orig_dst_ip = reinterpret_cast<const sockaddr_in&>(err_sa).sin_addr.s_addr;
      }
      for (cmsghdr* c = CMSG_FIRSTHDR(&emsg); c; c = CMSG_NXTHDR(&emsg, c)) {
        if (c->cmsg_level == SOL_IP && c->cmsg_type == IP_RECVERR &&
            c->cmsg_len >= CMSG_LEN(sizeof(sock_extended_err))) {
          const auto* ee = reinterpret_cast<const sock_extended_err*>(CMSG_DATA(c));
          if (ee->ee_origin == SO_EE_ORIGIN_ICMP) {
            const sockaddr* off = SO_EE_OFFENDER(ee);
            uint32_t off_ip = 0;
            sockaddr_in off_sin{};
            bool has_off_sin = false;
            if (off && off->sa_family == AF_INET) {
              const auto* sin = reinterpret_cast<const sockaddr_in*>(off);
              off_ip = sin->sin_addr.s_addr;
              off_sin = *sin;
              has_off_sin = true;
              if (peer_out && peer_len_out) {
                memset(peer_out, 0, sizeof *peer_out);
                memcpy(peer_out, sin, sizeof *sin);
                *peer_len_out = sizeof *sin;
              }
            }
            if (peek) {
              // Synthesize full packet once and cache it so the following non-peek receive sees it.
              uint8_t full_pkt[56]{};
              ssize_t full_n = synthesize_icmp_err_packet(
                  fd, ee->ee_type, ee->ee_code, off_ip, orig_dst_ip,
                  err_payload, static_cast<size_t>(er), false, full_pkt, sizeof full_pkt, nullptr);
              if (full_n > 0) {
                if (auto m = socket_meta(fd, false)) {
                  std::lock_guard<std::mutex> hold(g_meta_lock);
                  IcmpState& st = ensure_icmp_locked(*m);
                  memcpy(st.peeked_err_pkt, full_pkt, static_cast<size_t>(full_n));
                  st.peeked_err_len = static_cast<size_t>(full_n);
                  st.peeked_err_peer = off_sin;
                  st.has_peeked_err_peer = has_off_sin;
                  st.has_peeked_err = true;
                }
                if (truncated_out && static_cast<size_t>(full_n) > dst_cap) *truncated_out = true;
                size_t copy_n = std::min<size_t>(dst_cap, static_cast<size_t>(full_n));
                if (copy_n && dst_buf) memcpy(dst_buf, full_pkt, copy_n);
                return static_cast<ssize_t>(copy_n);
              }
              return full_n;
            }
            return synthesize_icmp_err_packet(fd, ee->ee_type, ee->ee_code, off_ip, orig_dst_ip,
                                              err_payload, static_cast<size_t>(er), false,
                                              dst_buf, dst_cap, truncated_out);
          }
        }
      }
    }
    if (saved_err == EHOSTUNREACH || saved_err == ENETUNREACH || saved_err == ETIMEDOUT ||
        saved_err == ECONNREFUSED || saved_err == EPROTO) {
      msg.msg_namelen = sizeof src_sa;
      msg.msg_controllen = sizeof cbuf;
      r = recvmsg(fd, &msg, flags | MSG_TRUNC);
      if (r < 0) saved_err = errno;
    }
    if (r < 0) {
      errno = saved_err;
      return -1;
    }
  }

  const size_t full_icmp_len = static_cast<size_t>(r);
  const size_t cap_icmp_len = std::min(full_icmp_len, raw.size());
  uint32_t src_ip = 0;
  if (src_sa.ss_family == AF_INET) {
    src_ip = reinterpret_cast<const sockaddr_in&>(src_sa).sin_addr.s_addr;
    if (peer_out && peer_len_out) {
      memcpy(peer_out, &src_sa, sizeof(sockaddr_in));
      *peer_len_out = sizeof(sockaddr_in);
    }
  }

  // Resolve the guest ICMP identifier after recvmsg returns so concurrent or pipelined requests
  // with distinct IDs each restore their own identifier.
  uint16_t guest_id = 0;
  if (auto m = socket_meta(fd, false)) {
    std::lock_guard<std::mutex> hold(g_meta_lock);
    if (m->icmp) {
      IcmpState& st = *m->icmp;
      guest_id = st.guest_id;
      if (cap_icmp_len >= 8 && raw[0] == 0 /*ICMP_ECHOREPLY*/) {
        uint16_t rseq = 0;
        memcpy(&rseq, raw.data() + 6, 2);
        int best = -1;
        int best_rank = 0;  // 2: seq + src_ip, 1: seq
        uint64_t best_order = UINT64_MAX;
        for (size_t i = 0; i < std::size(st.probes); ++i) {
          const IcmpProbe& pr = st.probes[i];
          if (!pr.active || pr.is_v6 || pr.seq != rseq) continue;
          int rank = (src_ip && pr.dst_ip == src_ip) ? 2 : 1;
          if (rank > best_rank || (rank == best_rank && pr.order < best_order)) {
            best = static_cast<int>(i);
            best_rank = rank;
            best_order = pr.order;
          }
        }
        if (best >= 0) {
          guest_id = st.probes[best].guest_id;
          if (!peek) st.probes[best].active = false;
        }
      }
    }
  }

  uint8_t ttl = 64;
  for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
    if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL && c->cmsg_len >= CMSG_LEN(sizeof(int))) {
      int t = 0;
      memcpy(&t, CMSG_DATA(c), sizeof t);
      if (t > 0 && t <= 255) ttl = static_cast<uint8_t>(t);
    }
  }
  if (cap_icmp_len >= 8) {
    memcpy(raw.data() + 4, &guest_id, 2);
    raw[2] = 0;
    raw[3] = 0;
    uint16_t csum = rfc1071_checksum(raw.data(), cap_icmp_len);
    memcpy(raw.data() + 2, &csum, 2);
  }
  uint32_t local_ip = (ntohl(src_ip) >> 24) == 127 ? htonl(0x7f000001u) : net_ipv4_source();
  if (!local_ip) local_ip = htonl(0x7f000001u);

  const size_t total = 20 + full_icmp_len;
  const uint16_t hdr_tot = static_cast<uint16_t>(std::min<size_t>(total, 65535u));
  uint8_t ip_hdr[20];
  write_ipv4_hdr(ip_hdr, hdr_tot, ttl, src_ip, local_ip);
  if (truncated_out && ((msg.msg_flags & MSG_TRUNC) || total > dst_cap)) *truncated_out = true;
  const size_t copy_h = std::min<size_t>(dst_cap, 20);
  if (copy_h && dst_buf) memcpy(dst_buf, ip_hdr, copy_h);
  if (dst_cap > 20 && dst_buf) {
    const size_t copy_b = std::min<size_t>(dst_cap - 20, cap_icmp_len);
    memcpy(dst_buf + 20, raw.data(), copy_b);
  }
  return static_cast<ssize_t>(std::min<size_t>(dst_cap, 20 + cap_icmp_len));
}

// Resolve the active non-loopback host interface backing guest en0 (index 4).
// Prefers non-point-to-point broadcast/multicast interfaces (wlan0/eth0) so link-local IPv6
// and multicast traffic on en0 are not misrouted to a point-to-point TUN overlay.
uint32_t default_host_ifindex() {
  uint32_t best = 0, fallback_p2p = 0;
  const uint32_t src4 = net_ipv4_source();
  ifaddrs* list = nullptr;
  if (getifaddrs(&list) == 0 && list) {
    auto is_p2p_name = [&](const char* name) {
      for (ifaddrs* it = list; it; it = it->ifa_next) {
        if (it->ifa_name && !strcmp(it->ifa_name, name))
          return (it->ifa_flags & IFF_POINTOPOINT) != 0;
      }
      return false;
    };
    if (src4 != 0) {
      for (ifaddrs* it = list; it; it = it->ifa_next) {
        if (!it->ifa_name || !it->ifa_addr || !(it->ifa_flags & IFF_UP) ||
            (it->ifa_flags & IFF_LOOPBACK))
          continue;
        if (it->ifa_addr->sa_family == AF_INET &&
            reinterpret_cast<sockaddr_in*>(it->ifa_addr)->sin_addr.s_addr == src4) {
          uint32_t idx = if_nametoindex(it->ifa_name);
          if (idx > 1) {
            if (it->ifa_flags & IFF_POINTOPOINT) { if (!fallback_p2p) fallback_p2p = idx; }
            else { best = idx; break; }
          }
        }
      }
    }
    if (best <= 1) {
      if (FILE* rf = fopen("/proc/net/route", "r")) {
        char line[256];
        (void)fgets(line, sizeof line, rf);
        while (fgets(line, sizeof line, rf)) {
          char ifname[32] = {};
          unsigned dest = 1, rflags = 0;
          if (sscanf(line, "%31s %x %*x %x", ifname, &dest, &rflags) == 3 &&
              dest == 0 && (rflags & 1u) && strcmp(ifname, "lo") != 0) {
            uint32_t idx = if_nametoindex(ifname);
            if (idx > 1) {
              if (is_p2p_name(ifname)) { if (!fallback_p2p) fallback_p2p = idx; }
              else { best = idx; break; }
            }
          }
        }
        fclose(rf);
      }
    }
    if (best <= 1) {
      if (FILE* rf6 = fopen("/proc/net/ipv6_route", "r")) {
        char line[256];
        while (fgets(line, sizeof line, rf6)) {
          char dst6[40] = {}, pfx[8] = {}, dev[32] = {};
          unsigned rflags = 0;
          if (sscanf(line, "%39s %7s %*s %*s %*s %*s %*s %*s %x %31s", dst6, pfx, &rflags, dev) == 4 &&
              !strcmp(dst6, "00000000000000000000000000000000") && !strcmp(pfx, "00") &&
              (rflags & 1u) && strcmp(dev, "lo") != 0) {
            uint32_t idx = if_nametoindex(dev);
            if (idx > 1) {
              if (is_p2p_name(dev)) { if (!fallback_p2p) fallback_p2p = idx; }
              else { best = idx; break; }
            }
          }
        }
        fclose(rf6);
      }
    }
    if (best <= 1) {
      for (ifaddrs* it = list; it; it = it->ifa_next) {
        if (!it->ifa_name || !it->ifa_addr || !(it->ifa_flags & IFF_UP) ||
            (it->ifa_flags & IFF_LOOPBACK))
          continue;
        int fam = it->ifa_addr->sa_family;
        if (fam == AF_INET6 || fam == AF_INET) {
          uint32_t idx = if_nametoindex(it->ifa_name);
          if (idx > 1) {
            if (it->ifa_flags & IFF_POINTOPOINT) { if (!fallback_p2p) fallback_p2p = idx; }
            else { best = idx; break; }
          }
        }
      }
    }
    freeifaddrs(list);
  }
  if (best > 1) return best;
  return fallback_p2p > 1 ? fallback_p2p : 0;
}

// Bijection swapping guest en0 (4) and the active host interface so en0 resolves to a real
// host interface while secondary host interfaces preserve distinct indices across round trips.
uint32_t guest_ifindex_to_host(uint32_t gif) {
  if (gif == 0 || gif == 1) return gif;
  const uint32_t h_en0 = default_host_ifindex();
  if (gif == kInterfaceIndex) return h_en0;
  if (h_en0 > 1 && gif == h_en0) return kInterfaceIndex;
  return gif;
}

uint32_t host_ifindex_to_guest(uint32_t hif) {
  if (hif == 0 || hif == 1) return hif;
  const uint32_t h_en0 = default_host_ifindex();
  if (h_en0 > 1) {
    if (hif == h_en0) return kInterfaceIndex;
    if (hif == kInterfaceIndex) return h_en0;
  }
  return hif;
}

// A connected datagram socket addressed to itself carries PF_ROUTE acknowledgements.
// Linux allocates its unique local address (autobind). Its queue and address therefore
// follow the socket through dup and fork without another descriptor to close or inherit.
std::atomic<bool> g_has_routes{false};

Sys open_route_socket(int type) {
  if (type != SOCK_RAW) return Sys::fail(d::err(EPROTOTYPE));
  int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
  if (fd < 0) return host(fd);
  sockaddr_un name{};
  name.sun_family = AF_UNIX;
  sockaddr* addr = reinterpret_cast<sockaddr*>(&name);
  socklen_t len = sizeof name;
  if (bind(fd, addr, offsetof(sockaddr_un, sun_path)) || getsockname(fd, addr, &len) || connect(fd, addr, len)) {
    int e = errno;
    close(fd);
    return Sys::fail(d::err(e));
  }
  meta_install_fresh(fd, false);
  g_has_routes = true;
  return Sys::ok(fd);
}

struct NstatWatch {
  uint32_t provider = 0;
  uint64_t filter = 0;
  int32_t target_pid = 0;
};

struct CtlSocket {
  int fd = -1;
  int peer = -1;
  uint32_t ctl_id = 0;
  std::vector<NstatWatch> watches;
  std::vector<uint64_t> announced;
  std::vector<uint64_t> removed;
};

std::mutex g_ctl_lock;
std::vector<CtlSocket> g_ctl_sockets;
std::atomic<bool> g_has_nstat{false};

void set_inert_ctl(int fd, bool v) {
  if (fd < 0 || fd >= kInertBits) return;
  uint64_t bit = 1ull << (fd & 63);
  if (v) g_inert_ctl[fd >> 6].fetch_or(bit, std::memory_order_relaxed);
  else g_inert_ctl[fd >> 6].fetch_and(~bit, std::memory_order_relaxed);
}

bool is_inert_ctl(int fd) {
  return fd >= 0 && fd < kInertBits &&
         (g_inert_ctl[fd >> 6].load(std::memory_order_relaxed) & (1ull << (fd & 63))) != 0;
}

void ctl_register(int fd, int peer) {
  std::lock_guard<std::mutex> lock(g_ctl_lock);
  for (auto& s : g_ctl_sockets) {
    if (s.fd == fd) {
      if (s.peer >= 0 && s.peer != peer) close(s.peer);
      s = CtlSocket{fd, peer, 0, {}, {}, {}};
      return;
    }
  }
  g_ctl_sockets.push_back(CtlSocket{fd, peer, 0, {}, {}, {}});
}

void ctl_connect(int fd, uint32_t ctl_id) {
  std::lock_guard<std::mutex> lock(g_ctl_lock);
  for (auto& s : g_ctl_sockets) {
    if (s.fd == fd) {
      s.ctl_id = ctl_id;
      if (ctl_id == kNstatCtlId) {
        int buf = 512 * 1024;
        setsockopt(s.fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof buf);
        setsockopt(s.peer, SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf);
        g_has_nstat.store(true, std::memory_order_release);
      }
      return;
    }
  }
}

void ctl_close(int fd) {
  std::lock_guard<std::mutex> lock(g_ctl_lock);
  for (size_t i = 0; i < g_ctl_sockets.size(); ++i) {
    if (g_ctl_sockets[i].fd == fd) {
      if (g_ctl_sockets[i].peer >= 0) close(g_ctl_sockets[i].peer);
      g_ctl_sockets.erase(g_ctl_sockets.begin() + i);
      break;
    }
  }
  bool any = false;
  for (const auto& s : g_ctl_sockets)
    if (s.ctl_id == kNstatCtlId) { any = true; break; }
  g_has_nstat.store(any, std::memory_order_release);
}

// Darwin ntstat wire protocol layouts and message identifiers, from XNU bsd/net/ntstat.h.
// TcpDesc::tail_pad[32] is locally inferred padding to cover fields added to
// nstat_tcp_descriptor in macOS 27 (xnu-13432) so NetworkStatistics.framework accepts the record.
namespace ntstat {

struct Hdr {
  uint64_t context;
  uint32_t type;
  uint16_t length;
  uint16_t flags;
};
static_assert(sizeof(Hdr) == 16);

struct Counts {
  uint64_t rxpackets, rxbytes, txpackets, txbytes;
  uint64_t cell_rxbytes, cell_txbytes, wifi_rxbytes, wifi_txbytes, wired_rxbytes, wired_txbytes;
  uint32_t rxdup, rxooo, txretrans, conn_att, conn_succ, min_rtt, avg_rtt, var_rtt;
};
static_assert(sizeof(Counts) == 112);

struct ActivityBitmap {
  uint64_t start;
  uint64_t bitmap[2];
};
static_assert(sizeof(ActivityBitmap) == 24);

struct TrafficStats {
  uint64_t rxpackets, rxbytes, txpackets, txbytes;
  ActivityBitmap bitmap;
};
static_assert(sizeof(TrafficStats) == 56);

struct DetailedCounts {
  TrafficStats media[7];  // total, cell, wifi_infra, wifi_non_infra, wired, bt, alt
  uint64_t rxdup, rxooo, txretrans;
  uint32_t min_rtt, avg_rtt, var_rtt, xtra_flags;
  uint8_t xtra_uuid[16];
};
static_assert(sizeof(DetailedCounts) == 448);

struct TcpDesc {
  uint64_t upid, eupid, start_timestamp, timestamp, rx_transfer_size, tx_transfer_size;
  ActivityBitmap activity_bitmap;
  uint32_t ifindex, state;
  uint32_t sndbufsize, sndbufused, rcvbufsize, rcvbufused;
  uint32_t txunacked, txwindow, txcwindow, traffic_class, traffic_mgt_flags;
  uint32_t pid, epid;
  uint8_t local[28];
  uint8_t remote[28];
  char cc_algo[16];
  char pname[64];
  uint8_t uuid[16], euuid[16], vuuid[16], fuuid[16];
  uint32_t persona_id, uid, connstatus, ifnet_properties;
  uint8_t fallback_mode, reserved[3];
  uint8_t tail_pad[32];  // accommodate newer Darwin nstat_tcp_descriptor trailing fields
};
static_assert(sizeof(TcpDesc) == 376);

struct UdpDesc {
  uint64_t upid, eupid, start_timestamp, timestamp;
  ActivityBitmap activity_bitmap;
  uint8_t local[28];
  uint8_t remote[28];
  uint32_t ifindex;
  uint32_t rcvbufsize, rcvbufused, traffic_class;
  uint32_t pid;
  char pname[64];
  uint32_t epid;
  uint8_t uuid[16], euuid[16], vuuid[16], fuuid[16];
  uint32_t persona_id, uid, ifnet_properties;
  uint8_t fallback_mode, reserved[3];
};
static_assert(sizeof(UdpDesc) == 280);

struct MsgAdded {
  Hdr hdr;
  uint64_t srcref;
  uint32_t provider;
  uint8_t reserved[4];
};
static_assert(sizeof(MsgAdded) == 32);

struct MsgRemoved {
  Hdr hdr;
  uint64_t srcref;
};
static_assert(sizeof(MsgRemoved) == 24);

struct MsgCounts {
  Hdr hdr;
  uint64_t srcref;
  uint64_t event_flags;
  Counts counts;
};
static_assert(sizeof(MsgCounts) == 144);

struct MsgDescHdr {
  Hdr hdr;
  uint64_t srcref;
  uint64_t event_flags;
  uint32_t provider;
  uint8_t reserved[4];
};
static_assert(sizeof(MsgDescHdr) == 40);

struct MsgUpdateHdr {
  Hdr hdr;
  uint64_t srcref;
  uint64_t event_flags;
  Counts counts;
  uint32_t provider;
  uint8_t reserved[4];
};
static_assert(sizeof(MsgUpdateHdr) == 152);

struct MsgDetailsHdr {
  Hdr hdr;
  uint64_t srcref;
  uint64_t event_flags;
  DetailedCounts counts;
  uint32_t provider;
  uint8_t reserved[4];
};
static_assert(sizeof(MsgDetailsHdr) == 488);

constexpr uint32_t kWifiNonLocal = 0x00000008u | 0x00001000u | 0x00010000u;  // WIFI | NON_LOCAL | WIFI_INFRA
constexpr uint64_t kSrcRefAll = ~0ull;

uint64_t make_srcref(uint32_t provider, int32_t pid) {
  return (static_cast<uint64_t>(provider) << 32) | static_cast<uint32_t>(pid);
}

void send_pkt(int peer, const void* data, size_t len) {
  if (peer >= 0 && len > 0) send(peer, data, len, MSG_DONTWAIT | MSG_NOSIGNAL);
}

void send_success(int peer, uint64_t ctx) {
  Hdr h{ctx, 0 /*NSTAT_MSG_TYPE_SUCCESS*/, sizeof(Hdr), 0};
  send_pkt(peer, &h, sizeof h);
}

void fill_counts(Counts& c, uint64_t rxb, uint64_t txb, uint64_t rxp, uint64_t txp) {
  c = {};
  c.rxpackets = rxp;
  c.rxbytes = rxb;
  c.txpackets = txp;
  c.txbytes = txb;
  c.wifi_rxbytes = rxb;
  c.wifi_txbytes = txb;
}

void fill_detailed(DetailedCounts& d, uint64_t rxb, uint64_t txb, uint64_t rxp, uint64_t txp) {
  d = {};
  auto set = [&](TrafficStats& ts) {
    ts.rxpackets = rxp;
    ts.rxbytes = rxb;
    ts.txpackets = txp;
    ts.txbytes = txb;
  };
  set(d.media[0]);  // ms_total
  set(d.media[2]);  // ms_wifi_infra
}

void fill_sockaddr_in(uint8_t (&dst)[28], uint32_t ip_be, uint16_t port_be) {
  memset(dst, 0, sizeof dst);
  dst[0] = 16;
  dst[1] = 2;  // AF_INET
  memcpy(dst + 2, &port_be, 2);
  memcpy(dst + 4, &ip_be, 4);
}

void fill_tcp_desc(TcpDesc& d, const proc::NetSnapshot& s) {
  d = {};
  uint64_t now = commpage::absolute_time();
  d.upid = static_cast<uint64_t>(s.pid);
  d.eupid = d.upid;
  d.start_timestamp = proc::start_abstime_of(s.pid);
  d.timestamp = now;
  d.ifindex = kInterfaceIndex;
  d.state = 0;  // unspecified aggregate state
  d.pid = static_cast<uint32_t>(s.pid);
  d.epid = d.pid;
  // Per-process aggregates have no single endpoint; report unspecified AF_INET addresses.
  fill_sockaddr_in(d.local, 0, 0);
  fill_sockaddr_in(d.remote, 0, 0);
  snprintf(d.pname, sizeof d.pname, "%s", s.comm);
  d.uid = s.uid;
  d.ifnet_properties = kWifiNonLocal;
}

void fill_udp_desc(UdpDesc& d, const proc::NetSnapshot& s) {
  d = {};
  uint64_t now = commpage::absolute_time();
  d.upid = static_cast<uint64_t>(s.pid);
  d.eupid = d.upid;
  d.start_timestamp = proc::start_abstime_of(s.pid);
  d.timestamp = now;
  fill_sockaddr_in(d.local, 0, 0);
  fill_sockaddr_in(d.remote, 0, 0);
  d.ifindex = kInterfaceIndex;
  d.pid = static_cast<uint32_t>(s.pid);
  snprintf(d.pname, sizeof d.pname, "%s", s.comm);
  d.epid = d.pid;
  d.uid = s.uid;
  d.ifnet_properties = kWifiNonLocal;
}

bool is_announced(const CtlSocket& s, uint64_t ref) {
  return std::find(s.announced.begin(), s.announced.end(), ref) != s.announced.end();
}

bool is_removed(const CtlSocket& s, uint64_t ref) {
  return std::find(s.removed.begin(), s.removed.end(), ref) != s.removed.end();
}

void ensure_announced(CtlSocket& s, uint32_t provider, uint64_t filter, uint64_t ref) {
  if (is_announced(s, ref)) return;
  s.announced.push_back(ref);
  if (filter & 0x0000000000100000ull /*NSTAT_FILTER_SUPPRESS_SRC_ADDED*/) return;
  MsgAdded msg{};
  msg.hdr = {0, 10001 /*NSTAT_MSG_TYPE_SRC_ADDED*/, sizeof msg, 0};
  msg.srcref = ref;
  msg.provider = provider;
  send_pkt(s.peer, &msg, sizeof msg);
}

void emit_source(int peer, uint32_t reply_type, uint64_t ctx, uint32_t provider,
                 const proc::NetSnapshot& sn) {
  bool tcp = (provider == 2);
  uint64_t rxb = tcp ? sn.tcp_rx_bytes : sn.udp_rx_bytes;
  uint64_t txb = tcp ? sn.tcp_tx_bytes : sn.udp_tx_bytes;
  uint64_t rxp = tcp ? sn.tcp_rx_packets : sn.udp_rx_packets;
  uint64_t txp = tcp ? sn.tcp_tx_packets : sn.udp_tx_packets;
  uint64_t ref = make_srcref(provider, sn.pid);

  if (reply_type == 10004 /*SRC_COUNTS*/) {
    MsgCounts msg{};
    msg.hdr = {ctx, 10004, sizeof msg, 0};
    msg.srcref = ref;
    fill_counts(msg.counts, rxb, txb, rxp, txp);
    send_pkt(peer, &msg, sizeof msg);
    return;
  }
  uint8_t buf[sizeof(MsgDetailsHdr) + sizeof(TcpDesc)] = {};
  size_t hsz = 0;
  if (reply_type == 10003 /*SRC_DESC*/) {
    MsgDescHdr h{};
    h.srcref = ref;
    h.provider = provider;
    hsz = sizeof h;
    memcpy(buf, &h, hsz);
  } else if (reply_type == 10006 /*SRC_UPDATE*/) {
    MsgUpdateHdr h{};
    h.srcref = ref;
    h.provider = provider;
    fill_counts(h.counts, rxb, txb, rxp, txp);
    hsz = sizeof h;
    memcpy(buf, &h, hsz);
  } else if (reply_type == 10008 /*SRC_DETAILS*/) {
    MsgDetailsHdr h{};
    h.srcref = ref;
    h.provider = provider;
    fill_detailed(h.counts, rxb, txb, rxp, txp);
    hsz = sizeof h;
    memcpy(buf, &h, hsz);
  } else {
    return;
  }
  size_t dsz = tcp ? sizeof(TcpDesc) : sizeof(UdpDesc);
  if (tcp) {
    TcpDesc td{};
    fill_tcp_desc(td, sn);
    memcpy(buf + hsz, &td, dsz);
  } else {
    UdpDesc ud{};
    fill_udp_desc(ud, sn);
    memcpy(buf + hsz, &ud, dsz);
  }
  Hdr hdr{ctx, reply_type, static_cast<uint16_t>(hsz + dsz), 0};
  memcpy(buf, &hdr, sizeof hdr);
  send_pkt(peer, buf, hsz + dsz);
}

void handle_message(CtlSocket& s, const uint8_t* data, size_t len) {
  if (len < sizeof(Hdr)) return;
  Hdr hdr{};
  memcpy(&hdr, data, sizeof hdr);
  const bool self_only = identity::ios() && proc::cred().euid != 0;
  const int32_t self_pid = proc::self_pid();

  auto snapshot_all = [&]() {
    std::vector<proc::NetSnapshot> snaps(proc::kMaxProcs);
    int n = proc::snapshot_net(snaps.data(), proc::kMaxProcs);
    snaps.resize(n);
    return snaps;
  };

  auto matches = [&](const NstatWatch& w, const proc::NetSnapshot& sn) {
    if (self_only && sn.pid != self_pid) return false;
    if (w.target_pid > 0 && sn.pid != w.target_pid) return false;
    if (is_removed(s, make_srcref(w.provider, sn.pid))) return false;
    if (w.provider == 2) return (sn.tcp_rx_bytes | sn.tcp_tx_bytes) != 0;
    if (w.provider == 4) return (sn.udp_rx_bytes | sn.udp_tx_bytes) != 0;
    return false;
  };

  switch (hdr.type) {
    case 1002: {  // NSTAT_MSG_TYPE_ADD_ALL_SRCS
      if (len < 36) break;
      uint64_t filter = 0;
      uint32_t provider = 0;
      int32_t target_pid = 0;
      memcpy(&filter, data + 16, 8);
      memcpy(&provider, data + 32, 4);
      if (len >= 40) memcpy(&target_pid, data + 36, 4);
      if (provider == 2 || provider == 4) {
        std::erase_if(s.removed, [provider](uint64_t ref) { return (ref >> 32) == provider; });
        bool dup = false;
        for (auto& w : s.watches) {
          if (w.provider == provider) {
            w.filter = filter;
            w.target_pid = target_pid;
            dup = true;
            break;
          }
        }
        if (!dup) s.watches.push_back(NstatWatch{provider, filter, target_pid});
        auto snaps = snapshot_all();
        for (const auto& sn : snaps) {
          if (!matches(NstatWatch{provider, filter, target_pid}, sn)) continue;
          uint64_t ref = make_srcref(provider, sn.pid);
          ensure_announced(s, provider, filter, ref);
        }
      }
      if (hdr.context) send_success(s.peer, hdr.context);
      break;
    }
    case 1003: {  // NSTAT_MSG_TYPE_REM_SRC
      if (len >= 24) {
        uint64_t ref = 0;
        memcpy(&ref, data + 16, 8);
        std::erase(s.announced, ref);
        if (!is_removed(s, ref)) s.removed.push_back(ref);
        MsgRemoved rem{{0, 10002, sizeof rem, 0}, ref};
        send_pkt(s.peer, &rem, sizeof rem);
      }
      if (hdr.context) send_success(s.peer, hdr.context);
      break;
    }
    case 1004:  // NSTAT_MSG_TYPE_QUERY_SRC
    case 1005:  // NSTAT_MSG_TYPE_GET_SRC_DESC
    case 1007:  // NSTAT_MSG_TYPE_GET_UPDATE
    case 1009: {  // NSTAT_MSG_TYPE_GET_DETAILS
      if (len < 24) break;
      uint64_t srcref = 0;
      memcpy(&srcref, data + 16, 8);
      uint32_t rtype = hdr.type == 1004 ? 10004 : hdr.type == 1005 ? 10003 : hdr.type == 1007 ? 10006 : 10008;
      auto snaps = snapshot_all();
      if (srcref == kSrcRefAll) {
        for (const auto& w : s.watches) {
          for (const auto& sn : snaps) {
            if (!matches(w, sn)) continue;
            uint64_t ref = make_srcref(w.provider, sn.pid);
            ensure_announced(s, w.provider, w.filter, ref);
            emit_source(s.peer, rtype, 0, w.provider, sn);
          }
        }
        if (hdr.context) send_success(s.peer, hdr.context);
      } else {
        uint32_t prov = static_cast<uint32_t>(srcref >> 32);
        int32_t pid = static_cast<int32_t>(srcref & 0xffffffffu);
        bool sent_one = false;
        if ((!self_only || pid == self_pid) && !is_removed(s, srcref)) {
          for (const auto& sn : snaps) {
            if (sn.pid == pid && (prov == 2 || prov == 4)) {
              emit_source(s.peer, rtype, hdr.context, prov, sn);
              sent_one = true;
              break;
            }
          }
        }
        if (!sent_one && hdr.context) send_success(s.peer, hdr.context);
      }
      break;
    }
    case 1008: {  // NSTAT_MSG_TYPE_SUBSCRIBE_SYSINFO
      if (hdr.context) send_success(s.peer, hdr.context);
      break;
    }
    default:
      if (hdr.context) send_success(s.peer, hdr.context);
      break;
  }
}

}  // namespace ntstat
}  // namespace

// Local datagram sockets. Darwin puts a datagram straight into its receiver's buffer: where
// that is full, the send fails at once with ENOBUFS, blocking socket or not (the datagram is
// dropped); Linux's blocks. launchd logs into the syslog socket it holds for logd before
// logd runs: on Linux it would wait there for ever. Asked of the socket itself, as a
// descriptor can be duplicated, passed or replaced in ways a table here would miss.
bool local_dgram(int fd) {
  int v = 0;
  socklen_t n = sizeof v;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &v, &n) != 0 || v != SOCK_DGRAM) return false;
  n = sizeof v;
  return getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &v, &n) == 0 && v == AF_UNIX;
}

namespace {

// A send's result: a full local datagram receiver is ENOBUFS (local_dgram()).
Sys sent(bool dgram, long r) {
  if (r < 0 && errno == EAGAIN && dgram) return Sys::fail(d::err(ENOBUFS));
  return host(r);
}

bool fill_random(uint8_t* dst, size_t n) {
  uint8_t tmp[16];
  if (n > sizeof tmp) return false;
  size_t got = 0;
  while (got < n) {
    ssize_t r = getrandom(tmp + got, n - got, 0);
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    got += static_cast<size_t>(r);
  }
  memcpy(dst, tmp, n);
  return true;
}

// Darwin's sockaddr_un: length and family bytes, then a path of up to 104 bytes.
constexpr uint32_t kDarwinUnixPath = 104;
constexpr uint32_t kDarwinUnixSize = 2 + kDarwinUnixPath;
// The largest address a guest buffer receives (sockaddr_un; sockaddr_in6 is 28 bytes).
constexpr uint32_t kAddressMax = kDarwinUnixSize;

// Privileged loopback datagram ports. An iPhone's 127.0.0.1 is reachable from the device
// alone, and its root may bind any port. Android's loopback is shared by every app on the
// phone, and an app may not bind a port below 1024 (ip_unprivileged_port_start). So a guest
// UDP socket bound to 127.0.0.1 at a port below 1024 is a local datagram socket named
// <shm dir>/udp<port>, which no other app can reach (the app's data directory is its own) and
// which is this boot's alone (path::shm_dir, which a boot empties and --scratch moves). A UDP
// socket that sends or connects to such a port becomes one too, whether or not the port has
// a server yet, with a name of its own for the answers; a datagram for a port that has no
// server is dropped, as UDP's. Every address given back to the guest for these reads
// 127.0.0.1:<port>. Other loopback addresses and ports stay the host's. (A resolver at
// 127.0.0.1:53 for mDNSResponder, #210.)
constexpr char kLoPrefix[] = "/udp";
constexpr uint32_t kLoPrivileged = 1024;
constexpr uint32_t kLoopback = 0x7f000001;

// Where the parent would leave too little room even for one of the reply ports, use
// its directory descriptor (as read_local does). The /./ distinguishes the returned
// address from a guest Unix socket. No descriptor number needs to agree across processes.
struct LoDir {
  int fd = -1;
  ~LoDir() { if (fd >= 0) close(fd); }
};

bool lo_name(uint32_t port, sockaddr_un* un, socklen_t* len, LoDir& dir) {
  un->sun_family = AF_UNIX;
  int n;
  if (strlen(path::shm_dir()) + sizeof kLoPrefix + 5 <= sizeof un->sun_path) {
    n = snprintf(un->sun_path, sizeof un->sun_path, "%s%s%u", path::shm_dir(), kLoPrefix, port);
  } else {
    if (dir.fd < 0) dir.fd = open(path::shm_dir(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dir.fd < 0) return false;
    n = snprintf(un->sun_path, sizeof un->sun_path, "/proc/self/fd/%d/.%s%u", dir.fd, kLoPrefix, port);
  }
  if (n < 0 || static_cast<size_t>(n) >= sizeof un->sun_path) { errno = ENAMETOOLONG; return false; }
  *len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + n + 1);
  return true;
}

// The port a host local socket name stands for, or -1 where it is not one of these.
int lo_port(const char* name, size_t room) {
  std::string_view p(name, strnlen(name, room));
  std::string_view dir(path::shm_dir()), prefix(kLoPrefix);
  if (p.starts_with(dir)) {
    p.remove_prefix(dir.size());
  } else {
    constexpr std::string_view fds = "/proc/self/fd/";
    if (!p.starts_with(fds)) return -1;
    p.remove_prefix(fds.size());
    size_t digits = p.find_first_not_of("0123456789");
    if (!digits || digits == p.npos || p.substr(digits, 2) != "/.") return -1;
    p.remove_prefix(digits + 2);
  }
  if (!p.starts_with(prefix) || p.size() == prefix.size()) return -1;
  p.remove_prefix(prefix.size());
  uint32_t port = 0;
  for (char c : p) {
    if (c < '0' || c > '9' || (port = port * 10 + (c - '0')) > 65535) return -1;
  }
  return static_cast<int>(port);
}

// The port of a socket made into one of these, or -1.
int lo_bound_port(int fd) {
  sockaddr_un un{};
  socklen_t len = sizeof un;
  if (getsockname(fd, reinterpret_cast<sockaddr*>(&un), &len) != 0 || un.sun_family != AF_UNIX) return -1;
  return lo_port(un.sun_path, len > offsetof(sockaddr_un, sun_path) ? len - offsetof(sockaddr_un, sun_path) : 0);
}

bool inet_udp(int fd) {
  int v = 0;
  socklen_t n = sizeof v;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &v, &n) != 0 || v != AF_INET) return false;
  n = sizeof v;
  return getsockopt(fd, SOL_SOCKET, SO_TYPE, &v, &n) == 0 && v == SOCK_DGRAM;
}

// A stale probe describes the name only until the next bind. Keep the probe
// and unlink together with respect to binders and other closers across fork.
shm::Lock& lo_lock() {
  return *static_cast<shm::Lock*>(proc::shared_slot("loopback", sizeof(shm::Lock)));
}

// A name left by a socket that is gone: nothing answers a connect to it.
bool lo_stale(const sockaddr_un& un, socklen_t len) {
  int probe = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  bool stale = probe >= 0 && connect(probe, reinterpret_cast<const sockaddr*>(&un), len) != 0 &&
               errno == ECONNREFUSED;
  if (probe >= 0) close(probe);
  return stale;
}

// A private port has one bound socket, even across dup. Linux forgets a connected
// Unix datagram peer when it closes. Keep the destination by local port for the
// next send (inherited on fork, with no lock to inherit from another thread).
std::atomic<uint16_t> g_lo_peers[65536]{};
std::atomic<bool> g_has_loopback{false};

// Puts a local datagram socket named for `port` (0: a free one above 49151) in fd's place,
// keeping its descriptor flags and status and its time limits. Returns 0 or a Darwin errno.
int lo_convert(int fd, uint32_t port) {
  if (mkdir(path::shm_dir(), 0777) != 0 && errno != EEXIST) return d::err(errno);
  int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (s < 0) return d::err(errno);
  for (int opt : {SO_RCVTIMEO, SO_SNDTIMEO}) {
    timeval limit{};
    socklen_t n = sizeof limit;
    if (getsockopt(fd, SOL_SOCKET, opt, &limit, &n) == 0) setsockopt(s, SOL_SOCKET, opt, &limit, n);
  }
  LoDir dir;
  sockaddr_un un{};
  socklen_t len = 0;
  uint32_t bound = 0;
  int error = EADDRINUSE;
  for (int attempt = 0; attempt < 64 && !bound; ++attempt) {
    uint32_t p = port;
    if (!p) {
      uint16_t r = 0;
      if (getrandom(&r, sizeof r, 0) != sizeof r) r = static_cast<uint16_t>(attempt * 977);
      p = 49152 + r % 16384;
    }
    if (!lo_name(p, &un, &len, dir)) { error = errno; break; }
    shm::Hold hold(lo_lock());
    if (bind(s, reinterpret_cast<sockaddr*>(&un), len) == 0) { bound = p; break; }
    if ((error = errno) != EADDRINUSE) break;
    if (lo_stale(un, len) && unlink(un.sun_path) == 0 && bind(s, reinterpret_cast<sockaddr*>(&un), len) == 0) {
      bound = p;
      break;
    }
    if (port) break;
  }
  if (!bound) {
    close(s);
    return d::err(error);
  }
  // The process's other descriptors for the socket (dup before its first datagram) are
  // the new socket too, as they share one socket under Darwin. (Another process's, after a
  // fork, keep the old one.)
  std::vector<int> aliases;
  struct stat old{};
  if (fstat(fd, &old) != 0) {
    int e = errno;
    unlink(un.sun_path);
    close(s);
    return d::err(e);
  }
  {
    if (DIR* dir = opendir("/proc/self/fd")) {
      while (dirent* e = readdir(dir)) {
        int other = atoi(e->d_name);
        struct stat st{};
        if (e->d_name[0] == '.' || other == fd || other == dirfd(dir) || other == s) continue;
        if (fstat(other, &st) == 0 && st.st_ino == old.st_ino && st.st_dev == old.st_dev) aliases.push_back(other);
      }
      closedir(dir);
    }
  }
  int status = fcntl(fd, F_GETFL);
  // Set status before publishing any duplicate. Descriptor flags are per fd.
  if (status < 0 || ((status & O_NONBLOCK) && fcntl(s, F_SETFL, O_NONBLOCK) < 0)) {
    int e = errno;
    unlink(un.sun_path);
    close(s);
    return d::err(e);
  }
  g_lo_peers[bound] = 0;
  g_has_loopback = true;
  aliases.insert(aliases.begin(), fd);
  for (size_t i = 0; i < aliases.size(); ++i) {
    int flags = fcntl(aliases[i], F_GETFD);
    struct stat current{};
    bool same = flags >= 0 && !fstat(aliases[i], &current) &&
                current.st_dev == old.st_dev && current.st_ino == old.st_ino;
    if (!same || dup3(s, aliases[i], (flags & FD_CLOEXEC) ? O_CLOEXEC : 0) < 0) {
      if (i) continue;  // an alias closed meanwhile
      int e = same ? errno : EBADF;
      unlink(un.sun_path);
      close(s);
      return d::err(e);
    }
    kevent::fd_replaced(aliases[i]);
  }
  close(s);
  return 0;
}

bool is_ipv6_link_scoped(const uint8_t a6[16]) {
  return (a6[0] == 0xfe && (a6[1] & 0xc0) == 0x80) ||
         (a6[0] == 0xff && ((a6[1] & 0x0f) == 0x01 || (a6[1] & 0x0f) == 0x02));
}

// IPv4 and IPv6 have the same layout after Darwin's length and family bytes. A local
// (AF_UNIX) address names a guest path, which is the host path under the root.
struct Address {
  sockaddr_storage storage{};
  socklen_t len = sizeof storage;
  int dir = -1;  // a local address's directory, where its host path is too long (read_local)

  LoDir lo_dir;
  Address() = default;
  Address(const Address&) = delete;
  Address& operator=(const Address&) = delete;
  ~Address() {
    if (dir >= 0) close(dir);
  }

  sockaddr* ptr() { return reinterpret_cast<sockaddr*>(&storage); }

  // for_bind: the address a socket is bound to (a last symbolic link is not followed).
  int read(uint64_t addr, uint32_t size, bool for_bind = false) {
    if (size < 2) return d::EINVAL_;
    if (!vm::range_in_guest(addr, size)) return d::EFAULT_;
    auto* src = gp<uint8_t>(addr);
    if (src[1] == 1) return read_local(reinterpret_cast<const char*>(src + 2), size - 2, for_bind);
    int family = src[1] == 2 ? AF_INET : src[1] == 30 ? AF_INET6 : AF_UNSPEC;
    if (!family) return d::EAFNOSUPPORT_;
    len = family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
    if (size < len) return d::EINVAL_;
    memcpy(&storage, src, len);
    storage.ss_family = family;
    if (family == AF_INET6) {
      auto* sin6 = reinterpret_cast<sockaddr_in6*>(&storage);
      if (is_ipv6_link_scoped(sin6->sin6_addr.s6_addr)) {
        uint16_t kame_scope = (static_cast<uint16_t>(sin6->sin6_addr.s6_addr[2]) << 8) |
                              sin6->sin6_addr.s6_addr[3];
        if (kame_scope != 0) {
          if (sin6->sin6_scope_id == 0) sin6->sin6_scope_id = kame_scope;
          sin6->sin6_addr.s6_addr[2] = 0;
          sin6->sin6_addr.s6_addr[3] = 0;
        }
        sin6->sin6_scope_id = guest_ifindex_to_host(sin6->sin6_scope_id);
      }
    }
    return 0;
  }

  // The guest path, resolved inside the root (symbolic links included; unlike other paths,
  // never to one of the host's device nodes): connect and send follow a last link to the
  // socket, bind does not, as Darwin's. Where the host path does not fit Linux's sun_path
  // (108 bytes, of which the root takes its share), the address names the socket through
  // its directory, held open while the address lives: /proc/self/fd/N/name.
  int read_local(const char* guest, uint32_t room, bool for_bind) {
    auto& un = reinterpret_cast<sockaddr_un&>(storage);
    un.sun_family = AF_UNIX;
    room = std::min(room, kDarwinUnixPath);
    size_t n = strnlen(guest, room);
    if (n == 0) {  // unnamed
      len = offsetof(sockaddr_un, sun_path);
      return 0;
    }
    char name[kDarwinUnixPath + 1];
    memcpy(name, guest, n);
    name[n] = 0;
    char ignored[path::kMax], resolved[path::kMax];
    if (int e = path::resolve(name, !for_bind, ignored, resolved)) return e;
    std::string host(path::root(), path::root_len());
    host += resolved;
    if (host.size() < sizeof un.sun_path) {
      memcpy(un.sun_path, host.c_str(), host.size() + 1);
      len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + host.size() + 1);
      return 0;
    }
    size_t slash = host.rfind('/');
    std::string parent = host.substr(0, slash ? slash : 1);
    dir = open(parent.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0) return d::err(errno);
    int m = snprintf(un.sun_path, sizeof un.sun_path, "/proc/self/fd/%d/%s", dir,
                     host.c_str() + slash + 1);
    if (m < 0 || static_cast<size_t>(m) >= sizeof un.sun_path) return d::ENAMETOOLONG_;
    len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + m + 1);
    return 0;
  }

  void write(void* dst, uint32_t* size) {
    if (storage.ss_family == AF_UNIX) {
      const auto& un = reinterpret_cast<const sockaddr_un&>(storage);
      int port = lo_port(un.sun_path, len > offsetof(sockaddr_un, sun_path) ? len - offsetof(sockaddr_un, sun_path) : 0);
      if (port < 0) return write_local(dst, size);
      uint8_t in[16] = {16, 2, uint8_t(port >> 8), uint8_t(port), 127, 0, 0, 1};
      memcpy(dst, in, std::min(*size, 16u));
      *size = 16;
      return;
    }
    if (storage.ss_family != AF_INET && storage.ss_family != AF_INET6) {
      *size = 0;
      return;
    }
    uint8_t family = storage.ss_family == AF_INET ? 2 : 30;
    uint8_t tmp[sizeof(sockaddr_storage)] = {};
    socklen_t copy_len = std::min<socklen_t>(len, sizeof tmp);
    memcpy(tmp, &storage, copy_len);
    tmp[0] = static_cast<uint8_t>(copy_len);
    tmp[1] = family;
    if (storage.ss_family == AF_INET6 && copy_len >= sizeof(sockaddr_in6)) {
      auto* sin6 = reinterpret_cast<sockaddr_in6*>(tmp);
      if (is_ipv6_link_scoped(sin6->sin6_addr.s6_addr) && sin6->sin6_scope_id != 0) {
        sin6->sin6_scope_id = host_ifindex_to_guest(sin6->sin6_scope_id);
      }
    }
    memcpy(dst, tmp, std::min(*size, static_cast<uint32_t>(copy_len)));
    *size = copy_len;
  }

  // The guest's name for a host path under the root; outside it, unnamed, or named through
  // its directory (read_local), no path.
  void write_local(void* dst, uint32_t* size) {
    const auto& un = reinterpret_cast<const sockaddr_un&>(storage);
    uint8_t out[kDarwinUnixSize] = {};
    uint32_t n = 2;
    size_t have = len > offsetof(sockaddr_un, sun_path) ? len - offsetof(sockaddr_un, sun_path) : 0;
    std::string_view host(un.sun_path, strnlen(un.sun_path, have));
    std::string_view root(path::root(), path::root_len());
    if (!host.empty() && host.starts_with(root) &&
        (host.size() == root.size() || host[root.size()] == '/')) {
      std::string_view guest = host.substr(root.size());
      if (guest.empty()) guest = "/";
      if (guest.size() < kDarwinUnixPath) {
        memcpy(out + 2, guest.data(), guest.size());
        n = static_cast<uint32_t>(2 + guest.size() + 1);
      }
    }
    out[0] = static_cast<uint8_t>(n);
    out[1] = 1;
    memcpy(dst, out, std::min(*size, n));
    *size = n;
  }
};

// A datagram socket's bind, connect or send to `dst` on a private loopback port (lo_convert):
// makes the socket one where needed and dst its local name (an AF_UNIX address, lo_routed).
// *done: the bind is made. Returns 0 or a Darwin errno.
int lo_route(int fd, Address& dst, bool binding, bool* done) {
  *done = false;
  if (dst.storage.ss_family != AF_INET) return 0;
  const auto& in = reinterpret_cast<const sockaddr_in&>(dst.storage);
  uint32_t port = ntohs(in.sin_port), ip = ntohl(in.sin_addr.s_addr);
  bool loop = ip == kLoopback;
  if (!binding && !loop) {
    // Most datagrams: only a socket already made private has anything to refuse.
    int domain = 0;
    socklen_t n = sizeof domain;
    if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &n) == 0 && domain == AF_UNIX && lo_bound_port(fd) >= 0)
      return d::err(ENETUNREACH);  // nothing but the device itself is reachable from it
    return 0;
  }
  int own = lo_bound_port(fd);
  if (binding) {
    if (own >= 0) return d::EINVAL_;
    // Loopback addresses only: a wildcard bind (configd's DHCP client on 68, timed's NTP on
    // 123) is for the network outside, which such a socket could not reach.
    if (!port || port >= kLoPrivileged || !loop || !inet_udp(fd)) return 0;
    *done = true;
    return lo_convert(fd, port);
  }
  if (own < 0) {
    // A private port makes the socket private, before its server is there too (a resolver's
    // client asks again on the same socket); any other port is the host's.
    if (!port || port >= kLoPrivileged || !inet_udp(fd)) return 0;
    // A socket already bound keeps its port where it can, for the answers.
    sockaddr_in self{};
    socklen_t self_len = sizeof self;
    uint32_t keep = getsockname(fd, reinterpret_cast<sockaddr*>(&self), &self_len) == 0 &&
                    self.sin_family == AF_INET ? ntohs(self.sin_port) : 0;
    int e = lo_convert(fd, keep);
    if (e && keep) e = lo_convert(fd, 0);
    if (e) return e;
  }
  auto& un = reinterpret_cast<sockaddr_un&>(dst.storage);
  return lo_name(port, &un, &dst.len, dst.lo_dir) ? 0 : d::err(errno);
}

bool lo_routed(const Address& dst) { return dst.storage.ss_family == AF_UNIX && dst.dir < 0 && lo_port(
    reinterpret_cast<const sockaddr_un&>(dst.storage).sun_path, sizeof(sockaddr_un) - offsetof(sockaddr_un, sun_path)) >= 0; }

// A send to a private port: a port with no server (no name, or a name left behind) drops the
// datagram, as UDP does on a port nobody has.
Sys lo_sent(const Address& dst, bool dgram, long r, size_t size) {
  if (r < 0 && (errno == ENOENT || errno == ECONNREFUSED) && lo_routed(dst)) return Sys::ok(size);
  return sent(dgram, r);
}

// A connect to a private port: a port with no server is refused at once (Darwin's UDP
// connect succeeds, and the first answer after it is the refusal); the socket keeps the port
// for its sends all the same (net_lo_reconnect).
Sys lo_connected(int fd, const Address& dst, Sys r) {
  if (!lo_routed(dst)) return r;
  int own = lo_bound_port(fd);
  int port = lo_port(reinterpret_cast<const sockaddr_un&>(dst.storage).sun_path, sizeof(sockaddr_un::sun_path));
  if (own >= 0 && port > 0) g_lo_peers[own] = static_cast<uint16_t>(port);
  if (r.err == d::err(ENOENT)) return Sys::fail(d::err(ECONNREFUSED));
  return r;
}

int message_flags(uint32_t flags) {
  return ((flags & 0x1) ? MSG_OOB : 0) | ((flags & 2) ? MSG_PEEK : 0) |
         ((flags & 0x40) ? MSG_WAITALL : 0) | ((flags & 0x80) ? MSG_DONTWAIT : 0);
}

// Control messages: Darwin's header is 32-bit length, level, type (data at 12, each
// message 4-byte aligned); Linux's has a size_t length (data at 16, 8-byte aligned).
// Origins: XNU bsd/sys/socket.h (SOL_SOCKET 0xffff, SCM_RIGHTS 1),
// bsd/netinet/in.h (IP_TOS 3, IP_TTL 4, IP_RECVDSTADDR 7, IP_RECVIF 20, IP_RECVTTL 24,
// IP_PKTINFO 26, IP_RECVTOS 27), and bsd/netinet6/in6.h (IPV6_2292PKTINFO 19,
// IPV6_2292HOPLIMIT 20, IPV6_TCLASS 36, IPV6_RECVHOPLIMIT 37, IPV6_PKTINFO 46,
// IPV6_HOPLIMIT 47, IPV6_RECVPKTINFO 61).
constexpr int kDarwinSolSocket = 0xffff;
constexpr int kDarwinIpTos = 3;
constexpr int kDarwinIpTtl = 4;
constexpr int kDarwinIpRecvDstAddr = 7;
constexpr int kDarwinIpRecvIf = 20;
constexpr int kDarwinIpRecvTtl = 24;
constexpr int kDarwinIpPktInfo = 26;
constexpr int kDarwinIpRecvTos = 27;
constexpr int kDarwinIpv62292PktInfo = 19;
constexpr int kDarwinIpv62292HopLimit = 20;
constexpr int kDarwinIpv6Tclass = 36;
constexpr int kDarwinIpv6RecvHopLimit = 37;
constexpr int kDarwinIpv6PktInfo = 46;
constexpr int kDarwinIpv6HopLimit = 47;
constexpr int kDarwinIpv6RecvPktInfo = 61;
constexpr int kLinuxIpPktInfo = 8;
constexpr int kLinuxIpv6RecvPktInfo = 49;
constexpr int kLinuxIpv6PktInfo = 50;
constexpr int kLinuxIpv6RecvHopLimit = 51;
constexpr int kLinuxIpv6HopLimit = 52;
constexpr int kLinuxIpv6RecvTclass = 66;
constexpr int kLinuxIpv6Tclass = 67;
constexpr uint32_t kDarwinCmsgHeader = 12;
constexpr uint32_t kMaxPassedFds = 253;  // Linux's SCM_MAX_FD
constexpr uint32_t darwin_cmsg_align(uint32_t n) { return (n + 3) & ~3u; }

// The guest's control messages as Linux's, into `out`. Returns 0 or a Darwin errno.
int control_to_host(uint64_t addr, uint32_t len, std::vector<uint8_t>& out) {
  if (!vm::range_in_guest(addr, len)) return d::EFAULT_;
  const uint8_t* p = gp<uint8_t>(addr);
  std::vector<int> fds;
  fds.reserve(kMaxPassedFds);
  struct HostCmsg {
    int level = 0;
    int type = 0;
    uint32_t plen = 0;
    uint8_t payload[24]{};
  };
  std::vector<HostCmsg> items;
  bool have_tos = false;

  for (uint32_t at = 0; at + kDarwinCmsgHeader <= len;) {
    uint32_t clen;
    int32_t level, type;
    memcpy(&clen, p + at, 4);
    memcpy(&level, p + at + 4, 4);
    memcpy(&type, p + at + 8, 4);
    if (clen < kDarwinCmsgHeader || clen > len - at) return d::EINVAL_;
    const uint8_t* cdata = p + at + kDarwinCmsgHeader;
    const uint32_t dlen = clen - kDarwinCmsgHeader;
    if (level == kDarwinSolSocket && type == SCM_RIGHTS) {
      uint32_t count = dlen / 4;
      if (count > kMaxPassedFds - fds.size()) return d::EINVAL_;
      for (uint32_t i = 0; i < count; ++i) {
        int fd;
        memcpy(&fd, cdata + 4 * i, 4);
        if (is_open_receiver(fd)) return d::EBADF_;
        if (torch::is_writable_fd(fd)) return d::EPERM_;
        fds.push_back(fd);
      }
    } else if (level == IPPROTO_IP && type == kDarwinIpPktInfo) {
      if (dlen < 12) return d::EINVAL_;
      HostCmsg hc{IPPROTO_IP, kLinuxIpPktInfo, 12};
      memcpy(hc.payload, cdata, 12);
      uint32_t ifidx = 0;
      memcpy(&ifidx, hc.payload, 4);
      ifidx = guest_ifindex_to_host(ifidx);
      memcpy(hc.payload, &ifidx, 4);
      items.push_back(hc);
    } else if (level == IPPROTO_IP && type == kDarwinIpTos) {
      // XNU's ip_tos_from_control uses the first integer's low byte. A
      // socket-wide option would also mark unrelated sends on this socket.
      if (!have_tos && dlen == sizeof(int)) {
        int val;
        memcpy(&val, cdata, sizeof val);
        val &= 0xff;
        HostCmsg hc{IPPROTO_IP, IP_TOS, sizeof(int)};
        memcpy(hc.payload, &val, sizeof val);
        items.push_back(hc);
        have_tos = true;
      }
    } else if (level == IPPROTO_IP && type == kDarwinIpTtl) {
      if (dlen != 1 && dlen != 4) return d::EINVAL_;
      int val = 0;
      if (dlen == 1) val = cdata[0];
      else memcpy(&val, cdata, 4);
      if (val <= 0 || val > 255) return d::EINVAL_;
      HostCmsg hc{IPPROTO_IP, IP_TTL, sizeof(int)};
      memcpy(hc.payload, &val, sizeof val);
      items.push_back(hc);
    } else if (level == IPPROTO_IPV6 &&
               (type == kDarwinIpv6PktInfo || type == kDarwinIpv62292PktInfo)) {
      if (dlen < 20) return d::EINVAL_;
      HostCmsg hc{IPPROTO_IPV6, kLinuxIpv6PktInfo, 20};
      memcpy(hc.payload, cdata, 20);
      if (is_ipv6_link_scoped(hc.payload)) {
        hc.payload[2] = 0;
        hc.payload[3] = 0;
      }
      uint32_t ifidx = 0;
      memcpy(&ifidx, hc.payload + 16, 4);
      ifidx = guest_ifindex_to_host(ifidx);
      memcpy(hc.payload + 16, &ifidx, 4);
      items.push_back(hc);
    } else if (level == IPPROTO_IPV6 &&
               (type == kDarwinIpv6HopLimit || type == kDarwinIpv62292HopLimit ||
                type == kDarwinIpv6Tclass)) {
      if (dlen != sizeof(int)) return d::EINVAL_;
      int val = 0;
      memcpy(&val, cdata, sizeof val);
      // RFC 3542: -1 restores kernel default; 0..255 sets explicit hop-limit / traffic-class.
      if (val < -1 || val > 255) return d::EINVAL_;
      const int ltype = (type == kDarwinIpv6Tclass) ? kLinuxIpv6Tclass : kLinuxIpv6HopLimit;
      HostCmsg hc{IPPROTO_IPV6, ltype, sizeof(int)};
      memcpy(hc.payload, &val, sizeof val);
      items.push_back(hc);
    } else {
      return d::ENOTSUP_;
    }
    at += darwin_cmsg_align(clen);
  }

  size_t total_space = 0;
  if (!fds.empty()) total_space += CMSG_SPACE(fds.size() * sizeof(int));
  for (const auto& hc : items) total_space += CMSG_SPACE(hc.plen);
  if (total_space == 0) return 0;

  out.assign(total_space, 0);
  uint8_t* cur = out.data();
  if (!fds.empty()) {
    size_t pay = fds.size() * sizeof(int);
    auto* c = reinterpret_cast<cmsghdr*>(cur);
    c->cmsg_len = CMSG_LEN(pay);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    memcpy(CMSG_DATA(c), fds.data(), pay);
    cur += CMSG_SPACE(pay);
  }
  for (const auto& hc : items) {
    auto* c = reinterpret_cast<cmsghdr*>(cur);
    c->cmsg_len = CMSG_LEN(hc.plen);
    c->cmsg_level = hc.level;
    c->cmsg_type = hc.type;
    memcpy(CMSG_DATA(c), hc.payload, hc.plen);
    cur += CMSG_SPACE(hc.plen);
  }
  return 0;
}

// Linux's received control messages into the guest's buffer as Darwin's; descriptors
// that do not fit are closed and the message marked truncated. Returns the bytes written.
uint32_t control_to_guest(int fd, msghdr& msg, uint8_t* dst, uint32_t room, bool* truncated) {
  uint32_t at = 0;
  const uint8_t rmask = get_recv_cmsg_mask(fd);
  // Collect IPv4 fields before emitting them in XNU ip_savecontrol order,
  // independently of Linux's control-message order.
  uint8_t pkt[12] = {}, sdl[20] = {}, v4m = 0;
  int ttl = -1, tos = -1;
  auto emit_cmsg = [&](int32_t level, int32_t type, const void* payload, uint32_t plen) {
    uint32_t clen = kDarwinCmsgHeader + plen;
    if (room < at + clen) {
      *truncated = true;
      return;
    }
    memcpy(dst + at, &clen, 4);
    memcpy(dst + at + 4, &level, 4);
    memcpy(dst + at + 8, &type, 4);
    if (plen) memcpy(dst + at + kDarwinCmsgHeader, payload, plen);
    at = std::min(room, darwin_cmsg_align(clen) + at);
  };
  for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
    if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
      size_t n = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
      const int* fds = reinterpret_cast<const int*>(CMSG_DATA(c));
      size_t fit = room >= at + kDarwinCmsgHeader ? (room - at - kDarwinCmsgHeader) / 4 : 0;
      fit = std::min(fit, n);
      for (size_t i = fit; i < n; ++i) close(fds[i]);
      if (fit < n) *truncated = true;
      if (!fit) continue;
      uint32_t clen = static_cast<uint32_t>(kDarwinCmsgHeader + fit * 4);
      int32_t level = kDarwinSolSocket, type = SCM_RIGHTS;
      memcpy(dst + at, &clen, 4);
      memcpy(dst + at + 4, &level, 4);
      memcpy(dst + at + 8, &type, 4);
      memcpy(dst + at + kDarwinCmsgHeader, fds, fit * 4);
      for (size_t i = 0; i < fit; ++i) {
        set_inert_ctl(fds[i], false);
        meta_install_fresh(fds[i], false);
      }
      at = std::min(room, darwin_cmsg_align(clen) + at);
    } else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == kLinuxIpPktInfo &&
               c->cmsg_len >= CMSG_LEN(12)) {
      memcpy(pkt, CMSG_DATA(c), 12);
      uint32_t ifidx = 0;
      memcpy(&ifidx, pkt, 4);
      uint32_t gif = ifidx != 0 ? host_ifindex_to_guest(ifidx) : kInterfaceIndex;
      if (ifidx != 0) memcpy(pkt, &gif, 4);
      v4m = rmask & (kRecvIpPktInfo | kRecvIpDstAddr | kRecvIpIf);
      if (!v4m) v4m = kRecvIpPktInfo;
      if (v4m & kRecvIpIf) {
        sdl[0] = 20;
        sdl[1] = 18;  // AF_LINK (XNU bsd/net/if_dl.h)
        uint16_t sdl_idx = static_cast<uint16_t>(gif);
        memcpy(sdl + 2, &sdl_idx, 2);
        sdl[4] = gif == 1 ? 0x18 /*IFT_LOOP*/ : 0x06 /*IFT_ETHER*/;
        char ifname[IFNAMSIZ] = {};
        const char* nm = gif == 1 ? "lo0"
                                  : (gif == kInterfaceIndex ? "en0" : if_indextoname(ifidx, ifname));
        if (!nm || !*nm) nm = "en0";
        uint8_t nlen = static_cast<uint8_t>(std::min<size_t>(strlen(nm), 11u));
        sdl[5] = nlen;
        sdl[6] = 0;
        memcpy(sdl + 8, nm, nlen);
      }
    } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == kLinuxIpv6PktInfo &&
               c->cmsg_len >= CMSG_LEN(20)) {
      uint8_t pkt6[20];
      memcpy(pkt6, CMSG_DATA(c), 20);
      uint32_t ifidx = 0;
      memcpy(&ifidx, pkt6 + 16, 4);
      if (ifidx != 0) {
        uint32_t gif = host_ifindex_to_guest(ifidx);
        memcpy(pkt6 + 16, &gif, 4);
      }
      uint8_t v6p = rmask & (kRecvIpv6PktInfo | kRecvIpv62292Pkt);
      if (!v6p) v6p = kRecvIpv6PktInfo;
      if (v6p & kRecvIpv6PktInfo) emit_cmsg(IPPROTO_IPV6, kDarwinIpv6PktInfo, pkt6, 20);
      if (v6p & kRecvIpv62292Pkt) emit_cmsg(IPPROTO_IPV6, kDarwinIpv62292PktInfo, pkt6, 20);
    } else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL &&
               c->cmsg_len >= CMSG_LEN(sizeof(int))) {
      // XNU ip_savecontrol emits IP_RECVTTL (24) with a 1-byte u_char TTL payload.
      int ttl_val = 0;
      memcpy(&ttl_val, CMSG_DATA(c), sizeof ttl_val);
      ttl = static_cast<uint8_t>(ttl_val);
    } else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TOS &&
               c->cmsg_len >= CMSG_LEN(1)) {
      tos = *reinterpret_cast<const uint8_t*>(CMSG_DATA(c));
    } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == kLinuxIpv6HopLimit &&
               c->cmsg_len >= CMSG_LEN(sizeof(int))) {
      uint8_t v6h = rmask & (kRecvIpv6HopLimit | kRecvIpv62292Hop);
      if (!v6h) v6h = kRecvIpv6HopLimit;
      if (v6h & kRecvIpv6HopLimit) emit_cmsg(IPPROTO_IPV6, kDarwinIpv6HopLimit, CMSG_DATA(c), 4);
      if (v6h & kRecvIpv62292Hop) emit_cmsg(IPPROTO_IPV6, kDarwinIpv62292HopLimit, CMSG_DATA(c), 4);
    } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == kLinuxIpv6Tclass &&
               c->cmsg_len >= CMSG_LEN(sizeof(int))) {
      emit_cmsg(IPPROTO_IPV6, kDarwinIpv6Tclass, CMSG_DATA(c), 4);
    }
  }
  // XNU copyout_control copies a byte prefix of each aligned record. Exhausting
  // the buffer at a record boundary stops before the next record; only a cut
  // within a record sets MSG_CTRUNC. SCM_RIGHTS above still needs whole fd slots.
  auto emit_ipv4 = [&](int32_t type, const void* payload, uint32_t plen) {
    if (at == room) return;
    const uint32_t header[] = {kDarwinCmsgHeader + plen, IPPROTO_IP, static_cast<uint32_t>(type)};
    uint8_t record[32] = {};  // Largest IPv4 payload here is the 20-byte sockaddr_dl.
    memcpy(record, header, sizeof header);
    memcpy(record + sizeof header, payload, plen);
    uint32_t space = darwin_cmsg_align(header[0]);
    uint32_t n = std::min(room - at, space);
    memcpy(dst + at, record, n);
    at += n;
    if (n < space) *truncated = true;
  };
  if (v4m & kRecvIpDstAddr) emit_ipv4(kDarwinIpRecvDstAddr, pkt + 8, 4);
  if (v4m & kRecvIpIf) emit_ipv4(kDarwinIpRecvIf, sdl, sizeof sdl);
  if (ttl >= 0) {
    uint8_t value = static_cast<uint8_t>(ttl);
    emit_ipv4(kDarwinIpRecvTtl, &value, 1);
  }
  if (v4m & kRecvIpPktInfo) emit_ipv4(kDarwinIpPktInfo, pkt, sizeof pkt);
  if (tos >= 0) {
    uint8_t value = static_cast<uint8_t>(tos);
    emit_ipv4(kDarwinIpRecvTos, &value, 1);
  }
  if (msg.msg_flags & MSG_CTRUNC) *truncated = true;
  return at;
}

bool global_ipv6_unreachable(int fd, const sockaddr* sa);

// Darwin's msghdr has 32-bit vector and control lengths. The iovec array
// itself has the native arm64 layout.
Sys socket_message(int fd, uint64_t addr, int flags, bool receive) {
  struct Header {
    uint64_t name;
    uint32_t name_len;
    iovec* iov;
    int32_t count;
    uint64_t control;
    uint32_t control_len, flags;
  };
  if (!vm::range_in_guest(addr, sizeof(Header))) return Sys::fail(d::EFAULT_);
  auto& h = *gp<Header>(addr);
  if (h.count < 0 || h.count > 1024) return Sys::fail(d::EINVAL_);
  if (h.count > 0) {
    uint64_t iov_addr = reinterpret_cast<uint64_t>(h.iov);
    if (!vm::range_in_guest(iov_addr, static_cast<uint64_t>(h.count) * sizeof(iovec)))
      return Sys::fail(d::EFAULT_);
    for (int32_t i = 0; i < h.count; ++i) {
      uint64_t base = reinterpret_cast<uint64_t>(h.iov[i].iov_base);
      if (h.iov[i].iov_len && !vm::range_in_guest(base, h.iov[i].iov_len))
        return Sys::fail(d::EFAULT_);
    }
  }
  msghdr msg{};
  msg.msg_iov = h.iov;
  msg.msg_iovlen = h.count;
  Address peer;
  if (h.name) {
    if (receive) {
      if (!vm::range_in_guest(h.name, std::min(h.name_len, kAddressMax))) return Sys::fail(d::EFAULT_);
    } else if (int e = peer.read(h.name, h.name_len)) {
      return Sys::fail(e);
    } else {
      bool done;
      if (int e2 = lo_route(fd, peer, false, &done)) return Sys::fail(e2);
    }
    msg.msg_name = peer.ptr();
    msg.msg_namelen = peer.len;
  }
  std::vector<uint8_t> control;
  if (!receive) {
    if (net_ctl_fd(fd)) {
      std::vector<uint8_t> flat;
      for (int32_t i = 0; i < h.count; ++i) {
        if (h.iov[i].iov_len > 65536 - flat.size()) return Sys::fail(d::EINVAL_);
        uint64_t base = reinterpret_cast<uint64_t>(h.iov[i].iov_base);
        if (h.iov[i].iov_len && !vm::range_in_guest(base, h.iov[i].iov_len)) return Sys::fail(d::EFAULT_);
        const auto* p = static_cast<const uint8_t*>(h.iov[i].iov_base);
        flat.insert(flat.end(), p, p + h.iov[i].iov_len);
      }
      return net_ctl_write(fd, flat.data(), flat.size());
    }
    if (is_icmp_v4_fd(fd)) {
      if (h.control && h.control_len) {
        if (int e = control_to_host(h.control, h.control_len, control)) return Sys::fail(e);
      }
      std::vector<uint8_t> flat;
      for (int32_t i = 0; i < h.count; ++i) {
        if (h.iov[i].iov_len > 65536 - flat.size()) return Sys::fail(d::EINVAL_);
        if (h.iov[i].iov_len) {
          size_t old_sz = flat.size();
          flat.resize(old_sz + h.iov[i].iov_len);
          if (!copy_in(flat.data() + old_sz, reinterpret_cast<uint64_t>(h.iov[i].iov_base), h.iov[i].iov_len))
            return Sys::fail(d::EFAULT_);
        }
      }
      int sflags = flags | MSG_NOSIGNAL;
      ssize_t sr = icmp_send_packet(fd, flat.data(), flat.size(), sflags,
                                    h.name ? peer.ptr() : nullptr, h.name ? peer.len : 0, &control);
      return host(sr);
    }
    if (is_icmp_v6_fd(fd)) {
      uint8_t hdr8[8] = {};
      size_t got = 0;
      for (int32_t i = 0; i < h.count && got < 8; ++i) {
        size_t take = std::min<size_t>(8 - got, h.iov[i].iov_len);
        if (take) {
          if (!copy_in(hdr8 + got, reinterpret_cast<uint64_t>(h.iov[i].iov_base), take))
            return Sys::fail(d::EFAULT_);
          got += take;
        }
      }
      icmp6_note_send(fd, hdr8, got, h.name ? peer.ptr() : nullptr, h.name ? peer.len : 0);
    }
    bool dgram = local_dgram(fd);
    bool lo_udp = lo_routed(peer) || (dgram && lo_bound_port(fd) >= 0);
    if (h.name && !lo_routed(peer) && global_ipv6_unreachable(fd, peer.ptr())) {
      return Sys::fail(d::err(ENETUNREACH));
    }
    if (h.control && h.control_len && !lo_udp) {
      if (int e = control_to_host(h.control, h.control_len, control)) return Sys::fail(e);
      msg.msg_control = control.empty() ? nullptr : control.data();
      msg.msg_controllen = control.size();
    }
    int sflags = flags | MSG_NOSIGNAL | (is_inert_ctl(fd) || dgram ? MSG_DONTWAIT : 0);
    size_t size = 0;
    for (int32_t i = 0; i < h.count; ++i) size += h.iov[i].iov_len;
    long r = sendmsg(fd, &msg, sflags);
    if (r < 0 && !h.name && net_lo_reconnect(fd)) r = sendmsg(fd, &msg, sflags);
    return lo_sent(peer, dgram, r, size);
  }
  if (is_icmp_v4_fd(fd)) {
    size_t total_cap = 0;
    for (int32_t i = 0; i < h.count; ++i) total_cap += h.iov[i].iov_len;
    std::vector<uint8_t> flat(std::min<size_t>(total_cap, 65536u));
    sockaddr_storage icmp_peer{};
    socklen_t icmp_peer_len = 0;
    bool icmp_trunc = false;
    ssize_t ir = icmp_recv_packet(fd, flat.empty() ? nullptr : flat.data(), flat.size(), flags,
                                  &icmp_peer, &icmp_peer_len, &icmp_trunc);
    if (ir < 0) return Sys::fail(d::err(errno));
    size_t rem = static_cast<size_t>(ir), off = 0;
    for (int32_t i = 0; i < h.count && rem > 0; ++i) {
      if (!h.iov[i].iov_len) continue;
      uint64_t base = reinterpret_cast<uint64_t>(h.iov[i].iov_base);
      size_t chunk = std::min(rem, h.iov[i].iov_len);
      if (!copy_out(base, flat.data() + off, chunk)) {
        memobj::prepare_write(base, chunk);
        if (!copy_out(base, flat.data() + off, chunk)) return Sys::fail(d::EFAULT_);
      }
      off += chunk;
      rem -= chunk;
    }
    if (h.name && icmp_peer_len > 0) {
      memcpy(&peer.storage, &icmp_peer, icmp_peer_len);
      peer.len = icmp_peer_len;
      peer.write(gp<void>(h.name), &h.name_len);
    }
    h.control_len = 0;
    h.flags = icmp_trunc ? 0x10u : 0u;  // Darwin MSG_TRUNC (0x10)
    return Sys::ok(off);
  }
  uint32_t control_room = h.control ? h.control_len : 0;
  if (control_room) {
    if (!vm::range_in_guest(h.control, control_room)) return Sys::fail(d::EFAULT_);
    uint32_t fds = std::min(kMaxPassedFds, control_room / 4);
    control.assign(std::max<size_t>(256u, CMSG_SPACE(fds * sizeof(int))), 0);
    msg.msg_control = control.data();
    msg.msg_controllen = control.size();
  }
  const bool icmp6_rx = is_icmp_v6_fd(fd);
  if (icmp6_rx && !h.name) {
    msg.msg_name = peer.ptr();
    msg.msg_namelen = peer.len;
  }
  ssize_t r = recvmsg(fd, &msg, flags);
  if (r < 0 && errno == EFAULT) {
    bool prepared = false;
    for (int32_t i = 0; i < h.count; ++i) {
      if (h.iov[i].iov_len &&
          memobj::prepare_write(reinterpret_cast<uint64_t>(h.iov[i].iov_base), h.iov[i].iov_len))
        prepared = true;
    }
    if (prepared) r = recvmsg(fd, &msg, flags);
  }
  if (r < 0) return Sys::fail(d::err(errno));
  if (r >= 8 && icmp6_rx) {
    uint8_t hdr8[8] = {};
    size_t got = 0;
    for (int32_t i = 0; i < h.count && got < 8; ++i) {
      size_t take = std::min<size_t>(8 - got, h.iov[i].iov_len);
      if (take && copy_in(hdr8 + got, reinterpret_cast<uint64_t>(h.iov[i].iov_base), take))
        got += take;
    }
    if (got == 8) {
      icmp6_fixup_reply_header(fd, hdr8, msg.msg_namelen ? peer.ptr() : nullptr,
                               msg.msg_namelen, flags);
      size_t put = 0;
      for (int32_t i = 0; i < h.count && put < 8; ++i) {
        size_t take = std::min<size_t>(8 - put, h.iov[i].iov_len);
        if (take) {
          (void)copy_out(reinterpret_cast<uint64_t>(h.iov[i].iov_base), hdr8 + put, take);
          put += take;
        }
      }
    }
  }
  if (h.name) {
    peer.len = msg.msg_namelen;
    peer.write(gp<void>(h.name), &h.name_len);
  }
  bool truncated = false;
  h.control_len = control_room ? control_to_guest(fd, msg, gp<uint8_t>(h.control), control_room, &truncated) : 0;
  h.flags = ((msg.msg_flags & MSG_OOB) ? 0x1u : 0u) |
            ((msg.msg_flags & MSG_EOR) ? 0x8u : 0u) |
            ((msg.msg_flags & MSG_TRUNC) ? 0x10u : 0u) |
            (truncated ? 0x20u : 0u);
  return Sys::ok(r);
}

Sys open_socket(int domain, int type, int protocol) {
  if (domain == 2 && (type == SOCK_DGRAM || type == SOCK_RAW) && protocol == IPPROTO_ICMP) {
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (fd >= 0) {
      int one = 1;
      setsockopt(fd, IPPROTO_IP, IP_RECVTTL, &one, sizeof one);
      setsockopt(fd, IPPROTO_IP, IP_RECVERR, &one, sizeof one);
      set_inert_ctl(fd, false);
      if (auto m = meta_install_fresh(fd, true))
        m->is_icmp_v4.store(true, std::memory_order_release);
    }
    return host(fd);
  }
  if (domain == 30 && (type == SOCK_DGRAM || type == SOCK_RAW) && protocol == IPPROTO_ICMPV6) {
    int fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
    if (fd >= 0) {
      set_inert_ctl(fd, false);
      if (auto m = meta_install_fresh(fd, true))
        m->is_icmp_v6.store(true, std::memory_order_release);
    }
    return host(fd);
  }
  if (domain == 2 || domain == 30) {
    if ((type != SOCK_STREAM && type != SOCK_DGRAM) ||
        (protocol && protocol != IPPROTO_TCP && protocol != IPPROTO_UDP))
      return Sys::fail(d::EPROTONOSUPPORT_);
    int fd = socket(domain == 2 ? AF_INET : AF_INET6, type, protocol);
    if (fd >= 0) {
      set_inert_ctl(fd, false);
      meta_install_fresh(fd, true);
    }
    if (fd >= 0 && type == SOCK_STREAM) kevent::socket_waiting(fd);
    return host(fd);
  }
  // Local sockets: their addresses are paths under the root (Address).
  if (domain == 1) {
    if (type != SOCK_STREAM && type != SOCK_DGRAM && type != SOCK_SEQPACKET)
      return Sys::fail(d::err(EPROTOTYPE));
    if (protocol) return Sys::fail(d::EPROTONOSUPPORT_);
    int fd = socket(AF_UNIX, type, 0);
    if (fd >= 0) {
      set_inert_ctl(fd, false);
      meta_install_fresh(fd, false);
    }
    if (fd >= 0 && type != SOCK_DGRAM) kevent::socket_waiting(fd);
    return host(fd);
  }
  if (domain == 17) return open_route_socket(type);  // Darwin PF_ROUTE
  // PF_SYSTEM: configd needs an event socket even when no events arrive.
  if (domain == 32 && protocol == 1) {
    if (wifi::enabled()) {
      int fd = wifi::open_kev_socket();
      if (fd >= 0) {
        set_inert_ctl(fd, false);
        meta_install_fresh(fd, false);
        return Sys::ok(fd);
      }
    }
    int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (fd >= 0) {
      set_inert_ctl(fd, false);
      meta_install_fresh(fd, false);
    }
    return host(fd);
  }
  if (domain == 32 && protocol == 2) {
    // Keep the other end of the inert kernel control socket outside the guest's fd range.
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair)) return Sys::fail(d::err(errno));
    int keep = fcntl(pair[1], F_DUPFD_CLOEXEC, 900);
    close(pair[1]);
    if (keep < 0) { close(pair[0]); return Sys::fail(d::EMFILE_); }
    set_inert_ctl(pair[0], true);
    meta_install_fresh(pair[0], false);
    ctl_register(pair[0], keep);
    kevent::socket_waiting(pair[0]);
    return Sys::ok(pair[0]);
  }
  ILOG(kMissing, "socket domain %d type %d protocol %d (%s)", domain, type, protocol, g_exe_path);
  return Sys::fail(d::EAFNOSUPPORT_);
}

// Whether a connection's peer is this device itself: 127.0.0.0/8, ::1, or the former mapped
// into IPv6.
bool loopback(const sockaddr_storage& ss) {
  if (ss.ss_family == AF_INET)
    return (ntohl(reinterpret_cast<const sockaddr_in&>(ss).sin_addr.s_addr) >> 24) == 127;
  if (ss.ss_family == AF_INET6) {
    const in6_addr& a6 = reinterpret_cast<const sockaddr_in6&>(ss).sin6_addr;
    return IN6_IS_ADDR_LOOPBACK(&a6) || (IN6_IS_ADDR_V4MAPPED(&a6) && a6.s6_addr[12] == 127);
  }
  return true;  // not an Internet socket: nothing arrives from outside
}

// Listening sockets take connections from inside the device only. The firmware's launchd
// listens for lockdownd (62078) and remote pairing on every interface; on the Android device
// that would put them on its Wi-Fi. Bound to the loopback interface where the host allows it
// (unprivileged since Linux 5.7), so that nothing from outside is even queued; accept_socket
// turns away what arrives where it does not.
Sys listen_socket(int fd, int backlog) {
  int domain = 0;
  socklen_t len = sizeof domain;
  if (!getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &len) && (domain == AF_INET || domain == AF_INET6) &&
      setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "lo", 3) != 0)
    ILOG(kMissing, "listen fd %d: not bound to the loopback interface (%s)", fd, strerror(errno));
  return host(listen(fd, backlog));
}

// (fd, sockaddr* peer, socklen_t* len)
Sys accept_socket(int fd, uint64_t dst, uint64_t len) {
  if (dst && (!vm::range_in_guest(len, 4) || !vm::range_in_guest(dst, std::min(*gp<uint32_t>(len), kAddressMax))))
    return Sys::fail(d::EFAULT_);
  Address peer;
  int conn = accept4(fd, peer.ptr(), &peer.len, 0);
  if (conn < 0) return Sys::fail(d::err(errno));
  // Through the loopback interface everything is the device's own, whatever address it used.
  char dev[16] = {};
  socklen_t dev_len = sizeof dev;
  bool local = !getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, dev, &dev_len) && !strcmp(dev, "lo");
  if (!local && !loopback(peer.storage)) {
    close(conn);
    return Sys::fail(d::err(ECONNABORTED));
  }
  set_inert_ctl(conn, false);
  meta_install_fresh(conn, peer.storage.ss_family == AF_INET || peer.storage.ss_family == AF_INET6);
  // Darwin's new socket has the listener's O_NONBLOCK; Linux's starts without.
  int flags = fcntl(fd, F_GETFL);
  if (flags >= 0 && (flags & O_NONBLOCK)) fcntl(conn, F_SETFL, fcntl(conn, F_GETFL) | O_NONBLOCK);
  if (dst) peer.write(gp<void>(dst), gp<uint32_t>(len));
  return Sys::ok(static_cast<uint64_t>(conn));
}

bool global_ipv6_unreachable(int fd, const sockaddr* sa) {
  if (fd < 0 || !sa || sa->sa_family != AF_INET6) return false;
  int dom = 0;
  socklen_t dom_len = sizeof dom;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &dom, &dom_len) != 0 || dom != AF_INET6)
    return false;
  const auto* s6 = reinterpret_cast<const sockaddr_in6*>(sa);
  const in6_addr& a6 = s6->sin6_addr;
  if (IN6_IS_ADDR_LOOPBACK(&a6) || IN6_IS_ADDR_UNSPECIFIED(&a6) || IN6_IS_ADDR_V4MAPPED(&a6))
    return false;
  if (a6.s6_addr[0] == 0xff) return false;                                     // multicast ff00::/8
  if (a6.s6_addr[0] == 0xfe && (a6.s6_addr[1] & 0xc0) == 0x80) return false;  // link-local fe80::/10
  if ((a6.s6_addr[0] & 0xfe) == 0xfc) return false;                            // ULA fc00::/7
  int p = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (p < 0) return errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT;
  sockaddr_in6 probe = *s6;
  if (!probe.sin6_port) probe.sin6_port = htons(443);
  bool bad = connect(p, reinterpret_cast<const sockaddr*>(&probe), sizeof probe) < 0 &&
             (errno == ENETUNREACH || errno == EHOSTUNREACH || errno == EADDRNOTAVAIL || errno == EACCES);
  close(p);
  return bad;
}

Sys connect_socket(int fd, Address& dst) {
  if (!lo_routed(dst) && global_ipv6_unreachable(fd, dst.ptr())) {
    kevent::socket_ready(fd);
    return Sys::fail(d::err(ENETUNREACH));
  }
  Sys result = host(connect(fd, dst.ptr(), dst.len));
  if (!result.err || result.err == d::EINPROGRESS_) kevent::socket_connecting(fd);
  else kevent::socket_ready(fd);
  return result;
}

// XNU truncates a socket option to the caller's buffer, including a zero-length
// request. Use copyout for both objects: neither pointer need be aligned or writable.
template <typename T>
Sys option_result(const uint64_t* a, const T& value, socklen_t n) {
  n = std::min<socklen_t>(n, sizeof value);
  if ((n && !copy_out(a[3], &value, n)) || !copy_out(a[4], &n, sizeof n)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

template <typename T>
Sys option_result(const uint64_t* a, const T& value) {
  socklen_t n = 0;
  if (a[3] && !copy_in(&n, a[4], sizeof n)) return Sys::fail(d::EFAULT_);
  return option_result(a, value, n);
}

// XNU getsockopt / sogetoptlock: read the length before consuming SO_ERROR,
// even though the value copyout may be short, empty or fail. Translate the
// full host errno before returning its requested prefix.
Sys socket_error(int fd, const uint64_t* a) {
  socklen_t n = 0;
  if (a[3] && !copy_in(&n, a[4], sizeof n)) return Sys::fail(d::EFAULT_);
  int value = 0;
  socklen_t size = sizeof value;
  if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &value, &size)) return Sys::fail(d::err(errno));
  return option_result(a, value ? d::err(value) : 0, n);
}

// SO_NREAD counts the first datagram or all readable stream bytes. Like SO_NWRITE
// it must leave both the data and any pending connection error in place.
Sys queued_bytes(int fd, const uint64_t* a, bool read) {
  int bytes = 0;
  if (ioctl(fd, read ? FIONREAD : TIOCOUTQ, &bytes) < 0) {
    // Linux refuses both queries on a TCP listener, whose byte queues are empty.
    int error = errno, listening = 0;
    socklen_t n = sizeof listening;
    if (error != EINVAL || getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &n) || !listening)
      return Sys::fail(d::err(error));
    bytes = 0;
  }
  return option_result(a, bytes);
}

// Darwin sys/socket.h: SO_LINGER uses hundredths of a second, SO_LINGER_SEC
// and Linux SO_LINGER use seconds. Round positive fractions up on Linux: zero
// would turn a graceful close into a reset. XNU stores a signed 16-bit tick count.
Sys socket_linger(int fd, const uint64_t* a, bool get, bool ticks) {
  linger value{};
  if (get) {
    socklen_t n = sizeof value;
    if (getsockopt(fd, SOL_SOCKET, SO_LINGER, &value, &n)) return Sys::fail(d::err(errno));
    if (ticks) value.l_linger *= 100;
    return option_result(a, value);
  }
  if (a[4] < sizeof value) return Sys::fail(d::EINVAL_);
  if (!copy_in(&value, a[3], sizeof value)) return Sys::fail(d::EFAULT_);
  if (value.l_linger < 0 || value.l_linger > (ticks ? INT16_MAX : INT16_MAX / 100))
    return Sys::fail(d::err(EDOM));
  if (ticks) value.l_linger = (value.l_linger + 99) / 100;
  return host(setsockopt(fd, SOL_SOCKET, SO_LINGER, &value, sizeof value));
}

// Network.framework asks for both Darwin TCP_CONNECTION_INFO and TCP_INFO. They
// describe the same connection, but even their first four bytes differ. Layouts:
// XNU bsd/netinet/{tcp.h,tcp_private.h} (Darwin 27). Leave unavailable counters
// zero. The private ABI packs 64-bit counters on four-byte boundaries.
struct ConnectionInfo {
  uint8_t state, send_scale, receive_scale, pad;
  uint32_t options, flags, rto, mss, threshold, cwnd, send_window, queued, receive_window;
  uint32_t last_rtt, srtt, rtt_var, fast_open;
  uint64_t sent_packets, sent_bytes, resent_bytes, received_packets, received_bytes, reordered_bytes, resent_packets;
};
static_assert(sizeof(ConnectionInfo) == 112);

#pragma pack(push, 4)
struct TcpInfo {
  uint8_t state, options, send_scale, receive_scale;
  uint32_t flags, rto, send_mss, receive_mss, last_rtt, srtt, rtt_var, min_rtt;
  uint32_t threshold, cwnd, receive_window, send_window, send_next, receive_next, last_interface, queued;
  uint64_t sent_packets, sent_bytes, resent_bytes, unacked_bytes, received_packets, received_bytes;
  uint8_t reserved[168];
  uint64_t resent_packets;
  uint8_t tail[132];
};
#pragma pack(pop)
static_assert(offsetof(TcpInfo, sent_packets) == 68 && offsetof(TcpInfo, resent_packets) == 284);
static_assert(sizeof(TcpInfo) == 424);

// Linux include/net/tcp_states.h -> Darwin netinet/tcp_fsm.h.
uint8_t tcp_state(uint8_t state) {
  constexpr uint8_t states[] = {0, 4, 2, 3, 6, 9, 10, 0, 5, 8, 1, 7, 3};
  return state < std::size(states) ? states[state] : 0;
}

Sys tcp_info_option(int fd, const uint64_t* a, bool public_info) {
  // Linux appends fields to tcp_info. On older kernels the unreturned tail
  // stays zero. The receive window is newer than some build hosts' headers.
  tcp_info t{};
  socklen_t len = sizeof t;
  if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &t, &len)) return Sys::fail(d::err(errno));
  auto ms = [](uint32_t us) { return us / 1000 + (us % 1000 != 0); };
  auto bytes = [&](uint32_t segments) {
    return static_cast<uint32_t>(std::min<uint64_t>(uint64_t{segments} * t.tcpi_snd_mss, UINT32_MAX));
  };
  TcpInfo info{};
  info.state = tcp_state(t.tcpi_state);
  info.options = t.tcpi_options & 0xf;  // timestamps, SACK, window scaling, ECN
  info.send_scale = t.tcpi_snd_wscale;
  info.receive_scale = t.tcpi_rcv_wscale;
  info.flags = t.tcpi_ca_state == TCP_CA_Recovery || t.tcpi_ca_state == TCP_CA_Loss;
  info.rto = ms(t.tcpi_rto);
  info.send_mss = t.tcpi_snd_mss;
  info.receive_mss = t.tcpi_rcv_mss;
  info.srtt = ms(t.tcpi_rtt);
  info.rtt_var = ms(t.tcpi_rttvar);
  info.min_rtt = ms(t.tcpi_min_rtt);
  info.threshold = bytes(t.tcpi_snd_ssthresh);
  info.cwnd = bytes(t.tcpi_snd_cwnd);
  auto windows = [&]<typename T>(const T& tcp) {
    if constexpr (requires { tcp.tcpi_snd_wnd; }) info.send_window = tcp.tcpi_snd_wnd;
    if constexpr (requires { tcp.tcpi_rcv_wnd; }) info.receive_window = tcp.tcpi_rcv_wnd;
  };
  windows(t);
  int queued = 0;
  if (info.state >= 4 && !ioctl(fd, TIOCOUTQ, &queued) && queued > 0) info.queued = queued;
  if (info.queued > t.tcpi_notsent_bytes) info.unacked_bytes = info.queued - t.tcpi_notsent_bytes;
  info.sent_packets = t.tcpi_data_segs_out;
  info.sent_bytes = t.tcpi_bytes_sent;
  info.resent_bytes = t.tcpi_bytes_retrans;
  info.resent_packets = t.tcpi_total_retrans;
  info.received_packets = t.tcpi_data_segs_in;
  info.received_bytes = t.tcpi_bytes_received;
  if (public_info) {
    ConnectionInfo result{info.state, info.send_scale, info.receive_scale, 0,
                          info.options, info.flags, info.rto, info.send_mss, info.threshold, info.cwnd,
                          info.send_window, info.queued, info.receive_window, info.last_rtt, info.srtt,
                          info.rtt_var, 0, info.sent_packets, info.sent_bytes, info.resent_bytes,
                          info.received_packets, info.received_bytes, 0, info.resent_packets};
    return option_result(a, result);
  }
  sockaddr_storage peer{};
  len = sizeof peer;
  if (!getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &len))
    info.last_interface = loopback(peer) ? 1 : kInterfaceIndex;
  return option_result(a, info);
}

// XNU bsd/netinet/in.h MCAST_JOIN_GROUP (80) / MCAST_LEAVE_GROUP (81) use #pragma pack(4)
// struct group_req (4B gr_interface + 128B sockaddr_storage = 132B on arm64); also accept
// 8-byte-aligned 136B layout.
Sys mcast_group_option(int fd, bool get, bool join, uint64_t addr, uint64_t len) {
  if (get) return Sys::fail(d::ENOPROTOOPT_);
  if (!addr || len < 32) return Sys::fail(d::EINVAL_);
  const size_t copy_n = std::min<uint64_t>(len, 136);
  if (!vm::range_in_guest(addr, copy_n)) return Sys::fail(d::EFAULT_);
  uint8_t raw[136] = {};
  memcpy(raw, gp<void>(addr), copy_n);
  uint32_t gif = 0;
  memcpy(&gif, raw, 4);
  const size_t sa_off = (copy_n >= 136 && raw[4] == 0 && raw[5] == 0 &&
                         (raw[9] == 2 || raw[9] == 30)) ? 8 : 4;
  const uint8_t* sa = raw + sa_off;
  const uint8_t fam = sa[1];
  const uint32_t hif = guest_ifindex_to_host(gif);
  if (fam == 2) {  // Darwin AF_INET (sin_addr at +4)
    ip_mreqn mr{};
    memcpy(&mr.imr_multiaddr, sa + 4, 4);
    mr.imr_ifindex = static_cast<int>(hif);
    return host(setsockopt(fd, IPPROTO_IP, join ? 35 /*IP_ADD_MEMBERSHIP*/ : 36 /*IP_DROP_MEMBERSHIP*/,
                           &mr, sizeof mr));
  }
  if (fam == 30) {  // Darwin AF_INET6 (sin6_addr at +8)
    ipv6_mreq mr6{};
    memcpy(&mr6.ipv6mr_multiaddr, sa + 8, 16);
    if (is_ipv6_link_scoped(mr6.ipv6mr_multiaddr.s6_addr)) {
      mr6.ipv6mr_multiaddr.s6_addr[2] = 0;
      mr6.ipv6mr_multiaddr.s6_addr[3] = 0;
    }
    mr6.ipv6mr_interface = static_cast<int>(hif);
    return host(setsockopt(fd, IPPROTO_IPV6, join ? 20 /*IPV6_ADD_MEMBERSHIP*/ : 21 /*IPV6_DROP_MEMBERSHIP*/,
                           &mr6, sizeof mr6));
  }
  return Sys::fail(d::EAFNOSUPPORT_);
}

int parse_bool_opt(uint64_t addr, uint64_t len, bool* out_on, bool allow_byte = true) {
  if (!addr || (allow_byte ? (len != 1 && len < sizeof(int)) : (len < sizeof(int))))
    return d::EINVAL_;
  if (allow_byte && len == 1) {
    uint8_t v = 0;
    if (!copy_in(&v, addr, 1)) return d::EFAULT_;
    *out_on = v != 0;
    return 0;
  }
  int v = 0;
  if (!copy_in(&v, addr, sizeof v)) return d::EFAULT_;
  *out_on = v != 0;
  return 0;
}

// Individual Darwin receive-cmsg getters report only their own requested bit while enabling
// the shared Linux option when any bit in `group_mask` is set; updates commit after host success.
Sys recv_cmsg_option(int fd, const uint64_t* a, bool get, int linux_level, int linux_opt,
                     uint8_t bit, uint8_t group_mask) {
  if (get) {
    int enabled = (get_recv_cmsg_mask(fd) & bit) ? 1 : 0;
    return option_result(a, enabled);
  }
  bool on = false;
  if (int e = parse_bool_opt(a[3], a[4], &on)) return Sys::fail(e);
  const uint8_t cur = get_recv_cmsg_mask(fd);
  const uint8_t next = on ? static_cast<uint8_t>(cur | bit) : static_cast<uint8_t>(cur & ~bit);
  int lval = (next & group_mask) ? 1 : 0;
  if (setsockopt(fd, linux_level, linux_opt, &lval, sizeof lval) < 0)
    return Sys::fail(d::err(errno));
  set_recv_cmsg_bit(fd, bit, on);
  return Sys::ok();
}

// Darwin SO_REUSEPORT (0x0200) allows UDP multicast/broadcast sharing across UIDs, whereas
// Linux requires SO_REUSEADDR too. Track SO_REUSEADDR and SO_REUSEPORT independently on
// SOCK_DGRAM so disabling SO_REUSEPORT never clears an explicitly enabled SO_REUSEADDR.
Sys reuse_socket_option(int fd, const uint64_t* a, bool get, bool is_reuseport) {
  int stype = 0;
  socklen_t slen = sizeof stype;
  const bool is_dgram = (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) == 0 && stype == SOCK_DGRAM);
  if (!is_dgram) {
    const int lopt = is_reuseport ? SO_REUSEPORT : SO_REUSEADDR;
    if (!get) {
      if (a[4] && !vm::range_in_guest(a[3], a[4])) return Sys::fail(d::EFAULT_);
      return host(setsockopt(fd, SOL_SOCKET, lopt, gp<void>(a[3]), a[4]));
    }
    if (!vm::range_in_guest(a[4], sizeof(socklen_t))) return Sys::fail(d::EFAULT_);
    auto* len = gp<socklen_t>(a[4]);
    if (*len && !vm::range_in_guest(a[3], *len)) return Sys::fail(d::EFAULT_);
    return host(getsockopt(fd, SOL_SOCKET, lopt, gp<void>(a[3]), len));
  }
  if (get) {
    if (is_reuseport) {
      int val = 0;
      socklen_t vlen = sizeof val;
      if (getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &val, &vlen) < 0) return Sys::fail(d::err(errno));
      return option_result(a, val ? 1 : 0);
    }
    int enabled = (get_reuse_mask(fd) & kGuestReuseAddr) ? 1 : 0;
    return option_result(a, enabled);
  }
  bool on = false;
  if (int e = parse_bool_opt(a[3], a[4], &on, false)) return Sys::fail(e);
  const uint8_t cur = get_reuse_mask(fd);
  const bool want_addr = is_reuseport ? ((cur & kGuestReuseAddr) != 0) : on;
  const bool want_port = is_reuseport ? on : ((cur & kGuestReusePort) != 0);
  const uint8_t next = static_cast<uint8_t>(
      kGuestReuseTracked | (want_addr ? kGuestReuseAddr : 0) | (want_port ? kGuestReusePort : 0));
  int host_addr = (want_addr || want_port) ? 1 : 0;
  if (is_reuseport) {
    int host_port = want_port ? 1 : 0;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &host_port, sizeof host_port) < 0)
      return Sys::fail(d::err(errno));
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &host_addr, sizeof host_addr);
    set_reuse_mask(fd, next);
  } else {
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &host_addr, sizeof host_addr) < 0)
      return Sys::fail(d::err(errno));
    set_reuse_mask(fd, next);
  }
  return Sys::ok();
}

Sys socket_option(int fd, const uint64_t* a, bool get) {
  int level = a[1], opt = a[2];
  int domain;
  socklen_t domain_len = sizeof domain;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &domain_len) < 0) {
    if (errno == EBADF) return Sys::fail(d::EBADF_);
    // Non-socket descriptors (e.g. eventfd for PF_SYSTEM): advisory options.
    if (get && a[3] && a[4]) {
      if (!vm::range_in_guest(a[4], sizeof(uint32_t))) return Sys::fail(d::EFAULT_);
      uint32_t n = std::min(*gp<uint32_t>(a[4]), 4096u);
      if (n && !vm::range_in_guest(a[3], n)) return Sys::fail(d::EFAULT_);
      if (n) memset(gp<void>(a[3]), 0, n);
    }
    return Sys::ok();
  }
  // Local (AF_UNIX) peer PID: Darwin SOL_LOCAL (0), LOCAL_PEERPID (2) returns the peer's
  // guest PID translated from Linux SO_PEERCRED.
  if (domain == AF_UNIX && get && level == 0 && opt == 2) {
    if (!a[3] || !a[4]) return Sys::fail(d::EFAULT_);
    uint32_t cap = 0;
    if (!copy_in(&cap, a[4], sizeof cap)) return Sys::fail(d::EFAULT_);
    if (cap < sizeof(int32_t)) return Sys::fail(d::EINVAL_);
    ucred peer{};
    socklen_t peer_len = sizeof peer;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &peer_len) < 0) return Sys::fail(d::err(errno));
    int32_t gpid = peer.pid > 0 ? proc::guest_pid_of(peer.pid) : -1;
    if (gpid <= 0) return Sys::fail(d::ESRCH_);
    uint32_t out_len = sizeof gpid;
    if (!copy_out(a[3], &gpid, sizeof gpid) || !copy_out(a[4], &out_len, sizeof out_len))
      return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  // A private loopback socket (lo_convert) has its socket-level options, time limits included.
  // SO_TYPE describes the socket itself, even for local socket pairs.  Programs
  // such as libuv use it to decide how those descriptors carry stdio.
  const bool type_query = get && level == 0xffff && opt == 0x1008 && domain == AF_UNIX;
  const bool route_type = type_query && net_route_fd(fd);
  // A local socket's buffer sizes are real: Firefox's IPC channel (ipc_channel_posix.cc
  // SetPipe) asks SO_SNDBUF of its socket pair and aborts on an answer of 0.
  if (get && domain == AF_UNIX && level == 0xffff && (opt == 0x1001 || opt == 0x1002)) {
    int value = 0;
    socklen_t size = sizeof value;
    if (getsockopt(fd, SOL_SOCKET, opt == 0x1001 ? SO_SNDBUF : SO_RCVBUF, &value, &size) < 0)
      return Sys::fail(d::err(errno));
    return option_result(a, value);
  }
  // Local sockets also have real send/receive deadlines and readable data.
  // Use the same Darwin timeval and SO_NREAD conversions as Internet sockets.
  const bool local_io = domain == AF_UNIX && level == 0xffff &&
                        (opt == 0x1005 || opt == 0x1006 || (get && opt == 0x1020));
  if (domain != AF_INET && domain != AF_INET6 && !local_io &&
      !(domain == AF_UNIX && level == 0xffff && lo_bound_port(fd) >= 0) && !type_query) {
    // Local socket pairs and inert control sockets have advisory options.
    if (get && a[3] && a[4]) {
      if (!vm::range_in_guest(a[4], sizeof(uint32_t))) return Sys::fail(d::EFAULT_);
      uint32_t n = std::min(*gp<uint32_t>(a[4]), 4096u);
      if (n && !vm::range_in_guest(a[3], n)) return Sys::fail(d::EFAULT_);
      if (n) memset(gp<void>(a[3]), 0, n);
    }
    return Sys::ok();
  }
  const bool out_if = get && level == IPPROTO_IP && opt == kIpOutIf;
  const int darwin_level = level, darwin_opt = opt;
  bool nosigpipe = false;
  bool policy = false;       // advisory int Darwin options: set is accepted, get answers 0
  bool uuid_policy = false;  // NECP / delegation uuid_t (16-byte) options
  bool bytes_policy = false; // variable-length NECP attributes option
  bool is_timeval = false;
  bool known = true;
  if (out_if) {
  } else if (level == 0xffff) {
    // Darwin SOL_SOCKET option numbers (XNU bsd/sys/socket.h & bsd/sys/socket_private.h).
    constexpr int kSoAcceptConn = 0x0002;
    constexpr int kSoReuseAddr = 0x0004;
    constexpr int kSoKeepAlive = 0x0008;
    constexpr int kSoDontRoute = 0x0010;
    constexpr int kSoBroadcast = 0x0020;
    constexpr int kSoLinger = 0x0080;
    constexpr int kSoOobInline = 0x0100;
    constexpr int kSoReusePort = 0x0200;
    constexpr int kSoTimestamp = 0x0400;
    constexpr int kSoTimestampMonotonic = 0x0800;
    constexpr int kSoSndBuf = 0x1001;
    constexpr int kSoRcvBuf = 0x1002;
    constexpr int kSoSndLowat = 0x1003;
    constexpr int kSoRcvLowat = 0x1004;
    constexpr int kSoSndTimeo = 0x1005;
    constexpr int kSoRcvTimeo = 0x1006;
    constexpr int kSoError = 0x1007;
    constexpr int kSoType = 0x1008;
    constexpr int kSoNread = 0x1020;
    constexpr int kSoNoSigPipe = 0x1022;
    constexpr int kSoNoAddrErr = 0x1023;
    constexpr int kSoNwrite = 0x1024;
    constexpr int kSoLingerSec = 0x1080;
    constexpr int kSoRestrictions = 0x1081;
    constexpr int kSoRandomPort = 0x1082;
    constexpr int kSoNpExtensions = 0x1083;
    constexpr int kSoTrafficClass = 0x1086;
    constexpr int kSoRecvTrafficClass = 0x1087;
    constexpr int kSoOpportunistic = 0x1102;
    constexpr int kSoRecvAnyIf = 0x1104;
    constexpr int kSoTrafficMgtBackground = 0x1105;
    constexpr int kSoDelegated = 0x1107;
    constexpr int kSoDelegatedUuid = 0x1108;
    constexpr int kSoNecpAttributes = 0x1109;
    constexpr int kSoNecpClientUuid = 0x1111;
    constexpr int kSoExtBkIdle = 0x1114;
    constexpr int kSoNetServiceType = 0x1116;
    constexpr int kSoNetSvcMarkingLevel = 0x1119;
    constexpr int kSoMarkKnownTracker = 0x111c;
    constexpr int kSoTimestampContinuous = 0x111f;
    constexpr int kSoNecpListenUuid = 0x1120;
    constexpr int kSoWanOnly = 0x8000;
    constexpr int kSoNoWakeFromSleep = 0x10000;
    constexpr int kSoNoApnFallbk = 0x20000;
    constexpr int kSoTimestampContinuousIos26 = 0x40000;
    level = SOL_SOCKET;
    switch (opt) {
      case kSoAcceptConn: opt = SO_ACCEPTCONN; break;
      case kSoReuseAddr: return reuse_socket_option(fd, a, get, false);
      case kSoKeepAlive: opt = SO_KEEPALIVE; break;
      case kSoDontRoute: opt = SO_DONTROUTE; break;
      case kSoBroadcast: opt = SO_BROADCAST; break;
      case kSoLinger: case kSoLingerSec: return socket_linger(fd, a, get, opt == kSoLinger);
      case kSoOobInline: opt = SO_OOBINLINE; break;
      case kSoReusePort: return reuse_socket_option(fd, a, get, true);
      case kSoSndBuf: opt = SO_SNDBUF; break;
      case kSoRcvBuf: opt = SO_RCVBUF; break;
      case kSoSndLowat: opt = SO_SNDLOWAT; break;
      case kSoRcvLowat: opt = SO_RCVLOWAT; break;
      case kSoSndTimeo: opt = SO_SNDTIMEO; is_timeval = true; break;
      case kSoRcvTimeo: opt = SO_RCVTIMEO; is_timeval = true; break;
      case kSoError:
        if (get) return socket_error(fd, a);
        opt = SO_ERROR;
        break;
      case kSoType: opt = SO_TYPE; break;
      case kSoNread:
      case kSoNwrite:
        if (!get) return Sys::fail(d::ENOPROTOOPT_);
        return queued_bytes(fd, a, opt == kSoNread);
      case kSoNoSigPipe:
        if (!get) return Sys::ok();  // send uses MSG_NOSIGNAL
        nosigpipe = true;
        break;
      case kSoTimestamp:
      case kSoTimestampMonotonic:
      case kSoTimestampContinuous:
      case kSoTimestampContinuousIos26:
      case kSoNoAddrErr:
      case kSoRestrictions:
      case kSoRandomPort:
      case kSoTrafficClass:
      case kSoRecvTrafficClass:
      case kSoOpportunistic:
      case kSoRecvAnyIf:
      case kSoTrafficMgtBackground:
      case kSoDelegated:
      case kSoExtBkIdle:
      case kSoNetServiceType:
      case kSoNetSvcMarkingLevel:
      case kSoMarkKnownTracker:
      case kSoWanOnly:
      case kSoNoWakeFromSleep:
      case kSoNoApnFallbk:
        if (!get) return Sys::ok();
        policy = true;
        break;
      case kSoDelegatedUuid:
      case kSoNecpClientUuid:
      case kSoNecpListenUuid:
        uuid_policy = true;
        break;
      case kSoNpExtensions:
      case kSoNecpAttributes:
        bytes_policy = true;
        break;
      default: known = false; break;
    }
  } else if (level == IPPROTO_IP) {
    switch (opt) {
      case 2: {  // Darwin IP_HDRINCL
        if (!get) {
          int val = 0;
          if (a[4] >= 4 && copy_in(&val, a[3], 4)) icmp_set_hdrincl(fd, val != 0);
          return Sys::ok();
        }
        int val = icmp_get_hdrincl(fd) ? 1 : 0;
        return option_result(a, val);
      }
      case 3: opt = IP_TOS; break;
      case 4: opt = IP_TTL; break;
      case 24: opt = IP_RECVTTL; break;
      case 27: opt = IP_RECVTOS; break;
      case 9:    // Darwin IP_MULTICAST_IF -> Linux IP_MULTICAST_IF (32)
      case 66: { // Darwin IP_MULTICAST_IFINDEX -> Linux IP_MULTICAST_IF (32)
        if (get) { policy = true; break; }
        if (!a[3] || a[4] < 4) return Sys::fail(d::EINVAL_);
        if (!vm::range_in_guest(a[3], std::min<uint64_t>(a[4], 12))) return Sys::fail(d::EFAULT_);
        ip_mreqn mr{};
        if (opt == 66) {
          uint32_t gif = 0;
          memcpy(&gif, gp<uint8_t>(a[3]), 4);
          mr.imr_ifindex = static_cast<int>(guest_ifindex_to_host(gif));
        } else if (a[4] >= 12) {
          memcpy(&mr, gp<uint8_t>(a[3]), 12);
          mr.imr_ifindex = static_cast<int>(guest_ifindex_to_host(static_cast<uint32_t>(mr.imr_ifindex)));
        } else {
          memcpy(&mr.imr_address, gp<uint8_t>(a[3]), 4);
        }
        return host(setsockopt(fd, IPPROTO_IP, 32 /*IP_MULTICAST_IF*/, &mr, sizeof mr));
      }
      case 10:
      case 11: {  // Darwin IP_MULTICAST_TTL (10) / IP_MULTICAST_LOOP (11)
        if (!get) {
          if (!a[3] || (a[4] != 1 && a[4] < 4)) return Sys::fail(d::EINVAL_);
          if (!vm::range_in_guest(a[3], a[4])) return Sys::fail(d::EFAULT_);
          int val = (a[4] == 1) ? static_cast<int>(*gp<uint8_t>(a[3])) : *gp<int>(a[3]);
          return host(setsockopt(fd, IPPROTO_IP, (opt == 10) ? 33 : 34, &val, sizeof val));
        }
        opt = (opt == 10) ? 33 : 34;
        break;
      }
      case 12:
      case 13: {  // Darwin IP_ADD_MEMBERSHIP (12) / IP_DROP_MEMBERSHIP (13)
        if (get) return Sys::fail(d::ENOPROTOOPT_);
        if (!a[3] || a[4] < 8) return Sys::fail(d::EINVAL_);
        if (!vm::range_in_guest(a[3], 8)) return Sys::fail(d::EFAULT_);
        ip_mreqn mr{};
        memcpy(&mr.imr_multiaddr, gp<uint8_t>(a[3]), 4);
        memcpy(&mr.imr_address, gp<uint8_t>(a[3]) + 4, 4);
        return host(setsockopt(fd, IPPROTO_IP, (opt == 12) ? 35 : 36, &mr, sizeof mr));
      }
      case 7:   // Darwin IP_RECVDSTADDR (XNU bsd/netinet/in.h) -> Linux IP_PKTINFO (8)
      case 20:  // Darwin IP_RECVIF (XNU bsd/netinet/in.h) -> Linux IP_PKTINFO (8)
      case kDarwinIpPktInfo: {
        uint8_t bit = (opt == 7) ? kRecvIpDstAddr : (opt == 20 ? kRecvIpIf : kRecvIpPktInfo);
        return recv_cmsg_option(fd, a, get, IPPROTO_IP, kLinuxIpPktInfo, bit,
                                kRecvIpPktInfo | kRecvIpDstAddr | kRecvIpIf);
      }
      case 23:  // Darwin IP_STRIPHDR
      case 25:  // Darwin IP_BOUND_IF (one interface)
      case 28:  // Darwin IP_DONTFRAG
      case 69:  // Darwin IP_NO_IFT_CELLULAR
        if (!get) return Sys::ok();
        policy = true;
        break;
      case 80:  // Darwin MCAST_JOIN_GROUP
      case 81:  // Darwin MCAST_LEAVE_GROUP
        return mcast_group_option(fd, get, opt == 80, a[3], a[4]);
      default: known = false; break;
    }
  } else if (level == IPPROTO_TCP) {
    switch (opt) {
      case 1: opt = TCP_NODELAY; break;
      case 2: opt = TCP_MAXSEG; break;
      case 0x10: opt = TCP_KEEPIDLE; break;  // TCP_KEEPALIVE: idle seconds before probes
      case 0x101: opt = TCP_KEEPINTVL; break;
      case 0x102: opt = TCP_KEEPCNT; break;
      case 0x106: case 0x200: case 0x201: {
        int type;
        socklen_t size = sizeof type;
        if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size)) return Sys::fail(d::err(errno));
        if (type != SOCK_STREAM) return Sys::fail(d::EINVAL_);
        if (opt != 0x201) {
          if (!get) return Sys::fail(d::ENOPROTOOPT_);
          return tcp_info_option(fd, a, opt == 0x106);
        }
        // TCP_NOTSENT_LOWAT is in bytes on both hosts. Darwin rejects a negative threshold.
        int value;
        if (!get) {
          if (a[4] < sizeof value) return Sys::fail(d::EINVAL_);
          if (!copy_in(&value, a[3], sizeof value)) return Sys::fail(d::EFAULT_);
          if (value < 0) return Sys::fail(d::EINVAL_);
          return host(setsockopt(fd, level, TCP_NOTSENT_LOWAT, &value, sizeof value));
        }
        size = sizeof value;
        if (getsockopt(fd, level, TCP_NOTSENT_LOWAT, &value, &size)) return Sys::fail(d::err(errno));
        return option_result(a, value);
      }
      // TCP_NOPUSH, TCP_NOOPT, TCP_CONNECTIONTIMEOUT, TCP_RXT_CONNDROPTIME, TCP_KEEPALIVE_OFFLOAD,
      // TCP_RXT_FINDROP, TCP_SENDMOREACKS, TCP_ENABLE_ECN, TCP_FASTOPEN, TCP_NOTSENT_LOWAT extras
      case 4: case 8: case 0x20: case 0x80: case 0x81: case 0x100:
      case 0x103: case 0x104: case 0x105: case 0x108: case 0x202: case 0x203:
        if (!get) return Sys::ok();
        policy = true;
        break;
      default: known = false; break;
    }
  } else if (level == IPPROTO_IPV6) {
    switch (opt) {
      case 4: opt = IPV6_UNICAST_HOPS; break;
      case 9:    // Darwin IPV6_MULTICAST_IF -> Linux IPV6_MULTICAST_IF (17)
      case 76: { // Darwin IPV6_UNICAST_IF -> Linux IPV6_UNICAST_IF (76)
        if (get) { policy = true; break; }
        if (!a[3] || a[4] < 4) return Sys::fail(d::EINVAL_);
        if (!vm::range_in_guest(a[3], 4)) return Sys::fail(d::EFAULT_);
        uint32_t gif = 0;
        memcpy(&gif, gp<uint8_t>(a[3]), 4);
        if (opt == 76) gif = ntohl(gif);
        uint32_t hif = guest_ifindex_to_host(gif);
        if (opt == 76) {
          uint32_t be = htonl(hif);
          return host(setsockopt(fd, IPPROTO_IPV6, 76, &be, sizeof be));
        }
        int if_host = static_cast<int>(hif);
        return host(setsockopt(fd, IPPROTO_IPV6, 17, &if_host, sizeof if_host));
      }
      case 10:
      case 11: {  // Darwin IPV6_MULTICAST_HOPS (10) / IPV6_MULTICAST_LOOP (11)
        if (!get) {
          if (!a[3] || (a[4] != 1 && a[4] < 4)) return Sys::fail(d::EINVAL_);
          if (!vm::range_in_guest(a[3], a[4])) return Sys::fail(d::EFAULT_);
          int val = (a[4] == 1) ? static_cast<int>(*gp<uint8_t>(a[3])) : *gp<int>(a[3]);
          return host(setsockopt(fd, IPPROTO_IPV6, (opt == 10) ? 18 : 19, &val, sizeof val));
        }
        opt = (opt == 10) ? 18 : 19;
        break;
      }
      case 12:
      case 13: {  // Darwin IPV6_JOIN_GROUP (12) / IPV6_LEAVE_GROUP (13)
        if (get) return Sys::fail(d::ENOPROTOOPT_);
        if (!a[3] || a[4] < 20) return Sys::fail(d::EINVAL_);
        if (!vm::range_in_guest(a[3], 20)) return Sys::fail(d::EFAULT_);
        ipv6_mreq mr6{};
        memcpy(&mr6.ipv6mr_multiaddr, gp<uint8_t>(a[3]), 16);
        if (is_ipv6_link_scoped(mr6.ipv6mr_multiaddr.s6_addr)) {
          mr6.ipv6mr_multiaddr.s6_addr[2] = 0;
          mr6.ipv6mr_multiaddr.s6_addr[3] = 0;
        }
        uint32_t gif = 0;
        memcpy(&gif, gp<uint8_t>(a[3]) + 16, 4);
        mr6.ipv6mr_interface = static_cast<int>(guest_ifindex_to_host(gif));
        return host(setsockopt(fd, IPPROTO_IPV6, (opt == 12) ? 20 : 21, &mr6, sizeof mr6));
      }
      case kDarwinIpv62292HopLimit:  // Darwin IPV6_2292HOPLIMIT (20, XNU bsd/netinet6/in6.h)
      case kDarwinIpv6RecvHopLimit:  // Darwin IPV6_RECVHOPLIMIT (37, XNU bsd/netinet6/in6.h)
        return recv_cmsg_option(fd, a, get, IPPROTO_IPV6, kLinuxIpv6RecvHopLimit,
                                opt == kDarwinIpv62292HopLimit ? kRecvIpv62292Hop : kRecvIpv6HopLimit,
                                kRecvIpv6HopLimit | kRecvIpv62292Hop);
      case 27: opt = IPV6_V6ONLY; break;
      case 35: opt = kLinuxIpv6RecvTclass; break;  // Darwin IPV6_RECVTCLASS (35, XNU bsd/netinet6/in6.h)
      case kDarwinIpv6Tclass: opt = IPV6_TCLASS; break;
      case kDarwinIpv6HopLimit: opt = kLinuxIpv6HopLimit; break;
      case 42:  // Darwin IPV6_USE_MIN_MTU (XNU bsd/netinet6/in6.h)
      case 62:  // Darwin IPV6_DONTFRAG
      case 63:  // Darwin IPV6_PREFER_TEMPADDR
      case 125: // Darwin IPV6_BOUND_IF
        if (!get) return Sys::ok();
        policy = true;
        break;
      case kDarwinIpv62292PktInfo:
      case kDarwinIpv6RecvPktInfo:
        return recv_cmsg_option(fd, a, get, IPPROTO_IPV6, kLinuxIpv6RecvPktInfo,
                                opt == kDarwinIpv62292PktInfo ? kRecvIpv62292Pkt : kRecvIpv6PktInfo,
                                kRecvIpv6PktInfo | kRecvIpv62292Pkt);
      case kDarwinIpv6PktInfo: {
        if (!get && a[3] && a[4] >= 20) {
          uint8_t pkt6[20];
          if (!copy_in(pkt6, a[3], 20)) return Sys::fail(d::EFAULT_);
          if (is_ipv6_link_scoped(pkt6)) {
            pkt6[2] = 0;
            pkt6[3] = 0;
          }
          uint32_t ifidx = 0;
          memcpy(&ifidx, pkt6 + 16, 4);
          ifidx = guest_ifindex_to_host(ifidx);
          memcpy(pkt6 + 16, &ifidx, 4);
          return host(setsockopt(fd, IPPROTO_IPV6, kLinuxIpv6PktInfo, pkt6, sizeof pkt6));
        }
        if (get && a[3] && a[4]) {
          socklen_t ulen = 0;
          if (!copy_in(&ulen, a[4], sizeof ulen)) return Sys::fail(d::EFAULT_);
          if (ulen >= 20) {
            uint8_t pkt6[20] = {};
            socklen_t plen = sizeof pkt6;
            if (getsockopt(fd, IPPROTO_IPV6, kLinuxIpv6PktInfo, pkt6, &plen) < 0)
              return Sys::fail(d::err(errno));
            if (plen >= 20) {
              uint32_t ifidx = 0;
              memcpy(&ifidx, pkt6 + 16, 4);
              if (ifidx != 0) {
                ifidx = host_ifindex_to_guest(ifidx);
                memcpy(pkt6 + 16, &ifidx, 4);
              }
            }
            socklen_t out_n = std::min<socklen_t>(ulen, plen);
            if (out_n && !copy_out(a[3], pkt6, out_n)) return Sys::fail(d::EFAULT_);
            if (!copy_out(a[4], &out_n, sizeof out_n)) return Sys::fail(d::EFAULT_);
            return Sys::ok();
          }
        }
        return recv_cmsg_option(fd, a, get, IPPROTO_IPV6, kLinuxIpv6RecvPktInfo,
                                kRecvIpv6PktInfo, kRecvIpv6PktInfo | kRecvIpv62292Pkt);
      }
      case 80:  // Darwin MCAST_JOIN_GROUP
      case 81:  // Darwin MCAST_LEAVE_GROUP
        return mcast_group_option(fd, get, opt == 80, a[3], a[4]);
      default: known = false; break;
    }
  } else {
    known = false;
  }
  if (!known) {
    // Unknown here: refused (logged), so the caller sees it is not supported and can take
    // another path. An option that only tunes the connection is listed above as advisory;
    // one whose effect a caller relies on (a multicast membership) needs a real mapping.
    ILOG(kMissing, "%ssockopt fd %d level %#x option %#x: refused", get ? "get" : "set", fd, darwin_level,
         darwin_opt);
    return Sys::fail(d::ENOPROTOOPT_);
  }
  if (uuid_policy) {
    constexpr socklen_t kUuidSize = 16;
    if (!get) {
      if (a[4] != kUuidSize) return Sys::fail(d::EINVAL_);
      if (!vm::range_in_guest(a[3], kUuidSize)) return Sys::fail(d::EFAULT_);
      return Sys::ok();
    }
    if (!vm::range_in_guest(a[4], sizeof(socklen_t))) return Sys::fail(d::EFAULT_);
    auto* len = gp<socklen_t>(a[4]);
    if (*len < kUuidSize) return Sys::fail(d::EINVAL_);
    if (!vm::range_in_guest(a[3], kUuidSize)) return Sys::fail(d::EFAULT_);
    memset(gp<void>(a[3]), 0, kUuidSize);
    *len = kUuidSize;
    return Sys::ok();
  }
  if (bytes_policy) {
    if (!get) {
      if (a[4] && !vm::range_in_guest(a[3], a[4])) return Sys::fail(d::EFAULT_);
      return Sys::ok();
    }
    if (!vm::range_in_guest(a[4], sizeof(socklen_t))) return Sys::fail(d::EFAULT_);
    *gp<socklen_t>(a[4]) = 0;
    return Sys::ok();
  }
  // Darwin arm64 struct timeval has 32-bit tv_usec + 4-byte padding; Linux uses 64-bit tv_usec.
  struct DarwinTimeval { int64_t sec; int32_t usec; int32_t pad; };
  static_assert(sizeof(DarwinTimeval) == 16);
  if (is_timeval) {
    if (!get) {
      if (a[4] != sizeof(DarwinTimeval)) return Sys::fail(d::EINVAL_);
      if (!vm::range_in_guest(a[3], sizeof(DarwinTimeval))) return Sys::fail(d::EFAULT_);
      DarwinTimeval dtv;
      memcpy(&dtv, gp<void>(a[3]), sizeof dtv);
      timeval ltv{dtv.sec, dtv.usec};
      return host(setsockopt(fd, level, opt, &ltv, sizeof ltv));
    }
    if (!vm::range_in_guest(a[4], sizeof(socklen_t))) return Sys::fail(d::EFAULT_);
    auto* len = gp<socklen_t>(a[4]);
    if (*len < sizeof(DarwinTimeval)) return Sys::fail(d::EINVAL_);
    if (!vm::range_in_guest(a[3], sizeof(DarwinTimeval))) return Sys::fail(d::EFAULT_);
    timeval ltv{};
    socklen_t llen = sizeof ltv;
    if (getsockopt(fd, level, opt, &ltv, &llen) < 0) return Sys::fail(d::err(errno));
    DarwinTimeval dtv{ltv.tv_sec, static_cast<int32_t>(ltv.tv_usec), 0};
    memcpy(gp<void>(a[3]), &dtv, sizeof dtv);
    *len = sizeof dtv;
    return Sys::ok();
  }
  if (!get) {
    if (a[4] && !vm::range_in_guest(a[3], a[4])) return Sys::fail(d::EFAULT_);
    return host(setsockopt(fd, level, opt, gp<void>(a[3]), a[4]));
  }
  if (!vm::range_in_guest(a[4], sizeof(socklen_t))) return Sys::fail(d::EFAULT_);
  auto* len = gp<socklen_t>(a[4]);
  if (route_type) {
    if (!vm::range_in_guest(a[3], sizeof(int))) return Sys::fail(d::EFAULT_);
    if (*len < sizeof(int)) return Sys::fail(d::EINVAL_);
    int type = SOCK_RAW;
    memcpy(gp<void>(a[3]), &type, sizeof type);
    *len = sizeof type;
    return Sys::ok();
  }
  if (out_if || nosigpipe || policy) {
    if (!vm::range_in_guest(a[3], sizeof(int))) return Sys::fail(d::EFAULT_);
    if (*len < sizeof(int)) return Sys::fail(d::EINVAL_);
    int value = 0;
    *len = sizeof value;
    if (nosigpipe) {
      value = 1;
    } else if (policy) {
      value = 0;
    } else {
      // Network.framework associates a connected socket with its NECP path.
      sockaddr_storage peer{};
      socklen_t size = sizeof peer;
      if (!getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &size)) value = kInterfaceIndex;
      else if (errno != ENOTCONN) return Sys::fail(d::err(errno));
    }
    *gp<int>(a[3]) = value;
    return Sys::ok();
  }
  if (*len && !vm::range_in_guest(a[3], *len)) return Sys::fail(d::EFAULT_);
  return host(getsockopt(fd, level, opt, gp<void>(a[3]), len));
}

// The process's NECP descriptors. Like XNU's necp_fd_data (bsd/net/necp_client.c),
// each open description owns its clients and flows. Its eventfd stays readable
// as long as any client has an unread result.
struct NecpClient {
  uint8_t id[16];
  bool read;
};
struct NecpFlow {
  uint8_t id[16], client[16];
};
// A duplicate can survive fork. Share the results and the eventfd counter's
// state across that fork, but keep descriptor numbers and flags process-local.
// An anonymous shared mapping is reclaimed with the last process mapping it.
// Only the pages actually used by these bounded tables are touched.
struct NecpState {
  shm::Lock lock;
  std::atomic<size_t> nclients{0};  // also sampled to decide whether to watch
  size_t nflows = 0;
  bool signalled = false;
  bool up = false;
  uint32_t source = 0;    // the IPv4 source address the clients last heard of
  uint32_t dns_hash = 0;  // active host IPv4 DNS server list digest
  NecpClient client[4096];
  NecpFlow flow[16384];
  std::span<NecpClient> clients() { return {client, nclients.load()}; }
  std::span<NecpFlow> flows() { return {flow, nflows}; }

  NecpClient* find(const uint8_t* id) {
    for (const auto& f : flows())
      if (!memcmp(f.id, id, 16)) { id = f.client; break; }
    for (auto& c : clients())
      if (!memcmp(c.id, id, 16)) return &c;
    return nullptr;
  }

  void sync(int fd) {
    auto all = clients();
    bool unread = std::any_of(all.begin(), all.end(), [](const auto& c) { return !c.read; });
    if (unread == signalled) return;
    uint64_t count = 1;
    ssize_t n;
    do {
      n = unread ? write(fd, &count, sizeof count) : read(fd, &count, sizeof count);
    } while (n < 0 && errno == EINTR);
    if (n == sizeof count || (n < 0 && errno == EAGAIN)) signalled = unread;
  }
};
struct NecpDescriptor {
  struct Fd {
    int number;
    bool clofork;
    bool fileport = false;
    bool operator==(int fd) const { return number == fd; }
  };
  struct Unmap {
    void operator()(NecpState* state) const { munmap(state, sizeof *state); }
  };
  std::vector<Fd> fds;
  std::unique_ptr<NecpState, Unmap> state;
};
std::mutex g_necp_lock;
std::vector<NecpDescriptor> g_necp;
std::atomic<bool> g_has_necp{false};
int g_route_source = -1;

NecpDescriptor* necp_descriptor(int fd) {
  for (auto& desc : g_necp)
    if (std::find(desc.fds.begin(), desc.fds.end(), fd) != desc.fds.end()) return &desc;
  return nullptr;
}

// NetworkLink holds an exclusive POSIX lock on network-dns.lock while its
// ConnectivityManager callbacks are registered. If the Android panel exits
// while the guest outlives it, the OS immediately releases the lock so stale
// network-dns snapshots never override a later network or Private DNS change.
bool dns_publisher_alive() {
  char lock_path[path::kMax + 32];
  snprintf(lock_path, sizeof lock_path, "%s/../network-dns.lock", path::root());
  int fd = open(lock_path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  struct flock fl{};
  fl.l_type = F_RDLCK;
  fl.l_whence = SEEK_SET;
  fl.l_start = 0;
  fl.l_len = 0;
  bool alive = fcntl(fd, F_GETLK, &fl) == 0 && fl.l_type == F_WRLCK;
  close(fd);
  return alive;
}

// Verify that the published network-v4 snapshot matches the active IPv4 source
// so a network handover before NetworkLink runs cannot expose the previous
// network's plaintext DNS resolvers. When network-v4 is empty (IPv6-only
// cellular with a stacked 464XLAT CLAT link), accept only the RFC 7335 CLAT
// source prefix 192.0.0.0/29.
bool network_v4_matches_source() {
  uint32_t src = net_ipv4_source();
  if (src == 0) return false;
  char v4_path[path::kMax + 32];
  snprintf(v4_path, sizeof v4_path, "%s/../network-v4", path::root());
  FILE* f = fopen(v4_path, "rb");
  if (!f) return false;
  uint32_t rec[4];
  bool saw_any = false;
  bool matched = false;
  while (fread(rec, sizeof rec, 1, f) == 1) {
    saw_any = true;
    if (rec[0] == src) {
      matched = true;
      break;
    }
  }
  fclose(f);
  if (matched) return true;
  return !saw_any && (ntohl(src) & 0xFFFFFFF8u) == 0xC0000000u;
}

// NetworkLink atomically renames network-v4 into place, including when
// Android loses its default network. Watch the containing directory, not
// the replaced inode. The kevent timer thread also samples the route in
// case the panel is absent or has stopped publishing.
size_t read_host_dns4_list(uint32_t out[4]) {
  if (!dns_publisher_alive() || !network_v4_matches_source()) return 0;
  size_t n = 0;
  char dns_path[path::kMax + 32];
  snprintf(dns_path, sizeof dns_path, "%s/../network-dns", path::root());
  FILE* f = fopen(dns_path, "r");
  if (!f) return 0;
  char line[128];
  while (n < 4 && fgets(line, sizeof line, f)) {
    char ip[96];
    if (sscanf(line, " %95s", ip) != 1) continue;
    in_addr v4{};
    if (inet_pton(AF_INET, ip, &v4) != 1) continue;
    uint32_t h = ntohl(v4.s_addr);
    if (h == 0 || (h >> 24) == 127) continue;
    bool dup = false;
    for (size_t i = 0; i < n; ++i)
      if (out[i] == v4.s_addr) { dup = true; break; }
    if (!dup) out[n++] = v4.s_addr;
  }
  fclose(f);
  return n;
}

uint32_t host_dns4_hash() {
  uint32_t addrs[4] = {};
  size_t n = read_host_dns4_list(addrs);
  uint32_t h = 2166136261u ^ static_cast<uint32_t>(n);
  for (size_t i = 0; i < n; ++i) {
    h ^= addrs[i];
    h *= 16777619u;
  }
  return h;
}

void start_route_watch() {
  if (g_route_source >= 0) return;
  std::string home = std::string(path::root()) + "/..";
  int fd = -1;
  if (access((home + "/network-v4").c_str(), F_OK) == 0 ||
      access((home + "/network-dns").c_str(), F_OK) == 0) {
    fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    if (fd >= 0 && inotify_add_watch(fd, home.c_str(), IN_MOVED_TO | IN_DELETE) < 0) {
      close(fd);
      fd = -1;
    }
  }
  if (kevent::watch_network(fd)) g_route_source = fd;
  else {
    if (fd >= 0) close(fd);
    ILOG(kMissing, "necp: cannot watch network changes");
  }
}

bool have_clients() {
  return std::any_of(g_necp.begin(), g_necp.end(), [](const auto& d) { return d.state->nclients != 0; });
}

void stop_unused_route_watch() {
  if (have_clients() || g_route_source < 0) return;
  close(g_route_source);
  g_route_source = -1;
}

// A route lookup that fails once (Android moving the default network between Wi-Fi and
// mobile data, a netd rule update) would mark every NECP path unsatisfied, and Safari shows
// "not connected to the Internet" for a page it was loading. A route seen in the last 15
// seconds still counts; past that the network is down.
constexpr uint64_t kRouteGraceTicks = 15ull * commpage::kFrequency;
uint64_t g_route_last_up = 0;      // guarded by g_necp_lock
uint32_t g_route_last_source = 0;  // guarded by g_necp_lock
bool g_route_seen_up = false;      // guarded by g_necp_lock

void refresh_route() {
  uint32_t source = net_ipv4_source();
  const uint64_t now = commpage::absolute_time();
  bool up = source != 0;
  if (up) {
    g_route_seen_up = true;
    g_route_last_up = now;
    g_route_last_source = source;
  } else if (g_route_seen_up) {
    const bool recent = now >= g_route_last_up && now - g_route_last_up < kRouteGraceTicks;
    ILOG(kMissing, "necp: no IPv4 route%s", recent ? ", seen recently: still up" : "");
    if (recent) {
      up = true;
      source = g_route_last_source;
    } else {
      g_route_seen_up = false;
      g_route_last_source = 0;
    }
  }
  // A VPN can take the default path or update active DNS servers without going down.
  // Compute the DNS digest once outside descriptor locks so clients re-evaluate immediately.
  const uint32_t dns_hash = up ? host_dns4_hash() : 0;
  for (auto& desc : g_necp) {
    auto& state = *desc.state;
    shm::Hold hold(state.lock);
    if (up == state.up && source == state.source && dns_hash == state.dns_hash) continue;
    state.up = up;
    state.source = source;
    state.dns_hash = dns_hash;
    for (auto& c : state.clients()) c.read = false;
    state.sync(desc.fds.front().number);
  }
}

Sys necp_open() {
  int fd = -1;
  bool was_open = false;
  {
    std::lock_guard<std::mutex> lock(g_necp_lock);
    fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (fd < 0) return host(fd);
    void* p = mmap(nullptr, sizeof(NecpState), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
      int error = errno;
      close(fd);
      return Sys::fail(d::err(error));
    }
    auto& desc = g_necp.emplace_back();
    desc.state.reset(new (p) NecpState);
    desc.fds.push_back({fd, true});
    was_open = g_has_necp.exchange(true, std::memory_order_acq_rel);
  }
  if (!was_open) kevent::wake_timers();
  return Sys::ok(static_cast<uint64_t>(fd));
}

// A client's result in XNU's order (necp_update_client_result): its flags, its id, the
// policy result, then, with a route, the interface it routes through, the effective MTU and
// that interface again, as its generation and index. TLVs have a one-byte type and a 32-bit length.
size_t necp_result(const uint8_t* id, bool up, uint8_t* out) {
  size_t n = 0;
  auto put = [&](uint8_t type, const void* value, uint32_t length) {
    out[n] = type;
    memcpy(out + n + 1, &length, 4);
    memcpy(out + n + 5, value, length);
    n += 5 + length;
  };
  auto put32 = [&](uint8_t type, uint32_t value) { put(type, &value, 4); };
  put32(7, up ? 0x100024u : 0u);  // FLAGS: HAS_IPV4 | SATISFIED | IS_GLOBAL_INTERNET
  put(1, id, 16);             // CLIENT_ID
  put32(2, 1);                // POLICY_RESULT: pass
  if (up) {
    put32(5, kInterfaceIndex);  // INTERFACE_INDEX
    put32(10, 1500);            // EFFECTIVE_MTU
    const uint32_t iface[2] = {1, kInterfaceIndex};  // INTERFACE: generation, index
    put(8, iface, sizeof iface);
  }
  return n;
}
constexpr size_t kNecpResultMax = 3 * 5 + 16 + 4 + 4 + 3 * 5 + 4 + 4 + 8;

Sys necp_action(const uint64_t* a) {
  const int fd = static_cast<int>(a[0]);
  std::lock_guard<std::mutex> lock(g_necp_lock);
  auto* owner = necp_descriptor(fd);
  if (!owner) return Sys::fail(fcntl(fd, F_GETFD) < 0 ? d::EBADF_ : d::err(ENODEV));
  auto* id = gp<uint8_t>(a[2]);
  auto* buf = gp<uint8_t>(a[4]);
  size_t size = a[5];
  if (a[3] && !vm::range_in_guest(a[2], a[3])) return Sys::fail(d::EFAULT_);
  if (size && !vm::range_in_guest(a[4], size)) return Sys::fail(d::EFAULT_);
  if (a[1] == 9) {  // COPY_INTERFACE
    // struct necp_interface_details (XNU bsd/net/necp.h): the name is IFXNAMSIZ (24) bytes.
    // type is the functional type (IFRTYPE_FUNCTIONAL_*: 1 loopback, 3 Wi-Fi).
    struct Interface {
      char name[24];
      uint32_t index, generation, type, delegate, flags, mtu;
    };
    static_assert(sizeof(Interface) == 48);
    if (a[3] != 4 || size < sizeof(Interface)) return Sys::fail(d::EINVAL_);
    uint32_t req_index = 0;
    memcpy(&req_index, id, sizeof req_index);
    Interface iface{};
    if (req_index == kInterfaceIndex) iface = {"en0", kInterfaceIndex, 1, 3, 0, 0x1400, 1500};
    else if (req_index == 1) iface = {"lo0", 1, 1, 1, 0, 0, 16384};
    else return Sys::fail(d::ENOENT_);
    memset(buf, 0, size);
    memcpy(buf, &iface, sizeof iface);
    return Sys::ok();
  }
  const uint64_t action = a[1];
  const bool copy = action == 4 || action == 16 || action == 26;
  static constexpr uint8_t wildcard[16]{};
  // A copy without an id is the wildcard; one with an id of another length is ERANGE.
  if (copy && a[2] && a[3] != 16) return Sys::fail(d::ERANGE_);
  if (!copy && a[3] != 16) return Sys::fail(d::EINVAL_);
  const uint8_t* want = a[2] ? id : wildcard;

  auto& state = *owner->state;
  if (action == 1) {
    if (!size) return Sys::fail(d::EINVAL_);
    start_route_watch();  // subscribe before sampling
    refresh_route();
  } else if (copy && (action == 4 || g_route_source < 0)) {
    refresh_route();
  }
  shm::Hold hold(state.lock);
  auto clients = state.clients();
  auto flows = state.flows();
  Sys result = Sys::ok();
  switch (action) {
    case 1: {  // ADD
      if (clients.size() == std::size(state.client)) return Sys::fail(d::ENOMEM_);
      NecpClient c{};
      if (!fill_random(c.id, 16)) return Sys::fail(d::EIO_);
      c.id[9] &= ~1;
      memcpy(id, c.id, 16);
      state.client[clients.size()] = c;
      state.nclients = clients.size() + 1;
      break;
    }
    case 2:  // REMOVE
      state.nflows = std::remove_if(flows.begin(), flows.end(),
          [&](const auto& f) { return !memcmp(f.client, id, 16); }) - flows.begin();
      state.nclients = std::remove_if(clients.begin(), clients.end(),
          [&](const auto& c) { return !memcmp(c.id, id, 16); }) - clients.begin();
      stop_unused_route_watch();
      break;
    case 18:  // REMOVE_FLOW
      state.nflows = std::remove_if(flows.begin(), flows.end(),
          [&](const auto& f) { return !memcmp(f.id, id, 16); }) - flows.begin();
      break;
    case 4: case 16: case 26: {  // COPY_RESULT, COPY_UPDATED_RESULT(_FINAL)
      if (!size || !a[4]) return Sys::fail(d::EINVAL_);
      NecpClient* c = nullptr;
      if (!memcmp(want, wildcard, 16)) {
        for (auto& x : clients)
          if (!x.read) { c = &x; break; }
      } else {
        c = state.find(want);
      }
      if (!c) return Sys::fail(d::ENOENT_);
      if (action != 4 && c->read) return Sys::ok();  // nothing new
      uint8_t out[kNecpResultMax];
      size_t n = necp_result(c->id, state.up, out);
      if (size < n) {
        if (action == 26) c->read = true;
        state.sync(fd);
        return Sys::fail(d::EINVAL_);
      }
      memcpy(buf, out, n);
      c->read = true;
      result = Sys::ok(n);
      break;
    }
    case 17: {  // ADD_FLOW
      if (size < 36) return Sys::fail(d::EINVAL_);
      auto* client = state.find(id);
      if (!client) return Sys::fail(d::ENOENT_);
      if (flows.size() == std::size(state.flow)) return Sys::fail(d::ENOMEM_);
      if (!fill_random(buf + 16, 16)) return Sys::fail(d::EIO_);
      buf[25] |= 1;  // a flow's id
      NecpFlow f{};
      memcpy(f.id, buf + 16, 16);
      memcpy(f.client, client->id, 16);
      state.flow[state.nflows++] = f;
      break;
    }
    default: return Sys::fail(d::ENOTSUP_);
  }
  state.sync(fd);
  return result;
}
// Minimal RFC 1035 IPv4 A-record fallback for an unreachable Android resolver socket
// or a plain Linux host without that socket and without static glibc NSS.
void resolve4_linux_dns(const char* name, size_t name_len, uint8_t* out, size_t cap, size_t* len) {
  // A fully qualified name can have a final dot after its 253 characters.
  if (name_len && name[name_len - 1] == '.') --name_len;
  if (cap < 4 || name_len == 0 || name_len > 253) return;
  char host[256];
  memcpy(host, name, name_len);
  host[name_len] = 0;
  in_addr literal{};
  if (inet_pton(AF_INET, host, &literal) == 1) {
    memcpy(out, &literal, 4);
    *len = 4;
    return;
  }

  struct Nameserver {
    sockaddr_storage addr{};
    socklen_t len = 0;
    int family = AF_UNSPEC;
  };
  Nameserver servers[4];
  int nservers = 0;
  auto add_server = [&](const char* ip_in) {
    if (nservers >= 4) return;
    char ip[96];
    snprintf(ip, sizeof ip, "%s", ip_in);
    in_addr v4{};
    if (inet_pton(AF_INET, ip, &v4) == 1) {
      auto* sa = reinterpret_cast<sockaddr_in*>(&servers[nservers].addr);
      sa->sin_family = AF_INET;
      sa->sin_port = htons(53);
      sa->sin_addr = v4;
      servers[nservers].len = sizeof(sockaddr_in);
      servers[nservers].family = AF_INET;
      ++nservers;
      return;
    }
    uint32_t scope = 0;
    if (char* pct = strchr(ip, '%')) {
      *pct = 0;
      scope = dns_scope_id(pct + 1);
      if (!scope) return;
    }
    in6_addr v6{};
    if (inet_pton(AF_INET6, ip, &v6) == 1) {
      auto* sa6 = reinterpret_cast<sockaddr_in6*>(&servers[nservers].addr);
      sa6->sin6_family = AF_INET6;
      sa6->sin6_port = htons(53);
      sa6->sin6_addr = v6;
      sa6->sin6_scope_id = scope;
      servers[nservers].len = sizeof(sockaddr_in6);
      servers[nservers].family = AF_INET6;
      ++nservers;
    }
  };
  // An empty app-published list also carries policy (offline or Private DNS),
  // and a stale file left after panel exit must not override Private DNS either.
  // Only a standalone root without the app's file uses /etc/resolv.conf.
  char dns_path[path::kMax + 32];
  snprintf(dns_path, sizeof dns_path, "%s/../network-dns", path::root());
  if (access(dns_path, F_OK) == 0) {
    if (dns_publisher_alive()) {
      if (FILE* f = fopen(dns_path, "r")) {
        char line[128];
        while (nservers < 4 && fgets(line, sizeof line, f)) {
          char ip[96];
          if (sscanf(line, " %95s", ip) == 1) add_server(ip);
        }
        fclose(f);
      }
    }
  } else if (errno == ENOENT) {
    if (FILE* f = fopen("/etc/resolv.conf", "r")) {
      char line[256];
      while (nservers < 4 && fgets(line, sizeof line, f)) {
        char ip[96];
        if (sscanf(line, " nameserver %95s", ip) != 1) continue;
        add_server(ip);
      }
      fclose(f);
    }
  }
  if (nservers == 0) return;

  uint8_t pkt[512];
  uint16_t txid = 0;
  if (!fill_random(reinterpret_cast<uint8_t*>(&txid), sizeof txid)) return;
  memset(pkt, 0, 12);
  pkt[0] = static_cast<uint8_t>(txid >> 8);
  pkt[1] = static_cast<uint8_t>(txid & 0xff);
  pkt[2] = 0x01;  // RD = 1
  pkt[5] = 0x01;  // QDCOUNT = 1
  size_t qlen = 12;
  const char* p = host;
  while (*p) {
    const char* dot = strchr(p, '.');
    size_t l = dot ? static_cast<size_t>(dot - p) : strlen(p);
    if (l == 0) { if (!dot) break; p = dot + 1; continue; }
    if (l > 63 || qlen + 1 + l + 5 > sizeof pkt) return;
    pkt[qlen++] = static_cast<uint8_t>(l);
    memcpy(pkt + qlen, p, l);
    qlen += l;
    if (!dot) break;
    p = dot + 1;
  }
  pkt[qlen++] = 0;
  pkt[qlen++] = 0; pkt[qlen++] = 1;  // QTYPE = A
  pkt[qlen++] = 0; pkt[qlen++] = 1;  // QCLASS = IN

  auto skip_name = [](const uint8_t* buf, size_t blen, size_t off) -> size_t {
    for (int hops = 0; hops < 64 && off < blen; ++hops) {
      uint8_t b = buf[off];
      if (b == 0) return off + 1;
      if ((b & 0xc0) == 0xc0) return (off + 2 <= blen) ? off + 2 : blen + 1;
      off += 1 + b;
    }
    return blen + 1;
  };

  auto question_matches = [&](const uint8_t* resp, size_t rlen) -> bool {
    if (rlen < qlen) return false;
    // Compare QNAME labels case-insensitively and QTYPE/QCLASS exactly.
    size_t off = 12;
    while (off < qlen - 4) {
      uint8_t lbl = pkt[off];
      if (resp[off] != lbl) return false;
      ++off;
      if (lbl == 0) break;
      if (off + lbl > qlen - 4) return false;
      for (uint8_t k = 0; k < lbl; ++k) {
        if (tolower(static_cast<unsigned char>(resp[off + k])) !=
            tolower(static_cast<unsigned char>(pkt[off + k])))
          return false;
      }
      off += lbl;
    }
    return off == qlen - 4 && memcmp(resp + off, pkt + off, 4) == 0;
  };

  for (int s = 0; s < nservers && *len == 0; ++s) {
    int fd = socket(servers[s].family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) continue;
    timeval tv{3, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    uint8_t resp[512];
    ssize_t r = -1;
    if (connect(fd, reinterpret_cast<const sockaddr*>(&servers[s].addr), servers[s].len) == 0 &&
        send(fd, pkt, qlen, MSG_NOSIGNAL) == static_cast<ssize_t>(qlen)) {
      r = recv(fd, resp, sizeof resp, 0);
    }
    close(fd);
    if (r < 12) continue;
    size_t rlen = static_cast<size_t>(r);
    if (resp[0] != pkt[0] || resp[1] != pkt[1]) continue;
    if ((resp[2] & 0x80) == 0) continue;  // QR must be response (1)
    if ((resp[2] & 0x78) != 0) continue;  // OPCODE must be QUERY (0)
    if ((resp[2] & 0x02) != 0) continue;  // TC truncated
    if ((resp[3] & 0x0f) != 0) continue;  // RCODE != NOERROR
    uint16_t qd = static_cast<uint16_t>((resp[4] << 8) | resp[5]);
    uint16_t an = static_cast<uint16_t>((resp[6] << 8) | resp[7]);
    if (qd != 1 || !question_matches(resp, rlen)) continue;
    size_t off = qlen;
    for (uint16_t i = 0; i < an && off < rlen && *len + 4 <= cap; ++i) {
      off = skip_name(resp, rlen, off);
      if (off + 10 > rlen) break;
      uint16_t rtype = static_cast<uint16_t>((resp[off] << 8) | resp[off + 1]);
      uint16_t rclass = static_cast<uint16_t>((resp[off + 2] << 8) | resp[off + 3]);
      uint16_t rdlen = static_cast<uint16_t>((resp[off + 8] << 8) | resp[off + 9]);
      off += 10;
      if (off + rdlen > rlen) break;
      if (rtype == 1 && rclass == 1 && rdlen == 4) {
        memcpy(out + *len, resp + off, 4);
        *len += 4;
      }
      off += rdlen;
    }
  }
}
}  // namespace

bool net_loopback(const sockaddr_storage& addr) { return loopback(addr); }

bool net_route_fd(int fd) {
  if (!g_has_routes) return false;
  sockaddr_un local{}, peer{};
  socklen_t len = sizeof local, n = sizeof peer;
  return getsockname(fd, reinterpret_cast<sockaddr*>(&local), &len) == 0 &&
         local.sun_family == AF_UNIX && len > offsetof(sockaddr_un, sun_path) + 1 &&
         len <= sizeof local && !local.sun_path[0] &&
         getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &n) == 0 && n == len &&
         !memcmp(&local, &peer, len);
}

// write and writev are sends too. Keep the whole vector in one datagram and
// leave the descriptor's blocking mode alone for reads and other holders.
Sys net_dgram_write(int fd, iovec* iov, int count) {
  msghdr msg{};
  msg.msg_iov = iov;
  msg.msg_iovlen = count;
  constexpr int flags = MSG_DONTWAIT | MSG_NOSIGNAL;
  long r = sendmsg(fd, &msg, flags);
  if (r < 0 && net_lo_reconnect(fd)) r = sendmsg(fd, &msg, flags);
  return sent(true, r);
}

bool necp_has_route_watch() { return g_has_necp.load(std::memory_order_acquire); }

// A network-v4 file can outlive its publisher, e.g. a standalone guest
// running against the app root. Check even when inotify is available.
void necp_route_tick() {
  if (!g_has_necp) return;
  std::lock_guard<std::mutex> lock(g_necp_lock);
  if (have_clients()) refresh_route();
  else stop_unused_route_watch();
}

// Called by the epoll thread, independently of any guest call on the descriptor.
void necp_route_event() {
  std::lock_guard<std::mutex> lock(g_necp_lock);
  if (g_route_source < 0) return;  // last client already closed
  alignas(inotify_event) char buf[4096];
  ssize_t n = read(g_route_source, buf, sizeof buf);
  for (ssize_t pos = 0; pos < n;) {
    const auto* e = reinterpret_cast<const inotify_event*>(buf + pos);
    if ((e->mask & IN_Q_OVERFLOW) ||
        (e->len && (!strcmp(e->name, "network-v4") || !strcmp(e->name, "network-dns")))) {
      refresh_route();
      break;
    }
    pos += sizeof(*e) + e->len;
  }
}

bool net_ctl_fd(int fd) {
  if (!g_has_nstat.load(std::memory_order_acquire) || fd < 0) return false;
  std::lock_guard<std::mutex> lock(g_ctl_lock);
  for (const auto& s : g_ctl_sockets)
    if (s.fd == fd && s.ctl_id == kNstatCtlId) return true;
  return false;
}

Sys net_ctl_write(int fd, const void* buf, size_t len) {
  if (len > 65536) return Sys::fail(d::EINVAL_);
  if (!buf && len) return Sys::fail(d::EFAULT_);
  std::lock_guard<std::mutex> lock(g_ctl_lock);
  for (auto& s : g_ctl_sockets) {
    if (s.fd == fd && s.ctl_id == kNstatCtlId) {
      ntstat::handle_message(s, static_cast<const uint8_t*>(buf), len);
      return Sys::ok(len);
    }
  }
  return Sys::fail(d::EBADF_);
}

bool net_is_internal_fd(int fd) {
  if (fd < 0) return false;
  {
    std::lock_guard<std::mutex> lock(g_necp_lock);
    if (fd == g_route_source) return true;
  }
  std::lock_guard<std::mutex> lock(g_ctl_lock);
  for (const auto& s : g_ctl_sockets)
    if (s.peer == fd) return true;
  return false;
}

bool icmp_poll_err_is_readable(int fd) { return is_icmp_v4_fd(fd); }

ssize_t icmp_format_errqueue_packet(int fd, uint8_t ee_type, uint8_t ee_code, uint32_t offender_ip,
                                    uint32_t orig_dst_ip, const uint8_t* err_payload,
                                    size_t err_payload_len, bool peek, uint8_t* dst_buf,
                                    size_t dst_cap, bool* truncated_out) {
  return synthesize_icmp_err_packet(fd, ee_type, ee_code, offender_ip, orig_dst_ip, err_payload,
                                    err_payload_len, peek, dst_buf, dst_cap, truncated_out);
}

uint32_t net_guest_ifindex_to_host(uint32_t gif) { return guest_ifindex_to_host(gif); }
uint32_t net_host_ifindex_to_guest(uint32_t hif) { return host_ifindex_to_guest(hif); }

void net_fd_closed(int fd) {
  set_inert_ctl(fd, false);
  ctl_close(fd);
  meta_close(fd);
  wifi::on_fd_closed(fd);
  if (!g_has_necp) return;
  std::lock_guard<std::mutex> lock(g_necp_lock);
  if (fd == g_route_source) {
    g_route_source = -1;
    start_route_watch();
    return;
  }
  auto* desc = necp_descriptor(fd);
  if (!desc) return;
  std::erase(desc->fds, fd);
  if (desc->fds.empty()) {
    std::erase_if(g_necp, [](const auto& d) { return d.fds.empty(); });
    stop_unused_route_watch();
    g_has_necp = !g_necp.empty();
  }
}

void necp_duplicated(int from, int to, bool clofork, bool fileport) {
  meta_duplicate(from, to);
  if (!g_has_necp || from == to) return;
  std::lock_guard<std::mutex> lock(g_necp_lock);
  if (auto* desc = necp_descriptor(from)) desc->fds.push_back({to, clofork, fileport});
}

// Darwin's FD_CLOFORK (sys/fcntl.h) has no Linux fcntl counterpart.
int necp_clofork(int fd, int flags) {
  if (!g_has_necp) return 0;
  std::lock_guard<std::mutex> lock(g_necp_lock);
  for (auto& desc : g_necp) {
    for (auto& f : desc.fds) {
      if (f.number != fd) continue;
      if (flags >= 0) f.clofork = flags & 2;
      return f.clofork ? 2 : 0;
    }
  }
  return 0;
}

void necp_before_fork() { g_necp_lock.lock(); g_ctl_lock.lock(); g_meta_lock.lock(); }
void necp_after_fork() { g_meta_lock.unlock(); g_ctl_lock.unlock(); g_necp_lock.unlock(); }

// XNU necp_open sets FP_CLOFORK and FP_CLOEXEC. A plain duplicate clears
// both. Apply CLOFORK before spawn file actions, CLOEXEC after them.
void necp_reset(NecpReset how) {
  if (how == NecpReset::Exec && g_has_meta.load(std::memory_order_acquire)) {
    std::lock_guard<std::mutex> hold(g_meta_lock);
    for (size_t i = 0; i < g_fd_meta.size(); ++i) {
      if (!g_fd_meta[i]) continue;
      int fl = fcntl(static_cast<int>(i), F_GETFD);
      if (fl < 0 || (fl & FD_CLOEXEC)) g_fd_meta[i].reset();
    }
  }
  {
    std::lock_guard<std::mutex> lock(g_ctl_lock);
    if (how == NecpReset::Exec || how == NecpReset::Fork) {
      for (const auto& s : g_ctl_sockets)
        if (s.peer >= 0) close(s.peer);
      g_ctl_sockets.clear();
      g_has_nstat.store(false, std::memory_order_release);
    }
  }
  if (!g_has_necp) return;
  std::lock_guard<std::mutex> lock(g_necp_lock);
  if (g_route_source >= 0) close(g_route_source);
  g_route_source = -1;
  // Keep these numbers occupied until any surviving clients have their new
  // watch and epoll. Otherwise a just-closed fd still looks open to the child.
  std::vector<int> closing;
  for (auto& desc : g_necp) {
    std::erase_if(desc.fds, [&](const auto& f) {
      // fileport owns its private duplicate across exec and has already closed
      // it in a forked child. Only remove the child's bookkeeping here.
      if (f.fileport) return how != NecpReset::Exec;
      bool drop = how == NecpReset::Exec ? (fcntl(f.number, F_GETFD) & FD_CLOEXEC) : f.clofork;
      if (!drop) return false;
      closing.push_back(f.number);
      return true;
    });
  }
  std::erase_if(g_necp, [](const auto& d) { return d.fds.empty(); });
  g_has_necp = !g_necp.empty();
  if (how != NecpReset::Spawn && have_clients()) {
    start_route_watch();
    refresh_route();
  }
  for (int fd : closing) close(fd);
}

// A private loopback socket's name goes when its last descriptor does (in any process: a
// duplicate keeps it): net_lo_closing gives its port before a close, net_lo_closed takes the
// name away after it if nothing has it now. A name left by a process that ended is taken
// over by the next socket for the port (lo_convert).
int net_lo_closing(int fd) { return g_has_loopback ? lo_bound_port(fd) : -1; }

// After a failed send without an address (errno as the host left it): a connected private
// socket whose server went away is connected again to its port's server, if one is there now
// (true: send again). Otherwise its send is refused, as a connected UDP socket's is.
bool net_lo_reconnect(int fd) {
  int error = errno;
  if (error != ECONNREFUSED && error != ENOTCONN) return false;
  int own = g_has_loopback ? lo_bound_port(fd) : -1;
  int port = own < 0 ? 0 : g_lo_peers[own].load();
  if (!port) {
    errno = error;
    return false;
  }
  LoDir dir;
  sockaddr_un un{};
  socklen_t len = 0;
  if (lo_name(static_cast<uint32_t>(port), &un, &len, dir) && connect(fd, reinterpret_cast<sockaddr*>(&un), len) == 0)
    return true;
  errno = ECONNREFUSED;
  return false;
}

void net_lo_closed(int port) {
  LoDir dir;
  sockaddr_un un{};
  socklen_t len = 0;
  if (port < 0 || !lo_name(static_cast<uint32_t>(port), &un, &len, dir)) return;
  shm::Hold hold(lo_lock());
  if (lo_stale(un, len)) unlink(un.sun_path);
}

// Active host IPv4 DNS servers published by NetworkLink (up to 4 network-byte-order uint32_t
// entries). Empty when offline, on standalone Linux hosts, or when Android Private DNS is active.
Sys dns4(const uint64_t* a) {
  if (a[4]) return Sys::fail(d::EPERM_);
  if (!a[3]) return a[2] ? Sys::fail(d::EFAULT_) : Sys::ok();
  uint32_t addrs[4] = {};
  uint64_t bytes = static_cast<uint64_t>(read_host_dns4_list(addrs)) * sizeof(uint32_t);
  if (!a[2]) return copy_out(a[3], &bytes, sizeof bytes) ? Sys::ok() : Sys::fail(d::EFAULT_);
  uint64_t cap = 0;
  if (!copy_in(&cap, a[3], sizeof cap)) return Sys::fail(d::EFAULT_);
  uint64_t n = std::min(cap, bytes);
  if (n && !copy_out(a[2], addrs, n)) return Sys::fail(d::EFAULT_);
  if (!copy_out(a[3], &bytes, sizeof bytes)) return Sys::fail(d::EFAULT_);
  return cap < bytes ? Sys::fail(d::ENOMEM_) : Sys::ok();
}

// Parse a connected Android dnsproxyd stream after sending a getaddrinfo query.
// Presence, flags, family, type, protocol, address length, and canon_len are big-endian;
// the sockaddr payload itself is native. Drains ai_canonname and non-IPv4 records cleanly.
bool query_dnsproxyd_stream(int fd, const char* name, size_t name_len, uint8_t* stage,
                            size_t stage_cap, size_t* out_len) {
  char query[320];
  int n = snprintf(query, sizeof query, "getaddrinfo %.*s ^ 0 2 1 6 0", static_cast<int>(name_len), name) + 1;
  if (n <= 0 || static_cast<size_t>(n) > sizeof query) return false;
  auto recv_exact = [&](void* dst_buf, size_t want) -> bool {
    auto* p = static_cast<uint8_t*>(dst_buf);
    size_t got = 0;
    while (got < want) {
      ssize_t r = recv(fd, p + got, want - got, 0);
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) return false;
      got += static_cast<size_t>(r);
    }
    return true;
  };
  auto discard_exact = [&](size_t want) -> bool {
    uint8_t scratch[128];
    while (want > 0) {
      size_t chunk = std::min(want, sizeof scratch);
      if (!recv_exact(scratch, chunk)) return false;
      want -= chunk;
    }
    return true;
  };
  char status[4];
  if (send(fd, query, n, MSG_NOSIGNAL) != n || !recv_exact(status, 4) || memcmp(status, "222", 4) != 0)
    return false;
  uint32_t present = 0;
  while (recv_exact(&present, sizeof present) && present) {
    uint32_t header[5] = {};
    if (!recv_exact(header, sizeof header)) break;
    uint32_t addr_len = ntohl(header[4]);
    if (addr_len > 1024) break;
    sockaddr_storage sa{};
    size_t copy_n = std::min<size_t>(addr_len, sizeof sa);
    if (copy_n && !recv_exact(&sa, copy_n)) break;
    if (addr_len > copy_n && !discard_exact(addr_len - copy_n)) break;
    uint32_t canon_be = 0;
    if (!recv_exact(&canon_be, sizeof canon_be)) break;
    uint32_t canon_len = ntohl(canon_be);
    if (canon_len > 1024 || (canon_len && !discard_exact(canon_len))) break;
    if (addr_len >= sizeof(sockaddr_in) && sa.ss_family == AF_INET && *out_len + 4 <= stage_cap) {
      memcpy(stage + *out_len, &reinterpret_cast<const sockaddr_in*>(&sa)->sin_addr, 4);
      *out_len += 4;
    }
  }
  return true;
}

// The static NDK resolver cannot query this phone's DNS. Use Android's resolver
// socket for AF_INET / SOCK_STREAM results, with the app's default network,
// falling back to /etc/resolv.conf UDP DNS queries on standard Linux hosts.
Sys resolve4(const uint64_t* a) {
  if (!a[5] || a[5] > 254) return Sys::fail(d::EINVAL_);
  char name[256] = {};
  size_t cap = 0;
  if (!copy_in(name, a[4], a[5]) || !copy_in(&cap, a[3], sizeof cap))
    return Sys::fail(d::EFAULT_);
  for (size_t i = 0; i < a[5]; ++i)
    if (static_cast<unsigned char>(name[i]) <= ' ' || name[i] == '"' || name[i] == '\\')
      return Sys::fail(d::EINVAL_);
  size_t out_len = 0;
  if (!copy_out(a[3], &out_len, sizeof out_len)) return Sys::fail(d::EFAULT_);
  if (!cap) return Sys::ok();
  if (!vm::range_in_guest(a[2], cap)) return Sys::fail(d::EFAULT_);

  // Short-circuit IPv4 literals (with or without trailing root dot) without opening sockets.
  char trimmed[256] = {};
  size_t tlen = a[5];
  if (tlen && name[tlen - 1] == '.') --tlen;
  if (tlen > 0 && tlen < sizeof trimmed) {
    memcpy(trimmed, name, tlen);
    in_addr literal{};
    if (inet_pton(AF_INET, trimmed, &literal) == 1) {
      if (cap >= 4) {
        out_len = 4;
        if (!copy_out(a[2], &literal, 4) || !copy_out(a[3], &out_len, sizeof out_len))
          return Sys::fail(d::EFAULT_);
      }
      return Sys::ok();
    }
  }

  uint8_t stage[256] = {};
  const size_t stage_cap = std::min<size_t>(cap, sizeof stage);
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return Sys::fail(d::err(errno));
  timeval tv{5, 0};
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  sockaddr_un server{AF_UNIX, "/dev/socket/dnsproxyd"};
  bool used_android_dns = false;
  if (connect(fd, reinterpret_cast<sockaddr*>(&server), sizeof server) == 0) {
    used_android_dns = true;
    query_dnsproxyd_stream(fd, name, a[5], stage, stage_cap, &out_len);
  }
  close(fd);
  // Only an unreachable resolver socket falls back: a connected dnsproxyd that
  // answers nothing (a negative answer, or strict Private DNS refusing plain
  // queries) is Android's answer to respect, not a cue to retry over UDP.
  if (!used_android_dns) {
    resolve4_linux_dns(name, a[5], stage, stage_cap, &out_len);
  }
  if (out_len && !copy_out(a[2], stage, out_len)) return Sys::fail(d::EFAULT_);
  if (!copy_out(a[3], &out_len, sizeof out_len)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

bool net_call(int n, const uint64_t* a, Sys* out) {
  int fd = a[0];
  switch (n) {
    case B_socket: *out = open_socket(a[0], a[1], a[2]); return true;
    case B_socketpair: {
      if (!vm::range_in_guest(a[3], sizeof(int[2]))) { *out = Sys::fail(d::EFAULT_); return true; }
      int pair[2];
      int domain = a[0] == 1 ? AF_UNIX : int(a[0]);
      *out = host(socketpair(domain, a[1], a[2], pair));
      if (!out->err) {
        set_inert_ctl(pair[0], false);
        set_inert_ctl(pair[1], false);
        meta_install_fresh(pair[0], false);
        meta_install_fresh(pair[1], false);
        memcpy(gp<void>(a[3]), pair, sizeof pair);
      }
      return true;
    }
    case B_connectx: {
      // Argument failures before dst.read leave the socket as it was: still waiting (kevent.h).
      struct Endpoints {
        uint32_t srcif;
        uint64_t src;
        uint32_t src_len;
        uint64_t dst;
        uint32_t dst_len;
      };
      if (!vm::range_in_guest(a[1], sizeof(Endpoints))) { *out = Sys::fail(d::EFAULT_); return true; }
      if (a[6] && !vm::range_in_guest(a[6], sizeof(size_t))) { *out = Sys::fail(d::EFAULT_); return true; }
      if (a[7] && !vm::range_in_guest(a[7], sizeof(uint32_t))) { *out = Sys::fail(d::EFAULT_); return true; }
      Endpoints ep;
      memcpy(&ep, gp<void>(a[1]), sizeof ep);
      if ((ep.srcif && ep.srcif != kInterfaceIndex) || a[5]) { *out = Sys::fail(d::ENOTSUP_); return true; }
      Address dst, src;
      int e = dst.read(ep.dst, ep.dst_len);
      // WebKit retries QUIC path migration indefinitely without NECP flow
      // registrations. Let its TCP candidate win before it starts migrating.
      if (!e && dst.storage.ss_family == AF_INET &&
          reinterpret_cast<sockaddr_in*>(dst.ptr())->sin_port == htons(443) &&
          std::string_view(g_exe_path).ends_with("/com.apple.WebKit.Networking")) {
        int type;
        socklen_t length = sizeof type;
        if (!getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) && type == SOCK_DGRAM)
          e = d::err(ENETUNREACH);
      }
      if (!e && ep.src) {
        e = src.read(ep.src, ep.src_len, true);
        bool done = false;
        if (!e) e = lo_route(fd, src, true, &done);
        if (!e && !done && bind(fd, src.ptr(), src.len) < 0) e = d::err(errno);
      }
      bool done;
      if (!e) e = lo_route(fd, dst, false, &done);
      *out = e ? Sys::fail(e) : lo_connected(fd, dst, connect_socket(fd, dst));
      if (!out->err || out->err == d::EINPROGRESS_) {
        if (a[6]) *gp<size_t>(a[6]) = 0;
        if (a[7]) *gp<uint32_t>(a[7]) = 1;
      }
      return true;
    }
    case B_bind: case B_connect: case B_connect_nocancel: {
      Address addr;
      int e = addr.read(a[1], a[2], n == B_bind);
      if (e == d::EAFNOSUPPORT_ && n != B_bind && gp<uint8_t>(a[1])[1] == 32) {
        if (a[2] >= 8 && vm::range_in_guest(a[1], 8)) {
          uint32_t ctl_id = 0;
          memcpy(&ctl_id, gp<uint8_t>(a[1]) + 4, 4);
          ctl_connect(fd, ctl_id);
        }
        kevent::socket_connecting(fd);
        *out = Sys::ok();  // PF_SYSTEM control socket
      } else if (e) *out = Sys::fail(e);
      else {
        bool done = false;
        if ((e = lo_route(fd, addr, n == B_bind, &done))) *out = Sys::fail(e);
        else if (done) *out = Sys::ok();
        else *out = n == B_bind ? host(bind(fd, addr.ptr(), addr.len)) : lo_connected(fd, addr, connect_socket(fd, addr));
      }
      return true;
    }
    case B_getsockname: case B_getpeername: case B_recvfrom: case B_recvfrom_nocancel: {
      bool recv = n == B_recvfrom || n == B_recvfrom_nocancel;
      uint64_t dst = a[recv ? 4 : 1], len = a[recv ? 5 : 2];
      if ((!recv || dst) && (!vm::range_in_guest(len, 4) ||
          !vm::range_in_guest(dst, std::min(*gp<uint32_t>(len), kAddressMax)))) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      Address addr;
      ssize_t r;
      if (recv) {
        if (is_icmp_v4_fd(fd)) {
          if (a[2] && !vm::range_in_guest(a[1], a[2])) {
            *out = Sys::fail(d::EFAULT_);
            return true;
          }
          if (a[2]) memobj::prepare_write(a[1], a[2]);
          sockaddr_storage icmp_peer{};
          socklen_t icmp_peer_len = 0;
          r = icmp_recv_packet(fd, a[2] ? gp<uint8_t>(a[1]) : nullptr, a[2],
                               message_flags(a[3]), dst ? &icmp_peer : nullptr,
                               dst ? &icmp_peer_len : nullptr);
          if (r >= 0 && dst && icmp_peer_len > 0) {
            memcpy(&addr.storage, &icmp_peer, icmp_peer_len);
            addr.len = icmp_peer_len;
          }
        } else {
          const bool icmp6_rx = is_icmp_v6_fd(fd);
          const int rflags = message_flags(a[3]);
          auto receive = [&] {
            return recvfrom(fd, gp<void>(a[1]), a[2], rflags,
                            (dst || icmp6_rx) ? addr.ptr() : nullptr,
                            (dst || icmp6_rx) ? &addr.len : nullptr);
          };
          r = receive();
          if (r < 0 && errno == EFAULT && memobj::prepare_write(a[1], a[2])) r = receive();
          if (r >= 8 && a[2] >= 8 && icmp6_rx) {
            uint8_t hdr8[8];
            if (copy_in(hdr8, a[1], 8)) {
              icmp6_fixup_reply_header(fd, hdr8, addr.len ? addr.ptr() : nullptr, addr.len, rflags);
              (void)copy_out(a[1], hdr8, 8);
            }
          }
        }
      } else {
        r = n == B_getpeername ? getpeername(fd, addr.ptr(), &addr.len)
                              : getsockname(fd, addr.ptr(), &addr.len);
      }
      if (r >= 0 && dst) addr.write(gp<void>(dst), gp<uint32_t>(len));
      *out = host(r);
      return true;
    }
    case B_sendto: case B_sendto_nocancel: {
      if (net_ctl_fd(fd)) {
        if (a[2] > 65536) { *out = Sys::fail(d::EINVAL_); return true; }
        if (a[2] && !vm::range_in_guest(a[1], a[2])) { *out = Sys::fail(d::EFAULT_); return true; }
        *out = net_ctl_write(fd, gp<void>(a[1]), a[2]);
        return true;
      }
      if (torch::is_inherited_writable(fd)) {
        *out = Sys::fail(d::EPERM_);
        return true;
      }
      Address addr;
      int e = a[4] ? addr.read(a[4], a[5]) : 0;
      bool done;
      if (!e && a[4]) {
        e = lo_route(fd, addr, false, &done);
        if (!e && !lo_routed(addr) && global_ipv6_unreachable(fd, addr.ptr()))
          e = d::err(ENETUNREACH);
      }
      if (!e && is_icmp_v4_fd(fd)) {
        if (a[2] > 65536) { *out = Sys::fail(d::EINVAL_); return true; }
        if (a[2] && !vm::range_in_guest(a[1], a[2])) { *out = Sys::fail(d::EFAULT_); return true; }
        int sflags = MSG_NOSIGNAL | message_flags(a[3]);
        ssize_t sr = icmp_send_packet(fd, gp<const uint8_t>(a[1]), a[2], sflags,
                                      a[4] ? addr.ptr() : nullptr, a[4] ? addr.len : 0);
        *out = host(sr);
        return true;
      }
      if (!e && is_icmp_v6_fd(fd) && a[2] >= 8 && vm::range_in_guest(a[1], 8)) {
        icmp6_note_send(fd, gp<const uint8_t>(a[1]), a[2],
                        a[4] ? addr.ptr() : nullptr, a[4] ? addr.len : 0);
      }
      bool dgram = !e && local_dgram(fd);
      int sflags = MSG_NOSIGNAL | message_flags(a[3]) | (is_inert_ctl(fd) || dgram ? MSG_DONTWAIT : 0);
      auto send = [&] {
        return sendto(fd, gp<void>(a[1]), a[2], sflags, a[4] ? addr.ptr() : nullptr, a[4] ? addr.len : 0);
      };
      long r = e ? -1 : send();
      if (!e && r < 0 && !a[4] && net_lo_reconnect(fd)) r = send();
      *out = e ? Sys::fail(e) : lo_sent(addr, dgram, r, a[2]);
      return true;
    }
    case B_sendmsg: case B_sendmsg_nocancel: case B_recvmsg: case B_recvmsg_nocancel: {
      const bool recv = n == B_recvmsg || n == B_recvmsg_nocancel;
      if (!recv && torch::is_inherited_writable(fd)) {
        *out = Sys::fail(d::EPERM_);
        return true;
      }
      *out = socket_message(fd, a[1], message_flags(a[2]), recv);
      return true;
    }
    case B_recvmsg_x: case B_sendmsg_x: {
      // Batches of datagrams (Network.framework's UDP: QUIC, DNS). struct msghdr_x is
      // Darwin's msghdr and then size_t msg_datalen: one message at a time through
      // socket_message, the ones after the first without waiting, as XNU does.
      constexpr uint64_t kSize = 56;
      const bool receive = n == B_recvmsg_x;
      if (!receive && torch::is_inherited_writable(fd)) {
        *out = Sys::fail(d::EPERM_);
        return true;
      }
      uint64_t count = std::min<uint64_t>(a[2], 256);
      if (!count || !vm::range_in_guest(a[1], count * kSize)) {
        *out = Sys::fail(count ? d::EFAULT_ : d::EINVAL_);
        return true;
      }
      int flags = message_flags(a[3]);
      uint64_t done = 0;
      for (; done < count; ++done) {
        uint64_t m = a[1] + done * kSize;
        Sys r = socket_message(fd, m, done ? flags | MSG_DONTWAIT : flags, receive);
        if (r.err) {
          if (!done) *out = r;
          break;
        }
        if (!copy_out(m + 48, &r.v0, sizeof r.v0)) {
          if (!done) *out = Sys::fail(d::EFAULT_);
          break;
        }
      }
      if (done) *out = Sys::ok(done);
      return true;
    }
    case B_listen:
      *out = listen_socket(fd, static_cast<int>(a[1]));
      if (!out->err) kevent::socket_ready(fd);
      return true;
    case B_accept: case B_accept_nocancel: *out = accept_socket(fd, a[1], a[2]); return true;
    case B_shutdown: *out = host(shutdown(fd, a[1])); return true;
    case B_getsockopt: case B_setsockopt:
      *out = socket_option(fd, a, n == B_getsockopt);
      return true;
    case B_necp_open: *out = necp_open(); return true;
    case B_necp_client_action: *out = necp_action(a); return true;
    default: return false;
  }
}
}  // namespace idroid::trap
