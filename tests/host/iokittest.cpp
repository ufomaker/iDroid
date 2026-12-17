// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of IOKit's registry and property tables (kernel/iokit.cpp): a registry made
// from a small tree answers the registry MIG routines as XNU's IOUserClient does.
//   scripts/test-host.sh
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "../../kernel/aks.h"
#include "../../kernel/battery.h"
#include "../../kernel/commpage.h"
#include "../../kernel/gpu.h"
#include "../../kernel/hostlink.h"
#include "../../kernel/identity.h"
#include "../../kernel/iokit.h"
#include "../../kernel/iokit_package.h"
#include "../../kernel/ipc.h"
#include "../../kernel/iosurface.h"
#include "../../kernel/log.h"
#include "../../kernel/mig.h"
#include "../../kernel/path.h"
#include "../../kernel/proc.h"
#include "../../kernel/scaler.h"
#include "../../kernel/shm.h"
#include "../../kernel/trap.h"
#include "../../kernel/vm.h"

// The rest of the kernel is not part of this unit: the host hooks iokit.cpp links against
// are stubbed here; the shared arena and its lock are the real ones (kernel/shm.cpp), and
// so is path resolution (kernel/path.cpp), which finds the registry.
namespace idroid {

char g_exe_path[1024] = {};

static int g_thread_spawns = 0;
static bool g_run_host_threads = false;
int create_host_thread(pthread_t* thread, const pthread_attr_t* attr, void* (*fn)(void*), void* arg) {
  ++g_thread_spawns;
  if (g_run_host_threads) return pthread_create(thread, attr, fn, arg);
  // Give the caller a thread it can detach, but leave swaps queued for inspection.
  return pthread_create(thread, attr, [](void*) -> void* { return nullptr; }, nullptr);
}

namespace vm {
int map_anon(uint64_t* addr, uint64_t size, uint64_t, uint32_t, int) {
  static uint32_t queues[2][0x10000 / sizeof(uint32_t)];
  static unsigned used;
  if (size != sizeof queues[0] || used == 2) return 1;
  *addr = reinterpret_cast<uint64_t>(queues[used++]);
  return 0;
}
int deallocate(uint64_t, uint64_t) { return 0; }
}  // namespace vm

namespace trap {
bool copy_in(void* dst, uint64_t src, size_t n) {
  if (!vm::range_in_guest(src, n)) return false;
  iovec local{dst, n}, remote{reinterpret_cast<void*>(src), n};
  return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n);
}
bool copy_out(uint64_t dst, const void* src, size_t n) {
  if (!vm::range_in_guest(dst, n)) return false;
  iovec local{const_cast<void*>(src), n}, remote{reinterpret_cast<void*>(dst), n};
  return process_vm_writev(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n);
}
}  // namespace trap

static bool g_test_mac = false;

namespace identity {
unsigned display_scale() { return 2; }
bool mac() { return g_test_mac; }
const Identity& get() {
  static Identity i;
  return i;
}
}  // namespace identity

namespace proc {
Transfers& transfers() {
  static Transfers t{};
  return t;
}
bool g_sileo_enabled = true;  // the packages' IOKit services are published
int32_t self_pid() { return 4242; }
bool image_of(int32_t, char*, size_t, ExecImage*) { return false; }
}  // namespace proc

namespace commpage {
static int time_reads;
uint64_t absolute_time() { ++time_reads; return 0; }
}  // namespace commpage

static constexpr uint32_t kSwapSurfBase = 100;
static constexpr size_t kSwapSurfCount = 32;
static constexpr uint32_t kInvalidLayoutSurf = kSwapSurfBase + kSwapSurfCount - 1;
static std::atomic<int> g_swap_surf_holds[kSwapSurfCount];
static std::mutex g_swap_test_lock;
static std::condition_variable g_swap_test_cv;
static pthread_t g_swap_main_tid;
static bool g_swap_track_presents = false;
static std::vector<uint32_t> g_swap_presented;
static std::vector<std::pair<uint64_t, uint64_t>> g_swap_signaled;
static uint32_t g_swap_block_on_surface = 0;
static bool g_swap_blocked = false;
static bool g_swap_release = false;

namespace gpu {
bool available = false, excluded = false;
bool present() { return available; }
bool kept_from(const char* name) { return excluded && !strcmp(name, "cameracaptured"); }
bool kept_from_here() { return false; }
int32_t open(uint32_t) { return 0; }
void close(uint32_t) {}
int32_t method(uint32_t, uint32_t, const std::vector<uint64_t>&, const std::string&, uint64_t,
               std::vector<uint64_t>&, std::vector<uint8_t>&) { return 0; }
uint64_t event_port_open() { return 0; }
int32_t event_method(uint64_t, uint32_t, const std::vector<uint64_t>&, std::vector<uint64_t>&) { return 0; }
bool event_wait(uint64_t, uint64_t, uint32_t) { return true; }
void event_signal(uint64_t name, uint64_t value) {
  if (!g_swap_track_presents) return;
  {
    std::lock_guard<std::mutex> lock(g_swap_test_lock);
    g_swap_signaled.emplace_back(name, value);
  }
  g_swap_test_cv.notify_all();
}
gpulink::SwapResult swap_surface(uint32_t, uint64_t, uint64_t, uint64_t, uint64_t, uint32_t, uint64_t, uint64_t) {
  return gpulink::SwapResult::Separate;
}
bool present_surface(uint32_t, bool*, uint64_t, uint64_t) { return false; }
}  // namespace gpu

static int g_changed_calls = 0;

static struct {
  int img_calls = 0;
  uint32_t img_w = 0, img_h = 0;
  uint8_t img_px0[4] = {};
  int pos_calls = 0;
  int32_t x = 0, y = 0;
  uint32_t w = 0, h = 0, pw = 0, ph = 0;
  bool visible = false;
} g_cursor_rec;

namespace hostlink {
int g_refresh_hz = 60;
static InputSink deliver_input;
void start() {}
void set_input_sink(InputSink sink) { deliver_input = sink; }
void power(bool) {}
void brightness(uint32_t) {}
void sensor_interval(Sensor, uint32_t) {}
void set_scanout(bool (*)(Picture*), void (*)()) {}
static void (*g_changed_hook)() = nullptr;
void changed(bool) {
  ++g_changed_calls;
  if (g_changed_hook) g_changed_hook();
}
void cursor_image(uint32_t w, uint32_t h, const uint8_t* rgba) {
  ++g_cursor_rec.img_calls;
  g_cursor_rec.img_w = w;
  g_cursor_rec.img_h = h;
  if (rgba) memcpy(g_cursor_rec.img_px0, rgba, 4);
}
void cursor_pos(int32_t x, int32_t y, uint32_t w, uint32_t h, uint32_t pw, uint32_t ph, bool vis) {
  ++g_cursor_rec.pos_calls;
  g_cursor_rec.x = x;
  g_cursor_rec.y = y;
  g_cursor_rec.w = w;
  g_cursor_rec.h = h;
  g_cursor_rec.pw = pw;
  g_cursor_rec.ph = ph;
  g_cursor_rec.visible = vis;
}
}  // namespace hostlink

namespace battery {
bool g_enabled = false;
int g_interest_calls = 0;
bool enabled() { return g_enabled; }
bool current(Report*, int64_t*) { return false; }
uint64_t add_interest(uint32_t, const uint64_t[8], uint64_t) {
  ++g_interest_calls;
  return 0xBEEF;
}
}  // namespace battery

namespace wifi {
bool enabled() { return false; }
}  // namespace wifi

static uint8_t g_fake_cursor_bgra[128 * 128 * 4];
static uint8_t g_fake_desktop_bgra[64 * 64 * 4];

namespace iosurface {
static int desktop_refs = 0;
static bool fail_next_desktop_hold = false;
static std::vector<uint8_t> g_reply{0x11, 0x22, 0x33, 0x44};
bool hold(uint32_t id, Props* out, void** base) {
  if (!out || !base) return false;
  if (id == 9) {
    *out = Props{};
    out->width = 128;
    out->height = 128;
    out->bytes_per_row = 128 * 4;
    out->bytes_per_element = 4;
    out->element_width = 1;
    out->element_height = 1;
    out->alloc_size = sizeof g_fake_cursor_bgra;
    out->pixel_format = 0x42475241u;  // 'BGRA'
    *base = g_fake_cursor_bgra;
    return true;
  }
  if (id == 7) {
    if (std::exchange(fail_next_desktop_hold, false)) return false;
    ++desktop_refs;
    *out = Props{};
    out->width = 64;
    out->height = 64;
    out->bytes_per_row = 64 * 4;
    out->bytes_per_element = 4;
    out->element_width = 1;
    out->element_height = 1;
    out->alloc_size = sizeof g_fake_desktop_bgra;
    out->pixel_format = 0x42475241u;  // 'BGRA'
    *base = g_fake_desktop_bgra;
    return true;
  }
  if (id >= kSwapSurfBase && id < kSwapSurfBase + kSwapSurfCount) {
    *out = Props{};
    out->width = 64;
    out->height = 64;
    out->bytes_per_row = 64 * 4;
    out->bytes_per_element = 4;
    out->element_width = 1;
    out->element_height = 1;
    out->alloc_size = sizeof g_fake_desktop_bgra;
    out->pixel_format = 0x42475241u;  // 'BGRA'
    if (id == kInvalidLayoutSurf) out->plane_count = 2;  // rejected by valid_picture_layout
    *base = g_fake_desktop_bgra;
    g_swap_surf_holds[id - kSwapSurfBase].fetch_add(1, std::memory_order_acq_rel);
    if (id != kInvalidLayoutSurf && g_swap_track_presents && !pthread_equal(pthread_self(), g_swap_main_tid)) {
      std::lock_guard<std::mutex> lock(g_swap_test_lock);
      g_swap_presented.push_back(id);
      g_swap_test_cv.notify_all();
    }
    return true;
  }
  return false;
}
void unhold(uint32_t id) {
  if (id == 7) {
    --desktop_refs;
    return;
  }
  if (id >= kSwapSurfBase && id < kSwapSurfBase + kSwapSurfCount) {
    g_swap_surf_holds[id - kSwapSurfBase].fetch_sub(1, std::memory_order_acq_rel);
    std::lock_guard<std::mutex> lock(g_swap_test_lock);
    g_swap_test_cv.notify_all();
  }
}
void cpu_reads(uint32_t) {}
void cpu_writes(uint32_t) {}
static int g_surface_create_calls = 0;
static Props g_last_surface_props{};
int32_t method(uint32_t selector, const std::vector<uint64_t>&, const std::string&, const Props* props,
               std::vector<uint64_t>&, std::vector<uint8_t>& bytes) {
  if (selector == 0 && props) {
    ++g_surface_create_calls;
    g_last_surface_props = *props;
    return 0;
  }
  if (selector == 10) {
    bytes = g_reply;
    return 0;
  }
  return -1;
}
uint64_t trap(uint32_t, const uint64_t*) { return 0; }
}  // namespace iosurface

namespace scaler {
int32_t method(uint32_t, const std::string&) { return 0; }
bool knows(const iosurface::Props&) { return false; }
void copy(const iosurface::Props&, const uint8_t*, Rect, const iosurface::Props&, uint8_t*, Box, uint32_t, bool) {}
}  // namespace scaler

namespace ipc {
mig::Kobj kobject_of(uint32_t name, uint64_t* data) {
  if (name >= 0x3000 && name < 0x3100) {
    if (data) *data = gpu::kEventPortTag | (name - 0x3000);
    return mig::Kobj::kIoConnect;
  }
  if (name >= 0x4000) {
    if (data) *data = name - 0x4000;
    return mig::Kobj::kIoObject;
  }
  return mig::Kobj::kNone;
}
uint32_t kobject_port(mig::Kobj, uint64_t data) { return 0x4000 + static_cast<uint32_t>(data); }
uint32_t io_object_port(uint32_t node) { return 0x4000 + node; }
uint64_t kernel_send(uint32_t, uint32_t, const uint8_t*, uint32_t, uint64_t) { return 0; }
}  // namespace ipc

}  // namespace idroid

using namespace idroid;

// ---- a small OSSerializeBinary writer, for the registry file ------------------------------
// The format kernel/iokit.cpp reads (tools/fwprep/registry.go writes it): a 0xd3
// signature, then objects whose tag word is the type, the length and, on the last object
// of a collection, the end bit. A number's payload is always 8 bytes (XNU's
// OSSerializeBinary), a symbol's length counts its NUL, and payloads pad to 4.

struct Val {
  enum Kind { kStr, kNum, kBool, kData, kDict, kArr } kind = kStr;
  std::string s;
  uint64_t n = 0;
  uint32_t bits = 64;
  bool b = false;
  std::vector<std::pair<std::string, Val>> dict;
  std::vector<Val> arr;
  Val() = default;
  explicit Val(const char* x) : kind(kStr), s(x) {}
  Val(std::string x) : kind(kStr), s(std::move(x)) {}
  Val(uint64_t x) : kind(kNum), n(x) {}
  Val(int x) : kind(kNum), n(static_cast<uint64_t>(x)) {}
  Val(bool x) : kind(kBool), b(x) {}
  static Val f64(double d) {
    Val v;
    v.kind = kNum;
    v.bits = 63;
    memcpy(&v.n, &d, 8);
    return v;
  }
  static Val f32(float f) {
    Val v;
    v.kind = kNum;
    v.bits = 31;
    memcpy(&v.n, &f, 4);
    return v;
  }
  static Val data(std::string x) { Val v; v.kind = kData; v.s = std::move(x); return v; }
  static Val dictOf(std::vector<std::pair<std::string, Val>> x) { Val v; v.kind = kDict; v.dict = std::move(x); return v; }
  static Val arrOf(std::vector<Val> x) { Val v; v.kind = kArr; v.arr = std::move(x); return v; }
};

static void put32(std::string& o, uint32_t w) { o.append(reinterpret_cast<const char*>(&w), 4); }
static void put64(std::string& o, uint64_t w) { o.append(reinterpret_cast<const char*>(&w), 8); }
static void putBytes(std::string& o, const char* p, size_t n) {
  o.append(p, n);
  while (o.size() & 3) o.push_back(0);
}

static void encode(const Val& v, bool last, std::string& o) {
  const uint32_t end = last ? 0x80000000u : 0;
  switch (v.kind) {
    case Val::kStr:
      put32(o, 0x09000000u | end | static_cast<uint32_t>(v.s.size()));
      putBytes(o, v.s.data(), v.s.size());
      break;
    case Val::kData:
      put32(o, 0x0a000000u | end | static_cast<uint32_t>(v.s.size()));
      putBytes(o, v.s.data(), v.s.size());
      break;
    case Val::kNum:
      put32(o, 0x04000000u | end | v.bits);
      o.append(reinterpret_cast<const char*>(&v.n), 8);
      break;
    case Val::kBool:
      put32(o, 0x0b000000u | end | (v.b ? 1u : 0u));
      break;
    case Val::kDict:
      // The last value of a collection carries the end bit, and so does a collection
      // that is itself the last object of its parent (XNU OSSerializeBinary).
      put32(o, 0x01000000u | end | static_cast<uint32_t>(v.dict.size()));
      for (size_t i = 0; i < v.dict.size(); ++i) {
        put32(o, 0x08000000u | static_cast<uint32_t>(v.dict[i].first.size() + 1));
        putBytes(o, v.dict[i].first.c_str(), v.dict[i].first.size() + 1);
        encode(v.dict[i].second, i + 1 == v.dict.size(), o);
      }
      break;
    case Val::kArr:
      put32(o, 0x02000000u | end | static_cast<uint32_t>(v.arr.size()));
      for (size_t i = 0; i < v.arr.size(); ++i) encode(v.arr[i], i + 1 == v.arr.size(), o);
      break;
  }
}

// ---- requests -----------------------------------------------------------------------------

static void putCStr(std::string& o, const char* x) {
  put32(o, 0);
  put32(o, static_cast<uint32_t>(strlen(x) + 1));
  o.append(x, strlen(x) + 1);
  while (o.size() & 3) o.push_back(0);
}

static int32_t ask(uint32_t id, uint32_t kobj_data, const std::string& data, std::string* payload = nullptr,
                   mig::Kobj kind = mig::Kobj::kIoObject, std::vector<uint32_t>* ports = nullptr,
                   std::string* ool = nullptr) {
  mig::Request rq{};
  rq.id = id;
  rq.kobj_data = kobj_data;
  rq.data = reinterpret_cast<const uint8_t*>(data.data());
  rq.data_size = static_cast<uint32_t>(data.size());
  rq.body = rq.data;
  rq.size = 24 + rq.data_size;
  mig::ReplySpec out;
  if (!iokit::serve(kind, rq, out)) return 0x7fffffff;
  if (payload) payload->assign(out.payload.begin(), out.payload.end());
  if (ports) *ports = out.ports;
  if (ool) {
    if (out.has_ool && out.ool && out.ool_len)
      ool->assign(reinterpret_cast<const char*>(out.ool), out.ool_len);
    else
      ool->clear();
  }
  return out.ret;
}

static std::string cstrFrom(const std::string& payload) {
  if (payload.size() < 8) return {};
  uint32_t n = 0;
  memcpy(&n, payload.data() + 4, 4);
  if (8 + n > payload.size()) return {};
  std::string s = payload.substr(8, n);
  while (!s.empty() && s.back() == 0) s.pop_back();
  return s;
}

static std::string inbandFrom(const std::string& payload) {
  if (payload.size() < 4) return {};
  uint32_t n = 0;
  memcpy(&n, payload.data(), 4);
  if (4 + n > payload.size()) return {};
  return payload.substr(4, n);
}

static uint32_t u32At(const std::string& s, size_t at) {
  uint32_t v = 0;
  memcpy(&v, s.data() + at, 4);
  return v;
}

static int failures;

static void expect(const char* what, int32_t got, int32_t want) {
  if (got != want) {
    printf("FAIL %s: %#x, want %#x\n", what, static_cast<uint32_t>(got), static_cast<uint32_t>(want));
    ++failures;
  } else {
    printf("ok   %s: %#x\n", what, static_cast<uint32_t>(got));
  }
}

static constexpr int32_t kIOReturnIPCError = static_cast<int32_t>(0xe00002bf);
static constexpr int32_t kIOReturnNoResources = static_cast<int32_t>(0xe00002be);
static constexpr int32_t kIOReturnNotFound = static_cast<int32_t>(0xe00002f0);

static Val hid_node(const char* name, int id, int page, int usage) {
  return Val::dictOf({
      {"name", Val(name)},
      {"class", Val("IOHIDEventDriver")},
      {"chain", Val::arrOf({Val("IOHIDEventDriver"), Val("IOHIDEventService"), Val("IOService")})},
      {"id", Val(id)},
      {"planes", Val(1)},
      {"props", Val::dictOf({{"PrimaryUsagePage", Val(page)}, {"PrimaryUsage", Val(usage)}})},
  });
}

static mig::ReplySpec hid_request(uint32_t routine, mig::Kobj kind, uint64_t obj, uint32_t arg = 0) {
  mig::Request rq{};
  rq.id = routine;
  rq.kobj_data = obj;
  rq.data = reinterpret_cast<const uint8_t*>(&arg);
  rq.data_size = sizeof arg;
  if (routine == 2818) {
    rq.nports = 1;
    rq.ports[0] = 42;
  }
  mig::ReplySpec out;
  if (!iokit::serve(kind, rq, out)) out.ret = 0x7fffffff;
  return out;
}

static uint32_t* open_hid_queue(uint64_t node, uint64_t& conn) {
  auto opened = hid_request(2862, mig::Kobj::kIoObject, node, 0x65737563 /* esuc */);
  if (opened.ret || opened.ports.size() != 1) return nullptr;
  if (ipc::kobject_of(opened.ports[0], &conn) == mig::Kobj::kNone) return nullptr;
  auto mapped = hid_request(2863, mig::Kobj::kIoConnect, conn);
  if (mapped.ret || mapped.payload.size() < 16) return nullptr;
  uint64_t addr;
  memcpy(&addr, mapped.payload.data(), sizeof addr);
  return reinterpret_cast<uint32_t*>(addr);
}

static void test_touch_startup() {
  using Input = hostlink::Input;
  uint64_t pointer_conn, touch_conn;
  const auto* pointer = open_hid_queue(2, pointer_conn);
  if (!pointer || !hostlink::deliver_input || hid_request(2818, mig::Kobj::kIoConnect, pointer_conn).ret) {
    expect("open and arm pointer queue", 0, 1);
    return;
  }
  auto send = [](Input::Kind kind, int source, uint32_t finger, uint32_t phase, uint64_t time_ns = 0) {
    hostlink::deliver_input({.kind = kind, .source = source, .a = finger, .b = phase,
                             .x = .5f, .y = .5f, .time_ns = time_ns});
  };
  auto tap_trackpad = [&](uint64_t down_ns) {
    uint32_t offset = pointer[2];
    send(Input::kTrackpad, 2, 0, 0, down_ns);
    const bool quiet_on_down = pointer[2] == offset;
    send(Input::kTrackpad, 2, 0, 2, down_ns + 50'000'000);
    if (!quiet_on_down) return false;

    // A queue entry has a size word, a 28-byte event header and a 48-byte pointer report.
    // Use the entry size to skip the button child when advancing to the next report.
    constexpr uint32_t kMinReportBytes = 28 + 48;
    constexpr uint32_t kButtonMaskWord = (28 + 40) / sizeof(uint32_t);
    const uint32_t end = pointer[2];
    for (uint32_t mask : {1u, 0u}) {
      if (end - offset < sizeof(uint32_t) + kMinReportBytes) return false;
      const uint32_t* entry = pointer + 3 + offset / sizeof(uint32_t);
      const uint32_t size = entry[0];
      if (size < kMinReportBytes || size % sizeof(uint32_t) || size > end - offset - sizeof(uint32_t))
        return false;
      if (entry[1 + kButtonMaskWord] != mask) return false;
      offset += sizeof(uint32_t) + size;
    }
    return offset == end;
  };

  // Keep the taps a second apart so the second cannot start a tap-and-drag.
  send(Input::kTouch, 1, 1, 0);  // touchscreen exists but isn't open yet
  expect("explicit trackpad tap works before touchscreen opens", tap_trackpad(1'000'000'000), 1);
  const auto* touch = open_hid_queue(3, touch_conn);
  if (!touch) {
    expect("open touchscreen queue", 0, 1);
    return;
  }
  send(Input::kTouch, 1, 0, 0);  // even an open queue is not ready before its notification port
  expect("arm touchscreen queue", hid_request(2818, mig::Kobj::kIoConnect, touch_conn).ret, 0);
  send(Input::kTouch, 1, 0, 1);
  send(Input::kTouch, 1, 0, 2);
  send(Input::kTouch, 1, 1, 3);
  expect("discarded direct downs produce no orphan moves, ups or cancels", touch[2], 0);
  expect("trackpad still emits a left-click after the early touch ends", tap_trackpad(2'000'000'000), 1);
  uint32_t pointer_tail = pointer[2];
  send(Input::kTouch, 1, 0, 0);
  uint32_t touch_down_tail = touch[2];
  send(Input::kTouch, 1, 0, 2);
  expect("ready touchscreen receives both down and up", touch_down_tail != 0 && touch[2] > touch_down_tail, 1);
  expect("ready direct touch does not move the trackpad queue", pointer[2], pointer_tail);

  const uint32_t saved = g_log_mask;
  for (bool trace : {false, true}) {
    g_log_mask = trace ? static_cast<uint32_t>(Log::kFrames) : 0;
    commpage::time_reads = 0;
    for (uint32_t phase : {0u, 1u, 2u}) send(Input::kTouch, 1, 0, phase);
    expect(trace ? "only a move samples arrival time" : "one timestamp per touch event",
           commpage::time_reads, trace ? 4 : 3);
  }
  g_log_mask = saved;
}

// A request that answers with one port: what it names.
static uint64_t ask_port(uint32_t id, mig::Kobj kind, uint64_t kobj_data, const std::string& data = {}) {
  mig::Request rq{};
  rq.id = id;
  rq.kobj_data = kobj_data;
  rq.data = reinterpret_cast<const uint8_t*>(data.data());
  rq.data_size = static_cast<uint32_t>(data.size());
  rq.body = rq.data;
  rq.size = 24 + rq.data_size;
  mig::ReplySpec out;
  if (!iokit::serve(kind, rq, out) || out.ret || out.ports.size() != 1 || out.ports[0] < 0x4000) return ~0ull;
  return out.ports[0] - 0x4000;
}

static void putInband(std::string& o, const void* p, size_t n) {
  put32(o, static_cast<uint32_t>(n));
  if (n) o.append(reinterpret_cast<const char*>(p), n);
  while (o.size() & 3) o.push_back(0);
}

static mig::ReplySpec call_method(uint64_t conn, uint32_t selector, const std::vector<uint64_t>& scalars,
                                  const void* in_data, size_t in_size, uint32_t inband_out,
                                  uint32_t scalar_out = 0, uint64_t ool_addr = 0, uint64_t ool_out = 0,
                                  bool async = false, uint64_t ool_in = 0, uint64_t ool_in_size = 0) {
  std::string body;
  if (async) put32(body, 0);  // nref = 0
  put32(body, selector);
  put32(body, static_cast<uint32_t>(scalars.size()));
  for (uint64_t s : scalars) put64(body, s);
  putInband(body, in_data, in_size);
  put64(body, ool_in);
  put64(body, ool_in_size);
  put32(body, inband_out);
  put32(body, scalar_out);
  put64(body, ool_addr);
  put64(body, ool_out);

  mig::Request rq{};
  rq.id = async ? 2866u : 2865u;
  rq.kobj_data = conn;
  rq.body = reinterpret_cast<const uint8_t*>(body.data());
  rq.size = static_cast<uint32_t>(24 + body.size());
  rq.data = reinterpret_cast<const uint8_t*>(body.data());
  rq.data_size = static_cast<uint32_t>(body.size());
  mig::ReplySpec out;
  if (!iokit::serve(mig::Kobj::kIoConnect, rq, out)) out.ret = 0x7fffffff;
  return out;
}

static void* alloc_guest_ool(size_t size) {
  for (uint64_t hint : {0x200000000ull, 0x300000000ull, 0x400000000ull}) {
    void* p = mmap(reinterpret_cast<void*>(hint), size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) continue;
    if (vm::range_in_guest(reinterpret_cast<uint64_t>(p), size)) return p;
    munmap(p, size);
  }
  return nullptr;
}

template <typename Fn>
static std::string capture_missing_log(Fn&& fn, bool& ok) {
  ok = false;
  int pfd[2] = {-1, -1};
  if (pipe(pfd) != 0) return {};
  const int saved_fd = dup(kLogFd);
  if (dup2(pfd[1], kLogFd) < 0) {
    close(pfd[0]);
    close(pfd[1]);
    if (saved_fd >= 0) close(saved_fd);
    return {};
  }
  close(pfd[1]);
  const uint32_t saved_mask = g_log_mask;
  g_log_mask = static_cast<uint32_t>(Log::kMissing);
  fn();
  g_log_mask = saved_mask;
  if (saved_fd >= 0) {
    dup2(saved_fd, kLogFd);
    close(saved_fd);
  } else {
    close(kLogFd);
  }
  std::string out;
  char buf[1024];
  for (;;) {
    ssize_t n = read(pfd[0], buf, sizeof buf);
    if (n <= 0) break;
    out.append(buf, static_cast<size_t>(n));
  }
  close(pfd[0]);
  ok = true;
  return out;
}

// A package's daemon, as iokit_package.h has it speak: it refuses clients of type 7, and of
// its methods 1 answers with what it was given turned around, 2 with an error of its own,
// 3 by going away and 4 with more than was asked for.
static constexpr int32_t kPackageRefusal = static_cast<int32_t>(0xe00002c1);  // kIOReturnNotPrivileged
static constexpr int32_t kPackageError = static_cast<int32_t>(0xe00002bc);    // kIOReturnError
static std::atomic<int> g_package_clients{0}, g_package_ended{0};

static void package_daemon_client(int fd) {
  using namespace iokit_package;
  bool opened = false;
  for (;;) {
    Header h;
    if (!recv_all(fd, &h, sizeof h) || h.magic != kMagic || h.scalars > kMaxScalars || h.bytes > kMaxBytes) break;
    std::vector<uint64_t> scalars(h.scalars);
    std::string bytes(h.bytes, 0);
    if (!recv_all(fd, scalars.data(), 8 * scalars.size()) || !recv_all(fd, bytes.data(), bytes.size())) break;
    Answer a = {kMagic, 0, 0, 0};
    std::vector<uint64_t> out_scalars;
    std::string out_bytes;
    if (h.kind == kOpen && !opened) {
      opened = true;
      if (bytes != "org_example_Driver" || h.pid != 4242) a.result = kPackageError;
      else if (h.code == 7) a.result = kPackageRefusal;
      else ++g_package_clients;
    } else if (h.kind == kMethod && opened && h.code == 1) {
      out_scalars.assign(scalars.rbegin(), scalars.rend());
      out_scalars.resize(std::min<size_t>(out_scalars.size(), h.scalars_wanted));
      out_bytes.assign(bytes.rbegin(), bytes.rend());
      out_bytes.resize(std::min<size_t>(out_bytes.size(), h.bytes_wanted));
    } else if (h.kind == kMethod && opened && h.code == 2) {
      a.result = kPackageError;
    } else if (h.kind == kMethod && opened && h.code == 4) {
      out_bytes.assign(size_t{h.bytes_wanted} + 1, 'x');
    } else {
      break;  // method 3, and whatever is not the protocol
    }
    a.scalars = static_cast<uint32_t>(out_scalars.size());
    a.bytes = static_cast<uint32_t>(out_bytes.size());
    if (!send_all(fd, &a, sizeof a) || !send_all(fd, out_scalars.data(), 8 * out_scalars.size()) ||
        !send_all(fd, out_bytes.data(), out_bytes.size()))
      break;
  }
  close(fd);
  ++g_package_ended;
}

static void test_package_service(const char* root) {
  constexpr int32_t kUnsupported = static_cast<int32_t>(0xe00002c7);
  std::string match, type0, type7;
  putCStr(match, "<dict><key>IOProviderClass</key><string>org_example_Driver</string></dict>");
  put32(type0, 0);
  put32(type7, 7);
  const uint64_t svc = ask_port(2873, mig::Kobj::kIoObject, 0, match);  // io_service_get_matching_service
  expect("a package's service is matched", svc != ~0ull, 1);
  if (svc == ~0ull) return;
  // A class the system has is not a package's to publish: the fixture's own node still answers.
  std::string taken;
  putCStr(taken, "<dict><key>IOProviderClass</key><string>TestService</string></dict>");
  const uint64_t own = ask_port(2873, mig::Kobj::kIoObject, 0, taken);
  const uint64_t own_conn = own == ~0ull ? ~0ull : ask_port(2862, mig::Kobj::kIoObject, own, type0);
  expect("the system's class stays the system's",
         own_conn == ~0ull ? -1 : call_method(own_conn, 1, {}, nullptr, 0, 0).ret, kUnsupported);

  // No daemon yet: the client is told, at once.
  auto open_ret = [&](const std::string& type) {
    return ask(2862, static_cast<uint32_t>(svc), type, nullptr, mig::Kobj::kIoObject);
  };
  expect("open without its daemon", open_ret(type0), iokit_package::kNotReady);

  const std::string sock = std::string(root) + "/pkg.sock";
  int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  sockaddr_un un = {};
  un.sun_family = AF_UNIX;
  snprintf(un.sun_path, sizeof un.sun_path, "%s", sock.c_str());
  if (listener < 0 || bind(listener, reinterpret_cast<sockaddr*>(&un), sizeof un) != 0 || listen(listener, 8) != 0) {
    // Android's shell user may not make a socket in /data/local/tmp. The app's user may
    // (as it is run with IDROID_TARGET=app), and so may a Linux machine's.
    if (errno == EACCES || errno == EPERM) {
      printf("skip a package's daemon: no socket may be bound in %s\n", root);
      if (listener >= 0) close(listener);
      return;
    }
    expect("the test daemon's socket", -1, 0);
    return;
  }
  std::thread daemon([listener] {
    for (;;) {
      int fd = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
      if (fd < 0) return;
      std::thread(package_daemon_client, fd).detach();
    }
  });

  expect("the daemon refuses a client", open_ret(type7), kPackageRefusal);
  const uint64_t conn = ask_port(2862, mig::Kobj::kIoObject, svc, type0);
  expect("open a package's service", conn == ~0ull ? -1 : 0, 0);
  if (conn != ~0ull) {
    // (scalars, a structure) in and out, in line.
    mig::ReplySpec r = call_method(conn, 1, {3, 4, 5}, "abc", 3, 16, 2);
    const std::string payload(r.payload.begin(), r.payload.end());
    expect("method of a package's service", r.ret, 0);
    expect("its structure", inbandFrom(payload) == "cba" ? 0 : -1, 0);
    uint64_t first = 0, second = 0;
    if (payload.size() >= 8 + 4 + 16) {
      memcpy(&first, payload.data() + 12, 8);
      memcpy(&second, payload.data() + 20, 8);
    }
    expect("its scalars", u32At(payload, 8) == 2 && first == 5 && second == 4 ? 0 : -1, 0);

    // A structure too large to pass in line, both ways.
    const size_t big = 6000;
    char* in = static_cast<char*>(alloc_guest_ool(big));
    char* out = static_cast<char*>(alloc_guest_ool(big));
    if (in && out) {
      for (size_t i = 0; i < big; ++i) in[i] = static_cast<char>('a' + i % 26);
      r = call_method(conn, 1, {}, nullptr, 0, 0, 0, reinterpret_cast<uint64_t>(out), big, false,
                      reinterpret_cast<uint64_t>(in), big);
      bool turned = r.ret == 0;
      for (size_t i = 0; i < big && turned; ++i) turned = out[i] == in[big - 1 - i];
      expect("a large structure in and out", turned ? 0 : -1, 0);
    } else {
      expect("guest memory for a large structure", -1, 0);
    }

    expect("the daemon's own error", call_method(conn, 2, {}, nullptr, 0, 0).ret, kPackageError);
    expect("an asynchronous method is not passed on",
           call_method(conn, 1, {}, nullptr, 0, 0, 0, 0, 0, true).ret, kUnsupported);
    expect("more than was asked for", call_method(conn, 4, {}, nullptr, 0, 8).ret, iokit_package::kIPCError);
    expect("after a wrong answer the connection is lost", call_method(conn, 1, {}, nullptr, 0, 0).ret,
           iokit_package::kNotAttached);
  }

  // A daemon that goes away in the middle of a call, and a client that closes.
  const uint64_t second = ask_port(2862, mig::Kobj::kIoObject, svc, type0);
  if (second != ~0ull) {
    expect("the daemon goes away", call_method(second, 3, {}, nullptr, 0, 0).ret, iokit_package::kNotAttached);
    expect("and stays away", call_method(second, 1, {}, nullptr, 0, 0).ret, iokit_package::kNotAttached);
  }
  const uint64_t third = ask_port(2862, mig::Kobj::kIoObject, svc, type0);
  if (third != ~0ull) {
    const int ended = g_package_ended.load();
    expect("close a package's service", ask(2816, static_cast<uint32_t>(third), {}, nullptr, mig::Kobj::kIoConnect), 0);
    for (int i = 0; i < 200 && g_package_ended.load() == ended; ++i) usleep(5000);
    expect("the daemon sees the client's end", g_package_ended.load() > ended ? 0 : -1, 0);
    expect("a closed connection", call_method(third, 1, {}, nullptr, 0, 0).ret, iokit_package::kNotAttached);
  }
  expect("clients the daemon accepted", g_package_clients.load(), 3);

  shutdown(listener, SHUT_RDWR);
  close(listener);
  daemon.join();
  unlink(sock.c_str());
}

static void test_aks_ref_key_dispatch() {
  constexpr int32_t kBadArg = static_cast<int32_t>(0xe00002c2);
  constexpr int32_t kNoSpace = static_cast<int32_t>(0xe00002db);
  constexpr int32_t kUnsupported = static_cast<int32_t>(0xe00002c7);

  std::string match, type;
  putCStr(match, "<dict><key>IOProviderClass</key><string>AppleKeyStore</string></dict>");
  put32(type, 0);
  const uint64_t svc = ask_port(2873, mig::Kobj::kIoObject, 0, match);  // io_service_get_matching_service
  const uint64_t aks_conn = svc == ~0ull ? ~0ull : ask_port(2862, mig::Kobj::kIoObject, svc, type);
  expect("AppleKeyStore opened", aks_conn != ~0ull, 1);
  if (aks_conn == ~0ull) return;

  using namespace aks;
  auto der_s = [](const char* s) { std::vector<uint8_t> v; write_utf8(v, s); return v; };
  auto der_i = [](int64_t n) { std::vector<uint8_t> v; write_int(v, n); return v; };
  auto der_o = [](const uint8_t* p, size_t n) { std::vector<uint8_t> v; write_octet(v, p, n); return v; };
  auto der_d = [](std::vector<std::pair<const char*, std::vector<uint8_t>>> kvs) {
    std::vector<std::vector<uint8_t>> es;
    for (const auto& kv : kvs) es.push_back(make_dict_entry(kv.first, kv.second.data(), kv.second.size()));
    std::vector<uint8_t> out;
    write_dict(out, std::move(es));
    return out;
  };
  const auto ed = der_d({{"acl", der_d({{"dacl", {0x01, 0x01, 0xff}}})}});
  const auto create_in = der_d({{"o", der_s("oc")}, {"bc", der_i(10)}, {"kt", der_i(0)}, {"ed", ed}});

  // Async rejection, bad argument checks, and undersized inband output
  expect("AKS selector 43 async returns kIOReturnUnsupported",
         call_method(aks_conn, 43, {0}, create_in.data(), create_in.size(), 1024, 0, 0, 0, true).ret,
         kUnsupported);
  expect("AKS selector 43 missing keybag scalar returns kIOReturnBadArgument",
         call_method(aks_conn, 43, {}, create_in.data(), create_in.size(), 1024).ret, kBadArg);
  expect("AKS selector 43 empty input returns kIOReturnBadArgument",
         call_method(aks_conn, 43, {0}, nullptr, 0, 1024).ret, kBadArg);
  expect("AKS selector 43 short inband returns kIOReturnNoSpace",
         call_method(aks_conn, 43, {0}, create_in.data(), create_in.size(), 8).ret, kNoSpace);

  // Inband create + OOL encrypt + OOL decrypt round-trip (libaks uses 32 KiB OOL output)
  auto c_rep = call_method(aks_conn, 43, {0}, create_in.data(), create_in.size(), 1024);
  expect("AKS selector 43 inband create succeeds", c_rep.ret, 0);
  uint32_t blob_len = 0;
  if (c_rep.payload.size() >= 4) memcpy(&blob_len, c_rep.payload.data(), 4);
  if (c_rep.ret != 0 || 4 + blob_len > c_rep.payload.size()) {
    expect("AKS selector 43 create payload well-formed", 0, 1);
    return;
  }
  std::vector<uint8_t> blob(c_rep.payload.begin() + 4, c_rep.payload.begin() + 4 + blob_len);

  void* ool = alloc_guest_ool(0x8000);
  expect("guest OOL buffer mapped inside guest range", ool != nullptr, 1);

  const uint8_t secret[] = "BITWARDEN_BULK_KEY_32BYTES_TEST!";
  const auto enc_in = der_d({{"o", der_s("oe")}, {"rk", blob}, {"d", der_o(secret, 32)}});
  expect("AKS selector 43 short OOL returns kIOReturnNoSpace",
         call_method(aks_conn, 43, {0}, enc_in.data(), enc_in.size(), 0, 0,
                     ool ? reinterpret_cast<uint64_t>(ool) : 0x200000000ull, 8)
             .ret,
         kNoSpace);
  expect("AKS selector 43 null OOL address with non-zero size returns kIOReturnBadArgument",
         call_method(aks_conn, 43, {0}, enc_in.data(), enc_in.size(), 0, 0, 0, 0x8000).ret, kBadArg);
  expect("AKS selector 43 non-guest OOL address returns kIOReturnBadArgument",
         call_method(aks_conn, 43, {0}, enc_in.data(), enc_in.size(), 0, 0, 0x1000ull, 0x8000).ret,
         kBadArg);

  // OOL input validation: pass valid inband alongside invalid OOL inputs so rejection is
  // distinguished from silently ignoring bad OOL input fields.
  expect("AKS selector 43 null OOL input returns kIOReturnBadArgument",
         call_method(aks_conn, 43, {0}, create_in.data(), create_in.size(), 1024, 0, 0, 0, false, 0, 16)
             .ret,
         kBadArg);
  expect("AKS selector 43 non-guest OOL input returns kIOReturnBadArgument",
         call_method(aks_conn, 43, {0}, create_in.data(), create_in.size(), 1024, 0, 0, 0, false,
                     0x1000ull, 16)
             .ret,
         kBadArg);
  expect("AKS selector 43 oversized OOL input returns kIOReturnBadArgument",
         call_method(aks_conn, 43, {0}, create_in.data(), create_in.size(), 1024, 0, 0, 0, false,
                     ool ? reinterpret_cast<uint64_t>(ool) : 0x200000000ull, (64ull << 20) + 1)
             .ret,
         kBadArg);

  if (ool) {
    // Fault-safe guest memory checks: PROT_NONE OOL input and PROT_READ OOL output fail cleanly
    expect("protect OOL buffer PROT_NONE", mprotect(ool, 0x8000, PROT_NONE), 0);
    expect("AKS selector 43 inaccessible OOL input returns kIOReturnBadArgument",
           call_method(aks_conn, 43, {0}, create_in.data(), create_in.size(), 1024, 0, 0, 0, false,
                       reinterpret_cast<uint64_t>(ool), 16)
               .ret,
           kBadArg);
    expect("protect OOL buffer PROT_READ", mprotect(ool, 0x8000, PROT_READ), 0);
    expect("AKS selector 43 read-only OOL output returns kIOReturnBadArgument",
           call_method(aks_conn, 43, {0}, enc_in.data(), enc_in.size(), 0, 0,
                       reinterpret_cast<uint64_t>(ool), 0x8000)
               .ret,
           kBadArg);
    expect("restore OOL buffer PROT_READ|PROT_WRITE", mprotect(ool, 0x8000, PROT_READ | PROT_WRITE), 0);

    // Valid guest OOL input create round-trip
    memcpy(ool, create_in.data(), create_in.size());
    auto ool_in_rep = call_method(aks_conn, 43, {0}, nullptr, 0, 1024, 0, 0, 0, false,
                                  reinterpret_cast<uint64_t>(ool), create_in.size());
    uint32_t ool_in_blob_len = 0;
    if (ool_in_rep.payload.size() >= 4) memcpy(&ool_in_blob_len, ool_in_rep.payload.data(), 4);
    expect("AKS selector 43 valid guest OOL input create succeeds",
           ool_in_rep.ret == 0 && ool_in_blob_len > 0 && 4 + ool_in_blob_len <= ool_in_rep.payload.size(), 1);

    auto e_rep = call_method(aks_conn, 43, {0}, enc_in.data(), enc_in.size(), 0, 0,
                             reinterpret_cast<uint64_t>(ool), 0x8000);
    uint64_t e_ool_len = 0;
    if (e_rep.payload.size() >= 16) memcpy(&e_ool_len, e_rep.payload.data() + e_rep.payload.size() - 8, 8);
    expect("AKS selector 43 OOL encrypt succeeds", e_rep.ret == 0 && e_ool_len > 32 && e_ool_len <= 0x8000, 1);

    if (e_rep.ret == 0 && e_ool_len > 32 && e_ool_len <= 0x8000) {
      std::vector<uint8_t> cipher(static_cast<uint8_t*>(ool), static_cast<uint8_t*>(ool) + e_ool_len);
      const auto dec_in = der_d({{"o", der_s("od")}, {"rk", blob}, {"d", cipher}});
      auto d_rep = call_method(aks_conn, 43, {0}, dec_in.data(), dec_in.size(), 0, 0,
                               reinterpret_cast<uint64_t>(ool), 0x8000);
      uint64_t d_ool_len = 0;
      if (d_rep.payload.size() >= 16) memcpy(&d_ool_len, d_rep.payload.data() + d_rep.payload.size() - 8, 8);
      DerView plain;
      expect("AKS selector 43 OOL decrypt recovers exact plaintext",
             d_rep.ret == 0 && d_ool_len <= 0x8000 &&
                 read_exact_tlv({static_cast<uint8_t*>(ool), static_cast<size_t>(d_ool_len)}, kTagOctet, plain) &&
                 plain.len == 32 && memcmp(plain.data, secret, 32) == 0,
             1);
    }
    munmap(ool, 0x8000);
  }

  // Verify --log missing redacts raw body bytes on AppleKeyStore selectors 10, 11, and 43
  {
    bool cap_ok = false;
    const uint8_t wrap_secret[16] = {'S', 'E', 'C', 'R', 'E', 'T', '_', 'A',
                                     'K', 'S', '1', '0', 'K', 'E', 'Y', '!'};
    std::vector<uint8_t> unwrap_in;
    int32_t w_ret = -1, u_ret = -1, e43_ret = -1;
    std::string logged = capture_missing_log(
        [&] {
          auto w_rep = call_method(aks_conn, 10, {0, 10, 0}, wrap_secret, sizeof wrap_secret, 128, 1);
          w_ret = w_rep.ret;
          if (w_rep.ret == 0 && w_rep.payload.size() >= 4) {
            uint32_t wlen = 0;
            memcpy(&wlen, w_rep.payload.data(), 4);
            if (4 + wlen <= w_rep.payload.size())
              unwrap_in.assign(w_rep.payload.begin() + 4, w_rep.payload.begin() + 4 + wlen);
          }
          if (!unwrap_in.empty())
            u_ret = call_method(aks_conn, 11, {0, 10}, unwrap_in.data(), unwrap_in.size(), 128, 0).ret;
          e43_ret = call_method(aks_conn, 43, {0}, enc_in.data(), enc_in.size(), 1024).ret;
        },
        cap_ok);
    expect("AKS log capture pipe succeeded", cap_ok, 1);
    expect("AKS wrap/unwrap/ref-key calls under --log missing succeeded",
           w_ret == 0 && u_ret == 0 && e43_ret == 0, 1);
    expect("AKS selectors 10/11/43 redact raw body bytes in --log missing",
           logged.find("io_connect_method body") == std::string::npos &&
               logged.find("53 45 43 52 45 54") == std::string::npos &&
               logged.find("42 49 54 57 41 52") == std::string::npos &&
               logged.find("AppleKeyStore type 0 selector 10") != std::string::npos &&
               logged.find("AppleKeyStore type 0 selector 11") != std::string::npos &&
               logged.find("AppleKeyStore type 0 selector 43") != std::string::npos,
           1);
  }

  // Unknown AKS selector 43 op and non-symmetric key type return kIOReturnUnsupported
  const auto bad_op = der_d({{"o", der_s("osgn")}});
  expect("AKS selector 43 unknown op returns kIOReturnUnsupported",
         call_method(aks_conn, 43, {0}, bad_op.data(), bad_op.size(), 256).ret, kUnsupported);
  const auto ec_create = der_d({{"o", der_s("oc")}, {"bc", der_i(13)}, {"kt", der_i(4)}});
  expect("AKS selector 43 non-symmetric key type returns kIOReturnUnsupported",
         call_method(aks_conn, 43, {0}, ec_create.data(), ec_create.size(), 256).ret, kUnsupported);
}

// The directory main() made for this run: tmpfile() would look for Android's, which the
// Linux machine that runs this static binary does not have.
static const char* g_scratch;

// io_connect_method with a struct in and room for `room` bytes out, with the log taken: the
// request's body must not be in it, and a reply never exceeds the room.
static int32_t acm_call(uint64_t conn, const std::string& command, uint32_t room,
                        std::string& reply, std::string& logged) {
  std::string rq_data;
  put32(rq_data, 0);  // selector
  put32(rq_data, 0);  // no scalars
  put32(rq_data, static_cast<uint32_t>(command.size()));
  rq_data += command;
  while (rq_data.size() & 3) rq_data.push_back(0);
  rq_data.append(16, 0);  // no out-of-line input
  put32(rq_data, room);
  put32(rq_data, 0);      // no scalar output
  rq_data.append(16, 0);  // no out-of-line output
  mig::Request rq{};
  rq.id = 2865;
  rq.kobj_data = conn;
  rq.data = rq.body = reinterpret_cast<const uint8_t*>(rq_data.data());
  rq.data_size = static_cast<uint32_t>(rq_data.size());
  rq.size = 24 + rq.data_size;
  mig::ReplySpec out;
  char name[path::kMax];
  snprintf(name, sizeof name, "%s/log.XXXXXX", g_scratch);
  const int capture_fd = mkstemp(name);
  FILE* capture = capture_fd < 0 ? nullptr : fdopen(capture_fd, "w+");
  if (!capture) return 0x7fffffff;
  unlink(name);
  const int saved_fd = dup(kLogFd);
  const uint32_t saved_mask = g_log_mask;
  dup2(fileno(capture), kLogFd);
  g_log_mask = static_cast<uint32_t>(Log::kMissing);
  const bool served = iokit::serve(mig::Kobj::kIoConnect, rq, out);
  g_log_mask = saved_mask;
  dup2(saved_fd, kLogFd);
  close(saved_fd);
  logged.clear();
  rewind(capture);
  char buf[512];
  for (size_t n; (n = fread(buf, 1, sizeof buf, capture)) > 0;) logged.append(buf, n);
  fclose(capture);
  reply.assign(out.payload.begin(), out.payload.end());
  return served ? out.ret : 0x7fffffff;
}

static void test_credential_manager() {
  std::string match, type;
  putCStr(match, "<dict><key>IOProviderClass</key><string>AppleCredentialManager</string></dict>");
  put32(type, 0);
  const uint64_t node = ask_port(2802, mig::Kobj::kIoIterator, ask_port(2804, mig::Kobj::kIoObject, 0, match));
  const uint64_t conn = ask_port(2862, mig::Kobj::kIoObject, node, type);
  if (node == ~0ull || conn == ~0ull) {
    expect("open the credential manager", 0, 1);
    return;
  }
  std::string reply, logged;
  auto command = [](uint8_t id) { return std::string("DRCS") + static_cast<char>(id) + std::string("\0\0\x02", 3); };
  expect("add credential", acm_call(conn, command(0x05) + "SECRETMARKER", 0, reply, logged), 0);
  expect("its command id is logged", logged.find("ACM command 0x5") != std::string::npos, 1);
  expect("its body is not", logged.find("53 45 43 52 45 54") != std::string::npos ||
                                logged.find("SECRET") != std::string::npos, 0);
  for (uint8_t id : {0x19, 0x29}) {
    expect("no room for a value", acm_call(conn, command(id), 2, reply, logged),
           static_cast<int32_t>(0xe00002db));  // kIOReturnNoSpace
    expect("room for a value", acm_call(conn, command(id), 4, reply, logged), 0);
  }
}

// Threads that look services up and open them all at once, from the process's first call on, which
// loads the registry: each gets its own iterator and its own connection, to the service it asked for.
static constexpr int kThreads = 8, kRounds = 4000;
static std::atomic<int> g_ready{0}, g_wrong_match{0}, g_wrong_connection{0};
static void* use_services(void* arg) {
  const uint64_t node = reinterpret_cast<uintptr_t>(arg) & 1;  // the root or the service
  std::string match, type;
  putCStr(match, "<dict><key>IOProviderClass</key><string>TestService</string></dict>");
  put32(type, 0);
  g_ready.fetch_add(1);
  while (g_ready.load() < kThreads) {}
  for (int i = 0; i < kRounds; ++i) {
    const uint64_t iter = ask_port(2804, mig::Kobj::kIoObject, 0, match);  // io_service_get_matching_services
    if (ask_port(2802, mig::Kobj::kIoIterator, iter) != 1) ++g_wrong_match;  // io_iterator_next
    const uint64_t conn = ask_port(2862, mig::Kobj::kIoObject, node, type);  // io_service_open_extended
    if (ask_port(2817, mig::Kobj::kIoConnect, conn) != node) ++g_wrong_connection;  // io_connect_get_service
  }
  return nullptr;
}

static void test_swap() {
  using Result = gpulink::SwapResult;
  auto check = [](bool ready, bool shown, bool copy, bool signaled, Result want, int calls) {
    int order = 0;
    auto got = gpulink::run_swap(
        [&] { order = order * 10 + 1; return ready; },
        [&](uint64_t* copied) {
          order = order * 10 + 2;
          *copied = copy;
          return shown;
        },
        [&] { order = order * 10 + 3; return signaled; });
    expect("swap result", static_cast<int32_t>(got), static_cast<int32_t>(want));
    expect("swap call order", order, calls);
  };
  check(false, true, true, true, Result::WaitFailed, 1);
  check(true, false, true, true, Result::Panel, 12);
  check(true, true, false, true, Result::Held, 12);
  check(true, true, true, false, Result::Copied, 123);
  check(true, true, true, true, Result::Released, 123);
}

// AppleKeyStore selector 17 (aks_get_device_state) and 35 (aks_get_extended_device_state, read by
// SpringBoard) answer the same DER set, sls = 3: a device without a passcode.
static void test_keystore() {
  std::string match, type;
  putCStr(match, "<dict><key>IOProviderClass</key><string>AppleKeyStore</string></dict>");
  put32(type, 0);
  const uint64_t iter = ask_port(2804, mig::Kobj::kIoObject, 0, match);
  const uint64_t node = ask_port(2802, mig::Kobj::kIoIterator, iter);
  expect("find AppleKeyStore", node == ~0ull ? -1 : 0, 0);
  if (node == ~0ull) return;
  const uint64_t conn = ask_port(2862, mig::Kobj::kIoObject, node, type);
  expect("open AppleKeyStore", conn == ~0ull ? -1 : 0, 0);
  if (conn == ~0ull) return;
  auto call = [&](uint32_t selector, uint32_t inband_out, std::string* payload) {
    std::string req;
    put32(req, selector);
    put32(req, 1);
    put64(req, 1);  // the keybag handle
    put32(req, 0);
    put64(req, 0);  // ool_input
    put64(req, 0);  // ool_input_size
    put32(req, inband_out);
    put32(req, 0);  // scalar_out
    put64(req, 0);  // ool_addr
    put64(req, 0);  // ool_out
    return ask(2865, static_cast<uint32_t>(conn), req, payload, mig::Kobj::kIoConnect);
  };
  const std::string sls("\x31\x0a\x30\x08\x0c\x03sls\x02\x01\x03", 12);
  std::string p17, p35;
  expect("AppleKeyStore device state", call(17, 64, &p17), 0);
  expect("AppleKeyStore device state is sls=3", inbandFrom(p17) == sls, 1);
  expect("AppleKeyStore extended device state", call(35, 4096, &p35), 0);
  expect("AppleKeyStore extended device state is sls=3", inbandFrom(p35) == sls, 1);
  expect("AppleKeyStore selectors 17 and 35 reply alike", inbandFrom(p17) == inbandFrom(p35), 1);
}

static void test_surface_copyout() {
  std::string match;
  putCStr(match, "<dict><key>IOProviderClass</key><string>IOSurfaceRoot</string></dict>");
  const uint64_t iter = ask_port(2804, mig::Kobj::kIoObject, 0, match);
  const uint64_t node = ask_port(2802, mig::Kobj::kIoIterator, iter);
  const uint64_t conn = ask_port(2862, mig::Kobj::kIoObject, node, std::string(4, '\0'));
  expect("open IOSurfaceRoot", conn != ~0ull, 1);
  if (conn == ~0ull) return;
  auto read_value = [&](uint64_t dst, size_t cap, std::string* payload = nullptr) {
    std::string req;
    put32(req, 10);  // IOSurfaceGetValue
    put32(req, 0);   // input scalars
    put32(req, 0);   // inband input
    put64(req, 0);   // out-of-line input
    put64(req, 0);
    put32(req, 0);   // inband output capacity
    put32(req, 0);   // output scalars
    put64(req, dst);
    put64(req, cap);
    return ask(2865, static_cast<uint32_t>(conn), req, payload, mig::Kobj::kIoConnect);
  };
  const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
  void* mem = mmap(reinterpret_cast<void*>(vm::kAllocHint), page * 2,
                   PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  const uint64_t dst = reinterpret_cast<uint64_t>(mem);
  const bool mapped = mem != MAP_FAILED && vm::range_in_guest(dst, page * 2);
  expect("map guest copyout pages", mapped, 1);
  if (!mapped) {
    if (mem != MAP_FAILED) munmap(mem, page * 2);
    return;
  }
  std::string payload;
  expect("surface OOL reply to writable page", read_value(dst, page, &payload), 0);
  expect("surface OOL reply bytes", memcmp(mem, iosurface::g_reply.data(), 4) == 0, 1);
  uint64_t written = 0;
  if (payload.size() == 16) memcpy(&written, payload.data() + 8, sizeof written);
  expect("surface OOL reply reports written size", written == 4, 1);
  memset(mem, 0x5a, 4);
  expect("surface OOL reply rejects short capacity", read_value(dst, 3),
         static_cast<int32_t>(0xe00002db));  // kIOReturnNoSpace
  expect("short capacity leaves destination unchanged", *static_cast<uint32_t*>(mem) == 0x5a5a5a5a, 1);
  expect("surface OOL reply rejects address outside guest range", read_value(1, page),
         static_cast<int32_t>(0xe00002c2));  // kIOReturnBadArgument
  for (int mode = 0; mode < 3; ++mode) {
    const pid_t child = fork();
    if (child == 0) {
      if (mode == 2) {
        if (munmap(mem, page * 2)) _exit(2);
      } else if (mprotect(mem, page * 2, mode == 0 ? PROT_NONE : PROT_READ)) {
        _exit(2);
      }
      _exit(read_value(dst, page) == static_cast<int32_t>(0xe00002c2) ? 0 : 1);
    }
    int status = 0;
    expect(mode == 0 ? "surface PROT_NONE copyout returns an error without a signal" :
           mode == 1 ? "surface read-only copyout returns an error without a signal" :
                       "surface unmapped copyout returns an error without a signal",
           child > 0 && waitpid(child, &status, 0) == child && status == 0, 1);
  }
  iosurface::g_reply.clear();
  expect("empty surface OOL reply does not touch destination", read_value(1, page), 0);
  munmap(mem, page * 2);
}
int main() {
  test_swap();
  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char root[path::kMax];
  snprintf(root, sizeof root, "%s/iokittest.XXXXXX", tmp);
  if (!mkdtemp(root)) {
    perror("mkdtemp");
    return 2;
  }
  char dir[path::kMax], file[path::kMax];
  snprintf(dir, sizeof dir, "%s/System/Library/Caches/idroid", root);
  std::string mk = std::string("mkdir -p ") + dir;
  if (system(mk.c_str()) != 0) {
    fprintf(stderr, "mkdir -p failed\n");
    return 2;
  }
  snprintf(file, sizeof file, "%s/registry.bin", dir);

  // A property fixture, desktop HID services, framebuffer, Camera2 bridge, battery,
  // AppleARMPE, and DeviceTree root, in registry iterator order.
  Val service = Val::dictOf({
      {"name", Val("chosen")},
      {"class", Val("TestService")},
      {"chain", Val::arrOf({Val("TestService"), Val("IOService"), Val("IORegistryEntry"), Val("OSObject")})},
      {"id", Val(2)},
      {"planes", Val(1)},
      {"props", Val::dictOf({
          {"display-scale", Val::data(std::string("\x03\0\0\0", 4))},
          {"Numeric", Val(100)},
          {"Flag", Val(true)},
          {"Text", Val("hello")},
          {"Blob", Val::data(std::string("\x01\x02", 2))},
      })},
      {"children", Val::arrOf({})},
  });
  Val fb = Val::dictOf({
      {"name", Val("disp0")},
      {"class", Val("IOMobileFramebufferShim")},
      {"chain", Val::arrOf({Val("IOMobileFramebufferShim"), Val("IOService"), Val("IORegistryEntry"), Val("OSObject")})},
      {"id", Val(7)},
      {"planes", Val(1)},
      {"props", Val::dictOf({})},
      {"children", Val::arrOf({})},
  });
  Val camera = Val::dictOf({
      {"name", Val("iDroidCamera")}, {"class", Val("AppleCamera")}, {"id", Val(5)},
      {"chain", Val::arrOf({Val("AppleCamera"), Val("IOService")})},
  });
  Val powerSource = Val::dictOf({
      {"name", Val("AppleSmartBattery")}, {"class", Val("AppleSmartBattery")}, {"id", Val(6)},
      {"planes", Val(1)},
      {"chain", Val::arrOf({Val("AppleSmartBattery"), Val("IOPMPowerSource"), Val("IOService")})},
      {"props", Val::dictOf({})},
      {"children", Val::arrOf({})},
  });
  Val platform = Val::dictOf({
      {"name", Val("D27AP")},
      {"class", Val("AppleARMPE")},
      {"chain", Val::arrOf({Val("AppleARMPE"), Val("IOPlatformExpert"), Val("IOService"),
                            Val("IORegistryEntry"), Val("OSObject")})},
      {"id", Val(8)},
      {"planes", Val(1)},
      {"props", Val::dictOf({
          {"IOPlatformSerialNumber", Val("F2LXJ0NN0D27")},
          {"IOPlatformUUID", Val("6B0E3C9A-1D27-4F2A-9C11-D27A00000001")},
          {"model", Val::data(std::string("iPhone14,7\0", 11))},
          {"compatible", Val::data(std::string("D27AP\0iPhone14,7\0AppleARM\0", 26))},
      })},
      {"children", Val::arrOf({})},
  });
  Val dtRoot = Val::dictOf({
      {"name", Val("device-tree")},
      {"class", Val("IOService")},
      {"chain", Val::arrOf({Val("IOService"), Val("IORegistryEntry"), Val("OSObject")})},
      {"id", Val(9)},
      {"planes", Val(2)},
      {"props", Val::dictOf({
          {"name", Val::data(std::string("device-tree\0", 12))},
      })},
      {"children", Val::arrOf({})},
  });
  Val surfaceRoot = Val::dictOf({
      {"name", Val("IOSurfaceRoot")},
      {"class", Val("IOSurfaceRoot")},
      {"chain", Val::arrOf({Val("IOSurfaceRoot"), Val("IOService"), Val("IORegistryEntry"), Val("OSObject")})},
      {"id", Val(10)},
      {"planes", Val(1)},
      {"props", Val::dictOf({})},
      {"children", Val::arrOf({})},
  });
  Val keystore = Val::dictOf({
      {"name", Val("AppleKeyStore")},
      {"class", Val("AppleKeyStore")},
      {"chain", Val::arrOf({Val("AppleKeyStore"), Val("IOService"), Val("IORegistryEntry"), Val("OSObject")})},
      {"id", Val(11)},
      {"planes", Val(1)},
      {"props", Val::dictOf({})},
      {"children", Val::arrOf({})},
  });
  // Where the credential manager's service is published.
  Val resources = Val::dictOf({
      {"name", Val("IOResources")}, {"class", Val("IOResources")}, {"id", Val(12)}, {"planes", Val(1)},
      {"chain", Val::arrOf({Val("IOResources"), Val("IOService")})},
  });
  Val rootVal = Val::dictOf({
      {"name", Val("Root")},
      {"class", Val("IORegistryEntry")},
      {"chain", Val::arrOf({Val("IORegistryEntry"), Val("OSObject")})},
      {"id", Val(1)},
      {"planes", Val(3)},
      {"props", Val::dictOf({})},
      {"children", Val::arrOf({service, hid_node("pointer", 3, 1, 2), hid_node("touchscreen", 4, 0xD, 4), fb, camera, powerSource, platform, dtRoot, surfaceRoot, keystore, resources})},
  });
  std::string registry = std::string("\xd3\x00\x00\x00", 4);
  encode(rootVal, true, registry);
  if (FILE* f = fopen(file, "wb")) {
    fwrite(registry.data(), 1, registry.size(), f);
    fclose(f);
  } else {
    fprintf(stderr, "cannot write %s\n", file);
    return 2;
  }

  // The packages' services (tools/fwprep/iokitsvc.go): one of a package's own, and two a
  // package may not publish, a class a node has and one every node stands for.
  auto package_service = [](const char* cls) {
    return Val::dictOf({{"class", Val(cls)}, {"socket", Val("/pkg.sock")},
                        {"props", Val::dictOf({{"IOClass", Val(cls)}, {"IOProviderClass", Val("IOResources")},
                                               {"IOMatchCategory", Val(cls)},
                                               {"IOUserClientClass", Val("org_example_UserClient")}})}});
  };
  std::string services = std::string("\xd3\x00\x00\x00", 4);
  encode(Val::dictOf({{"services", Val::arrOf({package_service("org_example_Driver"), package_service("TestService"),
                                               package_service("IOService")})}}),
         true, services);
  snprintf(file, sizeof file, "%s/package-services.bin", dir);
  if (FILE* f = fopen(file, "wb")) {
    fwrite(services.data(), 1, services.size(), f);
    fclose(f);
  } else {
    fprintf(stderr, "cannot write %s\n", file);
    return 2;
  }

  shm::init();
  iokit::init();
  iokit::init_panel_power();
  path::set_root(root);

  // The registry loads once per process. Check the camera's class chain on
  // separate boots, including a GPU available only to wallpaper providers.
  std::string cameraClass;
  putCStr(cameraClass, "AppleCamera");
  constexpr int32_t notFound = static_cast<int32_t>(0xe00002f0);
  for (bool excluded : {false, true}) {
    pid_t child = fork();
    if (child == 0) {
      gpu::available = true;
      gpu::excluded = excluded;
      _exit(ask(2860, 0, cameraClass) == (excluded ? notFound : 0) ? 0 : 1);
    }
    int status = 0;
    expect(excluded ? "camera excluded" : "camera accelerated",
           child > 0 && waitpid(child, &status, 0) == child && status == 0, 1);
  }

  // Run before the parent's first IOKit call so these threads race on load().
  pthread_t threads[kThreads];
  for (int i = 0; i < kThreads; ++i)
    pthread_create(&threads[i], nullptr, use_services, reinterpret_cast<void*>(static_cast<uintptr_t>(i)));
  for (pthread_t t : threads) pthread_join(t, nullptr);
  expect("threads at once: matches of another's iterator", g_wrong_match.load(), 0);
  expect("threads at once: connections to another's service", g_wrong_connection.load(), 0);

  g_scratch = root;
  test_credential_manager();

  expect("camera without GPU", ask(2860, 0, cameraClass), notFound);
  test_surface_copyout();

  std::string payload;
  // io_registry_entry_get_property_bytes (2812): a bool is "Yes"/"No", as XNU's
  // is_io_registry_entry_get_property_bytes makes it; a missing property is
  // kIOReturnNoResources; a buffer too small is kIOReturnIPCError, with nothing copied.
  std::string flag;
  putCStr(flag, "Flag");
  put32(flag, 16);
  expect("get_property_bytes bool", ask(2812, 1, flag, &payload), 0);
  if (payload.size() < 4 || u32At(payload, 0) != 4 || payload.substr(4, 4) != std::string("Yes\0", 4)) {
    printf("FAIL get_property_bytes bool: the payload is not Yes\\0\n");
    ++failures;
  }
  std::string scale;
  putCStr(scale, "display-scale");
  put32(scale, 4);
  expect("chosen display-scale", ask(2812, 1, scale, &payload), 0);
  if (payload.size() < 8 || u32At(payload, 0) != 4 || u32At(payload, 4) != 2) {
    printf("FAIL chosen display-scale: expected 2x\n");
    ++failures;
  }
  std::string miss;
  putCStr(miss, "Missing");
  put32(miss, 16);
  expect("get_property_bytes missing", ask(2812, 1, miss), kIOReturnNoResources);
  std::string text;
  putCStr(text, "Text");
  put32(text, 2);
  expect("get_property_bytes short buffer", ask(2812, 1, text), kIOReturnIPCError);

  test_touch_startup();
  test_keystore();
  test_aks_ref_key_dispatch();

  // Battery interest registration must succeed when the battery link is enabled even
  // before the first reading arrives (late host connection after wait_for_report timeout).
  {
    std::string interest;
    const char kType[] = "IOGeneralInterest";
    const uint32_t size = sizeof(kType);  // includes NUL
    const uint32_t padded = (size + 3) & ~3u;
    put32(interest, 0);
    put32(interest, size);
    interest.append(kType, size);
    interest.append(padded - size, '\0');
    put32(interest, 1);  // ref count
    put32(interest, 0x12345678);
    put32(interest, 0);

    std::string matchBattery;
    putCStr(matchBattery, "<dict><key>IOProviderClass</key><string>IOPMPowerSource</string></dict>");
    const uint64_t biter = ask_port(2804, mig::Kobj::kIoObject, 0, matchBattery);
    const uint64_t bnode = ask_port(2802, mig::Kobj::kIoIterator, biter);
    expect("battery node found", bnode != ~0ull, 1);

    mig::Request rq{};
    rq.id = 2869;  // io_service_add_interest_notification_64
    rq.kobj_data = bnode;
    rq.nports = 1;
    rq.ports[0] = 0x100;
    rq.data = reinterpret_cast<const uint8_t*>(interest.data());
    rq.data_size = static_cast<uint32_t>(interest.size());

    battery::g_enabled = false;
    battery::g_interest_calls = 0;
    mig::ReplySpec outDisabled;
    expect("battery interest disabled without report",
           iokit::serve(mig::Kobj::kIoObject, rq, outDisabled) && outDisabled.ret == 0 &&
               outDisabled.reply_notifier == 0 && battery::g_interest_calls == 0, 1);

    battery::g_enabled = true;
    battery::g_interest_calls = 0;
    mig::ReplySpec outEnabled;
    expect("battery interest enabled before first report",
           iokit::serve(mig::Kobj::kIoObject, rq, outEnabled) && outEnabled.ret == 0 &&
               outEnabled.reply_notifier == 0xBEEF && battery::g_interest_calls == 1, 1);
  }

  // macOS SwapEnd hardware cursor extraction with default panel geometry (g_panel_width/height == 0).
  memset(g_fake_cursor_bgra, 0, sizeof g_fake_cursor_bgra);
  g_fake_cursor_bgra[0] = 0x11;  // B
  g_fake_cursor_bgra[1] = 0x22;  // G
  g_fake_cursor_bgra[2] = 0x33;  // R
  g_fake_cursor_bgra[3] = 0x44;  // A
  g_test_mac = true;
  iokit::g_panel_width = 0;
  iokit::g_panel_height = 0;

  auto fb_opened = hid_request(2862, mig::Kobj::kIoObject, 4, 0);
  uint64_t fb_conn = 0;
  expect("open IOMobileFramebufferShim",
         (!fb_opened.ret && fb_opened.ports.size() == 1 &&
          ipc::kobject_of(fb_opened.ports[0], &fb_conn) != mig::Kobj::kNone) ? 0 : 1,
         0);

  // An unaligned in-band result puts padding before the scalar count, not after it.
  {
    std::string req, want;
    put32(req, 8);  // GetDisplaySize
    put32(req, 0);  // input scalars
    put32(req, 0);  // in-band input
    put64(req, 0); put64(req, 0);  // OOL input
    put32(req, 3); put32(req, 2);  // in-band and scalar output counts
    put64(req, 0); put64(req, 0);  // OOL output
    put32(want, 3);
    put32(want, 0);  // three zero bytes and one byte of padding
    put32(want, 2);
    put64(want, identity::get().panel_width);
    put64(want, identity::get().panel_height);
    put64(want, 0);  // OOL output size
    expect("GetDisplaySize", ask(2865, static_cast<uint32_t>(fb_conn), req, &payload, mig::Kobj::kIoConnect), 0);
    expect("padded method reply with scalars", payload == want, 1);
  }

  auto sendSwap = [&](const uint32_t ids[5], const int32_t dst[4], uint32_t mask) {
    std::string inband(0x2d0, '\0');
    memcpy(&inband[0x98], ids, 20);
    if (dst) {
      memcpy(&inband[0x11c], dst, 16);
      memcpy(&inband[0x14c], &mask, 4);
    } else {
      inband.resize(0xac);  // short state: surface IDs only, no rectangles or mask
    }
    std::string req;
    put32(req, 5);  // SwapEnd
    put32(req, 0);  // 0 input scalars
    put32(req, static_cast<uint32_t>(inband.size()));
    req.append(inband);
    while (req.size() & 3) req.push_back(0);
    put64(req, 0);  // ool_in
    put64(req, 0);  // ool_in_size
    put32(req, 0);  // inband_out
    put32(req, 0);  // scalar_out
    put64(req, 0);  // ool_addr
    put64(req, 0);  // ool_out
    return ask(2865, static_cast<uint32_t>(fb_conn), req, nullptr, mig::Kobj::kIoConnect);
  };

  const uint32_t c_ids[5] = {1, 0, 9, 0, 0};
  const int32_t c_dst1[4] = {100, 200, 128, 128};
  expect("SwapEnd cursor-only (no --panel)", sendSwap(c_ids, c_dst1, 2), 0);
  expect("cursor-only swap skipped present", g_changed_calls, 0);
  expect("cursor_image called once", g_cursor_rec.img_calls, 1);
  expect("cursor width", static_cast<int32_t>(g_cursor_rec.img_w), 128);
  expect("cursor pixel BGRA->RGBA",
         (g_cursor_rec.img_px0[0] == 0x33 && g_cursor_rec.img_px0[1] == 0x22 &&
          g_cursor_rec.img_px0[2] == 0x11 && g_cursor_rec.img_px0[3] == 0x44) ? 1 : 0,
         1);
  expect("cursor_pos x", g_cursor_rec.x, 100);
  expect("cursor_pos y", g_cursor_rec.y, 200);
  expect("cursor_pos fallback panel width", static_cast<int32_t>(g_cursor_rec.pw), 1170);
  expect("cursor_pos visible", g_cursor_rec.visible ? 1 : 0, 1);

  const uint32_t d_ids[5] = {2, 7, 0, 0, 0};
  const int32_t zero_dst[4] = {0, 0, 0, 0};
  expect("SwapEnd desktop-only preserves cursor", sendSwap(d_ids, zero_dst, 1), 0);
  expect("desktop swap ran present", g_changed_calls, 1);
  expect("cursor still visible after desktop swap", g_cursor_rec.visible ? 1 : 0, 1);

  const uint32_t move_ids[5] = {3, 7, 9, 0, 0};
  const int32_t c_dst2[4] = {120, 210, 128, 128};
  expect("SwapEnd cursor move with retained desktop ID", sendSwap(move_ids, c_dst2, 2), 0);
  expect("cursor move did not re-present desktop", g_changed_calls, 1);
  expect("cursor_image hashed skip", g_cursor_rec.img_calls, 1);
  expect("cursor_pos updated x", g_cursor_rec.x, 120);

  const uint32_t both_ids[5] = {4, 7, 9, 0, 0};
  expect("SwapEnd desktop and cursor", sendSwap(both_ids, c_dst1, 3), 0);
  expect("combined swap presented desktop", g_changed_calls, 2);
  expect("combined swap moved cursor", g_cursor_rec.x, 100);

  const uint32_t h_ids[5] = {5, 7, 0, 0, 0};
  expect("SwapEnd cursor hide", sendSwap(h_ids, zero_dst, 2), 0);
  expect("cursor hide did not re-present desktop", g_changed_calls, 2);
  expect("cursor hidden", g_cursor_rec.visible ? 1 : 0, 0);
  // Isolate the undrained queue. Each eventless desktop swap keeps one reference
  // while it waits (coalescing releases the superseded swap's reference), even if
  // its state is short or only another layer was pinned.
  pid_t child = fork();
  if (child == 0) {
    gpu::available = true;
    const int start = iosurface::desktop_refs;
    if (sendSwap(d_ids, zero_dst, 1) || iosurface::desktop_refs != start + 1) _exit(1);
    if (sendSwap(d_ids, nullptr, 0) || iosurface::desktop_refs != start + 1) _exit(2);
    const uint32_t other_layer[5] = {6, 7, 0, 9, 0};
    iosurface::fail_next_desktop_hold = true;
    if (sendSwap(other_layer, zero_dst, 1) || iosurface::desktop_refs != start + 1) _exit(3);
    _exit(0);
  }
  int status = 0;
  expect("eventless SwapEnd pins the queued surface once",
         child > 0 && waitpid(child, &status, 0) == child && status == 0, 1);
  g_test_mac = false;

  // Eventless swaps queued on show_swaps (e.g. macOS WindowServer with active GPU host)
  // drop superseded older eventless swaps and release their IOSurface holds immediately,
  // while preserving evented swaps and letting swaps_blank() drop queued eventless frames.
  {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
      int child_fail = 0;
      auto check_child = [&](const char* what, bool ok) {
        if (!ok) {
          printf("FAIL %s\n", what);
          fflush(stdout);
          ++child_fail;
        }
      };
      g_swap_main_tid = pthread_self();
      g_swap_track_presents = true;
      gpu::available = true;
      g_run_host_threads = true;
      g_test_mac = true;
      hostlink::g_changed_hook = [] {
        std::unique_lock<std::mutex> lock(g_swap_test_lock);
        if (g_swap_block_on_surface && !g_swap_presented.empty() &&
            g_swap_presented.back() == g_swap_block_on_surface) {
          g_swap_block_on_surface = 0;
          g_swap_blocked = true;
          g_swap_test_cv.notify_all();
          g_swap_test_cv.wait(lock, [] { return g_swap_release; });
        }
      };
      auto sendFrame = [&](uint32_t swap_id, uint32_t surf_id, uint32_t signal_port = 0, uint64_t signal_val = 1) {
        std::string inband(0x2d0, '\0');
        const uint32_t ids[5] = {swap_id, surf_id, 0, 0, 0};
        const uint32_t mask = 1;
        memcpy(&inband[0x98], ids, sizeof ids);
        memcpy(&inband[0x14c], &mask, sizeof mask);
        if (signal_port) {
          memcpy(&inband[0x2bc], &signal_port, sizeof signal_port);
          memcpy(&inband[0x78], &signal_val, sizeof signal_val);
        }
        std::string req;
        put32(req, 5);  // SwapEnd
        put32(req, 0);
        put32(req, static_cast<uint32_t>(inband.size()));
        req.append(inband);
        while (req.size() & 3) req.push_back(0);
        put64(req, 0);
        put64(req, 0);
        put32(req, 0);
        put32(req, 0);
        put64(req, 0);
        put64(req, 0);
        return ask(2865, static_cast<uint32_t>(fb_conn), req, nullptr, mig::Kobj::kIoConnect);
      };
      auto sendPower = [&](uint64_t on) {
        std::string req;
        put32(req, 12);  // RequestPowerChange
        put32(req, 1);   // 1 input scalar
        put64(req, on);
        put32(req, 0);   // 0 inband bytes
        put64(req, 0);
        put64(req, 0);
        put32(req, 0);
        put32(req, 0);
        put64(req, 0);
        put64(req, 0);
        return ask(2865, static_cast<uint32_t>(fb_conn), req, nullptr, mig::Kobj::kIoConnect);
      };
      auto arm_block = [&](uint32_t surf_id) {
        std::lock_guard<std::mutex> lock(g_swap_test_lock);
        g_swap_block_on_surface = surf_id;
        g_swap_blocked = false;
        g_swap_release = false;
      };
      auto wait_blocked = [&]() {
        std::unique_lock<std::mutex> lock(g_swap_test_lock);
        return g_swap_test_cv.wait_for(lock, std::chrono::seconds(2), [] { return g_swap_blocked; });
      };
      auto unblock = [&]() {
        {
          std::lock_guard<std::mutex> lock(g_swap_test_lock);
          g_swap_release = true;
        }
        g_swap_test_cv.notify_all();
      };
      auto wait_front = [&](uint32_t surf_id) {
        std::unique_lock<std::mutex> lock(g_swap_test_lock);
        return g_swap_test_cv.wait_for(lock, std::chrono::seconds(2), [&] {
          return !g_swap_presented.empty() && g_swap_presented.back() == surf_id &&
                 g_swap_surf_holds[surf_id - kSwapSurfBase].load(std::memory_order_acquire) == 1;
        });
      };
      auto holds_of = [](uint32_t surf_id) {
        return g_swap_surf_holds[surf_id - kSwapSurfBase].load(std::memory_order_acquire);
      };

      // A: Burst of eventless swaps while show_swaps is blocked coalesces to the latest frame.
      arm_block(100);
      check_child("enqueue first eventless swap", sendFrame(10, 100) == 0);
      check_child("show_swaps blocked on surface 100", wait_blocked());
      for (uint32_t s = 101; s <= 110; ++s) check_child("enqueue burst swap", sendFrame(s, s) == 0);
      bool all_dropped = true;
      for (uint32_t s = 101; s <= 109; ++s) {
        if (holds_of(s) != 0) all_dropped = false;
      }
      check_child("superseded eventless swaps released holds immediately", all_dropped);
      check_child("latest queued eventless swap keeps its hold", holds_of(110) == 1);
      unblock();
      check_child("latest eventless swap 110 presented after resume", wait_front(110));
      check_child("previous front surface 100 released", holds_of(100) == 0);

      // B: Evented swap is preserved while subsequent eventless swaps still coalesce.
      arm_block(111);
      check_child("enqueue blocker swap 111", sendFrame(111, 111) == 0);
      check_child("show_swaps blocked on surface 111", wait_blocked());
      check_child("enqueue evented swap 112", sendFrame(112, 112, 0x3001) == 0);
      check_child("enqueue eventless swap 113", sendFrame(113, 113) == 0);
      check_child("enqueue eventless swap 114", sendFrame(114, 114) == 0);
      check_child("evented swap 112 preserved in queue", holds_of(112) == 1);
      check_child("superseded eventless swap 113 released immediately", holds_of(113) == 0);
      check_child("latest eventless swap 114 queued", holds_of(114) == 1);
      unblock();
      check_child("eventless swap 114 presented after evented swap 112", wait_front(114));

      // C: swaps_blank() drops a queued eventless swap immediately.
      arm_block(115);
      check_child("enqueue blocker swap 115", sendFrame(115, 115) == 0);
      check_child("show_swaps blocked on surface 115", wait_blocked());
      check_child("enqueue eventless swap 116", sendFrame(116, 116) == 0);
      check_child("queued swap 116 held before blank", holds_of(116) == 1);
      check_child("RequestPowerChange(0) blanks queue", sendPower(0) == 0);
      check_child("swaps_blank dropped queued eventless swap 116 immediately", holds_of(116) == 0);
      unblock();
      check_child("enqueue post-blank swap 117", sendFrame(117, 117) == 0);
      check_child("post-blank swap 117 presented", wait_front(117));

      // D: An incoming evented swap preserves a preceding queued eventless swap.
      arm_block(118);
      check_child("enqueue blocker swap 118", sendFrame(118, 118) == 0);
      check_child("show_swaps blocked on surface 118", wait_blocked());
      check_child("enqueue eventless swap 119", sendFrame(119, 119) == 0);
      check_child("enqueue evented swap 120", sendFrame(120, 120, 0x3001) == 0);
      check_child("queued eventless swap 119 preserved before evented swap 120", holds_of(119) == 1);
      check_child("evented swap 120 queued", holds_of(120) == 1);
      unblock();
      check_child("evented swap 120 presented after eventless swap 119", wait_front(120));

      // E: Blanking after evented -> queued eventless still delivers the evented swap's release signal.
      arm_block(121);
      check_child("enqueue evented swap 121", sendFrame(121, 121, 0x3002, 42) == 0);
      check_child("show_swaps blocked on evented swap 121", wait_blocked());
      check_child("enqueue eventless swap 122", sendFrame(122, 122) == 0);
      check_child("queued eventless swap 122 held before blank", holds_of(122) == 1);
      check_child("RequestPowerChange(0) blanks queue after evented swap", sendPower(0) == 0);
      check_child("swaps_blank dropped eventless swap 122", holds_of(122) == 0);
      unblock();
      {
        std::unique_lock<std::mutex> lock(g_swap_test_lock);
        const bool got_sig = g_swap_test_cv.wait_for(lock, std::chrono::seconds(2), [] {
          for (const auto& s : g_swap_signaled)
            if (s.first == 2 && s.second == 42) return true;
          return false;
        });
        check_child("blank signaled earlier evented swap 121 release event", got_sig);
      }

      // F: Unusable surfaces (missing or invalid layout) must not displace a valid queued frame.
      arm_block(123);
      check_child("enqueue blocker swap 123", sendFrame(123, 123) == 0);
      check_child("show_swaps blocked on surface 123", wait_blocked());
      check_child("enqueue valid eventless swap 124", sendFrame(124, 124) == 0);
      check_child("enqueue missing surface swap 999", sendFrame(125, 999) == 0);
      check_child("enqueue invalid-layout surface swap", sendFrame(126, kInvalidLayoutSurf) == 0);
      check_child("valid swap 124 preserved behind missing and invalid-layout swaps", holds_of(124) == 1);
      unblock();
      check_child("valid swap 124 presented after resume", wait_front(124));
      {
        std::unique_lock<std::mutex> lock(g_swap_test_lock);
        const bool drained = g_swap_test_cv.wait_for(
            lock, std::chrono::seconds(2), [&] { return holds_of(kInvalidLayoutSurf) == 0; });
        check_child("invalid-layout swap drained and unheld", drained);
      }
      check_child("valid swap 124 stayed front buffer", holds_of(124) == 1);

      const std::vector<uint32_t> want = {100, 110, 111, 112, 114, 115, 117, 118, 119, 120, 121, 123, 124};
      {
        std::lock_guard<std::mutex> lock(g_swap_test_lock);
        check_child("presented exact non-superseded sequence", g_swap_presented == want);
      }
      sendPower(1);  // restore shared g_panel_on state
      _exit(child_fail ? 1 : 0);
    }
    int status = 0;
    expect("eventless swap coalescing and unhold",
           child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               WEXITSTATUS(status) == 0,
           1);
  }

  // IOPlatformExpertDevice matching & serial number exposure (libMobileGestalt / AboutSettings).
  auto checkStr = [&](const char* what, const std::string& got, const std::string& want) {
    if (got != want) {
      printf("FAIL %s: got '%s', want '%s'\n", what, got.c_str(), want.c_str());
      ++failures;
    } else {
      printf("ok   %s\n", what);
    }
  };
  auto propBytes = [&](uint32_t node, const char* key) {
    std::string req, pl;
    putCStr(req, key);
    put32(req, 128);
    if (ask(2812, node, req, &pl) != 0) return std::string();
    return inbandFrom(pl);
  };
  auto propXml = [&](uint32_t node, const char* key) {
    std::string req, ool;
    putCStr(req, key);
    if (ask(2805, node, req, nullptr, mig::Kobj::kIoObject, nullptr, &ool) != 0) return std::string();
    while (!ool.empty() && ool.back() == 0) ool.pop_back();
    return ool;
  };

  std::vector<uint32_t> ports;
  std::string matchPed;
  putCStr(matchPed, "<dict><key>IOProviderClass</key><string>IOPlatformExpertDevice</string></dict>");
  expect("match IOPlatformExpertDevice", ask(2873, 0, matchPed, nullptr, mig::Kobj::kIoMain, &ports), 0);
  uint32_t pedNode = (!ports.empty() && ports[0] >= 0x4000) ? (ports[0] - 0x4000) : 0;
  expect("IOPlatformExpertDevice found", pedNode != 0 ? 1 : 0, 1);

  expect("IOPlatformExpertDevice class", ask(2800, pedNode, "", &payload), 0);
  checkStr("IOPlatformExpertDevice class name", cstrFrom(payload), "IOPlatformExpertDevice");
  std::string supReq;
  putCStr(supReq, "IOPlatformExpertDevice");
  expect("IOPlatformExpertDevice superclass", ask(2860, 0, supReq, &payload, mig::Kobj::kIoMain), 0);
  checkStr("IOPlatformExpertDevice superclass name", cstrFrom(payload), "IOService");

  // IODeviceTree:/ and IOService:/IOPlatformExpertDevice both resolve to IOPlatformExpertDevice.
  std::string dtPathReq, svcPedPathReq, svcArmPathReq;
  putCStr(dtPathReq, "IODeviceTree:/");
  expect("from_path IODeviceTree:/", ask(2809, 0, dtPathReq, nullptr, mig::Kobj::kIoMain, &ports), 0);
  expect("IODeviceTree:/ == IOPlatformExpertDevice", (!ports.empty() && ports[0] == 0x4000 + pedNode) ? 1 : 0, 1);

  putCStr(svcPedPathReq, "IOService:/IOPlatformExpertDevice");
  expect("from_path IOService:/IOPlatformExpertDevice",
         ask(2809, 0, svcPedPathReq, nullptr, mig::Kobj::kIoMain, &ports), 0);
  expect("IOService:/IOPlatformExpertDevice == IOPlatformExpertDevice",
         (!ports.empty() && ports[0] == 0x4000 + pedNode) ? 1 : 0, 1);

  putCStr(svcArmPathReq, "IOService:/D27AP");
  expect("from_path IOService:/D27AP", ask(2809, 0, svcArmPathReq, nullptr, mig::Kobj::kIoMain, &ports), 0);
  uint32_t armNode = (!ports.empty() && ports[0] >= 0x4000) ? (ports[0] - 0x4000) : 0;
  expect("IOService:/D27AP found", armNode != 0 ? 1 : 0, 1);

  checkStr("default IOPlatformSerialNumber XML", propXml(pedNode, "IOPlatformSerialNumber"),
           "<string>F2LXJ0NN0D27</string>");
  checkStr("default serial-number bytes", propBytes(pedNode, "serial-number"),
           std::string("F2LXJ0NN0D27\0", 13));
  checkStr("IOPlatformUUID copied to IOPlatformExpertDevice", propXml(pedNode, "IOPlatformUUID"),
           "<string>6B0E3C9A-1D27-4F2A-9C11-D27A00000001</string>");

  // Recursive downward property search from Root (kIORegistryIterateRecursively = 1).
  auto askRec = [&](uint32_t node, const char* plane, const char* key, std::string* ool) {
    std::string req;
    putCStr(req, plane);
    putCStr(req, key);
    put32(req, 1);
    int32_t ret = ask(2855, node, req, nullptr, mig::Kobj::kIoObject, nullptr, ool);
    if (ool)
      while (!ool->empty() && ool->back() == 0) ool->pop_back();
    return ret;
  };
  std::string recOol;
  expect("recursive downward IOPlatformSerialNumber",
         askRec(0, "IOService", "IOPlatformSerialNumber", &recOol), 0);
  checkStr("recursive IOPlatformSerialNumber value", recOol, "<string>F2LXJ0NN0D27</string>");
  expect("recursive downward IODeviceTree serial-number",
         askRec(0, "IODeviceTree", "serial-number", &recOol), 0);
  expect("recursive downward IODeviceTree skips IOService-only child",
         askRec(0, "IODeviceTree", "Text", &recOol), kIOReturnNotFound);
  // Empty or unknown planes must not descend into children, while still checking the start entry.
  expect("recursive empty plane does not descend",
         askRec(0, "", "IOPlatformSerialNumber", &recOol), kIOReturnNotFound);
  expect("recursive unknown plane does not descend",
         askRec(0, "UnknownPlane", "IOPlatformSerialNumber", &recOol), kIOReturnNotFound);
  expect("recursive empty plane still checks start entry",
         askRec(pedNode, "", "IOPlatformSerialNumber", &recOol), 0);
  checkStr("recursive empty plane start entry value", recOol, "<string>F2LXJ0NN0D27</string>");
  expect("recursive unknown plane still checks start entry",
         askRec(pedNode, "UnknownPlane", "IOPlatformSerialNumber", &recOol), 0);
  checkStr("recursive unknown plane start entry value", recOol, "<string>F2LXJ0NN0D27</string>");

  // Custom serial override (--serial) updates both IOPlatformExpertDevice and AppleARMPE.
  iokit::set_serial("C02CUSTOM987");
  checkStr("override IOPlatformSerialNumber on IOPlatformExpertDevice",
           propXml(pedNode, "IOPlatformSerialNumber"), "<string>C02CUSTOM987</string>");
  checkStr("override serial-number on IOPlatformExpertDevice",
           propBytes(pedNode, "serial-number"), std::string("C02CUSTOM987\0", 13));
  checkStr("override IOPlatformSerialNumber on AppleARMPE",
           propXml(armNode, "IOPlatformSerialNumber"), "<string>C02CUSTOM987</string>");

  // Clearing the override restores the registry's default serial number.
  iokit::set_serial("");
  checkStr("restored default IOPlatformSerialNumber",
           propXml(pedNode, "IOPlatformSerialNumber"), "<string>F2LXJ0NN0D27</string>");

  // IOSurfaceRoot selector 0 surface_props() parsing of IOSurfacePlaneExtendedPixelsOn*.
  {
    std::string matchSurf;
    putCStr(matchSurf, "<dict><key>IOProviderClass</key><string>IOSurfaceRoot</string></dict>");
    const uint64_t siter = ask_port(2804, mig::Kobj::kIoObject, 0, matchSurf);
    const uint64_t snode = ask_port(2802, mig::Kobj::kIoIterator, siter);
    expect("IOSurfaceRoot node found", snode != ~0ull, 1);
    auto surf_opened = hid_request(2862, mig::Kobj::kIoObject, snode, 0);
    uint64_t surf_conn = 0;
    expect("open IOSurfaceRoot",
           (!surf_opened.ret && surf_opened.ports.size() == 1 &&
            ipc::kobject_of(surf_opened.ports[0], &surf_conn) != mig::Kobj::kNone) ? 0 : 1,
           0);

    auto sendCreate = [&](const Val& dict) {
      std::string inband("\xd3\x00\x00\x00", 4);
      encode(dict, true, inband);
      std::string req;
      put32(req, 0);  // selector 0: create
      put32(req, 0);  // 0 input scalars
      put32(req, static_cast<uint32_t>(inband.size()));
      req.append(inband);
      while (req.size() & 3) req.push_back(0);
      put64(req, 0);  // ool_in
      put64(req, 0);  // ool_in_size
      put32(req, 0);  // inband_out
      put32(req, 0);  // scalar_out
      put64(req, 0);  // ool_addr
      put64(req, 0);  // ool_out
      return ask(2865, static_cast<uint32_t>(surf_conn), req, nullptr, mig::Kobj::kIoConnect);
    };

    iosurface::g_surface_create_calls = 0;
    Val valid = Val::dictOf({
        {"IOSurfaceWidth", Val(1216)},
        {"IOSurfaceHeight", Val(2633)},
        {"IOSurfacePixelFormat", Val(0x34323066)},
        {"IOSurfacePlaneInfo", Val::arrOf({
            Val::dictOf({
                {"IOSurfacePlaneWidth", Val(1216)},
                {"IOSurfacePlaneHeight", Val(2633)},
                {"IOSurfacePlaneBytesPerRow", Val(1216)},
                {"IOSurfacePlaneSize", Val(uint64_t{2634} * 1216)},
                {"IOSurfacePlaneBytesPerElement", Val(1)},
                {"IOSurfacePlaneExtendedPixelsOnLeft", Val(2)},
                {"IOSurfacePlaneExtendedPixelsOnRight", Val(3)},
                {"IOSurfacePlaneExtendedPixelsOnTop", Val(4)},
                {"IOSurfacePlaneExtendedPixelsOnBottom", Val(5)},
            }),
            Val::dictOf({
                {"IOSurfacePlaneWidth", Val(608)},
                {"IOSurfacePlaneHeight", Val(1317)},
                {"IOSurfacePlaneBytesPerRow", Val(1216)},
                {"IOSurfacePlaneSize", Val(uint64_t{1317} * 1216)},
                {"IOSurfacePlaneBytesPerElement", Val(2)},
                {"IOSurfacePlaneExtendedPixelsOnBottom", Val(1)},
            }),
        })},
    });
    expect("IOSurface create parses IOSurfacePlaneExtendedPixelsOn*", sendCreate(valid), 0);
    expect("IOSurface create reached iosurface::method", iosurface::g_surface_create_calls, 1);
    const auto& p0 = iosurface::g_last_surface_props.planes[0];
    const auto& p1 = iosurface::g_last_surface_props.planes[1];
    expect("surface_props plane 0 ext left/right/top/bottom",
           (iosurface::g_last_surface_props.plane_count == 2 && p0.ext_left == 2 && p0.ext_right == 3 &&
            p0.ext_top == 4 && p0.ext_bottom == 5 && !p0.has_offset) ? 1 : 0,
           1);
    expect("surface_props plane 1 ext defaults and bottom=1",
           (p1.ext_left == 0 && p1.ext_right == 0 && p1.ext_top == 0 && p1.ext_bottom == 1 && !p1.has_offset) ? 1 : 0,
           1);

    Val flat = Val::dictOf({
        {"IOSurfaceWidth", Val(124)}, {"IOSurfaceHeight", Val(156)},
        {"IOSurfaceBytesPerElement", Val(1)}, {"IOSurfaceBytesPerRow", Val(160)},
        {"IOSurfaceOffset", Val(162)}, {"IOSurfaceAllocSize", Val(25600)},
        {"IOSurfacePlaneExtendedPixelsOnLeft", Val(2)},
        {"IOSurfacePlaneExtendedPixelsOnRight", Val(34)},
        {"IOSurfacePlaneExtendedPixelsOnTop", Val(1)},
        {"IOSurfacePlaneExtendedPixelsOnBottom", Val(3)},
    });
    expect("IOSurface create accepts non-planar extended pixels", sendCreate(flat), 0);
    expect("surface_props keeps top-level edges without adding a plane",
           iosurface::g_last_surface_props.plane_count == 0 && p0.ext_left == 2 && p0.ext_right == 34 &&
               p0.ext_top == 1 && p0.ext_bottom == 3, 1);

    // Explicit IOSurfacePlaneOffset = 0 must set has_offset = true so layout() can distinguish it
    // from an omitted offset (and reject offset = 0 when ext_top > 0).
    Val zero_off = Val::dictOf({
        {"IOSurfaceWidth", Val(64)},
        {"IOSurfaceHeight", Val(32)},
        {"IOSurfacePlaneInfo", Val::arrOf({
            Val::dictOf({
                {"IOSurfacePlaneWidth", Val(64)},
                {"IOSurfacePlaneHeight", Val(32)},
                {"IOSurfacePlaneOffset", Val(0)},
                {"IOSurfacePlaneExtendedPixelsOnTop", Val(4)},
            }),
        })},
    });
    expect("IOSurface create parses explicit IOSurfacePlaneOffset = 0", sendCreate(zero_off), 0);
    const auto& zp = iosurface::g_last_surface_props.planes[0];
    expect("surface_props IOSurfacePlaneOffset = 0 sets has_offset = true",
           (zp.offset == 0 && zp.has_offset && zp.ext_top == 4) ? 1 : 0, 1);

    // Floating-point numbers (f64 and f32, as CoreFoundation/Flutter may serialize) parse cleanly.
    Val flt = Val::dictOf({
        {"IOSurfaceWidth", Val(64)},
        {"IOSurfaceHeight", Val(32)},
        {"IOSurfacePlaneInfo", Val::arrOf({
            Val::dictOf({
                {"IOSurfacePlaneWidth", Val(64)},
                {"IOSurfacePlaneHeight", Val(32)},
                {"IOSurfacePlaneExtendedPixelsOnLeft", Val::f64(6.0)},
                {"IOSurfacePlaneExtendedPixelsOnRight", Val::f64(7.0)},
                {"IOSurfacePlaneExtendedPixelsOnTop", Val::f64(8.0)},
                {"IOSurfacePlaneExtendedPixelsOnBottom", Val::f64(9.0)},
            }),
            Val::dictOf({
                {"IOSurfacePlaneWidth", Val(32)},
                {"IOSurfacePlaneHeight", Val(16)},
                {"IOSurfacePlaneExtendedPixelsOnLeft", Val::f32(10.0f)},
                {"IOSurfacePlaneExtendedPixelsOnRight", Val::f32(11.0f)},
                {"IOSurfacePlaneExtendedPixelsOnTop", Val::f32(12.0f)},
                {"IOSurfacePlaneExtendedPixelsOnBottom", Val::f32(13.0f)},
            }),
        })},
    });
    expect("IOSurface create accepts f64 and f32 extended pixel counts", sendCreate(flt), 0);
    const auto& fp0 = iosurface::g_last_surface_props.planes[0];
    const auto& fp1 = iosurface::g_last_surface_props.planes[1];
    expect("surface_props f64 ext left/right/top/bottom",
           (fp0.ext_left == 6 && fp0.ext_right == 7 && fp0.ext_top == 8 && fp0.ext_bottom == 9) ? 1 : 0, 1);
    expect("surface_props f32 ext left/right/top/bottom",
           (fp1.ext_left == 10 && fp1.ext_right == 11 && fp1.ext_top == 12 && fp1.ext_bottom == 13) ? 1 : 0, 1);

    // Upper-bound INT32_MAX is accepted for both integer and f64 representations.
    Val max_ext = Val::dictOf({
        {"IOSurfaceWidth", Val(64)},
        {"IOSurfaceHeight", Val(32)},
        {"IOSurfacePlaneInfo", Val::arrOf({
            Val::dictOf({
                {"IOSurfacePlaneWidth", Val(64)},
                {"IOSurfacePlaneHeight", Val(32)},
                {"IOSurfacePlaneExtendedPixelsOnLeft", Val(static_cast<uint64_t>(INT32_MAX))},
                {"IOSurfacePlaneExtendedPixelsOnRight", Val::f64(static_cast<double>(INT32_MAX))},
                {"IOSurfacePlaneExtendedPixelsOnTop", Val(static_cast<uint64_t>(INT32_MAX))},
                {"IOSurfacePlaneExtendedPixelsOnBottom", Val::f64(static_cast<double>(INT32_MAX))},
            }),
        })},
    });
    expect("IOSurface create accepts upper-bound INT32_MAX extended pixel counts", sendCreate(max_ext), 0);
    const auto& mp = iosurface::g_last_surface_props.planes[0];
    expect("surface_props INT32_MAX ext left/right/top/bottom",
           (mp.ext_left == static_cast<uint32_t>(INT32_MAX) &&
            mp.ext_right == static_cast<uint32_t>(INT32_MAX) &&
            mp.ext_top == static_cast<uint32_t>(INT32_MAX) &&
            mp.ext_bottom == static_cast<uint32_t>(INT32_MAX)) ? 1 : 0,
           1);

    // Non-number types (kBool, kString) on extended pixel keys and offset default cleanly to 0.
    Val non_num = Val::dictOf({
        {"IOSurfaceWidth", Val(64)},
        {"IOSurfaceHeight", Val(32)},
        {"IOSurfacePlaneInfo", Val::arrOf({
            Val::dictOf({
                {"IOSurfacePlaneWidth", Val(64)},
                {"IOSurfacePlaneHeight", Val(32)},
                {"IOSurfacePlaneOffset", Val("0")},
                {"IOSurfacePlaneExtendedPixelsOnLeft", Val(true)},
                {"IOSurfacePlaneExtendedPixelsOnRight", Val(false)},
                {"IOSurfacePlaneExtendedPixelsOnTop", Val("4")},
                {"IOSurfacePlaneExtendedPixelsOnBottom", Val("bad")},
            }),
        })},
    });
    expect("IOSurface create ignores non-number extended pixel types", sendCreate(non_num), 0);
    const auto& np = iosurface::g_last_surface_props.planes[0];
    expect("surface_props non-number ext and offset default to 0 / has_offset=false",
           (!np.has_offset && np.offset == 0 && np.ext_left == 0 && np.ext_right == 0 &&
            np.ext_top == 0 && np.ext_bottom == 0) ? 1 : 0,
           1);

    // Negative and out-of-range values must be rejected with kIOReturnBadArgument.
    constexpr int32_t kIOReturnBadArgument = static_cast<int32_t>(0xe00002c2);
    const int calls_before = iosurface::g_surface_create_calls;
    const char* ext_keys[4] = {
        "IOSurfacePlaneExtendedPixelsOnLeft",
        "IOSurfacePlaneExtendedPixelsOnRight",
        "IOSurfacePlaneExtendedPixelsOnTop",
        "IOSurfacePlaneExtendedPixelsOnBottom",
    };
    const Val bad_vals[] = {
        Val(static_cast<uint64_t>(-1)),
        Val(uint64_t{0x80000000ull}),
        Val(uint64_t{0x100000000ull}),
        Val(uint64_t{0x100000001ull}),
        Val::f64(-1.0),
        Val::f64(-0.5),
        Val::f64(static_cast<double>(INT32_MAX) + 1.0),
        Val::f64(std::numeric_limits<double>::quiet_NaN()),
        Val::f64(std::numeric_limits<double>::infinity()),
        Val::f64(-std::numeric_limits<double>::infinity()),
        Val::f32(-1.0f),
        Val::f32(-0.5f),
        Val::f32(static_cast<float>(INT32_MAX)),  // rounds up to 2^31 > INT32_MAX
        Val::f32(std::numeric_limits<float>::quiet_NaN()),
        Val::f32(std::numeric_limits<float>::infinity()),
        Val::f32(-std::numeric_limits<float>::infinity()),
    };
    bool all_bad_rejected = true;
    for (const char* k : ext_keys) {
      for (const Val& bv : bad_vals) {
        Val bad = Val::dictOf({
            {"IOSurfaceWidth", Val(64)},
            {"IOSurfaceHeight", Val(32)},
            {"IOSurfacePlaneInfo", Val::arrOf({
                Val::dictOf({
                    {"IOSurfacePlaneWidth", Val(64)},
                    {"IOSurfacePlaneHeight", Val(32)},
                    {k, bv},
                }),
            })},
        });
        if (sendCreate(bad) != kIOReturnBadArgument) all_bad_rejected = false;
        if (sendCreate(Val::dictOf({{k, bv}})) != kIOReturnBadArgument) all_bad_rejected = false;
      }
    }
    expect("surface_props rejects negative/out-of-range extended pixel counts",
           all_bad_rejected && iosurface::g_surface_create_calls == calls_before ? 1 : 0, 1);
  }

  test_package_service(root);

  std::string rm = std::string("rm -rf ") + root;
  system(rm.c_str());

  printf(failures ? "FAILED\n" : "done\n");
  return failures != 0;
}
