// SPDX-License-Identifier: GPL-3.0-or-later

// What mach_vm_region answers from: the reader of /proc/self/maps (kernel/maps_reader.h) against a
// plain sscanf of each line, with the text cut anywhere, and the notes of memory ikernel made
// (kernel/region_notes.h) against a model that keeps every page. What the two answer
// together is in memobjtest.cpp. Also checks the collector's scan for mapped memory entries.
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include "../../kernel/entry_maps.h"
#include "../../kernel/maps_reader.h"
#include "../../kernel/region_notes.h"

using namespace idroid::memobj;

namespace {

constexpr uint64_t kLo = 0x100000000ull, kHi = 0x7000000000ull;
int g_fails;

void check(bool ok, const char* what) {
  printf("  %-60s %s\n", what, ok ? "ok" : "FAIL");
  if (!ok) ++g_fails;
}

struct Region {
  bool found = false;
  uint64_t lo = 0, hi = 0, offset = 0;
  int prot = 0;
  bool shared = false;
  bool operator==(const Region&) const = default;
};

// The same question by the book.
Region plain(const std::vector<std::string>& lines, uint64_t at) {
  for (const auto& l : lines) {
    unsigned long long a = 0, b = 0, o = 0;
    char perm[8] = {};
    if (sscanf(l.c_str(), "%llx-%llx %7s %llx", &a, &b, perm, &o) != 4) continue;
    if (b <= at || b <= kLo || a >= kHi) continue;
    if (perm[0] == '-' && perm[1] == '-' && perm[2] == '-') continue;
    return {true, a < kLo ? kLo : a, b, o,
            (perm[0] == 'r' ? 1 : 0) | (perm[1] == 'w' ? 2 : 0) | (perm[2] == 'x' ? 4 : 0), perm[3] == 's'};
  }
  return {};
}

std::vector<Region> snap_in_pieces(const std::string& text, std::mt19937& g, size_t piece) {
  std::vector<Region> out;
  MapsReader m(0, kLo, kHi);
  for (size_t i = 0; i < text.size();) {
    size_t n = text.size() - i;
    if (piece && n > piece) n = 1 + g() % piece;
    if (m.take_all(text.data() + i, n, [&](uint64_t lo, uint64_t hi, uint64_t off, int prot, bool sh) {
          out.push_back({true, lo, hi, off, prot, sh});
        }))
      break;
    i += n;
  }
  return out;
}

Region lookup_snap(const std::vector<Region>& snap, uint64_t at) {
  auto it = std::upper_bound(snap.begin(), snap.end(), at,
                             [](uint64_t addr, const Region& r) { return addr < r.hi; });
  return it == snap.end() ? Region{} : *it;
}

// Through the reader, in pieces of 1 to `piece` bytes (0: all at once).
Region read_in_pieces(const std::string& text, uint64_t at, std::mt19937& g, size_t piece) {
  MapsReader m(at, kLo, kHi);
  for (size_t i = 0; i < text.size();) {
    size_t n = text.size() - i;
    if (piece && n > piece) n = 1 + g() % piece;
    if (m.take(text.data() + i, n)) return {true, m.lo, m.hi, m.offset, m.prot, m.shared};
    i += n;
  }
  return {};
}

void test_reader() {
  std::mt19937 g(7);
  const char* perms[] = {"rw-p", "r--p", "r-xp", "---p", "rw-s", "---s", "-w-p"};
  bool same = true;
  for (int round = 0; round < 30; ++round) {
    std::vector<std::string> lines;
    std::string text;
    std::vector<uint64_t> at{0, kLo, kHi, ~0ull};
    uint64_t a = round % 2 ? 0x10000 : kLo - 0x4000;
    for (int i = 0, n = 1 + static_cast<int>(g() % 120); i < n; ++i) {
      if (g() % 3 == 0) a += (1 + g() % 64) * 4096ull;
      if (g() % 40 == 0) a += 0x100000000ull;
      const uint64_t b = a + (1 + g() % 64) * 4096ull;
      const std::string path = g() % 3 ? "" : std::string(g() % 600, 'x');  // longer than the line kept
      char l[900];
      snprintf(l, sizeof l, "%08llx-%08llx %s %08x fe:01 %u    %s\n", static_cast<unsigned long long>(a),
               static_cast<unsigned long long>(b), perms[g() % 7], static_cast<unsigned>(g() % 1000) * 4096,
               static_cast<unsigned>(g() % 99999), path.c_str());
      lines.push_back(l);
      text += l;
      at.insert(at.end(), {a, b - 1, b});
      a = b;
    }
    for (size_t piece : {size_t{0}, size_t{4096}, size_t{97}, size_t{3}}) {
      std::vector<Region> snap = snap_in_pieces(text, g, piece);
      for (uint64_t w : at) {
        Region want = plain(lines, w);
        same = same && want == read_in_pieces(text, w, g, piece) && want == lookup_snap(snap, w);
      }
    }
  }
  check(same, "the reader and full-snapshot binary search match sscanf");
}

void test_entry_maps() {
  const std::string prefix = "/.ikernel-shm/mem-";
  const std::string text = prefix + "27 (deleted)\n" + std::string(2048, 'x') + prefix + "4095\n" +
                           prefix + "0\n" + prefix + "4096\n" + prefix + std::string(80, '9') + "\n" + prefix + "1023";
  auto scan = [&](bool (&mapped)[4096], size_t piece, int error) {
    size_t pos = 0;
    return mark_mapped_entries(mapped, [&](char* buf, size_t cap) -> int {
      if (pos && error) {
        errno = error;
        error = 0;
        return -1;
      }
      const size_t n = std::min({cap, piece, text.size() - pos});
      memcpy(buf, text.data() + pos, n);
      pos += n;
      return static_cast<int>(n);
    });
  };
  bool right = true;
  for (size_t piece = 1; piece <= 128; ++piece) {
    bool mapped[4096] = {};
    right = right && scan(mapped, piece, EINTR) && mapped[27] && mapped[1023] && mapped[4095] &&
            std::count(mapped, mapped + 4096, true) == 3;
  }
  check(right, "entry names and ids across short reads, EINTR, long paths and EOF");

  bool partial[4096] = {};
  check(!scan(partial, 64, EIO) && partial[27], "a read error after a mapping leaves the scan incomplete");
}

void test_notes() {
  std::mt19937 g(11);
  RegionNotes notes;
  std::set<uint64_t> model;  // every page a note may speak of
  bool right = true, parted = true;
  int answered = 0;
  for (int i = 0; i < 30000; ++i) {
    const uint64_t lo = g() % 4000, hi = lo + 1 + g() % 40;
    switch (g() % 4) {
      case 0:
        notes.add(lo, hi);
        for (uint64_t x = lo; x < hi; ++x) model.insert(x);
        break;
      case 1:
        notes.forget(lo, hi);
        for (uint64_t x = lo; x < hi; ++x) model.erase(x);
        break;
      default: {
        uint64_t a, b;
        if (notes.find(lo, &a, &b)) {
          ++answered;
          right = right && a <= lo && lo < b;
          for (uint64_t x = a; x < b; ++x) right = right && model.count(x);
          break;
        }
        // The rest of a mapping that covers everything: it holds lo, and no page of a note.
        a = 0, b = 5000;
        notes.clip(lo, &a, &b);
        parted = parted && a <= lo && lo < b;
        uint64_t c, d;
        for (uint64_t x = a; x < b; ++x) parted = parted && !notes.find(x, &c, &d);
        parted = parted && (a == 0 || notes.find(a - 1, &c, &d)) && (b == 5000 || notes.find(b, &c, &d));
      }
    }
  }
  check(right && answered > 1000, "a note never speaks of memory that went or changed");
  check(parted, "what lies between notes ends where they begin");
  notes.reset(false);
  uint64_t a, b;
  bool none = true;
  for (uint64_t x = 0; x < 4100; ++x) none = none && !notes.find(x, &a, &b);
  check(none, "a new program starts without notes");
}

void test_threads() {
  RegionNotes notes;
  std::atomic<bool> right{true};
  std::vector<std::thread> threads;
  for (unsigned k = 0; k < 4; ++k)
    threads.emplace_back([&, k] {
      std::mt19937 g(k);
      for (int i = 0; i < 20000; ++i) {
        const uint64_t lo = k * 1000ull + g() % 900 + 1;
        uint64_t a, b;
        notes.add(lo, lo + 5);
        if (notes.find(lo, &a, &b) && !(a == lo && b == lo + 5)) right = false;
        notes.forget(lo, lo + 5);
        if (notes.find(lo, &a, &b)) right = false;
      }
    });
  for (auto& t : threads) t.join();
  check(right, "four threads at once");
}

void test_parse_and_procmap_query() {
  // 1. parse_maps_line vs sscanf on synthetic lines (with/without paths, spaces, PROT_NONE).
  const char* cases[] = {
      "100000000-100004000 r-xp 00000000 fe:01 12345    /usr/bin/foo bar\n",
      "100004000-100008000 rw-s 00004000 00:05 67890    /tmp/mem-1 (deleted)",
      "7000000000-7000010000 ---p 00000000 00:00 0 ",
      "7f00000000-7f00004000 rw-p 00000000 00:00 0",
      "7f00004000-7f00008000 r--p 00012000 fd:02 999      [anon:scudo:primary]",
  };
  bool parse_ok = true;
  for (const char* raw : cases) {
    std::string line(raw);
    while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) line.pop_back();
    uint64_t lo = 0, hi = 0, off = 0;
    int prot = 0;
    bool shared = false;
    const char* p = nullptr;
    unsigned long long slo = 0, shi = 0, soff = 0;
    char sperm[8] = {};
    int pos = 0;
    bool ok1 = parse_maps_line(line.c_str(), &lo, &hi, &prot, &shared, &off, &p);
    bool ok2 = sscanf(line.c_str(), "%llx-%llx %7s %llx %*s %*s%n", &slo, &shi, sperm, &soff, &pos) == 4;
    if (!ok1 || !ok2) { parse_ok = false; break; }
    const char* sp = line.c_str() + pos;
    while (*sp == ' ' || *sp == '\t') ++sp;
    int sprot = (sperm[0] == 'r' ? PROT_READ : 0) | (sperm[1] == 'w' ? PROT_WRITE : 0) |
                (sperm[2] == 'x' ? PROT_EXEC : 0);
    if (lo != slo || hi != shi || off != soff || prot != sprot || shared != (sperm[3] == 's') ||
        strcmp(p, sp) != 0) {
      parse_ok = false;
      break;
    }
  }
  check(parse_ok, "parse_maps_line matches sscanf on synthetic lines");

  // 2. Compare parse_maps_line and try_procmap_query on live /proc/self/maps with known VMAs.
  const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
  void* anon = mmap(nullptr, ps * 3, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (anon != MAP_FAILED) {
    mprotect(static_cast<char*>(anon) + ps, ps, PROT_READ | PROT_WRITE);
  }
  const uint64_t guard_lo = anon != MAP_FAILED ? reinterpret_cast<uint64_t>(anon) : 0;
  const uint64_t rw_lo = guard_lo + ps;
  const uint64_t rw_hi = rw_lo + ps;

  struct Entry {
    uint64_t lo, hi, off;
    int prot;
    bool shared;
    std::string path;
  };
  std::vector<Entry> text_vmas;
  FILE* f = fopen("/proc/self/maps", "re");
  char buf[4608];
  bool text_match_sscanf = (f != nullptr);
  while (f && fgets(buf, sizeof buf, f)) {
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) buf[--len] = '\0';
    uint64_t lo = 0, hi = 0, off = 0;
    int prot = 0;
    bool shared = false;
    const char* p = "";
    unsigned long long slo = 0, shi = 0, soff = 0;
    char sperm[8] = {};
    int pos = 0;
    if (!parse_maps_line(buf, &lo, &hi, &prot, &shared, &off, &p) ||
        sscanf(buf, "%llx-%llx %7s %llx %*s %*s%n", &slo, &shi, sperm, &soff, &pos) != 4) {
      text_match_sscanf = false;
      break;
    }
    const char* sp = buf + pos;
    while (*sp == ' ' || *sp == '\t') ++sp;
    int sprot = (sperm[0] == 'r' ? PROT_READ : 0) | (sperm[1] == 'w' ? PROT_WRITE : 0) |
                (sperm[2] == 'x' ? PROT_EXEC : 0);
    if (lo != slo || hi != shi || off != soff || prot != sprot || shared != (sperm[3] == 's') ||
        strcmp(p, sp) != 0) {
      text_match_sscanf = false;
      break;
    }
    text_vmas.push_back({lo, hi, off, prot, shared, p});
  }
  if (f) fclose(f);
  check(text_match_sscanf && !text_vmas.empty(), "parse_maps_line matches sscanf on live /proc/self/maps");

  if (anon != MAP_FAILED) {
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    bool pq_ok = true;
    bool used_pq = false;
    if (fd >= 0) {
      bool found_rw = false;
      uint64_t got_lo = 0, got_hi = 0;
      int got_prot = 0;
      bool got_shared = true;
      used_pq = try_procmap_query(
          fd, guard_lo,
          [&](uint64_t lo, uint64_t hi, uint64_t, int prot, bool shared, const char*) {
            if (prot == 0) return true;  // skip PROT_NONE guard page
            got_lo = lo;
            got_hi = hi;
            got_prot = prot;
            got_shared = shared;
            found_rw = true;
            return false;
          },
          0, /*need_name=*/false);
      if (used_pq) {
        pq_ok = found_rw && got_lo == rw_lo && got_hi == rw_hi &&
                got_prot == (PROT_READ | PROT_WRITE) && !got_shared;
        // Also verify file-backed lookup with need_name=true matches an executable mapping from text_vmas.
        for (const auto& e : text_vmas) {
          if (!e.path.empty() && e.path[0] == '/' && (e.prot & PROT_EXEC)) {
            bool matched = false;
            try_procmap_query(
                fd, e.lo,
                [&](uint64_t lo, uint64_t hi, uint64_t off, int prot, bool shared, const char* name) {
                  matched = (lo == e.lo && hi == e.hi && off == e.off && prot == e.prot &&
                             shared == e.shared && e.path == name);
                  return false;
                },
                PROCMAP_QUERY_FILE_BACKED_VMA, /*need_name=*/true);
            pq_ok = pq_ok && matched;
            break;
          }
        }
      }
      close(fd);
    }
    // Also verify scan_maps_text directly finds the RW page past the PROT_NONE guard page.
    bool text_scan_ok = false;
    int tfd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (tfd >= 0) {
      scan_maps_text(
          tfd, guard_lo,
          [&](uint64_t lo, uint64_t hi, uint64_t, int prot, bool shared, const char*) {
            if (prot == 0) return true;
            text_scan_ok = (lo == rw_lo && hi == rw_hi && prot == (PROT_READ | PROT_WRITE) && !shared);
            return false;
          },
          /*need_name=*/false);
      close(tfd);
    }
    munmap(anon, ps * 3);
    check(pq_ok, used_pq ? "try_procmap_query (active) agrees with /proc/self/maps"
                         : "try_procmap_query (fallback) agrees with /proc/self/maps");
    check(text_scan_ok, "scan_maps_text finds RW mapping past guard page");
  }
}

}  // namespace

int main() {
  printf("regiontest:\n");
  test_reader();
  test_parse_and_procmap_query();
  test_entry_maps();
  test_notes();
  test_threads();
  printf("regiontest: %s\n", g_fails ? "FAILED" : "all ok");
  return g_fails ? 1 : 0;
}
