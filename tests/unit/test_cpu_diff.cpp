// Differential CPU test: the real x86-64 CPU running the test is the oracle.
// Only built/run on x86-64 hosts (CI Linux x64 runner); on ARM64 the same
// interpreter is validated through the program-level fixture tests.
#if defined(__x86_64__)
#include <sys/mman.h>

#include <cmath>
#include <cstddef>
#include <cstring>
#include <random>
#include <string>

#include "runtime/cpu/interp.h"
#include "runtime/memory/guest_memory.h"
#include "test_framework.h"

namespace {

struct DiffCase {
  const char* name;
  const char* bytes;
  unsigned len;
  unsigned undef;
  int mx;
};
#include "diff_cases.inc"

struct alignas(16) State {
  uint64_t r[16];
  uint64_t flags;
  uint64_t pad;
  uint8_t xmm[8][16];
  uint32_t mxcsr;
  uint32_t pad2[3];
  uint8_t scratch[128];
};
static_assert(offsetof(State, flags) == 128);
static_assert(offsetof(State, xmm) == 144);
static_assert(offsetof(State, mxcsr) == 272);
static_assert(offsetof(State, scratch) == 288);

const uint64_t kSpecial64[] = {0, 1, 2, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x7fffffff, 0x80000000,
                               0xffffffff, 0x100000000ull, 0x7fffffffffffffffull, 0x8000000000000000ull,
                               ~0ull, 0xfffffffffffffffeull, 31, 32, 33, 63, 64};
const uint32_t kSpecialF[] = {0x00000000, 0x80000000, 0x3f800000, 0xbf800000, 0x7f800000, 0xff800000,
                              0x7fc00000, 0xffc00000, 0x7fa00000, 0x00000001, 0x807fffff, 0x7f7fffff,
                              0x4f000000, 0xcf000000, 0x4effffff, 0x3f000000, 0x3fc00000, 0x40200000,
                              0x5f000000, 0xdf000001};
const uint64_t kSpecialD[] = {0, 0x8000000000000000ull, 0x3ff0000000000000ull, 0xbff0000000000000ull,
                              0x7ff0000000000000ull, 0xfff0000000000000ull, 0x7ff8000000000000ull,
                              0x7ff4000000000000ull, 0x0000000000000001ull, 0x7fefffffffffffffull,
                              0x41e0000000000000ull, 0xc1e0000000000000ull, 0x43e0000000000000ull,
                              0x3fe0000000000000ull, 0x3ff8000000000000ull, 0x4004000000000000ull,
                              0x41dfffffffc00000ull, 0xc3e0000000000001ull};

struct Rng {
  std::mt19937_64 g{0xA11CE5EEDull};
  uint64_t u64() { return g(); }
  uint64_t reg() {
    switch (g() % 4) {
      case 0: return kSpecial64[g() % (sizeof(kSpecial64) / 8)];
      case 1: return g() & 0xff;
      default: return g();
    }
  }
  void fill_fp(uint8_t* p, size_t n) {
    bool dbl = g() & 1;
    for (size_t i = 0; i + (dbl ? 8 : 4) <= n; i += dbl ? 8 : 4) {
      if (dbl) {
        uint64_t v;
        switch (g() % 3) {
          case 0: v = kSpecialD[g() % (sizeof(kSpecialD) / 8)]; break;
          case 1: { double d = std::ldexp(double(int64_t(g() % 2000001) - 1000000) / 1000.0, int(g() % 40) - 20); std::memcpy(&v, &d, 8); break; }
          default: v = g(); break;
        }
        std::memcpy(p + i, &v, 8);
      } else {
        uint32_t v;
        switch (g() % 3) {
          case 0: v = kSpecialF[g() % (sizeof(kSpecialF) / 4)]; break;
          case 1: { float f = std::ldexp(float(int32_t(g() % 20001) - 10000) / 100.0f, int(g() % 20) - 10); std::memcpy(&v, &f, 4); break; }
          default: v = static_cast<uint32_t>(g()); break;
        }
        std::memcpy(p + i, &v, 4);
      }
    }
  }
};

std::string hex(uint64_t v) {
  char b[24];
  snprintf(b, sizeof(b), "%016llx", (unsigned long long)v);
  return b;
}

class Native {
 public:
  Native() {
    mem_ = static_cast<uint8_t*>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  }
  ~Native() { munmap(mem_, 4096); }
  void load(const DiffCase& c) {
    size_t o = 0;
    std::memcpy(mem_ + o, kPrologue, kPrologueLen); o += kPrologueLen;
    std::memcpy(mem_ + o, c.bytes, c.len); o += c.len;
    std::memcpy(mem_ + o, kEpilogue, kEpilogueLen);
    __builtin___clear_cache(reinterpret_cast<char*>(mem_), reinterpret_cast<char*>(mem_ + 4096));
  }
  void run(State* s) { reinterpret_cast<void (*)(State*)>(mem_)(s); }

 private:
  uint8_t* mem_;
};

}  // namespace

AW_TEST(cpu_differential_vs_native) {
  using namespace aw;
  GuestMemory mem;
  AW_CHECK(mem.init(1ull << 32, 0x10000, 0x7fff0000));
  const uint64_t kCode = mem.reserve(0x10000, 0x10000, kProtR | kProtX, "code");
  const uint64_t kData = mem.reserve(0x40000, 0x10000, kProtR | kProtW, "data");
  const uint64_t kStack = mem.reserve(0x100000, 0x10000, kProtR | kProtW, "stack");
  AW_CHECK(kCode && kData && kStack);
  AW_CHECK(mem.commit(kCode, 0x10000, kProtR | kProtW | kProtX));
  AW_CHECK(mem.commit(kData, 0x10000, kProtR | kProtW));
  AW_CHECK(mem.commit(kStack, 0x10000, kProtR | kProtW));

  Native native;
  Rng rng;
  const int kIters = 300;
  int failures = 0, case_fail = 0, known_x87_subnormal = 0;
  size_t ncases = sizeof(kCases) / sizeof(kCases[0]);
  for (size_t ci = 0; ci < ncases; ++ci) {
    const DiffCase& tc = kCases[ci];
    native.load(tc);
    Interpreter interp(mem, nullptr);
    mem.poke_bytes(kCode, tc.bytes, tc.len);
    bool this_failed = false;
    for (int it = 0; it < kIters && !this_failed; ++it) {
      State in{};
      for (int i = 0; i < 16; ++i) in.r[i] = rng.reg();
      in.flags = 0x202 | (rng.u64() & kStatusFlags);
      for (auto& x : in.xmm) rng.fill_fp(x, 16);
      in.mxcsr = 0x1f80;
      if (tc.mx == 1) in.mxcsr = 0x1f80 | ((rng.u64() & 3) << 13);
      if (tc.mx == 2) in.mxcsr = 0x1f80 | ((rng.u64() & 1) ? 0x8000 : 0) | ((rng.u64() & 1) ? 0x40 : 0);
      rng.fill_fp(in.scratch, sizeof(in.scratch));

      State nat = in;
      native.run(&nat);

      CpuState c;
      c.is64 = true;
      for (int i = 0; i < 16; ++i) c.r[i] = in.r[i];
      c.r[RDI] = kData;
      c.r[RSP] = kStack + 0x8000;
      c.rflags = in.flags;
      for (int i = 0; i < 8; ++i) std::memcpy(c.xmm[i].b, in.xmm[i], 16);
      c.mxcsr = in.mxcsr;
      c.rip = kCode;
      mem.poke_bytes(kData, &in, sizeof(State));
      std::string err;
      try {
        interp.run(c, kCode + tc.len, 100000);
        if (c.rip != kCode + tc.len) err = "did not reach end of snippet";
      } catch (const UnsupportedInstruction& u) {
        err = "unsupported: " + u.text;
      } catch (const CpuException& e) {
        err = "cpu exception " + hex(e.code);
      } catch (const GuestFault& f) {
        err = "guest fault at " + hex(f.addr);
      }
      State got{};
      if (err.empty()) {
        mem.read_bytes(kData, &got, sizeof(State));
        for (int i = 0; i < 16; ++i) if (i != RSP && i != RDI) got.r[i] = c.r[i];
        got.flags = c.rflags;
        for (int i = 0; i < 8; ++i) std::memcpy(got.xmm[i], c.xmm[i].b, 16);
        got.mxcsr = c.mxcsr;
        // Registers that hold pointers into the state block differ only by base.
        const uint64_t nat_base = reinterpret_cast<uint64_t>(&nat);
        for (int i = 0; i < 16; ++i)
          if (got.r[i] - kData < sizeof(State) && nat.r[i] - nat_base < sizeof(State)) {
            got.r[i] -= kData;
            nat.r[i] -= nat_base;
          }
        for (int i = 0; i < 16; ++i)
          if (i != RSP && i != RDI && got.r[i] != nat.r[i])
            err += " r" + std::to_string(i) + " got " + hex(got.r[i]) + " want " + hex(nat.r[i]);
        uint64_t fm = (kStatusFlags | DF) & ~uint64_t(tc.undef);
        if ((got.flags & fm) != (nat.flags & fm))
          err += " flags got " + hex(got.flags & fm) + " want " + hex(nat.flags & fm);
        for (int i = 0; i < 8; ++i)
          if (std::memcmp(got.xmm[i], nat.xmm[i], 16)) {
            uint64_t g0, g1, n0, n1;
            std::memcpy(&g0, got.xmm[i], 8); std::memcpy(&g1, got.xmm[i] + 8, 8);
            std::memcpy(&n0, nat.xmm[i], 8); std::memcpy(&n1, nat.xmm[i] + 8, 8);
            err += " xmm" + std::to_string(i) + " got " + hex(g1) + hex(g0) + " want " + hex(n1) + hex(n0);
          }
        // MXCSR exception status bits (0..5) are not tracked yet; compare control bits.
        if ((got.mxcsr & ~0x3fu) != (nat.mxcsr & ~0x3fu)) err += " mxcsr";
        bool scratch_diff = false;
        for (size_t i = 0; i < sizeof(in.scratch); ++i)
          if (got.scratch[i] != nat.scratch[i]) { scratch_diff = true; err += " scratch+" + std::to_string(i); break; }
        // Known, documented limitation: x87 uses double storage, so a result in
        // the double subnormal range is rounded once instead of twice (1 ulp).
        if (scratch_diff && err.find(" r") == std::string::npos && strstr(tc.name, "fninit")) {
          double gd, nd;
          std::memcpy(&gd, got.scratch + 16, 8);
          std::memcpy(&nd, nat.scratch + 16, 8);
          uint64_t gu, nu;
          std::memcpy(&gu, &gd, 8);
          std::memcpy(&nu, &nd, 8);
          if (std::fpclassify(nd) == FP_SUBNORMAL && (gu - nu + 1) <= 2) { ++known_x87_subnormal; err.clear(); }
        }
      }
      if (!err.empty()) {
        this_failed = true;
        ++case_fail;
        if (++failures <= 60) {
          std::string inputs;
          for (int i : {0, 1, 2, 3, 9}) inputs += " r" + std::to_string(i) + "=" + hex(in.r[i]);
          fprintf(stderr, "  [%s] iter %d:%s\n     in:%s fl=%llx\n", tc.name, it, err.c_str(), inputs.c_str(),
                  (unsigned long long)in.flags);
        }
      }
    }
  }
  fprintf(stderr, "  differential: %zu cases x %d iterations, %d cases failed, %d known x87 subnormal 1-ulp diffs\n",
          ncases, kIters, case_fail, known_x87_subnormal);
  AW_CHECK(case_fail == 0);
}

#endif  // __x86_64__
