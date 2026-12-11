#pragma once
#include <cstdint>
#include <cstring>
#include <string>

namespace aw {

enum Gpr { RAX = 0, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15 };

enum Flag : uint64_t {
  CF = 1u << 0, PF = 1u << 2, AF = 1u << 4, ZF = 1u << 6, SF = 1u << 7,
  TF = 1u << 8, IF = 1u << 9, DF = 1u << 10, OF = 1u << 11, ID = 1u << 21,
};
constexpr uint64_t kStatusFlags = CF | PF | AF | ZF | SF | OF;

struct alignas(16) Xmm {
  uint8_t b[16];
  template <class T> T get(int i) const { T v; std::memcpy(&v, b + i * sizeof(T), sizeof(T)); return v; }
  template <class T> void set(int i, T v) { std::memcpy(b + i * sizeof(T), &v, sizeof(T)); }
  uint64_t lo() const { return get<uint64_t>(0); }
  uint64_t hi() const { return get<uint64_t>(1); }
};

// x87 is modelled with double precision. Windows sets the x87 precision control
// to 53 bits by default (control word 0x027F), so arithmetic results match
// except for the wider exponent range of 80-bit intermediates. This is a
// documented, tested restriction, not full 80-bit semantics.
struct X87 {
  double st[8] = {};
  uint16_t cw = 0x027F;
  uint16_t sw = 0;     // TOP in bits 11..13
  uint16_t tag = 0xFFFF;  // 2 bits per physical register, 3 = empty
  int top() const { return (sw >> 11) & 7; }
  void set_top(int t) { sw = static_cast<uint16_t>((sw & ~0x3800) | ((t & 7) << 11)); }
};

struct CpuState {
  uint64_t r[16] = {};
  uint64_t rip = 0;
  uint64_t rflags = 0x202;
  Xmm xmm[16] = {};
  uint32_t mxcsr = 0x1F80;
  X87 fpu;
  uint64_t fs_base = 0, gs_base = 0;
  bool is64 = false;
  uint32_t thread_id = 0;
  uint64_t teb = 0;
  uint64_t insn_count = 0;

  uint64_t sp() const { return is64 ? r[RSP] : (r[RSP] & 0xffffffffu); }
  bool flag(uint64_t f) const { return (rflags & f) != 0; }
  void set_flag(uint64_t f, bool v) { rflags = v ? (rflags | f) : (rflags & ~f); }
};

// Raised by the CPU for guest-visible exceptions (maps to Windows exception codes).
struct CpuException {
  uint32_t code;  // e.g. 0xC0000094 integer divide by zero
  uint64_t rip;
  uint64_t addr = 0;
};

// Raised when the translator/interpreter meets an instruction it does not
// implement. This is reported to the user; it is never skipped silently.
struct UnsupportedInstruction {
  uint64_t rip;
  std::string text;
};

constexpr uint32_t kExcAccessViolation = 0xC0000005;
constexpr uint32_t kExcIllegalInstruction = 0xC000001D;
constexpr uint32_t kExcIntDivideByZero = 0xC0000094;
constexpr uint32_t kExcIntOverflow = 0xC0000095;
constexpr uint32_t kExcPrivileged = 0xC0000096;
constexpr uint32_t kExcBreakpoint = 0x80000003;
constexpr uint32_t kExcSingleStep = 0x80000004;
constexpr uint32_t kExcStackOverflow = 0xC00000FD;
constexpr uint32_t kExcFastFail = 0xC0000409;

}  // namespace aw
