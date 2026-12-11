#pragma once
// Shared helpers for the reference interpreter. Not part of the public API.
#include <Zydis/Zydis.h>

#include <cmath>
#include <cstdint>
#include <mutex>

#include "../memory/guest_memory.h"
#include "cpu_state.h"

namespace aw::interp {

enum RegKind : uint8_t { RK_NONE = 0, RK_GPR, RK_XMM, RK_ST, RK_MM, RK_SEG, RK_IP, RK_FLAGS, RK_OTHER };
struct RegInfo {
  RegKind kind = RK_NONE;
  uint8_t idx = 0;
  uint8_t bits = 0;
  bool hi8 = false;
};
const RegInfo& reg_info(ZydisRegister r);

inline uint64_t mask_bits(int bits) { return bits >= 64 ? ~0ull : ((1ull << bits) - 1); }
inline uint64_t sign_bit(int bits) { return 1ull << (bits - 1); }
inline int64_t sext(uint64_t v, int bits) {
  if (bits >= 64) return static_cast<int64_t>(v);
  uint64_t s = sign_bit(bits);
  v &= mask_bits(bits);
  return static_cast<int64_t>((v ^ s) - s);
}
inline bool parity8(uint64_t v) { return !__builtin_parity(static_cast<unsigned>(v & 0xff)); }

std::recursive_mutex& misaligned_atomic_lock();

struct Ctx {
  CpuState& c;
  GuestMemory& m;
  const ZydisDecodedInstruction& I;
  const ZydisDecodedOperand* O;
  uint64_t next;  // address of the next instruction
  bool lock;

  int osz() const { return I.operand_width; }
  int nops() const { return I.operand_count_visible; }

  // ---- registers ----
  uint64_t gpr(ZydisRegister r) const {
    const RegInfo& ri = reg_info(r);
    if (ri.kind == RK_IP) return next;
    uint64_t v = c.r[ri.idx];
    if (ri.hi8) return (v >> 8) & 0xff;
    return v & mask_bits(ri.bits);
  }
  void set_gpr(ZydisRegister r, uint64_t v) {
    const RegInfo& ri = reg_info(r);
    uint64_t& d = c.r[ri.idx];
    switch (ri.bits) {
      case 8:
        if (ri.hi8) d = (d & ~0xff00ull) | ((v & 0xff) << 8);
        else d = (d & ~0xffull) | (v & 0xff);
        break;
      case 16: d = (d & ~0xffffull) | (v & 0xffff); break;
      case 32: d = v & 0xffffffffull; break;
      default: d = v; break;
    }
  }
  uint64_t& reg64(int idx) { return c.r[idx]; }

  // ---- memory ----
  uint64_t ea(const ZydisDecodedOperand& o) const {
    uint64_t a = 0;
    if (o.mem.base != ZYDIS_REGISTER_NONE) a = gpr(o.mem.base);
    if (o.mem.index != ZYDIS_REGISTER_NONE) a += gpr(o.mem.index) * o.mem.scale;
    a += static_cast<uint64_t>(o.mem.disp.value);
    if (I.address_width == 32) a &= 0xffffffffull;
    else if (I.address_width == 16) a &= 0xffffull;
    if (o.mem.segment == ZYDIS_REGISTER_FS) a += c.fs_base;
    else if (o.mem.segment == ZYDIS_REGISTER_GS) a += c.gs_base;
    if (!c.is64) a &= 0xffffffffull;
    return a;
  }
  uint64_t rmem(uint64_t a, int bits) const {
    switch (bits) {
      case 8: return m.read<uint8_t>(a);
      case 16: return m.read<uint16_t>(a);
      case 32: return m.read<uint32_t>(a);
      default: return m.read<uint64_t>(a);
    }
  }
  void wmem(uint64_t a, int bits, uint64_t v) {
    switch (bits) {
      case 8: m.write<uint8_t>(a, static_cast<uint8_t>(v)); break;
      case 16: m.write<uint16_t>(a, static_cast<uint16_t>(v)); break;
      case 32: m.write<uint32_t>(a, static_cast<uint32_t>(v)); break;
      default: m.write<uint64_t>(a, v); break;
    }
  }

  // ---- operands (integer view) ----
  uint64_t rd(int i, int bits = 0) const {
    const ZydisDecodedOperand& o = O[i];
    if (!bits) bits = o.size;
    switch (o.type) {
      case ZYDIS_OPERAND_TYPE_REGISTER: return gpr(o.reg.value) & mask_bits(bits);
      case ZYDIS_OPERAND_TYPE_MEMORY: return rmem(ea(o), bits);
      case ZYDIS_OPERAND_TYPE_IMMEDIATE: return o.imm.value.u & mask_bits(bits);
      default: return 0;
    }
  }
  void wr(int i, uint64_t v) {
    const ZydisDecodedOperand& o = O[i];
    if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) set_gpr(o.reg.value, v);
    else if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) wmem(ea(o), o.size, v);
  }
  bool is_mem(int i) const { return O[i].type == ZYDIS_OPERAND_TYPE_MEMORY; }
  bool is_reg(int i) const { return O[i].type == ZYDIS_OPERAND_TYPE_REGISTER; }
  bool is_imm(int i) const { return O[i].type == ZYDIS_OPERAND_TYPE_IMMEDIATE; }

  // ---- stack ----
  int sw() const { return c.is64 ? 64 : 32; }
  void push(uint64_t v, int bits = 0) {
    if (!bits) bits = sw();
    uint64_t sp = (c.r[RSP] - bits / 8) & (c.is64 ? ~0ull : 0xffffffffull);
    wmem(sp, bits, v);
    c.r[RSP] = sp;
  }
  uint64_t pop(int bits = 0) {
    if (!bits) bits = sw();
    uint64_t sp = c.r[RSP] & (c.is64 ? ~0ull : 0xffffffffull);
    uint64_t v = rmem(sp, bits);
    c.r[RSP] = (sp + bits / 8) & (c.is64 ? ~0ull : 0xffffffffull);
    return v;
  }

  // ---- flags ----
  void szp(uint64_t res, int bits) {
    uint64_t f = c.rflags & ~(ZF | SF | PF);
    res &= mask_bits(bits);
    if (!res) f |= ZF;
    if (res & sign_bit(bits)) f |= SF;
    if (parity8(res)) f |= PF;
    c.rflags = f;
  }
  bool cond(int cc) const {
    uint64_t f = c.rflags;
    bool r;
    switch (cc >> 1) {
      case 0: r = f & OF; break;
      case 1: r = f & CF; break;
      case 2: r = f & ZF; break;
      case 3: r = (f & CF) || (f & ZF); break;
      case 4: r = f & SF; break;
      case 5: r = f & PF; break;
      case 6: r = ((f & SF) != 0) != ((f & OF) != 0); break;
      default: r = (f & ZF) || (((f & SF) != 0) != ((f & OF) != 0)); break;
    }
    return (cc & 1) ? !r : r;
  }

  [[noreturn]] void unsupported() const;
  [[noreturn]] void raise(uint32_t code) const { throw CpuException{code, c.rip}; }
};

// ALU primitives (eager flags). `fl` is updated in place.
uint64_t alu_add(uint64_t& fl, uint64_t a, uint64_t b, int bits, uint64_t cin);
uint64_t alu_sub(uint64_t& fl, uint64_t a, uint64_t b, int bits, uint64_t bin);
uint64_t alu_logic(uint64_t& fl, uint64_t res, int bits);

bool exec_sse(Ctx& x);   // returns false if mnemonic not handled
bool exec_x87(Ctx& x);
bool exec_mmx(Ctx& x);

}  // namespace aw::interp
