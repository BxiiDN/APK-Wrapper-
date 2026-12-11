#include "interp.h"

#include <chrono>
#include <cstring>

#include "../common/log.h"
#include "../memory/guest_memory.h"
#include "interp_internal.h"

namespace aw {

struct DecodedInsn {
  ZydisDecodedInstruction ins;
  ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
  uint64_t addr;
};

namespace interp {

namespace {
RegInfo g_regs[ZYDIS_REGISTER_MAX_VALUE + 1];
std::once_flag g_once;
void init_regs() {
  for (int i = 0; i <= 19; ++i) {  // AL..R15B
    RegInfo& r = g_regs[ZYDIS_REGISTER_AL + i];
    r.kind = RK_GPR;
    r.bits = 8;
    if (i < 4) r.idx = i;
    else if (i < 8) { r.idx = i - 4; r.hi8 = true; }
    else if (i < 12) r.idx = i - 4;
    else r.idx = i - 4;
  }
  for (int i = 0; i < 16; ++i) {
    g_regs[ZYDIS_REGISTER_AX + i] = {RK_GPR, static_cast<uint8_t>(i), 16, false};
    g_regs[ZYDIS_REGISTER_EAX + i] = {RK_GPR, static_cast<uint8_t>(i), 32, false};
    g_regs[ZYDIS_REGISTER_RAX + i] = {RK_GPR, static_cast<uint8_t>(i), 64, false};
    g_regs[ZYDIS_REGISTER_XMM0 + i] = {RK_XMM, static_cast<uint8_t>(i), 128, false};
  }
  for (int i = 0; i < 8; ++i) {
    g_regs[ZYDIS_REGISTER_ST0 + i] = {RK_ST, static_cast<uint8_t>(i), 80, false};
    g_regs[ZYDIS_REGISTER_MM0 + i] = {RK_MM, static_cast<uint8_t>(i), 64, false};
  }
  g_regs[ZYDIS_REGISTER_EIP] = {RK_IP, 0, 32, false};
  g_regs[ZYDIS_REGISTER_RIP] = {RK_IP, 0, 64, false};
  for (auto s : {ZYDIS_REGISTER_ES, ZYDIS_REGISTER_CS, ZYDIS_REGISTER_SS, ZYDIS_REGISTER_DS,
                 ZYDIS_REGISTER_FS, ZYDIS_REGISTER_GS})
    g_regs[s] = {RK_SEG, 0, 16, false};
}
}  // namespace

const RegInfo& reg_info(ZydisRegister r) { return g_regs[r]; }

std::recursive_mutex& misaligned_atomic_lock() {
  static std::recursive_mutex mu;
  return mu;
}

void Ctx::unsupported() const {
  ZydisFormatter f;
  ZydisFormatterInit(&f, ZYDIS_FORMATTER_STYLE_INTEL);
  char buf[256];
  ZydisFormatterFormatInstruction(&f, &I, O, I.operand_count_visible, buf, sizeof(buf), c.rip, nullptr);
  throw UnsupportedInstruction{c.rip, buf};
}

uint64_t alu_add(uint64_t& fl, uint64_t a, uint64_t b, int bits, uint64_t cin) {
  uint64_t m = mask_bits(bits);
  a &= m;
  b &= m;
  unsigned __int128 r = static_cast<unsigned __int128>(a) + b + cin;
  uint64_t res = static_cast<uint64_t>(r) & m;
  bool cf = bits == 64 ? (r >> 64) != 0 : ((static_cast<uint64_t>(r) >> bits) & 1);
  uint64_t f = fl & ~kStatusFlags;
  if (cf) f |= CF;
  if ((a ^ res) & (b ^ res) & sign_bit(bits)) f |= OF;
  if ((a ^ b ^ res) & 0x10) f |= AF;
  if (!res) f |= ZF;
  if (res & sign_bit(bits)) f |= SF;
  if (parity8(res)) f |= PF;
  fl = f;
  return res;
}

uint64_t alu_sub(uint64_t& fl, uint64_t a, uint64_t b, int bits, uint64_t bin) {
  uint64_t m = mask_bits(bits);
  a &= m;
  b &= m;
  uint64_t res = (a - b - bin) & m;
  uint64_t f = fl & ~kStatusFlags;
  if (static_cast<unsigned __int128>(a) < static_cast<unsigned __int128>(b) + bin) f |= CF;
  if ((a ^ b) & (a ^ res) & sign_bit(bits)) f |= OF;
  if ((a ^ b ^ res) & 0x10) f |= AF;
  if (!res) f |= ZF;
  if (res & sign_bit(bits)) f |= SF;
  if (parity8(res)) f |= PF;
  fl = f;
  return res;
}

uint64_t alu_logic(uint64_t& fl, uint64_t res, int bits) {
  res &= mask_bits(bits);
  uint64_t f = fl & ~kStatusFlags;
  if (!res) f |= ZF;
  if (res & sign_bit(bits)) f |= SF;
  if (parity8(res)) f |= PF;
  fl = f;
  return res;
}

namespace {

int cc_of(ZydisMnemonic mn, ZydisMnemonic base_o) {
  // Callers pass the "O" variant of a family; families are laid out in the
  // order Zydis sorts mnemonics alphabetically, so map explicitly instead.
  (void)base_o;
  switch (mn) {
#define CC(SUF, N) case ZYDIS_MNEMONIC_J##SUF: case ZYDIS_MNEMONIC_SET##SUF: case ZYDIS_MNEMONIC_CMOV##SUF: return N;
    CC(O, 0) CC(NO, 1) CC(B, 2) CC(NB, 3) CC(Z, 4) CC(NZ, 5) CC(BE, 6) CC(NBE, 7)
    CC(S, 8) CC(NS, 9) CC(P, 10) CC(NP, 11) CC(L, 12) CC(NL, 13) CC(LE, 14) CC(NLE, 15)
#undef CC
    default: return -1;
  }
}

bool is_jcc(ZydisMnemonic m) {
  switch (m) {
    case ZYDIS_MNEMONIC_JO: case ZYDIS_MNEMONIC_JNO: case ZYDIS_MNEMONIC_JB: case ZYDIS_MNEMONIC_JNB:
    case ZYDIS_MNEMONIC_JZ: case ZYDIS_MNEMONIC_JNZ: case ZYDIS_MNEMONIC_JBE: case ZYDIS_MNEMONIC_JNBE:
    case ZYDIS_MNEMONIC_JS: case ZYDIS_MNEMONIC_JNS: case ZYDIS_MNEMONIC_JP: case ZYDIS_MNEMONIC_JNP:
    case ZYDIS_MNEMONIC_JL: case ZYDIS_MNEMONIC_JNL: case ZYDIS_MNEMONIC_JLE: case ZYDIS_MNEMONIC_JNLE:
      return true;
    default: return false;
  }
}
bool is_setcc(ZydisMnemonic m) {
  switch (m) {
    case ZYDIS_MNEMONIC_SETO: case ZYDIS_MNEMONIC_SETNO: case ZYDIS_MNEMONIC_SETB: case ZYDIS_MNEMONIC_SETNB:
    case ZYDIS_MNEMONIC_SETZ: case ZYDIS_MNEMONIC_SETNZ: case ZYDIS_MNEMONIC_SETBE: case ZYDIS_MNEMONIC_SETNBE:
    case ZYDIS_MNEMONIC_SETS: case ZYDIS_MNEMONIC_SETNS: case ZYDIS_MNEMONIC_SETP: case ZYDIS_MNEMONIC_SETNP:
    case ZYDIS_MNEMONIC_SETL: case ZYDIS_MNEMONIC_SETNL: case ZYDIS_MNEMONIC_SETLE: case ZYDIS_MNEMONIC_SETNLE:
      return true;
    default: return false;
  }
}
bool is_cmovcc(ZydisMnemonic m) {
  switch (m) {
    case ZYDIS_MNEMONIC_CMOVO: case ZYDIS_MNEMONIC_CMOVNO: case ZYDIS_MNEMONIC_CMOVB: case ZYDIS_MNEMONIC_CMOVNB:
    case ZYDIS_MNEMONIC_CMOVZ: case ZYDIS_MNEMONIC_CMOVNZ: case ZYDIS_MNEMONIC_CMOVBE: case ZYDIS_MNEMONIC_CMOVNBE:
    case ZYDIS_MNEMONIC_CMOVS: case ZYDIS_MNEMONIC_CMOVNS: case ZYDIS_MNEMONIC_CMOVP: case ZYDIS_MNEMONIC_CMOVNP:
    case ZYDIS_MNEMONIC_CMOVL: case ZYDIS_MNEMONIC_CMOVNL: case ZYDIS_MNEMONIC_CMOVLE: case ZYDIS_MNEMONIC_CMOVNLE:
      return true;
    default: return false;
  }
}

template <class T>
bool cas_host(uint8_t* p, uint64_t& expected, uint64_t desired) {
  T e = static_cast<T>(expected);
  bool ok = __atomic_compare_exchange_n(reinterpret_cast<T*>(p), &e, static_cast<T>(desired), false,
                                        __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
  expected = e;
  return ok;
}

// Read-modify-write of operand i. With LOCK and a memory operand the update is
// a real host compare-and-swap so other guest threads observe x86 atomicity.
template <class F>
void rmw(Ctx& x, int i, F f, bool force_lock = false) {
  if (!x.is_mem(i)) {
    x.wr(i, f(x.rd(i)));
    return;
  }
  uint64_t a = x.ea(x.O[i]);
  int bits = x.O[i].size;
  if (!x.lock && !force_lock) {
    x.wmem(a, bits, f(x.rmem(a, bits)));
    return;
  }
  int n = bits / 8;
  uint8_t* hp = x.m.host_checked(a, n, kAccWrite);
  if (!x.m.check(a, n, kAccRead)) throw GuestFault{a, kAccRead};
  if ((a & (n - 1)) == 0) {
    uint64_t saved = x.c.rflags;
    uint64_t old = x.rmem(a, bits);
    for (;;) {
      x.c.rflags = saved;
      uint64_t nv = f(old);
      bool ok = n == 1 ? cas_host<uint8_t>(hp, old, nv)
              : n == 2 ? cas_host<uint16_t>(hp, old, nv)
              : n == 4 ? cas_host<uint32_t>(hp, old, nv)
                       : cas_host<uint64_t>(hp, old, nv);
      if (ok) return;
    }
  }
  std::lock_guard<std::recursive_mutex> lk(misaligned_atomic_lock());
  x.wmem(a, bits, f(x.rmem(a, bits)));
}

uint64_t tsc_now() {
  using namespace std::chrono;
  return static_cast<uint64_t>(duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count()) * 3;
}

void do_cpuid(CpuState& c) {
  uint32_t leaf = static_cast<uint32_t>(c.r[RAX]), sub = static_cast<uint32_t>(c.r[RCX]);
  uint32_t a = 0, b = 0, cc = 0, d = 0;
  (void)sub;
  auto str4 = [](const char* s) { uint32_t v; std::memcpy(&v, s, 4); return v; };
  switch (leaf) {
    case 0: a = 1; b = str4("Genu"); d = str4("ineI"); cc = str4("ntel"); break;
    case 1:
      a = 0x000306A9;            // family 6
      b = 0x00010800;            // CLFLUSH line 64 bytes, 1 logical CPU
      cc = (1u << 23);           // POPCNT
      if (c.is64) cc |= (1u << 13);  // CMPXCHG16B
      d = (1u << 0) | (1u << 4) | (1u << 8) | (1u << 15) | (1u << 25) | (1u << 26);  // FPU TSC CX8 CMOV SSE SSE2
      break;
    case 0x80000000: a = 0x80000004; break;
    case 0x80000001:
      if (c.is64) { cc = 1u; d = (1u << 29) | (1u << 11); }
      d |= (1u << 20);
      break;
    case 0x80000002: case 0x80000003: case 0x80000004: {
      static const char brand[49] = "APK-Wrapper x86 translator                      ";
      const char* p = brand + (leaf - 0x80000002) * 16;
      a = str4(p); b = str4(p + 4); cc = str4(p + 8); d = str4(p + 12);
      break;
    }
    default: break;
  }
  c.r[RAX] = a; c.r[RBX] = b; c.r[RCX] = cc; c.r[RDX] = d;
}

// String instruction element size by mnemonic, 0 if not a string op.
int string_size(ZydisMnemonic m) {
  switch (m) {
    case ZYDIS_MNEMONIC_MOVSB: case ZYDIS_MNEMONIC_STOSB: case ZYDIS_MNEMONIC_LODSB:
    case ZYDIS_MNEMONIC_SCASB: case ZYDIS_MNEMONIC_CMPSB: return 8;
    case ZYDIS_MNEMONIC_MOVSW: case ZYDIS_MNEMONIC_STOSW: case ZYDIS_MNEMONIC_LODSW:
    case ZYDIS_MNEMONIC_SCASW: case ZYDIS_MNEMONIC_CMPSW: return 16;
    case ZYDIS_MNEMONIC_MOVSD: case ZYDIS_MNEMONIC_STOSD: case ZYDIS_MNEMONIC_LODSD:
    case ZYDIS_MNEMONIC_SCASD: case ZYDIS_MNEMONIC_CMPSD: return 32;
    case ZYDIS_MNEMONIC_MOVSQ: case ZYDIS_MNEMONIC_STOSQ: case ZYDIS_MNEMONIC_LODSQ:
    case ZYDIS_MNEMONIC_SCASQ: case ZYDIS_MNEMONIC_CMPSQ: return 64;
    default: return 0;
  }
}

bool has_xmm_operand(const Ctx& x) {
  for (int i = 0; i < x.I.operand_count_visible; ++i)
    if (x.O[i].type == ZYDIS_OPERAND_TYPE_REGISTER && reg_info(x.O[i].reg.value).kind == RK_XMM) return true;
  return false;
}

void exec_string(Ctx& x, ZydisMnemonic mn, int bits) {
  CpuState& c = x.c;
  const int aw = x.I.address_width;
  const uint64_t am = mask_bits(aw);
  const int n = bits / 8;
  const bool rep = x.I.attributes & (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE | ZYDIS_ATTRIB_HAS_REPNE);
  const bool repne = x.I.attributes & ZYDIS_ATTRIB_HAS_REPNE;
  const int64_t step = c.flag(DF) ? -n : n;
  uint64_t src_seg = 0;
  if (x.I.attributes & ZYDIS_ATTRIB_HAS_SEGMENT_FS) src_seg = c.fs_base;
  if (x.I.attributes & ZYDIS_ATTRIB_HAS_SEGMENT_GS) src_seg = c.gs_base;
  auto cnt = [&]() -> uint64_t { return c.r[RCX] & am; };
  auto set_cnt = [&](uint64_t v) { if (aw == 64) c.r[RCX] = v; else if (aw == 32) c.r[RCX] = v & 0xffffffff; else c.r[RCX] = (c.r[RCX] & ~0xffffull) | (v & 0xffff); };
  auto areg = [&](int r) -> uint64_t { return c.r[r] & am; };
  auto set_areg = [&](int r, uint64_t v) { if (aw == 64) c.r[r] = v; else if (aw == 32) c.r[r] = v & 0xffffffff; else c.r[r] = (c.r[r] & ~0xffffull) | (v & 0xffff); };
  auto lin = [&](uint64_t a, uint64_t seg) { uint64_t v = a + seg; return c.is64 ? v : (v & 0xffffffff); };
  const uint64_t accm = mask_bits(bits);

  // Fast paths for the common forward, non-overlapping bulk copy/fill.
  if (rep && !c.flag(DF) && (mn == ZYDIS_MNEMONIC_MOVSB || mn == ZYDIS_MNEMONIC_MOVSW ||
                             mn == ZYDIS_MNEMONIC_MOVSD || mn == ZYDIS_MNEMONIC_MOVSQ)) {
    uint64_t count = cnt(), bytes = count * n;
    uint64_t s = lin(areg(RSI), src_seg), d = lin(areg(RDI), 0);
    if (count && bytes / n == count && (d + bytes <= s || s + bytes <= d) && x.m.check(s, bytes, kAccRead) &&
        x.m.check(d, bytes, kAccWrite)) {
      std::memmove(x.m.host_checked(d, bytes, kAccWrite), x.m.host(s), bytes);
      set_areg(RSI, areg(RSI) + bytes);
      set_areg(RDI, areg(RDI) + bytes);
      set_cnt(0);
      return;
    }
  }
  if (rep && !c.flag(DF) && (mn == ZYDIS_MNEMONIC_STOSB || mn == ZYDIS_MNEMONIC_STOSD ||
                             mn == ZYDIS_MNEMONIC_STOSW || mn == ZYDIS_MNEMONIC_STOSQ)) {
    uint64_t count = cnt(), bytes = count * n;
    uint64_t d = lin(areg(RDI), 0);
    if (count && bytes / n == count && x.m.check(d, bytes, kAccWrite)) {
      uint8_t* hp = x.m.host_checked(d, bytes, kAccWrite);
      uint64_t v = c.r[RAX] & accm;
      if (n == 1) std::memset(hp, static_cast<int>(v), bytes);
      else for (uint64_t i = 0; i < count; ++i) std::memcpy(hp + i * n, &v, n);
      set_areg(RDI, areg(RDI) + bytes);
      set_cnt(0);
      return;
    }
  }

  for (;;) {
    if (rep && cnt() == 0) break;
    switch (mn) {
      case ZYDIS_MNEMONIC_MOVSB: case ZYDIS_MNEMONIC_MOVSW: case ZYDIS_MNEMONIC_MOVSD: case ZYDIS_MNEMONIC_MOVSQ:
        x.wmem(lin(areg(RDI), 0), bits, x.rmem(lin(areg(RSI), src_seg), bits));
        set_areg(RSI, areg(RSI) + step);
        set_areg(RDI, areg(RDI) + step);
        break;
      case ZYDIS_MNEMONIC_STOSB: case ZYDIS_MNEMONIC_STOSW: case ZYDIS_MNEMONIC_STOSD: case ZYDIS_MNEMONIC_STOSQ:
        x.wmem(lin(areg(RDI), 0), bits, c.r[RAX] & accm);
        set_areg(RDI, areg(RDI) + step);
        break;
      case ZYDIS_MNEMONIC_LODSB: case ZYDIS_MNEMONIC_LODSW: case ZYDIS_MNEMONIC_LODSD: case ZYDIS_MNEMONIC_LODSQ: {
        uint64_t v = x.rmem(lin(areg(RSI), src_seg), bits);
        static const ZydisRegister acc[] = {ZYDIS_REGISTER_AL, ZYDIS_REGISTER_AX, ZYDIS_REGISTER_EAX, ZYDIS_REGISTER_RAX};
        x.set_gpr(acc[bits == 8 ? 0 : bits == 16 ? 1 : bits == 32 ? 2 : 3], v);
        set_areg(RSI, areg(RSI) + step);
        break;
      }
      case ZYDIS_MNEMONIC_SCASB: case ZYDIS_MNEMONIC_SCASW: case ZYDIS_MNEMONIC_SCASD: case ZYDIS_MNEMONIC_SCASQ:
        alu_sub(c.rflags, c.r[RAX], x.rmem(lin(areg(RDI), 0), bits), bits, 0);
        set_areg(RDI, areg(RDI) + step);
        break;
      default:  // CMPS
        alu_sub(c.rflags, x.rmem(lin(areg(RSI), src_seg), bits), x.rmem(lin(areg(RDI), 0), bits), bits, 0);
        set_areg(RSI, areg(RSI) + step);
        set_areg(RDI, areg(RDI) + step);
        break;
    }
    if (!rep) break;
    set_cnt(cnt() - 1);
    bool cmp = mn == ZYDIS_MNEMONIC_SCASB || mn == ZYDIS_MNEMONIC_SCASW || mn == ZYDIS_MNEMONIC_SCASD ||
               mn == ZYDIS_MNEMONIC_SCASQ || mn == ZYDIS_MNEMONIC_CMPSB || mn == ZYDIS_MNEMONIC_CMPSW ||
               mn == ZYDIS_MNEMONIC_CMPSD || mn == ZYDIS_MNEMONIC_CMPSQ;
    if (cmp) {
      if (repne && c.flag(ZF)) break;
      if (!repne && !c.flag(ZF)) break;
    }
  }
}

// A count of zero leaves flags alone but a 32-bit register destination is
// still written, which zero-extends it to 64 bits.
void zext_noop(Ctx& x) {
  uint64_t v = x.rd(0);
  if (x.is_reg(0) && x.O[0].size == 32) x.wr(0, v);
}

// Shift/rotate group. Returns false if not one of them.
bool exec_shift(Ctx& x, ZydisMnemonic mn) {
  CpuState& c = x.c;
  int bits = x.O[0].size;
  uint64_t m = mask_bits(bits);
  uint64_t raw = x.nops() >= 2 ? x.rd(1, 8) : 1;
  unsigned cnt = static_cast<unsigned>(raw & (bits == 64 ? 0x3f : 0x1f));
  switch (mn) {
    case ZYDIS_MNEMONIC_SHL: case ZYDIS_MNEMONIC_SHR: case ZYDIS_MNEMONIC_SAR: {
      if (!cnt) { zext_noop(x); return true; }
      rmw(x, 0, [&](uint64_t v) {
        v &= m;
        uint64_t res; bool cf; bool of;
        if (mn == ZYDIS_MNEMONIC_SHR) {
          res = cnt >= 64 ? 0 : (v >> cnt);
          cf = cnt <= 64 ? ((v >> (cnt - 1)) & 1) : 0;
          of = (v & sign_bit(bits)) != 0;
        } else if (mn == ZYDIS_MNEMONIC_SAR) {
          int64_t sv = sext(v, bits);
          res = static_cast<uint64_t>(sv >> (cnt >= 64 ? 63 : cnt)) & m;
          cf = (static_cast<uint64_t>(sv >> (cnt - 1 >= 64 ? 63 : cnt - 1)) & 1);
          of = false;
        } else {
          res = cnt >= 64 ? 0 : (v << cnt) & m;
          cf = cnt <= static_cast<unsigned>(bits) ? ((v >> (bits - cnt)) & 1) : 0;
          of = ((res & sign_bit(bits)) != 0) != cf;
        }
        alu_logic(c.rflags, res, bits);
        c.set_flag(CF, cf);
        c.set_flag(OF, of);
        return res;
      });
      return true;
    }
    case ZYDIS_MNEMONIC_ROL: case ZYDIS_MNEMONIC_ROR: {
      if (!cnt) { zext_noop(x); return true; }
      unsigned r = cnt % bits;
      rmw(x, 0, [&](uint64_t v) {
        v &= m;
        uint64_t res;
        if (mn == ZYDIS_MNEMONIC_ROL) {
          res = r ? (((v << r) | (v >> (bits - r))) & m) : v;
          c.set_flag(CF, res & 1);
          c.set_flag(OF, ((res & sign_bit(bits)) != 0) != ((res & 1) != 0));
        } else {
          res = r ? (((v >> r) | (v << (bits - r))) & m) : v;
          bool msb = res & sign_bit(bits), msb1 = res & (sign_bit(bits) >> 1);
          c.set_flag(CF, msb);
          c.set_flag(OF, msb != msb1);
        }
        return res;
      });
      return true;
    }
    case ZYDIS_MNEMONIC_RCL: case ZYDIS_MNEMONIC_RCR: {
      unsigned n = cnt;
      if (bits == 8) n %= 9;
      else if (bits == 16) n %= 17;
      if (!cnt) { zext_noop(x); return true; }
      rmw(x, 0, [&](uint64_t v) {
        v &= m;
        bool cf = c.flag(CF);
        if (mn == ZYDIS_MNEMONIC_RCL) {
          for (unsigned i = 0; i < n; ++i) {
            bool nc = v & sign_bit(bits);
            v = ((v << 1) | (cf ? 1 : 0)) & m;
            cf = nc;
          }
          c.set_flag(CF, cf);
          c.set_flag(OF, ((v & sign_bit(bits)) != 0) != cf);
        } else {
          c.set_flag(OF, ((v & sign_bit(bits)) != 0) != cf);
          for (unsigned i = 0; i < n; ++i) {
            bool nc = v & 1;
            v = (v >> 1) | (cf ? sign_bit(bits) : 0);
            cf = nc;
          }
          c.set_flag(CF, cf);
        }
        return v;
      });
      return true;
    }
    case ZYDIS_MNEMONIC_SHLD: case ZYDIS_MNEMONIC_SHRD: {
      unsigned n = static_cast<unsigned>(x.rd(2, 8) & (bits == 64 ? 0x3f : 0x1f));
      if (!n) { zext_noop(x); return true; }
      uint64_t src = x.rd(1);
      rmw(x, 0, [&](uint64_t v) {
        v &= m;
        uint64_t res; bool cf;
        if (bits == 16 && n > 16) {  // architecturally undefined; produce a deterministic value
          n &= 15;
          if (!n) return v;
        }
        if (mn == ZYDIS_MNEMONIC_SHLD) {
          res = ((v << n) | (src >> (bits - n))) & m;
          cf = (v >> (bits - n)) & 1;
        } else {
          res = ((v >> n) | (src << (bits - n))) & m;
          cf = (v >> (n - 1)) & 1;
        }
        alu_logic(c.rflags, res, bits);
        c.set_flag(CF, cf);
        c.set_flag(OF, ((res ^ v) & sign_bit(bits)) != 0);
        return res;
      });
      return true;
    }
    default: return false;
  }
}

}  // namespace
}  // namespace interp

using namespace interp;

Interpreter::Interpreter(GuestMemory& mem, ThunkDispatcher* thunks) : mem_(mem), thunks_(thunks) {
  std::call_once(g_once, init_regs);
}
Interpreter::~Interpreter() = default;

void Interpreter::invalidate_page(uint64_t page_va) {
  auto it = page_index_.find(page_va);
  if (it == page_index_.end()) return;
  for (uint64_t a : it->second) {
    auto ci = cache_.find(a);
    if (ci != cache_.end()) {
      graveyard_.push_back(std::move(ci->second));  // may be executing right now
      cache_.erase(ci);
    }
  }
  page_index_.erase(it);
}

const DecodedInsn& Interpreter::decode(CpuState& c, uint64_t rip) {
  auto it = cache_.find(rip);
  if (it != cache_.end()) return *it->second;
  uint8_t buf[16];
  size_t n = mem_.fetch(rip, buf, 15);
  if (n == 0) throw GuestFault{rip, kAccExec};
  static thread_local ZydisDecoder dec32, dec64;
  static thread_local bool inited = false;
  if (!inited) {
    ZydisDecoderInit(&dec32, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    ZydisDecoderInit(&dec64, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    inited = true;
  }
  auto d = std::make_unique<DecodedInsn>();
  d->addr = rip;
  ZyanStatus st = ZydisDecoderDecodeFull(c.is64 ? &dec64 : &dec32, buf, n, &d->ins, d->ops);
  if (!ZYAN_SUCCESS(st)) {
    if (n < 15) throw GuestFault{rip + n, kAccExec};  // instruction runs into a non-executable page
    throw CpuException{kExcIllegalInstruction, rip};
  }
  uint64_t first = rip & ~(kGuestPage - 1), last = (rip + d->ins.length - 1) & ~(kGuestPage - 1);
  for (uint64_t p = first; p <= last; p += kGuestPage) {
    mem_.mark_code(p);
    page_index_[p].push_back(rip);
  }
  auto* raw = d.get();
  cache_[rip] = std::move(d);
  return *raw;
}

bool Interpreter::run(CpuState& c, uint64_t stop_rip, uint64_t max_insns) {
  for (uint64_t i = 0; i < max_insns; ++i) {
    if (c.rip == stop_rip) return true;
    if (thunks_ && thunks_->is_thunk(c.rip)) {
      thunks_->dispatch(c);
      continue;
    }
    step(c);
  }
  return c.rip == stop_rip;
}

void Interpreter::step(CpuState& c) {
  if (!graveyard_.empty()) graveyard_.clear();
  const DecodedInsn& d = decode(c, c.rip);
  exec(c, d);
  ++c.insn_count;
}

std::string Interpreter::disasm(GuestMemory& mem, uint64_t addr, bool is64) {
  uint8_t buf[16];
  size_t n = mem.fetch(addr, buf, 15);
  if (!n) return "<not executable>";
  ZydisDecoder dec;
  ZydisDecoderInit(&dec, is64 ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LEGACY_32,
                   is64 ? ZYDIS_STACK_WIDTH_64 : ZYDIS_STACK_WIDTH_32);
  ZydisDecodedInstruction ins;
  ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
  if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, buf, n, &ins, ops))) return "<invalid>";
  ZydisFormatter f;
  ZydisFormatterInit(&f, ZYDIS_FORMATTER_STYLE_INTEL);
  char out[256];
  ZydisFormatterFormatInstruction(&f, &ins, ops, ins.operand_count_visible, out, sizeof(out), addr, nullptr);
  return out;
}

void Interpreter::exec(CpuState& c, const DecodedInsn& d) {
  const uint64_t ipmask = c.is64 ? ~0ull : 0xffffffffull;
  uint64_t next = (c.rip + d.ins.length) & ipmask;
  Ctx x{c, mem_, d.ins, d.ops, next, (d.ins.attributes & ZYDIS_ATTRIB_HAS_LOCK) != 0};
  uint64_t nr = next;
  const ZydisMnemonic mn = d.ins.mnemonic;
  auto rel_target = [&](int i) { return (next + static_cast<uint64_t>(x.O[i].imm.value.s)) & ipmask; };
  auto branch_target = [&](int i) {
    return x.is_imm(i) && x.O[i].imm.is_relative ? rel_target(i) : (x.rd(i) & ipmask);
  };

  if (is_jcc(mn)) {
    if (x.cond(cc_of(mn, mn))) nr = rel_target(0);
    c.rip = nr;
    return;
  }
  if (is_setcc(mn)) {
    x.wr(0, x.cond(cc_of(mn, mn)) ? 1 : 0);
    c.rip = nr;
    return;
  }
  if (is_cmovcc(mn)) {
    uint64_t v = x.rd(1);  // source is always read (may fault)
    if (x.cond(cc_of(mn, mn))) x.wr(0, v);
    else if (x.O[0].size == 32) x.wr(0, x.rd(0));  // 32-bit dest is zero-extended regardless
    c.rip = nr;
    return;
  }
  if (int sb = string_size(mn); sb && !has_xmm_operand(x)) {
    exec_string(x, mn, sb);
    c.rip = nr;
    return;
  }

  uint64_t& fl = c.rflags;
  switch (mn) {
    case ZYDIS_MNEMONIC_NOP: case ZYDIS_MNEMONIC_PAUSE: case ZYDIS_MNEMONIC_ENDBR32: case ZYDIS_MNEMONIC_ENDBR64:
    case ZYDIS_MNEMONIC_PREFETCH: case ZYDIS_MNEMONIC_PREFETCHW: case ZYDIS_MNEMONIC_PREFETCHT0:
    case ZYDIS_MNEMONIC_PREFETCHT1: case ZYDIS_MNEMONIC_PREFETCHT2: case ZYDIS_MNEMONIC_PREFETCHNTA:
    case ZYDIS_MNEMONIC_CLFLUSH: case ZYDIS_MNEMONIC_FWAIT:
      break;
    case ZYDIS_MNEMONIC_LFENCE: case ZYDIS_MNEMONIC_MFENCE: case ZYDIS_MNEMONIC_SFENCE:
      __atomic_thread_fence(__ATOMIC_SEQ_CST);
      break;
    case ZYDIS_MNEMONIC_MOV:
      if (x.is_reg(0) && reg_info(x.O[0].reg.value).kind == RK_SEG) unsupported_["mov to segment"]++, x.unsupported();
      if (x.is_reg(1) && reg_info(x.O[1].reg.value).kind == RK_SEG) {
        // Reading a selector: report the flat-model values Windows uses.
        ZydisRegister s = x.O[1].reg.value;
        uint64_t sel = s == ZYDIS_REGISTER_CS ? (c.is64 ? 0x33 : 0x23) : s == ZYDIS_REGISTER_FS ? (c.is64 ? 0x53 : 0x3b)
                     : s == ZYDIS_REGISTER_GS ? (c.is64 ? 0x2b : 0) : 0x2b;
        x.wr(0, sel);
        break;
      }
      x.wr(0, x.rd(1, x.O[0].size));  // immediates are sign-extended to the destination size
      break;
    case ZYDIS_MNEMONIC_MOVZX: x.wr(0, x.rd(1)); break;
    case ZYDIS_MNEMONIC_MOVSX: case ZYDIS_MNEMONIC_MOVSXD:
      x.wr(0, static_cast<uint64_t>(sext(x.rd(1), x.O[1].size)));
      break;
    case ZYDIS_MNEMONIC_LEA: {
      const auto& o = x.O[1];
      uint64_t a = 0;
      if (o.mem.base != ZYDIS_REGISTER_NONE) a = x.gpr(o.mem.base);
      if (o.mem.index != ZYDIS_REGISTER_NONE) a += x.gpr(o.mem.index) * o.mem.scale;
      a += static_cast<uint64_t>(o.mem.disp.value);
      if (d.ins.address_width == 32) a &= 0xffffffff;
      x.wr(0, a);
      break;
    }
    case ZYDIS_MNEMONIC_XCHG: {
      if (x.is_mem(0) || x.is_mem(1)) {
        int mi = x.is_mem(0) ? 0 : 1, ri = 1 - mi;
        uint64_t rv = x.rd(ri), old = 0;
        rmw(x, mi, [&](uint64_t v) { old = v; return rv; }, true);
        x.wr(ri, old);
      } else {
        uint64_t a = x.rd(0), b = x.rd(1);
        x.wr(0, b);
        x.wr(1, a);
      }
      break;
    }
    case ZYDIS_MNEMONIC_BSWAP: {
      uint64_t v = x.rd(0);
      if (x.O[0].size == 64) v = __builtin_bswap64(v);
      else if (x.O[0].size == 32) v = __builtin_bswap32(static_cast<uint32_t>(v));
      else v = 0;  // 16-bit form is undefined; real CPUs zero it
      x.wr(0, v);
      break;
    }
    case ZYDIS_MNEMONIC_ADD: case ZYDIS_MNEMONIC_ADC: case ZYDIS_MNEMONIC_SUB: case ZYDIS_MNEMONIC_SBB:
    case ZYDIS_MNEMONIC_AND: case ZYDIS_MNEMONIC_OR: case ZYDIS_MNEMONIC_XOR: {
      int bits = x.O[0].size;
      uint64_t b = x.rd(1, bits);
      rmw(x, 0, [&](uint64_t a) -> uint64_t {
        switch (mn) {
          case ZYDIS_MNEMONIC_ADD: return alu_add(fl, a, b, bits, 0);
          case ZYDIS_MNEMONIC_ADC: return alu_add(fl, a, b, bits, (fl & CF) ? 1 : 0);
          case ZYDIS_MNEMONIC_SUB: return alu_sub(fl, a, b, bits, 0);
          case ZYDIS_MNEMONIC_SBB: return alu_sub(fl, a, b, bits, (fl & CF) ? 1 : 0);
          case ZYDIS_MNEMONIC_AND: return alu_logic(fl, a & b, bits);
          case ZYDIS_MNEMONIC_OR: return alu_logic(fl, a | b, bits);
          default: return alu_logic(fl, a ^ b, bits);
        }
      });
      break;
    }
    case ZYDIS_MNEMONIC_CMP: {
      int bits = x.O[0].size;
      alu_sub(fl, x.rd(0), x.rd(1, bits), bits, 0);
      break;
    }
    case ZYDIS_MNEMONIC_TEST: {
      int bits = x.O[0].size;
      alu_logic(fl, x.rd(0) & x.rd(1, bits), bits);
      break;
    }
    case ZYDIS_MNEMONIC_INC: case ZYDIS_MNEMONIC_DEC: {
      int bits = x.O[0].size;
      rmw(x, 0, [&](uint64_t a) {
        bool cf = fl & CF;
        uint64_t r = mn == ZYDIS_MNEMONIC_INC ? alu_add(fl, a, 1, bits, 0) : alu_sub(fl, a, 1, bits, 0);
        c.set_flag(CF, cf);
        return r;
      });
      break;
    }
    case ZYDIS_MNEMONIC_NEG: {
      int bits = x.O[0].size;
      rmw(x, 0, [&](uint64_t a) {
        uint64_t r = alu_sub(fl, 0, a, bits, 0);
        c.set_flag(CF, (a & mask_bits(bits)) != 0);
        return r;
      });
      break;
    }
    case ZYDIS_MNEMONIC_NOT: {
      int bits = x.O[0].size;
      rmw(x, 0, [&](uint64_t a) { return ~a & mask_bits(bits); });
      break;
    }
    case ZYDIS_MNEMONIC_MUL: {
      int bits = x.O[0].size;
      uint64_t s = x.rd(0);
      uint64_t lo, hi;
      if (bits == 8) {
        uint64_t r = (c.r[RAX] & 0xff) * s;
        x.set_gpr(ZYDIS_REGISTER_AX, r);
        hi = r >> 8; lo = r & 0xff;
      } else {
        unsigned __int128 r = static_cast<unsigned __int128>(c.r[RAX] & mask_bits(bits)) * s;
        lo = static_cast<uint64_t>(r) & mask_bits(bits);
        hi = static_cast<uint64_t>(r >> bits) & mask_bits(bits);
        static const ZydisRegister A[] = {ZYDIS_REGISTER_AX, ZYDIS_REGISTER_EAX, ZYDIS_REGISTER_RAX};
        static const ZydisRegister D[] = {ZYDIS_REGISTER_DX, ZYDIS_REGISTER_EDX, ZYDIS_REGISTER_RDX};
        int k = bits == 16 ? 0 : bits == 32 ? 1 : 2;
        x.set_gpr(A[k], lo);
        x.set_gpr(D[k], hi);
      }
      alu_logic(fl, lo, bits);
      c.set_flag(CF, hi != 0);
      c.set_flag(OF, hi != 0);
      break;
    }
    case ZYDIS_MNEMONIC_IMUL: {
      int bits = x.O[0].size;
      if (x.nops() == 1) {
        int64_t s = sext(x.rd(0), bits);
        __int128 r = static_cast<__int128>(sext(c.r[RAX], bits)) * s;
        uint64_t lo = static_cast<uint64_t>(r) & mask_bits(bits);
        bool ovf = static_cast<__int128>(sext(lo, bits)) != r;
        if (bits == 8) {
          x.set_gpr(ZYDIS_REGISTER_AX, static_cast<uint64_t>(r) & 0xffff);
        } else {
          uint64_t hi = static_cast<uint64_t>(r >> bits) & mask_bits(bits);
          static const ZydisRegister A[] = {ZYDIS_REGISTER_AX, ZYDIS_REGISTER_EAX, ZYDIS_REGISTER_RAX};
          static const ZydisRegister D[] = {ZYDIS_REGISTER_DX, ZYDIS_REGISTER_EDX, ZYDIS_REGISTER_RDX};
          int k = bits == 16 ? 0 : bits == 32 ? 1 : 2;
          x.set_gpr(A[k], lo);
          x.set_gpr(D[k], hi);
        }
        alu_logic(fl, lo, bits);
        c.set_flag(CF, ovf);
        c.set_flag(OF, ovf);
      } else {
        int64_t a = x.nops() == 3 ? sext(x.rd(1), bits) : sext(x.rd(0), bits);
        int64_t b = x.nops() == 3 ? sext(x.rd(2, bits), bits) : sext(x.rd(1, bits), bits);
        __int128 r = static_cast<__int128>(a) * b;
        uint64_t lo = static_cast<uint64_t>(r) & mask_bits(bits);
        bool ovf = static_cast<__int128>(sext(lo, bits)) != r;
        x.wr(0, lo);
        alu_logic(fl, lo, bits);
        c.set_flag(CF, ovf);
        c.set_flag(OF, ovf);
      }
      break;
    }
    case ZYDIS_MNEMONIC_DIV: case ZYDIS_MNEMONIC_IDIV: {
      int bits = x.O[0].size;
      uint64_t s = x.rd(0);
      if (!s) x.raise(kExcIntDivideByZero);
      bool sign = mn == ZYDIS_MNEMONIC_IDIV;
      unsigned __int128 dividend;
      if (bits == 8) dividend = c.r[RAX] & 0xffff;
      else dividend = (static_cast<unsigned __int128>(c.r[RDX] & mask_bits(bits)) << bits) | (c.r[RAX] & mask_bits(bits));
      uint64_t q, r;
      if (!sign) {
        unsigned __int128 qq = dividend / s;
        if (qq > mask_bits(bits)) x.raise(kExcIntOverflow);
        q = static_cast<uint64_t>(qq);
        r = static_cast<uint64_t>(dividend % s);
      } else {
        __int128 sd;
        int dbits = bits * 2;
        if (dbits >= 128) sd = static_cast<__int128>(dividend);
        else {
          unsigned __int128 sbit = static_cast<unsigned __int128>(1) << (dbits - 1);
          sd = static_cast<__int128>((dividend ^ sbit) - sbit);
        }
        __int128 ds = sext(s, bits);
        if (ds == -1 && bits == 64 && sd == (static_cast<__int128>(INT64_MIN))) x.raise(kExcIntOverflow);
        __int128 qq = sd / ds, rr = sd % ds;
        __int128 lim = static_cast<__int128>(1) << (bits - 1);
        if (qq >= lim || qq < -lim) x.raise(kExcIntOverflow);
        q = static_cast<uint64_t>(qq) & mask_bits(bits);
        r = static_cast<uint64_t>(rr) & mask_bits(bits);
      }
      if (bits == 8) x.set_gpr(ZYDIS_REGISTER_AX, (r << 8) | q);
      else {
        static const ZydisRegister A[] = {ZYDIS_REGISTER_AX, ZYDIS_REGISTER_EAX, ZYDIS_REGISTER_RAX};
        static const ZydisRegister D[] = {ZYDIS_REGISTER_DX, ZYDIS_REGISTER_EDX, ZYDIS_REGISTER_RDX};
        int k = bits == 16 ? 0 : bits == 32 ? 1 : 2;
        x.set_gpr(A[k], q);
        x.set_gpr(D[k], r);
      }
      break;
    }
    case ZYDIS_MNEMONIC_CBW: x.set_gpr(ZYDIS_REGISTER_AX, static_cast<uint64_t>(sext(c.r[RAX], 8))); break;
    case ZYDIS_MNEMONIC_CWDE: x.set_gpr(ZYDIS_REGISTER_EAX, static_cast<uint64_t>(sext(c.r[RAX], 16))); break;
    case ZYDIS_MNEMONIC_CDQE: c.r[RAX] = static_cast<uint64_t>(sext(c.r[RAX], 32)); break;
    case ZYDIS_MNEMONIC_CWD: x.set_gpr(ZYDIS_REGISTER_DX, (c.r[RAX] & 0x8000) ? 0xffff : 0); break;
    case ZYDIS_MNEMONIC_CDQ: x.set_gpr(ZYDIS_REGISTER_EDX, (c.r[RAX] & 0x80000000u) ? 0xffffffffu : 0); break;
    case ZYDIS_MNEMONIC_CQO: c.r[RDX] = (c.r[RAX] >> 63) ? ~0ull : 0; break;
    case ZYDIS_MNEMONIC_PUSH: {
      int bits = d.ins.operand_width;
      uint64_t v = x.rd(0, bits);
      x.push(v, bits);
      break;
    }
    case ZYDIS_MNEMONIC_POP: {
      int bits = d.ins.operand_width;
      uint64_t v = x.pop(bits);
      x.wr(0, v);
      break;
    }
    case ZYDIS_MNEMONIC_PUSHAD: {
      uint64_t sp = c.r[RSP] & 0xffffffff;
      for (int r : {RAX, RCX, RDX, RBX}) x.push(c.r[r] & 0xffffffff, 32);
      x.push(sp, 32);
      for (int r : {RBP, RSI, RDI}) x.push(c.r[r] & 0xffffffff, 32);
      break;
    }
    case ZYDIS_MNEMONIC_POPAD: {
      for (int r : {RDI, RSI, RBP}) c.r[r] = x.pop(32);
      x.pop(32);
      for (int r : {RBX, RDX, RCX, RAX}) c.r[r] = x.pop(32);
      break;
    }
    case ZYDIS_MNEMONIC_PUSHF: case ZYDIS_MNEMONIC_PUSHFD: case ZYDIS_MNEMONIC_PUSHFQ:
      x.push((fl | 2) & 0x3f7fd7, d.ins.operand_width);
      break;
    case ZYDIS_MNEMONIC_POPF: case ZYDIS_MNEMONIC_POPFD: case ZYDIS_MNEMONIC_POPFQ: {
      uint64_t v = x.pop(d.ins.operand_width);
      const uint64_t user = kStatusFlags | DF | TF | ID | 0x40000 /*AC*/;
      fl = (fl & ~user) | (v & user) | 2;
      break;
    }
    case ZYDIS_MNEMONIC_LAHF: x.set_gpr(ZYDIS_REGISTER_AH, (fl & 0xd5) | 2); break;
    case ZYDIS_MNEMONIC_SAHF: fl = (fl & ~0xd5ull) | ((c.r[RAX] >> 8) & 0xd5); break;
    case ZYDIS_MNEMONIC_CLC: fl &= ~CF; break;
    case ZYDIS_MNEMONIC_STC: fl |= CF; break;
    case ZYDIS_MNEMONIC_CMC: fl ^= CF; break;
    case ZYDIS_MNEMONIC_CLD: fl &= ~DF; break;
    case ZYDIS_MNEMONIC_STD: fl |= DF; break;
    case ZYDIS_MNEMONIC_LEAVE: {
      if (c.is64) c.r[RSP] = c.r[RBP];
      else c.r[RSP] = c.r[RBP] & 0xffffffff;
      uint64_t v = x.pop(d.ins.operand_width);
      if (d.ins.operand_width == 64) c.r[RBP] = v;
      else if (d.ins.operand_width == 32) c.r[RBP] = v & 0xffffffff;
      else x.set_gpr(ZYDIS_REGISTER_BP, v);
      break;
    }
    case ZYDIS_MNEMONIC_ENTER: {
      uint64_t size = x.O[0].imm.value.u & 0xffff;
      unsigned level = x.O[1].imm.value.u & 31;
      int w = d.ins.operand_width;
      x.push(c.r[RBP] & mask_bits(w), w);
      uint64_t frame = c.r[RSP];
      for (unsigned i = 1; i < level; ++i) {
        c.r[RBP] -= w / 8;
        x.push(x.rmem(c.r[RBP] & ipmask, w), w);
      }
      if (level) x.push(frame, w);
      c.r[RBP] = frame;
      c.r[RSP] = (c.r[RSP] - size) & ipmask;
      break;
    }
    case ZYDIS_MNEMONIC_CALL: {
      if (x.O[0].type == ZYDIS_OPERAND_TYPE_POINTER) x.unsupported();
      uint64_t t = branch_target(0);
      x.push(next);
      nr = t;
      break;
    }
    case ZYDIS_MNEMONIC_JMP:
      if (x.O[0].type == ZYDIS_OPERAND_TYPE_POINTER) x.unsupported();
      nr = branch_target(0);
      break;
    case ZYDIS_MNEMONIC_RET: {
      if (d.ins.meta.branch_type == ZYDIS_BRANCH_TYPE_FAR) x.unsupported();
      uint64_t t = x.pop() & ipmask;
      if (x.nops() >= 1 && x.is_imm(0)) c.r[RSP] = (c.r[RSP] + (x.O[0].imm.value.u & 0xffff)) & ipmask;
      nr = t;
      break;
    }
    case ZYDIS_MNEMONIC_JCXZ: case ZYDIS_MNEMONIC_JECXZ: case ZYDIS_MNEMONIC_JRCXZ: {
      int w = mn == ZYDIS_MNEMONIC_JCXZ ? 16 : mn == ZYDIS_MNEMONIC_JECXZ ? 32 : 64;
      if ((c.r[RCX] & mask_bits(w)) == 0) nr = rel_target(0);
      break;
    }
    case ZYDIS_MNEMONIC_LOOP: case ZYDIS_MNEMONIC_LOOPE: case ZYDIS_MNEMONIC_LOOPNE: {
      int w = d.ins.address_width;
      uint64_t cnt = ((c.r[RCX] & mask_bits(w)) - 1) & mask_bits(w);
      if (w == 64) c.r[RCX] = cnt; else if (w == 32) c.r[RCX] = cnt; else x.set_gpr(ZYDIS_REGISTER_CX, cnt);
      bool take = cnt != 0;
      if (mn == ZYDIS_MNEMONIC_LOOPE) take = take && c.flag(ZF);
      if (mn == ZYDIS_MNEMONIC_LOOPNE) take = take && !c.flag(ZF);
      if (take) nr = rel_target(0);
      break;
    }
    case ZYDIS_MNEMONIC_SHL: case ZYDIS_MNEMONIC_SHR: case ZYDIS_MNEMONIC_SAR:
    case ZYDIS_MNEMONIC_ROL: case ZYDIS_MNEMONIC_ROR: case ZYDIS_MNEMONIC_RCL: case ZYDIS_MNEMONIC_RCR:
    case ZYDIS_MNEMONIC_SHLD: case ZYDIS_MNEMONIC_SHRD:
      exec_shift(x, mn);
      break;
    case ZYDIS_MNEMONIC_BT: case ZYDIS_MNEMONIC_BTS: case ZYDIS_MNEMONIC_BTR: case ZYDIS_MNEMONIC_BTC: {
      int bits = x.O[0].size;
      uint64_t off = x.rd(1);
      int bit;
      if (x.is_mem(0) && x.is_reg(1)) {
        int64_t so = sext(off, x.O[1].size);
        int lg = bits == 16 ? 4 : bits == 32 ? 5 : 6;
        int64_t unit = so >> lg;
        bit = static_cast<int>(so & (bits - 1));
        uint64_t a = (x.ea(x.O[0]) + static_cast<uint64_t>(unit * (bits / 8))) & ipmask;
        uint64_t v = x.rmem(a, bits);
        bool cf = (v >> bit) & 1;
        if (mn != ZYDIS_MNEMONIC_BT) {
          uint64_t nv = mn == ZYDIS_MNEMONIC_BTS ? v | (1ull << bit) : mn == ZYDIS_MNEMONIC_BTR ? v & ~(1ull << bit) : v ^ (1ull << bit);
          if (x.lock) {
            std::lock_guard<std::recursive_mutex> lk(misaligned_atomic_lock());
            v = x.rmem(a, bits);
            cf = (v >> bit) & 1;
            nv = mn == ZYDIS_MNEMONIC_BTS ? v | (1ull << bit) : mn == ZYDIS_MNEMONIC_BTR ? v & ~(1ull << bit) : v ^ (1ull << bit);
            x.wmem(a, bits, nv);
          } else {
            x.wmem(a, bits, nv);
          }
        }
        c.set_flag(CF, cf);
        break;
      }
      bit = static_cast<int>(off & (bits - 1));
      if (mn == ZYDIS_MNEMONIC_BT) {
        c.set_flag(CF, (x.rd(0) >> bit) & 1);
      } else {
        rmw(x, 0, [&](uint64_t v) {
          c.set_flag(CF, (v >> bit) & 1);
          return mn == ZYDIS_MNEMONIC_BTS ? v | (1ull << bit) : mn == ZYDIS_MNEMONIC_BTR ? v & ~(1ull << bit) : v ^ (1ull << bit);
        });
      }
      break;
    }
    case ZYDIS_MNEMONIC_BSF: case ZYDIS_MNEMONIC_BSR: {
      int bits = x.O[0].size;
      uint64_t s = x.rd(1);
      if (!s) { fl |= ZF; break; }
      fl &= ~ZF;
      x.wr(0, mn == ZYDIS_MNEMONIC_BSF ? __builtin_ctzll(s) : 63 - __builtin_clzll(s));
      (void)bits;
      break;
    }
    case ZYDIS_MNEMONIC_TZCNT: case ZYDIS_MNEMONIC_LZCNT: case ZYDIS_MNEMONIC_POPCNT: {
      int bits = x.O[0].size;
      uint64_t s = x.rd(1);
      uint64_t r;
      if (mn == ZYDIS_MNEMONIC_POPCNT) {
        r = __builtin_popcountll(s);
        fl &= ~kStatusFlags;
        if (!s) fl |= ZF;
      } else {
        if (mn == ZYDIS_MNEMONIC_TZCNT) r = s ? __builtin_ctzll(s) : bits;
        else r = s ? (__builtin_clzll(s) - (64 - bits)) : bits;
        c.set_flag(CF, s == 0);
        c.set_flag(ZF, r == 0);
      }
      x.wr(0, r);
      break;
    }
    case ZYDIS_MNEMONIC_XADD: {
      int bits = x.O[0].size;
      uint64_t src = x.rd(1), old = 0;
      rmw(x, 0, [&](uint64_t a) { old = a; return alu_add(fl, a, src, bits, 0); });
      x.wr(1, old);
      break;
    }
    case ZYDIS_MNEMONIC_CMPXCHG: {
      int bits = x.O[0].size;
      static const ZydisRegister A[] = {ZYDIS_REGISTER_AL, ZYDIS_REGISTER_AX, ZYDIS_REGISTER_EAX, ZYDIS_REGISTER_RAX};
      ZydisRegister acc = A[bits == 8 ? 0 : bits == 16 ? 1 : bits == 32 ? 2 : 3];
      uint64_t expect = x.gpr(acc), src = x.rd(1);
      if (x.is_mem(0) && x.lock) {
        uint64_t a = x.ea(x.O[0]);
        int n = bits / 8;
        uint8_t* hp = x.m.host_checked(a, n, kAccWrite);
        uint64_t cur = expect;
        bool ok;
        if ((a & (n - 1)) == 0) {
          ok = n == 1 ? cas_host<uint8_t>(hp, cur, src) : n == 2 ? cas_host<uint16_t>(hp, cur, src)
             : n == 4 ? cas_host<uint32_t>(hp, cur, src) : cas_host<uint64_t>(hp, cur, src);
        } else {
          std::lock_guard<std::recursive_mutex> lk(misaligned_atomic_lock());
          cur = x.rmem(a, bits);
          ok = cur == expect;
          if (ok) x.wmem(a, bits, src);
        }
        alu_sub(fl, expect, cur, bits, 0);
        if (!ok) x.set_gpr(acc, cur);
      } else {
        uint64_t cur = x.rd(0);
        alu_sub(fl, expect, cur, bits, 0);
        if (cur == expect) x.wr(0, src);
        else x.set_gpr(acc, cur);
      }
      break;
    }
    case ZYDIS_MNEMONIC_CMPXCHG8B: case ZYDIS_MNEMONIC_CMPXCHG16B: {
      bool w16 = mn == ZYDIS_MNEMONIC_CMPXCHG16B;
      uint64_t a = x.ea(x.O[0]);
      if (w16 && (a & 15)) x.raise(kExcAccessViolation);
      std::lock_guard<std::recursive_mutex> lk(misaligned_atomic_lock());
      if (w16) {
        uint64_t lo = x.m.read<uint64_t>(a), hi = x.m.read<uint64_t>(a + 8);
        if (lo == c.r[RAX] && hi == c.r[RDX]) {
          x.m.write<uint64_t>(a, c.r[RBX]);
          x.m.write<uint64_t>(a + 8, c.r[RCX]);
          fl |= ZF;
        } else {
          c.r[RAX] = lo; c.r[RDX] = hi;
          fl &= ~ZF;
        }
      } else {
        uint64_t v = x.m.read<uint64_t>(a);
        uint64_t e = ((c.r[RDX] & 0xffffffff) << 32) | (c.r[RAX] & 0xffffffff);
        if (v == e) {
          if (!c.is64 || true) {
            uint8_t* hp = x.m.host_checked(a, 8, kAccWrite);
            uint64_t nv = ((c.r[RCX] & 0xffffffff) << 32) | (c.r[RBX] & 0xffffffff);
            if ((a & 7) == 0) {
              uint64_t ex = e;
              if (!cas_host<uint64_t>(hp, ex, nv)) { v = ex; goto mismatch8; }
            } else {
              x.m.write<uint64_t>(a, nv);
            }
          }
          fl |= ZF;
          break;
        }
      mismatch8:
        c.r[RAX] = v & 0xffffffff;
        c.r[RDX] = v >> 32;
        fl &= ~ZF;
      }
      break;
    }
    case ZYDIS_MNEMONIC_XLAT: {
      uint64_t base = d.ins.address_width == 64 ? c.r[RBX] : (c.r[RBX] & 0xffffffff);
      x.set_gpr(ZYDIS_REGISTER_AL, x.m.read<uint8_t>((base + (c.r[RAX] & 0xff)) & ipmask));
      break;
    }
    case ZYDIS_MNEMONIC_CPUID: do_cpuid(c); break;
    case ZYDIS_MNEMONIC_RDTSC: {
      uint64_t t = tsc_now();
      c.r[RAX] = t & 0xffffffff;
      c.r[RDX] = t >> 32;
      break;
    }
    case ZYDIS_MNEMONIC_INT3: throw CpuException{kExcBreakpoint, c.rip};
    case ZYDIS_MNEMONIC_INT: {
      uint64_t v = x.O[0].imm.value.u & 0xff;
      if (v == 0x29) throw CpuException{kExcFastFail, c.rip, c.r[RCX]};
      if (v == 3) throw CpuException{kExcBreakpoint, c.rip};
      throw CpuException{kExcAccessViolation, c.rip};
    }
    case ZYDIS_MNEMONIC_UD2: throw CpuException{kExcIllegalInstruction, c.rip};
    case ZYDIS_MNEMONIC_HLT: case ZYDIS_MNEMONIC_CLI: case ZYDIS_MNEMONIC_STI: case ZYDIS_MNEMONIC_IN:
    case ZYDIS_MNEMONIC_OUT:
      throw CpuException{kExcPrivileged, c.rip};
    default:
      if (exec_x87(x) || exec_sse(x) || exec_mmx(x)) break;
      {
        char name[64];
        snprintf(name, sizeof(name), "%s", ZydisMnemonicGetString(mn));
        unsupported_[name]++;
      }
      x.unsupported();
  }
  c.rip = nr;
}

}  // namespace aw
