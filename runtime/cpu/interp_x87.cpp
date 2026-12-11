// x87 FPU with double-precision storage (see X87 in cpu_state.h for the
// precision rationale). Precision control 24-bit (set by Direct3D 9 unless
// D3DCREATE_FPU_PRESERVE) rounds results to float as real hardware would.
#include <cfenv>
#include <cmath>
#include <cstring>
#include <limits>

#include "interp_internal.h"

namespace aw::interp {

namespace {

constexpr uint16_t C0 = 1 << 8, C1 = 1 << 9, C2 = 1 << 10, C3 = 1 << 14;

double from80(const uint8_t* p) {
  uint64_t mant;
  uint16_t se;
  std::memcpy(&mant, p, 8);
  std::memcpy(&se, p + 8, 2);
  bool neg = se & 0x8000;
  int exp = se & 0x7fff;
  double v;
  if (exp == 0 && mant == 0) v = 0.0;
  else if (exp == 0x7fff) {
    if ((mant << 1) == 0) v = std::numeric_limits<double>::infinity();
    else {
      uint64_t bits = 0x7ff0000000000000ull | ((mant >> 11) & 0x000fffffffffffffull) | 0x0008000000000000ull;
      std::memcpy(&v, &bits, 8);
    }
  } else {
    v = std::ldexp(static_cast<double>(mant), (exp == 0 ? 1 : exp) - 16383 - 63);
  }
  return neg ? -v : v;
}

void to80(double v, uint8_t* p) {
  uint64_t mant = 0;
  uint16_t se = std::signbit(v) ? 0x8000 : 0;
  if (std::isnan(v)) {
    uint64_t bits; std::memcpy(&bits, &v, 8);
    se |= 0x7fff;
    mant = 0xC000000000000000ull | ((bits & 0x0007ffffffffffffull) << 11);
  } else if (std::isinf(v)) {
    se |= 0x7fff;
    mant = 0x8000000000000000ull;
  } else if (v != 0.0) {
    int e;
    double f = std::frexp(std::fabs(v), &e);  // f in [0.5,1)
    mant = static_cast<uint64_t>(std::ldexp(f, 64));
    se |= static_cast<uint16_t>(e - 1 + 16383);
  }
  std::memcpy(p, &mant, 8);
  std::memcpy(p + 8, &se, 2);
}

struct Fpu {
  Ctx& x;
  X87& f;
  int phys(int i) const { return (f.top() + i) & 7; }
  double& st(int i) { return f.st[phys(i)]; }
  bool empty(int i) const { return ((f.tag >> (2 * ((f.top() + i) & 7))) & 3) == 3; }
  void set_tag(int p, int t) { f.tag = static_cast<uint16_t>((f.tag & ~(3 << (2 * p))) | (t << (2 * p))); }
  void push(double v) {
    int t = (f.top() - 1) & 7;
    if (((f.tag >> (2 * t)) & 3) != 3) f.sw |= 0x41 | C1;  // stack overflow: IE|SF, C1=1
    f.set_top(t);
    f.st[t] = v;
    set_tag(t, 0);
  }
  double pop() {
    int t = f.top();
    double v = f.st[t];
    set_tag(t, 3);
    f.set_top(t + 1);
    return v;
  }
  double round_pc(double v) const {
    if (((f.cw >> 8) & 3) == 0) return static_cast<double>(static_cast<float>(v));
    return v;
  }
  int stidx(int op) const { return reg_info(x.O[op].reg.value).idx; }
  bool is_st(int op) const {
    return x.O[op].type == ZYDIS_OPERAND_TYPE_REGISTER && reg_info(x.O[op].reg.value).kind == RK_ST;
  }
  // quiet=false keeps signaling NaNs intact (arithmetic memory operands need
  // that for x87 NaN selection); FLD itself loads them quieted.
  double load(int op, bool quiet = true) {
    const auto& o = x.O[op];
    if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) {
      if (empty(stidx(op))) { f.sw |= 0x41; return indefinite(); }
      return st(stidx(op));
    }
    uint64_t a = x.ea(o);
    uint64_t u;
    switch (o.size) {
      case 32: u = f32_to_f64_bits(x.m.read<uint32_t>(a)); break;
      case 64: u = x.m.read<uint64_t>(a); break;
      default: { uint8_t b[10]; x.m.read_bytes(a, b, 10); double v = from80(b); std::memcpy(&u, &v, 8); break; }
    }
    if (quiet) return quiet_nan(u);
    double v;
    std::memcpy(&v, &u, 8);
    return v;
  }
  static uint64_t f32_to_f64_bits(uint32_t f) {
    if ((f & 0x7f800000u) == 0x7f800000u && (f & 0x007fffffu))
      return (uint64_t(f >> 31) << 63) | 0x7ff0000000000000ull | (uint64_t(f & 0x007fffffu) << 29);
    float fv;
    std::memcpy(&fv, &f, 4);
    double d = fv;
    uint64_t u;
    std::memcpy(&u, &d, 8);
    return u;
  }
  static double indefinite() {
    uint64_t u = 0xFFF8000000000000ull;
    double v;
    std::memcpy(&v, &u, 8);
    return v;
  }
  // FLD of a signaling NaN raises IE (masked by default) and loads it quieted.
  static double quiet_nan(uint64_t u) {
    if ((u & 0x7ff0000000000000ull) == 0x7ff0000000000000ull && (u & 0x000fffffffffffffull)) u |= 0x0008000000000000ull;
    double v;
    std::memcpy(&v, &u, 8);
    return v;
  }
  double load_int(int op) {
    const auto& o = x.O[op];
    uint64_t a = x.ea(o);
    switch (o.size) {
      case 16: return static_cast<int16_t>(x.m.read<uint16_t>(a));
      case 32: return static_cast<int32_t>(x.m.read<uint32_t>(a));
      default: return static_cast<double>(static_cast<int64_t>(x.m.read<uint64_t>(a)));
    }
  }
  void store(int op, double v) {
    const auto& o = x.O[op];
    if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) {
      int p = phys(stidx(op));
      f.st[p] = v;
      set_tag(p, 0);
      return;
    }
    uint64_t a = x.ea(o);
    switch (o.size) {
      case 32: { float fv = static_cast<float>(v); uint32_t u; std::memcpy(&u, &fv, 4); x.m.write<uint32_t>(a, u); break; }
      case 64: { uint64_t u; std::memcpy(&u, &v, 8); x.m.write<uint64_t>(a, u); break; }
      default: { uint8_t b[10]; to80(v, b); x.m.write_bytes(a, b, 10); break; }
    }
  }
  double rint_rc(double v) const {
    static const int modes[4] = {FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO};
    int old = std::fegetround();
    std::fesetround(modes[(f.cw >> 10) & 3]);
    double r = std::nearbyint(v);
    std::fesetround(old);
    return r;
  }
  void store_int(int op, double v, bool truncate) {
    const auto& o = x.O[op];
    double r = truncate ? std::trunc(v) : rint_rc(v);
    uint64_t a = x.ea(o);
    int bits = o.size;
    double lim = std::ldexp(1.0, bits - 1);
    bool bad = std::isnan(r) || r < -lim || r >= lim;
    if (bad) f.sw |= 1;  // IE
    switch (bits) {
      case 16: x.m.write<uint16_t>(a, bad ? 0x8000 : static_cast<uint16_t>(static_cast<int16_t>(r))); break;
      case 32: x.m.write<uint32_t>(a, bad ? 0x80000000u : static_cast<uint32_t>(static_cast<int32_t>(r))); break;
      default: x.m.write<uint64_t>(a, bad ? 0x8000000000000000ull : static_cast<uint64_t>(static_cast<int64_t>(r))); break;
    }
  }
  void compare(double a, double b) {
    f.sw &= ~(C0 | C2 | C3);
    if (std::isnan(a) || std::isnan(b)) f.sw |= C0 | C2 | C3;
    else if (a < b) f.sw |= C0;
    else if (a == b) f.sw |= C3;
  }
  void comi(double a, double b) {
    uint64_t fl = x.c.rflags & ~kStatusFlags;
    if (std::isnan(a) || std::isnan(b)) fl |= ZF | PF | CF;
    else if (a < b) fl |= CF;
    else if (a == b) fl |= ZF;
    x.c.rflags = fl;
  }
  // Source operand for two-operand arithmetic forms; returns ST index of destination.
  void arith_operands(int* dst_st, double* src, bool int_src) {
    int n = x.nops();
    if (n == 0) { *dst_st = 1; *src = st(0); return; }        // e.g. FADDP with no operands
    if (n == 1) { *dst_st = 0; *src = int_src ? load_int(0) : load(0, false); return; }
    *dst_st = is_st(0) ? stidx(0) : 0;
    *src = int_src ? load_int(1) : load(1, false);
  }
};

}  // namespace

bool exec_x87(Ctx& x) {
  Fpu u{x, x.c.fpu};
  X87& f = x.c.fpu;
  const ZydisMnemonic mn = x.I.mnemonic;
  auto arith = [&](int op, bool reverse, bool pop, bool int_src) {
    int d;
    double s;
    u.arith_operands(&d, &s, int_src);
    double a = u.st(d);
    double r;
    double l = reverse ? s : a, rr = reverse ? a : s;
    if (std::isnan(l) || std::isnan(rr)) {
      // x87 NaN propagation: a single NaN operand wins; with two NaNs the one
      // with the larger significand wins.
      // A QNaN beats an SNaN; otherwise the larger significand wins, then the
      // positive sign. The result is always quiet.
      auto bits = [](double v) { uint64_t q; std::memcpy(&q, &v, 8); return q; };
      constexpr uint64_t kQ = 0x0008000000000000ull, kM = 0x000fffffffffffffull;
      uint64_t ub = bits(l), vb = bits(rr), pick;
      bool ln = std::isnan(l), rn = std::isnan(rr);
      if (!rn) pick = ub;
      else if (!ln) pick = vb;
      else if ((ub & kQ) && !(vb & kQ)) pick = ub;
      else if ((vb & kQ) && !(ub & kQ)) pick = vb;
      else if ((ub & kM) != (vb & kM)) pick = (ub & kM) > (vb & kM) ? ub : vb;
      else pick = (ub >> 63) ? vb : ub;
      pick |= kQ;
      std::memcpy(&r, &pick, 8);
      u.st(d) = r;
      if (pop) u.pop();
      return;
    }
    switch (op) {
      case 0: r = l + rr; break;
      case 1: r = l - rr; break;
      case 2: r = l * rr; break;
      default:
        if (rr == 0.0 && !std::isnan(l)) f.sw |= (l == 0.0) ? 1 : 4;  // IE or ZE
        r = l / rr;
        break;
    }
    if (std::isnan(r) && !std::isnan(l) && !std::isnan(rr)) {
      uint64_t ind = 0xFFF8000000000000ull;
      std::memcpy(&r, &ind, 8);
      f.sw |= 1;
    }
    u.st(d) = u.round_pc(r);
    if (pop) u.pop();
  };
  switch (mn) {
    case ZYDIS_MNEMONIC_FLD: { double v = u.load(0); u.push(v); return true; }
    case ZYDIS_MNEMONIC_FILD: { double v = u.load_int(0); u.push(v); return true; }
    case ZYDIS_MNEMONIC_FST: u.store(0, u.st(0)); return true;
    case ZYDIS_MNEMONIC_FSTP: u.store(0, u.st(0)); u.pop(); return true;
    case ZYDIS_MNEMONIC_FIST: u.store_int(0, u.st(0), false); return true;
    case ZYDIS_MNEMONIC_FISTP: u.store_int(0, u.st(0), false); u.pop(); return true;
    case ZYDIS_MNEMONIC_FISTTP: u.store_int(0, u.st(0), true); u.pop(); return true;
    case ZYDIS_MNEMONIC_FLD1: u.push(1.0); return true;
    case ZYDIS_MNEMONIC_FLDZ: u.push(0.0); return true;
    case ZYDIS_MNEMONIC_FLDPI: u.push(M_PI); return true;
    case ZYDIS_MNEMONIC_FLDL2E: u.push(M_LOG2E); return true;
    case ZYDIS_MNEMONIC_FLDL2T: u.push(std::log2(10.0)); return true;
    case ZYDIS_MNEMONIC_FLDLG2: u.push(std::log10(2.0)); return true;
    case ZYDIS_MNEMONIC_FLDLN2: u.push(M_LN2); return true;
    case ZYDIS_MNEMONIC_FXCH: {
      int i = x.nops() == 0 ? 1 : (x.nops() == 2 && u.stidx(0) == 0 ? u.stidx(1) : u.stidx(0));
      // An empty register takes the indefinite NaN (stack underflow, masked response).
      for (int k : {0, i}) if (u.empty(k)) { f.sw |= 0x41; u.st(k) = Fpu::indefinite(); u.set_tag(u.phys(k), 0); }
      std::swap(u.st(0), u.st(i));
      return true;
    }
    case ZYDIS_MNEMONIC_FADD: arith(0, false, false, false); return true;
    case ZYDIS_MNEMONIC_FADDP: arith(0, false, true, false); return true;
    case ZYDIS_MNEMONIC_FIADD: arith(0, false, false, true); return true;
    case ZYDIS_MNEMONIC_FSUB: arith(1, false, false, false); return true;
    case ZYDIS_MNEMONIC_FSUBP: arith(1, false, true, false); return true;
    case ZYDIS_MNEMONIC_FISUB: arith(1, false, false, true); return true;
    case ZYDIS_MNEMONIC_FSUBR: arith(1, true, false, false); return true;
    case ZYDIS_MNEMONIC_FSUBRP: arith(1, true, true, false); return true;
    case ZYDIS_MNEMONIC_FISUBR: arith(1, true, false, true); return true;
    case ZYDIS_MNEMONIC_FMUL: arith(2, false, false, false); return true;
    case ZYDIS_MNEMONIC_FMULP: arith(2, false, true, false); return true;
    case ZYDIS_MNEMONIC_FIMUL: arith(2, false, false, true); return true;
    case ZYDIS_MNEMONIC_FDIV: arith(3, false, false, false); return true;
    case ZYDIS_MNEMONIC_FDIVP: arith(3, false, true, false); return true;
    case ZYDIS_MNEMONIC_FIDIV: arith(3, false, false, true); return true;
    case ZYDIS_MNEMONIC_FDIVR: arith(3, true, false, false); return true;
    case ZYDIS_MNEMONIC_FDIVRP: arith(3, true, true, false); return true;
    case ZYDIS_MNEMONIC_FIDIVR: arith(3, true, false, true); return true;
    case ZYDIS_MNEMONIC_FCHS: u.st(0) = -u.st(0); return true;
    case ZYDIS_MNEMONIC_FABS: u.st(0) = std::fabs(u.st(0)); return true;
    case ZYDIS_MNEMONIC_FSQRT: u.st(0) = u.round_pc(std::sqrt(u.st(0))); return true;
    case ZYDIS_MNEMONIC_FRNDINT: u.st(0) = u.rint_rc(u.st(0)); return true;
    case ZYDIS_MNEMONIC_FSCALE: u.st(0) = std::ldexp(u.st(0), static_cast<int>(std::trunc(u.st(1)))); return true;
    case ZYDIS_MNEMONIC_FPREM: u.st(0) = std::fmod(u.st(0), u.st(1)); f.sw &= ~(C2); return true;
    case ZYDIS_MNEMONIC_FPREM1: u.st(0) = std::remainder(u.st(0), u.st(1)); f.sw &= ~(C2); return true;
    case ZYDIS_MNEMONIC_FSIN: u.st(0) = std::sin(u.st(0)); f.sw &= ~C2; return true;
    case ZYDIS_MNEMONIC_FCOS: u.st(0) = std::cos(u.st(0)); f.sw &= ~C2; return true;
    case ZYDIS_MNEMONIC_FSINCOS: { double v = u.st(0); u.st(0) = std::sin(v); u.push(std::cos(v)); f.sw &= ~C2; return true; }
    case ZYDIS_MNEMONIC_FPTAN: u.st(0) = std::tan(u.st(0)); u.push(1.0); f.sw &= ~C2; return true;
    case ZYDIS_MNEMONIC_FPATAN: { double r = std::atan2(u.st(1), u.st(0)); u.pop(); u.st(0) = r; return true; }
    case ZYDIS_MNEMONIC_F2XM1: u.st(0) = std::exp2(u.st(0)) - 1.0; return true;
    case ZYDIS_MNEMONIC_FYL2X: { double r = u.st(1) * std::log2(u.st(0)); u.pop(); u.st(0) = r; return true; }
    case ZYDIS_MNEMONIC_FYL2XP1: { double r = u.st(1) * std::log2(u.st(0) + 1.0); u.pop(); u.st(0) = r; return true; }
    case ZYDIS_MNEMONIC_FXTRACT: { double v = u.st(0); int e; double m = std::frexp(v, &e); u.st(0) = v == 0 ? -INFINITY : e - 1; u.push(v == 0 ? v : m * 2); return true; }
    case ZYDIS_MNEMONIC_FCOM: case ZYDIS_MNEMONIC_FCOMP: case ZYDIS_MNEMONIC_FUCOM: case ZYDIS_MNEMONIC_FUCOMP: {
      double s;
      if (x.nops() == 0) s = u.st(1);
      else { int i = x.nops() - 1; if (x.nops() == 2 && u.is_st(1) && u.stidx(1) == 0) i = 0; s = u.load(i); }
      u.compare(u.st(0), s);
      if (mn == ZYDIS_MNEMONIC_FCOMP || mn == ZYDIS_MNEMONIC_FUCOMP) u.pop();
      return true;
    }
    case ZYDIS_MNEMONIC_FCOMPP: case ZYDIS_MNEMONIC_FUCOMPP: u.compare(u.st(0), u.st(1)); u.pop(); u.pop(); return true;
    case ZYDIS_MNEMONIC_FICOM: case ZYDIS_MNEMONIC_FICOMP: {
      u.compare(u.st(0), u.load_int(x.nops() - 1));
      if (mn == ZYDIS_MNEMONIC_FICOMP) u.pop();
      return true;
    }
    case ZYDIS_MNEMONIC_FCOMI: case ZYDIS_MNEMONIC_FCOMIP: case ZYDIS_MNEMONIC_FUCOMI: case ZYDIS_MNEMONIC_FUCOMIP: {
      int i = x.nops() == 2 ? u.stidx(1) : u.stidx(0);
      u.comi(u.st(0), u.st(i));
      if (mn == ZYDIS_MNEMONIC_FCOMIP || mn == ZYDIS_MNEMONIC_FUCOMIP) u.pop();
      return true;
    }
    case ZYDIS_MNEMONIC_FTST: u.compare(u.st(0), 0.0); return true;
    case ZYDIS_MNEMONIC_FXAM: {
      double v = u.st(0);
      f.sw &= ~(C0 | C1 | C2 | C3);
      if (std::signbit(v)) f.sw |= C1;
      if (u.empty(0)) f.sw |= C3 | C0;
      else if (std::isnan(v)) f.sw |= C0;
      else if (std::isinf(v)) f.sw |= C2 | C0;
      else if (v == 0) f.sw |= C3;
      else if (std::fpclassify(v) == FP_SUBNORMAL) f.sw |= C3 | C2;
      else f.sw |= C2;
      return true;
    }
    case ZYDIS_MNEMONIC_FNSTSW:
      if (x.is_reg(0)) x.wr(0, f.sw);
      else x.m.write<uint16_t>(x.ea(x.O[0]), f.sw);
      return true;
    case ZYDIS_MNEMONIC_FNSTCW: x.m.write<uint16_t>(x.ea(x.O[0]), f.cw); return true;
    case ZYDIS_MNEMONIC_FLDCW: f.cw = x.m.read<uint16_t>(x.ea(x.O[0])); return true;
    case ZYDIS_MNEMONIC_FNINIT: f = X87{}; return true;
    case ZYDIS_MNEMONIC_FNCLEX: f.sw &= 0x7f00; return true;
    case ZYDIS_MNEMONIC_FFREE: u.set_tag(u.phys(u.stidx(0)), 3); return true;
    case ZYDIS_MNEMONIC_FINCSTP: f.set_top(f.top() + 1); return true;
    case ZYDIS_MNEMONIC_FDECSTP: f.set_top(f.top() - 1); return true;
    case ZYDIS_MNEMONIC_FNOP: return true;
    case ZYDIS_MNEMONIC_EMMS: f.tag = 0xffff; return true;
    case ZYDIS_MNEMONIC_FCMOVB: case ZYDIS_MNEMONIC_FCMOVE: case ZYDIS_MNEMONIC_FCMOVBE: case ZYDIS_MNEMONIC_FCMOVU:
    case ZYDIS_MNEMONIC_FCMOVNB: case ZYDIS_MNEMONIC_FCMOVNE: case ZYDIS_MNEMONIC_FCMOVNBE: case ZYDIS_MNEMONIC_FCMOVNU: {
      uint64_t fl = x.c.rflags;
      bool cf = fl & CF, zf = fl & ZF, pf = fl & PF, take;
      switch (mn) {
        case ZYDIS_MNEMONIC_FCMOVB: take = cf; break;
        case ZYDIS_MNEMONIC_FCMOVE: take = zf; break;
        case ZYDIS_MNEMONIC_FCMOVBE: take = cf || zf; break;
        case ZYDIS_MNEMONIC_FCMOVU: take = pf; break;
        case ZYDIS_MNEMONIC_FCMOVNB: take = !cf; break;
        case ZYDIS_MNEMONIC_FCMOVNE: take = !zf; break;
        case ZYDIS_MNEMONIC_FCMOVNBE: take = !cf && !zf; break;
        default: take = !pf; break;
      }
      if (take) u.st(0) = u.st(x.nops() == 2 ? u.stidx(1) : u.stidx(0));
      return true;
    }
    case ZYDIS_MNEMONIC_FXSAVE: case ZYDIS_MNEMONIC_FXSAVE64: {
      uint64_t a = x.ea(x.O[0]);
      if (a & 15) x.raise(kExcAccessViolation);
      uint8_t img[512] = {};
      std::memcpy(img + 0, &f.cw, 2);
      std::memcpy(img + 2, &f.sw, 2);
      uint8_t ftw = 0;
      for (int i = 0; i < 8; ++i) if (((f.tag >> (2 * i)) & 3) != 3) ftw |= 1 << i;
      img[4] = ftw;
      std::memcpy(img + 24, &x.c.mxcsr, 4);
      uint32_t mask = 0xffff;
      std::memcpy(img + 28, &mask, 4);
      for (int i = 0; i < 8; ++i) to80(u.st(i), img + 32 + 16 * i);
      int nx = x.c.is64 ? 16 : 8;
      for (int i = 0; i < nx; ++i) std::memcpy(img + 160 + 16 * i, x.c.xmm[i].b, 16);
      x.m.write_bytes(a, img, 512);
      return true;
    }
    case ZYDIS_MNEMONIC_FXRSTOR: case ZYDIS_MNEMONIC_FXRSTOR64: {
      uint64_t a = x.ea(x.O[0]);
      if (a & 15) x.raise(kExcAccessViolation);
      uint8_t img[512];
      x.m.read_bytes(a, img, 512);
      std::memcpy(&f.cw, img, 2);
      std::memcpy(&f.sw, img + 2, 2);
      f.tag = 0;
      for (int i = 0; i < 8; ++i) if (!(img[4] & (1 << i))) f.tag |= 3 << (2 * i);
      std::memcpy(&x.c.mxcsr, img + 24, 4);
      for (int i = 0; i < 8; ++i) f.st[(f.top() + i) & 7] = from80(img + 32 + 16 * i);
      int nx = x.c.is64 ? 16 : 8;
      for (int i = 0; i < nx; ++i) std::memcpy(x.c.xmm[i].b, img + 160 + 16 * i, 16);
      return true;
    }
    default:
      return false;
  }
}

// MMX is not advertised in CPUID yet; any MMX instruction is reported as unsupported.
bool exec_mmx(Ctx&) { return false; }

}  // namespace aw::interp
