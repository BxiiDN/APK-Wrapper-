// SSE / SSE2 semantics. x86 NaN propagation, the "indefinite" NaN/integer
// values and MIN/MAX operand ordering are reproduced explicitly so results do
// not depend on the host FPU (AArch64 differs on all three).
#include <cfenv>
#include <cmath>
#include <cstring>
#include <limits>

#include "interp_internal.h"

namespace aw::interp {

namespace {

constexpr uint32_t kMxDAZ = 1u << 6, kMxFTZ = 1u << 15;

uint32_t f2u(float f) { uint32_t u; std::memcpy(&u, &f, 4); return u; }
float u2f(uint32_t u) { float f; std::memcpy(&f, &u, 4); return f; }
uint64_t d2u(double d) { uint64_t u; std::memcpy(&u, &d, 8); return u; }
double u2d(uint64_t u) { double d; std::memcpy(&d, &u, 8); return d; }

float quiet(float f) { return u2f(f2u(f) | 0x00400000u); }
double quiet(double d) { return u2d(d2u(d) | 0x0008000000000000ull); }
float indefinite(float) { return u2f(0xFFC00000u); }
double indefinite(double) { return u2d(0xFFF8000000000000ull); }

template <class T>
T daz(T v, uint32_t mx) {
  if ((mx & kMxDAZ) && std::fpclassify(v) == FP_SUBNORMAL) return std::signbit(v) ? T(-0.0) : T(0.0);
  return v;
}
template <class T>
T ftz(T v, uint32_t mx) {
  if ((mx & kMxFTZ) && std::fpclassify(v) == FP_SUBNORMAL) return std::signbit(v) ? T(-0.0) : T(0.0);
  return v;
}

template <class T, class F>
T farith(T a, T b, uint32_t mx, F f) {
  a = daz(a, mx);
  b = daz(b, mx);
  if (std::isnan(a)) return quiet(a);
  if (std::isnan(b)) return quiet(b);
  T r = f(a, b);
  if (std::isnan(r)) return indefinite(r);
  return ftz(r, mx);
}

template <class T>
T fsqrt(T b, uint32_t mx) {
  b = daz(b, mx);
  if (std::isnan(b)) return quiet(b);
  if (b < 0) return indefinite(b);
  return ftz(std::sqrt(b), mx);
}

template <class I, class F>
I cvt_int(F v, bool truncate, uint32_t mx) {
  v = daz(v, mx);
  if (std::isnan(v)) return std::numeric_limits<I>::min();
  F r;
  if (truncate) {
    r = std::trunc(v);
  } else {
    int old = std::fegetround();
    static const int modes[4] = {FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO};
    std::fesetround(modes[(mx >> 13) & 3]);
    r = std::nearbyint(v);
    std::fesetround(old);
  }
  // range check in long double-free form: compare against exact powers of two
  const F lo = -std::ldexp(F(1), std::numeric_limits<I>::digits);
  const F hi = std::ldexp(F(1), std::numeric_limits<I>::digits);
  if (r < lo || r >= hi) return std::numeric_limits<I>::min();
  return static_cast<I>(r);
}

template <class T, int N, class F>
void lanes(Xmm& d, const Xmm& s, F f) {
  for (int i = 0; i < N; ++i) d.set<T>(i, f(d.get<T>(i), s.get<T>(i)));
}

template <class T>
T sat(int64_t v) {
  if (v < std::numeric_limits<T>::min()) return std::numeric_limits<T>::min();
  if (v > std::numeric_limits<T>::max()) return std::numeric_limits<T>::max();
  return static_cast<T>(v);
}

template <class T>
bool fcmp(T a, T b, int pred) {
  bool unord = std::isnan(a) || std::isnan(b);
  switch (pred & 7) {
    case 0: return !unord && a == b;
    case 1: return !unord && a < b;
    case 2: return !unord && a <= b;
    case 3: return unord;
    case 4: return unord || a != b;
    case 5: return unord || !(a < b);
    case 6: return unord || !(a <= b);
    default: return !unord;
  }
}

struct Sse {
  Ctx& x;
  Xmm& reg(int i) { return x.c.xmm[reg_info(x.O[i].reg.value).idx]; }
  bool isx(int i) const {
    return x.O[i].type == ZYDIS_OPERAND_TYPE_REGISTER && reg_info(x.O[i].reg.value).kind == RK_XMM;
  }
  // Source as a 128-bit value; memory operands read only their architectural size.
  Xmm src(int i, bool aligned = false) {
    if (isx(i)) return reg(i);
    Xmm v{};
    if (x.O[i].type == ZYDIS_OPERAND_TYPE_MEMORY) {
      uint64_t a = x.ea(x.O[i]);
      int n = x.O[i].size / 8;
      if (aligned && n == 16 && (a & 15)) x.raise(kExcAccessViolation);
      x.m.read_bytes(a, v.b, n);
    } else if (x.O[i].type == ZYDIS_OPERAND_TYPE_REGISTER) {
      uint64_t g = x.gpr(x.O[i].reg.value);
      std::memcpy(v.b, &g, 8);
    }
    return v;
  }
  void store(int i, const Xmm& v, int bytes, bool aligned = false) {
    if (isx(i)) {
      Xmm& d = reg(i);
      std::memcpy(d.b, v.b, bytes);
      return;
    }
    uint64_t a = x.ea(x.O[i]);
    if (aligned && bytes == 16 && (a & 15)) x.raise(kExcAccessViolation);
    x.m.write_bytes(a, v.b, bytes);
  }
};

}  // namespace

bool exec_sse(Ctx& x) {
  Sse s{x};
  CpuState& c = x.c;
  const uint32_t mx = c.mxcsr;
  const ZydisMnemonic mn = x.I.mnemonic;
  // Instructions that only exist with XMM operands (or MXCSR) are handled here;
  // MMX-register forms of shared mnemonics are left to exec_mmx.
  bool any_xmm = false;
  for (int i = 0; i < x.nops(); ++i) any_xmm |= s.isx(i);
  if (!any_xmm && mn != ZYDIS_MNEMONIC_LDMXCSR && mn != ZYDIS_MNEMONIC_STMXCSR &&
      mn != ZYDIS_MNEMONIC_MOVNTI)
    return false;

  auto fbin_ps = [&](auto f) { Xmm b = s.src(1, true); Xmm& d = s.reg(0); for (int i = 0; i < 4; ++i) d.set<float>(i, farith(d.get<float>(i), b.get<float>(i), mx, f)); };
  auto fbin_pd = [&](auto f) { Xmm b = s.src(1, true); Xmm& d = s.reg(0); for (int i = 0; i < 2; ++i) d.set<double>(i, farith(d.get<double>(i), b.get<double>(i), mx, f)); };
  auto fbin_ss = [&](auto f) { Xmm b = s.src(1); Xmm& d = s.reg(0); d.set<float>(0, farith(d.get<float>(0), b.get<float>(0), mx, f)); };
  auto fbin_sd = [&](auto f) { Xmm b = s.src(1); Xmm& d = s.reg(0); d.set<double>(0, farith(d.get<double>(0), b.get<double>(0), mx, f)); };
  auto add = [](auto a, auto b) { return a + b; };
  auto sub = [](auto a, auto b) { return a - b; };
  auto mul = [](auto a, auto b) { return a * b; };
  auto div = [](auto a, auto b) { return a / b; };
  // x86 MIN/MAX: return the second operand when either is NaN or both are zero.
  auto fmin = [](auto a, auto b) { return a < b ? a : b; };
  auto fmax = [](auto a, auto b) { return a > b ? a : b; };
  auto minmax_ps = [&](bool isMax, int n, bool dbl, bool scalar) {
    Xmm b = s.src(1, !scalar);
    Xmm& d = s.reg(0);
    for (int i = 0; i < (scalar ? 1 : n); ++i) {
      if (dbl) { double a = daz(d.get<double>(i), mx), bb = daz(b.get<double>(i), mx); d.set<double>(i, isMax ? fmax(a, bb) : fmin(a, bb)); }
      else { float a = daz(d.get<float>(i), mx), bb = daz(b.get<float>(i), mx); d.set<float>(i, isMax ? fmax(a, bb) : fmin(a, bb)); }
    }
  };

  switch (mn) {
    // ---- moves ----
    case ZYDIS_MNEMONIC_MOVAPS: case ZYDIS_MNEMONIC_MOVAPD: case ZYDIS_MNEMONIC_MOVDQA:
    case ZYDIS_MNEMONIC_MOVNTPS: case ZYDIS_MNEMONIC_MOVNTPD: case ZYDIS_MNEMONIC_MOVNTDQ:
      s.store(0, s.src(1, true), 16, true);
      return true;
    case ZYDIS_MNEMONIC_MOVUPS: case ZYDIS_MNEMONIC_MOVUPD: case ZYDIS_MNEMONIC_MOVDQU: case ZYDIS_MNEMONIC_LDDQU:
      s.store(0, s.src(1), 16);
      return true;
    case ZYDIS_MNEMONIC_MOVSS: case ZYDIS_MNEMONIC_MOVSD: {
      int n = mn == ZYDIS_MNEMONIC_MOVSS ? 4 : 8;
      if (s.isx(0) && !s.isx(1)) { Xmm v = s.src(1); s.reg(0) = Xmm{}; std::memcpy(s.reg(0).b, v.b, n); }
      else s.store(0, s.src(1), n);
      return true;
    }
    case ZYDIS_MNEMONIC_MOVD: case ZYDIS_MNEMONIC_MOVQ: {
      int n = mn == ZYDIS_MNEMONIC_MOVD ? 4 : 8;
      if (s.isx(0)) {
        Xmm v = s.src(1);
        Xmm z{};
        std::memcpy(z.b, v.b, n);
        s.reg(0) = z;
      } else if (x.is_reg(0)) {
        uint64_t v = 0;
        std::memcpy(&v, s.reg(1).b, n);
        x.wr(0, v);
      } else {
        s.store(0, s.reg(1), n);
      }
      return true;
    }
    case ZYDIS_MNEMONIC_MOVNTI: x.wr(0, x.rd(1)); return true;
    case ZYDIS_MNEMONIC_MOVLPS: case ZYDIS_MNEMONIC_MOVLPD:
      if (s.isx(0)) { Xmm v = s.src(1); std::memcpy(s.reg(0).b, v.b, 8); }
      else s.store(0, s.reg(1), 8);
      return true;
    case ZYDIS_MNEMONIC_MOVHPS: case ZYDIS_MNEMONIC_MOVHPD:
      if (s.isx(0)) { Xmm v = s.src(1); std::memcpy(s.reg(0).b + 8, v.b, 8); }
      else { Xmm v{}; std::memcpy(v.b, s.reg(1).b + 8, 8); s.store(0, v, 8); }
      return true;
    case ZYDIS_MNEMONIC_MOVLHPS: { Xmm v = s.src(1); std::memcpy(s.reg(0).b + 8, v.b, 8); return true; }
    case ZYDIS_MNEMONIC_MOVHLPS: { Xmm v = s.src(1); std::memcpy(s.reg(0).b, v.b + 8, 8); return true; }
    case ZYDIS_MNEMONIC_MOVMSKPS: { Xmm v = s.src(1); uint64_t r = 0; for (int i = 0; i < 4; ++i) r |= (v.get<uint32_t>(i) >> 31) << i; x.wr(0, r); return true; }
    case ZYDIS_MNEMONIC_MOVMSKPD: { Xmm v = s.src(1); uint64_t r = 0; for (int i = 0; i < 2; ++i) r |= (v.get<uint64_t>(i) >> 63) << i; x.wr(0, r); return true; }
    case ZYDIS_MNEMONIC_PMOVMSKB: { Xmm v = s.src(1); uint64_t r = 0; for (int i = 0; i < 16; ++i) r |= uint64_t(v.b[i] >> 7) << i; x.wr(0, r); return true; }
    case ZYDIS_MNEMONIC_MOVDDUP: { Xmm v = s.src(1); Xmm& d = s.reg(0); d.set<uint64_t>(0, v.get<uint64_t>(0)); d.set<uint64_t>(1, v.get<uint64_t>(0)); return true; }

    // ---- float arithmetic ----
    case ZYDIS_MNEMONIC_ADDPS: fbin_ps(add); return true;
    case ZYDIS_MNEMONIC_SUBPS: fbin_ps(sub); return true;
    case ZYDIS_MNEMONIC_MULPS: fbin_ps(mul); return true;
    case ZYDIS_MNEMONIC_DIVPS: fbin_ps(div); return true;
    case ZYDIS_MNEMONIC_ADDPD: fbin_pd(add); return true;
    case ZYDIS_MNEMONIC_SUBPD: fbin_pd(sub); return true;
    case ZYDIS_MNEMONIC_MULPD: fbin_pd(mul); return true;
    case ZYDIS_MNEMONIC_DIVPD: fbin_pd(div); return true;
    case ZYDIS_MNEMONIC_ADDSS: fbin_ss(add); return true;
    case ZYDIS_MNEMONIC_SUBSS: fbin_ss(sub); return true;
    case ZYDIS_MNEMONIC_MULSS: fbin_ss(mul); return true;
    case ZYDIS_MNEMONIC_DIVSS: fbin_ss(div); return true;
    case ZYDIS_MNEMONIC_ADDSD: fbin_sd(add); return true;
    case ZYDIS_MNEMONIC_SUBSD: fbin_sd(sub); return true;
    case ZYDIS_MNEMONIC_MULSD: fbin_sd(mul); return true;
    case ZYDIS_MNEMONIC_DIVSD: fbin_sd(div); return true;
    case ZYDIS_MNEMONIC_MINPS: minmax_ps(false, 4, false, false); return true;
    case ZYDIS_MNEMONIC_MAXPS: minmax_ps(true, 4, false, false); return true;
    case ZYDIS_MNEMONIC_MINPD: minmax_ps(false, 2, true, false); return true;
    case ZYDIS_MNEMONIC_MAXPD: minmax_ps(true, 2, true, false); return true;
    case ZYDIS_MNEMONIC_MINSS: minmax_ps(false, 1, false, true); return true;
    case ZYDIS_MNEMONIC_MAXSS: minmax_ps(true, 1, false, true); return true;
    case ZYDIS_MNEMONIC_MINSD: minmax_ps(false, 1, true, true); return true;
    case ZYDIS_MNEMONIC_MAXSD: minmax_ps(true, 1, true, true); return true;
    case ZYDIS_MNEMONIC_SQRTPS: { Xmm b = s.src(1, true); Xmm& d = s.reg(0); for (int i = 0; i < 4; ++i) d.set<float>(i, fsqrt(b.get<float>(i), mx)); return true; }
    case ZYDIS_MNEMONIC_SQRTPD: { Xmm b = s.src(1, true); Xmm& d = s.reg(0); for (int i = 0; i < 2; ++i) d.set<double>(i, fsqrt(b.get<double>(i), mx)); return true; }
    case ZYDIS_MNEMONIC_SQRTSS: { Xmm b = s.src(1); s.reg(0).set<float>(0, fsqrt(b.get<float>(0), mx)); return true; }
    case ZYDIS_MNEMONIC_SQRTSD: { Xmm b = s.src(1); s.reg(0).set<double>(0, fsqrt(b.get<double>(0), mx)); return true; }
    case ZYDIS_MNEMONIC_RCPPS: case ZYDIS_MNEMONIC_RSQRTPS: {
      // x86 returns a ~12-bit approximation; we return the correctly rounded value,
      // which is within the architectural error bound.
      Xmm b = s.src(1, true); Xmm& d = s.reg(0);
      for (int i = 0; i < 4; ++i) { float v = b.get<float>(i); d.set<float>(i, mn == ZYDIS_MNEMONIC_RCPPS ? 1.0f / v : 1.0f / std::sqrt(v)); }
      return true;
    }
    case ZYDIS_MNEMONIC_RCPSS: case ZYDIS_MNEMONIC_RSQRTSS: {
      Xmm b = s.src(1); float v = b.get<float>(0);
      s.reg(0).set<float>(0, mn == ZYDIS_MNEMONIC_RCPSS ? 1.0f / v : 1.0f / std::sqrt(v));
      return true;
    }

    // ---- bitwise ----
    case ZYDIS_MNEMONIC_ANDPS: case ZYDIS_MNEMONIC_ANDPD: case ZYDIS_MNEMONIC_PAND:
      { Xmm b = s.src(1, true); lanes<uint64_t, 2>(s.reg(0), b, [](uint64_t a, uint64_t c2) { return a & c2; }); return true; }
    case ZYDIS_MNEMONIC_ANDNPS: case ZYDIS_MNEMONIC_ANDNPD: case ZYDIS_MNEMONIC_PANDN:
      { Xmm b = s.src(1, true); lanes<uint64_t, 2>(s.reg(0), b, [](uint64_t a, uint64_t c2) { return ~a & c2; }); return true; }
    case ZYDIS_MNEMONIC_ORPS: case ZYDIS_MNEMONIC_ORPD: case ZYDIS_MNEMONIC_POR:
      { Xmm b = s.src(1, true); lanes<uint64_t, 2>(s.reg(0), b, [](uint64_t a, uint64_t c2) { return a | c2; }); return true; }
    case ZYDIS_MNEMONIC_XORPS: case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_PXOR:
      { Xmm b = s.src(1, true); lanes<uint64_t, 2>(s.reg(0), b, [](uint64_t a, uint64_t c2) { return a ^ c2; }); return true; }

    // ---- compares ----
    case ZYDIS_MNEMONIC_CMPPS: { Xmm b = s.src(1, true); Xmm& d = s.reg(0); int p = x.O[2].imm.value.u & 7; for (int i = 0; i < 4; ++i) d.set<uint32_t>(i, fcmp(d.get<float>(i), b.get<float>(i), p) ? ~0u : 0); return true; }
    case ZYDIS_MNEMONIC_CMPPD: { Xmm b = s.src(1, true); Xmm& d = s.reg(0); int p = x.O[2].imm.value.u & 7; for (int i = 0; i < 2; ++i) d.set<uint64_t>(i, fcmp(d.get<double>(i), b.get<double>(i), p) ? ~0ull : 0); return true; }
    case ZYDIS_MNEMONIC_CMPSS: { Xmm b = s.src(1); Xmm& d = s.reg(0); int p = x.O[2].imm.value.u & 7; d.set<uint32_t>(0, fcmp(d.get<float>(0), b.get<float>(0), p) ? ~0u : 0); return true; }
    case ZYDIS_MNEMONIC_CMPSD: { Xmm b = s.src(1); Xmm& d = s.reg(0); int p = x.O[2].imm.value.u & 7; d.set<uint64_t>(0, fcmp(d.get<double>(0), b.get<double>(0), p) ? ~0ull : 0); return true; }
    case ZYDIS_MNEMONIC_COMISS: case ZYDIS_MNEMONIC_UCOMISS: case ZYDIS_MNEMONIC_COMISD: case ZYDIS_MNEMONIC_UCOMISD: {
      Xmm b = s.src(1);
      bool dbl = mn == ZYDIS_MNEMONIC_COMISD || mn == ZYDIS_MNEMONIC_UCOMISD;
      double a = dbl ? s.reg(0).get<double>(0) : s.reg(0).get<float>(0);
      double bb = dbl ? b.get<double>(0) : b.get<float>(0);
      uint64_t f = c.rflags & ~kStatusFlags;
      if (std::isnan(a) || std::isnan(bb)) f |= ZF | PF | CF;
      else if (a < bb) f |= CF;
      else if (a == bb) f |= ZF;
      c.rflags = f;
      return true;
    }

    // ---- conversions ----
    case ZYDIS_MNEMONIC_CVTSI2SS: case ZYDIS_MNEMONIC_CVTSI2SD: {
      int64_t v = sext(x.rd(1), x.O[1].size);
      if (mn == ZYDIS_MNEMONIC_CVTSI2SS) s.reg(0).set<float>(0, static_cast<float>(v));
      else s.reg(0).set<double>(0, static_cast<double>(v));
      return true;
    }
    case ZYDIS_MNEMONIC_CVTSS2SD: { Xmm b = s.src(1); float v = daz(b.get<float>(0), mx); s.reg(0).set<double>(0, std::isnan(v) ? quiet(static_cast<double>(v)) : static_cast<double>(v)); return true; }
    case ZYDIS_MNEMONIC_CVTSD2SS: { Xmm b = s.src(1); double v = daz(b.get<double>(0), mx); s.reg(0).set<float>(0, ftz(static_cast<float>(v), mx)); return true; }
    case ZYDIS_MNEMONIC_CVTTSS2SI: case ZYDIS_MNEMONIC_CVTSS2SI: case ZYDIS_MNEMONIC_CVTTSD2SI: case ZYDIS_MNEMONIC_CVTSD2SI: {
      Xmm b = s.src(1);
      bool tr = mn == ZYDIS_MNEMONIC_CVTTSS2SI || mn == ZYDIS_MNEMONIC_CVTTSD2SI;
      bool dbl = mn == ZYDIS_MNEMONIC_CVTTSD2SI || mn == ZYDIS_MNEMONIC_CVTSD2SI;
      int bits = x.O[0].size;
      uint64_t r;
      if (bits == 64) r = static_cast<uint64_t>(dbl ? cvt_int<int64_t>(b.get<double>(0), tr, mx) : cvt_int<int64_t>(b.get<float>(0), tr, mx));
      else r = static_cast<uint32_t>(dbl ? cvt_int<int32_t>(b.get<double>(0), tr, mx) : cvt_int<int32_t>(b.get<float>(0), tr, mx));
      x.wr(0, r);
      return true;
    }
    case ZYDIS_MNEMONIC_CVTDQ2PS: { Xmm b = s.src(1, true); Xmm& d = s.reg(0); for (int i = 0; i < 4; ++i) d.set<float>(i, static_cast<float>(b.get<int32_t>(i))); return true; }
    case ZYDIS_MNEMONIC_CVTDQ2PD: { Xmm b = s.src(1); Xmm r{}; for (int i = 0; i < 2; ++i) r.set<double>(i, b.get<int32_t>(i)); s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_CVTPS2DQ: case ZYDIS_MNEMONIC_CVTTPS2DQ: { Xmm b = s.src(1, true); Xmm& d = s.reg(0); bool tr = mn == ZYDIS_MNEMONIC_CVTTPS2DQ; for (int i = 0; i < 4; ++i) d.set<int32_t>(i, cvt_int<int32_t>(b.get<float>(i), tr, mx)); return true; }
    case ZYDIS_MNEMONIC_CVTPD2DQ: case ZYDIS_MNEMONIC_CVTTPD2DQ: { Xmm b = s.src(1, true); Xmm r{}; bool tr = mn == ZYDIS_MNEMONIC_CVTTPD2DQ; for (int i = 0; i < 2; ++i) r.set<int32_t>(i, cvt_int<int32_t>(b.get<double>(i), tr, mx)); s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_CVTPS2PD: { Xmm b = s.src(1); Xmm r{}; for (int i = 0; i < 2; ++i) { float v = b.get<float>(i); r.set<double>(i, std::isnan(v) ? quiet(double(v)) : double(v)); } s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_CVTPD2PS: { Xmm b = s.src(1, true); Xmm r{}; for (int i = 0; i < 2; ++i) r.set<float>(i, static_cast<float>(b.get<double>(i))); s.reg(0) = r; return true; }

    // ---- shuffles / unpacks ----
    case ZYDIS_MNEMONIC_SHUFPS: { Xmm b = s.src(1, true); Xmm a = s.reg(0); int im = x.O[2].imm.value.u & 0xff; Xmm r;
      r.set<uint32_t>(0, a.get<uint32_t>(im & 3)); r.set<uint32_t>(1, a.get<uint32_t>((im >> 2) & 3));
      r.set<uint32_t>(2, b.get<uint32_t>((im >> 4) & 3)); r.set<uint32_t>(3, b.get<uint32_t>((im >> 6) & 3)); s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_SHUFPD: { Xmm b = s.src(1, true); Xmm a = s.reg(0); int im = x.O[2].imm.value.u & 3; Xmm r;
      r.set<uint64_t>(0, a.get<uint64_t>(im & 1)); r.set<uint64_t>(1, b.get<uint64_t>((im >> 1) & 1)); s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_PSHUFD: { Xmm b = s.src(1, true); int im = x.O[2].imm.value.u & 0xff; Xmm r; for (int i = 0; i < 4; ++i) r.set<uint32_t>(i, b.get<uint32_t>((im >> (2 * i)) & 3)); s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_PSHUFLW: { Xmm b = s.src(1, true); int im = x.O[2].imm.value.u & 0xff; Xmm r = b; for (int i = 0; i < 4; ++i) r.set<uint16_t>(i, b.get<uint16_t>((im >> (2 * i)) & 3)); s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_PSHUFHW: { Xmm b = s.src(1, true); int im = x.O[2].imm.value.u & 0xff; Xmm r = b; for (int i = 0; i < 4; ++i) r.set<uint16_t>(4 + i, b.get<uint16_t>(4 + ((im >> (2 * i)) & 3))); s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_UNPCKLPS: case ZYDIS_MNEMONIC_PUNPCKLDQ: { Xmm b = s.src(1, true); Xmm a = s.reg(0); Xmm r;
      r.set<uint32_t>(0, a.get<uint32_t>(0)); r.set<uint32_t>(1, b.get<uint32_t>(0)); r.set<uint32_t>(2, a.get<uint32_t>(1)); r.set<uint32_t>(3, b.get<uint32_t>(1)); s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_UNPCKHPS: case ZYDIS_MNEMONIC_PUNPCKHDQ: { Xmm b = s.src(1, true); Xmm a = s.reg(0); Xmm r;
      r.set<uint32_t>(0, a.get<uint32_t>(2)); r.set<uint32_t>(1, b.get<uint32_t>(2)); r.set<uint32_t>(2, a.get<uint32_t>(3)); r.set<uint32_t>(3, b.get<uint32_t>(3)); s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_UNPCKLPD: case ZYDIS_MNEMONIC_PUNPCKLQDQ: { Xmm b = s.src(1, true); Xmm& d = s.reg(0); d.set<uint64_t>(1, b.get<uint64_t>(0)); return true; }
    case ZYDIS_MNEMONIC_UNPCKHPD: case ZYDIS_MNEMONIC_PUNPCKHQDQ: { Xmm b = s.src(1, true); Xmm& d = s.reg(0); d.set<uint64_t>(0, d.get<uint64_t>(1)); d.set<uint64_t>(1, b.get<uint64_t>(1)); return true; }
    case ZYDIS_MNEMONIC_PUNPCKLBW: { Xmm b = s.src(1, true); Xmm a = s.reg(0); Xmm r; for (int i = 0; i < 8; ++i) { r.b[2 * i] = a.b[i]; r.b[2 * i + 1] = b.b[i]; } s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_PUNPCKHBW: { Xmm b = s.src(1, true); Xmm a = s.reg(0); Xmm r; for (int i = 0; i < 8; ++i) { r.b[2 * i] = a.b[8 + i]; r.b[2 * i + 1] = b.b[8 + i]; } s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_PUNPCKLWD: { Xmm b = s.src(1, true); Xmm a = s.reg(0); Xmm r; for (int i = 0; i < 4; ++i) { r.set<uint16_t>(2 * i, a.get<uint16_t>(i)); r.set<uint16_t>(2 * i + 1, b.get<uint16_t>(i)); } s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_PUNPCKHWD: { Xmm b = s.src(1, true); Xmm a = s.reg(0); Xmm r; for (int i = 0; i < 4; ++i) { r.set<uint16_t>(2 * i, a.get<uint16_t>(4 + i)); r.set<uint16_t>(2 * i + 1, b.get<uint16_t>(4 + i)); } s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_PACKSSWB: { Xmm b = s.src(1, true); Xmm a = s.reg(0); Xmm r; for (int i = 0; i < 8; ++i) { r.set<int8_t>(i, sat<int8_t>(a.get<int16_t>(i))); r.set<int8_t>(8 + i, sat<int8_t>(b.get<int16_t>(i))); } s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_PACKUSWB: { Xmm b = s.src(1, true); Xmm a = s.reg(0); Xmm r; for (int i = 0; i < 8; ++i) { r.set<uint8_t>(i, sat<uint8_t>(a.get<int16_t>(i))); r.set<uint8_t>(8 + i, sat<uint8_t>(b.get<int16_t>(i))); } s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_PACKSSDW: { Xmm b = s.src(1, true); Xmm a = s.reg(0); Xmm r; for (int i = 0; i < 4; ++i) { r.set<int16_t>(i, sat<int16_t>(a.get<int32_t>(i))); r.set<int16_t>(4 + i, sat<int16_t>(b.get<int32_t>(i))); } s.reg(0) = r; return true; }

    // ---- packed integer ----
#define PINT(MN, T, N, EXPR) case ZYDIS_MNEMONIC_##MN: { Xmm b = s.src(1, true); lanes<T, N>(s.reg(0), b, [](T a, T c2) -> T { return EXPR; }); return true; }
    PINT(PADDB, uint8_t, 16, a + c2) PINT(PADDW, uint16_t, 8, a + c2) PINT(PADDD, uint32_t, 4, a + c2) PINT(PADDQ, uint64_t, 2, a + c2)
    PINT(PSUBB, uint8_t, 16, a - c2) PINT(PSUBW, uint16_t, 8, a - c2) PINT(PSUBD, uint32_t, 4, a - c2) PINT(PSUBQ, uint64_t, 2, a - c2)
    PINT(PADDSB, int8_t, 16, sat<int8_t>(int(a) + c2)) PINT(PADDSW, int16_t, 8, sat<int16_t>(int(a) + c2))
    PINT(PADDUSB, uint8_t, 16, sat<uint8_t>(int(a) + c2)) PINT(PADDUSW, uint16_t, 8, sat<uint16_t>(int(a) + c2))
    PINT(PSUBSB, int8_t, 16, sat<int8_t>(int(a) - c2)) PINT(PSUBSW, int16_t, 8, sat<int16_t>(int(a) - c2))
    PINT(PSUBUSB, uint8_t, 16, sat<uint8_t>(int(a) - c2)) PINT(PSUBUSW, uint16_t, 8, sat<uint16_t>(int(a) - c2))
    PINT(PMULLW, uint16_t, 8, static_cast<uint16_t>(a * c2))
    PINT(PMULHW, int16_t, 8, static_cast<int16_t>((int32_t(a) * c2) >> 16))
    PINT(PMULHUW, uint16_t, 8, static_cast<uint16_t>((uint32_t(a) * c2) >> 16))
    PINT(PAVGB, uint8_t, 16, static_cast<uint8_t>((unsigned(a) + c2 + 1) >> 1))
    PINT(PAVGW, uint16_t, 8, static_cast<uint16_t>((unsigned(a) + c2 + 1) >> 1))
    PINT(PMINUB, uint8_t, 16, a < c2 ? a : c2) PINT(PMAXUB, uint8_t, 16, a > c2 ? a : c2)
    PINT(PMINSW, int16_t, 8, a < c2 ? a : c2) PINT(PMAXSW, int16_t, 8, a > c2 ? a : c2)
    PINT(PCMPEQB, uint8_t, 16, a == c2 ? 0xff : 0) PINT(PCMPEQW, uint16_t, 8, a == c2 ? 0xffff : 0)
    PINT(PCMPEQD, uint32_t, 4, a == c2 ? ~0u : 0)
    PINT(PCMPGTB, int8_t, 16, a > c2 ? -1 : 0) PINT(PCMPGTW, int16_t, 8, a > c2 ? -1 : 0)
    PINT(PCMPGTD, int32_t, 4, a > c2 ? -1 : 0)
#undef PINT
    case ZYDIS_MNEMONIC_PMULUDQ: { Xmm b = s.src(1, true); Xmm& d = s.reg(0); for (int i = 0; i < 2; ++i) d.set<uint64_t>(i, uint64_t(d.get<uint32_t>(2 * i)) * b.get<uint32_t>(2 * i)); return true; }
    case ZYDIS_MNEMONIC_PMADDWD: { Xmm b = s.src(1, true); Xmm a = s.reg(0); Xmm r; for (int i = 0; i < 4; ++i) r.set<int32_t>(i, static_cast<int32_t>(uint32_t(int32_t(a.get<int16_t>(2 * i)) * b.get<int16_t>(2 * i) + int32_t(a.get<int16_t>(2 * i + 1)) * b.get<int16_t>(2 * i + 1)))); s.reg(0) = r; return true; }
    case ZYDIS_MNEMONIC_PSADBW: { Xmm b = s.src(1, true); Xmm a = s.reg(0); Xmm r{}; for (int h = 0; h < 2; ++h) { uint64_t sum = 0; for (int i = 0; i < 8; ++i) sum += std::abs(int(a.b[8 * h + i]) - int(b.b[8 * h + i])); r.set<uint64_t>(h, sum); } s.reg(0) = r; return true; }

    // ---- packed shifts ----
    case ZYDIS_MNEMONIC_PSLLW: case ZYDIS_MNEMONIC_PSLLD: case ZYDIS_MNEMONIC_PSLLQ:
    case ZYDIS_MNEMONIC_PSRLW: case ZYDIS_MNEMONIC_PSRLD: case ZYDIS_MNEMONIC_PSRLQ:
    case ZYDIS_MNEMONIC_PSRAW: case ZYDIS_MNEMONIC_PSRAD: {
      uint64_t cnt = x.is_imm(1) ? (x.O[1].imm.value.u & 0xff) : s.src(1, true).get<uint64_t>(0);
      Xmm& d = s.reg(0);
      auto go = [&](auto tag, bool left, bool arith) {
        using T = decltype(tag);
        constexpr int bits = sizeof(T) * 8;
        for (int i = 0; i < 16 / int(sizeof(T)); ++i) {
          T v = d.get<T>(i);
          T r;
          if (arith) {
            using S = std::make_signed_t<T>;
            r = static_cast<T>(static_cast<S>(v) >> (cnt >= bits ? bits - 1 : cnt));
          } else if (cnt >= bits) r = 0;
          else r = left ? static_cast<T>(v << cnt) : static_cast<T>(v >> cnt);
          d.set<T>(i, r);
        }
      };
      switch (mn) {
        case ZYDIS_MNEMONIC_PSLLW: go(uint16_t{}, true, false); break;
        case ZYDIS_MNEMONIC_PSLLD: go(uint32_t{}, true, false); break;
        case ZYDIS_MNEMONIC_PSLLQ: go(uint64_t{}, true, false); break;
        case ZYDIS_MNEMONIC_PSRLW: go(uint16_t{}, false, false); break;
        case ZYDIS_MNEMONIC_PSRLD: go(uint32_t{}, false, false); break;
        case ZYDIS_MNEMONIC_PSRLQ: go(uint64_t{}, false, false); break;
        case ZYDIS_MNEMONIC_PSRAW: go(uint16_t{}, false, true); break;
        default: go(uint32_t{}, false, true); break;
      }
      return true;
    }
    case ZYDIS_MNEMONIC_PSLLDQ: case ZYDIS_MNEMONIC_PSRLDQ: {
      unsigned n = x.O[1].imm.value.u & 0xff;
      Xmm a = s.reg(0), r{};
      if (n < 16) {
        if (mn == ZYDIS_MNEMONIC_PSLLDQ) std::memcpy(r.b + n, a.b, 16 - n);
        else std::memcpy(r.b, a.b + n, 16 - n);
      }
      s.reg(0) = r;
      return true;
    }
    case ZYDIS_MNEMONIC_PEXTRW: { Xmm v = s.src(1); x.wr(0, v.get<uint16_t>(x.O[2].imm.value.u & 7)); return true; }
    case ZYDIS_MNEMONIC_PINSRW: { uint64_t v = x.rd(1, 16); s.reg(0).set<uint16_t>(x.O[2].imm.value.u & 7, static_cast<uint16_t>(v)); return true; }

    // ---- control ----
    case ZYDIS_MNEMONIC_LDMXCSR: {
      uint32_t v = x.m.read<uint32_t>(x.ea(x.O[0]));
      if (v & 0xffff0000u) x.raise(kExcAccessViolation);
      c.mxcsr = v;
      return true;
    }
    case ZYDIS_MNEMONIC_STMXCSR: x.m.write<uint32_t>(x.ea(x.O[0]), c.mxcsr); return true;
    default:
      return false;
  }
}

}  // namespace aw::interp
