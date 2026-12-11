#include "shim.h"

#include <cstring>

#include "../core/process.h"

namespace aw {

void register_kernel32(std::vector<ShimModuleDef*>&);
void register_msvcrt(std::vector<ShimModuleDef*>&);
void register_misc(std::vector<ShimModuleDef*>&);

// Explicit registration: static-initializer registration would be discarded
// by the linker when the runtime is built as a static library.
std::vector<ShimModuleDef*>& shim_modules() {
  static std::vector<ShimModuleDef*> mods = [] {
    std::vector<ShimModuleDef*> v;
    register_kernel32(v);
    register_msvcrt(v);
    register_misc(v);
    return v;
  }();
  return mods;
}

const ShimModuleDef* find_shim_module(const std::string& lower_name) {
  for (auto* d : shim_modules())
    if (lower_name == d->name) return d;
  return nullptr;
}

uint64_t CallCtx::arg(int i) const {
  if (c.is64) {
    static const int regs[4] = {RCX, RDX, R8, R9};
    if (i < 4) return c.r[regs[i]];
    return m.read<uint64_t>(c.sp() + 8 + 8ull * i);
  }
  return m.read<uint32_t>(c.sp() + 4 + 4ull * i);
}

double CallCtx::f64(int i) const {
  if (c.is64) return c.xmm[i].get<double>(0);
  uint64_t u = m.read<uint64_t>(c.sp() + 4 + 4ull * i);
  double d;
  std::memcpy(&d, &u, 8);
  return d;
}

float CallCtx::f32(int i) const {
  if (c.is64) return c.xmm[i].get<float>(0);
  uint32_t u = m.read<uint32_t>(c.sp() + 4 + 4ull * i);
  float f;
  std::memcpy(&f, &u, 4);
  return f;
}

void CallCtx::ret_f64(double v) {
  if (c.is64) {
    c.xmm[0] = Xmm{};
    c.xmm[0].set<double>(0, v);
    return;
  }
  X87& f = c.fpu;
  int t = (f.top() - 1) & 7;
  f.set_top(t);
  f.st[t] = v;
  f.tag = static_cast<uint16_t>(f.tag & ~(3 << (2 * t)));
}

uint64_t CallCtx::vararg_slot_addr(int i) const {
  return c.is64 ? c.sp() + 8 + 8ull * i : c.sp() + 4 + 4ull * i;
}

uint64_t CallCtx::vararg(int i) const {
  if (c.is64 && i < 4) return arg(i);
  return c.is64 ? m.read<uint64_t>(vararg_slot_addr(i)) : m.read<uint32_t>(vararg_slot_addr(i));
}

double CallCtx::vararg_f64(int i) const {
  uint64_t u = (c.is64 && i < 4) ? arg(i) : m.read<uint64_t>(vararg_slot_addr(i));
  double d;
  std::memcpy(&d, &u, 8);
  return d;
}

}  // namespace aw
