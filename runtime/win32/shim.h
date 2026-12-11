#pragma once
// Host implementations of Windows DLL exports ("shims").
//
// A guest call into an imported function lands on a thunk address. The
// dispatcher builds a CallCtx that reads arguments according to the guest ABI
// (x86 stdcall/cdecl on the stack, x64 RCX/RDX/R8/R9 + stack), calls the host
// function, writes the return value and performs the guest `ret`.
//
// Rule: a shim either implements the documented behaviour or fails with the
// documented error code and a log line. It never pretends to succeed.
#include <cstdint>
#include <string>
#include <vector>

#include "../cpu/cpu_state.h"
#include "../memory/guest_memory.h"

namespace aw {

class Process;

struct CallCtx {
  Process& p;
  CpuState& c;
  GuestMemory& m;
  uint64_t ret_addr = 0;

  bool is64() const { return c.is64; }
  uint32_t ptr_size() const { return c.is64 ? 8 : 4; }
  // Integer/pointer argument i (0-based) at function entry.
  uint64_t arg(int i) const;
  uint32_t u32(int i) const { return static_cast<uint32_t>(arg(i)); }
  int32_t i32(int i) const { return static_cast<int32_t>(arg(i)); }
  uint64_t ptr(int i) const { return c.is64 ? arg(i) : (arg(i) & 0xffffffffu); }
  // x64: XMM register argument (only for i < 4). x86: double occupying two stack slots starting at slot i.
  double f64(int i) const;
  float f32(int i) const;
  std::string str(int i) const { uint64_t a = ptr(i); return a ? m.read_cstr(a) : std::string(); }
  std::u16string wstr(int i) const { uint64_t a = ptr(i); return a ? m.read_wstr(a) : std::u16string(); }

  // Pointer-sized guest memory helpers.
  uint64_t rptr(uint64_t va) const { return c.is64 ? m.read<uint64_t>(va) : m.read<uint32_t>(va); }
  void wptr(uint64_t va, uint64_t v) { if (c.is64) m.write<uint64_t>(va, v); else m.write<uint32_t>(va, static_cast<uint32_t>(v)); }

  // Floating point returns (x86: ST0, x64: XMM0). Return value of the shim is ignored then.
  void ret_f64(double v);
  // Location of variadic argument slot i (pointer-size slots, x64 counts register args too).
  uint64_t vararg_slot_addr(int i) const;
  uint64_t vararg(int i) const;
  double vararg_f64(int i) const;  // x64: same slot as integer; x86: 8 bytes at slot
};

using ShimFn = uint64_t (*)(CallCtx&);

enum class ShimKind : uint8_t { Func, Data };

struct ShimExport {
  const char* name;
  ShimFn fn = nullptr;
  uint16_t x86_pop_bytes = 0;  // stdcall: bytes the callee pops; cdecl: 0
  ShimKind kind = ShimKind::Func;
  uint32_t data_size = 0;
  void (*data_init)(Process&, uint64_t addr) = nullptr;
  uint16_t ordinal = 0;
};

struct ShimModuleDef {
  const char* name;  // lower-case, with .dll
  std::vector<ShimExport> exports;
};

std::vector<ShimModuleDef*>& shim_modules();
const ShimModuleDef* find_shim_module(const std::string& lower_name);


// Thrown when guest code calls an import that has no implementation.
struct UnimplementedImport {
  std::string dll;
  std::string func;
  uint64_t caller;
};

struct ProcessExit {
  uint32_t code;
};

// Windows error codes used by shims.
constexpr uint32_t ERROR_SUCCESS = 0;
constexpr uint32_t ERROR_INVALID_FUNCTION = 1;
constexpr uint32_t ERROR_FILE_NOT_FOUND = 2;
constexpr uint32_t ERROR_PATH_NOT_FOUND = 3;
constexpr uint32_t ERROR_ACCESS_DENIED = 5;
constexpr uint32_t ERROR_INVALID_HANDLE = 6;
constexpr uint32_t ERROR_NOT_ENOUGH_MEMORY = 8;
constexpr uint32_t ERROR_INVALID_DATA = 13;
constexpr uint32_t ERROR_OUTOFMEMORY = 14;
constexpr uint32_t ERROR_NO_MORE_FILES = 18;
constexpr uint32_t ERROR_HANDLE_EOF = 38;
constexpr uint32_t ERROR_NOT_SUPPORTED = 50;
constexpr uint32_t ERROR_FILE_EXISTS = 80;
constexpr uint32_t ERROR_INVALID_PARAMETER = 87;
constexpr uint32_t ERROR_CALL_NOT_IMPLEMENTED = 120;
constexpr uint32_t ERROR_INSUFFICIENT_BUFFER = 122;
constexpr uint32_t ERROR_MOD_NOT_FOUND = 126;
constexpr uint32_t ERROR_PROC_NOT_FOUND = 127;
constexpr uint32_t ERROR_ALREADY_EXISTS = 183;
constexpr uint32_t ERROR_ENVVAR_NOT_FOUND = 203;
constexpr uint32_t ERROR_MORE_DATA = 234;
constexpr uint32_t ERROR_NO_UNICODE_TRANSLATION = 1113;
constexpr uint32_t ERROR_INVALID_ADDRESS = 487;

}  // namespace aw

// stdcall function with N 32-bit argument slots
#define AW_STD(name, fn, nslots) ::aw::ShimExport{name, fn, static_cast<uint16_t>((nslots) * 4)}
// cdecl function
#define AW_CDECL(name, fn) ::aw::ShimExport{name, fn, 0}
#define AW_DATA(name, size, init) ::aw::ShimExport{name, nullptr, 0, ::aw::ShimKind::Data, size, init}
