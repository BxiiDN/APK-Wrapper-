#pragma once
// printf-family formatting with Microsoft CRT semantics, reading arguments
// from guest memory/registers.
#include <cstdint>
#include <string>

#include "shim.h"

namespace aw {

class ArgSource {
 public:
  virtual ~ArgSource() = default;
  virtual uint64_t next_int(int bytes) = 0;  // 4 or 8
  virtual double next_double() = 0;
  uint64_t next_ptr(bool is64) { return next_int(is64 ? 8 : 4); }
};

// Variadic arguments of the current call starting at argument index `first`.
class VarArgs : public ArgSource {
 public:
  VarArgs(const CallCtx& x, int first) : x_(x), slot_(first) {}
  uint64_t next_int(int bytes) override;
  double next_double() override;

 private:
  const CallCtx& x_;
  int slot_;
};

// A guest va_list (pointer to the argument area).
class VaList : public ArgSource {
 public:
  VaList(GuestMemory& m, bool is64, uint64_t ap) : m_(m), is64_(is64), ap_(ap) {}
  uint64_t next_int(int bytes) override;
  double next_double() override;

 private:
  GuestMemory& m_;
  bool is64_;
  uint64_t ap_;
};

enum class CrtFlavor { Msvcrt, Ucrt };

// fmt is UTF-8 (narrow) text; wide=true means the caller is a wide function
// (%s then expects wchar_t* and %S char*). Output is UTF-8.
std::string guest_format(GuestMemory& m, bool is64, const std::string& fmt, ArgSource& args, bool wide,
                         CrtFlavor flavor);

}  // namespace aw
