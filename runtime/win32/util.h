#pragma once
#include <cstring>
#include <string>

#include "../core/process.h"
#include "../core/vfs.h"
#include "shim.h"

namespace aw {

// Copy a narrow string into a guest buffer of `cap` chars with Windows
// "GetXxxA" semantics: on success returns length without NUL; if the buffer is
// too small returns the required size including NUL.
inline uint32_t put_str_a(CallCtx& x, uint64_t buf, uint32_t cap, const std::string& s) {
  if (!buf || cap <= s.size()) return static_cast<uint32_t>(s.size() + 1);
  x.m.write_bytes(buf, s.c_str(), s.size() + 1);
  return static_cast<uint32_t>(s.size());
}
inline uint32_t put_str_w(CallCtx& x, uint64_t buf, uint32_t cap, const std::u16string& s) {
  if (!buf || cap <= s.size()) return static_cast<uint32_t>(s.size() + 1);
  x.m.write_bytes(buf, s.c_str(), (s.size() + 1) * 2);
  return static_cast<uint32_t>(s.size());
}
inline uint64_t invalid_handle(const CallCtx& x) { return x.c.is64 ? ~0ull : 0xffffffffull; }
inline uint64_t set_error(CallCtx& x, uint32_t err, uint64_t ret = 0) {
  x.p.last_error() = err;
  return ret;
}

// Windows-1252 <-> UTF-16 (the ANSI code page reported by GetACP).
char16_t cp1252_to_u16(uint8_t b);
int u16_to_cp1252(char16_t c);  // -1 if not representable
std::u16string ansi_to_u16(const std::string& s, uint32_t cp);
std::string u16_to_ansi(const std::u16string& s, uint32_t cp, bool* lossy);

// Windows file time (100ns since 1601-01-01 UTC).
uint64_t unix_ns_to_filetime(int64_t ns);
uint8_t win_prot_to_guest(uint32_t p);
uint32_t guest_prot_to_win(uint8_t p);

}  // namespace aw
