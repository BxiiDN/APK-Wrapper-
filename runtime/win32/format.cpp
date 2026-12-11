#include "format.h"

#include <cmath>
#include <cstdio>
#include <cstring>

#include "../common/log.h"
#include "../core/vfs.h"

namespace aw {

uint64_t VarArgs::next_int(int bytes) {
  if (x_.c.is64) return x_.vararg(slot_++);
  uint64_t v = x_.vararg(slot_++);
  if (bytes == 8) v |= x_.vararg(slot_++) << 32;
  return v;
}

double VarArgs::next_double() {
  double d = x_.vararg_f64(slot_);
  slot_ += x_.c.is64 ? 1 : 2;
  return d;
}

uint64_t VaList::next_int(int bytes) {
  if (is64_) { uint64_t v = m_.read<uint64_t>(ap_); ap_ += 8; return v; }
  uint64_t v = m_.read<uint32_t>(ap_);
  ap_ += 4;
  if (bytes == 8) { v |= uint64_t(m_.read<uint32_t>(ap_)) << 32; ap_ += 4; }
  return v;
}

double VaList::next_double() {
  uint64_t u = m_.read<uint64_t>(ap_);
  ap_ += 8;
  double d;
  std::memcpy(&d, &u, 8);
  return d;
}

namespace {

// msvcrt.dll prints three exponent digits ("1.5e+000") and 1.#INF / 1.#IND.
std::string fix_float(std::string s, char conv, CrtFlavor fl, double v) {
  if (fl == CrtFlavor::Msvcrt) {
    if (std::isinf(v) || std::isnan(v)) {
      // Keep width handling simple: emit the classic spelling.
      std::string body = std::isnan(v) ? (std::signbit(v) ? "-1.#IND00" : "1.#QNAN0") : (v < 0 ? "-1.#INF00" : "1.#INF00");
      return body;
    }
    if (conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G') {
      auto p = s.find_last_of("eE");
      if (p != std::string::npos && p + 2 < s.size() && (s[p + 1] == '+' || s[p + 1] == '-')) {
        size_t digits_start = p + 2, digits_end = digits_start;
        while (digits_end < s.size() && isdigit(static_cast<unsigned char>(s[digits_end]))) ++digits_end;
        size_t nd = digits_end - digits_start;
        if (nd == 2) {
          s.insert(digits_start, "0");
          // keep field width: remove one leading pad space if present
          if (!s.empty() && s[0] == ' ') s.erase(0, 1);
        }
      }
    }
  } else if (std::isinf(v) || std::isnan(v)) {
    // UCRT: "inf", "nan", "-nan(ind)" for the default NaN
    if (std::isnan(v) && std::signbit(v)) {
      auto p = s.find("nan");
      if (p != std::string::npos) s.replace(p, 3, "nan(ind)");
    }
  }
  return s;
}

}  // namespace

std::string guest_format(GuestMemory& m, bool is64, const std::string& fmt, ArgSource& a, bool wide, CrtFlavor fl) {
  std::string out;
  for (size_t i = 0; i < fmt.size(); ++i) {
    char ch = fmt[i];
    if (ch != '%') { out.push_back(ch); continue; }
    if (i + 1 < fmt.size() && fmt[i + 1] == '%') { out.push_back('%'); ++i; continue; }
    size_t start = i++;
    std::string flags;
    while (i < fmt.size() && strchr("-+ #0", fmt[i])) flags.push_back(fmt[i++]);
    std::string width, prec;
    bool has_prec = false;
    if (i < fmt.size() && fmt[i] == '*') { width = std::to_string(static_cast<int32_t>(a.next_int(4))); ++i; }
    else while (i < fmt.size() && isdigit(static_cast<unsigned char>(fmt[i]))) width.push_back(fmt[i++]);
    if (i < fmt.size() && fmt[i] == '.') {
      has_prec = true;
      ++i;
      if (i < fmt.size() && fmt[i] == '*') { prec = std::to_string(static_cast<int32_t>(a.next_int(4))); ++i; }
      else while (i < fmt.size() && isdigit(static_cast<unsigned char>(fmt[i]))) prec.push_back(fmt[i++]);
    }
    // length modifiers
    int isize = 4;
    bool wide_arg = false, narrow_arg = false;
    for (;;) {
      if (i >= fmt.size()) break;
      if (fmt.compare(i, 3, "I64") == 0) { isize = 8; i += 3; }
      else if (fmt.compare(i, 3, "I32") == 0) { isize = 4; i += 3; }
      else if (fmt[i] == 'I') { isize = is64 ? 8 : 4; ++i; }
      else if (fmt.compare(i, 2, "ll") == 0) { isize = 8; i += 2; }
      else if (fmt.compare(i, 2, "hh") == 0) { i += 2; }
      else if (fmt[i] == 'l') { wide_arg = true; ++i; }    // long is 32-bit on Windows; %ls is wide
      else if (fmt[i] == 'w') { wide_arg = true; ++i; }
      else if (fmt[i] == 'h') { narrow_arg = true; ++i; }
      else if (fmt[i] == 'z' || fmt[i] == 't' || fmt[i] == 'j') { isize = (fmt[i] == 'j' || is64) ? 8 : 4; ++i; }
      else if (fmt[i] == 'L') { ++i; }
      else break;
    }
    if (i >= fmt.size()) { out += fmt.substr(start); break; }
    char conv = fmt[i];
    std::string spec = "%" + flags + width + (has_prec ? "." + prec : "");
    char buf[512];
    switch (conv) {
      case 'd': case 'i': {
        uint64_t v = a.next_int(isize);
        long long sv = isize == 8 ? static_cast<long long>(v) : static_cast<int32_t>(v);
        if (narrow_arg) sv = static_cast<int16_t>(sv);
        snprintf(buf, sizeof(buf), (spec + "lld").c_str(), sv);
        out += buf;
        break;
      }
      case 'u': case 'x': case 'X': case 'o': {
        uint64_t v = a.next_int(isize);
        if (isize == 4) v &= 0xffffffffu;
        if (narrow_arg) v &= 0xffff;
        snprintf(buf, sizeof(buf), (spec + "ll" + conv).c_str(), static_cast<unsigned long long>(v));
        out += buf;
        break;
      }
      case 'p': {
        uint64_t v = a.next_ptr(is64);
        snprintf(buf, sizeof(buf), is64 ? "%016llX" : "%08llX", static_cast<unsigned long long>(v));
        out += buf;
        break;
      }
      case 'c': case 'C': {
        uint64_t v = a.next_int(4);
        bool w = (conv == 'C') != wide ? !narrow_arg : wide_arg;
        std::string s = w ? utf16_to_utf8(std::u16string(1, static_cast<char16_t>(v))) : std::string(1, static_cast<char>(v));
        snprintf(buf, sizeof(buf), (spec + "s").c_str(), s.c_str());
        out += buf;
        break;
      }
      case 's': case 'S': case 'Z': {
        uint64_t p = a.next_ptr(is64);
        bool w;
        if (wide_arg) w = true;
        else if (narrow_arg) w = false;
        else w = (conv == 'S') ? !wide : wide;
        std::string s;
        if (!p) s = "(null)";
        else if (w) {
          size_t maxc = has_prec ? static_cast<size_t>(atoi(prec.c_str())) : (1u << 20);
          s = utf16_to_utf8(m.read_wstr(p, maxc));
        } else {
          size_t maxc = has_prec ? static_cast<size_t>(atoi(prec.c_str())) : (1u << 20);
          s = m.read_cstr(p, maxc);
        }
        std::string sp = "%" + flags + width + (has_prec ? "." + prec : "") + "s";
        std::vector<char> big(s.size() + 64 + static_cast<size_t>(atoi(width.c_str())));
        snprintf(big.data(), big.size(), sp.c_str(), s.c_str());
        out += big.data();
        break;
      }
      case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': case 'a': case 'A': {
        double v = a.next_double();
        snprintf(buf, sizeof(buf), (spec + conv).c_str(), v);
        out += fix_float(buf, conv, fl, v);
        break;
      }
      case 'n':
        AW_WARN("printf %%n is disabled (as in the Microsoft CRT)");
        a.next_ptr(is64);
        break;
      default:
        out += fmt.substr(start, i - start + 1);
        break;
    }
  }
  return out;
}

}  // namespace aw
