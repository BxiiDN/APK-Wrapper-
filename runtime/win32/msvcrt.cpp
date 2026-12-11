// msvcrt.dll — the C runtime used by MinGW programs and many older games.
// The same implementations back ucrtbase.dll exports where the ABI matches.
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <cmath>
#include <cstdlib>
#include <map>
#include <memory>
#include <mutex>

#include "../common/log.h"
#include "format.h"
#include "util.h"

namespace aw {
namespace {

struct CrtFile {
  int fd = -1;
  int console = -1;  // 0/1/2 for std streams
  bool eof = false, err = false;
  int unget = -1;
  std::shared_ptr<FileObject> keep;
};

struct CrtState {
  std::recursive_mutex mu;
  std::map<uint64_t, CrtFile> files;
  std::vector<uint64_t> atexit;
  std::map<int, std::unique_ptr<std::recursive_mutex>> locks;
  uint64_t iob = 0, errno_ptr = 0, argv = 0, envp = 0, wargv = 0, wenvp = 0;
  int argc = 0;
  uint64_t lconv = 0, strerror_buf = 0, locale_name = 0, strtok_pos = 0;
  uint32_t rand_state = 1;
  bool exiting = false;
};
uint32_t file_size(const CallCtx& x) { return x.is64() ? 48 : 32; }
CrtState& crt(CallCtx& x) {
  CrtState* p = &x.p.ext<CrtState>("msvcrt");
  if (!p->errno_ptr) {
    // x86 MinGW programs import the FILE array itself (_iob, DATA export).
    p->iob = 0;
    if (Module* m = x.p.module_by_name("msvcrt.dll")) {
      auto it = m->exports.find("_iob");
      if (it != m->exports.end()) p->iob = it->second;
    }
    if (!p->iob) p->iob = x.p.alloc_static(file_size(x) * 20, 16);
    for (int i = 0; i < 3; ++i) { CrtFile f; f.console = i; p->files[p->iob + i * file_size(x)] = f; }
    p->errno_ptr = x.p.alloc_static(16);
  }
  return *p;
}
void set_errno(CallCtx& x, int e) { x.m.write<int32_t>(crt(x).errno_ptr, e); }

void console_out(CallCtx& x, int fd, const std::string& s) {
  if (x.p.options().console) x.p.options().console(fd, s.data(), s.size());
}

// Write to a guest FILE*. Returns bytes written or -1.
int64_t stream_write(CallCtx& x, uint64_t fp, const void* data, size_t n) {
  auto& s = crt(x);
  std::lock_guard<std::recursive_mutex> lk(s.mu);
  auto it = s.files.find(fp);
  if (it == s.files.end()) { set_errno(x, EBADF); return -1; }
  if (it->second.console >= 0) {
    if (it->second.console == 0) return -1;
    console_out(x, it->second.console, std::string(static_cast<const char*>(data), n));
    return static_cast<int64_t>(n);
  }
  ssize_t w = ::write(it->second.fd, data, n);
  if (w < 0) { it->second.err = true; return -1; }
  return w;
}

std::string vformat(CallCtx& x, const std::string& fmt, ArgSource& a) {
  return guest_format(x.m, x.is64(), fmt, a, false, CrtFlavor::Msvcrt);
}

uint64_t data_int1(Process&, uint64_t) { return 0; }

// ------------------------------------------------------------- startup ---

uint64_t c___set_app_type(CallCtx&) { return 0; }
uint64_t c___setusermatherr(CallCtx&) { return 0; }
void build_args(CallCtx& x) {
  auto& s = crt(x);
  if (s.argv) return;
  std::vector<std::string> args;
  args.push_back(x.p.vfs().exe_guest_path());
  for (auto& a : x.p.options().args) args.push_back(a);
  s.argc = static_cast<int>(args.size());
  uint32_t ps = x.ptr_size();
  s.argv = x.p.heap().alloc((args.size() + 1) * ps, true);
  s.wargv = x.p.heap().alloc((args.size() + 1) * ps, true);
  for (size_t i = 0; i < args.size(); ++i) {
    std::string a = u16_to_ansi(utf8_to_utf16(args[i]), 1252, nullptr);
    uint64_t p = x.p.heap().alloc(a.size() + 1, false);
    x.m.write_bytes(p, a.c_str(), a.size() + 1);
    x.wptr(s.argv + i * ps, p);
    std::u16string w = utf8_to_utf16(args[i]);
    uint64_t q = x.p.heap().alloc((w.size() + 1) * 2, false);
    x.m.write_bytes(q, w.c_str(), (w.size() + 1) * 2);
    x.wptr(s.wargv + i * ps, q);
  }
  // environment: reuse kernel32's block layout
  s.envp = x.p.heap().alloc(ps, true);
  s.wenvp = x.p.heap().alloc(ps, true);
}
uint64_t c___getmainargs(CallCtx& x) {
  build_args(x);
  auto& s = crt(x);
  x.m.write<int32_t>(x.ptr(0), s.argc);
  x.wptr(x.ptr(1), s.argv);
  x.wptr(x.ptr(2), s.envp);
  if (Module* m = x.p.module_by_name("msvcrt.dll")) {
    auto it = m->exports.find("__initenv");
    if (it != m->exports.end()) x.wptr(it->second, s.envp);
  }
  return 0;
}
uint64_t c___wgetmainargs(CallCtx& x) {
  build_args(x);
  auto& s = crt(x);
  x.m.write<int32_t>(x.ptr(0), s.argc);
  x.wptr(x.ptr(1), s.wargv);
  x.wptr(x.ptr(2), s.wenvp);
  return 0;
}
uint64_t c__initterm(CallCtx& x) {
  uint64_t a = x.ptr(0), e = x.ptr(1);
  for (; a < e; a += x.ptr_size()) {
    uint64_t fn = x.rptr(a);
    if (fn) x.p.call_guest(fn, {});
  }
  return 0;
}
uint64_t c__initterm_e(CallCtx& x) {
  uint64_t a = x.ptr(0), e = x.ptr(1);
  for (; a < e; a += x.ptr_size()) {
    uint64_t fn = x.rptr(a);
    if (fn) {
      uint32_t r = static_cast<uint32_t>(x.p.call_guest(fn, {}));
      if (r) return r;
    }
  }
  return 0;
}
uint64_t c__onexit(CallCtx& x) {
  auto& s = crt(x);
  std::lock_guard<std::recursive_mutex> lk(s.mu);
  s.atexit.push_back(x.ptr(0));
  return x.ptr(0);
}
uint64_t c_atexit(CallCtx& x) { c__onexit(x); return 0; }
void run_atexit(CallCtx& x) {
  auto& s = crt(x);
  if (s.exiting) return;
  s.exiting = true;
  for (;;) {
    uint64_t fn;
    {
      std::lock_guard<std::recursive_mutex> lk(s.mu);
      if (s.atexit.empty()) break;
      fn = s.atexit.back();
      s.atexit.pop_back();
    }
    x.p.call_guest(fn, {});
  }
}
uint64_t c_exit(CallCtx& x) { uint32_t code = x.u32(0); run_atexit(x); x.p.exit_process(code); }
uint64_t c__exit(CallCtx& x) { x.p.exit_process(x.u32(0)); }
uint64_t c__cexit(CallCtx& x) { run_atexit(x); return 0; }
uint64_t c__c_exit(CallCtx&) { return 0; }
uint64_t c__amsg_exit(CallCtx& x) {
  console_out(x, 2, strfmt("runtime error R6%03u\n", x.u32(0)));
  x.p.exit_process(255);
}
uint64_t c_abort(CallCtx& x) {
  console_out(x, 2, "\nThis application has requested the Runtime to terminate it in an unusual way.\n");
  x.p.exit_process(3);
}
uint64_t c__lock(CallCtx& x) {
  auto& s = crt(x);
  std::recursive_mutex* m;
  {
    std::lock_guard<std::recursive_mutex> lk(s.mu);
    auto& p = s.locks[x.i32(0)];
    if (!p) p = std::make_unique<std::recursive_mutex>();
    m = p.get();
  }
  m->lock();
  return 0;
}
uint64_t c__unlock(CallCtx& x) {
  auto& s = crt(x);
  std::recursive_mutex* m;
  {
    std::lock_guard<std::recursive_mutex> lk(s.mu);
    m = s.locks[x.i32(0)].get();
  }
  if (m) m->unlock();
  return 0;
}
uint64_t c__errno(CallCtx& x) { return crt(x).errno_ptr; }
uint64_t c___iob_func(CallCtx& x) { return crt(x).iob; }
uint64_t c___acrt_iob_func(CallCtx& x) { return crt(x).iob + x.u32(0) * file_size(x); }
uint64_t data_export(CallCtx& x, const char* name) {
  Module* m = x.p.module_by_name("msvcrt.dll");
  if (!m) return 0;
  auto it = m->exports.find(name);
  return it == m->exports.end() ? 0 : it->second;
}
uint64_t c___p__fmode(CallCtx& x) { return data_export(x, "_fmode"); }
uint64_t c___p__commode(CallCtx& x) { return data_export(x, "_commode"); }
uint64_t c___p___initenv(CallCtx& x) { return data_export(x, "__initenv"); }
uint64_t c___p__environ(CallCtx& x) { build_args(x); return data_export(x, "__initenv"); }
uint64_t c_signal(CallCtx&) { return 0; /* SIG_DFL */ }
uint64_t c____mb_cur_max_func(CallCtx&) { return 1; }
uint64_t c____lc_codepage_func(CallCtx&) { return 0; }
uint64_t c_localeconv(CallCtx& x) {
  auto& s = crt(x);
  if (!s.lconv) {
    uint32_t ps = x.ptr_size();
    s.lconv = x.p.alloc_static(ps * 10 + 16 + ps * 6);
    uint64_t dot = x.p.alloc_static(2), empty = x.p.alloc_static(1);
    x.m.write_bytes(dot, ".", 2);
    for (int i = 0; i < 10; ++i) x.wptr(s.lconv + i * ps, i == 0 ? dot : empty);
    for (int i = 0; i < 8; ++i) x.m.write<uint8_t>(s.lconv + 10 * ps + i, 127);
  }
  return s.lconv;
}
uint64_t c_setlocale(CallCtx& x) {
  auto& s = crt(x);
  if (!s.locale_name) { s.locale_name = x.p.alloc_static(2); x.m.write_bytes(s.locale_name, "C", 2); }
  if (!x.ptr(1)) return s.locale_name;
  std::string l = x.str(1);
  if (l == "C" || l.empty()) return s.locale_name;  // "" selects the user default, which is the C locale here
  AW_DEBUG("setlocale(%s): only the C locale is available", l.c_str());
  return 0;
}
uint64_t c_strerror(CallCtx& x) {
  auto& s = crt(x);
  if (!s.strerror_buf) s.strerror_buf = x.p.alloc_static(128);
  std::string m = strerror(x.i32(0));
  m = m.substr(0, 127);
  x.m.write_bytes(s.strerror_buf, m.c_str(), m.size() + 1);
  return s.strerror_buf;
}

// -------------------------------------------------------------- memory ---

uint64_t c_malloc(CallCtx& x) { uint64_t p = x.p.heap().alloc(x.ptr(0), false); if (!p) set_errno(x, ENOMEM); return p; }
uint64_t c_calloc(CallCtx& x) {
  unsigned __int128 n = static_cast<unsigned __int128>(x.ptr(0)) * x.ptr(1);
  if (n >> 40) { set_errno(x, ENOMEM); return 0; }
  uint64_t p = x.p.heap().alloc(static_cast<uint64_t>(n), true);
  if (!p) set_errno(x, ENOMEM);
  return p;
}
uint64_t c_realloc(CallCtx& x) {
  if (x.ptr(0) && !x.ptr(1)) { x.p.heap().free(x.ptr(0)); return 0; }
  uint64_t p = x.p.heap().realloc(x.ptr(0), x.ptr(1), false);
  if (!p) set_errno(x, ENOMEM);
  return p;
}
uint64_t c_free(CallCtx& x) {
  if (x.ptr(0) && !x.p.heap().free(x.ptr(0)))
    throw CpuException{0xC0000374 /*STATUS_HEAP_CORRUPTION*/, x.ret_addr, x.ptr(0)};
  return 0;
}
uint64_t c__msize(CallCtx& x) { int64_t s = x.p.heap().size_of(x.ptr(0)); return s < 0 ? ~0ull : s; }

// ------------------------------------------------------------- strings ---

uint64_t c_strlen(CallCtx& x) { return x.str(0).size(); }
uint64_t c_strnlen(CallCtx& x) { return x.m.read_cstr(x.ptr(0), x.ptr(1)).size(); }
uint64_t c_wcslen(CallCtx& x) { return x.wstr(0).size(); }
int sign(int v) { return v < 0 ? -1 : v > 0 ? 1 : 0; }
uint64_t c_strcmp(CallCtx& x) { return static_cast<uint32_t>(sign(strcmp(x.str(0).c_str(), x.str(1).c_str()))); }
uint64_t c_strncmp(CallCtx& x) {
  size_t n = x.ptr(2);
  return static_cast<uint32_t>(sign(strncmp(x.m.read_cstr(x.ptr(0), n).c_str(), x.m.read_cstr(x.ptr(1), n).c_str(), n)));
}
uint64_t c__stricmp(CallCtx& x) { return static_cast<uint32_t>(sign(strcasecmp(x.str(0).c_str(), x.str(1).c_str()))); }
uint64_t c__strnicmp(CallCtx& x) {
  size_t n = x.ptr(2);
  return static_cast<uint32_t>(sign(strncasecmp(x.m.read_cstr(x.ptr(0), n).c_str(), x.m.read_cstr(x.ptr(1), n).c_str(), n)));
}
uint64_t c_strcpy(CallCtx& x) { std::string s = x.str(1); x.m.write_bytes(x.ptr(0), s.c_str(), s.size() + 1); return x.ptr(0); }
uint64_t c_strncpy(CallCtx& x) {
  size_t n = x.ptr(2);
  std::string s = x.m.read_cstr(x.ptr(1), n);
  std::vector<char> buf(n, 0);
  std::memcpy(buf.data(), s.data(), std::min(n, s.size()));
  if (n) x.m.write_bytes(x.ptr(0), buf.data(), n);
  return x.ptr(0);
}
uint64_t c_strcat(CallCtx& x) {
  std::string d = x.str(0), s = x.str(1);
  x.m.write_bytes(x.ptr(0) + d.size(), s.c_str(), s.size() + 1);
  return x.ptr(0);
}
uint64_t c_strncat(CallCtx& x) {
  std::string d = x.str(0), s = x.m.read_cstr(x.ptr(1), x.ptr(2));
  x.m.write_bytes(x.ptr(0) + d.size(), s.c_str(), s.size() + 1);
  return x.ptr(0);
}
uint64_t c_strchr(CallCtx& x) {
  uint64_t p = x.ptr(0);
  char c = static_cast<char>(x.i32(1));
  for (;; ++p) {
    char ch = x.m.read<char>(p);
    if (ch == c) return p;
    if (!ch) return 0;
  }
}
uint64_t c_strrchr(CallCtx& x) {
  uint64_t p = x.ptr(0), last = 0;
  char c = static_cast<char>(x.i32(1));
  for (;; ++p) {
    char ch = x.m.read<char>(p);
    if (ch == c) last = p;
    if (!ch) return last;
  }
}
uint64_t c_strstr(CallCtx& x) {
  std::string h = x.str(0), n = x.str(1);
  auto pos = h.find(n);
  return pos == std::string::npos ? 0 : x.ptr(0) + pos;
}
uint64_t c__strdup(CallCtx& x) {
  if (!x.ptr(0)) return 0;
  std::string s = x.str(0);
  uint64_t p = x.p.heap().alloc(s.size() + 1, false);
  if (p) x.m.write_bytes(p, s.c_str(), s.size() + 1);
  return p;
}
uint64_t c_memcpy(CallCtx& x) {
  uint64_t n = x.ptr(2);
  if (n) std::memmove(x.m.host_checked(x.ptr(0), n, kAccWrite), x.m.host_checked(x.ptr(1), n, kAccRead), n);
  return x.ptr(0);
}
uint64_t c_memset(CallCtx& x) {
  uint64_t n = x.ptr(2);
  if (n) x.m.fill(x.ptr(0), static_cast<uint8_t>(x.i32(1)), n);
  return x.ptr(0);
}
uint64_t c_memcmp(CallCtx& x) {
  uint64_t n = x.ptr(2);
  if (!n) return 0;
  return static_cast<uint32_t>(sign(std::memcmp(x.m.host_checked(x.ptr(0), n, kAccRead), x.m.host_checked(x.ptr(1), n, kAccRead), n)));
}
uint64_t c_memchr(CallCtx& x) {
  uint64_t n = x.ptr(2);
  if (!n) return 0;
  const uint8_t* p = x.m.host_checked(x.ptr(0), n, kAccRead);
  const void* r = std::memchr(p, static_cast<uint8_t>(x.i32(1)), n);
  return r ? x.ptr(0) + (static_cast<const uint8_t*>(r) - p) : 0;
}
uint64_t c_toupper(CallCtx& x) { int c = x.i32(0); return static_cast<uint32_t>((c >= 'a' && c <= 'z') ? c - 32 : c); }
uint64_t c_tolower(CallCtx& x) { int c = x.i32(0); return static_cast<uint32_t>((c >= 'A' && c <= 'Z') ? c + 32 : c); }
uint64_t c_isdigit(CallCtx& x) { int c = x.i32(0); return c >= '0' && c <= '9' ? 4 : 0; }
uint64_t c_isspace(CallCtx& x) { int c = x.i32(0); return (c == ' ' || (c >= 9 && c <= 13)) ? 8 : 0; }
uint64_t c_isalpha(CallCtx& x) { int c = x.i32(0); return ((c | 32) >= 'a' && (c | 32) <= 'z') ? 0x103 : 0; }
uint64_t c_isalnum(CallCtx& x) { return c_isalpha(x) || c_isdigit(x) ? 0x107 : 0; }
uint64_t c_isupper(CallCtx& x) { int c = x.i32(0); return c >= 'A' && c <= 'Z' ? 1 : 0; }
uint64_t c_islower(CallCtx& x) { int c = x.i32(0); return c >= 'a' && c <= 'z' ? 2 : 0; }
uint64_t c_atoi(CallCtx& x) { return static_cast<uint32_t>(atoi(x.str(0).c_str())); }
uint64_t c__atoi64(CallCtx& x) { return static_cast<uint64_t>(atoll(x.str(0).c_str())); }
uint64_t strto(CallCtx& x, bool is_signed, int bits) {
  std::string s = x.str(0);
  char* end = nullptr;
  errno = 0;
  uint64_t r;
  if (is_signed) {
    long long v = strtoll(s.c_str(), &end, x.i32(2));
    if (bits == 32 && (v > INT32_MAX || v < INT32_MIN)) { v = v > 0 ? INT32_MAX : INT32_MIN; errno = ERANGE; }
    r = static_cast<uint64_t>(v);
  } else {
    unsigned long long v = strtoull(s.c_str(), &end, x.i32(2));
    bool neg = s.find('-') != std::string::npos && s.find('-') < static_cast<size_t>(end - s.c_str());
    if (bits == 32 && !neg && v > UINT32_MAX) { v = UINT32_MAX; errno = ERANGE; }
    r = v;
  }
  if (errno) set_errno(x, errno);
  if (x.ptr(1)) x.wptr(x.ptr(1), x.ptr(0) + (end - s.c_str()));
  return bits == 32 ? (r & 0xffffffffu) : r;
}
uint64_t c_strtol(CallCtx& x) { return strto(x, true, 32); }
uint64_t c_strtoul(CallCtx& x) { return strto(x, false, 32); }
uint64_t c__strtoi64(CallCtx& x) { return strto(x, true, 64); }
uint64_t c__strtoui64(CallCtx& x) { return strto(x, false, 64); }
uint64_t c_strtod(CallCtx& x) {
  std::string s = x.str(0);
  char* end = nullptr;
  double d = strtod(s.c_str(), &end);
  if (x.ptr(1)) x.wptr(x.ptr(1), x.ptr(0) + (end - s.c_str()));
  x.ret_f64(d);
  return 0;
}
uint64_t c_atof(CallCtx& x) { x.ret_f64(atof(x.str(0).c_str())); return 0; }

// --------------------------------------------------------------- stdio ---

uint64_t c_printf(CallCtx& x) {
  VarArgs a(x, 1);
  std::string s = vformat(x, x.str(0), a);
  console_out(x, 1, s);
  return s.size();
}
uint64_t c_vprintf(CallCtx& x) {
  VaList a(x.m, x.is64(), x.ptr(1));
  std::string s = vformat(x, x.str(0), a);
  console_out(x, 1, s);
  return s.size();
}
uint64_t c_fprintf(CallCtx& x) {
  VarArgs a(x, 2);
  std::string s = vformat(x, x.str(1), a);
  return static_cast<uint64_t>(stream_write(x, x.ptr(0), s.data(), s.size()));
}
uint64_t c_vfprintf(CallCtx& x) {
  VaList a(x.m, x.is64(), x.ptr(2));
  std::string s = vformat(x, x.str(1), a);
  return static_cast<uint64_t>(stream_write(x, x.ptr(0), s.data(), s.size()));
}
uint64_t c_sprintf(CallCtx& x) {
  VarArgs a(x, 2);
  std::string s = vformat(x, x.str(1), a);
  x.m.write_bytes(x.ptr(0), s.c_str(), s.size() + 1);
  return s.size();
}
uint64_t c_vsprintf(CallCtx& x) {
  VaList a(x.m, x.is64(), x.ptr(2));
  std::string s = vformat(x, x.str(1), a);
  x.m.write_bytes(x.ptr(0), s.c_str(), s.size() + 1);
  return s.size();
}
// msvcrt _snprintf: no terminator when truncated, returns -1.
uint64_t snprintf_ms(CallCtx& x, const std::string& s, uint64_t buf, uint64_t n) {
  if (s.size() < n) { x.m.write_bytes(buf, s.c_str(), s.size() + 1); return s.size(); }
  if (n) x.m.write_bytes(buf, s.data(), n);
  return 0xffffffffu;
}
uint64_t c__snprintf(CallCtx& x) { VarArgs a(x, 3); return snprintf_ms(x, vformat(x, x.str(2), a), x.ptr(0), x.ptr(1)); }
uint64_t c__vsnprintf(CallCtx& x) { VaList a(x.m, x.is64(), x.ptr(3)); return snprintf_ms(x, vformat(x, x.str(2), a), x.ptr(0), x.ptr(1)); }
uint64_t c_puts(CallCtx& x) { std::string s = x.str(0) + "\n"; console_out(x, 1, s); return 0; }
uint64_t c_putchar(CallCtx& x) { char c = static_cast<char>(x.i32(0)); console_out(x, 1, std::string(1, c)); return static_cast<uint8_t>(c); }
uint64_t c_fputc(CallCtx& x) {
  char c = static_cast<char>(x.i32(0));
  return stream_write(x, x.ptr(1), &c, 1) == 1 ? static_cast<uint8_t>(c) : 0xffffffffu;
}
uint64_t c_fputs(CallCtx& x) {
  std::string s = x.str(0);
  return stream_write(x, x.ptr(1), s.data(), s.size()) < 0 ? 0xffffffffu : 0;
}
uint64_t c_fwrite(CallCtx& x) {
  uint64_t sz = x.ptr(1), n = x.ptr(2);
  uint64_t total = sz * n;
  if (!total) return 0;
  std::vector<char> b(total);
  x.m.read_bytes(x.ptr(0), b.data(), total);
  int64_t w = stream_write(x, x.ptr(3), b.data(), total);
  return w < 0 ? 0 : static_cast<uint64_t>(w) / sz;
}
uint64_t c_fflush(CallCtx&) { return 0; }
uint64_t c_fopen(CallCtx& x) {
  std::string name = x.str(0), mode = x.str(1);
  bool r = mode.find('r') != std::string::npos, w = mode.find('w') != std::string::npos,
       a = mode.find('a') != std::string::npos, plus = mode.find('+') != std::string::npos;
  Vfs::Resolved res;
  uint32_t err = 0;
  bool writing = w || a || plus;
  if (!x.p.vfs().resolve(name, writing, w, &res, &err) || res.host.empty()) { set_errno(x, ENOENT); return 0; }
  int of = O_CLOEXEC;
  if (r && !plus) of |= O_RDONLY;
  else if (r && plus) of |= O_RDWR;
  else if (w) of |= (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_TRUNC;
  else if (a) of |= (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_APPEND;
  int fd = open(res.host.c_str(), of, 0600);
  if (fd < 0) { set_errno(x, errno); return 0; }
  auto& s = crt(x);
  uint64_t fp = x.p.heap().alloc(file_size(x), true);
  std::lock_guard<std::recursive_mutex> lk(s.mu);
  CrtFile f;
  f.fd = fd;
  s.files[fp] = f;
  return fp;
}
uint64_t c_fclose(CallCtx& x) {
  auto& s = crt(x);
  std::lock_guard<std::recursive_mutex> lk(s.mu);
  auto it = s.files.find(x.ptr(0));
  if (it == s.files.end()) return 0xffffffffu;
  if (it->second.fd >= 0) ::close(it->second.fd);
  bool std_stream = it->second.console >= 0;
  s.files.erase(it);
  if (!std_stream) x.p.heap().free(x.ptr(0));
  return 0;
}
CrtFile* file_of(CallCtx& x, uint64_t fp) {
  auto& s = crt(x);
  auto it = s.files.find(fp);
  return it == s.files.end() ? nullptr : &it->second;
}
uint64_t c_fread(CallCtx& x) {
  uint64_t sz = x.ptr(1), n = x.ptr(2);
  std::lock_guard<std::recursive_mutex> lk(crt(x).mu);
  CrtFile* f = file_of(x, x.ptr(3));
  if (!f || f->fd < 0 || !sz || !n) return 0;
  uint64_t total = sz * n;
  uint8_t* dst = x.m.host_checked(x.ptr(0), total, kAccWrite);
  uint64_t got = 0;
  if (f->unget >= 0) { dst[got++] = static_cast<uint8_t>(f->unget); f->unget = -1; }
  while (got < total) {
    ssize_t r = ::read(f->fd, dst + got, total - got);
    if (r <= 0) { if (r == 0) f->eof = true; else f->err = true; break; }
    got += static_cast<uint64_t>(r);
  }
  return got / sz;
}
uint64_t c_fgetc(CallCtx& x) {
  std::lock_guard<std::recursive_mutex> lk(crt(x).mu);
  CrtFile* f = file_of(x, x.ptr(0));
  if (!f || f->fd < 0) return 0xffffffffu;
  if (f->unget >= 0) { int c = f->unget; f->unget = -1; return static_cast<uint32_t>(c); }
  uint8_t c;
  ssize_t r = ::read(f->fd, &c, 1);
  if (r != 1) { f->eof = true; return 0xffffffffu; }
  return c;
}
uint64_t c_ungetc(CallCtx& x) {
  std::lock_guard<std::recursive_mutex> lk(crt(x).mu);
  CrtFile* f = file_of(x, x.ptr(1));
  int c = x.i32(0);
  if (!f || c < 0) return 0xffffffffu;
  f->unget = c & 0xff;
  f->eof = false;
  return static_cast<uint32_t>(c & 0xff);
}
uint64_t c_fgets(CallCtx& x) {
  int n = x.i32(1);
  if (n <= 0) return 0;
  std::string line;
  while (static_cast<int>(line.size()) < n - 1) {
    std::lock_guard<std::recursive_mutex> lk(crt(x).mu);
    CrtFile* f = file_of(x, x.ptr(2));
    if (!f || f->fd < 0) break;
    int c;
    if (f->unget >= 0) { c = f->unget; f->unget = -1; }
    else { uint8_t b; if (::read(f->fd, &b, 1) != 1) { f->eof = true; break; } c = b; }
    line.push_back(static_cast<char>(c));
    if (c == '\n') break;
  }
  if (line.empty()) return 0;
  x.m.write_bytes(x.ptr(0), line.c_str(), line.size() + 1);
  return x.ptr(0);
}
uint64_t c_feof(CallCtx& x) { CrtFile* f = file_of(x, x.ptr(0)); return f && f->eof ? 1 : 0; }
uint64_t c_ferror(CallCtx& x) { CrtFile* f = file_of(x, x.ptr(0)); return f && f->err ? 1 : 0; }
uint64_t c_fseek(CallCtx& x) {
  CrtFile* f = file_of(x, x.ptr(0));
  if (!f || f->fd < 0) return 0xffffffffu;
  int wh = x.i32(2) == 0 ? SEEK_SET : x.i32(2) == 1 ? SEEK_CUR : SEEK_END;
  int64_t off = x.i32(1);
  if (f->unget >= 0 && wh == SEEK_CUR) off -= 1;
  f->unget = -1;
  f->eof = false;
  return lseek(f->fd, off, wh) < 0 ? 0xffffffffu : 0;
}
uint64_t c_ftell(CallCtx& x) {
  CrtFile* f = file_of(x, x.ptr(0));
  if (!f || f->fd < 0) return 0xffffffffu;
  off_t p = lseek(f->fd, 0, SEEK_CUR);
  if (f->unget >= 0) --p;
  return static_cast<uint32_t>(p);
}
uint64_t c_rewind(CallCtx& x) {
  CrtFile* f = file_of(x, x.ptr(0));
  if (f && f->fd >= 0) { lseek(f->fd, 0, SEEK_SET); f->eof = f->err = false; f->unget = -1; }
  return 0;
}
uint64_t c_remove(CallCtx& x) {
  Vfs::Resolved r;
  uint32_t err = 0;
  if (!x.p.vfs().resolve(x.str(0), false, false, &r, &err) || !r.exists) { set_errno(x, ENOENT); return 0xffffffffu; }
  if (r.in_game && r.host.find("/overlay/") == std::string::npos) { set_errno(x, EACCES); return 0xffffffffu; }
  return ::unlink(r.host.c_str()) == 0 ? 0 : 0xffffffffu;
}

// ----------------------------------------------------------- misc/math ---

uint64_t c_time(CallCtx& x) {
  time_t t = ::time(nullptr);
  if (x.ptr(0)) {
    if (x.is64()) x.m.write<uint64_t>(x.ptr(0), static_cast<uint64_t>(t));
    else x.m.write<uint32_t>(x.ptr(0), static_cast<uint32_t>(t));  // msvcrt time() is 32-bit on x86
  }
  return static_cast<uint64_t>(t);
}
uint64_t c_clock(CallCtx& x) { return static_cast<uint32_t>(x.p.tick_ms() - 1000000); }
uint64_t c_srand(CallCtx& x) { crt(x).rand_state = x.u32(0); return 0; }
uint64_t c_rand(CallCtx& x) {
  auto& s = crt(x);
  s.rand_state = s.rand_state * 214013u + 2531011u;  // Microsoft CRT LCG
  return (s.rand_state >> 16) & 0x7fff;
}
uint64_t c_qsort(CallCtx& x) {
  uint64_t base = x.ptr(0), n = x.ptr(1), sz = x.ptr(2), cmp = x.ptr(3);
  if (n < 2 || !sz) return 0;
  // Insertion sort over guest memory calling the guest comparator; stable and
  // simple. (Comparator results must be honoured exactly, so no host sort.)
  std::vector<uint8_t> key(sz), tmp(sz);
  uint64_t tmpbuf = x.p.heap().alloc(sz, false);
  for (uint64_t i = 1; i < n; ++i) {
    x.m.read_bytes(base + i * sz, key.data(), sz);
    x.m.write_bytes(tmpbuf, key.data(), sz);
    uint64_t j = i;
    while (j > 0) {
      int32_t r = static_cast<int32_t>(x.p.call_guest(cmp, {base + (j - 1) * sz, tmpbuf}));
      if (r <= 0) break;
      x.m.read_bytes(base + (j - 1) * sz, tmp.data(), sz);
      x.m.write_bytes(base + j * sz, tmp.data(), sz);
      --j;
    }
    x.m.write_bytes(base + j * sz, key.data(), sz);
  }
  x.p.heap().free(tmpbuf);
  return 0;
}
uint64_t c_abs(CallCtx& x) { int32_t v = x.i32(0); return static_cast<uint32_t>(v < 0 ? -v : v); }
uint64_t c_labs(CallCtx& x) { return c_abs(x); }

#define MATH1(NAME, EXPR) uint64_t c_##NAME(CallCtx& x) { double a = x.f64(0); x.ret_f64(EXPR); return 0; }
MATH1(sqrt, std::sqrt(a)) MATH1(sin, std::sin(a)) MATH1(cos, std::cos(a)) MATH1(tan, std::tan(a))
MATH1(floor, std::floor(a)) MATH1(ceil, std::ceil(a)) MATH1(fabs, std::fabs(a)) MATH1(exp, std::exp(a))
MATH1(log, std::log(a)) MATH1(log10, std::log10(a)) MATH1(atan, std::atan(a)) MATH1(asin, std::asin(a))
MATH1(acos, std::acos(a)) MATH1(sinh, std::sinh(a)) MATH1(cosh, std::cosh(a)) MATH1(tanh, std::tanh(a))
#undef MATH1
// two double arguments: x64 uses XMM0/XMM1, x86 uses 4 stack slots
uint64_t c_pow(CallCtx& x) { x.ret_f64(std::pow(x.f64(0), x.is64() ? x.f64(1) : x.f64(2))); return 0; }
uint64_t c_atan2(CallCtx& x) { x.ret_f64(std::atan2(x.f64(0), x.is64() ? x.f64(1) : x.f64(2))); return 0; }
uint64_t c_fmod(CallCtx& x) { x.ret_f64(std::fmod(x.f64(0), x.is64() ? x.f64(1) : x.f64(2))); return 0; }
// x86 helpers: convert ST(0) with truncation into EDX:EAX and pop it.
uint64_t c__ftol(CallCtx& x) {
  X87& f = x.c.fpu;
  double v = f.st[f.top()];
  f.tag = static_cast<uint16_t>(f.tag | (3 << (2 * f.top())));
  f.set_top(f.top() + 1);
  double t = std::trunc(v);
  if (std::isnan(t) || t >= 9.2233720368547758e18 || t < -9.2233720368547758e18) return 0x8000000000000000ull;
  return static_cast<uint64_t>(static_cast<int64_t>(t));
}

uint64_t init_one(Process&, uint64_t) { return 0; }

}  // namespace

static void init_mb_cur_max(Process& p, uint64_t a) { p.mem().write<int32_t>(a, 1); }
static void init_iob(Process& p, uint64_t a) { (void)p; (void)a; }

static ShimModuleDef g_msvcrt{
    "msvcrt.dll",
    {
        AW_CDECL("__set_app_type", c___set_app_type), AW_CDECL("__setusermatherr", c___setusermatherr),
        AW_CDECL("__getmainargs", c___getmainargs), AW_CDECL("__wgetmainargs", c___wgetmainargs),
        AW_CDECL("_initterm", c__initterm), AW_CDECL("_initterm_e", c__initterm_e),
        AW_CDECL("_onexit", c__onexit), AW_CDECL("atexit", c_atexit), AW_CDECL("exit", c_exit),
        AW_CDECL("_exit", c__exit), AW_CDECL("_cexit", c__cexit), AW_CDECL("_c_exit", c__c_exit),
        AW_CDECL("_amsg_exit", c__amsg_exit), AW_CDECL("abort", c_abort),
        AW_CDECL("_lock", c__lock), AW_CDECL("_unlock", c__unlock), AW_CDECL("_errno", c__errno),
        AW_CDECL("__iob_func", c___iob_func), AW_CDECL("signal", c_signal),
        AW_CDECL("__p__fmode", c___p__fmode), AW_CDECL("__p__commode", c___p__commode),
        AW_CDECL("__p___initenv", c___p___initenv), AW_CDECL("__p__environ", c___p__environ),
        AW_CDECL("___mb_cur_max_func", c____mb_cur_max_func), AW_CDECL("___lc_codepage_func", c____lc_codepage_func),
        AW_CDECL("localeconv", c_localeconv), AW_CDECL("setlocale", c_setlocale), AW_CDECL("strerror", c_strerror),
        AW_DATA("__initenv", 8, nullptr), AW_DATA("__winitenv", 8, nullptr),
        AW_DATA("_fmode", 4, nullptr), AW_DATA("_commode", 4, nullptr),
        AW_DATA("__mb_cur_max", 4, init_mb_cur_max), AW_DATA("_iob", 48 * 20, nullptr),
        AW_CDECL("malloc", c_malloc), AW_CDECL("calloc", c_calloc), AW_CDECL("realloc", c_realloc),
        AW_CDECL("free", c_free), AW_CDECL("_msize", c__msize),
        AW_CDECL("strlen", c_strlen), AW_CDECL("strnlen", c_strnlen), AW_CDECL("wcslen", c_wcslen),
        AW_CDECL("strcmp", c_strcmp), AW_CDECL("strncmp", c_strncmp), AW_CDECL("_stricmp", c__stricmp),
        AW_CDECL("_strcmpi", c__stricmp), AW_CDECL("stricmp", c__stricmp), AW_CDECL("_strnicmp", c__strnicmp),
        AW_CDECL("strcpy", c_strcpy), AW_CDECL("strncpy", c_strncpy), AW_CDECL("strcat", c_strcat),
        AW_CDECL("strncat", c_strncat), AW_CDECL("strchr", c_strchr), AW_CDECL("strrchr", c_strrchr),
        AW_CDECL("strstr", c_strstr), AW_CDECL("_strdup", c__strdup), AW_CDECL("strdup", c__strdup),
        AW_CDECL("memcpy", c_memcpy), AW_CDECL("memmove", c_memcpy), AW_CDECL("memset", c_memset),
        AW_CDECL("memcmp", c_memcmp), AW_CDECL("memchr", c_memchr),
        AW_CDECL("toupper", c_toupper), AW_CDECL("tolower", c_tolower), AW_CDECL("isdigit", c_isdigit),
        AW_CDECL("isspace", c_isspace), AW_CDECL("isalpha", c_isalpha), AW_CDECL("isalnum", c_isalnum),
        AW_CDECL("isupper", c_isupper), AW_CDECL("islower", c_islower),
        AW_CDECL("atoi", c_atoi), AW_CDECL("atol", c_atoi), AW_CDECL("_atoi64", c__atoi64),
        AW_CDECL("strtol", c_strtol), AW_CDECL("strtoul", c_strtoul), AW_CDECL("_strtoi64", c__strtoi64),
        AW_CDECL("_strtoui64", c__strtoui64), AW_CDECL("strtod", c_strtod), AW_CDECL("atof", c_atof),
        AW_CDECL("printf", c_printf), AW_CDECL("vprintf", c_vprintf), AW_CDECL("fprintf", c_fprintf),
        AW_CDECL("vfprintf", c_vfprintf), AW_CDECL("sprintf", c_sprintf), AW_CDECL("vsprintf", c_vsprintf),
        AW_CDECL("_snprintf", c__snprintf), AW_CDECL("_vsnprintf", c__vsnprintf),
        AW_CDECL("puts", c_puts), AW_CDECL("putchar", c_putchar), AW_CDECL("fputc", c_fputc),
        AW_CDECL("putc", c_fputc), AW_CDECL("fputs", c_fputs), AW_CDECL("fwrite", c_fwrite),
        AW_CDECL("fflush", c_fflush), AW_CDECL("fopen", c_fopen), AW_CDECL("fclose", c_fclose),
        AW_CDECL("fread", c_fread), AW_CDECL("fgetc", c_fgetc), AW_CDECL("getc", c_fgetc),
        AW_CDECL("ungetc", c_ungetc), AW_CDECL("fgets", c_fgets), AW_CDECL("feof", c_feof),
        AW_CDECL("ferror", c_ferror), AW_CDECL("fseek", c_fseek), AW_CDECL("ftell", c_ftell),
        AW_CDECL("rewind", c_rewind), AW_CDECL("remove", c_remove),
        AW_CDECL("time", c_time), AW_CDECL("clock", c_clock), AW_CDECL("srand", c_srand), AW_CDECL("rand", c_rand),
        AW_CDECL("qsort", c_qsort), AW_CDECL("abs", c_abs), AW_CDECL("labs", c_labs),
        AW_CDECL("sqrt", c_sqrt), AW_CDECL("sin", c_sin), AW_CDECL("cos", c_cos), AW_CDECL("tan", c_tan),
        AW_CDECL("floor", c_floor), AW_CDECL("ceil", c_ceil), AW_CDECL("fabs", c_fabs), AW_CDECL("exp", c_exp),
        AW_CDECL("log", c_log), AW_CDECL("log10", c_log10), AW_CDECL("atan", c_atan), AW_CDECL("asin", c_asin),
        AW_CDECL("acos", c_acos), AW_CDECL("sinh", c_sinh), AW_CDECL("cosh", c_cosh), AW_CDECL("tanh", c_tanh),
        AW_CDECL("pow", c_pow), AW_CDECL("atan2", c_atan2), AW_CDECL("fmod", c_fmod),
        AW_CDECL("_ftol", c__ftol), AW_CDECL("_ftol2", c__ftol), AW_CDECL("_ftol2_sse", c__ftol),
    }};

void register_msvcrt(std::vector<ShimModuleDef*>& v) {
  (void)init_iob;
  v.push_back(&g_msvcrt);
}

}  // namespace aw
