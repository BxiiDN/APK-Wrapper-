// kernel32.dll (and the parts of ntdll that programs call directly).
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <chrono>
#include <condition_variable>
#include <map>
#include <memory>
#include <mutex>
#include <thread>

#include "../common/log.h"
#include "util.h"

namespace aw {

// ---------------------------------------------------------------- helpers ---

char16_t cp1252_to_u16(uint8_t b) {
  static const char16_t hi[32] = {0x20AC, 0x81, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
                                  0x2039, 0x0152, 0x8D, 0x017D, 0x8F, 0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
                                  0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x9D, 0x017E, 0x0178};
  if (b >= 0x80 && b < 0xA0) return hi[b - 0x80];
  return b;
}
int u16_to_cp1252(char16_t c) {
  if (c < 0x80 || (c >= 0xA0 && c < 0x100)) return c;
  for (int b = 0x80; b < 0xA0; ++b) if (cp1252_to_u16(static_cast<uint8_t>(b)) == c) return b;
  return -1;
}
std::u16string ansi_to_u16(const std::string& s, uint32_t cp) {
  if (cp == 65001) return utf8_to_utf16(s);
  std::u16string o;
  for (unsigned char ch : s) o.push_back(cp1252_to_u16(ch));
  return o;
}
std::string u16_to_ansi(const std::u16string& s, uint32_t cp, bool* lossy) {
  if (cp == 65001) return utf16_to_utf8(s);
  std::string o;
  for (char16_t c : s) {
    int b = u16_to_cp1252(c);
    if (b < 0) { if (lossy) *lossy = true; b = '?'; }
    o.push_back(static_cast<char>(b));
  }
  return o;
}
uint64_t unix_ns_to_filetime(int64_t ns) { return static_cast<uint64_t>(ns / 100) + 116444736000000000ull; }

uint8_t win_prot_to_guest(uint32_t p) {
  uint8_t g = 0;
  switch (p & 0xff) {
    case 0x01: g = 0; break;
    case 0x02: g = kProtR; break;
    case 0x04: case 0x08: g = kProtR | kProtW; break;
    case 0x10: g = kProtX; break;
    case 0x20: g = kProtR | kProtX; break;
    case 0x40: case 0x80: g = kProtR | kProtW | kProtX; break;
    default: g = kProtR | kProtW; break;
  }
  if (p & 0x100) g |= kPageGuard;
  return g;
}
uint32_t guest_prot_to_win(uint8_t g) {
  uint32_t r;
  bool R = g & kProtR, W = g & kProtW, X = g & kProtX;
  if (X) r = W ? 0x40 : (R ? 0x20 : 0x10);
  else r = W ? 0x04 : (R ? 0x02 : 0x01);
  if (g & kPageGuard) r |= 0x100;
  return r;
}

namespace {

uint32_t errno_to_win(int e) {
  switch (e) {
    case ENOENT: return ERROR_FILE_NOT_FOUND;
    case ENOTDIR: return ERROR_PATH_NOT_FOUND;
    case EEXIST: return ERROR_FILE_EXISTS;
    case EACCES: case EPERM: case EROFS: return ERROR_ACCESS_DENIED;
    case ENOSPC: return 112;  // ERROR_DISK_FULL
    case EISDIR: return ERROR_ACCESS_DENIED;
    case EBADF: return ERROR_INVALID_HANDLE;
    default: return ERROR_INVALID_FUNCTION;
  }
}

int64_t now_ns_realtime() {
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  return int64_t(ts.tv_sec) * 1000000000 + ts.tv_nsec;
}

// Per-process state that does not belong in Process itself.
struct K32State {
  std::mutex mu;
  std::map<std::string, std::string> env;  // upper-case key -> "Key=Value"
  bool env_init = false;
  uint64_t unhandled_filter = 0;
  std::map<uint64_t, std::unique_ptr<std::recursive_mutex>> crit;
  std::map<uint64_t, std::unique_ptr<GuestHeap>> heaps;
  uint32_t error_mode = 0;
};
K32State& st(CallCtx& x) { return x.p.ext<K32State>("kernel32"); }

void init_env(CallCtx& x, K32State& s) {
  if (s.env_init) return;
  s.env_init = true;
  auto set = [&](const std::string& k, const std::string& v) { s.env[ascii_lower(k)] = k + "=" + v; };
  const auto& v = x.p.vfs();
  set("ALLUSERSPROFILE", "C:\\ProgramData");
  set("APPDATA", v.profile_dir_guest() + "\\AppData\\Roaming");
  set("COMPUTERNAME", "ANDROID");
  set("HOMEDRIVE", "C:");
  set("HOMEPATH", "\\Users\\Player");
  set("LOCALAPPDATA", v.profile_dir_guest() + "\\AppData\\Local");
  set("NUMBER_OF_PROCESSORS", std::to_string(std::max(1u, std::thread::hardware_concurrency())));
  set("OS", "Windows_NT");
  set("PATH", "C:\\Windows\\system32;C:\\Windows");
  set("PROCESSOR_ARCHITECTURE", x.is64() ? "AMD64" : "x86");
  set("ProgramFiles", "C:\\Program Files");
  set("SystemDrive", "C:");
  set("SystemRoot", "C:\\Windows");
  set("TEMP", v.temp_dir_guest());
  set("TMP", v.temp_dir_guest());
  set("USERNAME", "Player");
  set("USERPROFILE", v.profile_dir_guest());
  set("windir", "C:\\Windows");
}

std::u16string guest_path_w(CallCtx& x, int i, bool wide) {
  return wide ? x.wstr(i) : ansi_to_u16(x.str(i), 0);
}

struct FindObject : KObject {
  FindObject() : KObject(Type::FindFile) {}
  std::string dir_guest;
  std::vector<std::string> names;
  size_t pos = 0;
};

struct EventObject : KObject {
  EventObject() : KObject(Type::Event) {}
  std::mutex mu;
  std::condition_variable cv;
  bool manual = false, signaled = false;
};

struct MutexObject : KObject {
  MutexObject() : KObject(Type::Mutex) {}
  std::mutex mu;
  std::condition_variable cv;
  uint32_t owner = 0, count = 0;
};

bool wildcard_match(const char* p, const char* s) {
  for (;;) {
    if (!*p) return !*s;
    if (*p == '*') {
      while (*p == '*') ++p;
      if (!*p) return true;
      for (; *s; ++s) if (wildcard_match(p, s)) return true;
      return wildcard_match(p, s);
    }
    if (!*s) return false;
    if (*p != '?' && tolower(static_cast<unsigned char>(*p)) != tolower(static_cast<unsigned char>(*s))) {
      // "*.*" also matches names without a dot
      return false;
    }
    ++p; ++s;
  }
}

void fill_find_data(CallCtx& x, uint64_t out, const std::string& host, const std::string& name, bool wide) {
  struct stat sb {};
  bool ok = stat(host.c_str(), &sb) == 0;
  uint32_t attr = ok && S_ISDIR(sb.st_mode) ? 0x10 : 0x20;
  uint64_t ft = ok ? unix_ns_to_filetime(int64_t(sb.st_mtim.tv_sec) * 1000000000 + sb.st_mtim.tv_nsec) : 0;
  uint64_t size = ok && !S_ISDIR(sb.st_mode) ? static_cast<uint64_t>(sb.st_size) : 0;
  uint32_t total = wide ? 592 : 320;
  x.m.fill(out, 0, total);
  x.m.write<uint32_t>(out, attr);
  for (int k = 0; k < 3; ++k) x.m.write<uint64_t>(out + 4 + 8 * k, ft);
  x.m.write<uint32_t>(out + 28, static_cast<uint32_t>(size >> 32));
  x.m.write<uint32_t>(out + 32, static_cast<uint32_t>(size));
  if (wide) {
    std::u16string w = utf8_to_utf16(name).substr(0, 259);
    x.m.write_bytes(out + 44, w.c_str(), (w.size() + 1) * 2);
  } else {
    std::string a = u16_to_ansi(utf8_to_utf16(name), 0, nullptr).substr(0, 259);
    x.m.write_bytes(out + 44, a.c_str(), a.size() + 1);
  }
}

// ------------------------------------------------------- process / module ---

uint64_t GetCommandLineA(CallCtx& x) { return x.p.command_line_a(); }
uint64_t GetCommandLineW(CallCtx& x) { return x.p.command_line_w(); }
uint64_t GetCurrentProcess(CallCtx& x) { return invalid_handle(x); }
uint64_t GetCurrentThread(CallCtx& x) { return x.c.is64 ? ~1ull : 0xfffffffeull; }
uint64_t GetCurrentProcessId(CallCtx&) { return 0x100; }
uint64_t GetCurrentThreadId(CallCtx& x) { return x.c.thread_id; }
uint64_t ExitProcess(CallCtx& x) { x.p.exit_process(x.u32(0)); }
uint64_t TerminateProcess(CallCtx& x) {
  uint64_t h = x.ptr(0);
  if (h == invalid_handle(x)) x.p.exit_process(x.u32(1));
  return set_error(x, ERROR_ACCESS_DENIED);
}
uint64_t GetLastError(CallCtx& x) { return x.p.last_error(); }
uint64_t SetLastError(CallCtx& x) { x.p.last_error() = x.u32(0); return 0; }
uint64_t SetErrorMode(CallCtx& x) { auto& s = st(x); uint32_t o = s.error_mode; s.error_mode = x.u32(0); return o; }
uint64_t GetErrorMode(CallCtx& x) { return st(x).error_mode; }
uint64_t IsDebuggerPresent(CallCtx&) { return 0; }
uint64_t SetUnhandledExceptionFilter(CallCtx& x) {
  auto& s = st(x);
  uint64_t old = s.unhandled_filter;
  s.unhandled_filter = x.ptr(0);
  return old;
}
uint64_t UnhandledExceptionFilter(CallCtx&) { return 0; /* EXCEPTION_CONTINUE_SEARCH */ }
uint64_t RaiseException(CallCtx& x) {
  // Structured exception dispatch is not implemented yet; stop with the code.
  throw CpuException{x.u32(0), x.ret_addr};
}

Module* module_from_handle(CallCtx& x, uint64_t h) {
  if (!h) return x.p.main_module();
  for (Module* m : x.p.modules()) if (m->base == h) return m;
  return nullptr;
}

uint64_t get_module_handle(CallCtx& x, const std::string& name) {
  if (name.empty()) return x.p.main_module()->base;
  Module* m = x.p.module_by_name(name);
  if (!m) {
    // api-set and shim names that have not been touched yet still resolve
    if (find_shim_module(ascii_lower(name.find('.') == std::string::npos ? name + ".dll" : name))) {
      m = x.p.load_library(name);
    }
  }
  if (!m || !m->base) return set_error(x, ERROR_MOD_NOT_FOUND);
  return m->base;
}
uint64_t GetModuleHandleA(CallCtx& x) { return get_module_handle(x, x.ptr(0) ? x.str(0) : ""); }
uint64_t GetModuleHandleW(CallCtx& x) { return get_module_handle(x, x.ptr(0) ? utf16_to_utf8(x.wstr(0)) : ""); }
uint64_t GetModuleHandleExW(CallCtx& x) {
  uint32_t flags = x.u32(0);
  uint64_t out = x.ptr(2);
  uint64_t h = 0;
  if (flags & 4) {  // FROM_ADDRESS
    Module* m = x.p.module_at(x.ptr(1));
    h = m ? m->base : 0;
  } else {
    h = get_module_handle(x, x.ptr(1) ? utf16_to_utf8(x.wstr(1)) : "");
  }
  if (out) x.wptr(out, h);
  return h ? 1 : set_error(x, ERROR_MOD_NOT_FOUND);
}
std::string module_guest_path(CallCtx& x, Module* m) {
  if (m->is_exe) return x.p.vfs().exe_guest_path();
  if (m->is_shim) return "C:\\Windows\\System32\\" + m->name;
  std::string exe = x.p.vfs().exe_guest_path();
  return exe.substr(0, exe.rfind('\\') + 1) + m->name;
}
uint64_t GetModuleFileNameA(CallCtx& x) {
  Module* m = module_from_handle(x, x.ptr(0));
  if (!m) return set_error(x, ERROR_MOD_NOT_FOUND);
  std::string p = u16_to_ansi(utf8_to_utf16(module_guest_path(x, m)), 0, nullptr);
  uint32_t cap = x.u32(2);
  uint64_t buf = x.ptr(1);
  if (!cap) return set_error(x, ERROR_INSUFFICIENT_BUFFER);
  if (cap <= p.size()) {
    x.m.write_bytes(buf, p.c_str(), cap - 1);
    x.m.write<uint8_t>(buf + cap - 1, 0);
    return set_error(x, ERROR_INSUFFICIENT_BUFFER, cap);
  }
  x.m.write_bytes(buf, p.c_str(), p.size() + 1);
  return p.size();
}
uint64_t GetModuleFileNameW(CallCtx& x) {
  Module* m = module_from_handle(x, x.ptr(0));
  if (!m) return set_error(x, ERROR_MOD_NOT_FOUND);
  std::u16string p = utf8_to_utf16(module_guest_path(x, m));
  uint32_t cap = x.u32(2);
  uint64_t buf = x.ptr(1);
  if (!cap) return set_error(x, ERROR_INSUFFICIENT_BUFFER);
  if (cap <= p.size()) {
    x.m.write_bytes(buf, p.c_str(), (cap - 1) * 2);
    x.m.write<uint16_t>(buf + (cap - 1) * 2, 0);
    return set_error(x, ERROR_INSUFFICIENT_BUFFER, cap);
  }
  x.m.write_bytes(buf, p.c_str(), (p.size() + 1) * 2);
  return p.size();
}
uint64_t GetProcAddress(CallCtx& x) {
  Module* m = module_from_handle(x, x.ptr(0));
  if (!m || !x.ptr(0)) return set_error(x, ERROR_MOD_NOT_FOUND);
  uint64_t n = x.ptr(1);
  if (n < 0x10000) return x.p.get_proc_address(m, "", static_cast<uint16_t>(n));
  return x.p.get_proc_address(m, x.m.read_cstr(n, 512), 0);
}
uint64_t LoadLibraryA(CallCtx& x) { Module* m = x.p.load_library(x.str(0)); return m ? m->base : 0; }
uint64_t LoadLibraryW(CallCtx& x) { Module* m = x.p.load_library(utf16_to_utf8(x.wstr(0))); return m ? m->base : 0; }
uint64_t LoadLibraryExA(CallCtx& x) { return LoadLibraryA(x); }
uint64_t LoadLibraryExW(CallCtx& x) { return LoadLibraryW(x); }
uint64_t FreeLibrary(CallCtx& x) { return module_from_handle(x, x.ptr(0)) ? 1 : set_error(x, ERROR_INVALID_HANDLE); }
uint64_t DisableThreadLibraryCalls(CallCtx&) { return 1; }

uint64_t GetVersion(CallCtx&) { return (9200u << 16) | (2u << 8) | 6u; }
uint64_t get_version_ex(CallCtx& x, bool wide) {
  uint64_t p = x.ptr(0);
  uint32_t size = x.m.read<uint32_t>(p);
  uint32_t base = wide ? 276 : 148, ex = wide ? 284 : 156;
  if (size != base && size != ex) return set_error(x, ERROR_INSUFFICIENT_BUFFER);
  x.m.fill(p + 4, 0, size - 4);
  // Windows reports 6.2 to applications without a compatibility manifest.
  x.m.write<uint32_t>(p + 4, 6);
  x.m.write<uint32_t>(p + 8, 2);
  x.m.write<uint32_t>(p + 12, 9200);
  x.m.write<uint32_t>(p + 16, 2);
  if (size == ex) x.m.write<uint8_t>(p + base + 6, 1);  // wProductType = VER_NT_WORKSTATION
  return 1;
}
uint64_t GetVersionExA(CallCtx& x) { return get_version_ex(x, false); }
uint64_t GetVersionExW(CallCtx& x) { return get_version_ex(x, true); }
uint64_t IsProcessorFeaturePresent(CallCtx& x) {
  switch (x.u32(0)) {
    case 2: case 6: case 8: case 10: case 12: case 23: return 1;
    case 14: return x.is64() ? 1 : 0;
    default: return 0;
  }
}
uint64_t GetSystemInfo(CallCtx& x) {
  uint64_t p = x.ptr(0);
  bool w = x.is64();
  x.m.fill(p, 0, w ? 48 : 36);
  x.m.write<uint16_t>(p, w ? 9 : 0);
  x.m.write<uint32_t>(p + 4, 0x1000);
  uint32_t ncpu = std::max(1u, std::thread::hardware_concurrency());
  if (w) {
    x.m.write<uint64_t>(p + 8, 0x10000);
    x.m.write<uint64_t>(p + 16, x.p.mem().user_max() - 0x10001);
    x.m.write<uint64_t>(p + 24, (1ull << ncpu) - 1);
    x.m.write<uint32_t>(p + 32, ncpu);
    x.m.write<uint32_t>(p + 36, 8664);
    x.m.write<uint32_t>(p + 40, 0x10000);
    x.m.write<uint16_t>(p + 44, 6);
    x.m.write<uint16_t>(p + 46, 0x3a09);
  } else {
    x.m.write<uint32_t>(p + 8, 0x10000);
    x.m.write<uint32_t>(p + 12, 0x7FFEFFFF);
    x.m.write<uint32_t>(p + 16, (1u << std::min(ncpu, 31u)) - 1);
    x.m.write<uint32_t>(p + 20, ncpu);
    x.m.write<uint32_t>(p + 24, 586);
    x.m.write<uint32_t>(p + 28, 0x10000);
    x.m.write<uint16_t>(p + 32, 6);
    x.m.write<uint16_t>(p + 34, 0x3a09);
  }
  return 0;
}
uint64_t GetStartupInfoA(CallCtx& x) {
  uint32_t cb = x.is64() ? 104 : 68;
  x.m.fill(x.ptr(0), 0, cb);
  x.m.write<uint32_t>(x.ptr(0), cb);
  return 0;
}
uint64_t OutputDebugStringA(CallCtx& x) { AW_INFO("[guest] %s", x.str(0).c_str()); return 0; }
uint64_t OutputDebugStringW(CallCtx& x) { AW_INFO("[guest] %s", utf16_to_utf8(x.wstr(0)).c_str()); return 0; }
uint64_t EncodePointer(CallCtx& x) { return x.ptr(0); }
uint64_t DecodePointer(CallCtx& x) { return x.ptr(0); }

// ----------------------------------------------------------------- memory ---

uint64_t VirtualAlloc(CallCtx& x) {
  uint64_t addr = x.ptr(0), size = x.ptr(1);
  uint32_t type = x.u32(2), prot = x.u32(3);
  GuestMemory& m = x.m;
  uint8_t gp = win_prot_to_guest(prot);
  if (!size) return set_error(x, ERROR_INVALID_PARAMETER);
  if (type & 0x80000) return addr;  // MEM_RESET: contents may be discarded; keeping them is valid
  bool reserve = type & 0x2000, commit = type & 0x1000;
  if (!reserve && !commit) return set_error(x, ERROR_INVALID_PARAMETER);
  if (commit && !reserve) {
    uint8_t f = addr ? m.page_flags(addr) : 0;
    if (!addr || !(f & kPageReserved)) reserve = true;  // Windows reserves+commits in this case
    else {
      uint64_t s = addr & ~(kGuestPage - 1);
      uint64_t e = (addr + size + kGuestPage - 1) & ~(kGuestPage - 1);
      if (!m.commit(s, e - s, gp)) return set_error(x, ERROR_INVALID_ADDRESS);
      return s;
    }
  }
  uint64_t base = m.reserve(addr ? (addr & ~(kAllocGranularity - 1)) : 0, size + (addr & (kAllocGranularity - 1)), gp,
                            "VirtualAlloc", kAllocGranularity, (type & 0x100000) != 0);
  if (!base) return set_error(x, addr ? ERROR_INVALID_ADDRESS : ERROR_NOT_ENOUGH_MEMORY);
  if (commit) {
    uint64_t s = addr ? (addr & ~(kGuestPage - 1)) : base;
    uint64_t e = ((addr ? addr : base) + size + kGuestPage - 1) & ~(kGuestPage - 1);
    m.commit(s, e - s, gp);
  }
  return addr ? (addr & ~(kGuestPage - 1)) : base;
}
uint64_t VirtualFree(CallCtx& x) {
  uint64_t addr = x.ptr(0), size = x.ptr(1);
  uint32_t type = x.u32(2);
  if (type & 0x8000) {
    if (size) return set_error(x, ERROR_INVALID_PARAMETER);
    return x.m.release(addr) ? 1 : set_error(x, ERROR_INVALID_ADDRESS);
  }
  if (type & 0x4000) {
    if (!size) {
      const MemRegion* r = x.m.region_of(addr);
      if (!r) return set_error(x, ERROR_INVALID_ADDRESS);
      size = r->alloc_base + r->size - addr;
    }
    return x.m.decommit(addr, size) ? 1 : set_error(x, ERROR_INVALID_ADDRESS);
  }
  return set_error(x, ERROR_INVALID_PARAMETER);
}
uint64_t VirtualProtect(CallCtx& x) {
  uint8_t old = 0;
  if (!x.m.protect(x.ptr(0), x.ptr(1), win_prot_to_guest(x.u32(2)), &old)) return set_error(x, ERROR_INVALID_ADDRESS);
  if (x.ptr(3)) x.m.write<uint32_t>(x.ptr(3), guest_prot_to_win(old));
  return 1;
}
uint64_t VirtualQuery(CallCtx& x) {
  uint64_t addr = x.ptr(0), out = x.ptr(1), len = x.ptr(2);
  bool w = x.is64();
  uint64_t need = w ? 48 : 28;
  if (len < need) return set_error(x, 24 /*ERROR_BAD_LENGTH*/);
  GuestMemory& m = x.m;
  if (addr >= m.user_max()) return set_error(x, ERROR_INVALID_PARAMETER);
  uint64_t page = addr & ~(kGuestPage - 1);
  MemRegion reg;
  uint8_t f = 0;
  m.query(page, &reg, &f);
  uint64_t size = 0, p = page;
  auto same = [&](uint8_t g) {
    return (g & (kPageReserved | kPageCommitted | kProtR | kProtW | kProtX | kPageGuard)) ==
           (f & (kPageReserved | kPageCommitted | kProtR | kProtW | kProtX | kPageGuard));
  };
  uint64_t limit = reg.size ? reg.alloc_base + reg.size : m.user_max();
  while (p < limit && same(m.page_flags(p)) && size < (1ull << 40)) {
    if (!reg.size && (m.page_flags(p) & kPageReserved)) break;
    size += kGuestPage;
    p += kGuestPage;
    if (!reg.size && size >= (256ull << 20)) break;
  }
  uint32_t state = !(f & kPageReserved) ? 0x10000 : (f & kPageCommitted) ? 0x1000 : 0x2000;
  uint32_t prot = (f & kPageCommitted) ? guest_prot_to_win(f) : 0;
  bool image = false;
  if (reg.size) for (Module* mod : x.p.modules()) if (mod->base == reg.alloc_base && !mod->is_shim) image = true;
  uint32_t type = !(f & kPageReserved) ? 0 : image ? 0x1000000 : 0x20000;
  m.fill(out, 0, need);
  if (w) {
    m.write<uint64_t>(out, page);
    m.write<uint64_t>(out + 8, reg.size ? reg.alloc_base : 0);
    m.write<uint32_t>(out + 16, reg.size ? guest_prot_to_win(reg.alloc_prot) : 0);
    m.write<uint64_t>(out + 24, size);
    m.write<uint32_t>(out + 32, state);
    m.write<uint32_t>(out + 36, prot);
    m.write<uint32_t>(out + 40, type);
  } else {
    m.write<uint32_t>(out, static_cast<uint32_t>(page));
    m.write<uint32_t>(out + 4, static_cast<uint32_t>(reg.size ? reg.alloc_base : 0));
    m.write<uint32_t>(out + 8, reg.size ? guest_prot_to_win(reg.alloc_prot) : 0);
    m.write<uint32_t>(out + 12, static_cast<uint32_t>(size));
    m.write<uint32_t>(out + 16, state);
    m.write<uint32_t>(out + 20, prot);
    m.write<uint32_t>(out + 24, type);
  }
  return need;
}

GuestHeap* heap_of(CallCtx& x, uint64_t h) {
  uint64_t ph = x.is64() ? x.m.read<uint64_t>(x.p.peb() + 0x30) : x.m.read<uint32_t>(x.p.peb() + 0x18);
  if (h == ph) return &x.p.heap();
  auto& s = st(x);
  std::lock_guard<std::mutex> lk(s.mu);
  auto it = s.heaps.find(h);
  return it == s.heaps.end() ? nullptr : it->second.get();
}
uint64_t GetProcessHeap(CallCtx& x) {
  return x.is64() ? x.m.read<uint64_t>(x.p.peb() + 0x30) : x.m.read<uint32_t>(x.p.peb() + 0x18);
}
uint64_t HeapCreate(CallCtx& x) {
  auto& s = st(x);
  uint64_t h = x.p.alloc_static(16);
  std::lock_guard<std::mutex> lk(s.mu);
  s.heaps[h] = std::make_unique<GuestHeap>(x.m);
  return h;
}
uint64_t HeapDestroy(CallCtx& x) {
  auto& s = st(x);
  std::lock_guard<std::mutex> lk(s.mu);
  return s.heaps.erase(x.ptr(0)) ? 1 : set_error(x, ERROR_INVALID_HANDLE);
}
uint64_t HeapAlloc(CallCtx& x) {
  GuestHeap* h = heap_of(x, x.ptr(0));
  if (!h) return set_error(x, ERROR_INVALID_HANDLE);
  uint64_t p = h->alloc(x.ptr(2), x.u32(1) & 8);
  return p ? p : set_error(x, ERROR_NOT_ENOUGH_MEMORY);
}
uint64_t HeapFree(CallCtx& x) {
  if (!x.ptr(2)) return 1;
  GuestHeap* h = heap_of(x, x.ptr(0));
  if (!h) return set_error(x, ERROR_INVALID_HANDLE);
  return h->free(x.ptr(2)) ? 1 : set_error(x, ERROR_INVALID_PARAMETER);
}
uint64_t HeapReAlloc(CallCtx& x) {
  GuestHeap* h = heap_of(x, x.ptr(0));
  if (!h) return set_error(x, ERROR_INVALID_HANDLE);
  uint32_t flags = x.u32(1);
  uint64_t p = x.ptr(2), n = x.ptr(3);
  if (flags & 0x10) {  // HEAP_REALLOC_IN_PLACE_ONLY
    int64_t old = h->size_of(p);
    if (old >= 0 && static_cast<uint64_t>(old) >= n) return p;
    return set_error(x, ERROR_NOT_ENOUGH_MEMORY);
  }
  uint64_t q = h->realloc(p, n, flags & 8);
  return q ? q : set_error(x, ERROR_NOT_ENOUGH_MEMORY);
}
uint64_t HeapSize(CallCtx& x) {
  GuestHeap* h = heap_of(x, x.ptr(0));
  int64_t s = h ? h->size_of(x.ptr(2)) : -1;
  return s < 0 ? (x.is64() ? ~0ull : 0xffffffffull) : static_cast<uint64_t>(s);
}
uint64_t HeapValidate(CallCtx& x) {
  GuestHeap* h = heap_of(x, x.ptr(0));
  if (!h) return 0;
  return !x.ptr(2) || h->size_of(x.ptr(2)) >= 0;
}
uint64_t HeapSetInformation(CallCtx&) { return 1; }
uint64_t GlobalAlloc(CallCtx& x) {
  uint64_t p = x.p.heap().alloc(x.ptr(1), x.u32(0) & 0x40);
  return p ? p : set_error(x, ERROR_NOT_ENOUGH_MEMORY);
}
uint64_t GlobalFree(CallCtx& x) {
  if (!x.ptr(0)) return 0;
  return x.p.heap().free(x.ptr(0)) ? 0 : set_error(x, ERROR_INVALID_HANDLE, x.ptr(0));
}
uint64_t GlobalReAlloc(CallCtx& x) {
  uint64_t q = x.p.heap().realloc(x.ptr(0), x.ptr(1), x.u32(2) & 0x40);
  return q ? q : set_error(x, ERROR_NOT_ENOUGH_MEMORY);
}
uint64_t GlobalSize(CallCtx& x) { int64_t s = x.p.heap().size_of(x.ptr(0)); return s < 0 ? 0 : s; }
uint64_t GlobalLock(CallCtx& x) { return x.ptr(0); }
uint64_t GlobalUnlock(CallCtx&) { return 1; }
uint64_t GlobalMemoryStatusEx(CallCtx& x) {
  uint64_t p = x.ptr(0);
  long pages = sysconf(_SC_PHYS_PAGES), avp = sysconf(_SC_AVPHYS_PAGES), ps = sysconf(_SC_PAGESIZE);
  uint64_t total = uint64_t(pages) * ps, avail = uint64_t(avp) * ps;
  x.m.write<uint32_t>(p + 4, total ? static_cast<uint32_t>(100 - avail * 100 / total) : 0);
  x.m.write<uint64_t>(p + 8, total);
  x.m.write<uint64_t>(p + 16, avail);
  x.m.write<uint64_t>(p + 24, total);
  x.m.write<uint64_t>(p + 32, avail);
  uint64_t va = x.p.mem().user_max();
  x.m.write<uint64_t>(p + 40, va);
  x.m.write<uint64_t>(p + 48, va - x.m.committed_bytes());
  x.m.write<uint64_t>(p + 56, 0);
  return 1;
}

// ------------------------------------------------------------------ sync ---

std::recursive_mutex& crit_mutex(CallCtx& x, uint64_t cs) {
  auto& s = st(x);
  std::lock_guard<std::mutex> lk(s.mu);
  auto& p = s.crit[cs];
  if (!p) p = std::make_unique<std::recursive_mutex>();
  return *p;
}
void crit_fields(CallCtx& x, uint64_t cs, int32_t lock_count, int32_t recursion, uint64_t owner) {
  if (x.is64()) {
    x.m.write<uint32_t>(cs + 8, static_cast<uint32_t>(lock_count));
    x.m.write<uint32_t>(cs + 12, static_cast<uint32_t>(recursion));
    x.m.write<uint64_t>(cs + 16, owner);
  } else {
    x.m.write<uint32_t>(cs + 4, static_cast<uint32_t>(lock_count));
    x.m.write<uint32_t>(cs + 8, static_cast<uint32_t>(recursion));
    x.m.write<uint32_t>(cs + 12, static_cast<uint32_t>(owner));
  }
}
int32_t crit_recursion(CallCtx& x, uint64_t cs) { return static_cast<int32_t>(x.m.read<uint32_t>(cs + (x.is64() ? 12 : 8))); }
uint64_t InitializeCriticalSection(CallCtx& x) {
  uint64_t cs = x.ptr(0);
  x.m.fill(cs, 0, x.is64() ? 40 : 24);
  crit_fields(x, cs, -1, 0, 0);
  crit_mutex(x, cs);
  return 1;
}
uint64_t EnterCriticalSection(CallCtx& x) {
  uint64_t cs = x.ptr(0);
  crit_mutex(x, cs).lock();
  crit_fields(x, cs, 0, crit_recursion(x, cs) + 1, x.c.thread_id);
  return 0;
}
uint64_t TryEnterCriticalSection(CallCtx& x) {
  uint64_t cs = x.ptr(0);
  if (!crit_mutex(x, cs).try_lock()) return 0;
  crit_fields(x, cs, 0, crit_recursion(x, cs) + 1, x.c.thread_id);
  return 1;
}
uint64_t LeaveCriticalSection(CallCtx& x) {
  uint64_t cs = x.ptr(0);
  int32_t r = crit_recursion(x, cs) - 1;
  crit_fields(x, cs, r > 0 ? 0 : -1, r > 0 ? r : 0, r > 0 ? x.c.thread_id : 0);
  crit_mutex(x, cs).unlock();
  return 0;
}
uint64_t DeleteCriticalSection(CallCtx& x) {
  auto& s = st(x);
  std::lock_guard<std::mutex> lk(s.mu);
  s.crit.erase(x.ptr(0));
  return 0;
}

uint64_t CreateEventW(CallCtx& x) {
  auto e = std::make_shared<EventObject>();
  e->manual = x.u32(1);
  e->signaled = x.u32(2);
  return x.p.handles().add(e);
}
uint64_t SetEvent(CallCtx& x) {
  auto e = x.p.handles().get_as<EventObject>(x.ptr(0), KObject::Type::Event);
  if (!e) return set_error(x, ERROR_INVALID_HANDLE);
  { std::lock_guard<std::mutex> lk(e->mu); e->signaled = true; }
  e->cv.notify_all();
  return 1;
}
uint64_t ResetEvent(CallCtx& x) {
  auto e = x.p.handles().get_as<EventObject>(x.ptr(0), KObject::Type::Event);
  if (!e) return set_error(x, ERROR_INVALID_HANDLE);
  std::lock_guard<std::mutex> lk(e->mu);
  e->signaled = false;
  return 1;
}
uint64_t CreateMutexW(CallCtx& x) {
  auto m = std::make_shared<MutexObject>();
  if (x.u32(1)) { m->owner = x.c.thread_id; m->count = 1; }
  return x.p.handles().add(m);
}
uint64_t ReleaseMutex(CallCtx& x) {
  auto m = x.p.handles().get_as<MutexObject>(x.ptr(0), KObject::Type::Mutex);
  if (!m) return set_error(x, ERROR_INVALID_HANDLE);
  std::lock_guard<std::mutex> lk(m->mu);
  if (m->owner != x.c.thread_id || !m->count) return set_error(x, 288 /*ERROR_NOT_OWNER*/);
  if (--m->count == 0) { m->owner = 0; m->cv.notify_one(); }
  return 1;
}
uint64_t WaitForSingleObject(CallCtx& x) {
  uint64_t h = x.ptr(0);
  uint32_t ms = x.u32(1);
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
  auto o = x.p.handles().get(h);
  if (!o) return set_error(x, ERROR_INVALID_HANDLE, 0xFFFFFFFF);
  if (o->type == KObject::Type::Event) {
    auto e = std::static_pointer_cast<EventObject>(o);
    std::unique_lock<std::mutex> lk(e->mu);
    auto ready = [&] { return e->signaled; };
    if (ms == 0xFFFFFFFF) e->cv.wait(lk, ready);
    else if (!e->cv.wait_until(lk, deadline, ready)) return 0x102;
    if (!e->manual) e->signaled = false;
    return 0;
  }
  if (o->type == KObject::Type::Mutex) {
    auto m = std::static_pointer_cast<MutexObject>(o);
    std::unique_lock<std::mutex> lk(m->mu);
    auto ready = [&] { return m->count == 0 || m->owner == x.c.thread_id; };
    if (ms == 0xFFFFFFFF) m->cv.wait(lk, ready);
    else if (!m->cv.wait_until(lk, deadline, ready)) return 0x102;
    m->owner = x.c.thread_id;
    ++m->count;
    return 0;
  }
  AW_WARN("WaitForSingleObject on unsupported object type");
  return set_error(x, ERROR_INVALID_HANDLE, 0xFFFFFFFF);
}
uint64_t CloseHandle(CallCtx& x) { return x.p.handles().close(x.ptr(0)) ? 1 : set_error(x, ERROR_INVALID_HANDLE); }
uint64_t Sleep(CallCtx& x) {
  uint32_t ms = x.u32(0);
  if (ms) std::this_thread::sleep_for(std::chrono::milliseconds(ms));
  else std::this_thread::yield();
  return 0;
}
uint64_t SleepEx(CallCtx& x) { Sleep(x); return 0; }
uint64_t SwitchToThread(CallCtx&) { std::this_thread::yield(); return 1; }

template <class F>
uint64_t interlocked(CallCtx& x, F f) {
  uint64_t a = x.ptr(0);
  if (a & 3) throw CpuException{kExcAccessViolation, x.ret_addr, a};
  auto* p = reinterpret_cast<uint32_t*>(x.m.host_checked(a, 4, kAccWrite));
  return f(p);
}
uint64_t InterlockedIncrement(CallCtx& x) { return interlocked(x, [](uint32_t* p) { return __atomic_add_fetch(p, 1, __ATOMIC_SEQ_CST); }); }
uint64_t InterlockedDecrement(CallCtx& x) { return interlocked(x, [](uint32_t* p) { return __atomic_sub_fetch(p, 1, __ATOMIC_SEQ_CST); }); }
uint64_t InterlockedExchange(CallCtx& x) { uint32_t v = x.u32(1); return interlocked(x, [&](uint32_t* p) { return __atomic_exchange_n(p, v, __ATOMIC_SEQ_CST); }); }
uint64_t InterlockedExchangeAdd(CallCtx& x) { uint32_t v = x.u32(1); return interlocked(x, [&](uint32_t* p) { return __atomic_fetch_add(p, v, __ATOMIC_SEQ_CST); }); }
uint64_t InterlockedCompareExchange(CallCtx& x) {
  uint32_t xchg = x.u32(1), cmp = x.u32(2);
  return interlocked(x, [&](uint32_t* p) { uint32_t e = cmp; __atomic_compare_exchange_n(p, &e, xchg, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); return e; });
}

// ------------------------------------------------------------------- TLS ---

uint64_t tls_slot_addr(CallCtx& x, uint32_t i) { return x.c.teb + (x.is64() ? 0x1480 + 8ull * i : 0xE10 + 4ull * i); }
uint64_t TlsAlloc(CallCtx& x) {
  int32_t s = x.p.tls_alloc();
  if (s < 0) return set_error(x, ERROR_NOT_ENOUGH_MEMORY, 0xFFFFFFFF);
  x.wptr(tls_slot_addr(x, s), 0);
  return static_cast<uint32_t>(s);
}
uint64_t TlsFree(CallCtx& x) { return x.p.tls_free(x.u32(0)) ? 1 : set_error(x, ERROR_INVALID_PARAMETER); }
uint64_t TlsGetValue(CallCtx& x) {
  uint32_t i = x.u32(0);
  if (i >= 64) return set_error(x, ERROR_INVALID_PARAMETER);
  x.p.last_error() = 0;
  return x.rptr(tls_slot_addr(x, i));
}
uint64_t TlsSetValue(CallCtx& x) {
  uint32_t i = x.u32(0);
  if (i >= 64) return set_error(x, ERROR_INVALID_PARAMETER);
  x.wptr(tls_slot_addr(x, i), x.ptr(1));
  return 1;
}

// ------------------------------------------------------------------ time ---

uint64_t GetTickCount(CallCtx& x) { return static_cast<uint32_t>(x.p.tick_ms()); }
uint64_t GetTickCount64(CallCtx& x) { return x.p.tick_ms(); }
uint64_t QueryPerformanceFrequency(CallCtx& x) { x.m.write<uint64_t>(x.ptr(0), 10000000); return 1; }
uint64_t QueryPerformanceCounter(CallCtx& x) {
  using namespace std::chrono;
  uint64_t t = static_cast<uint64_t>(duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count()) / 100;
  x.m.write<uint64_t>(x.ptr(0), t);
  return 1;
}
uint64_t GetSystemTimeAsFileTime(CallCtx& x) { x.m.write<uint64_t>(x.ptr(0), unix_ns_to_filetime(now_ns_realtime())); return 0; }
void write_systemtime(CallCtx& x, uint64_t out, const struct tm& t, int ms) {
  uint16_t v[8] = {static_cast<uint16_t>(t.tm_year + 1900), static_cast<uint16_t>(t.tm_mon + 1),
                   static_cast<uint16_t>(t.tm_wday), static_cast<uint16_t>(t.tm_mday),
                   static_cast<uint16_t>(t.tm_hour), static_cast<uint16_t>(t.tm_min),
                   static_cast<uint16_t>(t.tm_sec), static_cast<uint16_t>(ms)};
  x.m.write_bytes(out, v, 16);
}
uint64_t GetSystemTime(CallCtx& x) {
  int64_t ns = now_ns_realtime();
  time_t s = ns / 1000000000;
  struct tm t;
  gmtime_r(&s, &t);
  write_systemtime(x, x.ptr(0), t, static_cast<int>((ns / 1000000) % 1000));
  return 0;
}
uint64_t GetLocalTime(CallCtx& x) {
  int64_t ns = now_ns_realtime();
  time_t s = ns / 1000000000;
  struct tm t;
  localtime_r(&s, &t);
  write_systemtime(x, x.ptr(0), t, static_cast<int>((ns / 1000000) % 1000));
  return 0;
}
uint64_t FileTimeToSystemTime(CallCtx& x) {
  uint64_t ft = x.m.read<uint64_t>(x.ptr(0));
  if (ft >> 63) return set_error(x, ERROR_INVALID_PARAMETER);
  int64_t ns100 = static_cast<int64_t>(ft) - 116444736000000000ll;
  time_t s = static_cast<time_t>(ns100 >= 0 ? ns100 / 10000000 : (ns100 - 9999999) / 10000000);
  struct tm t;
  gmtime_r(&s, &t);
  write_systemtime(x, x.ptr(1), t, static_cast<int>(((ns100 % 10000000 + 10000000) % 10000000) / 10000));
  return 1;
}
uint64_t SystemTimeToFileTime(CallCtx& x) {
  uint16_t v[8];
  x.m.read_bytes(x.ptr(0), v, 16);
  struct tm t {};
  t.tm_year = v[0] - 1900; t.tm_mon = v[1] - 1; t.tm_mday = v[3]; t.tm_hour = v[4]; t.tm_min = v[5]; t.tm_sec = v[6];
  if (v[1] < 1 || v[1] > 12 || v[3] < 1 || v[3] > 31 || v[4] > 23 || v[5] > 59 || v[6] > 59 || v[7] > 999)
    return set_error(x, ERROR_INVALID_PARAMETER);
  time_t s = timegm(&t);
  x.m.write<uint64_t>(x.ptr(1), unix_ns_to_filetime(int64_t(s) * 1000000000 + int64_t(v[7]) * 1000000));
  return 1;
}

// ------------------------------------------------------- string / locale ---

uint64_t GetACP(CallCtx&) { return 1252; }
uint64_t GetOEMCP(CallCtx&) { return 437; }
uint64_t IsValidCodePage(CallCtx& x) { uint32_t c = x.u32(0); return c == 1252 || c == 437 || c == 65001 || c == 20127; }
uint64_t GetCPInfo(CallCtx& x) {
  uint32_t cp = x.u32(0);
  uint64_t p = x.ptr(1);
  if (!(cp == 0 || cp == 1 || cp == 3 || cp == 1252 || cp == 437 || cp == 65001 || cp == 20127))
    return set_error(x, ERROR_INVALID_PARAMETER);
  x.m.fill(p, 0, 20);
  x.m.write<uint32_t>(p, cp == 65001 ? 4 : 1);
  x.m.write<uint8_t>(p + 4, '?');
  return 1;
}
uint64_t IsDBCSLeadByte(CallCtx&) { return 0; }
uint64_t IsDBCSLeadByteEx(CallCtx&) { return 0; }
uint32_t norm_cp(uint32_t cp) { return (cp == 0 || cp == 1 || cp == 3 || cp == 437 || cp == 20127) ? 1252 : cp; }
uint64_t MultiByteToWideChar(CallCtx& x) {
  uint32_t cp = norm_cp(x.u32(0));
  uint64_t src = x.ptr(2), dst = x.ptr(4);
  int32_t n = x.i32(3), cap = x.i32(5);
  if (!src || n == 0 || cap < 0) return set_error(x, ERROR_INVALID_PARAMETER);
  if (cp != 1252 && cp != 65001) return set_error(x, ERROR_INVALID_PARAMETER);
  std::string s;
  if (n < 0) { s = x.m.read_cstr(src); s.push_back('\0'); }
  else { s.resize(n); x.m.read_bytes(src, s.data(), n); }
  std::u16string w = ansi_to_u16(s, cp);
  if (!cap) return w.size();
  if (static_cast<size_t>(cap) < w.size()) return set_error(x, ERROR_INSUFFICIENT_BUFFER);
  x.m.write_bytes(dst, w.data(), w.size() * 2);
  return w.size();
}
uint64_t WideCharToMultiByte(CallCtx& x) {
  uint32_t cp = norm_cp(x.u32(0));
  uint64_t src = x.ptr(2), dst = x.ptr(4), used = x.ptr(7);
  int32_t n = x.i32(3), cap = x.i32(5);
  if (!src || n == 0 || cap < 0) return set_error(x, ERROR_INVALID_PARAMETER);
  if (cp != 1252 && cp != 65001) return set_error(x, ERROR_INVALID_PARAMETER);
  std::u16string w;
  if (n < 0) { w = x.m.read_wstr(src); w.push_back(0); }
  else { w.resize(n); x.m.read_bytes(src, w.data(), n * 2ull); }
  bool lossy = false;
  std::string s = u16_to_ansi(w, cp, &lossy);
  if (used) x.m.write<uint32_t>(used, lossy);
  if (!cap) return s.size();
  if (static_cast<size_t>(cap) < s.size()) return set_error(x, ERROR_INSUFFICIENT_BUFFER);
  x.m.write_bytes(dst, s.data(), s.size());
  return s.size();
}
uint64_t lstrlenA(CallCtx& x) { return x.ptr(0) ? x.str(0).size() : 0; }
uint64_t lstrlenW(CallCtx& x) { return x.ptr(0) ? x.wstr(0).size() : 0; }
uint64_t lstrcpyA(CallCtx& x) { std::string s = x.str(1); x.m.write_bytes(x.ptr(0), s.c_str(), s.size() + 1); return x.ptr(0); }
uint64_t lstrcpyW(CallCtx& x) { std::u16string s = x.wstr(1); x.m.write_bytes(x.ptr(0), s.c_str(), (s.size() + 1) * 2); return x.ptr(0); }
uint64_t lstrcmpiA(CallCtx& x) { int r = strcasecmp(x.str(0).c_str(), x.str(1).c_str()); return static_cast<uint32_t>(r < 0 ? -1 : r > 0); }
uint64_t lstrcmpA(CallCtx& x) { int r = strcmp(x.str(0).c_str(), x.str(1).c_str()); return static_cast<uint32_t>(r < 0 ? -1 : r > 0); }

// --------------------------------------------------------- environment ---

uint64_t env_block(CallCtx& x, bool wide) {
  auto& s = st(x);
  std::lock_guard<std::mutex> lk(s.mu);
  init_env(x, s);
  std::u16string blk;
  for (auto& kv : s.env) { blk += utf8_to_utf16(kv.second); blk.push_back(0); }
  blk.push_back(0);
  if (wide) {
    uint64_t p = x.p.heap().alloc(blk.size() * 2, false);
    x.m.write_bytes(p, blk.data(), blk.size() * 2);
    return p;
  }
  std::string a = u16_to_ansi(blk, 1252, nullptr);
  uint64_t p = x.p.heap().alloc(a.size(), false);
  x.m.write_bytes(p, a.data(), a.size());
  return p;
}
uint64_t GetEnvironmentStringsW(CallCtx& x) { return env_block(x, true); }
uint64_t GetEnvironmentStringsA(CallCtx& x) { return env_block(x, false); }
uint64_t FreeEnvironmentStrings(CallCtx& x) { return x.p.heap().free(x.ptr(0)) ? 1 : 0; }
bool env_get(CallCtx& x, const std::string& name, std::string* val) {
  auto& s = st(x);
  std::lock_guard<std::mutex> lk(s.mu);
  init_env(x, s);
  auto it = s.env.find(ascii_lower(name));
  if (it == s.env.end()) return false;
  *val = it->second.substr(it->second.find('=') + 1);
  return true;
}
uint64_t GetEnvironmentVariableA(CallCtx& x) {
  std::string v;
  if (!env_get(x, x.str(0), &v)) return set_error(x, ERROR_ENVVAR_NOT_FOUND);
  return put_str_a(x, x.ptr(1), x.u32(2), u16_to_ansi(utf8_to_utf16(v), 1252, nullptr));
}
uint64_t GetEnvironmentVariableW(CallCtx& x) {
  std::string v;
  if (!env_get(x, utf16_to_utf8(x.wstr(0)), &v)) return set_error(x, ERROR_ENVVAR_NOT_FOUND);
  return put_str_w(x, x.ptr(1), x.u32(2), utf8_to_utf16(v));
}
uint64_t set_env(CallCtx& x, const std::string& k, bool del, const std::string& v) {
  auto& s = st(x);
  std::lock_guard<std::mutex> lk(s.mu);
  init_env(x, s);
  if (del) s.env.erase(ascii_lower(k));
  else s.env[ascii_lower(k)] = k + "=" + v;
  return 1;
}
uint64_t SetEnvironmentVariableA(CallCtx& x) { return set_env(x, x.str(0), !x.ptr(1), x.str(1)); }
uint64_t SetEnvironmentVariableW(CallCtx& x) { return set_env(x, utf16_to_utf8(x.wstr(0)), !x.ptr(1), utf16_to_utf8(x.wstr(1))); }

// --------------------------------------------------------- files/console ---

uint64_t std_handle_value(int which) { return 0x10 + 4 * which; }  // reserved values below the table range
uint64_t GetStdHandle(CallCtx& x) {
  int32_t n = x.i32(0);
  if (n == -10) return std_handle_value(0);
  if (n == -11) return std_handle_value(1);
  if (n == -12) return std_handle_value(2);
  return set_error(x, ERROR_INVALID_HANDLE, invalid_handle(x));
}
int console_fd(uint64_t h) {
  h &= 0xffffffffu;
  if (h == 0x10) return 0;
  if (h == 0x14) return 1;
  if (h == 0x18) return 2;
  return -1;
}
uint64_t GetFileType(CallCtx& x) {
  uint64_t h = x.ptr(0);
  if (console_fd(h) >= 0) return 2;  // FILE_TYPE_CHAR
  if (x.p.handles().get_as<FileObject>(h, KObject::Type::File)) return 1;
  return set_error(x, ERROR_INVALID_HANDLE, 0);
}
uint64_t WriteFile(CallCtx& x) {
  uint64_t h = x.ptr(0), buf = x.ptr(1), written = x.ptr(3);
  uint32_t n = x.u32(2);
  if (x.ptr(4)) AW_DEBUG("WriteFile: OVERLAPPED treated as synchronous");
  if (written) x.m.write<uint32_t>(written, 0);
  std::vector<char> data(n);
  if (n) x.m.read_bytes(buf, data.data(), n);
  int cfd = console_fd(h);
  if (cfd >= 0) {
    if (cfd == 0) return set_error(x, ERROR_ACCESS_DENIED);
    if (x.p.options().console) x.p.options().console(cfd, data.data(), n);
    if (written) x.m.write<uint32_t>(written, n);
    return 1;
  }
  auto f = x.p.handles().get_as<FileObject>(h, KObject::Type::File);
  if (!f) return set_error(x, ERROR_INVALID_HANDLE);
  ssize_t w = ::write(f->fd, data.data(), n);
  if (w < 0) return set_error(x, errno_to_win(errno));
  if (written) x.m.write<uint32_t>(written, static_cast<uint32_t>(w));
  return 1;
}
uint64_t ReadFile(CallCtx& x) {
  uint64_t h = x.ptr(0), buf = x.ptr(1), got = x.ptr(3);
  uint32_t n = x.u32(2);
  if (got) x.m.write<uint32_t>(got, 0);
  if (console_fd(h) == 0) return 1;  // no console input on Android: immediate EOF
  auto f = x.p.handles().get_as<FileObject>(h, KObject::Type::File);
  if (!f) return set_error(x, ERROR_INVALID_HANDLE);
  uint8_t* dst = n ? x.m.host_checked(buf, n, kAccWrite) : nullptr;
  size_t total = 0;
  while (total < n) {
    ssize_t r = ::read(f->fd, dst + total, n - total);
    if (r < 0) { if (errno == EINTR) continue; return set_error(x, errno_to_win(errno)); }
    if (r == 0) break;
    total += static_cast<size_t>(r);
  }
  if (got) x.m.write<uint32_t>(got, static_cast<uint32_t>(total));
  return 1;
}
uint64_t create_file(CallCtx& x, const std::u16string& wname) {
  uint32_t access = x.u32(1), disp = x.u32(4), flags = x.u32(5);
  std::string name = utf16_to_utf8(wname);
  std::string lname = ascii_lower(name);
  if (lname == "conout$") return std_handle_value(1);
  if (lname == "conin$") return std_handle_value(0);
  if (disp < 1 || disp > 5) return set_error(x, ERROR_INVALID_PARAMETER, invalid_handle(x));
  bool want_write = access & (0x40000000 | 0x10000000 | 0x2 | 0x4);
  bool creates = disp == 1 || disp == 2 || disp == 4;
  bool truncate = disp == 2 || disp == 5;
  Vfs::Resolved r;
  uint32_t err = 0;
  if (lname == "nul" || lname == "\\\\.\\nul") {
    auto f = std::make_shared<FileObject>();
    f->fd = open("/dev/null", O_RDWR | O_CLOEXEC);
    return x.p.handles().add(f);
  }
  if (!x.p.vfs().resolve(name, want_write || creates, truncate, &r, &err))
    return set_error(x, err ? err : ERROR_PATH_NOT_FOUND, invalid_handle(x));
  if (r.host.empty()) return set_error(x, ERROR_ACCESS_DENIED, invalid_handle(x));
  if (r.is_dir) {
    if (!(flags & 0x02000000)) return set_error(x, ERROR_ACCESS_DENIED, invalid_handle(x));
    auto f = std::make_shared<FileObject>();
    f->fd = open(r.host.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (f->fd < 0) return set_error(x, errno_to_win(errno), invalid_handle(x));
    f->host_path = r.host;
    f->guest_path = r.guest;
    return x.p.handles().add(f);
  }
  int of = O_CLOEXEC;
  of |= want_write ? ((access & 0x80000000) || (access & 1) ? O_RDWR : O_WRONLY) : O_RDONLY;
  bool existed = r.exists;
  switch (disp) {
    case 1: if (existed) return set_error(x, ERROR_FILE_EXISTS, invalid_handle(x)); of |= O_CREAT | O_EXCL; break;
    case 2: of |= O_CREAT | O_TRUNC; break;
    case 3: if (!existed) return set_error(x, ERROR_FILE_NOT_FOUND, invalid_handle(x)); break;
    case 4: of |= O_CREAT; break;
    case 5: if (!existed) return set_error(x, ERROR_FILE_NOT_FOUND, invalid_handle(x)); of |= O_TRUNC; break;
  }
  if ((of & O_CREAT) && !want_write) of = (of & ~O_RDONLY) | O_RDWR;
  int fd = open(r.host.c_str(), of, 0600);
  if (fd < 0) return set_error(x, errno_to_win(errno), invalid_handle(x));
  auto f = std::make_shared<FileObject>();
  f->fd = fd;
  f->host_path = r.host;
  f->guest_path = r.guest;
  f->append = (access & 0x4) && !(access & 0x2);
  f->delete_on_close = flags & 0x04000000;
  uint64_t h = x.p.handles().add(f);
  x.p.last_error() = (existed && (disp == 2 || disp == 4)) ? ERROR_ALREADY_EXISTS : 0;
  return h;
}
uint64_t CreateFileA(CallCtx& x) { return create_file(x, ansi_to_u16(x.str(0), 1252)); }
uint64_t CreateFileW(CallCtx& x) { return create_file(x, x.wstr(0)); }
uint64_t SetFilePointer(CallCtx& x) {
  auto f = x.p.handles().get_as<FileObject>(x.ptr(0), KObject::Type::File);
  if (!f) return set_error(x, ERROR_INVALID_HANDLE, 0xFFFFFFFF);
  int64_t off = x.i32(1);
  uint64_t hip = x.ptr(2);
  if (hip) off = (int64_t(static_cast<int32_t>(x.m.read<uint32_t>(hip))) << 32) | x.u32(1);
  int wh = x.u32(3) == 0 ? SEEK_SET : x.u32(3) == 1 ? SEEK_CUR : SEEK_END;
  off_t r = lseek(f->fd, off, wh);
  if (r < 0) return set_error(x, 131 /*ERROR_NEGATIVE_SEEK*/, 0xFFFFFFFF);
  if (hip) x.m.write<uint32_t>(hip, static_cast<uint32_t>(uint64_t(r) >> 32));
  x.p.last_error() = 0;
  return static_cast<uint32_t>(r);
}
uint64_t SetFilePointerEx(CallCtx& x) {
  auto f = x.p.handles().get_as<FileObject>(x.ptr(0), KObject::Type::File);
  if (!f) return set_error(x, ERROR_INVALID_HANDLE);
  int64_t off;
  uint64_t outp;
  uint32_t method;
  if (x.is64()) { off = static_cast<int64_t>(x.arg(1)); outp = x.ptr(2); method = x.u32(3); }
  else { off = static_cast<int64_t>(uint64_t(x.u32(1)) | (uint64_t(x.u32(2)) << 32)); outp = x.ptr(3); method = x.u32(4); }
  int wh = method == 0 ? SEEK_SET : method == 1 ? SEEK_CUR : SEEK_END;
  off_t r = lseek(f->fd, off, wh);
  if (r < 0) return set_error(x, 131);
  if (outp) x.m.write<uint64_t>(outp, static_cast<uint64_t>(r));
  return 1;
}
uint64_t GetFileSize(CallCtx& x) {
  auto f = x.p.handles().get_as<FileObject>(x.ptr(0), KObject::Type::File);
  if (!f) return set_error(x, ERROR_INVALID_HANDLE, 0xFFFFFFFF);
  struct stat sb;
  fstat(f->fd, &sb);
  if (x.ptr(1)) x.m.write<uint32_t>(x.ptr(1), static_cast<uint32_t>(uint64_t(sb.st_size) >> 32));
  x.p.last_error() = 0;
  return static_cast<uint32_t>(sb.st_size);
}
uint64_t GetFileSizeEx(CallCtx& x) {
  auto f = x.p.handles().get_as<FileObject>(x.ptr(0), KObject::Type::File);
  if (!f) return set_error(x, ERROR_INVALID_HANDLE);
  struct stat sb;
  fstat(f->fd, &sb);
  x.m.write<uint64_t>(x.ptr(1), static_cast<uint64_t>(sb.st_size));
  return 1;
}
uint64_t FlushFileBuffers(CallCtx& x) {
  auto f = x.p.handles().get_as<FileObject>(x.ptr(0), KObject::Type::File);
  if (console_fd(x.ptr(0)) >= 0) return 1;
  if (!f) return set_error(x, ERROR_INVALID_HANDLE);
  fsync(f->fd);
  return 1;
}
uint64_t SetEndOfFile(CallCtx& x) {
  auto f = x.p.handles().get_as<FileObject>(x.ptr(0), KObject::Type::File);
  if (!f) return set_error(x, ERROR_INVALID_HANDLE);
  off_t pos = lseek(f->fd, 0, SEEK_CUR);
  return ftruncate(f->fd, pos) == 0 ? 1 : set_error(x, errno_to_win(errno));
}
uint64_t get_file_attributes(CallCtx& x, const std::u16string& w) {
  Vfs::Resolved r;
  uint32_t err = 0;
  if (!x.p.vfs().resolve(utf16_to_utf8(w), false, false, &r, &err) || !r.exists)
    return set_error(x, err ? err : ERROR_FILE_NOT_FOUND, 0xFFFFFFFF);
  return r.is_dir ? 0x10 : 0x20;
}
uint64_t GetFileAttributesA(CallCtx& x) { return get_file_attributes(x, ansi_to_u16(x.str(0), 1252)); }
uint64_t GetFileAttributesW(CallCtx& x) { return get_file_attributes(x, x.wstr(0)); }
uint64_t GetFileAttributesExW(CallCtx& x) {
  Vfs::Resolved r;
  uint32_t err = 0;
  if (!x.p.vfs().resolve(utf16_to_utf8(x.wstr(0)), false, false, &r, &err) || !r.exists)
    return set_error(x, err ? err : ERROR_FILE_NOT_FOUND);
  struct stat sb {};
  if (!r.host.empty()) stat(r.host.c_str(), &sb);
  uint64_t p = x.ptr(2);
  uint64_t ft = unix_ns_to_filetime(int64_t(sb.st_mtim.tv_sec) * 1000000000 + sb.st_mtim.tv_nsec);
  x.m.write<uint32_t>(p, r.is_dir ? 0x10 : 0x20);
  for (int k = 0; k < 3; ++k) x.m.write<uint64_t>(p + 4 + 8 * k, ft);
  uint64_t size = r.is_dir ? 0 : static_cast<uint64_t>(sb.st_size);
  x.m.write<uint32_t>(p + 28, static_cast<uint32_t>(size >> 32));
  x.m.write<uint32_t>(p + 32, static_cast<uint32_t>(size));
  return 1;
}
uint64_t delete_file(CallCtx& x, const std::u16string& w) {
  Vfs::Resolved r;
  uint32_t err = 0;
  if (!x.p.vfs().resolve(utf16_to_utf8(w), false, false, &r, &err) || !r.exists) return set_error(x, err ? err : ERROR_FILE_NOT_FOUND);
  if (r.in_game && r.host.find("/overlay/") == std::string::npos) return set_error(x, ERROR_ACCESS_DENIED);  // original game files stay intact
  return ::unlink(r.host.c_str()) == 0 ? 1 : set_error(x, errno_to_win(errno));
}
uint64_t DeleteFileA(CallCtx& x) { return delete_file(x, ansi_to_u16(x.str(0), 1252)); }
uint64_t DeleteFileW(CallCtx& x) { return delete_file(x, x.wstr(0)); }
uint64_t create_directory(CallCtx& x, const std::u16string& w) {
  Vfs::Resolved r;
  uint32_t err = 0;
  if (!x.p.vfs().resolve(utf16_to_utf8(w), true, true, &r, &err)) return set_error(x, err);
  if (r.exists) return set_error(x, ERROR_ALREADY_EXISTS);
  return ::mkdir(r.host.c_str(), 0700) == 0 ? 1 : set_error(x, errno_to_win(errno));
}
uint64_t CreateDirectoryA(CallCtx& x) { return create_directory(x, ansi_to_u16(x.str(0), 1252)); }
uint64_t CreateDirectoryW(CallCtx& x) { return create_directory(x, x.wstr(0)); }
uint64_t GetCurrentDirectoryA(CallCtx& x) { return put_str_a(x, x.ptr(1), x.u32(0), x.p.vfs().cwd()); }
uint64_t GetCurrentDirectoryW(CallCtx& x) { return put_str_w(x, x.ptr(1), x.u32(0), utf8_to_utf16(x.p.vfs().cwd())); }
uint64_t SetCurrentDirectoryA(CallCtx& x) { return x.p.vfs().set_cwd(x.str(0)) ? 1 : set_error(x, ERROR_PATH_NOT_FOUND); }
uint64_t SetCurrentDirectoryW(CallCtx& x) { return x.p.vfs().set_cwd(utf16_to_utf8(x.wstr(0))) ? 1 : set_error(x, ERROR_PATH_NOT_FOUND); }
uint64_t full_path(CallCtx& x, bool wide) {
  std::string in = wide ? utf16_to_utf8(x.wstr(0)) : x.str(0);
  std::string full = x.p.vfs().normalize(in);
  uint64_t buf = x.ptr(2), filepart = x.ptr(3);
  uint32_t cap = x.u32(1);
  uint32_t r;
  if (wide) r = put_str_w(x, buf, cap, utf8_to_utf16(full));
  else r = put_str_a(x, buf, cap, full);
  if (filepart && buf && cap > full.size()) {
    size_t slash = full.rfind('\\');
    uint64_t fp = (slash == std::string::npos || slash + 1 >= full.size()) ? 0 : buf + (slash + 1) * (wide ? 2 : 1);
    x.wptr(filepart, fp);
  }
  return r;
}
uint64_t GetFullPathNameA(CallCtx& x) { return full_path(x, false); }
uint64_t GetFullPathNameW(CallCtx& x) { return full_path(x, true); }
uint64_t find_first(CallCtx& x, bool wide) {
  std::string pat = wide ? utf16_to_utf8(x.wstr(0)) : x.str(0);
  std::string norm = x.p.vfs().normalize(pat);
  size_t slash = norm.rfind('\\');
  std::string dir = norm.substr(0, slash), mask = norm.substr(slash + 1);
  if (dir.size() == 2) dir += "\\";
  std::vector<std::string> names;
  uint32_t err = 0;
  if (!x.p.vfs().list_dir(dir, &names, &err)) return set_error(x, err ? err : ERROR_PATH_NOT_FOUND, invalid_handle(x));
  auto fo = std::make_shared<FindObject>();
  fo->dir_guest = dir;
  bool dotstar = mask == "*.*";
  for (auto& n : names)
    if (dotstar || wildcard_match(mask.c_str(), n.c_str())) fo->names.push_back(n);
  if (fo->names.empty()) return set_error(x, ERROR_FILE_NOT_FOUND, invalid_handle(x));
  Vfs::Resolved r;
  x.p.vfs().resolve(dir + "\\" + fo->names[0], false, false, &r, &err);
  fill_find_data(x, x.ptr(1), r.host, fo->names[0], wide);
  fo->pos = 1;
  return x.p.handles().add(fo);
}
uint64_t FindFirstFileA(CallCtx& x) { return find_first(x, false); }
uint64_t FindFirstFileW(CallCtx& x) { return find_first(x, true); }
uint64_t find_next(CallCtx& x, bool wide) {
  auto fo = x.p.handles().get_as<FindObject>(x.ptr(0), KObject::Type::FindFile);
  if (!fo) return set_error(x, ERROR_INVALID_HANDLE);
  if (fo->pos >= fo->names.size()) return set_error(x, ERROR_NO_MORE_FILES);
  Vfs::Resolved r;
  uint32_t err = 0;
  x.p.vfs().resolve(fo->dir_guest + "\\" + fo->names[fo->pos], false, false, &r, &err);
  fill_find_data(x, x.ptr(1), r.host, fo->names[fo->pos], wide);
  ++fo->pos;
  return 1;
}
uint64_t FindNextFileA(CallCtx& x) { return find_next(x, false); }
uint64_t FindNextFileW(CallCtx& x) { return find_next(x, true); }
uint64_t FindClose(CallCtx& x) { return x.p.handles().close(x.ptr(0)) ? 1 : set_error(x, ERROR_INVALID_HANDLE); }
uint64_t GetTempPathA(CallCtx& x) { return put_str_a(x, x.ptr(1), x.u32(0), x.p.vfs().temp_dir_guest() + "\\"); }
uint64_t GetTempPathW(CallCtx& x) { return put_str_w(x, x.ptr(1), x.u32(0), utf8_to_utf16(x.p.vfs().temp_dir_guest() + "\\")); }
uint64_t GetWindowsDirectoryA(CallCtx& x) { return put_str_a(x, x.ptr(0), x.u32(1), "C:\\Windows"); }
uint64_t GetWindowsDirectoryW(CallCtx& x) { return put_str_w(x, x.ptr(0), x.u32(1), u"C:\\Windows"); }
uint64_t GetSystemDirectoryA(CallCtx& x) { return put_str_a(x, x.ptr(0), x.u32(1), "C:\\Windows\\system32"); }
uint64_t GetSystemDirectoryW(CallCtx& x) { return put_str_w(x, x.ptr(0), x.u32(1), u"C:\\Windows\\system32"); }
uint64_t WriteConsoleA(CallCtx& x) {
  int fd = console_fd(x.ptr(0));
  if (fd < 1) return set_error(x, ERROR_INVALID_HANDLE);
  uint32_t n = x.u32(2);
  std::string s(n, '\0');
  x.m.read_bytes(x.ptr(1), s.data(), n);
  std::string u = utf16_to_utf8(ansi_to_u16(s, 1252));
  if (x.p.options().console) x.p.options().console(fd, u.data(), u.size());
  if (x.ptr(3)) x.m.write<uint32_t>(x.ptr(3), n);
  return 1;
}
uint64_t WriteConsoleW(CallCtx& x) {
  int fd = console_fd(x.ptr(0));
  if (fd < 1) return set_error(x, ERROR_INVALID_HANDLE);
  uint32_t n = x.u32(2);
  std::u16string s(n, u'\0');
  x.m.read_bytes(x.ptr(1), s.data(), n * 2ull);
  std::string u = utf16_to_utf8(s);
  if (x.p.options().console) x.p.options().console(fd, u.data(), u.size());
  if (x.ptr(3)) x.m.write<uint32_t>(x.ptr(3), n);
  return 1;
}
uint64_t GetConsoleMode(CallCtx& x) {
  if (console_fd(x.ptr(0)) < 0) return set_error(x, ERROR_INVALID_HANDLE);
  x.m.write<uint32_t>(x.ptr(1), 3);
  return 1;
}
uint64_t SetConsoleMode(CallCtx& x) { return console_fd(x.ptr(0)) >= 0 ? 1 : set_error(x, ERROR_INVALID_HANDLE); }
uint64_t GetConsoleCP(CallCtx&) { return 437; }
uint64_t GetConsoleOutputCP(CallCtx&) { return 437; }
uint64_t SetConsoleCtrlHandler(CallCtx&) { return 1; }
uint64_t GetComputerNameA(CallCtx& x) {
  uint32_t cap = x.m.read<uint32_t>(x.ptr(1));
  std::string n = "ANDROID";
  if (cap <= n.size()) { x.m.write<uint32_t>(x.ptr(1), static_cast<uint32_t>(n.size() + 1)); return set_error(x, 111 /*ERROR_BUFFER_OVERFLOW*/); }
  x.m.write_bytes(x.ptr(0), n.c_str(), n.size() + 1);
  x.m.write<uint32_t>(x.ptr(1), static_cast<uint32_t>(n.size()));
  return 1;
}

}  // namespace

static ShimModuleDef g_kernel32{
    "kernel32.dll",
    {
        AW_STD("GetCommandLineA", GetCommandLineA, 0), AW_STD("GetCommandLineW", GetCommandLineW, 0),
        AW_STD("GetCurrentProcess", GetCurrentProcess, 0), AW_STD("GetCurrentThread", GetCurrentThread, 0),
        AW_STD("GetCurrentProcessId", GetCurrentProcessId, 0), AW_STD("GetCurrentThreadId", GetCurrentThreadId, 0),
        AW_STD("ExitProcess", ExitProcess, 1), AW_STD("TerminateProcess", TerminateProcess, 2),
        AW_STD("GetLastError", GetLastError, 0), AW_STD("SetLastError", SetLastError, 1),
        AW_STD("SetErrorMode", SetErrorMode, 1), AW_STD("GetErrorMode", GetErrorMode, 0),
        AW_STD("IsDebuggerPresent", IsDebuggerPresent, 0),
        AW_STD("SetUnhandledExceptionFilter", SetUnhandledExceptionFilter, 1),
        AW_STD("UnhandledExceptionFilter", UnhandledExceptionFilter, 1),
        AW_STD("RaiseException", RaiseException, 4),
        AW_STD("GetModuleHandleA", GetModuleHandleA, 1), AW_STD("GetModuleHandleW", GetModuleHandleW, 1),
        AW_STD("GetModuleHandleExW", GetModuleHandleExW, 3),
        AW_STD("GetModuleFileNameA", GetModuleFileNameA, 3), AW_STD("GetModuleFileNameW", GetModuleFileNameW, 3),
        AW_STD("GetProcAddress", GetProcAddress, 2),
        AW_STD("LoadLibraryA", LoadLibraryA, 1), AW_STD("LoadLibraryW", LoadLibraryW, 1),
        AW_STD("LoadLibraryExA", LoadLibraryExA, 3), AW_STD("LoadLibraryExW", LoadLibraryExW, 3),
        AW_STD("FreeLibrary", FreeLibrary, 1), AW_STD("DisableThreadLibraryCalls", DisableThreadLibraryCalls, 1),
        AW_STD("GetVersion", GetVersion, 0), AW_STD("GetVersionExA", GetVersionExA, 1),
        AW_STD("GetVersionExW", GetVersionExW, 1), AW_STD("IsProcessorFeaturePresent", IsProcessorFeaturePresent, 1),
        AW_STD("GetSystemInfo", GetSystemInfo, 1), AW_STD("GetNativeSystemInfo", GetSystemInfo, 1),
        AW_STD("GetStartupInfoA", GetStartupInfoA, 1), AW_STD("GetStartupInfoW", GetStartupInfoA, 1),
        AW_STD("OutputDebugStringA", OutputDebugStringA, 1), AW_STD("OutputDebugStringW", OutputDebugStringW, 1),
        AW_STD("EncodePointer", EncodePointer, 1), AW_STD("DecodePointer", DecodePointer, 1),
        AW_STD("VirtualAlloc", VirtualAlloc, 4), AW_STD("VirtualFree", VirtualFree, 3),
        AW_STD("VirtualProtect", VirtualProtect, 4), AW_STD("VirtualQuery", VirtualQuery, 3),
        AW_STD("GetProcessHeap", GetProcessHeap, 0), AW_STD("HeapCreate", HeapCreate, 3),
        AW_STD("HeapDestroy", HeapDestroy, 1), AW_STD("HeapAlloc", HeapAlloc, 3), AW_STD("HeapFree", HeapFree, 3),
        AW_STD("HeapReAlloc", HeapReAlloc, 4), AW_STD("HeapSize", HeapSize, 3), AW_STD("HeapValidate", HeapValidate, 3),
        AW_STD("HeapSetInformation", HeapSetInformation, 4),
        AW_STD("GlobalAlloc", GlobalAlloc, 2), AW_STD("GlobalFree", GlobalFree, 1),
        AW_STD("GlobalReAlloc", GlobalReAlloc, 3), AW_STD("GlobalSize", GlobalSize, 1),
        AW_STD("GlobalLock", GlobalLock, 1), AW_STD("GlobalUnlock", GlobalUnlock, 1),
        AW_STD("LocalAlloc", GlobalAlloc, 2), AW_STD("LocalFree", GlobalFree, 1), AW_STD("LocalReAlloc", GlobalReAlloc, 3),
        AW_STD("LocalSize", GlobalSize, 1), AW_STD("LocalLock", GlobalLock, 1), AW_STD("LocalUnlock", GlobalUnlock, 1),
        AW_STD("GlobalMemoryStatusEx", GlobalMemoryStatusEx, 1),
        AW_STD("InitializeCriticalSection", InitializeCriticalSection, 1),
        AW_STD("InitializeCriticalSectionAndSpinCount", InitializeCriticalSection, 2),
        AW_STD("InitializeCriticalSectionEx", InitializeCriticalSection, 3),
        AW_STD("EnterCriticalSection", EnterCriticalSection, 1), AW_STD("TryEnterCriticalSection", TryEnterCriticalSection, 1),
        AW_STD("LeaveCriticalSection", LeaveCriticalSection, 1), AW_STD("DeleteCriticalSection", DeleteCriticalSection, 1),
        AW_STD("CreateEventW", CreateEventW, 4), AW_STD("CreateEventA", CreateEventW, 4),
        AW_STD("SetEvent", SetEvent, 1), AW_STD("ResetEvent", ResetEvent, 1),
        AW_STD("CreateMutexW", CreateMutexW, 3), AW_STD("CreateMutexA", CreateMutexW, 3),
        AW_STD("ReleaseMutex", ReleaseMutex, 1), AW_STD("WaitForSingleObject", WaitForSingleObject, 2),
        AW_STD("CloseHandle", CloseHandle, 1), AW_STD("Sleep", Sleep, 1), AW_STD("SleepEx", SleepEx, 2),
        AW_STD("SwitchToThread", SwitchToThread, 0),
        AW_STD("InterlockedIncrement", InterlockedIncrement, 1), AW_STD("InterlockedDecrement", InterlockedDecrement, 1),
        AW_STD("InterlockedExchange", InterlockedExchange, 2), AW_STD("InterlockedExchangeAdd", InterlockedExchangeAdd, 2),
        AW_STD("InterlockedCompareExchange", InterlockedCompareExchange, 3),
        AW_STD("TlsAlloc", TlsAlloc, 0), AW_STD("TlsFree", TlsFree, 1), AW_STD("TlsGetValue", TlsGetValue, 1),
        AW_STD("TlsSetValue", TlsSetValue, 2),
        AW_STD("GetTickCount", GetTickCount, 0), AW_STD("GetTickCount64", GetTickCount64, 0),
        AW_STD("QueryPerformanceFrequency", QueryPerformanceFrequency, 1),
        AW_STD("QueryPerformanceCounter", QueryPerformanceCounter, 1),
        AW_STD("GetSystemTimeAsFileTime", GetSystemTimeAsFileTime, 1),
        AW_STD("GetSystemTimePreciseAsFileTime", GetSystemTimeAsFileTime, 1),
        AW_STD("GetSystemTime", GetSystemTime, 1), AW_STD("GetLocalTime", GetLocalTime, 1),
        AW_STD("FileTimeToSystemTime", FileTimeToSystemTime, 2), AW_STD("SystemTimeToFileTime", SystemTimeToFileTime, 2),
        AW_STD("GetACP", GetACP, 0), AW_STD("GetOEMCP", GetOEMCP, 0), AW_STD("IsValidCodePage", IsValidCodePage, 1),
        AW_STD("GetCPInfo", GetCPInfo, 2), AW_STD("IsDBCSLeadByte", IsDBCSLeadByte, 1),
        AW_STD("IsDBCSLeadByteEx", IsDBCSLeadByteEx, 2),
        AW_STD("MultiByteToWideChar", MultiByteToWideChar, 6), AW_STD("WideCharToMultiByte", WideCharToMultiByte, 8),
        AW_STD("lstrlenA", lstrlenA, 1), AW_STD("lstrlenW", lstrlenW, 1), AW_STD("lstrcpyA", lstrcpyA, 2),
        AW_STD("lstrcpyW", lstrcpyW, 2), AW_STD("lstrcmpiA", lstrcmpiA, 2), AW_STD("lstrcmpA", lstrcmpA, 2),
        AW_STD("GetEnvironmentStringsW", GetEnvironmentStringsW, 0),
        AW_STD("GetEnvironmentStringsA", GetEnvironmentStringsA, 0),
        AW_STD("GetEnvironmentStrings", GetEnvironmentStringsA, 0),
        AW_STD("FreeEnvironmentStringsW", FreeEnvironmentStrings, 1),
        AW_STD("FreeEnvironmentStringsA", FreeEnvironmentStrings, 1),
        AW_STD("GetEnvironmentVariableA", GetEnvironmentVariableA, 3),
        AW_STD("GetEnvironmentVariableW", GetEnvironmentVariableW, 3),
        AW_STD("SetEnvironmentVariableA", SetEnvironmentVariableA, 2),
        AW_STD("SetEnvironmentVariableW", SetEnvironmentVariableW, 2),
        AW_STD("GetStdHandle", GetStdHandle, 1), AW_STD("GetFileType", GetFileType, 1),
        AW_STD("WriteFile", WriteFile, 5), AW_STD("ReadFile", ReadFile, 5),
        AW_STD("CreateFileA", CreateFileA, 7), AW_STD("CreateFileW", CreateFileW, 7),
        AW_STD("SetFilePointer", SetFilePointer, 4), AW_STD("SetFilePointerEx", SetFilePointerEx, 5),
        AW_STD("GetFileSize", GetFileSize, 2), AW_STD("GetFileSizeEx", GetFileSizeEx, 2),
        AW_STD("FlushFileBuffers", FlushFileBuffers, 1), AW_STD("SetEndOfFile", SetEndOfFile, 1),
        AW_STD("GetFileAttributesA", GetFileAttributesA, 1), AW_STD("GetFileAttributesW", GetFileAttributesW, 1),
        AW_STD("GetFileAttributesExW", GetFileAttributesExW, 3),
        AW_STD("DeleteFileA", DeleteFileA, 1), AW_STD("DeleteFileW", DeleteFileW, 1),
        AW_STD("CreateDirectoryA", CreateDirectoryA, 2), AW_STD("CreateDirectoryW", CreateDirectoryW, 2),
        AW_STD("GetCurrentDirectoryA", GetCurrentDirectoryA, 2), AW_STD("GetCurrentDirectoryW", GetCurrentDirectoryW, 2),
        AW_STD("SetCurrentDirectoryA", SetCurrentDirectoryA, 1), AW_STD("SetCurrentDirectoryW", SetCurrentDirectoryW, 1),
        AW_STD("GetFullPathNameA", GetFullPathNameA, 4), AW_STD("GetFullPathNameW", GetFullPathNameW, 4),
        AW_STD("FindFirstFileA", FindFirstFileA, 2), AW_STD("FindFirstFileW", FindFirstFileW, 2),
        AW_STD("FindNextFileA", FindNextFileA, 2), AW_STD("FindNextFileW", FindNextFileW, 2),
        AW_STD("FindClose", FindClose, 1),
        AW_STD("GetTempPathA", GetTempPathA, 2), AW_STD("GetTempPathW", GetTempPathW, 2),
        AW_STD("GetWindowsDirectoryA", GetWindowsDirectoryA, 2), AW_STD("GetWindowsDirectoryW", GetWindowsDirectoryW, 2),
        AW_STD("GetSystemDirectoryA", GetSystemDirectoryA, 2), AW_STD("GetSystemDirectoryW", GetSystemDirectoryW, 2),
        AW_STD("WriteConsoleA", WriteConsoleA, 5), AW_STD("WriteConsoleW", WriteConsoleW, 5),
        AW_STD("GetConsoleMode", GetConsoleMode, 2), AW_STD("SetConsoleMode", SetConsoleMode, 2),
        AW_STD("GetConsoleCP", GetConsoleCP, 0), AW_STD("GetConsoleOutputCP", GetConsoleOutputCP, 0),
        AW_STD("SetConsoleCtrlHandler", SetConsoleCtrlHandler, 2),
        AW_STD("GetComputerNameA", GetComputerNameA, 2),
    }};

void register_kernel32(std::vector<ShimModuleDef*>& v) { v.push_back(&g_kernel32); }

}  // namespace aw
