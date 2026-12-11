#include "process.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <fstream>

#include "../common/log.h"
#include "../common/sha256.h"

namespace aw {

uint64_t host_now_ms() {
  using namespace std::chrono;
  return static_cast<uint64_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

namespace {

constexpr uint64_t kThunkBase = 0x7F000000;
constexpr uint64_t kThunkCap = 0x10000;     // entries, 16 bytes each (1 MiB)
constexpr uint64_t kSharedData = 0x7FFE0000;  // KUSER_SHARED_DATA, same VA on x86 and x64
constexpr uint64_t kStaticSize = 4ull << 20;

bool read_file(const std::string& path, std::vector<uint8_t>* out) {
  int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size < 0 || st.st_size > (1ll << 31)) { close(fd); return false; }
  out->resize(static_cast<size_t>(st.st_size));
  size_t got = 0;
  while (got < out->size()) {
    ssize_t n = read(fd, out->data() + got, out->size() - got);
    if (n <= 0) { close(fd); return false; }
    got += static_cast<size_t>(n);
  }
  close(fd);
  return true;
}

std::string base_name(const std::string& p) {
  auto s = p.find_last_of("/\\");
  return s == std::string::npos ? p : p.substr(s + 1);
}

std::string dll_key(std::string n) {
  n = ascii_lower(base_name(n));
  if (n.find('.') == std::string::npos) n += ".dll";
  return n;
}

// API set contracts map onto the implementing shim module.
std::string apiset_target(const std::string& lower) {
  if (lower.rfind("api-ms-win-crt-", 0) == 0) return "ucrtbase.dll";
  if (lower.rfind("api-ms-win-core-", 0) == 0 || lower.rfind("api-ms-win-security-", 0) == 0 ||
      lower.rfind("ext-ms-win-", 0) == 0)
    return "kernel32.dll";
  return {};
}

uint8_t section_prot(uint32_t ch) {
  uint8_t p = 0;
  if (ch & 0x40000000) p |= kProtR;
  if (ch & 0x80000000) p |= kProtW | kProtR;
  if (ch & 0x20000000) p |= kProtX | kProtR;
  if (!p) p = kProtR;
  return p;
}

}  // namespace

Process::Process(ProcessOptions opts) : opts_(std::move(opts)) { start_ms_ = host_now_ms(); }

Process::~Process() = default;

uint64_t Process::tick_ms() const { return host_now_ms() - start_ms_ + 1000000; }

uint32_t& Process::last_error() {
  uint64_t off = is64_ ? 0x68 : 0x34;
  return *reinterpret_cast<uint32_t*>(mem_.host(cpu_->teb + off));
}

std::vector<Module*> Process::modules() {
  std::vector<Module*> v;
  for (auto& m : modules_) v.push_back(m.get());
  return v;
}

Module* Process::module_by_name(const std::string& name) {
  std::string k = dll_key(name);
  for (auto& m : modules_) if (m->name == k) return m.get();
  return nullptr;
}

Module* Process::module_at(uint64_t va) {
  for (auto& m : modules_) if (va >= m->base && va < m->base + m->size) return m.get();
  return nullptr;
}

std::string Process::describe(uint64_t va) {
  if (is_thunk(va)) {
    uint64_t i = (va - thunk_base_) / 16;
    if (i < thunks_.size()) return "thunk:" + thunks_[i].dll + "!" + thunks_[i].name;
  }
  Module* m = module_at(va);
  if (!m) return strfmt("0x%llx", (unsigned long long)va);
  return strfmt("%s+0x%llx", m->name.c_str(), (unsigned long long)(va - m->base));
}

uint64_t Process::alloc_static(uint64_t size, uint64_t align) {
  std::lock_guard<std::recursive_mutex> lk(load_mu_);
  uint64_t a = (static_cur_ + align - 1) & ~(align - 1);
  if (a + size > static_end_) {
    uint64_t n = std::max<uint64_t>(kStaticSize, (size + kAllocGranularity) & ~(kAllocGranularity - 1));
    uint64_t r = mem_.reserve(0, n, kProtR | kProtW, "static");
    if (!r || !mem_.commit(r, n, kProtR | kProtW)) return 0;
    static_cur_ = r;
    static_end_ = r + n;
    a = (static_cur_ + align - 1) & ~(align - 1);
  }
  static_cur_ = a + size;
  return a;
}

bool Process::init_address_space(std::string* error) {
  uint64_t window = is64_ ? (64ull << 30) : (4ull << 30);
  uint64_t user_max = is64_ ? window : 0xFFFE0000ull;
  if (!mem_.init(window, 0x10000, user_max)) { *error = "cannot reserve guest address space"; return false; }
  // Thunk area: host bridge entry points.
  thunk_base_ = mem_.reserve(kThunkBase, kThunkCap * 16, kProtR | kProtX, "thunks");
  if (!thunk_base_) { *error = "cannot reserve thunk area"; return false; }
  mem_.commit(thunk_base_, kThunkCap * 16, kProtR | kProtW | kProtX);
  mem_.fill(thunk_base_, 0xCC, kThunkCap * 16);
  mem_.protect(thunk_base_, kThunkCap * 16, kProtR | kProtX, nullptr);
  thunk_cap_ = kThunkCap;
  thunks_.reserve(1024);
  return_sentinel_ = add_thunk("<runtime>", "<return-to-host>", nullptr, 0);
  // KUSER_SHARED_DATA
  shared_data_ = mem_.reserve(kSharedData, 0x1000, kProtR, "shared-data");
  if (shared_data_) {
    mem_.commit(shared_data_, 0x1000, kProtR | kProtW);
    mem_.write<uint32_t>(shared_data_ + 0x26C, 10);   // NtMajorVersion
    mem_.write<uint32_t>(shared_data_ + 0x270, 0);    // NtMinorVersion
    mem_.write<uint32_t>(shared_data_ + 0x004, 0x0FA00000);  // TickCountMultiplier
    mem_.write<uint16_t>(shared_data_ + 0x02C, 0x8664);      // ImageNumberLow
    mem_.write<uint16_t>(shared_data_ + 0x02E, 0x8664);
    update_shared_data();
    mem_.protect(shared_data_, 0x1000, kProtR, nullptr);
  }
  heap_ = std::make_unique<GuestHeap>(mem_);
  interp_ = std::make_unique<Interpreter>(mem_, this);
  mem_.set_code_write_hook([this](uint64_t page) { interp_->invalidate_page(page); });
  return true;
}

void Process::update_shared_data() {
  if (!shared_data_) return;
  uint64_t t = tick_ms();
  uint8_t* p = mem_.host(shared_data_);
  // TickCount (KSYSTEM_TIME at 0x320) and TickCountLowDeprecated (0x0)
  uint32_t lo = static_cast<uint32_t>(t), hi = static_cast<uint32_t>(t >> 32);
  std::memcpy(p + 0x320, &lo, 4);
  std::memcpy(p + 0x324, &hi, 4);
  std::memcpy(p + 0x328, &hi, 4);
  std::memcpy(p + 0x0, &lo, 4);
  uint64_t interrupt = t * 10000;  // 100ns units
  uint32_t ilo = static_cast<uint32_t>(interrupt), ihi = static_cast<uint32_t>(interrupt >> 32);
  std::memcpy(p + 0x8, &ilo, 4);
  std::memcpy(p + 0xC, &ihi, 4);
  std::memcpy(p + 0x10, &ihi, 4);
}

uint64_t Process::add_thunk(const std::string& dll, const std::string& name, ShimFn fn, uint16_t pop_bytes) {
  std::lock_guard<std::recursive_mutex> lk(load_mu_);
  if (thunks_.size() >= thunk_cap_) return 0;
  thunks_.push_back(Thunk{dll, name, fn, pop_bytes});
  return thunk_base_ + (thunks_.size() - 1) * 16;
}

Module* Process::make_shim_module(const ShimModuleDef* def) {
  auto m = std::make_unique<Module>();
  m->name = def->name;
  m->is_shim = true;
  // A small fake image so HMODULE values are real, readable guest addresses.
  uint64_t base = mem_.reserve(0, 0x10000, kProtR, std::string("shim:") + def->name);
  mem_.commit(base, 0x1000, kProtR | kProtW);
  const char mz[2] = {'M', 'Z'};
  mem_.write_bytes(base, mz, 2);
  mem_.protect(base, 0x1000, kProtR, nullptr);
  m->base = base;
  m->size = 0x10000;
  for (const auto& e : def->exports) {
    uint64_t va;
    if (e.kind == ShimKind::Data) {
      va = alloc_static(std::max<uint32_t>(e.data_size, 8));
      if (e.data_init) e.data_init(*this, va);
    } else {
      va = add_thunk(def->name, e.name, e.fn, e.x86_pop_bytes);
    }
    m->exports[e.name] = va;
    if (e.ordinal) m->exports_ord[e.ordinal] = va;
  }
  Module* raw = m.get();
  modules_.push_back(std::move(m));
  return raw;
}

Module* Process::map_pe(const std::string& host_path, const std::string& name, bool is_exe, std::string* error) {
  std::vector<uint8_t> bytes;
  if (!read_file(host_path, &bytes)) { *error = "cannot read " + host_path; return nullptr; }
  std::string perr;
  auto hash = Sha256::of(bytes.data(), bytes.size());
  auto img = PeImage::parse(std::move(bytes), &perr);
  if (!img) { *error = name + ": " + perr; return nullptr; }
  if (img->is64 != is64_) { *error = name + ": architecture differs from the EXE"; return nullptr; }
  if (img->dirs[kDirClr].rva) { *error = name + ": .NET assemblies are not supported"; return nullptr; }

  uint64_t size = (img->size_of_image + kGuestPage - 1) & ~(kGuestPage - 1);
  uint64_t base = mem_.reserve(img->image_base, size, kProtR, name);
  std::vector<PeReloc> relocs;
  if (!img->relocations(&relocs, &perr)) { *error = name + ": " + perr; return nullptr; }
  if (!base) {
    if (img->relocs_stripped() || (relocs.empty() && img->dirs[kDirBaseReloc].size == 0)) {
      *error = strfmt("%s: preferred base 0x%llx is occupied and the image has no relocations", name.c_str(),
                      (unsigned long long)img->image_base);
      return nullptr;
    }
    base = mem_.reserve(0, size, kProtR, name, kAllocGranularity, false);
    if (!base) { *error = name + ": out of guest address space"; return nullptr; }
  }
  mem_.commit(base, size, kProtR | kProtW);
  mem_.poke_bytes(base, img->file.data(), std::min<uint64_t>(img->size_of_headers, img->file.size()));
  for (auto& s : img->sections)
    if (s.raw_size) mem_.poke_bytes(base + s.vaddr, img->file.data() + s.raw_off, s.raw_size);
  int64_t delta = static_cast<int64_t>(base - img->image_base);
  if (delta) {
    for (auto& r : relocs) {
      if (r.type == 3) {
        uint32_t v = mem_.read<uint32_t>(base + r.rva);
        mem_.write<uint32_t>(base + r.rva, static_cast<uint32_t>(v + delta));
      } else {
        uint64_t v = mem_.read<uint64_t>(base + r.rva);
        mem_.write<uint64_t>(base + r.rva, v + delta);
      }
    }
    // keep the in-memory header consistent with the actual base
    uint32_t lfanew = mem_.read<uint32_t>(base + 0x3c);
    if (is64_) mem_.write<uint64_t>(base + lfanew + 24 + 24, base);
    else mem_.write<uint32_t>(base + lfanew + 24 + 28, static_cast<uint32_t>(base));
  }
  if (!is64_ && is_exe && !img->nx_compat()) mem_.set_exec_requires_x(false);

  auto m = std::make_unique<Module>();
  m->name = ascii_lower(name);
  m->host_path = host_path;
  m->is_exe = is_exe;
  m->base = base;
  m->size = size;
  m->entry = img->entry_rva ? base + img->entry_rva : 0;
  m->image_hash = hash;
  std::vector<PeExport> exps;
  std::string dll_name;
  if (!img->exports(&exps, &dll_name, &perr)) { *error = name + ": " + perr; return nullptr; }
  for (auto& e : exps) {
    if (!e.forwarder.empty()) {
      if (!e.name.empty()) m->forwarders[e.name] = e.forwarder;
      m->forwarders_ord[e.ordinal] = e.forwarder;
      continue;
    }
    if (!e.name.empty()) m->exports[e.name] = base + e.rva;
    m->exports_ord[e.ordinal] = base + e.rva;
  }
  if (!img->tls(&m->tls, &perr)) { *error = name + ": " + perr; return nullptr; }
  if (m->tls.start_va || m->tls.callbacks_va) {
    m->tls.start_va += delta; m->tls.end_va += delta; m->tls.index_va += delta;
    if (m->tls.callbacks_va) m->tls.callbacks_va += delta;
  }
  Module* raw = m.get();
  modules_.push_back(std::move(m));
  AW_INFO("mapped %s at 0x%llx (%s)", raw->name.c_str(), (unsigned long long)base, delta ? "relocated" : "preferred base");

  if (!link_module(raw, *img, error)) return nullptr;

  // Final section protections (after the IAT has been written).
  mem_.protect(base, std::max<uint64_t>(kGuestPage, img->size_of_headers), kProtR, nullptr);
  for (auto& s : img->sections) {
    uint64_t span = (std::max(s.vsize, s.raw_size) + kGuestPage - 1) & ~(kGuestPage - 1);
    if (span) mem_.protect(base + s.vaddr, span, section_prot(s.characteristics), nullptr);
  }
  setup_tls(raw);
  return raw;
}

Module* Process::resolve_dll(const std::string& requested, std::string* error) {
  std::string key = dll_key(requested);
  if (auto t = apiset_target(key); !t.empty()) key = t;
  if (Module* m = module_by_name(key)) return m;
  if (const ShimModuleDef* def = find_shim_module(key)) return make_shim_module(def);
  // Look for the DLL next to the EXE, then in the game root (case-insensitive).
  Vfs::Resolved r;
  uint32_t err = 0;
  std::string exe_dir = vfs_.exe_guest_path().substr(0, vfs_.exe_guest_path().rfind('\\'));
  for (const std::string& dir : {exe_dir, std::string("C:\\Game")}) {
    if (vfs_.resolve(dir + "\\" + base_name(requested), false, false, &r, &err) && r.exists && !r.is_dir) {
      return map_pe(r.host, key, false, error);
    }
  }
  if (opts_.strict) {
    *error = "missing DLL: " + key;
    return nullptr;
  }
  // Non-strict: an empty module whose imports become reporting thunks.
  static ShimModuleDef* empty = nullptr;
  (void)empty;
  auto m = std::make_unique<Module>();
  m->name = key;
  m->is_shim = true;
  Module* raw = m.get();
  modules_.push_back(std::move(m));
  AW_WARN("DLL %s not found and not implemented; calls into it will stop the game with a report", key.c_str());
  return raw;
}

uint64_t Process::resolve_export(Module* m, const std::string& name, uint16_t ordinal, int depth) {
  if (depth > 8) return 0;
  if (!name.empty()) {
    auto it = m->exports.find(name);
    if (it != m->exports.end()) return it->second;
    auto fw = m->forwarders.find(name);
    if (fw != m->forwarders.end()) {
      auto dot = fw->second.find('.');
      std::string err;
      Module* t = resolve_dll(fw->second.substr(0, dot), &err);
      if (!t) return 0;
      std::string fn = fw->second.substr(dot + 1);
      if (!fn.empty() && fn[0] == '#') return resolve_export(t, "", static_cast<uint16_t>(atoi(fn.c_str() + 1)), depth + 1);
      return resolve_export(t, fn, 0, depth + 1);
    }
    return 0;
  }
  auto it = m->exports_ord.find(ordinal);
  if (it != m->exports_ord.end()) return it->second;
  auto fw = m->forwarders_ord.find(ordinal);
  if (fw != m->forwarders_ord.end()) {
    auto dot = fw->second.find('.');
    std::string err;
    Module* t = resolve_dll(fw->second.substr(0, dot), &err);
    return t ? resolve_export(t, fw->second.substr(dot + 1), 0, depth + 1) : 0;
  }
  return 0;
}

bool Process::link_module(Module* m, const PeImage& img, std::string* error) {
  std::vector<PeImportDll> imps;
  std::string perr;
  if (!img.imports(&imps, &perr)) { *error = m->name + ": " + perr; return false; }
  for (auto& dll : imps) {
    Module* dep = resolve_dll(dll.dll, error);
    if (!dep) return false;
    for (auto& f : dll.funcs) {
      uint64_t va = resolve_export(dep, f.name, f.ordinal);
      std::string fname = f.name.empty() ? strfmt("#%u", f.ordinal) : f.name;
      if (!va) {
        std::string label = dep->name + "!" + fname;
        missing_imports_.push_back(label);
        if (opts_.strict) { *error = "unimplemented import " + label; return false; }
        va = add_thunk(dep->name, fname, nullptr, 0);
      }
      uint64_t slot = m->base + f.iat_rva;
      if (is64_) mem_.write<uint64_t>(slot, va);
      else mem_.write<uint32_t>(slot, static_cast<uint32_t>(va));
    }
  }
  return true;
}

int32_t Process::tls_alloc() {
  std::lock_guard<std::recursive_mutex> lk(load_mu_);
  for (size_t i = 0; i < 64; ++i) {
    if (i >= tls_used_.size()) tls_used_.resize(i + 1, false);
    if (!tls_used_[i]) { tls_used_[i] = true; return static_cast<int32_t>(i); }
  }
  return -1;
}

bool Process::tls_free(uint32_t slot) {
  std::lock_guard<std::recursive_mutex> lk(load_mu_);
  if (slot >= tls_used_.size() || !tls_used_[slot]) return false;
  tls_used_[slot] = false;
  return true;
}

bool Process::setup_tls(Module* m) {
  if (!m->tls.start_va && !m->tls.callbacks_va && !m->tls.index_va) return true;
  m->tls_slot = next_tls_slot_++;
  if (m->tls.index_va) mem_.write<uint32_t>(m->tls.index_va, static_cast<uint32_t>(m->tls_slot));
  if (m->tls.callbacks_va) {
    for (int i = 0; i < 64; ++i) {
      uint64_t cb = is64_ ? mem_.read<uint64_t>(m->tls.callbacks_va + 8 * i) : mem_.read<uint32_t>(m->tls.callbacks_va + 4 * i);
      if (!cb) break;
      m->tls_callbacks.push_back(cb);
    }
  }
  return true;
}

void Process::init_tls_for_thread(CpuState& c) {
  // ThreadLocalStoragePointer: array of per-module TLS blocks.
  uint64_t arr = heap_->alloc(64 * 8, true);
  for (auto& mp : modules_) {
    Module* m = mp.get();
    if (m->tls_slot < 0) continue;
    uint64_t tsize = m->tls.end_va - m->tls.start_va;
    uint64_t block = heap_->alloc(tsize + m->tls.zero_fill + 16, true);
    if (tsize) {
      std::vector<uint8_t> tmp(tsize);
      mem_.read_bytes(m->tls.start_va, tmp.data(), tsize);
      mem_.write_bytes(block, tmp.data(), tsize);
    }
    if (is64_) mem_.write<uint64_t>(arr + 8 * m->tls_slot, block);
    else mem_.write<uint32_t>(arr + 4 * m->tls_slot, static_cast<uint32_t>(block));
  }
  if (is64_) mem_.write<uint64_t>(c.teb + 0x58, arr);
  else mem_.write<uint32_t>(c.teb + 0x2C, static_cast<uint32_t>(arr));
}

bool Process::init_thread_block(CpuState& c, uint64_t stack_reserve) {
  stack_reserve = std::max<uint64_t>(stack_reserve, 1ull << 20);
  stack_reserve = (stack_reserve + kAllocGranularity - 1) & ~(kAllocGranularity - 1);
  uint64_t stack = mem_.reserve(0, stack_reserve, kProtR | kProtW, "stack", kAllocGranularity, true);
  if (!stack) return false;
  // Commit everything except a guard page at the bottom.
  mem_.commit(stack + kGuestPage, stack_reserve - kGuestPage, kProtR | kProtW);
  uint64_t top = stack + stack_reserve;
  uint64_t teb = mem_.reserve(0, 0x2000, kProtR | kProtW, "teb");
  mem_.commit(teb, 0x2000, kProtR | kProtW);
  c.teb = teb;
  c.is64 = is64_;
  c.thread_id = next_tid_ += 4;
  if (is64_) {
    mem_.write<uint64_t>(teb + 0x00, 0);
    mem_.write<uint64_t>(teb + 0x08, top);
    mem_.write<uint64_t>(teb + 0x10, stack + kGuestPage);
    mem_.write<uint64_t>(teb + 0x30, teb);
    mem_.write<uint64_t>(teb + 0x40, 0x100);
    mem_.write<uint64_t>(teb + 0x48, c.thread_id);
    mem_.write<uint64_t>(teb + 0x60, peb_);
    c.gs_base = teb;
    c.r[RSP] = top - 0x28;
  } else {
    mem_.write<uint32_t>(teb + 0x00, 0xFFFFFFFFu);
    mem_.write<uint32_t>(teb + 0x04, static_cast<uint32_t>(top));
    mem_.write<uint32_t>(teb + 0x08, static_cast<uint32_t>(stack + kGuestPage));
    mem_.write<uint32_t>(teb + 0x18, static_cast<uint32_t>(teb));
    mem_.write<uint32_t>(teb + 0x20, 0x100);
    mem_.write<uint32_t>(teb + 0x24, c.thread_id);
    mem_.write<uint32_t>(teb + 0x30, static_cast<uint32_t>(peb_));
    c.fs_base = teb;
    c.r[RSP] = top - 0x10;
  }
  return true;
}

std::string Process::command_line() const {
  auto quote = [](const std::string& s) {
    return s.find(' ') != std::string::npos ? "\"" + s + "\"" : s;
  };
  std::string cl = quote(vfs_.exe_guest_path());
  for (auto& a : opts_.args) cl += " " + quote(a);
  return cl;
}

void Process::setup_peb() {
  peb_ = alloc_static(0x1000, 0x1000);
  uint64_t ldr = alloc_static(0x100, 16);
  uint64_t params = alloc_static(0x400, 16);
  std::string cl = command_line();
  std::u16string clw = utf8_to_utf16(cl);
  std::u16string imgw = utf8_to_utf16(vfs_.exe_guest_path());
  std::u16string cwdw = utf8_to_utf16(vfs_.cwd() + "\\");
  cmdline_a_ = alloc_static(cl.size() + 1);
  mem_.write_bytes(cmdline_a_, cl.c_str(), cl.size() + 1);
  auto put_w = [&](const std::u16string& s) {
    uint64_t a = alloc_static((s.size() + 1) * 2);
    mem_.write_bytes(a, s.c_str(), (s.size() + 1) * 2);
    return a;
  };
  cmdline_w_ = put_w(clw);
  uint64_t imgp = put_w(imgw), cwdp = put_w(cwdw);
  auto ustr = [&](uint64_t at, const std::u16string& s, uint64_t buf) {
    mem_.write<uint16_t>(at, static_cast<uint16_t>(s.size() * 2));
    mem_.write<uint16_t>(at + 2, static_cast<uint16_t>(s.size() * 2 + 2));
    if (is64_) mem_.write<uint64_t>(at + 8, buf);
    else mem_.write<uint32_t>(at + 4, static_cast<uint32_t>(buf));
  };
  auto wp = [&](uint64_t at, uint64_t v) {
    if (is64_) mem_.write<uint64_t>(at, v); else mem_.write<uint32_t>(at, static_cast<uint32_t>(v));
  };
  if (is64_) {
    wp(peb_ + 0x10, exe_ ? exe_->base : 0);
    wp(peb_ + 0x18, ldr);
    wp(peb_ + 0x20, params);
    mem_.write<uint32_t>(peb_ + 0xB8, 4);
    mem_.write<uint32_t>(peb_ + 0x118, 10);
    mem_.write<uint32_t>(peb_ + 0x11C, 0);
    mem_.write<uint16_t>(peb_ + 0x120, 19045);
    mem_.write<uint32_t>(peb_ + 0x124, 2);
    mem_.write<uint32_t>(ldr, 0x58);
    mem_.write<uint8_t>(ldr + 4, 1);
    for (uint64_t off : {0x10ull, 0x20ull, 0x30ull}) { wp(ldr + off, ldr + off); wp(ldr + off + 8, ldr + off); }
    ustr(params + 0x38, cwdw, cwdp);
    ustr(params + 0x60, imgw, imgp);
    ustr(params + 0x70, clw, cmdline_w_);
  } else {
    wp(peb_ + 0x08, exe_ ? exe_->base : 0);
    wp(peb_ + 0x0C, ldr);
    wp(peb_ + 0x10, params);
    mem_.write<uint32_t>(peb_ + 0x64, 4);
    mem_.write<uint32_t>(peb_ + 0xA4, 10);
    mem_.write<uint32_t>(peb_ + 0xA8, 0);
    mem_.write<uint16_t>(peb_ + 0xAC, 19045);
    mem_.write<uint32_t>(peb_ + 0xB0, 2);
    mem_.write<uint32_t>(ldr, 0x30);
    mem_.write<uint8_t>(ldr + 4, 1);
    for (uint64_t off : {0x0Cull, 0x14ull, 0x1Cull}) { wp(ldr + off, ldr + off); wp(ldr + off + 4, ldr + off); }
    ustr(params + 0x24, cwdw, cwdp);
    ustr(params + 0x38, imgw, imgp);
    ustr(params + 0x40, clw, cmdline_w_);
  }
}

bool Process::load(std::string* error) {
  std::vector<uint8_t> head;
  if (!read_file(opts_.exe_host_path, &head)) { *error = "cannot read " + opts_.exe_host_path; return false; }
  std::string perr;
  auto img = PeImage::parse(std::move(head), &perr);
  if (!img) { *error = perr; return false; }
  if (img->is_dll) { *error = "the selected file is a DLL, not an executable"; return false; }
  if (img->subsystem != 2 && img->subsystem != 3) {
    *error = strfmt("unsupported PE subsystem %u (only Windows GUI/console programs)", img->subsystem);
    return false;
  }
  is64_ = img->is64;
  if (!init_address_space(error)) return false;
  std::string rel = opts_.exe_host_path;
  if (rel.rfind(opts_.game_root, 0) == 0) rel = rel.substr(opts_.game_root.size());
  while (!rel.empty() && rel[0] == '/') rel.erase(0, 1);
  vfs_.init(opts_.game_root, opts_.save_root, rel);
  // PEB and main thread first: DllMain/TLS callbacks of dependencies need them.
  cpu_ = std::make_unique<CpuState>();
  cpu_->is64 = is64_;
  setup_peb();
  if (!init_thread_block(*cpu_, img->stack_reserve)) { *error = "cannot allocate the main thread stack"; return false; }
  // Process heap handle lives in the PEB.
  {
    uint64_t heap_handle = alloc_static(16);
    if (is64_) mem_.write<uint64_t>(peb_ + 0x30, heap_handle);
    else mem_.write<uint32_t>(peb_ + 0x18, static_cast<uint32_t>(heap_handle));
  }
  exe_ = map_pe(opts_.exe_host_path, base_name(opts_.exe_host_path), true, error);
  if (!exe_) return false;
  if (is64_) mem_.write<uint64_t>(peb_ + 0x10, exe_->base);
  else mem_.write<uint32_t>(peb_ + 0x08, static_cast<uint32_t>(exe_->base));
  init_tls_for_thread(*cpu_);
  if (!missing_imports_.empty()) {
    AW_WARN("%zu imports have no implementation yet:", missing_imports_.size());
    for (auto& s : missing_imports_) AW_WARN("  missing import %s", s.c_str());
  }
  return true;
}

uint64_t Process::call_guest(uint64_t fn, const std::vector<uint64_t>& args) {
  CpuState& c = *cpu_;
  uint64_t saved_rip = c.rip;
  uint64_t sp0 = c.r[RSP];
  if (is64_) {
    uint64_t nstack = std::max<size_t>(args.size(), 4);
    uint64_t sp = (sp0 - 8 * nstack - 64) & ~15ull;
    uint64_t call_sp = sp - 8;
    for (size_t i = 4; i < args.size(); ++i) mem_.write<uint64_t>(call_sp + 8 + 8 * i, args[i]);
    static const int regs[4] = {RCX, RDX, R8, R9};
    for (size_t i = 0; i < args.size() && i < 4; ++i) c.r[regs[i]] = args[i];
    mem_.write<uint64_t>(call_sp, return_sentinel_);
    c.r[RSP] = call_sp;
  } else {
    uint64_t sp = sp0 & 0xffffffffu;
    sp = (sp - 4 * args.size()) & ~15ull;  // keep 16-byte alignment at the call like MSVC/GCC expect
    for (size_t i = 0; i < args.size(); ++i) mem_.write<uint32_t>(sp + 4 * i, static_cast<uint32_t>(args[i]));
    sp -= 4;
    mem_.write<uint32_t>(sp, static_cast<uint32_t>(return_sentinel_));
    c.r[RSP] = sp;
  }
  c.rip = fn;
  interp_->run(c, return_sentinel_, opts_.max_insns);
  if (c.rip != return_sentinel_) throw CpuException{0xC0000420 /*assertion: insn limit*/, c.rip};
  uint64_t rv = is64_ ? c.r[RAX] : (c.r[RAX] & 0xffffffffu);
  c.r[RSP] = sp0;
  c.rip = saved_rip;
  return rv;
}

void Process::dispatch(CpuState& c) {
  uint64_t idx = (c.rip - thunk_base_) / 16;
  if (idx >= thunks_.size() || (c.rip - thunk_base_) % 16) throw CpuException{kExcAccessViolation, c.rip, c.rip};
  const Thunk& t = thunks_[idx];
  uint64_t sp = c.sp();
  uint64_t ret = is64_ ? mem_.read<uint64_t>(sp) : mem_.read<uint32_t>(sp);
  if (!t.fn) throw UnimplementedImport{t.dll, t.name, ret};
  update_shared_data();
  CallCtx x{*this, c, mem_, ret};
  uint64_t rv = t.fn(x);
  if (is64_) {
    c.r[RAX] = rv;
    c.r[RSP] = sp + 8;
  } else {
    c.r[RAX] = rv & 0xffffffffu;
    c.r[RDX] = rv >> 32;
    c.r[RSP] = (sp + 4 + t.pop_bytes) & 0xffffffffu;
  }
  c.rip = ret;
}

Module* Process::load_library(const std::string& name) {
  std::lock_guard<std::recursive_mutex> lk(load_mu_);
  std::string err;
  size_t before = modules_.size();
  Module* m = resolve_dll(name, &err);
  if (!m || (m->is_shim && m->exports.empty() && !find_shim_module(m->name))) {
    last_error() = ERROR_MOD_NOT_FOUND;
    if (!err.empty()) AW_WARN("LoadLibrary(%s): %s", name.c_str(), err.c_str());
    return nullptr;
  }
  // Initialize newly mapped guest DLLs (TLS callbacks + DllMain).
  for (size_t i = before; i < modules_.size(); ++i) {
    Module* nm = modules_[i].get();
    if (nm->is_shim || nm->initialized || nm->is_exe) continue;
    nm->initialized = true;
    for (uint64_t cb : nm->tls_callbacks) call_guest(cb, {nm->base, 1, 0});
    if (nm->entry && !call_guest(nm->entry, {nm->base, 1, 0})) {
      last_error() = 1114;  // ERROR_DLL_INIT_FAILED
      return nullptr;
    }
  }
  return m;
}

uint64_t Process::get_proc_address(Module* m, const std::string& name, uint16_t ordinal) {
  uint64_t va = resolve_export(m, name, ordinal);
  if (!va) {
    AW_DEBUG("GetProcAddress(%s, %s) -> not found", m->name.c_str(), name.c_str());
    last_error() = ERROR_PROC_NOT_FOUND;
  }
  return va;
}

void Process::exit_process(uint32_t code) { throw ProcessExit{code}; }

void Process::capture_crash(const std::string& kind, const std::string& msg, uint64_t rip) {
  crash_.kind = kind;
  crash_.message = msg;
  crash_.rip = rip;
  crash_.location = describe(rip);
  crash_.disasm = Interpreter::disasm(mem_, rip, is64_);
  CpuState& c = *cpu_;
  static const char* n64[] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                              "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
  std::string regs;
  int n = is64_ ? 16 : 8;
  for (int i = 0; i < n; ++i)
    regs += strfmt("%s=%0*llx ", is64_ ? n64[i] : (std::string("e") + (n64[i] + 1)).c_str(), is64_ ? 16 : 8,
                   (unsigned long long)c.r[i]);
  regs += strfmt("flags=%llx", (unsigned long long)c.rflags);
  crash_.registers = regs;
  AW_ERROR("guest stopped: %s: %s at %s [%s]", kind.c_str(), msg.c_str(), crash_.location.c_str(), crash_.disasm.c_str());
  AW_ERROR("  %s", regs.c_str());
}

int64_t Process::guarded(const std::function<uint64_t()>& fn, bool* ok) {
  *ok = false;
  try {
    uint64_t v = fn();
    *ok = true;
    return static_cast<int64_t>(v);
  } catch (const ProcessExit& e) {
    *ok = true;
    throw;
  } catch (const UnsupportedInstruction& u) {
    capture_crash("unsupported-instruction", u.text, u.rip);
  } catch (const UnimplementedImport& u) {
    capture_crash("unimplemented-import", u.dll + "!" + u.func + " called from " + describe(u.caller), cpu_->rip);
  } catch (const CpuException& e) {
    capture_crash("cpu-exception", strfmt("exception 0x%08x", e.code), e.rip);
  } catch (const GuestFault& f) {
    capture_crash("access-violation", strfmt("%s of 0x%llx", f.access == kAccWrite ? "write" : f.access == kAccExec ? "execute" : "read",
                                             (unsigned long long)f.addr),
                  cpu_->rip);
  }
  return -1;
}

int64_t Process::run() {
  bool ok = false;
  try {
    // DLLs in load order (dependencies are mapped before their importers).
    for (auto& mp : modules_) {
      Module* m = mp.get();
      if (m->is_shim || m->is_exe || m->initialized) continue;
      m->initialized = true;
      for (uint64_t cb : m->tls_callbacks) {
        guarded([&] { return call_guest(cb, {m->base, 1, 0}); }, &ok);
        if (!ok) return -1;
      }
      if (m->entry) {
        int64_t r = guarded([&] { return call_guest(m->entry, {m->base, 1, 0}); }, &ok);
        if (!ok) return -1;
        if (!r) { capture_crash("dll-init-failed", m->name + " DllMain returned FALSE", m->entry); return -1; }
      }
    }
    for (uint64_t cb : exe_->tls_callbacks) {
      guarded([&] { return call_guest(cb, {exe_->base, 1, 0}); }, &ok);
      if (!ok) return -1;
    }
    int64_t r = guarded([&] { return call_guest(exe_->entry, {}); }, &ok);
    if (!ok) return -1;
    return static_cast<uint32_t>(r);
  } catch (const ProcessExit& e) {
    return e.code;
  }
}

}  // namespace aw
