#pragma once
// A guest Windows process: address space, loaded modules, thunk table,
// threads' CPU state, handles, heap and the virtual file system.
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "../cpu/cpu_state.h"
#include "../cpu/interp.h"
#include "../memory/guest_memory.h"
#include "../pe/pe_image.h"
#include "../win32/shim.h"
#include "heap.h"
#include "handles.h"
#include "vfs.h"

namespace aw {

struct Module {
  std::string name;       // lower-case file name, e.g. "game.exe"
  std::string host_path;  // empty for shim modules
  bool is_shim = false;
  bool is_exe = false;
  uint64_t base = 0;
  uint64_t size = 0;
  uint64_t entry = 0;
  std::unordered_map<std::string, uint64_t> exports;  // name -> VA
  std::unordered_map<uint16_t, uint64_t> exports_ord;
  std::unordered_map<std::string, std::string> forwarders;
  std::unordered_map<uint16_t, std::string> forwarders_ord;
  PeTls tls;
  int32_t tls_slot = -1;
  std::vector<uint64_t> tls_callbacks;
  bool initialized = false;
  std::vector<uint8_t> image_hash;  // SHA-256 of the file (for caches/manifests)
};

struct CrashReport {
  std::string kind;      // "unsupported-instruction", "access-violation", "unimplemented-import", ...
  std::string message;
  uint64_t rip = 0;
  std::string location;  // module+rva
  std::string disasm;
  std::string registers;
};

struct ProcessOptions {
  std::string exe_host_path;          // host path of the EXE (inside game_root)
  std::string game_root;              // host directory mapped as the game's install folder
  std::string save_root;              // host directory for user-profile paths (saves/config)
  std::vector<std::string> args;      // argv[1..]
  std::function<void(int fd, const char* data, size_t len)> console;  // guest stdout/stderr
  bool strict = false;                // stop on first unimplemented import at load time
  uint64_t max_insns = ~0ull;         // safety limit for tests
};

class Process : public ThunkDispatcher {
 public:
  explicit Process(ProcessOptions opts);
  ~Process() override;

  // Load and link the EXE and its dependencies. Returns false with a reason.
  bool load(std::string* error);
  // Run TLS callbacks, DLL entry points and the EXE entry point. Returns the exit code.
  // On a guest crash returns a negative value; details in crash().
  int64_t run();

  bool is64() const { return is64_; }
  GuestMemory& mem() { return mem_; }
  Interpreter& interp() { return *interp_; }
  const ProcessOptions& options() const { return opts_; }
  const CrashReport& crash() const { return crash_; }
  const std::vector<std::string>& missing_imports() const { return missing_imports_; }
  std::vector<Module*> modules();
  Module* main_module() { return exe_; }
  Module* module_by_name(const std::string& name);
  Module* module_at(uint64_t va);
  std::string describe(uint64_t va);

  // ---- used by shims ----
  CpuState& cpu() { return *cpu_; }
  GuestHeap& heap() { return *heap_; }
  HandleTable& handles() { return handles_; }
  Vfs& vfs() { return vfs_; }
  uint32_t& last_error();
  uint64_t peb() const { return peb_; }
  uint64_t teb() const { return cpu_->teb; }
  uint64_t command_line_a() const { return cmdline_a_; }
  uint64_t command_line_w() const { return cmdline_w_; }
  std::string command_line() const;
  // Dynamic loading (LoadLibrary): returns module or nullptr with last_error set.
  Module* load_library(const std::string& name);
  uint64_t get_proc_address(Module* m, const std::string& name, uint16_t ordinal);
  // Allocate a small block of guest memory that lives for the whole process.
  uint64_t alloc_static(uint64_t size, uint64_t align = 16);
  // Call guest code from a shim (callbacks, entry points). Arguments are
  // passed with the guest's default convention (x86: stack, callee may pop;
  // x64: Microsoft ABI). Returns RAX/EAX.
  uint64_t call_guest(uint64_t fn, const std::vector<uint64_t>& args);
  // TLS slots (TlsAlloc)
  int32_t tls_alloc();
  bool tls_free(uint32_t slot);
  uint64_t tick_ms() const;
  void update_shared_data();
  [[noreturn]] void exit_process(uint32_t code);

  // Per-process state owned by shim modules (created on first use, destroyed
  // with the process).
  template <class T>
  T& ext(const char* key) {
    std::lock_guard<std::recursive_mutex> lk(load_mu_);
    auto& slot = ext_[key];
    if (!slot) slot = std::make_shared<T>();
    return *static_cast<T*>(slot.get());
  }

  // ThunkDispatcher
  bool is_thunk(uint64_t rip) const override { return rip >= thunk_base_ && rip < thunk_base_ + thunk_cap_ * 16; }
  void dispatch(CpuState& cpu) override;

 private:
  struct Thunk {
    std::string dll;
    std::string name;
    ShimFn fn = nullptr;
    uint16_t pop_bytes = 0;
  };
  bool init_address_space(std::string* error);
  Module* map_pe(const std::string& host_path, const std::string& name, bool is_exe, std::string* error);
  bool link_module(Module* m, const PeImage& img, std::string* error);
  Module* resolve_dll(const std::string& name, std::string* error);
  Module* make_shim_module(const ShimModuleDef* def);
  uint64_t add_thunk(const std::string& dll, const std::string& name, ShimFn fn, uint16_t pop_bytes);
  uint64_t resolve_export(Module* m, const std::string& name, uint16_t ordinal, int depth = 0);
  bool setup_tls(Module* m);
  bool init_thread_block(CpuState& c, uint64_t stack_reserve);
  void setup_peb();
  void init_tls_for_thread(CpuState& c);
  void capture_crash(const std::string& kind, const std::string& msg, uint64_t rip);
  int64_t guarded(const std::function<uint64_t()>& fn, bool* ok);

  ProcessOptions opts_;
  bool is64_ = false;
  GuestMemory mem_;
  std::unique_ptr<Interpreter> interp_;
  std::unique_ptr<CpuState> cpu_;
  std::unique_ptr<GuestHeap> heap_;
  HandleTable handles_;
  Vfs vfs_;
  std::vector<std::unique_ptr<Module>> modules_;
  Module* exe_ = nullptr;
  std::vector<Thunk> thunks_;
  uint64_t thunk_base_ = 0;
  uint64_t thunk_cap_ = 0;
  uint64_t return_sentinel_ = 0;
  uint64_t static_cur_ = 0, static_end_ = 0;
  uint64_t peb_ = 0;
  uint64_t cmdline_a_ = 0, cmdline_w_ = 0;
  uint64_t shared_data_ = 0;
  std::vector<std::string> missing_imports_;
  CrashReport crash_;
  std::vector<bool> tls_used_;
  std::recursive_mutex load_mu_;
  uint64_t start_ms_ = 0;
  std::string load_error_;
  int32_t next_tls_slot_ = 0;
  std::unordered_map<std::string, std::shared_ptr<void>> ext_;
  uint32_t next_tid_ = 0x1000;
};

uint64_t host_now_ms();

}  // namespace aw
