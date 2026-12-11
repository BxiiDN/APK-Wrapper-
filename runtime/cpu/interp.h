#pragma once
// Reference x86/x64 interpreter.
//
// Role in the runtime: (1) correctness oracle for the AArch64 translator,
// (2) fallback executor in hybrid mode for code the AOT pass did not cover.
// Every unimplemented instruction raises UnsupportedInstruction with its
// address and disassembly; nothing is skipped.
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "cpu_state.h"

namespace aw {

class GuestMemory;

class ThunkDispatcher {
 public:
  virtual ~ThunkDispatcher() = default;
  // Host bridge entry points live in a reserved guest range.
  virtual bool is_thunk(uint64_t rip) const = 0;
  virtual void dispatch(CpuState& cpu) = 0;
};

struct DecodedInsn;

class Interpreter {
 public:
  Interpreter(GuestMemory& mem, ThunkDispatcher* thunks);
  ~Interpreter();

  // Runs until rip == stop_rip or max_insns executed. Returns true if stop_rip reached.
  // Guest-visible problems propagate as exceptions (GuestFault, CpuException,
  // UnsupportedInstruction, or whatever the thunk dispatcher throws).
  bool run(CpuState& cpu, uint64_t stop_rip, uint64_t max_insns = ~0ull);
  void step(CpuState& cpu);

  void invalidate_page(uint64_t page_va);
  size_t cached_insns() const { return cache_.size(); }
  // Mnemonic text -> count of executions that hit "unsupported".
  const std::map<std::string, uint64_t>& unsupported_stats() const { return unsupported_; }

  // Disassemble one instruction for diagnostics.
  static std::string disasm(GuestMemory& mem, uint64_t addr, bool is64);

 private:
  const DecodedInsn& decode(CpuState& cpu, uint64_t rip);
  void exec(CpuState& cpu, const DecodedInsn& d);

  GuestMemory& mem_;
  ThunkDispatcher* thunks_;
  std::unordered_map<uint64_t, std::unique_ptr<DecodedInsn>> cache_;
  std::unordered_map<uint64_t, std::vector<uint64_t>> page_index_;
  std::vector<std::unique_ptr<DecodedInsn>> graveyard_;
  std::map<std::string, uint64_t> unsupported_;
};

}  // namespace aw
