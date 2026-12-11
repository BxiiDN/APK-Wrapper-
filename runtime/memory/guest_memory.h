#pragma once
// Guest virtual address space.
//
// The guest sees Windows-style 4 KiB pages. The host page size may be 4 KiB or
// 16 KiB (Android 15+ devices), so guest protections are tracked in software and
// never rely on host mprotect granularity. Guest addresses are offsets into one
// host reservation; host pointers are never exposed to guest code.
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace aw {

constexpr uint64_t kGuestPage = 0x1000;
constexpr uint64_t kAllocGranularity = 0x10000;

enum : uint8_t {
  kProtR = 1,
  kProtW = 2,
  kProtX = 4,
  kPageCommitted = 8,
  kPageReserved = 16,
  kPageGuard = 32,
  kPageCode = 64,  // decoded/translated code lives here; writes invalidate caches
};

enum AccessKind : uint8_t { kAccRead = kProtR, kAccWrite = kProtW, kAccExec = kProtX };

struct GuestFault {
  uint64_t addr;
  uint8_t access;
};

struct MemRegion {
  uint64_t alloc_base = 0;
  uint64_t size = 0;
  uint8_t alloc_prot = 0;
  std::string tag;
};

class GuestMemory {
 public:
  GuestMemory() = default;
  ~GuestMemory();
  GuestMemory(const GuestMemory&) = delete;
  GuestMemory& operator=(const GuestMemory&) = delete;

  // Reserve the whole guest window. 4 GiB for 32-bit guests, larger for 64-bit.
  bool init(uint64_t window_size, uint64_t user_min, uint64_t user_max);
  uint64_t window() const { return size_; }
  uint64_t user_max() const { return user_max_; }

  // When false, readable pages are also executable (legacy non-NX 32-bit images).
  void set_exec_requires_x(bool v) { exec_requires_x_ = v; }

  // --- Windows-like virtual memory operations (all addresses are guest VA) ---
  // Returns guest base or 0. If addr != 0 the range must be free.
  uint64_t reserve(uint64_t addr, uint64_t size, uint8_t prot, const std::string& tag,
                   uint64_t align = kAllocGranularity, bool top_down = false);
  bool commit(uint64_t va, uint64_t size, uint8_t prot);
  bool decommit(uint64_t va, uint64_t size);
  bool release(uint64_t alloc_base);
  bool protect(uint64_t va, uint64_t size, uint8_t prot, uint8_t* old_prot);
  bool query(uint64_t va, MemRegion* region, uint8_t* page_flags) const;
  const MemRegion* region_of(uint64_t va) const;

  uint8_t page_flags(uint64_t va) const { return va < size_ ? pages_[va >> 12] : 0; }
  bool check(uint64_t va, uint64_t len, uint8_t access) const;

  // Raw host pointer for a validated range (used by bridges after check()).
  uint8_t* host(uint64_t va) const { return base_ + va; }
  uint8_t* host_checked(uint64_t va, uint64_t len, uint8_t access);

  template <class T>
  T read(uint64_t va) const {
    if (__builtin_expect(fast_ok(va, sizeof(T), kAccRead), 1)) {
      T v;
      std::memcpy(&v, base_ + va, sizeof(T));
      return v;
    }
    throw GuestFault{va, kAccRead};
  }
  template <class T>
  void write(uint64_t va, T v) {
    if (__builtin_expect(fast_ok(va, sizeof(T), kAccWrite), 1)) {
      if (__builtin_expect(((pages_[va >> 12] | pages_[(va + sizeof(T) - 1) >> 12]) & kPageCode) != 0, 0))
        on_code_write(va, sizeof(T));
      std::memcpy(base_ + va, &v, sizeof(T));
      return;
    }
    throw GuestFault{va, kAccWrite};
  }
  void read_bytes(uint64_t va, void* dst, uint64_t len) const;
  void write_bytes(uint64_t va, const void* src, uint64_t len);
  void fill(uint64_t va, uint8_t value, uint64_t len);
  // Fetch instruction bytes; returns number of bytes available (stops at a non-executable page).
  size_t fetch(uint64_t va, uint8_t* dst, size_t len) const;

  std::string read_cstr(uint64_t va, size_t max = 1 << 20) const;
  std::u16string read_wstr(uint64_t va, size_t max = 1 << 20) const;

  // Loader-only writes that ignore guest protection (still bounds/commit checked).
  void poke_bytes(uint64_t va, const void* src, uint64_t len);

  void mark_code(uint64_t va);
  using CodeWriteHook = std::function<void(uint64_t page_va)>;
  void set_code_write_hook(CodeWriteHook hook) { code_hook_ = std::move(hook); }

  uint64_t committed_bytes() const { return committed_; }

 private:
  bool fast_ok(uint64_t va, uint64_t n, uint8_t acc) const {
    if (va >= size_ || n > size_ - va) return false;
    uint8_t need = (acc == kAccExec && !exec_requires_x_) ? kAccRead : acc;
    uint8_t a = pages_[va >> 12], b = pages_[(va + n - 1) >> 12];
    return (a & b & kPageCommitted) && ((a & b & need) == need) && !((a | b) & kPageGuard);
  }
  void on_code_write(uint64_t va, uint64_t len);
  bool range_free(uint64_t va, uint64_t size) const;
  void host_commit(uint64_t va, uint64_t size);
  void host_release(uint64_t va, uint64_t size);

  uint8_t* base_ = nullptr;
  uint64_t size_ = 0;
  uint64_t user_min_ = 0x10000;
  uint64_t user_max_ = 0;
  uint64_t host_page_ = 4096;
  bool exec_requires_x_ = true;
  std::vector<uint8_t> pages_;
  std::map<uint64_t, MemRegion> regions_;  // keyed by alloc_base
  mutable std::recursive_mutex mu_;
  CodeWriteHook code_hook_;
  uint64_t committed_ = 0;
};

}  // namespace aw
