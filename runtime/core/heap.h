#pragma once
// Guest heap (HeapAlloc / malloc). Blocks live in guest memory; bookkeeping is
// host-side so guest buffer overruns cannot corrupt allocator metadata.
#include <cstdint>
#include <map>
#include <mutex>

#include "../memory/guest_memory.h"

namespace aw {

class GuestHeap {
 public:
  explicit GuestHeap(GuestMemory& m);
  uint64_t alloc(uint64_t size, bool zero);
  bool free(uint64_t p);
  uint64_t realloc(uint64_t p, uint64_t size, bool zero_new);
  int64_t size_of(uint64_t p) const;  // -1 if p is not a live block
  uint64_t live_bytes() const { return live_; }

 private:
  bool grow(uint64_t min);
  void insert_free(uint64_t a, uint64_t n);
  void erase_free(uint64_t a, uint64_t n);

  GuestMemory& m_;
  mutable std::recursive_mutex mu_;
  std::map<uint64_t, uint64_t> used_;     // addr -> rounded size
  std::map<uint64_t, uint64_t> requested_;  // addr -> requested size
  std::map<uint64_t, uint64_t> free_;     // addr -> size
  std::multimap<uint64_t, uint64_t> free_by_size_;
  std::map<uint64_t, uint64_t> large_;    // dedicated regions
  uint64_t live_ = 0;
};

}  // namespace aw
