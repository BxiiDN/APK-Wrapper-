#include "heap.h"

#include <cstring>

namespace aw {

namespace {
constexpr uint64_t kAlign = 16;
constexpr uint64_t kArena = 16ull << 20;
constexpr uint64_t kLarge = 1ull << 20;
uint64_t round_up(uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); }
}  // namespace

GuestHeap::GuestHeap(GuestMemory& m) : m_(m) {}

void GuestHeap::insert_free(uint64_t a, uint64_t n) {
  // coalesce with neighbours
  auto next = free_.find(a + n);
  if (next != free_.end()) {
    n += next->second;
    erase_free(next->first, next->second);
  }
  auto it = free_.lower_bound(a);
  if (it != free_.begin()) {
    auto prev = std::prev(it);
    if (prev->first + prev->second == a) {
      a = prev->first;
      n += prev->second;
      erase_free(prev->first, prev->second);
    }
  }
  free_[a] = n;
  free_by_size_.emplace(n, a);
}

void GuestHeap::erase_free(uint64_t a, uint64_t n) {
  free_.erase(a);
  auto range = free_by_size_.equal_range(n);
  for (auto it = range.first; it != range.second; ++it)
    if (it->second == a) { free_by_size_.erase(it); break; }
}

bool GuestHeap::grow(uint64_t min) {
  uint64_t size = min > kArena ? round_up(min, kAllocGranularity) : kArena;
  uint64_t a = m_.reserve(0, size, kProtR | kProtW, "heap");
  if (!a) return false;
  if (!m_.commit(a, size, kProtR | kProtW)) return false;
  insert_free(a, size);
  return true;
}

uint64_t GuestHeap::alloc(uint64_t size, bool zero) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  uint64_t n = round_up(size ? size : 1, kAlign);
  if (n < size) return 0;
  if (n >= kLarge) {
    uint64_t a = m_.reserve(0, n, kProtR | kProtW, "heap-large");
    if (!a || !m_.commit(a, n, kProtR | kProtW)) return 0;
    large_[a] = n;
    requested_[a] = size;
    live_ += n;
    return a;  // fresh pages are already zero
  }
  auto it = free_by_size_.lower_bound(n);
  if (it == free_by_size_.end()) {
    if (!grow(n)) return 0;
    it = free_by_size_.lower_bound(n);
    if (it == free_by_size_.end()) return 0;
  }
  uint64_t a = it->second, bn = it->first;
  erase_free(a, bn);
  if (bn > n) insert_free(a + n, bn - n);
  used_[a] = n;
  requested_[a] = size;
  live_ += n;
  if (zero) std::memset(m_.host(a), 0, n);
  return a;
}

bool GuestHeap::free(uint64_t p) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  auto it = used_.find(p);
  if (it != used_.end()) {
    uint64_t n = it->second;
    used_.erase(it);
    requested_.erase(p);
    live_ -= n;
    insert_free(p, n);
    return true;
  }
  auto lt = large_.find(p);
  if (lt != large_.end()) {
    live_ -= lt->second;
    m_.release(p);
    large_.erase(lt);
    requested_.erase(p);
    return true;
  }
  return false;
}

int64_t GuestHeap::size_of(uint64_t p) const {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  auto it = requested_.find(p);
  return it == requested_.end() ? -1 : static_cast<int64_t>(it->second);
}

uint64_t GuestHeap::realloc(uint64_t p, uint64_t size, bool zero_new) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  if (!p) return alloc(size, zero_new);
  int64_t old = size_of(p);
  if (old < 0) return 0;
  uint64_t q = alloc(size, false);
  if (!q) return 0;
  uint64_t keep = std::min<uint64_t>(static_cast<uint64_t>(old), size);
  std::memmove(m_.host(q), m_.host(p), keep);
  if (zero_new && size > keep) std::memset(m_.host(q + keep), 0, size - keep);
  free(p);
  return q;
}

}  // namespace aw
