#include "guest_memory.h"

#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>

#include "../common/log.h"

namespace aw {

namespace {
uint64_t align_down(uint64_t v, uint64_t a) { return v & ~(a - 1); }
uint64_t align_up(uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); }
}  // namespace

GuestMemory::~GuestMemory() {
  if (base_) munmap(base_, size_);
}

bool GuestMemory::init(uint64_t window_size, uint64_t user_min, uint64_t user_max) {
  host_page_ = static_cast<uint64_t>(sysconf(_SC_PAGESIZE));
  if (host_page_ < kGuestPage || (host_page_ & (host_page_ - 1))) {
    AW_ERROR("unsupported host page size %llu", (unsigned long long)host_page_);
    return false;
  }
  void* p = mmap(nullptr, window_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (p == MAP_FAILED) {
    AW_ERROR("guest window reservation of %llu bytes failed", (unsigned long long)window_size);
    return false;
  }
  base_ = static_cast<uint8_t*>(p);
  size_ = window_size;
  user_min_ = user_min;
  user_max_ = std::min(user_max, window_size);
  pages_.assign(window_size / kGuestPage, 0);
  AW_DEBUG("guest window %llu MiB, host page %llu", (unsigned long long)(window_size >> 20),
           (unsigned long long)host_page_);
  return true;
}

bool GuestMemory::range_free(uint64_t va, uint64_t size) const {
  if (va < user_min_ || va + size > user_max_ || va + size < va) return false;
  for (uint64_t p = va; p < va + size; p += kGuestPage)
    if (pages_[p >> 12] & kPageReserved) return false;
  return true;
}

uint64_t GuestMemory::reserve(uint64_t addr, uint64_t size, uint8_t prot, const std::string& tag,
                              uint64_t align, bool top_down) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  if (size == 0) return 0;
  size = align_up(size, kGuestPage);
  uint64_t va = 0;
  if (addr) {
    va = align_down(addr, kGuestPage);
    if (!range_free(va, size)) return 0;
  } else if (!top_down) {
    for (uint64_t c = align_up(user_min_, align); c + size <= user_max_; c += align) {
      if (range_free(c, size)) { va = c; break; }
      // skip quickly past the blocking region
      const MemRegion* r = region_of(c);
      if (r) c = align_up(r->alloc_base + r->size, align) - align;
    }
  } else {
    uint64_t c = align_down(user_max_ - size, align);
    for (; c >= user_min_; c -= align) {
      if (range_free(c, size)) { va = c; break; }
      if (c < align) break;
    }
  }
  if (!va) return 0;
  for (uint64_t p = va; p < va + size; p += kGuestPage) pages_[p >> 12] = kPageReserved;
  regions_[va] = MemRegion{va, size, prot, tag};
  return va;
}

const MemRegion* GuestMemory::region_of(uint64_t va) const {
  auto it = regions_.upper_bound(va);
  if (it == regions_.begin()) return nullptr;
  --it;
  if (va >= it->second.alloc_base && va < it->second.alloc_base + it->second.size) return &it->second;
  return nullptr;
}

void GuestMemory::host_commit(uint64_t va, uint64_t size) {
  uint64_t s = align_down(va, host_page_), e = align_up(va + size, host_page_);
  if (mprotect(base_ + s, e - s, PROT_READ | PROT_WRITE) != 0) {
    AW_ERROR("host mprotect failed for guest %llx", (unsigned long long)va);
  }
}

void GuestMemory::host_release(uint64_t va, uint64_t size) {
  // Only give back host pages whose guest pages are all unreserved.
  uint64_t s = align_down(va, host_page_), e = align_up(va + size, host_page_);
  for (uint64_t hp = s; hp < e; hp += host_page_) {
    bool used = false;
    for (uint64_t g = hp; g < hp + host_page_; g += kGuestPage)
      if (pages_[g >> 12] & kPageReserved) { used = true; break; }
    if (!used) {
      madvise(base_ + hp, host_page_, MADV_DONTNEED);
      mprotect(base_ + hp, host_page_, PROT_NONE);
    }
  }
}

bool GuestMemory::commit(uint64_t va, uint64_t size, uint8_t prot) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  uint64_t s = align_down(va, kGuestPage), e = align_up(va + size, kGuestPage);
  if (e > size_ || s >= e) return false;
  for (uint64_t p = s; p < e; p += kGuestPage)
    if (!(pages_[p >> 12] & kPageReserved)) return false;
  host_commit(s, e - s);
  for (uint64_t p = s; p < e; p += kGuestPage) {
    uint8_t& f = pages_[p >> 12];
    if (!(f & kPageCommitted)) committed_ += kGuestPage;
    f = static_cast<uint8_t>(kPageReserved | kPageCommitted | (prot & (kProtR | kProtW | kProtX | kPageGuard)) |
                             (f & kPageCode));
  }
  return true;
}

bool GuestMemory::decommit(uint64_t va, uint64_t size) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  uint64_t s = align_down(va, kGuestPage), e = align_up(va + size, kGuestPage);
  if (e > size_) return false;
  for (uint64_t p = s; p < e; p += kGuestPage) {
    uint8_t& f = pages_[p >> 12];
    if (!(f & kPageReserved)) return false;
    if (f & kPageCommitted) {
      if (f & kPageCode) on_code_write(p, kGuestPage);
      std::memset(base_ + p, 0, kGuestPage);
      committed_ -= kGuestPage;
    }
    f = kPageReserved;
  }
  return true;
}

bool GuestMemory::release(uint64_t alloc_base) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  auto it = regions_.find(alloc_base);
  if (it == regions_.end()) return false;
  uint64_t s = it->second.alloc_base, n = it->second.size;
  for (uint64_t p = s; p < s + n; p += kGuestPage) {
    uint8_t& f = pages_[p >> 12];
    if (f & kPageCommitted) {
      if (f & kPageCode) on_code_write(p, kGuestPage);
      std::memset(base_ + p, 0, kGuestPage);
      committed_ -= kGuestPage;
    }
    f = 0;
  }
  regions_.erase(it);
  host_release(s, n);
  return true;
}

bool GuestMemory::protect(uint64_t va, uint64_t size, uint8_t prot, uint8_t* old_prot) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  uint64_t s = align_down(va, kGuestPage), e = align_up(va + size, kGuestPage);
  if (e > size_ || s >= e) return false;
  for (uint64_t p = s; p < e; p += kGuestPage)
    if (!(pages_[p >> 12] & kPageCommitted)) return false;
  if (old_prot) *old_prot = pages_[s >> 12] & (kProtR | kProtW | kProtX | kPageGuard);
  for (uint64_t p = s; p < e; p += kGuestPage) {
    uint8_t& f = pages_[p >> 12];
    f = static_cast<uint8_t>((f & (kPageReserved | kPageCommitted | kPageCode)) |
                             (prot & (kProtR | kProtW | kProtX | kPageGuard)));
  }
  return true;
}

bool GuestMemory::query(uint64_t va, MemRegion* region, uint8_t* flags) const {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  if (va >= size_) return false;
  if (flags) *flags = pages_[va >> 12];
  const MemRegion* r = region_of(va);
  if (region) *region = r ? *r : MemRegion{};
  return true;
}

bool GuestMemory::check(uint64_t va, uint64_t len, uint8_t access) const {
  if (len == 0) return va <= size_;
  if (va >= size_ || len > size_ - va) return false;
  uint8_t need = (access == kAccExec && !exec_requires_x_) ? kAccRead : access;
  for (uint64_t p = align_down(va, kGuestPage); p < va + len; p += kGuestPage) {
    uint8_t f = pages_[p >> 12];
    if (!(f & kPageCommitted) || (f & need) != need || (f & kPageGuard)) return false;
  }
  return true;
}

uint8_t* GuestMemory::host_checked(uint64_t va, uint64_t len, uint8_t access) {
  if (!check(va, len, access)) throw GuestFault{va, access};
  if (access & kAccWrite) {
    for (uint64_t p = align_down(va, kGuestPage); p < va + len; p += kGuestPage)
      if (pages_[p >> 12] & kPageCode) on_code_write(p, kGuestPage);
  }
  return base_ + va;
}

void GuestMemory::read_bytes(uint64_t va, void* dst, uint64_t len) const {
  if (!check(va, len, kAccRead)) throw GuestFault{va, kAccRead};
  std::memcpy(dst, base_ + va, len);
}

void GuestMemory::write_bytes(uint64_t va, const void* src, uint64_t len) {
  std::memcpy(host_checked(va, len, kAccWrite), src, len);
}

void GuestMemory::fill(uint64_t va, uint8_t value, uint64_t len) {
  std::memset(host_checked(va, len, kAccWrite), value, len);
}

size_t GuestMemory::fetch(uint64_t va, uint8_t* dst, size_t len) const {
  size_t n = 0;
  while (n < len) {
    uint64_t a = va + n;
    if (!fast_ok(a, 1, kAccExec)) break;
    uint64_t page_end = align_down(a, kGuestPage) + kGuestPage;
    size_t chunk = std::min<uint64_t>(len - n, page_end - a);
    std::memcpy(dst + n, base_ + a, chunk);
    n += chunk;
  }
  return n;
}

std::string GuestMemory::read_cstr(uint64_t va, size_t max) const {
  std::string s;
  for (size_t i = 0; i < max; ++i) {
    char c = read<char>(va + i);
    if (!c) break;
    s.push_back(c);
  }
  return s;
}

std::u16string GuestMemory::read_wstr(uint64_t va, size_t max) const {
  std::u16string s;
  for (size_t i = 0; i < max; ++i) {
    char16_t c = read<char16_t>(va + 2 * i);
    if (!c) break;
    s.push_back(c);
  }
  return s;
}

void GuestMemory::poke_bytes(uint64_t va, const void* src, uint64_t len) {
  if (va >= size_ || len > size_ - va) throw GuestFault{va, kAccWrite};
  for (uint64_t p = align_down(va, kGuestPage); p < va + len; p += kGuestPage)
    if (!(pages_[p >> 12] & kPageCommitted)) throw GuestFault{p, kAccWrite};
  std::memcpy(base_ + va, src, len);
}

void GuestMemory::mark_code(uint64_t va) {
  if (va < size_) pages_[va >> 12] |= kPageCode;
}

void GuestMemory::on_code_write(uint64_t va, uint64_t len) {
  for (uint64_t p = align_down(va, kGuestPage); p < va + len; p += kGuestPage) {
    if (pages_[p >> 12] & kPageCode) {
      pages_[p >> 12] &= static_cast<uint8_t>(~kPageCode);
      if (code_hook_) code_hook_(p);
    }
  }
}

}  // namespace aw
