#include "handles.h"

#include <unistd.h>

namespace aw {

void FileObject::close_fd() {
  ::close(fd);
  fd = -1;
  if (delete_on_close && !host_path.empty()) ::unlink(host_path.c_str());
}

uint64_t HandleTable::add(std::shared_ptr<KObject> obj) {
  std::lock_guard<std::mutex> lk(mu_);
  uint64_t h = next_;
  next_ += 4;
  table_[h] = std::move(obj);
  return h;
}

std::shared_ptr<KObject> HandleTable::get(uint64_t h) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = table_.find(h & 0xffffffffull);
  return it == table_.end() ? nullptr : it->second;
}

bool HandleTable::close(uint64_t h) {
  std::lock_guard<std::mutex> lk(mu_);
  return table_.erase(h & 0xffffffffull) != 0;
}

uint64_t HandleTable::duplicate(uint64_t h) {
  auto o = get(h);
  if (!o) return 0;
  return add(o);
}

size_t HandleTable::count() const {
  std::lock_guard<std::mutex> lk(mu_);
  return table_.size();
}

}  // namespace aw
