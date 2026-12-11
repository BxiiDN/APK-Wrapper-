#pragma once
#include <cstdint>
#include <cstdio>
#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace aw {

struct KObject {
  enum class Type { File, Console, Event, Mutex, Semaphore, Thread, Process, FindFile, Mapping, Module, Other };
  explicit KObject(Type t) : type(t) {}
  virtual ~KObject() = default;
  Type type;
};

struct FileObject : KObject {
  FileObject() : KObject(Type::File) {}
  ~FileObject() override { if (fd >= 0) close_fd(); }
  void close_fd();
  int fd = -1;
  std::string host_path;
  std::string guest_path;
  bool append = false;
  bool delete_on_close = false;
};

struct ConsoleObject : KObject {
  explicit ConsoleObject(int which) : KObject(Type::Console), fd(which) {}
  int fd;  // 0 stdin, 1 stdout, 2 stderr
};

class HandleTable {
 public:
  uint64_t add(std::shared_ptr<KObject> obj);
  std::shared_ptr<KObject> get(uint64_t h) const;
  template <class T>
  std::shared_ptr<T> get_as(uint64_t h, KObject::Type t) const {
    auto o = get(h);
    if (!o || o->type != t) return nullptr;
    return std::static_pointer_cast<T>(o);
  }
  bool close(uint64_t h);
  uint64_t duplicate(uint64_t h);
  size_t count() const;

 private:
  mutable std::mutex mu_;
  std::map<uint64_t, std::shared_ptr<KObject>> table_;
  uint64_t next_ = 0x100;
};

}  // namespace aw
