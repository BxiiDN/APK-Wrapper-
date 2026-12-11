#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace aw {

class Sha256 {
 public:
  Sha256();
  void update(const void* data, size_t len);
  std::vector<uint8_t> finish();
  static std::string hex(const std::vector<uint8_t>& digest);
  static std::vector<uint8_t> of(const void* data, size_t len);

 private:
  void block(const uint8_t* p);
  uint32_t h_[8];
  uint8_t buf_[64];
  size_t buf_len_ = 0;
  uint64_t total_ = 0;
};

}  // namespace aw
