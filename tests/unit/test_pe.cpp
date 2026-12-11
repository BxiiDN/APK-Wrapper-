// PE parser/loader tests: valid fixtures parse with the expected metadata and
// malformed images are rejected with a reason instead of being "fixed".
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include "runtime/memory/guest_memory.h"
#include "runtime/pe/pe_image.h"
#include "test_framework.h"

namespace {
std::vector<uint8_t> load(const std::string& p) {
  std::ifstream f(p, std::ios::binary);
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), {});
}
template <class T> void put(std::vector<uint8_t>& b, size_t off, T v) { std::memcpy(&b[off], &v, sizeof(T)); }
template <class T> T get(const std::vector<uint8_t>& b, size_t off) { T v; std::memcpy(&v, &b[off], sizeof(T)); return v; }
bool rejects(std::vector<uint8_t> b, const char* why) {
  std::string err;
  auto img = aw::PeImage::parse(std::move(b), &err);
  if (img) { fprintf(stderr, "  accepted malformed image (%s)\n", why); return false; }
  return !err.empty();
}
}  // namespace

#ifdef AW_FIXTURE_DIR
AW_TEST(pe_parse_fixtures) {
  for (const char* arch : {"x86", "x64"}) {
    auto bytes = load(std::string(AW_FIXTURE_DIR) + "/hello_" + arch + ".exe");
    AW_CHECK(!bytes.empty());
    std::string err;
    auto img = aw::PeImage::parse(bytes, &err);
    AW_CHECK_MSG(img.has_value(), err);
    bool is64 = std::string(arch) == "x64";
    AW_CHECK(img->is64 == is64);
    AW_CHECK(img->machine == (is64 ? 0x8664 : 0x14c));
    AW_CHECK(!img->is_dll);
    AW_CHECK(img->entry_rva != 0);
    std::vector<aw::PeImportDll> imps;
    AW_CHECK_MSG(img->imports(&imps, &err), err);
    bool k32 = false, crt = false;
    for (auto& d : imps) {
      std::string n = d.dll;
      for (auto& c : n) c = static_cast<char>(tolower(c));
      k32 |= n == "kernel32.dll";
      crt |= n == "msvcrt.dll";
    }
    AW_CHECK(k32 && crt);
    std::vector<aw::PeReloc> rel;
    AW_CHECK_MSG(img->relocations(&rel, &err), err);
    AW_CHECK(!rel.empty());  // mingw builds are /DYNAMICBASE
    aw::PeTls tls;
    AW_CHECK_MSG(img->tls(&tls, &err), err);
    AW_CHECK(tls.callbacks_va != 0);  // the mingw CRT registers a TLS callback
  }
}

AW_TEST(pe_rejects_malformed) {
  auto good = load(std::string(AW_FIXTURE_DIR) + "/hello_x64.exe");
  AW_CHECK(!good.empty());
  uint32_t lfanew = get<uint32_t>(good, 0x3c);
  size_t coff = lfanew + 4, opt = coff + 20;
  uint16_t opt_size = get<uint16_t>(good, coff + 16);
  size_t sec = opt + opt_size;
  { auto b = good; b[0] = 'X'; AW_CHECK(rejects(b, "bad MZ")); }
  { auto b = good; put<uint32_t>(b, 0x3c, 0x7fffffff); AW_CHECK(rejects(b, "lfanew out of range")); }
  { auto b = good; b[lfanew] = 'X'; AW_CHECK(rejects(b, "bad PE signature")); }
  { auto b = good; put<uint16_t>(b, coff, 0x14c); AW_CHECK(rejects(b, "machine/magic mismatch")); }
  { auto b = good; put<uint16_t>(b, coff, 0xaa64); AW_CHECK(rejects(b, "arm64 machine")); }
  { auto b = good; put<uint16_t>(b, opt, 0x999); AW_CHECK(rejects(b, "unknown magic")); }
  { auto b = good; put<uint16_t>(b, coff + 2, 0); AW_CHECK(rejects(b, "zero sections")); }
  { auto b = good; put<uint16_t>(b, coff + 2, 500); AW_CHECK(rejects(b, "too many sections")); }
  { auto b = good; put<uint32_t>(b, opt + 32, 0x1001); AW_CHECK(rejects(b, "non power-of-two alignment")); }
  { auto b = good; put<uint32_t>(b, opt + 56, 0x100); AW_CHECK(rejects(b, "SizeOfImage too small")); }
  { auto b = good; put<uint32_t>(b, opt + 16, 0x7ffffff0); AW_CHECK(rejects(b, "entry outside image")); }
  { auto b = good; put<uint64_t>(b, opt + 24, 0x140001234ull); AW_CHECK(rejects(b, "unaligned ImageBase")); }
  { auto b = good; put<uint32_t>(b, sec + 20, 0x7fff0000); AW_CHECK(rejects(b, "section raw data beyond file")); }
  { auto b = good; put<uint32_t>(b, sec + 40 + 12, get<uint32_t>(b, sec + 12)); AW_CHECK(rejects(b, "overlapping sections")); }
  { auto b = good; b.resize(0x80); AW_CHECK(rejects(b, "truncated")); }
  { auto b = good; b.resize(sec + 10); AW_CHECK(rejects(b, "section table truncated")); }
  // Directory decoders: imports pointing outside the file must fail, not crash.
  {
    auto b = good;
    std::string err;
    auto img = aw::PeImage::parse(b, &err);
    AW_CHECK(img.has_value());
    img->dirs[aw::kDirImport].rva = 0x7ffff000;
    std::vector<aw::PeImportDll> imps;
    AW_CHECK(!img->imports(&imps, &err));
  }
}
#endif

AW_TEST(guest_memory_protection) {
  aw::GuestMemory m;
  AW_CHECK(m.init(1ull << 32, 0x10000, 0x7fff0000));
  uint64_t a = m.reserve(0, 0x20000, aw::kProtR | aw::kProtW, "t");
  AW_CHECK(a && (a & 0xffff) == 0);
  bool faulted = false;
  try { m.read<uint32_t>(a); } catch (const aw::GuestFault&) { faulted = true; }
  AW_CHECK(faulted);  // reserved but not committed
  AW_CHECK(m.commit(a, 0x2000, aw::kProtR | aw::kProtW));
  m.write<uint32_t>(a + 0xffe, 0x11223344);  // crosses a page boundary inside the commit
  AW_CHECK(m.read<uint32_t>(a + 0xffe) == 0x11223344);
  faulted = false;
  try { m.write<uint32_t>(a + 0x1ffe, 1); } catch (const aw::GuestFault&) { faulted = true; }
  AW_CHECK(faulted);  // runs past the committed range
  AW_CHECK(m.protect(a + 0x1000, 0x1000, aw::kProtR, nullptr));
  faulted = false;
  try { m.write<uint8_t>(a + 0x1000, 1); } catch (const aw::GuestFault& f) { faulted = f.access == aw::kAccWrite; }
  AW_CHECK(faulted);
  faulted = false;
  try { m.write<uint32_t>(a + 0xffe, 1); } catch (const aw::GuestFault&) { faulted = true; }
  AW_CHECK(faulted);  // straddles into the read-only page
  faulted = false;
  try { m.read<uint8_t>((1ull << 32) + 5); } catch (const aw::GuestFault&) { faulted = true; }
  AW_CHECK(faulted);
  AW_CHECK(m.decommit(a, 0x1000));
  faulted = false;
  try { m.read<uint8_t>(a); } catch (const aw::GuestFault&) { faulted = true; }
  AW_CHECK(faulted);
  AW_CHECK(m.release(a));
  AW_CHECK(!m.release(a));
  AW_CHECK(m.reserve(a, 0x10000, aw::kProtR, "again") == a);
}
