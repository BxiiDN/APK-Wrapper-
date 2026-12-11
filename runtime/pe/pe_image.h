#pragma once
// Read-only PE32 / PE32+ parser. Every offset and RVA is bounds-checked; images
// that are inconsistent are rejected with a reason instead of being "fixed up".
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace aw {

enum PeDir {
  kDirExport = 0, kDirImport = 1, kDirResource = 2, kDirException = 3, kDirSecurity = 4,
  kDirBaseReloc = 5, kDirDebug = 6, kDirTls = 9, kDirLoadConfig = 10, kDirBoundImport = 11,
  kDirIat = 12, kDirDelayImport = 13, kDirClr = 14,
};

struct PeSection {
  std::string name;
  uint32_t vaddr = 0, vsize = 0, raw_off = 0, raw_size = 0, characteristics = 0;
};

struct PeDataDir { uint32_t rva = 0, size = 0; };

struct PeImport {
  std::string name;       // empty if by ordinal
  uint16_t ordinal = 0;   // valid if name empty
  uint16_t hint = 0;
  uint32_t iat_rva = 0;   // where the resolved address is written
};

struct PeImportDll {
  std::string dll;
  std::vector<PeImport> funcs;
  bool delay = false;
};

struct PeExport {
  std::string name;  // may be empty (ordinal-only)
  uint16_t ordinal = 0;
  uint32_t rva = 0;
  std::string forwarder;  // "DLL.Func" or "DLL.#12"
};

struct PeReloc { uint32_t rva; uint8_t type; };

struct PeTls {
  uint64_t start_va = 0, end_va = 0, index_va = 0, callbacks_va = 0;
  uint32_t zero_fill = 0, characteristics = 0;
};

class PeImage {
 public:
  static std::optional<PeImage> parse(std::vector<uint8_t> file, std::string* error);

  bool is64 = false;
  bool is_dll = false;
  uint16_t machine = 0;
  uint16_t characteristics = 0;
  uint16_t subsystem = 0;
  uint16_t dll_characteristics = 0;
  uint64_t image_base = 0;
  uint32_t size_of_image = 0;
  uint32_t size_of_headers = 0;
  uint32_t entry_rva = 0;
  uint32_t section_alignment = 0;
  uint32_t file_alignment = 0;
  uint64_t stack_reserve = 0, stack_commit = 0, heap_reserve = 0, heap_commit = 0;
  uint32_t checksum = 0;
  std::vector<PeSection> sections;
  PeDataDir dirs[16];
  std::vector<uint8_t> file;

  bool relocs_stripped() const { return characteristics & 0x0001; }
  bool large_address_aware() const { return characteristics & 0x0020; }
  bool nx_compat() const { return dll_characteristics & 0x0100; }
  bool dynamic_base() const { return dll_characteristics & 0x0040; }

  // RVA -> file offset for data that lives in the file; nullopt if outside raw data.
  std::optional<uint32_t> rva_to_offset(uint32_t rva, uint32_t len = 1) const;
  const PeSection* section_of(uint32_t rva) const;
  // Bounded string read from file by RVA.
  std::optional<std::string> string_at(uint32_t rva, size_t max = 4096) const;

  // Directory decoders operate on the file bytes (pre-mapping).
  bool imports(std::vector<PeImportDll>* out, std::string* error) const;
  bool exports(std::vector<PeExport>* out, std::string* dll_name, std::string* error) const;
  bool relocations(std::vector<PeReloc>* out, std::string* error) const;
  bool tls(PeTls* out, std::string* error) const;

 private:
  template <class T> bool read_at(uint64_t off, T* v) const;
  template <class T> bool read_rva(uint32_t rva, T* v) const;
};

const char* pe_machine_name(uint16_t machine);

}  // namespace aw
