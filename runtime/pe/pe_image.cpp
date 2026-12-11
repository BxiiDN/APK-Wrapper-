#include "pe_image.h"

#include <algorithm>
#include <cstring>

namespace aw {

namespace {
bool set_err(std::string* e, const std::string& m) {
  if (e) *e = m;
  return false;
}
bool is_pow2(uint32_t v) { return v && !(v & (v - 1)); }
uint32_t align_up32(uint64_t v, uint32_t a) { return static_cast<uint32_t>((v + a - 1) & ~uint64_t(a - 1)); }
}  // namespace

const char* pe_machine_name(uint16_t m) {
  switch (m) {
    case 0x14c: return "x86";
    case 0x8664: return "x64";
    case 0xaa64: return "arm64";
    case 0x1c4: return "armnt";
    default: return "unknown";
  }
}

template <class T>
bool PeImage::read_at(uint64_t off, T* v) const {
  if (off > file.size() || sizeof(T) > file.size() - off) return false;
  std::memcpy(v, file.data() + off, sizeof(T));
  return true;
}

template <class T>
bool PeImage::read_rva(uint32_t rva, T* v) const {
  auto off = rva_to_offset(rva, sizeof(T));
  return off && read_at(*off, v);
}

std::optional<PeImage> PeImage::parse(std::vector<uint8_t> bytes, std::string* error) {
  PeImage img;
  img.file = std::move(bytes);
  const auto& f = img.file;
  auto fail = [&](const std::string& m) -> std::optional<PeImage> {
    if (error) *error = m;
    return std::nullopt;
  };
  if (f.size() < 0x40 || f[0] != 'M' || f[1] != 'Z') return fail("missing MZ header");
  uint32_t lfanew;
  img.read_at(0x3c, &lfanew);
  if (lfanew < 0x40 || uint64_t(lfanew) + 24 > f.size()) return fail("e_lfanew out of range");
  if (std::memcmp(&f[lfanew], "PE\0\0", 4) != 0) return fail("missing PE signature");
  uint64_t coff = lfanew + 4;
  uint16_t nsec, opt_size;
  img.read_at(coff + 0, &img.machine);
  img.read_at(coff + 2, &nsec);
  img.read_at(coff + 16, &opt_size);
  img.read_at(coff + 18, &img.characteristics);
  uint64_t opt = coff + 20;
  uint16_t magic;
  if (!img.read_at(opt, &magic)) return fail("truncated optional header");
  if (magic == 0x10b) img.is64 = false;
  else if (magic == 0x20b) img.is64 = true;
  else return fail("unknown optional header magic");
  if (img.machine == 0x14c && img.is64) return fail("x86 machine with PE32+ header");
  if (img.machine == 0x8664 && !img.is64) return fail("x64 machine with PE32 header");
  if (img.machine != 0x14c && img.machine != 0x8664)
    return fail(std::string("unsupported machine: ") + pe_machine_name(img.machine));
  uint32_t min_opt = img.is64 ? 112 : 96;
  if (opt_size < min_opt || opt + opt_size > f.size()) return fail("optional header too small or truncated");
  img.is_dll = img.characteristics & 0x2000;
  img.read_at(opt + 16, &img.entry_rva);
  if (img.is64) {
    img.read_at(opt + 24, &img.image_base);
  } else {
    uint32_t b; img.read_at(opt + 28, &b); img.image_base = b;
  }
  img.read_at(opt + 32, &img.section_alignment);
  img.read_at(opt + 36, &img.file_alignment);
  img.read_at(opt + 56, &img.size_of_image);
  img.read_at(opt + 60, &img.size_of_headers);
  img.read_at(opt + 64, &img.checksum);
  img.read_at(opt + 68, &img.subsystem);
  img.read_at(opt + 70, &img.dll_characteristics);
  uint32_t ndirs;
  if (img.is64) {
    img.read_at(opt + 72, &img.stack_reserve);
    img.read_at(opt + 80, &img.stack_commit);
    img.read_at(opt + 88, &img.heap_reserve);
    img.read_at(opt + 96, &img.heap_commit);
    img.read_at(opt + 108, &ndirs);
  } else {
    uint32_t v;
    img.read_at(opt + 72, &v); img.stack_reserve = v;
    img.read_at(opt + 76, &v); img.stack_commit = v;
    img.read_at(opt + 80, &v); img.heap_reserve = v;
    img.read_at(opt + 84, &v); img.heap_commit = v;
    img.read_at(opt + 92, &ndirs);
  }
  if (!is_pow2(img.section_alignment) || !is_pow2(img.file_alignment) ||
      img.file_alignment > img.section_alignment)
    return fail("invalid section/file alignment");
  if (img.size_of_image == 0 || img.size_of_image > 0x7fffffff) return fail("invalid SizeOfImage");
  if (img.image_base & 0xffff) return fail("ImageBase not 64K aligned");
  uint64_t dir_off = opt + (img.is64 ? 112 : 96);
  ndirs = std::min<uint32_t>(ndirs, 16);
  if (dir_off + uint64_t(ndirs) * 8 > opt + opt_size) return fail("data directories exceed optional header");
  for (uint32_t i = 0; i < ndirs; ++i) {
    img.read_at(dir_off + i * 8, &img.dirs[i].rva);
    img.read_at(dir_off + i * 8 + 4, &img.dirs[i].size);
  }
  uint64_t sec_off = opt + opt_size;
  if (nsec == 0 || nsec > 96) return fail("invalid number of sections");
  if (sec_off + uint64_t(nsec) * 40 > f.size()) return fail("section table truncated");
  if (img.size_of_headers > f.size() || img.size_of_headers > img.size_of_image)
    return fail("SizeOfHeaders invalid");
  uint32_t image_end = align_up32(img.size_of_image, img.section_alignment);
  for (uint16_t i = 0; i < nsec; ++i) {
    uint64_t s = sec_off + i * 40ull;
    PeSection sec;
    char name[9] = {};
    std::memcpy(name, &f[s], 8);
    sec.name = name;
    img.read_at(s + 8, &sec.vsize);
    img.read_at(s + 12, &sec.vaddr);
    img.read_at(s + 16, &sec.raw_size);
    img.read_at(s + 20, &sec.raw_off);
    img.read_at(s + 36, &sec.characteristics);
    if (sec.raw_size == 0) sec.raw_off = 0;
    if (sec.raw_size) {
      if (sec.raw_off > f.size()) return fail("section " + sec.name + " raw data beyond file");
      if (uint64_t(sec.raw_off) + sec.raw_size > f.size()) {
        // tolerate file-alignment padding past EOF, nothing more
        if (uint64_t(sec.raw_off) + sec.raw_size - f.size() >= img.file_alignment)
          return fail("section " + sec.name + " raw data truncated");
        sec.raw_size = static_cast<uint32_t>(f.size() - sec.raw_off);
      }
    }
    uint32_t span = std::max(sec.vsize, sec.raw_size);
    if (sec.vsize == 0) sec.vsize = sec.raw_size;
    if (sec.vaddr < img.size_of_headers || uint64_t(sec.vaddr) + span > image_end)
      return fail("section " + sec.name + " outside image");
    if (sec.vaddr % img.section_alignment) return fail("section " + sec.name + " misaligned");
    img.sections.push_back(sec);
  }
  auto sorted = img.sections;
  std::sort(sorted.begin(), sorted.end(), [](auto& a, auto& b) { return a.vaddr < b.vaddr; });
  for (size_t i = 1; i < sorted.size(); ++i)
    if (uint64_t(sorted[i - 1].vaddr) + sorted[i - 1].vsize > sorted[i].vaddr)
      return fail("overlapping sections " + sorted[i - 1].name + "/" + sorted[i].name);
  if (img.entry_rva && img.entry_rva >= img.size_of_image) return fail("entry point outside image");
  return img;
}

const PeSection* PeImage::section_of(uint32_t rva) const {
  for (auto& s : sections)
    if (rva >= s.vaddr && rva < s.vaddr + std::max(s.vsize, s.raw_size)) return &s;
  return nullptr;
}

std::optional<uint32_t> PeImage::rva_to_offset(uint32_t rva, uint32_t len) const {
  if (uint64_t(rva) + len <= size_of_headers) return rva;
  const PeSection* s = section_of(rva);
  if (!s || !s->raw_size) return std::nullopt;
  uint64_t d = rva - s->vaddr;
  if (d + len > s->raw_size) return std::nullopt;
  return static_cast<uint32_t>(s->raw_off + d);
}

std::optional<std::string> PeImage::string_at(uint32_t rva, size_t max) const {
  auto off = rva_to_offset(rva, 1);
  if (!off) return std::nullopt;
  std::string s;
  for (size_t i = 0; i < max; ++i) {
    if (*off + i >= file.size()) return std::nullopt;
    char c = static_cast<char>(file[*off + i]);
    if (!c) return s;
    s.push_back(c);
  }
  return std::nullopt;
}

bool PeImage::imports(std::vector<PeImportDll>* out, std::string* error) const {
  out->clear();
  const uint32_t tsz = is64 ? 8 : 4;
  auto read_thunks = [&](uint32_t lookup_rva, uint32_t iat_rva, PeImportDll& dll) -> bool {
    for (uint32_t i = 0; i < 65536; ++i) {
      uint64_t v = 0;
      if (is64) { if (!read_rva(lookup_rva + i * 8, &v)) return set_err(error, "import thunk out of range"); }
      else { uint32_t v32; if (!read_rva(lookup_rva + i * 4, &v32)) return set_err(error, "import thunk out of range"); v = v32; }
      if (!v) return true;
      PeImport imp;
      imp.iat_rva = iat_rva + i * tsz;
      bool by_ord = is64 ? (v >> 63) : (v >> 31);
      if (by_ord) {
        imp.ordinal = static_cast<uint16_t>(v & 0xffff);
      } else {
        uint32_t hn = static_cast<uint32_t>(v & 0x7fffffff);
        if (!read_rva(hn, &imp.hint)) return set_err(error, "import name out of range");
        auto n = string_at(hn + 2, 512);
        if (!n || n->empty()) return set_err(error, "bad import name");
        imp.name = *n;
      }
      dll.funcs.push_back(std::move(imp));
    }
    return set_err(error, "unterminated import thunk list");
  };
  auto& d = dirs[kDirImport];
  if (d.rva && d.size) {
    for (uint32_t i = 0; i < 4096; ++i) {
      uint32_t desc[5];
      if (!read_rva(d.rva + i * 20, &desc)) return set_err(error, "import descriptor out of range");
      if (!desc[0] && !desc[3] && !desc[4]) break;
      PeImportDll dll;
      auto name = string_at(desc[3], 256);
      if (!name || name->empty()) return set_err(error, "bad import DLL name");
      dll.dll = *name;
      uint32_t lookup = desc[0] ? desc[0] : desc[4];
      if (!desc[4]) return set_err(error, "import descriptor without IAT");
      if (!read_thunks(lookup, desc[4], dll)) return false;
      out->push_back(std::move(dll));
    }
  }
  auto& dd = dirs[kDirDelayImport];
  if (dd.rva && dd.size) {
    for (uint32_t i = 0; i < 4096; ++i) {
      uint32_t desc[8];
      if (!read_rva(dd.rva + i * 32, &desc)) return set_err(error, "delay import descriptor out of range");
      if (!desc[1]) break;
      bool rva_based = desc[0] & 1;
      auto fix = [&](uint32_t v) -> uint32_t { return rva_based ? v : static_cast<uint32_t>(v - image_base); };
      PeImportDll dll;
      dll.delay = true;
      auto name = string_at(fix(desc[1]), 256);
      if (!name) return set_err(error, "bad delay import DLL name");
      dll.dll = *name;
      if (!read_thunks(fix(desc[4]), fix(desc[3]), dll)) return false;
      out->push_back(std::move(dll));
    }
  }
  return true;
}

bool PeImage::exports(std::vector<PeExport>* out, std::string* dll_name, std::string* error) const {
  out->clear();
  auto& d = dirs[kDirExport];
  if (!d.rva || !d.size) return true;
  uint32_t ed[10];
  if (!read_rva(d.rva, &ed)) return set_err(error, "export directory out of range");
  uint32_t name_rva = ed[3], base = ed[4], nfuncs = ed[5], nnames = ed[6];
  uint32_t funcs = ed[7], names = ed[8], ords = ed[9];
  if (nfuncs > 65536 || nnames > nfuncs) return set_err(error, "export table too large");
  if (dll_name) {
    auto n = string_at(name_rva, 256);
    *dll_name = n ? *n : "";
  }
  std::vector<std::string> fname(nfuncs);
  for (uint32_t i = 0; i < nnames; ++i) {
    uint32_t nrva; uint16_t ord;
    if (!read_rva(names + i * 4, &nrva) || !read_rva(ords + i * 2, &ord))
      return set_err(error, "export names out of range");
    if (ord >= nfuncs) return set_err(error, "export ordinal out of range");
    auto n = string_at(nrva, 512);
    if (!n) return set_err(error, "bad export name");
    fname[ord] = *n;
  }
  for (uint32_t i = 0; i < nfuncs; ++i) {
    uint32_t rva;
    if (!read_rva(funcs + i * 4, &rva)) return set_err(error, "export address out of range");
    if (!rva) continue;
    PeExport e;
    e.ordinal = static_cast<uint16_t>(base + i);
    e.name = fname[i];
    if (rva >= d.rva && rva < d.rva + d.size) {
      auto fw = string_at(rva, 512);
      if (!fw) return set_err(error, "bad export forwarder");
      e.forwarder = *fw;
    } else {
      if (rva >= size_of_image) return set_err(error, "export outside image");
      e.rva = rva;
    }
    out->push_back(std::move(e));
  }
  return true;
}

bool PeImage::relocations(std::vector<PeReloc>* out, std::string* error) const {
  out->clear();
  auto& d = dirs[kDirBaseReloc];
  if (!d.rva || !d.size) return true;
  uint32_t off = 0;
  while (off + 8 <= d.size) {
    uint32_t page, bsize;
    if (!read_rva(d.rva + off, &page) || !read_rva(d.rva + off + 4, &bsize))
      return set_err(error, "relocation block out of range");
    if (bsize < 8 || bsize > d.size - off || (bsize & 1)) return set_err(error, "bad relocation block size");
    for (uint32_t i = 8; i < bsize; i += 2) {
      uint16_t e;
      if (!read_rva(d.rva + off + i, &e)) return set_err(error, "relocation entry out of range");
      uint8_t type = e >> 12;
      uint32_t rva = page + (e & 0xfff);
      if (type == 0) continue;
      if (type != 3 && type != 10) return set_err(error, "unsupported relocation type " + std::to_string(type));
      if ((type == 3 && rva + 4ull > size_of_image) || (type == 10 && rva + 8ull > size_of_image))
        return set_err(error, "relocation target outside image");
      out->push_back({rva, type});
    }
    off += bsize;
  }
  return true;
}

bool PeImage::tls(PeTls* out, std::string* error) const {
  *out = PeTls{};
  auto& d = dirs[kDirTls];
  if (!d.rva || !d.size) return true;
  if (is64) {
    uint64_t v[4]; uint32_t z[2];
    if (!read_rva(d.rva, &v) || !read_rva(d.rva + 32, &z)) return set_err(error, "TLS directory out of range");
    *out = {v[0], v[1], v[2], v[3], z[0], z[1]};
  } else {
    uint32_t v[6];
    if (!read_rva(d.rva, &v)) return set_err(error, "TLS directory out of range");
    *out = {v[0], v[1], v[2], v[3], v[4], v[5]};
  }
  if (out->end_va < out->start_va || out->end_va - out->start_va > (64u << 20))
    return set_err(error, "invalid TLS template range");
  return true;
}

}  // namespace aw
