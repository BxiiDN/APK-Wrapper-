#include "vfs.h"

#include <dirent.h>
#include <fcntl.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <set>

#include "../common/log.h"
#include "../win32/shim.h"

namespace aw {

std::string ascii_lower(std::string s) {
  for (auto& ch : s) if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
  return s;
}

std::string utf16_to_utf8(const std::u16string& s) {
  std::string out;
  for (size_t i = 0; i < s.size(); ++i) {
    uint32_t c = s[i];
    if (c >= 0xD800 && c < 0xDC00 && i + 1 < s.size() && s[i + 1] >= 0xDC00 && s[i + 1] < 0xE000) {
      c = 0x10000 + ((c - 0xD800) << 10) + (s[i + 1] - 0xDC00);
      ++i;
    }
    if (c < 0x80) out.push_back(static_cast<char>(c));
    else if (c < 0x800) { out.push_back(static_cast<char>(0xC0 | (c >> 6))); out.push_back(static_cast<char>(0x80 | (c & 0x3F))); }
    else if (c < 0x10000) { out.push_back(static_cast<char>(0xE0 | (c >> 12))); out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3F))); out.push_back(static_cast<char>(0x80 | (c & 0x3F))); }
    else { out.push_back(static_cast<char>(0xF0 | (c >> 18))); out.push_back(static_cast<char>(0x80 | ((c >> 12) & 0x3F))); out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3F))); out.push_back(static_cast<char>(0x80 | (c & 0x3F))); }
  }
  return out;
}

std::u16string utf8_to_utf16(const std::string& s) {
  std::u16string out;
  for (size_t i = 0; i < s.size();) {
    uint32_t c = static_cast<uint8_t>(s[i]);
    int n = c < 0x80 ? 0 : (c >> 5) == 6 ? 1 : (c >> 4) == 14 ? 2 : (c >> 3) == 30 ? 3 : -1;
    if (n < 0 || i + n >= s.size() + (n == 0 ? 1 : 0)) { out.push_back(0xFFFD); ++i; continue; }
    if (n) c &= (0x3F >> n);
    for (int k = 1; k <= n; ++k) c = (c << 6) | (static_cast<uint8_t>(s[i + k]) & 0x3F);
    i += n + 1;
    if (c >= 0x10000) { c -= 0x10000; out.push_back(static_cast<char16_t>(0xD800 + (c >> 10))); out.push_back(static_cast<char16_t>(0xDC00 + (c & 0x3FF))); }
    else out.push_back(static_cast<char16_t>(c));
  }
  return out;
}

namespace {
std::vector<std::string> split(const std::string& p) {
  std::vector<std::string> out;
  std::string cur;
  for (char ch : p) {
    if (ch == '\\') { if (!cur.empty()) out.push_back(cur); cur.clear(); }
    else cur.push_back(ch);
  }
  if (!cur.empty()) out.push_back(cur);
  return out;
}
bool is_dir(const std::string& p) { struct stat st; return stat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode); }
bool exists(const std::string& p) { struct stat st; return stat(p.c_str(), &st) == 0; }
void mkdirs(const std::string& p) {
  std::string cur;
  for (size_t i = 0; i < p.size(); ++i) {
    cur.push_back(p[i]);
    if (p[i] == '/' && cur.size() > 1) mkdir(cur.c_str(), 0700);
  }
  mkdir(p.c_str(), 0700);
}
bool copy_file(const std::string& from, const std::string& to) {
  int in = open(from.c_str(), O_RDONLY | O_CLOEXEC);
  if (in < 0) return false;
  int out = open(to.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (out < 0) { close(in); return false; }
  char buf[1 << 16];
  ssize_t n;
  bool ok = true;
  while ((n = read(in, buf, sizeof(buf))) > 0)
    if (write(out, buf, n) != n) { ok = false; break; }
  close(in);
  close(out);
  return ok && n >= 0;
}
}  // namespace

void Vfs::init(const std::string& game_root, const std::string& data_root, const std::string& exe_rel) {
  game_root_ = game_root;
  overlay_root_ = data_root + "/overlay";
  profile_root_ = data_root + "/profile";
  mkdirs(overlay_root_);
  mkdirs(profile_root_ + "/AppData/Local/Temp");
  mkdirs(profile_root_ + "/AppData/Roaming");
  mkdirs(profile_root_ + "/Documents");
  std::string rel = exe_rel;
  std::replace(rel.begin(), rel.end(), '/', '\\');
  exe_guest_ = "C:\\Game\\" + rel;
  auto pos = exe_guest_.rfind('\\');
  cwd_ = exe_guest_.substr(0, pos);
}

std::string Vfs::normalize(const std::string& in) const {
  std::string p = in;
  std::replace(p.begin(), p.end(), '/', '\\');
  if (p.rfind("\\\\?\\", 0) == 0 || p.rfind("\\??\\", 0) == 0) p = p.substr(4);
  std::string base;
  if (p.size() >= 2 && p[1] == ':') {
    base = std::string(1, static_cast<char>(toupper(p[0]))) + ":";
    p = p.substr(2);
    if (p.empty() || p[0] != '\\') p = "\\" + p;  // "C:foo" treated as "C:\foo"
  } else if (!p.empty() && p[0] == '\\') {
    base = "C:";
  } else {
    std::string c = cwd();
    base = c.substr(0, 2);
    p = c.substr(2) + "\\" + p;
  }
  std::vector<std::string> out;
  for (auto& comp : split(p)) {
    if (comp == ".") continue;
    if (comp == "..") { if (!out.empty()) out.pop_back(); continue; }
    // Windows strips trailing dots and spaces from components.
    std::string c2 = comp;
    while (!c2.empty() && (c2.back() == '.' || c2.back() == ' ')) c2.pop_back();
    if (!c2.empty()) out.push_back(c2);
  }
  std::string r = base;
  for (auto& c : out) r += "\\" + c;
  if (out.empty()) r += "\\";
  return r;
}

std::string Vfs::find_ci(const std::string& dir, const std::string& name) {
  std::string direct = dir + "/" + name;
  if (exists(direct)) return name;
  DIR* d = opendir(dir.c_str());
  if (!d) return {};
  std::string found;
  while (dirent* e = readdir(d)) {
    if (strcasecmp(e->d_name, name.c_str()) == 0) { found = e->d_name; break; }
  }
  closedir(d);
  return found;
}

std::string Vfs::walk_ci(const std::string& root, const std::vector<std::string>& comps, bool allow_missing_last,
                         bool* ex) const {
  std::string cur = root;
  *ex = true;
  for (size_t i = 0; i < comps.size(); ++i) {
    std::string f = find_ci(cur, comps[i]);
    if (f.empty()) {
      *ex = false;
      if (i + 1 == comps.size() && allow_missing_last) return cur + "/" + comps[i];
      // keep walking with given case so callers can create intermediate dirs
      for (size_t k = i; k < comps.size(); ++k) cur += "/" + comps[k];
      return cur;
    }
    cur += "/" + f;
  }
  return cur;
}

bool Vfs::resolve(const std::string& guest, bool for_write, bool truncate, Resolved* out, uint32_t* err) {
  std::string g = normalize(guest);
  out->guest = g;
  std::string lg = ascii_lower(g);
  auto comps_after = [&](size_t prefix_len) {
    return split(g.size() > prefix_len ? g.substr(prefix_len) : std::string());
  };
  bool ex = false;
  if (lg == "c:\\game" || lg.rfind("c:\\game\\", 0) == 0) {
    auto comps = comps_after(7);
    out->in_game = true;
    std::string ov = walk_ci(overlay_root_, comps, true, &ex);
    if (ex) {
      out->host = ov;
      out->exists = true;
      out->is_dir = is_dir(ov);
      return true;
    }
    std::string orig = walk_ci(game_root_, comps, true, &ex);
    if (!for_write) {
      out->host = orig;
      out->exists = ex;
      out->is_dir = ex && is_dir(orig);
      if (!ex && err) *err = ERROR_FILE_NOT_FOUND;
      return true;
    }
    // write: redirect into overlay, copying the original unless truncating
    std::string rel;
    for (auto& c : comps) rel += "/" + c;
    std::string target = overlay_root_ + rel;
    auto slash = target.rfind('/');
    mkdirs(target.substr(0, slash));
    if (ex && !is_dir(orig) && !truncate && !copy_file(orig, target)) {
      if (err) *err = ERROR_ACCESS_DENIED;
      return false;
    }
    out->host = target;
    out->exists = ex;
    out->is_dir = ex && is_dir(orig);
    return true;
  }
  if (lg == "c:\\users\\player" || lg.rfind("c:\\users\\player\\", 0) == 0) {
    auto comps = comps_after(15);  // strlen("C:\\Users\\Player")
    std::string h = walk_ci(profile_root_, comps, true, &ex);
    out->host = h;
    out->exists = ex;
    out->is_dir = ex && is_dir(h);
    if (for_write && !ex) {
      auto slash = h.rfind('/');
      if (slash != std::string::npos && !is_dir(h.substr(0, slash))) {
        if (err) *err = ERROR_PATH_NOT_FOUND;
        return false;
      }
    }
    return true;
  }
  if (lg == "c:\\" || lg == "c:\\users") {
    out->host.clear();
    out->exists = true;
    out->is_dir = true;
    return true;
  }
  if (err) *err = ERROR_PATH_NOT_FOUND;
  AW_DEBUG("vfs: path outside sandbox: %s", g.c_str());
  return false;
}

std::string Vfs::cwd() const {
  std::lock_guard<std::mutex> lk(mu_);
  return cwd_;
}

bool Vfs::set_cwd(const std::string& guest) {
  Resolved r;
  uint32_t err = 0;
  if (!resolve(guest, false, false, &r, &err) || !r.exists || !r.is_dir) return false;
  std::lock_guard<std::mutex> lk(mu_);
  cwd_ = r.guest;
  if (cwd_.size() > 3 && cwd_.back() == '\\') cwd_.pop_back();
  return true;
}

bool Vfs::list_dir(const std::string& guest_dir, std::vector<std::string>* names, uint32_t* err) {
  Resolved r;
  if (!resolve(guest_dir, false, false, &r, err)) return false;
  if (!r.exists || !r.is_dir) { if (err) *err = ERROR_PATH_NOT_FOUND; return false; }
  std::set<std::string> lower_seen;
  auto scan = [&](const std::string& dir) {
    DIR* d = opendir(dir.c_str());
    if (!d) return;
    while (dirent* e = readdir(d)) {
      std::string n = e->d_name;
      if (lower_seen.insert(ascii_lower(n)).second) names->push_back(n);
    }
    closedir(d);
  };
  if (r.in_game) {
    // overlay first, then original
    std::string rel = r.guest.size() > 7 ? r.guest.substr(7) : "";
    std::replace(rel.begin(), rel.end(), '\\', '/');
    bool ex;
    std::string ov = walk_ci(overlay_root_, split(r.guest.size() > 7 ? r.guest.substr(7) : ""), false, &ex);
    if (ex) scan(ov);
    std::string orig = walk_ci(game_root_, split(r.guest.size() > 7 ? r.guest.substr(7) : ""), false, &ex);
    if (ex) scan(orig);
  } else if (!r.host.empty()) {
    scan(r.host);
  }
  return true;
}

}  // namespace aw
