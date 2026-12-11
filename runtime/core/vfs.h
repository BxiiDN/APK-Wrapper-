#pragma once
// Guest file system view.
//
//   C:\Game\...            -> the imported game folder (read-only), with a
//                             copy-on-write overlay for files the game modifies
//   C:\Users\Player\...    -> per-game profile folder (saves, settings)
//   C:\Users\Player\AppData\Local\Temp -> per-game temp folder
//
// Lookups are case-insensitive (Windows semantics on a case-sensitive host).
// Paths that escape these roots resolve to "path not found"; nothing outside
// the app's own directories is ever touched.
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace aw {

class Vfs {
 public:
  void init(const std::string& game_root, const std::string& data_root, const std::string& exe_rel);

  struct Resolved {
    std::string host;        // host path to use
    std::string guest;       // normalized guest path
    bool exists = false;
    bool is_dir = false;
    bool in_game = false;    // under C:\Game
  };
  // Resolve a guest path. for_write: the caller wants to create/modify the file;
  // game files are then redirected to the overlay (copying the original first
  // unless `truncate` is set).
  bool resolve(const std::string& guest, bool for_write, bool truncate, Resolved* out, uint32_t* win_error);
  std::string normalize(const std::string& guest) const;
  std::string cwd() const;
  bool set_cwd(const std::string& guest);
  std::string exe_guest_path() const { return exe_guest_; }
  std::string game_dir_guest() const { return "C:\\Game"; }
  std::string profile_dir_guest() const { return "C:\\Users\\Player"; }
  std::string temp_dir_guest() const { return "C:\\Users\\Player\\AppData\\Local\\Temp"; }
  // Directory listing (merged overlay + game), names only.
  bool list_dir(const std::string& guest_dir, std::vector<std::string>* names, uint32_t* win_error);

 private:
  static std::string find_ci(const std::string& dir, const std::string& name);
  std::string walk_ci(const std::string& root, const std::vector<std::string>& comps, bool allow_missing_last,
                      bool* exists) const;

  std::string game_root_, overlay_root_, profile_root_;
  std::string exe_guest_;
  std::string cwd_ = "C:\\Game";
  mutable std::mutex mu_;
};

std::string utf16_to_utf8(const std::u16string& s);
std::u16string utf8_to_utf16(const std::string& s);
std::string ascii_lower(std::string s);

}  // namespace aw
