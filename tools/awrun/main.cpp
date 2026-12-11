// awrun: run a Windows EXE with the APK-Wrapper runtime on a host (Linux or
// Android shell). Used by tests and for debugging outside the launcher.
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "runtime/common/log.h"
#include "runtime/core/process.h"

static void usage() {
  fprintf(stderr,
          "usage: awrun [--game-root DIR] [--data DIR] [--strict] [-v|-vv] GAME.EXE [ARGS...]\n"
          "  exit status: guest exit code, or 99 if the guest stopped with an error\n");
}

int main(int argc, char** argv) {
  std::string game_root, data_root, exe;
  bool strict = false;
  int i = 1;
  for (; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--game-root" && i + 1 < argc) game_root = argv[++i];
    else if (a == "--data" && i + 1 < argc) data_root = argv[++i];
    else if (a == "--strict") strict = true;
    else if (a == "-v") aw::set_log_level(aw::LogLevel::Debug);
    else if (a == "-vv") aw::set_log_level(aw::LogLevel::Trace);
    else if (a == "-h" || a == "--help") { usage(); return 0; }
    else { exe = a; ++i; break; }
  }
  if (exe.empty()) { usage(); return 2; }
  char real[4096];
  if (!realpath(exe.c_str(), real)) { perror(exe.c_str()); return 2; }
  exe = real;
  if (game_root.empty()) game_root = exe.substr(0, exe.rfind('/'));
  else if (realpath(game_root.c_str(), real)) game_root = real;
  if (data_root.empty()) data_root = "/tmp/awrun-data";
  aw::ProcessOptions o;
  o.exe_host_path = exe;
  o.game_root = game_root;
  o.save_root = data_root;
  o.strict = strict;
  for (; i < argc; ++i) o.args.push_back(argv[i]);
  o.console = [](int fd, const char* d, size_t n) {
    fwrite(d, 1, n, fd == 2 ? stderr : stdout);
    fflush(fd == 2 ? stderr : stdout);
  };
  aw::Process p(o);
  std::string err;
  if (!p.load(&err)) {
    fprintf(stderr, "load failed: %s\n", err.c_str());
    return 99;
  }
  int64_t rc = p.run();
  if (rc < 0) {
    const auto& c = p.crash();
    fprintf(stderr, "guest stopped: %s: %s\n  at %s: %s\n  %s\n", c.kind.c_str(), c.message.c_str(), c.location.c_str(),
            c.disasm.c_str(), c.registers.c_str());
    return 99;
  }
  return static_cast<int>(rc & 0xff);
}
