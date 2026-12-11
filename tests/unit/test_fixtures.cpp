// End-to-end: self-authored Windows EXEs (built with mingw-w64) run through the
// PE loader, CPU interpreter and Win32 shims. Portable fixtures are compared
// with the same C program compiled natively for the host.
#ifdef AW_FIXTURE_DIR
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>

#include "runtime/core/process.h"
#include "test_framework.h"

namespace {

std::string tmpdir() {
  char t[] = "/tmp/awfx.XXXXXX";
  return mkdtemp(t);
}
bool exists(const std::string& p) { struct stat s; return stat(p.c_str(), &s) == 0; }
void copy(const std::string& a, const std::string& b) {
  std::ifstream i(a, std::ios::binary);
  std::ofstream o(b, std::ios::binary);
  o << i.rdbuf();
}

struct RunResult { std::string out; int64_t code; std::string crash; };

RunResult run_guest(const std::string& exe_src, const std::string& stem, const std::vector<std::string>& args) {
  std::string game = tmpdir(), data = tmpdir();
  std::string exe = game + "/" + stem + ".exe";
  copy(exe_src, exe);
  aw::ProcessOptions o;
  o.exe_host_path = exe;
  o.game_root = game;
  o.save_root = data;
  o.args = args;
  o.max_insns = 2000000000ull;
  RunResult r;
  o.console = [&](int fd, const char* d, size_t n) { if (fd == 1) r.out.append(d, n); };
  aw::Process p(o);
  std::string err;
  if (!p.load(&err)) { r.code = -2; r.crash = "load: " + err; return r; }
  r.code = p.run();
  if (r.code < 0) r.crash = p.crash().kind + ": " + p.crash().message + " at " + p.crash().location + " " + p.crash().disasm;
  return r;
}

RunResult run_native(const std::string& bin, const std::string& stem, const std::vector<std::string>& args) {
  std::string dir = tmpdir();
  std::string link = dir + "/" + stem + ".exe";
  symlink(bin.c_str(), link.c_str());
  std::string cmd = "cd '" + dir + "' && './" + stem + ".exe'";
  for (auto& a : args) cmd += " '" + a + "'";
  cmd += " 2>/dev/null";
  RunResult r;
  FILE* f = popen(cmd.c_str(), "r");
  char buf[4096];
  size_t n;
  while ((n = fread(buf, 1, sizeof buf, f)) > 0) r.out.append(buf, n);
  int st = pclose(f);
  r.code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
  return r;
}

std::string first_diff(const std::string& a, const std::string& b) {
  std::istringstream x(a), y(b);
  std::string l1, l2;
  int line = 1;
  while (true) {
    bool g1 = static_cast<bool>(std::getline(x, l1)), g2 = static_cast<bool>(std::getline(y, l2));
    if (!g1 && !g2) return "";
    if (l1 != l2 || g1 != g2) return "line " + std::to_string(line) + ": got [" + (g1 ? l1 : "<eof>") + "] want [" + (g2 ? l2 : "<eof>") + "]";
    ++line;
  }
}

void portable(const std::string& stem, const std::vector<std::string>& args) {
  for (std::string arch : {"x86", "x64"}) {
    std::string exe = std::string(AW_FIXTURE_DIR) + "/" + stem + "_" + arch + ".exe";
    std::string oracle = std::string(AW_FIXTURE_DIR) + "/oracle_" + stem + "_" + arch;
    RunResult g = run_guest(exe, stem, args);
    AW_CHECK_MSG(g.crash.empty(), stem + "_" + arch + ": " + g.crash);
    if (!exists(oracle)) {
      fprintf(stderr, "  %s_%s ran (exit %lld); no %s oracle on this host, output not compared\n", stem.c_str(),
              arch.c_str(), (long long)g.code, arch.c_str());
      continue;
    }
    RunResult n = run_native(oracle, stem, args);
    std::string d = first_diff(g.out, n.out);
    AW_CHECK_MSG(d.empty(), stem + "_" + arch + " " + d);
    AW_CHECK_MSG(g.code == n.code, stem + "_" + arch + " exit " + std::to_string(g.code) + " want " + std::to_string(n.code));
    fprintf(stderr, "  %s_%s: output and exit code (%lld) identical to native oracle\n", stem.c_str(), arch.c_str(),
            (long long)g.code);
  }
}

}  // namespace

AW_TEST(fixture_hello) { portable("hello", {"foo", "bar baz"}); }
AW_TEST(fixture_compute) { portable("compute", {}); }
AW_TEST(fixture_files) { portable("files", {}); }

AW_TEST(fixture_win32api) {
  // Expected values follow the Win32 documentation; the one deliberate
  // difference is the sandbox (C:\Windows is outside it -> ERROR_PATH_NOT_FOUND).
  const char* expected =
      "valloc aligned=1\n"
      "vquery ok=1 base=1 size=8192 state=1000 prot=4 type=20000\n"
      "vprotect ok=1 old=4 first_region=4096\n"
      "vfree=1\n"
      "vfree-bad=0 err=487\n"
      "heap zero=1 size=400\n"
      "heap realloc size=4000 free=1\n"
      "module k32=1 self=1 gpa=1 monotonic=1\n"
      "gpa-missing=0 err=127\n"
      "modulefile len_ok=1 name=win32api.exe\n"
      "mb2wc=6 e=00e9 wc2mb=6 byte=e9\n"
      "env n=7 v=value-1\n"
      "env missing=0 err=203\n"
      "crit recursion=2\n"
      "tls ok=1 value=1234\n"
      "event 102 0 102 close=1\n"
      "qpc freq=10000000 elapsed_ok=1\n"
      "file wrote=10 read=4 data=4567 size=10\n"
      "attr=20 del=1 attr2=ffffffff err=2\n"
      "outside=1 err=3\n";
  for (std::string arch : {"x86", "x64"}) {
    RunResult g = run_guest(std::string(AW_FIXTURE_DIR) + "/win32api_" + arch + ".exe", "win32api", {});
    AW_CHECK_MSG(g.crash.empty(), arch + ": " + g.crash);
    std::string d = first_diff(g.out, expected);
    AW_CHECK_MSG(d.empty(), "win32api_" + arch + " " + d);
    AW_CHECK(g.code == 0);
  }
}

AW_TEST(fixture_tls_callback) {
  for (std::string arch : {"x86", "x64"}) {
    RunResult g = run_guest(std::string(AW_FIXTURE_DIR) + "/tlscb_" + arch + ".exe", "tlscb", {});
    AW_CHECK_MSG(g.crash.empty(), arch + ": " + g.crash);
    AW_CHECK_MSG(g.out == "tls callback reason=1 tls_counter=15\n", arch + ": " + g.out);
  }
}
#endif
