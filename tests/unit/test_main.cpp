#include <cstring>

#include "runtime/common/log.h"
#include "test_framework.h"

namespace awtest {
static bool g_failed = false;
std::vector<TestCase>& registry() {
  static std::vector<TestCase> r;
  return r;
}
void fail(const char* file, int line, const std::string& msg) {
  g_failed = true;
  fprintf(stderr, "  FAIL %s:%d: %s\n", file, line, msg.c_str());
}
bool current_failed() { return g_failed; }
}  // namespace awtest

int main(int argc, char** argv) {
  aw::set_log_level(aw::LogLevel::Warn);
  int passed = 0, failed = 0;
  for (auto& t : awtest::registry()) {
    if (argc > 1 && !strstr(t.name, argv[1])) continue;
    awtest::g_failed = false;
    fprintf(stderr, "[ RUN  ] %s\n", t.name);
    t.fn();
    if (awtest::g_failed) { ++failed; fprintf(stderr, "[ FAIL ] %s\n", t.name); }
    else { ++passed; fprintf(stderr, "[  OK  ] %s\n", t.name); }
  }
  fprintf(stderr, "%d passed, %d failed\n", passed, failed);
  return failed ? 1 : 0;
}
