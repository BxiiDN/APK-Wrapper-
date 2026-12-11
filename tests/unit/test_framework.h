#pragma once
#include <cstdio>
#include <functional>
#include <string>
#include <vector>

namespace awtest {

struct TestCase {
  const char* name;
  void (*fn)();
};
std::vector<TestCase>& registry();
void fail(const char* file, int line, const std::string& msg);
bool current_failed();

}  // namespace awtest

#define AW_TEST(name)                                                                              \
  static void name();                                                                              \
  static int name##_registered = (::awtest::registry().push_back({#name, name}), 0);               \
  static void name()

#define AW_CHECK(cond)                                                                             \
  do {                                                                                             \
    if (!(cond)) { ::awtest::fail(__FILE__, __LINE__, #cond); return; }                            \
  } while (0)

#define AW_CHECK_MSG(cond, msg)                                                                    \
  do {                                                                                             \
    if (!(cond)) { ::awtest::fail(__FILE__, __LINE__, std::string(#cond) + ": " + (msg)); return; } \
  } while (0)
