#include "log.h"

#include <cstdio>
#include <mutex>

namespace aw {
namespace {
std::mutex g_mu;
LogSink g_sink;
LogLevel g_level = LogLevel::Info;
const char* kNames[] = {"T", "D", "I", "W", "E"};
}  // namespace

void set_log_sink(LogSink sink) {
  std::lock_guard<std::mutex> lk(g_mu);
  g_sink = std::move(sink);
}
void set_log_level(LogLevel level) { g_level = level; }
LogLevel log_level() { return g_level; }

std::string vstrfmt(const char* fmt, va_list ap) {
  va_list ap2;
  va_copy(ap2, ap);
  int n = vsnprintf(nullptr, 0, fmt, ap2);
  va_end(ap2);
  std::string s;
  if (n > 0) {
    s.resize(static_cast<size_t>(n) + 1);
    vsnprintf(s.data(), s.size(), fmt, ap);
    s.resize(static_cast<size_t>(n));
  }
  return s;
}

std::string strfmt(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  std::string s = vstrfmt(fmt, ap);
  va_end(ap);
  return s;
}

void log_msg(LogLevel level, const char* fmt, ...) {
  if (level < g_level) return;
  va_list ap;
  va_start(ap, fmt);
  std::string s = vstrfmt(fmt, ap);
  va_end(ap);
  std::lock_guard<std::mutex> lk(g_mu);
  if (g_sink) {
    g_sink(level, s);
  } else {
    fprintf(stderr, "[%s] %s\n", kNames[static_cast<int>(level)], s.c_str());
  }
}

}  // namespace aw
