#pragma once
#include <cstdarg>
#include <cstdint>
#include <functional>
#include <string>

namespace aw {

enum class LogLevel { Trace = 0, Debug, Info, Warn, Error };

using LogSink = std::function<void(LogLevel, const std::string&)>;

void set_log_sink(LogSink sink);
void set_log_level(LogLevel level);
LogLevel log_level();
void log_msg(LogLevel level, const char* fmt, ...) __attribute__((format(printf, 2, 3)));
std::string strfmt(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
std::string vstrfmt(const char* fmt, va_list ap);

}  // namespace aw

#define AW_TRACE(...) do { if (::aw::log_level() <= ::aw::LogLevel::Trace) ::aw::log_msg(::aw::LogLevel::Trace, __VA_ARGS__); } while (0)
#define AW_DEBUG(...) do { if (::aw::log_level() <= ::aw::LogLevel::Debug) ::aw::log_msg(::aw::LogLevel::Debug, __VA_ARGS__); } while (0)
#define AW_INFO(...) ::aw::log_msg(::aw::LogLevel::Info, __VA_ARGS__)
#define AW_WARN(...) ::aw::log_msg(::aw::LogLevel::Warn, __VA_ARGS__)
#define AW_ERROR(...) ::aw::log_msg(::aw::LogLevel::Error, __VA_ARGS__)
