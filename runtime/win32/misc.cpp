// Small modules: user32 message boxes (console-host form) and winmm timing.
#include "../common/log.h"
#include "util.h"

namespace aw {
namespace {

// Without a window system the message is delivered to the host log and the
// launcher's diagnostics; the call returns IDOK as if the user acknowledged it.
uint64_t message_box(CallCtx& x, const std::string& text, const std::string& caption) {
  AW_WARN("[MessageBox] %s: %s", caption.c_str(), text.c_str());
  std::string line = "[MessageBox] " + caption + ": " + text + "\n";
  if (x.p.options().console) x.p.options().console(2, line.data(), line.size());
  return 1;
}
uint64_t MessageBoxA(CallCtx& x) {
  return message_box(x, utf16_to_utf8(ansi_to_u16(x.str(1), 1252)), utf16_to_utf8(ansi_to_u16(x.str(2), 1252)));
}
uint64_t MessageBoxW(CallCtx& x) { return message_box(x, utf16_to_utf8(x.wstr(1)), utf16_to_utf8(x.wstr(2))); }
uint64_t timeGetTime(CallCtx& x) { return static_cast<uint32_t>(x.p.tick_ms()); }
uint64_t timeBeginPeriod(CallCtx&) { return 0; }

}  // namespace

static ShimModuleDef g_user32{"user32.dll", {AW_STD("MessageBoxA", MessageBoxA, 4), AW_STD("MessageBoxW", MessageBoxW, 4)}};
static ShimModuleDef g_winmm{"winmm.dll", {AW_STD("timeGetTime", timeGetTime, 0), AW_STD("timeBeginPeriod", timeBeginPeriod, 1),
                                           AW_STD("timeEndPeriod", timeBeginPeriod, 1)}};

void register_misc(std::vector<ShimModuleDef*>& v) {
  v.push_back(&g_user32);
  v.push_back(&g_winmm);
}

}  // namespace aw
