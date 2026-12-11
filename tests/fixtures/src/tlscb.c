// Thread-local storage with a static TLS callback (IMAGE_TLS_DIRECTORY).
#include <stdio.h>
#include <windows.h>

static int callback_reason = -1;
static __thread int tls_counter = 5;

static void NTAPI tls_cb(PVOID h, DWORD reason, PVOID r) {
  (void)h; (void)r;
  if (callback_reason < 0) callback_reason = (int)reason;
}
#ifdef _WIN64
#pragma section(".CRT$XLB", read)
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK p_tls_cb = tls_cb;
#else
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK p_tls_cb = tls_cb;
#endif

int main(void) {
  tls_counter += 10;
  printf("tls callback reason=%d tls_counter=%d\n", callback_reason, tls_counter);
  return 0;
}
