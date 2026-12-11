// Direct Win32 API use. Expected output is written in the test from Windows
// documentation (no native oracle exists for these calls on Linux).
#include <stdio.h>
#include <string.h>
#include <windows.h>

static CRITICAL_SECTION cs;

int main(void) {
  // VirtualAlloc / VirtualQuery / VirtualProtect
  char* p = (char*)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  printf("valloc aligned=%d\n", ((ULONG_PTR)p & 0xffff) == 0);
  p[0] = 1; p[3 * 4096 - 1] = 2;
  MEMORY_BASIC_INFORMATION mbi;
  SIZE_T q = VirtualQuery(p + 5000, &mbi, sizeof mbi);
  printf("vquery ok=%d base=%d size=%lu state=%lx prot=%lx type=%lx\n", q == sizeof mbi,
         mbi.BaseAddress == p + 4096, (unsigned long)mbi.RegionSize, (unsigned long)mbi.State,
         (unsigned long)mbi.Protect, (unsigned long)mbi.Type);
  DWORD old = 0;
  BOOL ok = VirtualProtect(p + 4096, 4096, PAGE_READONLY, &old);
  VirtualQuery(p, &mbi, sizeof mbi);
  printf("vprotect ok=%d old=%lx first_region=%lu\n", ok, (unsigned long)old, (unsigned long)mbi.RegionSize);
  printf("vfree=%d\n", VirtualFree(p, 0, MEM_RELEASE));
  BOOL bad = VirtualFree(p, 0, MEM_RELEASE);
  DWORD e = GetLastError();
  printf("vfree-bad=%d err=%lu\n", bad, (unsigned long)e);

  // Heap
  HANDLE heap = GetProcessHeap();
  int* arr = (int*)HeapAlloc(heap, HEAP_ZERO_MEMORY, 100 * sizeof(int));
  int zero = 1;
  for (int i = 0; i < 100; ++i) zero &= arr[i] == 0;
  printf("heap zero=%d size=%lu\n", zero, (unsigned long)HeapSize(heap, 0, arr));
  arr = (int*)HeapReAlloc(heap, 0, arr, 1000 * sizeof(int));
  SIZE_T hs = HeapSize(heap, 0, arr);
  BOOL hf = HeapFree(heap, 0, arr);
  printf("heap realloc size=%lu free=%d\n", (unsigned long)hs, hf);

  // Modules and dynamic lookup
  HMODULE k32 = GetModuleHandleA("KERNEL32.DLL");
  typedef DWORD(WINAPI * PFN)(void);
  PFN tick = (PFN)GetProcAddress(k32, "GetTickCount");
  DWORD t1 = tick(), t2 = GetTickCount();
  printf("module k32=%d self=%d gpa=%d monotonic=%d\n", k32 != NULL, GetModuleHandleA(NULL) != NULL, tick != NULL, t2 >= t1);
  FARPROC missing = GetProcAddress(k32, "NoSuchFunction_123");
  e = GetLastError();
  printf("gpa-missing=%d err=%lu\n", missing != NULL, (unsigned long)e);
  char path[MAX_PATH];
  DWORD n = GetModuleFileNameA(NULL, path, MAX_PATH);
  const char* bn = strrchr(path, '\\');
  printf("modulefile len_ok=%d name=%s\n", n == strlen(path), bn ? bn + 1 : path);

  // Strings
  WCHAR w[32];
  int wn = MultiByteToWideChar(CP_UTF8, 0, "caf\xc3\xa9!", -1, w, 32);
  char back[32];
  int bnn = WideCharToMultiByte(1252, 0, w, -1, back, sizeof back, NULL, NULL);
  printf("mb2wc=%d e=%04x wc2mb=%d byte=%02x\n", wn, (unsigned)w[3], bnn, (unsigned char)back[3]);

  // Environment
  char ev[64];
  SetEnvironmentVariableA("AW_TEST", "value-1");
  DWORD en = GetEnvironmentVariableA("aw_test", ev, sizeof ev);
  printf("env n=%lu v=%s\n", (unsigned long)en, ev);
  DWORD en2 = GetEnvironmentVariableA("AW_NOPE", ev, sizeof ev);
  e = GetLastError();
  printf("env missing=%lu err=%lu\n", (unsigned long)en2, (unsigned long)e);

  // Sync + TLS
  InitializeCriticalSection(&cs);
  EnterCriticalSection(&cs);
  EnterCriticalSection(&cs);
  printf("crit recursion=%ld\n", (long)cs.RecursionCount);
  LeaveCriticalSection(&cs);
  LeaveCriticalSection(&cs);
  DeleteCriticalSection(&cs);
  DWORD slot = TlsAlloc();
  TlsSetValue(slot, (LPVOID)0x1234);
  printf("tls ok=%d value=%lx\n", slot != TLS_OUT_OF_INDEXES, (unsigned long)(ULONG_PTR)TlsGetValue(slot));
  HANDLE ev1 = CreateEventA(NULL, FALSE, FALSE, NULL);
  DWORD w1 = WaitForSingleObject(ev1, 0);
  SetEvent(ev1);
  DWORD w2 = WaitForSingleObject(ev1, 0);
  DWORD w3 = WaitForSingleObject(ev1, 0);
  BOOL cl = CloseHandle(ev1);
  printf("event %lx %lx %lx close=%d\n", (unsigned long)w1, (unsigned long)w2, (unsigned long)w3, cl);
  LARGE_INTEGER f1, c1, c2;
  QueryPerformanceFrequency(&f1);
  QueryPerformanceCounter(&c1);
  Sleep(5);
  QueryPerformanceCounter(&c2);
  printf("qpc freq=%lld elapsed_ok=%d\n", (long long)f1.QuadPart, (c2.QuadPart - c1.QuadPart) * 1000 / f1.QuadPart >= 4);

  // Files through Win32
  HANDLE h = CreateFileA("win32_test.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  DWORD wr = 0;
  WriteFile(h, "0123456789", 10, &wr, NULL);
  CloseHandle(h);
  h = CreateFileA("WIN32_TEST.TXT", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
  char fb[16] = {0};
  DWORD rd = 0;
  SetFilePointer(h, 4, NULL, FILE_BEGIN);
  ReadFile(h, fb, 4, &rd, NULL);
  printf("file wrote=%lu read=%lu data=%s size=%lu\n", (unsigned long)wr, (unsigned long)rd, fb,
         (unsigned long)GetFileSize(h, NULL));
  CloseHandle(h);
  DWORD at1 = GetFileAttributesA("win32_test.txt");
  BOOL del = DeleteFileA("win32_test.txt");
  DWORD at2 = GetFileAttributesA("win32_test.txt");
  e = GetLastError();
  printf("attr=%lx del=%d attr2=%lx err=%lu\n", (unsigned long)at1, del, (unsigned long)at2, (unsigned long)e);
  HANDLE outside = CreateFileA("C:\\Windows\\win.ini", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
  e = GetLastError();
  printf("outside=%d err=%lu\n", outside == INVALID_HANDLE_VALUE, (unsigned long)e);
  return 0;
}
