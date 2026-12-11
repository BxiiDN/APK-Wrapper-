// FIXTURE_PORTABLE
// Console basics through the C runtime: printf formats, argv, heap, strings.
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* base(const char* p) {
  const char* b = p;
  for (; *p; ++p) if (*p == '/' || *p == '\\') b = p + 1;
  return b;
}

int main(int argc, char** argv) {
  printf("hello from %s, argc=%d\n", base(argv[0]), argc);
  for (int i = 1; i < argc; ++i) printf("arg[%d]=%s\n", i, argv[i]);
  printf("ints: %d %i %u %x %X %o %5d|%-5d|%05d\n", -42, 7, 3000000000u, 0xbeef, 0xbeef, 8, 12, 12, 12);
  printf("int64: %" PRId64 " %" PRIu64 " %" PRIx64 "\n", (int64_t)-1234567890123LL, (uint64_t)18446744073709551615ULL,
         (uint64_t)0xdeadbeefcafeULL);
  printf("floats: %f %.3f %10.2f %g %g\n", 3.14159265, 2.5, -1.005, 0.0001234, 123456789.0);
  printf("chars: %c%c%c strings: [%s] [%10s] [%-6s] [%.3s]\n", 'a', 'b', 'c', "x", "right", "left", "truncate");
  char* buf = (char*)malloc(64);
  strcpy(buf, "heap");
  strcat(buf, "-string");
  printf("%s len=%u cmp=%d\n", buf, (unsigned)strlen(buf), strcmp(buf, "heap-string"));
  char out[64];
  sprintf(out, "%04d-%02d-%02d", 2026, 12, 11);
  puts(out);
  buf = (char*)realloc(buf, 4096);
  memset(buf, 'z', 4095);
  buf[4095] = 0;
  printf("realloc ok %u %c\n", (unsigned)strlen(buf), buf[4000]);
  free(buf);
  fprintf(stderr, "stderr line\n");
  return 42;
}
