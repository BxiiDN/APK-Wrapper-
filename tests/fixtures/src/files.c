// FIXTURE_PORTABLE
// File I/O through the CRT: create, write, seek, read back, append, remove.
#include <stdio.h>
#include <string.h>

int main(void) {
  FILE* f = fopen("save_test.dat", "wb");
  if (!f) { puts("open-write failed"); return 1; }
  for (int i = 0; i < 100; ++i) fprintf(f, "line %03d\n", i);
  fclose(f);
  f = fopen("save_test.dat", "rb");
  if (!f) { puts("open-read failed"); return 2; }
  fseek(f, 0, SEEK_END);
  long size = ftell(f);
  fseek(f, 90 * 9, SEEK_SET);
  char buf[32] = {0};
  size_t n = fread(buf, 1, 9, f);
  printf("size=%ld read=%u text=%s", size, (unsigned)n, buf);
  rewind(f);
  char line[64];
  int lines = 0;
  while (fgets(line, sizeof line, f)) ++lines;
  printf("lines=%d eof=%d\n", lines, feof(f) != 0);
  fclose(f);
  f = fopen("save_test.dat", "ab");
  fputs("appended\n", f);
  fclose(f);
  f = fopen("save_test.dat", "rb");
  fseek(f, -9, SEEK_END);
  memset(buf, 0, sizeof buf);
  fread(buf, 1, 9, f);
  fclose(f);
  printf("tail=%s", buf);
  printf("missing=%s\n", fopen("does_not_exist.bin", "rb") ? "found" : "null");
  printf("remove=%d\n", remove("save_test.dat"));
  return 0;
}
