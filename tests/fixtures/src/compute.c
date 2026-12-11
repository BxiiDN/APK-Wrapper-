// FIXTURE_PORTABLE
// CPU workload: recursion, jump tables, 64-bit arithmetic (libgcc helpers on
// x86), floating point, qsort with a guest comparator callback, bit tricks.
#include <inttypes.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

static int cmp_desc(const void* a, const void* b) {
  int x = *(const int*)a, y = *(const int*)b;
  return (x < y) - (x > y);
}

typedef struct { int32_t id; double score; char name[12]; } Rec;
static int cmp_rec(const void* a, const void* b) {
  const Rec* x = (const Rec*)a;
  const Rec* y = (const Rec*)b;
  if (x->score != y->score) return x->score < y->score ? -1 : 1;
  return x->id - y->id;
}

__attribute__((noinline)) static const char* classify(int v) {
  switch (v % 9) {
    case 0: return "zero"; case 1: return "one"; case 2: return "two"; case 3: return "three";
    case 4: return "four"; case 5: return "five"; case 6: return "six"; case 7: return "seven";
    default: return "eight";
  }
}

static uint32_t crc32_tab(const uint8_t* p, size_t n) {
  uint32_t c = 0xffffffffu;
  for (size_t i = 0; i < n; ++i) {
    c ^= p[i];
    for (int k = 0; k < 8; ++k) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1)));
  }
  return ~c;
}

int main(void) {
  printf("fib(24)=%d\n", fib(24));
  // sieve
  static uint8_t comp[20001];
  int count = 0;
  for (int i = 2; i <= 20000; ++i) {
    if (comp[i]) continue;
    ++count;
    for (int j = i * 2; j <= 20000; j += i) comp[j] = 1;
  }
  printf("primes<=20000: %d\n", count);
  // 64-bit arithmetic
  uint64_t a = 0x123456789abcdef0ULL, b = 0x0fedcba987654321ULL;
  int64_t s = -9876543210987LL;
  printf("u64: %" PRIx64 " %" PRIx64 " %" PRIu64 " %" PRIu64 "\n", a * b, a / 12345, a % 98765, (a >> 13) ^ (b << 7));
  printf("i64: %" PRId64 " %" PRId64 " %" PRId64 "\n", s / 777, s % 777, s >> 9);
  // floating point
  double acc = 0;
  for (int i = 1; i <= 1000; ++i) acc += 1.0 / ((double)i * i);
  printf("basel=%.12f pi_est=%.10f\n", acc, sqrt(acc * 6));
  float f = 1.0f;
  for (int i = 0; i < 50; ++i) f = f * 1.1f + 0.25f;
  printf("float=%.4f int=%d trunc=%d\n", f, (int)f, (int)-2.75);
  printf("math: %.6f %.6f %.6f %.6f\n", sin(0.5), cos(1.25), pow(2.0, 0.5), atan2(1.0, -2.0));
  // qsort with callback
  int arr[32];
  uint32_t r = 12345;
  for (int i = 0; i < 32; ++i) { r = r * 1103515245u + 12345u; arr[i] = (int)(r >> 16) % 1000 - 500; }
  qsort(arr, 32, sizeof(int), cmp_desc);
  for (int i = 0; i < 32; ++i) printf("%d%c", arr[i], i == 31 ? '\n' : ' ');
  Rec recs[5] = {{3, 1.5, "c"}, {1, 0.5, "a"}, {2, 1.5, "b"}, {5, -2.0, "e"}, {4, 9.0, "d"}};
  qsort(recs, 5, sizeof(Rec), cmp_rec);
  for (int i = 0; i < 5; ++i) printf("%s:%d:%.1f ", recs[i].name, recs[i].id, recs[i].score);
  printf("\n");
  // switch / jump table
  int sum = 0;
  for (int i = 0; i < 90; ++i) sum += (int)strlen(classify(i));
  printf("classify sum=%d last=%s\n", sum, classify(89));
  // bit tricks + memory
  uint8_t data[1024];
  for (int i = 0; i < 1024; ++i) data[i] = (uint8_t)(i * 7 + (i >> 3));
  printf("crc32=%08x popc=%d clz=%d ctz=%d\n", crc32_tab(data, sizeof data), __builtin_popcount(0xF0F0F0F1u),
         __builtin_clz(0x00010000u), __builtin_ctz(0x00010000u));
  uint64_t h = 1469598103934665603ULL;
  for (int i = 0; i < 1024; ++i) { h ^= data[i]; h *= 1099511628211ULL; }
  printf("fnv1a=%016" PRIx64 "\n", h);
  return (int)(h & 0x3f);
}
