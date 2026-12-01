// Fixture: stack frame shapes for src/analysis/frames.cpp (tests/test_depth.cpp): a /GS buffer with a security
// cookie, scalar locals and arguments, a large frame (__chkstk / _alloca_probe) and alloca.
#define _CRT_SECURE_NO_WARNINGS
#include <malloc.h>
#include <stdio.h>
#include <string.h>

#define NOINLINE __declspec(noinline)

NOINLINE int fx_frame_buf(const char* s, int n) {
    char buf[64];
    strncpy(buf, s, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    return (int)strlen(buf) + n + buf[n & 31];
}

NOINLINE int fx_frame_args(int a, int b, int c, int d, int e, int f) {
    volatile int x = a * b;
    volatile int y = c - d;
    return x + y + e * f;
}

NOINLINE int fx_frame_big(int n) {
    volatile char big[20000];
    big[n % 20000] = (char)n;
    big[(n * 7) % 20000] = 3;
    return big[n % 100] + big[19999];
}

NOINLINE int fx_frame_alloca(int n) {
    char* p = (char*)_alloca((size_t)(n & 255) + 16);
    memset(p, n, (size_t)(n & 255) + 16);
    return p[n & 15];
}

int main(int argc, char** argv) {
    int r = fx_frame_buf(argv[0], argc);
    r += fx_frame_args(argc, 2, 3, 4, 5, argc + 6);
    r += fx_frame_big(argc);
    r += fx_frame_alloca(argc);
    printf("%d\n", r);
    return 0;
}
