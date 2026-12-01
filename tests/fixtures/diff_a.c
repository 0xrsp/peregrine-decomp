// Diff fixture, version A. diff_b.c is the same program with a few functions changed / removed / added; the diff
// tests (tests/test_diff.cpp) check that exactly those are reported. Keep the two files identical elsewhere.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NOINLINE __declspec(noinline)

NOINLINE int fx_sum_array(const int* a, int n) {
    int s = 0;
    for (int i = 0; i < n; ++i) s += a[i];
    return s;
}

NOINLINE int fx_gcd(int a, int b) {
    while (b) { int t = a % b; a = b; b = t; }
    return a;
}

NOINLINE int fx_fib(int n) {
    int x = 0, y = 1;
    for (int i = 0; i < n; ++i) { int t = x + y; x = y; y = t; }
    return x;
}

NOINLINE int fx_parse_int(const char* s) {
    int sign = 1, v = 0;
    if (*s == '-') { sign = -1; ++s; }
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return v * sign;
}

NOINLINE void fx_reverse(char* s) {
    size_t n = strlen(s);
    for (size_t i = 0; i < n / 2; ++i) { char t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t; }
}

NOINLINE int fx_switch(int x) {
    switch (x) {
        case 0: return 17;
        case 1: return 29;
        case 2: return 31;
        case 3: return 43;
        case 4: return 53;
        case 5: return 67;
        case 6: return 71;
        default: return -5;
    }
}

NOINLINE unsigned fx_bits(unsigned v) {
    unsigned c = 0;
    while (v) { v &= v - 1; ++c; }
    return c * 3 + (v ^ 0x1234u);
}

NOINLINE void fx_report(const char* who, int value) {
    printf("report for %s: %d\n", who, value);
    if (value < 0) fputs("negative value reported\n", stderr);
}

NOINLINE int fx_matrix(const int* m, int n) {
    int trace = 0, off = 0;
    for (int i = 0; i < n; ++i)
        for (int j = 0; j < n; ++j) {
            if (i == j) trace += m[i * n + j];
            else off ^= m[i * n + j];
        }
    return trace * 31 + off;
}

// ---- changed in B ----

NOINLINE int fx_change_const(int x) {
    return (x * 7 + 1000) ^ 0x5A5A;
}

NOINLINE int fx_change_branch(int x, int y) {
    int r = x * y;
    if (r > 1000) r -= 1000;
    return r + (x >> 2);
}

NOINLINE int fx_change_loop(const unsigned char* p, int n) {
    unsigned h = 0;
    for (int i = 0; i < n; ++i) h = h * 33 + p[i];
    return (int)(h & 0x7FFFFFFF);
}

// ---- removed in B ----

NOINLINE unsigned fx_old_crc(const unsigned char* p, int n) {
    unsigned crc = 0xFFFFFFFFu;
    for (int i = 0; i < n; ++i) {
        crc ^= p[i];
        for (int k = 0; k < 8; ++k) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1)));
    }
    return ~crc;
}

NOINLINE void fx_old_print(int v) {
    printf("old printer: %d %d\n", v, v * v);
}

int main(int argc, char** argv) {
    int arr[16];
    for (int i = 0; i < 16; ++i) arr[i] = argc * i + 3;
    char buf[64];
    snprintf(buf, sizeof(buf), "%s", argc > 1 ? argv[1] : "12345");
    int total = fx_sum_array(arr, 16) + fx_gcd(arr[3], arr[7]) + fx_fib(argc + 10) + fx_parse_int(buf);
    fx_reverse(buf);
    total += fx_switch(argc) + (int)fx_bits((unsigned)total) + fx_matrix(arr, 4);
    total += fx_change_const(total) + fx_change_branch(argc, total) + fx_change_loop((const unsigned char*)buf, (int)strlen(buf));
    total += (int)fx_old_crc((const unsigned char*)buf, 5);
    fx_old_print(total);
    fx_report(buf, total);
    return total & 0xFF;
}
