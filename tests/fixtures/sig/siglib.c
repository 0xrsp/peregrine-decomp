// Signature fixture library (tests/test_sigs.cpp): compiled into siglib.lib; sigmain.c links against it. Functions
// with calls, global data, strings and a noreturn wrapper, so signatures need wildcards and refs.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int siglib_counter;
static const char* siglib_names[] = { "alpha", "beta", "gamma", "delta" };

__declspec(noinline) int siglib_checksum(const unsigned char* p, int n) {
    unsigned h = 2166136261u;
    for (int i = 0; i < n; ++i) h = (h ^ p[i]) * 16777619u;
    siglib_counter += n;
    return (int)(h ^ (h >> 15));
}

__declspec(noinline) const char* siglib_name(int i) {
    if (i < 0 || i >= 4) return "none";
    return siglib_names[i];
}

__declspec(noinline) int siglib_parse(const char* s) {
    int v = 0, sign = 1;
    while (*s == ' ' || *s == '\t') ++s;
    if (*s == '-') { sign = -1; ++s; }
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return sign * v;
}

__declspec(noinline) void siglib_fatal(const char* msg) {
    fprintf(stderr, "fatal: %s\n", msg);
    exit(3);
}

__declspec(noinline) int siglib_sum_names(void) {
    int total = 0;
    for (int i = 0; i < 4; ++i) total += (int)strlen(siglib_name(i));
    return total;
}

__declspec(noinline) int siglib_clamp(int v, int lo, int hi) {
    if (lo > hi) siglib_fatal("bad range");
    return v < lo ? lo : v > hi ? hi : v;
}

__declspec(noinline) double siglib_mean(const int* v, int n) {
    if (n <= 0) return 0.0;
    long long s = 0;
    for (int i = 0; i < n; ++i) s += v[i];
    return (double)s / n;
}

__declspec(noinline) int siglib_table(int k) {
    switch (k) {
    case 0: return siglib_parse("17");
    case 1: return siglib_checksum((const unsigned char*)"abc", 3);
    case 2: return siglib_sum_names();
    case 3: return siglib_clamp(k * 100, 0, 250);
    case 4: return (int)siglib_mean(&k, 1);
    default: return -1;
    }
}

__declspec(noinline) char* siglib_dup(const char* s) {
    size_t n = strlen(s) + 1;
    char* d = (char*)malloc(n);
    if (!d) siglib_fatal("out of memory");
    memcpy(d, s, n);
    return d;
}

__declspec(noinline) int siglib_unused_by_main(int x) { return x * 7 + siglib_counter; }
