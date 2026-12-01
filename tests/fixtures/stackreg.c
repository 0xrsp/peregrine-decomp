// Stack pointer / register input fixture (tests/test_decomp_stackreg.cpp): dynamic stack allocations (_alloca and
// _malloca with stack arguments passed below them), an over-aligned local (stack realignment), a frame large enough
// for __chkstk, doubles kept in callee-saved xmm registers next to an escaped local, a function returning its
// argument and a tail-jump wrapper passing stack arguments on. None of them may read the stack pointer or another
// register uninitialized in the decompiled C.
#include <malloc.h>
#include <stdio.h>
#include <string.h>

__declspec(noinline) int sr_sink6(const char* p, int n, int a, int b, int c, int d) {
    return printf("%s %d %d %d %d %d\n", p, n, a, b, c, d);
}

__declspec(noinline) void sr_fill(double* v) {
    for (int i = 0; i < 4; ++i) v[i] += i;
}

__declspec(noinline) int sr_alloca(int n, int a) {
    char* p = (char*)_alloca(n + 1);
    memset(p, 'x', n);
    p[n] = 0;
    return sr_sink6(p, n, a, a + 1, a + 2, a + 3);
}

__declspec(noinline) int sr_malloca(int n, int a) {
    char* p = (char*)_malloca(n + 1);
    if (!p) return -1;
    memset(p, 'y', n);
    p[n] = 0;
    const int r = sr_sink6(p, n, a, 1, 2, 3);
    _freea(p);
    return r;
}

__declspec(noinline) int sr_aligned(int a) {
    __declspec(align(64)) char buf[128];
    sprintf(buf, "%d", a);
    return sr_sink6(buf, a, (int)strlen(buf), 2, 3, 4);
}

__declspec(noinline) int sr_bigframe(int a) {
    char buf[16384];
    sprintf(buf, "%d", a);
    return sr_sink6(buf, a, (int)strlen(buf), buf[1], 3, 4);
}

__declspec(noinline) double sr_xmm(double x, double y) {
    double v[4] = { x, y, x * y, x + y };
    sr_fill(v);
    const double s = x * 3.0 + y;
    sr_fill(v);
    return s + v[0] + v[3] + x * y;
}

struct SrNode {
    int a, b;
    struct SrNode* next;
};

__declspec(noinline) struct SrNode* sr_init(struct SrNode* n, int a) {
    n->a = a;
    n->b = 0;
    n->next = 0;
    return n;
}

__declspec(noinline) int sr_wrap(const char* p, int n, int a, int b, int c, int d) { return sr_sink6(p, n, a, b, c, d); }

int main(int argc, char** argv) {
    (void)argv;
    struct SrNode node;
    int r = sr_alloca(argc + 3, argc);
    r += sr_malloca(argc * 100, argc);
    r += sr_aligned(argc);
    r += sr_bigframe(argc);
    r += (int)sr_xmm(argc, 2.5);
    r += sr_init(&node, argc)->a;
    return r + sr_wrap("w", argc, 1, 2, 3, 4);
}
