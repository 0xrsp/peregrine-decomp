// Fixture: small functions with a known decompilation shape (tests/test_decomp.cpp checks the C output).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NOINLINE __declspec(noinline)

NOINLINE int dc_div7(int a, int b, int c) { return (a * b + c) / 7; }
NOINLINE unsigned dc_udiv10(unsigned x) { return x / 10; }
NOINLINE int dc_mod5(int x) { return x % 5; }
NOINLINE int dc_sdiv8(int x) { return x / 8; }
NOINLINE unsigned dc_urem16(unsigned x) { return x % 16; }
NOINLINE int dc_args5(int a, int b, int c, int d, int e) { return a + b * c - d + e; }
NOINLINE int dc_args6(int a, int b, int c, int d, int e, int f) { return (a ^ b) + (c | d) + (e & f); }
NOINLINE int dc_call5(int x) { return dc_args5(x, x + 1, 2, 3, 4) + 1; }
NOINLINE int dc_max(int a, int b) { return a > b ? a : b; }
NOINLINE int dc_abs(int a) { return a < 0 ? -a : a; }
NOINLINE double dc_fma(double a, double b) { return a * b + 1.5; }
NOINLINE float dc_fdiv(float a, int b) { return a / (float)b; }
NOINLINE int dc_ftoi(double d) { return (int)(d * 3.0); }

NOINLINE int dc_sum(const int* p, int n) {
    int s = 0;
    for (int i = 0; i < n; ++i) s += p[i];
    return s;
}

NOINLINE int dc_buffer(int x) {
    char buf[64];
    snprintf(buf, sizeof(buf), "value %d", x);
    return (int)strlen(buf);
}

NOINLINE int dc_bigframe(int i) {
    volatile char big[9000];
    big[i] = 1;
    return big[i / 2];
}

NOINLINE unsigned dc_rotl(unsigned x) { return _rotl(x, 5); }

NOINLINE int dc_branch(int a, int b) {
    if (a == b) return 1;
    if (a < b) return 2;
    if ((unsigned)a > (unsigned)b) return 3;
    return 4;
}

// A jump table on x64 (the analysis leaves it unresolved; value-set analysis finds the cases).
NOINLINE int dc_switch(int x, int y) {
    switch (x) {
        case 0: return y + 3;
        case 1: return y * 7 + 1;
        case 2: return y - 11;
        case 3: return y ^ 0x55;
        case 4: return (y << 2) + 9;
        case 5: return y / 3;
        case 6: return dc_abs(y) + 4;
        case 7: return y | 9;
        case 8: return y & 0x1234;
        default: return 0;
    }
}

// Structuring shapes (M8): while, && / ||, break out of a loop, a struct reached through a pointer.
NOINLINE int dc_while(const char* s) {
    int n = 0;
    while (*s && *s != ',') { ++n; ++s; }
    return n;
}

NOINLINE int dc_andor(int a, int b, int c) {
    if ((a > 0 && b > 0) || c == 7) return a + b;
    return c - 1;
}

NOINLINE int dc_find(const int* p, int n, int key) {
    for (int i = 0; i < n; ++i) {
        if (p[i] == key) return i;
        if (p[i] < 0) break;
    }
    return -1;
}

struct dc_rec { int id; int flags; short kind; char tag; long long total; };
NOINLINE long long dc_struct(struct dc_rec* r, int add) {
    r->total += add;
    r->flags |= 4;
    return r->total + r->id + r->kind + r->tag;
}

// Interprocedural types: dc_len's parameter / result come from strlen's prototype, dc_len2 gets them through dc_len.
NOINLINE size_t dc_len(const char* s) { return strlen(s) * 2; }
NOINLINE size_t dc_len2(const char* s) { return dc_len(s) + 1; }

// Output passes and inlining (DESIGN.md §6.6 "Output passes"): a getter of a global, a getter of a constant, a forwarding
// wrapper, a void wrapper, a small single-exit callee, and their user.
static int g_dc_counter = 5;
NOINLINE int dc_get_counter(void) { return g_dc_counter; }
NOINLINE int dc_get_const(void) { return 0x1234; }
NOINLINE int dc_wrap(int x) { return dc_div7(x, 2, 3); }
NOINLINE void dc_vwrap(const char* s) { puts(s); }
NOINLINE int dc_small(int* p, int n) {
    p[0] = n;
    p[1] = dc_mod5(n);
    return p[0] + p[1];
}
NOINLINE int dc_use_inline(int x) {
    int arr[2];
    int r = dc_wrap(x) + dc_get_counter() + dc_get_const();
    dc_vwrap("inline me");
    r += dc_small(arr, x);
    return r + arr[1];
}

// An induction loop with a step other than 1 (for recovery), compound assignments, a char compare, element indexing.
NOINLINE int dc_for(int n) {
    int s = 0;
    for (int i = 0; i < n; i += 3) s += dc_mod5(i);
    return s;
}
NOINLINE unsigned dc_compound(unsigned x, unsigned n) {
    for (unsigned i = 0; i < n; ++i) {
        x ^= (unsigned)dc_mod5((int)i);
        x <<= 1;
        x += 7;
    }
    return x;
}
NOINLINE int dc_chars(const char* s) {
    int n = 0;
    for (; *s; ++s) {
        if (*s == '-') n += 100;
        else if (*s == '#') n += dc_mod5(n);
        else ++n;
    }
    return n;
}
NOINLINE void dc_fill(short* p, int n) {
    for (int i = 0; i < n; ++i) p[i] = (short)dc_mod5(i);
}

// Ternary, guard clauses, else-if chains.
NOINLINE int dc_ternary(int a, int b) {
    int r;
    if (a > b) r = dc_mod5(a);
    else r = dc_sdiv8(b);
    return r * 3;
}
NOINLINE int dc_guard(const int* p, int n) {
    if (!p) return -1;
    if (n <= 0) {
        puts("empty");
        return 0;
    }
    int s = 0;
    for (int i = 0; i < n; ++i) s += dc_mod5(p[i]);
    return s;
}
NOINLINE void dc_elseif(int x) {
    if (x < 0) puts("negative");
    else if (x == 0) dc_vwrap("zero");
    else if (x < 10) printf("small %d\n", x);
    else putchar('L');
    g_dc_counter++;
}

// Role names: a word of bit flags in a register (set, cleared, tested: fl1) next to a counter (stays v<n>).
NOINLINE unsigned dc_flags(const int* p, int n) {
    unsigned fl = 0;
    int big = 0;
    for (int i = 0; i < n; ++i) {
        if (p[i] < 0) fl |= 0x10;
        else if (p[i] == 0) fl |= 0x200;
        if (p[i] > 100) {
            fl &= ~0x10u;
            ++big;
        }
    }
    if (fl & 0x200) puts("zero seen");
    if (fl & 0x10) puts("negative seen");
    printf("%d big\n", big);
    return fl;
}

int main(int argc, char** argv) {
    volatile int v = argc;
    int arr[4] = { v, v + 1, v + 2, v + 3 };
    int r = dc_div7(v, v + 1, v + 2) + (int)dc_udiv10((unsigned)v) + dc_mod5(v) + dc_sdiv8(v) + (int)dc_urem16((unsigned)v);
    r += dc_args6(v, 1, 2, 3, 4, 5) + dc_call5(v) + dc_max(v, 3) + dc_abs(-v) + dc_sum(arr, 4) + dc_buffer(v);
    struct dc_rec rec = { v, 0, 3, 'x', 10 };
    r += dc_while(argv[0]) + dc_andor(v, r, 7) + dc_find(arr, 4, v + 2) + (int)dc_struct(&rec, v);
    r += (int)dc_len2(argv[0]) + dc_switch(v, r) +dc_bigframe(v & 7) +(int)dc_rotl((unsigned)v) + dc_branch(v, 2) + dc_ftoi(dc_fma(v, 2.0)) + (int)dc_fdiv(1.0f, v);
    short sh[8];
    dc_fill(sh, v & 7);
    r += dc_use_inline(v) + dc_for(v) + (int)dc_compound((unsigned)v, 4) + dc_chars(argv[0]) + sh[1];
    r += dc_ternary(v, r) + dc_guard(argc > 1 ? arr : 0, v);
    dc_elseif(v);
    r += (int)dc_flags(arr, 4);
    printf("%d %s\n", r, argv[0]);
    return 0;
}
