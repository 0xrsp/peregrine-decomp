// Fixture: control-flow shapes that used to print as gotos (tests/test_decomp_structure.cpp checks the C output):
// multi-exit loops, short-circuit conditions leaving a loop, switches lowered to compare trees, shared cleanup tails,
// nested conditions, joins laid out before their branches.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NOINLINE __declspec(noinline)

volatile int g_st;

NOINLINE int st_use(int x) { g_st += x; return g_st; }

// A search loop with two exits: found (break) and a negative entry (its own statements, then break).
NOINLINE int st_find(const int* p, int n, int key) {
    int i;
    for (i = 0; i < n; ++i) {
        if (p[i] == key) break;
        if (p[i] < 0) {
            g_st = -1;
            break;
        }
    }
    return i;
}

// Loop exits with statements of their own, code after the loop: breaks.
NOINLINE int st_breaks(const int* p, int n, int key) {
    int i, r = 0;
    for (i = 0; i < n; ++i) {
        if (p[i] == key) {
            r = 1;
            break;
        }
        if (p[i] < 0) {
            g_st = i;
            r = 2;
            break;
        }
    }
    st_use(r);
    return i + r;
}

// A short-circuit condition that leaves the loop, a continue in the middle.
NOINLINE int st_scan(const int* p, int n, int lo, int hi) {
    int sum = 0;
    for (int i = 0; i < n; ++i) {
        if (p[i] == 0) continue;
        if (p[i] > lo && p[i] < hi) break;
        sum += st_use(p[i]);
    }
    return sum;
}

// A sparse switch (a tree of compares, no jump table) with shared case bodies and a fall-through.
NOINLINE int st_kind(int c) {
    switch (c) {
        case 10:
        case 700: return st_use(1);
        case 3000: return st_use(2);
        case 45000:
        case 90000: g_st++;  // fall through
        case 120000: return st_use(3);
        case -5: return st_use(4);
        default: return 0;
    }
}

// Error paths sharing one cleanup tail.
NOINLINE int st_cleanup(int n) {
    char* a = (char*)malloc(n);
    if (!a) return -1;
    char* b = (char*)malloc(n);
    if (!b) goto fail_a;
    if (st_use(n) < 0) goto fail_b;
    memset(a, 0, n);
    memset(b, 1, n);
    g_st = a[0] + b[0];
    free(b);
    free(a);
    return 0;
fail_b:
    free(b);
fail_a:
    free(a);
    return -2;
}

// Nested conditions with one action: one condition joined with &&.
NOINLINE int st_nested(int a, int b, int c) {
    int r = -1;
    if (a > 0) {
        if (g_st > b) r = st_use(c);
    }
    return r;
}

// A loop whose exit test sits in the middle (cold path laid out after the loop).
NOINLINE int st_mid(const char* s) {
    int n = 0;
    for (;;) {
        char c = *s++;
        if (c == 0) break;
        if (c == '%') {
            if (*s == 0) return -1;
            ++s;
            n += 2;
            continue;
        }
        ++n;
    }
    return n;
}

int main(int argc, char** argv) {
    volatile int v = argc;
    int arr[4] = { v, v + 1, -v, v + 3 };
    int r = st_find(arr, 4, v + 3) + st_breaks(arr, 4, v + 1) + st_scan(arr, 4, v, v + 2) + st_kind(argv[0][0]) + st_cleanup(v + 8);
    r += st_nested(v, v + 1, v + 2) + st_mid(argv[0]);
    printf("%d\n", r);
    return 0;
}
