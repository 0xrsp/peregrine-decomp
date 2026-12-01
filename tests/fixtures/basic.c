// Fixture: plain C function shapes the analysis has to get right. Names are checked by tests/test_main.cpp;
// the lld /MAP of each build is the ground truth for function starts.
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NOINLINE __declspec(noinline)

NOINLINE __declspec(noreturn) void fx_fatal(const char* msg) {
    fputs(msg, stderr);
    exit(3);
}

NOINLINE void fx_check(int ok) {
    if (!ok) fx_fatal("fx_check failed\n");
}

// Noreturn the analysis can prove: ExitProcess is a known noreturn import, fx_die_twice only reaches fx_die.
// (fx_fatal above ends in the static CRT's exit, which shares code with _cexit and does return in its code.)
NOINLINE __declspec(noreturn) void fx_die(int code) {
    ExitProcess((unsigned)code);
}

NOINLINE void fx_die_twice(int code) {
    if (code > 100) fx_die(code - 100);
    fx_die(code + 1);
}

NOINLINE int fx_recursive(int n) {
    return n <= 1 ? 1 : n * fx_recursive(n - 1) + (n & 3);
}

NOINLINE int fx_switch_dense(int x) {
    switch (x) {
        case 0: return 11;
        case 1: return 23;
        case 2: return 37;
        case 3: return 41;
        case 4: return 59;
        case 5: return 61;
        case 6: return 79;
        case 7: return 83;
        case 8: return 97;
        default: return -1;
    }
}

NOINLINE int fx_switch_sparse(int x) {
    switch (x) {
        case 1: return 3;
        case 100: return 5;
        case 1000: return 7;
        case 10000: return 11;
        case 100000: return 13;
        default: return 0;
    }
}

static NOINLINE int fx_static_helper(int x) {
    return x * 7 + 3;
}

typedef int (*fx_op)(int);
NOINLINE int fx_op_add(int x) { return x + 1; }
NOINLINE int fx_op_mul(int x) { return x * 3; }
NOINLINE int fx_op_neg(int x) { return -x; }
static fx_op const fx_ops[] = { fx_op_add, fx_op_mul, fx_op_neg };    // only reachable through this table

NOINLINE int fx_apply(int i, int x) {
    return fx_ops[i % 3](x);
}

NOINLINE int fx_tail(int x) {
    return fx_recursive(x + 1);
}

NOINLINE void fx_strings(void) {
    puts("peregrine fixture string");
    _putws(L"peregrine wide string");
}

NOINLINE int fx_loop(const char* s) {
    int h = 0;
    while (*s) h = h * 31 + *s++;
    return h;
}

int main(int argc, char** argv) {
    fx_check(argc > 0);
    fx_strings();
    int r = fx_recursive(argc + 3) + fx_switch_dense(argc) + fx_switch_sparse(argc * 100) + fx_static_helper(argc) +
            fx_apply(argc, 5) + fx_tail(argc) + fx_loop(argv[0]);
    if (argc == 42) fx_die_twice(argc);     // before the fx_fatal check, which makes argc > 5 provably dead
    if (argc > 5) fx_fatal("too many arguments\n");
    printf("%d\n", r);
    return 0;
}
