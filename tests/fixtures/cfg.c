// Control Flow Guard fixture (built with /guard:cf, x64 + x86): indirect calls go through
// __guard_dispatch_icall_fptr (x64, target in rax) / __guard_check_icall_fptr (x86, target in ecx); a getter that
// returns the address of a global; zeroed argument registers right after a call (their old values are undefined).
#include <stdint.h>
#include <stdio.h>

typedef void (*Cb3)(int, int, int);

static int g_counter;
Cb3 volatile g_cb;

__declspec(noinline) int* cfg_get_counter(void) { return &g_counter; }
int* (*volatile g_getter)(void) = cfg_get_counter;      // keeps the getter (a direct call would be folded away)

__declspec(noinline) int cfg_call3(int x) {
    const int r = printf("%d\n", x);       // a call: rcx / rdx / r8 hold nothing useful after it
    g_cb(0, 2, 0);
    return r;
}

static void cb(int a, int b, int c) { printf("%d %d %d\n", a, b, c); }

// The CRT's pointer encoding uses the /GS cookie as its key: a compare with it is a real test (not a cookie check).
extern uintptr_t __security_cookie;
__declspec(noinline) int cfg_count_encoded_null(const uintptr_t* p, int n) {
    int k = 0;
#pragma clang loop vectorize(disable) unroll(disable)
    for (int i = 0; i < n; ++i)
        if (p[i] == __security_cookie) ++k;
    return k;
}

int main(int argc, char** argv) {
    (void)argv;
    g_cb = cb;
    *g_getter() += argc;
    return cfg_call3(argc) + g_counter + cfg_count_encoded_null((const uintptr_t*)argv, argc);
}
