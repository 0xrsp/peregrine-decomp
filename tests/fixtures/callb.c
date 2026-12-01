// Call boundary fixture (tests/test_decomp_callb.cpp): call outputs read at two widths, a float output forwarded
// through a phi, prologue register saves in the outgoing argument area, locals there, variadic callees.
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>

static volatile int g_vals[8];
volatile long long g_flag;
int (*volatile g_fn0)(void);
int (*volatile g_fn2)(int, int);
HANDLE volatile g_heap;

__declspec(noinline) long long callb_get64(int i) { return g_vals[i & 7] * 0x100000001ll; }

// The full result is returned, its low half tested: one call, two widths of rax.
__declspec(noinline) long long callb_two_widths(char keep, int i) {
    const long long r = callb_get64(i);
    if ((int)r != 0 && !keep) g_flag = 0;
    return r;
}

// xmm0 after a call on either path is no argument of the next call.
__declspec(noinline) int callb_phi_out(int x) {
    DWORD t = GetTickCount();
    if (x) t += GetCurrentProcessId();
    return (int)t + IsDebuggerPresent();
}

// A callee-saved register pushed in the prologue sits where a 5th argument would go.
__declspec(noinline) int callb_saved(int x) { return g_fn0() + x; }

// The save of a shrink-wrapped prologue (after an early-out test).
static int g_errs[4];
volatile int g_err_idx;
__declspec(noinline) int* callb_errno(void) { return &g_errs[g_err_idx & 3]; }
__declspec(noinline) void callb_free(void* p) {
    if (p) {
        if (!HeapFree(g_heap, 0, p)) {
            const int e = (int)GetLastError();
            *callb_errno() = e;
        }
    }
}

// A local in the outgoing area whose address is an argument.
__declspec(noinline) int callb_protect(void* p, SIZE_T n) {
    DWORD old = 0;
    return VirtualProtect(p, n, PAGE_EXECUTE_READWRITE, &old) != 0;
}

// A local stored to the outgoing area around a two-argument indirect call.
__declspec(noinline) int callb_spill(int x) {
    volatile long long t = x * 3ll;
    const int r = g_fn2(x, 5);
    return r + (int)t;
}

// Variadic callee with two named arguments; the caller's own 4th argument stays in r9 untouched.
__declspec(noinline) int callb_fmt(char* buf, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    const int r = vsprintf_s(buf, 64, fmt, ap);
    va_end(ap);
    return r;
}
__declspec(noinline) int callb_use_fmt(char* buf, int a, int b, int c) { return callb_fmt(buf, "%d:", a) + b; }

// The format string asks for the arguments passed through in place.
__declspec(noinline) int callb_log2(void* unused, int a, int b) {
    (void)unused;
    return printf("%d %d\n", a, b);
}

int main(int argc, char** argv) {
    char buf[64];
    (void)argv;
    g_fn0 = (int (*)(void))GetTickCount;
    g_heap = GetProcessHeap();
    int r = (int)callb_two_widths((char)argc, argc) + callb_phi_out(argc) + callb_saved(argc);
    callb_free(HeapAlloc(g_heap, 0, 16));
    r += callb_protect(buf, sizeof(buf)) + callb_use_fmt(buf, argc, 2, 3) + callb_log2(0, argc, r);
    if (g_fn2) r += callb_spill(argc);
    return r;
}
