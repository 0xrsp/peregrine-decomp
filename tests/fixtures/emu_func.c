// Function-mode emulator fixture (tests/test_emu_target.cpp, docs/notes/emu-target.md): small routines the
// emulator runs in isolation through `emu_call`: string decryption (into a caller buffer and in place in .data),
// xor loops, a computed jump table, a function-pointer dispatch (indirect call targets), a CRC, recursion, imports
// answered by stubs, a stack-built string passed to an import, and more than four arguments (Win64 stack args).
// Built x64 /O2 and /Od with /GS- (no security cookie checks in the small functions).
#include <windows.h>

#define NOINLINE __declspec(noinline)

typedef unsigned char u8;
typedef unsigned int u32;

// "Hello, emulator!" xor-ed with the rotating key below (external linkage, so the compiler can't fold it).
u8 g_key[8] = { 0x13, 0x37, 0x42, 0x5A, 0x99, 0xC3, 0x0F, 0x77 };
u8 g_enc[16] = {
    'H' ^ 0x13, 'e' ^ 0x37, 'l' ^ 0x42, 'l' ^ 0x5A, 'o' ^ 0x99, ',' ^ 0xC3, ' ' ^ 0x0F, 'e' ^ 0x77,
    'm' ^ 0x13, 'u' ^ 0x37, 'l' ^ 0x42, 'a' ^ 0x5A, 't' ^ 0x99, 'o' ^ 0xC3, 'r' ^ 0x0F, '!' ^ 0x77,
};

// Decrypted in place by decrypt_inplace: "secret.dll" ^ 0x5C (writable, in .data).
static u8 g_secret[11] = {
    's' ^ 0x5C, 'e' ^ 0x5C, 'c' ^ 0x5C, 'r' ^ 0x5C, 'e' ^ 0x5C, 't' ^ 0x5C, '.' ^ 0x5C, 'd' ^ 0x5C, 'l' ^ 0x5C, 'l' ^ 0x5C, 0,
};

// Decrypts g_enc into `out` (at most cap - 1 characters, terminated); returns the length.
NOINLINE int decrypt_str(char* out, int cap) {
    int n = 0;
    for (int i = 0; i < (int)sizeof(g_enc) && n + 1 < cap; ++i) out[n++] = (char)(g_enc[i] ^ g_key[i & 7]);
    if (cap > 0) out[n] = 0;
    return n;
}

// Decrypts g_secret in place (once: the first byte tells) and returns it.
NOINLINE const char* decrypt_inplace(void) {
    if (g_secret[0] != 's')
        for (int i = 0; g_secret[i]; ++i) g_secret[i] ^= 0x5C;
    return (const char*)g_secret;
}

// buf[i] ^= key for n bytes; returns the xor of all output bytes.
NOINLINE u8 xor_buf(u8* buf, int n, u8 key) {
    u8 acc = 0;
    for (int i = 0; i < n; ++i) {
        buf[i] ^= key;
        acc ^= buf[i];
    }
    return acc;
}

// A switch dense enough for a jump table.
NOINLINE int dispatch(int op, int a, int b) {
    switch (op) {
        case 0: return a + b;
        case 1: return a - b;
        case 2: return a & b;
        case 3: return a | b;
        case 4: return a ^ b;
        case 5: return b - a;
        case 6: return a + a + b;
        case 7: return ~a;
        default: return -1;
    }
}

// Function-pointer dispatch: the indirect call targets are only known at run time.
NOINLINE static int op_add(int x) { return x + 100; }
NOINLINE static int op_sub(int x) { return x - 100; }
NOINLINE static int op_neg(int x) { return -x; }
typedef int (*OpFn)(int);
NOINLINE static int op_dbl(int x) { return x + x; }
OpFn g_ops[4] = { op_add, op_sub, op_neg, op_dbl };
NOINLINE int call_through(int i, int x) { return g_ops[i & 3](x); }

// Bitwise CRC-32 (reflected, polynomial 0xEDB88320).
NOINLINE u32 crc32_buf(const u8* p, int n) {
    u32 crc = 0xFFFFFFFFu;
    for (int i = 0; i < n; ++i) {
        crc ^= p[i];
        for (int k = 0; k < 8; ++k) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1)));
    }
    return ~crc;
}

// Recursion.
NOINLINE int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
NOINLINE int ackermann(int m, int n) {
    if (m == 0) return n + 1;
    if (n == 0) return ackermann(m - 1, 1);
    return ackermann(m - 1, ackermann(m, n - 1));
}

// More than four arguments: e and f arrive on the stack (Win64).
NOINLINE long long sum6(long long a, long long b, long long c, long long d, long long e, long long f) {
    return ((((a - b) ^ c) - d) ^ e) - f;      // order-sensitive, no multiply (core instructions at /Od)
}

// Imports: answered by stubs in function mode.
NOINLINE unsigned ticks_plus(unsigned x) { return GetTickCount() + x; }

// A string built on the stack and handed to an import.
NOINLINE void say_stack(void) {
    char s[12];
    s[0] = 's'; s[1] = 't'; s[2] = 'a'; s[3] = 'c'; s[4] = 'k'; s[5] = '-';
    s[6] = 'b'; s[7] = 'u'; s[8] = 'i'; s[9] = 'l'; s[10] = 't'; s[11] = 0;
    OutputDebugStringA(s);
}

// Endless loop (instruction limit test).
NOINLINE int spin(volatile int* p) {
    int n = 0;
    while (*p == 0) ++n;
    return n;
}

int main(int argc, char** argv) {
    (void)argv;
    char buf[32];
    u8 data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    volatile int zero = argc > 100;
    int r = decrypt_str(buf, sizeof(buf));
    r += decrypt_inplace()[0];
    r += xor_buf(data, 8, (u8)argc);
    r += dispatch(argc, 3, 4);
    r += call_through(argc, 5);
    r += (int)crc32_buf(data, 8);
    r += fib(argc + 5) + ackermann(argc, 2);
    r += (int)sum6(argc, 2, 3, 4, 5, 6);
    r += (int)ticks_plus(argc);
    say_stack();
    if (argc > 100) r += spin(&zero);
    return r & 0x7F;
}
