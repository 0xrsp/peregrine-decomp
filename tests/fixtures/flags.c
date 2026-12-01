// Fixture: flags that only some instructions define (mul / imul overflow, adc / sbb carries, bt*, bsr, pcmpistri)
// and instructions with several outputs (cpuid, xadd, cmpxchg, xgetbv, rdtsc). tests/test_decomp_flags.cpp checks
// that the C states them as conditions / intrinsics instead of __flag_* / __*_outN.
#include <intrin.h>
#include <immintrin.h>
#include <stddef.h>
#include <stdint.h>

#define NOINLINE __declspec(noinline)

// mul + jo / cmovo: operator new[]-style size checks
NOINLINE size_t fl_umul_ovf(size_t n, size_t m) {
    size_t r;
    if (__builtin_mul_overflow(n, m, &r)) return (size_t)-1;
    return r;
}

NOINLINE size_t fl_umul_k(size_t n) {
    size_t r;
    return __builtin_mul_overflow(n, (size_t)24, &r) ? (size_t)-1 : r;
}

NOINLINE int fl_smul_ovf(int a, int b) {
    int r;
    if (__builtin_mul_overflow(a, b, &r)) return 0x7FFFFFFF;
    return r;
}

NOINLINE int fl_smul_k(int a) {
    int r;
    if (__builtin_mul_overflow(a, 100, &r)) return -1;
    return r;
}

// adc / sbb carry chains
NOINLINE unsigned fl_addcarry(unsigned a, unsigned b, unsigned c, unsigned d, unsigned* hi) {
    unsigned lo;
    const unsigned char cf = _addcarry_u32(0, a, b, &lo);
    return _addcarry_u32(cf, c, d, hi) ? lo + 1 : lo;
}

NOINLINE unsigned fl_subborrow(unsigned a, unsigned b, unsigned c, unsigned d, unsigned* hi) {
    unsigned lo;
    const unsigned char cf = _subborrow_u32(0, a, b, &lo);
    return _subborrow_u32(cf, c, d, hi) ? lo ^ 1 : lo;
}

// bts / btr / btc on registers: the old bit and the new value
NOINLINE int fl_bts(long x, long n, long* out) {
    const unsigned char old = _bittestandset(&x, n);
    *out = x;
    return old;
}

NOINLINE int fl_btr(long x, long* out) {
    const unsigned char old = _bittestandreset(&x, 13);
    *out = x;
    return old;
}

// bsr + jz: the zero test is on the source
NOINLINE int fl_bsr(unsigned long x) {
    unsigned long i;
    if (!_BitScanReverse(&i, x)) return -1;
    return (int)i;
}

// pcmpistri + its flags
__attribute__((target("sse4.2"))) NOINLINE int fl_cmpistr(const char* a, const char* b) {
    const __m128i x = _mm_loadu_si128((const __m128i*)a), y = _mm_loadu_si128((const __m128i*)b);
    if (_mm_cmpistrc(x, y, 0x0C)) return _mm_cmpistri(x, y, 0x0C);
    return _mm_cmpistrz(x, y, 0x0C) ? -2 : -1;
}

// cpuid: four outputs
NOINLINE int fl_cpuid(int* out) {
    int info[4];
    __cpuid(info, 1);
    out[0] = info[0];
    out[1] = info[1];
    __cpuidex(info, 7, 0);
    return info[1] ^ info[2] ^ info[3];
}

static volatile long g_count;
static volatile long long g_count64;
static void* volatile g_ptr;

// lock xadd / cmpxchg: the old value
NOINLINE long fl_xadd(long v) { return _InterlockedExchangeAdd(&g_count, v); }
NOINLINE long fl_dec(void) { return _InterlockedDecrement(&g_count) == 0; }
NOINLINE long long fl_xadd64(long long v) { return _InterlockedExchangeAdd64(&g_count64, v) + 1; }
NOINLINE long fl_cmpxchg(long v, long cmp) { return _InterlockedCompareExchange(&g_count, v, cmp); }

NOINLINE int fl_cas_ptr(void* p) {
    return _InterlockedCompareExchangePointer((void* volatile*)&g_ptr, p, NULL) == NULL;
}

// xgetbv / rdtsc: edx:eax as one 64-bit value
__attribute__((target("xsave"))) NOINLINE unsigned long long fl_xgetbv(void) { return _xgetbv(0) & 6; }
NOINLINE unsigned long long fl_rdtsc(void) { return __rdtsc() >> 3; }

// Hand-written shapes MSVC emits: a loop rotated around its test (the jz reads the flags of a cmp in either
// predecessor), and memcmp's tail `sbb eax, eax; sbb eax, -1` (-1 / 1 from the carry).
#if defined(_M_X64)
__attribute__((naked)) NOINLINE void* fl_phi_loop(void** p, void** end) {
    __asm__(".intel_syntax noprefix\n"
            "  cmp rcx, rdx\n"
            "1: jz 3f\n"
            "  mov rax, [rcx]\n"
            "  test rax, rax\n"
            "  jnz 2f\n"
            "  add rcx, 8\n"
            "  cmp rcx, rdx\n"
            "  jmp 1b\n"
            "3: xor eax, eax\n"
            "2: ret\n"
            ".att_syntax\n");
}

__attribute__((naked)) NOINLINE int fl_sbb_sign(size_t a, size_t b) {
    __asm__(".intel_syntax noprefix\n"
            "  xor eax, eax\n"
            "  cmp rcx, rdx\n"
            "  jz 1f\n"
            "  sbb eax, eax\n"
            "  sbb eax, -1\n"
            "1: ret\n"
            ".att_syntax\n");
}
#else
__attribute__((naked)) NOINLINE void* fl_phi_loop(void** p, void** end) {
    __asm__(".intel_syntax noprefix\n"
            "  mov ecx, [esp+4]\n"
            "  mov edx, [esp+8]\n"
            "  cmp ecx, edx\n"
            "1: jz 3f\n"
            "  mov eax, [ecx]\n"
            "  test eax, eax\n"
            "  jnz 2f\n"
            "  add ecx, 4\n"
            "  cmp ecx, edx\n"
            "  jmp 1b\n"
            "3: xor eax, eax\n"
            "2: ret\n"
            ".att_syntax\n");
}

__attribute__((naked)) NOINLINE int fl_sbb_sign(size_t a, size_t b) {
    __asm__(".intel_syntax noprefix\n"
            "  mov ecx, [esp+4]\n"
            "  xor eax, eax\n"
            "  cmp ecx, [esp+8]\n"
            "  jz 1f\n"
            "  sbb eax, eax\n"
            "  sbb eax, -1\n"
            "1: ret\n"
            ".att_syntax\n");
}
#endif

int main(int argc, char** argv) {
    volatile size_t n = (size_t)argc;
    long l = 0;
    unsigned hi = 0;
    int info[2];
    int r = (int)fl_umul_ovf(n, n + 3) + (int)fl_umul_k(n) + fl_smul_ovf(argc, argc + 5) + fl_smul_k(argc);
    r += (int)fl_addcarry((unsigned)n, 3, 4, 5, &hi) + (int)fl_subborrow((unsigned)n, 3, 4, 5, &hi);
    r += fl_bts(argc, argc & 31, &l) + fl_btr(argc, &l) + fl_bsr((unsigned long)n);
    r += fl_cmpistr(argv[0], argv[0]) + fl_cpuid(info);
    r += (int)fl_xadd(argc) + (int)fl_dec() + (int)fl_xadd64(argc) + (int)fl_cmpxchg(argc, 2) + fl_cas_ptr(argv);
    r += (int)fl_xgetbv() + (int)fl_rdtsc();
    r += (int)(size_t)fl_phi_loop((void**)argv, (void**)argv + argc) + fl_sbb_sign(n, (size_t)argc);
    return r + (int)l + (int)hi;
}
