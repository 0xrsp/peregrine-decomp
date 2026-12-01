// Fixture: expression printing and types (tests/test_decomp_exprs.cpp). Constants in the signedness of their type,
// range-check compares, casts C makes anyway, pointer arithmetic on typed pointers, intrinsic names of SSE / FMA /
// double-width shift instructions, sbb / bt idioms.
#include <intrin.h>
#include <immintrin.h>
#include <stddef.h>
#include <stdint.h>

#define NOINLINE __declspec(noinline)

volatile int g_sink;
uint64_t g_cookie = 0x2B992DDFA232;
static const unsigned char g_hexval[16] = { 9, 3, 7, 1, 0, 4, 2, 8, 6, 5, 15, 11, 13, 12, 10, 14 };

typedef struct ExNode {
    int kind;
    int flags;
    long long count;
    struct ExNode* next;
} ExNode;

NOINLINE void ex_touch(void* p) { g_sink += (int)((size_t)p >> 4); }

// `return -1;` of an int function (not 0xFFFFFFFF)
NOINLINE int ex_find(const int* a, int n, int x) {
    for (int i = 0; i < n; ++i)
        if (a[i] == x) return i;
    return -1;
}

// h != 0 && h != -1: `lea rax, [rcx-1]; cmp rax, -3`
NOINLINE int ex_valid(intptr_t h) {
    if (h != 0 && h != -1) {
        ex_touch((void*)h);
        return 1;
    }
    return 0;
}

// pointer decoding: rotate by `cookie & 63` (no (char) cast on the count)
NOINLINE uint64_t ex_decode(uint64_t p) {
    const uint64_t c = g_cookie;
    return _rotr64(p ^ c, (int)(c & 63));
}

// sign extension of an int added to a 64-bit value: C widens it itself
NOINLINE long long ex_widen(int a, long long b) { return a + b; }

// a byte table in .rdata indexed by a value
NOINLINE int ex_table(unsigned x) { return g_hexval[x & 15] + g_hexval[(x >> 4) & 15]; }

// address of a field of a struct pointer
NOINLINE int ex_field_addr(ExNode* n, int c) {
    if (c) return (int)n->count + n->kind;
    ex_touch(&n->count);
    return n->flags;
}

// a pointer loaded through a pointer to a pointer
NOINLINE int ex_deref2(int*** p) { return ***p + 1; }

// SSE2 intrinsics: _mm_cmpeq_epi16, _mm_shufflelo_epi16, zero vectors
NOINLINE int ex_sse(const short* p, short c) {
    const __m128i k = _mm_shuffle_epi32(_mm_shufflelo_epi16(_mm_cvtsi32_si128((unsigned short)c), 0), 0);
    const __m128i v = _mm_loadu_si128((const __m128i*)p);
    const __m128i z = _mm_or_si128(_mm_cmpeq_epi16(v, _mm_setzero_si128()), _mm_cmpeq_epi16(v, k));
    return _mm_movemask_epi8(z);
}

// scalar FMA: fma(a, b, c)
__attribute__((target("fma"))) NOINLINE double ex_fma(double a, double b, double c) {
    return _mm_cvtsd_f64(_mm_fmadd_sd(_mm_set_sd(a), _mm_set_sd(b), _mm_set_sd(c)));
}

#if defined(_M_X64)
// memcmp's tail: sbb eax, eax; sbb eax, -1 (b ? -1 : 1)
__attribute__((naked)) NOINLINE int ex_sbb(size_t a, size_t b) {
    __asm__(".intel_syntax noprefix\n"
            "  xor eax, eax\n"
            "  cmp rcx, rdx\n"
            "  jz 1f\n"
            "  sbb eax, eax\n"
            "  sbb eax, -1\n"
            "1: ret\n"
            ".att_syntax\n");
}

// bt + jae: a condition on one bit (no `!!`)
__attribute__((naked)) NOINLINE int ex_bt(unsigned x) {
    __asm__(".intel_syntax noprefix\n"
            "  xor eax, eax\n"
            "  bt ecx, 9\n"
            "  jae 1f\n"
            "  mov eax, 7\n"
            "1: ret\n"
            ".att_syntax\n");
}

// shrd r64: __shiftright128
NOINLINE uint64_t ex_shrd(uint64_t lo, uint64_t hi, int n) { return __shiftright128(lo, hi, (unsigned char)n); }
#else
__attribute__((naked)) NOINLINE int ex_sbb(size_t a, size_t b) {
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

__attribute__((naked)) NOINLINE int ex_bt(unsigned x) {
    __asm__(".intel_syntax noprefix\n"
            "  mov ecx, [esp+4]\n"
            "  xor eax, eax\n"
            "  bt ecx, 9\n"
            "  jae 1f\n"
            "  mov eax, 7\n"
            "1: ret\n"
            ".att_syntax\n");
}

// shrd r32 of a 64-bit shift: a half of (hi:lo) >> n
NOINLINE uint64_t ex_shrd(uint64_t lo, uint64_t hi, int n) { return (lo >> (n & 31)) + hi; }
#endif

int main(int argc, char** argv) {
    int arr[4] = { argc, 2, 3, 4 };
    ExNode n = { 0 };
    int* pi = &arr[1];
    int** ppi = &pi;
    short sh[8] = { (short)argc, 1, 2, 0, 0, 0, 0, 0 };
    uint64_t a = (uint64_t)argc, b = 7;
    int r = ex_find(arr, 4, argc) + ex_valid((intptr_t)argc) + (int)ex_decode((uint64_t)(size_t)argv);
    r += (int)ex_widen(argc, (long long)(size_t)argv) + ex_table((unsigned)argc) + ex_field_addr(&n, argc - 1) + ex_deref2(&ppi);
    r += ex_sse(sh, (short)argc) + (int)ex_fma((double)argc, 2.0, 3.0) + ex_sbb((size_t)argc, 3) + ex_bt((unsigned)argc);
    r += (int)ex_shrd(a, b, argc);
    return r;
}
