// Fixture: structuring round two (tests/test_decomp_structure2.cpp checks the C output): longer shared return tails,
// a value set deep in nested conditions with a computed default (statements sunk into the arms), an endless loop left
// by jumps to a join, a count loop with its test before the decrement (MSVC's layout, in assembly), a dense switch
// through a two-level byte table where most values reach the default (assembly).
#include <stdio.h>

#define NOINLINE __declspec(noinline)

volatile int g_s2;

NOINLINE int s2_use(int x) { g_s2 += x; return g_s2; }

// Three ways into one cleanup tail of several statements ending in a return.
NOINLINE int s2_retail(int a, int b, int c) {
    if (a > 10) {
        if (b < 0) goto fail;
        g_s2 = a;
        if (c == 3) goto fail;
        return s2_use(b);
    }
    if (c > a) goto fail;
    return s2_use(a * c);
fail:
    s2_use(-1);
    g_s2 += b;
    s2_use(c);
    return -1;
}

// A value set deep in nested conditions; every other path computes the default (a join with several predecessors).
NOINLINE int s2_sink(int a, int b, int c) {
    int r;
    if (a > 0) {
        s2_use(a);
        if (b > 0) {
            s2_use(b);
            if (c > b) {
                r = s2_use(c);
                goto done;
            }
        }
    }
    r = s2_use(7);
done:
    return s2_use(r) + 1;
}

// An endless loop left only by jumps to the code after the if around it.
NOINLINE int s2_endless(const short* s, int flag) {
    int found;
    if (flag) {
        found = 0;
        for (;;) {
            short c = *s++;
            if (c == 0) goto out;
            if (c == 'x') {
                found = s2_use(2);
                goto out;
            }
            s2_use(c);
        }
    }
    found = s2_use(1);
out:
    g_s2 = found;
    return s2_use(found);
}

// s2_count(p, n): calls s2_use(p[i]) n times; the loop tests n == 1 before the decrement (MSVC's layout).
// s2_dense(x): a switch over 0..23 through a byte index table; 18 of the 24 values reach the default.
void s2_count(const char* p, unsigned n);
int s2_dense(int x);
#ifdef _WIN64
__asm__(
    ".intel_syntax noprefix\n"
    ".text\n"
    ".globl s2_count\n"
    ".p2align 4\n"
    "s2_count:\n"
    "    push rbx\n"
    "    push rsi\n"
    "    sub rsp, 40\n"
    "    mov rbx, rcx\n"
    "    mov esi, edx\n"
    "    test esi, esi\n"
    "    jz s2c_done\n"
    "s2c_top:\n"
    "    movsx ecx, byte ptr [rbx]\n"
    "    call s2_use\n"
    "    inc rbx\n"
    "    cmp esi, 1\n"
    "    je s2c_done\n"
    "    dec esi\n"
    "    jmp s2c_top\n"
    "s2c_done:\n"
    "    add rsp, 40\n"
    "    pop rsi\n"
    "    pop rbx\n"
    "    ret\n"
    "    int3\n"
    ".globl s2_dense\n"
    ".p2align 4\n"
    "s2_dense:\n"
    "    cmp ecx, 23\n"
    "    ja s2d_default\n"
    "    movsxd rax, ecx\n"
    "    lea rdx, [rip + __ImageBase]\n"
    "    movzx eax, byte ptr [rdx + rax + s2d_index@IMGREL]\n"
    "    mov ecx, dword ptr [rdx + 4*rax + s2d_table@IMGREL]\n"
    "    add rcx, rdx\n"
    "    jmp rcx\n"
    "s2d_c0:\n"
    "    mov eax, 100\n"
    "    ret\n"
    "s2d_c1:\n"
    "    mov eax, 200\n"
    "    ret\n"
    "s2d_c2:\n"
    "    mov eax, 300\n"
    "    ret\n"
    "s2d_default:\n"
    "    mov eax, -1\n"
    "    ret\n"
    "    int3\n"
    ".p2align 2\n"
    "s2d_table:\n"
    "    .long s2d_c0@IMGREL\n"
    "    .long s2d_c1@IMGREL\n"
    "    .long s2d_c2@IMGREL\n"
    "    .long s2d_default@IMGREL\n"
    "s2d_index:\n"
    "    .byte 0, 3, 3, 1, 3, 3, 3, 3, 2, 3, 3, 3, 3, 3, 0, 3, 3, 3, 3, 1, 3, 3, 3, 2\n"
    ".att_syntax\n");
#else
__asm__(
    ".intel_syntax noprefix\n"
    ".text\n"
    ".globl _s2_count\n"
    ".p2align 4\n"
    "_s2_count:\n"
    "    push esi\n"
    "    push edi\n"
    "    mov edi, dword ptr [esp + 12]\n"
    "    mov esi, dword ptr [esp + 16]\n"
    "    test esi, esi\n"
    "    jz s2c_done\n"
    "s2c_top:\n"
    "    movsx eax, byte ptr [edi]\n"
    "    push eax\n"
    "    call _s2_use\n"
    "    add esp, 4\n"
    "    inc edi\n"
    "    cmp esi, 1\n"
    "    je s2c_done\n"
    "    dec esi\n"
    "    jmp s2c_top\n"
    "s2c_done:\n"
    "    pop edi\n"
    "    pop esi\n"
    "    ret\n"
    "    int3\n"
    ".globl _s2_dense\n"
    ".p2align 4\n"
    "_s2_dense:\n"
    "    mov eax, dword ptr [esp + 4]\n"
    "    cmp eax, 23\n"
    "    ja s2d_default\n"
    "    movzx eax, byte ptr [eax + s2d_index]\n"
    "    jmp dword ptr [4*eax + s2d_table]\n"
    "s2d_c0:\n"
    "    mov eax, 100\n"
    "    ret\n"
    "s2d_c1:\n"
    "    mov eax, 200\n"
    "    ret\n"
    "s2d_c2:\n"
    "    mov eax, 300\n"
    "    ret\n"
    "s2d_default:\n"
    "    mov eax, -1\n"
    "    ret\n"
    "    int3\n"
    ".p2align 2\n"
    "s2d_table:\n"
    "    .long s2d_c0\n"
    "    .long s2d_c1\n"
    "    .long s2d_c2\n"
    "    .long s2d_default\n"
    "s2d_index:\n"
    "    .byte 0, 3, 3, 1, 3, 3, 3, 3, 2, 3, 3, 3, 3, 3, 0, 3, 3, 3, 3, 1, 3, 3, 3, 2\n"
    ".att_syntax\n");
#endif

int main(int argc, char** argv) {
    volatile int v = argc;
    short str[4] = { (short)('a' + v), 'x', 0, 0 };
    int r = s2_retail(v, v - 2, v + 1) + s2_sink(v, v + 1, v + 2) + s2_endless(str, v) + s2_dense(v + 2);
    s2_count(argv[0], (unsigned)v + 2);
    printf("%d\n", r);
    return 0;
}
