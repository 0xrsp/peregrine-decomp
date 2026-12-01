// Fixture: switch statement shapes for jump-table recovery (src/analysis/switch.cpp), plus hand-written two-level
// (byte index -> jump table) switches in the MSVC style, which clang does not emit itself. Checked by
// tests/test_depth.cpp; every case body is different so no case is folded into a lookup table.
#include <stdio.h>
#include <stdlib.h>

#define NOINLINE __declspec(noinline)

volatile int g_a, g_b, g_c;

NOINLINE void fx_sw_helper(int k) { g_c += k * 7 + 1; }

// 12 consecutive cases: one bounded jump table.
NOINLINE int fx_sw_dense(int x) {
    switch (x) {
        case 0: g_a = 1; break;
        case 1: g_b ^= 5; break;
        case 2: fx_sw_helper(3); break;
        case 3: g_a = g_b * g_c; break;
        case 4: g_c -= 9; break;
        case 5: puts("five"); break;
        case 6: g_b = g_a << 3; break;
        case 7: fx_sw_helper(g_a); break;
        case 8: g_a = g_c / 3 + 1; break;
        case 9: g_c = g_a ^ g_b; break;
        case 10: puts("ten"); break;
        case 11: g_b = -g_b; break;
        default: return -1;
    }
    return g_a + g_b;
}

// Cases 100..112 with holes: the index is adjusted (sub / lea) before the guard.
NOINLINE int fx_sw_offset(int x) {
    switch (x) {
        case 100: g_a += 3; break;
        case 101: g_b = g_a * 5; break;
        case 103: fx_sw_helper(11); break;
        case 104: g_c ^= g_a; break;
        case 105: puts("105"); break;
        case 107: g_a = g_b - g_c; break;
        case 108: g_b <<= 2; break;
        case 110: fx_sw_helper(g_b); break;
        case 111: g_c = 77; break;
        case 112: puts("112"); break;
        default: return 0;
    }
    return g_c;
}

// Far apart values: compare trees, no table.
NOINLINE int fx_sw_sparse(int x) {
    switch (x) {
        case 1: g_a = 2; break;
        case 1000: g_b = 3; break;
        case 50000: fx_sw_helper(5); break;
        case 7000000: puts("seven million"); break;
        default: return 0;
    }
    return 1;
}

// Two-level switches written in assembly: x in [0, 19] -> byte index table -> 4 case blocks.
//   x64: MSVC shape (lea __ImageBase; movzx index; mov ecx, [base+idx*4+table_rva]; add rcx, base; jmp rcx)
//   x86: MSVC shape (movzx eax, byte [eax+index]; jmp [eax*4+table])
int fx_sw_two_level(int x);
#ifdef _WIN64
__asm__(
    ".intel_syntax noprefix\n"
    ".text\n"
    ".globl fx_sw_two_level\n"
    ".p2align 4\n"
    "fx_sw_two_level:\n"
    "    cmp ecx, 19\n"
    "    ja fx_sw2_default\n"
    "    movsxd rax, ecx\n"
    "    lea rdx, [rip + __ImageBase]\n"
    "    movzx eax, byte ptr [rdx + rax + fx_sw2_index@IMGREL]\n"
    "    mov ecx, dword ptr [rdx + 4*rax + fx_sw2_table@IMGREL]\n"
    "    add rcx, rdx\n"
    "    jmp rcx\n"
    "fx_sw2_c0:\n"
    "    mov eax, 10\n"
    "    ret\n"
    "fx_sw2_c1:\n"
    "    lea eax, [rcx + 20]\n"
    "    ret\n"
    "fx_sw2_c2:\n"
    "    imul eax, ecx, 30\n"
    "    ret\n"
    "fx_sw2_c3:\n"
    "    xor eax, eax\n"
    "    sub eax, 40\n"
    "    ret\n"
    "fx_sw2_default:\n"
    "    mov eax, -1\n"
    "    ret\n"
    "    int3\n"
    "    int3\n"
    ".p2align 2\n"
    "fx_sw2_table:\n"
    "    .long fx_sw2_c0@IMGREL\n"
    "    .long fx_sw2_c1@IMGREL\n"
    "    .long fx_sw2_c2@IMGREL\n"
    "    .long fx_sw2_c3@IMGREL\n"
    "fx_sw2_index:\n"
    "    .byte 0, 1, 1, 2, 0, 3, 3, 3, 1, 0, 2, 2, 0, 1, 3, 0, 0, 1, 2, 3\n"
    ".att_syntax\n");
#else
__asm__(
    ".intel_syntax noprefix\n"
    ".text\n"
    ".globl _fx_sw_two_level\n"
    ".p2align 4\n"
    "_fx_sw_two_level:\n"
    "    mov eax, dword ptr [esp + 4]\n"
    "    cmp eax, 19\n"
    "    ja fx_sw2_default\n"
    "    movzx eax, byte ptr [eax + fx_sw2_index]\n"
    "    jmp dword ptr [4*eax + fx_sw2_table]\n"
    "fx_sw2_c0:\n"
    "    mov eax, 10\n"
    "    ret\n"
    "fx_sw2_c1:\n"
    "    mov eax, 20\n"
    "    ret\n"
    "fx_sw2_c2:\n"
    "    mov eax, 30\n"
    "    ret\n"
    "fx_sw2_c3:\n"
    "    xor eax, eax\n"
    "    sub eax, 40\n"
    "    ret\n"
    "fx_sw2_default:\n"
    "    mov eax, -1\n"
    "    ret\n"
    "    int3\n"
    "    int3\n"
    ".p2align 2\n"
    "fx_sw2_table:\n"
    "    .long fx_sw2_c0\n"
    "    .long fx_sw2_c1\n"
    "    .long fx_sw2_c2\n"
    "    .long fx_sw2_c3\n"
    "fx_sw2_index:\n"
    "    .byte 0, 1, 1, 2, 0, 3, 3, 3, 1, 0, 2, 2, 0, 1, 3, 0, 0, 1, 2, 3\n"
    ".att_syntax\n");
#endif

int main(int argc, char** argv) {
    int r = 0;
    for (int i = 0; i < argc + 12; ++i) r += fx_sw_dense(i + argc - 1);
    for (int i = 99; i < argc + 112; ++i) r += fx_sw_offset(i);
    r += fx_sw_sparse(argc * 1000);
    for (int i = 0; i < 21; ++i) r += fx_sw_two_level(i + argc - 1);
    printf("%d\n", r);
    return argc > 50 ? (int)strtol(argv[1], 0, 10) : 0;
}
