// Differential tests of the core instruction set against the host CPU (tests/emu_diff.h), and the test that runs
// every registered form (each group registers its own forms in tests/test_emu_<group>.cpp).
#include "emu_diff.h"
#include "test.h"
#include "emu/emu.h"

namespace {

const EdForm s_core_forms[] = {
    // mov
    { "mov rax, rbx" }, { "mov eax, ebx" }, { "mov ax, bx" }, { "mov al, bh" }, { "mov ah, cl" }, { "mov sil, dl" },
    { "mov r9w, r10w" }, { "mov r15d, r8d" },
    { "mov rax, qword ptr [rbx + 8]" }, { "mov dword ptr [rbx + rcx*4 + 0x10], edx" }, { "mov byte ptr [rsi], 0x7F" },
    { "mov qword ptr [rdi], -5" }, { "mov rax, 0x123456789ABCDEF0" }, { "mov r9w, word ptr [rax]" },
    { "mov ecx, dword ptr [rdx + rdx*2 - 0x20]" }, { "mov rdx, qword ptr [rcx*8 + 0x100]" },
    { "mov qword ptr [rax + 0xFFC], rbx" }, { "mov ax, es" },
    // movzx / movsx / movsxd
    { "movzx eax, bl" }, { "movzx rax, word ptr [rbx]" }, { "movzx cx, dh" }, { "movsx rax, bl" },
    { "movsx ecx, word ptr [rdx]" }, { "movsx r8w, byte ptr [r9 + 3]" }, { "movsxd rax, ecx" }, { "movsxd rax, dword ptr [rbx]" },
    // lea
    { "lea rax, [rbx + rcx*8 + 0x10]" }, { "lea eax, [rbx + rcx]" }, { "lea ax, [rbx + 1]" }, { "lea r10, [r11*2 - 7]" },
    // alu
    { "add rax, rbx" }, { "add eax, ebx" }, { "add ax, bx" }, { "add al, bl" }, { "add ah, ch" }, { "add rax, 0x7F" },
    { "add rax, -0x80" }, { "add eax, 0x12345678" }, { "add byte ptr [rbx], 0x80" }, { "add qword ptr [rbx + 8], rcx" },
    { "add ecx, dword ptr [rdx]" },
    { "sub rax, rbx" }, { "sub ecx, edx" }, { "sub dx, si" }, { "sub dil, sil" }, { "sub rax, 1" },
    { "sub word ptr [rdi + 2], 0x1234" }, { "sub r8, qword ptr [r9]" },
    { "and rax, rbx" }, { "and eax, 0xFF00FF00" }, { "and cl, dl" }, { "and qword ptr [rbx], -16" },
    { "or rax, rbx" }, { "or eax, ecx" }, { "or bx, 0x8000" }, { "or byte ptr [rcx], al" },
    { "xor rax, rax" }, { "xor eax, ebx" }, { "xor ah, al" }, { "xor dword ptr [rbx], 0x55AA55AA" },
    { "cmp rax, rbx" }, { "cmp eax, ecx" }, { "cmp al, 0x80" }, { "cmp qword ptr [rbx], 0" }, { "cmp cx, word ptr [rdx]" },
    { "test rax, rbx" }, { "test eax, 0x80000000" }, { "test al, al" }, { "test byte ptr [rbx], 1" },
    { "inc rax" }, { "inc eax" }, { "inc ax" }, { "inc al" }, { "inc qword ptr [rbx]" }, { "inc byte ptr [rcx]" },
    { "dec rcx" }, { "dec ecx" }, { "dec cl" }, { "dec word ptr [rdx]" },
    { "neg rax" }, { "neg eax" }, { "neg ax" }, { "neg al" }, { "neg dword ptr [rbx]" },
    { "not rax" }, { "not eax" }, { "not bl" }, { "not qword ptr [rbx]" },
    // stack
    { "push rax" }, { "push r12" }, { "push qword ptr [rbx]" }, { "push 0x12" }, { "push -1" }, { "push 0x12345678" },
    { "push rsp" }, { "push qword ptr [rsp + 8]" }, { "push fs" }, { "push ax" },
    { "pop rcx" }, { "pop r15" }, { "pop qword ptr [rbx]" }, { "pop qword ptr [rsp + 8]" }, { "pop rsp" }, { "pop dx" },
    // xchg / cmov / setcc
    { "xchg rax, rbx" }, { "xchg eax, ecx" }, { "xchg byte ptr [rbx], cl" }, { "xchg ax, dx" }, { "xchg qword ptr [rdx], r9" },
    { "cmovz rax, rbx" }, { "cmovnz eax, ecx" }, { "cmovl rax, qword ptr [rbx]" }, { "cmovbe cx, dx" }, { "cmovo r8d, r9d" },
    { "cmovp rax, rcx" }, { "cmovnle ebx, dword ptr [rsi]" }, { "cmovs edx, eax" },
    { "seto al" }, { "setno bl" }, { "setb cl" }, { "setnb dl" }, { "setz ah" }, { "setnz bh" }, { "setbe sil" },
    { "setnbe dil" }, { "sets r8b" }, { "setns r9b" }, { "setp r10b" }, { "setnp r11b" }, { "setl r12b" },
    { "setnl r13b" }, { "setle r14b" }, { "setnle byte ptr [rbx]" },
    // misc / traps
    { "nop" }, { "nop dword ptr [rax + rax]" }, { "pause" }, { "endbr64" }, { "ud2" }, { "int3" }, { "hlt" },
};

}  // namespace

EMU_DIFF_REGISTER(s_core_forms);

TEST(test_emu_diff_forms, "emu: differential vs host (registered forms)") {
    if (!run_emu_diff(ED_DEFAULT_ITERS, 0)) return;
}

TEST(test_emu_diff_api, "emu: differential harness") {
    // A form the emulator gets right must pass; the harness must catch faults on both sides consistently.
    CHECK(emu_diff_check("add rax, qword ptr [rbx + 8]", 200) == 0);
    CHECK(emu_diff_check("mov eax, dword ptr [rcx]", 200) == 0);
    CHECK(emu_diff_form_count() >= ARRAY_COUNT(s_core_forms));
}
