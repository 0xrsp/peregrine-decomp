// Partial register writes (tests/test_decomp_partreg.cpp). Naked functions pin the exact instructions compilers emit
// for byte values (MSVC: `mov bl, al`, `mov al, 1` before returning a bool, `mov r9b, 1` for a bool argument,
// `mov dword ptr [rsp+0x28], 0x104` for an int stack argument); the decompiler must show them as byte / int values,
// never as a merge into an uninitialized register (`__insert(in_rbx, x, 0)`).

#ifdef _M_IX86
#define SYM(n) "_" #n
#else
#define SYM(n) #n
#endif

#define NAKED __attribute__((naked))

__declspec(noinline) int pr_tail_target(int* p) { return *p * 3 + 1; }

#ifdef _M_X64

// bl written before and inside a loop, only its low byte read: no read of the caller's rbx (the last character of a
// string, '-' when it is empty).
NAKED int pr_byte_merge(const char* s) {
    __asm__ volatile(
        "pushq %rbx\n"
        "movb $0x2d, %bl\n"
        "1: movb (%rcx), %al\n"
        "testb %al, %al\n"
        "je 2f\n"
        "movb %al, %bl\n"
        "incq %rcx\n"
        "jmp 1b\n"
        "2: movzbl %bl, %eax\n"
        "popq %rbx\n"
        "ret\n");
}

// `mov al, 1` / `xor al, al` on most paths, a tail call on another: a bool (byte) return.
NAKED int pr_bool_ret(int* p) {
    __asm__ volatile(
        "movl (%rcx), %eax\n"
        "testl %eax, %eax\n"
        "je 1f\n"
        "cmpl $5, %eax\n"
        "je 2f\n"
        "movl $7, (%rcx)\n"
        "movb $1, %al\n"
        "ret\n"
        "1: xorb %al, %al\n"
        "ret\n"
        "2: jmp " SYM(pr_tail_target) "\n");
}

// bt with a register bit offset: only the low 6 bits of rax matter.
NAKED int pr_bt(char c) {
    __asm__ volatile(
        "movb %cl, %al\n"
        "subb $0x58, %al\n"
        "cmpb $0x20, %al\n"
        "ja 1f\n"
        "movabsq $0x120821001, %rdx\n"
        "btq %rax, %rdx\n"
        "jae 1f\n"
        "movb $1, %al\n"
        "ret\n"
        "1: xorb %al, %al\n"
        "ret\n");
}

// Reads dl (its byte argument), then reuses edx for something else.
NAKED int pr_arg_callee(int a, char b) {
    __asm__ volatile(
        "movzbl %dl, %eax\n"
        "movl $16, %edx\n"
        "cmpl %edx, %ecx\n"
        "cmovll %ecx, %edx\n"
        "addl %edx, %eax\n"
        "ret\n");
}

// Passes a byte argument with `mov dl, 1`.
NAKED int pr_arg_caller(int a) {
    __asm__ volatile(
        "subq $40, %rsp\n"
        "movb $1, %dl\n"
        "call " SYM(pr_arg_callee) "\n"
        "addq $40, %rsp\n"
        "ret\n");
}

// Reads its 5th argument (the first stack slot) as an int.
NAKED int pr_stack_sink(void) {
    __asm__ volatile(
        "movl 40(%rsp), %eax\n"
        "ret\n");
}

// The same stack argument slot passed as a pointer, then as an int (dword store), to an unknown callee.
NAKED int pr_stack_caller(const char* s, int (*fn)(void)) {
    __asm__ volatile(
        "pushq %rbx\n"
        "subq $48, %rsp\n"
        "movq %rdx, %rbx\n"
        "movq %rcx, 32(%rsp)\n"
        "callq *%rbx\n"
        "movl $0x104, 32(%rsp)\n"
        "callq *%rbx\n"
        "addq $48, %rsp\n"
        "popq %rbx\n"
        "ret\n");
}

#else

NAKED int pr_byte_merge(const char* s) {
    __asm__ volatile(
        "pushl %ebx\n"
        "movl 8(%esp), %ecx\n"
        "movb $0x2d, %bl\n"
        "1: movb (%ecx), %al\n"
        "testb %al, %al\n"
        "je 2f\n"
        "movb %al, %bl\n"
        "incl %ecx\n"
        "jmp 1b\n"
        "2: movzbl %bl, %eax\n"
        "popl %ebx\n"
        "ret\n");
}

NAKED int pr_bool_ret(int* p) {
    __asm__ volatile(
        "movl 4(%esp), %ecx\n"
        "movl (%ecx), %eax\n"
        "testl %eax, %eax\n"
        "je 1f\n"
        "cmpl $5, %eax\n"
        "je 2f\n"
        "movl $7, (%ecx)\n"
        "movb $1, %al\n"
        "ret\n"
        "1: xorb %al, %al\n"
        "ret\n"
        "2: jmp " SYM(pr_tail_target) "\n");
}

NAKED int pr_bt(char c) {
    __asm__ volatile(
        "movb 4(%esp), %al\n"
        "subb $0x58, %al\n"
        "cmpb $0x20, %al\n"
        "ja 1f\n"
        "movl $0x20821001, %edx\n"
        "btl %eax, %edx\n"
        "jae 1f\n"
        "movb $1, %al\n"
        "ret\n"
        "1: xorb %al, %al\n"
        "ret\n");
}

#endif

int main(int argc, char** argv) {
    int x = argc;
    int r = pr_byte_merge(argv[0]);
    r += pr_bool_ret(&x);
    r += pr_bt((char)argc);
#ifdef _M_X64
    r += pr_arg_caller(argc);
    r += pr_stack_caller(argv[0], pr_stack_sink);
#endif
    return r;
}
