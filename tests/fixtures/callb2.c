// Call boundaries, round two (tests/test_decomp_callb2.cpp). Naked functions pin MSVC patterns: summaries of long jmp
// wrapper chains, stack arguments a tail jump passes on, conditional tail calls, byte arguments, registers a callee
// leaves alone, the rotate count / key of a CRT pointer decode and the target register in front of an indirect call,
// the address of a named parameter in its home slot (no va_start), ldmxcsr.
#include <intrin.h>
#include <stdint.h>

#ifdef _M_IX86
#define SYM(n) "_" #n
#else
#define SYM(n) #n
#endif

#define NAKED __attribute__((naked))

void* volatile g_cb2_sink;
uintptr_t volatile g_cb2_key;
uintptr_t g_cb2_table[4];

__declspec(noinline) void cb2_leaf(void* p) { g_cb2_sink = p; }

// Six jmp wrappers in a row: the outermost still passes its argument (summaries used to stop 4 levels down).
NAKED void cb2_w6(void* p) { __asm__ volatile("jmp " SYM(cb2_leaf) "\n"); }
NAKED void cb2_w5(void* p) { __asm__ volatile("jmp " SYM(cb2_w6) "\n"); }
NAKED void cb2_w4(void* p) { __asm__ volatile("jmp " SYM(cb2_w5) "\n"); }
NAKED void cb2_w3(void* p) { __asm__ volatile("jmp " SYM(cb2_w4) "\n"); }
NAKED void cb2_w2(void* p) { __asm__ volatile("jmp " SYM(cb2_w3) "\n"); }
NAKED void cb2_w1(void* p) { __asm__ volatile("jmp " SYM(cb2_w2) "\n"); }
__declspec(noinline) void cb2_chain(void* p) { cb2_w1(p); }

// MSVC _mm_setcsr: the store and ldmxcsr are an effect, not a dead value.
__declspec(noinline) void cb2_setcsr(unsigned v) { _mm_setcsr(v); }

#ifdef _M_X64

// Reads its 5th and 6th arguments from the stack.
__declspec(noinline) int cb2_six(int a, int b, int c, int d, int e, int f) { return a + b * c + d * e - f; }

// Tail jump with the stack arguments in place: the wrapper takes six arguments too.
NAKED int cb2_six_jmp(int a, int b, int c, int d, int e, int f) {
    __asm__ volatile(
        "incl %edx\n"
        "jmp " SYM(cb2_six) "\n");
}
__declspec(noinline) int cb2_six_call(int x) { return cb2_six_jmp(x, 2, 3, 4, 5, 6); }

// The CRT's onexit table walk: rcx is the rotate count of the pointer decode, r8 the key, both computed before the
// loop and again after each call; the decoded pointer is called with no arguments.
NAKED void cb2_onexit_walk(uintptr_t* first, uintptr_t* last) {
    __asm__ volatile(
        "pushq %rbx\n"
        "pushq %rsi\n"
        "pushq %rdi\n"
        "subq $0x20, %rsp\n"
        "movq %rcx, %rsi\n"
        "movq %rdx, %rdi\n"
        "movq " SYM(g_cb2_key) "(%rip), %r8\n"
        "movl %r8d, %ecx\n"
        "andl $0x3f, %ecx\n"
        "1: subq $8, %rdi\n"
        "cmpq %rsi, %rdi\n"
        "jb 2f\n"
        "movq (%rdi), %rax\n"
        "xorq %r8, %rax\n"
        "rorq %cl, %rax\n"
        "callq *%rax\n"
        "movq " SYM(g_cb2_key) "(%rip), %r8\n"
        "movl %r8d, %ecx\n"
        "andl $0x3f, %ecx\n"
        "jmp 1b\n"
        "2: addq $0x20, %rsp\n"
        "popq %rdi\n"
        "popq %rsi\n"
        "popq %rbx\n"
        "ret\n");
}

// A funclet call: `call r8` with r8 the target, r9 set in an earlier block: two arguments.
NAKED void cb2_call_r8(void** fns) {
    __asm__ volatile(
        "subq $0x28, %rsp\n"
        "leaq 8(%rcx), %r9\n"
        "testq %rcx, %rcx\n"
        "je 1f\n"
        "movq %rcx, %rdx\n"
        "movq (%rcx), %r8\n"
        "movb $1, %cl\n"
        "callq *%r8\n"
        "1: addq $0x28, %rsp\n"
        "ret\n");
}

// Never writes rcx or r8: callers keep them across the call.
NAKED void* cb2_keeps(void* a, void* b) {
    __asm__ volatile(
        "movq %rdx, %rax\n"
        "ret\n");
}
NAKED void cb2_keep_user(void** p) {
    __asm__ volatile(
        "subq $0x28, %rsp\n"
        "movl $5, %edx\n"
        "callq " SYM(cb2_keeps) "\n"
        "movq %rax, (%rcx)\n"
        "addq $0x28, %rsp\n"
        "ret\n");
}

// _fputc_nolock: a conditional tail call to the flush routine, which reads r8.
NAKED int cb2_flush(int c, void* stream, void* ctx) {
    __asm__ volatile(
        "movq %r8, " SYM(g_cb2_sink) "(%rip)\n"
        "movl %ecx, %eax\n"
        "ret\n");
}
NAKED int cb2_putc(int c, void* stream, void* ctx) {
    __asm__ volatile(
        "subl $1, 16(%rdx)\n"
        "js " SYM(cb2_flush) "\n"
        "movq (%rdx), %rax\n"
        "movb %cl, (%rax)\n"
        "incq (%rdx)\n"
        "movzbl %cl, %eax\n"
        "ret\n");
}
__declspec(noinline) int cb2_putc_user(int c, void* stream) { return cb2_putc(c, stream, (void*)&g_cb2_sink); }

// A byte argument written with `mov r8b, ...`: the caller does not take the rest of r8 as its own input.
NAKED int cb2_byte_arg(int a, int b, char c) {
    __asm__ volatile(
        "movsbl %r8b, %eax\n"
        "addl %ecx, %eax\n"
        "ret\n");
}
NAKED int cb2_byte_pass(int a) {
    __asm__ volatile(
        "movb %cl, %r8b\n"
        "jmp " SYM(cb2_byte_arg) "\n");
}

// The address of a named parameter's home slot (r9 stored there, also copied for later): no va_start, a wrapper
// passing all four registers on keeps four arguments.
__declspec(noinline) int cb2_deref(int* p) { return *p; }
NAKED int cb2_addr_param(int a, int b, int c, int d) {
    __asm__ volatile(
        "movq %r9, 0x20(%rsp)\n"
        "pushq %rbx\n"
        "subq $0x20, %rsp\n"
        "movl %r9d, %ebx\n"
        "leaq 0x48(%rsp), %rcx\n"
        "callq " SYM(cb2_deref) "\n"
        "addl %ebx, %eax\n"
        "addq $0x20, %rsp\n"
        "popq %rbx\n"
        "ret\n");
}
NAKED int cb2_addr_fwd(int a, int b, int c, int d) { __asm__ volatile("jmp " SYM(cb2_addr_param) "\n"); }

#else

// MSVC LTCG: the callee leaves edx alone, the caller keeps its second argument there across the call.
NAKED int cb2_keep_edx(int a) {
    __asm__ volatile(
        "movl 4(%esp), %eax\n"
        "addl $1, %eax\n"
        "ret\n");
}
NAKED int cb2_use_edx(int a, int b) {
    __asm__ volatile(
        "movl 8(%esp), %edx\n"
        "pushl 4(%esp)\n"
        "calll " SYM(cb2_keep_edx) "\n"
        "addl $4, %esp\n"
        "addl %edx, %eax\n"
        "ret\n");
}

#endif

int main(int argc, char** argv) {
    int r = argc;
    cb2_chain(argv);
    cb2_setcsr((unsigned)argc);
#ifdef _M_X64
    r += cb2_six_call(argc);
    cb2_onexit_walk(g_cb2_table, g_cb2_table + (argc & 3));
    cb2_call_r8((void**)argv);
    cb2_keep_user((void**)argv);
    r += cb2_putc_user(argc, argv);
    r += cb2_byte_pass(argc);
    r += cb2_addr_fwd(argc, 1, 2, 3);
#else
    r += cb2_use_edx(argc, 3);
#endif
    return r;
}
