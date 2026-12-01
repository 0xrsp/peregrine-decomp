// Data-flow leftovers (tests/test_decomp_dataflow2.cpp). Naked functions pin MSVC instruction patterns found on a
// real game binary: a function its callers treat as noreturn although its own code can return (`call f; int3`),
// stack arguments stored narrower than their slot before a join, a 16-byte zeroing store over two 8-byte locals,
// `sbb r, r`, stmxcsr / ldmxcsr, a void function that leaves rax as it was on one path, the end address of a stack
// buffer next to a register save, a float function using rax as its frame base, sub-register writes read in a later
// block. None may decompile to reads of uninitialized registers / locals or merges into them.

#ifdef _M_IX86
#define SYM(n) "_" #n
#else
#define SYM(n) #n
#endif

#define NAKED __attribute__((naked))

volatile int g_df_flag;

#ifdef _M_X64

// Fails fast when it can, else reports and returns (MSVC's __scrt_fastfail after UnhandledExceptionFilter).
NAKED void df_fail(int code) {
    __asm__ volatile(
        "movl %ecx, " SYM(g_df_flag) "(%rip)\n"
        "cmpl $0, %ecx\n"
        "je 1f\n"
        "int $0x29\n"
        "1: ret\n");
}

// Callers compiled with df_fail declared noreturn: nothing follows the call but int3 padding.
NAKED int df_nr_caller(int x) {
    __asm__ volatile(
        "pushq %rbx\n"
        "subq $32, %rsp\n"
        "movl %ecx, %ebx\n"
        "testl %ecx, %ecx\n"
        "je 1f\n"
        "movl %ebx, %eax\n"
        "addq $32, %rsp\n"
        "popq %rbx\n"
        "ret\n"
        "1: movl $7, %ecx\n"
        "call " SYM(df_fail) "\n"
        "int3\n"
        "int3\n");
}

// A function that returns, called once before int3 (clang's failing cookie check) and once with code after the
// call: the second call keeps it returning.
NAKED void df_check(int code) {
    __asm__ volatile(
        "movl %ecx, " SYM(g_df_flag) "(%rip)\n"
        "ret\n");
}

NAKED int df_check_caller(int x) {
    __asm__ volatile(
        "subq $40, %rsp\n"
        "testl %ecx, %ecx\n"
        "je 1f\n"
        "call " SYM(df_check) "\n"
        "movl $5, %eax\n"
        "addq $40, %rsp\n"
        "ret\n"
        "1: call " SYM(df_check) "\n"
        "int3\n"
        "int3\n");
}

// Reads its 5th and 6th arguments (stack slots) as ints.
NAKED int df_stack_sink(int a, int b, int c, int d, int e, int f) {
    __asm__ volatile(
        "movl 40(%rsp), %eax\n"
        "addl 48(%rsp), %eax\n"
        "ret\n");
}

// The int stack arguments are stored (dword) on two paths that join before the call.
NAKED int df_stack_join(int x) {
    __asm__ volatile(
        "subq $56, %rsp\n"
        "testl %ecx, %ecx\n"
        "je 1f\n"
        "movl $8, 32(%rsp)\n"
        "movl $33, 40(%rsp)\n"
        "jmp 2f\n"
        "1: movl $4, 32(%rsp)\n"
        "movl $34, 40(%rsp)\n"
        "2: xorl %edx, %edx\n"
        "xorl %r8d, %r8d\n"
        "xorl %r9d, %r9d\n"
        "call " SYM(df_stack_sink) "\n"
        "addq $56, %rsp\n"
        "ret\n");
}

// Two 8-byte locals zeroed by one 16-byte store, then written and read separately.
NAKED long long df_wide_zero(long long (*fn)(void)) {
    __asm__ volatile(
        "pushq %rbx\n"
        "subq $48, %rsp\n"
        "movq %rcx, %rbx\n"
        "xorps %xmm0, %xmm0\n"
        "movdqu %xmm0, 32(%rsp)\n"
        "callq *%rbx\n"
        "testq %rax, %rax\n"
        "je 1f\n"
        "movq %rax, 40(%rsp)\n"
        "callq *%rbx\n"
        "movq %rax, 32(%rsp)\n"
        "1: movq 32(%rsp), %rax\n"
        "addq 40(%rsp), %rax\n"
        "addq $48, %rsp\n"
        "popq %rbx\n"
        "ret\n");
}

// `sbb eax, eax` masks: -(x < 1) & 2.
NAKED int df_sbb(unsigned x) {
    __asm__ volatile(
        "cmpl $1, %ecx\n"
        "sbbl %eax, %eax\n"
        "andl $2, %eax\n"
        "ret\n");
}

// Sets bit 6 of MXCSR (denormals are zero): stmxcsr has no input of its own, ldmxcsr must stay.
NAKED void df_mxcsr(void) {
    __asm__ volatile(
        "stmxcsr 8(%rsp)\n"
        "movl 8(%rsp), %eax\n"
        "orl $0x40, %eax\n"
        "movl %eax, 8(%rsp)\n"
        "ldmxcsr 8(%rsp)\n"
        "ret\n");
}

// Marks the entry with key k (12-byte records after a count): void, rax holds a pointer / index / its entry value
// at the returns.
NAKED void df_mark(int* tab, int k) {
    __asm__ volatile(
        "movslq (%rcx), %r10\n"
        "xorl %r9d, %r9d\n"
        "movq %rcx, %r11\n"
        "testq %r10, %r10\n"
        "jle 3f\n"
        "movl %r9d, %r8d\n"
        "leaq 4(%rcx), %rax\n"
        "1: cmpl %edx, (%rax)\n"
        "je 2f\n"
        "incl %r9d\n"
        "incq %r8\n"
        "addq $12, %rax\n"
        "cmpq %r10, %r8\n"
        "jl 1b\n"
        "ret\n"
        "2: movslq %r9d, %rax\n"
        "leaq (%rax,%rax,2), %rcx\n"
        "movb $1, 9(%r11,%rcx,4)\n"
        "3: ret\n");
}

// Passes the end of a 64-byte buffer just below the rdi save: no read of the caller's rdi.
NAKED long long df_buf_end(long long (*fn)(char*, char*)) {
    __asm__ volatile(
        "pushq %rdi\n"
        "subq $96, %rsp\n"
        "movq %rcx, %rax\n"
        "leaq 32(%rsp), %rcx\n"
        "leaq 96(%rsp), %rdx\n"
        "callq *%rax\n"
        "addq $96, %rsp\n"
        "popq %rdi\n"
        "ret\n");
}

// A double computation saving xmm6 through rax = rsp: returns xmm0, not the frame address left in rax.
NAKED double df_float_frame(double a, double b) {
    __asm__ volatile(
        "movq %rsp, %rax\n"
        "subq $40, %rsp\n"
        "movaps %xmm6, -24(%rax)\n"
        "movaps %xmm1, %xmm6\n"
        "addsd %xmm0, %xmm6\n"
        "movaps %xmm6, %xmm0\n"
        "movaps 16(%rsp), %xmm6\n"
        "addq $40, %rsp\n"
        "ret\n");
}

// r9b written in one block, its low byte tested in the next: r9 is no argument.
NAKED int df_low_callee(const char* p) {
    __asm__ volatile(
        "movb (%rcx), %r9b\n"
        "xorl %eax, %eax\n"
        "testb $1, %r9b\n"
        "je 1f\n"
        "incl %eax\n"
        "1: testb $2, %r9b\n"
        "je 2f\n"
        "addl $2, %eax\n"
        "2: ret\n");
}

NAKED int df_low_caller(const char* p) {
    __asm__ volatile(
        "subq $40, %rsp\n"
        "call " SYM(df_low_callee) "\n"
        "addq $40, %rsp\n"
        "ret\n");
}

#else

NAKED void df_fail(int code) {
    __asm__ volatile(
        "movl 4(%esp), %ecx\n"
        "movl %ecx, " SYM(g_df_flag) "\n"
        "cmpl $0, %ecx\n"
        "je 1f\n"
        "int $0x29\n"
        "1: ret\n");
}

NAKED int df_nr_caller(int x) {
    __asm__ volatile(
        "pushl %ebx\n"
        "movl 8(%esp), %ebx\n"
        "testl %ebx, %ebx\n"
        "je 1f\n"
        "movl %ebx, %eax\n"
        "popl %ebx\n"
        "ret\n"
        "1: pushl $7\n"
        "call " SYM(df_fail) "\n"
        "int3\n"
        "int3\n");
}

NAKED int df_sbb(unsigned x) {
    __asm__ volatile(
        "cmpl $1, 4(%esp)\n"
        "sbbl %eax, %eax\n"
        "andl $2, %eax\n"
        "ret\n");
}

NAKED void df_mxcsr(void) {
    __asm__ volatile(
        "pushl %ecx\n"
        "stmxcsr (%esp)\n"
        "movl (%esp), %eax\n"
        "orl $0x40, %eax\n"
        "movl %eax, (%esp)\n"
        "ldmxcsr (%esp)\n"
        "popl %ecx\n"
        "ret\n");
}

NAKED void df_mark(int* tab, int k) {
    __asm__ volatile(
        "pushl %esi\n"
        "movl 8(%esp), %ecx\n"
        "movl 12(%esp), %edx\n"
        "movl (%ecx), %esi\n"
        "testl %esi, %esi\n"
        "jle 3f\n"
        "leal 4(%ecx), %eax\n"
        "1: cmpl %edx, (%eax)\n"
        "je 2f\n"
        "addl $12, %eax\n"
        "decl %esi\n"
        "jne 1b\n"
        "popl %esi\n"
        "ret\n"
        "2: movb $1, 5(%eax)\n"
        "3: popl %esi\n"
        "ret\n");
}

#endif

static long long df_fn1(void) { return 1; }
static long long df_fn2(char* a, char* b) { return b - a; }

int main(int argc, char** argv) {
    int tab[7] = { 2, 5, 0, 0, 6, 0, 0 };
    int r = df_nr_caller(argc);
    r += df_sbb((unsigned)argc);
    df_mxcsr();
    df_mark(tab, argc);
#ifdef _M_X64
    r += df_check_caller(argc);
    r += df_stack_join(argc);
    r += (int)df_wide_zero(df_fn1);
    r += (int)df_buf_end(df_fn2);
    r += (int)df_float_frame(1.0, (double)argc);
    r += df_low_caller(argv[0]);
#endif
    return r;
}
