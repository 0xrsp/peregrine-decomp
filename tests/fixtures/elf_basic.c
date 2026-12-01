// Fixture: the shapes of basic.c, freestanding (no libc: own syscalls / memcpy), built as ELF32 / ELF64 executables,
// PIE and relocatable objects (tests/fixtures/elf.cmake) and as COFF objects. Ground truth: llvm-nm of the
// unstripped build.
#define NOINLINE __attribute__((noinline))
#define NORETURN __attribute__((noreturn))
typedef __SIZE_TYPE__ usize;
typedef __INTPTR_TYPE__ sword;

#if defined(__x86_64__) && defined(__linux__)
static sword sys3(sword n, sword a, sword b, sword c) {
    sword r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return r;
}
#define SYS_WRITE 1
#define SYS_EXIT 60
#elif defined(__i386__) && defined(__linux__)
static sword sys3(sword n, sword a, sword b, sword c) {
    sword r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(n), "b"(a), "c"(b), "d"(c) : "memory");
    return r;
}
#define SYS_WRITE 4
#define SYS_EXIT 1
#else       // COFF object builds: no OS at all, just something with the same shape
static sword sys3(sword n, sword a, sword b, sword c) {
    volatile sword sink = n + a + b + c;
    return sink;
}
#define SYS_WRITE 1
#define SYS_EXIT 60
#endif

// The compiler may emit calls to these for struct copies / loops.
void* memcpy(void* d, const void* s, usize n) {
    char* dp = (char*)d;
    const char* sp = (const char*)s;
    while (n--) *dp++ = *sp++;
    return d;
}

void* memset(void* d, int c, usize n) {
    char* dp = (char*)d;
    while (n--) *dp++ = (char)c;
    return d;
}

NOINLINE usize fx_strlen(const char* s) {
    usize n = 0;
    while (s[n]) ++n;
    return n;
}

NOINLINE void fx_puts(const char* s) {
    sys3(SYS_WRITE, 1, (sword)s, (sword)fx_strlen(s));
}

NOINLINE NORETURN void fx_exit(int code) {
    for (;;) sys3(SYS_EXIT, code, 0, 0);
}

NOINLINE NORETURN void fx_fatal(const char* msg) {
    fx_puts(msg);
    fx_exit(3);
}

NOINLINE void fx_check(int ok) {
    if (!ok) fx_fatal("fx_check failed\n");
}

NOINLINE NORETURN void fx_die(int code) {
    fx_exit(code);
}

NOINLINE void fx_die_twice(int code) {
    if (code > 100) fx_die(code - 100);
    fx_die(code + 1);
}

NOINLINE int fx_recursive(int n) {
    return n <= 1 ? 1 : n * fx_recursive(n - 1) + (n & 3);
}

NOINLINE int fx_switch_dense(int x) {
    switch (x) {
        case 0: return fx_recursive(x + 11);
        case 1: return fx_recursive(x * 23);
        case 2: return x * 37 + 1;
        case 3: return fx_recursive(x - 41);
        case 4: return x * 59 - 7;
        case 5: return fx_recursive(x ^ 61);
        case 6: return x * 79 + 13;
        case 7: return fx_recursive(x + 83);
        case 8: return x * 97 - 19;
        default: return -1;
    }
}

NOINLINE int fx_switch_sparse(int x) {
    switch (x) {
        case 1: return 3;
        case 100: return 5;
        case 1000: return 7;
        case 10000: return 11;
        case 100000: return 13;
        default: return 0;
    }
}

static NOINLINE int fx_static_helper(int x) {
    return x * 7 + 3;
}

typedef int (*fx_op)(int);
NOINLINE int fx_op_add(int x) { return x + 1; }
NOINLINE int fx_op_mul(int x) { return x * 3; }
NOINLINE int fx_op_neg(int x) { return -x; }
static fx_op const fx_ops[] = { fx_op_add, fx_op_mul, fx_op_neg };    // only reachable through this table

NOINLINE int fx_apply(int i, int x) {
    return fx_ops[i % 3](x);
}

NOINLINE int fx_tail(int x) {
    return fx_recursive(x + 1);
}

int fx_global_counter = 5;
const char fx_message[] = "peregrine fixture string";

NOINLINE void fx_strings(void) {
    fx_puts(fx_message);
    fx_puts("peregrine elf string\n");
    ++fx_global_counter;
}

NOINLINE int fx_loop(const char* s) {
    int h = 0;
    while (*s) h = h * 31 + *s++;
    return h;
}

int main(int argc, char** argv) {
    fx_check(argc > 0);
    fx_strings();
    int r = fx_recursive(argc + 3) + fx_switch_dense(argc) + fx_switch_sparse(argc * 100) + fx_static_helper(argc) +
            fx_apply(argc, 5) + fx_tail(argc) + fx_loop(argv[0]) + fx_global_counter;
    if (argc == 42) fx_die_twice(argc);
    if (argc > 5) fx_fatal("too many arguments\n");
    return r & 0x7F;
}

#if defined(__linux__)
// Process entry: argc / argv from the initial stack, then exit with main's result.
#if defined(__x86_64__)
__asm__(".globl _start\n.type _start,@function\n_start:\n"
        "  xor %ebp, %ebp\n  mov (%rsp), %rdi\n  lea 8(%rsp), %rsi\n  and $-16, %rsp\n"
        "  call fx_start_c\n  hlt\n.size _start, .-_start\n");
#else
__asm__(".globl _start\n.type _start,@function\n_start:\n"
        "  xor %ebp, %ebp\n  mov (%esp), %eax\n  lea 4(%esp), %edx\n  and $-16, %esp\n  sub $8, %esp\n"
        "  push %edx\n  push %eax\n  call fx_start_c\n  hlt\n.size _start, .-_start\n");
#endif
NOINLINE NORETURN void fx_start_c(int argc, char** argv) {
    fx_exit(main(argc, argv));
}
#endif
