// Fixture: dynamically linked freestanding executable (PIE) against libfx.so (elf_lib.c): PLT calls, GOT data
// imports, a glibc-style _start that passes main to __libc_start_main, an ifunc (IRELATIVE), a constructor
// (.init_array) and a pointer table (RELATIVE relocations).
#define NOINLINE __attribute__((noinline))

extern int fx_lib_counter;
int fx_lib_add(int a, int b);
int fx_lib_mul(int a, int b);
int fx_lib_old(int x);
__attribute__((noreturn)) void exit(int code);

static int fx_log_count;
void fx_host_log(const char* s) { fx_log_count += s[0]; }

static int fx_impl_fast(int x) { return x << 1; }
static int fx_impl_slow(int x) { return x + x; }
static int (*fx_resolve_twice(void))(int) { return fx_log_count ? fx_impl_slow : fx_impl_fast; }
int fx_twice(int x) __attribute__((ifunc("fx_resolve_twice")));

__attribute__((constructor)) static void fx_ctor(void) {
    fx_log_count = 1;
    __asm__ volatile("" ::: "memory");      // keeps the constructor from being evaluated at compile time
}

typedef int (*fx_op)(int);
NOINLINE int fx_dyn_inc(int x) { return x + 1; }
NOINLINE int fx_dyn_dec(int x) { return x - 1; }
static fx_op const fx_dyn_ops[] = { fx_dyn_inc, fx_dyn_dec };

NOINLINE __attribute__((noreturn)) void fx_dyn_fail(int code) {
    fx_host_log("fail");
    exit(code);
}

int main(int argc, char** argv, char** envp) {
    (void)argv; (void)envp;
    if (argc > 9) fx_dyn_fail(argc);
    int r = fx_lib_add(argc, 2) + fx_lib_mul(argc, 3) + fx_lib_old(argc) + fx_lib_counter + fx_twice(argc);
    r += fx_dyn_ops[argc & 1](argc);
    return r;
}

#if defined(__x86_64__)
__asm__(".globl _start\n.type _start,@function\n_start:\n"
        "  endbr64\n  xor %ebp, %ebp\n  mov %rdx, %r9\n  pop %rsi\n  mov %rsp, %rdx\n  and $-16, %rsp\n"
        "  push %rax\n  push %rsp\n  xor %r8d, %r8d\n  xor %ecx, %ecx\n  lea main(%rip), %rdi\n"
        "  call *__libc_start_main@GOTPCREL(%rip)\n  hlt\n.size _start, .-_start\n");
#else
__asm__(".globl _start\n.type _start,@function\n_start:\n"
        "  xor %ebp, %ebp\n  pop %esi\n  mov %esp, %ecx\n  and $-16, %esp\n  push %eax\n  push %esp\n  push %edx\n"
        "  call 1f\n1:\n  pop %ebx\n  add $_GLOBAL_OFFSET_TABLE_+(.-1b), %ebx\n  xor %eax, %eax\n  push %eax\n  push %eax\n"
        "  push %ecx\n  push %esi\n  push main@GOT(%ebx)\n  call *__libc_start_main@GOT(%ebx)\n  hlt\n.size _start, .-_start\n");
#endif
