// Fixture: minimal stand-ins for the C++ ABI runtime (libsupc++ / libc++abi) so elf_cpp.cpp links statically
// without a C++ library: the three typeinfo-class vtables, exception allocation / throw / catch entry points, the
// personality routine and _Unwind_Resume (never actually unwinding), plus _start.
#define NORETURN __attribute__((noreturn))
typedef __SIZE_TYPE__ usize;

static void fx_ti_method(void) {}
typedef void (*fx_fn)(void);
// vtable layout: offset-to-top, typeinfo, then the virtual functions of std::type_info and the cxxabi classes.
fx_fn const _ZTVN10__cxxabiv117__class_type_infoE[8] = { 0, 0, fx_ti_method, fx_ti_method, fx_ti_method, fx_ti_method, fx_ti_method, fx_ti_method };
fx_fn const _ZTVN10__cxxabiv120__si_class_type_infoE[8] = { 0, 0, fx_ti_method, fx_ti_method, fx_ti_method, fx_ti_method, fx_ti_method, fx_ti_method };
fx_fn const _ZTVN10__cxxabiv121__vmi_class_type_infoE[8] = { 0, 0, fx_ti_method, fx_ti_method, fx_ti_method, fx_ti_method, fx_ti_method, fx_ti_method };

static char fx_exc_buf[256];
void* __cxa_allocate_exception(usize n) { return n <= sizeof(fx_exc_buf) ? fx_exc_buf : 0; }
NORETURN void __cxa_throw(void* obj, void* tinfo, void (*dest)(void*)) {
    for (;;) __asm__ volatile("" ::"r"(obj), "r"(tinfo), "r"(dest));
}
void* __cxa_begin_catch(void* p) { return p; }
void __cxa_end_catch(void) {}
int __gxx_personality_v0(int version, int actions, unsigned long long cls, void* exc, void* ctx) {
    return version + actions + (int)cls + (exc != ctx);
}
NORETURN void _Unwind_Resume(void* exc) {
    for (;;) __asm__ volatile("" ::"r"(exc));
}
NORETURN void __cxa_pure_virtual(void) {
    for (;;) {}
}

#if defined(__x86_64__)
// Unbounded absolute jump table in a binary without relocations (index straight from memory, no guard).
__asm__(".text\n.globl fx_unbounded_switch\n.type fx_unbounded_switch,@function\nfx_unbounded_switch:\n"
        "  mov (%rdi), %rax\n  jmp *.Lfx_ub_table(,%rax,8)\n"
        ".Lfx_ub_c0:\n  mov $1, %eax\n  ret\n.Lfx_ub_c1:\n  mov $2, %eax\n  ret\n.Lfx_ub_c2:\n  mov $3, %eax\n  ret\n"
        ".section .rodata\n.p2align 3\n.Lfx_ub_table:\n  .quad .Lfx_ub_c0, .Lfx_ub_c1, .Lfx_ub_c2\n.text\n");
int fx_unbounded_switch(const long* idx);
#else
static int fx_unbounded_switch(const long* idx) { return (int)*idx; }
#endif

int fx_cpp_main(int argc);
NORETURN void fx_cpp_start(int argc) {
    const long idx = argc & 1;
    int r = fx_cpp_main(argc) + fx_unbounded_switch(&idx);
    for (;;) __asm__ volatile("" ::"r"(r));
}
#if defined(__x86_64__)
__asm__(".globl _start\n.type _start,@function\n_start:\n  xor %ebp, %ebp\n  mov (%rsp), %rdi\n  and $-16, %rsp\n"
        "  call fx_cpp_start\n  hlt\n");
#else
__asm__(".globl _start\n.type _start,@function\n_start:\n  xor %ebp, %ebp\n  mov (%esp), %eax\n  and $-16, %esp\n"
        "  sub $12, %esp\n  push %eax\n  call fx_cpp_start\n  hlt\n");
#endif
