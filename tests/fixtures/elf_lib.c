// Fixture: freestanding shared object (libfx.so) with versioned exports (elf_lib.map), an undefined symbol the
// executable provides, and fake libc entry points so elf_dyn.c can import them like a real program imports libc.
#define NOINLINE __attribute__((noinline))

extern void fx_host_log(const char* s);      // defined by the executable (or left unresolved)

int fx_lib_counter = 7;

NOINLINE int fx_lib_add(int a, int b) {
    ++fx_lib_counter;
    return a + b;
}

NOINLINE int fx_lib_mul(int a, int b) {
    fx_host_log("fx_lib_mul");
    return a * b;
}

// Old and new version of one symbol (fx_lib_old@FXLIB_1.0, fx_lib_old@@FXLIB_2.0).
NOINLINE int fx_lib_old_v1(int x) { return x + 1; }
NOINLINE int fx_lib_old_v2(int x) { return x + 2; }
__asm__(".symver fx_lib_old_v1, fx_lib_old@FXLIB_1.0\n.symver fx_lib_old_v2, fx_lib_old@@FXLIB_2.0\n");

__attribute__((noreturn)) void exit(int code) {
    for (;;) __asm__ volatile("" ::"r"(code));
}

int __libc_start_main(int (*main)(int, char**, char**), int argc, char** argv, void (*init)(void), void (*fini)(void),
                      void (*rtld_fini)(void), void* stack_end) {
    (void)init; (void)fini; (void)rtld_fini; (void)stack_end;
    exit(main(argc, argv, 0));
}
