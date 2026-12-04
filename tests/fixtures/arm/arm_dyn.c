// Freestanding ARM64 / ARM32 dynamically linked PIE calling shared library via PLT/GOT.
#define NOINLINE __attribute__((noinline))

#if defined(__arm__) && defined(__linux__)
void __aeabi_unwind_cpp_pr0(void) {}
#endif

extern int arm_lib_bias;
int arm_lib_add(int a, int b);
int arm_lib_mul(int a, int b);

NOINLINE int arm_dyn_work(int x) {
    return arm_lib_add(x, 4) + arm_lib_mul(x, 2) + arm_lib_bias;
}

int _start(void) {
    return arm_dyn_work(5) & 0x7F;
}
