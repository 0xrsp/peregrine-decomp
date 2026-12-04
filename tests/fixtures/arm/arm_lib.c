// Freestanding ARM64 / ARM32 shared library fixture (exports + internal helper).
#define NOINLINE __attribute__((noinline))

#if defined(__arm__) && defined(__linux__)
void __aeabi_unwind_cpp_pr0(void) {}
#endif

int arm_lib_bias = 11;

static NOINLINE int arm_lib_internal(int x) {
    return x * 3 + arm_lib_bias;
}

NOINLINE int arm_lib_add(int a, int b) {
    return arm_lib_internal(a) + b;
}

NOINLINE int arm_lib_mul(int a, int b) {
    return a * b + arm_lib_bias;
}
