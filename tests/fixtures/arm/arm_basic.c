// Freestanding ARM64 / ARM32 / Thumb-2 / ARMNT / Mach-O fixture (zero SDK / libc).
// Covers arithmetic, loops, dense & sparse switches (jump tables / TBB / TBH), structs,
// scalar floating-point, direct & recursive calls, varargs, indirect calls via function table,
// strings, and globals.
#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

typedef struct ArmPoint {
    int x;
    int y;
    int weight;
    double scale;
} ArmPoint;

int g_arm_counter = 7;
const char g_arm_banner[] = "peregrine arm fixture";
const char* const g_arm_names[] = { "zero", "one", "two", "three" };

#if defined(__arm__) && defined(__linux__)
// Satisfies .ARM.exidx personality reference under -funwind-tables without libgcc.
void __aeabi_unwind_cpp_pr0(void) {}
void __aeabi_unwind_cpp_pr1(void) {}
#endif

NOINLINE int arm_leaf_add(int a, int b) {
    return a + b + g_arm_counter;
}

NOINLINE int arm_arith(int a, int b, int c) {
    int r = (a * 3 + b) ^ (c << 2);
    r += (a > b) ? (a - b) : (b - a);
    return r - (c & 7);
}

NOINLINE int arm_loop_sum(const int* arr, int n) {
    int acc = 0;
    for (int i = 0; i < n; ++i) {
        int v = arr[i];
        acc += (i & 1) ? (v * 3) : (v * 5 + 1);
    }
    return acc;
}

NOINLINE int arm_strlen(const char* s) {
    int n = 0;
    while (s[n]) ++n;
    return n;
}

NOINLINE int arm_recursive(int n) {
    if (n <= 1) return 1;
    return n * arm_recursive(n - 1) + (n & 3);
}

// Dense switch (12 non-trivial arms): produces jump table on ARM64 / ARM32, TBB/TBH on Thumb-2.
NOINLINE int arm_switch_dense(int x, int y) {
    switch (x) {
        case 0: return arm_leaf_add(y, 11);
        case 1: return arm_arith(y, 23, g_arm_counter);
        case 2: return arm_leaf_add(y ^ 17, g_arm_counter + 2);
        case 3: return arm_recursive((y & 3) + 2);
        case 4: return arm_arith(y + 5, 59, g_arm_counter);
        case 5: return arm_leaf_add(y ^ 61, 3);
        case 6: return arm_strlen(g_arm_banner) + y;
        case 7: return arm_arith(y, 83, 5);
        case 8: return arm_leaf_add(y * 3, 19);
        case 9: return arm_recursive((y & 1) + 3) + g_arm_counter;
        case 10: return arm_arith(y ^ 7, 13, 29);
        case 11: return arm_leaf_add(y + 41, g_arm_counter);
        default: return -1;
    }
}

NOINLINE int arm_switch_sparse(int x) {
    switch (x) {
        case 1: return 3;
        case 100: return 5;
        case 1000: return 7;
        case 10000: return 11;
        case 100000: return 13;
        default: return 0;
    }
}

NOINLINE int arm_struct_eval(const ArmPoint* p) {
    int base = p->x * p->weight + p->y * 3;
    double scaled = (double)base * p->scale + 1.5;
    return (int)scaled;
}

NOINLINE double arm_fp_mix(double a, double b, float c) {
    double d = a * b + (double)c;
    if (d > 10.0) d = d - 2.5;
    else d = d + 0.75;
    return d;
}

NOINLINE int arm_varargs_sum(int count, ...) {
    __builtin_va_list ap;
    __builtin_va_start(ap, count);
    int total = 0;
    for (int i = 0; i < count; ++i)
        total += __builtin_va_arg(ap, int);
    __builtin_va_end(ap);
    return total;
}

typedef int (*arm_op_fn)(int, int);
static NOINLINE int arm_op_add(int a, int b) { return a + b + g_arm_counter; }
static NOINLINE int arm_op_sub(int a, int b) { return a - b + 1; }
static NOINLINE int arm_op_mul(int a, int b) { return a * b; }
static NOINLINE int arm_op_xor(int a, int b) { return (a ^ b) + 2; }
arm_op_fn g_arm_ops[4] = { arm_op_add, arm_op_sub, arm_op_mul, arm_op_xor };

NOINLINE int arm_indirect_dispatch(int op, int a, int b) {
    return g_arm_ops[op & 3](a, b);
}

// Larger stack frame so PE ARM64/ARMNT generates unpacked .xdata as well as packed leaf .pdata.
NOINLINE int arm_frame_heavy(int seed) {
    volatile int buf[32];
    for (int i = 0; i < 32; ++i) buf[i] = seed + i * 3;
    int vals[8];
    for (int i = 0; i < 8; ++i) vals[i] = buf[i * 4];
    ArmPoint pt = { seed, seed + 2, 5, 1.25 };
    int r = arm_loop_sum(vals, 8) + arm_struct_eval(&pt);
    r += arm_switch_dense(seed & 15, seed) + arm_switch_sparse(seed * 100);
    r += arm_varargs_sum(4, seed, seed + 1, seed + 2, seed + 3);
    r += arm_indirect_dispatch(seed, 9, 4);
    r += (int)arm_fp_mix((double)seed, 1.5, 2.0f);
    r += arm_strlen(g_arm_banner) + arm_strlen(g_arm_names[seed & 3]);
    return r;
}

int _start(void) {
    int r = arm_frame_heavy(g_arm_counter);
    g_arm_counter = r;
    return r & 0x7F;
}
