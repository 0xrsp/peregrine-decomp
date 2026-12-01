// Mach-O fixture: freestanding C (no SDK / libSystem), linked with ld64.lld; library functions stay undefined
// and are bound at run time (-undefined dynamic_lookup). Ground truth for function starts: llvm-nm of the
// unstripped build; the tests analyse the stripped one (tests/test_macho.cpp).
#define NOINLINE __attribute__((noinline))

void exit(int code) __attribute__((noreturn));
void abort(void) __attribute__((noreturn));
int puts(const char* s);
void* malloc(unsigned long n);
int strcmp(const char* a, const char* b);

int g_counter = 3;
const char* g_names[] = { "alpha", "beta", "gamma", "delta" };

NOINLINE __attribute__((noreturn)) void fx_fatal(const char* msg) {
    puts(msg);
    exit(3);
}

NOINLINE void fx_check(int ok) {
    if (!ok) fx_fatal("fx_check failed");
}

NOINLINE int fx_recursive(int n) {
    return n <= 1 ? 1 : n * fx_recursive(n - 1) + (n & 3);
}

NOINLINE int fx_switch_dense(int x) {
    switch (x) {
        case 0: return 11;
        case 1: return g_counter + 23;
        case 2: return 37 * x;
        case 3: return fx_recursive(x);
        case 4: return 59;
        case 5: return g_counter - 61;
        case 6: return 79 ^ g_counter;
        case 7: return 83;
        case 8: return 97 + g_counter * 2;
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
    return x * 7 + g_counter;
}

NOINLINE int fx_uses_static(int x) {
    return fx_static_helper(x) + fx_static_helper(x + 1);
}

// Reached only through the function-pointer table (data pointers / rebases).
static NOINLINE int fx_op_add(int a, int b) { return a + b + g_counter; }
static NOINLINE int fx_op_sub(int a, int b) { return a - b - g_counter; }
static NOINLINE int fx_op_mul(int a, int b) { return a * b * g_counter; }
static NOINLINE int fx_op_div(int a, int b) { return b ? a / b : g_counter; }
int (*const g_ops[])(int, int) = { fx_op_add, fx_op_sub, fx_op_mul, fx_op_div };

NOINLINE int fx_dispatch(int op, int a, int b) {
    return g_ops[op & 3](a, b);
}

NOINLINE int fx_tail(int x) {
    if (x > 10) return fx_uses_static(x);       // tail call
    return fx_switch_sparse(x * 100);
}

NOINLINE int fx_strings(int i) {
    if (!strcmp(g_names[i & 3], "beta")) puts("found beta");
    return puts("Hello from the Mach-O fixture");
}

NOINLINE void* fx_alloc_or_die(unsigned long n) {
    void* p = malloc(n);
    if (!p) abort();
    return p;
}

NOINLINE long fx_loop(const int* v, int n) {
    long s = 0;
    for (int i = 0; i < n; ++i) s += v[i] * (i & 1 ? 3 : 5);
    return s;
}

int fx_exported_unused(int x) { return x * x + 1; }

int start(void) {
    fx_check(g_counter > 0);
    int r = fx_recursive(5) + fx_switch_dense(g_counter) + fx_tail(g_counter);
    r += fx_dispatch(r, 3, 4) + fx_strings(r);
    int* v = (int*)fx_alloc_or_die(64);
    for (int i = 0; i < 16; ++i) v[i] = i;
    r += (int)fx_loop(v, 16);
    if (r == 12345) fx_fatal("unlikely");
    exit(r);
}
