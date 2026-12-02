// Wasm fixture (built by the build, tests/fixtures/wasm.cmake): freestanding C for wasm32 / wasm64. Covers calls,
// loops, br_table switches, globals, data segments (strings in linear memory), call_indirect, i64 / f32 / f64 math,
// imports and exports, memory.copy / memory.fill (bulk memory), memory.grow.
#define EXPORT(name) __attribute__((export_name(name)))
#define IMPORT(mod, name) __attribute__((import_module(mod), import_name(name)))

IMPORT("env", "host_log") void host_log(const char* msg, int len);
IMPORT("env", "host_time") long long host_time(void);
IMPORT("math", "pow") double host_pow(double a, double b);

const char g_greeting[] = "hello from peregrine wasm";
const char* const g_names[] = { "zero", "one", "two", "three" };
int g_counter = 5;
long long g_wide = 0x1122334455667788LL;
static float g_scale = 1.5f;
static unsigned char g_buffer[256];

typedef int (*binop)(int, int);

static int op_add(int a, int b) { return a + b; }
static int op_sub(int a, int b) { return a - b; }
static int op_mul(int a, int b) { return a * b; }
static int op_div(int a, int b) { return b ? a / b : 0; }
static binop g_ops[4] = { op_add, op_sub, op_mul, op_div };

static int str_len(const char* s) {
    int n = 0;
    while (s[n]) ++n;
    return n;
}

EXPORT("greet") void greet(void) { host_log(g_greeting, str_len(g_greeting)); }

EXPORT("apply") int apply(int op, int a, int b) { return g_ops[op & 3](a, b); }

EXPORT("classify") const char* classify(int x) {
    switch (x) {
    case 0: return g_names[0];
    case 1: return g_names[1];
    case 2: return g_names[2];
    case 3: return g_names[3];
    case 4: return "four";
    case 5: return "five";
    case 7: return "seven";
    default: return "many";
    }
}

EXPORT("fib") long long fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

EXPORT("checksum") unsigned checksum(const unsigned char* p, int n) {
    unsigned h = 2166136261u;
    for (int i = 0; i < n; ++i) h = (h ^ p[i]) * 16777619u;
    return h;
}

EXPORT("mix") double mix(float f, double d, long long l, unsigned u) {
    double r = f * g_scale + d / 3.0;
    r += (double)l + (double)u;
    r = r < 0 ? -r : r;
    long long t = (long long)r ^ g_wide;
    t = (t << 3) | ((unsigned long long)t >> 61);
    return host_pow(r, 0.5) + (double)(t % 1000) + (float)host_time();
}

EXPORT("buffers") int buffers(int n) {
    __builtin_memset(g_buffer, n, sizeof(g_buffer));
    __builtin_memcpy(g_buffer + 16, g_greeting, sizeof(g_greeting));
    g_counter += n;
    return checksum(g_buffer, (int)sizeof(g_buffer));
}

EXPORT("grow") int grow(int pages) { return __builtin_wasm_memory_grow(0, pages) + (int)__builtin_wasm_memory_size(0); }

EXPORT("sum_matrix") int sum_matrix(int rows, int cols) {
    int s = 0;
    for (int r = 0; r < rows; ++r) {
        for (int c = 0; c < cols; ++c) {
            if (c > r) break;
            s += (r * cols + c) & 0xFF;
        }
    }
    return s;
}
