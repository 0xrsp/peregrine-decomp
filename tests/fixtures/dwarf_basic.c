// DWARF fixture (freestanding, linked with ld.lld -e _start): types of every kind, globals, statics, locals,
// parameters, nested scopes, inlining, recursion, a noreturn path and a switch. Ground truth: llvm-dwarfdump.
typedef unsigned int u32_t;
typedef signed char i8_t;

enum color { RED, GREEN = 5, BLUE = -3 };

struct flags {
    unsigned a : 3;
    unsigned b : 5;
    signed c : 7;
    unsigned long long wide : 40;
};

union value {
    int i;
    float f;
    const char* s;
    unsigned char bytes[8];
};

struct node {
    struct node* next;
    volatile int count;
    const union value* val;
    struct flags fl;
    enum color col;
    int matrix[3][4];
    int (*callback)(int, const char*, ...);
};

typedef struct node node_t;

int g_counter = 7;
static int s_hidden = 3;
const char g_message[] = "dwarf fixture";
node_t g_nodes[4];
static volatile u32_t s_sink;
int* restrict_like;

__attribute__((noreturn)) void fx_halt(int code) {
    s_sink = (u32_t)code;
    for (;;) __asm__ volatile("hlt");
}

static inline __attribute__((always_inline)) int fx_square(int x) {
    return x * x;
}

__attribute__((noinline)) int fx_sum_list(const node_t* n) {
    int total = 0;
    while (n) {
        total += n->count;
        n = n->next;
    }
    return total;
}

__attribute__((noinline)) int fx_fib(int n) {
    return n < 2 ? n : fx_fib(n - 1) + fx_fib(n - 2);
}

__attribute__((noinline)) int fx_switch(int k, int v) {
    switch (k) {
    case 0: return v + 1;
    case 1: return v * 3;
    case 2: return v - 7;
    case 3: return v ^ 0x55;
    case 4: return fx_square(v);
    case 5: return v << 2;
    default: return -1;
    }
}

static int fx_callback(int a, const char* fmt, ...) {
    return a + (fmt ? fmt[0] : 0);
}

__attribute__((noinline)) int fx_scopes(int a, int b) {
    int outer = a + b;
    {
        int inner = outer * 2;
        if (inner > 10) {
            int deeper = inner - fx_square(b);
            outer += deeper;
        }
        s_sink = (u32_t)inner;
    }
    union value v;
    v.i = outer;
    struct flags f = { 1, 2, -3, 12345 };
    s_sink = f.a + f.b + (u32_t)f.c + (u32_t)f.wide + (u32_t)v.bytes[0];
    return outer;
}

__attribute__((noinline)) i8_t fx_float(float x, double y) {
    double r = x * y + 0.5;
    return (i8_t)r;
}

void _start(void) {
    for (int i = 0; i < 4; ++i) {
        g_nodes[i].next = i < 3 ? &g_nodes[i + 1] : 0;
        g_nodes[i].count = i + g_counter + s_hidden;
        g_nodes[i].col = (enum color)i;
        g_nodes[i].callback = fx_callback;
        g_nodes[i].matrix[i % 3][i] = i;
    }
    int s = fx_sum_list(&g_nodes[0]);
    s += fx_fib((int)s_sink & 7);
    s += fx_switch((int)s_sink, s);
    s += fx_scopes(s, (int)s_sink);
    s += fx_float((float)s, 1.5);
    s += g_nodes[1].callback(s, g_message);
    if (s == 12345) fx_halt(1);
    s_sink = (u32_t)s;
    fx_halt(0);
}
