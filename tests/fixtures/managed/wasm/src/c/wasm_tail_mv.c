// Wasm tail calls (-mtail-call: return_call / return_call_indirect) and multi-value returns (-mmultivalue with the
// experimental-mv ABI: small structs returned as several values).
#define EXPORT(name) __attribute__((export_name(name)))

typedef struct { int quot, rem; } DivRes;
typedef struct { double x, y; long long tag; } Triple;

__attribute__((noinline)) static DivRes divmod(int a, int b) {
    DivRes r = { a / b, a % b };
    return r;
}

__attribute__((noinline)) static Triple triple(double s) {
    Triple t = { s, s * 2, (long long)s };
    return t;
}

EXPORT("use_mv") int use_mv(int a, int b) {
    DivRes d = divmod(a, b);
    Triple t = triple(a);
    return d.quot + d.rem + (int)t.y + (int)t.tag;
}

__attribute__((noinline)) int countdown(int n, int acc);

__attribute__((noinline)) int countdown2(int n, int acc) {
    if (n <= 0) return acc;
    __attribute__((musttail)) return countdown(n - 1, acc + 2);
}

__attribute__((noinline)) int countdown(int n, int acc) {
    if (n <= 0) return acc;
    __attribute__((musttail)) return countdown2(n - 1, acc + 1);
}

typedef int (*step_fn)(int, int);
static step_fn g_step = countdown;

EXPORT("run") int run(int n, int acc) {
    __attribute__((musttail)) return g_step(n, acc);     // return_call_indirect
}
