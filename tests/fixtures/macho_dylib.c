// Mach-O dylib fixture: exported functions and data, a static helper, a constructor and calls into
// undefined library functions (bound at load time).
#define NOINLINE __attribute__((noinline))

int puts(const char* s);
void* memset(void* p, int c, unsigned long n);

int fx_lib_counter = 7;

static NOINLINE int fx_lib_helper(int x) {
    return x * 13 + fx_lib_counter;
}

NOINLINE int fx_lib_add(int a, int b) {
    return fx_lib_helper(a) + b;
}

NOINLINE int fx_lib_hello(void) {
    return puts("hello from the dylib");
}

NOINLINE void fx_lib_clear(char* p, unsigned long n) {
    memset(p, 0, n);
}

__attribute__((constructor)) static void fx_lib_init(void) {
    fx_lib_counter += 2;
}

int (*fx_lib_table[])(int, int) = { fx_lib_add };
