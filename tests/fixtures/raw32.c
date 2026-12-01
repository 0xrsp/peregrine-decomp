// Flat 32-bit fixture for the raw loader (tests/fixtures/raw.cmake): linked at 0x100000 by raw.ld, converted to a
// flat binary, Intel HEX and S-records with llvm-objcopy. Absolute string pointers in code and in a table give the
// base-address detection something to score.
static const char* const MESSAGES[] = {
    "peregrine raw fixture",
    "flat binary at one megabyte",
    "intel hex and motorola s-records",
    "base address detection target",
    "the quick brown fox jumps",
    "over the lazy dog again",
};

volatile int g_sink;
volatile const char* g_last;

__attribute__((noinline)) static int str_len(const char* s) {
    int n = 0;
    while (s[n]) ++n;
    return n;
}

__attribute__((noinline)) static int hash(const char* s) {
    int h = 5381;
    for (int i = 0, n = str_len(s); i < n; ++i) h = h * 33 + s[i];
    return h;
}

__attribute__((noinline)) static void emit(const char* s) {
    g_last = s;
    g_sink += hash(s);
}

__attribute__((noinline)) static int pick(int i) {
    switch (i & 3) {
        case 0: emit("case zero string"); return 1;
        case 1: emit("case one string"); return 2;
        case 2: emit("case two string"); return 3;
        default: emit("default case string"); return 4;
    }
}

__attribute__((section(".text.start"), noreturn)) void _start(void) {
    for (unsigned i = 0;; ++i) {
        emit(MESSAGES[i % (sizeof(MESSAGES) / sizeof(MESSAGES[0]))]);
        g_sink += pick((int)i);
    }
}
