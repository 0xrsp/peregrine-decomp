// Freestanding UEFI application for the firmware-volume fixture (tests/data/uefi_test.fv, tools/gen_test_vectors.py).
// x64: clang --target=x86_64-unknown-windows -ffreestanding -fno-stack-protector -mno-red-zone -O1 -c
//      lld-link /subsystem:efi_application /entry:efi_main /nodefaultlib
// x86 (converted to TE): same with --target=i686-unknown-windows and /entry:efi_main /base:0
typedef unsigned short CHAR16;
typedef unsigned long long UINTN64;

struct SimpleTextOut;
typedef long long (*TextString)(struct SimpleTextOut* self, const CHAR16* s);
struct SimpleTextOut {
    void* reset;
    TextString output_string;
};
struct SystemTable {
    char hdr[24];
    CHAR16* vendor;
    unsigned revision;
    void* con_in_handle;
    void* con_in;
    void* con_out_handle;
    struct SimpleTextOut* con_out;
};

static const CHAR16 HELLO[] = { 'p', 'e', 'r', 'e', 'g', 'r', 'i', 'n', 'e', 0 };
volatile int g_counter;

__attribute__((noinline)) static int mix(int x) {
    for (int i = 0; i < 5; ++i) x = x * 33 + g_counter;
    return x;
}

__attribute__((noinline)) static int checksum(const CHAR16* s) {
    int sum = 0;
    while (*s) sum = mix(sum + *s++);
    return sum;
}

__attribute__((noinline)) static void say(struct SystemTable* st, const CHAR16* s) {
    if (st && st->con_out) st->con_out->output_string(st->con_out, s);
}

long long efi_main(void* image, struct SystemTable* st) {
    (void)image;
    say(st, HELLO);
    g_counter = checksum(HELLO);
    return g_counter == 1234 ? 1 : 0;
}
