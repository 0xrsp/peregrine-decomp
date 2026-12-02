// Emulator sandbox target with the static CRT (tests/fixtures/emu_win.cmake): printf, a stdio file round trip, the
// command line, exit code 7 from main.
#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <string.h>

int main(int argc, char** argv) {
    printf("hello, world (%d args, %s)\n", argc, argc > 1 ? argv[1] : "-");
    FILE* f = fopen("emu_hello.txt", "w+");
    if (!f) {
        fprintf(stderr, "fopen failed\n");
        return 1;
    }
    fputs("sandbox", f);
    rewind(f);
    char buf[32] = { 0 };
    fgets(buf, sizeof(buf), f);
    fclose(f);
    printf("read back: %s\n", buf);
    return strcmp(buf, "sandbox") ? 2 : 7;
}
