// Emulator sandbox dummy program with the static CRT (/MT): CRT startup, printf (integer, string and floating-point
// formatting), main's return value as the exit code. Expected output: tests/emu_win_expect.h.
#include <stdio.h>

int main(int argc, char** argv) {
    printf("hello from emu_sys_hello\n");
    printf("%d %s %.2f %x\n", 42, "str", 3.25, 0xBEEFu);
    printf("argc %d\n", argc > 0);
    (void)argv;
    return 7;
}
