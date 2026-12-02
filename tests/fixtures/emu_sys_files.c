// Emulator sandbox dummy program with the static CRT (/MT), C only: stdio files (fopen / fprintf / fread / remove),
// _wfindfirst, getenv and structured exceptions caught with __try / __except (an access violation and an integer
// divide by zero, delivered through KiUserExceptionDispatcher). Exit code 3. Expected output: tests/emu_win_expect.h.
#define _CRT_SECURE_NO_WARNINGS
#include <io.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

static int filter(DWORD code, DWORD want) { return code == want ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH; }

// The faults happen in callees: clang only covers calls inside a __try (no -fasync-exceptions).
__declspec(noinline) static void poke(volatile int* p) { *p = 1; }
__declspec(noinline) static int divide(volatile int* a, volatile int* b) { return *a / *b; }

int main(void) {
    const char* tmp = getenv("TEMP");
    if (!tmp) {
        puts("no TEMP");
        return 1;
    }
    char path[512];
    snprintf(path, sizeof(path), "%s\\emu_sys_files_1.txt", tmp);
    FILE* f = fopen(path, "w");
    if (!f) {
        puts("fopen failed");
        return 2;
    }
    fprintf(f, "line %d\n", 1);
    fprintf(f, "line %d\n", 2);
    fclose(f);

    char buf[64];
    f = fopen(path, "rb");
    size_t n = f ? fread(buf, 1, sizeof(buf) - 1, f) : 0;
    buf[n] = 0;
    if (f) fclose(f);
    printf("read %u bytes\n", (unsigned)n);       // text mode wrote \r\n line ends: 16 bytes
    fputs(buf, stdout);

    wchar_t pat[512];
    swprintf(pat, 512, L"%hs\\emu_sys_files_*.txt", tmp);
    struct _wfinddata64i32_t fd;
    intptr_t h = _wfindfirst(pat, &fd);
    int found = 0;
    if (h != -1) {
        do {
            ++found;
            printf("found %ls (%ld bytes)\n", fd.name, (long)fd.size);
        } while (_wfindnext(h, &fd) == 0);
        _findclose(h);
    }
    printf("found %d\n", found);
    printf("remove %d\n", remove(path));
    printf("exists after remove %d\n", _access(path, 0) == 0);

    __try {
        poke((volatile int*)16);
        puts("no fault?");
    } __except (filter(GetExceptionCode(), EXCEPTION_ACCESS_VIOLATION)) {
        puts("caught access violation");
    }
    volatile int ten = 10, zero = 0;
    __try {
        printf("%d\n", divide(&ten, &zero));
        puts("no fault?");
    } __except (filter(GetExceptionCode(), EXCEPTION_INT_DIVIDE_BY_ZERO)) {
        puts("caught divide by zero");
    }

    const char* root = getenv("SystemRoot");
    printf("SystemRoot=%s\n", root ? root : "(none)");
    return 3;
}
