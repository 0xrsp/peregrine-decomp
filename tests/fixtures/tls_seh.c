// Fixture: TLS callback, SEH (__try / __except with a filter funclet) and a delay-loaded import.
#include <windows.h>
#include <stdio.h>

static void NTAPI fx_tls_callback(PVOID module, DWORD reason, PVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) OutputDebugStringA("fx tls attach");
}

#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#endif
#pragma section(".CRT$XLB", read)
__declspec(allocate(".CRT$XLB")) const PIMAGE_TLS_CALLBACK fx_tls_ptr = fx_tls_callback;

__declspec(noinline) static int fx_filter(DWORD code) {
    return code == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}

__declspec(noinline) static int fx_load(volatile int* p) {
    return *p;
}

__declspec(noinline) int fx_seh(volatile int* p) {
    __try {
        return fx_load(p);          // a call: clang keeps the __try (a plain load can't raise for it without /EHa)
    } __except (fx_filter(GetExceptionCode())) {
        return -1;
    }
}

__declspec(noinline) void fx_delay(void) {
    MessageBeep(MB_OK);         // user32 is delay-loaded (/DELAYLOAD)
}

int main(int argc, char** argv) {
    volatile int x = argc;
    printf("%d\n", fx_seh(argc > 3 ? (volatile int*)0 : &x));
    if (argc > 7) fx_delay();
    return 0;
}
