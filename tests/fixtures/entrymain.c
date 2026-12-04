// Program-main detection fixture (analysis/entry_main.cpp, tests/test_entry_main.cpp): one entry function per build,
// chosen by EM_WINMAIN / EM_WWINMAIN / EM_WMAIN / EM_DLLMAIN (default: main). Built by tests/fixtures/entrymain.cmake.
typedef struct HINSTANCE__* HINSTANCE;
typedef unsigned short wchar_t;

volatile int g_em_sink;

static int em_use(const void* p, int n) {
    g_em_sink += n + (int)(__SIZE_TYPE__)p;
    return g_em_sink & 3;
}

#if defined(EM_WINMAIN)
int __stdcall WinMain(HINSTANCE inst, HINSTANCE prev, char* cmd, int show) {
    return em_use(cmd, show) + (prev != 0) + (inst == 0);
}
#elif defined(EM_WWINMAIN)
int __stdcall wWinMain(HINSTANCE inst, HINSTANCE prev, wchar_t* cmd, int show) {
    return em_use(cmd, show) + (prev != 0) + (inst == 0);
}
#elif defined(EM_WMAIN)
int wmain(int argc, wchar_t** argv) { return em_use(argv, argc); }
#elif defined(EM_DLLMAIN)
__declspec(dllexport) int em_export(int x) { return x + g_em_sink; }
int __stdcall DllMain(HINSTANCE inst, unsigned long reason, void* reserved) {
    switch (reason) {
        case 1: g_em_sink += 11 + (int)(__SIZE_TYPE__)inst; break;
        case 2: g_em_sink += 22; break;
        case 3: g_em_sink += 33; break;
        case 0: g_em_sink += 44 + (reserved != 0); break;
        default: break;
    }
    return 1;
}
#else
int main(int argc, char** argv) { return em_use(argv, argc); }
#endif
