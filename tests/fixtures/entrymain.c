// Program-main detection fixture (analysis/entry_main.cpp, tests/test_entry_main.cpp): one entry function per build,
// chosen by EM_WINMAIN / EM_WWINMAIN / EM_WMAIN (default: main). Built by tests/fixtures/entrymain.cmake.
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
#else
int main(int argc, char** argv) { return em_use(argv, argc); }
#endif
