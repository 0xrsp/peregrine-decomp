// Fixture (C++): calls functions through the pointer table another DLL (tabdll.c) fills and returns.
#include <windows.h>

typedef int (*binop)(int, int);
extern "C" __declspec(dllimport) void** fx_load_table(void);
extern "C" __declspec(dllimport) void** fx_other_pointer(void** p);
struct __declspec(dllimport) FxComment {
    char text[64];
    int len;
    void Append(const char* s);
};

__declspec(noinline) static int use_table(int x) {
    void** t = fx_load_table();
    if (!t || !t[2]) return -1;
    return ((binop)t[0])(x, 1) + ((binop)t[1])(x, 2);
}

__declspec(noinline) static int use_other(void** p) {           // must not get the table's names
    void** t = fx_other_pointer(p);
    return ((binop)t[0])(3, 4) * ((binop)t[1])(5, 6);
}

__declspec(noinline) static int use_method(const char* s) {
    FxComment c = {};
    c.Append(s);
    c.Append("!");
    return c.len;
}

int main(int argc, char** argv) { return use_table(argc) + use_other((void**)argv) + use_method(argv[0]); }
