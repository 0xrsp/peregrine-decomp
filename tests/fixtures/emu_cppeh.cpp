// Emulator sandbox target (tests/fixtures/emu_bringup.cmake, tests/test_emu_bringup.cpp): C++ exceptions through
// the real unwinder (__CxxFrameHandler, RtlUnwindEx, KiUserExceptionDispatcher), destructors during unwinding, a
// rethrow, std::string / std::vector, a static constructor. Exit code 9.
#include <stdexcept>
#include <stdio.h>
#include <string>
#include <vector>

static int g_dtors;
static std::string g_static = "static ctor";

struct Guard {
    int id;
    explicit Guard(int i) : id(i) {}
    ~Guard() { g_dtors += id; }
};

__declspec(noinline) static void thrower(int depth) {
    Guard g(depth);
    if (depth == 0) throw std::runtime_error("deep error");
    thrower(depth - 1);
}

__declspec(noinline) static int rethrower() {
    try {
        thrower(3);
    } catch (const std::exception&) {
        throw;
    }
    return 0;
}

int main() {
    std::vector<std::string> log;
    log.push_back(g_static);
    try {
        rethrower();
    } catch (const std::runtime_error& e) {
        log.push_back(std::string("caught ") + e.what());
    }
    try {
        throw 42;
    } catch (int v) {
        log.push_back("int " + std::to_string(v));
    }
    for (const std::string& s : log) printf("%s\n", s.c_str());
    printf("destructors %d\n", g_dtors);
    return g_dtors == 6 && log.size() == 3 ? 9 : 1;
}
