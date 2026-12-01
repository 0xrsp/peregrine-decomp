// PE extras fixture: a small program carrying resources (res.rc: icon, dialogs, strings, manifest, version, named
// RCDATA). Built by tests/fixtures/pe_extra.cmake.
volatile int g_res_sink;

int main(int argc, char** argv) {
    (void)argv;
    g_res_sink = argc * 3;
    return g_res_sink == 7;
}
