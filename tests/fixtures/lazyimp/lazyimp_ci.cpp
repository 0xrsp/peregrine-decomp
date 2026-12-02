// lazyimp fixture, second translation unit: LAZY_IMPORTER_CASE_INSENSITIVE (export names folded to lower case on
// both sides) and LAZY_IMPORTER_HARDENED_MODULE_CHECKS, with its own seed so its per-site bases differ from
// lazyimp.cpp's.
#define LAZY_IMPORTER_CASE_INSENSITIVE
#define LAZY_IMPORTER_HARDENED_MODULE_CHECKS
#define LAZY_IMPORTER_SEED "peregrine-lazyimp-ci"
#include "lazyimp.h"
#include "lazy_importer.h"

SITE void s_ci_kernel32(void** out) {
    auto acp = LI_FN(GetACP).get();
    out[0] = (void*)acp;
    auto lcid = LI_FN(GetUserDefaultLCID).safe();
    out[1] = (void*)lcid;
    auto dbg = LI_FN(IsDebuggerPresent).cached();
    out[2] = (void*)dbg;
    if (!acp() || !lcid()) out[0] = nullptr;
    dbg();
}
static const Row r_ci_kernel32[] = {
    { K_HASH, F_CALL | F_NOCASE, "kernel32.dll", "GetACP" },
    { K_HASH, F_CALL | F_NOCASE, "kernel32.dll", "GetUserDefaultLCID" },
    { K_HASH, F_CALL | F_CACHE | F_NOCASE, "kernel32.dll", "IsDebuggerPresent" },
};

SITE void s_ci_other(void** out) {
    static const char a[] = "abcdefgh", b[] = "abcdXfgh";
    auto blink = LI_FN(GetCaretBlinkTime).get();
    out[0] = (void*)blink;
    blink();
    auto cmp = LI_FN(RtlCompareMemory).nt();       // ntdll's (kernel32 exports the name too)
    out[1] = (void*)cmp;
    li_add((unsigned)cmp(a, b, 8));
    const char* nt = LI_MODULE("NTDLL.DLL").get<const char*>();
    out[2] = (void*)nt;
}
static const Row r_ci_other[] = {
    { K_HASH, F_CALL | F_NOCASE, "user32.dll", "GetCaretBlinkTime" },
    { K_HASH, F_CALL | F_NOCASE, "ntdll.dll", "RtlCompareMemory" },
    { K_MODHASH, 0, "ntdll.dll" },
};

void run_ci_sites() {
    RUN(s_ci_kernel32, r_ci_kernel32);
    RUN(s_ci_other, r_ci_other);
}
