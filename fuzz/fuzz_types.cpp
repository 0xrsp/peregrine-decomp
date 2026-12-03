// libFuzzer harness: C header parser + header exporter vs .pgtypes binary archive loader.
#include "types/types.h"

namespace {
constexpr Abi FUZZ_ABIS[4] = { ABI_WIN64, ABI_WIN32, ABI_SYSV64, ABI_SYSV32 };
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const u8* data, size_t size) {
    if (!data || size < 2) return 0;

    const u8 sel = data[0] & 1u;
    const Abi abi = FUZZ_ABIS[(data[0] >> 1) & 3u];
    const bool preprocessed = (data[0] & 8u) != 0;
    const u8* buf = data + 1;
    const size_t n = size - 1;

    if (sel == 0) {
        TypeTable tt = {};
        types_init(&tt, abi);

        ParseOptions popts = {};
        popts.flags = PARSE_NO_INCLUDES | PARSE_NO_PREDEFINES | (preprocessed ? PARSE_PREPROCESSED : 0u);
        popts.filename = "fuzz.h";

        ParseResult res = {};
        const u32 len = n > 0xFFFFFFFFu ? 0xFFFFFFFFu : (u32)n;
        (void)types_parse(&tt, (const char*)buf, len, &popts, &res);

        Vec<char> hdr = {};
        types_export_header(&tt, &hdr);
        vec_free(&hdr);
        types_free(&tt);
    } else {
        TypeTable tt = {};
        char err[256] = {};
        if (types_load_buffer(&tt, buf, (u64)n, err, (u32)sizeof(err))) {
            Vec<char> hdr = {};
            types_export_header(&tt, &hdr);
            vec_free(&hdr);
            types_free(&tt);
        }
    }

    return 0;
}
