// Embedded bundled data (data/sigs/*, data/typelibs/*) packed into RT_RCDATA resources at build time.
#include "test.h"
#include "core/embedded.h"
#include "core/file.h"
#include "sig/sig.h"
#include "types/types.h"
#include <stdio.h>
#include <string.h>

TEST(test_embedded_data, "embedded data resources") {
    const struct { const char* res; const char* rel; bool is_sig; } items[] = {
        { "PGDATA_SIG_MSVC_X64",      "msvc_x64.pgsig",              true },
        { "PGDATA_SIG_MSVC_X86",      "msvc_x86.pgsig",              true },
        { "PGDATA_SIG_NATIVEAOT_X64", "runtime/nativeaot_x64.pgsig", true },
        { "PGDATA_TL_WIN32_X64",      "win32-x64.pgtypes",           false },
        { "PGDATA_TL_WIN32_X86",      "win32-x86.pgtypes",           false },
        { "PGDATA_TL_UCRT_X64",       "ucrt-x64.pgtypes",            false },
        { "PGDATA_TL_UCRT_X86",       "ucrt-x86.pgtypes",            false },
        { "PGDATA_TL_POSIX_X64",      "posix-x64.pgtypes",           false },
        { "PGDATA_TL_POSIX_X86",      "posix-x86.pgtypes",           false },
        { "PGDATA_TL_UEFI_X64",       "uefi-x64.pgtypes",            false },
        { "PGDATA_TL_DARWIN_X64",     "darwin-x64.pgtypes",          false },
    };
    const char* sdir = sig_default_dir();
    char tdir[1024] = {};
    const bool has_tdir = typelib_dir(tdir, sizeof(tdir));
    for (const auto& it : items) {
        DecBuf buf = {};
        CHECKF(embedded_data_load(it.res, &buf) && buf.size > 0, "embedded %s", it.res);
        if (it.is_sig) {
            char err[200] = {};
            const SigSet* s = sig_cache_open_embedded(it.res, err, sizeof(err));
            CHECKF(s && sig_verify(s) && s->func_count > 0, "embedded sig %s: %s", it.res, err);
            if (sdir && sdir[0]) {
                char path[1100];
                wchar_t w[1100];
                snprintf(path, sizeof(path), "%s/%s", sdir, it.rel);
                wide_from_utf8(w, 1100, path);
                MappedFile f = {};
                if (file_map(&f, w)) {
                    CHECKF(f.size == buf.size && !memcmp(f.data, buf.data, (size_t)buf.size), "embedded %s matches disk", it.res);
                    file_unmap(&f);
                }
            }
        } else {
            TypeTable tt = {};
            char err[200] = {};
            CHECKF(types_load_buffer(&tt, buf.data, buf.size, err, sizeof(err)) && tt.types.count > 0, "embedded typelib %s: %s", it.res, err);
            types_free(&tt);
            if (has_tdir) {
                char path[1100];
                wchar_t w[1100];
                snprintf(path, sizeof(path), "%s/%s", tdir, it.rel);
                wide_from_utf8(w, 1100, path);
                MappedFile f = {};
                if (file_map(&f, w)) {
                    CHECKF(f.size == buf.size && !memcmp(f.data, buf.data, (size_t)buf.size), "embedded %s matches disk", it.res);
                    file_unmap(&f);
                }
            }
        }
        dec_free(&buf);
    }
    DecBuf missing = {};
    CHECK(!embedded_data_load("PGDATA_DOES_NOT_EXIST", &missing));
}
