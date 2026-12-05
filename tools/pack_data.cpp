// pg-pack-data: compresses bundled data/sigs/*, data/typelibs/*, and GUI fonts with Zstd (level 19) into
// <gen_dir>/embedded_data/<RES_NAME>.zst and writes embedded_sizes.inc, embedded_data.rc, and embedded_gui_data.rc
// (updating text files only when their content changes so downstream mtimes stay stable).
// Usage: pg-pack-data <root> <gen_dir>
#include "zstd.h"
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct EmbedEntry {
    const char* res_name;
    const char* rel_path;
    bool gui;
};

constexpr EmbedEntry ENTRIES[] = {
    { "PGDATA_SIG_MSVC_X64",        "data/sigs/msvc_x64.pgsig",                 false },
    { "PGDATA_SIG_MSVC_X86",        "data/sigs/msvc_x86.pgsig",                 false },
    { "PGDATA_SIG_NATIVEAOT_X64",   "data/sigs/runtime/nativeaot_x64.pgsig",    false },
    { "PGDATA_TL_WIN32_X64",        "data/typelibs/win32-x64.pgtypes",          false },
    { "PGDATA_TL_WIN32_X86",        "data/typelibs/win32-x86.pgtypes",          false },
    { "PGDATA_TL_UCRT_X64",         "data/typelibs/ucrt-x64.pgtypes",           false },
    { "PGDATA_TL_UCRT_X86",         "data/typelibs/ucrt-x86.pgtypes",           false },
    { "PGDATA_TL_POSIX_X64",        "data/typelibs/posix-x64.pgtypes",          false },
    { "PGDATA_TL_POSIX_X86",        "data/typelibs/posix-x86.pgtypes",          false },
    { "PGDATA_TL_UEFI_X64",         "data/typelibs/uefi-x64.pgtypes",           false },
    { "PGDATA_TL_DARWIN_X64",       "data/typelibs/darwin-x64.pgtypes",         false },
    { "PGDATA_FONT_INTER_REGULAR",  "third_party/inter/Inter-Regular.ttf",      true  },
    { "PGDATA_FONT_INTER_MEDIUM",   "third_party/inter/Inter-Medium.ttf",       true  },
};

constexpr size_t ENTRY_COUNT = sizeof(ENTRIES) / sizeof(ENTRIES[0]);

struct PackJob {
    const EmbedEntry* entry;
    char src_path[MAX_PATH * 2];
    char out_path[MAX_PATH * 2];
    uint64_t raw_size;
    bool ok;
    char err[512];
};

bool mkdir_p(const char* path) {
    char buf[MAX_PATH * 2];
    const size_t n = strlen(path);
    if (n == 0 || n >= sizeof(buf)) return false;
    memcpy(buf, path, n + 1);
    for (size_t i = 0; i < n; ++i) {
        if (buf[i] == '/') buf[i] = '\\';
    }
    for (size_t i = 1; i < n; ++i) {
        if (buf[i] == '\\') {
            if (i == 2 && buf[1] == ':') continue;
            buf[i] = 0;
            CreateDirectoryA(buf, nullptr);
            buf[i] = '\\';
        }
    }
    if (!CreateDirectoryA(buf, nullptr)) {
        const DWORD e = GetLastError();
        if (e != ERROR_ALREADY_EXISTS) return false;
    }
    return true;
}

bool read_file_all(const char* path, uint8_t** out_buf, size_t* out_size) {
    *out_buf = nullptr;
    *out_size = 0;
    FILE* f = fopen(path, "rb");
    if (!f) return false;
    if (_fseeki64(f, 0, SEEK_END) != 0) { fclose(f); return false; }
    const int64_t sz = _ftelli64(f);
    if (sz < 0) { fclose(f); return false; }
    if (_fseeki64(f, 0, SEEK_SET) != 0) { fclose(f); return false; }
    uint8_t* buf = (uint8_t*)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return false; }
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return false;
    }
    buf[sz] = 0;
    fclose(f);
    *out_buf = buf;
    *out_size = (size_t)sz;
    return true;
}

bool write_file_atomic(const char* path, const void* data, size_t size) {
    char tmp[MAX_PATH * 2 + 16];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%lu", path, (unsigned long)GetCurrentProcessId());
    FILE* f = fopen(tmp, "wb");
    if (!f) return false;
    const bool wrote = (size == 0) || (fwrite(data, 1, size, f) == size);
    const bool closed = (fclose(f) == 0);
    if (!wrote || !closed) {
        DeleteFileA(tmp);
        return false;
    }
    if (!MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileA(tmp);
        return false;
    }
    return true;
}

bool write_if_changed(const char* path, const char* content, size_t len) {
    uint8_t* old_buf = nullptr;
    size_t old_len = 0;
    if (read_file_all(path, &old_buf, &old_len)) {
        const bool same = (old_len == len && (len == 0 || memcmp(old_buf, content, len) == 0));
        free(old_buf);
        if (same) return true;
    }
    return write_file_atomic(path, content, len);
}

DWORD WINAPI pack_worker(LPVOID param) {
    PackJob* job = (PackJob*)param;
    WIN32_FILE_ATTRIBUTE_DATA src_attr = {};
    if (!GetFileAttributesExA(job->src_path, GetFileExInfoStandard, &src_attr)) {
        snprintf(job->err, sizeof(job->err), "cannot stat %s", job->src_path);
        return 1;
    }
    job->raw_size = ((uint64_t)src_attr.nFileSizeHigh << 32) | (uint64_t)src_attr.nFileSizeLow;

    WIN32_FILE_ATTRIBUTE_DATA out_attr = {};
    if (GetFileAttributesExA(job->out_path, GetFileExInfoStandard, &out_attr)) {
        const uint64_t out_sz = ((uint64_t)out_attr.nFileSizeHigh << 32) | (uint64_t)out_attr.nFileSizeLow;
        if (out_sz > 0 && CompareFileTime(&out_attr.ftLastWriteTime, &src_attr.ftLastWriteTime) >= 0) {
            job->ok = true;
            return 0;
        }
    }

    uint8_t* src_buf = nullptr;
    size_t src_sz = 0;
    if (!read_file_all(job->src_path, &src_buf, &src_sz)) {
        snprintf(job->err, sizeof(job->err), "cannot read %s", job->src_path);
        return 1;
    }

    const size_t bound = ZSTD_compressBound(src_sz);
    uint8_t* dst_buf = (uint8_t*)malloc(bound);
    if (!dst_buf) {
        free(src_buf);
        snprintf(job->err, sizeof(job->err), "out of memory compressing %s", job->src_path);
        return 1;
    }

    const size_t zsz = ZSTD_compress(dst_buf, bound, src_buf, src_sz, 19);
    free(src_buf);
    if (ZSTD_isError(zsz)) {
        snprintf(job->err, sizeof(job->err), "zstd error on %s: %s", job->src_path, ZSTD_getErrorName(zsz));
        free(dst_buf);
        return 1;
    }

    const bool wrote = write_file_atomic(job->out_path, dst_buf, zsz);
    free(dst_buf);
    if (!wrote) {
        snprintf(job->err, sizeof(job->err), "cannot write %s", job->out_path);
        return 1;
    }

    job->ok = true;
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: pg-pack-data <root> <gen_dir>\n");
        return 2;
    }
    const char* root = argv[1];
    const char* gen_dir = argv[2];

    char embed_dir[MAX_PATH * 2];
    snprintf(embed_dir, sizeof(embed_dir), "%s/embedded_data", gen_dir);
    if (!mkdir_p(gen_dir) || !mkdir_p(embed_dir)) {
        fprintf(stderr, "pg-pack-data: failed to create %s\n", embed_dir);
        return 1;
    }

    PackJob jobs[ENTRY_COUNT] = {};
    HANDLE threads[ENTRY_COUNT] = {};
    for (size_t i = 0; i < ENTRY_COUNT; ++i) {
        jobs[i].entry = &ENTRIES[i];
        snprintf(jobs[i].src_path, sizeof(jobs[i].src_path), "%s/%s", root, ENTRIES[i].rel_path);
        snprintf(jobs[i].out_path, sizeof(jobs[i].out_path), "%s/%s.zst", embed_dir, ENTRIES[i].res_name);
        threads[i] = CreateThread(nullptr, 0, pack_worker, &jobs[i], 0, nullptr);
        if (!threads[i]) {
            pack_worker(&jobs[i]);
        }
    }

    for (size_t i = 0; i < ENTRY_COUNT; ++i) {
        if (threads[i]) {
            WaitForSingleObject(threads[i], INFINITE);
            CloseHandle(threads[i]);
        }
    }

    for (size_t i = 0; i < ENTRY_COUNT; ++i) {
        if (!jobs[i].ok) {
            fprintf(stderr, "pg-pack-data: %s\n", jobs[i].err[0] ? jobs[i].err : ENTRIES[i].res_name);
            return 1;
        }
    }

    char sizes_buf[8192];
    char rc_buf[8192];
    char gui_rc_buf[4096];
    int sizes_n = snprintf(sizes_buf, sizeof(sizes_buf),
                           "// Generated by tools/pack_data.cpp -- do not edit.\n");
    int rc_n = snprintf(rc_buf, sizeof(rc_buf),
                        "// Generated by tools/pack_data.cpp -- do not edit.\n"
                        "// 10 = RT_RCDATA (Zstd-compressed bundled data).\n");
    int gui_rc_n = snprintf(gui_rc_buf, sizeof(gui_rc_buf),
                            "// Generated by tools/pack_data.cpp -- do not edit.\n"
                            "// 10 = RT_RCDATA (Zstd-compressed GUI font data).\n");

    for (size_t i = 0; i < ENTRY_COUNT; ++i) {
        sizes_n += snprintf(sizes_buf + sizes_n, sizeof(sizes_buf) - (size_t)sizes_n,
                            "    { \"%s\", %lluull },\n",
                            ENTRIES[i].res_name, (unsigned long long)jobs[i].raw_size);
        if (ENTRIES[i].gui) {
            gui_rc_n += snprintf(gui_rc_buf + gui_rc_n, sizeof(gui_rc_buf) - (size_t)gui_rc_n,
                                 "%s 10 \"embedded_data/%s.zst\"\n",
                                 ENTRIES[i].res_name, ENTRIES[i].res_name);
        } else {
            rc_n += snprintf(rc_buf + rc_n, sizeof(rc_buf) - (size_t)rc_n,
                             "%s 10 \"embedded_data/%s.zst\"\n",
                             ENTRIES[i].res_name, ENTRIES[i].res_name);
        }
    }

    char sizes_path[MAX_PATH * 2];
    char rc_path[MAX_PATH * 2];
    char gui_rc_path[MAX_PATH * 2];
    snprintf(sizes_path, sizeof(sizes_path), "%s/embedded_sizes.inc", embed_dir);
    snprintf(rc_path, sizeof(rc_path), "%s/embedded_data.rc", gen_dir);
    snprintf(gui_rc_path, sizeof(gui_rc_path), "%s/embedded_gui_data.rc", gen_dir);

    if (!write_if_changed(sizes_path, sizes_buf, (size_t)sizes_n) ||
        !write_if_changed(rc_path, rc_buf, (size_t)rc_n) ||
        !write_if_changed(gui_rc_path, gui_rc_buf, (size_t)gui_rc_n)) {
        fprintf(stderr, "pg-pack-data: failed to write generated rc/inc files\n");
        return 1;
    }
    return 0;
}
