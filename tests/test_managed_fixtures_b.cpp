// Wrapper / container / installer fixtures (tools/gen_managed_fixtures_b.ps1): fixture lookup for the format tests
// and an integrity check of tests/fixtures/managed/index_b.tsv (committed files: size + SHA-256; corpus files: size,
// when %PEREGRINE_CORPUS% has them; every ground-truth file listed exists).
#include "test.h"
#include "managed_fixtures_b.h"
#include "db/db.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#ifndef PG_MANAGED_FIXTURE_DIR
#define PG_MANAGED_FIXTURE_DIR "tests/fixtures/managed"
#endif

namespace {

bool mfb_exists(const char* path, u64* size, bool* is_dir) {
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &a)) return false;
    *is_dir = (a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    *size = ((u64)a.nFileSizeHigh << 32) | a.nFileSizeLow;
    return true;
}

u8* mfb_read(const char* path, u64* size) {
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    _fseeki64(f, 0, SEEK_END);
    *size = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    u8* d = (u8*)malloc(*size ? *size : 1);
    if (d && fread(d, 1, *size, f) != *size) { free(d); d = nullptr; }
    fclose(f);
    return d;
}

const char* mfb_corpus_root() {
    static char root[MAX_PATH];
    if (!root[0]) {
        const DWORD n = GetEnvironmentVariableA("PEREGRINE_CORPUS", root, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) root[0] = 0;
    }
    return root[0] ? root : nullptr;
}

// Splits one TSV line in place; returns the column count.
u32 mfb_split(char* line, char** cols, u32 cap) {
    u32 n = 0;
    char* p = line;
    while (n < cap) {
        cols[n++] = p;
        char* t = strchr(p, '\t');
        if (!t) break;
        *t = 0;
        p = t + 1;
    }
    return n;
}

void mfb_hex(const u8* h, char* out) {
    for (u32 i = 0; i < 32; ++i) snprintf(out + i * 2, 3, "%02x", h[i]);
}

}  // namespace

const char* mfb_truth_path(const char* rel, char* buf, u32 cap) {
    snprintf(buf, cap, "%s/%s", PG_MANAGED_FIXTURE_DIR, rel);
    return buf;
}

const char* mfb_fixture_path(const char* rel, char* buf, u32 cap) {
    u64 size = 0;
    bool dir = false;
    snprintf(buf, cap, "%s/%s", PG_MANAGED_FIXTURE_DIR, rel);
    if (mfb_exists(buf, &size, &dir)) return buf;
    if (const char* c = mfb_corpus_root()) {
        snprintf(buf, cap, "%s/%s", c, rel);
        if (mfb_exists(buf, &size, &dir)) return buf;
    }
    printf("  [skip] managed fixture %s not found (committed dir or %%PEREGRINE_CORPUS%%; tools/gen_managed_fixtures_b.ps1)\n", rel);
    return nullptr;
}

TEST(test_managed_fixtures_b_index, "managed fixtures B: index + hashes") {
    char path[1024];
    u64 len = 0;
    char* text = (char*)mfb_read(mfb_truth_path("index_b.tsv", path, sizeof path), &len);
    CHECKF(text != nullptr, "missing %s", path);
    if (!text) return;
    char* end = text + len;
    u32 committed = 0, corpus_ok = 0, corpus_missing = 0, gaps = 0, rows = 0;
    const char* corpus = mfb_corpus_root();
    for (char* line = text; line < end;) {
        char* nl = (char*)memchr(line, '\n', (size_t)(end - line));
        if (!nl) nl = end;
        *nl = 0;
        if (nl > line && nl[-1] == '\r') nl[-1] = 0;
        char* next = nl + 1;
        if (line[0] && line[0] != '#' && strncmp(line, "kind\t", 5) != 0) {
            char* c[9] = {};
            const u32 n = mfb_split(line, c, 9);
            CHECKF(n >= 8, "index_b.tsv: short row '%s'", line);
            if (n < 8) { line = next; continue; }
            ++rows;
            const char* kind = c[0]; const char* loc = c[2]; const char* rel = c[3];
            const u64 size = _strtoui64(c[4], nullptr, 10);
            if (!strcmp(loc, "gap")) { ++gaps; line = next; continue; }
            u64 have = 0;
            bool dir = false;
            if (!strcmp(loc, "committed")) {
                ++committed;
                mfb_truth_path(rel, path, sizeof path);
                const bool ok = mfb_exists(path, &have, &dir);
                CHECKF(ok && have == size, "%s: missing or size %llu != %llu", rel, (unsigned long long)have, (unsigned long long)size);
                u64 dl = 0;
                u8* data = ok ? mfb_read(path, &dl) : nullptr;
                if (data) {
                    u8 h[32];
                    char hex[65];
                    CHECK(sha256(data, dl, h));
                    mfb_hex(h, hex);
                    CHECKF(!strcmp(hex, c[5]), "%s: sha256 %s != index %s", rel, hex, c[5]);
                    free(data);
                }
            } else if (corpus) {
                snprintf(path, sizeof path, "%s/%s", corpus, rel);
                if (mfb_exists(path, &have, &dir)) {
                    ++corpus_ok;
                    if (!dir) CHECKF(have == size, "corpus %s: size %llu != index %llu", rel, (unsigned long long)have, (unsigned long long)size);
                } else {
                    ++corpus_missing;
                }
            } else {
                ++corpus_missing;
            }
            // Ground truth: comma-separated file names in the kind's committed directory.
            char truth[512];
            snprintf(truth, sizeof truth, "%s", c[7]);
            for (char* t = strtok(truth, ","); t; t = strtok(nullptr, ",")) {
                while (*t == ' ') ++t;
                if (!*t || !strcmp(t, "-")) continue;
                char rel_truth[600];
                snprintf(rel_truth, sizeof rel_truth, "%s/%s", kind, t);
                CHECKF(mfb_exists(mfb_truth_path(rel_truth, path, sizeof path), &have, &dir), "ground truth %s missing", rel_truth);
            }
        }
        line = next;
    }
    CHECK(rows > 0);
    printf("  managed fixtures B: %u rows, %u committed, %u corpus present, %u corpus absent%s, %u gaps\n", rows, committed,
           corpus_ok, corpus_missing, corpus ? "" : " (PEREGRINE_CORPUS not set)", gaps);
    free(text);
}
