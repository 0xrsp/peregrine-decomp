// Wrapper / container / installer fixtures (tools/gen_managed_fixtures_b.ps1): fixture lookup for the format tests
// and an integrity check of tests/fixtures/managed/index_b.tsv (committed files: size + SHA-256; corpus files: size,
// when %PEREGRINE_CORPUS% has them; every ground-truth file listed exists).
#include "test.h"
#include "managed_fixtures_b.h"
#include "db/db.h"
#include "core/decompress.h"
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

namespace {

// Content size from the first zstd frame header (written by tools/slim_fixtures.py), ~0 when absent.
u64 mfb_zst_content_size(const u8* p, u64 n) {
    if (n < 6 || p[0] != 0x28 || p[1] != 0xB5 || p[2] != 0x2F || p[3] != 0xFD) return ~0ull;
    const u8 fhd = p[4];
    const u32 fcs_flag = fhd >> 6, single = (fhd >> 5) & 1, did = fhd & 3;
    u64 at = 5 + (single ? 0 : 1) + (did == 3 ? 4 : did);
    const u32 fcs = fcs_flag == 0 ? (single ? 1 : 0) : 1u << fcs_flag;
    if (!fcs || at + fcs > n) return ~0ull;
    u64 v = 0;
    for (u32 i = 0; i < fcs; ++i) v |= (u64)p[at + i] << (8 * i);
    return fcs == 2 ? v + 256 : v;
}

u64 mfb_mtime(const char* path) {
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &a)) return 0;
    return ((u64)a.ftLastWriteTime.dwHighDateTime << 32) | a.ftLastWriteTime.dwLowDateTime;
}

// Creates every directory on the way to the file `path`.
void mfb_make_dirs(const char* path) {
    char d[1024];
    snprintf(d, sizeof d, "%s", path);
    for (char* p = d + 3; *p; ++p) {
        if (*p != '/' && *p != '\\') continue;
        const char c = *p;
        *p = 0;
        CreateDirectoryA(d, nullptr);
        *p = c;
    }
}

bool mfb_write(const char* path, const u8* d, u64 n) {
    FILE* f = fopen(path, "wb");
    if (!f) return false;
    const bool ok = fwrite(d, 1, (size_t)n, f) == n;
    return fclose(f) == 0 && ok;
}

// `<rel>.zst` inflated into the fixture directory: reused when it has the frame's size and is newer than the .zst;
// otherwise written to a per-process temporary name and renamed into place (parallel test processes never see a
// partial file). Null when the .zst is corrupt.
const char* mfb_inflate(const char* zst, const char* rel, char* buf, u32 cap) {
    char name[600];
    snprintf(name, sizeof name, "mfz/%s", rel);
    fixture_path(name, buf, cap);
    u64 zn = 0;
    u8* z = mfb_read(zst, &zn);
    if (!z) return nullptr;
    const u64 want = mfb_zst_content_size(z, zn);
    u64 have = 0;
    bool dir = false;
    if (want != ~0ull && mfb_exists(buf, &have, &dir) && !dir && have == want && mfb_mtime(buf) >= mfb_mtime(zst)) {
        free(z);
        return buf;
    }
    DecBuf out = {};
    const u8 st = zstd_decode(z, zn, 1ull << 31, &out);
    free(z);
    if (st != DEC_OK || (want != ~0ull && out.size != want)) {
        printf("  FAIL inflating %s: %s\n", zst, dec_status_name(st));
        dec_free(&out);
        return nullptr;
    }
    mfb_make_dirs(buf);
    char tmp[1100];
    snprintf(tmp, sizeof tmp, "%s.%lu.tmp", buf, GetCurrentProcessId());
    const bool written = mfb_write(tmp, out.data, out.size);
    dec_free(&out);
    if (!written) { DeleteFileA(tmp); return nullptr; }
    if (MoveFileExA(tmp, buf, MOVEFILE_REPLACE_EXISTING)) return buf;
    // Another process holds the old copy open: use this process's own (left behind, the name is unique).
    snprintf(buf, cap, "%s", tmp);
    return buf;
}

}  // namespace

const char* mfb_truth_path(const char* rel, char* buf, u32 cap) {
    snprintf(buf, cap, "%s/%s", PG_MANAGED_FIXTURE_DIR, rel);
    return buf;
}

const char* mfb_corpus_fixture(const char* rel, char* buf, u32 cap) {
    u64 size = 0;
    bool dir = false;
    const char* c = mfb_corpus_root();
    if (!c) return nullptr;
    snprintf(buf, cap, "%s/%s", c, rel);
    return mfb_exists(buf, &size, &dir) ? buf : nullptr;
}

const char* mfb_fixture_find(const char* rel, char* buf, u32 cap) {
    u64 size = 0;
    bool dir = false;
    snprintf(buf, cap, "%s/%s", PG_MANAGED_FIXTURE_DIR, rel);
    if (mfb_exists(buf, &size, &dir)) return buf;
    char zst[1024];
    snprintf(zst, sizeof zst, "%s/%s.zst", PG_MANAGED_FIXTURE_DIR, rel);
    if (mfb_exists(zst, &size, &dir)) return mfb_inflate(zst, rel, buf, cap);
    return mfb_corpus_fixture(rel, buf, cap);
}

const char* mfb_fixture_path(const char* rel, char* buf, u32 cap) {
    if (mfb_fixture_find(rel, buf, cap)) return buf;
    printf("  [skip] managed fixture %s not found (committed dir or %%PEREGRINE_CORPUS%%; tools/gen_managed_fixtures_b.ps1)\n", rel);
    return nullptr;
}

namespace {

// The slim.tsv row of `rel` (tools/slim_fixtures.py), split into 8 columns in `line`; false when absent.
bool mfb_slim_row(const char* rel, char* line, u32 cap, char** cols) {
    char path[1024];
    u64 n = 0;
    char* text = (char*)mfb_read(mfb_truth_path("slim.tsv", path, sizeof path), &n);
    if (!text) return false;
    bool found = false;
    const size_t rl = strlen(rel);
    for (char* l = text; l < text + n && !found;) {
        char* nl = (char*)memchr(l, '\n', (size_t)(text + n - l));
        if (!nl) nl = text + n;
        if (!strncmp(l, rel, rl) && l[rl] == '\t' && (u64)(nl - l) < cap) {
            memcpy(line, l, (size_t)(nl - l));
            line[nl - l] = 0;
            found = mfb_split(line, cols, 8) == 8;
        }
        l = nl + 1;
    }
    free(text);
    return found;
}

bool mfb_sha_file(const char* path, char hex[65]) {
    u64 n = 0;
    u8* d = mfb_read(path, &n);
    if (!d) return false;
    u8 h[32];
    const bool ok = sha256(d, n, h);
    free(d);
    if (ok) mfb_hex(h, hex);
    return ok;
}

}  // namespace

TEST(test_managed_fixtures_b_index, "managed fixtures B: index + hashes") {
    char path[1024];
    u64 len = 0;
    char* text = (char*)mfb_read(mfb_truth_path("index_b.tsv", path, sizeof path), &len);
    CHECKF(text != nullptr, "missing %s", path);
    if (!text) return;
    char* end = text + len;
    u32 committed = 0, copies = 0, slim = 0, corpus_ok = 0, corpus_missing = 0, gaps = 0, rows = 0;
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
            char hex[65];
            if (!strcmp(loc, "committed")) {
                ++committed;
                mfb_truth_path(rel, path, sizeof path);
                const bool ok = mfb_exists(path, &have, &dir);
                CHECKF(ok && have == size, "%s: missing or size %llu != %llu", rel, (unsigned long long)have, (unsigned long long)size);
                if (ok) CHECKF(mfb_sha_file(path, hex) && !strcmp(hex, c[5]), "%s: sha256 %s != index %s", rel, hex, c[5]);
            } else {
                // A corpus fixture with a committed copy (tools/slim_fixtures.py): as it is (the same file) or
                // <rel>.zst, whose slim.tsv row names the corpus file of this index row.
                mfb_truth_path(rel, path, sizeof path);
                char zst[1100];
                snprintf(zst, sizeof zst, "%s.zst", path);
                if (mfb_exists(path, &have, &dir) && !dir) {
                    ++copies;
                    CHECKF(have == size && mfb_sha_file(path, hex) && !strcmp(hex, c[5]), "%s: committed copy differs from the index", rel);
                } else if (mfb_exists(zst, &have, &dir)) {
                    ++slim;
                    char row[1024];
                    char* s[8];
                    const bool ok = mfb_slim_row(rel, row, sizeof row, s);
                    CHECKF(ok && _strtoui64(s[2], nullptr, 10) == size && !strcmp(s[3], c[5]), "%s: slim.tsv row missing or for another build", rel);
                }
                if (corpus) {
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
    printf("  managed fixtures B: %u rows, %u committed, %u corpus copies + %u slim committed, %u corpus present, %u corpus absent%s, %u gaps\n",
           rows, committed, copies, slim, corpus_ok, corpus_missing, corpus ? "" : " (PEREGRINE_CORPUS not set)", gaps);
    free(text);
}

// slim.tsv: every committed copy is there; a copy is the corpus file (size + hash), a .zst holds a frame of the
// recorded size (zstd's own checksum guards the content when a test inflates it); with the corpus, the corpus file is
// still the one the copy was made from.
TEST(test_managed_fixtures_slim, "managed fixtures: committed copies of corpus fixtures (slim.tsv)") {
    char path[1024];
    u64 len = 0;
    char* text = (char*)mfb_read(mfb_truth_path("slim.tsv", path, sizeof path), &len);
    CHECKF(text != nullptr, "missing %s", path);
    if (!text) return;
    char* end = text + len;
    u32 rows = 0, corpus_checked = 0;
    u64 committed_bytes = 0;
    for (char* line = text; line < end;) {
        char* nl = (char*)memchr(line, '\n', (size_t)(end - line));
        if (!nl) nl = end;
        *nl = 0;
        char* next = nl + 1;
        if (line[0] && line[0] != '#' && strncmp(line, "path\t", 5) != 0) {
            char* c[8] = {};
            const u32 n = mfb_split(line, c, 8);
            CHECKF(n == 8, "slim.tsv: short row '%s'", line);
            if (n != 8) { line = next; continue; }
            ++rows;
            const char* rel = c[0];
            const u64 size = _strtoui64(c[2], nullptr, 10), slim_size = _strtoui64(c[4], nullptr, 10);
            u64 have = 0;
            bool dir = false;
            char hex[65];
            mfb_truth_path(rel, path, sizeof path);
            if (!strcmp(c[1], "copy")) {
                CHECKF(mfb_exists(path, &have, &dir) && have == size && mfb_sha_file(path, hex) && !strcmp(hex, c[3]),
                       "%s: committed copy missing or differs", rel);
                committed_bytes += have;
            } else {
                strcat(path, ".zst");
                u64 zn = 0;
                u8* z = mfb_read(path, &zn);
                CHECKF(z && mfb_zst_content_size(z, zn) == slim_size && slim_size == size, "%s.zst: missing or not %llu bytes", rel,
                       (unsigned long long)slim_size);
                CHECKF(!strcmp(c[1], "slim") || !strcmp(c[1], "zst"), "%s: mode %s", rel, c[1]);
                committed_bytes += zn;
                free(z);
            }
            if (mfb_corpus_fixture(rel, path, sizeof path)) {
                ++corpus_checked;
                CHECKF(mfb_exists(path, &have, &dir) && have == size, "corpus %s: size %llu, slim.tsv %llu", rel, (unsigned long long)have,
                       (unsigned long long)size);
            }
        }
        line = next;
    }
    CHECK(rows > 0);
    printf("  slim.tsv: %u committed copies, %.1f MB in git; %u compared with the corpus\n", rows, committed_bytes / 1048576.0, corpus_checked);
    free(text);
}
