// pg-analysis-id: computes a SHA-256 build id over all core source files (src/**/*.{cpp,h,c,inc} excluding src/app/**)
// and writes <out_header> only when the content changes, so an unchanged id never triggers downstream recompiles.
// Usage: pg-analysis-id <root> <out_header>
#include "zc/crypto.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct StrList {
    char** items;
    size_t count;
    size_t cap;
};

void strlist_push(StrList* list, const char* s) {
    if (list->count == list->cap) {
        const size_t next = list->cap ? list->cap * 2 : 256;
        char** p = (char**)realloc(list->items, next * sizeof(char*));
        if (!p) { fprintf(stderr, "pg-analysis-id: out of memory\n"); exit(1); }
        list->items = p;
        list->cap = next;
    }
    const size_t n = strlen(s);
    char* copy = (char*)malloc(n + 1);
    if (!copy) { fprintf(stderr, "pg-analysis-id: out of memory\n"); exit(1); }
    memcpy(copy, s, n + 1);
    list->items[list->count++] = copy;
}

void strlist_free(StrList* list) {
    for (size_t i = 0; i < list->count; ++i) free(list->items[i]);
    free(list->items);
    *list = {};
}

bool has_core_ext(const char* name) {
    const char* dot = strrchr(name, '.');
    if (!dot) return false;
    return !strcmp(dot, ".cpp") || !strcmp(dot, ".h") || !strcmp(dot, ".c") || !strcmp(dot, ".inc");
}

void collect_dir(const char* root, const char* rel, StrList* out) {
    char pattern[MAX_PATH * 2];
    snprintf(pattern, sizeof(pattern), "%s/%s/*", root, rel);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.cFileName[0] == '.' &&
            (fd.cFileName[1] == 0 || (fd.cFileName[1] == '.' && fd.cFileName[2] == 0))) {
            continue;
        }
        char sub[MAX_PATH * 2];
        snprintf(sub, sizeof(sub), "%s/%s", rel, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!strcmp(sub, "src/app")) continue;
            collect_dir(root, sub, out);
        } else if (has_core_ext(fd.cFileName)) {
            strlist_push(out, sub);
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}

int cmp_str(const void* a, const void* b) {
    const char* sa = *(const char* const*)a;
    const char* sb = *(const char* const*)b;
    return strcmp(sa, sb);
}

bool hash_file_hex(const char* path, char out_hex[65]) {
    FILE* f = fopen(path, "rb");
    if (!f) return false;
    BcrHash h = {};
    if (!bcr_hash_begin(&h, BCR_SHA256)) { fclose(f); return false; }
    uint8_t buf[65536];
    for (;;) {
        const size_t n = fread(buf, 1, sizeof(buf), f);
        if (n > 0) {
            if (!bcr_hash_update(&h, buf, (u64)n)) {
                bcr_hash_abort(&h);
                fclose(f);
                return false;
            }
        }
        if (n < sizeof(buf)) {
            if (ferror(f)) {
                bcr_hash_abort(&h);
                fclose(f);
                return false;
            }
            break;
        }
    }
    fclose(f);
    u8 digest[32];
    if (!bcr_hash_end(&h, digest)) return false;
    bcr_hex(digest, 32, out_hex);
    return true;
}

bool mkdir_parent(const char* file_path) {
    char buf[MAX_PATH * 2];
    const size_t n = strlen(file_path);
    if (n == 0 || n >= sizeof(buf)) return false;
    memcpy(buf, file_path, n + 1);
    for (size_t i = 0; i < n; ++i) {
        if (buf[i] == '/') buf[i] = '\\';
    }
    char* slash = strrchr(buf, '\\');
    if (!slash) return true;
    *slash = 0;
    const size_t dn = strlen(buf);
    for (size_t i = 1; i < dn; ++i) {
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

bool write_if_changed(const char* path, const char* content, size_t len) {
    FILE* old_f = fopen(path, "rb");
    if (old_f) {
        char old_buf[512];
        const size_t n = fread(old_buf, 1, sizeof(old_buf), old_f);
        const bool eof = feof(old_f) != 0;
        fclose(old_f);
        if (eof && n == len && memcmp(old_buf, content, len) == 0) {
            return true;
        }
    }
    if (!mkdir_parent(path)) return false;
    char tmp[MAX_PATH * 2 + 16];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%lu", path, (unsigned long)GetCurrentProcessId());
    FILE* f = fopen(tmp, "wb");
    if (!f) return false;
    const bool ok = (fwrite(content, 1, len, f) == len) && (fclose(f) == 0);
    if (!ok) { DeleteFileA(tmp); return false; }
    if (!MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileA(tmp);
        return false;
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: pg-analysis-id <root> <out_header>\n");
        return 2;
    }
    const char* root = argv[1];
    const char* out_path = argv[2];

    StrList files = {};
    collect_dir(root, "src", &files);
    if (files.count == 0) {
        fprintf(stderr, "pg-analysis-id: no core sources found under %s/src\n", root);
        strlist_free(&files);
        return 1;
    }
    qsort(files.items, files.count, sizeof(char*), cmp_str);

    BcrHash total = {};
    if (!bcr_hash_begin(&total, BCR_SHA256)) {
        fprintf(stderr, "pg-analysis-id: bcr_hash_begin failed\n");
        strlist_free(&files);
        return 1;
    }

    char full[MAX_PATH * 2];
    char hex[65];
    for (size_t i = 0; i < files.count; ++i) {
        snprintf(full, sizeof(full), "%s/%s", root, files.items[i]);
        if (!hash_file_hex(full, hex)) {
            fprintf(stderr, "pg-analysis-id: failed to hash %s\n", full);
            bcr_hash_abort(&total);
            strlist_free(&files);
            return 1;
        }
        if (!bcr_hash_update(&total, hex, 64)) {
            fprintf(stderr, "pg-analysis-id: bcr_hash_update failed\n");
            bcr_hash_abort(&total);
            strlist_free(&files);
            return 1;
        }
    }

    u8 final_digest[32];
    if (!bcr_hash_end(&total, final_digest)) {
        fprintf(stderr, "pg-analysis-id: bcr_hash_end failed\n");
        strlist_free(&files);
        return 1;
    }
    strlist_free(&files);

    char id[65];
    bcr_hex(final_digest, 32, id);

    char content[256];
    const int n = snprintf(content, sizeof(content),
                           "#pragma once\n"
                           "// Generated by tools/analysis_id.cpp: hash of the core sources.\n"
                           "#define PG_ANALYSIS_BUILD_ID \"%s\"\n",
                           id);
    if (n <= 0 || !write_if_changed(out_path, content, (size_t)n)) {
        fprintf(stderr, "pg-analysis-id: failed to write %s\n", out_path);
        return 1;
    }
    return 0;
}
