// ODR guard: every struct / union / class / enum defined at namespace scope (outside anonymous namespaces) must have
// a unique name across src/, tools/ and tests/. Same-named types in different files are an ODR violation: inline
// functions and templates instantiated for them (Vec<Tok>, arena_push_array<Node>) get merged by the linker and one
// file silently runs the other's code. Fix: wrap file-local types in `namespace { }`, prefix header types by area.
#include "test.h"
#include "core/vec.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef PG_SOURCE_DIR
#define PG_SOURCE_DIR "."
#endif

namespace {

struct TypeDef {
    char name[64];
    char file[160];
    u32 line;
};

bool ident_char(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'; }

// Copy of `src` with comments, string and character literals blanked (newlines kept for line numbers).
char* strip(const char* src, u64 n) {
    char* out = (char*)malloc(n + 1);
    if (!out) return nullptr;
    u64 i = 0;
    while (i < n) {
        const char c = src[i];
        if (c == '/' && i + 1 < n && src[i + 1] == '/') {
            while (i < n && src[i] != '\n') out[i++] = ' ';
        } else if (c == '/' && i + 1 < n && src[i + 1] == '*') {
            out[i++] = ' ';
            out[i++] = ' ';
            while (i < n && !(src[i] == '*' && i + 1 < n && src[i + 1] == '/')) { out[i] = src[i] == '\n' ? '\n' : ' '; ++i; }
            if (i < n) { out[i++] = ' '; if (i < n) out[i++] = ' '; }
        } else if (c == '"' || c == '\'') {
            // raw strings R"(...)" are rare in this code base; treat them like normal strings up to the closing quote
            out[i++] = ' ';
            while (i < n && src[i] != c && src[i] != '\n') {
                if (src[i] == '\\' && i + 1 < n) { out[i++] = ' '; }
                out[i++] = ' ';
            }
            if (i < n) out[i++] = ' ';
        } else if (c == '#') {
            // preprocessor line (with continuations)
            while (i < n && src[i] != '\n') {
                if (src[i] == '\\' && i + 1 < n && src[i + 1] == '\n') { out[i++] = ' '; out[i++] = '\n'; continue; }
                out[i++] = ' ';
            }
        } else {
            out[i] = c;
            ++i;
        }
    }
    out[n] = 0;
    return out;
}

enum Scope : u8 { SC_NAMESPACE, SC_ANON, SC_OTHER };

void scan_file(const char* path, const char* rel, Vec<TypeDef>* defs) {
    FILE* fp = fopen(path, "rb");
    if (!fp) return;
    fseek(fp, 0, SEEK_END);
    const long n = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    char* raw = (char*)malloc((size_t)n + 1);
    if (!raw || fread(raw, 1, (size_t)n, fp) != (size_t)n) { free(raw); fclose(fp); return; }
    fclose(fp);
    char* s = strip(raw, (u64)n);
    free(raw);
    if (!s) return;
    u8 stack[256];
    u32 depth = 0;
    u8 pending = SC_OTHER;          // scope kind the next '{' opens
    bool pending_set = false;
    u32 line = 1;
    auto at_ns_scope = [&]() {
        for (u32 k = 0; k < depth; ++k)
            if (stack[k] != SC_NAMESPACE) return false;
        return true;
    };
    for (long i = 0; i < n; ++i) {
        const char c = s[i];
        if (c == '\n') { ++line; continue; }
        if (c == '{') {
            if (depth < ARRAY_COUNT(stack)) stack[depth] = pending_set ? pending : SC_OTHER;
            ++depth;
            pending_set = false;
            continue;
        }
        if (c == '}') { if (depth) --depth; pending_set = false; continue; }
        if (c == ';') { pending_set = false; continue; }
        if (!ident_char(c) || (i && ident_char(s[i - 1]))) continue;
        long e = i;
        while (e < n && ident_char(s[e])) ++e;
        const long len = e - i;
        auto word = [&](const char* w) { return (long)strlen(w) == len && !strncmp(s + i, w, (size_t)len); };
        if (word("namespace")) {
            long j = e;
            while (j < n && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r')) ++j;
            pending = s[j] == '{' ? SC_ANON : SC_NAMESPACE;
            pending_set = true;
        } else if (word("extern")) {
            // extern "C" { ... }: the string was blanked, the brace is namespace scope
            long j = e;
            while (j < n && (s[j] == ' ' || s[j] == '\t')) ++j;
            if (s[j] == '{') { pending = SC_NAMESPACE; pending_set = true; }
        } else if ((word("struct") || word("union") || word("class") || word("enum")) && at_ns_scope() && !pending_set) {
            long j = e;
            auto skip_ws = [&]() { while (j < n && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r')) ++j; };
            skip_ws();
            if (word("enum") && (!strncmp(s + j, "class", 5) || !strncmp(s + j, "struct", 6)) && !ident_char(s[j + (s[j] == 'c' ? 5 : 6)])) {
                j += s[j] == 'c' ? 5 : 6;
                skip_ws();
            }
            if (!ident_char(s[j])) { i = e - 1; continue; }
            const long ns = j;
            while (j < n && ident_char(s[j])) ++j;
            const long nl = j - ns;
            skip_ws();
            // definition: NAME [final] [: base / underlying type] {
            while (j < n && s[j] != '{' && s[j] != ';' && s[j] != '(' && s[j] != ')' && s[j] != '=' && s[j] != ',') ++j;
            if (j < n && s[j] == '{' && nl < 63) {
                TypeDef* d = vec_push(defs);
                if (d) {
                    memcpy(d->name, s + ns, (size_t)nl);
                    d->name[nl] = 0;
                    snprintf(d->file, sizeof(d->file), "%s", rel);
                    d->line = line;
                }
                pending = SC_OTHER;
                pending_set = true;     // the type's own body
            }
        }
        i = e - 1;
    }
    free(s);
}

void scan_dir(const char* root, const char* rel, Vec<TypeDef>* defs) {
    char pattern[512];
    snprintf(pattern, sizeof(pattern), "%s/%s/*", root, rel);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.cFileName[0] == '.') continue;
        char sub[256];
        snprintf(sub, sizeof(sub), "%s/%s", rel, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            // fixtures / data are separate programs and inputs, never linked with the core; tools/typelibs are C headers
            // read by the type-library generator (per-ABI variants of the same structs by design)
            if (!strcmp(sub, "tests/fixtures") || !strcmp(sub, "tests/data") || !strcmp(sub, "tests/golden") ||
                !strcmp(sub, "tools/typelibs")) continue;
            scan_dir(root, sub, defs);
            continue;
        }
        const char* ext = strrchr(fd.cFileName, '.');
        if (!ext || (strcmp(ext, ".cpp") && strcmp(ext, ".h") && strcmp(ext, ".c"))) continue;
        char full[512];
        snprintf(full, sizeof(full), "%s/%s", root, sub);
        scan_file(full, sub, defs);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}

}  // namespace

TEST(test_odr_unique_types, "odr: unique type names") {
    Vec<TypeDef> defs = {};
    static const char* const dirs[] = { "src", "tools", "tests" };
    for (const char* d : dirs) scan_dir(PG_SOURCE_DIR, d, &defs);
    CHECKF(defs.count > 100, "scanned only %u type definitions under %s", defs.count, PG_SOURCE_DIR);
    // sort by name (insertion into a sorted index; a few thousand entries)
    u32* idx = (u32*)malloc(sizeof(u32) * (defs.count + 1));
    for (u32 i = 0; i < defs.count; ++i) {
        u32 j = i;
        while (j && strcmp(defs.data[idx[j - 1]].name, defs.data[i].name) > 0) { idx[j] = idx[j - 1]; --j; }
        idx[j] = i;
    }
    for (u32 i = 0; i + 1 < defs.count; ++i) {
        const TypeDef& a = defs.data[idx[i]];
        const TypeDef& b = defs.data[idx[i + 1]];
        if (strcmp(a.name, b.name) || !strcmp(a.file, b.file)) continue;
        CHECKF(false, "type %s defined in %s:%u and %s:%u", a.name, a.file, a.line, b.file, b.line);
    }
    free(idx);
    vec_free(&defs);
}
