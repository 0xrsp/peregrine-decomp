// Argument / stub lists of the emulator commands (emu_args.h).
#include "api/emu_args.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

bool emu_parse_num(const char* s, u64* out) {
    if (!s) return false;
    bool neg = false;
    if (*s == '-') {
        neg = true;
        ++s;
    }
    const bool hex = s[0] == '0' && (s[1] == 'x' || s[1] == 'X');
    if (!*s || (hex && !s[2])) return false;
    char* end = nullptr;
    const u64 v = _strtoui64(hex ? s + 2 : s, &end, hex ? 16 : 10);
    if (!end || *end) return false;
    *out = neg ? (u64)(0 - v) : v;
    return true;
}

bool emu_split_list(const char* text, bool (*fn)(void* user, char* item), void* user) {
    const u32 n = (u32)strlen(text);
    char* buf = (char*)malloc(n + 1);
    if (!buf) return false;
    bool ok = true;
    u32 k = 0;
    for (u32 i = 0; ok; ++i) {
        const char c = text[i];
        if (c == '\\' && (text[i + 1] == ',' || text[i + 1] == '\\')) {
            buf[k++] = text[++i];
            continue;
        }
        if (c == ',' || !c) {
            buf[k] = 0;
            char* item = buf;
            while (*item == ' ') ++item;
            if (*item || c) ok = fn(user, item);
            k = 0;
            if (!c) break;
            continue;
        }
        buf[k++] = c;
    }
    free(buf);
    return ok;
}

namespace {

struct ArgParse {
    TgTarget* t;
    CmdCtx* ctx;
    EmuCallArgs* call;
    EmuArgSpec* specs;
    CmdOut* o;
};

bool alloc_arg(ArgParse* p, EmuArgSpec* a, const void* data, u64 size, u64 alloc_size) {
    char label[24];
    snprintf(label, sizeof(label), "arg %u", p->call->argc);
    a->value = tg_emu_alloc(p->t, alloc_size ? alloc_size : 1, label);
    if (!a->value) return out_error(p->o, "no guest memory for %s (%llu bytes)", label, (unsigned long long)alloc_size);
    if (size) tg_write(p->t, a->value, data, size);
    a->size = alloc_size;
    return true;
}

bool parse_arg(void* user, char* item) {
    ArgParse* p = (ArgParse*)user;
    if (p->call->argc >= EMU_ARGS_MAX) return out_error(p->o, "at most %u arguments", EMU_ARGS_MAX);
    EmuArgSpec* a = &p->specs[p->call->argc];
    memset(a, 0, sizeof(*a));
    if (!_strnicmp(item, "buf:", 4)) {
        u64 n;
        if (!emu_parse_num(item + 4, &n) || !n || n > EMU_ARG_BUF_MAX) return out_error(p->o, "bad buffer size in '%s' (1 .. 16 MiB)", item);
        a->kind = EMU_ARG_BUF;
        snprintf(a->label, sizeof(a->label), "buf %llu", (unsigned long long)n);
        if (!alloc_arg(p, a, nullptr, 0, n)) return false;
    } else if (!_strnicmp(item, "str:", 4)) {
        const u64 n = strlen(item + 4) + 1;
        a->kind = EMU_ARG_STR;
        snprintf(a->label, sizeof(a->label), "str %llu", (unsigned long long)(n - 1));
        if (!alloc_arg(p, a, item + 4, n, n)) return false;
    } else if (!_strnicmp(item, "wstr:", 5)) {
        const int n = MultiByteToWideChar(CP_UTF8, 0, item + 5, -1, nullptr, 0);
        if (n <= 0) return out_error(p->o, "bad UTF-8 in '%s'", item);
        wchar_t* w = (wchar_t*)calloc((size_t)n, sizeof(wchar_t));
        if (!w) return out_error(p->o, "out of memory");
        MultiByteToWideChar(CP_UTF8, 0, item + 5, -1, w, n);
        a->kind = EMU_ARG_WSTR;
        snprintf(a->label, sizeof(a->label), "wstr %d", n - 1);
        const bool ok = alloc_arg(p, a, w, (u64)n * 2, (u64)n * 2);
        free(w);
        if (!ok) return false;
    } else if (!_strnicmp(item, "hex:", 4)) {
        const char* h = item + 4;
        const u64 len = strlen(h);
        if (!len || (len & 1) || len / 2 > EMU_ARG_BUF_MAX) return out_error(p->o, "bad hex bytes in '%s'", item);
        u8* bytes = (u8*)malloc(len / 2);
        if (!bytes) return out_error(p->o, "out of memory");
        bool ok = true;
        for (u64 i = 0; i < len / 2 && ok; ++i) {
            char two[3] = { h[2 * i], h[2 * i + 1], 0 };
            char* end;
            bytes[i] = (u8)strtoul(two, &end, 16);
            ok = *end == 0;
        }
        a->kind = EMU_ARG_HEX;
        snprintf(a->label, sizeof(a->label), "hex %llu", (unsigned long long)(len / 2));
        ok = ok ? alloc_arg(p, a, bytes, len / 2, len / 2) : out_error(p->o, "bad hex bytes in '%s'", item);
        free(bytes);
        if (!ok) return false;
    } else if (emu_parse_num(item, &a->value)) {
        a->kind = EMU_ARG_VALUE;
    } else {
        const Rva rva = db_resolve(p->ctx->db, p->ctx->an, item);
        if (rva == RVA_NONE) return out_error(p->o, "argument '%s' is neither a number, a buffer nor a known name", item);
        a->kind = EMU_ARG_VALUE;
        a->value = tg_emu(p->t)->f.base + rva;
    }
    p->call->args[p->call->argc++] = a->value;
    return true;
}

bool parse_stub(void* user, char* item) {
    ArgParse* p = (ArgParse*)user;
    char* eq = strrchr(item, '=');
    u64 v = 0;
    if (eq) {
        *eq = 0;
        if (!emu_parse_num(eq + 1, &v)) return out_error(p->o, "stub '%s': '%s' is not a number", item, eq + 1);
    }
    if (!*item) return out_error(p->o, "empty stub name");
    if (tg_emu_stub(p->t, item, v)) return true;
    const Rva rva = db_resolve(p->ctx->db, p->ctx->an, item);
    if (rva != RVA_NONE && tg_emu_stub_addr(p->t, tg_emu(p->t)->f.base + rva, v)) return true;
    return out_error(p->o, "stub '%s': no such import, function or address", item);
}

}  // namespace

bool emu_parse_call_args(TgTarget* t, CmdCtx* ctx, const char* text, EmuCallArgs* call, EmuArgSpec* specs, CmdOut* o) {
    if (!tg_emu(t)) return out_error(o, "arguments need a function-mode target");
    ArgParse p = { t, ctx, call, specs, o };
    if (!emu_split_list(text, parse_arg, &p)) return o->error ? false : out_error(o, "out of memory");
    return true;
}

bool emu_parse_stubs(TgTarget* t, CmdCtx* ctx, const char* text, CmdOut* o) {
    if (!tg_emu(t)) return out_error(o, "stubs need a function-mode target");
    ArgParse p = { t, ctx, nullptr, nullptr, o };
    if (!emu_split_list(text, parse_stub, &p)) return o->error ? false : out_error(o, "out of memory");
    return true;
}
