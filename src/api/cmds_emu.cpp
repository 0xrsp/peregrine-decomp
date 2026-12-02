// Emulator commands (function mode, DESIGN.md §6.18; docs/notes/emu-target.md): emu_call runs one function of the
// open program on the emulator and reports the return value, memory written, strings, imports called and resolved
// indirect targets; emu_trace prints its instruction / block trace; emu_regions the guest memory map. Each command
// maps the image afresh and runs the call (runs are deterministic), so CLI and MCP need no session state.
#include "api/api.h"
#include "arch/x86.h"
#include "target/tg_emu.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

namespace {

constexpr u32 DEFAULT_MAX_INSNS = 10000000;
constexpr u32 MAX_BUF = 16 * MiB;
constexpr u32 MAX_TIME_MS = 120000;
constexpr u64 MAX_SCAN = 16 * MiB;     // bytes of written ranges scanned for strings

#define EMU_RUN_ARGS                                                                                                   \
    { "args", ARG_STRING, 0,                                                                                           \
      "Comma-separated arguments: numbers (0x hex, negative decimal), names / addresses, buf:N (zeroed N-byte buffer), " \
      "str:text, wstr:text (UTF-16), hex:00112233 (bytes); '\\,' for a comma inside text" },                          \
    { "abi", ARG_STRING, 0, "Calling convention: win64 (default for PE) or sysv" },                                    \
    { "stub", ARG_STRING, 0,                                                                                           \
      "Comma-separated answers for imports / functions: name=value, dll!name=value, #ordinal=value, or a function name " \
      "/ address =value (that function is not run)" },                                                                 \
    { "unhooked", ARG_STRING, 0, "Imports without a stub: 'stop' (default: the run stops there) or the value they return" }, \
    { "max_insns", ARG_U32, 0, "Instruction limit (default 10 000 000)" },                                             \
    { "time_ms", ARG_U32, 0, "Wall-clock limit in milliseconds (default 10 000)" },                                    \
    { "base", ARG_STRING, 0, "Map the image at this base instead of its preferred one" }

enum ArgKind : u8 { AK_VALUE, AK_BUF, AK_STR, AK_WSTR, AK_HEX };

struct CallArg {
    u8 kind;
    u64 value;              // the register / stack value (buffer address for buffers)
    u64 size;               // buffer bytes
    char label[24];
};

struct EmuRun {
    CmdCtx* ctx;
    TgTarget t;
    bool open;
    u64 fn;
    EmuCallArgs call;
    CallArg args[16];
    TgEvent ev;
    EmuCallResult res;
};

// ---- argument parsing ----

bool parse_num(const char* s, u64* out) {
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

// Splits `text` at commas (backslash escapes a comma or backslash) and calls fn per item. False when fn fails.
bool split_list(const char* text, bool (*fn)(void* user, char* item), void* user) {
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

struct ArgParse {
    EmuRun* r;
    CmdOut* o;
};

bool alloc_arg(EmuRun* r, CmdOut* o, CallArg* a, const void* data, u64 size, u64 alloc_size) {
    char label[24];
    snprintf(label, sizeof(label), "arg %u", r->call.argc);
    a->value = tg_emu_alloc(&r->t, alloc_size ? alloc_size : 1, label);
    if (!a->value) return out_error(o, "no guest memory for %s (%llu bytes)", label, (unsigned long long)alloc_size);
    if (size) tg_write(&r->t, a->value, data, size);
    a->size = alloc_size;
    return true;
}

bool parse_arg(void* user, char* item) {
    ArgParse* p = (ArgParse*)user;
    EmuRun* r = p->r;
    if (r->call.argc >= 16) return out_error(p->o, "at most 16 arguments");
    CallArg* a = &r->args[r->call.argc];
    memset(a, 0, sizeof(*a));
    if (!_strnicmp(item, "buf:", 4)) {
        u64 n;
        if (!parse_num(item + 4, &n) || !n || n > MAX_BUF) return out_error(p->o, "bad buffer size in '%s' (1 .. 16 MiB)", item);
        a->kind = AK_BUF;
        snprintf(a->label, sizeof(a->label), "buf %llu", (unsigned long long)n);
        if (!alloc_arg(r, p->o, a, nullptr, 0, n)) return false;
    } else if (!_strnicmp(item, "str:", 4)) {
        const u64 n = strlen(item + 4) + 1;
        a->kind = AK_STR;
        snprintf(a->label, sizeof(a->label), "str %llu", (unsigned long long)(n - 1));
        if (!alloc_arg(r, p->o, a, item + 4, n, n)) return false;
    } else if (!_strnicmp(item, "wstr:", 5)) {
        const int n = MultiByteToWideChar(CP_UTF8, 0, item + 5, -1, nullptr, 0);
        if (n <= 0) return out_error(p->o, "bad UTF-8 in '%s'", item);
        wchar_t* w = (wchar_t*)calloc((size_t)n, sizeof(wchar_t));
        if (!w) return out_error(p->o, "out of memory");
        MultiByteToWideChar(CP_UTF8, 0, item + 5, -1, w, n);
        a->kind = AK_WSTR;
        snprintf(a->label, sizeof(a->label), "wstr %d", n - 1);
        const bool ok = alloc_arg(r, p->o, a, w, (u64)n * 2, (u64)n * 2);
        free(w);
        if (!ok) return false;
    } else if (!_strnicmp(item, "hex:", 4)) {
        const char* h = item + 4;
        const u64 len = strlen(h);
        if (!len || (len & 1) || len / 2 > MAX_BUF) return out_error(p->o, "bad hex bytes in '%s'", item);
        u8* bytes = (u8*)malloc(len / 2);
        if (!bytes) return out_error(p->o, "out of memory");
        bool ok = true;
        for (u64 i = 0; i < len / 2 && ok; ++i) {
            char two[3] = { h[2 * i], h[2 * i + 1], 0 };
            char* end;
            bytes[i] = (u8)strtoul(two, &end, 16);
            ok = *end == 0;
        }
        a->kind = AK_HEX;
        snprintf(a->label, sizeof(a->label), "hex %llu", (unsigned long long)(len / 2));
        ok = ok ? alloc_arg(r, p->o, a, bytes, len / 2, len / 2) : out_error(p->o, "bad hex bytes in '%s'", item);
        free(bytes);
        if (!ok) return false;
    } else if (parse_num(item, &a->value)) {
        a->kind = AK_VALUE;
    } else {
        const Rva rva = db_resolve(r->ctx->db, r->ctx->an, item);
        if (rva == RVA_NONE) return out_error(p->o, "argument '%s' is neither a number, a buffer nor a known name", item);
        a->kind = AK_VALUE;
        a->value = tg_emu(&r->t)->f.base + rva;
    }
    r->call.args[r->call.argc++] = a->value;
    return true;
}

bool parse_stub(void* user, char* item) {
    ArgParse* p = (ArgParse*)user;
    EmuRun* r = p->r;
    char* eq = strrchr(item, '=');
    u64 v = 0;
    if (eq) {
        *eq = 0;
        if (!parse_num(eq + 1, &v)) return out_error(p->o, "stub '%s': '%s' is not a number", item, eq + 1);
    }
    if (!*item) return out_error(p->o, "empty stub name");
    if (tg_emu_stub(&r->t, item, v)) return true;
    const Rva rva = db_resolve(r->ctx->db, r->ctx->an, item);
    if (rva != RVA_NONE && tg_emu_stub_addr(&r->t, tg_emu(&r->t)->f.base + rva, v)) return true;
    return out_error(p->o, "stub '%s': no such import, function or address", item);
}

void run_free(EmuRun* r) {
    if (r->open) tg_close(&r->t);
    r->open = false;
}

// Opens the function-mode target, parses the arguments / stubs, prepares the call. Recording flags apply to the run.
bool run_setup(EmuRun* r, CmdCtx* ctx, const CmdArgs* args, CmdOut* o, bool need_fn) {
    memset(r, 0, sizeof(*r));
    r->ctx = ctx;
    const Image* img = &ctx->prog->img;
    if (img->arch != ARCH_X64) return out_error(o, "the emulator runs x64 code only (this image is %s)", arch_name(img->arch));
    TgEmuOpts eo = {};
    eo.path = ctx->prog->path;
    eo.prog = ctx->ws ? ctx->ws_prog : TG_NONE;
    if (const char* b = arg_str(args, "base")) {
        if (!parse_num(b, &eo.base) || (eo.base & 0xFFF)) return out_error(o, "--base expects a page-aligned address");
    }
    const char* unhooked = arg_str(args, "unhooked");
    if (unhooked && _stricmp(unhooked, "stop")) {
        if (!parse_num(unhooked, &eo.unhooked_ret)) return out_error(o, "--unhooked expects 'stop' or a number");
        eo.unhooked_returns = true;
    }
    eo.max_insns = arg_u32(args, "max_insns", DEFAULT_MAX_INSNS);
    eo.time_ms = arg_u32(args, "time_ms", 10000);
    if (eo.time_ms > MAX_TIME_MS) eo.time_ms = MAX_TIME_MS;     // agents drive this: never block for long
    char err[256];
    if (!tg_emu_open_func(&r->t, img, &eo, err, sizeof(err))) return out_error(o, "emulator: %s", err);
    r->open = true;
    if (!need_fn && !arg_has(args, "function")) return true;

    Rva rva;
    if (!arg_addr(ctx, args, "function", &rva, o)) return false;
    r->fn = tg_emu(&r->t)->f.base + rva;
    const char* abi = arg_str(args, "abi");
    r->call.abi = img->abi == ABI_SYSV64 ? ABI_SYSV64 : ABI_WIN64;
    if (abi) {
        if (!_stricmp(abi, "win64") || !_stricmp(abi, "ms")) r->call.abi = ABI_WIN64;
        else if (!_stricmp(abi, "sysv") || !_stricmp(abi, "sysv64")) r->call.abi = ABI_SYSV64;
        else return out_error(o, "--abi expects win64 or sysv");
    }
    ArgParse p = { r, o };
    if (const char* a = arg_str(args, "args"))
        if (!split_list(a, parse_arg, &p)) return o->error ? false : out_error(o, "out of memory");
    if (const char* s = arg_str(args, "stub"))
        if (!split_list(s, parse_stub, &p)) return o->error ? false : out_error(o, "out of memory");
    r->call.max_insns = eo.max_insns;
    r->call.time_ms = eo.time_ms;
    r->call.log_writes = true;
    return true;
}

void run_call(EmuRun* r) {
    tg_emu_call(&r->t, r->fn, &r->call, &r->ev, &r->res);
}

// ---- naming ----

struct Namer {
    CmdCtx* ctx;
    TgTarget* t;
    char buf[300];
};

// "decrypt_str+0x1A", "kernel32!GetTickCount", "stack", or "" (unknown).
const char* where(Namer* n, u64 va) {
    TgEmu* b = tg_emu(n->t);
    n->buf[0] = 0;
    if (va >= b->f.stub_base && va < b->f.stub_base + (u64)b->f.image_imports * 16) {
        tg_emu_import_name(n->t, (u32)((va - b->f.stub_base) / 16), n->buf, sizeof(n->buf));
        return n->buf;
    }
    if (va >= b->f.base && va - b->f.base < n->ctx->prog->img.mem_size) {
        const Rva rva = (Rva)(va - b->f.base);
        const u32 fn = an_func_containing(n->ctx->an, rva);
        char name[256];
        if (fn != NONE) {
            const Rva start = n->ctx->an->funcs[fn].start;
            const char* s = db_func_name(n->ctx->db, n->ctx->an, fn, name, sizeof(name));
            if (rva == start) snprintf(n->buf, sizeof(n->buf), "%s", s);
            else if (rva > start) snprintf(n->buf, sizeof(n->buf), "%s+0x%X", s, rva - start);
            else snprintf(n->buf, sizeof(n->buf), "%s-0x%X", s, start - rva);
        } else if (const char* s = db_name_at(n->ctx->db, n->ctx->an, rva, name, sizeof(name))) {
            snprintf(n->buf, sizeof(n->buf), "%s", s);
        } else {
            snprintf(n->buf, sizeof(n->buf), "image+0x%X", rva);
        }
        return n->buf;
    }
    TgRegion rg;
    if (tg_query(n->t, va, &rg) && rg.label[0]) snprintf(n->buf, sizeof(n->buf), "%s", rg.label);
    return n->buf;
}

// Symbolizer for x86_format: names only at exact starts (functions / labels / imports).
const char* symbolize(void* user, u64 va) {
    Namer* n = (Namer*)user;
    const char* w = where(n, va);
    if (!w[0] || strchr(w, '+') || strchr(w, '-')) return nullptr;
    return w;
}

void out_text_escaped(CmdOut* o, const char* s) {
    for (; *s; ++s) {
        if (*s == '\n') out_text(o, "\\n");
        else if (*s == '\r') out_text(o, "\\r");
        else if (*s == '\t') out_text(o, "\\t");
        else if (*s == '"' || *s == '\\') out_text(o, "\\%c", *s);
        else out_text(o, "%c", *s);
    }
}

// ---- emu_call ----

void print_header(EmuRun* r, CmdOut* o, Namer* nm) {
    out_text(o, "call ");
    out_str(o, "name", where(nm, r->fn));
    out_text(o, " at ");
    out_hex(o, "function", r->fn);
    out_text(o, ", %s\n", r->call.abi == ABI_SYSV64 ? "sysv" : "win64");
    out_json_str(o, "abi", r->call.abi == ABI_SYSV64 ? "sysv" : "win64");
    out_list_begin(o, "args");
    for (u32 i = 0; i < r->call.argc; ++i) {
        const CallArg& a = r->args[i];
        out_obj_begin(o, nullptr);
        out_text(o, "  arg %u = ", i);
        out_hex(o, "value", a.value);
        if (a.kind != AK_VALUE) {
            out_text(o, "  (");
            out_str(o, "buffer", a.label);
            out_text(o, ")");
        }
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
}

void print_result(EmuRun* r, CmdOut* o) {
    char ev[300];
    tg_event_text(&r->ev, ev, sizeof(ev));
    const bool ret = r->ev.kind == TG_EV_RETURNED;
    out_text(o, "result: ");
    out_json_str(o, "event", tg_event_name(r->ev.kind));
    out_bool(o, "returned", ret);
    out_str(o, "detail", ret ? "returned" : ev);
    out_text(o, ", ");
    out_u64(o, "insns", r->res.insns);
    out_text(o, " instructions\n");
    out_text(o, "  rax = ");
    out_hex(o, "rax", r->res.ret);
    out_text(o, " (%lld)  rdx = ", (long long)r->res.ret);
    out_hex(o, "rdx", r->res.ret2);
    out_text(o, "\n");
    if (!ret) {
        out_text(o, "  stopped at ");
        out_hex(o, "pc", r->ev.pc);
        out_text(o, "\n");
        if (r->ev.why == TG_WHY_IMPORT) out_text(o, "  (answer it with --stub NAME=VALUE, or --unhooked VALUE for every import)\n");
    }
}

struct StrOut {
    CmdOut* o;
    u32 count;
    u64 seen[64];           // string addresses already printed (write ranges overlap argument buffers)
    u32 seen_count;
};

void on_string(void* user, u64 va, u8 enc, const char* text, u32 chars) {
    StrOut* s = (StrOut*)user;
    for (u32 i = 0; i < s->seen_count; ++i)
        if (s->seen[i] == va) return;
    if (s->seen_count < 64) s->seen[s->seen_count++] = va;
    if (s->count >= 200) return;
    ++s->count;
    CmdOut* o = s->o;
    out_obj_begin(o, nullptr);
    out_text(o, "  ");
    out_hex(o, "address", va);
    out_text(o, "  ");
    out_str(o, "encoding", enc == TG_STR_UTF16 ? "utf16" : "ascii", -5);
    out_text(o, "  \"");
    if (o->json) out_str(o, "text", text);
    else out_text_escaped(o, text);
    out_text(o, chars > 255 ? "\"... (%u chars)\n" : "\"\n", chars);
    out_json_u64(o, "chars", chars);
    out_obj_end(o);
}

void print_writes(EmuRun* r, CmdOut* o, Namer* nm) {
    out_text(o, "writes outside the stack: %u range%s", r->res.write_count, r->res.write_count == 1 ? "" : "s");
    if (r->res.writes_dropped) out_text(o, " (+%llu scattered writes not logged)", (unsigned long long)r->res.writes_dropped);
    out_text(o, r->res.write_count > 200 ? " (first 200)\n" : "\n");
    out_json_u64(o, "writes_dropped", r->res.writes_dropped);
    out_list_begin(o, "writes");
    for (u32 i = 0; i < r->res.write_count && i < 200; ++i) {
        const EmuWriteRange& w = r->res.writes[i];
        out_obj_begin(o, nullptr);
        out_text(o, "  ");
        out_hex(o, "address", w.va);
        out_text(o, "  ");
        out_u64(o, "size", w.size, 8);
        out_text(o, " bytes  ");
        out_str(o, "where", where(nm, w.va));
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    out_text(o, "strings written:\n");
    out_list_begin(o, "strings");
    StrOut so = {};
    so.o = o;
    u64 scanned = 0;
    for (u32 i = 0; i < r->res.write_count && scanned < MAX_SCAN; ++i) {
        const EmuWriteRange& w = r->res.writes[i];
        tg_strings_in(&r->t, w.va, w.size, 4, on_string, &so);
        scanned += w.size;
    }
    out_list_end(o);
    if (!so.count) out_text(o, "  (none)\n");
}

void print_imports(EmuRun* r, CmdOut* o, Namer* nm) {
    const TgEmuRec* rec = tg_emu_rec(&r->t);
    out_text(o, "imports called: %u\n", rec->calls.count);
    out_list_begin(o, "imports");
    for (u32 i = 0; i < rec->calls.count && i < 200; ++i) {
        const TgImportCall& c = rec->calls.data[i];
        char name[200];
        tg_emu_import_name(&r->t, c.import, name, sizeof(name));
        out_obj_begin(o, nullptr);
        out_text(o, "  ");
        out_str(o, "name", name);
        out_text(o, "(");
        out_list_begin(o, "args");
        for (u32 k = 0; k < 4; ++k) {
            if (k) out_text(o, ", ");
            out_obj_begin(o, nullptr);
            out_text(o, "0x%llX", (unsigned long long)c.args[k]);
            out_json_u64(o, "value", c.args[k]);
            char s[120];
            u8 enc;
            if (c.args[k] > 0xFFFF && tg_string_at(&r->t, c.args[k], 1, s, sizeof(s), &enc)) {
                out_text(o, " %s\"", enc == TG_STR_UTF16 ? "L" : "");
                if (o->json) out_str(o, "string", s);
                else out_text_escaped(o, s);
                out_text(o, "\"");
            }
            out_obj_end(o);
        }
        out_list_end(o);
        out_text(o, ")  from ");
        out_hex(o, "from", c.from);
        out_text(o, " ");
        out_str(o, "caller", where(nm, c.from));
        out_bool(o, "answered", c.answered);
        if (c.answered) {
            out_text(o, "  -> ");
            out_hex(o, "ret", c.ret);
        } else {
            out_text(o, "  -> not answered (the run stopped)");
        }
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
}

void print_indirect(EmuRun* r, CmdOut* o, Namer* nm) {
    const TgEmuRec* rec = tg_emu_rec(&r->t);
    out_text(o, "indirect targets resolved: %u\n", rec->indirect.count);
    out_list_begin(o, "indirect");
    for (u32 i = 0; i < rec->indirect.count && i < 500; ++i) {
        const TgIndirect& x = rec->indirect.data[i];
        out_obj_begin(o, nullptr);
        out_text(o, "  ");
        out_hex(o, "site", x.site);
        out_text(o, " ");
        out_str(o, "kind", x.kind == TG_IND_CALL ? "call" : "jump", -4);
        out_text(o, " -> ");
        out_hex(o, "target", x.target);
        out_text(o, "  x");
        out_u64(o, "hits", x.hits);
        out_text(o, "  ");
        out_str(o, "site_name", where(nm, x.site));
        out_text(o, " -> ");
        out_str(o, "target_name", where(nm, x.target));
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    // The same inside the program, at its static addresses: what analysis takes as hints (jump targets: code,
    // call targets: function starts; tg_resolved_options).
    Vec<TgResolved> res = {};
    tg_resolved_targets(&r->t, rec->indirect.data, rec->indirect.count, 0, &res);
    if (res.count) {
        const u64 sb = r->t.modules.data[0].static_base;
        out_text(o, "for analysis (static addresses):\n");
        out_list_begin(o, "resolved");
        for (u32 i = 0; i < res.count; ++i) {
            out_obj_begin(o, nullptr);
            out_text(o, "  ");
            out_hex(o, "site", sb + res.data[i].site);
            out_text(o, " -> ");
            out_hex(o, "target", sb + res.data[i].target);
            out_text(o, "  ");
            out_str(o, "use", res.data[i].kind == TG_IND_CALL ? "function start" : "code");
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
    }
    vec_free(&res);
}

void print_buffers(EmuRun* r, CmdOut* o) {
    bool any = false;
    for (u32 i = 0; i < r->call.argc; ++i) any |= r->args[i].kind != AK_VALUE;
    if (!any) return;
    out_text(o, "argument buffers after the call:\n");
    out_list_begin(o, "buffers");
    for (u32 i = 0; i < r->call.argc; ++i) {
        const CallArg& a = r->args[i];
        if (a.kind == AK_VALUE) continue;
        u8 data[256];
        const u32 n = (u32)tg_read(&r->t, a.value, data, a.size < sizeof(data) ? a.size : sizeof(data));
        out_obj_begin(o, nullptr);
        out_json_u64(o, "arg", i);
        out_text(o, "  arg %u (%s) at ", i, a.label);
        out_hex(o, "address", a.value);
        out_text(o, ":\n");
        out_json_u64(o, "size", a.size);
        char hex[3 * 256 + 1];
        for (u32 k = 0; k < n; ++k) snprintf(hex + 3 * k, 4, "%02X ", data[k]);
        hex[n ? 3 * n - 1 : 0] = 0;
        out_json_str(o, "bytes", hex);
        for (u32 row = 0; row < n; row += 16) {
            out_text(o, "    %016llX  ", (unsigned long long)(a.value + row));
            for (u32 k = row; k < row + 16; ++k) out_text(o, k < n ? "%02X " : "   ", k < n ? data[k] : 0);
            out_text(o, " |");
            for (u32 k = row; k < row + 16 && k < n; ++k) out_text(o, "%c", data[k] >= 0x20 && data[k] < 0x7F ? data[k] : '.');
            out_text(o, "|\n");
        }
        if (a.size > n) out_text(o, "    ... %llu more bytes\n", (unsigned long long)(a.size - n));
        out_obj_end(o);
    }
    out_list_end(o);
}

void print_trace(EmuRun* r, CmdOut* o, Namer* nm, u32 limit) {
    const TgEmuRec* rec = tg_emu_rec(&r->t);
    const u32 n = rec->trace.count < limit ? rec->trace.count : limit;
    out_text(o, "%8s  %-16s  %-28s  %s\n", "insn", "address", "location", "instruction");
    out_list_begin(o, "trace");
    for (u32 i = 0; i < n; ++i) {
        const TgTraceInsn& ti = rec->trace.data[i];
        char text[256];
        if (!ti.len || !x86_format(ARCH_X64, ti.bytes, ti.len, ti.va, text, sizeof(text), symbolize, nm)) snprintf(text, sizeof(text), "(bad)");
        out_obj_begin(o, nullptr);
        out_u64(o, "insn", ti.icount - tg_emu(&r->t)->f.call_start, 8);
        out_text(o, "  ");
        out_hex(o, "address", ti.va);
        out_text(o, "  ");
        out_str(o, "location", where(nm, ti.va), -28);
        out_text(o, "  ");
        out_str(o, "text", text);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    const u64 more = rec->trace.count - n + rec->trace_dropped;
    out_json_u64(o, "trace_omitted", more);
    if (more) out_text(o, "  ... %llu more instructions (--limit)\n", (unsigned long long)more);
}

u32 trace_limit(const CmdArgs* args, u32 def) {
    u32 v = arg_u32(args, "limit", def);
    return v == 0 ? def : v > 100000 ? 100000 : v;
}

bool cmd_emu_call(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    EmuRun r;
    const bool trace = arg_bool(args, "trace");
    const u32 limit = trace_limit(args, 200);
    bool ok = run_setup(&r, ctx, args, o, true);
    if (ok) {
        tg_emu_record(&r.t, TG_REC_INDIRECT | (trace ? TG_REC_TRACE : 0), limit);
        run_call(&r);
        Namer nm = { ctx, &r.t, {} };
        print_header(&r, o, &nm);
        print_result(&r, o);
        print_writes(&r, o, &nm);
        print_imports(&r, o, &nm);
        print_indirect(&r, o, &nm);
        print_buffers(&r, o);
        if (trace) print_trace(&r, o, &nm, limit);
    }
    run_free(&r);
    return ok;
}

const ArgDesc s_call_args[] = {
    { "function", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function to run: address or name" },
    EMU_RUN_ARGS,
    { "trace", ARG_BOOL, 0, "Also print the instruction trace (first --limit instructions)" },
    { "limit", ARG_U32, 0, "Trace entries to print with --trace (default 200)" },
};
const CmdDesc s_emu_call = { "emu_call", "emu-call",
                             "Run one function on the emulator (no OS: imports answered by stubs) and report the return "
                             "value, memory written, strings written, imports called and resolved indirect call / jump "
                             "targets. String decryption, computed jump targets, checking decompiler output.",
                             CG_CODE, CMD_ARGS(s_call_args), CMD_SLOW, cmd_emu_call };

// ---- emu_trace ----

bool cmd_emu_trace(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    EmuRun r;
    const bool blocks = arg_bool(args, "blocks");
    const u32 limit = trace_limit(args, 500);
    bool ok = run_setup(&r, ctx, args, o, true);
    if (ok) {
        tg_emu_record(&r.t, TG_REC_INDIRECT | (blocks ? TG_REC_BLOCKS : TG_REC_TRACE), limit);
        run_call(&r);
        Namer nm = { ctx, &r.t, {} };
        print_header(&r, o, &nm);
        print_result(&r, o);
        if (!blocks) {
            print_trace(&r, o, &nm, limit);
        } else {
            const TgEmuRec* rec = tg_emu_rec(&r.t);
            out_text(o, "blocks: %u distinct, entered %u times (in order, first %u):\n", rec->blocks.count,
                     (u32)(rec->block_seq.count + rec->block_seq_dropped), limit);
            out_json_u64(o, "distinct_blocks", rec->blocks.count);
            out_list_begin(o, "sequence");
            for (u32 i = 0; i < rec->block_seq.count && i < limit; ++i) {
                const TgBlockHit& h = rec->blocks.data[rec->block_seq.data[i]];
                out_obj_begin(o, nullptr);
                out_text(o, "  ");
                out_hex(o, "address", h.va);
                out_text(o, "  ");
                out_str(o, "location", where(&nm, h.va));
                out_text(o, "\n");
                out_obj_end(o);
            }
            out_list_end(o);
            if (rec->block_seq_dropped) out_text(o, "  ... %llu more entries\n", (unsigned long long)rec->block_seq_dropped);
            out_text(o, "coverage (by address):\n%-16s  %8s  %8s  %s\n", "address", "hits", "insns", "location");
            // sorted by address: blocks are few; insertion order + selection keeps it simple
            u32* order = (u32*)malloc(sizeof(u32) * (rec->blocks.count + 1));
            out_list_begin(o, "blocks");
            if (order) {
                for (u32 i = 0; i < rec->blocks.count; ++i) order[i] = i;
                qsort_s(order, rec->blocks.count, sizeof(u32),
                        [](void* c, const void* a, const void* b) -> int {
                            const TgBlockHit* bl = (const TgBlockHit*)c;
                            const u64 x = bl[*(const u32*)a].va, y = bl[*(const u32*)b].va;
                            return x < y ? -1 : x > y;
                        },
                        rec->blocks.data);
                for (u32 i = 0; i < rec->blocks.count && i < limit; ++i) {
                    const TgBlockHit& h = rec->blocks.data[order[i]];
                    out_obj_begin(o, nullptr);
                    out_hex(o, "address", h.va);
                    out_text(o, "  ");
                    out_u64(o, "hits", h.hits, 8);
                    out_text(o, "  ");
                    out_u64(o, "insns", h.insns, 8);
                    out_text(o, "  ");
                    out_str(o, "location", where(&nm, h.va));
                    out_text(o, "\n");
                    out_obj_end(o);
                }
                free(order);
            }
            out_list_end(o);
        }
        print_indirect(&r, o, &nm);
    }
    run_free(&r);
    return ok;
}

const ArgDesc s_trace_args[] = {
    { "function", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function to run: address or name" },
    EMU_RUN_ARGS,
    { "blocks", ARG_BOOL, 0, "Block trace (entries in order + hit counts by address) instead of every instruction" },
    { "limit", ARG_U32, 0, "Entries to record / print (default 500, at most 100 000)" },
};
const CmdDesc s_emu_trace = { "emu_trace", "emu-trace",
                              "Instruction or block trace of a function run on the emulator (bounded), with the "
                              "indirect targets it resolved",
                              CG_CODE, CMD_ARGS(s_trace_args), CMD_SLOW, cmd_emu_trace };

// ---- emu_regions ----

struct RegionOut {
    CmdOut* o;
    bool free;
    u32 shown;
};

bool on_region(void* user, const TgRegion* rg) {
    RegionOut* ro = (RegionOut*)user;
    if (rg->state == TG_MEM_FREE && !ro->free) return true;
    CmdOut* o = ro->o;
    char prot[5];
    tg_prot_text(rg->prot, prot);
    out_obj_begin(o, nullptr);
    out_hex(o, "base", rg->base);
    out_text(o, "  ");
    out_text(o, "%12llX", (unsigned long long)rg->size);
    out_json_u64(o, "size", rg->size);
    out_text(o, "  ");
    out_str(o, "state", tg_mem_state_name(rg->state), -7);
    out_text(o, "  ");
    out_str(o, "prot", rg->state == TG_MEM_COMMITTED ? prot : "", -4);
    out_text(o, "  ");
    out_str(o, "type", rg->state == TG_MEM_FREE ? "" : tg_mem_type_name(rg->type), -7);
    out_text(o, "  ");
    out_str(o, "label", rg->label);
    out_text(o, "\n");
    out_obj_end(o);
    return ++ro->shown < 100000;
}

bool cmd_emu_regions(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    EmuRun r;
    bool ok = run_setup(&r, ctx, args, o, false);
    if (ok) {
        if (r.fn) {
            run_call(&r);
            Namer nm = { ctx, &r.t, {} };
            print_header(&r, o, &nm);
            print_result(&r, o);
        } else {
            out_text(o, "memory map after setup (no function run)\n");
        }
        out_text(o, "%-16s  %12s  %-7s  %-4s  %-7s  %s\n", "base", "size", "state", "prot", "type", "label");
        out_list_begin(o, "regions");
        RegionOut ro = { o, arg_bool(args, "free"), 0 };
        tg_regions(&r.t, on_region, &ro);
        out_list_end(o);
    }
    run_free(&r);
    return ok;
}

const ArgDesc s_regions_args[] = {
    { "function", ARG_ADDR, ARGF_POSITIONAL, "Function to run first (address or name); without it: the map after setup" },
    EMU_RUN_ARGS,
    { "free", ARG_BOOL, 0, "Also list free address ranges" },
};
const CmdDesc s_emu_regions = { "emu_regions", "emu-regions",
                                "Guest memory map of the emulator (image sections, import stubs, stack, TEB, argument "
                                "buffers) after running a function, or right after setup",
                                CG_CODE, CMD_ARGS(s_regions_args), CMD_SLOW, cmd_emu_regions };

}  // namespace

CMD_REGISTER(s_emu_call);
CMD_REGISTER(s_emu_trace);
CMD_REGISTER(s_emu_regions);
