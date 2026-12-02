// .NET metadata + CIL against the System.Reflection.Metadata dumps (mdump) and ILSpy IL listings of the fixtures
// (docs/MANAGED.md §3.2, tests/fixtures/managed/README.md): table rows / sizes / offsets, heaps, every #Strings and
// #US entry, method bodies + EH clauses, P/Invoke imports, TypeRef / TypeSpec / MemberRef / StandAloneSig /
// MethodSpec signatures, custom attributes, manifest resources; every IL instruction's offset + mnemonic and the
// operand text of token-taking instructions.
#include "test.h"
#include "managed_fixtures.h"
#include "fmt/dotnet/cli_module.h"
#include "fmt/dotnet/cli_sig.h"
#include "fmt/vm/isa.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct DnFix {
    const char* file;           // fixture_path name (build) or mgfx path
    bool build;
    const char* mdump;          // mgfx path of the mdump text
    const char* il;             // mgfx path of the ILSpy text, or null
};

const DnFix FIXES[] = {
    { "dotnet_cs_basic.exe", true, "dotnet/build/dotnet_cs_basic.exe.mdump.txt", "dotnet/build/dotnet_cs_basic.exe.il.txt" },
    { "dotnet_cs_basic_debug.exe", true, "dotnet/build/dotnet_cs_basic_debug.exe.mdump.txt", "dotnet/build/dotnet_cs_basic_debug.exe.il.txt" },
    { "dotnet_il_opcodes.dll", true, "dotnet/build/dotnet_il_opcodes.dll.mdump.txt", "dotnet/build/dotnet_il_opcodes.dll.il.txt" },
    { "dotnet_il_opcodes64.dll", true, "dotnet/build/dotnet_il_opcodes64.dll.mdump.txt", "dotnet/build/dotnet_il_opcodes64.dll.il.txt" },
    { "dotnet/sdk/il-embedded-pdb/hello.dll", false, "dotnet/sdk/il-embedded-pdb/hello.dll.mdump.txt", "dotnet/sdk/il-embedded-pdb/hello.dll.il.txt" },
    { "dotnet/sdk/r2r/hello.dll", false, "dotnet/sdk/r2r/hello.dll.mdump.txt", nullptr },
};

struct Opened {
    Program p;
    u8* data;
    bool ok;
};

bool open_fix(const DnFix& f, Opened* o) {
    char path[512];
    if (f.build) fixture_path(f.file, path, sizeof(path));
    else mgfx_path(f.file, path, sizeof(path));
    u64 n;
    o->data = mgfx_read(path, &n);
    o->ok = false;
    if (!o->data) { CHECKF(false, "missing fixture %s", path); return false; }
    char err[256];
    if (!program_open_buffer(&o->p, o->data, n, f.file, err, sizeof(err))) {
        CHECKF(false, "open %s: %s", f.file, err);
        free(o->data);
        return false;
    }
    o->ok = true;
    return true;
}

void close_fix(Opened* o) {
    if (o->ok) program_close(&o->p);
    free(o->data);
}

// Lines of a text buffer (modified in place: '\n' -> 0, '\r' stripped).
struct Lines {
    char* p;
    char* end;
    char* next() {
        if (p >= end) return nullptr;
        char* s = p;
        char* e = (char*)memchr(p, '\n', end - p);
        if (!e) e = end;
        *e = 0;
        if (e > s && e[-1] == '\r') e[-1] = 0;
        p = e + 1;
        return s;
    }
};

// mdump escaping of UTF-16 code units (Fmt.Str): \" \\ and \uXXXX for < 0x20 / >= 0x7F.
void esc_unit(char* out, u32* n, u32 cap, u32 c) {
    char t[8];
    u32 k = 0;
    if (c == '"' || c == '\\') { t[0] = '\\'; t[1] = (char)c; k = 2; }
    else if (c < 0x20 || c >= 0x7F) k = (u32)snprintf(t, sizeof(t), "\\u%04x", c);
    else { t[0] = (char)c; k = 1; }
    if (*n + k < cap) { memcpy(out + *n, t, k); *n += k; out[*n] = 0; }
}

void esc_utf16(const u8* p, u32 units, char* out, u32 cap) {
    u32 n = 0;
    out[n++] = '"';
    for (u32 i = 0; i < units; ++i) esc_unit(out, &n, cap, (u32)p[2 * i] | (u32)p[2 * i + 1] << 8);
    if (n + 1 < cap) out[n++] = '"';
    out[n] = 0;
}

void esc_utf8(const char* s, char* out, u32 cap) {
    u32 n = 0;
    out[n++] = '"';
    const u8* p = (const u8*)s;
    while (*p) {
        u32 c = *p++;
        if (c >= 0xC0 && c < 0xE0 && *p) c = (c & 0x1F) << 6 | (*p++ & 0x3F);
        else if (c >= 0xE0 && c < 0xF0 && p[0] && p[1]) { c = (c & 0x0F) << 12 | (p[0] & 0x3F) << 6 | (p[1] & 0x3F); p += 2; }
        else if (c >= 0xF0 && p[0] && p[1] && p[2]) {
            c = (c & 0x07) << 18 | (p[0] & 0x3F) << 12 | (p[1] & 0x3F) << 6 | (p[2] & 0x3F);
            p += 3;
            c -= 0x10000;
            esc_unit(out, &n, cap, 0xD800 + (c >> 10));
            esc_unit(out, &n, cap, 0xDC00 + (c & 0x3FF));
            continue;
        }
        esc_unit(out, &n, cap, c);
    }
    if (n + 1 < cap) out[n++] = '"';
    out[n] = 0;
}

const CliEhClause* find_clause(const CliModule* c, u32 rid, u32 k) {
    const CliBody& b = c->bodies[rid - 1];
    return k < b.eh_count && b.first_eh + k < c->clause_count ? &c->clauses[b.first_eh + k] : nullptr;
}

// Replaces SRM's provider names for System.Type in custom-attribute text with ours ("type").
void normalize_ca(char* s) {
    for (;;) {
        char* t = strstr(s, "System.Type");
        if (!t) break;
        char* b = t;
        if (b > s && b[-1] == ']') {                    // "[asm]System.Type": drop the scope
            while (b > s && *b != '[') --b;
        }
        const char* rest = t + strlen("System.Type");
        memmove(b + 4, rest, strlen(rest) + 1);
        memcpy(b, "type", 4);
    }
}

// Legacy csc names <PrivateImplementationDetails>{MVID} after the random MVID; mdump prints {GUID} (README).
void normalize_mine(char* s) {
    for (char* p = strstr(s, "<PrivateImplementationDetails>{"); p; p = strstr(p + 1, "<PrivateImplementationDetails>{")) {
        char* b = p + strlen("<PrivateImplementationDetails>{");
        char* e = strchr(b, '}');
        if (!e || e - b != 36) continue;
        memmove(b + 4, e, strlen(e) + 1);
        memcpy(b, "GUID", 4);
    }
}

// mdump writes "varargs" where ilasm / ildasm write "vararg", and generic arguments as "<a,b>" (ilasm: "<a, b>").
void normalize_want(char* s, bool commas) {
    for (char* p = strstr(s, "varargs "); p; p = strstr(p, "varargs ")) memmove(p + 6, p + 7, strlen(p + 7) + 1);
    if (!commas) return;
    for (char* p = strchr(s, ','); p; p = strchr(p + 1, ','))
        if (p[1] && p[1] != ' ' && strlen(s) + 2 < 2048) {
            memmove(p + 2, p + 1, strlen(p + 1) + 1);
            p[1] = ' ';
        }
}

// ILSpy quotes identifiers that are not ilasm identifiers ('<Name>k__BackingField'); we print them bare.
void strip_quotes(char* s) {
    char* w = s;
    for (const char* r = s; *r; ++r)
        if (*r != '\'') *w++ = *r;
    *w = 0;
}

void check_mdump(const DnFix& f) {
    Opened o;
    if (!open_fix(f, &o)) return;
    const CliModule* c = cli_module_of(&o.p.img);
    CHECKF(c != nullptr, "%s: no .NET module", f.file);
    char path[512];
    u64 n;
    char* text = (char*)mgfx_read(mgfx_path(f.mdump, path, sizeof(path)), &n);
    if (!c || !text) { CHECK(text != nullptr); free(text); close_fix(&o); return; }
    const CliMeta* m = &c->meta;
    Lines ls = { text, text + n };
    char section[64] = {};
    u32 cur_method = 0, cur_eh = 0;
    u32 checked = 0, bad = 0;
    auto fail = [&](const char* line, const char* got) {
        char mine[2048], theirs[2048];
        snprintf(mine, sizeof(mine), "%s", got);
        snprintf(theirs, sizeof(theirs), "%s", line);
        normalize_mine(mine);
        normalize_want(theirs, strncmp(section, "customattributes", 16) != 0);
        const char* tail = strstr(theirs, mine);
        if (mine[0] && tail && !strcmp(tail, mine)) return;      // equal after normalization (text ends the line)
        ++bad;
        if (bad <= 12 || g_verbose) printf("    %s: '%s'\n      got '%s'\n", f.file, line, got);
    };
    char buf[2048], want[2048];
    while (char* line = ls.next()) {
        if (!strncmp(line, "## ", 3)) {
            snprintf(section, sizeof(section), "%s", line + 3);
            continue;
        }
        if (!strncmp(section, "tables", 6)) {
            unsigned idx, rows, rs, off;
            char name[64];
            if (sscanf(line, "%x %63s %u %u 0x%x", &idx, name, &rows, &rs, &off) == 5) {
                ++checked;
                if (idx >= CLT_COUNT || m->t[idx].rows != rows || m->t[idx].row_size != rs || m->t[idx].offset != off ||
                    strcmp(cli_table_name((u8)idx), name)) {
                    snprintf(buf, sizeof(buf), "rows %u size %u off 0x%X", idx < CLT_COUNT ? m->t[idx].rows : 0,
                             idx < CLT_COUNT ? m->t[idx].row_size : 0, idx < CLT_COUNT ? m->t[idx].offset : 0);
                    fail(line, buf);
                }
            }
        } else if (!strncmp(section, "heaps", 5)) {
            char name[64];
            unsigned size, off;
            if (sscanf(line, "%63s %u 0x%x", name, &size, &off) == 3) {
                const CliHeap* h = !strcmp(name, "UserString") ? &m->us : !strcmp(name, "String") ? &m->strings
                                 : !strcmp(name, "Blob") ? &m->blob : !strcmp(name, "Guid") ? &m->guid : nullptr;
                ++checked;
                snprintf(buf, sizeof(buf), "size %u off 0x%X", h ? h->size : 0, h ? (u32)(h->p - m->root) : 0);
                if (!h || h->size != size || (u32)(h->p - m->root) != off) fail(line, buf);
            }
        } else if (!strncmp(section, "#Strings", 8) || !strncmp(section, "#US", 3)) {
            unsigned off;
            if (sscanf(line, "0x%x", &off) == 1) {
                const char* q = strchr(line, ' ');
                if (!q) continue;
                ++checked;
                if (section[1] == 'S') esc_utf8(cli_string(m, off), buf, sizeof(buf));
                else {
                    const u8* p;
                    u32 units;
                    if (!cli_us(m, off, &p, &units)) { fail(line, "no #US entry"); continue; }
                    esc_utf16(p, units, buf, sizeof(buf));
                }
                if (strcmp(buf, q + 1)) fail(line, buf);
            }
        } else if (!strncmp(section, "typedefs", 8)) {
            const char* s = line;
            while (*s == ' ') ++s;
            unsigned tok, fl, impl;
            if (sscanf(s, "method 0x%x flags=0x%x impl=0x%x", &tok, &fl, &impl) == 3) {
                cur_method = tok & 0xFFFFFF;
                cur_eh = 0;
                const char* sig = strstr(s, "impl=0x");
                sig = sig ? strchr(sig, ' ') : nullptr;
                if (sig && !strstr(sig, "<`") && cur_method <= cli_rows(m, CLT_METHODDEF)) {
                    CliOut out = cli_out(buf, sizeof(buf));
                    cli_sig_blob(&out, m, cli_cell(m, CLT_METHODDEF, cur_method, 4),
                                 cli_string(m, cli_cell(m, CLT_METHODDEF, cur_method, 3)), nullptr);
                    snprintf(want, sizeof(want), "%s", sig + 1);
                    if (char* g = strstr(want, " generic<")) *g = 0;
                    ++checked;
                    if (strcmp(buf, want)) fail(want, buf);
                }
            } else if (sscanf(s, "field 0x%x flags=0x%x", &tok, &fl) == 2) {
                const char* sig = strstr(s, "flags=0x");
                sig = sig ? strchr(sig, ' ') : nullptr;
                const u32 rid = tok & 0xFFFFFF;
                if (sig && rid <= cli_rows(m, CLT_FIELD)) {
                    CliOut out = cli_out(buf, sizeof(buf));
                    cli_sig_blob(&out, m, cli_cell(m, CLT_FIELD, rid, 2), cli_string(m, cli_cell(m, CLT_FIELD, rid, 1)), nullptr);
                    snprintf(want, sizeof(want), "%s", sig + 1);
                    static const char* const CUTS[] = { " rva=", " offset=", " marshal=", " = " };
                    for (const char* cut : CUTS)
                        if (char* g = strstr(want, cut)) *g = 0;
                    ++checked;
                    if (strcmp(buf, want)) fail(want, buf);
                }
            } else if (!strncmp(s, "body rva=", 9)) {
                unsigned rva, ms, cs, ts;
                char kind[16], init[16];
                if (sscanf(s, "body rva=0x%x header=%15s maxstack=%u initlocals=%15s codesize=%u totalsize=%u", &rva, kind, &ms, init, &cs, &ts) == 6 &&
                    cur_method && cur_method <= cli_rows(m, CLT_METHODDEF)) {
                    const CliBody& b = c->bodies[cur_method - 1];
                    ++checked;
                    if (b.hdr != rva || b.code_size != cs || b.max_stack != ms || b.fat != !strcmp(kind, "fat") || b.body_size != ts ||
                        b.init_locals != !strcmp(init, "True")) {
                        snprintf(buf, sizeof(buf), "hdr 0x%X code %u max %u fat %u size %u init %u", b.hdr, b.code_size, b.max_stack, b.fat, b.body_size, b.init_locals);
                        fail(line, buf);
                    }
                    const u32 vm = c->method_vm[cur_method - 1];
                    ++checked;
                    if (vm == VM_NONE || c->mod->methods[vm].code != b.code) fail(line, "no VmMethod with that code");
                }
            } else if (!strncmp(s, "eh ", 3)) {
                char kind[16];
                unsigned to, tl, ho, hl, x = 0;
                const int k = sscanf(s, "eh %15s try=0x%x+0x%x handler=0x%x+0x%x", kind, &to, &tl, &ho, &hl);
                const char* cx = strstr(s, "catch=0x");
                const char* fx = strstr(s, "filter=0x");
                if (cx) sscanf(cx, "catch=0x%x", &x);
                if (fx) sscanf(fx, "filter=0x%x", &x);
                const CliEhClause* e = find_clause(c, cur_method, cur_eh++);
                const u32 flags = !strcmp(kind, "catch") ? 0 : !strcmp(kind, "filter") ? 1 : !strcmp(kind, "finally") ? 2 : 4;
                ++checked;
                if (k != 5 || !e || e->flags != flags || e->try_off != to || e->try_len != tl || e->handler_off != ho || e->handler_len != hl ||
                    ((cx || fx) && e->class_or_filter != x))
                    fail(line, e ? "clause differs" : "no clause");
            } else if (!strncmp(s, "pinvoke module=", 15)) {
                char mod[128] = {}, entry[128] = {};
                sscanf(s, "pinvoke module=%127s entry=\"%127[^\"]\"", mod, entry);
                bool found = false;
                for (u32 i = 0; i < o.p.img.import_count && !found; ++i)
                    found = o.p.img.imports[i].dll && !strcmp(o.p.img.imports[i].dll, mod) && o.p.img.imports[i].name &&
                            !strcmp(o.p.img.imports[i].name, entry);
                ++checked;
                if (!found) fail(line, "no such import");
            }
        } else if (!strncmp(section, "typerefs", 8) || !strncmp(section, "typespecs", 9)) {
            unsigned tok;
            if (sscanf(line, "0x%x", &tok) == 1) {
                CliOut out = cli_out(buf, sizeof(buf));
                cli_type_tok(&out, m, tok, nullptr);
                ++checked;
                if (strcmp(buf, strchr(line, ' ') + 1)) fail(line, buf);
            }
        } else if (!strncmp(section, "memberrefs", 10)) {
            unsigned tok;
            const char* k = strstr(line, " method ");
            if (!k) k = strstr(line, " field ");
            if (sscanf(line, "0x%x", &tok) == 1 && k) {
                const u32 rid = tok & 0xFFFFFF;
                k = strchr(k + 1, ' ') + 1;
                CliOut out = cli_out(buf, sizeof(buf));
                cli_sig_blob(&out, m, cli_cell(m, CLT_MEMBERREF, rid, 2), cli_string(m, cli_cell(m, CLT_MEMBERREF, rid, 1)), nullptr);
                snprintf(want, sizeof(want), "%s", k);
                ++checked;
                if (!strstr(want, "<`") && strcmp(buf, want)) fail(line, buf);
            }
        } else if (!strncmp(section, "standalonesigs", 14)) {
            unsigned tok;
            const char* k = strstr(line, " locals ");
            if (sscanf(line, "0x%x", &tok) == 1 && k) {
                CliOut out = cli_out(buf, sizeof(buf));
                cli_sig_blob(&out, m, cli_cell(m, CLT_STANDALONESIG, tok & 0xFFFFFF, 0), nullptr, nullptr);
                ++checked;
                if (strcmp(buf, k + 8)) fail(line, buf);
            }
        } else if (!strncmp(section, "methodspecs", 11)) {
            unsigned tok;
            const char* k = strstr(line, " args=");
            if (sscanf(line, "0x%x", &tok) == 1 && k) {
                CliOut out = cli_out(buf, sizeof(buf));
                cli_sig_blob(&out, m, cli_cell(m, CLT_METHODSPEC, tok & 0xFFFFFF, 1), nullptr, nullptr);
                ++checked;
                if (strcmp(buf, k + 6)) fail(line, buf);
            }
        } else if (!strncmp(section, "customattributes", 16)) {
            unsigned tok, ctor;
            const char* cp = strstr(line, " ctor=0x");
            const char* args = cp ? strstr(cp, "::.ctor (") : nullptr;
            const char* blob = strstr(line, " blob=");
            if (sscanf(line, "0x%x", &tok) == 1 && cp && args && blob && sscanf(cp, " ctor=0x%x", &ctor) == 1) {
                const u32 rid = tok & 0xFFFFFF;
                const u8* p;
                u32 bn;
                cli_blob(m, cli_cell(m, CLT_CUSTOMATTRIBUTE, rid, 2), &p, &bn);
                CliOut out = cli_out(buf, sizeof(buf));
                cli_ca_text(&out, m, ctor, p, bn);
                const u32 len = (u32)(blob - (args + 8));
                snprintf(want, sizeof(want), "%.*s", (int)len, args + 8);
                normalize_ca(want);
                ++checked;
                if (strcmp(buf, want)) fail(line, buf);
            }
        } else if (!strncmp(section, "manifestresources", 17)) {
            char name[256];
            unsigned size = 0;
            const char* sz = strstr(line, " size=");
            if (sscanf(line, "%*x \"%255[^\"]\"", name) == 1 && sz && sscanf(sz, " size=%u", &size) == 1) {
                bool found = false;
                for (u32 i = 0; i < c->mod->res_count && !found; ++i)
                    found = !strcmp(vm_str(c->mod, c->mod->res[i].name), name) && c->mod->res[i].size == size;
                ++checked;
                if (!found) fail(line, "no such resource");
            }
        }
    }
    CHECKF(bad == 0, "%s: %u of %u mdump facts differ", f.file, bad, checked);
    CHECKF(checked > 50, "%s: only %u facts checked", f.file, checked);
    if (g_verbose) printf("    %s: %u mdump facts\n", f.file, checked);
    free(text);
    close_fix(&o);
}

const char* sym_name(void* user, u64 va) {
    const Program* p = (const Program*)user;
    const Rva r = image_rva(&p->img, va);
    if (r == RVA_NONE) return nullptr;
    const Symbol* s = program_symbol_at(p, r);
    if (s) return s->display ? s->display : s->name;
    for (u32 i = 0; i < p->img.import_count; ++i)
        if (p->img.imports[i].iat == r) return p->img.imports[i].name;
    return nullptr;
}

// Operand text worth comparing with ILSpy: tokens resolved to names (not labels, locals, numbers, strings).
bool compare_operand(const char* mn) {
    static const char* const OPS[] = { "call", "callvirt", "newobj", "jmp", "ldftn", "ldvirtftn", "ldfld", "ldflda", "stfld", "ldsfld",
                                       "ldsflda", "stsfld", "box", "unbox", "unbox.any", "newarr", "castclass", "isinst", "ldobj",
                                       "stobj", "cpobj", "initobj", "constrained.", "sizeof", "ldelema", "ldelem", "stelem",
                                       "mkrefany", "refanyval", "ldtoken", "calli" };
    for (const char* o : OPS)
        if (!strcmp(o, mn)) return true;
    return false;
}

void check_il(const DnFix& f) {
    if (!f.il) return;
    Opened o;
    if (!open_fix(f, &o)) return;
    const CliModule* c = cli_module_of(&o.p.img);
    char path[512];
    u64 n;
    char* text = (char*)mgfx_read(mgfx_path(f.il, path, sizeof(path)), &n);
    if (!c || !text) { CHECK(c && text); free(text); close_fix(&o); return; }
    Lines ls = { text, text + n };
    u32 insns = 0, bad = 0, operands = 0, bad_ops = 0, skipped = 0, methods = 0;
    Rva code = RVA_NONE, next = RVA_NONE;
    u32 code_size = 0, method_index = VM_NONE;
    bool stop = false;
    char buf[1024];
    while (char* line = ls.next()) {
        const char* s = line;
        while (*s == ' ' || *s == '\t') ++s;
        unsigned rva;
        if (sscanf(s, "// Method begins at RVA 0x%x", &rva) == 1) {
            code = RVA_NONE;
            for (u32 r = 0; r < cli_rows(&c->meta, CLT_METHODDEF); ++r)
                if (c->bodies[r].hdr == rva) { code = c->bodies[r].code; code_size = c->bodies[r].code_size; method_index = c->method_vm[r]; }
            CHECKF(code != RVA_NONE, "%s: no body at 0x%X", f.file, rva);
            next = code;
            stop = false;
            ++methods;
            continue;
        }
        unsigned off;
        if (code == RVA_NONE || stop || sscanf(s, "IL_%x:", &off) != 1) continue;
        const char* mn = strchr(s, ':') + 2;
        if (!strncmp(mn, ".emitbyte", 9)) { stop = true; ++skipped; continue; }   // ILSpy can't decode `no.`
        char want_mn[64];
        sscanf(mn, "%63s", want_mn);
        ++insns;
        IsaCtx ctx = {};
        ctx.img = &o.p.img;
        ctx.mod = o.p.img.vm;
        ctx.method = method_index;
        ctx.func = code;
        ctx.func_size = code_size;
        ctx.cs_base = X86_CS_UNKNOWN;
        VmInsn vi;
        if (code + off != next || !isa_decode(&ctx, ISA_CIL, next, &vi) || strcmp(isa_desc(ISA_CIL)->op_name(vi.op) ? isa_desc(ISA_CIL)->op_name(vi.op) : "?", want_mn)) {
            ++bad;
            if (bad <= 10 || g_verbose)
                printf("    %s: %s  (at +0x%X, expected +0x%X)\n", f.file, s, next - code, off);
            stop = true;
            continue;
        }
        next += vi.len;
        if (!compare_operand(want_mn)) continue;
        isa_format_text(&ctx, ISA_CIL, code + off, buf, sizeof(buf), sym_name, &o.p);
        ++operands;
        char want[1024];
        snprintf(want, sizeof(want), "%s", mn);
        strip_quotes(want);
        normalize_mine(buf);
        // ILSpy drops the "method" keyword of ldtoken for MethodSpecs; ilasm / ildasm write it.
        const bool ldtoken_spec = !strncmp(buf, "ldtoken method ", 15) && !strncmp(want, "ldtoken ", 8) && !strcmp(buf + 15, want + 8);
        if (strcmp(buf, want) && !ldtoken_spec) {
            ++bad_ops;
            if (bad_ops <= 15 || g_verbose) printf("    %s operand: '%s'\n      got '%s'\n", f.file, mn, buf);
        }
    }
    CHECKF(bad == 0, "%s: %u of %u IL instructions differ from ILSpy", f.file, bad, insns);
    CHECKF(bad_ops == 0, "%s: %u of %u operands differ from ILSpy", f.file, bad_ops, operands);
    CHECKF(insns > 20 && methods > 3, "%s: only %u instructions / %u methods", f.file, insns, methods);
    if (g_verbose) printf("    %s: %u methods, %u instructions, %u operands, %u skipped\n", f.file, methods, insns, operands, skipped);
    free(text);
    close_fix(&o);
}

}  // namespace

TEST(test_dotnet_mdump, ".NET metadata vs System.Reflection.Metadata dumps") {
    for (const DnFix& f : FIXES) check_mdump(f);
}

TEST(test_dotnet_il, ".NET CIL vs ILSpy listings") {
    for (const DnFix& f : FIXES) check_il(f);
}
