// Dex reader + Dalvik decoder vs `dexdump -d -f -h` (build-tools 37.0.0) on the committed fixtures
// (tests/fixtures/managed/android/dex): every method's code block — registers, raw units, every instruction with its
// operands resolved, catch tables, positions and locals — is regenerated in dexdump's format from the parsed file
// and compared line by line. Plus the bundle (multidex apk) resolution, the smali-like formatter and hand-made
// instruction encodings for opcodes d8 doesn't emit.
#include "test.h"
#include "managed_fixtures.h"
#include "api/api.h"
#include "fmt/vm/dex.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/reader.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct Lines {
    char* text;
    char** line;
    u32 count;
};

bool lines_load(const char* path, Lines* out) {
    u64 n;
    u8* d = mgfx_read(path, &n);
    if (!d) return false;
    out->text = (char*)realloc(d, n + 1);
    out->text[n] = 0;
    u32 count = 1;
    for (u64 i = 0; i < n; ++i) count += out->text[i] == '\n';
    out->line = (char**)malloc(sizeof(char*) * count);
    out->count = 0;
    char* p = out->text;
    while (*p || p < out->text + n) {
        out->line[out->count++] = p;
        char* e = strchr(p, '\n');
        if (!e) break;
        *e = 0;
        if (e > p && e[-1] == '\r') e[-1] = 0;
        p = e + 1;
        if (p >= out->text + n) break;
    }
    return true;
}
void lines_free(Lines* l) { free(l->text); free(l->line); *l = {}; }

struct Text {
    char* buf;
    u32 n, cap;
    void line(const char* fmt, ...) {
        char t[2048];
        va_list ap;
        va_start(ap, fmt);
        const int k = vsnprintf(t, sizeof(t), fmt, ap);
        va_end(ap);
        if (k < 0) return;
        const u32 len = (u32)(k < (int)sizeof(t) ? k : (int)sizeof(t) - 1);
        if (n + len + 2 > cap) {
            cap = (n + len + 2) * 2;
            buf = (char*)realloc(buf, cap);
        }
        memcpy(buf + n, t, len);
        n += len;
        buf[n++] = '\n';
        buf[n] = 0;
    }
};

void dotted(char* s) {
    // "Lcom/a/B;" -> "com.a.B"
    u32 n = (u32)strlen(s);
    if (n >= 2 && s[0] == 'L' && s[n - 1] == ';') { memmove(s, s + 1, n - 2); s[n - 2] = 0; }
    for (char* p = s; *p; ++p)
        if (*p == '/') *p = '.';
}

// One method's code block in dexdump's format ("      registers" .. last locals line).
void method_block(const Image* img, const DexModule* dm, u32 mid, Text* t) {
    const DexMethodInfo& mi = dm->methods[mid];
    const DexFile* f = &dm->files[mi.file];
    const u8* mem = img->mem;
    const u8* code = mem + f->base + mi.code_off;
    u32 insns;
    memcpy(&insns, code + 12, 4);
    t->line("      registers     : %u", mi.registers);
    t->line("      ins           : %u", mi.ins);
    t->line("      outs          : %u", mi.outs);
    t->line("      insns size    : %u 16-bit code units", insns);
    DexMethodId id;
    dex_method_id(mem, f, mi.method_idx, &id);
    char cls[512], name[256], proto[1024];
    dex_type_text(mem, f, id.class_idx, cls, sizeof(cls));
    dotted(cls);
    dex_string_text(mem, f, id.name_idx, name, sizeof(name));
    dex_proto_text(mem, f, id.proto_idx, proto, sizeof(proto));
    t->line("%06x:                                        |[%06x] %s.%s:%s", mi.code_off, mi.code_off, cls, name, proto);
    const u8* p = code + 16;
    for (u32 pc = 0; pc < insns;) {
        DexInsn in;
        if (!dex_insn_parse(p + pc * 2, (insns - pc) * 2, &in)) { t->line("<undecodable at %04x>", pc); break; }
        char hex[64];
        u32 k = (u32)snprintf(hex, sizeof(hex), "%06x:", mi.code_off + 0x10 + pc * 2);
        for (u32 i = 0; i < 8; ++i) {
            if (i < in.units) {
                if (i == 7) k += (u32)snprintf(hex + k, sizeof(hex) - k, " ... ");
                else k += (u32)snprintf(hex + k, sizeof(hex) - k, " %02x%02x", p[(pc + i) * 2], p[(pc + i) * 2 + 1]);
            } else {
                k += (u32)snprintf(hex + k, sizeof(hex) - k, "     ");
            }
        }
        char text[1600];
        dex_insn_dexdump(mem, f, &in, pc, text, sizeof(text));
        t->line("%s|%04x: %s", hex, pc, text);
        pc += in.units;
    }
    if (!mi.tries) {
        t->line("      catches       : (none)");
    } else {
        DexTry tries[64];
        const u32 nt = dex_tries(mem, f, mi.code_off, tries, 64);
        t->line("      catches       : %u", nt);
        for (u32 i = 0; i < nt && i < 64; ++i) {
            t->line("        0x%04x - 0x%04x", tries[i].start, tries[i].start + tries[i].count);
            DexCatch cs[32];
            const u32 nc = dex_try_handlers(mem, f, mi.code_off, &tries[i], cs, 32);
            for (u32 j = 0; j < nc && j < 32; ++j) {
                char ty[256] = "<any>";
                if (cs[j].type_idx != DEX_NONE) dex_type_text(mem, f, cs[j].type_idx, ty, sizeof(ty));
                t->line("          %s -> 0x%04x", ty, cs[j].addr);
            }
        }
    }
    DexPosition pos[512];
    DexLocal loc[256];
    u32 np = 0, nl = 0;
    dex_debug_info(mem, f, dm, mid, pos, 512, &np, loc, 256, &nl);
    t->line("      positions     :");
    for (u32 i = 0; i < np && i < 512; ++i) t->line("        0x%04x line=%u", pos[i].addr, pos[i].line);
    t->line("      locals        :");
    for (u32 i = 0; i < nl && i < 256; ++i) {
        char nm[256] = "", ty[256] = "", sg[512] = "";
        if (loc[i].name_idx == DEX_LOCAL_THIS) strcpy(nm, "this");
        else if (loc[i].name_idx != DEX_NONE) dex_string_text(mem, f, loc[i].name_idx, nm, sizeof(nm));
        else strcpy(nm, "(null)");          // dexdump prints a missing parameter name through printf("%s", nullptr)
        if (loc[i].type_idx != DEX_NONE) dex_type_text(mem, f, loc[i].type_idx, ty, sizeof(ty));
        if (loc[i].sig_idx != DEX_NONE) dex_string_text(mem, f, loc[i].sig_idx, sg, sizeof(sg));
        t->line("        0x%04x - 0x%04x reg=%u %s %s %s", loc[i].start, loc[i].end, loc[i].reg, nm, ty, sg);
    }
}

// Compares every code block of a dexdump file with the regenerated one. Returns the methods compared.
u32 compare_dump(const char* name, const Image* img, const DexModule* dm, u32 file_index, u32* bad_methods) {
    char path[512];
    Lines L;
    if (!lines_load(mgfx_path(name, path, sizeof(path)), &L)) { CHECKF(false, "missing %s", name); return 0; }
    // code_off -> method id (this file)
    u32 compared = 0;
    *bad_methods = 0;
    Text mine = {};
    for (u32 i = 0; i < L.count; ++i) {
        if (strncmp(L.line[i], "      registers     : ", 22)) continue;
        u32 end = i;
        while (end < L.count && L.line[end][0]) ++end;
        u32 code_off = 0;
        const char* header = "";
        for (u32 k = i; k < end; ++k) {
            const char* b = strstr(L.line[k], "|[");
            if (b) { code_off = (u32)strtoul(b + 2, nullptr, 16); header = L.line[k]; break; }
        }
        // d8 shares identical code items between methods (trivial constructors): pick the one dexdump names.
        u32 mid = DEX_NONE;
        for (u32 m = 0; m < dm->method_count && mid == DEX_NONE; ++m) {
            if (dm->methods[m].file != file_index || dm->methods[m].code_off != code_off) continue;
            mine.n = 0;
            method_block(img, dm, m, &mine);
            const char* h = strstr(mine.buf, "|[");
            const char* e = h ? strchr(h, '\n') : nullptr;
            const char* hd = strstr(header, "|[");
            if (h && e && hd && strlen(hd) == (size_t)(e - h) && !memcmp(h, hd, (size_t)(e - h))) mid = m;
        }
        if (mid == DEX_NONE) { CHECKF(false, "%s: no method with code at 0x%x", name, code_off); ++*bad_methods; i = end; continue; }
        mine.n = 0;
        method_block(img, dm, mid, &mine);
        u32 k = i;
        const char* p = mine.buf;
        bool ok = true;
        while (k < end && *p) {
            const char* e = strchr(p, '\n');
            const u32 len = (u32)(e - p);
            // dexdump pads the locals line with a trailing space when there is no signature: compare trimmed
            u32 a = len, b = (u32)strlen(L.line[k]);
            while (a && p[a - 1] == ' ') --a;
            while (b && L.line[k][b - 1] == ' ') --b;
            if (a != b || memcmp(p, L.line[k], a)) {
                if (*bad_methods < 6) printf("    %s: line %u\n      dexdump: %s\n      mine:    %.*s\n", name, k + 1, L.line[k], (int)len, p);
                ok = false;
                break;
            }
            p = e + 1;
            ++k;
        }
        if (ok && (k != end || *p)) {
            if (*bad_methods < 6) printf("    %s: block at line %u has %u lines, mine differs in length\n", name, i + 1, end - i);
            ok = false;
        }
        if (!ok) ++*bad_methods;
        ++compared;
        i = end;
    }
    free(mine.buf);
    lines_free(&L);
    return compared;
}

bool open_fixture(const char* rel, Program* p, u8** data) {
    char path[512];
    u64 n;
    *data = mgfx_read(mgfx_path(rel, path, sizeof(path)), &n);
    if (!*data) { CHECKF(false, "missing fixture %s", rel); return false; }
    char err[256];
    if (!program_open_buffer(p, *data, n, rel, err, sizeof(err))) {
        CHECKF(false, "%s: %s", rel, err);
        free(*data);
        return false;
    }
    return true;
}

}  // namespace

TEST(test_dex_vs_dexdump, "dex: code, catches, positions, locals vs dexdump") {
    static const char* const files[] = { "fx-api21", "fx-api24", "fx-api26", "fx-api28", "fx-api28-release", "fx-api36",
                                         "multidex-classes", "multidex-classes2" };
    u32 total = 0, bad = 0;
    for (const char* f : files) {
        char rel[128], dump[128];
        snprintf(rel, sizeof(rel), "android/dex/%s.dex", f);
        snprintf(dump, sizeof(dump), "android/dex/%s.dex.dexdump.txt", f);
        Program p;
        u8* data;
        if (!open_fixture(rel, &p, &data)) continue;
        const DexModule* dm = dex_module(p.img.vm);
        CHECKF(p.img.format == FMT_DEX && p.img.isa == ISA_DALVIK && dm && dm->file_count == 1, "%s: not a dex image", f);
        if (dm) {
            u32 b = 0;
            const u32 n = compare_dump(dump, &p.img, dm, 0, &b);
            CHECKF(n > 20 && !b, "%s: %u of %u method blocks differ from dexdump", f, b, n);
            total += n;
            bad += b;
        }
        program_close(&p);
        free(data);
    }
    printf("    dex vs dexdump: %u method blocks, %u differ\n", total, bad);
}

TEST(test_dex_tables, "dex: classes, methods, refs, literals, producer") {
    Program p;
    u8* data;
    if (!open_fixture("android/dex/fx-api36.dex", &p, &data)) return;
    const VmModule* m = p.img.vm;
    const DexModule* dm = dex_module(m);
    CHECK(m && dm && m->version == 39);
    if (m && dm) {
        const DexFile* f = &dm->files[0];
        CHECK(m->type_count == f->h.class_defs_size);
        // Class order and names as in the file; every method_id resolves to a definition or a ref.
        char buf[512];
        bool names_ok = true, maps_ok = true;
        for (u32 i = 0; i < m->type_count; ++i) {
            u32 class_idx;
            memcpy(&class_idx, p.img.mem + f->h.class_defs_off + i * 32, 4);
            dex_type_text(p.img.mem, f, class_idx, buf, sizeof(buf));
            names_ok &= !strcmp(buf, vm_str(m, m->types[i].name));
        }
        for (u32 i = 0; i < f->h.method_ids_size; ++i) maps_ok &= f->method_map[i] != DEX_NONE;
        CHECK(names_ok && maps_ok);
        CHECK(m->producer && !strncmp(m->producer, "D8 ", 3));
        // Imports: framework methods, no definition shows up as an import.
        bool import_ok = true;
        for (u32 i = 0; i < m->ref_count; ++i) {
            const VmRef& r = m->refs[i];
            for (u32 t = 0; t < m->type_count && r.kind != VREF_TYPE; ++t)
                if (m->types[t].name == r.owner)
                    for (u32 k = m->types[t].first_method; k < m->types[t].first_method + m->types[t].method_count; ++k)
                        import_ok &= !(m->methods[k].name == r.name && m->methods[k].sig == r.sig);
        }
        CHECK(import_ok);
        // A known string literal (const-string in Payloads.strings or similar).
        bool found = false;
        for (u32 i = 0; i < m->string_count && !found; ++i)
            found = m->strings[i].len == 9 && !memcmp(p.img.mem + m->strings[i].rva, "peregrine", 9);
        CHECK(found);
        // Exception clauses: try ranges inside their methods.
        bool eh_ok = m->eh_count > 0;
        for (u32 i = 0; i < m->method_count; ++i) {
            const VmMethod& x = m->methods[i];
            for (u32 e = x.first_eh; e < (u32)x.first_eh + x.eh_count; ++e)
                eh_ok &= m->ehs[e].try_start >= x.code && m->ehs[e].handler < x.code + x.code_size;
        }
        CHECK(eh_ok);
    }
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        // The packed-switch in Payloads.packed: case targets recovered as a switch with edges.
        const Rva pk = an_resolve(&a, "com.peregrine.apk.Payloads.packed");
        CHECK(pk != RVA_NONE);
        char buf[512];
        if (pk != RVA_NONE) {
            an_format_insn(&a, pk, buf, sizeof(buf));
            CHECKF(!strncmp(buf, "packed-switch v1, ", 18), "got '%s'", buf);
            const u32 ii = an_insn_at(&a, pk);
            CHECK(ii != NONE && (a.blocks[a.insns[ii].block].flags & BLK_SWITCH) && a.blocks[a.insns[ii].block].edge_count >= 5);
        }
        // invoke of a framework method: smali reference text; of a defined method: its name.
        bool saw_import = false, saw_local = false, saw_string = false;
        for (u32 i = 0; i < a.insn_count && !(saw_import && saw_local && saw_string); ++i) {
            const char* nm = dex_op_name(a.insns[i].mnemonic);
            if (!nm) continue;
            an_format_insn(&a, a.insns[i].rva, buf, sizeof(buf));
            if (!strcmp(nm, "invoke-direct") && strstr(buf, "Landroid/content/BroadcastReceiver;-><init>()V")) saw_import = true;
            if (!strcmp(nm, "invoke-static") && strstr(buf, "com.peregrine.") && !strstr(buf, "->")) saw_local = true;
            if (!strcmp(nm, "const-string") && strstr(buf, "\"peregrine\"")) saw_string = true;
        }
        CHECK(saw_import && saw_local && saw_string);
        analysis_free(&a);
    }
    program_close(&p);
    free(data);
}

TEST(test_dex_multidex_bundle, "dex: apk multidex bundle resolves across members") {
    Program p;
    u8* data;
    if (!open_fixture("android/apk/fx.apk", &p, &data)) return;
    const VmModule* m = p.img.vm;
    const DexModule* dm = dex_module(m);
    CHECK(p.img.format == FMT_BUNDLE && p.img.isa == ISA_DALVIK && dm && dm->file_count == 2);
    CHECK(p.img.seg_count >= 2 && p.img.segs[0].long_name && !strcmp(p.img.segs[0].long_name, "classes.dex") &&
          p.img.segs[1].long_name && !strcmp(p.img.segs[1].long_name, "classes2.dex"));
    // Entry: onCreate of the manifest's launcher activity.
    const u32 em = m ? vm_method_starting(m, p.img.entry) : VM_NONE;
    CHECK(em != VM_NONE && !strcmp(vm_str(m, m->methods[em].name), "onCreate") &&
          !strcmp(vm_str(m, m->types[m->methods[em].type].name), "Lcom/peregrine/apk/MainActivity;"));
    if (dm && dm->file_count == 2) {
        // A method_id of one file that names a class defined in the other maps to the definition.
        u32 cross = 0;
        for (u32 fi = 0; fi < 2; ++fi) {
            const DexFile* f = &dm->files[fi];
            for (u32 i = 0; i < f->h.method_ids_size; ++i) {
                const u32 v = f->method_map[i];
                if (v != DEX_NONE && !(v & DEX_REF) && dm->methods[v].file != fi) ++cross;
            }
        }
        CHECKF(cross > 0, "%u cross-member method references", cross);
        // No duplicate refs: each import key once.
        bool unique = true;
        for (u32 i = 0; i < m->ref_count && unique; ++i)
            for (u32 j = i + 1; j < m->ref_count && j < i + 400; ++j)
                if (m->refs[i].kind == m->refs[j].kind && m->refs[i].owner == m->refs[j].owner &&
                    m->refs[i].name == m->refs[j].name && m->refs[i].sig == m->refs[j].sig) { unique = false; break; }
        CHECK(unique);
    }
    program_close(&p);
    free(data);
}

// Hand-encoded instructions for formats d8 doesn't emit in the fixtures.
TEST(test_dex_insn_formats, "dex: instruction formats and payloads") {
    struct Case { u16 units[6]; u32 n; const char* text; u32 len_units; };
    const Case cases[] = {
        { { 0x0000 }, 1, "nop // spacer", 1 },
        { { 0x0312 }, 1, "const/4 v3, #int 0 // #0", 1 },
        { { 0xF312 }, 1, "const/4 v3, #int -1 // #ff", 1 },
        { { 0x0003, 0x0100, 0x0200 }, 3, "move/16 v256, v512", 3 },
        { { 0x002A, 0xFFFF, 0xFFFF }, 3, "goto/32 #ffffffff", 3 },
        { { 0x0118, 0x0000, 0x0000, 0x0000, 0xBFF0 }, 5, "const-wide v1, #double -1 // #bff0000000000000", 5 },
        { { 0x10FC, 0x0002, 0x0000 }, 3, "invoke-custom {v0}, call_site@0002", 3 },
        { { 0x03FD, 0x0001, 0x0004 }, 3, "invoke-custom/range {v4, v5, v6}, call_site@0001", 3 },
        { { 0x00FE, 0x0007 }, 2, "const-method-handle v0, method_handle@0007", 2 },
        { { 0x0300, 0x0001, 0x0003, 0x0000, 0x0201, 0x0003 }, 6, "array-data (6 units)", 6 },
        { { 0x23D8, 0x8001 }, 2, "add-int/lit8 v35, v1, #int -128 // #80", 2 },
        { { 0x21D1, 0xFFFE }, 2, "rsub-int v1, v2, #int -2 // #fffe", 2 },
    };
    for (const Case& c : cases) {
        u8 bytes[16] = {};
        for (u32 i = 0; i < c.n; ++i) { bytes[2 * i] = (u8)c.units[i]; bytes[2 * i + 1] = (u8)(c.units[i] >> 8); }
        DexInsn in;
        const bool ok = dex_insn_parse(bytes, c.n * 2, &in);
        char buf[256] = {};
        if (ok) dex_insn_dexdump(nullptr, nullptr, &in, 0, buf, sizeof(buf));
        CHECKF(ok && in.units == c.len_units && !strcmp(buf, c.text), "'%s' -> '%s' (%u units)", c.text, buf, in.units);
    }
    // invoke-polymorphic 45cc: regs + method + proto indices
    const u16 poly[4] = { 0x20FA, 0x0011, 0x0021, 0x0033 };
    DexInsn in;
    CHECK(dex_insn_parse((const u8*)poly, 8, &in) && in.fmt == DF_45cc && in.nregs == 2 && in.regs[0] == 1 && in.regs[1] == 2 &&
          in.index == 0x11 && in.index2 == 0x33 && in.units == 4);
    // Truncated / unused / oversized
    const u16 trunc[1] = { 0x0014 };
    CHECK(!dex_insn_parse((const u8*)trunc, 2, &in));
    const u16 unused[1] = { 0x003E };
    CHECK(!dex_insn_parse((const u8*)unused, 2, &in));
    const u16 big_payload[4] = { 0x0100, 0xFFFF, 0, 0 };
    CHECK(!dex_insn_parse((const u8*)big_payload, 8, &in));
    const u16 six_args[3] = { 0x606E, 0x0000, 0x0000 };
    CHECK(!dex_insn_parse((const u8*)six_args, 6, &in));
}

// Hidden-api flags (dex 039+, written by `hiddenapi` for the boot classpath; not in build-tools): a fixture copy
// gets a hiddenapi_class_data_item for one class appended, plus a new map list naming it.
TEST(test_dex_hiddenapi, "dex: hidden-api flags") {
    char path[512];
    u64 n;
    u8* src = mgfx_read(mgfx_path("android/dex/fx-api36.dex", path, sizeof(path)), &n);
    if (!src) { CHECK(false); return; }
    auto r32 = [&](u64 at) { u32 v; memcpy(&v, src + at, 4); return v; };
    const u32 map_off = r32(0x34), classes = r32(0x60), class_off = r32(0x64);
    // A class with fields and methods.
    u32 ci = 0, members = 0, nsf = 0, nif = 0;
    for (; ci < classes; ++ci) {
        const u32 cd = r32(class_off + ci * 32 + 24);
        if (!cd) continue;
        VmReader r = vr_make(src, n, cd);
        nsf = vr_uleb32(&r); nif = vr_uleb32(&r);
        const u32 ndm = vr_uleb32(&r), nvm = vr_uleb32(&r);
        if (nsf + nif && ndm + nvm > 1) { members = nsf + nif + ndm + nvm; break; }
    }
    CHECK(members > 0);
    const u32 map_items = r32(map_off);
    const u64 hid = (n + 3) & ~3ull;
    const u32 hid_size = 4 + classes * 4 + members;          // flags < 0x80: one uleb byte each
    const u64 new_map = (hid + hid_size + 3) & ~3ull;
    const u64 total = new_map + 4 + (map_items + 1) * 12ull;
    u8* d = (u8*)calloc(1, total);
    memcpy(d, src, n);
    auto w32 = [&](u64 at, u32 v) { memcpy(d + at, &v, 4); };
    w32(hid, hid_size);
    w32(hid + 4 + ci * 4, 4 + classes * 4);                 // offset from the section start
    for (u32 i = 0; i < members; ++i) d[hid + 4 + classes * 4 + i] = (u8)(i % 7);
    w32(new_map, map_items + 1);
    memcpy(d + new_map + 4, src + map_off + 4, map_items * 12ull);
    const u8 item[12] = { 0x00, 0xF0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0 };
    memcpy(d + new_map + 4 + map_items * 12ull, item, 12);
    w32(new_map + 4 + map_items * 12ull + 8, (u32)hid);
    w32(0x34, (u32)new_map);
    w32(0x20, (u32)total);
    Program p;
    char err[256];
    if (!program_open_buffer(&p, d, total, "hidden.dex", err, sizeof(err))) { CHECKF(false, "%s", err); free(d); free(src); return; }
    const DexModule* dm = dex_module(p.img.vm);
    CHECK(dm && dm->files[0].hiddenapi_off == hid && dm->files[0].hiddenapi_size == hid_size);
    if (dm) {
        u32 fields = 0, methods = 0;
        bool ok = true;
        for (u32 i = 0; i < dm->field_count; ++i)
            if (dm->fields[i].class_def == ci && dm->fields[i].file == 0) { ok &= dm->fields[i].hiddenapi == fields % 7; ++fields; }
            else ok &= dm->fields[i].hiddenapi == DEX_NONE;
        for (u32 i = 0; i < dm->method_count; ++i)
            if (dm->methods[i].class_def == ci && dm->methods[i].file == 0) { ok &= dm->methods[i].hiddenapi == (fields + methods) % 7; ++methods; }
            else ok &= dm->methods[i].hiddenapi == DEX_NONE;
        CHECKF(ok && fields + methods == members, "%u fields + %u methods of %u members", fields, methods, members);
        CHECK(!strcmp(dex_hiddenapi_name(3), "greylist-max-o"));
    }
    program_close(&p);
    free(d);
    free(src);
}

// dex 041 container headers: container_size / header_offset after the 0x70-byte header.
TEST(test_dex_v41_header, "dex: 041 container header") {
    u8 h[0x78] = {};
    memcpy(h, "dex\n041\0", 8);
    const u32 vals[][2] = { { 0x20, 0x78 + 0x100 }, { 0x24, 0x78 }, { 0x28, 0x12345678 }, { 0x70, 0x1000 }, { 0x74, 0x40 } };
    for (const auto& v : vals) memcpy(h + v[0], &v[1], 4);
    DexHeader dh;
    char err[64];
    CHECK(dex_detect(h, sizeof(h)) && dex_read_header(h, sizeof(h), 0, &dh, err, sizeof(err)) && dh.version == 41 &&
          dh.container_size == 0x1000 && dh.header_offset == 0x40);
    memcpy(h, "dex\n042\0", 8);
    CHECK(!dex_detect(h, sizeof(h)));
    memcpy(h, "dex\n034\0", 8);
    CHECK(!dex_detect(h, sizeof(h)));
}

// ---- fuzz ----

static u8* dex_fuzz_seed(u64* size) {
    char path[512];
    return mgfx_read(mgfx_path("android/dex/multidex-classes.dex", path, sizeof(path)), size);
}
FUZZ_TARGET(s_fuzz_dex, "dex", dex_fuzz_seed, nullptr);
