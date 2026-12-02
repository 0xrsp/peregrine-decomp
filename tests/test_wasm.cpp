// WebAssembly (docs/MANAGED.md §3.1): module reader, decoder and formatter against the ground truth of the fixtures
// (tests/fixtures/managed/wasm: wabt `wasm-objdump -d` dumps of the .wat fixtures; build-built clang fixtures with
// `llvm-objdump -d` dumps), linear memory / strings / xrefs, names, imports / exports, the component preamble,
// malformed input and the fuzz target.
#include "test.h"
#include "managed_fixtures.h"
#include "analysis/analysis.h"
#include "analysis/program.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/wasm.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct GtInsn {
    u32 off, len;
    char mn[48];
};

bool is_hex(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }

// wabt `wasm-objdump -d`: " 0000dd: 41 07   | i32.const 7" (long instructions continue on lines with empty text).
u32 parse_wabt(const char* text, GtInsn* out, u32 cap) {
    const char* p = strstr(text, "Code Disassembly:");
    if (!p) return 0;
    u32 n = 0;
    while (*p) {
        const char* eol = strchr(p, '\n');
        const char* end = eol ? eol : p + strlen(p);
        if (p[0] == ' ' && end - p > 9 && p[7] == ':' && is_hex(p[1])) {
            const u32 off = (u32)strtoul(p + 1, nullptr, 16);
            const char* bar = (const char*)memchr(p, '|', end - p);
            if (bar) {
                u32 bytes = 0;
                for (const char* q = p + 8; q + 1 < bar; ++q)
                    if (is_hex(q[0]) && is_hex(q[1]) && q[-1] == ' ') { ++bytes; ++q; }
                const char* t = bar + 1;
                while (t < end && *t == ' ') ++t;
                if (t == end || *t == '\r') {
                    if (n) out[n - 1].len += bytes;
                } else if (strncmp(t, "local[", 6) && n < cap) {
                    GtInsn& g = out[n++];
                    g.off = off;
                    g.len = bytes;
                    u32 k = 0;
                    while (t < end && *t != ' ' && *t != '\r' && k + 1 < sizeof(g.mn)) g.mn[k++] = *t++;
                    g.mn[k] = 0;
                }
            }
        }
        p = eol ? eol + 1 : end;
    }
    return n;
}

// llvm-objdump -d: "      dd: 41 07        \ti32.const\t7"
u32 parse_llvm(const char* text, GtInsn* out, u32 cap) {
    const char* p = strstr(text, "Disassembly of section CODE:");
    if (!p) return 0;
    u32 n = 0;
    while (*p) {
        const char* eol = strchr(p, '\n');
        const char* end = eol ? eol : p + strlen(p);
        const char* q = p;
        while (q < end && *q == ' ') ++q;
        const char* colon = q;
        while (colon < end && is_hex(*colon)) ++colon;
        const char* tab = (const char*)memchr(p, '\t', end - p);
        if (q > p && colon > q && colon < end && *colon == ':' && tab && n < cap) {
            GtInsn& g = out[n];
            g.off = (u32)strtoul(q, nullptr, 16);
            g.len = 0;
            for (const char* b = colon + 1; b + 1 < tab; ++b)
                if (b[-1] == ' ' && is_hex(b[0]) && is_hex(b[1])) { ++g.len; ++b; }
            const char* t = tab + 1;
            u32 k = 0;
            while (t < end && *t != ' ' && *t != '\t' && *t != '\r' && k + 1 < sizeof(g.mn)) g.mn[k++] = *t++;
            g.mn[k] = 0;
            // llvm-objdump names the untyped select (0x1B) after a typed pseudo ("f32.select"): one opcode
            if (k > 7 && !strcmp(g.mn + k - 7, ".select")) memmove(g.mn, g.mn + k - 6, 7);
            if (g.len) ++n;
        }
        p = eol ? eol + 1 : end;
    }
    return n;
}

char* read_text(const char* path) {
    u64 size;
    u8* d = mgfx_read(path, &size);
    if (!d) return nullptr;
    char* t = (char*)realloc(d, size + 1);
    if (!t) { free(d); return nullptr; }
    t[size] = 0;
    return t;
}

struct Loaded {
    Program p;
    Analysis a;
    u8* file;
    bool ok, analysed;
};

bool load(Loaded* l, const char* path, const char* name) {
    *l = {};
    u64 size;
    l->file = mgfx_read(path, &size);
    if (!l->file) { CHECKF(false, "missing fixture %s", path); return false; }
    char err[256];
    l->ok = program_open_buffer(&l->p, l->file, size, name, err, sizeof(err));
    CHECKF(l->ok, "%s: %s", name, err);
    if (!l->ok) return false;
    l->analysed = analysis_run(&l->p, &l->a, nullptr);
    CHECK(l->analysed);
    return l->analysed;
}

void unload(Loaded* l) {
    if (l->analysed) analysis_free(&l->a);
    if (l->ok) program_close(&l->p);
    free(l->file);
}

// Every ground-truth instruction: decoded with the same length and mnemonic, and present in the analysis.
void compare(const char* name, Loaded* l, const GtInsn* gt, u32 n, u32 min_count) {
    CHECKF(n >= min_count, "%s: only %u ground-truth instructions", name, n);
    const Image* img = &l->p.img;
    u32 bad = 0, missing = 0;
    for (u32 i = 0; i < n; ++i) {
        IsaCtx ctx;
        isa_ctx_at(img, gt[i].off, &ctx);
        VmInsn vi;
        const bool ok = isa_decode(&ctx, ISA_WASM, gt[i].off, &vi);
        const char* mn = ok ? wasm_op_name(vi.op) : nullptr;
        if (!ok || vi.len != gt[i].len || !mn || strcmp(mn, gt[i].mn)) {
            if (++bad <= 8)
                printf("    %s +%X: want %s (%u bytes), got %s (%u bytes)\n", name, gt[i].off, gt[i].mn, gt[i].len, mn ? mn : "?",
                       ok ? vi.len : 0);
        }
        if (an_insn_at(&l->a, gt[i].off) == NONE && ++missing <= 4) printf("    %s +%X: not an instruction in the analysis\n", name, gt[i].off);
    }
    CHECKF(!bad, "%s: %u of %u instructions differ", name, bad, n);
    CHECKF(!missing, "%s: %u instructions missing from the analysis", name, missing);
}

const char* const WAT_FIXTURES[] = { "mvp", "simd", "relaxed_simd", "threads", "bulk_reftypes", "exceptions_legacy",
                                     "exceptions_exnref", "tail_multivalue", "memory64_multi" };

}  // namespace

TEST(test_wasm_wabt_fixtures, "wasm: .wat fixtures vs wasm-objdump") {
    GtInsn* gt = (GtInsn*)malloc(sizeof(GtInsn) * 20000);
    if (!gt) return;
    for (const char* f : WAT_FIXTURES) {
        char path[512], dump[512], name[64];
        snprintf(name, sizeof(name), "wasm/wat/%s.wasm", f);
        mgfx_path(name, path, sizeof(path));
        snprintf(name, sizeof(name), "wasm/wat/%s.wasm.wasm-objdump.txt", f);
        mgfx_path(name, dump, sizeof(dump));
        char* text = read_text(dump);
        if (!text) { CHECKF(false, "missing %s", dump); continue; }
        Loaded l;
        if (load(&l, path, f)) {
            CHECKF(!l.p.img.warnings[0], "%s: warnings: %s", f, l.p.img.warnings);
            const u32 n = parse_wabt(text, gt, 20000);
            compare(f, &l, gt, n, 10);
            // every function of the code section became an analysed function
            const WasmInfo* w = wasm_info_of(&l.p.img);
            CHECK(w != nullptr);
            if (w) {
                u32 funcs = 0;
                for (u32 i = 0; i < l.a.func_count; ++i) funcs += l.a.funcs[i].isa == ISA_WASM;
                CHECKF(funcs == w->func_count - w->func_imports, "%s: %u functions, %u defined", f, funcs, w->func_count - w->func_imports);
                CHECKF(!w->bad_funcs, "%s: %u bad bodies", f, w->bad_funcs);
            }
        }
        unload(&l);
        free(text);
    }
    free(gt);
}

TEST(test_wasm_llvm_fixtures, "wasm: clang fixtures vs llvm-objdump") {
    static const char* const C_FIXTURES[] = { "wasm_basic_o2", "wasm_basic_o0", "wasm_basic_g", "wasm_basic_stripped",
                                              "wasm_basic64_o2", "wasm_simd_o2", "wasm_atomics_o2", "wasm_tail_mv_o2" };
    GtInsn* gt = (GtInsn*)malloc(sizeof(GtInsn) * 20000);
    if (!gt) return;
    for (const char* f : C_FIXTURES) {
        char path[512], dump[512], name[96];
        snprintf(name, sizeof(name), "%s.wasm", f);
        fixture_path(name, path, sizeof(path));
        snprintf(name, sizeof(name), "%s.objdump.txt", f);
        fixture_path(name, dump, sizeof(dump));
        char* text = read_text(dump);
        if (!text) { printf("    note: %s not built (no wasm-ld?), skipped\n", f); continue; }
        Loaded l;
        if (load(&l, path, f)) {
            const u32 n = parse_llvm(text, gt, 20000);
            compare(f, &l, gt, n, 20);
        }
        unload(&l);
        free(text);
    }
    free(gt);
}

TEST(test_wasm_mvp_module, "wasm: mvp module tables, names, memory, text") {
    char path[512];
    mgfx_path("wasm/wat/mvp.wasm", path, sizeof(path));
    Loaded l;
    if (!load(&l, path, "mvp.wasm")) { unload(&l); return; }
    const Image* img = &l.p.img;
    const WasmInfo* w = wasm_info_of(img);
    CHECK(img->format == FMT_WASM && img->isa == ISA_WASM && w);
    if (!w) { unload(&l); return; }
    const VmModule* m = img->vm;
    CHECK(w->type_count == 7 && w->import_count == 4 && w->func_count == 11 && w->func_imports == 1);
    CHECK(w->table_count == 1 && w->global_count == 7 && w->global_imports == 2 && w->mem_count == 1 && w->mem_imports == 1);
    CHECK(w->export_count == 4 && w->elem_count == 2 && w->data_count == 2 && w->start == 1);
    CHECK(!strcmp(vm_str(m, w->module_name), "mvp"));
    char buf[256];
    CHECK(!strcmp(wasm_type_text(w, 4, buf, sizeof(buf)), "(f32, f32, f64, f64) -> f64"));
    CHECK(!strcmp(wasm_type_text(w, 2, buf, sizeof(buf)), "() -> nil"));
    // imports / exports / entry
    bool log = false;
    for (u32 i = 0; i < img->import_count; ++i) log |= !strcmp(img->imports[i].name, "env.log") && !strcmp(img->imports[i].dll, "env");
    CHECK(log && img->import_count == 4);
    const u32 init = w->funcs[1].method, add = w->funcs[2].method;
    CHECK(init != VM_NONE && add != VM_NONE && img->entry == m->methods[init].code);
    CHECK(m->methods[init].code == 0xDD && m->methods[add].code == 0xE4 && m->methods[add].code_size == 6);
    bool add_export = false, mem_export = false;
    for (u32 i = 0; i < img->export_count; ++i) {
        add_export |= !strcmp(img->exports[i].name, "add") && img->exports[i].rva == 0xE4;
        mem_export |= !strcmp(img->exports[i].name, "mem") && img->exports[i].forward && !strcmp(img->exports[i].forward, "env.mem");
    }
    CHECK(add_export && mem_export);
    // globals: init values in .globals, named
    const WasmGlobal& g = w->globals[2];
    CHECK(g.init_kind == WINIT_CONST && (i32)g.init == -1 && g.slot != RVA_NONE && img->mem[g.slot] == 0xFF);
    CHECK(w->globals[6].init_kind == WINIT_GLOBAL && w->globals[6].init == 0);
    const Symbol* gs = program_symbol_at(&l.p, g.slot);
    CHECK(gs && !strcmp(gs->name, "g_i32"));
    // linear memory: segment 0 at 16 is placed, segment 1 (offset = global.get base) is listed only
    CHECK(w->mem_base != RVA_NONE && w->datas[0].rva == w->mem_base + 16 && w->datas[1].rva == RVA_NONE);
    CHECK(w->mem_base != RVA_NONE && !memcmp(img->mem + w->mem_base + 16, "hello", 6));
    CHECK(an_string_at(&l.a, w->mem_base + 16) != NONE);
    // local names and text format
    CHECK(!strcmp(vm_str(m, wasm_local_name(w, 4, 2)), "acc"));
    const struct { Rva rva; const char* text; } expect[] = {
        { 0xDD, "i32.const 7" },
        { 0xDF, "global.set g_i32" },
        { 0xF7, "local.get $a" },
        { 0xFA, "local.set $acc" },
    };
    for (const auto& e : expect) {
        an_format_insn(&l.a, e.rva, buf, sizeof(buf));
        CHECKF(!strcmp(buf, e.text), "+%X: got '%s', want '%s'", e.rva, buf, e.text);
    }
    // calls: call_log -> env.log import slot (an xref), control flow has blocks / branches
    const u32 cl = w->funcs[10].method;
    bool call_import = false;
    if (cl != VM_NONE)
        for (Rva r = m->methods[cl].code; r < m->methods[cl].code + m->methods[cl].code_size; ++r) {
            const u32 k = an_insn_at(&l.a, r);
            if (k == NONE || l.a.insns[k].flow != FLOW_CALL) continue;
            an_format_insn(&l.a, r, buf, sizeof(buf));
            call_import |= !strcmp(buf, "call env.log");
        }
    CHECK(call_import);
    unload(&l);
}

TEST(test_wasm_control_flow, "wasm: structured blocks, branch targets, br_table, nesting") {
    char path[512];
    mgfx_path("wasm/wat/mvp.wasm", path, sizeof(path));
    Loaded l;
    if (!load(&l, path, "mvp.wasm")) { unload(&l); return; }
    const WasmInfo* w = wasm_info_of(&l.p.img);
    const VmModule* m = l.p.img.vm;
    u32 branches = 0, switches = 0, bad_targets = 0, indented = 0;
    for (u32 fi = w->func_imports; fi < w->func_count; ++fi) {
        const VmMethod& x = m->methods[w->funcs[fi].method];
        for (Rva r = x.code; r < x.code + x.code_size;) {
            const u32 k = an_insn_at(&l.a, r);
            if (k == NONE) { ++r; continue; }
            const Insn& in = l.a.insns[k];
            if (in.flow == FLOW_JMP || in.flow == FLOW_JCC) {
                ++branches;
                const Rva t = in.target;
                const bool inside = t >= x.code && t < x.code + x.code_size;
                bad_targets += !inside || an_insn_at(&l.a, t) == NONE;
            }
            switches += in.flow == FLOW_JMP_TABLE;
            char buf[256];
            an_format_insn(&l.a, r, buf, sizeof(buf));
            indented += buf[0] == ' ';
            r += in.len;
        }
    }
    CHECKF(branches >= 5 && !bad_targets, "%u branches, %u bad targets", branches, bad_targets);
    CHECKF(switches >= 1, "%u br_tables", switches);
    CHECKF(indented >= 5, "%u indented instructions", indented);
    u32 sw = 0;
    for (u32 i = 0; i < l.a.block_count; ++i)
        if (l.a.blocks[i].flags & BLK_SWITCH) sw += l.a.blocks[i].edge_count >= 2;
    CHECK(sw >= 1);
    unload(&l);
}

TEST(test_wasm_component, "wasm: component-model preamble listed only") {
    char path[512];
    mgfx_path("wasm/wat/component.wasm", path, sizeof(path));
    u64 size;
    u8* d = mgfx_read(path, &size);
    if (!d) { CHECK(false); return; }
    Program p;
    char err[256];
    const bool ok = program_open_buffer(&p, d, size, "component.wasm", err, sizeof(err));
    CHECKF(ok, "%s", err);
    if (ok) {
        const WasmInfo* w = wasm_info_of(&p.img);
        CHECK(w && w->version == 0x0001000D && w->sec_count >= 1 && w->func_count == 0);
        program_close(&p);
    }
    free(d);
}

TEST(test_wasm_malformed, "wasm: malformed modules degrade") {
    // header only, truncated section, bad LEB, unbalanced body, huge counts
    const u8 header[] = { 0, 'a', 's', 'm', 1, 0, 0, 0 };
    const u8 trunc[] = { 0, 'a', 's', 'm', 1, 0, 0, 0, 1, 0x7F, 0x60 };
    const u8 badleb[] = { 0, 'a', 's', 'm', 1, 0, 0, 0, 1, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80 };
    // type () -> nil, one function whose body is `block` without `end`s, then a huge-count data section
    const u8 unbal[] = { 0, 'a', 's', 'm', 1, 0, 0, 0, 1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 10, 6, 1, 4, 0, 2, 0x40, 1,
                         11, 5, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F };
    const struct { const u8* d; u64 n; } cases[] = { { header, sizeof(header) }, { trunc, sizeof(trunc) },
                                                     { badleb, sizeof(badleb) }, { unbal, sizeof(unbal) } };
    for (const auto& c : cases) {
        Program p;
        char err[256];
        if (!program_open_buffer(&p, c.d, c.n, "bad.wasm", err, sizeof(err))) continue;
        CHECK(p.img.format == FMT_WASM);
        Analysis a;
        if (analysis_run(&p, &a, nullptr)) {
            char buf[256];
            for (u32 i = 0; i < a.insn_count; ++i) an_format_insn(&a, a.insns[i].rva, buf, sizeof(buf));
            analysis_free(&a);
        }
        program_close(&p);
    }
    // passive segment placed by a constant memory.init in the start function (wasm-ld shared-memory layout)
    {
        const u8 passive[] = { 0, 'a', 's', 'm', 1, 0, 0, 0, 1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 5, 3, 1, 0, 1, 8, 1, 0, 12, 1, 1,
                               10, 15, 1, 13, 0, 0x41, 0xE4, 0x00, 0x41, 0, 0x41, 6, 0xFC, 8, 0, 0, 0x0B,
                               11, 9, 1, 1, 6, 'h', 'e', 'l', 'l', 'o', 0 };
        Program p;
        char err[256];
        const bool ok = program_open_buffer(&p, passive, sizeof(passive), "passive.wasm", err, sizeof(err));
        CHECKF(ok, "%s", err);
        if (ok) {
            const WasmInfo* w = wasm_info_of(&p.img);
            CHECKF(w && !p.img.warnings[0], "%s", p.img.warnings);
            CHECK(w && w->data_count == 1 && w->datas[0].init_placed && w->mem_base != RVA_NONE &&
                  w->datas[0].rva == w->mem_base + 100 && !memcmp(p.img.mem + w->datas[0].rva, "hello", 6));
            Analysis a;
            if (w && analysis_run(&p, &a, nullptr)) {
                CHECK(an_string_at(&a, w->mem_base + 100) != NONE);
                analysis_free(&a);
            }
            program_close(&p);
        }
    }
    // the unbalanced body is still decoded as far as it goes
    Program p;
    char err[256];
    if (program_open_buffer(&p, unbal, sizeof(unbal), "unbal.wasm", err, sizeof(err))) {
        const WasmInfo* w = wasm_info_of(&p.img);
        CHECK(w && w->bad_funcs == 1 && p.img.warnings[0]);
        program_close(&p);
    }
}

namespace {
u8* seed_wasm(u64* size) {
    char path[512];
    mgfx_path("wasm/wat/mvp.wasm", path, sizeof(path));
    return mgfx_read(path, size);
}
u8* seed_wasm_simd(u64* size) {
    char path[512];
    mgfx_path("wasm/wat/exceptions_exnref.wasm", path, sizeof(path));
    return mgfx_read(path, size);
}
}  // namespace

FUZZ_TARGET(s_fuzz_wasm, "wasm module (mvp)", seed_wasm, nullptr);
FUZZ_TARGET(s_fuzz_wasm_eh, "wasm module (exceptions)", seed_wasm_simd, nullptr);

namespace {
u32 b64_encode(const u8* d, u32 n, char* out) {
    static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    u32 o = 0;
    for (u32 i = 0; i < n; i += 3) {
        const u32 v = (u32)d[i] << 16 | (i + 1 < n ? (u32)d[i + 1] << 8 : 0) | (i + 2 < n ? d[i + 2] : 0);
        out[o++] = A[v >> 18 & 63];
        out[o++] = A[v >> 12 & 63];
        out[o++] = i + 1 < n ? A[v >> 6 & 63] : '=';
        out[o++] = i + 2 < n ? A[v & 63] : '=';
    }
    out[o] = 0;
    return o;
}

char* js_with_wasm(const u8* mod, u64 size, int* len) {
    char* js = (char*)malloc(size * 2 + 512);
    char* b64 = (char*)malloc(size * 2 + 8);
    if (!js || !b64) { free(js); free(b64); return nullptr; }
    b64_encode(mod, (u32)size, b64);
    *len = sprintf(js, "const a=1;\nconst w = \"data:application/wasm;base64,%s\";\n"
                       "const b = Uint8Array.from([ 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 ]);\n"
                       "const c = [0,97,115,108,1,0,0,0]; // not wasm\n", b64);
    free(b64);
    return js;
}

u8* seed_js(u64* size) {
    char path[512];
    mgfx_path("wasm/wat/tail_multivalue.wasm", path, sizeof(path));
    u64 n;
    u8* mod = mgfx_read(path, &n);
    if (!mod) return nullptr;
    int len = 0;
    char* js = js_with_wasm(mod, n, &len);
    free(mod);
    *size = (u64)len;
    return (u8*)js;
}

void run_js(const u8* d, u64 n) {
    WasmJsHit hits[16];
    const u32 nh = wasm_js_scan(d, n, hits, 16);
    u8 buf[4096];
    for (u32 i = 0; i < nh; ++i) wasm_js_decode(d, n, &hits[i], buf, sizeof(buf));
    LoadOptions lo = {};
    lo.member = "wasm_0.wasm";
    Program p;
    char err[256];
    if (program_open_buffer(&p, d, n, "fuzz.js", err, sizeof(err), &lo)) program_close(&p);
}
}  // namespace

FUZZ_TARGET(s_fuzz_wasm_js, "wasm in JS", seed_js, run_js);

TEST(test_wasm_js_embed, "wasm: modules embedded in JS (base64, arrays), nested in a zip") {
    char path[512];
    mgfx_path("wasm/wat/tail_multivalue.wasm", path, sizeof(path));
    u64 size;
    u8* mod = mgfx_read(path, &size);
    if (!mod) { CHECK(false); return; }
    int n = 0;
    char* js = js_with_wasm(mod, size, &n);
    if (!js) { free(mod); return; }
    WasmJsHit hits[8];
    const u32 nh = wasm_js_scan((const u8*)js, (u64)n, hits, 8);
    CHECKF(nh == 2 && hits[0].kind == 0 && hits[1].kind == 2, "%u hits", nh);
    if (nh >= 1) {
        u8* back = (u8*)malloc(size + 16);
        CHECK(back && wasm_js_decode((const u8*)js, (u64)n, &hits[0], back, size + 16) == size && !memcmp(back, mod, size));
        free(back);
    }
    // opened as a member, directly and through a zip
    const TestZipEntry es[] = { { "dist/app.js", (const u8*)js, (u64)n } };
    u64 zsize;
    u8* zip = test_zip_build(es, 1, &zsize);
    const struct { const u8* d; u64 n; const char* member; bool full; } opens[] = {
        { (const u8*)js, (u64)n, "wasm_0.wasm", true }, { zip, zsize, "dist/app.js!wasm_0.wasm", true },
        { zip, zsize, "dist/app.js!wasm_1.wasm", false } };
    for (const auto& o : opens) {
        LoadOptions lo = {};
        lo.member = o.member;
        Program p;
        char err[256];
        const bool ok = program_open_buffer(&p, o.d, o.n, "app", err, sizeof(err), &lo);
        CHECKF(ok, "%s: %s", o.member, err);
        if (!ok) continue;
        const WasmInfo* w = wasm_info_of(&p.img);
        CHECK(p.img.format == FMT_WASM && w);
        if (w && o.full) CHECKF(w->func_count == 5 && p.img.vm->by_code_count == 5, "%s: %u functions", o.member, w->func_count);
        program_close(&p);
    }
    free(zip);
    free(js);
    free(mod);
}

namespace {
// First instruction of the function named `name` (its data operand / text).
bool first_insn(Loaded* l, const char* name, VmInsn* out, char* text, u32 cap) {
    const Rva r = an_resolve(&l->a, name);
    if (r == RVA_NONE) return false;
    IsaCtx ctx;
    isa_ctx_at(&l->p.img, r, &ctx);
    an_format_insn(&l->a, r, text, cap);
    return isa_decode(&ctx, ISA_WASM, r, out);
}
}  // namespace

TEST(test_wasm_object_dwarf_64, "wasm: relocatable object, DWARF lines, wasm64 addresses") {
    char path[512];
    VmInsn vi;
    char text[256];
    Loaded l;
    if (load(&l, fixture_path("wasm_basic_obj.o", path, sizeof(path)), "obj.o")) {
        const WasmInfo* w = wasm_info_of(&l.p.img);
        CHECK(w && w->relocatable && w->addr_site_count > 0);
        CHECK(program_symbol_named(&l.p, "g_greeting") != nullptr);
        CHECK(first_insn(&l, "greet", &vi, text, sizeof(text)) && vi.ref != RVA_NONE);
        CHECKF(strstr(text, "g_greeting") != nullptr, "%s", text);
        // the next constant (a length) has no relocation: not an address
        IsaCtx ctx;
        isa_ctx_at(&l.p.img, vi.rva + vi.len, &ctx);
        VmInsn next;
        CHECK(isa_decode(&ctx, ISA_WASM, vi.rva + vi.len, &next) && next.op == 0x41 && next.ref == RVA_NONE);
    }
    unload(&l);
    if (load(&l, fixture_path("wasm_basic_g.wasm", path, sizeof(path)), "g.wasm")) {
        CHECK(l.p.dwarf != nullptr);
        const Rva fib = an_resolve(&l.a, "fib");
        const char* file = nullptr;
        u32 line = 0;
        CHECK(fib != RVA_NONE && program_line_at(&l.p, fib, &file, &line) && line == 49 && file && strstr(file, "wasm_basic.c"));
    }
    unload(&l);
    if (load(&l, fixture_path("wasm_basic64_o2.wasm", path, sizeof(path)), "64.wasm")) {
        const WasmInfo* w = wasm_info_of(&l.p.img);
        CHECK(w && w->addr64 && w->mem_base != RVA_NONE);
        CHECK(first_insn(&l, "greet", &vi, text, sizeof(text)) && vi.op == 0x42 && vi.ref == w->mem_base + 65536);
        CHECK(an_string_at(&l.a, vi.ref) != NONE);
    }
    unload(&l);
}
