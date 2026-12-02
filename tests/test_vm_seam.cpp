// The ISA / module / format seam (docs/MANAGED.md §2.3-2.5) proved with a toy bytecode: a format row (flat file +
// bundle members), an ISA row (decoder, formatter, switch targets), an image hook for a mixed image, and what the
// rest of the tool makes of them (functions with exact extents, blocks / edges, xrefs, imports, strings, listing
// text). This file is also the worked example of docs/notes/mg-found.md.
//
// Toy file ("TOYB"), little-endian:
//   0  "TOYB"   4 u16 methods   6 u16 strings   8 u16 refs   10 u16 entry method (0xFFFF none)
//   12 methods: { u16 name_off, u16 code_off, u16 code_size }, strings: { u16 off, u16 len }, refs: { u16 scope, u16 name }
//   names are NUL-terminated at their offsets.
// Toy ops: 00 nop | 01 ret | 02 rel8 jmp | 03 rel8 jz | 04 m call | 05 r callext | 06 s ldstr | 07 n rel8*n switch |
//          08 throw | 09 n <n bytes> inline data | anything else: 1-byte "op.XX".
#include "test.h"
#include "api/api.h"
#include "fmt/ct.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/module.h"
#include "fmt/vm/vm_format.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

u16 rd16(const u8* p) { return (u16)(p[0] | p[1] << 8); }

// ---- ISA row ----

enum ToyOp : u16 { TOY_NOP, TOY_RET, TOY_JMP, TOY_JZ, TOY_CALL, TOY_CALLEXT, TOY_LDSTR, TOY_SWITCH, TOY_THROW, TOY_DATA, TOY_OTHER };
const char* const TOY_NAMES[] = { "nop", "ret", "jmp", "jz", "call", "callext", "ldstr", "switch", "throw", "data", "op" };

// The segment (bundle member) that holds the code: the toy tables are read from its header.
const Segment* toy_seg(const IsaCtx* c, Rva rva) { return image_segment_at(c->img, c->func != RVA_NONE ? c->func : rva); }

bool toy_decode(const IsaCtx* c, const u8* p, u32 avail, Rva rva, VmInsn* out) {
    const u8 op = p[0];
    out->len = 1;
    out->op = op <= 9 ? op : (u16)TOY_OTHER;
    out->ops[0] = op;
    out->nops = 1;
    auto need = [&](u32 n) { return n <= avail; };
    const VmModule* m = c->mod;
    switch (op) {
        case 0x00: break;
        case 0x01: out->flow = FLOW_RET; break;
        case 0x02: case 0x03:
            if (!need(2)) return false;
            out->len = 2;
            out->flow = op == 2 ? FLOW_JMP : FLOW_JCC;
            out->target = rva + 2 + (i8)p[1];
            break;
        case 0x04: {                                    // call method #m of this member's type
            if (!need(2)) return false;
            out->len = 2;
            out->flow = FLOW_CALL;
            out->ops[1] = p[1];
            if (m && c->method < m->method_count) {
                const VmMethod& self = m->methods[c->method];
                if (self.type < m->type_count) {
                    const u32 id = m->types[self.type].first_method + p[1];
                    if (p[1] < m->types[self.type].method_count && id < m->method_count) out->target = m->methods[id].code;
                }
            }
            break;
        }
        case 0x05: {                                    // call an import: ref id = type.flags (first ref) + r
            if (!need(2)) return false;
            out->len = 2;
            out->flow = FLOW_CALL;
            out->flags = VMI_CALL_IMPORT;
            out->ops[1] = p[1];
            if (m && c->method < m->method_count && m->methods[c->method].type < m->type_count) {
                const u32 id = m->types[m->methods[c->method].type].flags + p[1];
                if (id < m->ref_count) out->target = m->refs[id].slot;
            }
            break;
        }
        case 0x06: {                                    // literal #s of this member's string table
            if (!need(2)) return false;
            out->len = 2;
            out->ops[1] = p[1];
            const Segment* s = toy_seg(c, rva);
            if (s && s->vsize >= 12) {
                const u8* h = c->img->mem + s->rva;
                const u32 nm = rd16(h + 4), ns = rd16(h + 6);
                const u32 at = 12 + nm * 6 + p[1] * 4u;
                if (p[1] < ns && at + 4 <= s->vsize && rd16(h + at) < s->vsize) {
                    out->ref = s->rva + rd16(h + at);
                    out->ref_kind = VACC_READ;
                }
            }
            break;
        }
        case 0x07:
            if (!need(2) || !need(2u + p[1])) return false;
            out->len = 2u + p[1];
            out->flow = FLOW_JMP_TABLE;
            out->flags = VMI_SWITCH;
            out->ops[1] = p[1];
            break;
        case 0x08: out->flow = FLOW_TRAP; break;
        case 0x09:
            if (!need(2) || !need(2u + p[1])) return false;
            out->len = 2u + p[1];
            out->flags = VMI_DATA;
            break;
        default: break;
    }
    return true;
}

u32 toy_targets(const IsaCtx* c, const VmInsn* in, Rva* out, u32 cap) {
    const u8* p = c->img->mem + in->rva;
    const u32 n = p[1];
    for (u32 k = 0; k < n && k < cap; ++k) out[k] = in->rva + in->len + (i8)p[2 + k];
    return n;
}

u32 toy_format(const IsaCtx*, const VmInsn* in, VmTokBuf* t) {
    if (in->op == TOY_OTHER) vt_put(t, VT_MNEMONIC, "op.%02X", in->ops[0]);
    else vt_put(t, VT_MNEMONIC, "%s", TOY_NAMES[in->op]);
    if (in->target != RVA_NONE) vt_addr(t, in->target);
    else if (in->ref != RVA_NONE) vt_addr(t, in->ref);
    else if (in->op == TOY_SWITCH) vt_put(t, VT_NUM, "%u", in->ops[1]);
    return t->count;
}

const char* toy_op_name(u16 op) { return op <= TOY_OTHER ? TOY_NAMES[op] : nullptr; }

const IsaDesc s_toy_isa = { ISA_TEST, "toy", 2, toy_decode, toy_format, toy_targets, toy_op_name, nullptr, nullptr };
ISA_REGISTER(s_toy_isa);

// ---- format row ----

bool toy_detect(const u8* d, u64 n) { return n >= 12 && !memcmp(d, "TOYB", 4); }
bool toy_member(const char* path) {
    const size_t n = strlen(path);
    return n > 4 && !_stricmp(path + n - 4, ".toy");
}

const char* name_at(const u8* d, u32 size, u32 off, u32* len) {
    if (off >= size) { *len = 0; return ""; }
    u32 k = 0;
    while (off + k < size && d[off + k]) ++k;
    *len = k;
    return (const char*)d + off;
}

bool toy_load(VmLoadCtx* c, Rva base, u32 size) {
    const u8* d = c->img->mem + base;
    if (size < 12) return false;
    const u32 nm = rd16(d + 4), ns = rd16(d + 6), nr = rd16(d + 8), entry = rd16(d + 10);
    if (12 + nm * 6ull + ns * 4ull + nr * 4ull > size) { vm_warn(c, "toy: tables past the end"); return false; }
    VmModule* m = c->mod;
    VmType t = vm_type_init();
    t.name = vm_intern(m, c->member ? c->member : "Toy");
    t.first_method = m->method_count;
    t.method_count = nm;
    t.flags = m->ref_count;                 // first ref of this member (the decoder's callext base)
    t.member = c->member_index;
    const u32 tid = vm_add_type(m, t);
    for (u32 i = 0; i < nm; ++i) {
        const u8* e = d + 12 + i * 6;
        VmMethod x = vm_method_init();
        u32 len;
        const char* name = name_at(d, size, rd16(e), &len);
        x.name = vm_intern(m, name, len);
        x.type = tid;
        x.isa = ISA_TEST;
        if (rd16(e + 4) && rd16(e + 2) + (u32)rd16(e + 4) <= size) {
            x.code = base + rd16(e + 2);
            x.code_size = rd16(e + 4);
        }
        const u32 id = vm_add_method(m, x);
        if (i == entry) m->entry_method = id;
    }
    const u8* st = d + 12 + nm * 6;
    for (u32 i = 0; i < ns; ++i) {
        const u32 off = rd16(st + i * 4), len = rd16(st + i * 4 + 2);
        if (off + len <= size) vm_add_string(m, VmString{ base + off, len, VSE_UTF8 });
    }
    const u8* rt = st + ns * 4;
    for (u32 i = 0; i < nr; ++i) {
        VmRef r = {};
        u32 l1, l2;
        const char* scope = name_at(d, size, rd16(rt + i * 4), &l1);
        const char* name = name_at(d, size, rd16(rt + i * 4 + 2), &l2);
        r.scope = vm_intern(m, scope, l1);
        r.name = vm_intern(m, name, l2);
        r.kind = VREF_FUNC;
        vm_add_ref(m, r);
    }
    return true;
}

const VmFormatDesc s_toy_format = { "toy", FMT_VM_TEST, ISA_TEST, VNS_PLAIN, VFF_BUNDLE, toy_detect, toy_member, toy_load };
VM_FORMAT_REGISTER(s_toy_format);

// ---- image hook (mixed image): a toy method over the first 16 bytes of a PE's entry function ----

bool g_toy_hook;
bool hook_applies(const Image* img) { return g_toy_hook && img->format == FMT_PE && img->entry != RVA_NONE; }
bool hook_load(VmLoadCtx* c) {
    VmMethod x = vm_method_init();
    x.name = vm_intern(c->mod, "il_body");
    x.code = c->img->entry;
    x.code_size = 16;
    x.isa = ISA_TEST;
    return vm_add_method(c->mod, x) != VM_NONE;
}
const VmImageHook s_toy_hook = { "toy IL", ISA_TEST, VNS_PLAIN, hook_applies, hook_load };
VM_IMAGE_HOOK_REGISTER(s_toy_hook);

// ---- building toy files ----

struct ToyM {
    const char* name;
    const u8* code;
    u16 size;
};

u8* toy_build(const ToyM* ms, u32 nm, const char* const* strs, u32 ns, const char* const* refs /* scope, name pairs */, u32 nr,
              u16 entry, u64* out_size) {
    u8 buf[4096] = {};
    memcpy(buf, "TOYB", 4);
    auto w16 = [&](u32 at, u32 v) { buf[at] = (u8)v; buf[at + 1] = (u8)(v >> 8); };
    w16(4, nm); w16(6, ns); w16(8, nr); w16(10, entry);
    u32 at = 12 + nm * 6 + ns * 4 + nr * 4;
    auto put = [&](const void* p, u32 n) { const u32 o = at; memcpy(buf + at, p, n); at += n; return o; };
    for (u32 i = 0; i < nm; ++i) {
        const u32 name = put(ms[i].name, (u32)strlen(ms[i].name) + 1);
        const u32 code = ms[i].size ? put(ms[i].code, ms[i].size) : 0;
        w16(12 + i * 6, name); w16(12 + i * 6 + 2, code); w16(12 + i * 6 + 4, ms[i].size);
    }
    for (u32 i = 0; i < ns; ++i) {
        const u32 len = (u32)strlen(strs[i]);
        const u32 o = put(strs[i], len + 1);
        w16(12 + nm * 6 + i * 4, o); w16(12 + nm * 6 + i * 4 + 2, len);
    }
    for (u32 i = 0; i < nr; ++i) {
        const u32 s = put(refs[2 * i], (u32)strlen(refs[2 * i]) + 1);
        const u32 n = put(refs[2 * i + 1], (u32)strlen(refs[2 * i + 1]) + 1);
        w16(12 + nm * 6 + ns * 4 + i * 4, s); w16(12 + nm * 6 + ns * 4 + i * 4 + 2, n);
    }
    u8* r = (u8*)malloc(at);
    memcpy(r, buf, at);
    *out_size = at;
    return r;
}

// main: ldstr 0; call 1; callext 0; jz +3; nop; jmp +1; throw; switch 2 (+0, +1); nop; data 2; ret
const u8 MAIN_CODE[] = { 0x06, 0x00, 0x04, 0x01, 0x05, 0x00, 0x03, 0x03, 0x00, 0x02, 0x01, 0x08,
                         0x07, 0x02, 0x00, 0x01, 0x00, 0x09, 0x02, 0xAA, 0xBB, 0x01 };
const u8 HELPER_CODE[] = { 0x01 };

u8* toy_main_file(u64* size, const char* helper_name = "helper") {
    const ToyM ms[] = { { "main", MAIN_CODE, sizeof(MAIN_CODE) }, { helper_name, HELPER_CODE, 1 }, { "abstract", nullptr, 0 } };
    const char* strs[] = { "hello toy" };
    const char* refs[] = { "env", "puts" };
    return toy_build(ms, 3, strs, 1, refs, 1, 0, size);
}

u32 func_named(const Analysis* a, const char* name) {
    char buf[256];
    for (u32 f = 0; f < a->func_count; ++f)
        if (!strcmp(an_func_name(a, f, buf, sizeof(buf)), name)) return f;
    return NONE;
}

bool has_xref(const Analysis* a, Rva from, Rva to, u8 kind) {
    u32 first;
    const u32 n = an_xrefs_to(a, to, &first);
    for (u32 i = 0; i < n; ++i)
        if (a->xrefs[first + i].from == from && a->xrefs[first + i].kind == kind) return true;
    return false;
}

}  // namespace

TEST(test_vm_toy_flat, "vm seam: toy ISA, flat file") {
    u64 size;
    u8* file = toy_main_file(&size);
    Program p;
    char err[256];
    if (!program_open_buffer(&p, file, size, "a.toy", err, sizeof(err))) { CHECKF(false, "open: %s", err); free(file); return; }
    const Image* img = &p.img;
    CHECK(img->format == FMT_VM_TEST && img->isa == ISA_TEST && img->layout == LAYOUT_FLAT && img->vm);
    CHECK(image_detect(file, size) == FMT_VM_TEST);
    const VmModule* m = img->vm;
    CHECK(m->method_count == 3 && m->by_code_count == 2 && m->ref_count == 1 && m->string_count == 1 && m->type_count == 1);
    const Rva main_rva = m->methods[0].code, helper_rva = m->methods[1].code;
    CHECK(img->entry == main_rva);
    CHECK(img->import_count == 1 && !strcmp(img->imports[0].name, "env.puts") && !strcmp(img->imports[0].dll, "env"));
    CHECK(img->imports[0].iat == m->refs[0].slot && m->extern_rva != RVA_NONE);
    CHECK(img->seg_count == 2 && !strcmp(img->segs[1].name, ".extern"));
    const Symbol* s = program_symbol_at(&p, helper_rva);
    CHECK(s && !strcmp(s->display, "Toy.helper") && !strcmp(s->name, "Toy.helper"));
    CHECK(vm_method_at(m, main_rva + 5) == 0 && vm_method_starting(m, helper_rva) == 1 && vm_method_at(m, 3) == VM_NONE);

    Analysis a;
    if (!analysis_run(&p, &a, nullptr)) { CHECK(false); program_close(&p); free(file); return; }
    CHECK(a.func_count == 2);
    const u32 fm = an_func_at(&a, main_rva), fh = an_func_at(&a, helper_rva);
    CHECK(fm != NONE && fh != NONE);
    if (fm != NONE && fh != NONE) {
        const Func& f = a.funcs[fm];
        CHECK(f.isa == ISA_TEST && f.end == main_rva + sizeof(MAIN_CODE) && (f.flags & FN_ENTRY));
        CHECKF(f.block_count == 6, "main has %u blocks", f.block_count);
        if (f.block_count != 6)
            for (u32 b = f.first_block; b < f.first_block + f.block_count; ++b)
                printf("    block %X size %u insns %u edges %u\n", a.blocks[b].start - main_rva, a.blocks[b].size, a.blocks[b].insn_count,
                       a.blocks[b].edge_count);
        char buf[256];
        CHECK(!strcmp(an_func_name(&a, fm, buf, sizeof(buf)), "Toy.main"));
        // jz at +6 -> +11 (taken) / +8 (fall)
        const Block& b0 = a.blocks[f.first_block];
        CHECK(b0.start == main_rva && b0.edge_count == 2);
        if (b0.edge_count == 2) {
            CHECK(a.blocks[a.edges[b0.first_edge].to].start == main_rva + 11 && a.edges[b0.first_edge].kind == EDGE_COND_TAKEN);
            CHECK(a.blocks[a.edges[b0.first_edge + 1].to].start == main_rva + 8);
        }
        // switch at +12: one case edge to +16 (+17 is inline data, not a block)
        const u32 bs = an_insn_at(&a, main_rva + 12) != NONE ? a.insns[an_insn_at(&a, main_rva + 12)].block : NONE;
        CHECK(bs != NONE && (a.blocks[bs].flags & BLK_SWITCH) && a.blocks[bs].edge_count == 1);
        CHECK(an_insn_at(&a, main_rva + 17) == NONE && (a.bytes[main_rva + 17] & BF_DATA));
        CHECK(an_insn_at(&a, main_rva + 21) != NONE && a.insns[an_insn_at(&a, main_rva + 21)].flow == FLOW_RET);
        // xrefs: call helper, call import slot, string read, jumps
        CHECK(has_xref(&a, main_rva + 2, helper_rva, XREF_CALL));
        CHECK(has_xref(&a, main_rva + 4, m->refs[0].slot, XREF_CALL));
        const Rva str = m->strings[0].rva;
        CHECK(has_xref(&a, main_rva, str, XREF_READ));
        CHECK(has_xref(&a, main_rva + 6, main_rva + 11, XREF_JUMP));
        CHECK(an_string_at(&a, str) != NONE && (a.bytes[str] & BF_STRING));
        // listing text through the ISA table and the analysis names
        an_format_insn(&a, main_rva + 2, buf, sizeof(buf));
        CHECKF(!strcmp(buf, "call Toy.helper"), "got '%s'", buf);
        an_format_insn(&a, main_rva + 4, buf, sizeof(buf));
        CHECKF(!strcmp(buf, "callext env.puts"), "got '%s'", buf);
        an_format_insn(&a, main_rva, buf, sizeof(buf));
        CHECKF(!strncmp(buf, "ldstr aHelloToy", 15), "got '%s'", buf);
        an_format_insn(&a, main_rva + 12, buf, sizeof(buf));
        CHECKF(!strcmp(buf, "switch 2"), "got '%s'", buf);
        CHECK(an_resolve(&a, "Toy.helper") == helper_rva);
    }
    analysis_free(&a);
    program_close(&p);
    free(file);
}

TEST(test_vm_toy_bundle, "vm seam: bundle image from a zip") {
    u64 sa, sb;
    u8* fa = toy_main_file(&sa);
    u8* fb = toy_main_file(&sb, "other");
    const u8 readme[] = "not code";
    const TestZipEntry es[] = { { "pkg/a.toy", fa, sa }, { "README", readme, sizeof(readme) }, { "pkg/b.toy", fb, sb } };
    u64 zsize;
    u8* zip = test_zip_build(es, 3, &zsize);
    Program p;
    char err[256];
    if (!program_open_buffer(&p, zip, zsize, "app.zip", err, sizeof(err))) { CHECKF(false, "open: %s", err); free(zip); free(fa); free(fb); return; }
    const Image* img = &p.img;
    CHECK(img->format == FMT_BUNDLE && img->layout == LAYOUT_BUNDLE && img->layout_version == VM_LAYOUT_VERSION);
    CHECK(img->seg_count == 3 && img->segs[0].long_name && !strcmp(img->segs[0].long_name, "pkg/a.toy") &&
          !strcmp(img->segs[1].long_name, "pkg/b.toy") && !strcmp(seg_display_name(&img->segs[1]), "pkg/b.toy"));
    CHECK(img->segs[0].rva == 0 && img->segs[1].rva == ((sa + 15) & ~15ull));
    CHECK(p.payload_count == 1 && p.payloads[0].kind == CT_ZIP && p.payloads[0].count == 3);
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        CHECK(a.func_count == 4 && func_named(&a, "pkg/b.toy.other") != NONE);
        const u32 f = func_named(&a, "pkg/b.toy.main");
        CHECK(f != NONE);
        if (f != NONE) {
            char buf[256];
            an_format_insn(&a, a.funcs[f].start + 2, buf, sizeof(buf));
            CHECKF(!strcmp(buf, "call pkg/b.toy.other"), "got '%s'", buf);     // member-relative operands resolved
        }
        CHECK(img->import_count == 2);
        analysis_free(&a);
    }
    program_close(&p);
    // One member as a flat file; a missing one fails.
    LoadOptions o = {};
    o.member = "pkg/b.toy";
    if (program_open_buffer(&p, zip, zsize, "app.zip", err, sizeof(err), &o)) {
        CHECK(p.img.format == FMT_VM_TEST && p.img.layout == LAYOUT_FLAT);
        program_close(&p);
    } else {
        CHECKF(false, "member: %s", err);
    }
    free(zip);
    free(fa);
    free(fb);
}

TEST(test_vm_mixed_image, "vm seam: bytecode ranges inside an x86 image") {
    char path[512];
    FILE* f = fopen(fixture_path("basic_x64_o2.exe", path, sizeof(path)), "rb");
    if (!f) { CHECK(false); return; }
    u8* d = (u8*)malloc(1 << 22);
    const u64 n = fread(d, 1, 1 << 22, f);
    fclose(f);
    g_toy_hook = true;
    Program p;
    char err[256];
    const bool opened = program_open_buffer(&p, d, n, "mixed", err, sizeof(err));
    g_toy_hook = false;
    if (!opened) { CHECKF(false, "%s", err); free(d); return; }
    const Image* img = &p.img;
    CHECK(img->isa == ISA_X64 && img->vm && img->isa_range_count == 1 && image_isa_at(img, img->entry + 3) == ISA_TEST &&
          image_isa_at(img, img->entry + 16) == ISA_X64);
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        const u32 fe = an_func_at(&a, img->entry);
        CHECK(fe != NONE && a.funcs[fe].isa == ISA_TEST && a.funcs[fe].end == img->entry + 16);
        u32 x86 = 0, toy = 0;
        for (u32 i = 0; i < a.func_count; ++i) (a.funcs[i].isa == ISA_X64 ? x86 : toy) += 1;
        CHECKF(x86 > 10 && toy == 1, "%u x86 functions, %u toy", x86, toy);
        // Tables stay consistent after the merge: blocks inside their function, instructions sorted.
        bool ok = true;
        for (u32 i = 1; i < a.insn_count; ++i) ok &= a.insns[i - 1].rva < a.insns[i].rva;
        for (u32 fi = 0; fi < a.func_count; ++fi)
            for (u32 b = a.funcs[fi].first_block; b < a.funcs[fi].first_block + a.funcs[fi].block_count; ++b) ok &= a.blocks[b].func == fi;
        for (u32 i = 0; i < a.insn_count; ++i) ok &= a.insns[i].block < a.block_count;
        CHECK(ok);
        for (u32 i = 0; i < a.insn_count; ++i)
            if (a.insns[i].rva >= img->entry && a.insns[i].rva < img->entry + 16)
                ok &= a.funcs[a.blocks[a.insns[i].block].func].isa == ISA_TEST;
        CHECK(ok);
        char buf[128];
        an_format_insn(&a, img->entry, buf, sizeof(buf));
        CHECKF(buf[0] && strncmp(buf, "push", 4) && strncmp(buf, "sub", 3), "entry formatted as x86: %s", buf);
        analysis_free(&a);
    }
    program_close(&p);
    free(d);
}

TEST(test_vm_commands, "vm seam: manifest / metadata / resources / classes / extract / members") {
    u64 sa;
    u8* fa = toy_main_file(&sa);
    const TestZipEntry inner[] = { { "x.toy", fa, sa } };
    u64 isize;
    u8* izip = test_zip_build(inner, 1, &isize);
    const TestZipEntry outer[] = { { "a.toy", fa, sa }, { "lib/inner.zip", izip, isize } };
    u64 zsize;
    u8* zip = test_zip_build(outer, 2, &zsize);
    char dir[MAX_PATH], path[MAX_PATH + 64], out_dir[MAX_PATH + 64];
    GetTempPathA(sizeof(dir), dir);
    snprintf(path, sizeof(path), "%spg_mgfound_%lu.zip", dir, GetCurrentProcessId());
    snprintf(out_dir, sizeof(out_dir), "%spg_mgfound_%lu_out", dir, GetCurrentProcessId());
    FILE* f = fopen(path, "wb");
    if (!f) { CHECK(false); return; }
    fwrite(zip, 1, zsize, f);
    fclose(f);

    CmdCtx ctx;
    ctx_init(&ctx, SRC_CLI);
    ctx.deterministic = true;
    char err[512];
    CHECKF(ctx_open(&ctx, path, nullptr, false, err, sizeof(err)), "%s", err);
    ctx.db_path[0] = 0;
    auto run = [&](const char* line, const char* expect) {
        CmdOut o;
        out_init(&o, false, 0);
        const bool ok = cmd_run_line(&ctx, line, &o);
        CHECKF(ok, "%s: %s", line, o.err);
        if (ok && expect) CHECKF(o.buf.data && strstr(o.buf.data, expect), "%s: no '%s' in:\n%s", line, expect, o.buf.data ? o.buf.data : "");
        out_free(&o);
    };
    if (ctx.prog) {
        run("manifest", "format");
        run("manifest", "bundle image");
        run("metadata", "methods");
        run("metadata methods", "a.toy.main");
        run("metadata refs --filter puts", "env.puts");
        run("metadata members", "lib/inner.zip");
        run("classes", "a.toy");
        run("funcs", "a.toy.main");
        run("disasm a.toy.main --func", "callext env.puts");
        run("imports", "env.puts");
        run("info", "contains");
        char line[1200];
        snprintf(line, sizeof(line), "members %s --member lib/inner.zip", path);
        run(line, "x.toy");
        snprintf(line, sizeof(line), "extract %s --member lib/inner.zip!x.toy --out %s/", path, out_dir);
        run(line, "wrote");
        char check[1300];
        snprintf(check, sizeof(check), "%s/x.toy", out_dir);
        FILE* x = fopen(check, "rb");
        CHECKF(x != nullptr, "extracted file missing: %s", check);
        if (x) {
            u8 head[4] = {};
            CHECK(fread(head, 1, 4, x) == 4 && !memcmp(head, "TOYB", 4));
            fclose(x);
        }
        snprintf(line, sizeof(line), "extract %s --all --out %s/all", path, out_dir);
        run(line, "wrote 2 members");
        snprintf(check, sizeof(check), "%s/all/lib/inner.zip", out_dir);
        CHECK(GetFileAttributesA(check) != INVALID_FILE_ATTRIBUTES);
        CmdOut o;
        out_init(&o, false, 0);
        snprintf(line, sizeof(line), "extract %s --member a.toy", path);
        CHECK(!cmd_run_line(&ctx, line, &o));        // --out is required
        out_free(&o);
        out_init(&o, true, 0);
        CHECK(cmd_run_line(&ctx, "manifest", &o) && o.buf.data && strstr(o.buf.data, "\"Module\""));
        out_free(&o);
    }
    ctx_free(&ctx);
    // Nested member through image_load ("outer!inner").
    Program p;
    LoadOptions lo = {};
    lo.member = "lib/inner.zip!x.toy";
    if (program_open_buffer(&p, zip, zsize, "nested", err, sizeof(err), &lo)) {
        CHECK(p.img.format == FMT_VM_TEST && p.img.member && !strcmp(p.img.member, "lib/inner.zip!x.toy"));
        program_close(&p);
    } else {
        CHECKF(false, "nested: %s", err);
    }
    lo.member = "lib/inner.zip!nope.toy";
    CHECK(!program_open_buffer(&p, zip, zsize, "nested", err, sizeof(err), &lo));
    char cmd[MAX_PATH * 2 + 32];
    snprintf(cmd, sizeof(cmd), "%s/all", out_dir);
    DeleteFileA(path);
    free(zip);
    free(izip);
    free(fa);
}

// ---- fuzz targets: the toy format (flat + bundle) ----

static u8* seed_toy(u64* size) { return toy_main_file(size); }
static u8* seed_toy_zip(u64* size) {
    u64 sa;
    u8* fa = toy_main_file(&sa);
    const TestZipEntry es[] = { { "a.toy", fa, sa }, { "b.toy", fa, sa } };
    u8* z = test_zip_build(es, 2, size);
    free(fa);
    return z;
}
FUZZ_TARGET(s_fuzz_toy, "toy bytecode", seed_toy, nullptr);
FUZZ_TARGET(s_fuzz_toy_zip, "toy bundle (zip)", seed_toy_zip, nullptr);
