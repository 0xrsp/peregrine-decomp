// COFF objects (.obj, incl. /bigobj), short import objects and the coff_load entry point (objects, archives /
// .lib files). Objects are laid out like ELF objects (elf_rel.cpp): sections in order at a base (0x10000 unless
// overridden), then COMMON symbols and an "extern" area with one slot per undefined symbol; relocations are applied
// so code and data references resolve, absolute pointer relocations become pointer sites and x64 .pdata gives exact
// function extents.
#include "fmt/archive.h"
#include "fmt/ldutil.h"
#include "core/arena.h"
#include "core/vec.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

static constexpr u64 DEFAULT_BASE = 0x10000;
static constexpr u64 MAX_OBJ_SIZE = 1 * GiB;
static constexpr u32 MAX_SECTIONS = 1u << 20;
static constexpr u32 MAX_SYMS = 1u << 24;
static constexpr u32 MAX_RELOCS = 1u << 22;

static const u8 BIGOBJ_CLASSID[16] = { 0xC7, 0xA1, 0xBA, 0xD1, 0xEE, 0xBA, 0xA9, 0x4B,
                                       0xAF, 0x20, 0xFA, 0xF6, 0x6A, 0xA4, 0xDC, 0xB8 };

// ---- short import objects ---------------------------------------------------------------------------------

bool coff_parse_import(const u8* data, u64 size, ArMember* out) {
    const View v = { data, size };
    if (size < 20 || rd_u16(v, 0) != 0 || rd_u16(v, 2) != 0xFFFF || rd_u16(v, 4) != 0) return false;
    out->machine = rd_u16(v, 6);
    const u32 len = rd_u32(v, 12);
    const View body = view_sub(v, 20, len < size - 20 ? len : size - 20);
    out->imp_ordinal = rd_u16(v, 16);
    const u16 type = rd_u16(v, 18);
    out->imp_type = type & 3;
    const u32 name_type = (type >> 2) & 7;
    const char* sym = view_str(body, 0, 4096);
    if (!sym) return false;
    const char* dll = view_str(body, strlen(sym) + 1, 4096);
    out->imp_symbol = sym;
    out->imp_dll = dll ? dll : "";
    out->imp_by_ordinal = name_type == 0;
    out->imp_name = nullptr;
    if (name_type == 0) return true;
    // NAME: as is; NOPREFIX: without a leading ? @ _; UNDECORATE: also cut at the first @; EXPORTAS: own string.
    if (name_type == 4) {
        out->imp_name = dll ? view_str(body, strlen(sym) + 1 + strlen(dll) + 1, 4096) : nullptr;
        if (!out->imp_name) out->imp_name = sym;
        return true;
    }
    out->imp_name = sym;
    out->imp_name_type = (u8)name_type;
    if (name_type >= 2 && (sym[0] == '?' || sym[0] == '@' || sym[0] == '_')) out->imp_name = sym + 1;
    return true;
}

// Name an import gets: NAME_UNDECORATE also cuts the "@N" suffix (needs a copy).
static const char* import_name(Arena* arena, const ArMember* m) {
    if (!m->imp_name || m->imp_name_type != 3) return m->imp_name;
    const char* at = strchr(m->imp_name, '@');
    return at && at != m->imp_name ? arena_strdup(arena, m->imp_name, (u64)(at - m->imp_name)) : m->imp_name;
}

static bool set_arch(Image* img, u16 machine, char* err, u32 err_cap) {
    switch (machine) {
        case 0x8664: img->arch = ARCH_X64;   img->isa = ISA_X64;   img->abi = ABI_WIN64;       return true;
        case 0x014C: img->arch = ARCH_X86;   img->isa = ISA_X86;   img->abi = ABI_WIN32;       return true;
        case 0xAA64:
        case 0xA641:
        case 0xA64E: img->arch = ARCH_ARM64; img->isa = ISA_ARM64; img->abi = ABI_WIN64_ARM64; return true;
        case 0x01C4: img->arch = ARCH_ARM32; img->isa = ISA_THUMB; img->abi = ABI_WIN32_ARM;   return true;
        default:
            snprintf(err, err_cap, "unsupported COFF machine 0x%04X (only x86 / x86-64 / ARM / ARM64)", machine);
            return false;
    }
}

bool coff_import_image(Image* img, Arena* arena, const ArMember* imps, u32 count, u16 machine, char* err, u32 err_cap) {
    *img = {};
    img->entry = RVA_NONE;
    img->security_cookie = RVA_NONE;
    img->format = FMT_COFF_OBJ;
    if (!set_arch(img, machine, err, err_cap)) return false;
    const u32 ptr = arch_is_64(img->arch) ? 8 : 4;
    img->base = DEFAULT_BASE;
    img->mem_size = ld_align_up(count * ptr, 4096);
    img->mem = (u8*)VirtualAlloc(nullptr, img->mem_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    img->imports = arena_push_array<Import>(arena, count);
    img->segs = arena_push_array<Segment>(arena, 1);
    if (!img->mem || !img->imports || !img->segs) {
        image_free(img);
        snprintf(err, err_cap, "out of memory");
        return false;
    }
    img->segs[0] = { 0, count * ptr, 0, 0, SEG_READ | SEG_IDATA, {} };
    seg_set_name(&img->segs[0], ".idata");
    img->seg_count = 1;
    for (u32 i = 0; i < count; ++i) {
        Import* im = &img->imports[i];
        im->iat = i * ptr;
        im->dll = imps[i].imp_dll;
        im->name = import_name(arena, &imps[i]);
        im->ordinal = imps[i].imp_ordinal;
        im->by_ordinal = imps[i].imp_by_ordinal;
    }
    img->import_count = count;
    return true;
}

// ---- objects ----------------------------------------------------------------------------------------------

enum : u32 {
    SCN_CNT_CODE = 0x20, SCN_CNT_INIT = 0x40, SCN_CNT_UNINIT = 0x80, SCN_LNK_INFO = 0x200, SCN_LNK_REMOVE = 0x800,
    SCN_LNK_NRELOC_OVFL = 0x01000000, SCN_MEM_EXECUTE = 0x20000000, SCN_MEM_READ = 0x40000000, SCN_MEM_WRITE = 0x80000000,
    SYM_EXTERNAL = 2, SYM_STATIC = 3, SYM_LABEL = 6, SYM_FUNCTION = 101, SYM_FILE = 103, SYM_SECTION = 104,
    SYM_WEAK_EXTERNAL = 105,
};

namespace {
struct CoffSec {
    char name[64];
    u32 vaddr, raw_size, raw_ptr, reloc_ptr, nrelocs, ch;
    Rva rva;
};
}  // namespace

namespace {
struct CoffSym {
    const char* name;
    u32 value;
    i32 section;
    u16 type;
    u8 storage, naux;
};
}  // namespace

namespace {
struct CoffCtx {
    Image* img;
    Arena* arena;
    View file;
    bool bigobj;
    u32 nsec, nsyms, symsize;
    u64 symptr;
    View strtab;
    CoffSec* secs;
    u64* sym_va;
    u8* sym_mapped;
};
}  // namespace

static bool read_sym(const CoffCtx* c, u32 i, CoffSym* s) {
    const View r = view_sub(c->file, c->symptr + (u64)i * c->symsize, c->symsize);
    if (!r.p) return false;
    if (rd_u32(r, 0) == 0) s->name = view_str(c->strtab, rd_u32(r, 4), 4096);
    else s->name = arena_strdup(c->arena, (const char*)r.p, strnlen((const char*)r.p, 8));
    if (!s->name) s->name = "";
    s->value = rd_u32(r, 8);
    if (c->bigobj) {
        s->section = (i32)rd_u32(r, 12);
        s->type = rd_u16(r, 16);
        s->storage = rd_u8(r, 18);
        s->naux = rd_u8(r, 19);
    } else {
        s->section = (i16)rd_u16(r, 12);
        s->type = rd_u16(r, 14);
        s->storage = rd_u8(r, 16);
        s->naux = rd_u8(r, 17);
    }
    return true;
}

// "/123" (decimal string table offset) and bigobj "//BASE64" long section names.
static void section_name(const CoffCtx* c, const u8* raw, char* out, u32 cap) {
    char short_name[9] = {};
    memcpy(short_name, raw, 8);
    const char* s = short_name;
    if (short_name[0] == '/' && short_name[1] == '/') {
        u64 off = 0;
        for (u32 i = 2; i < 8 && short_name[i]; ++i) {
            const char ch = short_name[i];
            const u32 d = ch >= 'A' && ch <= 'Z' ? ch - 'A' : ch >= 'a' && ch <= 'z' ? ch - 'a' + 26
                        : ch >= '0' && ch <= '9' ? ch - '0' + 52 : ch == '+' ? 62 : 63;
            off = off * 64 + d;
        }
        if (const char* l = view_str(c->strtab, off, cap)) s = l;
    } else if (short_name[0] == '/' && short_name[1] >= '0' && short_name[1] <= '9') {
        if (const char* l = view_str(c->strtab, strtoul(short_name + 1, nullptr, 10), cap)) s = l;
    }
    snprintf(out, cap, "%s", s);
}

static u32 sec_align(u32 ch) {
    const u32 n = (ch >> 20) & 0xF;
    if (!n) return 16;
    const u32 a = 1u << (n - 1);
    return a > 8192 ? 8192 : a;
}

static bool laid_out(const CoffSec& s, const char* name) {
    if (s.ch & (SCN_LNK_REMOVE | SCN_LNK_INFO)) return false;
    if (!strncmp(name, ".debug$", 7) || !strncmp(name, ".debug_", 7) || !strncmp(name, ".zdebug_", 8) ||
        !strcmp(name, ".llvm_addrsig"))
        return false;
    return s.raw_size != 0;
}

static u32 relocs_count(const CoffCtx* c, const CoffSec& s, u64* first) {
    *first = s.reloc_ptr;
    u32 n = s.nrelocs;
    if ((s.ch & SCN_LNK_NRELOC_OVFL) && n == 0xFFFF) {
        n = rd_u32(c->file, s.reloc_ptr);              // the first entry's VirtualAddress holds the real count
        *first += 10;
        if (n) --n;
    }
    return n;
}

static int cmp_rtfunc(const void* a, const void* b) {
    const RtFunc* x = (const RtFunc*)a;
    const RtFunc* y = (const RtFunc*)b;
    return x->begin < y->begin ? -1 : x->begin > y->begin;
}

static i64 sign_ext(u64 v, u32 bits) {
    const u64 m = 1ull << (bits - 1);
    return (i64)(((v & ((1ull << bits) - 1)) ^ m) - m);
}

static u16 decode_thumb_mov16(u16 h1, u16 h2) {
    return (u16)(((h1 & 0x000Fu) << 12) | ((h1 & 0x0400u) << 1) | ((h2 & 0x7000u) >> 4) | (h2 & 0x00FFu));
}

static void encode_thumb_mov16(u16* h1, u16* h2, u16 imm) {
    *h1 = (u16)((*h1 & 0xFBF0u) | ((imm >> 12) & 0x000Fu) | ((imm >> 1) & 0x0400u));
    *h2 = (u16)((*h2 & 0x8F00u) | ((imm << 4) & 0x7000u) | (imm & 0x00FFu));
}

static u16 decode_arm_mov16(u32 w) {
    return (u16)(((w >> 4) & 0xF000u) | (w & 0x0FFFu));
}

static u32 encode_arm_mov16(u32 w, u16 imm) {
    return (w & 0xFFF0F000u) | (((u32)imm & 0xF000u) << 4) | ((u32)imm & 0x0FFFu);
}

static void apply_relocs(CoffCtx* c, Vec<Rva>* relocs) {
    Image* img = c->img;
    Vec<ObjFixup> fixups = {};
    const Arch arch = img->arch;
    u32 bad = 0, unsupported = 0, total = 0;
    bool truncated = false;
    for (u32 si = 0; si < c->nsec && !truncated; ++si) {
        const CoffSec& s = c->secs[si];
        if (s.rva == RVA_NONE || !s.nrelocs) continue;
        u64 at;
        const u32 n = relocs_count(c, s, &at);
        for (u32 k = 0; k < n; ++k) {
            if (total >= MAX_RELOCS) { truncated = true; break; }
            ++total;
            const View r = view_sub(c->file, at + (u64)k * 10, 10);
            if (!r.p) { ++bad; break; }
            const u32 off = rd_u32(r, 0) - s.vaddr, sym = rd_u32(r, 4);
            const u16 type = rd_u16(r, 8);
            if (type == 0) continue;

            if (arch == ARCH_ARM64) {
                // SECREL / SECREL_LOW12A / SECREL_HIGH12A / SECREL_LOW12L / TOKEN / SECTION: link-time only.
                if (type >= 0x08 && type <= 0x0D) {
                    const u32 width = type == 0x0D ? 2 : 4;
                    if ((u64)off + width <= s.raw_size && sym < c->nsyms)
                        vec_push(&fixups, ObjFixup{ s.rva + off, RVA_NONE, (u8)width, 0 });
                    continue;
                }
                u32 width = 4;
                bool pc = false, ptr_site = false;
                if (type == 0x0E) { width = 8; ptr_site = true; }                                   // ADDR64
                else if (type == 0x01 || type == 0x02 || type == 0x06 || type == 0x07) {}           // ADDR32 / ADDR32NB / PAGEOFFSET_12A/L
                else if (type == 0x03 || type == 0x04 || type == 0x05 ||
                         type == 0x0F || type == 0x10 || type == 0x11) pc = true;                   // BRANCH26/19/14 / PAGEBASE_REL21 / REL21 / REL32
                else { ++unsupported; continue; }
                if ((u64)off + width > s.raw_size || sym >= c->nsyms || !c->sym_mapped[sym]) {
                    if (sym >= c->nsyms || (u64)off + width > s.raw_size) ++bad;
                    continue;
                }
                const Rva P = s.rva + off;
                const u64 S = c->sym_va[sym];
                const u64 p_va = img->base + P;
                if (type == 0x0E) {
                    i64 A; memcpy(&A, img->mem + P, 8);
                    const u64 v = S + (u64)A;
                    memcpy(img->mem + P, &v, 8);
                } else if (type == 0x01 || type == 0x02 || type == 0x11) {
                    i32 A; memcpy(&A, img->mem + P, 4);
                    u64 v = S + (u64)(i64)A;
                    if (type == 0x02) v -= img->base;
                    else if (type == 0x11) v -= p_va + 4;
                    const u32 v32 = (u32)v;
                    memcpy(img->mem + P, &v32, 4);
                } else {
                    u32 insn; memcpy(&insn, img->mem + P, 4);
                    if (type == 0x03) {                                                             // BRANCH26: B / BL
                        const i64 A = sign_ext(insn & 0x03FFFFFFu, 26) * 4;
                        const i64 disp = (i64)(S + (u64)A - p_va);
                        insn = (insn & 0xFC000000u) | (u32)(((u64)disp >> 2) & 0x03FFFFFFu);
                    } else if (type == 0x04) {                                                      // PAGEBASE_REL21: ADRP
                        const u32 raw21 = ((insn >> 29) & 3u) | (((insn >> 5) & 0x7FFFFu) << 2);
                        const i64 A = sign_ext(raw21, 21);
                        const i64 delta = ((i64)((S + (u64)A) & ~0xFFFull) - (i64)(p_va & ~0xFFFull)) >> 12;
                        const u32 imm21 = (u32)delta & 0x1FFFFFu;
                        insn = (insn & 0x9F00001Fu) | ((imm21 & 3u) << 29) | (((imm21 >> 2) & 0x7FFFFu) << 5);
                    } else if (type == 0x05) {                                                      // REL21: ADR
                        const u32 raw21 = ((insn >> 29) & 3u) | (((insn >> 5) & 0x7FFFFu) << 2);
                        const i64 A = sign_ext(raw21, 21);
                        const u32 imm21 = (u32)(S + (u64)A - p_va) & 0x1FFFFFu;
                        insn = (insn & 0x9F00001Fu) | ((imm21 & 3u) << 29) | (((imm21 >> 2) & 0x7FFFFu) << 5);
                    } else if (type == 0x06) {                                                      // PAGEOFFSET_12A: ADD imm
                        const u32 orig = (insn >> 10) & 0xFFFu;
                        const u32 imm12 = (u32)((S + orig) & 0xFFFu);
                        insn = (insn & ~(0xFFFu << 10)) | (imm12 << 10);
                    } else if (type == 0x07) {                                                      // PAGEOFFSET_12L: LDR/STR uimm
                        u32 scale = insn >> 30;
                        if ((insn & 0x04800000u) == 0x04800000u && scale == 0) scale = 4;           // 128-bit Q load/store
                        const u32 orig = ((insn >> 10) & 0xFFFu) << scale;
                        const u32 imm12 = (u32)(((S + orig) & 0xFFFu) >> scale);
                        insn = (insn & ~(0xFFFu << 10)) | ((imm12 & 0xFFFu) << 10);
                    } else if (type == 0x0F) {                                                      // BRANCH19: B.cond / CBZ / CBNZ
                        const i64 A = sign_ext((insn >> 5) & 0x7FFFFu, 19) * 4;
                        const i64 disp = (i64)(S + (u64)A - p_va);
                        insn = (insn & ~(0x7FFFFu << 5)) | ((u32)(((u64)disp >> 2) & 0x7FFFFu) << 5);
                    } else {                                                                        // BRANCH14: TBZ / TBNZ
                        const i64 A = sign_ext((insn >> 5) & 0x3FFFu, 14) * 4;
                        const i64 disp = (i64)(S + (u64)A - p_va);
                        insn = (insn & ~(0x3FFFu << 5)) | ((u32)(((u64)disp >> 2) & 0x3FFFu) << 5);
                    }
                    memcpy(img->mem + P, &insn, 4);
                }
                if (ptr_site) vec_push(relocs, P);
                vec_push(&fixups, ObjFixup{ P, S >= img->base && S - img->base < img->mem_size ? (Rva)(S - img->base) : RVA_NONE,
                                            (u8)width, (u8)pc });
                continue;
            }

            if (arch == ARCH_ARM32) {
                if (type == 0x05 || type == 0x0E || type == 0x0F) {                                 // TOKEN / SECTION / SECREL
                    const u32 width = type == 0x0E ? 2 : 4;
                    if ((u64)off + width <= s.raw_size && sym < c->nsyms)
                        vec_push(&fixups, ObjFixup{ s.rva + off, RVA_NONE, (u8)width, 0 });
                    continue;
                }
                u32 width = 4;
                bool pc = false, ptr_site = false;
                if (type == 0x01) ptr_site = true;                                                  // ADDR32
                else if (type == 0x02) {}                                                           // ADDR32NB
                else if (type == 0x10 || type == 0x11) width = 8;                                   // MOV32A / MOV32T
                else if (type == 0x12 || type == 0x14 || type == 0x15) pc = true;                   // BRANCH20T / BRANCH24T / BLX23T
                else { ++unsupported; continue; }
                if ((u64)off + width > s.raw_size || sym >= c->nsyms || !c->sym_mapped[sym]) {
                    if (sym >= c->nsyms || (u64)off + width > s.raw_size) ++bad;
                    continue;
                }
                const Rva P = s.rva + off;
                const u64 S = c->sym_va[sym];
                const u64 p_va = img->base + P;
                if (type == 0x01 || type == 0x02) {
                    i32 A; memcpy(&A, img->mem + P, 4);
                    u64 v = S + (u64)(i64)A;
                    if (type == 0x02) v -= img->base;
                    const u32 v32 = (u32)v;
                    memcpy(img->mem + P, &v32, 4);
                } else if (type == 0x11) {                                                          // MOV32T: Thumb-2 MOVW+MOVT
                    u16 hw[4]; memcpy(hw, img->mem + P, 8);
                    const u32 orig = (u32)decode_thumb_mov16(hw[0], hw[1]) | ((u32)decode_thumb_mov16(hw[2], hw[3]) << 16);
                    const u32 val = (u32)(S + orig);
                    encode_thumb_mov16(&hw[0], &hw[1], (u16)(val & 0xFFFFu));
                    encode_thumb_mov16(&hw[2], &hw[3], (u16)(val >> 16));
                    memcpy(img->mem + P, hw, 8);
                } else if (type == 0x10) {                                                          // MOV32A: ARM MOVW+MOVT
                    u32 w[2]; memcpy(w, img->mem + P, 8);
                    const u32 orig = (u32)decode_arm_mov16(w[0]) | ((u32)decode_arm_mov16(w[1]) << 16);
                    const u32 val = (u32)(S + orig);
                    w[0] = encode_arm_mov16(w[0], (u16)(val & 0xFFFFu));
                    w[1] = encode_arm_mov16(w[1], (u16)(val >> 16));
                    memcpy(img->mem + P, w, 8);
                } else if (type == 0x12) {                                                          // BRANCH20T: Thumb-2 B<cc>.W
                    u16 hw[2]; memcpy(hw, img->mem + P, 4);
                    const u32 sb = (hw[0] >> 10) & 1u, j1 = (hw[1] >> 13) & 1u, j2 = (hw[1] >> 11) & 1u;
                    const u32 raw21 = (sb << 20) | (j2 << 19) | (j1 << 18) | ((u32)(hw[0] & 0x3Fu) << 12) | ((u32)(hw[1] & 0x7FFu) << 1);
                    const i64 A = sign_ext(raw21, 21);
                    const u32 disp = (u32)(S + (u64)A - (p_va + 4));
                    hw[0] = (u16)((hw[0] & 0xFBC0u) | (((disp >> 20) & 1u) << 10) | ((disp >> 12) & 0x3Fu));
                    hw[1] = (u16)((hw[1] & 0xD000u) | (((disp >> 18) & 1u) << 13) | (((disp >> 19) & 1u) << 11) | ((disp >> 1) & 0x7FFu));
                    memcpy(img->mem + P, hw, 4);
                } else {                                                                            // BRANCH24T (0x14) / BLX23T (0x15)
                    u16 hw[2]; memcpy(hw, img->mem + P, 4);
                    const u32 sb = (hw[0] >> 10) & 1u, j1 = (hw[1] >> 13) & 1u, j2 = (hw[1] >> 11) & 1u;
                    const u32 i1 = (~(j1 ^ sb)) & 1u, i2 = (~(j2 ^ sb)) & 1u;
                    const u32 raw25 = (sb << 24) | (i1 << 23) | (i2 << 22) | ((u32)(hw[0] & 0x3FFu) << 12) | ((u32)(hw[1] & 0x7FFu) << 1);
                    const i64 A = sign_ext(raw25, 25);
                    const u64 pc_base = type == 0x15 ? ((p_va + 4) & ~3ull) : (p_va + 4);
                    const u32 disp = (u32)(S + (u64)A - pc_base);
                    const u32 ns = (disp >> 24) & 1u, ni1 = (disp >> 23) & 1u, ni2 = (disp >> 22) & 1u;
                    const u32 nj1 = (~(ni1 ^ ns)) & 1u, nj2 = (~(ni2 ^ ns)) & 1u;
                    const u32 imm11 = type == 0x15 ? ((disp >> 1) & 0x7FEu) : ((disp >> 1) & 0x7FFu);
                    hw[0] = (u16)((hw[0] & 0xF800u) | (ns << 10) | ((disp >> 12) & 0x3FFu));
                    hw[1] = (u16)((hw[1] & 0xD000u) | (nj1 << 13) | (nj2 << 11) | imm11);
                    memcpy(img->mem + P, hw, 4);
                }
                if (ptr_site) vec_push(relocs, P);
                vec_push(&fixups, ObjFixup{ P, S >= img->base && S - img->base < img->mem_size ? (Rva)(S - img->base) : RVA_NONE,
                                            (u8)width, (u8)pc });
                continue;
            }

            // x86 / x64
            u32 width = 4;
            u64 add = 0;                    // subtracted P-relative bias (REL32_x: P + 4 + x)
            bool pc = false, rva = false, ptr_site = false;
            // SECTION (0x0A, 16-bit section index) / SECREL (0x0B, offset in the section: TLS variables): their
            // final values depend on the link, so the bytes stay as they are and only the fixup is recorded (the
            // signature generator wildcards it; the NativeAOT allocation helpers address TLS this way).
            if (type == 0x0A || type == 0x0B) {
                width = type == 0x0A ? 2 : 4;
                if ((u64)off + width <= s.raw_size && sym < c->nsyms)
                    vec_push(&fixups, ObjFixup{ s.rva + off, RVA_NONE, (u8)width, 0 });
                continue;
            }
            if (arch == ARCH_X64) {
                if (type == 1) { width = 8; ptr_site = true; }
                else if (type == 2) {}
                else if (type == 3) rva = true;
                else if (type >= 4 && type <= 9) { pc = true; add = 4 + (type - 4); }
                else { ++unsupported; continue; }
            } else {
                if (type == 6) ptr_site = true;
                else if (type == 7) rva = true;
                else if (type == 0x14) { pc = true; add = 4; }
                else { ++unsupported; continue; }
            }
            if ((u64)off + width > s.raw_size || sym >= c->nsyms || !c->sym_mapped[sym]) {
                if (sym >= c->nsyms || (u64)off + width > s.raw_size) ++bad;
                continue;
            }
            const Rva P = s.rva + off;
            i64 A = 0;
            if (width == 8) memcpy(&A, img->mem + P, 8);
            else { i32 v; memcpy(&v, img->mem + P, 4); A = v; }
            u64 v = c->sym_va[sym] + (u64)A;
            if (pc) v -= img->base + P + add;
            if (rva) v -= img->base;
            memcpy(img->mem + P, &v, width);
            if (ptr_site) vec_push(relocs, P);
            const u64 S = c->sym_va[sym];
            vec_push(&fixups, ObjFixup{ P, S >= img->base && S - img->base < img->mem_size ? (Rva)(S - img->base) : RVA_NONE,
                                        (u8)width, (u8)pc });
        }
    }
    ld_set_fixups(img, c->arena, &fixups);
    if (truncated) img_warn(img, "relocations truncated at %u", MAX_RELOCS);
    if (bad) img_warn(img, "%u malformed relocations", bad);
    if (unsupported) img_warn(img, "%u relocations of unsupported types", unsupported);
}

// x64 (12-byte) and ARM64 / ARMNT (8-byte) .pdata of the object (RVAs after relocation): exact function extents.
static void load_pdata(CoffCtx* c) {
    Image* img = c->img;
    if (img->arch != ARCH_X64 && !arch_is_arm(img->arch)) return;
    Vec<RtFunc> fns = {};
    for (u32 si = 0; si < c->nsec && fns.count < MAX_RELOCS; ++si) {
        const CoffSec& s = c->secs[si];
        if (s.rva == RVA_NONE || (strcmp(s.name, ".pdata") && strncmp(s.name, ".pdata$", 7))) continue;
        if (img->arch == ARCH_X64) {
            for (u64 off = 0; off + 12 <= s.raw_size && fns.count < MAX_RELOCS; off += 12) {
                u32 e[3];
                memcpy(e, img->mem + s.rva + off, 12);
                if (e[0] >= e[1] || e[1] > img->mem_size) continue;
                vec_push(&fns, RtFunc{ e[0], e[1], e[2], e[0] });
            }
        } else {
            const bool arm64 = img->arch == ARCH_ARM64;
            const u32 scale = arm64 ? 4 : 2;
            for (u64 off = 0; off + 8 <= s.raw_size && fns.count < MAX_RELOCS; off += 8) {
                u32 e[2];
                memcpy(e, img->mem + s.rva + off, 8);
                const Rva begin = arm64 ? e[0] : (e[0] & ~1u);
                const u32 uw = e[1];
                const u32 flag = uw & 3u;
                u32 func_len = 0;
                if (flag == 0) {
                    if (!uw || (u64)uw + 4 > img->mem_size) continue;
                    u32 xhdr = 0;
                    memcpy(&xhdr, img->mem + uw, 4);
                    func_len = (xhdr & 0x3FFFFu) * scale;
                } else if (flag == 1 || flag == 2) {
                    func_len = ((uw >> 2) & 0x7FFu) * scale;
                } else {
                    continue;
                }
                if (!func_len || begin >= img->mem_size || func_len > img->mem_size - begin) continue;
                vec_push(&fns, RtFunc{ begin, begin + func_len, uw, begin });
            }
        }
    }
    if (!fns.count) return;
    for (u32 i = 1; i < fns.count; ++i)
        if (fns.data[i].begin < fns.data[i - 1].begin) {
            qsort(fns.data, fns.count, sizeof(RtFunc), cmp_rtfunc);
            break;
        }
    img->rtfuncs = arena_push_array<RtFunc>(c->arena, fns.count);
    if (img->rtfuncs) {
        memcpy(img->rtfuncs, fns.data, (size_t)fns.count * sizeof(RtFunc));
        img->rtfunc_count = fns.count;
    }
    vec_free(&fns);
}

template <class T> static T* to_arena(Arena* arena, Vec<T>* v, u32* count) {
    *count = 0;
    T* p = v->count ? arena_push_array<T>(arena, v->count) : nullptr;
    if (p) {
        memcpy(p, v->data, (size_t)v->count * sizeof(T));
        *count = v->count;
    }
    vec_free(v);
    return p;
}

// "__imp_Foo" (x64) / "__imp__Foo@4" (x86) -> "Foo": the slot is that function's import address.
static const char* undecorated_import(Arena* arena, const char* name, bool x86) {
    if (strncmp(name, "__imp_", 6)) return name;
    const char* n = name + 6;
    if (!x86 || n[0] != '_') return n;
    ++n;
    const char* at = strchr(n, '@');
    return at ? arena_strdup(arena, n, (u64)(at - n)) : n;
}

bool coff_obj_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap) {
    *img = {};
    img->file = data;
    img->file_size = size;
    img->entry = RVA_NONE;
    img->security_cookie = RVA_NONE;
    img->format = FMT_COFF_OBJ;
    CoffCtx c = {};
    c.img = img;
    c.arena = arena;
    c.file = View{ data, size };
    if (size < 20) { snprintf(err, err_cap, "truncated COFF header"); return false; }
    u16 machine;
    u64 sec_off;
    if (rd_u16(c.file, 0) == 0 && rd_u16(c.file, 2) == 0xFFFF) {
        if (rd_u16(c.file, 4) >= 2 && size >= 56 && !memcmp(data + 12, BIGOBJ_CLASSID, 16)) {
            c.bigobj = true;
            machine = rd_u16(c.file, 6);
            c.nsec = rd_u32(c.file, 44);
            c.symptr = rd_u32(c.file, 48);
            c.nsyms = rd_u32(c.file, 52);
            c.symsize = 20;
            sec_off = 56;
        } else {
            snprintf(err, err_cap, "anonymous / LTCG COFF object (not executable code)");
            return false;
        }
    } else {
        machine = rd_u16(c.file, 0);
        c.nsec = rd_u16(c.file, 2);
        c.symptr = rd_u32(c.file, 8);
        c.nsyms = rd_u32(c.file, 12);
        c.symsize = 18;
        sec_off = 20 + (u64)rd_u16(c.file, 16);
    }
    if (!set_arch(img, machine, err, err_cap)) return false;
    const u32 ptr = arch_is_64(img->arch) ? 8 : 4;
    const u32 orig_nsyms = c.nsyms;
    if (c.nsec > MAX_SECTIONS) { img_warn(img, "%u sections, only %u read", c.nsec, MAX_SECTIONS); c.nsec = MAX_SECTIONS; }
    if (c.nsyms > MAX_SYMS) { img_warn(img, "%u symbols, only %u read", c.nsyms, MAX_SYMS); c.nsyms = MAX_SYMS; }
    if (c.symptr && (c.symptr > size || (u64)c.nsyms * c.symsize > size - c.symptr)) {
        img_warn(img, "symbol table outside the file");
        c.nsyms = c.symptr < size ? (u32)((size - c.symptr) / c.symsize) : 0;
    }
    if (!c.symptr) c.nsyms = 0;
    const u64 str_off = c.symptr + (u64)(c.symptr && (u64)orig_nsyms * c.symsize <= size - c.symptr ? orig_nsyms : c.nsyms) * c.symsize;
    if (c.nsyms) {
        const u32 str_size = rd_u32(c.file, str_off);
        c.strtab = view_sub(c.file, str_off, str_size >= 4 ? str_size : 0);
        if (!c.strtab.p) c.strtab = view_from(c.file, str_off);
    }

    // Sections and layout.
    if ((u64)c.nsec * 40 > size - (sec_off < size ? sec_off : size)) {
        img_warn(img, "section table truncated");
        c.nsec = sec_off < size ? (u32)((size - sec_off) / 40) : 0;
    }
    c.secs = arena_push_array<CoffSec>(arena, c.nsec ? c.nsec : 1);
    c.sym_va = arena_push_array<u64>(arena, c.nsyms ? c.nsyms : 1);
    c.sym_mapped = arena_push_array<u8>(arena, c.nsyms ? c.nsyms : 1);
    if (!c.secs || !c.sym_va || !c.sym_mapped) { snprintf(err, err_cap, "out of memory"); return false; }
    u64 cur = 0;
    const u64 limit = ld_span_limit(size), max_size = limit < MAX_OBJ_SIZE ? limit : MAX_OBJ_SIZE;
    for (u32 i = 0; i < c.nsec; ++i) {
        const View h = view_sub(c.file, sec_off + (u64)i * 40, 40);
        CoffSec& s = c.secs[i];
        section_name(&c, h.p, s.name, sizeof(s.name));
        s.vaddr = rd_u32(h, 12);
        s.raw_size = rd_u32(h, 16);
        s.raw_ptr = rd_u32(h, 20);
        s.reloc_ptr = rd_u32(h, 24);
        s.nrelocs = rd_u16(h, 32);
        s.ch = rd_u32(h, 36);
        s.rva = RVA_NONE;
        if (!laid_out(s, s.name)) continue;
        const u32 a = sec_align(s.ch);
        const u64 at = (cur + a - 1) & ~(u64)(a - 1);
        if (at + s.raw_size > max_size) { img_warn(img, "section %s beyond 0x%llX bytes not laid out", s.name, (unsigned long long)max_size); continue; }
        s.rva = (Rva)at;
        cur = at + s.raw_size;
    }

    // Undefined symbols -> extern slots, COMMON (undefined with a size) -> common area.
    u32 ext_n = 0;
    u64 common = 0;
    for (u32 i = 0; i < c.nsyms; ++i) {
        CoffSym s;
        if (!read_sym(&c, i, &s)) break;
        if (s.section == 0 && (s.storage == SYM_EXTERNAL || s.storage == SYM_WEAK_EXTERNAL) && s.name[0]) {
            if (s.value && s.storage == SYM_EXTERNAL) common = ((common + 15) & ~15ull) + (s.value < (1u << 26) ? s.value : (1u << 26));
            else ++ext_n;
        }
        i += s.naux;
    }
    cur = (cur + 15) & ~15ull;
    const Rva common_at = (Rva)cur;
    cur += common;
    cur = (cur + 15) & ~15ull;
    const Rva ext_at = (Rva)cur;
    cur += (u64)ext_n * ptr;
    if (cur > max_size) { snprintf(err, err_cap, "object too large to lay out"); return false; }
    img->base = opts && opts->has_base ? opts->base : DEFAULT_BASE;
    if (!arch_is_64(img->arch) && img->base + cur > 0xFFFFFFFFull) {
        snprintf(err, err_cap, "base leaves no room for the object");
        return false;
    }
    img->mem_size = ld_align_up((u32)cur, 4096);
    if (!img->mem_size) img->mem_size = 4096;
    img->mem = (u8*)VirtualAlloc(nullptr, img->mem_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!img->mem) { snprintf(err, err_cap, "out of memory for a 0x%X byte object", img->mem_size); return false; }

    Vec<Segment> segs = {};
    for (u32 i = 0; i < c.nsec; ++i) {
        const CoffSec& s = c.secs[i];
        if (s.rva == RVA_NONE) continue;
        u32 file_size = 0;
        if (!(s.ch & SCN_CNT_UNINIT) && s.raw_ptr) {
            const View d = view_sub(c.file, s.raw_ptr, s.raw_size);
            if (d.p) { memcpy(img->mem + s.rva, d.p, d.n); file_size = s.raw_size; }
            else img_warn(img, "section %s outside the file", s.name);
        }
        Segment* g = vec_push(&segs);
        if (!g) break;
        g->rva = s.rva;
        g->vsize = s.raw_size;
        g->file_off = file_size ? s.raw_ptr : 0;
        g->file_size = file_size;
        g->flags = ((s.ch & SCN_MEM_READ) ? SEG_READ : 0) | ((s.ch & SCN_MEM_WRITE) ? SEG_WRITE : 0) |
                   (file_size && (s.ch & SCN_MEM_EXECUTE) ? SEG_EXEC : 0) | (file_size && (s.ch & SCN_CNT_CODE) ? SEG_CODE : 0) |
                   ((s.ch & SCN_CNT_INIT) ? SEG_IDATA : 0) | ((s.ch & SCN_CNT_UNINIT) ? SEG_UDATA : 0);
        seg_set_name(g, s.name);
    }
    if (common) { Segment g = { common_at, (u32)common, 0, 0, SEG_READ | SEG_WRITE | SEG_UDATA, {} }; seg_set_name(&g, "COMMON"); vec_push(&segs, g); }
    if (ext_n) { Segment g = { ext_at, ext_n * ptr, 0, 0, SEG_READ | SEG_IDATA, {} }; seg_set_name(&g, "extern"); vec_push(&segs, g); }
    img->segs = arena_push_array<Segment>(arena, segs.count ? segs.count : 1);
    if (img->segs && segs.count) { memcpy(img->segs, segs.data, (size_t)segs.count * sizeof(Segment)); img->seg_count = segs.count; }
    vec_free(&segs);

    // Symbols: addresses for relocations, image symbols, imports.
    Vec<ImgSym> syms = {};
    Vec<Import> imports = {};
    Vec<Rva> relocs = {};
    u32 ext_i = 0;
    common = 0;
    const bool x86 = img->arch == ARCH_X86;
    for (u32 i = 0; i < c.nsyms; ++i) {
        CoffSym s;
        if (!read_sym(&c, i, &s)) break;
        u64 va = 0;
        bool mapped = false;
        if (s.section > 0 && (u32)s.section <= c.nsec && c.secs[s.section - 1].rva != RVA_NONE) {
            const CoffSec& sec = c.secs[s.section - 1];
            va = img->base + sec.rva + s.value;
            mapped = s.value <= sec.raw_size;
            const bool section_sym = s.storage == SYM_STATIC && s.value == 0 && s.naux && !strcmp(s.name, sec.name);
            const bool code = (sec.ch & SCN_CNT_CODE) != 0;
            if (mapped && !section_sym && s.name[0] && s.name[0] != '$' && s.name[0] != '.' &&
                (s.storage == SYM_EXTERNAL || s.storage == SYM_STATIC || s.storage == SYM_FUNCTION)) {
                const bool func = (s.type >> 4) == 2 || (code && s.storage == SYM_EXTERNAL);
                vec_push(&syms, ImgSym{ (Rva)(va - img->base), 0, s.name, (u8)(func ? ISYM_FUNC : code ? ISYM_LABEL : ISYM_DATA),
                                        (u8)(s.storage == SYM_EXTERNAL) });
            }
        } else if (s.section == 0 && (s.storage == SYM_EXTERNAL || s.storage == SYM_WEAK_EXTERNAL) && s.name[0]) {
            if (s.value && s.storage == SYM_EXTERNAL) {
                common = (common + 15) & ~15ull;
                va = img->base + common_at + common;
                common += s.value < (1u << 26) ? s.value : (1u << 26);
                vec_push(&syms, ImgSym{ (Rva)(va - img->base), s.value, s.name, ISYM_DATA, 1 });
            } else {
                const Rva slot = ext_at + ext_i++ * ptr;
                va = img->base + slot;
                Import im = {};
                im.iat = slot;
                im.dll = "";
                im.name = undecorated_import(arena, s.name, x86);
                vec_push(&imports, im);
            }
            mapped = true;
        } else if (s.section == -1) {
            va = s.value;
        }
        if (i < c.nsyms) { c.sym_va[i] = va; c.sym_mapped[i] = mapped; }
        i += s.naux;
    }
    apply_relocs(&c, &relocs);
    load_pdata(&c);
    relocs.count = ld_sort_unique(relocs.data, relocs.count);
    img->syms = to_arena(arena, &syms, &img->sym_count);
    img->imports = to_arena(arena, &imports, &img->import_count);
    img->relocs = to_arena(arena, &relocs, &img->reloc_count);
    return true;
}

bool coff_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap) {
    if (archive_detect(data, size)) return archive_load(img, arena, data, size, opts, err, err_cap);
    ArMember imp = {};
    if (coff_parse_import(data, size, &imp)) return coff_import_image(img, arena, &imp, 1, imp.machine, err, err_cap);
    return coff_obj_load(img, arena, data, size, opts, err, err_cap);
}
