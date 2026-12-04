// Signature set generation: object files / static libraries -> .pgsig. Objects are laid out by the fmt loaders
// (relocations applied, every relocated field listed in Image.fixups); each function symbol becomes a signature of
// its bytes with the relocated fields as wildcards.
#include "sig/internal.h"
#include "analysis/analysis.h"
#include "arch/arch.h"
#include "core/arena.h"
#include "core/decompress.h"
#include "core/sort.h"
#include "core/strpool.h"
#include "core/vec.h"
#include "demangle/demangle.h"
#include "fmt/archive.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct SigCand {
    u8 pat[SIG_PATTERN];
    u32 mask, key, len, mnem;
    u64 hash;
    u64 refs_hash;
    u32 name, display, lib;
    u32 first_fix, fix_count;
    u32 first_ref, ref_count;
    u16 flags;
};

}  // namespace

struct SigBuilder {
    StrPool str;
    u32 set_name;
    Arch arch;
    u8 family;
    Vec<SigCand> cands;
    Vec<u32> fixes;
    Vec<SigRef> refs;
    Arena arena;                // per-object scratch (reset per object)
    u8* body;                   // SIG_MAX_HASHED bytes: a function with its relocated bytes zeroed
    SigBuildStats st;
};

SigBuilder* sigb_create(const char* set_name) {
    SigBuilder* b = (SigBuilder*)calloc(1, sizeof(SigBuilder));
    if (!b) return nullptr;
    b->body = (u8*)malloc(SIG_MAX_HASHED);
    if (!b->body || !strpool_init(&b->str) || !arena_init(&b->arena, 8 * GiB)) {
        sigb_destroy(b);
        return nullptr;
    }
    b->set_name = strpool_intern(&b->str, set_name && set_name[0] ? set_name : "signatures");
    return b;
}

void sigb_destroy(SigBuilder* b) {
    if (!b) return;
    strpool_free(&b->str);
    vec_free(&b->cands);
    vec_free(&b->fixes);
    vec_free(&b->refs);
    arena_free(&b->arena);
    free(b->body);
    free(b);
}

// Demangled short name; x86 COFF C names lose their leading underscore like PDB publics do.
void sig_display_name(const char* raw, Arch arch, u8 family, char* out, u32 cap) {
    if (family == SIGF_COFF && arch == ARCH_X86 && raw[0] == '_' && raw[1] && !strchr(raw, '@')) {
        snprintf(out, cap, "%s", raw + 1);
        return;
    }
    const DemangleKind k = demangle_kind(raw);
    if (k != DEM_NONE && !(k == DEM_MSVC_C && family != SIGF_COFF) && demangle(raw, out, cap, DEM_NAME_ONLY | DEM_TRUNCATE))
        return;
    snprintf(out, cap, "%s", raw);
}

static u32 intern_display(SigBuilder* b, const char* raw) {
    char buf[1024];
    sig_display_name(raw, b->arch, b->family, buf, sizeof(buf));
    return strpool_intern(&b->str, buf);
}

static const ObjFixup* fixup_lower_bound(const Image* img, Rva site) {
    u32 lo = 0, hi = img->fixup_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (img->fixups[mid].site < site) lo = mid + 1;
        else hi = mid;
    }
    return img->fixups + lo;
}

// Name of an address inside a laid-out object: defined symbol or extern slot (import).
static const char* object_name_at(const Image* img, const u32* order, u32 n, Rva rva) {
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (img->syms[order[mid]].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    for (u32 i = lo; i < n && img->syms[order[i]].rva == rva; ++i)
        if (img->syms[order[i]].kind != ISYM_LABEL) return img->syms[order[i]].name;
    for (u32 i = 0; i < img->import_count; ++i)
        if (img->imports[i].iat == rva) return img->imports[i].name;
    return nullptr;
}

static const Segment* segment_of(const Image* img, Rva rva) {
    for (u32 i = 0; i < img->seg_count; ++i) {
        const Segment& s = img->segs[i];
        if (rva >= s.rva && rva - s.rva < s.vsize) return &s;
    }
    return nullptr;
}

static void add_function(SigBuilder* b, const Image* img, const u32* order, u32 n, u32 k, u32 lib) {
    const ImgSym& sym = img->syms[order[k]];
    const Segment* seg = segment_of(img, sym.rva);
    if (!seg || !(seg->flags & (SEG_EXEC | SEG_CODE)) || seg->rva + seg->file_size <= sym.rva) return;
    ++b->st.functions;
    // Extent: symbol size, else the .pdata entry, else the next symbol / end of the section data.
    Rva end = seg->rva + seg->file_size;
    if (sym.size) {
        if (sym.size < end - sym.rva) end = sym.rva + sym.size;
    } else {
        bool from_pdata = false;
        for (u32 i = 0; i < img->rtfunc_count; ++i) {
            if (img->rtfuncs[i].begin == sym.rva && img->rtfuncs[i].root == sym.rva && img->rtfuncs[i].end > sym.rva &&
                img->rtfuncs[i].end <= end) {
                end = img->rtfuncs[i].end;
                from_pdata = true;
                break;
            }
        }
        if (!from_pdata)
            for (u32 i = k + 1; i < n; ++i)
                if (img->syms[order[i]].rva > sym.rva) {
                    if (img->syms[order[i]].rva < end) end = img->syms[order[i]].rva;
                    break;
                }
    }
    // EH funclets (fin$0, filt$0, dtor$1, catch$2, unwind$3): a few generic instructions each, they match all over
    // unrelated code.
    static const char* const funclet[] = { "$fin$", "$filt$", "$dtor$", "$catch$", "$unwind$", "?fin$", "?filt$",
                                           "?dtor$", "?catch$", "?unwind$" };
    for (const char* f : funclet) {
        if (strstr(sym.name, f)) {
            ++b->st.too_short;
            return;
        }
    }
    const u8* code = img->mem + sym.rva;
    u32 len = end - sym.rva;
    if (arch_is_x86(img->arch))
        while (len && code[len - 1] == 0xCC) --len;     // inter-function padding
    if (len < 4) {
        ++b->st.too_short;
        return;
    }
    SigCand c = {};
    c.len = len;
    c.first_fix = b->fixes.count;
    c.first_ref = b->refs.count;
    u32 wild = 0;
    u8* body = b->body;
    const u32 hashed = len < SIG_MAX_HASHED ? len : SIG_MAX_HASHED;
    memcpy(body, code, hashed);
    const ObjFixup* f = fixup_lower_bound(img, sym.rva);
    const ObjFixup* fe = img->fixups + img->fixup_count;
    for (; f < fe && f->site < sym.rva + len; ++f) {
        u32 off = f->site - sym.rva;
        u32 w = f->width;
        if (!w || w > 8) continue;
        if (img->arch == ARCH_ARM64 && off + 4 <= len && (off & 3u) == 0) {
            u32 ins = 0;
            memcpy(&ins, code + off, 4);
            if ((ins & 0x7C000000u) == 0x14000000u ||           // B / BL (26-bit imm)
                (ins & 0x9F000000u) == 0x90000000u) {           // ADRP (21-bit imm)
                w = 4;
            } else if ((ins & 0x7F800000u) == 0x11000000u ||    // ADD imm12
                       (ins & 0x3B000000u) == 0x39000000u) {    // LDR / STR unsigned imm12
                off += 1;                                       // imm12 occupies bits [21:10] -> bytes [1..2]
                w = 2;
            }
        } else if (img->arch == ARCH_ARM32 && off + 4 <= len && image_isa_at(img, sym.rva + off) == ISA_ARM32) {
            u32 ins = 0;
            memcpy(&ins, code + off, 4);
            if ((ins & 0x0E000000u) == 0x0A000000u ||           // ARM B / BL (24-bit imm in bytes 0..2)
                (ins & 0x0FB00000u) == 0x03000000u) {           // ARM MOVW / MOVT (imm16 in bytes 0..2)
                w = 3;
            }
        }
        if (off + w > len) w = len - off;
        vec_push(&b->fixes, sig_fix_make(off, w, f->pcrel != 0));
        ++c.fix_count;
        wild += w;
        for (u32 i = 0; i < w && off + i < hashed; ++i) body[off + i] = 0;
        if (f->target != RVA_NONE) {
            if (const char* tn = object_name_at(img, order, n, f->target)) {
                vec_push(&b->refs, SigRef{ off, intern_display(b, tn) });
                ++c.ref_count;
            }
        }
    }
    const u32 min_fixed = arch_is_arm(img->arch) ? 4u : 5u;
    if (c.fix_count > 0xFFFF || c.ref_count > 0xFFFF || len < wild || len - wild < min_fixed) {
        b->fixes.count = c.first_fix;
        b->refs.count = c.first_ref;
        ++b->st.too_short;
        return;
    }
    const u32 plen = len < SIG_PATTERN ? len : SIG_PATTERN;
    for (u32 i = 0; i < plen; ++i) {
        c.pat[i] = body[i];
        c.mask |= 1u << i;
    }
    for (u32 i = 0; i < c.fix_count; ++i) {
        const u32 fx = b->fixes.data[c.first_fix + i];
        for (u32 j = 0; j < sig_fix_width(fx); ++j) {
            const u32 o = sig_fix_offset(fx) + j;
            if (o < plen) {
                c.mask &= ~(1u << o);
                c.pat[o] = 0;
            }
        }
    }
    if (plen >= 4 && (c.mask & 15) == 15) memcpy(&c.key, c.pat, 4);
    else c.flags |= SF_WILD_HEAD;
    c.hash = sig_body_hash(body, hashed);
    u64 rh = 0x52454653ull;
    for (u32 i = 0; i < c.ref_count; ++i) {
        const SigRef& r = b->refs.data[c.first_ref + i];
        rh = (rh ^ (u64)r.offset) * 0x100000001B3ull;
        rh = (rh ^ hash64_str(strpool_get(&b->str, r.name))) * 0x100000001B3ull;
    }
    c.refs_hash = rh;
    // Mnemonic sequence (register allocation and encodings may differ between builds; the sequence rarely does).
    u32 mh = 0x811C9DC5u;
    for (u32 off = 0; off < len;) {
        Insn in;
        const u8 isa = image_isa_at(img, sym.rva + off);
        const u32 l = arch_decode(isa, code + off, len - off, img->base, sym.rva + off, &in);
        mh = (mh ^ in.mnemonic) * 0x01000193u;
        off += l ? l : 1;
    }
    c.mnem = mh;
    c.name = strpool_intern(&b->str, sym.name);
    c.display = intern_display(b, sym.name);
    c.lib = lib;
    if (!sym.global) c.flags |= SF_LOCAL;
    if (is_noreturn_name(strpool_get(&b->str, c.display)) || is_noreturn_name(sym.name)) c.flags |= SF_NORETURN;
    vec_push(&b->cands, c);
}

static void add_image(SigBuilder* b, const Image* img, const char* source) {
    const u8 family = sig_family_of(img->format);
    if (family == SIGF_NONE ||
        (img->arch != ARCH_X86 && img->arch != ARCH_X64 && img->arch != ARCH_ARM32 && img->arch != ARCH_ARM64)) {
        ++b->st.skipped_sources;
        return;
    }
    if (!b->family) {
        b->family = family;
        b->arch = img->arch;
    } else if (family != b->family || img->arch != b->arch) {
        ++b->st.skipped_sources;
        return;
    }
    ++b->st.sources;
    // Symbols sorted by address; aliases at one address: the first global function name wins.
    const u32 n = img->sym_count;
    u32* order = (u32*)malloc((size_t)(n ? n : 1) * sizeof(u32));
    if (!order) return;
    for (u32 i = 0; i < n; ++i) order[i] = i;
    qsort_s(order, n, sizeof(u32), [](void* ctx, const void* x, const void* y) -> int {
        const ImgSym* s = (const ImgSym*)ctx;
        const ImgSym& a = s[*(const u32*)x];
        const ImgSym& c = s[*(const u32*)y];
        if (a.rva != c.rva) return a.rva < c.rva ? -1 : 1;
        if (a.kind != c.kind) return a.kind == ISYM_FUNC ? -1 : c.kind == ISYM_FUNC ? 1 : 0;
        if (a.global != c.global) return a.global ? -1 : 1;
        return *(const u32*)x < *(const u32*)y ? -1 : 1;
    }, img->syms);
    const u32 lib = strpool_intern(&b->str, source);
    for (u32 k = 0; k < n; ++k) {
        const ImgSym& s = img->syms[order[k]];
        if (s.kind != ISYM_FUNC || !s.name || !s.name[0]) continue;
        if (k && img->syms[order[k - 1]].rva == s.rva) {
            ++b->st.duplicates;
            continue;
        }
        add_function(b, img, order, n, k, lib);
    }
    free(order);
}

bool sigb_add_buffer(SigBuilder* b, const u8* data, u64 size, const char* source_name, char* err, u32 err_cap) {
    if (archive_detect(data, size)) {
        Arena list_arena;
        if (!arena_init(&list_arena, 4 * GiB)) {
            snprintf(err, err_cap, "out of memory");
            return false;
        }
        Archive ar = {};
        char e[256] = {};
        if (!archive_list(data, size, &list_arena, &ar, e, sizeof(e))) {
            snprintf(err, err_cap, "%s: %s", source_name, e);
            arena_free(&list_arena);
            return false;
        }
        for (u32 i = 0; i < ar.count; ++i) {
            const ArMember& m = ar.members[i];
            if (m.kind != ARM_COFF && m.kind != ARM_ELF && m.kind != ARM_MACHO) continue;
            if (!m.size || m.offset > size || m.size > size - m.offset) continue;
            char member[600];
            snprintf(member, sizeof(member), "%s(%s)", source_name, m.name);
            char e2[256];
            sigb_add_buffer(b, data + m.offset, m.size, member, e2, sizeof(e2));     // a bad member is skipped
        }
        arena_free(&list_arena);
        return true;
    }
    arena_reset(&b->arena);
    Image img = {};
    char e[256] = {};
    const Format f = image_detect(data, size);
    if (f != FMT_COFF_OBJ && f != FMT_ELF_REL && f != FMT_MACHO_OBJ) {
        ++b->st.skipped_sources;
        snprintf(err, err_cap, "%s: not an object file or library", source_name);
        return false;
    }
    if (!image_load(&img, &b->arena, data, size, nullptr, e, sizeof(e))) {
        ++b->st.skipped_sources;
        snprintf(err, err_cap, "%s: %s", source_name, e);
        return false;
    }
    // Members of a library are named "lib.lib(member.obj)": keep the library file name (no directories).
    const char* src = source_name;
    for (const char* p = source_name; *p && *p != '('; ++p)
        if (*p == '/' || *p == '\\') src = p + 1;
    add_image(b, &img, src);
    image_free(&img);
    return true;
}

static bool has_ext(const wchar_t* name, const wchar_t* ext) {
    const size_t n = wcslen(name), m = wcslen(ext);
    return n > m && !_wcsicmp(name + n - m, ext);
}

static bool add_file(SigBuilder* b, const char* path, char* err, u32 err_cap) {
    wchar_t w[1100];
    wide_from_utf8(w, 1100, path);
    MappedFile f;
    if (!file_map(&f, w)) {
        snprintf(err, err_cap, "%s: can't open", path);
        return false;
    }
    const bool ok = sigb_add_buffer(b, f.data, f.size, path, err, err_cap);
    file_unmap(&f);
    return ok;
}

static void add_dir(SigBuilder* b, const wchar_t* dir, u32 depth) {
    if (depth > 8) return;
    wchar_t pat[1100];
    swprintf(pat, 1100, L"%ls\\*", dir);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        wchar_t full[1100];
        swprintf(full, 1100, L"%ls\\%ls", dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            add_dir(b, full, depth + 1);
        } else if (has_ext(fd.cFileName, L".lib") || has_ext(fd.cFileName, L".a") || has_ext(fd.cFileName, L".obj") ||
                   has_ext(fd.cFileName, L".o")) {
            char u[1100], e[300];
            utf8_from_wide(u, sizeof(u), full);
            add_file(b, u, e, sizeof(e));
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

bool sigb_add_path(SigBuilder* b, const char* path, char* err, u32 err_cap) {
    wchar_t w[1100];
    wide_from_utf8(w, 1100, path);
    const DWORD attr = GetFileAttributesW(w);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        snprintf(err, err_cap, "%s: not found", path);
        return false;
    }
    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        add_dir(b, w, 0);
        return true;
    }
    return add_file(b, path, err, err_cap);
}

// ---- collisions + serialization ----

bool sigb_finish(SigBuilder* b, u8** blob, u64* size, SigBuildStats* stats, char* err, u32 err_cap) {
    *blob = nullptr;
    *size = 0;
    if (!b->family) {
        snprintf(err, err_cap, "no supported object files with functions found");
        if (stats) *stats = b->st;
        return false;
    }
    const u32 n = b->cands.count;
    const SigCand* c = b->cands.data;
    u32* order = (u32*)malloc((size_t)(n ? n : 1) * sizeof(u32));
    u8* keep = (u8*)calloc(n ? n : 1, 1);
    if (!order || !keep) {
        free(order);
        free(keep);
        snprintf(err, err_cap, "out of memory");
        return false;
    }
    for (u32 i = 0; i < n; ++i) order[i] = i;
    qsort_s(order, n, sizeof(u32), [](void* ctx, const void* x, const void* y) -> int {
        const SigCand* cs = (const SigCand*)ctx;
        const SigCand& a = cs[*(const u32*)x];
        const SigCand& d = cs[*(const u32*)y];
        if (a.len != d.len) return a.len < d.len ? -1 : 1;
        if (a.hash != d.hash) return a.hash < d.hash ? -1 : 1;
        if (a.display != d.display) return a.display < d.display ? -1 : 1;
        if ((a.flags & SF_LOCAL) != (d.flags & SF_LOCAL)) return (a.flags & SF_LOCAL) ? 1 : -1;     // globals first
        return *(const u32*)x < *(const u32*)y ? -1 : 1;
    }, b->cands.data);

    // Groups of identical bodies: one entry per name; several names stay only if their refs can tell them apart.
    u16* extra_flags = (u16*)calloc(n ? n : 1, sizeof(u16));
    for (u32 i = 0; i < n;) {
        u32 j = i + 1;
        while (j < n && c[order[j]].len == c[order[i]].len && c[order[j]].hash == c[order[i]].hash) ++j;
        u32 names = 0;
        bool refs_differ = false;
        u16 noret = 0;
        for (u32 k = i; k < j; ++k) {
            const SigCand& x = c[order[k]];
            noret |= x.flags & SF_NORETURN;
            if (k > i && x.display == c[order[k - 1]].display) {
                ++b->st.duplicates;
                continue;
            }
            keep[order[k]] = 1;
            if (names && x.refs_hash != c[order[i]].refs_hash) refs_differ = true;
            ++names;
        }
        if (names > 1) {
            if (!refs_differ || names > 16) {
                if (getenv("PG_SIG_DEBUG")) {
                    fprintf(stderr, "drop len %u:", c[order[i]].len);
                    for (u32 k = i; k < j; ++k) if (keep[order[k]]) fprintf(stderr, " %s", strpool_get(&b->str, c[order[k]].display));
                    fprintf(stderr, "\n");
                }
                for (u32 k = i; k < j; ++k) keep[order[k]] = 0;
                b->st.dropped_collisions += names;
            } else {
                for (u32 k = i; k < j; ++k)
                    if (keep[order[k]]) extra_flags[order[k]] |= SF_AMBIGUOUS;
                b->st.ambiguous += names;
            }
        } else if (names == 1) {
            for (u32 k = i; k < j; ++k)
                if (keep[order[k]]) extra_flags[order[k]] |= noret;   // a duplicate known as noreturn
        }
        i = j;
    }

    // Output order: fixed key ascending, length descending, then the wildcard-headed ones.
    u32 m = 0;
    for (u32 i = 0; i < n; ++i)
        if (keep[i]) order[m++] = i;
    qsort_s(order, m, sizeof(u32), [](void* ctx, const void* x, const void* y) -> int {
        const SigCand* cs = (const SigCand*)ctx;
        const SigCand& a = cs[*(const u32*)x];
        const SigCand& d = cs[*(const u32*)y];
        const bool wa = (a.flags & SF_WILD_HEAD) != 0, wd = (d.flags & SF_WILD_HEAD) != 0;
        if (wa != wd) return wa ? 1 : -1;
        if (a.key != d.key) return a.key < d.key ? -1 : 1;
        if (a.len != d.len) return a.len > d.len ? -1 : 1;
        if (a.hash != d.hash) return a.hash < d.hash ? -1 : 1;
        return *(const u32*)x < *(const u32*)y ? -1 : 1;
    }, b->cands.data);
    u32 nfix = 0, nref = 0, head_end = 0;
    for (u32 i = 0; i < m; ++i) {
        nfix += c[order[i]].fix_count;
        nref += c[order[i]].ref_count;
        if (!(c[order[i]].flags & SF_WILD_HEAD)) head_end = i + 1;
    }
    const u32 funcs_off = sizeof(SigHeader);
    const u64 fixes_off = funcs_off + (u64)m * sizeof(SigFunc);
    const u64 refs_off = fixes_off + (u64)nfix * 4;
    const u64 str_off = refs_off + (u64)nref * sizeof(SigRef);
    const u64 total = (str_off + b->str.size + 7) & ~7ull;
    if (total > 0x7FFFFFFFull) {
        free(order);
        free(keep);
        free(extra_flags);
        snprintf(err, err_cap, "signature set too large");
        return false;
    }
    u8* out = (u8*)calloc(1, (size_t)total);
    if (!out) {
        free(order);
        free(keep);
        free(extra_flags);
        snprintf(err, err_cap, "out of memory");
        return false;
    }
    SigHeader* h = (SigHeader*)out;
    memcpy(h->magic, "PGSIG\r\n\x1A", 8);
    h->version = SIG_VERSION;
    h->header_size = sizeof(SigHeader);
    h->arch = (u8)b->arch;
    h->family = b->family;
    h->func_count = m;
    h->funcs_off = funcs_off;
    h->fix_count = nfix;
    h->fixes_off = (u32)fixes_off;
    h->ref_count = nref;
    h->refs_off = (u32)refs_off;
    h->str_size = b->str.size;
    h->str_off = (u32)str_off;
    h->name = b->set_name;
    h->source_count = b->st.sources;
    h->dropped = b->st.dropped_collisions + b->st.too_short;
    h->head_end = head_end;
    h->total_size = (u32)total;
    SigFunc* sf = (SigFunc*)(out + funcs_off);
    u32* fx = (u32*)(out + fixes_off);
    SigRef* rf = (SigRef*)(out + refs_off);
    u32 fi = 0, ri = 0;
    for (u32 i = 0; i < m; ++i) {
        const SigCand& x = c[order[i]];
        SigFunc& o = sf[i];
        memcpy(o.pat, x.pat, SIG_PATTERN);
        o.mask = x.mask;
        o.key = x.key;
        o.len = x.len;
        o.mnem_hash = x.mnem;
        o.hash = x.hash;
        o.name = x.name;
        o.display = x.display;
        o.lib = x.lib;
        o.first_fix = fi;
        o.fix_count = (u16)x.fix_count;
        o.first_ref = ri;
        o.ref_count = (u16)x.ref_count;
        o.flags = (u16)(x.flags | extra_flags[order[i]]);
        memcpy(fx + fi, b->fixes.data + x.first_fix, (size_t)x.fix_count * 4);
        memcpy(rf + ri, b->refs.data + x.first_ref, (size_t)x.ref_count * sizeof(SigRef));
        fi += x.fix_count;
        ri += x.ref_count;
    }
    memcpy(out + str_off, b->str.data, b->str.size);
    h->crc = crc32_ieee(0, out + sizeof(SigHeader), total - sizeof(SigHeader));
    b->st.written = m;
    if (stats) *stats = b->st;
    free(order);
    free(keep);
    free(extra_flags);
    *blob = out;
    *size = total;
    return true;
}

bool sigb_write(SigBuilder* b, const char* out_path, SigBuildStats* stats, char* err, u32 err_cap) {
    u8* blob;
    u64 size;
    if (!sigb_finish(b, &blob, &size, stats, err, err_cap)) return false;
    wchar_t w[1100];
    wide_from_utf8(w, 1100, out_path);
    HANDLE h = CreateFileW(w, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    bool ok = h != INVALID_HANDLE_VALUE;
    DWORD wrote = 0;
    ok = ok && WriteFile(h, blob, (DWORD)size, &wrote, nullptr) && wrote == size;
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    free(blob);
    if (!ok) snprintf(err, err_cap, "%s: can't write", out_path);
    return ok;
}
