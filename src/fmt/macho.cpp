// Mach-O loader (DESIGN.md §6.10): fat slices, load commands, segment / section layout, nlist symbols, entry,
// exports trie, function starts, compact unwind, data in code. Fixups and relocations: macho_fixups.cpp;
// ObjC metadata: macho_objc.cpp. Every offset comes from the file and is checked before use.
#include "fmt/macho_internal.h"
#include "fmt/ldutil.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

static constexpr u32 MAX_CMDS = 1u << 16;
static constexpr u32 MAX_SECTS = 1u << 14;
static constexpr u32 MAX_SYMS = 1u << 24;
static constexpr u32 MAX_UNWIND = 1u << 20;
static constexpr u64 MAX_SPAN = 0xFFFFF000ull;      // Rva is u32: the mapped span must fit in 4 GiB
static constexpr u32 MAX_FAT_ARCHS = 64;
enum : u32 { CPU_TYPE_ARM = 12, CPU_TYPE_ARM64 = 0x0100000C };
static constexpr u16 N_ARM_THUMB_DEF = 0x0008;

enum : u32 {
    LC_SEGMENT = 0x1, LC_SYMTAB = 0x2, LC_THREAD = 0x4, LC_UNIXTHREAD = 0x5, LC_DYSYMTAB = 0xB, LC_LOAD_DYLIB = 0xC,
    LC_ID_DYLIB = 0xD, LC_LOAD_DYLINKER = 0xE, LC_ROUTINES = 0x11, LC_SEGMENT_64 = 0x19, LC_ROUTINES_64 = 0x1A,
    LC_UUID = 0x1B, LC_CODE_SIGNATURE = 0x1D, LC_LAZY_LOAD_DYLIB = 0x20, LC_DYLD_INFO = 0x22,
    LC_VERSION_MIN_MACOSX = 0x24, LC_VERSION_MIN_IPHONEOS = 0x25, LC_FUNCTION_STARTS = 0x26, LC_DATA_IN_CODE = 0x29,
    LC_VERSION_MIN_TVOS = 0x2F, LC_VERSION_MIN_WATCHOS = 0x30, LC_BUILD_VERSION = 0x32,
    LC_REQ_DYLD = 0x80000000u, LC_LOAD_WEAK_DYLIB = 0x18 | LC_REQ_DYLD, LC_RPATH = 0x1C | LC_REQ_DYLD,
    LC_REEXPORT_DYLIB = 0x1F | LC_REQ_DYLD, LC_DYLD_INFO_ONLY = 0x22 | LC_REQ_DYLD,
    LC_LOAD_UPWARD_DYLIB = 0x23 | LC_REQ_DYLD, LC_MAIN = 0x28 | LC_REQ_DYLD,
    LC_DYLD_EXPORTS_TRIE = 0x33 | LC_REQ_DYLD, LC_DYLD_CHAINED_FIXUPS = 0x34 | LC_REQ_DYLD,
};

void mwarn(Image* img, const char* fmt, ...) {
    const size_t len = strlen(img->warnings);
    if (len + 4 >= sizeof(img->warnings)) return;
    char* p = img->warnings + len;
    size_t cap = sizeof(img->warnings) - len;
    if (len) { memcpy(p, "; ", 2); p += 2; cap -= 2; }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(p, cap, fmt, ap);
    va_end(ap);
}

static u32 be32(const u8* p) { return (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3]; }
static u64 be64(const u8* p) { return (u64)be32(p) << 32 | be32(p + 4); }

const char* macho_cpu_name(u32 t, u32 s) {
    switch (t) {
        case CPU_TYPE_X86: return "i386";
        case CPU_TYPE_X86_64: return (s & 0xFFFFFF) == 8 ? "x86_64h" : "x86_64";
        case 12: return "arm";
        case 0x0100000C: return (s & 0xFFFFFF) == 2 ? "arm64e" : "arm64";
        case 0x0200000C: return "arm64_32";
        case 18: return "ppc";
        case 0x01000012: return "ppc64";
        default: return "unknown";
    }
}

const char* macho_cmd_name(u32 cmd) {
    switch (cmd) {
        case LC_SEGMENT: return "LC_SEGMENT";
        case LC_SYMTAB: return "LC_SYMTAB";
        case LC_THREAD: return "LC_THREAD";
        case LC_UNIXTHREAD: return "LC_UNIXTHREAD";
        case LC_DYSYMTAB: return "LC_DYSYMTAB";
        case LC_LOAD_DYLIB: return "LC_LOAD_DYLIB";
        case LC_ID_DYLIB: return "LC_ID_DYLIB";
        case LC_LOAD_DYLINKER: return "LC_LOAD_DYLINKER";
        case 0xF: return "LC_ID_DYLINKER";
        case LC_ROUTINES: return "LC_ROUTINES";
        case LC_SEGMENT_64: return "LC_SEGMENT_64";
        case LC_ROUTINES_64: return "LC_ROUTINES_64";
        case LC_UUID: return "LC_UUID";
        case LC_CODE_SIGNATURE: return "LC_CODE_SIGNATURE";
        case 0x1E: return "LC_SEGMENT_SPLIT_INFO";
        case LC_LAZY_LOAD_DYLIB: return "LC_LAZY_LOAD_DYLIB";
        case 0x21: return "LC_ENCRYPTION_INFO";
        case LC_DYLD_INFO: return "LC_DYLD_INFO";
        case LC_VERSION_MIN_MACOSX: return "LC_VERSION_MIN_MACOSX";
        case 0x25: return "LC_VERSION_MIN_IPHONEOS";
        case LC_FUNCTION_STARTS: return "LC_FUNCTION_STARTS";
        case 0x27: return "LC_DYLD_ENVIRONMENT";
        case LC_DATA_IN_CODE: return "LC_DATA_IN_CODE";
        case 0x2A: return "LC_SOURCE_VERSION";
        case 0x2B: return "LC_DYLIB_CODE_SIGN_DRS";
        case 0x2C: return "LC_ENCRYPTION_INFO_64";
        case 0x2D: return "LC_LINKER_OPTION";
        case 0x2E: return "LC_LINKER_OPTIMIZATION_HINT";
        case LC_BUILD_VERSION: return "LC_BUILD_VERSION";
        case 0x31: return "LC_NOTE";
        case LC_LOAD_WEAK_DYLIB: return "LC_LOAD_WEAK_DYLIB";
        case LC_RPATH: return "LC_RPATH";
        case LC_REEXPORT_DYLIB: return "LC_REEXPORT_DYLIB";
        case LC_DYLD_INFO_ONLY: return "LC_DYLD_INFO_ONLY";
        case LC_LOAD_UPWARD_DYLIB: return "LC_LOAD_UPWARD_DYLIB";
        case LC_MAIN: return "LC_MAIN";
        case LC_DYLD_EXPORTS_TRIE: return "LC_DYLD_EXPORTS_TRIE";
        case LC_DYLD_CHAINED_FIXUPS: return "LC_DYLD_CHAINED_FIXUPS";
        case 0x80000035u: return "LC_FILESET_ENTRY";
        default: return nullptr;
    }
}

u32 macho_list_slices(const u8* data, u64 size, MachoSlice* out, u32 cap) {
    if (size < 28) return 0;
    const u32 m = rd32(data);
    if (m == 0xFEEDFACE || m == 0xFEEDFACF) {
        if (cap) out[0] = { rd32(data + 4), rd32(data + 8), 0, size, macho_cpu_name(rd32(data + 4), rd32(data + 8)) };
        return 1;
    }
    const u32 bm = be32(data);
    if (bm != 0xCAFEBABE && bm != 0xCAFEBABF) return 0;
    const bool fat64 = bm == 0xCAFEBABF;
    const u32 n = be32(data + 4);
    const u32 esz = fat64 ? 32 : 20;
    if (n == 0 || n > MAX_FAT_ARCHS || 8 + (u64)n * esz > size) return 0;    // also rejects Java class files
    u32 count = 0;
    for (u32 i = 0; i < n; ++i) {
        const u8* p = data + 8 + (u64)i * esz;
        const u64 off = fat64 ? be64(p + 8) : be32(p + 8);
        const u64 len = fat64 ? be64(p + 16) : be32(p + 12);
        if (off > size || len > size - off || len < 28) continue;
        if (count < cap) out[count] = { be32(p), be32(p + 4), off, len, macho_cpu_name(be32(p), be32(p + 4)) };
        ++count;
    }
    return count;
}

bool macho_thin_uuid(const u8* d, u64 size, u8 out[16]) {
    if (size < 32) return false;
    const u32 m = rd32(d);
    if (m != 0xFEEDFACE && m != 0xFEEDFACF) return false;
    u64 off = m == 0xFEEDFACF ? 32 : 28;
    const u32 ncmds = rd32(d + 16);
    for (u32 i = 0; i < ncmds && i < MAX_CMDS && off + 8 <= size; ++i) {
        const u32 cmd = rd32(d + off), cmdsize = rd32(d + off + 4);
        if (cmdsize < 8 || cmdsize > size - off) return false;
        if (cmd == LC_UUID && cmdsize >= 24) { memcpy(out, d + off + 8, 16); return true; }
        off += cmdsize;
    }
    return false;
}

bool macho_uuid_slice(const u8* data, u64 size, const u8 uuid[16], u64* off, u64* len) {
    MachoSlice sl[MAX_FAT_ARCHS];
    const u32 n = macho_list_slices(data, size, sl, MAX_FAT_ARCHS);
    for (u32 i = 0; i < n && i < MAX_FAT_ARCHS; ++i) {
        u8 u[16];
        if (macho_thin_uuid(data + sl[i].offset, sl[i].size, u) && !memcmp(u, uuid, 16)) {
            *off = sl[i].offset;
            *len = sl[i].size;
            return true;
        }
    }
    return false;
}

// ---- small helpers shared by the loader files ----

u64 read_uleb(const u8** pp, const u8* end, bool* ok) {
    const u8* p = *pp;
    u64 v = 0;
    u32 shift = 0;
    while (p < end) {
        const u8 b = *p++;
        if (shift < 64) v |= (u64)(b & 0x7F) << shift;
        shift += 7;
        if (!(b & 0x80)) { *pp = p; return v; }
    }
    *ok = false;
    *pp = end;
    return 0;
}

i64 read_sleb(const u8** pp, const u8* end, bool* ok) {
    const u8* p = *pp;
    i64 v = 0;
    u32 shift = 0;
    u8 b = 0;
    while (p < end) {
        b = *p++;
        if (shift < 64) v |= (i64)((u64)(b & 0x7F) << shift);
        shift += 7;
        if (!(b & 0x80)) {
            if (shift < 64 && (b & 0x40)) v |= (i64)(~0ull << shift);
            *pp = p;
            return v;
        }
    }
    *ok = false;
    *pp = end;
    return 0;
}

const char* mem_cstr(const Image* img, Rva rva, u32 max) {
    if (rva >= img->mem_size) return nullptr;
    const u64 avail = img->mem_size - rva;
    const char* s = (const char*)img->mem + rva;
    return memchr(s, 0, avail < max ? avail : max) ? s : nullptr;
}

const char* strtab_name(const MachoLoader* L, u32 strx) {
    if (strx >= L->strsize) return nullptr;
    const char* s = (const char*)L->d + L->stroff + strx;
    return memchr(s, 0, L->strsize - strx) ? s : nullptr;
}

bool nlist_at(const MachoLoader* L, u32 i, NList* out) {
    if (i >= L->nsyms) return false;
    const u8* p = L->d + L->symoff + (u64)i * (L->is64 ? 16 : 12);
    out->strx = rd32(p);
    out->type = p[4];
    out->sect = p[5];
    out->desc = rd16(p + 6);
    out->value = L->is64 ? rd64(p + 8) : rd32(p + 8);
    return true;
}

const char* sym_name(const MachoLoader* L, u32 i) {
    NList n;
    return nlist_at(L, i, &n) ? strtab_name(L, n.strx) : nullptr;
}

const char* dylib_name(const MachoLoader* L, i32 ord) {
    if (ord > 0 && (u32)ord <= L->mi->dylib_count) return L->mi->dylibs[ord - 1].leaf;
    if (ord == 0) return "self";
    if (ord == -1) return "main-executable";
    if (ord == -2) return "flat-namespace";
    if (ord == -3) return "weak";
    return "?";
}

void add_sym(MachoLoader* L, Rva rva, const char* raw, u8 kind, u8 global, bool strip) {
    if (!raw || !raw[0] || rva == RVA_NONE || rva >= L->img->mem_size) return;
    SymRec* r = vec_push(&L->syms);
    if (!r) return;
    r->s = { rva, 0, strip ? display_name(raw) : raw, kind, global };
    r->raw = raw;
}

void add_import(MachoLoader* L, Rva slot, const char* raw, const char* dll) {
    if (!raw || slot == RVA_NONE || slot >= L->img->mem_size) return;
    Import* im = vec_push(&L->imports);
    if (!im) return;
    im->iat = slot;
    im->dll = dll ? dll : "";
    im->name = display_name(raw);
}

const MachoSection* section_named(const MachoInfo* mi, const char* sect, const char* seg) {
    for (u32 i = 0; i < mi->sect_count; ++i) {
        const MachoSection* s = &mi->sects[i];
        if (s->rva != RVA_NONE && !strcmp(s->sectname, sect) && (!seg || !strcmp(s->segname, seg))) return s;
    }
    return nullptr;
}

const ObjcRef* macho_objc_ref_at(const MachoInfo* mi, Rva slot) {
    u32 lo = 0, hi = mi->objc_ref_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (mi->objc_refs[mid].slot < slot) lo = mid + 1;
        else hi = mid;
    }
    return lo < mi->objc_ref_count && mi->objc_refs[lo].slot == slot ? &mi->objc_refs[lo] : nullptr;
}

template <class T> static T* to_arena(Arena* a, const Vec<T>& v) {
    if (!v.count) return nullptr;
    T* p = arena_push_array<T>(a, v.count);
    if (p) memcpy(p, v.data, (size_t)v.count * sizeof(T));
    return p;
}

static void copy_name16(char* dst, const u8* src) {
    memcpy(dst, src, 16);
    dst[16] = 0;
}

// lc_str inside a load command: offset `str_off` from the command start, NUL-terminated within the command.
static const char* lc_str(MachoLoader* L, u32 cmd_off, u32 cmdsize, u32 str_off) {
    if (str_off >= cmdsize) return nullptr;
    const char* s = (const char*)L->d + cmd_off + str_off;
    const void* nul = memchr(s, 0, cmdsize - str_off);
    if (!nul) return nullptr;
    return arena_strdup(L->arena, s, (u64)((const char*)nul - s));
}

static const char* path_leaf(const char* path) {
    if (!path) return "?";
    const char* leaf = strrchr(path, '/');
    leaf = leaf ? leaf + 1 : path;
    return leaf[0] ? leaf : path;
}

// ---- load commands ----

namespace {
struct CmdTables {
    Vec<MachoLoadCmd> cmds;
    Vec<MachoSegment> segs;
    Vec<MachoSection> sects;
    Vec<MachoDylib> dylibs;
    Vec<const char*> rpaths;
};
}  // namespace

static void parse_segment(MachoLoader* L, CmdTables* t, u32 off, u32 cmdsize, bool seg64) {
    const u32 hsz = seg64 ? 72 : 56, ssz = seg64 ? 80 : 68;
    if (cmdsize < hsz) { mwarn(L->img, "short segment command"); return; }
    const u8* p = L->d + off;
    MachoSegment sg = {};
    copy_name16(sg.name, p + 8);
    if (seg64) {
        sg.vmaddr = rd64(p + 24); sg.vmsize = rd64(p + 32); sg.fileoff = rd64(p + 40); sg.filesize = rd64(p + 48);
        sg.maxprot = rd32(p + 56); sg.initprot = rd32(p + 60);
    } else {
        sg.vmaddr = rd32(p + 24); sg.vmsize = rd32(p + 28); sg.fileoff = rd32(p + 32); sg.filesize = rd32(p + 36);
        sg.maxprot = rd32(p + 40); sg.initprot = rd32(p + 44);
    }
    u32 nsects = rd32(p + hsz - 8);
    sg.flags = rd32(p + hsz - 4);
    if (nsects > (cmdsize - hsz) / ssz) { mwarn(L->img, "segment %s: section count past its command", sg.name); nsects = (cmdsize - hsz) / ssz; }
    if (t->sects.count + nsects > MAX_SECTS) { mwarn(L->img, "too many sections"); nsects = 0; }
    sg.first_sect = t->sects.count;
    sg.sect_count = nsects;
    const u32 seg_index = t->segs.count;
    for (u32 i = 0; i < nsects; ++i) {
        const u8* s = p + hsz + i * ssz;
        MachoSection* sc = vec_push(&t->sects);
        if (!sc) return;
        copy_name16(sc->sectname, s);
        copy_name16(sc->segname, s + 16);
        u32 q;
        if (seg64) { sc->addr = rd64(s + 32); sc->size = rd64(s + 40); q = 48; }
        else { sc->addr = rd32(s + 32); sc->size = rd32(s + 36); q = 40; }
        sc->offset = rd32(s + q); sc->align = rd32(s + q + 4); sc->reloff = rd32(s + q + 8);
        sc->nreloc = rd32(s + q + 12); sc->flags = rd32(s + q + 16); sc->reserved1 = rd32(s + q + 20);
        sc->reserved2 = rd32(s + q + 24);
        sc->rva = RVA_NONE;
        sc->seg = seg_index;
    }
    vec_push(&t->segs, sg);
}

// Thread state in LC_UNIXTHREAD: rip/eip (x86), pc at word 64 / offset 256 (ARM64), pc at word 15 / offset 60 (ARM32).
static void parse_thread(MachoLoader* L, u64 off, u32 cmdsize) {
    u64 at = 8;
    while (at + 8 <= cmdsize) {
        u32 flavor = rd32(L->d + off + at);
        u32 count = rd32(L->d + off + at + 4);           // in u32 words
        u64 state = at + 8;
        if (count > (cmdsize - state) / 4) break;
        const u64 end = state + (u64)count * 4;
        if (L->img->arch == ARCH_ARM64) {
            if (flavor == 6 && end >= state + 264) {     // ARM_THREAD_STATE64: pc at offset 256 (word 64)
                L->thread_pc = rd64(L->d + off + state + 256);
                L->has_thread = true;
            }
        } else if (L->img->arch == ARCH_ARM32) {
            if (flavor == 1 && end >= state + 16 * 4) {  // ARM_THREAD_STATE: pc at offset 60 (word 15)
                u64 pc = rd32(L->d + off + state + 15 * 4);
                if (end >= state + 17 * 4 && (rd32(L->d + off + state + 16 * 4) & 0x20u)) pc |= 1u;  // CPSR.T
                L->thread_pc = pc;
                L->has_thread = true;
            }
        } else {
            if (flavor == 7 && count >= 2) {             // x86_THREAD_STATE: { flavor, count } header + state
                flavor = rd32(L->d + off + state);
                state += 8;
            }
            if (flavor == 4 && end >= state + 17 * 8) { L->thread_pc = rd64(L->d + off + state + 16 * 8); L->has_thread = true; }
            if (flavor == 1 && end >= state + 11 * 4) { L->thread_pc = rd32(L->d + off + state + 10 * 4); L->has_thread = true; }
        }
        at = end;
    }
}

static bool linkedit_ok(MachoLoader* L, const u8* p, u32* off, u32* size, const char* what) {
    *off = rd32(p + 8);
    *size = rd32(p + 12);
    if (in_slice(L, *off, *size)) return true;
    mwarn(L->img, "%s outside the file", what);
    *off = *size = 0;
    return false;
}

static void parse_commands(MachoLoader* L, CmdTables* t, u32 hdr_size, u32 ncmds, u32 sizeofcmds) {
    u64 end = L->hdr_off + hdr_size + sizeofcmds;
    if (end > L->size) { mwarn(L->img, "load commands past the end of the file"); end = L->size; }
    if (end > 0xFFFFFFFFull) end = 0xFFFFFFFFull;
    if (ncmds > MAX_CMDS) { mwarn(L->img, "%u load commands, only %u read", ncmds, MAX_CMDS); ncmds = MAX_CMDS; }
    u64 off = L->hdr_off + hdr_size;
    for (u32 i = 0; i < ncmds; ++i) {
        if (off > end || end - off < 8) { mwarn(L->img, "load command %u past sizeofcmds", i); break; }
        const u8* p = L->d + off;
        const u32 cmd = rd32(p), cmdsize = rd32(p + 4);
        if (cmdsize < 8 || cmdsize > end - off) { mwarn(L->img, "bad size of load command %u", i); break; }
        vec_push(&t->cmds, MachoLoadCmd{ cmd, cmdsize, (u32)off });
        switch (cmd) {
            case LC_SEGMENT: parse_segment(L, t, (u32)off, cmdsize, false); break;
            case LC_SEGMENT_64: parse_segment(L, t, (u32)off, cmdsize, true); break;
            case LC_SYMTAB:
                if (cmdsize < 24) break;
                L->symoff = rd32(p + 8); L->nsyms = rd32(p + 12); L->stroff = rd32(p + 16); L->strsize = rd32(p + 20);
                break;
            case LC_DYSYMTAB:
                if (cmdsize < 80) break;
                L->indirectoff = rd32(p + 56); L->nindirect = rd32(p + 60);
                L->extreloff = rd32(p + 64); L->nextrel = rd32(p + 68);
                L->locreloff = rd32(p + 72); L->nlocrel = rd32(p + 76);
                break;
            case LC_DYLD_INFO:
            case LC_DYLD_INFO_ONLY:
                if (cmdsize < 48) break;
                for (u32 k = 0; k < 10; ++k) L->dyld_info[k] = rd32(p + 8 + k * 4);
                for (u32 k = 0; k < 10; k += 2)
                    if (!in_slice(L, L->dyld_info[k], L->dyld_info[k + 1])) {
                        mwarn(L->img, "dyld info stream %u outside the file", k / 2);
                        L->dyld_info[k] = L->dyld_info[k + 1] = 0;
                    }
                L->has_dyld_info = true;
                break;
            case LC_DYLD_CHAINED_FIXUPS:
                if (cmdsize >= 16) linkedit_ok(L, p, &L->chained_off, &L->chained_size, "chained fixups");
                L->mi->chained_fixups = true;
                break;
            case LC_DYLD_EXPORTS_TRIE: if (cmdsize >= 16) linkedit_ok(L, p, &L->exports_off, &L->exports_size, "exports trie"); break;
            case LC_FUNCTION_STARTS: if (cmdsize >= 16) linkedit_ok(L, p, &L->fstarts_off, &L->fstarts_size, "function starts"); break;
            case LC_DATA_IN_CODE: if (cmdsize >= 16) linkedit_ok(L, p, &L->dic_off, &L->dic_size, "data in code"); break;
            case LC_CODE_SIGNATURE:
                if (cmdsize >= 16) linkedit_ok(L, p, &L->mi->codesig_off, &L->mi->codesig_size, "code signature");
                break;
            case LC_MAIN:
                if (cmdsize >= 24) { L->entry_off = rd64(p + 8); L->has_main = true; }
                break;
            case LC_UNIXTHREAD: parse_thread(L, off, cmdsize); break;
            case LC_ROUTINES:
                if (cmdsize >= 12) { L->init_routine = rd32(p + 8); L->has_routine = true; }
                break;
            case LC_ROUTINES_64:
                if (cmdsize >= 16) { L->init_routine = rd64(p + 8); L->has_routine = true; }
                break;
            case LC_LOAD_DYLIB: case LC_LOAD_WEAK_DYLIB: case LC_REEXPORT_DYLIB: case LC_LAZY_LOAD_DYLIB:
            case LC_LOAD_UPWARD_DYLIB: {
                if (cmdsize < 24) break;
                MachoDylib* dl = vec_push(&t->dylibs);
                if (!dl) break;
                dl->path = lc_str(L, (u32)off, cmdsize, rd32(p + 8));
                dl->leaf = path_leaf(dl->path);
                dl->current_version = rd32(p + 16);
                dl->compat_version = rd32(p + 20);
                dl->kind = cmd == LC_LOAD_WEAK_DYLIB ? DYLIB_WEAK : cmd == LC_REEXPORT_DYLIB ? DYLIB_REEXPORT
                         : cmd == LC_LAZY_LOAD_DYLIB ? DYLIB_LAZY : cmd == LC_LOAD_UPWARD_DYLIB ? DYLIB_UPWARD : DYLIB_LOAD;
                break;
            }
            case LC_ID_DYLIB: if (cmdsize >= 24) L->mi->id_dylib = lc_str(L, (u32)off, cmdsize, rd32(p + 8)); break;
            case LC_LOAD_DYLINKER: if (cmdsize >= 12) L->mi->dylinker = lc_str(L, (u32)off, cmdsize, rd32(p + 8)); break;
            case LC_RPATH:
                if (cmdsize >= 12) {
                    const char* r = lc_str(L, (u32)off, cmdsize, rd32(p + 8));
                    if (r) vec_push(&t->rpaths, r);
                }
                break;
            case LC_UUID:
                if (cmdsize >= 24) { memcpy(L->mi->uuid, p + 8, 16); L->mi->has_uuid = true; }
                break;
            case LC_BUILD_VERSION:
                if (cmdsize >= 24) { L->mi->platform = rd32(p + 8); L->mi->minos = rd32(p + 12); L->mi->sdk = rd32(p + 16); }
                break;
            case LC_VERSION_MIN_MACOSX:
            case LC_VERSION_MIN_IPHONEOS:
            case LC_VERSION_MIN_TVOS:
            case LC_VERSION_MIN_WATCHOS:
                if (cmdsize >= 16) {
                    L->mi->platform = cmd == LC_VERSION_MIN_MACOSX ? 1 : cmd == LC_VERSION_MIN_IPHONEOS ? 2 : cmd == LC_VERSION_MIN_TVOS ? 3 : 4;
                    L->mi->minos = rd32(p + 8); L->mi->sdk = rd32(p + 12);
                }
                break;
            default: break;
        }
        off += cmdsize;
    }
}

// ---- layout ----

static bool is_pagezero(const MachoSegment* s) {
    return !strcmp(s->name, "__PAGEZERO") || (s->vmaddr == 0 && s->initprot == 0 && s->filesize == 0);
}

static bool sect_is_code(const MachoSection* s) {
    return (s->flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) != 0;
}

static bool sect_is_zerofill(const MachoSection* s) {
    const u32 t = s->flags & S_TYPE_MASK;
    return t == S_ZEROFILL || t == S_GB_ZEROFILL || t == S_THREAD_LOCAL_ZEROFILL;
}

// Picks the mapped segments and the base, allocates Image.mem (plus `extra` bytes of synthetic slots for
// objects) and copies segment / section contents.
static bool layout(MachoLoader* L, u32 extra, char* err, u32 err_cap) {
    Image* img = L->img;
    MachoInfo* mi = L->mi;
    const bool obj = mi->filetype == MH_OBJECT;
    u64 lo = ~0ull;
    for (u32 i = 0; i < mi->seg_count; ++i) {
        MachoSegment* s = &mi->segs[i];
        s->mapped = s->vmsize != 0 && !is_pagezero(s) && s->vmaddr + s->vmsize > s->vmaddr &&
                    !(L->in_cache && !strcmp(s->name, "__LINKEDIT"));     // the cache's shared linkedit is huge
        if (s->mapped && s->vmaddr < lo) lo = s->vmaddr;
    }
    if (lo == ~0ull) { snprintf(err, err_cap, "Mach-O file has no mapped segments"); return false; }
    const u64 span_limit = L->in_cache ? MAX_SPAN : ld_span_limit(L->size);
    const u64 max_span = span_limit < MAX_SPAN ? span_limit : MAX_SPAN;
    u64 hi = lo;
    for (u32 i = 0; i < mi->seg_count; ++i) {
        MachoSegment* s = &mi->segs[i];
        if (!s->mapped) continue;
        const u64 rel = s->vmaddr - lo;
        if (rel > max_span || s->vmsize > max_span - rel) {
            mwarn(img, "segment %s outside the span limit, dropped", s->name);
            s->mapped = false;
            continue;
        }
        if (s->vmaddr + s->vmsize > hi) hi = s->vmaddr + s->vmsize;
    }
    if (hi == lo && !extra) { snprintf(err, err_cap, "Mach-O image too large"); return false; }
    u64 span = (hi - lo + 15) & ~15ull;
    L->extra_rva = (Rva)span;
    L->extra_size = extra;
    span += extra;
    if (span > max_span) { snprintf(err, err_cap, "Mach-O image too large"); return false; }
    img->base = lo;
    img->mem_size = (u32)((span + 4095) & ~4095ull);
    img->mem = (u8*)VirtualAlloc(nullptr, img->mem_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!img->mem) { snprintf(err, err_cap, "out of memory for a 0x%X byte image", img->mem_size); return false; }

    mi->header_vmaddr = obj ? lo : ~0ull;
    for (u32 i = 0; i < mi->seg_count; ++i) {
        MachoSegment* s = &mi->segs[i];
        if (L->hdr_off >= s->fileoff && L->hdr_off - s->fileoff < s->filesize && !is_pagezero(s) && mi->header_vmaddr == ~0ull)
            mi->header_vmaddr = s->vmaddr + (L->hdr_off - s->fileoff);
        if (!s->mapped || obj) continue;
        u64 n = s->filesize < s->vmsize ? s->filesize : s->vmsize;
        if (s->fileoff > L->size) n = 0;
        else if (n > L->size - s->fileoff) { mwarn(img, "segment %s truncated by the end of the file", s->name); n = L->size - s->fileoff; }
        if (n) memcpy(img->mem + (s->vmaddr - lo), L->d + s->fileoff, n);
    }
    if (mi->header_vmaddr == ~0ull) mi->header_vmaddr = lo;

    for (u32 i = 0; i < mi->sect_count; ++i) {
        MachoSection* sc = &mi->sects[i];
        const MachoSegment* sg = &mi->segs[sc->seg];
        if (!sg->mapped || sc->addr < sg->vmaddr || sc->addr - sg->vmaddr >= sg->vmsize) {
            if (sg->mapped && sc->size) mwarn(img, "section %s outside its segment", sc->sectname);
            continue;
        }
        sc->rva = (Rva)(sc->addr - lo);
        const u64 room = sg->vmaddr + sg->vmsize - sc->addr;
        if (sc->size > room) { mwarn(img, "section %s larger than its segment", sc->sectname); sc->size = room; }
        if (obj && !sect_is_zerofill(sc) && sc->size) {          // objects: section data lives anywhere in the file
            u64 n = sc->size;
            if (sc->offset > L->size) n = 0;
            else if (n > L->size - sc->offset) { mwarn(img, "section %s truncated by the end of the file", sc->sectname); n = L->size - sc->offset; }
            if (n) memcpy(img->mem + sc->rva, L->d + sc->offset, n);
        }
    }
    return true;
}

// Image.segs: one entry per mapped section (code sections executable), plus whole segments that have no
// sections (except __LINKEDIT).
static void build_segments(MachoLoader* L, u64 slice_off) {
    MachoInfo* mi = L->mi;
    Image* img = L->img;
    Vec<Segment> out = {};
    for (u32 i = 0; i < mi->sect_count; ++i) {
        const MachoSection* sc = &mi->sects[i];
        if (sc->rva == RVA_NONE || !sc->size || (sc->flags & S_ATTR_DEBUG)) continue;
        const MachoSegment* sg = &mi->segs[sc->seg];
        Segment* s = vec_push(&out);
        if (!s) break;
        s->rva = sc->rva;
        s->vsize = (u32)sc->size;
        const bool zf = sect_is_zerofill(sc);
        s->file_off = zf ? 0 : (u32)(slice_off + sc->offset);
        s->file_size = zf ? 0 : (u32)sc->size;
        if (sect_is_code(sc)) s->flags = SEG_READ | SEG_EXEC | SEG_CODE;
        else {
            // Objects have one rwx segment: their __TEXT sections (literals, __cstring) are still read-only.
            const bool ro = !(sg->initprot & 2) || (mi->filetype == MH_OBJECT && !strcmp(sc->segname, "__TEXT"));
            s->flags = SEG_READ | (ro ? 0 : SEG_WRITE) | (zf ? SEG_UDATA : SEG_IDATA);
        }
        memcpy(s->name, sc->sectname, sizeof(s->name) - 1);
    }
    for (u32 i = 0; i < mi->seg_count; ++i) {
        const MachoSegment* sg = &mi->segs[i];
        if (!sg->mapped || sg->sect_count || !strcmp(sg->name, "__LINKEDIT")) continue;
        Segment* s = vec_push(&out);
        if (!s) break;
        s->rva = (Rva)(sg->vmaddr - img->base);
        s->vsize = (u32)sg->vmsize;
        s->file_off = (u32)(slice_off + sg->fileoff);
        s->file_size = (u32)(sg->filesize < sg->vmsize ? sg->filesize : sg->vmsize);
        s->flags = SEG_READ | ((sg->initprot & 2) ? SEG_WRITE : 0) | ((sg->initprot & 4) ? SEG_EXEC | SEG_CODE : SEG_IDATA);
        memcpy(s->name, sg->name, sizeof(s->name) - 1);
    }
    if (L->extra_size) {                               // objects: synthetic slots of undefined symbols
        Segment* s = vec_push(&out);
        if (s) {
            s->rva = L->extra_rva;
            s->vsize = L->extra_size;
            s->flags = SEG_READ | SEG_UDATA;
            memcpy(s->name, "__extern", 9);
        }
    }
    // Sections are usually in address order already; insertion sort keeps it cheap either way.
    for (u32 i = 1; i < out.count; ++i)
        for (u32 j = i; j > 0 && out.data[j].rva < out.data[j - 1].rva; --j) {
            const Segment t = out.data[j]; out.data[j] = out.data[j - 1]; out.data[j - 1] = t;
        }
    img->segs = to_arena(L->arena, out);
    img->seg_count = img->segs ? out.count : 0;
    vec_free(&out);
}

// ---- symbols ----

// Assembler temporaries, and ObjC reference labels that macho_objc names better (selRef_init, classRef_Foo).
static bool temp_label(const char* n) {
    return n[0] == 'L' || !strncmp(n, "ltmp", 4) || !strncmp(n, "l_.", 3) ||
           !strncmp(n, "_OBJC_SELECTOR_REFERENCES_", 26) || !strncmp(n, "_OBJC_CLASSLIST_REFERENCES_", 27) ||
           !strncmp(n, "_OBJC_CLASSLIST_SUP_REFS_", 25);
}

namespace {
struct ArmSymMark {
    u32 sect;
    Rva rva;
    u8 thumb;
};
}  // namespace

static int cmp_arm_sym_mark(const void* a, const void* b) {
    const ArmSymMark* x = (const ArmSymMark*)a;
    const ArmSymMark* y = (const ArmSymMark*)b;
    if (x->sect != y->sect) return x->sect < y->sect ? -1 : 1;
    if (x->rva != y->rva) return x->rva < y->rva ? -1 : 1;
    return (int)y->thumb - (int)x->thumb;
}

static void read_symbols(MachoLoader* L, Vec<IsaRange>* isa_ranges) {
    MachoInfo* mi = L->mi;
    const bool obj = mi->filetype == MH_OBJECT;
    const bool arm32 = L->img->arch == ARCH_ARM32;
    Vec<ArmSymMark> marks = {};
    for (u32 i = 0; i < L->nsyms; ++i) {
        NList n;
        nlist_at(L, i, &n);
        if (n.type & N_STAB) continue;
        const char* name = strtab_name(L, n.strx);
        if (!name || !name[0]) continue;
        const u8 t = n.type & N_TYPE;
        if (t == N_UNDF && n.value == 0 && obj && L->sym_slot && L->sym_slot[i] != RVA_NONE) {
            add_import(L, L->sym_slot[i], name, "");
            continue;
        }
        if (t != N_SECT || temp_label(name)) continue;
        const bool thumb = arm32 && (((n.desc & N_ARM_THUMB_DEF) != 0) || ((n.value & 1) != 0));
        const Rva rva = va_rva(L, arm32 ? (n.value & ~1ull) : n.value);
        if (rva == RVA_NONE) continue;
        u8 kind = ISYM_DATA;
        if (n.sect >= 1 && n.sect <= mi->sect_count) {
            const MachoSection* sc = &mi->sects[n.sect - 1];
            if (sc->rva != RVA_NONE && rva >= sc->rva && rva - sc->rva < sc->size && sect_is_code(sc)) {
                kind = ISYM_FUNC;
                if (arm32) vec_push(&marks, ArmSymMark{ (u32)(n.sect - 1), rva, (u8)thumb });
            }
        }
        add_sym(L, rva, name, kind, (n.type & N_EXT) != 0, true);
    }
    if (marks.count) {
        if (marks.count > 1) qsort(marks.data, marks.count, sizeof(ArmSymMark), cmp_arm_sym_mark);
        for (u32 i = 0; i < marks.count; ++i) {
            if (!marks.data[i].thumb) continue;
            const MachoSection* sc = &mi->sects[marks.data[i].sect];
            const Rva sec_end = sc->rva + (Rva)sc->size;
            Rva end = sec_end;
            for (u32 j = i + 1; j < marks.count && marks.data[j].sect == marks.data[i].sect; ++j) {
                if (marks.data[j].rva > marks.data[i].rva) { end = marks.data[j].rva; break; }
            }
            if (end <= marks.data[i].rva) continue;
            if (isa_ranges->count) {
                IsaRange& prev = isa_ranges->data[isa_ranges->count - 1];
                if (prev.rva + prev.size == marks.data[i].rva && prev.isa == ISA_THUMB) {
                    prev.size = end - prev.rva;
                    continue;
                }
            }
            vec_push(isa_ranges, IsaRange{ marks.data[i].rva, end - marks.data[i].rva, ISA_THUMB });
        }
        vec_free(&marks);
    }
}

// ---- exports trie ----

u32 macho_trie_walk(const u8* t, u32 tsize, TrieFn fn, void* ctx) {
    if (!tsize) return 0;
    const u8* end = t + tsize;
    struct Frame { u32 node; u16 parent_len; u16 edge_len; u16 depth; const char* edge; };
    static constexpr u32 MAX_DEPTH = 256;
    static constexpr u32 MAX_FRAMES = 65536;
    Vec<Frame> stack = {};
    char name[4096];
    u32 visits = 0, status = 0;
    vec_push(&stack, Frame{ 0, 0, 0, 0, nullptr });
    while (stack.count) {
        const Frame f = stack.data[--stack.count];
        if (++visits > tsize) { status |= TRIE_CYCLE; break; }
        if (f.node >= tsize) continue;
        if (f.edge_len) memcpy(name + f.parent_len, f.edge, f.edge_len);
        const u32 len = (u32)f.parent_len + f.edge_len;
        name[len] = 0;
        const u8* p = t + f.node;
        bool ok = true;
        const u64 term = read_uleb(&p, end, &ok);
        if (!ok || term > (u64)(end - p)) continue;
        const u8* children = p + term;
        if (term) {
            const u64 flags = read_uleb(&p, children, &ok);
            const u64 v = read_uleb(&p, children, &ok);      // address, or the dylib ordinal of a re-export
            const char* imp = nullptr;
            if ((flags & 0x08) && p < children && memchr(p, 0, (size_t)(children - p))) imp = (const char*)p;
            if (ok) fn(ctx, name, flags, v, imp);
        }
        p = children;
        if (p >= end) continue;
        const u32 nchild = *p++;
        for (u32 c = 0; c < nchild; ++c) {
            const char* edge = (const char*)p;
            const u8* nul = (const u8*)memchr(edge, 0, (size_t)(end - p));
            if (!nul) break;
            const u32 elen = (u32)(nul - p);
            p = nul + 1;
            const u64 child = read_uleb(&p, end, &ok);
            if (!ok) break;
            if (len + elen >= sizeof(name) || child >= tsize) continue;
            if (f.depth >= MAX_DEPTH || stack.count >= MAX_FRAMES) { status |= TRIE_TOO_DEEP; continue; }
            vec_push(&stack, Frame{ (u32)child, (u16)len, (u16)elen, (u16)(f.depth + 1), edge });
        }
    }
    vec_free(&stack);
    return status;
}

static void export_one(void* ctx, const char* name, u64 flags, u64 v, const char* imp) {
    MachoLoader* L = (MachoLoader*)ctx;
    const char* nm = arena_strdup(L->arena, display_name(name), strlen(display_name(name)));
    Export e = {};
    e.name = nm;
    if (flags & 0x08) {                                 // EXPORT_SYMBOL_FLAGS_REEXPORT
        char fwd[600];
        const int n = snprintf(fwd, sizeof(fwd), "%s.%s", dylib_name(L, (i32)v), imp && imp[0] ? display_name(imp) : nm);
        e.forward = arena_strdup(L->arena, fwd, (u64)(n < (int)sizeof(fwd) ? n : (int)sizeof(fwd) - 1));
        e.rva = RVA_NONE;
        vec_push(&L->exports, e);
    } else {
        e.rva = hdr_rva(L, L->img->arch == ARCH_ARM32 ? (v & ~1ull) : v);
        if ((flags & 3) != 2 && e.rva != RVA_NONE) vec_push(&L->exports, e);       // skip absolute symbols
    }
}

static void export_trie(MachoLoader* L, u32 toff, u32 tsize) {
    const u32 st = macho_trie_walk(L->d + toff, tsize, export_one, L);
    if (st & TRIE_CYCLE) mwarn(L->img, "exports trie has a cycle");
    if (st & TRIE_TOO_DEEP) mwarn(L->img, "exports trie too deep, some exports skipped");
}

// ---- function starts, unwind info, data in code, initializers ----

static void function_starts(MachoLoader* L) {
    const u8* p = L->d + L->fstarts_off;
    const u8* end = p + L->fstarts_size;
    u64 addr = 0;
    bool ok = true;
    while (p < end) {
        const u64 delta = read_uleb(&p, end, &ok);
        if (!ok || !delta) break;
        addr += delta;
        const Rva r = hdr_rva(L, L->img->arch == ARCH_ARM32 ? (addr & ~1ull) : addr);
        if (r == RVA_NONE) { mwarn(L->img, "function start outside the image"); break; }
        vec_push(&L->starts, r);
    }
}

static void unwind_info(MachoLoader* L, Vec<MachoUnwind>* out) {
    const MachoSection* s = section_named(L->mi, "__unwind_info");
    if (!s || s->size < 28 || !in_mem(L->img, s->rva, s->size)) return;
    const u8* u = L->img->mem + s->rva;
    const u32 size = (u32)s->size;
    if (rd32(u) != 1) { mwarn(L->img, "unknown __unwind_info version %u", rd32(u)); return; }
    const u32 common_off = rd32(u + 4), common_n = rd32(u + 8);
    const u32 index_off = rd32(u + 20), index_n = rd32(u + 24);
    if (common_off > size || common_n > (size - common_off) / 4 || index_off > size || index_n > (size - index_off) / 12) {
        mwarn(L->img, "bad __unwind_info header");
        return;
    }
    for (u32 i = 0; i + 1 < index_n && out->count < MAX_UNWIND; ++i) {  // the last index entry is a sentinel (end of text)
        const u8* ix = u + index_off + (u64)i * 12;
        const u32 func_base = rd32(ix), page = rd32(ix + 4);
        if (!page || page > size - 8) continue;
        const u8* pg = u + page;
        const u32 kind = rd32(pg);
        const u64 entry_off = (u64)page + rd16(pg + 4);
        const u32 count = rd16(pg + 6);
        if (kind == 2) {                                // UNWIND_SECOND_LEVEL_REGULAR
            if (entry_off > size || count > (size - entry_off) / 8) continue;
            for (u32 k = 0; k < count && out->count < MAX_UNWIND; ++k) {
                const u8* e = u + entry_off + (u64)k * 8;
                vec_push(out, MachoUnwind{ hdr_rva(L, rd32(e)), rd32(e + 4) });
            }
        } else if (kind == 3) {                         // UNWIND_SECOND_LEVEL_COMPRESSED
            if (page > size - 12) continue;
            const u64 enc_off = (u64)page + rd16(pg + 8);
            const u32 enc_n = rd16(pg + 10);
            if (entry_off > size || count > (size - entry_off) / 4 || enc_off > size || enc_n > (size - enc_off) / 4) continue;
            for (u32 k = 0; k < count && out->count < MAX_UNWIND; ++k) {
                const u32 e = rd32(u + entry_off + (u64)k * 4);
                const u32 idx = e >> 24;
                u32 enc = 0;
                if (idx < common_n) enc = rd32(u + common_off + (u64)idx * 4);
                else if (idx - common_n < enc_n) enc = rd32(u + enc_off + (u64)(idx - common_n) * 4);
                vec_push(out, MachoUnwind{ hdr_rva(L, (u64)func_base + (e & 0xFFFFFF)), enc });
            }
        }
    }
    if (out->count >= MAX_UNWIND) mwarn(L->img, "__unwind_info truncated at %u entries", MAX_UNWIND);
    // Entries with an encoding are function starts (ld merges neighbours with the same encoding, so this is a
    // subset); encoding 0 marks ranges without unwind info (padding, data) and is not a start.
    for (u32 i = 0; i < out->count; ++i)
        if (out->data[i].rva != RVA_NONE && out->data[i].encoding) vec_push(&L->starts, out->data[i].rva);
}

static void data_in_code(MachoLoader* L, Vec<MachoDataInCode>* dice, Vec<DataRange>* ranges) {
    const u32 n = L->dic_size / 8;
    for (u32 i = 0; i < n; ++i) {
        const u8* e = L->d + L->dic_off + i * 8;
        const Rva r = hdr_rva(L, rd32(e));
        if (r == RVA_NONE) continue;
        vec_push(dice, MachoDataInCode{ r, rd16(e + 4), rd16(e + 6) });
        vec_push(ranges, DataRange{ r, rd16(e + 4) });
    }
}

static void initializers(MachoLoader* L) {
    const MachoInfo* mi = L->mi;
    const bool arm32 = L->img->arch == ARCH_ARM32;
    for (u32 i = 0; i < mi->sect_count; ++i) {
        const MachoSection* s = &mi->sects[i];
        if (s->rva == RVA_NONE || !in_mem(L->img, s->rva, s->size)) continue;
        const u32 t = s->flags & S_TYPE_MASK;
        if (t == S_MOD_INIT_FUNC_POINTERS || t == S_MOD_TERM_FUNC_POINTERS) {
            for (u64 k = 0; k + L->ptr <= s->size; k += L->ptr) {
                const u64 v = mem_ptr(L, s->rva + (Rva)k);
                const Rva r = va_rva(L, arm32 ? (v & ~1ull) : v);
                if (r != RVA_NONE) vec_push(&L->starts, r);
            }
        } else if (t == S_INIT_FUNC_OFFSETS) {
            for (u64 k = 0; k + 4 <= s->size; k += 4) {
                const u32 off = rd32(L->img->mem + s->rva + k);
                const Rva r = hdr_rva(L, arm32 ? (off & ~1u) : off);
                if (r != RVA_NONE) vec_push(&L->starts, r);
            }
        }
    }
    if (L->has_routine) {
        const Rva r = va_rva(L, arm32 ? (L->init_routine & ~1ull) : L->init_routine);
        if (r != RVA_NONE) vec_push(&L->starts, r);
    }
}

static void entry_point(MachoLoader* L) {
    Image* img = L->img;
    const bool arm32 = img->arch == ARCH_ARM32;
    img->entry = RVA_NONE;
    if (L->has_main) {
        const MachoInfo* mi = L->mi;
        const u64 eoff = arm32 ? (L->entry_off & ~1ull) : L->entry_off;
        if (arm32 && (L->entry_off & 1)) img->isa = ISA_THUMB;
        for (u32 i = 0; i < mi->seg_count; ++i) {
            const MachoSegment* s = &mi->segs[i];
            if (s->mapped && eoff >= s->fileoff && eoff - s->fileoff < s->filesize) {
                img->entry = va_rva(L, s->vmaddr + (eoff - s->fileoff));
                break;
            }
        }
        if (img->entry == RVA_NONE) mwarn(img, "LC_MAIN entry outside the mapped segments");
    } else if (L->has_thread) {
        if (arm32 && (L->thread_pc & 1)) img->isa = ISA_THUMB;
        img->entry = va_rva(L, arm32 ? (L->thread_pc & ~1ull) : L->thread_pc);
        if (img->entry == RVA_NONE) mwarn(img, "LC_UNIXTHREAD entry outside the image");
    }
}

// ---- finalization ----

static int cmp_symrec(const void* a, const void* b) {
    const SymRec* x = (const SymRec*)a;
    const SymRec* y = (const SymRec*)b;
    if (x->s.rva != y->s.rva) return x->s.rva < y->s.rva ? -1 : 1;
    if (x->s.kind != y->s.kind) return (int)x->s.kind - (int)y->s.kind;
    return strcmp(x->s.name, y->s.name);
}

static int cmp_import(const void* a, const void* b) {
    const Import* x = (const Import*)a;
    const Import* y = (const Import*)b;
    if (x->iat != y->iat) return x->iat < y->iat ? -1 : 1;
    return (y->dll && y->dll[0]) - (x->dll && x->dll[0]);       // entries with a library name first
}

static int cmp_rva(const void* a, const void* b) {
    const Rva x = *(const Rva*)a, y = *(const Rva*)b;
    return x < y ? -1 : x > y;
}

static int cmp_unwind(const void* a, const void* b) {
    return cmp_rva(&((const MachoUnwind*)a)->rva, &((const MachoUnwind*)b)->rva);
}

static void sort_unique(Vec<Rva>* v) {
    if (v->count > 1) qsort(v->data, v->count, sizeof(Rva), cmp_rva);
    vec_unique(v);
}

static void finish(MachoLoader* L) {
    Image* img = L->img;
    MachoInfo* mi = L->mi;
    Arena* a = L->arena;
    // Symbols: sorted, duplicates (nlist + ObjC metadata + stubs naming the same thing) dropped.
    if (L->syms.count > 1) qsort(L->syms.data, L->syms.count, sizeof(SymRec), cmp_symrec);
    u32 n = 0;
    for (u32 i = 0; i < L->syms.count; ++i) {
        const SymRec& r = L->syms.data[i];
        if (n && L->syms.data[n - 1].s.rva == r.s.rva && !strcmp(L->syms.data[n - 1].s.name, r.s.name)) continue;
        L->syms.data[n++] = r;
    }
    L->syms.count = n;
    if (n) {
        img->syms = arena_push_array<ImgSym>(a, n);
        mi->raw_names = arena_push_array<const char*>(a, n);
        if (img->syms && mi->raw_names) {
            for (u32 i = 0; i < n; ++i) { img->syms[i] = L->syms.data[i].s; mi->raw_names[i] = L->syms.data[i].raw; }
            img->sym_count = n;
        }
    }
    if (L->imports.count > 1) qsort(L->imports.data, L->imports.count, sizeof(Import), cmp_import);
    n = 0;
    for (u32 i = 0; i < L->imports.count; ++i)
        if (!n || L->imports.data[n - 1].iat != L->imports.data[i].iat) L->imports.data[n++] = L->imports.data[i];
    L->imports.count = n;
    img->imports = to_arena(a, L->imports);
    img->import_count = img->imports ? L->imports.count : 0;
    img->exports = to_arena(a, L->exports);
    img->export_count = img->exports ? L->exports.count : 0;
    sort_unique(&L->relocs);
    img->relocs = to_arena(a, L->relocs);
    img->reloc_count = img->relocs ? L->relocs.count : 0;
    sort_unique(&L->starts);
    img->func_starts = to_arena(a, L->starts);
    img->func_start_count = img->func_starts ? L->starts.count : 0;
}

static void free_loader(MachoLoader* L, CmdTables* t) {
    vec_free(&L->syms);
    vec_free(&L->imports);
    vec_free(&L->exports);
    vec_free(&L->relocs);
    vec_free(&L->starts);
    free(L->sym_slot);
    L->sym_slot = nullptr;
    vec_free(&t->cmds);
    vec_free(&t->segs);
    vec_free(&t->sects);
    vec_free(&t->dylibs);
    vec_free(&t->rpaths);
}

static bool same_arch(const char* want, const char* have) {
    if (!strcmp(want, have)) return true;
    if (!strcmp(have, "x86_64") || !strcmp(have, "x86_64h"))
        return !strcmp(want, "x86-64") || !strcmp(want, "x64") || !strcmp(want, "amd64") || !strcmp(want, "x86_64");
    if (!strcmp(have, "i386")) return !strcmp(want, "x86") || !strcmp(want, "i686");
    if (!strcmp(have, "arm64")) return !strcmp(want, "aarch64");
    if (!strcmp(have, "arm64e")) return !strcmp(want, "arm64") || !strcmp(want, "aarch64");
    if (!strcmp(have, "arm"))
        return !strcmp(want, "armv7") || !strcmp(want, "armv7s") || !strcmp(want, "armv7k") || !strcmp(want, "arm32");
    return false;
}

// Chooses the slice of a fat file: LoadOptions.member names it, else x86_64 -> arm64 -> arm -> i386 -> slice 0.
static bool pick_slice(const u8* data, u64 size, const LoadOptions* opts, u64* off, u64* len, char* err, u32 err_cap) {
    MachoSlice sl[MAX_FAT_ARCHS];
    const u32 n = macho_list_slices(data, size, sl, MAX_FAT_ARCHS);
    if (!n) { snprintf(err, err_cap, "bad fat (universal) header"); return false; }
    i32 pick = -1;
    if (opts && opts->member && opts->member[0]) {
        for (u32 i = 0; i < n && pick < 0; ++i)
            if (!strcmp(opts->member, sl[i].name)) pick = (i32)i;
        for (u32 i = 0; i < n && pick < 0; ++i)
            if (same_arch(opts->member, sl[i].name)) pick = (i32)i;
    } else {
        static const u32 pref[] = { CPU_TYPE_X86_64, CPU_TYPE_ARM64, CPU_TYPE_ARM, CPU_TYPE_X86 };
        for (u32 p = 0; p < ARRAY_COUNT(pref) && pick < 0; ++p)
            for (u32 i = 0; i < n && pick < 0; ++i)
                if (sl[i].cputype == pref[p]) pick = (i32)i;
        if (pick < 0) pick = 0;
    }
    if (pick < 0) {
        char have[256] = "";
        for (u32 i = 0; i < n; ++i) {
            const size_t l = strlen(have);
            snprintf(have + l, sizeof(have) - l, "%s%s", i ? ", " : "", sl[i].name);
        }
        snprintf(err, err_cap, "no %s slice in the fat file (has %s)", opts->member, have);
        return false;
    }
    *off = sl[pick].offset;
    *len = sl[pick].size;
    return true;
}

bool macho_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap) {
    if (err_cap) err[0] = 0;
    img->file = data;
    img->file_size = size;
    img->entry = RVA_NONE;
    img->security_cookie = RVA_NONE;
    if (size < 28) { snprintf(err, err_cap, "file too small for a Mach-O header"); return false; }
    u64 off = 0, len = size, hdr = 0;
    const char* cache_path = nullptr;
    const u32 bm = be32(data);
    if ((bm == 0xCAFEBABE || bm == 0xCAFEBABF) && !pick_slice(data, size, opts, &off, &len, err, err_cap)) return false;
    const u8* base = data + off;                       // file offsets in load commands are relative to this
    DyldCache* cache = nullptr;
    if (!memcmp(data, "dyld_v1", 7)) {                 // a cache image, extracted into a thin Mach-O in the arena
        cache = macho_cache_extract(data, size, opts, arena, &base, &len, &hdr, &cache_path, err, err_cap);
        if (!cache) return false;
        img->file = base;
        img->file_size = len;
    }
    if (hdr > len || len - hdr < 28) { snprintf(err, err_cap, "truncated Mach-O header"); macho_cache_free(cache); return false; }
    const u8* d = base + hdr;                          // the mach header
    const u32 magic = rd32(d);
    const bool is64 = magic == 0xFEEDFACF;
    const u32 hdr_size = is64 ? 32 : 28;
    const u32 cputype = rd32(d + 4);
    if (magic == 0xCEFAEDFE || magic == 0xCFFAEDFE) snprintf(err, err_cap, "big-endian Mach-O (PowerPC) is not supported");
    else if (magic != 0xFEEDFACE && magic != 0xFEEDFACF) snprintf(err, err_cap, "not a Mach-O file");
    else if (len - hdr < hdr_size) snprintf(err, err_cap, "truncated Mach-O header");
    else if (cputype != CPU_TYPE_X86 && cputype != CPU_TYPE_X86_64 && cputype != CPU_TYPE_ARM && cputype != CPU_TYPE_ARM64)
        snprintf(err, err_cap, "Mach-O for %s is not supported (x86 / x86-64 / ARM / ARM64 only)", macho_cpu_name(cputype, rd32(d + 8)));
    MachoInfo* mi = err[0] ? nullptr : arena_push_array<MachoInfo>(arena, 1);
    if (!mi) {
        if (!err[0]) snprintf(err, err_cap, "out of memory");
        macho_cache_free(cache);
        return false;
    }
    img->macho = mi;
    mi->cputype = cputype;
    mi->cpusubtype = rd32(d + 8);
    mi->filetype = rd32(d + 12);
    mi->flags = rd32(d + 24);
    mi->is64 = is64;
    mi->slice_offset = off;
    mi->header_offset = hdr;
    mi->cache_image = cache_path;
    mi->eh_frame = RVA_NONE;
    if (cputype == CPU_TYPE_X86_64) { img->arch = ARCH_X64; img->abi = ABI_DARWIN64; img->isa = ISA_X64; }
    else if (cputype == CPU_TYPE_X86) { img->arch = ARCH_X86; img->abi = ABI_DARWIN32; img->isa = ISA_X86; }
    else if (cputype == CPU_TYPE_ARM64) { img->arch = ARCH_ARM64; img->abi = ABI_DARWIN_ARM64; img->isa = ISA_ARM64; }
    else { img->arch = ARCH_ARM32; img->abi = ABI_DARWIN_ARM32; img->isa = ISA_ARM32; }
    if (is64 != arch_is_64(img->arch)) mwarn(img, "header size doesn't match the CPU type");
    img->format = mi->filetype == MH_OBJECT ? FMT_MACHO_OBJ : FMT_MACHO;
    img->is_dll = mi->filetype == MH_DYLIB || mi->filetype == MH_BUNDLE || mi->filetype == MH_KEXT_BUNDLE ||
                  mi->filetype == MH_DYLIB_STUB;

    MachoLoader L = {};
    L.img = img;
    L.arena = arena;
    L.mi = mi;
    L.d = base;
    L.size = len;
    L.hdr_off = hdr;
    L.in_cache = cache_path != nullptr;
    L.is64 = arch_is_64(img->arch);
    L.ptr = L.is64 ? 8 : 4;
    CmdTables t = {};
    parse_commands(&L, &t, hdr_size, rd32(d + 16), rd32(d + 20));
    mi->cmds = to_arena(arena, t.cmds); mi->cmd_count = mi->cmds ? t.cmds.count : 0;
    mi->segs = to_arena(arena, t.segs); mi->seg_count = mi->segs ? t.segs.count : 0;
    mi->sects = to_arena(arena, t.sects); mi->sect_count = mi->sects ? t.sects.count : 0;
    mi->dylibs = to_arena(arena, t.dylibs); mi->dylib_count = mi->dylibs ? t.dylibs.count : 0;
    mi->rpaths = to_arena(arena, t.rpaths); mi->rpath_count = mi->rpaths ? t.rpaths.count : 0;

    // Symbol and string tables are used by everything below: clip them to the file once.
    const u32 nl = L.is64 ? 16 : 12;
    if (L.nsyms > MAX_SYMS || !in_slice(&L, L.symoff, (u64)L.nsyms * nl)) {
        if (L.nsyms) mwarn(img, "symbol table outside the file");
        L.nsyms = 0;
    }
    if (!in_slice(&L, L.stroff, L.strsize)) { if (L.strsize) mwarn(img, "string table outside the file"); L.strsize = 0; }
    if (!in_slice(&L, L.indirectoff, (u64)L.nindirect * 4)) { if (L.nindirect) mwarn(img, "indirect symbol table outside the file"); L.nindirect = 0; }

    const u32 slots = macho_object_slots(&L);
    if (!layout(&L, slots * L.ptr, err, err_cap)) {
        free_loader(&L, &t);
        macho_cache_free(cache);
        image_free(img);
        return false;
    }
    if (L.sym_slot)
        for (u32 i = 0; i < L.nsyms; ++i)
            if (L.sym_slot[i] != RVA_NONE) L.sym_slot[i] = L.extra_rva + L.sym_slot[i] * L.ptr;
    build_segments(&L, off);

    Vec<IsaRange> isa_ranges = {};
    read_symbols(&L, &isa_ranges);
    img->isa_ranges = to_arena(arena, isa_ranges);
    img->isa_range_count = img->isa_ranges ? isa_ranges.count : 0;
    vec_free(&isa_ranges);
    if (mi->filetype == MH_OBJECT) {
        macho_object_relocs(&L);
    } else {
        if (L.chained_size) macho_chained_fixups(&L);
        if (L.has_dyld_info) macho_dyld_info(&L);
        if (!L.has_dyld_info && !mi->chained_fixups) macho_classic_relocs(&L);
    }
    macho_indirect(&L);
    if (L.has_dyld_info && L.dyld_info[9]) export_trie(&L, L.dyld_info[8], L.dyld_info[9]);
    if (L.exports_size) export_trie(&L, L.exports_off, L.exports_size);
    entry_point(&L);
    if (L.fstarts_size) function_starts(&L);
    Vec<MachoUnwind> unw = {};
    unwind_info(&L, &unw);
    if (unw.count > 1) qsort(unw.data, unw.count, sizeof(MachoUnwind), cmp_unwind);
    mi->unwind = to_arena(arena, unw);
    mi->unwind_count = mi->unwind ? unw.count : 0;
    vec_free(&unw);
    Vec<MachoDataInCode> dice = {};
    Vec<DataRange> ranges = {};
    if (L.dic_size) data_in_code(&L, &dice, &ranges);
    mi->dice = to_arena(arena, dice);
    mi->dice_count = mi->dice ? dice.count : 0;
    img->data_ranges = to_arena(arena, ranges);
    img->data_range_count = img->data_ranges ? ranges.count : 0;
    vec_free(&dice);
    vec_free(&ranges);
    initializers(&L);
    if (const MachoSection* eh = section_named(mi, "__eh_frame")) {   // FDEs: dbg/dwarf (hook for function starts)
        mi->eh_frame = eh->rva;
        mi->eh_frame_size = (u32)eh->size;
    }
    if (cache) macho_cache_resolve(&L, cache);       // slid pointers, cross-image stubs, .symbols locals
    macho_objc(&L);
    finish(&L);
    free_loader(&L, &t);
    macho_cache_free(cache);
    return true;
}
