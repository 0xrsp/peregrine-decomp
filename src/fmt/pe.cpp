// PE32 / PE32+ loader. Every offset and size comes from an untrusted file: all reads are bounds-checked against
// the file (headers) or the laid-out image (directories). Malformed fields add a warning instead of failing.
#include "fmt/image.h"
#include "fmt/ldutil.h"
#include "core/arena.h"
#include <windows.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static constexpr u32 MAX_IMAGE_SIZE = 1u << 31;      // 2 GiB, far beyond any real PE
static constexpr u32 MAX_SECTIONS = 1024;
static constexpr u32 MAX_IMPORT_DLLS = 1u << 16;
static constexpr u32 MAX_IMPORTS = 1u << 20;
static constexpr u32 MAX_EXPORTS = 1u << 20;

static void warn(Image* img, const char* fmt, ...) {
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

static bool file_read(const u8* data, u64 size, u64 off, void* out, u64 n) {
    if (off > size || n > size - off) return false;
    memcpy(out, data + off, n);
    return true;
}

// Reads a T at `rva` of the laid-out image.
template <class T> static bool rd(const Image* img, u64 rva, T* out) {
    if (rva > img->mem_size || sizeof(T) > img->mem_size - rva) return false;
    memcpy(out, img->mem + rva, sizeof(T));
    return true;
}

static bool range_ok(const Image* img, u64 rva, u64 size) {
    return rva <= img->mem_size && size <= img->mem_size - rva;
}

// NUL-terminated string at `rva` inside the image, or null if it runs off the end / is longer than `max`.
static const char* mem_str(const Image* img, u64 rva, u32 max = 4096) {
    if (rva >= img->mem_size) return nullptr;
    const u64 avail = img->mem_size - rva;
    const char* s = (const char*)img->mem + rva;
    const void* nul = memchr(s, 0, avail < max ? avail : max);
    return nul ? s : nullptr;
}

static u32 align_up(u32 v, u32 a) {
    if (a <= 1) return v;
    const u64 r = ((u64)v + a - 1) / a * a;
    return r > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)r;
}

// Normalized optional header (PE32 and PE32+ differ in field widths).
namespace {
struct OptHeader {
    u64 base;
    u32 entry, size_of_image, size_of_headers, sect_align, file_align;
    u16 subsystem;
    u32 dir_count;
    IMAGE_DATA_DIRECTORY dirs[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
};
}  // namespace

static bool read_opt_header(const u8* data, u64 size, u64 off, u32 opt_size, bool* pe64, OptHeader* oh) {
    u16 magic = 0;
    if (!file_read(data, size, off, &magic, 2)) return false;
    *oh = {};
    const u64 avail = size - off;
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_OPTIONAL_HEADER64 h = {};
        u32 n = opt_size < sizeof(h) ? opt_size : (u32)sizeof(h);
        if (n > avail) n = (u32)avail;
        if (!file_read(data, size, off, &h, n)) return false;
        *pe64 = true;
        oh->base = h.ImageBase;
        oh->entry = h.AddressOfEntryPoint;
        oh->size_of_image = h.SizeOfImage;
        oh->size_of_headers = h.SizeOfHeaders;
        oh->sect_align = h.SectionAlignment;
        oh->file_align = h.FileAlignment;
        oh->subsystem = h.Subsystem;
        oh->dir_count = h.NumberOfRvaAndSizes;
        memcpy(oh->dirs, h.DataDirectory, sizeof(oh->dirs));
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        IMAGE_OPTIONAL_HEADER32 h = {};
        u32 n = opt_size < sizeof(h) ? opt_size : (u32)sizeof(h);
        if (n > avail) n = (u32)avail;
        if (!file_read(data, size, off, &h, n)) return false;
        *pe64 = false;
        oh->base = h.ImageBase;
        oh->entry = h.AddressOfEntryPoint;
        oh->size_of_image = h.SizeOfImage;
        oh->size_of_headers = h.SizeOfHeaders;
        oh->sect_align = h.SectionAlignment;
        oh->file_align = h.FileAlignment;
        oh->subsystem = h.Subsystem;
        oh->dir_count = h.NumberOfRvaAndSizes;
        memcpy(oh->dirs, h.DataDirectory, sizeof(oh->dirs));
    } else {
        return false;
    }
    // Directories past NumberOfRvaAndSizes don't exist even if the struct had room for them.
    if (oh->dir_count > IMAGE_NUMBEROF_DIRECTORY_ENTRIES) oh->dir_count = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    for (u32 i = oh->dir_count; i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; ++i) oh->dirs[i] = {};
    return true;
}

static u32 seg_flags(u32 ch) {
    u32 f = 0;
    if (ch & IMAGE_SCN_MEM_READ) f |= SEG_READ;
    if (ch & IMAGE_SCN_MEM_WRITE) f |= SEG_WRITE;
    if (ch & IMAGE_SCN_MEM_EXECUTE) f |= SEG_EXEC;
    if (ch & IMAGE_SCN_CNT_CODE) f |= SEG_CODE;
    if (ch & IMAGE_SCN_CNT_INITIALIZED_DATA) f |= SEG_IDATA;
    if (ch & IMAGE_SCN_CNT_UNINITIALIZED_DATA) f |= SEG_UDATA;
    return f;
}

// One DLL's import tables, from a normal or a delay-load descriptor.
namespace {
struct ImpDesc {
    u64 name, lookup, iat;          // RVAs
};
}  // namespace

// Reads descriptor `d` of the import (or delay-import) directory. False at the terminator / end of the image.
static bool read_imp_desc(const Image* img, Rva dir, u32 d, bool delayed, ImpDesc* out) {
    if (!delayed) {
        IMAGE_IMPORT_DESCRIPTOR desc;
        if (!rd(img, (u64)dir + (u64)d * sizeof(desc), &desc)) return false;
        if (!desc.Name && !desc.FirstThunk) return false;
        // The lookup table (INT) may be missing in bound / old images: the IAT holds the same thunks on disk.
        *out = { desc.Name, desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk, desc.FirstThunk };
        return true;
    }
    IMAGE_DELAYLOAD_DESCRIPTOR desc;
    if (!rd(img, (u64)dir + (u64)d * sizeof(desc), &desc)) return false;
    if (!desc.DllNameRVA && !desc.ImportAddressTableRVA) return false;
    *out = { desc.DllNameRVA, desc.ImportNameTableRVA, desc.ImportAddressTableRVA };
    if (!(desc.Attributes.AllAttributes & 1)) {     // old VC6-style descriptors hold VAs, not RVAs
        if (out->name && out->name >= img->base) out->name = (out->name - img->base) & 0xFFFFFFFFull;
        if (out->lookup && out->lookup >= img->base) out->lookup = (out->lookup - img->base) & 0xFFFFFFFFull;
        if (out->iat && out->iat >= img->base) out->iat = (out->iat - img->base) & 0xFFFFFFFFull;
    }
    return true;
}

// Walks the import descriptors. With `out` null it only counts; the same walk then fills `out`.
static u32 walk_imports(Image* img, Rva dir, bool pe64, bool delayed, Import* out, u32 max) {
    const u32 tsz = pe64 ? 8 : 4;
    const u64 ord_flag = pe64 ? IMAGE_ORDINAL_FLAG64 : IMAGE_ORDINAL_FLAG32;
    u32 n = 0;
    ImpDesc desc;
    for (u32 d = 0; d < MAX_IMPORT_DLLS && read_imp_desc(img, dir, d, delayed, &desc); ++d) {
        if (!desc.lookup) continue;
        const char* dll = mem_str(img, desc.name);
        if (!dll) dll = "?";
        for (u32 i = 0; n < max; ++i) {
            u64 thunk = 0;
            const u64 at = desc.lookup + (u64)i * tsz;
            if (pe64 ? !rd(img, at, &thunk) : !rd(img, at, (u32*)&thunk)) break;
            if (!thunk) break;
            if (out) {
                Import* im = &out[n];
                im->iat = (Rva)(desc.iat + (u64)i * tsz);
                im->dll = dll;
                im->delayed = delayed;
                if (thunk & ord_flag) {
                    im->by_ordinal = 1;
                    im->ordinal = (u16)thunk;
                } else {
                    u64 hint_name = thunk & ~ord_flag;
                    if (delayed && hint_name >= img->base && hint_name - img->base < img->mem_size) hint_name -= img->base;
                    else if (!pe64) hint_name &= 0x7FFFFFFFull;
                    rd(img, hint_name, &im->ordinal);
                    im->name = mem_str(img, hint_name + 2, 1024);
                }
            }
            ++n;
        }
    }
    return n;
}

static void load_imports(Image* img, Arena* arena, const IMAGE_DATA_DIRECTORY& dir, const IMAGE_DATA_DIRECTORY& delay_dir, bool pe64) {
    const Rva normal = dir.VirtualAddress, delayed = delay_dir.VirtualAddress;
    if (normal && !range_ok(img, normal, sizeof(IMAGE_IMPORT_DESCRIPTOR))) warn(img, "import directory outside the image");
    if (delayed && !range_ok(img, delayed, sizeof(IMAGE_DELAYLOAD_DESCRIPTOR))) warn(img, "delay-import directory outside the image");
    const u32 n0 = normal ? walk_imports(img, normal, pe64, false, nullptr, MAX_IMPORTS) : 0;
    const u32 n1 = delayed ? walk_imports(img, delayed, pe64, true, nullptr, MAX_IMPORTS - n0) : 0;
    if (!n0 && !n1) return;
    img->imports = arena_push_array<Import>(arena, n0 + n1);
    if (!img->imports) return;
    if (n0) img->import_count = walk_imports(img, normal, pe64, false, img->imports, n0);
    if (n1) img->import_count += walk_imports(img, delayed, pe64, true, img->imports + img->import_count, n1);
}

static int cmp_rva(const void* a, const void* b) {
    const Rva x = *(const Rva*)a, y = *(const Rva*)b;
    return x < y ? -1 : x > y;
}

static void sort_rvas(Rva* v, u32 n) {
    for (u32 i = 1; i < n; ++i)
        if (v[i] < v[i - 1]) { qsort(v, n, sizeof(Rva), cmp_rva); return; }
}

// Base relocations: keep the sites of absolute pointers (DIR64 on x64, HIGHLOW on x86). They make pointer
// detection in data and code reliable.
static u32 walk_relocs(const Image* img, Rva dir, u32 size, Rva* out) {
    u32 n = 0;
    u64 at = dir;
    const u64 end = (u64)dir + size;
    while (at + 8 <= end) {
        IMAGE_BASE_RELOCATION blk;
        if (!rd(img, at, &blk) || blk.SizeOfBlock < 8 || at + blk.SizeOfBlock > end) break;
        const u32 count = (blk.SizeOfBlock - 8) / 2;
        for (u32 i = 0; i < count; ++i) {
            u16 e = 0;
            if (!rd(img, at + 8 + (u64)i * 2, &e)) break;
            const u32 type = e >> 12;
            if (type == IMAGE_REL_BASED_HIGHADJ) { ++i; continue; }     // consumes an extra 16-bit parameter word
            if (type != IMAGE_REL_BASED_DIR64 && type != IMAGE_REL_BASED_HIGHLOW) continue;
            const u32 width = type == IMAGE_REL_BASED_DIR64 ? 8 : 4;
            const u64 site = (u64)blk.VirtualAddress + (e & 0xFFF);
            if (site + width > img->mem_size) continue;
            if (out) out[n] = (Rva)site;
            ++n;
        }
        at += (blk.SizeOfBlock + 3) & ~3u;
    }
    return n;
}

static void load_relocs(Image* img, Arena* arena, const IMAGE_DATA_DIRECTORY& dir) {
    if (!dir.VirtualAddress || !dir.Size) return;
    if (!range_ok(img, dir.VirtualAddress, dir.Size)) { warn(img, "relocation directory outside the image"); return; }
    const u32 n = walk_relocs(img, dir.VirtualAddress, dir.Size, nullptr);
    if (!n) return;
    img->relocs = arena_push_array<Rva>(arena, n);
    if (!img->relocs) return;
    img->reloc_count = walk_relocs(img, dir.VirtualAddress, dir.Size, img->relocs);
    sort_rvas(img->relocs, img->reloc_count);
}

static int cmp_rtfunc(const void* a, const void* b) {
    const RtFunc* x = (const RtFunc*)a;
    const RtFunc* y = (const RtFunc*)b;
    return x->begin < y->begin ? -1 : x->begin > y->begin;
}

// Follows UNW_FLAG_CHAININFO links (and the rare "unwind RVA with bit 0 set" indirection) to the primary entry.
static Rva rtfunc_root(const Image* img, Rva begin, Rva unwind) {
    Rva root = begin;
    for (u32 depth = 0; depth < 32; ++depth) {
        IMAGE_RUNTIME_FUNCTION_ENTRY parent;
        if (unwind & 1) {
            if (!rd(img, unwind & ~1u, &parent)) break;
        } else {
            u8 hdr[4];
            if (!rd(img, unwind, &hdr)) break;
            if (!((hdr[0] >> 3) & UNW_FLAG_CHAININFO)) break;
            const u64 at = (u64)unwind + 4 + (u64)((hdr[2] + 1) & ~1) * 2;
            if (!rd(img, at, &parent)) break;
        }
        root = parent.BeginAddress;
        unwind = parent.UnwindData;
    }
    return root;
}

static void load_pdata(Image* img, Arena* arena, const IMAGE_DATA_DIRECTORY& dir) {
    if (img->arch != ARCH_X64 || !dir.VirtualAddress || !dir.Size) return;
    if (!range_ok(img, dir.VirtualAddress, dir.Size)) { warn(img, "exception directory outside the image"); return; }
    const u32 n = dir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
    img->rtfuncs = arena_push_array<RtFunc>(arena, n ? n : 1);
    if (!img->rtfuncs) return;
    const IMAGE_RUNTIME_FUNCTION_ENTRY* src = (const IMAGE_RUNTIME_FUNCTION_ENTRY*)(img->mem + dir.VirtualAddress);
    u32 bad = 0;
    for (u32 i = 0; i < n; ++i) {
        IMAGE_RUNTIME_FUNCTION_ENTRY e;
        memcpy(&e, &src[i], sizeof(e));
        if (e.BeginAddress >= e.EndAddress || e.EndAddress > img->mem_size) { ++bad; continue; }
        RtFunc* f = &img->rtfuncs[img->rtfunc_count++];
        f->begin = e.BeginAddress;
        f->end = e.EndAddress;
        f->unwind = e.UnwindData;
        f->root = rtfunc_root(img, e.BeginAddress, e.UnwindData);
    }
    if (bad) warn(img, "%u invalid .pdata entries skipped", bad);
    for (u32 i = 1; i < img->rtfunc_count; ++i)
        if (img->rtfuncs[i].begin < img->rtfuncs[i - 1].begin) {
            qsort(img->rtfuncs, img->rtfunc_count, sizeof(RtFunc), cmp_rtfunc);
            break;
        }
}

static void load_tls(Image* img, Arena* arena, const IMAGE_DATA_DIRECTORY& dir, bool pe64) {
    if (!dir.VirtualAddress) return;
    u64 callbacks = 0;
    if (pe64) {
        IMAGE_TLS_DIRECTORY64 t;
        if (!rd(img, dir.VirtualAddress, &t)) { warn(img, "TLS directory outside the image"); return; }
        callbacks = t.AddressOfCallBacks;
    } else {
        IMAGE_TLS_DIRECTORY32 t;
        if (!rd(img, dir.VirtualAddress, &t)) { warn(img, "TLS directory outside the image"); return; }
        callbacks = t.AddressOfCallBacks;
    }
    const Rva list = image_rva(img, callbacks);
    if (!callbacks || list == RVA_NONE) return;
    constexpr u32 MAX_CALLBACKS = 256;
    Rva tmp[MAX_CALLBACKS];
    u32 n = 0;
    for (u32 i = 0; i < MAX_CALLBACKS; ++i) {
        u64 va = 0;
        if (!image_read_ptr(img, list + i * (pe64 ? 8 : 4), &va) || !va) break;
        const Rva r = image_rva(img, va);
        if (r != RVA_NONE) tmp[n++] = r;
    }
    if (!n) return;
    img->tls_callbacks = arena_push_array<Rva>(arena, n);
    if (!img->tls_callbacks) return;
    memcpy(img->tls_callbacks, tmp, n * sizeof(Rva));
    img->tls_count = n;
}

// RVA table of `count` entries, `stride` bytes apart (the first 4 bytes of each are the RVA).
static Rva* read_rva_table(Image* img, Arena* arena, u64 va, u64 count, u32 stride, u32* out_count) {
    *out_count = 0;
    const Rva at = image_rva(img, va);
    if (!va || !count || at == RVA_NONE) return nullptr;
    if (count > (1u << 22) || !range_ok(img, at, count * stride)) { warn(img, "load config table out of range"); return nullptr; }
    Rva* out = arena_push_array<Rva>(arena, count);
    if (!out) return nullptr;
    u32 n = 0;
    for (u64 i = 0; i < count; ++i) {
        u32 r = 0;
        memcpy(&r, img->mem + at + i * stride, 4);
        if (r < img->mem_size) out[n++] = r;
    }
    sort_rvas(out, n);
    *out_count = n;
    return out;
}

static void load_config(Image* img, Arena* arena, const IMAGE_DATA_DIRECTORY& dir, bool pe64) {
    img->security_cookie = RVA_NONE;
    if (!dir.VirtualAddress) return;
    u32 size = 0;
    if (!rd(img, dir.VirtualAddress, &size)) { warn(img, "load config outside the image"); return; }
    u64 cookie = 0, guard_table = 0, guard_count = 0, seh_table = 0, seh_count = 0, guard_check = 0, guard_dispatch = 0;
    u64 xfg_check = 0, xfg_dispatch = 0;
    u32 guard_flags = 0;
    // Older images have a smaller structure: copy only what `Size` says exists, the rest stays zero.
    if (pe64) {
        IMAGE_LOAD_CONFIG_DIRECTORY64 lc = {};
        const u32 n = size < sizeof(lc) ? size : (u32)sizeof(lc);
        if (!range_ok(img, dir.VirtualAddress, n)) return;
        memcpy(&lc, img->mem + dir.VirtualAddress, n);
        cookie = lc.SecurityCookie;
        if (n >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardFlags) + 4) {
            guard_table = lc.GuardCFFunctionTable;
            guard_count = lc.GuardCFFunctionCount;
            guard_flags = lc.GuardFlags;
            guard_check = lc.GuardCFCheckFunctionPointer;
            guard_dispatch = lc.GuardCFDispatchFunctionPointer;
            xfg_check = lc.GuardXFGCheckFunctionPointer;            // zero when `Size` ends before them
            xfg_dispatch = lc.GuardXFGDispatchFunctionPointer;
        }
    } else {
        IMAGE_LOAD_CONFIG_DIRECTORY32 lc = {};
        const u32 n = size < sizeof(lc) ? size : (u32)sizeof(lc);
        if (!range_ok(img, dir.VirtualAddress, n)) return;
        memcpy(&lc, img->mem + dir.VirtualAddress, n);
        cookie = lc.SecurityCookie;
        if (n >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY32, SEHandlerCount) + 4) {
            seh_table = lc.SEHandlerTable;
            seh_count = lc.SEHandlerCount;
        }
        if (n >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY32, GuardFlags) + 4) {
            guard_table = lc.GuardCFFunctionTable;
            guard_count = lc.GuardCFFunctionCount;
            guard_flags = lc.GuardFlags;
            guard_check = lc.GuardCFCheckFunctionPointer;
            guard_dispatch = lc.GuardCFDispatchFunctionPointer;
        }
    }
    img->security_cookie = image_rva(img, cookie);
    // Guard pointer slots: kept only when they lie inside the image (a slot is read as a pointer).
    auto slot = [&](u64 va) -> Rva {
        const Rva r = va ? image_rva(img, va) : RVA_NONE;
        return r != RVA_NONE && r && range_ok(img, r, pe64 ? 8 : 4) ? r : 0;
    };
    img->guard_check_slot = slot(guard_check);
    img->guard_dispatch_slot = slot(guard_dispatch);
    img->guard_xfg_check_slot = slot(xfg_check);
    img->guard_xfg_dispatch_slot = slot(xfg_dispatch);
    const u32 stride = 4 + ((guard_flags & IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK) >> IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT);
    img->guard_funcs = read_rva_table(img, arena, guard_table, guard_count, stride, &img->guard_count);
    img->seh_handlers = read_rva_table(img, arena, seh_table, seh_count, 4, &img->seh_count);
}

static void load_debug(Image* img, const IMAGE_DATA_DIRECTORY& dir) {
    if (!dir.VirtualAddress) return;
    const u32 n = dir.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
    for (u32 i = 0; i < n && i < 64; ++i) {
        IMAGE_DEBUG_DIRECTORY dd;
        if (!rd(img, (u64)dir.VirtualAddress + (u64)i * sizeof(dd), &dd)) break;
        if (dd.Type != IMAGE_DEBUG_TYPE_CODEVIEW || dd.SizeOfData < 24) continue;
        // The record is usually mapped (AddressOfRawData); otherwise read it from the file.
        u8 rec[24 + 260] = {};
        const u32 len = dd.SizeOfData < sizeof(rec) ? dd.SizeOfData : (u32)sizeof(rec);
        bool ok = dd.AddressOfRawData && range_ok(img, dd.AddressOfRawData, len);
        if (ok) memcpy(rec, img->mem + dd.AddressOfRawData, len);
        else ok = file_read(img->file, img->file_size, dd.PointerToRawData, rec, len);
        if (!ok || memcmp(rec, "RSDS", 4) != 0) continue;
        img->debug.present = true;
        memcpy(img->debug.guid, rec + 4, 16);
        memcpy(&img->debug.age, rec + 20, 4);
        const u32 path_len = len - 24 < sizeof(img->debug.pdb_path) - 1 ? len - 24 : (u32)sizeof(img->debug.pdb_path) - 1;
        memcpy(img->debug.pdb_path, rec + 24, path_len);
        img->debug.pdb_path[path_len] = 0;
        return;
    }
}

static void load_exports(Image* img, Arena* arena, const IMAGE_DATA_DIRECTORY& dir) {
    if (!dir.VirtualAddress) return;
    IMAGE_EXPORT_DIRECTORY ed;
    if (!rd(img, dir.VirtualAddress, &ed)) { warn(img, "export directory outside the image"); return; }
    u32 nf = ed.NumberOfFunctions, nn = ed.NumberOfNames;
    if (nf > MAX_EXPORTS || !range_ok(img, ed.AddressOfFunctions, (u64)nf * 4)) { warn(img, "bad export address table"); return; }
    if (nn > MAX_EXPORTS || !range_ok(img, ed.AddressOfNames, (u64)nn * 4) || !range_ok(img, ed.AddressOfNameOrdinals, (u64)nn * 2)) {
        warn(img, "bad export name table");
        nn = 0;
    }
    if (!nf) return;
    const u32* funcs = (const u32*)(img->mem + ed.AddressOfFunctions);
    const u32* names = (const u32*)(img->mem + ed.AddressOfNames);
    const u16* ords = (const u16*)(img->mem + ed.AddressOfNameOrdinals);

    // Linked list of name indices per function index (preserves aliased exports and allows NumberOfNames > NumberOfFunctions).
    u32* head = arena_push_array<u32>(arena, nf);
    u32* next = nn ? arena_push_array<u32>(arena, nn) : nullptr;
    if (!head || (nn && !next)) return;
    memset(head, 0xFF, (size_t)nf * 4);
    for (u32 j = nn; j-- > 0;) {
        if (ords[j] < nf) {
            next[j] = head[ords[j]];
            head[ords[j]] = j;
        }
    }

    u32 count = 0;
    for (u32 i = 0; i < nf; ++i) {
        if (!funcs[i]) continue;
        if (head[i] == 0xFFFFFFFFu) { ++count; continue; }
        for (u32 j = head[i]; j != 0xFFFFFFFFu; j = next[j]) ++count;
    }
    if (!count || count > MAX_EXPORTS * 2) return;
    img->exports = arena_push_array<Export>(arena, count);
    if (!img->exports) return;
    const u64 dir_lo = dir.VirtualAddress, dir_hi = dir_lo + dir.Size;
    auto emit = [&](u32 i, const char* name) {
        const u32 rva = funcs[i];
        Export* e = &img->exports[img->export_count++];
        e->ordinal = (u16)(ed.Base + i);
        e->name = name;
        if (rva >= dir_lo && rva < dir_hi) {       // forwarder: the "RVA" points at "DLL.Function"
            e->forward = mem_str(img, rva, 1024);
            e->rva = RVA_NONE;
        } else {
            e->rva = rva < img->mem_size ? rva : RVA_NONE;
        }
    };
    for (u32 i = 0; i < nf; ++i) {
        if (!funcs[i]) continue;
        if (head[i] == 0xFFFFFFFFu) emit(i, nullptr);
        else for (u32 j = head[i]; j != 0xFFFFFFFFu; j = next[j]) emit(i, mem_str(img, names[j], 1024));
    }
}

bool pe_load(Image* img, Arena* arena, const u8* data, u64 size, char* err, u32 err_cap) {
    *img = {};
    img->file = data;
    img->file_size = size;
    img->entry = RVA_NONE;

    IMAGE_DOS_HEADER dos;
    if (!file_read(data, size, 0, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        snprintf(err, err_cap, "not a PE file (no MZ header)");
        return false;
    }
    const u64 nt_off = (u32)dos.e_lfanew;
    u32 sig = 0;
    IMAGE_FILE_HEADER fh;
    if (!file_read(data, size, nt_off, &sig, 4) || sig != IMAGE_NT_SIGNATURE ||
        !file_read(data, size, nt_off + 4, &fh, sizeof(fh))) {
        snprintf(err, err_cap, "not a PE file (no PE signature)");
        return false;
    }
    switch (fh.Machine) {
        case IMAGE_FILE_MACHINE_AMD64: img->arch = ARCH_X64; break;
        case IMAGE_FILE_MACHINE_I386: img->arch = ARCH_X86; break;
        default:
            snprintf(err, err_cap, "unsupported machine type 0x%04X (only x86 / x86-64)", fh.Machine);
            return false;
    }
    const u64 opt_off = nt_off + 4 + sizeof(fh);
    bool pe64 = false;
    OptHeader oh;
    if (!read_opt_header(data, size, opt_off, fh.SizeOfOptionalHeader, &pe64, &oh)) {
        snprintf(err, err_cap, "bad optional header");
        return false;
    }
    if (pe64 != (img->arch == ARCH_X64)) warn(img, "optional header kind doesn't match the machine type");
    if (oh.size_of_image == 0 || oh.size_of_image > MAX_IMAGE_SIZE) {
        snprintf(err, err_cap, "bad SizeOfImage 0x%X", oh.size_of_image);
        return false;
    }
    img->base = oh.base;
    img->subsystem = oh.subsystem;
    img->timestamp = fh.TimeDateStamp;
    img->is_dll = (fh.Characteristics & IMAGE_FILE_DLL) != 0;
    img->format = FMT_PE;
    img->abi = img->arch == ARCH_X64 ? ABI_WIN64 : ABI_WIN32;
    if (oh.subsystem >= 10 && oh.subsystem <= 13) img->abi = ABI_UEFI;       // EFI application / drivers / ROM

    img->mem_size = align_up(oh.size_of_image, 4096);
    {
        // SizeOfImage far past the last section maps nothing but zeros: clamp it (a corrupt / hostile header would
        // otherwise commit up to 2 GiB here and as much again in the analysis byte map).
        const u64 limit = ld_span_limit(size);
        u64 need = oh.size_of_headers ? oh.size_of_headers : 4096;
        if (need > size) need = size;
        if (need < 4096) need = 4096;
        const u32 align = 4096;         // pages (a garbage SectionAlignment must not inflate the bound)
        const u32 nsec_scan = fh.NumberOfSections < MAX_SECTIONS ? fh.NumberOfSections : MAX_SECTIONS;
        for (u32 i = 0; i < nsec_scan; ++i) {
            IMAGE_SECTION_HEADER sh;
            if (!file_read(data, size, opt_off + fh.SizeOfOptionalHeader + (u64)i * sizeof(sh), &sh, sizeof(sh))) break;
            const u64 vs = sh.Misc.VirtualSize ? sh.Misc.VirtualSize : sh.SizeOfRawData;
            const u64 end = (u64)sh.VirtualAddress + ((vs + align - 1) / align) * align;
            if (sh.VirtualAddress < img->mem_size && end > need) need = end;
        }
        need = (need + 4095) & ~4095ull;
        if (need > limit) need = limit;
        if (need + 16 * MiB < img->mem_size) {
            warn(img, "SizeOfImage 0x%X far past the last section (0x%llX): clamped", oh.size_of_image,
                 (unsigned long long)need);
            img->mem_size = (u32)need;
        } else if (img->mem_size > limit) {
            warn(img, "SizeOfImage 0x%X exceeds span limit (0x%llX): clamped", oh.size_of_image,
                 (unsigned long long)limit);
            img->mem_size = (u32)limit;
        }
    }
    img->mem = (u8*)VirtualAlloc(nullptr, img->mem_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!img->mem) {
        snprintf(err, err_cap, "out of memory for a 0x%X byte image", img->mem_size);
        return false;
    }

    // Headers, then sections (later sections win where they overlap, like the loader).
    u32 nsec = fh.NumberOfSections;
    if (nsec > MAX_SECTIONS) { warn(img, "%u sections, only the first %u loaded", nsec, MAX_SECTIONS); nsec = MAX_SECTIONS; }
    const bool low_align = oh.sect_align > 0 && oh.sect_align < 4096;     // file alignment == section alignment: mapped 1:1
    const u64 sec_off = opt_off + fh.SizeOfOptionalHeader;
    u64 hdr = low_align ? size : (oh.size_of_headers ? oh.size_of_headers : sec_off + (u64)nsec * sizeof(IMAGE_SECTION_HEADER));
    if (hdr > size) hdr = size;
    if (hdr > img->mem_size) hdr = img->mem_size;
    memcpy(img->mem, data, hdr);

    img->segs = arena_push_array<Segment>(arena, nsec ? nsec : 1);
    if (!img->segs) {
        image_free(img);
        snprintf(err, err_cap, "out of memory");
        return false;
    }
    for (u32 i = 0; i < nsec; ++i) {
        IMAGE_SECTION_HEADER sh;
        if (!file_read(data, size, sec_off + (u64)i * sizeof(sh), &sh, sizeof(sh))) {
            warn(img, "section table truncated after %u sections", i);
            break;
        }
        Segment* s = &img->segs[img->seg_count++];
        memcpy(s->name, sh.Name, 8);
        s->flags = seg_flags(sh.Characteristics);
        s->rva = sh.VirtualAddress;
        u32 vsize = sh.Misc.VirtualSize ? sh.Misc.VirtualSize : sh.SizeOfRawData;
        if (s->rva >= img->mem_size) {
            warn(img, "section %s starts outside the image", s->name);
            vsize = 0;
        } else if (vsize > img->mem_size - s->rva) {
            vsize = img->mem_size - s->rva;
        }
        s->vsize = vsize;

        // The loader rounds the raw pointer down to 512 bytes (for standard 4K+ alignment) and maps up to the aligned virtual size.
        u32 raw_off = sh.PointerToRawData;
        if (!low_align) raw_off &= ~0x1FFu;
        u64 raw_size = sh.SizeOfRawData;
        const u32 vsize_aligned = align_up(vsize, oh.sect_align ? oh.sect_align : 1);
        const u32 max_mem = s->rva < img->mem_size ? img->mem_size - s->rva : 0;
        const u32 map_limit = vsize_aligned < max_mem ? vsize_aligned : max_mem;
        if (raw_size > map_limit) raw_size = map_limit;
        if (raw_off > size) raw_size = 0;
        else if (raw_size > size - raw_off) {
            warn(img, "section %s raw data runs past the end of the file", s->name);
            raw_size = size - raw_off;
        }
        s->file_off = raw_off;
        s->file_size = (u32)(raw_size < vsize ? raw_size : vsize);
        if (raw_size && !low_align) memcpy(img->mem + s->rva, data + raw_off, raw_size);
    }

    if (oh.entry) {
        if (oh.entry < img->mem_size) img->entry = oh.entry;
        else warn(img, "entry point 0x%X outside the image", oh.entry);
    }
    if (oh.dirs[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress && oh.dirs[IMAGE_DIRECTORY_ENTRY_IAT].Size &&
        oh.dirs[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress < img->mem_size) {
        img->iat_rva = oh.dirs[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress;
        const u32 avail = img->mem_size - img->iat_rva;
        img->iat_size = oh.dirs[IMAGE_DIRECTORY_ENTRY_IAT].Size < avail ? oh.dirs[IMAGE_DIRECTORY_ENTRY_IAT].Size : avail;
    }
    load_imports(img, arena, oh.dirs[IMAGE_DIRECTORY_ENTRY_IMPORT], oh.dirs[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT], pe64);
    load_exports(img, arena, oh.dirs[IMAGE_DIRECTORY_ENTRY_EXPORT]);
    load_relocs(img, arena, oh.dirs[IMAGE_DIRECTORY_ENTRY_BASERELOC]);
    load_pdata(img, arena, oh.dirs[IMAGE_DIRECTORY_ENTRY_EXCEPTION]);
    load_tls(img, arena, oh.dirs[IMAGE_DIRECTORY_ENTRY_TLS], pe64);
    load_config(img, arena, oh.dirs[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG], pe64);
    load_debug(img, oh.dirs[IMAGE_DIRECTORY_ENTRY_DEBUG]);
    return true;
}

void image_free(Image* img) {
    if (img->mem) VirtualFree(img->mem, 0, MEM_RELEASE);
    *img = {};
}


const Segment* image_segment_at(const Image* img, Rva rva) {
    for (u32 i = 0; i < img->seg_count; ++i) {
        const Segment* s = &img->segs[i];
        if (rva >= s->rva && rva - s->rva < s->vsize) return s;
    }
    return nullptr;
}

bool image_read_ptr(const Image* img, Rva rva, u64* out) {
    *out = 0;
    const u32 size = image_ptr_size(img);
    if (rva >= img->mem_size || img->mem_size - rva < size) return false;
    memcpy(out, img->mem + rva, size);
    return true;
}

bool image_read_far_ptr(const Image* img, Rva rva, u64* linear) {
    *linear = 0;
    if (rva >= img->mem_size || img->mem_size - rva < 4) return false;
    u16 off = 0, seg = 0;
    memcpy(&off, img->mem + rva, 2);
    memcpy(&seg, img->mem + rva + 2, 2);
    *linear = ((u64)seg << 4) + off;
    return true;
}

const RtFunc* image_rtfunc_at(const Image* img, Rva rva) {
    u32 lo = 0, hi = img->rtfunc_count;      // first entry with begin > rva
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (img->rtfuncs[mid].begin <= rva) lo = mid + 1;
        else hi = mid;
    }
    return lo && rva < img->rtfuncs[lo - 1].end ? &img->rtfuncs[lo - 1] : nullptr;
}
