// PE32 / PE32+ loader. Every offset and size comes from an untrusted file: all reads are bounds-checked against
// the file (headers) or the laid-out image (directories). Malformed fields add a warning instead of failing.
#include "fmt/image.h"
#include "core/arena.h"
#include <windows.h>
#include <stdio.h>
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
struct OptHeader {
    u64 base;
    u32 entry, size_of_image, size_of_headers, sect_align, file_align;
    u16 subsystem;
    u32 dir_count;
    IMAGE_DATA_DIRECTORY dirs[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
};

static bool read_opt_header(const u8* data, u64 size, u64 off, u32 opt_size, bool* pe64, OptHeader* oh) {
    u16 magic = 0;
    if (!file_read(data, size, off, &magic, 2)) return false;
    *oh = {};
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_OPTIONAL_HEADER64 h = {};
        const u32 n = opt_size < sizeof(h) ? opt_size : (u32)sizeof(h);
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
        const u32 n = opt_size < sizeof(h) ? opt_size : (u32)sizeof(h);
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

// Walks the import descriptors. With `out` null it only counts; the same walk then fills `out`.
static u32 walk_imports(Image* img, Rva dir, bool pe64, Import* out) {
    const u32 tsz = pe64 ? 8 : 4;
    const u64 ord_flag = pe64 ? IMAGE_ORDINAL_FLAG64 : IMAGE_ORDINAL_FLAG32;
    u32 n = 0;
    for (u32 d = 0; d < MAX_IMPORT_DLLS; ++d) {
        IMAGE_IMPORT_DESCRIPTOR desc;
        if (!rd(img, (u64)dir + (u64)d * sizeof(desc), &desc)) break;
        if (!desc.Name && !desc.FirstThunk) break;      // terminator
        const char* dll = mem_str(img, desc.Name);
        if (!dll) dll = "?";
        // The lookup table (INT) may be missing in bound / old images: the IAT holds the same thunks on disk.
        const Rva lookup = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
        for (u32 i = 0; n < MAX_IMPORTS; ++i) {
            u64 thunk = 0;
            const u64 at = (u64)lookup + (u64)i * tsz;
            if (pe64 ? !rd(img, at, &thunk) : !rd(img, at, (u32*)&thunk)) break;
            if (!thunk) break;
            if (out) {
                Import* im = &out[n];
                im->iat = (Rva)((u64)desc.FirstThunk + (u64)i * tsz);
                im->dll = dll;
                if (thunk & ord_flag) {
                    im->by_ordinal = 1;
                    im->ordinal = (u16)thunk;
                } else {
                    const u64 hint_name = thunk & 0x7FFFFFFF;
                    rd(img, hint_name, &im->ordinal);
                    im->name = mem_str(img, hint_name + 2, 1024);
                }
            }
            ++n;
        }
    }
    return n;
}

static void load_imports(Image* img, Arena* arena, const IMAGE_DATA_DIRECTORY& dir, bool pe64) {
    if (!dir.VirtualAddress) return;
    if (!range_ok(img, dir.VirtualAddress, sizeof(IMAGE_IMPORT_DESCRIPTOR))) { warn(img, "import directory outside the image"); return; }
    const u32 n = walk_imports(img, dir.VirtualAddress, pe64, nullptr);
    if (!n) return;
    img->imports = arena_push_array<Import>(arena, n);
    if (!img->imports) return;
    img->import_count = walk_imports(img, dir.VirtualAddress, pe64, img->imports);
}

static void load_exports(Image* img, Arena* arena, const IMAGE_DATA_DIRECTORY& dir) {
    if (!dir.VirtualAddress) return;
    IMAGE_EXPORT_DIRECTORY ed;
    if (!rd(img, dir.VirtualAddress, &ed)) { warn(img, "export directory outside the image"); return; }
    u32 nf = ed.NumberOfFunctions, nn = ed.NumberOfNames;
    if (nf > MAX_EXPORTS || !range_ok(img, ed.AddressOfFunctions, (u64)nf * 4)) { warn(img, "bad export address table"); return; }
    if (nn > nf || !range_ok(img, ed.AddressOfNames, (u64)nn * 4) || !range_ok(img, ed.AddressOfNameOrdinals, (u64)nn * 2)) {
        warn(img, "bad export name table");
        nn = 0;
    }
    if (!nf) return;
    const u32* funcs = (const u32*)(img->mem + ed.AddressOfFunctions);
    const u32* names = (const u32*)(img->mem + ed.AddressOfNames);
    const u16* ords = (const u16*)(img->mem + ed.AddressOfNameOrdinals);

    u32* name_of = arena_push_array<u32>(arena, nf);     // function index -> name index (scratch)
    if (!name_of) return;
    memset(name_of, 0xFF, (size_t)nf * 4);
    for (u32 j = 0; j < nn; ++j)
        if (ords[j] < nf) name_of[ords[j]] = j;

    u32 count = 0;
    for (u32 i = 0; i < nf; ++i) count += funcs[i] != 0;
    img->exports = arena_push_array<Export>(arena, count);
    if (!img->exports) return;
    const u64 dir_lo = dir.VirtualAddress, dir_hi = dir_lo + dir.Size;
    for (u32 i = 0; i < nf; ++i) {
        const u32 rva = funcs[i];
        if (!rva) continue;
        Export* e = &img->exports[img->export_count++];
        e->ordinal = (u16)(ed.Base + i);
        e->name = name_of[i] != 0xFFFFFFFFu ? mem_str(img, names[name_of[i]], 1024) : nullptr;
        if (rva >= dir_lo && rva < dir_hi) {       // forwarder: the "RVA" points at "DLL.Function"
            e->forward = mem_str(img, rva, 1024);
            e->rva = RVA_NONE;
        } else {
            e->rva = rva < img->mem_size ? rva : RVA_NONE;
        }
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

    img->mem_size = align_up(oh.size_of_image, 4096);
    img->mem = (u8*)VirtualAlloc(nullptr, img->mem_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!img->mem) {
        snprintf(err, err_cap, "out of memory for a 0x%X byte image", img->mem_size);
        return false;
    }

    // Headers, then sections (later sections win where they overlap, like the loader).
    u32 nsec = fh.NumberOfSections;
    if (nsec > MAX_SECTIONS) { warn(img, "%u sections, only the first %u loaded", nsec, MAX_SECTIONS); nsec = MAX_SECTIONS; }
    const u64 sec_off = opt_off + fh.SizeOfOptionalHeader;
    u64 hdr = oh.size_of_headers ? oh.size_of_headers : sec_off + (u64)nsec * sizeof(IMAGE_SECTION_HEADER);
    if (hdr > size) hdr = size;
    if (hdr > img->mem_size) hdr = img->mem_size;
    memcpy(img->mem, data, hdr);

    img->segs = arena_push_array<Segment>(arena, nsec ? nsec : 1);
    const bool low_align = oh.sect_align < 4096;     // file alignment == section alignment: mapped 1:1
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

        // The loader rounds the raw pointer down to 512 bytes and maps at most the aligned virtual size.
        u32 raw_off = sh.PointerToRawData;
        if (!low_align && oh.file_align >= 0x200) raw_off &= ~0x1FFu;
        u64 raw_size = sh.SizeOfRawData;
        const u32 vsize_aligned = align_up(vsize, oh.sect_align ? oh.sect_align : 1);
        if (raw_size > vsize_aligned) raw_size = vsize_aligned;
        if (raw_off > size) raw_size = 0;
        else if (raw_size > size - raw_off) {
            warn(img, "section %s raw data runs past the end of the file", s->name);
            raw_size = size - raw_off;
        }
        if (raw_size > vsize) raw_size = vsize;
        s->file_off = raw_off;
        s->file_size = (u32)raw_size;
        if (raw_size) memcpy(img->mem + s->rva, data + raw_off, raw_size);
    }

    if (oh.entry) {
        if (oh.entry < img->mem_size) img->entry = oh.entry;
        else warn(img, "entry point 0x%X outside the image", oh.entry);
    }
    load_imports(img, arena, oh.dirs[IMAGE_DIRECTORY_ENTRY_IMPORT], pe64);
    load_exports(img, arena, oh.dirs[IMAGE_DIRECTORY_ENTRY_EXPORT]);
    return true;
}

void image_free(Image* img) {
    if (img->mem) VirtualFree(img->mem, 0, MEM_RELEASE);
    *img = {};
}

const char* arch_name(Arch a) {
    switch (a) {
        case ARCH_X86: return "x86";
        case ARCH_X64: return "x86-64";
        default: return "unknown";
    }
}

const Segment* image_segment_at(const Image* img, Rva rva) {
    for (u32 i = 0; i < img->seg_count; ++i) {
        const Segment* s = &img->segs[i];
        if (rva >= s->rva && rva - s->rva < s->vsize) return s;
    }
    return nullptr;
}
