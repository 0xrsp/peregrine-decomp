// TE ("terse executable") images from UEFI PEI / SEC modules: a 40-byte EFI_TE_IMAGE_HEADER replaces the DOS, PE and
// optional headers. Section file offsets shift by StrippedSize - 40; the header itself maps at StrippedSize - 40.
// Only the base relocation and debug directories survive the conversion.
#include "fmt/uefi.h"
#include "fmt/raw.h"
#include "fmt/ldutil.h"
#include "core/arena.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static constexpr u32 TE_HDR = 40;
static constexpr u32 MAX_TE_IMAGE = 256u << 20;

static u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }
static u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
static u64 rd64(const u8* p) { u64 v; memcpy(&v, p, 8); return v; }

static u32 te_seg_flags(u32 ch) {
    u32 f = 0;
    if (ch & 0x20) f |= SEG_CODE;
    if (ch & 0x40) f |= SEG_IDATA;
    if (ch & 0x80) f |= SEG_UDATA;
    if (ch & 0x20000000) f |= SEG_EXEC;
    if (ch & 0x40000000) f |= SEG_READ;
    if (ch & 0x80000000) f |= SEG_WRITE;
    return f;
}

static int cmp_rva(const void* a, const void* b) {
    const Rva x = *(const Rva*)a, y = *(const Rva*)b;
    return x < y ? -1 : x > y;
}

static void load_relocs(Image* img, Arena* arena, Rva dir, u32 size) {
    if (!dir || !size) return;
    if ((u64)dir + size > img->mem_size) { img_warn(img, "relocation directory outside the image"); return; }
    u32 count = 0;
    for (int pass = 0; pass < 2; ++pass) {
        u32 n = 0;
        for (u64 off = 0; off + 8 <= size;) {
            const u8* blk = img->mem + dir + off;
            const u32 page = rd32(blk), bsize = rd32(blk + 4);
            if (bsize < 8 || off + bsize > size) break;
            for (u32 k = 8; k + 2 <= bsize; k += 2) {
                const u16 e = rd16(blk + k);
                const u32 type = e >> 12;
                if (type == 4) { k += 2; continue; }                // IMAGE_REL_BASED_HIGHADJ extra word
                u32 width = 0;
                if (type == 10) width = 8;                          // DIR64
                else if (type == 3) width = 4;                      // HIGHLOW
                else if (type == 5 || type == 7) width = 8;         // ARM_MOV32 / THUMB_MOV32
                else continue;
                const u64 site = (u64)page + (e & 0xFFF);
                if (site + width > img->mem_size) continue;
                if (pass) img->relocs[n] = (Rva)site;
                ++n;
            }
            off += (bsize + 3) & ~3u;
        }
        if (!pass) {
            count = n;
            if (!count) return;
            img->relocs = arena_push_array<Rva>(arena, count);
            if (!img->relocs) return;
        } else {
            img->reloc_count = n;
        }
    }
    qsort(img->relocs, img->reloc_count, sizeof(Rva), cmp_rva);
}

static void load_debug(Image* img, Rva dir, u32 size, u32 shift) {
    if (!dir || size < 28 || (u64)dir + size > img->mem_size) return;
    for (u32 off = 0; off + 28 <= size; off += 28) {
        const u8* e = img->mem + dir + off;
        if (rd32(e + 12) != 2) continue;                            // IMAGE_DEBUG_TYPE_CODEVIEW
        const u32 len = rd32(e + 16), at = rd32(e + 20), raw = rd32(e + 24);
        if (len < 24) continue;
        const u8* cv = nullptr;
        if (at && (u64)at + len <= img->mem_size) {
            cv = img->mem + at;
        } else if (raw >= shift && (u64)(raw - shift) + len <= img->file_size) {
            cv = img->file + (raw - shift);
        }
        if (!cv || memcmp(cv, "RSDS", 4)) continue;
        img->debug.present = true;
        memcpy(img->debug.guid, cv + 4, 16);
        img->debug.age = rd32(cv + 20);
        u32 n = 0;
        while (n + 1 < sizeof(img->debug.pdb_path) && 24 + n < len && cv[24 + n]) {
            img->debug.pdb_path[n] = (char)cv[24 + n];
            ++n;
        }
        img->debug.pdb_path[n] = 0;
        return;
    }
}

bool te_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap) {
    *img = {};
    img->file = data;
    img->file_size = size;
    img->entry = RVA_NONE;
    if (size < TE_HDR || data[0] != 'V' || data[1] != 'Z') {
        snprintf(err, err_cap, "not a TE image (no VZ header)");
        return false;
    }
    const u16 machine = rd16(data + 2);
    const u32 nsec = data[4];
    const u32 stripped = rd16(data + 6);
    const u32 entry = rd32(data + 8);
    const u64 image_base = rd64(data + 16);
    const Rva reloc_dir = rd32(data + 24), debug_dir = rd32(data + 32);
    const u32 reloc_size = rd32(data + 28), debug_size = rd32(data + 36);
    switch (machine) {
        case 0x014C: img->arch = ARCH_X86;   img->isa = ISA_X86;   img->abi = ABI_UEFI;       break;
        case 0x8664: img->arch = ARCH_X64;   img->isa = ISA_X64;   img->abi = ABI_UEFI;       break;
        case 0xAA64:
        case 0xA641:
        case 0xA64E: img->arch = ARCH_ARM64; img->isa = ISA_ARM64; img->abi = ABI_UEFI_ARM64; break;
        case 0x01C4: img->arch = ARCH_ARM32; img->isa = ISA_THUMB; img->abi = ABI_UEFI_ARM32; break;
        default:
            snprintf(err, err_cap, "unsupported TE machine type 0x%04X (only x86 / x86-64 / ARM / ARM64)", machine);
            return false;
    }
    if (stripped < TE_HDR) {
        snprintf(err, err_cap, "bad TE StrippedSize 0x%X", stripped);
        return false;
    }
    const u64 sec_table = TE_HDR;
    const u64 hdr_end = sec_table + (u64)nsec * 40;
    if (hdr_end > size) {
        snprintf(err, err_cap, "TE section table runs past the end of the file");
        return false;
    }
    const u64 span_limit = ld_span_limit(size);
    const u64 max_te = span_limit < MAX_TE_IMAGE ? span_limit : MAX_TE_IMAGE;
    const u32 shift = stripped - TE_HDR;            // image rva = TE file offset + shift
    u64 image_size = (u64)shift + hdr_end;
    if (image_size > max_te) {
        snprintf(err, err_cap, "TE image header exceeds span limit");
        return false;
    }
    for (u32 i = 0; i < nsec; ++i) {
        const u8* sh = data + sec_table + (u64)i * 40;
        const u32 va = rd32(sh + 12), vsize = rd32(sh + 8), raw = rd32(sh + 16);
        const u64 end = (u64)va + (vsize ? vsize : raw);
        if (end > image_size && end <= max_te) image_size = end;
    }
    img->mem_size = (u32)((image_size + 0xFFF) & ~0xFFFull);
    if (img->mem_size > max_te) img->mem_size = (u32)max_te;
    img->mem = (u8*)VirtualAlloc(nullptr, img->mem_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!img->mem) {
        snprintf(err, err_cap, "out of memory for a 0x%X byte image", img->mem_size);
        return false;
    }
    memcpy(img->mem + shift, data, hdr_end);
    img->base = opts && opts->has_base ? opts->base : image_base;
    img->format = FMT_TE;
    img->subsystem = data[5];
    img->segs = arena_push_array<Segment>(arena, nsec ? nsec : 1);
    if (!img->segs) { image_free(img); snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 i = 0; i < nsec; ++i) {
        const u8* sh = data + sec_table + (u64)i * 40;
        Segment* s = &img->segs[img->seg_count++];
        memcpy(s->name, sh, 8);
        s->name[8] = 0;
        s->rva = rd32(sh + 12);
        u32 vsize = rd32(sh + 8);
        const u32 raw_size = rd32(sh + 16), raw_ptr = rd32(sh + 20);
        if (!vsize) vsize = raw_size;
        if (s->rva >= img->mem_size) { img_warn(img, "section %s outside the image", s->name); vsize = 0; }
        else if (vsize > img->mem_size - s->rva) vsize = img->mem_size - s->rva;
        s->vsize = vsize;
        s->flags = te_seg_flags(rd32(sh + 36));
        // File offset in the TE = PointerToRawData - shift.
        u64 n = raw_size < vsize ? raw_size : vsize;
        if (raw_ptr < shift) {
            if (n) img_warn(img, "section %s raw data lies in the stripped header", s->name);
            n = 0;
        }
        const u64 off = raw_ptr >= shift ? raw_ptr - shift : 0;
        if (off > size) n = 0;
        else if (n > size - off) { img_warn(img, "section %s raw data runs past the end of the file", s->name); n = size - off; }
        s->file_off = (u32)off;
        s->file_size = (u32)n;
        if (n) memcpy(img->mem + s->rva, data + off, n);
    }
    const Rva entry_rva = img->arch == ARCH_ARM32 ? (entry & ~1u) : entry;
    if (entry && entry_rva < img->mem_size) img->entry = entry_rva;
    else if (entry) img_warn(img, "entry point 0x%X outside the image", entry);
    load_relocs(img, arena, reloc_dir, reloc_size);
    load_debug(img, debug_dir, debug_size, shift);
    return true;
}
