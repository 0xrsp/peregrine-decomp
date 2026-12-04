// .eh_frame function starts of a loaded image through the dbg/dwarf CFI parser (one FDE reader for loaders and
// debug info). The section is read from the laid-out image, so relocated objects work too.
#include "fmt/ldutil.h"
#include "dbg/dwarf/cfi.h"
#include "core/vec.h"
#include <stdlib.h>

u32 ld_eh_frame_starts(Image* img, Rva eh_frame, u64 size, Vec<Rva>* out) {
    if (eh_frame >= img->mem_size || !size) return 0;
    if (size > img->mem_size - eh_frame) size = img->mem_size - eh_frame;
    DwarfSections secs = {};
    secs.container = DWC_ELF;
    secs.addr_size = arch_is_64(img->arch) ? 8 : 4;
    secs.image_base = img->base;
    DwSection& s = secs.sec[DWS_EH_FRAME];
    s.data = img->mem + eh_frame;
    s.size = size;
    s.addr = img->base + eh_frame;
    Cfi cfi;
    if (!cfi_parse(&cfi, &secs)) return 0;
    if (cfi.warnings[0]) img_warn(img, ".eh_frame: %s", cfi.warnings);
    u32 n = 0;
    for (u32 i = 0; i < cfi.fde_count; ++i) {
        const Rva r = image_rva(img, cfi.fdes[i].lo);
        if (r != RVA_NONE && image_is_exec(img, r) && vec_push(out, r)) ++n;
    }
    cfi_free(&cfi);
    return n;
}
