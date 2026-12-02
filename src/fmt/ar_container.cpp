// Container-table rows (fmt/container.h) for `ar` archives (archive_list) and fat Mach-O files (macho_list_slices):
// the member browser and `members` list them like zip / UEFI entries; members open through LoadOptions.member.
#include "fmt/archive.h"
#include "fmt/container.h"
#include "fmt/macho.h"
#include "core/arena.h"
#include <stdio.h>
#include <string.h>

static const char* member_kind_name(u8 kind) {
    switch (kind) {
        case ARM_SYMTAB: return "symbol index";
        case ARM_NAMES: return "long names";
        case ARM_COFF: return "COFF object";
        case ARM_COFF_IMPORT: return "import";
        case ARM_ELF: return "ELF object";
        case ARM_MACHO: return "Mach-O object";
        default: return "other";
    }
}

bool ar_container_detect(const u8* d, u64 n) { return archive_detect(d, n); }

bool ar_container_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    Archive ar;
    char warn[128];
    if (!archive_list(d, n, arena, &ar, warn, sizeof(warn))) {
        snprintf(err, err_cap, "%s", warn);
        return false;
    }
    out->kind = CT_AR;
    out->src = d;
    out->src_size = n;
    if (warn[0]) snprintf(out->warnings, sizeof(out->warnings), "%s", warn);
    out->entries = arena_push_array<ContainerEntry>(arena, ar.count ? ar.count : 1);
    if (!out->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 i = 0; i < ar.count; ++i) {
        const ArMember& m = ar.members[i];
        ContainerEntry* e = &out->entries[out->count++];
        e->path = m.name;
        e->size = e->packed = m.size;
        e->offset = m.offset;
        e->parent = CE_NONE;
        e->data = m.size ? d + m.offset : nullptr;
        if (m.kind == ARM_COFF || m.kind == ARM_ELF || m.kind == ARM_MACHO || m.kind == ARM_COFF_IMPORT) e->flags = CE_IMAGE;
        if (m.kind == ARM_COFF_IMPORT) {
            char tmp[300];
            if (m.imp_name) snprintf(tmp, sizeof(tmp), "import %s!%s", m.imp_dll, m.imp_name);
            else snprintf(tmp, sizeof(tmp), "import %s!#%u", m.imp_dll, m.imp_ordinal);
            e->label = arena_strdup(arena, tmp, strlen(tmp));
        } else {
            e->label = member_kind_name(m.kind);
        }
    }
    return true;
}

bool fat_container_detect(const u8* d, u64 n) {
    if (n < 8 || d[0] != 0xCA || d[1] != 0xFE || d[2] != 0xBA || (d[3] != 0xBE && d[3] != 0xBF)) return false;
    if (image_detect(d, n) != FMT_MACHO) return false;     // CAFEBABE is also the Java class magic (MANAGED.md §3.4)
    return macho_list_slices(d, n, nullptr, 0) > 0;
}

bool fat_container_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    const u32 count = macho_list_slices(d, n, nullptr, 0);
    MachoSlice* slices = count ? arena_push_array<MachoSlice>(arena, count) : nullptr;
    out->entries = count ? arena_push_array<ContainerEntry>(arena, count) : nullptr;
    if (!count || !slices || !out->entries) {
        snprintf(err, err_cap, count ? "out of memory" : "not a fat Mach-O file");
        return false;
    }
    macho_list_slices(d, n, slices, count);
    out->kind = CT_FAT;
    out->src = d;
    out->src_size = n;
    for (u32 i = 0; i < count; ++i) {
        ContainerEntry* e = &out->entries[out->count++];
        e->path = slices[i].name ? slices[i].name : "?";
        e->label = "Mach-O slice";
        e->size = e->packed = slices[i].size;
        e->offset = slices[i].offset;
        e->parent = CE_NONE;
        e->data = d + slices[i].offset;
        e->flags = CE_IMAGE;
    }
    return true;
}
