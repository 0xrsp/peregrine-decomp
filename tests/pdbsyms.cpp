// Reads `llvm-pdbutil dump --symbols` output: procedure records
//   "   664 | S_GPROC32 [size = 48] `memcpy`"
//   "         parent = 0, end = 1192, addr = 0001:91360, code size = 1661"
//   "         type = ..., flags = noreturn | opt debuginfo"
// addr is section:offset in decimal. Our own PDB reader (M4) replaces this.
#include "test.h"
#include "core/vec.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool procs_load(ProcFile* pf, const char* path, const Image* img) {
    *pf = {};
    FILE* f = fopen(path, "rb");
    if (!f) return false;
    Vec<Proc> procs = {};
    Vec<char> names = {};
    char line[8192];
    Proc* cur = nullptr;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "| S_GPROC32 ") || strstr(line, "| S_LPROC32 ")) {
            cur = vec_push(&procs);
            if (!cur) break;
            cur->rva = RVA_NONE;
            cur->name = names.count;
            const char* a = strchr(line, '`');
            const char* b = strrchr(line, '`');
            for (const char* c = a ? a + 1 : b; a && c < b; ++c) vec_push(&names, *c);
            vec_push(&names, '\0');
            continue;
        }
        if (!cur) continue;
        if (const char* at = strstr(line, "addr = ")) {
            unsigned sec = 0, off = 0, size = 0;
            if (sscanf(at, "addr = %u:%u, code size = %u", &sec, &off, &size) >= 2 && sec >= 1 && sec <= img->seg_count)
                cur->rva = img->segs[sec - 1].rva + off;
            cur->size = size;
        } else if (const char* fl = strstr(line, "flags = ")) {
            cur->noreturn = strstr(fl, "noreturn") != nullptr;
            cur = nullptr;
        }
    }
    fclose(f);
    // Drop records without an address (shouldn't happen) and keep the first record per address.
    u32 n = 0;
    for (u32 i = 0; i < procs.count; ++i)
        if (procs.data[i].rva != RVA_NONE) procs.data[n++] = procs.data[i];
    pf->procs = procs.data;
    pf->count = n;
    pf->names = names.data;
    return n > 0;
}

void procs_free(ProcFile* pf) {
    free(pf->procs);
    free(pf->names);
    *pf = {};
}

const Proc* procs_at(const ProcFile* pf, Rva rva) {
    for (u32 i = 0; i < pf->count; ++i)
        if (pf->procs[i].rva == rva) return &pf->procs[i];
    return nullptr;
}
