// .pgsig reader: maps a set and validates every table bound before anything points into it.
#include "sig/sig.h"
#include "core/decompress.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char SIG_MAGIC[8] = { 'P', 'G', 'S', 'I', 'G', '\r', '\n', 0x1A };

u8 sig_family_of(Format f) {
    switch (f) {
    case FMT_PE:
    case FMT_TE:
    case FMT_COFF_OBJ: return SIGF_COFF;
    case FMT_ELF:
    case FMT_ELF_REL: return SIGF_ELF;
    case FMT_MACHO:
    case FMT_MACHO_OBJ: return SIGF_MACHO;
    default: return SIGF_NONE;
    }
}

static bool table_ok(u64 size, u32 off, u32 count, u32 elem, u32 align) {
    if (off % align) return false;
    const u64 end = (u64)off + (u64)count * elem;
    return off >= sizeof(SigHeader) && end <= size;
}

// Which of the first SIG_PREFIX bytes pattern_ok compares (mask bits below the length).
static void prefix_mask(const SigFunc& f, u64* lo, u32* hi) {
    const u32 n = f.len < SIG_PREFIX ? f.len : SIG_PREFIX;
    *lo = 0;
    *hi = 0;
    for (u32 i = 0; i < n; ++i) {
        if (!(f.mask >> i & 1)) continue;
        if (i < 8) *lo |= 0xFFull << (8 * i);
        else *hi |= 0xFFu << (8 * (i - 8));
    }
}

static void prefix_bytes(const u8* p, u64* lo, u32* hi) {
    memcpy(lo, p, 8);
    memcpy(hi, p + 8, 4);
}

static void free_prefix_index(SigSet* s) {
    for (u32 g = 0; g < s->prefix_group_count && s->prefix_groups; ++g) free(s->prefix_groups[g].filter);
    free(s->prefix);
    free(s->prefix_groups);
    s->prefix = nullptr;
    s->prefix_groups = nullptr;
    s->prefix_group_count = 0;
}

static void build_prefix_index(SigSet* s) {
    s->prefix = nullptr;
    s->prefix_groups = nullptr;
    s->prefix_group_count = 0;
    const u32 n = s->func_count;
    if (!n) return;
    struct Tmp { u64 mlo; u32 mhi; u32 func; };
    Tmp* t = (Tmp*)malloc((size_t)n * sizeof(Tmp));
    s->prefix = (SigPrefixEntry*)malloc((size_t)n * sizeof(SigPrefixEntry));
    if (!t || !s->prefix) { free(t); free_prefix_index(s); return; }
    for (u32 i = 0; i < n; ++i) {
        prefix_mask(s->funcs[i], &t[i].mlo, &t[i].mhi);
        t[i].func = i;
    }
    // Group by mask (order irrelevant), then by masked bytes and index inside a group.
    qsort(t, n, sizeof(Tmp), [](const void* x, const void* y) {
        const Tmp* a = (const Tmp*)x;
        const Tmp* b = (const Tmp*)y;
        if (a->mlo != b->mlo) return a->mlo < b->mlo ? -1 : 1;
        if (a->mhi != b->mhi) return a->mhi < b->mhi ? -1 : 1;
        return a->func < b->func ? -1 : a->func > b->func;
    });
    u32 groups = 0;
    for (u32 i = 0; i < n; ++i) groups += !i || t[i].mlo != t[i - 1].mlo || t[i].mhi != t[i - 1].mhi;
    s->prefix_groups = (SigPrefixGroup*)malloc((size_t)groups * sizeof(SigPrefixGroup));
    if (!s->prefix_groups) { free(t); free_prefix_index(s); return; }
    for (u32 i = 0; i < n; ++i) {
        if (!i || t[i].mlo != t[i - 1].mlo || t[i].mhi != t[i - 1].mhi)
            s->prefix_groups[s->prefix_group_count++] = SigPrefixGroup{ t[i].mlo, t[i].mhi, i, 0, nullptr };
        ++s->prefix_groups[s->prefix_group_count - 1].count;
        u64 lo;
        u32 hi;
        prefix_bytes(s->funcs[t[i].func].pat, &lo, &hi);
        s->prefix[i] = SigPrefixEntry{ lo & t[i].mlo, hi & t[i].mhi, t[i].func };
    }
    free(t);
    for (u32 g = 0; g < s->prefix_group_count; ++g) {
        const SigPrefixGroup& pg = s->prefix_groups[g];
        qsort(s->prefix + pg.first, pg.count, sizeof(SigPrefixEntry), [](const void* x, const void* y) {
            const SigPrefixEntry* a = (const SigPrefixEntry*)x;
            const SigPrefixEntry* b = (const SigPrefixEntry*)y;
            if (a->lo != b->lo) return a->lo < b->lo ? -1 : 1;
            if (a->hi != b->hi) return a->hi < b->hi ? -1 : 1;
            return a->func < b->func ? -1 : a->func > b->func;
        });
        if (pg.count < 16) continue;
        u64* f = (u64*)calloc(1024, sizeof(u64));
        if (!f) continue;                               // the lookup then searches the group directly
        for (u32 k = 0; k < pg.count; ++k) {
            const u32 slot = sig_prefix_slot(s->prefix[pg.first + k].lo, s->prefix[pg.first + k].hi);
            f[slot >> 6] |= 1ull << (slot & 63);
        }
        s->prefix_groups[g].filter = f;
    }
}

bool sig_open_memory(SigSet* s, const u8* data, u64 size, char* err, u32 err_cap) {
    *s = {};
    if (!data || size < sizeof(SigHeader) || size > 0xFFFFFFFFull) {
        snprintf(err, err_cap, "not a signature set (too small)");
        return false;
    }
    if ((uintptr_t)data % 8) {
        snprintf(err, err_cap, "signature data is not 8-byte aligned");
        return false;
    }
    const SigHeader* h = (const SigHeader*)data;
    if (memcmp(h->magic, SIG_MAGIC, 8) != 0) {
        snprintf(err, err_cap, "not a signature set (bad magic)");
        return false;
    }
    if (h->version != SIG_VERSION || h->header_size != sizeof(SigHeader)) {
        snprintf(err, err_cap, "unsupported signature set version %u", h->version);
        return false;
    }
    if (h->total_size != size || !h->arch || h->family == SIGF_NONE || h->family > SIGF_MACHO) {
        snprintf(err, err_cap, "damaged signature set header");
        return false;
    }
    if (!table_ok(size, h->funcs_off, h->func_count, sizeof(SigFunc), 8) ||
        !table_ok(size, h->fixes_off, h->fix_count, sizeof(u32), 4) ||
        !table_ok(size, h->refs_off, h->ref_count, sizeof(SigRef), 4) || !table_ok(size, h->str_off, h->str_size, 1, 1) ||
        h->str_size == 0 || data[h->str_off + h->str_size - 1] != 0 || h->head_end > h->func_count) {
        snprintf(err, err_cap, "damaged signature set tables");
        return false;
    }
    const SigFunc* f = (const SigFunc*)(data + h->funcs_off);
    for (u32 i = 0; i < h->func_count; ++i) {
        if (f[i].len == 0 || (u64)f[i].first_fix + f[i].fix_count > h->fix_count ||
            (u64)f[i].first_ref + f[i].ref_count > h->ref_count) {
            snprintf(err, err_cap, "damaged signature #%u", i);
            return false;
        }
    }
    s->data = data;
    s->size = size;
    s->hdr = h;
    s->funcs = f;
    s->func_count = h->func_count;
    s->head_end = h->head_end;
    s->fixes = (const u32*)(data + h->fixes_off);
    s->fix_count = h->fix_count;
    s->refs = (const SigRef*)(data + h->refs_off);
    s->ref_count = h->ref_count;
    s->str = (const char*)(data + h->str_off);
    s->str_size = h->str_size;
    build_prefix_index(s);

    return true;
}

bool sig_open_file(SigSet* s, const char* path, char* err, u32 err_cap) {
    *s = {};
    wchar_t w[1100];
    wide_from_utf8(w, 1100, path);
    MappedFile f;
    if (!file_map(&f, w)) {
        snprintf(err, err_cap, "%s: can't open", path);
        return false;
    }
    char e[200];
    if (!sig_open_memory(s, f.data, f.size, e, sizeof(e))) {
        snprintf(err, err_cap, "%s: %s", path, e);
        file_unmap(&f);
        *s = {};
        return false;
    }
    s->file = f;
    return true;
}

bool sig_verify(const SigSet* s) {
    return s->hdr && crc32_ieee(0, s->data + sizeof(SigHeader), s->size - sizeof(SigHeader)) == s->hdr->crc;
}

void sig_close(SigSet* s) {
    if (s->file.data) file_unmap(&s->file);
    free_prefix_index(s);
    *s = {};
}
