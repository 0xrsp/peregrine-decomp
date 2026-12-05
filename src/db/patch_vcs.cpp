// Structured patch history ("pseudo mini-VCS") stored inside Database (.pgdb).
#include "db/patch_vcs.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static constexpr u32 VCS_NONE = 0xFFFFFFFFu;

const char* patch_change_kind_name(u8 kind) {
    static const char* const names[PCHG_KIND_COUNT] = {
        "Assemble", "NOP", "Invert branch", "Always jump", "Never jump", "Hex edit", "C Recompile",
    };
    return kind < PCHG_KIND_COUNT ? names[kind] : "?";
}

const char* patch_change_kind_badge(u8 kind) {
    static const char* const badges[PCHG_KIND_COUNT] = {
        "ASM", "NOP", "INV", "JMP", "NOP", "HEX", "C",
    };
    return kind < PCHG_KIND_COUNT ? badges[kind] : "?";
}

void vcs_init(PatchVcs* v) {
    *v = {};
    vec_push(&v->blobs, (u8)0);
    v->grow_base = RVA_NONE;
    v->next_id = 1;
}

void vcs_free(PatchVcs* v) {
    vec_free(&v->changes);
    vec_free(&v->blobs);
    vec_free(&v->relocs);
    *v = {};
}

const char* vcs_str(const PatchVcs* v, u32 off) {
    if (!v || !off || off >= v->blobs.count) return "";
    if (!memchr(v->blobs.data + off, 0, v->blobs.count - off)) return "";
    return (const char*)(v->blobs.data + off);
}

const u8* vcs_bytes(const PatchVcs* v, u32 off, u32 len) {
    if (!v || !len || off > v->blobs.count || len > v->blobs.count - off) return nullptr;
    return v->blobs.data + off;
}

void vcs_set_output_path(PatchVcs* v, const char* path8) {
    if (!v) return;
    if (!path8 || !path8[0]) v->output_path[0] = 0;
    else strncpy_s(v->output_path, path8, _TRUNCATE);
    ++v->version;
}

static u32 vcs_align(const PatchVcs* v) {
    const u32 a = v->grow_align;
    return a >= 0x1000u && (a & (a - 1)) == 0 ? a : 0x1000u;
}

GrowCursor vcs_grow_cursor(const PatchVcs* v, Rva suggested_base, u32 suggested_align) {
    GrowCursor g = {};
    g.base = v && v->grow_base != RVA_NONE ? v->grow_base : suggested_base;
    g.cursor = v ? v->grow_cursor : 0;
    g.align = v && v->grow_align ? v->grow_align : suggested_align;
    return g;
}

bool vcs_alloc(PatchVcs* v, Rva suggested_base, u32 suggested_align, u32 rx_size, u32 rw_size,
               Rva* rx_rva, Rva* rw_rva) {
    if (rx_rva) *rx_rva = RVA_NONE;
    if (rw_rva) *rw_rva = RVA_NONE;
    if (!v) return false;
    const GrowCursor g = vcs_grow_cursor(v, suggested_base, suggested_align);
    GrowPlace pl = {};
    if (!grow_place(&g, rx_size, rw_size, &pl)) return false;
    v->grow_base = g.base;
    v->grow_align = g.align;
    v->grow_cursor = pl.end;
    if (rx_rva && rx_size) *rx_rva = g.base + pl.rx_off;
    if (rw_rva && rw_size) *rw_rva = g.base + pl.rw_off;
    ++v->version;
    return true;
}

static bool ensure_blob_base(PatchVcs* v) {
    if (v->blobs.count > 0) return true;
    return vec_push(&v->blobs, (u8)0);
}

static u32 append_bytes(PatchVcs* v, const u8* data, u32 len, bool* ok) {
    if (!data || !len) return 0;
    if (len > 0x7FFFFFFFu - v->blobs.count || !vec_reserve(&v->blobs, v->blobs.count + len)) {
        *ok = false;
        return 0;
    }
    const u32 off = v->blobs.count;
    memcpy(v->blobs.data + off, data, len);
    v->blobs.count += len;
    return off;
}

static u32 append_str(PatchVcs* v, const char* s, u32* out_len, bool* ok) {
    if (out_len) *out_len = 0;
    if (!s || !s[0]) return 0;
    const size_t n = strlen(s);
    if (n >= 0x7FFFFFFFu || (u32)n + 1u > 0x7FFFFFFFu - v->blobs.count ||
        !vec_reserve(&v->blobs, v->blobs.count + (u32)n + 1u)) {
        *ok = false;
        return 0;
    }
    const u32 off = v->blobs.count;
    memcpy(v->blobs.data + off, s, n + 1u);
    v->blobs.count += (u32)n + 1u;
    if (out_len) *out_len = (u32)n;
    return off;
}

u32 vcs_add_change(PatchVcs* v, const PatchChangeInput* in, bool replace_same_func) {
    if (!v || !in || !ensure_blob_base(v)) return 0;
    if (v->next_id == 0) v->next_id = 1;

    const u32 old_blobs = v->blobs.count;
    const u32 old_relocs = v->relocs.count;
    bool ok = true;

    PatchChange first_prior = {};
    bool have_prior = false;
    if (replace_same_func) {
        for (u32 i = 0; i < v->changes.count; ++i) {
            if (v->changes.data[i].kind == in->kind && v->changes.data[i].rva == in->rva) {
                first_prior = v->changes.data[i];
                have_prior = true;
                break;
            }
        }
    }

    PatchChange ch = {};
    ch.id = v->next_id;
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ch.time = ((u64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    ch.rva = in->rva;
    const bool has_alloc = in->alloc_rva != RVA_NONE && in->alloc_bytes && in->alloc_bytes_len > 0;
    ch.alloc_rva = has_alloc ? in->alloc_rva : RVA_NONE;
    ch.alloc_size = has_alloc ? in->alloc_bytes_len : 0;
    ch.kind = in->kind;
    ch.enabled = 1;
    ch.grew = in->grew ? 1 : 0;
    if (has_alloc && in->has_rw && in->rw_off < in->alloc_bytes_len) {
        ch.flags = PCF_RW;
        ch.rw_off = in->rw_off;
    }

    ch.title_off = append_str(v, in->title, nullptr, &ok);

    // Preserve original unmodified bytes from the earliest change at this rva when replacing.
    if (have_prior && first_prior.orig_bytes_len > 0 &&
        first_prior.orig_bytes_off <= old_blobs && first_prior.orig_bytes_len <= old_blobs - first_prior.orig_bytes_off) {
        if (!in->orig_bytes || !in->orig_bytes_len) {
            ch.orig_bytes_off = first_prior.orig_bytes_off;
            ch.orig_bytes_len = first_prior.orig_bytes_len;
        } else if (first_prior.orig_bytes_len >= in->orig_bytes_len) {
            ch.orig_bytes_off = first_prior.orig_bytes_off;
            ch.orig_bytes_len = in->orig_bytes_len;
        } else {
            ch.orig_bytes_off = append_bytes(v, in->orig_bytes, in->orig_bytes_len, &ok);
            ch.orig_bytes_len = ok ? in->orig_bytes_len : 0;
            if (ok) memcpy(v->blobs.data + ch.orig_bytes_off, v->blobs.data + first_prior.orig_bytes_off, first_prior.orig_bytes_len);
        }
    } else if (in->orig_bytes && in->orig_bytes_len > 0) {
        ch.orig_bytes_off = append_bytes(v, in->orig_bytes, in->orig_bytes_len, &ok);
        ch.orig_bytes_len = ok ? in->orig_bytes_len : 0;
    }

    if (in->new_bytes && in->new_bytes_len > 0) {
        ch.new_bytes_off = append_bytes(v, in->new_bytes, in->new_bytes_len, &ok);
        ch.new_bytes_len = ok ? in->new_bytes_len : 0;
    }
    ch.orig_size = ch.orig_bytes_len ? ch.orig_bytes_len : ch.new_bytes_len;

    if (has_alloc) {
        ch.alloc_bytes_off = append_bytes(v, in->alloc_bytes, in->alloc_bytes_len, &ok);
        ch.alloc_bytes_len = ok ? in->alloc_bytes_len : 0;
    }

    if (in->src_orig && in->src_orig[0]) {
        ch.src_orig_off = append_str(v, in->src_orig, &ch.src_orig_len, &ok);
    } else if (have_prior && first_prior.src_orig_off && first_prior.src_orig_len) {
        ch.src_orig_off = first_prior.src_orig_off;
        ch.src_orig_len = first_prior.src_orig_len;
    }
    ch.src_new_off = append_str(v, in->src_new, &ch.src_new_len, &ok);

    if (ok && in->relocs && in->reloc_count > 0) {
        if (in->reloc_count > 0x7FFFFFFFu - v->relocs.count ||
            !vec_reserve(&v->relocs, v->relocs.count + in->reloc_count)) {
            ok = false;
        } else {
            ch.reloc_first = v->relocs.count;
            ch.reloc_count = in->reloc_count;
            for (u32 i = 0; i < in->reloc_count; ++i) {
                PatchRelocRec rr = {};
                rr.rva = in->relocs[i].rva;
                rr.width = in->relocs[i].width;
                v->relocs.data[v->relocs.count++] = rr;
            }
        }
    }

    if (!ok || !vec_push(&v->changes, ch)) {
        v->blobs.count = old_blobs;
        v->relocs.count = old_relocs;
        return 0;
    }

    if (replace_same_func) {
        for (u32 i = 0; i + 1 < v->changes.count; ++i) {
            PatchChange& old = v->changes.data[i];
            if (old.kind == in->kind && old.rva == in->rva && old.enabled) old.enabled = 0;
        }
    }

    if (vcs_has_alloc(ch)) {
        if (v->grow_base == RVA_NONE) v->grow_base = ch.alloc_rva;
        if (ch.alloc_rva >= v->grow_base) {
            const u64 align = (ch.flags & PCF_RW) ? vcs_align(v) : 16u;
            const u64 end_off = ((u64)(ch.alloc_rva - v->grow_base) + ch.alloc_bytes_len + align - 1) & ~(align - 1);
            if (end_off <= 0x7FFFFFFFull && (u32)end_off > v->grow_cursor) v->grow_cursor = (u32)end_off;
        }
    }

    ++v->next_id;
    ++v->version;
    v->binary_dirty = true;
    return ch.id;
}

u32 vcs_find_id(const PatchVcs* v, u32 id) {
    if (!v || !id) return VCS_NONE;
    for (u32 i = 0; i < v->changes.count; ++i)
        if (v->changes.data[i].id == id) return i;
    return VCS_NONE;
}

u32 vcs_find_at(const PatchVcs* v, Rva rva) {
    if (!v) return VCS_NONE;
    for (u32 i = v->changes.count; i-- > 0;)
        if (v->changes.data[i].rva == rva) return i;
    return VCS_NONE;
}

u32 vcs_find_crecompile(const PatchVcs* v, Rva func_rva) {
    if (!v) return VCS_NONE;
    u32 fallback = VCS_NONE;
    for (u32 i = v->changes.count; i-- > 0;) {
        const PatchChange& ch = v->changes.data[i];
        if (ch.kind != PCHG_CRECOMPILE || ch.rva != func_rva) continue;
        if (ch.enabled) return i;
        if (fallback == VCS_NONE) fallback = i;
    }
    return fallback;
}

bool vcs_set_enabled(PatchVcs* v, u32 id, bool enabled) {
    const u32 idx = vcs_find_id(v, id);
    if (idx == VCS_NONE) return false;
    const u8 want = enabled ? 1 : 0;
    if (v->changes.data[idx].enabled != want) {
        v->changes.data[idx].enabled = want;
        ++v->version;
        v->binary_dirty = true;
    }
    return true;
}

bool vcs_remove_change(PatchVcs* v, u32 id) {
    const u32 idx = vcs_find_id(v, id);
    if (idx == VCS_NONE) return false;
    memmove(v->changes.data + idx, v->changes.data + idx + 1, (size_t)(v->changes.count - idx - 1) * sizeof(PatchChange));
    --v->changes.count;
    ++v->version;
    v->binary_dirty = true;
    return true;
}

static bool ranges_overlap(Rva a, u32 alen, Rva b, u32 blen) {
    const u64 a1 = (u64)a + (alen ? alen : 1u);
    const u64 b1 = (u64)b + (blen ? blen : 1u);
    return (u64)a < b1 && (u64)b < a1;
}

u32 vcs_remove_range(PatchVcs* v, Rva rva, u32 len) {
    if (!v || !len) return 0;
    u32 kept = 0;
    u32 removed = 0;
    for (u32 i = 0; i < v->changes.count; ++i) {
        const PatchChange& ch = v->changes.data[i];
        const u32 ch_len = ch.new_bytes_len ? ch.new_bytes_len : (ch.orig_size ? ch.orig_size : 1u);
        bool hit = ranges_overlap(ch.rva, ch_len, rva, len);
        if (!hit && vcs_has_alloc(ch))
            hit = ranges_overlap(ch.alloc_rva, ch.alloc_bytes_len, rva, len);
        if (hit) ++removed;
        else v->changes.data[kept++] = ch;
    }
    v->changes.count = kept;
    if (removed) {
        ++v->version;
        v->binary_dirty = true;
    }
    return removed;
}

void vcs_revert_all(PatchVcs* v) {
    if (!v) return;
    v->changes.count = 0;
    v->relocs.count = 0;
    v->blobs.count = 0;
    vec_push(&v->blobs, (u8)0);
    v->grow_base = RVA_NONE;
    v->grow_cursor = 0;
    v->grow_align = 0;
    ++v->version;
    v->binary_dirty = true;
}

bool vcs_build_effective(const PatchVcs* v, const Image* orig_img, PatchSet* out_ps,
                         Rva* out_grow_rva, Vec<u8>* out_grow_sec, Vec<GrowSpan>* out_rw, Vec<GrowReloc>* out_relocs,
                         char* err, u32 err_cap) {
    char local_err[128];
    char* eb = (err && err_cap) ? err : local_err;
    const u32 ec = (err && err_cap) ? err_cap : (u32)sizeof(local_err);
    eb[0] = 0;

    if (out_ps) patch_free(out_ps);
    if (out_grow_rva) *out_grow_rva = RVA_NONE;
    if (out_grow_sec) out_grow_sec->count = 0;
    if (out_rw) out_rw->count = 0;
    if (out_relocs) out_relocs->count = 0;
    if (!v || !orig_img) {
        snprintf(eb, ec, "invalid arguments");
        return false;
    }

    // Pass 1: size and assemble the effective grown area from all enabled changes that allocated in it. Writable
    // parts become whole aligned spans (allocations never share a page between code and data, see grow_place).
    const u32 align = vcs_align(v);
    u64 max_grow = 0;
    for (u32 i = 0; i < v->changes.count; ++i) {
        const PatchChange& ch = v->changes.data[i];
        if (!ch.enabled || !vcs_has_alloc(ch)) continue;
        if (v->grow_base == RVA_NONE || ch.alloc_rva < v->grow_base) {
            snprintf(eb, ec, "patch #%u has invalid growth RVA 0x%X", ch.id, ch.alloc_rva);
            return false;
        }
        if (!vcs_bytes(v, ch.alloc_bytes_off, ch.alloc_bytes_len)) {
            snprintf(eb, ec, "patch #%u has corrupt payload bytes", ch.id);
            return false;
        }
        const u64 off = ch.alloc_rva - v->grow_base;
        u64 end_off = off + ch.alloc_bytes_len;
        if (ch.flags & PCF_RW) {
            const u64 rw_start = off + ch.rw_off;
            end_off = (end_off + align - 1) & ~(u64)(align - 1);
            if (ch.rw_off >= ch.alloc_bytes_len || rw_start % align) {
                snprintf(eb, ec, "patch #%u has a misaligned data part", ch.id);
                return false;
            }
            if (end_off <= 0x7FFFFFFFull && out_rw &&
                !vec_push(out_rw, GrowSpan{ (u32)rw_start, (u32)(end_off - rw_start) })) {
                snprintf(eb, ec, "out of memory");
                return false;
            }
        }
        if (end_off > 0x7FFFFFFFull) {
            snprintf(eb, ec, "patch section exceeds maximum size");
            return false;
        }
        if (end_off > max_grow) max_grow = end_off;
    }
    if (out_rw && out_rw->count > 1) {
        qsort(out_rw->data, out_rw->count, sizeof(GrowSpan), [](const void* a, const void* b) {
            const u32 x = ((const GrowSpan*)a)->off, y = ((const GrowSpan*)b)->off;
            return x < y ? -1 : x > y;
        });
        for (u32 i = 1; i < out_rw->count; ++i) {
            if (out_rw->data[i].off < out_rw->data[i - 1].off + out_rw->data[i - 1].size) {
                snprintf(eb, ec, "patches have overlapping data parts");
                return false;
            }
        }
    }

    if (max_grow > 0) {
        if (out_grow_sec) {
            if (!vec_reserve(out_grow_sec, (u32)max_grow)) {
                snprintf(eb, ec, "out of memory");
                return false;
            }
            memset(out_grow_sec->data, 0, (size_t)max_grow);
            out_grow_sec->count = (u32)max_grow;
            for (u32 i = 0; i < v->changes.count; ++i) {
                const PatchChange& ch = v->changes.data[i];
                if (!ch.enabled || !vcs_has_alloc(ch)) continue;
                const u8* payload = vcs_bytes(v, ch.alloc_bytes_off, ch.alloc_bytes_len);
                memcpy(out_grow_sec->data + (ch.alloc_rva - v->grow_base), payload, ch.alloc_bytes_len);
            }
        }
        if (out_grow_rva) *out_grow_rva = v->grow_base;
    }

    // Pass 2: replay enabled in-place patches / trampolines chronologically and gather active ASLR relocs.
    for (u32 i = 0; i < v->changes.count; ++i) {
        const PatchChange& ch = v->changes.data[i];
        if (!ch.enabled) continue;
        if (ch.new_bytes_len > 0 && out_ps) {
            const u8* nb = vcs_bytes(v, ch.new_bytes_off, ch.new_bytes_len);
            if (!nb) {
                snprintf(eb, ec, "patch #%u has corrupt replacement bytes", ch.id);
                return false;
            }
            if (!patch_write(out_ps, orig_img, ch.rva, nb, ch.new_bytes_len, eb, ec)) return false;
        }
        if (ch.reloc_count > 0 && out_relocs) {
            if (ch.reloc_first > v->relocs.count || ch.reloc_count > v->relocs.count - ch.reloc_first) {
                snprintf(eb, ec, "patch #%u has corrupt relocation range", ch.id);
                return false;
            }
            for (u32 k = 0; k < ch.reloc_count; ++k) {
                const PatchRelocRec& rr = v->relocs.data[ch.reloc_first + k];
                if (!vec_push(out_relocs, GrowReloc{ rr.rva, rr.width })) {
                    snprintf(eb, ec, "out of memory");
                    return false;
                }
            }
        }
    }
    return true;
}

void vcs_stats(const PatchVcs* v, u32* active_count, u32* inplace_bytes, u32* grow_bytes) {
    u32 active = 0, inplace = 0, grow = 0;
    if (v) {
        for (u32 i = 0; i < v->changes.count; ++i) {
            const PatchChange& ch = v->changes.data[i];
            if (!ch.enabled) continue;
            ++active;
            inplace += ch.new_bytes_len;
            if (vcs_has_alloc(ch)) grow += ch.alloc_bytes_len;
        }
    }
    if (active_count) *active_count = active;
    if (inplace_bytes) *inplace_bytes = inplace;
    if (grow_bytes) *grow_bytes = grow;
}
