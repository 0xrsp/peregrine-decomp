// Guest memory: page table, frames, regions, accesses (mem.h).
#include "emu/mem.h"
#include <windows.h>
#include <stdlib.h>

namespace {

constexpr u32 FRAMES_PER_CHUNK = 256;                   // 1 MiB of frames per VirtualAlloc
constexpr u64 L1_COUNT = EMU_PT_L1_COUNT, L2_COUNT = EMU_PT_L2_COUNT, LEAF_COUNT = EMU_PT_LEAF_COUNT;
constexpr u64 PN_LIMIT = EMU_VA_LIMIT >> 12;
constexpr u64 MAX_RESERVED_PAGES = (64 * GiB) >> 12;    // reserved virtual-page cap
constexpr u64 MAX_PT_BYTES = 256 * MiB;                 // L2 + leaf page-table byte cap
constexpr u32 MAX_ALLOCS = 262144;                      // tracked reservation slot cap

alignas(4096) const u8 s_zero_frame[EMU_PAGE] = {};

// ---- frames ----

u8* frame_data(EmuFramePool* p, u32 id) {
    if (id == 0) return (u8*)s_zero_frame;      // read-only by contract: writes always copy first
    return p->chunks[id / FRAMES_PER_CHUNK] + (u64)(id % FRAMES_PER_CHUNK) * EMU_PAGE;
}

u32 frame_alloc(EmuFramePool* p) {
    if (p->live >= p->limit) return 0;
    u32 id;
    if (p->free_head) {
        id = p->free_head;
        memcpy(&p->free_head, frame_data(p, id), 4);
    } else {
        id = p->frame_count;
        if (id / FRAMES_PER_CHUNK >= p->chunk_count) {
            if (p->chunk_count == p->chunk_cap) {
                const u32 cap = p->chunk_cap ? p->chunk_cap * 2 : 16;
                u8** c = (u8**)realloc(p->chunks, cap * sizeof(u8*));
                if (!c) return 0;
                p->chunks = c;
                p->chunk_cap = cap;
            }
            u8* mem = (u8*)VirtualAlloc(nullptr, FRAMES_PER_CHUNK * EMU_PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (!mem) return 0;
            p->chunks[p->chunk_count++] = mem;
        }
        if (id >= p->refs_cap) {
            const u32 cap = p->refs_cap ? p->refs_cap * 2 : 1024;
            u32* r = (u32*)realloc(p->refs, cap * sizeof(u32));
            if (!r) return 0;
            p->refs = r;
            p->refs_cap = cap;
        }
        ++p->frame_count;
    }
    p->refs[id] = 1;
    ++p->live;
    return id;
}

void frame_release(EmuFramePool* p, u32 id) {
    if (id == 0) return;
    if (--p->refs[id]) return;
    memcpy(frame_data(p, id), &p->free_head, 4);
    p->free_head = id;
    --p->live;
}

void pool_release(EmuFramePool* p) {
    if (--p->users) return;
    for (u32 i = 0; i < p->chunk_count; ++i) VirtualFree(p->chunks[i], 0, MEM_RELEASE);
    free(p->chunks);
    free(p->refs);
    free(p);
}

// ---- page table ----

EmuPte* pte_get(const EmuMem* m, u64 pn) {
    if (!m->root || pn >= PN_LIMIT) return nullptr;
    EmuPtL2* l2 = m->root[pn >> 22];
    if (!l2) return nullptr;
    EmuPtLeaf* leaf = l2->leaves[(pn >> 11) & (L2_COUNT - 1)];
    return leaf ? &leaf->ptes[pn & (LEAF_COUNT - 1)] : nullptr;
}

EmuPte* pte_reserve(EmuMem* m, u64 pn, u32 alloc_id) {
    if (pn >= PN_LIMIT) return nullptr;
    if (!m->root && !(m->root = (EmuPtL2**)calloc(L1_COUNT, sizeof(EmuPtL2*)))) return nullptr;
    const u64 i1 = pn >> 22;
    const u64 i2 = (pn >> 11) & (L2_COUNT - 1);
    const u64 i3 = pn & (LEAF_COUNT - 1);
    EmuPtL2* l2 = m->root[i1];
    EmuPtLeaf* leaf = l2 ? l2->leaves[i2] : nullptr;
    if (!leaf) {
        const u64 need = (l2 ? 0 : sizeof(EmuPtL2)) + sizeof(EmuPtLeaf);
        if (m->pt_bytes > MAX_PT_BYTES || need > MAX_PT_BYTES - m->pt_bytes) return nullptr;
        bool new_l2 = false;
        if (!l2) {
            l2 = (EmuPtL2*)calloc(1, sizeof(EmuPtL2));
            if (!l2) return nullptr;
            new_l2 = true;
        }
        leaf = (EmuPtLeaf*)calloc(1, sizeof(EmuPtLeaf));
        if (!leaf) {
            if (new_l2) free(l2);
            return nullptr;
        }
        if (new_l2) {
            m->root[i1] = l2;
            m->pt_bytes += sizeof(EmuPtL2);
        }
        l2->leaves[i2] = leaf;
        ++l2->live;
        m->pt_bytes += sizeof(EmuPtLeaf);
    }
    EmuPte* e = &leaf->ptes[i3];
    if (e->state == EMU_PAGE_FREE) ++leaf->live;
    *e = { 0, alloc_id, EMU_PAGE_RESERVED, 0, 0, 0 };
    return e;
}

void pte_clear(EmuMem* m, u64 pn) {
    if (!m->root || pn >= PN_LIMIT) return;
    const u64 i1 = pn >> 22;
    EmuPtL2* l2 = m->root[i1];
    if (!l2) return;
    const u64 i2 = (pn >> 11) & (L2_COUNT - 1);
    EmuPtLeaf* leaf = l2->leaves[i2];
    if (!leaf) return;
    EmuPte* e = &leaf->ptes[pn & (LEAF_COUNT - 1)];
    if (e->state == EMU_PAGE_FREE) return;
    *e = {};
    if (--leaf->live == 0) {
        free(leaf);
        l2->leaves[i2] = nullptr;
        m->pt_bytes -= sizeof(EmuPtLeaf);
        if (--l2->live == 0) {
            free(l2);
            m->root[i1] = nullptr;
            m->pt_bytes -= sizeof(EmuPtL2);
        }
    }
}

u32 alloc_acquire(EmuMem* m, EmuAlloc** out) {
    if (m->alloc_free_head) {
        const u32 id = m->alloc_free_head;
        EmuAlloc* a = &m->allocs.data[id - 1];
        m->alloc_free_head = a->tag;
        *out = a;
        return id;
    }
    if (m->allocs.count >= MAX_ALLOCS) return 0;
    EmuAlloc* a = vec_push(&m->allocs);
    if (!a) return 0;
    *out = a;
    return m->allocs.count;
}

void alloc_release(EmuMem* m, u32 id) {
    EmuAlloc* a = &m->allocs.data[id - 1];
    *a = {};
    a->tag = m->alloc_free_head;
    m->alloc_free_head = id;
}

// Pages that are free can be skipped a whole missing node at a time: returns the first page number >= pn that might
// be in use (i.e. whose leaf exists), or PN_LIMIT.
u64 next_populated(const EmuMem* m, u64 pn) {
    while (pn < PN_LIMIT) {
        if (!m->root) return PN_LIMIT;
        const EmuPtL2* l2 = m->root[pn >> 22];
        if (!l2) { pn = ((pn >> 22) + 1) << 22; continue; }
        if (!l2->leaves[(pn >> 11) & (L2_COUNT - 1)]) { pn = ((pn >> 11) + 1) << 11; continue; }
        return pn;
    }
    return PN_LIMIT;
}

bool pte_free(const EmuPte* e) { return !e || e->state == EMU_PAGE_FREE; }

// First non-free page in [lo, hi), or hi.
u64 first_used(const EmuMem* m, u64 lo, u64 hi) {
    u64 pn = lo;
    while (pn < hi) {
        pn = next_populated(m, pn);
        if (pn >= hi) return hi;
        const EmuPtLeaf* leaf = m->root[pn >> 22]->leaves[(pn >> 11) & (L2_COUNT - 1)];
        const u64 leaf_end = ((pn >> 11) + 1) << 11;
        for (; pn < hi && pn < leaf_end; ++pn)
            if (!pte_free(&leaf->ptes[pn & (LEAF_COUNT - 1)])) return pn;
    }
    return hi;
}

// Last non-free page in [lo, hi), or ~0.
u64 last_used(const EmuMem* m, u64 lo, u64 hi) {
    if (!m->root || lo >= hi) return ~0ull;
    if (hi > PN_LIMIT) hi = PN_LIMIT;
    if (lo >= hi) return ~0ull;
    u64 pn = hi - 1;
    for (;;) {
        const u64 i1 = pn >> 22;
        const EmuPtL2* l2 = m->root[i1];
        if (!l2) {
            const u64 l2_base = i1 << 22;
            if (l2_base <= lo) return ~0ull;
            pn = l2_base - 1;
            continue;
        }
        const u64 i2 = (pn >> 11) & (L2_COUNT - 1);
        const EmuPtLeaf* leaf = l2->leaves[i2];
        const u64 leaf_base = (pn >> 11) << 11;
        if (!leaf) {
            if (leaf_base <= lo) return ~0ull;
            pn = leaf_base - 1;
            continue;
        }
        const u64 stop = lo > leaf_base ? lo : leaf_base;
        for (u64 q = pn; ; --q) {
            if (!pte_free(&leaf->ptes[q & (LEAF_COUNT - 1)])) return q;
            if (q == stop) break;
        }
        if (stop == lo) return ~0ull;
        pn = leaf_base - 1;
    }
}

void tlb_drop(EmuMem* m, u64 pn) {
    EmuTlbEntry* r = &m->tlb_r[pn & (EMU_TLB_SIZE - 1)];
    EmuTlbEntry* w = &m->tlb_w[pn & (EMU_TLB_SIZE - 1)];
    if (r->tag == pn) r->tag = ~0ull;
    if (w->tag == pn) w->tag = ~0ull;
}

// Gives the page its own frame (copy-on-write / demand-zero). False when the limit is reached.
bool make_private(EmuMem* m, u64 pn, EmuPte* e) {
    EmuFramePool* p = m->pool;
    if (e->frame && p->refs[e->frame] == 1) return true;
    const u32 id = frame_alloc(p);
    if (!id) return false;
    if (e->frame) memcpy(frame_data(p, id), frame_data(p, e->frame), EMU_PAGE);
    else memset(frame_data(p, id), 0, EMU_PAGE);
    frame_release(p, e->frame);
    e->frame = id;
    tlb_drop(m, pn);
    return true;
}

void notify_code(EmuMem* m, u64 pn, EmuPte* e) {
    if (!(e->flags & EMU_PTE_CODE)) return;
    e->flags &= ~EMU_PTE_CODE;
    if (m->on_code_write) m->on_code_write(m->code_user, pn << 12);
}

bool range_ok(u64 va, u64 size) {
    return size && !(va & EMU_PAGE_MASK) && va < EMU_VA_LIMIT && size <= EMU_VA_LIMIT - va;
}

bool readable(u8 prot) { return (prot & (EMU_PROT_R | EMU_PROT_W | EMU_PROT_X)) != 0; }

bool allowed(u8 prot, u8 access) {
    if (access == EMU_ACC_READ) return readable(prot);
    if (access == EMU_ACC_WRITE) return (prot & EMU_PROT_W) != 0;
    return (prot & EMU_PROT_X) != 0;
}

bool hook_overlaps(const EmuMem* m, u64 lo, u64 hi, u8 access) {
    for (u32 i = 0; i < m->hooks.count; ++i) {
        const EmuMemHook& h = m->hooks.data[i];
        if ((h.access & access) && h.lo < hi && lo < h.hi) return true;
    }
    return false;
}

void call_hooks(EmuMem* m, u64 va, u32 size, u8 access, const void* data) {
    const u64 end = va + size;
    for (u32 i = 0; i < m->hooks.count; ++i) {
        const EmuMemHook h = m->hooks.data[i];      // copy: a hook may remove hooks
        if ((h.access & access) && h.lo < end && va < h.hi) h.fn(h.user, va, size, access, data);
    }
}

void tlb_fill(EmuMem* m, u64 pn, EmuPte* e) {
    if (e->state != EMU_PAGE_COMMITTED || (e->prot & EMU_PROT_GUARD)) return;
    const u64 lo = pn << 12, hi = lo + EMU_PAGE;
    if (readable(e->prot) && !hook_overlaps(m, lo, hi, EMU_ACC_READ))
        m->tlb_r[pn & (EMU_TLB_SIZE - 1)] = { pn, frame_data(m->pool, e->frame) };
    if ((e->prot & EMU_PROT_W) && !(e->flags & EMU_PTE_CODE) && e->frame && m->pool->refs[e->frame] == 1 &&
        !hook_overlaps(m, lo, hi, EMU_ACC_READ | EMU_ACC_WRITE))      // RMW reads use this entry too
        m->tlb_w[pn & (EMU_TLB_SIZE - 1)] = { pn, frame_data(m->pool, e->frame) };
}

bool set_fault(EmuMem* m, u64 va, u8 access, u8 kind) {
    m->fault = { va, access, kind };
    return false;
}

// An access outside the guest's user half: the upper canonical half is kernel space (a #PF on supervisor pages, which
// Windows reports with the address), anything else is non-canonical (#GP). Measured against the host
// (emu-verify "kernel-half and non-canonical addresses").
bool outside_fault(EmuMem* m, u64 va, u8 access) {
    return set_fault(m, va, access, va >= 0xFFFF800000000000ull ? EMU_FAULT_PROT : EMU_FAULT_NONCANON);
}

}  // namespace

const char* emu_mem_status_name(u8 status) {
    switch (status) {
        case EMU_MEM_OK: return "ok";
        case EMU_MEM_E_ARGS: return "invalid range";
        case EMU_MEM_E_CONFLICT: return "range not free";
        case EMU_MEM_E_FREE: return "range not reserved";
        case EMU_MEM_E_NOT_COMMITTED: return "range not committed";
        case EMU_MEM_E_LIMIT: return "memory limit";
        case EMU_MEM_E_NOT_BASE: return "not an allocation base";
    }
    return "?";
}

bool emu_mem_init(EmuMem* m, u64 limit_bytes) {
    memset(m, 0, sizeof(*m));
    EmuFramePool* p = (EmuFramePool*)calloc(1, sizeof(EmuFramePool));
    if (!p) return false;
    p->frame_count = 1;         // id 0 = zero frame
    u64 frames = limit_bytes >> 12;
    if (frames < 16) frames = 16;
    if (frames > 0x7FFFFFFF) frames = 0x7FFFFFFF;
    p->limit = (u32)frames;
    p->users = 1;
    m->pool = p;
    m->next_hook_id = 1;
    emu_mem_tlb_flush(m);
    return true;
}

void emu_mem_free(EmuMem* m) {
    if (!m->pool) return;
    if (m->root) {
        for (u64 i = 0; i < L1_COUNT; ++i) {
            EmuPtL2* l2 = m->root[i];
            if (!l2) continue;
            for (u64 j = 0; j < L2_COUNT; ++j) {
                EmuPtLeaf* leaf = l2->leaves[j];
                if (!leaf) continue;
                for (u64 k = 0; k < LEAF_COUNT; ++k)
                    if (leaf->ptes[k].state == EMU_PAGE_COMMITTED) frame_release(m->pool, leaf->ptes[k].frame);
                free(leaf);
            }
            free(l2);
        }
        free(m->root);
    }
    pool_release(m->pool);
    vec_free(&m->allocs);
    vec_free(&m->hooks);
    memset(m, 0, sizeof(*m));
}

bool emu_mem_clone(EmuMem* dst, EmuMem* src) {
    memset(dst, 0, sizeof(*dst));
    dst->pool = src->pool;
    ++src->pool->users;
    dst->next_hook_id = 1;
    dst->committed_pages = src->committed_pages;
    dst->reserved_pages = src->reserved_pages;
    dst->alloc_free_head = src->alloc_free_head;
    emu_mem_tlb_flush(dst);
    emu_mem_tlb_flush(src);     // src's frames are shared now: its write entries must take the copy-on-write path
    if (src->allocs.count) {
        if (!vec_reserve(&dst->allocs, src->allocs.count)) { emu_mem_free(dst); return false; }
        memcpy(dst->allocs.data, src->allocs.data, src->allocs.count * sizeof(EmuAlloc));
        dst->allocs.count = src->allocs.count;
    }
    if (!src->root) return true;
    if (!(dst->root = (EmuPtL2**)calloc(L1_COUNT, sizeof(EmuPtL2*)))) { emu_mem_free(dst); return false; }
    for (u64 i = 0; i < L1_COUNT; ++i) {
        EmuPtL2* l2 = src->root[i];
        if (!l2) continue;
        EmuPtL2* d2 = (EmuPtL2*)calloc(1, sizeof(EmuPtL2));
        if (!d2) { emu_mem_free(dst); return false; }
        dst->root[i] = d2;
        dst->pt_bytes += sizeof(EmuPtL2);
        for (u64 j = 0; j < L2_COUNT; ++j) {
            EmuPtLeaf* src_leaf = l2->leaves[j];
            if (!src_leaf) continue;
            EmuPtLeaf* leaf = (EmuPtLeaf*)malloc(sizeof(EmuPtLeaf));
            if (!leaf) { emu_mem_free(dst); return false; }
            memcpy(leaf, src_leaf, sizeof(EmuPtLeaf));
            for (u64 k = 0; k < LEAF_COUNT; ++k) {
                leaf->ptes[k].flags &= ~EMU_PTE_CODE;
                if (leaf->ptes[k].state == EMU_PAGE_COMMITTED && leaf->ptes[k].frame)
                    ++src->pool->refs[leaf->ptes[k].frame];
            }
            d2->leaves[j] = leaf;
            ++d2->live;
            dst->pt_bytes += sizeof(EmuPtLeaf);
        }
    }
    return true;
}

void emu_mem_tlb_flush(EmuMem* m) {
    for (u32 i = 0; i < EMU_TLB_SIZE; ++i) {
        m->tlb_r[i].tag = ~0ull;
        m->tlb_w[i].tag = ~0ull;
    }
}

const EmuPte* emu_mem_pte(const EmuMem* m, u64 va) { return pte_get(m, va >> 12); }

// ---- regions ----

u8 emu_mem_reserve(EmuMem* m, u64 va, u64 size, u8 prot, u8 type, u32 tag) {
    size = emu_page_up(size);
    if (!range_ok(va, size)) return EMU_MEM_E_ARGS;
    const u64 p0 = va >> 12, p1 = (va + size) >> 12;
    if (first_used(m, p0, p1) != p1) return EMU_MEM_E_CONFLICT;
    if (m->reserved_pages + (p1 - p0) > MAX_RESERVED_PAGES) return EMU_MEM_E_LIMIT;
    EmuAlloc* a = nullptr;
    const u32 id = alloc_acquire(m, &a);
    if (!id) return EMU_MEM_E_LIMIT;
    *a = { va, size, prot, type, 1, 0, tag };
    for (u64 pn = p0; pn < p1; ++pn) {
        if (!pte_reserve(m, pn, id)) {
            for (u64 q = p0; q < pn; ++q) pte_clear(m, q);
            alloc_release(m, id);
            return EMU_MEM_E_LIMIT;
        }
    }
    m->reserved_pages += p1 - p0;
    return EMU_MEM_OK;
}

u8 emu_mem_commit(EmuMem* m, u64 va, u64 size, u8 prot) {
    size = emu_page_up(size);
    if (!range_ok(va, size)) return EMU_MEM_E_ARGS;
    const u64 p0 = va >> 12, p1 = (va + size) >> 12;
    const EmuPte* first = pte_get(m, p0);
    if (pte_free(first)) return EMU_MEM_E_FREE;
    for (u64 pn = p0; pn < p1; ++pn) {
        const EmuPte* e = pte_get(m, pn);
        if (pte_free(e) || e->alloc != first->alloc) return EMU_MEM_E_FREE;
    }
    for (u64 pn = p0; pn < p1; ++pn) {
        EmuPte* e = pte_get(m, pn);
        if (e->state != EMU_PAGE_COMMITTED) {
            e->state = EMU_PAGE_COMMITTED;
            e->frame = 0;
            ++m->committed_pages;
        } else if ((e->prot & EMU_PROT_X) && !(prot & EMU_PROT_X)) {
            notify_code(m, pn, e);
        }
        e->prot = prot;
    }
    emu_mem_tlb_flush(m);
    return EMU_MEM_OK;
}

u8 emu_mem_map(EmuMem* m, u64 va, u64 size, u8 prot, u8 type, u32 tag) {
    const u8 st = emu_mem_reserve(m, va, size, prot, type, tag);
    if (st != EMU_MEM_OK) return st;
    return emu_mem_commit(m, va, size, prot);
}

u8 emu_mem_decommit(EmuMem* m, u64 va, u64 size) {
    size = emu_page_up(size);
    if (!range_ok(va, size)) return EMU_MEM_E_ARGS;
    const u64 p0 = va >> 12, p1 = (va + size) >> 12;
    const EmuPte* first = pte_get(m, p0);
    if (pte_free(first)) return EMU_MEM_E_FREE;
    for (u64 pn = p0; pn < p1; ++pn) {
        const EmuPte* e = pte_get(m, pn);
        if (pte_free(e) || e->alloc != first->alloc) return EMU_MEM_E_FREE;
    }
    for (u64 pn = p0; pn < p1; ++pn) {
        EmuPte* e = pte_get(m, pn);
        if (e->state != EMU_PAGE_COMMITTED) continue;
        notify_code(m, pn, e);
        frame_release(m->pool, e->frame);
        e->frame = 0;
        e->prot = 0;
        e->state = EMU_PAGE_RESERVED;
        --m->committed_pages;
    }
    emu_mem_tlb_flush(m);
    return EMU_MEM_OK;
}

u8 emu_mem_release(EmuMem* m, u64 alloc_base) {
    const EmuPte* first = pte_get(m, alloc_base >> 12);
    if (pte_free(first) || (alloc_base & EMU_PAGE_MASK)) return EMU_MEM_E_FREE;
    const u32 id = first->alloc;
    EmuAlloc* a = &m->allocs.data[id - 1];
    if (a->base != alloc_base || !a->live) return EMU_MEM_E_NOT_BASE;
    const u64 p0 = a->base >> 12, p1 = (a->base + a->size) >> 12;
    for (u64 pn = p0; pn < p1; ++pn) {
        EmuPte* e = pte_get(m, pn);
        if (!e) continue;
        if (e->state == EMU_PAGE_COMMITTED) {
            notify_code(m, pn, e);
            frame_release(m->pool, e->frame);
            --m->committed_pages;
        }
        pte_clear(m, pn);
    }
    alloc_release(m, id);
    m->reserved_pages -= p1 - p0;
    emu_mem_tlb_flush(m);
    return EMU_MEM_OK;
}

u8 emu_mem_protect(EmuMem* m, u64 va, u64 size, u8 prot, u8* old_prot) {
    if (!size || va >= EMU_VA_LIMIT || size > EMU_VA_LIMIT - va) return EMU_MEM_E_ARGS;
    const u64 end = emu_page_up(va + size);
    va = emu_page_down(va);
    if (end <= va || !range_ok(va, end - va)) return EMU_MEM_E_ARGS;
    const u64 p0 = va >> 12, p1 = end >> 12;
    const EmuPte* first = pte_get(m, p0);
    if (pte_free(first)) return EMU_MEM_E_FREE;
    for (u64 pn = p0; pn < p1; ++pn) {
        const EmuPte* e = pte_get(m, pn);
        if (pte_free(e) || e->alloc != first->alloc) return EMU_MEM_E_FREE;
        if (e->state != EMU_PAGE_COMMITTED) return EMU_MEM_E_NOT_COMMITTED;
    }
    if (old_prot) *old_prot = first->prot;
    for (u64 pn = p0; pn < p1; ++pn) {
        EmuPte* e = pte_get(m, pn);
        if (!(prot & EMU_PROT_X)) notify_code(m, pn, e);
        e->prot = prot;
    }
    emu_mem_tlb_flush(m);
    return EMU_MEM_OK;
}

bool emu_mem_query(const EmuMem* m, u64 va, EmuMemInfo* out) {
    memset(out, 0, sizeof(*out));
    if (va >= EMU_VA_LIMIT) return false;
    const u64 p0 = va >> 12;
    out->base = p0 << 12;
    const EmuPte* e = pte_get(m, p0);
    if (pte_free(e)) {
        out->state = EMU_PAGE_FREE;
        out->size = (first_used(m, p0, PN_LIMIT) - p0) << 12;
        return true;
    }
    const EmuAlloc& a = m->allocs.data[e->alloc - 1];
    out->alloc_base = a.base;
    out->alloc_prot = a.prot;
    out->alloc_tag = a.tag;
    out->type = a.type;
    out->state = e->state;
    out->prot = e->state == EMU_PAGE_COMMITTED ? e->prot : 0;
    const u64 alloc_end = (a.base + a.size) >> 12;
    u64 pn = p0 + 1;
    for (; pn < alloc_end; ++pn) {
        const EmuPte* q = pte_get(m, pn);
        if (!q || q->alloc != e->alloc || q->state != e->state || (e->state == EMU_PAGE_COMMITTED && q->prot != e->prot))
            break;
    }
    out->size = (pn - p0) << 12;
    return true;
}

bool emu_mem_find_free(const EmuMem* m, u64 lo, u64 hi, u64 size, u64 align, bool top_down, u64* out) {
    if (align < EMU_PAGE || (align & (align - 1))) align = EMU_PAGE;
    size = emu_page_up(size);
    if (hi > EMU_VA_LIMIT) hi = EMU_VA_LIMIT;
    if (!size || lo >= hi || size > hi - lo) return false;
    if (!top_down) {
        u64 cand = (lo + align - 1) & ~(align - 1);
        while (cand >= lo && cand + size <= hi && cand + size > cand) {
            const u64 used = last_used(m, cand >> 12, (cand + size) >> 12);
            if (used == ~0ull) { *out = cand; return true; }
            cand = (((used + 1) << 12) + align - 1) & ~(align - 1);
        }
        return false;
    }
    u64 cand = (hi - size) & ~(align - 1);
    while (cand >= lo) {
        const u64 used = first_used(m, cand >> 12, (cand + size) >> 12);
        if (used == (cand + size) >> 12) { *out = cand; return true; }
        const u64 used_va = used << 12;
        if (used_va < lo + size) return false;
        cand = (used_va - size) & ~(align - 1);
    }
    return false;
}

// ---- access ----

bool emu_mem_access_slow(EmuMem* m, u64 va, void* buf_, u32 size, u8 access_) {
    u8* buf = (u8*)buf_;
    if (!size) return true;
    // RMW: checked and reported as a write, transferred (and hooked) as a read
    const u8 access = access_ == EMU_ACC_RMW ? EMU_ACC_WRITE : access_;
    const bool writing = access_ == EMU_ACC_WRITE;
    const u64 end = va + size;
    if (va >= EMU_VA_LIMIT || end > EMU_VA_LIMIT || end < va) return outside_fault(m, va, access);
    const u64 p0 = va >> 12, p1 = (end - 1) >> 12;
    u32 need = 0;
    for (u64 pn = p0; pn <= p1; ++pn) {
        EmuPte* e = pte_get(m, pn);
        const u64 fva = pn == p0 ? va : pn << 12;
        if (!e || e->state != EMU_PAGE_COMMITTED) return set_fault(m, fva, access, EMU_FAULT_UNMAPPED);
        if (e->prot & EMU_PROT_GUARD) {
            e->prot &= ~EMU_PROT_GUARD;
            tlb_drop(m, pn);
            return set_fault(m, fva, access, EMU_FAULT_GUARD);
        }
        if (!allowed(e->prot, access)) return set_fault(m, fva, access, EMU_FAULT_PROT);
        if (writing && (!e->frame || m->pool->refs[e->frame] > 1)) ++need;
    }
    if (need && m->pool->live + need > m->pool->limit) return set_fault(m, va, access, EMU_FAULT_LIMIT);
    if (writing && m->hooks.count) call_hooks(m, va, size, access, buf);
    u64 cur = va;
    u32 done = 0;
    EmuPte* last = nullptr;
    for (u64 pn = p0; pn <= p1; ++pn) {
        EmuPte* e = pte_get(m, pn);
        const u32 off = (u32)(cur & EMU_PAGE_MASK);
        const u32 n = (u32)(EMU_PAGE - off) < size - done ? (u32)(EMU_PAGE - off) : size - done;
        if (writing) {
            notify_code(m, pn, e);
            if (!make_private(m, pn, e)) return set_fault(m, cur, access, EMU_FAULT_LIMIT);
            memcpy(frame_data(m->pool, e->frame) + off, buf + done, n);
        } else {
            memcpy(buf + done, frame_data(m->pool, e->frame) + off, n);
        }
        done += n;
        cur += n;
        last = e;
    }
    if (!writing && m->hooks.count) call_hooks(m, va, size, EMU_ACC_READ, buf);
    if (p0 == p1) tlb_fill(m, p0, last);
    return true;
}

u64 emu_mem_peek(EmuMem* m, u64 va, void* out_, u64 size) {
    u8* out = (u8*)out_;
    u64 done = 0;
    while (done < size) {
        const u64 cur = va + done;
        if (cur < va || cur >= EMU_VA_LIMIT) break;
        const EmuPte* e = pte_get(m, cur >> 12);
        if (!e || e->state != EMU_PAGE_COMMITTED) break;
        const u64 off = cur & EMU_PAGE_MASK;
        const u64 n = EMU_PAGE - off < size - done ? EMU_PAGE - off : size - done;
        memcpy(out + done, frame_data(m->pool, e->frame) + off, n);
        done += n;
    }
    return done;
}

u64 emu_mem_poke(EmuMem* m, u64 va, const void* in_, u64 size) {
    const u8* in = (const u8*)in_;
    u64 done = 0;
    while (done < size) {
        const u64 cur = va + done;
        if (cur < va || cur >= EMU_VA_LIMIT) break;
        const u64 pn = cur >> 12;
        EmuPte* e = pte_get(m, pn);
        if (!e || e->state != EMU_PAGE_COMMITTED) break;
        notify_code(m, pn, e);
        if (!make_private(m, pn, e)) break;
        const u64 off = cur & EMU_PAGE_MASK;
        const u64 n = EMU_PAGE - off < size - done ? EMU_PAGE - off : size - done;
        memcpy(frame_data(m->pool, e->frame) + off, in + done, n);
        done += n;
    }
    return done;
}

u32 emu_mem_fetch(EmuMem* m, u64 va, u8* out, u32 max) {
    u32 done = 0;
    while (done < max) {
        const u64 cur = va + done;
        if (cur < va || cur >= EMU_VA_LIMIT) {
            if (!done) outside_fault(m, cur, EMU_ACC_EXEC);
            break;
        }
        const u64 pn = cur >> 12;
        EmuPte* e = pte_get(m, pn);
        if (!e || e->state != EMU_PAGE_COMMITTED) {
            if (!done) set_fault(m, cur, EMU_ACC_EXEC, EMU_FAULT_UNMAPPED);
            break;
        }
        if (e->prot & EMU_PROT_GUARD) {
            if (!done) {
                e->prot &= ~EMU_PROT_GUARD;
                tlb_drop(m, pn);
                set_fault(m, cur, EMU_ACC_EXEC, EMU_FAULT_GUARD);
            }
            break;
        }
        if (!(e->prot & EMU_PROT_X)) {
            if (!done) set_fault(m, cur, EMU_ACC_EXEC, EMU_FAULT_PROT);
            break;
        }
        const u32 off = (u32)(cur & EMU_PAGE_MASK);
        const u32 n = (u32)(EMU_PAGE - off) < max - done ? (u32)(EMU_PAGE - off) : max - done;
        memcpy(out + done, frame_data(m->pool, e->frame) + off, n);
        done += n;
    }
    return done;
}

void emu_mem_mark_code(EmuMem* m, u64 va) {
    EmuPte* e = pte_get(m, va >> 12);
    if (!e || e->state != EMU_PAGE_COMMITTED) return;
    e->flags |= EMU_PTE_CODE;
    EmuTlbEntry* w = &m->tlb_w[(va >> 12) & (EMU_TLB_SIZE - 1)];
    if (w->tag == va >> 12) w->tag = ~0ull;
}

u32 emu_mem_hook_add(EmuMem* m, u64 lo, u64 hi, u8 access, EmuMemHookFn fn, void* user) {
    if (!fn || lo >= hi) return 0;
    EmuMemHook* h = vec_push(&m->hooks);
    if (!h) return 0;
    *h = { lo, hi, fn, user, m->next_hook_id++, access };
    emu_mem_tlb_flush(m);
    return h->id;
}

bool emu_mem_hook_remove(EmuMem* m, u32 id) {
    for (u32 i = 0; i < m->hooks.count; ++i) {
        if (m->hooks.data[i].id != id) continue;
        memmove(&m->hooks.data[i], &m->hooks.data[i + 1], (m->hooks.count - i - 1) * sizeof(EmuMemHook));
        --m->hooks.count;
        emu_mem_tlb_flush(m);
        return true;
    }
    return false;
}
