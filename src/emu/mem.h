#pragma once
// Guest memory of the emulator (DESIGN.md §6.18): a sparse three-level page table over the
// 47-bit user half of the x64 address space, 4 KiB pages with R / W / X / guard protections, the region model of
// NtAllocateVirtualMemory / NtProtectVirtualMemory / NtQueryVirtualMemory (reserve, commit, decommit, release,
// protect, query), reference-counted copy-on-write frames shared between clones (snapshots), demand-zero commits
// (untouched committed pages share one zero frame) and a software TLB for accesses that stay inside one page.
//
// Every guest address and size is untrusted: all functions bounds-check and fail with a status or an EmuFault, never
// crash. Nothing here touches host memory outside the frame pool. Not thread-safe: one emulator thread owns it.
#include "core/types.h"
#include "core/vec.h"
#include <string.h>

constexpr u64 EMU_PAGE = 4096;
constexpr u64 EMU_PAGE_MASK = EMU_PAGE - 1;
constexpr u64 EMU_VA_LIMIT = 1ull << 47;        // guest addresses are [0, EMU_VA_LIMIT)

inline u64 emu_page_down(u64 va) { return va & ~EMU_PAGE_MASK; }
inline u64 emu_page_up(u64 va) { return (va + EMU_PAGE_MASK) & ~EMU_PAGE_MASK; }

enum EmuProt : u8 {
    EMU_PROT_NONE = 0,
    EMU_PROT_R = 1,
    EMU_PROT_W = 2,
    EMU_PROT_X = 4,
    EMU_PROT_GUARD = 8,                         // first access clears it and faults with EMU_FAULT_GUARD
    EMU_PROT_RW = 3,
    EMU_PROT_RX = 5,
    EMU_PROT_RWX = 7,
};

enum EmuPageState : u8 { EMU_PAGE_FREE, EMU_PAGE_RESERVED, EMU_PAGE_COMMITTED };
enum EmuMemType : u8 { EMU_MEM_PRIVATE, EMU_MEM_IMAGE, EMU_MEM_MAPPED };

// EMU_ACC_RMW: the read of a read-modify-write instruction. Data is read, but the page must be writable and a
// fault is reported as a write (as the CPU does: `add [m], r` on a read-only page is a write fault).
enum EmuAccess : u8 { EMU_ACC_READ = 1, EMU_ACC_WRITE = 2, EMU_ACC_RMW = 3, EMU_ACC_EXEC = 4 };

enum EmuMemStatus : u8 {
    EMU_MEM_OK,
    EMU_MEM_E_ARGS,             // unaligned / out of range / zero size
    EMU_MEM_E_CONFLICT,         // reserve over pages that are not free
    EMU_MEM_E_FREE,             // commit / protect / decommit over free pages
    EMU_MEM_E_NOT_COMMITTED,    // protect over reserved pages
    EMU_MEM_E_LIMIT,            // memory limit reached
    EMU_MEM_E_NOT_BASE,         // release: not the base of an allocation
};
const char* emu_mem_status_name(u8 status);

enum EmuFaultKind : u8 {
    EMU_FAULT_NONE,
    EMU_FAULT_UNMAPPED,         // free or reserved page
    EMU_FAULT_PROT,             // protection doesn't allow the access
    EMU_FAULT_GUARD,            // guard page (the guard bit is now cleared)
    EMU_FAULT_NONCANON,         // address outside [0, EMU_VA_LIMIT) (#GP on hardware)
    EMU_FAULT_LIMIT,            // copy-on-write / demand-zero page needed a frame beyond the memory limit
};

struct EmuFault {
    u64 va;                     // first byte of the access inside the faulting page
    u8 access;                  // EmuAccess
    u8 kind;                    // EmuFaultKind
};

// Host storage for guest pages, shared by an EmuMem and its clones. Frame 0 is the shared zero page.
struct EmuFramePool {
    u8** chunks;                // 256 frames (1 MiB) per chunk, VirtualAlloc'd
    u32 chunk_count, chunk_cap;
    u32* refs;                  // per frame id
    u32 frame_count;            // ids handed out so far (including 0)
    u32 refs_cap;
    u32 free_head;              // free list threaded through the first 4 bytes of free frames (0 = empty)
    u32 live;                   // frames in use (excluding the zero frame)
    u32 limit;                  // max live frames
    u32 users;                  // EmuMem instances using this pool
};

struct EmuPte {
    u32 frame;                  // EmuFramePool id; 0 = demand-zero (shared zero frame)
    u32 alloc;                  // EmuMem.allocs index + 1; 0 = free
    u8 state;                   // EmuPageState
    u8 prot;                    // EmuProt
    u8 flags;                   // EMU_PTE_*
    u8 pad;
};
enum : u8 { EMU_PTE_CODE = 1 };     // decoded blocks exist on this page: writes notify the block cache

struct EmuAlloc {
    u64 base, size;             // reservation (NtAllocateVirtualMemory region / mapped view / image)
    u8 prot;                    // initial protection (AllocationProtect)
    u8 type;                    // EmuMemType
    u8 live;
    u8 pad;
    u32 tag;                    // owner-defined (e.g. section / image id of the Windows layer)
};

struct EmuMemInfo {             // NtQueryVirtualMemory(MemoryBasicInformation) shape
    u64 base;                   // page-aligned address queried
    u64 alloc_base;             // 0 when free
    u64 size;                   // run of pages from `base` with the same state / prot / allocation
    u8 alloc_prot;
    u8 state;                   // EmuPageState
    u8 prot;                    // 0 unless committed
    u8 type;                    // EmuMemType (when not free)
    u32 alloc_tag;
};

// Observer of guest accesses (memory hooks). Reads: called after the read with the bytes read. Writes: called before
// the write with the new bytes. Accesses with `force` (debugger / loader) are not reported.
typedef void (*EmuMemHookFn)(void* user, u64 va, u32 size, u8 access, const void* data);
struct EmuMemHook {
    u64 lo, hi;                 // [lo, hi)
    EmuMemHookFn fn;
    void* user;
    u32 id;
    u8 access;                  // EmuAccess mask
};

constexpr u32 EMU_PT_L1_COUNT = 8192;
constexpr u32 EMU_PT_L2_COUNT = 2048;
constexpr u32 EMU_PT_LEAF_COUNT = 2048;

struct EmuPtLeaf {
    EmuPte ptes[EMU_PT_LEAF_COUNT];
    u32 live;                   // non-free PTEs in this leaf
};

struct EmuPtL2 {
    EmuPtLeaf* leaves[EMU_PT_L2_COUNT];
    u32 live;                   // non-null leaves in this L2 node
};

constexpr u32 EMU_TLB_SIZE = 256;
struct EmuTlbEntry {
    u64 tag;                    // page number, ~0 = empty
    u8* host;
};

struct EmuMem {
    EmuFramePool* pool;
    EmuPtL2** root;             // [8192] -> EmuPtL2[2048] -> EmuPtLeaf[2048] (pn bits 34..22 / 21..11 / 10..0)
    Vec<EmuAlloc> allocs;
    u32 alloc_free_head;        // free list of released EmuAlloc slots (index + 1; 0 = empty; next in EmuAlloc.tag)
    Vec<EmuMemHook> hooks;
    u32 next_hook_id;
    u64 committed_pages;
    u64 reserved_pages;         // pages of live allocations (capped: page-table memory)
    u64 pt_bytes;               // allocated L2 + leaf page-table bytes
    EmuFault fault;             // last fault (set by failing accesses)
    // Called before a write lands on a page marked EMU_PTE_CODE (the flag is cleared first). The block cache drops
    // the page's decoded blocks.
    void (*on_code_write)(void* user, u64 page_va);
    void* code_user;
    EmuTlbEntry tlb_r[EMU_TLB_SIZE];
    EmuTlbEntry tlb_w[EMU_TLB_SIZE];
};

// `limit_bytes` caps the frames (committed pages actually touched) of this memory and its clones.
bool emu_mem_init(EmuMem* m, u64 limit_bytes);
void emu_mem_free(EmuMem* m);
// Copy of `src` sharing every frame copy-on-write (snapshots, forks). dst must be uninitialized or freed.
bool emu_mem_clone(EmuMem* dst, EmuMem* src);

// ---- regions (page-aligned va; size rounded up to pages) ----
u8 emu_mem_reserve(EmuMem* m, u64 va, u64 size, u8 prot, u8 type, u32 tag = 0);   // all pages must be free
u8 emu_mem_commit(EmuMem* m, u64 va, u64 size, u8 prot);   // reserved or committed pages; keeps contents of committed
u8 emu_mem_map(EmuMem* m, u64 va, u64 size, u8 prot, u8 type = EMU_MEM_PRIVATE, u32 tag = 0);  // reserve + commit
u8 emu_mem_decommit(EmuMem* m, u64 va, u64 size);          // back to reserved (contents dropped)
u8 emu_mem_release(EmuMem* m, u64 alloc_base);              // frees a whole allocation
u8 emu_mem_protect(EmuMem* m, u64 va, u64 size, u8 prot, u8* old_prot);   // all pages committed; old = first page
bool emu_mem_query(const EmuMem* m, u64 va, EmuMemInfo* out);
// Lowest (or highest with top_down) free run of `size` bytes aligned to `align` (power of two >= page) in [lo, hi).
bool emu_mem_find_free(const EmuMem* m, u64 lo, u64 hi, u64 size, u64 align, bool top_down, u64* out);
const EmuPte* emu_mem_pte(const EmuMem* m, u64 va);         // null when the page was never touched

// ---- access ----
// Guest access with protection checks; on failure m->fault is set and nothing was written. Page-crossing accesses
// are checked for every page before any byte moves.
bool emu_mem_access_slow(EmuMem* m, u64 va, void* buf, u32 size, u8 access);
// Debugger / loader access: ignores protections and guard bits (pages must still be committed), no hooks; writes
// still copy-on-write and notify the block cache. Returns the bytes transferred (stops at the first unmapped page).
u64 emu_mem_peek(EmuMem* m, u64 va, void* out, u64 size);
u64 emu_mem_poke(EmuMem* m, u64 va, const void* in, u64 size);
// Instruction fetch: copies up to `max` bytes from consecutive executable pages; returns the count (0: m->fault).
u32 emu_mem_fetch(EmuMem* m, u64 va, u8* out, u32 max);
// Marks the page holding `va` as containing decoded code (writes to it then call on_code_write).
void emu_mem_mark_code(EmuMem* m, u64 va);

// Hooks (see EmuMemHookFn). Returns the id (never 0).
u32 emu_mem_hook_add(EmuMem* m, u64 lo, u64 hi, u8 access, EmuMemHookFn fn, void* user);
bool emu_mem_hook_remove(EmuMem* m, u32 id);
void emu_mem_tlb_flush(EmuMem* m);

inline bool emu_mem_read(EmuMem* m, u64 va, void* out, u32 size) {
    const u64 pn = va >> 12;
    const EmuTlbEntry* t = &m->tlb_r[pn & (EMU_TLB_SIZE - 1)];
    if (t->tag == pn && (va & EMU_PAGE_MASK) + size <= EMU_PAGE) {
        memcpy(out, t->host + (va & EMU_PAGE_MASK), size);
        return true;
    }
    return emu_mem_access_slow(m, va, out, size, EMU_ACC_READ);
}

// Read for a later write of the same bytes (EMU_ACC_RMW).
inline bool emu_mem_read_rmw(EmuMem* m, u64 va, void* out, u32 size) {
    const u64 pn = va >> 12;
    const EmuTlbEntry* t = &m->tlb_w[pn & (EMU_TLB_SIZE - 1)];
    if (t->tag == pn && (va & EMU_PAGE_MASK) + size <= EMU_PAGE) {
        memcpy(out, t->host + (va & EMU_PAGE_MASK), size);
        return true;
    }
    return emu_mem_access_slow(m, va, out, size, EMU_ACC_RMW);
}

inline bool emu_mem_write(EmuMem* m, u64 va, const void* in, u32 size) {
    const u64 pn = va >> 12;
    const EmuTlbEntry* t = &m->tlb_w[pn & (EMU_TLB_SIZE - 1)];
    if (t->tag == pn && (va & EMU_PAGE_MASK) + size <= EMU_PAGE) {
        memcpy(t->host + (va & EMU_PAGE_MASK), in, size);
        return true;
    }
    return emu_mem_access_slow(m, va, (void*)in, size, EMU_ACC_WRITE);
}
