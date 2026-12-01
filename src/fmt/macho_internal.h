#pragma once
// State shared by the Mach-O loader files (macho.cpp: headers / layout / symbols, macho_fixups.cpp: dyld info,
// chained fixups, indirect symbols, object relocations, macho_objc.cpp: ObjC metadata). Only fmt/macho*.cpp
// include this.
#include "fmt/macho.h"
#include "core/arena.h"
#include "core/vec.h"
#include <string.h>

// Load commands / constants used across the files.
enum : u32 {
    MH_OBJECT = 1, MH_EXECUTE = 2, MH_FVMLIB = 3, MH_CORE = 4, MH_PRELOAD = 5, MH_DYLIB = 6, MH_DYLINKER = 7,
    MH_BUNDLE = 8, MH_DYLIB_STUB = 9, MH_DSYM = 10, MH_KEXT_BUNDLE = 11, MH_FILESET = 12,
};
enum : u32 { CPU_TYPE_X86 = 7, CPU_TYPE_X86_64 = 0x01000007 };
enum : u32 {
    S_TYPE_MASK = 0xFF, S_ZEROFILL = 1, S_CSTRING_LITERALS = 2, S_NON_LAZY_SYMBOL_POINTERS = 6,
    S_LAZY_SYMBOL_POINTERS = 7, S_SYMBOL_STUBS = 8, S_MOD_INIT_FUNC_POINTERS = 9, S_MOD_TERM_FUNC_POINTERS = 10,
    S_GB_ZEROFILL = 12, S_LAZY_DYLIB_SYMBOL_POINTERS = 16, S_THREAD_LOCAL_ZEROFILL = 18,
    S_THREAD_LOCAL_VARIABLE_POINTERS = 20, S_INIT_FUNC_OFFSETS = 22,
    S_ATTR_PURE_INSTRUCTIONS = 0x80000000u, S_ATTR_SOME_INSTRUCTIONS = 0x400, S_ATTR_DEBUG = 0x02000000,
};
constexpr u32 INDIRECT_SYMBOL_LOCAL = 0x80000000u, INDIRECT_SYMBOL_ABS = 0x40000000u;
enum : u8 { N_STAB = 0xE0, N_PEXT = 0x10, N_TYPE = 0x0E, N_EXT = 0x01, N_UNDF = 0, N_ABS = 2, N_SECT = 0xE, N_INDR = 0xA };

struct SymRec {
    ImgSym s;
    const char* raw;                // name as stored in the file
};

struct MachoLoader {
    Image* img;
    Arena* arena;
    MachoInfo* mi;
    const u8* d; u64 size;          // the slice (or the whole dyld shared cache): file offsets are relative to it
    u64 hdr_off;                    // mach header offset inside d (0 except for dyld shared cache images)
    bool in_cache;
    bool is64;
    u32 ptr;                        // pointer size

    // LC_SYMTAB / LC_DYSYMTAB (offsets validated against the slice)
    u32 symoff, nsyms, stroff, strsize;
    u32 indirectoff, nindirect;
    u32 extreloff, nextrel, locreloff, nlocrel;
    u32 dyld_info[10];              // rebase off/size, bind, weak bind, lazy bind, export
    bool has_dyld_info;
    u32 chained_off, chained_size;
    u32 exports_off, exports_size;  // LC_DYLD_EXPORTS_TRIE
    u32 fstarts_off, fstarts_size;
    u32 dic_off, dic_size;
    u64 entry_off; bool has_main;   // LC_MAIN (file offset of the entry)
    u64 thread_pc; bool has_thread; // LC_UNIXTHREAD
    u64 init_routine; bool has_routine;

    Rva extra_rva; u32 extra_size;  // objects: synthetic slots for undefined / GOT-referenced symbols
    u32* sym_slot;                  // objects: per symbol, its slot rva or RVA_NONE (malloc)

    Vec<SymRec> syms;
    Vec<Import> imports;
    Vec<Export> exports;
    Vec<Rva> relocs;
    Vec<Rva> starts;
};

void mwarn(Image* img, const char* fmt, ...);

static inline u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }
static inline u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
static inline u64 rd64(const u8* p) { u64 v; memcpy(&v, p, 8); return v; }

// Bounds-checked reads inside the slice.
static inline bool in_slice(const MachoLoader* L, u64 off, u64 len) { return off <= L->size && len <= L->size - off; }
// Image memory.
static inline bool in_mem(const Image* img, Rva rva, u64 len) { return rva <= img->mem_size && len <= img->mem_size - rva; }
static inline u64 mem_ptr(const MachoLoader* L, Rva rva) {    // 0 when out of range
    if (!in_mem(L->img, rva, L->ptr)) return 0;
    return L->is64 ? rd64(L->img->mem + rva) : rd32(L->img->mem + rva);
}
static inline void put_ptr(MachoLoader* L, Rva rva, u64 v) {
    if (!in_mem(L->img, rva, L->ptr)) return;
    if (L->is64) memcpy(L->img->mem + rva, &v, 8);
    else { const u32 w = (u32)v; memcpy(L->img->mem + rva, &w, 4); }
}
static inline Rva va_rva(const MachoLoader* L, u64 va) { return image_rva(L->img, va); }
// Rva of an address given as an offset from the mach header (function starts, exports, unwind info).
static inline Rva hdr_rva(const MachoLoader* L, u64 off) { return image_rva(L->img, L->mi->header_vmaddr + off); }
// NUL-terminated string inside the image, at most `max` bytes, or null.
const char* mem_cstr(const Image* img, Rva rva, u32 max);
// NUL-terminated string inside the slice's string table, or null.
const char* strtab_name(const MachoLoader* L, u32 strx);
// nlist fields of symbol `i` (false when out of range).
struct NList { u32 strx; u8 type, sect; u16 desc; u64 value; };
bool nlist_at(const MachoLoader* L, u32 i, NList* out);
const char* sym_name(const MachoLoader* L, u32 i);      // raw name of symbol i, or null
// Library display name for a two-level-namespace ordinal (1..N, 0 = self, 0xFE flat lookup, ...).
const char* dylib_name(const MachoLoader* L, i32 ordinal);
// Strips one leading '_' (C symbols).
static inline const char* display_name(const char* raw) { return raw && raw[0] == '_' && raw[1] ? raw + 1 : raw; }

void add_sym(MachoLoader* L, Rva rva, const char* raw, u8 kind, u8 global, bool strip);
void add_import(MachoLoader* L, Rva slot, const char* raw, const char* dll);
const MachoSection* section_named(const MachoInfo* mi, const char* sect, const char* seg = nullptr);

u64 read_uleb(const u8** p, const u8* end, bool* ok);

// Exports trie walk: fn(ctx, raw name, flags, address (offset from the mach header) or re-export ordinal,
// re-exported name or null). Returns TRIE_* problems. Bounded (depth, visits) on hostile tries.
enum : u32 { TRIE_CYCLE = 1, TRIE_TOO_DEEP = 2 };
typedef void (*TrieFn)(void* ctx, const char* name, u64 flags, u64 value, const char* reexport);
u32 macho_trie_walk(const u8* t, u32 tsize, TrieFn fn, void* ctx);
i64 read_sleb(const u8** p, const u8* end, bool* ok);

// macho_fixups.cpp
void macho_dyld_info(MachoLoader* L);        // rebase / bind / lazy bind / weak bind opcode streams
void macho_chained_fixups(MachoLoader* L);   // LC_DYLD_CHAINED_FIXUPS: decode chains in place
void macho_indirect(MachoLoader* L);         // stubs + lazy / non-lazy pointers from the indirect symbol table
void macho_object_relocs(MachoLoader* L);    // MH_OBJECT: apply section relocations
void macho_classic_relocs(MachoLoader* L);   // linked images without dyld info: LC_DYSYMTAB local / external relocs
u32 macho_object_slots(MachoLoader* L);      // MH_OBJECT: assigns synthetic slots, returns their count

// macho_objc.cpp
void macho_objc(MachoLoader* L);

// macho_cache.cpp: dyld shared cache images. extract finds the image named by opts->member, copies its segments
// (slide info applied) and the linkedit ranges its commands use into a thin Mach-O in `arena` (offsets rewritten)
// and returns the cache context (null + err on failure); resolve runs after the fixups (pointer sites, stubs and
// pointers into other images named from their exports, local symbols of the .symbols file).
struct DyldCache;
DyldCache* macho_cache_extract(const u8* data, u64 size, const LoadOptions* opts, Arena* arena, const u8** thin,
                               u64* thin_size, u64* hdr_off, const char** path, char* err, u32 err_cap);
void macho_cache_resolve(MachoLoader* L, DyldCache* c);
void macho_cache_free(DyldCache* c);
