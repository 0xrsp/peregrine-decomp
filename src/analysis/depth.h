#pragma once
// Windows analysis depth (DESIGN.md §6.5 passes 5, 6, 10, 12; M4): recovered jump tables, exception-handling metadata
// (x86 SEH scope tables, x64 C scope tables, MSVC C++ FuncInfo), MSVC RTTI classes / vtables, stack frames, and
// auto labels for the metadata structures. Flat tables of one analysis generation; ids are indices.
#include "core/types.h"

// ---- switch tables (switch.cpp) ----

enum SwitchKind : u8 {
    SWK_ABS,                        // absolute pointers (x86 `jmp [idx*4+table]`, x64 64-bit pointer tables)
    SWK_IMAGE_REL,                  // 32-bit RVAs added to the image base (MSVC x64)
    SWK_TABLE_REL,                  // 32-bit offsets added to the table address (clang / GCC)
    SWK_OTHER_REL,                  // 32-bit offsets added to some other constant base
};

struct SwitchTable {
    Rva jmp;                        // the indirect jump
    Rva table;                      // jump table entries
    Rva index_table;                // byte / word index table of a two-level switch, RVA_NONE if none
    Rva base;                       // what relative entries are added to (RVA_NONE for absolute entries)
    u32 count;                      // entries read from `table`
    u32 index_count;                // entries of `index_table`
    u8 kind;                        // SwitchKind
    u8 entry_size;                  // 4 or 8 (index entries: index_size)
    u8 index_size;                  // 1 or 2
    u8 signed_entries;              // relative entries are sign-extended
    u8 bounded;                     // count comes from a guard (cmp / ja, and-mask); else from validating entries
};

// ---- exception handling (eh.cpp) ----

enum EhKind : u8 {
    EHK_SEH3,                       // x86 _except_handler3 scope table
    EHK_SEH4,                       // x86 _except_handler4 scope table (__SEH_prolog4 / inline)
    EHK_CSPECIFIC,                  // x64 __C_specific_handler scope table (__GSHandlerCheck_SEH too)
    EHK_CXX3,                       // MSVC FuncInfo (magic 0x1993052x): x86 __CxxFrameHandler3, x64 FH3
    EHK_CXX4,                       // x64 __CxxFrameHandler4 compressed FuncInfo4
    EHK_GS,                         // x64 __GSHandlerCheck only (no scopes)
    EHK_ITANIUM,                    // Itanium C++ ABI LSDA (.gcc_except_table, ELF / Mach-O): call sites + catches
};

struct EhFunc {                     // one function with EH metadata; sorted by func
    Rva func;                       // owning function start (x64: primary .pdata begin)
    Rva handler;                    // language-specific handler (x64 UNWIND_INFO, x86 registration push), RVA_NONE
    Rva data;                       // scope table / FuncInfo
    u8 kind;                        // EhKind
    u32 max_state;                  // C++: number of unwind states
    u32 first_scope, scope_count;   // EhScope (SEH kinds)
    u32 first_try, try_count;       // EhTry (C++)
    u32 first_unwind, unwind_count; // EhUnwind (C++)
    u32 first_ip, ip_count;         // EhIpState (C++ x64)
    u32 first_site, site_count;     // EhCallSite (Itanium)
};

enum EhScopeKind : u8 { EHS_EXCEPT, EHS_FINALLY };

struct EhScope {
    Rva begin, end;                 // x64: guarded range; x86: RVA_NONE (scopes are try levels)
    Rva filter;                     // __except filter (code), RVA_NONE for __finally / constant filters
    Rva handler;                    // __except body or __finally block
    u32 enclosing;                  // x86: enclosing try level (0xFFFFFFFF = none); x64: 0
    i32 filter_const;               // x64 constant filter (EXCEPTION_EXECUTE_HANDLER = 1) when filter is RVA_NONE
    u8 kind;                        // EhScopeKind
};

struct EhTry {
    i32 try_low, try_high, catch_high;
    u32 first_catch, catch_count;   // EhCatch
};

struct EhCatch {
    u32 adjectives;                 // HT_IsConst / Volatile / Reference / ...
    Rva type_desc;                  // TypeDescriptor, RVA_NONE = catch (...)
    i32 catch_obj;                  // frame offset of the caught object (0 if none)
    Rva handler;                    // catch funclet / block
    Rva continuation;               // FH4: where execution resumes (RVA_NONE if not recorded)
};

struct EhUnwind {
    i32 to_state;
    Rva action;                     // unwind funclet (destructor call), RVA_NONE when none
};

struct EhCallSite {                 // Itanium LSDA call-site record (try range -> landing pad)
    Rva begin, end;                 // [begin, end) of the covered calls
    Rva landing_pad;                // RVA_NONE: no landing pad (unwinding continues)
    u32 first_catch, catch_count;   // EhCatch: type_desc = typeinfo (or its import slot), RVA_NONE = catch (...);
                                    // handler = the landing pad; catch_obj = the action's type filter
    u8 cleanup;                     // the action chain has a cleanup (destructors) / no action
};

struct EhIpState {
    Rva ip;
    i32 state;
};

enum EhFuncletKind : u8 { EHF_FILTER, EHF_EXCEPT, EHF_FINALLY, EHF_CATCH, EHF_UNWIND };

struct EhFunclet {                  // code reached only through EH metadata; sorted by start
    Rva start;
    Rva parent;                     // function the metadata belongs to
    u8 kind;                        // EhFuncletKind
};

struct EhTables {
    EhFunc* funcs; u32 func_count;
    EhScope* scopes; u32 scope_count;
    EhTry* tries; u32 try_count;
    EhCatch* catches; u32 catch_count;
    EhUnwind* unwinds; u32 unwind_count;
    EhIpState* ips; u32 ip_count;
    EhFunclet* funclets; u32 funclet_count;
    EhCallSite* sites; u32 site_count;
};

// ---- RTTI (rtti.cpp) ----

struct RttiClass {                  // one TypeDescriptor; sorted by type_desc
    Rva type_desc;
    const char* name;               // decorated: ".?AVFxCircle@@"
    const char* display;            // demangled: "FxCircle" (the decorated name when it doesn't demangle)
    Rva hierarchy;                  // ClassHierarchyDescriptor, RVA_NONE if never seen
    u32 attributes;                 // CHD attributes (multiple / virtual inheritance)
    u32 first_base, base_count;     // RttiBase (BaseClassArray order: the class itself first)
};

struct RttiBase {
    u32 cls;                        // RttiClass id
    u32 contained;                  // numContainedBases
    i32 mdisp, pdisp, vdisp;        // PMD
    u32 attributes;
};

struct Vtable {                     // sorted by rva
    Rva rva;                        // first slot
    Rva col;                        // CompleteObjectLocator (the pointer just before the first slot)
    u32 cls;                        // RttiClass id
    u32 offset;                     // COL offset of this vftable inside the complete object
    u32 slot_count;
    const char* name;               // decorated vftable name: "??_7FxCircle@@6B@"
    const char* display;            // demangled: "FxCircle::`vftable'"
};

struct RttiTables {
    RttiClass* classes; u32 class_count;
    RttiBase* bases; u32 base_count;
    Vtable* vtables; u32 vtable_count;
};

// ---- stack frames (frames.cpp) ----

enum FrameFlags : u8 {
    FRF_UNWIND = 1,                 // allocation / saved registers from x64 unwind codes
    FRF_FRAME_PTR = 2,              // rbp / ebp (or the unwind frame register) addresses the frame
    FRF_DYNAMIC = 4,                // alloca / unknown stack adjustments: offsets after them are not tracked
    FRF_COOKIE = 8,                 // __security_cookie stored in the frame
    FRF_SEH = 16,                   // x86 SEH registration record in the frame
};

enum SlotAccess : u8 { SLA_READ = 1, SLA_WRITE = 2, SLA_ADDR = 4 /* lea: address taken */ };
enum SlotKind : u8 { SLK_LOCAL, SLK_ARG, SLK_SAVED_REG, SLK_RETADDR, SLK_COOKIE, SLK_HOME /* x64 home space */ };

struct FrameSlot {
    i32 offset;                     // from the stack pointer at function entry (return address at 0, args above)
    u16 size;                       // widest access in bytes
    u8 access;                      // SlotAccess
    u8 kind;                        // SlotKind
};

struct Frame {                      // one per function (parallel to Analysis.funcs)
    u32 alloc;                      // bytes allocated below the saved registers (sub rsp / unwind alloc)
    u32 saved_size;                 // bytes of pushed registers (incl. ebp)
    u16 saved_regs;                 // GPR bit mask of saved non-volatile registers
    u8 frame_reg;                   // X86Gpr addressing the frame, GPR_NONE if rsp only
    u8 flags;                       // FrameFlags
    i32 frame_reg_offset;           // frame register value - entry sp
    i32 cookie_offset;              // slot holding the security cookie (entry-sp relative), 0 if none
    i32 min_offset;                 // lowest tracked stack offset (frame size = -min_offset)
    u32 first_slot, slot_count;     // FrameSlot, sorted by offset
};

struct FrameTables {
    Frame* frames;                  // func_count entries
    FrameSlot* slots; u32 slot_count;
};

// ---- labels for metadata (RTTI structures, vtables, EH tables) ----

struct MetaLabel {                  // sorted by rva
    Rva rva;
    const char* name;               // demangled when possible
};
