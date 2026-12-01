#pragma once
// Call frame information (DESIGN.md §6.11): .eh_frame (+ .eh_frame_hdr) and .debug_frame CIEs / FDEs, the CFA rule
// interpreter, and C++ exception tables (.gcc_except_table LSDAs). Input: raw sections (elf_sections.h).
//   (a) function starts for analysis seeds: eh_frame_function_starts
//   (b) CFA / saved-register rules at an address: cfi_row_at
//   (c) LSDA per FDE: call sites with landing pads, action chains, catch typeinfo addresses
#include "dbg/dwarf/elf_sections.h"
#include "core/arena.h"

constexpr u32 CFI_NONE = 0xFFFFFFFFu;
constexpr u32 CFI_MAX_REGS = 33;    // DWARF registers tracked (x86-64: 0-16, RIP = 16; x86: 0-8, EIP = 8)

// Reads target memory for indirect (DW_EH_PE_indirect) pointers; e.g. dwarf_file_read_va over the file.
typedef bool (*CfiReadFn)(void* user, u64 va, u8* out, u32 size);

enum CfiCieFlags : u8 { CIEF_AUG_Z = 1, CIEF_SIGNAL = 2, CIEF_HAS_PERSONALITY = 4, CIEF_UNREAD_PERSONALITY = 8 };

struct CfiCie {
    u64 offset;                 // in its section
    u64 personality;            // 'P' routine (indirect pointers resolved when a reader is given), 0 = none
    u32 insn_off, insn_len;     // initial instructions (section offset)
    u32 code_align, ra_reg;
    i32 data_align;
    u8 fde_enc, lsda_enc;       // DW_EH_PE_* (debug_frame: absptr)
    u8 sec;                     // DWS_EH_FRAME / DWS_FRAME
    u8 flags;                   // CfiCieFlags
    u8 addr_size, version;
};

struct CfiFde {
    u64 lo, hi;                 // [lo, hi)
    u64 lsda;                   // LSDA address, 0 = none
    u64 offset;                 // in its section
    u32 cie;
    u32 insn_off, insn_len;
    u32 lsda_id;                // into Cfi.lsdas, CFI_NONE if absent / unparsed
    u8 sec;
};

struct CfiHdrEntry { u64 lo; u64 fde_addr; };

// ---- LSDA (Itanium C++ ABI exception tables) ----
struct LsdaSite {
    u64 start, end;             // [start, end) of the call-site region
    u64 landing_pad;            // 0 = none (unwinding continues)
    u32 action;                 // first action id (Cfi.lsda_actions), CFI_NONE = cleanup only / no action
};
struct LsdaAction {
    i64 filter;                 // > 0: catch, type index (1-based); < 0: exception spec; 0: cleanup
    u32 next;                   // next action id in the chain, CFI_NONE at the end
    u32 type;                   // filter > 0: index into Cfi.lsda_types (CFI_NONE if unreadable)
};
struct Lsda {
    u64 addr;                   // LSDA address
    u64 lpstart;                // landing pad base
    u32 first_site, site_count;
    u32 first_action, action_count;
    u32 first_type, type_count; // typeinfo addresses: types[first_type + i - 1] for filter i (0 = catch (...))
    u8 ttype_enc;
};

struct Cfi {
    Arena arena;
    CfiCie* cies; u32 cie_count;
    CfiFde* fdes; u32 fde_count;            // sorted by lo; .eh_frame wins over .debug_frame for the same lo
    CfiHdrEntry* hdr; u32 hdr_count;        // .eh_frame_hdr binary-search table
    Lsda* lsdas; u32 lsda_count;
    LsdaSite* lsda_sites; u32 lsda_site_count;
    LsdaAction* lsda_actions; u32 lsda_action_count;
    u64* lsda_types; u32 lsda_type_count;
    const DwarfSections* secs;              // needed by cfi_row_at (instruction bytes)
    u32 dead_fdes;                          // FDEs of discarded code (address 0 / empty) skipped
    f64 parse_ms;
    char warnings[256];
};

// Parses .eh_frame, .debug_frame, .eh_frame_hdr and the LSDAs in .gcc_except_table. `read` (may be null) resolves
// indirect pointers. False only when there is no frame section or memory runs out.
bool cfi_parse(Cfi* c, const DwarfSections* secs, CfiReadFn read = nullptr, void* read_user = nullptr);
void cfi_free(Cfi* c);

const CfiFde* cfi_fde_at(const Cfi* c, u64 addr);
// Sorted, unique FDE start addresses (analysis seeds). Writes up to `cap`, returns the total count.
u32 eh_frame_function_starts(const Cfi* c, u64* out, u32 cap);

enum CfiRuleKind : u8 {
    CFR_SAME,                   // unchanged (default for callee-saved / not mentioned)
    CFR_UNDEFINED,
    CFR_OFFSET,                 // saved at [CFA + off]
    CFR_VAL_OFFSET,             // value = CFA + off
    CFR_REGISTER,               // saved in register `reg`
    CFR_EXPR,                   // saved at [expr]; expr bytes at expr_off / expr_len in the FDE's section
    CFR_VAL_EXPR,
};
struct CfiRule { i64 off; u32 expr_off, expr_len; u8 kind, reg; };

enum CfaKind : u8 { CFA_REG_OFF, CFA_EXPR };
struct CfiRow {
    u64 loc, end;               // the row holds for [loc, end)
    i64 cfa_off;
    u32 cfa_expr_off, cfa_expr_len;
    u32 ra_reg;
    u64 args_size;              // DW_CFA_GNU_args_size
    u8 cfa_kind, cfa_reg;
    CfiRule regs[CFI_MAX_REGS];
};

// Runs the CIE + FDE programs up to addr. False if no FDE covers addr or the program is malformed.
bool cfi_row_at(const Cfi* c, u64 addr, CfiRow* out);
