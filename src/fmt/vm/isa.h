#pragma once
// ISA seam (docs/MANAGED.md §2.4): one static IsaDesc row per Isa (fmt/image.h), C-style, no virtuals. The x86 rows
// wrap arch/x86 (Zydis, isa.cpp); every bytecode ISA adds its row from its own file with ISA_REGISTER — no central
// list to edit. Analysis, listing, disasm and xrefs go through isa_decode / isa_format_text for non-x86 code.
//
// A decoder reads only the bytes it is given (`avail` = up to the end of the method), never allocates and
// bounds-checks every operand. The compact Insn record (arch/x86.h) is reused for the analysis tables: `mnemonic`
// is the per-ISA opcode id, `flow` uses InsnFlow, `target` is the branch / call target or the data operand.
#include "arch/x86.h"
#include "fmt/image.h"

struct VmModule;
struct LiftCtx;

// What a decoder / formatter needs besides the bytes.
struct IsaCtx {
    const Image* img;
    const VmModule* mod;        // module tables for operand names (null for native code)
    u32 method;                 // VmMethod id of the code being decoded, 0xFFFFFFFF if unknown
    Rva func;                   // start of that method's code (JVM tableswitch padding, dex payload offsets), RVA_NONE
    u32 func_size;              // its code size (0 = unknown)
    u64 cs_base;                // x86-16: code segment base (X86_CS_UNKNOWN)
    u32 version;                // format version for version-dependent decoders (Python: 0x030C for 3.12; else module version)
};

enum VmInsnFlags : u8 {
    VMI_DATA = 1,               // not an instruction: inline data in the code array (dex switch / array payloads)
    VMI_SWITCH = 2,             // multi-way branch: case targets through IsaDesc.targets (flow FLOW_JMP_TABLE)
    VMI_CALL_IMPORT = 4,        // `target` is an import slot (call to a method outside the module)
};

// What the data operand does (becomes the xref kind).
enum VmAccess : u8 { VACC_READ, VACC_WRITE, VACC_OFFSET /* address / handle taken: ldftn, method handle, ldtoken */ };

struct VmInsn {
    Rva rva;
    u32 len;                    // bytes (switch tables can be long; the Insn table saturates at 255, the rest is data)
    u16 op;                     // per-ISA opcode id (Insn.mnemonic)
    u8 flow;                    // InsnFlow: NONE / JMP / JCC / CALL / RET / JMP_IND / CALL_IND / TRAP (throw) / JMP_TABLE
    u8 flags;                   // VmInsnFlags
    Rva target;                 // branch / call target: method code, import slot (VmRef.slot) or label; RVA_NONE
    Rva ref;                    // data operand: string literal, field data, import slot of a field / type; RVA_NONE
    u8 ref_kind;                // VmAccess
    u8 nops;                    // operands used in ops[]
    u32 ops[6];                 // raw operand values (indices, immediates, branch offsets) for the formatter
};

// ---- token stream (the formatter's output; flattened to text by isa_format_text) ----

enum VmTokKind : u8 {
    VT_MNEMONIC,
    VT_TEXT,                    // punctuation / spaces / keywords
    VT_REG,                     // register / local / stack slot
    VT_NUM,                     // immediate
    VT_ADDR,                    // an address inside the image (rva): printed through the symbolizer (name) or as a VA
    VT_NAME,                    // resolved name of something outside the image (import, type, field descriptor)
    VT_STRING,                  // literal text (already quoted / escaped by the formatter)
    VT_COMMENT,
};

struct VmTok {
    u8 kind;                    // VmTokKind
    u16 off, len;               // text in VmTokBuf.text (VT_ADDR: empty)
    Rva rva;                    // VT_ADDR
};

struct VmTokBuf {
    VmTok toks[64];
    u32 count;
    char text[768];
    u32 used;
    bool full;                  // something didn't fit (output truncated)
};
inline void vt_reset(VmTokBuf* b) { b->count = 0; b->used = 0; b->full = false; }
// Appends a token with printf-formatted text. Returns false when the buffer is full.
bool vt_put(VmTokBuf* b, u8 kind, const char* fmt, ...);
bool vt_text(VmTokBuf* b, u8 kind, const char* s, u32 len);
bool vt_addr(VmTokBuf* b, Rva rva);

// ---- the table ----

struct IsaDesc {
    u8 isa;                     // Isa
    const char* name;           // "x86-64", "JVM", "CIL", ...
    u8 max_len;                 // longest ordinary instruction (switch tables / payloads excluded); 0 = unbounded
    // Decodes one instruction at `rva` (`p` = img->mem + rva, `avail` readable bytes up to the end of the method).
    // False when the bytes don't decode (then out->len = 1, flow FLOW_INVALID).
    bool (*decode)(const IsaCtx* c, const u8* p, u32 avail, Rva rva, VmInsn* out);
    // Tokens of a decoded instruction (mnemonic first). Returns the token count.
    u32 (*format)(const IsaCtx* c, const VmInsn* in, VmTokBuf* out);
    // Case targets of a VMI_SWITCH instruction (default target last); returns the total count (may exceed cap).
    u32 (*targets)(const IsaCtx* c, const VmInsn* in, Rva* out, u32 cap);
    // Mnemonic of an opcode id (Insn.mnemonic), or null.
    const char* (*op_name)(u16 op);
    // Optional direct text formatter (the x86 rows: Zydis), used instead of format + flatten when set.
    u32 (*format_text)(const IsaCtx* c, const VmInsn* in, char* buf, u32 cap, SymbolizeFn sym, void* user);
    bool (*lift)(LiftCtx* l, const VmInsn* in);     // PIR lifter (MANAGED.md §2.8), null until T4
};

struct IsaReg {
    const IsaDesc* desc;
    IsaReg* next;
};
void isa_register(IsaReg* r);
struct IsaAutoReg {
    IsaAutoReg(IsaReg* r) { isa_register(r); }
};
// Registers a row at static-init time (peregrine_core links with /WHOLEARCHIVE; tests register from tests/*.cpp).
// A second row for the same Isa replaces the first.
#define ISA_REGISTER(desc)                                   \
    static IsaReg desc##_isa_reg = { &desc, nullptr };       \
    static IsaAutoReg desc##_isa_auto(&desc##_isa_reg)

const IsaDesc* isa_desc(u8 isa);            // registered row, or null
const char* isa_name(u8 isa);               // row name, else a fixed name ("JVM" ...) for unregistered ISAs

// Context for decoding / formatting the code at `rva` of an image: ISA from image_isa_at, the method containing rva
// (module tables) for operand names and bounds. Returns the ISA.
u8 isa_ctx_at(const Image* img, Rva rva, IsaCtx* out);
// Decodes the instruction at rva (any ISA; x86 through Zydis). avail is clipped to the method end for bytecode.
bool isa_decode(const IsaCtx* c, u8 isa, Rva rva, VmInsn* out);
// Text of the instruction at rva with addresses through `sym` (may be null: VAs). Returns the bytes decoded (0 when
// undecodable: "db XX" is written).
u32 isa_format_text(const IsaCtx* c, u8 isa, Rva rva, char* buf, u32 cap, SymbolizeFn sym, void* user);
// Flattens a token buffer to text (VT_ADDR through sym).
u32 vt_flatten(const VmTokBuf* t, const Image* img, char* buf, u32 cap, SymbolizeFn sym, void* user);
