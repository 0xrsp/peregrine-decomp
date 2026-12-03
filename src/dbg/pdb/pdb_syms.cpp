// Per-module CodeView symbol records (the C13 symbol substream of a module stream) and the shared data / UDT /
// constant records of the globals stream. Scopes (procedures, blocks, inline sites, thunks) nest through a small
// stack; malformed nesting only loses attribution, never reads out of bounds.
#include "dbg/pdb/pdb_internal.h"

bool pdb_parse_global_record(PdbBuild* b, u16 kind, Rd* r, u32 module) {
    Pdb* pdb = b->pdb;
    switch (kind) {
        case S_GDATA32: case S_LDATA32: case S_GTHREAD32: case S_LTHREAD32: {
            const u32 type = rd_u32(r), off = rd_u32(r);
            const u16 sec = rd_u16(r);
            const char* name = rd_str(r, &pdb->arena);
            if (!r->ok) return true;
            // Thread-locals are offsets into the TLS template (section .tls): converting them like data still gives
            // the template's RVA.
            vec_push(&b->data, PdbData{ pdb_rva(pdb, sec, off), type, name, module, kind });
            return true;
        }
        case S_UDT: {
            const u32 type = rd_u32(r);
            const char* name = rd_str(r, &pdb->arena);
            if (r->ok) vec_push(&b->udts, PdbUdt{ name, type, module });
            return true;
        }
        case S_CONSTANT: {
            const u32 type = rd_u32(r);
            u64 value;
            if (!rd_numeric(r, &value)) return true;
            const char* name = rd_str(r, &pdb->arena);
            if (r->ok) vec_push(&b->consts, PdbConst{ name, type, value, module });
            return true;
        }
    }
    return false;
}

static bool is_ignored_kind(u16 kind) {
    switch (kind) {
        case 0x0001: case 0x0005: case 0x0007: case 0x0402: case 0x0404:     // S_COMPILE, S_SSEARCH, S_SKIP, S_ALIGN, S_OEM
        case 0x1019: case 0x111C: case 0x111D: case 0x1120: case 0x1128: case 0x1129:
        case S_OBJNAME: case S_UNAMESPACE: case S_TRAMPOLINE: case S_SECTION: case S_COFFGROUP: case S_EXPORT:
        case 0x1139: case 0x113A: case 0x113D: case 0x114C: case 0x1159: case 0x115A: case 0x115B:
        case 0x115C: case 0x115E: case 0x115F: case 0x1160: case 0x1161: case 0x1167: case 0x1168:
            return true;
    }
    return false;
}

enum ScopeKind : u8 { SC_PROC, SC_BLOCK, SC_INLINE, SC_OTHER };

namespace {
struct Scope {
    u8 kind;
    u32 id;
};
}

namespace {
struct ModParse {
    PdbBuild* b;
    u32 module;
    Scope stack[64];
    u32 depth;
    u32 overflow;              // pushes beyond the stack (popped first)
    u32 proc;                  // innermost procedure
    u32 local;                 // S_LOCAL that following S_DEFRANGE_* records belong to
};
}

static u32 innermost(const ModParse* m, u8 kind) {
    for (u32 i = m->depth; i-- > 0;) {
        if (m->stack[i].kind == kind) return m->stack[i].id;
        if (m->stack[i].kind == SC_PROC) break;     // don't look past the procedure
    }
    return PDB_NONE;
}

static u32 innermost_proc(const ModParse* m) {
    for (u32 i = m->depth; i-- > 0;)
        if (m->stack[i].kind == SC_PROC) return m->stack[i].id;
    return PDB_NONE;
}

static bool push_scope(ModParse* m, u8 kind, u32 id) {
    if (m->depth < ARRAY_COUNT(m->stack)) {
        m->stack[m->depth++] = { kind, id };
        return true;
    }
    ++m->overflow;
    return false;
}

static void close_proc(ModParse* m, u32 id) {
    PdbBuild* b = m->b;
    PdbProc* p = &b->procs.data[id];
    p->local_count = b->locals.count - p->first_local;
    p->block_count = b->blocks.count - p->first_block;
    p->inline_count = b->inlines.count - p->first_inline;
    p->label_count = b->labels.count - p->first_label;
}

static void pop_scope(ModParse* m) {
    if (m->overflow) { --m->overflow; return; }
    if (!m->depth) return;                          // unbalanced S_END: ignore
    const Scope s = m->stack[--m->depth];
    if (s.kind == SC_PROC) close_proc(m, s.id);
    m->proc = innermost_proc(m);
}

// CV_LVAR_ADDR_RANGE + trailing gaps.
static void read_range(ModParse* m, Rd* r, PdbDefRange* d) {
    Pdb* pdb = m->b->pdb;
    const u32 off = rd_u32(r);
    const u16 sec = rd_u16(r);
    const u16 len = rd_u16(r);
    d->rva = pdb_rva(pdb, sec, off);
    d->size = len;
    d->first_gap = m->b->gaps.count;
    while (r->ok && rd_left(r) >= 4) {
        const u16 g = rd_u16(r), gl = rd_u16(r);
        vec_push(&m->b->gaps, PdbGap{ g, gl });
    }
    d->gap_count = m->b->gaps.count - d->first_gap;
}

static void add_defrange(ModParse* m, u16 kind, Rd* r) {
    if (m->local == PDB_NONE) return;
    PdbDefRange d = {};
    d.kind = kind;
    switch (kind) {
        case S_DEFRANGE_REGISTER:
            d.reg = rd_u16(r); d.attr = rd_u16(r); read_range(m, r, &d); break;
        case S_DEFRANGE_FRAMEPOINTER_REL:
            d.offset = rd_i32(r); read_range(m, r, &d); break;
        case S_DEFRANGE_SUBFIELD_REGISTER:
            d.reg = rd_u16(r); d.attr = rd_u16(r); d.parent_offset = (u16)(rd_u32(r) & 0xFFF); read_range(m, r, &d); break;
        case S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE:
            d.offset = rd_i32(r); d.rva = RVA_NONE; break;
        case S_DEFRANGE_REGISTER_REL: {
            d.reg = rd_u16(r);
            const u16 f = rd_u16(r);
            d.attr = f & 1;
            d.parent_offset = f >> 4;
            d.offset = rd_i32(r);
            read_range(m, r, &d);
            break;
        }
        case S_DEFRANGE:                                   // DIA program: kept as a range without a location
            rd_u32(r); read_range(m, r, &d); break;
        case S_DEFRANGE_SUBFIELD:
            rd_u32(r); d.parent_offset = (u16)rd_u32(r); read_range(m, r, &d); break;
        case S_DEFRANGE_REGISTER_REL_INDIR: {
            d.reg = rd_u16(r);
            const u16 f = rd_u16(r);
            d.attr = f & 1;
            d.parent_offset = f >> 4;
            d.offset = rd_i32(r);
            d.indir_offset = rd_i32(r);
            read_range(m, r, &d);
            break;
        }
        default:                                           // *_ON_ENTRY (layout undocumented): kept without a location
            d.rva = RVA_NONE;
            break;
    }
    if (!r->ok) return;
    PdbLocal* l = &m->b->locals.data[m->local];
    if (!l->range_count) l->first_range = m->b->ranges.count;
    if (vec_push(&m->b->ranges, d)) ++l->range_count;
}

static void add_local(ModParse* m, u8 kind, const char* name, u32 type, i32 offset, u16 reg, u16 flags) {
    if (m->proc == PDB_NONE) return;
    PdbLocal l = {};
    l.name = name;
    l.type = type;
    l.proc = m->proc;
    l.block = innermost(m, SC_BLOCK);
    l.inline_site = innermost(m, SC_INLINE);
    l.offset = offset;
    l.reg = reg;
    l.flags = flags;
    l.kind = kind;
    if (vec_push(&m->b->locals, l) && (kind == PLOC_LOCAL || kind == PLOC_FILESTATIC)) m->local = m->b->locals.count - 1;
}

static void parse_record(ModParse* m, u16 kind, Rd* r) {
    PdbBuild* b = m->b;
    Pdb* pdb = b->pdb;
    Arena* a = &pdb->arena;
    switch (kind) {
        case S_GPROC32: case S_LPROC32: case S_GPROC32_ID: case S_LPROC32_ID: case S_LPROC32_DPC: case S_LPROC32_DPC_ID: {
            rd_skip(r, 12);                                  // parent, end, next
            PdbProc p = {};
            p.size = rd_u32(r);
            p.debug_start = rd_u32(r);
            p.debug_end = rd_u32(r);
            p.type = rd_u32(r);
            const u32 off = rd_u32(r);
            const u16 sec = rd_u16(r);
            p.flags = rd_u8(r);
            p.name = rd_str(r, a);
            if (!r->ok) return;
            p.rva = pdb_rva(pdb, sec, off);
            p.module = m->module;
            p.kind = kind;
            p.global = kind == S_GPROC32 || kind == S_GPROC32_ID;
            p.first_local = b->locals.count;
            p.first_block = b->blocks.count;
            p.first_inline = b->inlines.count;
            p.first_label = b->labels.count;
            if (!vec_push(&b->procs, p)) return;
            if (push_scope(m, SC_PROC, b->procs.count - 1)) m->proc = b->procs.count - 1;
            return;
        }
        case S_FRAMEPROC: {
            if (m->proc == PDB_NONE) return;
            PdbProc* p = &b->procs.data[m->proc];
            p->frame_size = rd_u32(r);
            p->frame_pad = rd_u32(r);
            p->frame_pad_offset = rd_u32(r);
            p->frame_saved_regs = rd_u32(r);
            rd_u32(r);                                       // exception handler offset
            rd_u16(r);                                       // exception handler section
            p->frame_flags = rd_u32(r);
            return;
        }
        case S_BLOCK32: {
            rd_skip(r, 8);                                   // parent, end
            const u32 len = rd_u32(r), off = rd_u32(r);
            const u16 sec = rd_u16(r);
            const char* name = rd_str(r, a);
            u32 id = PDB_NONE;
            if (r->ok && m->proc != PDB_NONE &&
                vec_push(&b->blocks, PdbBlock{ pdb_rva(pdb, sec, off), len, name, m->proc, innermost(m, SC_BLOCK) }))
                id = b->blocks.count - 1;
            push_scope(m, id == PDB_NONE ? SC_OTHER : SC_BLOCK, id);
            return;
        }
        case S_INLINESITE: case S_INLINESITE2: {
            rd_skip(r, 8);
            const u32 inlinee = rd_u32(r);
            if (kind == S_INLINESITE2) rd_u32(r);            // invocation count
            u32 id = PDB_NONE;
            if (r->ok && m->proc != PDB_NONE) {
                const PdbInline s = { m->proc, innermost(m, SC_INLINE), inlinee, m->module, r->p, (u32)rd_left(r) };
                if (vec_push(&b->inlines, s)) id = b->inlines.count - 1;
            }
            push_scope(m, id == PDB_NONE ? SC_OTHER : SC_INLINE, id);
            return;
        }
        case S_THUNK32: {
            rd_skip(r, 12);
            const u32 off = rd_u32(r);
            const u16 sec = rd_u16(r), len = rd_u16(r);
            const u8 ord = rd_u8(r);
            const char* name = rd_str(r, a);
            if (r->ok) vec_push(&b->thunks, PdbThunk{ pdb_rva(pdb, sec, off), len, name, m->module, ord });
            push_scope(m, SC_OTHER, PDB_NONE);
            return;
        }
        case S_WITH32: case S_SEPCODE: case S_GMANPROC: case S_LMANPROC:
            push_scope(m, SC_OTHER, PDB_NONE);
            return;
        case S_END: case S_PROC_ID_END: case S_INLINESITE_END:
            pop_scope(m);
            return;
        case S_LABEL32: {
            const u32 off = rd_u32(r);
            const u16 sec = rd_u16(r);
            const u8 flags = rd_u8(r);
            const char* name = rd_str(r, a);
            if (r->ok) vec_push(&b->labels, PdbLabel{ pdb_rva(pdb, sec, off), name, m->proc, flags });
            return;
        }
        case S_REGREL32: {
            const i32 off = rd_i32(r);
            const u32 type = rd_u32(r);
            const u16 reg = rd_u16(r);
            const char* name = rd_str(r, a);
            if (r->ok) add_local(m, PLOC_REGREL, name, type, off, reg, 0);
            return;
        }
        case S_REGREL32_INDIR: {
            const i32 off = rd_i32(r);
            const u32 type = rd_u32(r);
            const i32 indir = rd_i32(r);
            const u16 reg = rd_u16(r);
            const char* name = rd_str(r, a);
            const u32 before = b->locals.count;
            if (r->ok) add_local(m, PLOC_REGREL_INDIR, name, type, off, reg, 0);
            if (b->locals.count > before) b->locals.data[b->locals.count - 1].indir_offset = indir;
            return;
        }
        case S_BPREL32: {
            const i32 off = rd_i32(r);
            const u32 type = rd_u32(r);
            const char* name = rd_str(r, a);
            if (r->ok) add_local(m, PLOC_BPREL, name, type, off, 0, 0);
            return;
        }
        case S_REGISTER: {
            const u32 type = rd_u32(r);
            const u16 reg = rd_u16(r);
            const char* name = rd_str(r, a);
            if (r->ok) add_local(m, PLOC_REGISTER, name, type, 0, reg, 0);
            return;
        }
        case S_LOCAL: {
            const u32 type = rd_u32(r);
            const u16 flags = rd_u16(r);
            const char* name = rd_str(r, a);
            if (r->ok) add_local(m, PLOC_LOCAL, name, type, 0, 0, flags);
            return;
        }
        case S_FILESTATIC: {                                 // file-scope static seen from this procedure
            const u32 type = rd_u32(r);
            rd_u32(r);                                       // module file name (/names offset)
            const u16 flags = rd_u16(r);
            const char* name = rd_str(r, a);
            if (r->ok) add_local(m, PLOC_FILESTATIC, name, type, 0, 0, flags);
            return;
        }
        case S_COMPILE3: case S_COMPILE2: {
            PdbModule* mod = &pdb->modules[m->module];
            const u32 flags = rd_u32(r);
            mod->language = (u8)flags;
            mod->cpu = rd_u16(r);
            rd_skip(r, kind == S_COMPILE3 ? 16 : 12);
            const char* ver = rd_str(r, a);
            if (r->ok) mod->compiler = ver;
            return;
        }
    }
    if (pdb_parse_global_record(b, kind, r, m->module)) return;
    if (!is_ignored_kind(kind)) ++pdb->stats.unknown_symbols;
}

void pdb_parse_module_symbols(PdbBuild* b, u32 module, const u8* data, u32 size) {
    ModParse m = {};
    m.b = b;
    m.module = module;
    m.proc = PDB_NONE;
    m.local = PDB_NONE;
    u32 off = 0;
    while (size - off >= 4) {
        u16 len, kind;
        memcpy(&len, data + off, 2);
        memcpy(&kind, data + off + 2, 2);
        if (len < 2 || (u64)off + 2 + len > size) {
            pdb_warn(b->pdb, "module symbol stream truncated");
            break;
        }
        Rd r = rd_make(data + off + 4, len - 2u);
        off += 2u + len;
        ++b->pdb->stats.symbol_records;
        const bool defrange = (kind >= S_DEFRANGE && kind <= S_DEFRANGE_REGISTER_REL) || kind == S_DEFRANGE_REGISTER_REL_INDIR ||
                              kind == S_DEFRANGE_CONSTVAL_ON_ENTRY || kind == S_DEFRANGE_GLOBALSYM_ON_ENTRY;
        if (defrange) add_defrange(&m, kind, &r);
        else {
            m.local = PDB_NONE;
            parse_record(&m, kind, &r);
        }
    }
    while (m.depth) pop_scope(&m);           // unterminated scopes: close their procedures
}
