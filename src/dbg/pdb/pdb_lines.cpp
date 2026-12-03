// C13 debug subsections of a module stream: file checksums (-> source files, unique by /names offset), line tables
// (DEBUG_S_LINES) and inlinee source lines (DEBUG_S_INLINEELINES); rva -> file:line lookup; inline-site line decoding
// from binary annotations.
#include "dbg/pdb/pdb_internal.h"

enum : u32 { DEBUG_S_LINES = 0xF2, DEBUG_S_FILECHKSMS = 0xF4, DEBUG_S_INLINEELINES = 0xF6, DEBUG_S_IGNORE = 0x80000000u };
static constexpr u32 LINE_MASK = 0x00FFFFFFu, LINE_STATEMENT = 0x80000000u;

// File id of a module-relative checksum offset (chks sorted by offset), PDB_NONE if unknown.
static u32 chk_file(const PdbChk* chks, u32 n, u32 off) {
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (chks[mid].offset < off) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && chks[lo].offset == off ? chks[lo].file : PDB_NONE;
}

static u32 file_for_name(PdbBuild* b, u32 name_off, u8 kind, u8 cb, const u8* bytes) {
    const u32 have = u32map_get(&b->file_by_name, name_off);
    if (have != PDB_NONE) return have;
    PdbFile* f = vec_push(&b->files);
    if (!f) return PDB_NONE;
    f->name = pdb_name_string(b->pdb, name_off);
    f->checksum_kind = kind;
    f->checksum_bytes = cb <= sizeof(f->checksum) ? cb : 0;
    if (f->checksum_bytes) memcpy(f->checksum, bytes, f->checksum_bytes);
    const u32 id = b->files.count - 1;
    u32map_put(&b->file_by_name, name_off, id);
    return id;
}

namespace {
struct Subsection { u32 type; const u8* p; u32 size; };
}

// Next subsection at *pos (4-aligned headers); false at the end or on a bad header.
static bool next_subsection(const u8* data, u32 size, u32* pos, Subsection* s) {
    if (size - *pos < 8 || *pos > size) return false;
    u32 len;
    memcpy(&s->type, data + *pos, 4);
    memcpy(&len, data + *pos + 4, 4);
    if (len > size - *pos - 8) return false;
    s->p = data + *pos + 8;
    s->size = len;
    const u64 next = ((u64)*pos + 8 + len + 3) & ~3ull;
    *pos = next < size ? (u32)next : size;
    return true;
}

static void parse_checksums(PdbBuild* b, Subsection s) {
    u32 o = 0;
    while (o < s.size && s.size - o >= 6) {
        u32 name_off;
        memcpy(&name_off, s.p + o, 4);
        const u8 cb = s.p[o + 4], kind = s.p[o + 5];
        if ((u64)o + 6 + cb > s.size) break;
        const u32 file = file_for_name(b, name_off, kind, cb, s.p + o + 6);
        vec_push(&b->chks, PdbChk{ o, file });
        const u64 next = ((u64)o + 6 + cb + 3) & ~3ull;
        if (next >= s.size) break;
        o = (u32)next;
    }
}

static void parse_lines(PdbBuild* b, const PdbChk* chks, u32 nchk, Subsection s) {
    Rd r = rd_make(s.p, s.size);
    const u32 off = rd_u32(&r);
    const u16 sec = rd_u16(&r), flags = rd_u16(&r);
    const u32 code_size = rd_u32(&r);
    const Rva base = pdb_rva(b->pdb, sec, off);
    if (!r.ok || base == RVA_NONE) return;
    while (rd_left(&r) >= 12) {
        const u32 chk = rd_u32(&r), n = rd_u32(&r), block = rd_u32(&r);
        if (block < 12 || block - 12 > rd_left(&r)) { pdb_warn(b->pdb, "bad C13 line block"); return; }
        const u8* lines = r.p;
        const u32 per_line = flags & 1 ? 12 : 8;        // with columns: 4 more bytes per line after the line array
        const u32 count = (u64)n * per_line <= block - 12 ? n : (block - 12) / per_line;
        const u32 file = chk_file(chks, nchk, chk);
        for (u32 i = 0; i < count; ++i) {
            u32 lo, bits, next = code_size;
            memcpy(&lo, lines + i * 8, 4);
            memcpy(&bits, lines + i * 8 + 4, 4);
            if (i + 1 < count) memcpy(&next, lines + (i + 1) * 8, 4);
            if ((u64)base + lo >= RVA_NONE) continue;
            vec_push(&b->lines, PdbLine{ base + lo, next > lo ? next - lo : 0, bits & (LINE_MASK | LINE_STATEMENT), file });
        }
        r.p += block - 12;
    }
}

static void parse_inlinee_lines(PdbBuild* b, const PdbChk* chks, u32 nchk, Subsection s) {
    Rd r = rd_make(s.p, s.size);
    const u32 sig = rd_u32(&r);
    if (!r.ok || (sig != 0 && sig != 1)) return;
    while (r.ok && rd_left(&r) >= 12) {
        const u32 inlinee = rd_u32(&r), chk = rd_u32(&r), line = rd_u32(&r);
        if (sig == 1) rd_skip(&r, (u64)rd_u32(&r) * 4);        // extra files
        if (r.ok) vec_push(&b->inlinees, PdbInlinee{ inlinee, chk_file(chks, nchk, chk), line });
    }
}

void pdb_parse_module_lines(PdbBuild* b, u32 module, const u8* data, u32 size) {
    (void)module;
    const u32 first_chk = b->chks.count;
    u32 pos = 0;
    Subsection s;
    while (next_subsection(data, size, &pos, &s))
        if (s.type == DEBUG_S_FILECHKSMS) parse_checksums(b, s);
    const u32 nchk = b->chks.count - first_chk;
    pos = 0;
    while (next_subsection(data, size, &pos, &s)) {
        const PdbChk* chks = b->chks.data + first_chk;     // stable: chks doesn't grow below
        if (s.type == DEBUG_S_LINES) parse_lines(b, chks, nchk, s);
        else if (s.type == DEBUG_S_INLINEELINES) parse_inlinee_lines(b, chks, nchk, s);
    }
}

bool pdb_line_at(const Pdb* pdb, Rva rva, PdbLineInfo* out) {
    u32 lo = 0, hi = pdb->line_count;                     // first line starting after rva
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (pdb->lines[mid].rva <= rva) lo = mid + 1;
        else hi = mid;
    }
    for (u32 k = 0; k < 16 && lo > 0; ++k, --lo) {
        const PdbLine& l = pdb->lines[lo - 1];
        if (rva != l.rva && rva - l.rva >= l.size) continue;
        out->rva = l.rva;
        out->size = l.size;
        out->line = l.line & LINE_MASK;
        out->file = l.file;
        out->file_name = l.file < pdb->file_count ? pdb->files[l.file].name : "";
        return true;
    }
    return false;
}

// ---- inline sites ---------------------------------------------------------------------------------------------

// Compressed unsigned integer of binary annotations; 0xFFFFFFFF when malformed.
static u32 ba_uint(Rd* r) {
    const u8 b0 = rd_u8(r);
    if (!(b0 & 0x80)) return b0;
    if ((b0 & 0xC0) == 0x80) return ((u32)(b0 & 0x3F) << 8) | rd_u8(r);
    if ((b0 & 0xE0) == 0xC0) {
        const u32 b1 = rd_u8(r), b2 = rd_u8(r), b3 = rd_u8(r);
        return ((u32)(b0 & 0x1F) << 24) | (b1 << 16) | (b2 << 8) | b3;
    }
    r->ok = false;
    return 0xFFFFFFFFu;
}

static i32 ba_sint(u32 v) { return v & 1 ? -(i32)(v >> 1) : (i32)(v >> 1); }

u32 pdb_inline_lines(const Pdb* pdb, u32 site, PdbLineInfo* out, u32 cap) {
    if (site >= pdb->inline_count) return 0;
    const PdbInline& s = pdb->inlines[site];
    if (s.proc >= pdb->proc_count || s.module >= pdb->module_count) return 0;
    const PdbModule& mod = pdb->modules[s.module];
    const PdbChk* chks = pdb->chks + mod.first_chk;
    const Rva base = pdb->procs[s.proc].rva;
    if (base == RVA_NONE) return 0;
    u32 file = PDB_NONE;
    i64 line = 0;
    for (u32 i = 0; i < mod.inlinee_count; ++i) {
        const PdbInlinee& e = pdb->inlinees[mod.first_inlinee + i];
        if (e.inlinee == s.inlinee) { file = e.file; line = e.line; break; }
    }
    u32 n = 0, code = 0;
    bool open = false;
    auto close = [&](u32 end) {
        if (open && n <= cap && n > 0 && end > out[n - 1].rva - base) out[n - 1].size = end - (out[n - 1].rva - base);
        open = false;
    };
    auto emit = [&]() {
        close(code);
        if (n < cap) {
            out[n].rva = base + code;
            out[n].size = 0;
            out[n].line = (u32)line;
            out[n].file = file;
            out[n].file_name = file < pdb->file_count ? pdb->files[file].name : "";
        }
        ++n;
        open = true;
    };
    Rd r = rd_make(s.annotations, s.annotation_bytes);
    while (r.ok && rd_left(&r)) {
        const u32 op = ba_uint(&r);
        if (op == 0) break;                                  // invalid / padding: end
        switch (op) {
            case 1: code = ba_uint(&r); break;               // CodeOffset
            case 2: ba_uint(&r); break;                      // ChangeCodeOffsetBase (separated code)
            case 3: code += ba_uint(&r); emit(); break;      // ChangeCodeOffset
            case 4: {                                        // ChangeCodeLength: ends the open range
                const u32 len = ba_uint(&r);
                close(code + len);
                code += len;
                break;
            }
            case 5: file = chk_file(chks, mod.chk_count, ba_uint(&r)); break;     // ChangeFile
            case 6: line += ba_sint(ba_uint(&r)); break;     // ChangeLineOffset
            case 7: ba_uint(&r); break;                      // ChangeLineEndDelta
            case 8: ba_uint(&r); break;                      // ChangeRangeKind
            case 9: ba_uint(&r); break;                      // ChangeColumnStart
            case 10: ba_uint(&r); break;                     // ChangeColumnEndDelta
            case 11: {                                       // ChangeCodeOffsetAndLineOffset
                const u32 v = ba_uint(&r);
                line += ba_sint(v >> 4);
                code += v & 0xF;
                emit();
                break;
            }
            case 12: {                                       // ChangeCodeLengthAndCodeOffset (MSVC): one whole range;
                const u32 len = ba_uint(&r), delta = ba_uint(&r);    // the offset base stays at its start
                code += delta;
                emit();
                close(code + len);
                break;
            }
            case 13: ba_uint(&r); break;                     // ChangeColumnEnd
            default: r.ok = false; break;
        }
    }
    return n;
}
