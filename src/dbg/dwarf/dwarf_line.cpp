// DWARF line programs (.debug_line v2-v5): header, directory / file tables (v5 entry formats), the state
// machine, and the final address-sorted row table.
#include "dbg/dwarf/internal.h"
#include "dbg/dwarf/consts.h"
#include "core/sort.h"
#include <stdlib.h>
#include <string.h>

static constexpr u32 MAX_ENTRIES = 1u << 20;   // directories / files per table

static bool is_absolute(const char* p) {
    return p[0] == '/' || p[0] == '\\' || (p[0] && p[1] == ':');
}

// dir + "/" + name (name absolute: name alone), interned.
static u32 join_path(DwBuild* b, u32 dir, u32 name) {
    const char* n = "";
    const char* dd = "";
    // The pool may still grow, so read strings through the builder's buffer.
    if (name < b->strs.count) n = b->strs.data + name;
    if (dir < b->strs.count) dd = b->strs.data + dir;
    if (!*dd || is_absolute(n)) return name;
    char buf[2048];
    const size_t dl = strlen(dd), nl = strlen(n);
    if (dl + nl + 2 > sizeof(buf)) return name;
    memcpy(buf, dd, dl);
    size_t k = dl;
    if (k && buf[k - 1] != '/' && buf[k - 1] != '\\') buf[k++] = strchr(dd, '/') || !strchr(dd, '\\') ? '/' : '\\';
    memcpy(buf + k, n, nl);
    return dw_intern(b, buf, (u32)(k + nl));
}

// One value of a v5 directory / file entry. Strings return a pool offset in *str, numbers in *num.
static bool entry_value(DwBuild* b, const Unit* u, Cur* c, u64 form, u32 osz, u32* str, u64* num) {
    *str = 0;
    *num = 0;
    switch (form) {
    case DW_FORM_string: {
        u32 len;
        const char* s = cur_cstr(c, &len);
        if (s) *str = dw_intern(b, s, len);
        break;
    }
    case DW_FORM_line_strp: *str = dw_intern_sec(b, DWS_LINE_STR, u->secs, cur_uN(c, osz)); break;
    case DW_FORM_strp: *str = dw_intern_sec(b, DWS_STR, u->secs, cur_uN(c, osz)); break;
    case DW_FORM_strx: case DW_FORM_strx1: case DW_FORM_strx2: case DW_FORM_strx3: case DW_FORM_strx4: {
        Attr a = {};
        a.cls = AC_STRX;
        a.u = form == DW_FORM_strx ? cur_uleb(c) : form == DW_FORM_strx1 ? cur_u8(c) : form == DW_FORM_strx2 ? cur_u16(c) :
              form == DW_FORM_strx3 ? cur_u24(c) : cur_u32(c);
        *str = dw_attr_str(b, u, &a);
        break;
    }
    case DW_FORM_udata: *num = cur_uleb(c); break;
    case DW_FORM_sdata: *num = (u64)cur_sleb(c); break;
    case DW_FORM_data1: case DW_FORM_flag: *num = cur_u8(c); break;
    case DW_FORM_flag_present: *num = 1; break;
    case DW_FORM_data2: *num = cur_u16(c); break;
    case DW_FORM_data4: *num = cur_u32(c); break;
    case DW_FORM_data8: *num = cur_u64(c); break;
    case DW_FORM_data16: cur_skip(c, 16); break;
    case DW_FORM_sec_offset: *num = cur_uN(c, osz); break;
    case DW_FORM_strp_sup: cur_uN(c, osz); break;
    case DW_FORM_GNU_str_index: {
        Attr a = {};
        a.cls = AC_STRX;
        a.u = cur_uleb(c);
        *str = dw_attr_str(b, u, &a);
        break;
    }
    case DW_FORM_block1: cur_skip(c, cur_u8(c)); break;
    case DW_FORM_block2: cur_skip(c, cur_u16(c)); break;
    case DW_FORM_block4: cur_skip(c, cur_u32(c)); break;
    case DW_FORM_block: cur_skip(c, cur_uleb(c)); break;
    default: c->bad = true; return false;
    }
    return !c->bad;
}

struct Fmt { u64 type, form; };

static bool read_formats(Cur* c, Fmt* fmts, u32* n) {
    *n = cur_u8(c);
    if (*n > 16) return false;
    for (u32 i = 0; i < *n; ++i) { fmts[i].type = cur_uleb(c); fmts[i].form = cur_uleb(c); }
    return !c->bad;
}

static u64 cache_key(const DwBuild* b, u64 offset) {
    return dw_map_key(DW_MAP_LINE, b->dwo_index, offset);
}

static u32 cached(DwBuild* b, Unit* u, u64 offset) {
    u32 i;
    if (!dw_map_get(b, cache_key(b, offset), &i) || i >= b->line_cache.count) return DW_NONE;
    const LineCache* lc = &b->line_cache.data[i];
    u->first_file = lc->first_file;
    u->file_count = lc->file_count;
    u->files_zero_based = lc->zero_based;
    return i;
}

static void cache_put(DwBuild* b, const LineCache* lc) {
    if (!vec_push(&b->line_cache, *lc)) { b->oom = true; return; }
    dw_map_put(b, cache_key(b, lc->offset), b->line_cache.count - 1);
}

void dw_line_table(DwBuild* b, Unit* u, u64 offset, u32 comp_dir) {
    if (cached(b, u, offset) != DW_NONE) return;
    const DwSection* s = &u->secs->sec[DWS_LINE];
    u->first_file = b->files.count;
    u->file_count = 0;
    if (!s->data || offset >= s->size) return;
    Cur c = cur_make(s->data + offset, s->size - offset);
    u32 osz;
    const u64 len = cur_initial_length(&c, &osz);
    if (c.bad || len > cur_left(&c)) { dw_warn(b->d, "bad line table at 0x%llx", (unsigned long long)offset); return; }
    c.end = c.p + len;
    const u16 version = cur_u16(&c);
    if (version < 2 || version > 5) { dw_warn(b->d, "line table version %u", version); return; }
    u32 asz = u->addr_size;
    if (version >= 5) {
        asz = cur_u8(&c);
        cur_u8(&c);                                     // segment selector size
        if (asz != 2 && asz != 4 && asz != 8) { dw_warn(b->d, "bad line table addr_size %u", asz); return; }
    }
    const u64 hlen = cur_uN(&c, osz);
    if (c.bad || hlen > cur_left(&c)) return;
    const u8* prog = c.p + hlen;
    const u8 min_inst = cur_u8(&c);
    if (version >= 4) cur_u8(&c);                       // max ops per instruction (VLIW only)
    const u8 default_stmt = cur_u8(&c);
    const i8 line_base = (i8)cur_u8(&c);
    const u8 line_range = cur_u8(&c);
    const u8 opcode_base = cur_u8(&c);
    u8 std_len[256] = {};
    for (u32 i = 1; i < opcode_base; ++i) std_len[i] = cur_u8(&c);
    if (c.bad) return;

    Vec<u32> dirs = {};
    const bool v5 = version >= 5;
    u->files_zero_based = v5;
    if (v5) {
        Fmt fmts[16];
        u32 nf;
        if (!read_formats(&c, fmts, &nf)) { dw_warn(b->d, "bad line table header"); return; }
        const u64 ndirs = cur_uleb(&c);
        for (u64 i = 0; i < ndirs && i < MAX_ENTRIES && !c.bad; ++i) {
            u32 path = 0;
            for (u32 k = 0; k < nf; ++k) {
                u32 str; u64 num;
                if (!entry_value(b, u, &c, fmts[k].form, osz, &str, &num)) break;
                if (fmts[k].type == DW_LNCT_path) path = str;
            }
            if (i == 0 && path && !is_absolute(b->strs.data + path) && comp_dir) path = join_path(b, comp_dir, path);
            else if (i > 0 && path && !is_absolute(b->strs.data + path) && dirs.count) path = join_path(b, dirs.data[0], path);
            vec_push(&dirs, path);
        }
        if (!read_formats(&c, fmts, &nf)) { vec_free(&dirs); dw_warn(b->d, "bad line table header"); return; }
        const u64 nfiles = cur_uleb(&c);
        for (u64 i = 0; i < nfiles && i < MAX_ENTRIES && !c.bad; ++i) {
            u32 path = 0;
            u64 dir = 0;
            for (u32 k = 0; k < nf; ++k) {
                u32 str; u64 num;
                if (!entry_value(b, u, &c, fmts[k].form, osz, &str, &num)) break;
                if (fmts[k].type == DW_LNCT_path) path = str;
                else if (fmts[k].type == DW_LNCT_directory_index) dir = num;
            }
            if (c.bad) break;
            DwFile f = { dir < dirs.count ? join_path(b, dirs.data[dir], path) : path, u->cu };
            if (!vec_push(&b->files, f)) { b->oom = true; break; }
        }
    } else {
        vec_push(&dirs, comp_dir);                      // directory 0 = compilation directory
        for (u32 i = 0; i < MAX_ENTRIES && !c.bad; ++i) {
            u32 l;
            const char* d = cur_cstr(&c, &l);
            if (!d || l == 0) break;
            u32 p = dw_intern(b, d, l);
            if (!is_absolute(d) && comp_dir) p = join_path(b, comp_dir, p);
            vec_push(&dirs, p);
        }
        for (u32 i = 0; i < MAX_ENTRIES && !c.bad; ++i) {
            u32 l;
            const char* n = cur_cstr(&c, &l);
            if (!n || l == 0) break;
            const u64 dir = cur_uleb(&c);
            cur_uleb(&c);                               // mtime
            cur_uleb(&c);                               // length
            const u32 name = dw_intern(b, n, l);
            DwFile f = { dir < dirs.count ? join_path(b, dirs.data[dir], name) : name, u->cu };
            if (!vec_push(&b->files, f)) { b->oom = true; break; }
        }
    }
    u->file_count = b->files.count - u->first_file;
    LineCache lc = { offset, u->first_file, u->file_count, u->secs, v5 };
    if (c.bad) dw_warn(b->d, "bad line table file list at 0x%llx", (unsigned long long)offset);
    if (prog < c.p || prog > c.end || line_range == 0) {
        vec_free(&dirs);
        cache_put(b, &lc);
        return;
    }

    // ---- the state machine ----
    Cur p = { prog, c.end, false };
    u64 addr = 0;
    u64 file = 1, line = 1, col = 0;
    u32 discr = 0;
    bool stmt = default_stmt != 0, bb = false, pend = false, ebeg = false;
    u32 seq_start = b->lines.count;
    const u64 amax = asz >= 8 ? ~0ull : (1ull << (asz * 8)) - 1;
    auto emit = [&](bool end_seq) {
        DwLine r = {};
        r.addr = addr;
        const u64 idx = v5 ? file : file - 1;
        r.file = (v5 || file > 0) && idx < (u64)(b->files.count - u->first_file) ? u->first_file + (u32)idx : DW_NONE;
        r.line = line > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)line;
        r.column = col > 0xFFFF ? 0xFFFF : (u16)col;
        r.flags = (u8)((stmt ? DWLN_STMT : 0) | (end_seq ? DWLN_END_SEQ : 0) | (bb ? DWLN_BASIC_BLOCK : 0) |
                       (pend ? DWLN_PROLOGUE_END : 0) | (ebeg ? DWLN_EPILOGUE_BEGIN : 0));
        r.discriminator = (u8)discr;
        if (!vec_push(&b->lines, r)) b->oom = true;
        bb = pend = ebeg = false;
        discr = 0;
    };
    while (p.p < p.end && !p.bad && !b->oom) {
        const u8 op = cur_u8(&p);
        if (op >= opcode_base) {
            const u32 adj = op - opcode_base;
            addr += (u64)(adj / line_range) * min_inst;
            line += (i64)line_base + (i64)(adj % line_range);
            emit(false);
        } else if (op == 0) {
            const u64 elen = cur_uleb(&p);
            if (p.bad || elen == 0 || elen > cur_left(&p)) break;
            const u8* next = p.p + elen;
            const u8 sub = cur_u8(&p);
            switch (sub) {
            case DW_LNE_end_sequence: {
                emit(true);
                const u32 count = b->lines.count - seq_start;
                const u64 start = count ? b->lines.data[seq_start].addr : 0;
                if (count > 1 && start < amax - 1 && !(start == 0 && u->secs->image_base != 0)) {
                    if (!vec_push(&b->seqs, Seq{ start, seq_start, count })) b->oom = true;
                } else {
                    b->lines.count = seq_start;         // dead (gc'ed) or empty sequence
                }
                seq_start = b->lines.count;
                addr = 0; file = 1; line = 1; col = 0; stmt = default_stmt != 0;
                break;
            }
            case DW_LNE_set_address: addr = cur_uN(&p, (u32)(elen - 1)); break;
            case DW_LNE_define_file: {
                u32 l;
                const char* n = cur_cstr(&p, &l);
                const u64 dir = cur_uleb(&p);
                if (n && !p.bad && u->file_count < MAX_ENTRIES) {
                    const u32 name = dw_intern(b, n, l);
                    DwFile f = { dir < dirs.count ? join_path(b, dirs.data[dir], name) : name, u->cu };
                    if (vec_push(&b->files, f)) ++u->file_count;
                }
                break;
            }
            case DW_LNE_set_discriminator: discr = (u32)cur_uleb(&p); break;
            default: break;
            }
            p.p = next;
            p.bad = false;
        } else {
            switch (op) {
            case DW_LNS_copy: emit(false); break;
            case DW_LNS_advance_pc: addr += cur_uleb(&p) * min_inst; break;
            case DW_LNS_advance_line: line += (u64)cur_sleb(&p); break;
            case DW_LNS_set_file: file = cur_uleb(&p); break;
            case DW_LNS_set_column: col = cur_uleb(&p); break;
            case DW_LNS_negate_stmt: stmt = !stmt; break;
            case DW_LNS_set_basic_block: bb = true; break;
            case DW_LNS_const_add_pc: addr += (u64)((255 - opcode_base) / line_range) * min_inst; break;
            case DW_LNS_fixed_advance_pc: addr += cur_u16(&p); break;
            case DW_LNS_set_prologue_end: pend = true; break;
            case DW_LNS_set_epilogue_begin: ebeg = true; break;
            case DW_LNS_set_isa: cur_uleb(&p); break;
            default:
                for (u32 k = 0; k < std_len[op]; ++k) cur_uleb(&p);
                break;
            }
        }
    }
    b->lines.count = seq_start;                         // drop an unterminated sequence
    lc.file_count = u->file_count;
    vec_free(&dirs);
    cache_put(b, &lc);
}

// Orders sequences by start address; rows keep their program order inside each sequence.
void dw_lines_finish(DwBuild* b) {
    if (b->seqs.count == 0) { b->lines.count = 0; return; }
    Seq* tmp = (Seq*)malloc((size_t)b->seqs.count * sizeof(Seq));
    DwLine* out = (DwLine*)malloc((size_t)b->lines.count * sizeof(DwLine) + 1);
    if (!tmp || !out) { free(tmp); free(out); b->oom = true; return; }
    radix_sort(b->seqs.data, tmp, b->seqs.count, [](const Seq& s) { return s.start; });
    u32 n = 0;
    for (u32 i = 0; i < b->seqs.count; ++i) {
        const Seq* s = &b->seqs.data[i];
        memcpy(out + n, b->lines.data + s->first, (size_t)s->count * sizeof(DwLine));
        n += s->count;
    }
    free(tmp);
    free(b->lines.data);
    b->lines.data = out;
    b->lines.count = n;
    b->lines.cap = n;
}

bool dwarf_line_at(const Dwarf* d, u64 addr, DwLine* out) {
    u32 lo = 0, hi = d->line_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (d->lines[mid].addr <= addr) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return false;
    const DwLine* r = &d->lines[lo - 1];
    if (r->flags & DWLN_END_SEQ) return false;
    *out = *r;
    return true;
}
