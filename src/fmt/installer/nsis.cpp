// NSIS installers (fmt/installer/nsis.h, docs/MANAGED.md §3.9): firstheader, header block, command table with opcode
// variant scoring, strings, members (ExtractFile targets + the rebuilt uninstaller) and the CT_NSIS container row.
// Written from the NSIS file-format description (exehead fileform.h layout); every offset is bounds-checked.
#include "fmt/installer/nsis.h"
#include "fmt/ct.h"
#include "fmt/vm/vm_format.h"
#include "core/arena.h"
#include "core/bzip2.h"
#include "core/decompress.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 FH_SIG = 0xDEADBEEFu;
constexpr u64 SOLID_EAGER_MAX = 64 * MiB;   // solid streams up to this packed size are decoded once at list time
constexpr u32 MAX_ENTRIES = 1u << 22;
constexpr u32 PEEK = 256;

enum { NB_PAGES, NB_SECTIONS, NB_ENTRIES, NB_STRINGS, NB_LANGTABLES, NB_CTLCOLORS, NB_BGFONT, NB_DATA };

u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
i32 rdi32(const u8* p) { i32 v; memcpy(&v, p, 4); return v; }
u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }

// ---- small text builder ----

struct Txt {
    char* p;
    u32 cap, n;
};
void tx_init(Txt* t, char* buf, u32 cap) {
    t->p = buf; t->cap = cap; t->n = 0;
    if (cap) buf[0] = 0;
}
void tx_ch(Txt* t, char c) {
    if (t->n + 1 < t->cap) { t->p[t->n++] = c; t->p[t->n] = 0; }
}
void tx_str(Txt* t, const char* s) { while (s && *s) tx_ch(t, *s++); }
void tx_fmt(Txt* t, const char* fmt, ...) {
    if (t->n + 1 >= t->cap) return;
    va_list a;
    va_start(a, fmt);
    const int k = vsnprintf(t->p + t->n, t->cap - t->n, fmt, a);
    va_end(a);
    if (k > 0) t->n = (u32)k < t->cap - t->n ? t->n + (u32)k : t->cap - 1;
}
void tx_cp(Txt* t, u32 c) {   // code point as UTF-8
    if (c < 0x80) tx_ch(t, (char)c);
    else if (c < 0x800) { tx_ch(t, (char)(0xC0 | (c >> 6))); tx_ch(t, (char)(0x80 | (c & 0x3F))); }
    else if (c < 0x10000) {
        tx_ch(t, (char)(0xE0 | (c >> 12))); tx_ch(t, (char)(0x80 | ((c >> 6) & 0x3F))); tx_ch(t, (char)(0x80 | (c & 0x3F)));
    } else {
        tx_ch(t, (char)(0xF0 | (c >> 18))); tx_ch(t, (char)(0x80 | ((c >> 12) & 0x3F)));
        tx_ch(t, (char)(0x80 | ((c >> 6) & 0x3F))); tx_ch(t, (char)(0x80 | (c & 0x3F)));
    }
}

// ---- opcode tables ----

struct OpDesc {
    const char* name;
    const char* args;           // per parameter: s string, v variable, j jump, i int, f flags, r root key, d data offset
};

const OpDesc s_ops[NSO_COUNT] = {
    { "Invalid", "" }, { "Return", "" }, { "Nop", "j" }, { "Abort", "s" }, { "Quit", "" }, { "Call", "j" },
    { "DetailPrint", "si" }, { "Sleep", "s" }, { "BringToFront", "" }, { "SetDetailsView", "ii" },
    { "SetFileAttributes", "sf" }, { "CreateDirectory", "sii" }, { "IfFileExists", "sjj" }, { "SetFlag", "is" },
    { "IfFlag", "jjii" }, { "GetFlag", "vi" }, { "Rename", "ssi" }, { "GetFullPathName", "vsi" },
    { "SearchPath", "vs" }, { "GetTempFileName", "vs" }, { "File", "fsdiii" }, { "Delete", "si" },
    { "MessageBox", "fsijij" }, { "RMDir", "si" }, { "StrLen", "vs" }, { "StrCpy", "vsss" }, { "StrCmp", "ssjji" },
    { "ReadEnvStr", "vsi" }, { "IntCmp", "ssjjji" }, { "IntOp", "vssi" }, { "IntFmt", "vss" }, { "Push", "sii" },
    { "FindWindow", "vssss" }, { "SendMessage", "vssssi" }, { "IsWindow", "sjj" }, { "GetDlgItem", "vss" },
    { "SetCtlColors", "si" }, { "LoadAndSetImage", "sssiv" }, { "CreateFont", "vsssi" }, { "ShowWindow", "ss" },
    { "ExecShell", "sssifs" }, { "Exec", "svi" }, { "GetFileTime", "svv" }, { "GetDLLVersion", "svv" },
    { "RegDLL", "sssii" }, { "CreateShortcut", "ssssf" }, { "CopyFiles", "ssf" }, { "Reboot", "" },
    { "WriteINIStr", "ssss" }, { "ReadINIStr", "vsss" }, { "DeleteReg", "irssi" }, { "WriteReg", "rsssii" },
    { "ReadRegStr", "vrssi" }, { "EnumReg", "vrssi" }, { "FileClose", "v" }, { "FileOpen", "vsii" },
    { "FileWrite", "vsi" }, { "FileRead", "vvsi" }, { "FileWriteUTF16LE", "vsi" }, { "FileReadUTF16LE", "vvsi" },
    { "FileSeek", "vssv" }, { "FindClose", "v" }, { "FindNext", "vv" }, { "FindFirst", "vvs" },
    { "WriteUninstaller", "sdis" }, { "LogText", "is" }, { "SectionSet", "sis" }, { "InstTypeSet", "sis" },
    { "GetOsInfo", "i" }, { "Reserved", "" }, { "LockWindow", "i" },
};

// Raw opcode numbering of release builds (NSIS 2.x and 3.x share it; 3.x adds GetOsInfo / FPUTWS at the end).
const u8 s_base[] = {
    NSO_INVALID, NSO_RET, NSO_NOP, NSO_ABORT, NSO_QUIT, NSO_CALL, NSO_UPDATETEXT, NSO_SLEEP, NSO_BRINGTOFRONT,
    NSO_CHDETAILSVIEW, NSO_SETFILEATTRIBUTES, NSO_CREATEDIR, NSO_IFFILEEXISTS, NSO_SETFLAG, NSO_IFFLAG, NSO_GETFLAG,
    NSO_RENAME, NSO_GETFULLPATHNAME, NSO_SEARCHPATH, NSO_GETTEMPFILENAME, NSO_EXTRACTFILE, NSO_DELETEFILE,
    NSO_MESSAGEBOX, NSO_RMDIR, NSO_STRLEN, NSO_ASSIGNVAR, NSO_STRCMP, NSO_READENVSTR, NSO_INTCMP, NSO_INTOP, NSO_INTFMT,
    NSO_PUSHPOP, NSO_FINDWINDOW, NSO_SENDMESSAGE, NSO_ISWINDOW, NSO_GETDLGITEM, NSO_SETCTLCOLORS, NSO_LOADANDSETIMAGE,
    NSO_CREATEFONT, NSO_SHOWWINDOW, NSO_SHELLEXEC, NSO_EXECUTE, NSO_GETFILETIME, NSO_GETDLLVERSION, NSO_REGISTERDLL,
    NSO_CREATESHORTCUT, NSO_COPYFILES, NSO_REBOOT, NSO_WRITEINI, NSO_READINISTR, NSO_DELREG, NSO_WRITEREG,
    NSO_READREGSTR, NSO_REGENUM, NSO_FCLOSE, NSO_FOPEN, NSO_FPUTS, NSO_FGETS, NSO_FSEEK, NSO_FINDCLOSE, NSO_FINDNEXT,
    NSO_FINDFIRST, NSO_WRITEUNINSTALLER, NSO_SECTIONSET, NSO_INSTTYPESET, NSO_GETOSINFO, NSO_RESERVED, NSO_LOCKWINDOW,
    NSO_FPUTWS, NSO_FGETWS,
};

struct OpMap {
    u8 op[96];
    u32 count;
};

OpMap build_map(u8 variant) {
    OpMap m = {};
    const bool park = variant == NSV_PARK || variant == NSV_PARK_LOG;
    const bool log = variant == NSV_LOG || variant == NSV_PARK_LOG;
    for (u32 i = 0; i < ARRAY_COUNT(s_base); ++i) {
        const u8 op = s_base[i];
        if (park && (op == NSO_FPUTWS || op == NSO_FGETWS || op == NSO_GETOSINFO || op == NSO_RESERVED)) continue;
        m.op[m.count++] = op;
        if (park && op == NSO_FGETS) { m.op[m.count++] = NSO_FPUTWS; m.op[m.count++] = NSO_FGETWS; }
        if (log && op == NSO_WRITEUNINSTALLER) m.op[m.count++] = NSO_LOG;
    }
    return m;
}

// ---- decompression ----

u8 method_of(const u8* s, u64 n, bool* filter) {
    *filter = false;
    if (n >= 5 && s[0] == 0x5D && s[1] == 0 && s[2] == 0) return NSM_LZMA;
    if (n >= 6 && s[0] <= 1 && s[1] == 0x5D && s[2] == 0 && s[3] == 0) { *filter = true; return NSM_LZMA; }
    if (n >= 1 && s[0] == 0x31) return NSM_BZIP2;
    return NSM_DEFLATE;
}

// x86 BCJ inverse filter (LZMA SDK Bra86.c, ip=0, state=0) used by NSIS LZMA streams when filter flag == 1.
void nsis_bcj_x86_decode(u8* data, u64 size) {
    if (!data || size < 5) return;
    const auto ms_byte = [](u8 b) { return ((b + 1) & 0xFE) == 0; };
    u32 mask = 0;
    u64 pos = 0;
    const u64 limit = size - 4;
    const u32 ip = 5;
    for (;;) {
        u64 p = pos;
        while (p < limit && (data[p] & 0xFE) != 0xE8) ++p;
        const u64 d = p - pos;
        pos = p;
        if (p >= limit) return;
        if (d > 2) {
            mask = 0;
        } else {
            mask >>= (u32)d;
            if (mask != 0 && (mask > 4 || mask == 3 || ms_byte(data[p + (mask >> 1) + 1]))) {
                mask = (mask >> 1) | 4;
                ++pos;
                continue;
            }
        }
        if (ms_byte(data[p + 4])) {
            u32 v = (u32)data[p + 4] << 24 | (u32)data[p + 3] << 16 | (u32)data[p + 2] << 8 | data[p + 1];
            const u32 cur = ip + (u32)pos;
            pos += 5;
            v -= cur;
            if (mask != 0) {
                const u32 sh = (mask & 6) << 2;
                if (ms_byte((u8)(v >> sh))) {
                    v ^= ((u32)0x100 << sh) - 1;
                    v -= cur;
                }
                mask = 0;
            }
            data[p + 1] = (u8)v;
            data[p + 2] = (u8)(v >> 8);
            data[p + 3] = (u8)(v >> 16);
            data[p + 4] = (u8)(0 - ((v >> 24) & 1));
        } else {
            mask = (mask >> 1) | 4;
            ++pos;
        }
    }
}

// One compressed stream. DEC_BAD with output is normal at the end of NSIS LZMA streams (no end marker): callers
// check that what they need was produced.
u8 dec_stream(u8 method, bool filter, const u8* s, u64 n, u64 cap, DecBuf* out) {
    *out = {};
    bool bcj = false;
    if (filter) {
        if (!n || s[0] > 1) return DEC_BAD;
        bcj = s[0] == 1;
        ++s; --n;
    }
    const u64 dcap = (bcj && cap < ~0ull - 4) ? cap + 4 : cap;
    u8 st = DEC_BAD;
    switch (method) {
    case NSM_DEFLATE: st = inflate_raw(s, n, dcap, out, nullptr); break;
    case NSM_BZIP2: st = bzip2_decode_nsis(s, n, dcap, out, nullptr); break;
    case NSM_LZMA:
        if (n < 5) return DEC_BAD;
        st = lzma_raw_decode(s, s + 5, n - 5, ~0ull, dcap, out);
        break;
    default: break;
    }
    if (bcj && out->data && out->size >= 5) nsis_bcj_x86_decode(out->data, out->size);
    if (out->size > cap) out->size = cap;
    return st;
}

// Decodes and charges the budget; true when at least `need` bytes came out.
bool dec_budgeted(u8 method, bool filter, const u8* s, u64 n, u64 cap, u64 need, DecBuf* out) {
    const u64 c = ct_budget_cap(cap);
    if (c < need) { *out = {}; return false; }
    const u8 st = dec_stream(method, filter, s, n, c, out);
    if (!ct_budget_charge(out->size, n)) return false;
    return st != DEC_NOMEM && out->size >= need;
}

const u8* to_arena(Arena* a, DecBuf* b, u64 keep) {
    if (keep > b->size) keep = b->size;
    u8* p = (u8*)arena_push(a, keep ? keep : 1, 4);
    if (p && keep) memcpy(p, b->data, keep);
    dec_free(b);
    return p;
}

const char* s_var20[] = { "CMDLINE", "INSTDIR", "OUTDIR", "EXEDIR", "LANGUAGE", "TEMP", "PLUGINSDIR", "EXEPATH",
                          "EXEFILE", "HWNDPARENT", "_CLICK", "_OUTDIR" };

struct Csidl {
    u8 id;
    const char* name;
};
const Csidl s_csidl[] = {
    { 0x02, "SMPROGRAMS" }, { 0x17, "SMPROGRAMS" }, { 0x05, "DOCUMENTS" }, { 0x2E, "DOCUMENTS" },
    { 0x06, "FAVORITES" }, { 0x1F, "FAVORITES" }, { 0x07, "SMSTARTUP" }, { 0x18, "SMSTARTUP" }, { 0x08, "RECENT" },
    { 0x09, "SENDTO" }, { 0x0B, "STARTMENU" }, { 0x16, "STARTMENU" }, { 0x0D, "MUSIC" }, { 0x35, "MUSIC" },
    { 0x0E, "VIDEOS" }, { 0x37, "VIDEOS" }, { 0x10, "DESKTOP" }, { 0x19, "DESKTOP" }, { 0x00, "DESKTOP" },
    { 0x13, "NETHOOD" }, { 0x14, "FONTS" }, { 0x15, "TEMPLATES" }, { 0x2D, "TEMPLATES" }, { 0x1A, "APPDATA" },
    { 0x23, "APPDATA" }, { 0x1B, "PRINTHOOD" }, { 0x1C, "LOCALAPPDATA" }, { 0x20, "INTERNET_CACHE" },
    { 0x21, "COOKIES" }, { 0x22, "HISTORY" }, { 0x24, "WINDIR" }, { 0x25, "SYSDIR" }, { 0x26, "PROGRAMFILES" },
    { 0x2A, "PROGRAMFILES32" }, { 0x27, "PICTURES" }, { 0x36, "PICTURES" }, { 0x28, "PROFILE" },
    { 0x2B, "COMMONFILES" }, { 0x2C, "COMMONFILES32" }, { 0x2F, "ADMINTOOLS" }, { 0x30, "ADMINTOOLS" },
    { 0x38, "RESOURCES" }, { 0x39, "RESOURCES_LOCALIZED" }, { 0x3B, "CDBURN_AREA" },
};

const char* csidl_name(u8 id) {
    for (const Csidl& c : s_csidl)
        if (c.id == id) return c.name;
    return nullptr;
}

// Strings block bounds.
void str_block(const NsisScript* s, u64* start, u64* end) {
    *start = s->block_off[NB_STRINGS];
    u64 e = s->hdr_size;
    for (u32 b = 0; b < 8; ++b)
        if (b != NB_STRINGS && s->block_off[b] > *start && s->block_off[b] < e) e = s->block_off[b];
    *end = e;
}

u32 str_unit(const NsisScript* s) { return s->unicode ? 2 : 1; }

void expand(const NsisScript* s, i32 ptr, Txt* t, u32 depth);

void expand_lang(const NsisScript* s, u32 id, Txt* t, u32 depth) {
    const u64 lt = s->block_off[NB_LANGTABLES];
    const u64 at = lt + 10 + (u64)id * 4;
    if (!s->lang_count || s->langtable_size < 10 || (u64)id * 4 + 14 > s->langtable_size || at + 4 > s->hdr_size || depth > 3) {
        tx_fmt(t, "$(LSTR_%u)", id);
        return;
    }
    expand(s, rdi32(s->hdr + at), t, depth + 1);
}

void put_shell(const NsisScript* s, u32 lo, u32 hi, Txt* t, u32 depth) {
    if (lo & 0x80) {        // registry fallback: lo & 0x3F points at the value name ("ProgramFilesDir")
        char v[64];
        Txt vt;
        tx_init(&vt, v, sizeof(v));
        if (depth < 3) expand(s, (i32)(lo & 0x3F), &vt, depth + 1);
        const char* base = !strncmp(v, "ProgramFilesDir", 15) ? "PROGRAMFILES" : !strncmp(v, "CommonFilesDir", 14) ? "COMMONFILES" : nullptr;
        if (base) { tx_ch(t, '$'); tx_str(t, base); if (lo & 0x40) tx_str(t, "64"); return; }
    }
    const char* n = csidl_name((u8)(lo & 0x7F));
    if (!n || (lo & 0x80)) n = csidl_name((u8)(hi & 0x7F));
    if (n) { tx_ch(t, '$'); tx_str(t, n); }
    else tx_fmt(t, "$SHELL_%02X_%02X", lo, hi);
}

void put_var(u32 v, Txt* t) {
    char b[24];
    tx_str(t, nsis_var_name(v, b, sizeof(b)));
}

void flush_ansi(const NsisScript* s, const u8* buf, u32 n, Txt* t) {
    if (!n || t->n + 1 >= t->cap) return;
    bool ascii = true;
    for (u32 i = 0; i < n && ascii; ++i) ascii = buf[i] < 0x80;
    if (ascii) {
        for (u32 i = 0; i < n; ++i) tx_ch(t, (char)buf[i]);
        return;
    }
    const u32 cp = s->codepage ? s->codepage : 1252;
    wchar_t wbuf[256];
    const int wn = MultiByteToWideChar(cp, 0, (const char*)buf, (int)n, wbuf, (int)ARRAY_COUNT(wbuf));
    if (wn <= 0) {
        for (u32 i = 0; i < n; ++i) tx_cp(t, buf[i]);
        return;
    }
    for (int i = 0; i < wn; ++i) {
        u32 cp_out = wbuf[i];
        if (wbuf[i] >= 0xD800 && wbuf[i] < 0xDC00 && i + 1 < wn && wbuf[i + 1] >= 0xDC00 && wbuf[i + 1] < 0xE000) {
            cp_out = 0x10000 + (((u32)wbuf[i] - 0xD800) << 10) + ((u32)wbuf[i + 1] - 0xDC00);
            ++i;
        }
        tx_cp(t, cp_out);
    }
}

void expand(const NsisScript* s, i32 ptr, Txt* t, u32 depth) {
    if (ptr < 0) {
        expand_lang(s, (u32)(-(ptr + 1)), t, depth);
        return;
    }
    u64 start, end;
    str_block(s, &start, &end);
    const u32 unit = str_unit(s);
    u64 p = start + (u64)(u32)ptr * unit;
    const u8* h = s->hdr;
    if (p >= end) { tx_fmt(t, "<bad string %d>", ptr); return; }
    u32 guard = 0;
    u8 abuf[256];
    u32 an = 0;
    while (p + unit <= end && ++guard < 65536 && t->n + 1 < t->cap) {
        if (!s->unicode) {
            const u8 c = h[p++];
            if (!c) break;
            u8 code = 0;            // 1 lang, 2 shell, 3 var, 4 skip
            if (s->str_style == NSS_ANSI2) code = c == 255 ? 1 : c == 254 ? 2 : c == 253 ? 3 : c == 252 ? 4 : 0;
            else code = c <= 4 ? c : 0;
            if (!code) {
                if (an == sizeof(abuf)) { flush_ansi(s, abuf, an, t); an = 0; }
                abuf[an++] = c;
                continue;
            }
            if (code == 4) {
                if (p < end && h[p]) {
                    if (an == sizeof(abuf)) { flush_ansi(s, abuf, an, t); an = 0; }
                    abuf[an++] = h[p++];
                }
                continue;
            }
            if (an) { flush_ansi(s, abuf, an, t); an = 0; }
            if (p + 2 > end) break;
            const u8 b0 = h[p], b1 = h[p + 1];
            p += 2;
            const u32 v = (u32)(b0 & 0x7F) | ((u32)(b1 & 0x7F) << 7);
            if (code == 3) put_var(v, t);
            else if (code == 2) put_shell(s, b0, b1, t, depth);
            else expand_lang(s, v, t, depth);
        } else {
            const u16 c = rd16(h + p);
            p += 2;
            if (!c) break;
            u8 code = 0;
            if (s->str_style == NSS_PARK) code = c == 0xE003 ? 1 : c == 0xE002 ? 2 : c == 0xE001 ? 3 : c == 0xE000 ? 4 : 0;
            else code = c <= 4 ? (u8)c : 0;
            if (!code) {
                u32 cp = c;
                if (c >= 0xD800 && c < 0xDC00 && p + 2 <= end) {
                    const u16 lo = rd16(h + p);
                    if (lo >= 0xDC00 && lo < 0xE000) { cp = 0x10000 + (((u32)c - 0xD800) << 10) + (lo - 0xDC00); p += 2; }
                }
                tx_cp(t, cp);
                continue;
            }
            if (p + 2 > end) break;
            const u16 w = rd16(h + p);
            p += 2;
            if (code == 4) { tx_cp(t, w); continue; }
            const u32 b0 = w & 0xFF, b1 = w >> 8;
            const u32 v = (b0 & 0x7F) | ((b1 & 0x7F) << 7);
            if (code == 3) put_var(s->str_style == NSS_PARK ? (u32)(w & 0x7FFF) : v, t);
            else if (code == 2) put_shell(s, b0, b1, t, depth);
            else expand_lang(s, s->str_style == NSS_PARK ? (u32)(w & 0x7FFF) : v, t, depth);
        }
    }
    if (an) flush_ansi(s, abuf, an, t);
}

// ---- plausibility scoring ----

bool str_ptr_ok(const NsisScript* s, i32 ptr, bool* at_start) {
    *at_start = false;
    if (ptr < 0) {
        const u64 id = (u64)(-(i64)ptr - 1);
        return s->langtable_size >= 10 && id * 4 + 14 <= s->langtable_size;
    }
    u64 start, end;
    str_block(s, &start, &end);
    const u32 unit = str_unit(s);
    const u64 p = start + (u64)(u32)ptr * unit;
    if (p >= end) return false;
    if (!ptr) { *at_start = true; return true; }
    *at_start = unit == 1 ? s->hdr[p - 1] == 0 : rd16(s->hdr + p - 2) == 0;
    return true;
}

i32 score_entry(const NsisScript* s, const NsisEntry& e, u8 op) {
    if (op == NSO_INVALID) return e.raw == 0 ? -1 : -8;
    i32 sc = 1;
    const char* a = s_ops[op].args;
    const u32 na = (u32)strlen(a);
    for (u32 k = 0; k < 6; ++k) {
        const i32 v = e.p[k];
        const char kind = k < na ? a[k] : '-';
        bool st;
        switch (kind) {
        case 's': sc += str_ptr_ok(s, v, &st) ? (st ? 2 : 0) : -3; break;     // mid-string pointers are usually ints
        case 'j': sc += v >= 0 && (u32)v <= s->entry_count + 1 ? 1 : -3; break;
        case 'v': sc += v >= 0 && v < 0x400 ? 1 : v == -1 ? 0 : -2; break;
        case 'r': sc += (v == 0 || (v >= (i32)0x80000000 && v <= (i32)0x80000006) || v == -1) ? 2 : -3; break;
        case '-': sc += v == 0 ? 0 : -1; break;
        default: break;
        }
    }
    return sc;
}

void detect_str_style(NsisScript* s) {
    u64 start, end;
    str_block(s, &start, &end);
    const u8* h = s->hdr;
    const u64 n = end - start;
    u64 zero_odd = 0, pairs = 0;
    for (u64 i = 0; i + 1 < n && pairs < 8192; i += 2, ++pairs)
        if (h[start + i + 1] == 0) ++zero_odd;
    // Empty string at offset 0 is 0x00 in ANSI vs 0x00 0x00 in Unicode; check that for short or CJK tables too.
    const bool lead_utf16 = n >= 4 && h[start] == 0 && h[start + 1] == 0 && h[start + 2] != 0 && h[start + 3] == 0;
    s->unicode = (pairs >= 4 && zero_odd * 2 > pairs) || (pairs >= 2 && lead_utf16);
    if (s->unicode) {
        u64 c3 = 0, park = 0;
        for (u64 i = 0; i + 3 < n; i += 2) {
            const u16 c = rd16(h + start + i), w = rd16(h + start + i + 2);
            if ((c == 2 || c == 3) && (w & 0x8080) == 0x8080) ++c3;
            if ((c == 0xE001 || c == 0xE002) && w) ++park;
        }
        s->str_style = park > c3 ? NSS_PARK : NSS_UNICODE3;
    } else {
        u64 c2 = 0, c3 = 0;
        for (u64 i = 0; i + 2 < n; ++i) {
            const u8 c = h[start + i], b0 = h[start + i + 1], b1 = h[start + i + 2];
            if (!(b0 & 0x80) || !(b1 & 0x80)) continue;
            if (c == 253 || c == 254) ++c2;
            if (c == 2 || c == 3) ++c3;
        }
        s->str_style = c3 > c2 ? NSS_ANSI3 : NSS_ANSI2;
    }
}

void pick_variant(NsisScript* s) {
    i32 best = -0x7FFFFFFF;
    u8 best_v = NSV_NSIS;
    for (u8 v = 0; v < NSV_COUNT; ++v) {
        const OpMap m = build_map(v);
        i64 sc = 0;
        bool log_seen = false;
        for (u32 i = 0; i < s->entry_count; ++i) {
            const NsisEntry& e = s->entries[i];
            const u8 op = e.raw < m.count ? m.op[e.raw] : NSO_INVALID;
            const i32 es = score_entry(s, e, op);
            sc += es;
            if (op == NSO_LOG && (e.p[0] == 0 || e.p[0] == 1) && es >= 3) log_seen = true;
        }
        // Priors: Park's fork is recognized by its string codes (0xE000..), never by opcode scores alone; log builds
        // (rare special builds) need at least one plausible LogText / LogSet. Measured on real installers: without
        // these, NSIS 3.10+ GetOsInfo / LockWindow opcodes score better under the shifted tables.
        if ((v == NSV_PARK || v == NSV_PARK_LOG) && s->str_style != NSS_PARK) sc = -0x7FFFFFFF;
        if ((v == NSV_LOG || v == NSV_PARK_LOG) && !log_seen) sc = -0x7FFFFFFF;
        if (sc > 0x7FFFFFFF) sc = 0x7FFFFFFF;
        if (sc < -0x7FFFFFFF) sc = -0x7FFFFFFF;
        s->variant_score[v] = (i32)sc;
        if (sc > best) { best = (i32)sc; best_v = v; }
    }
    s->variant = best_v;
    const OpMap m = build_map(best_v);
    for (u32 i = 0; i < s->entry_count; ++i)
        s->entries[i].op = s->entries[i].raw < m.count ? m.op[s->entries[i].raw] : NSO_INVALID;
}

void warn(NsisScript* s, const char* msg) {
    const u64 n = strlen(s->warnings);
    if (n + strlen(msg) + 3 >= sizeof(s->warnings)) return;
    snprintf(s->warnings + n, sizeof(s->warnings) - n, "%s%s", n ? "; " : "", msg);
}

// ---- header ----

bool parse_header(NsisScript* s, Arena* arena, char* err, u32 err_cap) {
    const u8* h = s->hdr;
    const u32 n = s->hdr_size;
    if (n < 4 + 8 * 8 + 4) { snprintf(err, err_cap, "NSIS header too small (%u bytes)", n); return false; }
    s->hdr_flags = rd32(h);
    for (u32 b = 0; b < 8; ++b) {
        s->block_off[b] = rd32(h + 4 + b * 8);
        s->block_num[b] = rd32(h + 8 + b * 8);
        if (s->block_off[b] > n) { s->block_off[b] = n; s->block_num[b] = 0; }
    }
    const u32 eo = s->block_off[NB_ENTRIES];
    u32 en = s->block_num[NB_ENTRIES];
    if (en > MAX_ENTRIES || (u64)en * 28 > n - eo) {
        en = (n - eo) / 28;
        warn(s, "command table truncated");
    }
    if (!s->block_off[NB_STRINGS] || s->block_off[NB_STRINGS] >= n) {
        snprintf(err, err_cap, "NSIS header has no string table");
        return false;
    }
    // Fields after the blocks: default builds (all options) have langtable_size at 100 and the header ends at 300.
    const u32 first_block = s->block_off[NB_PAGES] ? s->block_off[NB_PAGES] : s->block_off[NB_SECTIONS];
    u32 lt_end = n;
    for (u32 b = 0; b < 8; ++b)
        if (b != NB_LANGTABLES && s->block_off[b] > s->block_off[NB_LANGTABLES] && s->block_off[b] < lt_end)
            lt_end = s->block_off[b];
    const u32 lt_gap = (lt_end > s->block_off[NB_LANGTABLES] && s->block_num[NB_LANGTABLES])
                           ? (lt_end - s->block_off[NB_LANGTABLES]) / s->block_num[NB_LANGTABLES] : 0;
    s->std_layout = first_block >= 300 && n >= 300 && rd32(h + 100) >= 10 && rd32(h + 100) < 0x100000 &&
                    (!lt_gap || rd32(h + 100) == lt_gap);
    s->langtable_size = s->std_layout ? rd32(h + 100) : lt_gap;
    s->lang_count = s->block_num[NB_LANGTABLES];
    if (s->langtable_size < 10 || (u64)s->langtable_size * s->lang_count > n - s->block_off[NB_LANGTABLES]) {
        s->lang_count = 0;
        s->langtable_size = 0;
    }
    if (s->lang_count && s->block_off[NB_LANGTABLES] + 2 <= n) {
        const u16 lang_id = rd16(h + s->block_off[NB_LANGTABLES]);
        DWORD cp = 0;
        if (lang_id && GetLocaleInfoW(MAKELCID(lang_id, SORT_DEFAULT),
                                      LOCALE_IDEFAULTANSICODEPAGE | LOCALE_RETURN_NUMBER,
                                      (LPWSTR)&cp, sizeof(cp) / sizeof(wchar_t)) && cp && IsValidCodePage(cp)) {
            s->codepage = cp;
        }
    }
    if (n >= 80) {
        s->reg_root = rdi32(h + 68);
        s->reg_key = rdi32(h + 72);
        s->reg_value = rdi32(h + 76);
    }
    if (s->std_layout) {
        for (u32 i = 0; i < 10; ++i) s->callbacks[i] = rdi32(h + 108 + i * 4);
        for (u32 i = 0; i < 33; ++i) s->install_types[i] = rdi32(h + 148 + i * 4);
        s->install_dir = rdi32(h + 280);
        s->install_dir_append = rdi32(h + 284);
    } else {
        for (u32 i = 0; i < 10; ++i) s->callbacks[i] = -1;
        warn(s, "non-standard header layout (custom NSIS build): install types / directory not decoded");
    }
    // Sections and pages: record sizes from the gaps between blocks.
    if (s->block_num[NB_SECTIONS] && s->block_off[NB_ENTRIES] > s->block_off[NB_SECTIONS])
        s->section_size = (s->block_off[NB_ENTRIES] - s->block_off[NB_SECTIONS]) / s->block_num[NB_SECTIONS];
    if (s->section_size < 24) s->block_num[NB_SECTIONS] = 0;
    if (s->block_num[NB_PAGES] && s->block_off[NB_SECTIONS] > s->block_off[NB_PAGES])
        s->page_size = (s->block_off[NB_SECTIONS] - s->block_off[NB_PAGES]) / s->block_num[NB_PAGES];
    if (s->page_size < 24) s->block_num[NB_PAGES] = 0;

    s->entries = arena_push_array<NsisEntry>(arena, en ? en : 1);
    s->entry_section = arena_push_array<u32>(arena, en ? en : 1);
    if (!s->entries || !s->entry_section) { snprintf(err, err_cap, "out of memory"); return false; }
    s->entry_count = en;
    for (u32 i = 0; i < en; ++i) {
        const u8* p = h + eo + (u64)i * 28;
        s->entries[i].raw = rd32(p);
        for (u32 k = 0; k < 6; ++k) s->entries[i].p[k] = rdi32(p + 4 + k * 4);
        s->entry_section[i] = NSIS_NONE;
    }
    const u32 nsec = s->block_num[NB_SECTIONS];
    if (en && nsec) {
        u32* next = arena_push_array_raw<u32>(arena, (u64)en + 1);
        if (!next) { snprintf(err, err_cap, "out of memory"); return false; }
        for (u32 i = 0; i <= en; ++i) next[i] = i;
        auto find_next = [&](u32 x) {
            u32 r = x;
            while (r < en && next[r] != r) r = next[r];
            while (x != r) {
                const u32 nx = next[x];
                next[x] = r;
                x = nx;
            }
            return r;
        };
        for (u32 k = nsec; k-- > 0;) {
            const u8* p = h + s->block_off[NB_SECTIONS] + (u64)k * s->section_size;
            const u32 code = rd32(p + 12), size = rd32(p + 16);
            if (code >= en || !size) continue;
            const u32 end = size < en - code ? code + size : en;
            for (u32 i = find_next(code); i < end;) {
                s->entry_section[i] = k;
                const u32 nx = find_next(i + 1);
                next[i] = nx;
                i = nx;
            }
        }
    }
    detect_str_style(s);
    pick_variant(s);
    return true;
}

// ---- members ----

bool is_abs_path(const char* p) {
    return p[0] == '$' || (p[0] && p[1] == ':') || (p[0] == '\\' && p[1] == '\\');
}

u32 fnv1a_ci(const char* s) {
    u32 h = 2166136261u;
    for (const u8* p = (const u8*)s; *p; ++p) {
        u8 c = *p;
        if (c >= 'A' && c <= 'Z') c = (u8)(c + ('a' - 'A'));
        h = (h ^ c) * 16777619u;
    }
    return h;
}

struct NsisDupSlot {
    const char* path;
    u32 data_off;
    bool uninstaller;
};

struct NsisPathSlot {
    const char* key;
    u32 count;
};

NsisPathSlot* nsis_path_slot(NsisPathSlot* ht, u32 mask, const char* key) {
    u32 h = fnv1a_ci(key) & mask;
    for (u32 probe = 0; probe <= mask; ++probe, h = (h + 1) & mask)
        if (!ht[h].key || !_stricmp(ht[h].key, key)) return &ht[h];
    return nullptr;
}

void collect_files(NsisScript* s, Arena* arena) {
    u32 max_files = 0;
    for (u32 i = 0; i < s->entry_count; ++i)
        if (s->entries[i].op == NSO_EXTRACTFILE || s->entries[i].op == NSO_WRITEUNINSTALLER) ++max_files;
    NsisFile* f = arena_push_array<NsisFile>(arena, (u64)max_files + 1);
    if (!f || !max_files) { s->files = f; s->file_count = 0; return; }
    u32 dup_cap = 16;
    const u64 need_dup = (u64)max_files * 2;
    while (dup_cap < need_dup && dup_cap < (1u << 23)) dup_cap <<= 1;
    u32 path_cap = 16;
    const u64 need_path = (u64)max_files * 4;
    while (path_cap < need_path && path_cap < (1u << 24)) path_cap <<= 1;
    NsisDupSlot* dup_ht = arena_push_array<NsisDupSlot>(arena, dup_cap);
    NsisPathSlot* path_ht = arena_push_array<NsisPathSlot>(arena, path_cap);
    if (!dup_ht || !path_ht) { s->files = f; s->file_count = 0; return; }
    const u32 dup_mask = dup_cap - 1;
    const u32 path_mask = path_cap - 1;

    u32 n = 0;
    char outdir[1024] = "$OUTDIR";
    char name[1024], path[2100];
    for (u32 i = 0; i < s->entry_count; ++i) {
        const NsisEntry& e = s->entries[i];
        if (e.op == NSO_CREATEDIR && e.p[1]) {
            nsis_string(s, e.p[0], outdir, sizeof(outdir));
            continue;
        }
        if (e.op != NSO_EXTRACTFILE && e.op != NSO_WRITEUNINSTALLER) continue;
        const bool un = e.op == NSO_WRITEUNINSTALLER;
        nsis_string(s, un ? e.p[0] : e.p[1], name, sizeof(name));
        if (!name[0]) continue;
        if (is_abs_path(name)) snprintf(path, sizeof(path), "%s", name);
        else snprintf(path, sizeof(path), "%s\\%s", outdir, name);
        const u32 off = (u32)(un ? e.p[1] : e.p[2]);
        const u32 ph = fnv1a_ci(path);
        u32 dh = (ph ^ (off * 2654435761u) ^ (un ? 0x9E3779B9u : 0u)) & dup_mask;
        bool dup = false;
        NsisDupSlot* dslot = nullptr;
        for (u32 probe = 0; probe <= dup_mask; ++probe, dh = (dh + 1) & dup_mask) {
            if (!dup_ht[dh].path) { dslot = &dup_ht[dh]; break; }
            if (dup_ht[dh].data_off == off && dup_ht[dh].uninstaller == un && !_stricmp(dup_ht[dh].path, path)) {
                dup = true;
                break;
            }
        }
        if (dup) continue;
        // Same path, different data (a file replaced later): keep both, the later one with a "~N" suffix.
        NsisPathSlot* sl = nsis_path_slot(path_ht, path_mask, path);
        const char* base_key = nullptr;
        char* stored = nullptr;
        if (sl && sl->key) {
            base_key = sl->key;
            const u64 plen = strlen(path);
            const u64 base_len = plen < sizeof(path) - 16 ? plen : sizeof(path) - 16;
            u32 suffix = ++sl->count;
            for (;;) {
                snprintf(path + base_len, sizeof(path) - base_len, "~%u", suffix);
                NsisPathSlot* su = nsis_path_slot(path_ht, path_mask, path);
                if (!su || !su->key) break;
                suffix = ++sl->count;
            }
            stored = arena_strdup(arena, path, strlen(path));
            if (!stored) break;
            NsisPathSlot* su = nsis_path_slot(path_ht, path_mask, stored);
            if (su && !su->key) { su->key = stored; su->count = 1; }
        } else {
            stored = arena_strdup(arena, path, strlen(path));
            if (!stored) break;
            base_key = stored;
            if (sl) { sl->key = stored; sl->count = 1; }
        }
        if (dslot) *dslot = { base_key, off, un };
        NsisFile& o = f[n++];
        o.path = stored;
        o.entry = i;
        o.data_off = off;
        o.section = s->entry_section[i];
        o.uninstaller = un;
        o.plugin = !_strnicmp(path, "$PLUGINSDIR\\", 12);
    }
    s->files = f;
    s->file_count = n;
}

// Decoded header + solid stream / data block position.
bool decode_body(NsisScript* s, Arena* arena, char* err, u32 err_cap) {
    const u8* d = s->file;
    const u64 p = s->fh_off + 28;
    u64 end = s->fh_off + s->body_len;
    if (!(s->fh_flags & 4) && end >= p + 4) end -= 4;     // CRC
    if (end > s->file_size) end = s->file_size;
    if (end <= p + 4) { snprintf(err, err_cap, "NSIS body truncated"); return false; }
    const u64 n = end - p;
    const u32 hl = s->hdr_len;
    if (hl < 76 || hl > 256 * MiB) { snprintf(err, err_cap, "NSIS header length %u out of range", hl); return false; }
    // Candidates: solid (one stream from p: [u32 hdr_len][header][data...]) or per block ([u32 len|0x80000000]...).
    const u32 first = rd32(d + p);
    bool filter = false;
    const u8 m_solid = method_of(d + p, n, &filter);
    const bool solid_first = m_solid == NSM_LZMA || m_solid == NSM_BZIP2;
    for (u32 attempt = 0; attempt < 2; ++attempt) {
        const bool try_solid = (attempt == 0) == solid_first;
        if (try_solid) {
            bool f = false;
            const u8 m0 = method_of(d + p, n, &f);
            const u8 methods[2] = { m0, (u8)(m0 == NSM_BZIP2 ? NSM_DEFLATE : m0) };
            const u32 mcnt = m0 == NSM_BZIP2 ? 2 : 1;
            for (u32 mi = 0; mi < mcnt; ++mi) {
                const u8 m = methods[mi];
                const bool mf = mi == 0 ? f : false;
                DecBuf b;
                const bool eager = n <= SOLID_EAGER_MAX;
                const u64 need = 4 + (u64)hl;
                const u64 eager_cap = need > 256 * MiB ? need : 256 * MiB;
                if (!dec_budgeted(m, mf, d + p, n, eager ? eager_cap : need, need, &b) || rd32(b.data) != hl) {
                    dec_free(&b);
                    continue;
                }
                s->solid = true;
                s->method = m;
                s->lzma_filter = mf;
                s->data_base = need;
                if (eager) {
                    const u64 sz = b.size;
                    s->solid_buf = to_arena(arena, &b, sz);
                    s->solid_size = s->solid_buf ? sz : 0;
                    if (!s->solid_buf) { snprintf(err, err_cap, "out of memory"); return false; }
                    s->hdr = s->solid_buf + 4;
                } else {
                    const u8* hb = to_arena(arena, &b, need);
                    if (!hb) { snprintf(err, err_cap, "out of memory"); return false; }
                    s->hdr = hb + 4;
                }
                s->hdr_size = hl;
                return true;
            }
            continue;
        }
        // Per-block: header block first.
        const u32 len = first & 0x7FFFFFFF;
        if ((u64)len > n - 4) continue;
        if (!(first & 0x80000000)) {        // stored header (SetCompress off)
            if (len != hl) continue;
            s->method = NSM_STORED;
            s->hdr = d + p + 4;
            s->hdr_size = hl;
            s->data_base = p + 4 + len;
            return true;
        }
        bool f = false;
        const u8 m0 = method_of(d + p + 4, len, &f);
        const u8 methods[2] = { m0, (u8)(m0 == NSM_BZIP2 ? NSM_DEFLATE : m0) };
        const u32 mcnt = m0 == NSM_BZIP2 ? 2 : 1;
        for (u32 mi = 0; mi < mcnt; ++mi) {
            const u8 m = methods[mi];
            const bool mf = mi == 0 ? f : false;
            DecBuf b;
            if (!dec_budgeted(m, mf, d + p + 4, len, hl, hl, &b)) { dec_free(&b); continue; }
            s->method = m;
            s->lzma_filter = mf;
            s->hdr = to_arena(arena, &b, hl);
            if (!s->hdr) { snprintf(err, err_cap, "out of memory"); return false; }
            s->hdr_size = hl;
            s->data_base = p + 4 + len;
            return true;
        }
    }
    snprintf(err, err_cap, "NSIS header block could not be decompressed");
    return false;
}

// Offset of the data block entry that follows the one at `off`.
bool next_block(const NsisScript* s, u32 off, Arena* arena, u32* next) {
    if (s->solid) {
        const u8* b;
        u64 bn;
        char err[64];
        if (!nsis_read_data(s, off, arena, 0, &b, &bn, err, sizeof(err))) return false;   // cap 0: just the length
        u32 len;
        if (s->solid_buf) {
            const u64 at = s->data_base + off;
            if (at + 4 > s->solid_size) return false;
            len = rd32(s->solid_buf + at);
        } else {
            len = (u32)bn;      // lazy path reports the declared length in bn when cap is 0
        }
        if ((u64)off + 4 + len > 0xFFFFFFFFull) return false;
        *next = off + 4 + len;
        return true;
    }
    const u64 at = s->data_base + off;
    if (at + 4 > s->file_size) return false;
    const u64 len = rd32(s->file + at) & 0x7FFFFFFF;
    if ((u64)off + 4 + len > 0xFFFFFFFFull) return false;
    *next = (u32)(off + 4 + len);
    return true;
}

u8 classify(const u8* p, u64 n) {
    if (vm_format_detect(p, n)) return CE_VM;
    if (n >= 4 && p[0] == 'P' && p[1] == 'K' && p[2] == 3 && p[3] == 4) return CE_CONTAINER;
    return image_detect(p, n) != FMT_UNKNOWN ? CE_IMAGE : 0;
}

// By extension: members past the first CLASSIFY_MAX of a per-block installer (each content peek decodes a block).
constexpr u32 CLASSIFY_MAX = 256;
u8 classify_ext(const char* path) {
    const char* dot = strrchr(path, '.');
    if (!dot) return 0;
    static const char* img[] = { ".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr", ".drv", ".efi" };
    for (const char* e : img)
        if (!_stricmp(dot, e)) return CE_IMAGE;
    static const char* vm[] = { ".class", ".dex", ".wasm", ".pyc" };
    for (const char* e : vm)
        if (!_stricmp(dot, e)) return CE_VM;
    static const char* ct[] = { ".zip", ".jar", ".apk" };
    for (const char* e : ct)
        if (!_stricmp(dot, e)) return CE_CONTAINER;
    return 0;
}

}  // namespace

// ---- public API ----

const char* nsis_op_name(u8 op) { return op < NSO_COUNT ? s_ops[op].name : "?"; }

const char* nsis_var_name(u32 v, char* out, u32 cap) {
    if (v < 10) snprintf(out, cap, "$%u", v);
    else if (v < 20) snprintf(out, cap, "$R%u", v - 10);
    else if (v < 32) snprintf(out, cap, "$%s", s_var20[v - 20]);
    else snprintf(out, cap, "$_%u_", v);
    return out;
}

const char* nsis_root_key_name(i32 r) {
    switch ((u32)r) {
    case 0: return "SHCTX";
    case 0x80000000u: return "HKCR";
    case 0x80000001u: return "HKCU";
    case 0x80000002u: return "HKLM";
    case 0x80000003u: return "HKU";
    case 0x80000004u: return "HKPD";
    case 0x80000005u: return "HKCC";
    case 0x80000006u: return "HKDD";
    default: break;
    }
    return "HK?";
}

const char* nsis_string(const NsisScript* s, i32 ptr, char* out, u32 cap) {
    Txt t;
    tx_init(&t, out, cap);
    if (s && s->hdr) expand(s, ptr, &t, 0);
    return out;
}

u64 nsis_find_firstheader(const u8* d, u64 n, u64 from) {
    for (u64 o = from & ~511ull; o + 28 <= n; o += 512)
        if (rd32(d + o + 4) == FH_SIG && !memcmp(d + o + 8, "NullsoftInst", 12) && (rd32(d + o) & ~15u) == 0) return o;
    return ~0ull;
}

bool nsis_parse(const u8* d, u64 n, u64 fh_off, Arena* arena, NsisScript* s, char* err, u32 err_cap) {
    memset(s, 0, sizeof(*s));
    if (fh_off > n || n - fh_off < 32 || rd32(d + fh_off + 4) != FH_SIG || memcmp(d + fh_off + 8, "NullsoftInst", 12)) {
        snprintf(err, err_cap, "no NSIS firstheader");
        return false;
    }
    s->file = d;
    s->file_size = n;
    s->fh_off = fh_off;
    s->fh_flags = rd32(d + fh_off);
    s->hdr_len = rd32(d + fh_off + 20);
    s->body_len = rd32(d + fh_off + 24);
    if (s->body_len > n - fh_off) {
        s->body_len = n - fh_off;
        warn(s, "installer data truncated");
    }
    if (!decode_body(s, arena, err, err_cap)) return false;
    if (!parse_header(s, arena, err, err_cap)) return false;
    collect_files(s, arena);
    const char* v = s->str_style == NSS_ANSI2 ? "2.x" : s->str_style == NSS_PARK ? "2.x Unicode (Park)" : "3.x";
    snprintf(s->version, sizeof(s->version), "%s%s, %s%s%s", v,
             s->str_style == NSS_UNICODE3 ? " Unicode" : s->str_style == NSS_ANSI3 ? " ANSI" : "",
             s->method == NSM_LZMA ? "lzma" : s->method == NSM_BZIP2 ? "bzip2" : s->method == NSM_DEFLATE ? "zlib" : "stored",
             s->solid ? " solid" : "", s->fh_flags & 1 ? ", uninstaller" : "");
    if (s->variant != NSV_NSIS) warn(s, s->variant == NSV_LOG ? "opcode table: log build" : "opcode table: Park Unicode build");
    // The uninstaller's own script (one level only: a crafted uninstaller could nest further).
    static thread_local u32 t_depth;
    for (u32 i = 0; i < s->file_count && !t_depth; ++i) {
        if (!s->files[i].uninstaller || (s->fh_flags & 1)) continue;
        const u8* ub;
        u64 un;
        char e2[128];
        if (!nsis_file_bytes(s, i, arena, DEC_DEFAULT_CAP, &ub, &un, e2, sizeof(e2))) break;
        NsisScript* u = arena_push_array<NsisScript>(arena, 1);
        ++t_depth;
        if (u && nsis_parse(ub, un, s->fh_off, arena, u, e2, sizeof(e2))) s->uninst = u;
        --t_depth;
        break;
    }
    return true;
}

bool nsis_read_data(const NsisScript* s, u32 off, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err,
                    u32 err_cap) {
    *out = nullptr;
    *out_size = 0;
    if (s->solid) {
        if (s->solid_buf) {
            const u64 at = s->data_base + off;
            if (at + 4 > s->solid_size) { snprintf(err, err_cap, "data offset 0x%X outside the solid stream", off); return false; }
            u64 len = rd32(s->solid_buf + at);
            if (len > s->solid_size - at - 4) { len = s->solid_size - at - 4; }
            *out = s->solid_buf + at + 4;
            *out_size = len < cap ? len : cap;
            return true;
        }
        // Lazy: decode the stream up to the entry (twice: length, then bytes).
        const u64 p = s->fh_off + 28;
        const u64 n = s->file_size - p;
        const u64 at = s->data_base + off;
        DecBuf b;
        if (!dec_budgeted(s->method, s->lzma_filter, s->file + p, n, at + 4, at + 4, &b)) {
            dec_free(&b);
            snprintf(err, err_cap, "solid stream ends before data offset 0x%X", off);
            return false;
        }
        const u32 len = rd32(b.data + at);
        dec_free(&b);
        if (!cap) { *out_size = len; return true; }
        const u64 want = len < cap ? len : cap;
        if (!dec_budgeted(s->method, s->lzma_filter, s->file + p, n, at + 4 + want, at + 4 + want, &b)) {
            dec_free(&b);
            snprintf(err, err_cap, "solid stream truncated");
            return false;
        }
        u8* o = (u8*)arena_push(arena, want ? want : 1, 4);
        if (!o) { dec_free(&b); snprintf(err, err_cap, "out of memory"); return false; }
        memcpy(o, b.data + at + 4, want);
        dec_free(&b);
        *out = o;
        *out_size = want;
        return true;
    }
    const u64 at = s->data_base + off;
    if (at + 4 > s->file_size || at < s->data_base) { snprintf(err, err_cap, "data offset 0x%X outside the file", off); return false; }
    const u32 raw = rd32(s->file + at);
    u64 len = raw & 0x7FFFFFFF;
    if (len > s->file_size - at - 4) { snprintf(err, err_cap, "data block at 0x%X truncated", off); return false; }
    const u8* src = s->file + at + 4;
    if (!(raw & 0x80000000)) {
        *out = src;
        *out_size = len < cap ? len : cap;
        return true;
    }
    if (!cap) { *out_size = 0; return true; }
    DecBuf b;
    const u64 c = ct_budget_cap(cap);
    bool filter = s->lzma_filter;
    // A stored header says nothing about the method of the compressed blocks: recognize it from their bytes.
    const u8 m = s->method == NSM_STORED ? method_of(src, len, &filter) : s->method;
    const u8 st = dec_stream(m, filter, src, len, c, &b);
    if (!ct_budget_charge(b.size, len)) { dec_free(&b); snprintf(err, err_cap, "decompression budget exceeded"); return false; }
    if (st == DEC_NOMEM || (st == DEC_BAD && !b.size)) {
        dec_free(&b);
        snprintf(err, err_cap, "data block at 0x%X: %s", off, dec_status_name(st));
        return false;
    }
    const u64 sz = b.size;
    *out = to_arena(arena, &b, sz);
    if (!*out) { snprintf(err, err_cap, "out of memory"); return false; }
    *out_size = sz;
    return true;
}

bool nsis_file_bytes(const NsisScript* s, u32 i, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err,
                     u32 err_cap) {
    if (i >= s->file_count) { snprintf(err, err_cap, "no such member"); return false; }
    const NsisFile& f = s->files[i];
    if (!f.uninstaller) return nsis_read_data(s, f.data_off, arena, cap, out, out_size, err, err_cap);
    // Uninstaller: the installer's stub with the uninstaller icon patched in, then the uninstaller body.
    const u8* icon;
    u64 icon_n;
    if (!nsis_read_data(s, f.data_off, arena, 16 * MiB, &icon, &icon_n, err, err_cap)) return false;
    u32 next;
    if (!next_block(s, f.data_off, arena, &next)) { snprintf(err, err_cap, "uninstaller data missing"); return false; }
    const u64 stub = s->fh_off;
    const u64 body_cap = cap > stub ? cap - stub : 0;
    const u8* body = nullptr;
    u64 body_n = 0;
    if (body_cap && !nsis_read_data(s, next, arena, body_cap, &body, &body_n, err, err_cap)) return false;
    const u64 total = stub + body_n;
    const u64 out_n = total < cap ? total : cap;
    u8* o = (u8*)arena_push(arena, out_n ? out_n : 1, 16);
    if (!o) { snprintf(err, err_cap, "out of memory"); return false; }
    const u64 stub_copy = stub < out_n ? stub : out_n;
    if (stub_copy) memcpy(o, s->file, stub_copy);
    for (u64 k = 0; k + 8 <= icon_n;) {
        const u32 sz = rd32(icon + k), at = rd32(icon + k + 4);
        if (!sz || sz > icon_n - k - 8) break;
        if ((u64)at + sz <= stub_copy) memcpy(o + at, icon + k + 8, sz);
        k += 8ull + sz;
    }
    if (out_n > stub && body && body_n) memcpy(o + stub, body, out_n - stub);
    *out = o;
    *out_size = out_n;
    return true;
}

const char* nsis_format_entry(const NsisScript* s, u32 index, char* out, u32 cap) {
    Txt t;
    tx_init(&t, out, cap);
    if (index >= s->entry_count) return out;
    const NsisEntry& e = s->entries[index];
    const u8 op = e.op;
    char buf[1024];
    if (op == NSO_INVALID) {
        tx_fmt(&t, "Invalid(%u) %d, %d, %d, %d, %d, %d", e.raw, e.p[0], e.p[1], e.p[2], e.p[3], e.p[4], e.p[5]);
        return out;
    }
    const char* name = s_ops[op].name;
    const char* args = s_ops[op].args;
    // Commands that read better under their script names.
    if (op == NSO_NOP && e.p[0]) name = "Goto";
    if (op == NSO_CREATEDIR && e.p[1]) { tx_fmt(&t, "SetOutPath %s", nsis_string(s, e.p[0], buf, sizeof(buf))); return out; }
    if (op == NSO_PUSHPOP) {
        if (e.p[2]) tx_fmt(&t, "Exch %d", e.p[2]);
        else if (e.p[1]) tx_fmt(&t, "Pop %s", nsis_var_name((u32)e.p[0], buf, sizeof(buf)));
        else tx_fmt(&t, "Push \"%s\"", nsis_string(s, e.p[0], buf, sizeof(buf)));
        return out;
    }
    if (op == NSO_EXECUTE) {
        tx_fmt(&t, "%s \"%s\"", e.p[2] ? "ExecWait" : "Exec", nsis_string(s, e.p[0], buf, sizeof(buf)));
        if (e.p[2] && e.p[1] >= 0) tx_fmt(&t, " %s", nsis_var_name((u32)e.p[1], buf, sizeof(buf)));
        return out;
    }
    if (op == NSO_WRITEREG) {
        const i32 ty = e.p[5];
        const char* n = ty == 4 ? "WriteRegDWORD" : ty == 2 ? "WriteRegExpandStr" : ty == 3 ? "WriteRegBin" : ty == 7 ? "WriteRegMultiStr" : "WriteRegStr";
        char k[512], v[256];
        tx_fmt(&t, "%s %s \"%s\" \"%s\"", n, nsis_root_key_name(e.p[0]), nsis_string(s, e.p[1], k, sizeof(k)),
               nsis_string(s, e.p[2], v, sizeof(v)));
        if (ty == 3) tx_fmt(&t, " <binary %d bytes>", e.p[4]);
        else tx_fmt(&t, " \"%s\"", nsis_string(s, e.p[3], buf, sizeof(buf)));
        return out;
    }
    if (op == NSO_DELREG) {
        // NSIS 3: [reserved, root, key, value, flags]; NSIS 2: [root, key, value, flags].
        const bool v3 = !(e.p[0] >= (i32)0x80000000 && e.p[0] <= (i32)0x80000006) && e.p[1] >= (i32)0x80000000 && e.p[1] <= (i32)0x80000006;
        const i32* q = v3 ? e.p + 1 : e.p;
        char k[512];
        const bool key = q[2] == 0 || q[2] == -1 ? true : false;
        tx_fmt(&t, "%s %s \"%s\"", key ? "DeleteRegKey" : "DeleteRegValue", nsis_root_key_name(q[0]), nsis_string(s, q[1], k, sizeof(k)));
        if (!key) tx_fmt(&t, " \"%s\"", nsis_string(s, q[2], buf, sizeof(buf)));
        return out;
    }
    if (op == NSO_EXTRACTFILE) {
        tx_fmt(&t, "File \"%s\" (data 0x%X, flags 0x%X)", nsis_string(s, e.p[1], buf, sizeof(buf)), (u32)e.p[2], (u32)e.p[0]);
        return out;
    }
    if (op == NSO_REGISTERDLL) {
        char dll[512], fn[256];
        nsis_string(s, e.p[0], dll, sizeof(dll));
        nsis_string(s, e.p[1], fn, sizeof(fn));
        if (!e.p[2]) {      // plugin call (no status text)
            const char* base = strrchr(dll, '\\');
            tx_fmt(&t, "CallPlugin %s::%s", base ? base + 1 : dll, fn);
        } else {
            tx_fmt(&t, "RegDLL \"%s\" %s", dll, fn);
        }
        return out;
    }
    tx_str(&t, name);
    const u32 na = (u32)strlen(args);
    for (u32 k = 0; k < na; ++k) {
        const i32 v = e.p[k];
        tx_str(&t, k ? ", " : " ");
        switch (args[k]) {
        case 's': tx_fmt(&t, "\"%s\"", nsis_string(s, v, buf, sizeof(buf))); break;
        case 'v': tx_str(&t, v >= 0 ? nsis_var_name((u32)v, buf, sizeof(buf)) : "-"); break;
        case 'j': if (v) tx_fmt(&t, "->%d", v - 1); else tx_str(&t, "next"); break;
        case 'f': tx_fmt(&t, "0x%X", (u32)v); break;
        case 'r': tx_str(&t, nsis_root_key_name(v)); break;
        case 'd': tx_fmt(&t, "data 0x%X", (u32)v); break;
        default: tx_fmt(&t, "%d", v); break;
        }
    }
    return out;
}

const NsisScript* nsis_of_list(const ContainerList* l) {
    return l && l->kind == CT_NSIS ? (const NsisScript*)l->user : nullptr;
}

// ---- container row ----

namespace {

bool ns_detect(const u8* d, u64 n) {
    return n >= 32 && rd32(d + 4) == FH_SIG && !memcmp(d + 8, "NullsoftInst", 12) && (rd32(d) & ~15u) == 0;
}

bool ns_probe(CtProbeIn* in, CtSpan* out) {
    if (in->overlay_off >= in->size) return false;
    const bool direct = ns_detect(in->file + in->overlay_off, in->size - in->overlay_off);
    if (!direct && nsis_find_firstheader(in->file, in->size, in->overlay_off) == ~0ull) return false;
    out->data = in->file;               // the stub is part of the payload: the uninstaller is rebuilt from it
    out->size = in->size;
    return true;
}

bool ns_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    NsisScript* s = arena_push_array<NsisScript>(arena, 1);
    if (!s) { snprintf(err, err_cap, "out of memory"); return false; }
    u64 from = 0;
    bool ok = false;
    for (u32 tries = 0; tries < 4 && !ok; ++tries) {
        const u64 fh = nsis_find_firstheader(d, n, from);
        if (fh == ~0ull) break;
        ok = nsis_parse(d, n, fh, arena, s, err, err_cap);
        from = fh + 512;
    }
    if (!ok) {
        // Fallback for non-512-aligned overlays (e.g. unaligned PE sections or repacked stubs).
        const u64 limit = n < 16 * MiB ? n : 16 * MiB;
        u32 tries = 0;
        for (u64 pos = 8; !ok && pos + 20 <= limit && tries < 4;) {
            const u8* hit = (const u8*)memchr(d + pos, 'N', (size_t)(limit - pos - 19));
            if (!hit) break;
            const u64 o = (u64)(hit - d) - 8;
            if ((o & 511ull) && rd32(d + o + 4) == FH_SIG && !memcmp(hit, "NullsoftInst", 12) &&
                (rd32(d + o) & ~15u) == 0) {
                ++tries;
                ok = nsis_parse(d, n, o, arena, s, err, err_cap);
            }
            pos = (u64)(hit - d) + 1;
        }
    }
    if (!ok) return false;
    out->user = s;
    memcpy(out->version, s->version, sizeof(out->version) < sizeof(s->version) ? sizeof(out->version) : sizeof(s->version));
    out->version[sizeof(out->version) - 1] = 0;
    snprintf(out->warnings, sizeof(out->warnings), "%s", s->warnings);
    out->entries = arena_push_array<ContainerEntry>(arena, s->file_count ? s->file_count : 1);
    if (!out->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 i = 0; i < s->file_count; ++i) {
        const NsisFile& f = s->files[i];
        ContainerEntry* e = &out->entries[out->count++];
        const u64 pl = strlen(f.path);
        char* p = arena_strdup(arena, f.path, pl);
        for (char* q = p; q && *q; ++q)
            if (*q == '\\') *q = '/';      // flat list, depth 0: a depth tree would make container_find descend
        e->path = p;
        e->parent = CE_NONE;
        e->method = s->method;
        e->offset = s->solid ? s->fh_off + 28 : s->data_base + f.data_off;
        if (f.uninstaller) { e->flags |= CE_IMAGE | CE_CONTAINER; continue; }
        if (s->solid_buf) {
            const u64 at = s->data_base + f.data_off;
            if (at + 4 <= s->solid_size) {
                const u64 len = rd32(s->solid_buf + at);
                e->size = len <= s->solid_size - at - 4 ? len : 0;
                e->data = s->solid_buf + at + 4;
                e->packed = e->size;
                e->flags |= classify(e->data, e->size < PEEK ? e->size : PEEK);
            }
        } else if (s->solid) {
            e->flags |= classify_ext(f.path);
        } else if (s->data_base + f.data_off + 4 <= n) {
            const u32 raw = rd32(d + s->data_base + f.data_off);
            e->packed = raw & 0x7FFFFFFF;
            if (!(raw & 0x80000000)) e->size = e->packed;
            const u8* b;
            u64 bn;
            char e2[64];
            if (i >= CLASSIFY_MAX) e->flags |= classify_ext(f.path);
            else if (nsis_read_data(s, f.data_off, arena, PEEK, &b, &bn, e2, sizeof(e2)) && bn) e->flags |= classify(b, bn);
        }
    }
    return true;
}

bool ns_extract(const ContainerList* l, u32 i, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err, u32 err_cap) {
    const NsisScript* s = nsis_of_list(l);
    if (!s || i >= s->file_count) { snprintf(err, err_cap, "no such member"); return false; }
    return nsis_file_bytes(s, i, arena, cap, out, out_size, err, err_cap);
}

const CtFormatDesc s_nsis = { CT_NSIS, "NSIS", CTW_FILE | CTW_OVERLAY, false, ns_detect, ns_probe, ns_list, ns_extract };
CT_REGISTER(s_nsis);

}  // namespace
