// .resources reader (cli_res.h) and the CT_DOTNET_RESOURCES container row: manifest resources of a .NET assembly as
// members (a .resources member is itself a container whose entries are its values), a .resources file as a container.
#include "fmt/dotnet/cli_res.h"
#include "fmt/dotnet/cli_meta.h"
#include "fmt/ct.h"
#include "core/arena.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_ENTRIES = 1u << 20;
constexpr u32 MAX_TYPES = 1u << 16;

struct Rd {
    const u8* p;
    u64 n, pos;
    bool bad;
    bool has(u64 k) { if (bad || k > n - pos) { bad = true; return false; } return true; }
    u8 u8_() { if (!has(1)) return 0; return p[pos++]; }
    u32 u32_() { if (!has(4)) return 0; u32 v; memcpy(&v, p + pos, 4); pos += 4; return v; }
    // BinaryWriter 7-bit encoded int.
    u32 u7() {
        u32 v = 0;
        for (u32 shift = 0; shift < 35; shift += 7) {
            const u8 b = u8_();
            if (bad) return 0;
            v |= (u32)(b & 0x7F) << shift;
            if (!(b & 0x80)) return v;
        }
        bad = true;
        return 0;
    }
    // BinaryWriter string (7-bit byte length + UTF-8): pointer + length.
    const u8* str(u32* len) {
        *len = u7();
        if (!has(*len)) return nullptr;
        const u8* s = p + pos;
        pos += *len;
        return s;
    }
};

const char* const CODE_NAMES[] = { "Null", "String", "Boolean", "Char", "Byte", "SByte", "Int16", "UInt16", "Int32", "UInt32",
                                   "Int64", "UInt64", "Single", "Double", "Decimal", "DateTime", "TimeSpan" };

// Version-1 type table entries ("System.String, mscorlib, ...") -> primitive codes.
// In .resources v1 (ResourceReader._LoadObjectV1), Boolean / Char / Byte[] are BinaryFormatter user objects.
u32 code_of_type(const u8* s, u32 n) {
    static const struct { const char* name; u32 code; } T[] = {
        { "System.String", CRC_STRING }, { "System.Byte", CRC_BYTE }, { "System.SByte", CRC_SBYTE },
        { "System.Int16", CRC_INT16 }, { "System.UInt16", CRC_UINT16 }, { "System.Int32", CRC_INT32 },
        { "System.UInt32", CRC_UINT32 }, { "System.Int64", CRC_INT64 }, { "System.UInt64", CRC_UINT64 },
        { "System.Single", CRC_SINGLE }, { "System.Double", CRC_DOUBLE }, { "System.Decimal", CRC_DECIMAL },
        { "System.DateTime", CRC_DATETIME }, { "System.TimeSpan", CRC_TIMESPAN },
    };
    u32 len = 0;
    while (len < n && s[len] != ',') ++len;
    for (const auto& t : T)
        if (strlen(t.name) == len && !memcmp(t.name, s, len)) return t.code;
    return CRC_USER;
}

u32 fixed_size(u32 code) {
    switch (code) {
        case CRC_BOOL: case CRC_BYTE: case CRC_SBYTE: return 1;
        case CRC_CHAR: case CRC_INT16: case CRC_UINT16: return 2;
        case CRC_INT32: case CRC_UINT32: case CRC_SINGLE: return 4;
        case CRC_INT64: case CRC_UINT64: case CRC_DOUBLE: case CRC_DATETIME: case CRC_TIMESPAN: return 8;
        case CRC_DECIMAL: return 16;
        default: return 0;
    }
}

int cmp_u64(const void* a, const void* b) {
    const u64 x = *(const u64*)a, y = *(const u64*)b;
    return x < y ? -1 : x > y;
}

}  // namespace

bool cli_res_is(const u8* p, u64 n) {
    u32 m;
    if (n < 12) return false;
    memcpy(&m, p, 4);
    return m == CLI_RES_MAGIC;
}

const char* cli_res_code_name(u32 code) {
    static char names[ARRAY_COUNT(CODE_NAMES) + 2][40];
    u32 i = code < ARRAY_COUNT(CODE_NAMES) ? code : code == CRC_BYTES ? ARRAY_COUNT(CODE_NAMES) : code == CRC_STREAM ? ARRAY_COUNT(CODE_NAMES) + 1 : 0xFFFFFFFFu;
    if (i == 0xFFFFFFFFu) return nullptr;
    if (!names[i][0]) snprintf(names[i], sizeof(names[i]), "ResourceTypeCode.%s", code == CRC_BYTES ? "ByteArray" : code == CRC_STREAM ? "Stream" : CODE_NAMES[code]);
    return names[i];
}

bool cli_res_parse(const u8* p, u64 n, Arena* arena, CliResFile* out, char* err, u32 err_cap) {
    *out = {};
    if (!cli_res_is(p, n)) { snprintf(err, err_cap, "not a .resources file"); return false; }
    Rd r = { p, n, 4, false };
    const u32 hver = r.u32_(), skip = r.u32_();
    const u64 after = r.pos + skip;
    if (hver <= 1) {
        u32 len;
        const u8* s = r.str(&len);
        if (s) out->reader_type = arena_strdup(arena, (const char*)s, len);
    }
    if (r.bad || after > n) { snprintf(err, err_cap, "truncated resource manager header"); return false; }
    r.pos = after;
    out->version = r.u32_();
    const u32 count = r.u32_(), ntypes = r.u32_();
    if (r.bad || count > MAX_ENTRIES || ntypes > MAX_TYPES || (out->version != 1 && out->version != 2)) {
        snprintf(err, err_cap, "bad resource set header (version %u, %u entries, %u types)", out->version, count, ntypes);
        return false;
    }
    const u8** tnames = arena_push_array<const u8*>(arena, ntypes ? ntypes : 1);
    u32* tlens = arena_push_array<u32>(arena, ntypes ? ntypes : 1);
    if (!tnames || !tlens) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 i = 0; i < ntypes; ++i) tnames[i] = r.str(&tlens[i]);
    while (!r.bad && (r.pos & 7)) r.u8_();                 // "PAD" up to 8-byte alignment
    if (r.bad || (u64)count * 8 + 4 > n - r.pos) { snprintf(err, err_cap, "truncated resource tables"); return false; }
    r.pos += (u64)count * 4;                                // name hashes
    const u64 name_pos_at = r.pos;
    r.pos += (u64)count * 4;
    const u32 data_off = r.u32_();
    const u64 names_at = r.pos;
    if (data_off > n) { snprintf(err, err_cap, "data section outside the file"); return false; }
    out->entries = arena_push_array<CliResEntry>(arena, count ? count : 1);
    u64* starts = (u64*)malloc(((size_t)count + 1) * sizeof(u64));
    u64* vpos = arena_push_array<u64>(arena, count ? count : 1);
    if (!out->entries || !starts || !vpos) { free(starts); snprintf(err, err_cap, "out of memory"); return false; }
    // Value positions first (sorted) so user-type values get their extent.
    u32 nstarts = 0;
    for (u32 i = 0; i < count; ++i) {
        u32 np;
        memcpy(&np, p + name_pos_at + i * 4ull, 4);
        Rd q = { p, n, names_at + np, names_at + np > n };
        u32 nlen = q.u7();
        if (!q.has(nlen)) { vpos[i] = ~0ull; continue; }
        q.pos += nlen;
        const u32 dp = q.u32_();
        vpos[i] = q.bad || (u64)data_off + dp >= n ? ~0ull : (u64)data_off + dp;
        if (vpos[i] != ~0ull) starts[nstarts++] = vpos[i];
    }
    starts[nstarts++] = n;
    qsort(starts, nstarts, sizeof(u64), cmp_u64);
    u32 bad = 0;
    for (u32 i = 0; i < count; ++i) {
        u32 np;
        memcpy(&np, p + name_pos_at + i * 4ull, 4);
        Rd q = { p, n, names_at + np, names_at + np > n };
        const u32 nlen = q.u7();
        if (!q.has(nlen) || vpos[i] == ~0ull) { ++bad; continue; }
        // Name: UTF-16 -> UTF-8.
        char* name = (char*)arena_push(arena, (u64)nlen / 2 * 3 + 1, 1);
        if (!name) break;
        u32 k = 0;
        for (u32 j = 0; j + 1 < nlen; j += 2) {
            u32 c = (u32)p[q.pos + j] | (u32)p[q.pos + j + 1] << 8;
            if (c >= 0xD800 && c < 0xDC00 && j + 3 < nlen) {
                const u32 d = (u32)p[q.pos + j + 2] | (u32)p[q.pos + j + 3] << 8;
                if (d >= 0xDC00 && d < 0xE000) {
                    c = 0x10000 + ((c - 0xD800) << 10) + (d - 0xDC00);
                    j += 2;
                    name[k++] = (char)(0xF0 | c >> 18); name[k++] = (char)(0x80 | (c >> 12 & 0x3F));
                    name[k++] = (char)(0x80 | (c >> 6 & 0x3F)); name[k++] = (char)(0x80 | (c & 0x3F));
                    continue;
                }
            }
            if (c < 0x80) name[k++] = (char)c;
            else if (c < 0x800) { name[k++] = (char)(0xC0 | c >> 6); name[k++] = (char)(0x80 | (c & 0x3F)); }
            else { name[k++] = (char)(0xE0 | c >> 12); name[k++] = (char)(0x80 | (c >> 6 & 0x3F)); name[k++] = (char)(0x80 | (c & 0x3F)); }
        }
        name[k] = 0;
        CliResEntry& e = out->entries[out->count];
        e = {};
        e.name = name;
        Rd v = { p, n, vpos[i], false };
        u32 code = v.u7();
        if (out->version == 1) {                            // type index into the type table (-1 = null)
            if (code == 0xFFFFFFFFu || code >= ntypes) code = code >= ntypes && code != 0xFFFFFFFFu ? CRC_USER : CRC_NULL;
            else {
                const u32 t = code;
                code = code_of_type(tnames[t], tlens[t]);
                if (code == CRC_USER) e.type_name = arena_strdup(arena, (const char*)tnames[t], tlens[t]);
            }
        } else if (code >= CRC_USER) {
            const u32 t = code - CRC_USER;
            if (t < ntypes && tnames[t]) e.type_name = arena_strdup(arena, (const char*)tnames[t], tlens[t]);
        }
        e.code = code;
        if (!e.type_name) e.type_name = cli_res_code_name(code);
        if (!e.type_name) e.type_name = "unknown";
        const u64 vstart = v.pos;
        u32 lo = 0, hi = nstarts;                           // next value start after this one = the value's limit
        while (lo < hi) { const u32 mid = (lo + hi) / 2; if (starts[mid] <= vpos[i]) lo = mid + 1; else hi = mid; }
        const u64 limit = lo < nstarts ? starts[lo] : n;
        if (code == CRC_STRING) {
            u32 len;
            const u8* s = v.str(&len);
            if (s) { e.data = s; e.size = len; }
        } else if (code == CRC_BYTES || code == CRC_STREAM) {
            const u32 len = v.u32_();
            if (v.has(len)) { e.data = p + v.pos; e.size = len; v.pos += len; }
        } else if (const u32 fs = fixed_size(code)) {
            if (v.has(fs)) { e.data = p + v.pos; e.size = fs; v.pos += fs; }
        } else if (code != CRC_NULL && limit > vstart) {   // serialized user type: up to the next value
            e.data = p + vstart;
            e.size = (u32)(limit - vstart);
            v.pos = limit;
        }
        if (v.bad) { ++bad; continue; }
        e.raw = p + vstart;
        e.raw_size = (u32)(v.pos - vstart);
        ++out->count;
    }
    free(starts);
    if (bad) snprintf(out->warnings, sizeof(out->warnings), "%u malformed entries", bad);
    return true;
}

// ---- values ----

namespace {

void civil(i64 days, i64* y, u32* m, u32* d) {      // days since 0001-01-01 -> proleptic Gregorian date
    days += 306;                                    // 0001-01-01 -> 0000-03-01 based (civil_from_days, H. Hinnant)
    const i64 era = (days >= 0 ? days : days - 146096) / 146097;
    const u32 doe = (u32)(days - era * 146097);
    const u32 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const u32 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const u32 mp = (5 * doy + 2) / 153;
    *d = doy - (153 * mp + 2) / 5 + 1;
    *m = mp < 10 ? mp + 3 : mp - 9;
    *y = (i64)yoe + era * 400 + (*m <= 2);
}

void put_double(char* buf, u32 cap, double v, const char* suffix) {
    char b[48];
    snprintf(b, sizeof(b), "%.15G", v);
    if (strtod(b, nullptr) != v) snprintf(b, sizeof(b), "%.17G", v);
    snprintf(buf, cap, "%s%s", b, suffix);
}

}  // namespace

void cli_res_value(const CliResEntry* e, char* buf, u32 cap) {
    if (!cap) return;
    buf[0] = 0;
    const u8* d = e->data;
    u64 v = 0;
    if (d && e->size <= 8) memcpy(&v, d, e->size);
    switch (e->code) {
        case CRC_NULL: snprintf(buf, cap, "null"); return;
        case CRC_STRING: {
            u32 k = 0;
            if (cap < 3) return;
            buf[k++] = '"';
            for (u32 i = 0; d && i < e->size && k + 6 < cap; ++i) {
                const char c = (char)d[i];
                if (c == '"' || c == '\\') { buf[k++] = '\\'; buf[k++] = c; }
                else if ((u8)c < 0x20) k += (u32)snprintf(buf + k, cap - k, "\\x%02X", (u8)c);
                else buf[k++] = c;
            }
            buf[k++] = '"';
            buf[k] = 0;
            return;
        }
        case CRC_BOOL: snprintf(buf, cap, "%s", v ? "true" : "false"); return;
        case CRC_CHAR: if (v >= 0x20 && v < 0x7F) snprintf(buf, cap, "'%c'", (char)v); else snprintf(buf, cap, "'\\u%04x'", (u32)v); return;
        case CRC_BYTE: snprintf(buf, cap, "%u", (u8)v); return;
        case CRC_SBYTE: snprintf(buf, cap, "%d", (i8)v); return;
        case CRC_INT16: snprintf(buf, cap, "%d", (i16)v); return;
        case CRC_UINT16: snprintf(buf, cap, "%u", (u16)v); return;
        case CRC_INT32: snprintf(buf, cap, "%d", (i32)v); return;
        case CRC_UINT32: snprintf(buf, cap, "%u", (u32)v); return;
        case CRC_INT64: snprintf(buf, cap, "%lld", (long long)v); return;
        case CRC_UINT64: snprintf(buf, cap, "%llu", (unsigned long long)v); return;
        case CRC_SINGLE: { f32 f; memcpy(&f, &v, 4); put_double(buf, cap, f, "f"); return; }
        case CRC_DOUBLE: { double x; memcpy(&x, &v, 8); put_double(buf, cap, x, ""); return; }
        case CRC_DECIMAL: {
            if (!d || e->size < 16) return;
            u32 w[4];
            memcpy(w, d, 16);                               // lo, mid, hi, flags
            u32 limb[3] = { w[2], w[1], w[0] };             // big-endian limbs for the division
            const u32 scale = w[3] >> 16 & 0xFF;
            char digits[40];
            u32 nd = 0;
            do {
                u64 rem = 0;
                for (u32& l : limb) { const u64 cur = rem << 32 | l; l = (u32)(cur / 10); rem = cur % 10; }
                digits[nd++] = (char)('0' + rem);
            } while ((limb[0] | limb[1] | limb[2]) && nd < 39);
            while (nd <= scale && nd < 39) digits[nd++] = '0';
            u32 k = 0;
            if ((w[3] >> 31) && k + 1 < cap) buf[k++] = '-';
            for (u32 i = nd; i-- > 0 && k + 2 < cap;) {
                buf[k++] = digits[i];
                if (i == scale && scale) buf[k++] = '.';
            }
            buf[k] = 0;
            return;
        }
        case CRC_DATETIME: {
            const u64 ticks = v & 0x3FFFFFFFFFFFFFFFull, kind = v >> 62;
            i64 y;
            u32 mo, dd;
            civil((i64)(ticks / 864000000000ull), &y, &mo, &dd);
            const u64 t = ticks % 864000000000ull;
            snprintf(buf, cap, "datetime:%04lld-%02u-%02uT%02u:%02u:%02u.%07u%s", (long long)y, mo, dd, (u32)(t / 36000000000ull),
                     (u32)(t / 600000000 % 60), (u32)(t / 10000000 % 60), (u32)(t % 10000000), kind == 1 ? "Z" : "");
            return;
        }
        case CRC_TIMESPAN: {
            const i64 s = (i64)v;
            const u64 a = s < 0 ? 0 - (u64)s : (u64)s;
            const u64 days = a / 864000000000ull, t = a % 864000000000ull;
            char frac[16] = {};
            if (t % 10000000) snprintf(frac, sizeof(frac), ".%07u", (u32)(t % 10000000));
            if (days) snprintf(buf, cap, "%s%llu.%02u:%02u:%02u%s", s < 0 ? "-" : "", (unsigned long long)days, (u32)(t / 36000000000ull), (u32)(t / 600000000 % 60), (u32)(t / 10000000 % 60), frac);
            else snprintf(buf, cap, "%s%02u:%02u:%02u%s", s < 0 ? "-" : "", (u32)(t / 36000000000ull), (u32)(t / 600000000 % 60), (u32)(t / 10000000 % 60), frac);
            return;
        }
        default: {
            const char* tag = e->code == CRC_BYTES ? "bytes:" : e->code == CRC_STREAM ? "stream:" : "serialized:";
            u32 k = (u32)snprintf(buf, cap, "%s", tag);
            for (u32 i = 0; d && i < e->size && k + 3 < cap && i < 64; ++i) k += (u32)snprintf(buf + k, cap - k, "%02X", d[i]);
            if (d && e->size > 64 && k + 4 < cap) snprintf(buf + k, cap - k, "...");
            return;
        }
    }
}

// ---- container rows ----

namespace {


bool res_detect(const u8* d, u64 n) { return cli_res_is(d, n); }

bool list_resources_file(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    CliResFile f;
    if (!cli_res_parse(d, n, arena, &f, err, err_cap)) return false;
    out->entries = arena_push_array<ContainerEntry>(arena, f.count ? f.count : 1);
    if (!out->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 i = 0; i < f.count; ++i) {
        const CliResEntry& e = f.entries[i];
        ContainerEntry& c = out->entries[out->count++];
        c = {};
        c.path = e.name;
        c.label = e.type_name;
        c.size = c.packed = e.size;
        c.offset = e.data ? (u64)(e.data - d) : 0;
        c.parent = CE_NONE;
        c.data = e.data;
    }
    snprintf(out->version, sizeof(out->version), ".resources v%u", f.version);
    if (f.warnings[0]) snprintf(out->warnings, sizeof(out->warnings), "%s", f.warnings);
    return true;
}

// RVA -> file offset through the section headers of a raw PE file.
bool pe_file_off(const u8* d, u64 n, u32 rva, u32 size, u64* off) {
    if (n < 0x40) return false;
    u32 nt;
    memcpy(&nt, d + 0x3C, 4);
    if ((u64)nt + 24 > n) return false;
    u16 nsec, opt;
    memcpy(&nsec, d + nt + 6, 2);
    memcpy(&opt, d + nt + 20, 2);
    const u64 sec = (u64)nt + 24 + opt;
    for (u32 i = 0; i < nsec && sec + (i + 1) * 40ull <= n; ++i) {
        const u8* s = d + sec + i * 40ull;
        u32 va, vs, raw, rs;
        memcpy(&vs, s + 8, 4); memcpy(&va, s + 12, 4); memcpy(&rs, s + 16, 4); memcpy(&raw, s + 20, 4);
        const u32 span = vs > rs ? vs : rs;
        if (rva >= va && rva - va < span) {
            const u64 o = (u64)raw + (rva - va);
            if (rva - va + (u64)size > rs || o + size > n) return false;
            *off = o;
            return true;
        }
    }
    return false;
}

// Directory entry `index` of a raw PE file.
bool pe_file_dir(const u8* d, u64 n, u32 index, u32* rva, u32* size) {
    if (n < 0x40 || d[0] != 'M' || d[1] != 'Z') return false;
    u32 nt;
    memcpy(&nt, d + 0x3C, 4);
    if ((u64)nt + 26 > n || memcmp(d + nt, "PE\0\0", 4)) return false;
    u16 opt_size, magic;
    memcpy(&opt_size, d + nt + 20, 2);
    memcpy(&magic, d + nt + 24, 2);
    if (magic != 0x10B && magic != 0x20B) return false;
    const u32 dir_off = magic == 0x20B ? 112u : 96u;
    if (opt_size < dir_off || (u64)nt + 24 + opt_size > n) return false;
    u32 ndirs;
    memcpy(&ndirs, d + nt + 24 + dir_off - 4, 4);
    if (index >= ndirs || dir_off + (index + 1) * 8u > opt_size) return false;
    const u64 dirs = (u64)nt + 24 + dir_off;
    memcpy(rva, d + dirs + index * 8ull, 4);
    memcpy(size, d + dirs + index * 8ull + 4, 4);
    return *rva && *size;
}

bool list_assembly(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    u32 clr, clr_size;
    u64 coff, moff, roff;
    if (!pe_file_dir(d, n, 14, &clr, &clr_size) || !pe_file_off(d, n, clr, 72, &coff)) { snprintf(err, err_cap, "no CLR header"); return false; }
    u32 md, md_size, res, res_size;
    memcpy(&md, d + coff + 8, 4); memcpy(&md_size, d + coff + 12, 4);
    memcpy(&res, d + coff + 24, 4); memcpy(&res_size, d + coff + 28, 4);
    if (!pe_file_off(d, n, md, md_size, &moff)) { snprintf(err, err_cap, "metadata outside the file"); return false; }
    CliMeta m;
    if (!cli_meta_parse(d + moff, md_size, &m, err, err_cap)) return false;
    const bool have_res = res && res_size >= 4 && pe_file_off(d, n, res, res_size, &roff);
    const u32 rows = cli_rows(&m, CLT_MANIFESTRESOURCE);
    out->entries = arena_push_array<ContainerEntry>(arena, rows ? rows : 1);
    if (!out->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 r = 1; r <= rows; ++r) {
        ContainerEntry& c = out->entries[out->count];
        c = {};
        c.parent = CE_NONE;
        const char* name = cli_string(&m, cli_cell(&m, CLT_MANIFESTRESOURCE, r, 2));
        c.path = arena_strdup(arena, name, strlen(name));
        const u32 impl = cli_coded_token(CLC_IMPLEMENTATION, cli_cell(&m, CLT_MANIFESTRESOURCE, r, 3));
        const u32 off = cli_cell(&m, CLT_MANIFESTRESOURCE, r, 0);
        if (cli_tok_rid(impl)) {
            c.flags = CE_UNSUPPORTED;
            const bool file = cli_tok_table(impl) == CLT_FILE;
            const char* where = cli_string(&m, cli_cell(&m, file ? CLT_FILE : CLT_ASSEMBLYREF, cli_tok_rid(impl), file ? 1 : 6));
            char label[200];
            snprintf(label, sizeof(label), "in %s %s", file ? "file" : "assembly", where);
            c.label = arena_strdup(arena, label, strlen(label));
            ++out->count;
            continue;
        }
        u32 size;
        if (!have_res || res_size < 4 || off > res_size - 4 || (memcpy(&size, d + roff + off, 4), size > res_size - off - 4)) {
            c.flags = CE_UNSUPPORTED;
            c.label = "outside the resources directory";
            ++out->count;
            continue;
        }
        c.offset = roff + off + 4;
        c.size = c.packed = size;
        c.data = d + c.offset;
        c.label = "manifest resource";
        if (cli_res_is(c.data, size)) c.flags |= CE_CONTAINER;
        else if (size > 2 && c.data[0] == 'M' && c.data[1] == 'Z') c.flags |= CE_IMAGE;
        ++out->count;
    }
    out->version[0] = 0;
    return true;
}

bool res_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    if (cli_res_is(d, n)) return list_resources_file(d, n, arena, out, err, err_cap);
    return list_assembly(d, n, arena, out, err, err_cap);
}

// A .NET assembly with embedded manifest resources: the payload is the whole file (offsets are file offsets).
bool res_probe(CtProbeIn* in, CtSpan* out) {
    if (!in->img || in->img->format != FMT_PE) return false;
    CliHeader h;
    if (!cli_header(in->img, &h) || !h.res_size) return false;
    out->data = in->file;
    out->size = in->size;
    return true;
}

const CtFormatDesc s_res_ct = { CT_DOTNET_RESOURCES, ".NET resources", CTW_FILE | CTW_SECTION, false, res_detect, res_probe, res_list, nullptr };
CT_REGISTER(s_res_ct);

}  // namespace
