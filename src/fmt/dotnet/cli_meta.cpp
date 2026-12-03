// ECMA-335 metadata reader (cli_meta.h): root + streams, table schema (II.22, portable PDB tables), heaps, coded
// indices. Index widths follow II.24.2.6: heap indices are 4 bytes when the HeapSizes bit is set, table indices when
// the target table has 2^16 rows or more, coded indices when the largest target table has 2^(16 - tag bits) or more.
#include "fmt/dotnet/cli_meta.h"
#include "fmt/image.h"
#include <stdio.h>
#include <string.h>

namespace {

u16 rd16(const u8* p) { return (u16)(p[0] | p[1] << 8); }
u32 rd32(const u8* p) { return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24; }

void warn(CliMeta* m, const char* s) {
    const size_t n = strlen(m->warnings);
    if (n + 3 >= sizeof(m->warnings)) return;
    snprintf(m->warnings + n, sizeof(m->warnings) - n, "%s%s", n ? "; " : "", s);
}

constexpr u8 NO_TABLE = 0xFF;

struct CodedDesc {
    u8 bits;
    u8 count;
    u8 tables[27];
};

const CodedDesc CODED[CLC_COUNT] = {
    { 2, 3, { CLT_TYPEDEF, CLT_TYPEREF, CLT_TYPESPEC } },
    { 2, 3, { CLT_FIELD, CLT_PARAM, CLT_PROPERTY } },
    { 5, 22, { CLT_METHODDEF, CLT_FIELD, CLT_TYPEREF, CLT_TYPEDEF, CLT_PARAM, CLT_INTERFACEIMPL, CLT_MEMBERREF,
               CLT_MODULE, CLT_DECLSECURITY, CLT_PROPERTY, CLT_EVENT, CLT_STANDALONESIG, CLT_MODULEREF, CLT_TYPESPEC,
               CLT_ASSEMBLY, CLT_ASSEMBLYREF, CLT_FILE, CLT_EXPORTEDTYPE, CLT_MANIFESTRESOURCE, CLT_GENERICPARAM,
               CLT_GENERICPARAMCONSTRAINT, CLT_METHODSPEC } },
    { 1, 2, { CLT_FIELD, CLT_PARAM } },
    { 2, 3, { CLT_TYPEDEF, CLT_METHODDEF, CLT_ASSEMBLY } },
    { 3, 5, { CLT_TYPEDEF, CLT_TYPEREF, CLT_MODULEREF, CLT_METHODDEF, CLT_TYPESPEC } },
    { 1, 2, { CLT_EVENT, CLT_PROPERTY } },
    { 1, 2, { CLT_METHODDEF, CLT_MEMBERREF } },
    { 1, 2, { CLT_FIELD, CLT_METHODDEF } },
    { 2, 3, { CLT_FILE, CLT_ASSEMBLYREF, CLT_EXPORTEDTYPE } },
    { 3, 5, { NO_TABLE, NO_TABLE, CLT_METHODDEF, CLT_MEMBERREF, NO_TABLE } },
    { 2, 4, { CLT_MODULE, CLT_MODULEREF, CLT_ASSEMBLYREF, CLT_TYPEREF } },
    { 1, 2, { CLT_TYPEDEF, CLT_METHODDEF } },
    { 5, 27, { CLT_METHODDEF, CLT_FIELD, CLT_TYPEREF, CLT_TYPEDEF, CLT_PARAM, CLT_INTERFACEIMPL, CLT_MEMBERREF,
               CLT_MODULE, CLT_DECLSECURITY, CLT_PROPERTY, CLT_EVENT, CLT_STANDALONESIG, CLT_MODULEREF, CLT_TYPESPEC,
               CLT_ASSEMBLY, CLT_ASSEMBLYREF, CLT_FILE, CLT_EXPORTEDTYPE, CLT_MANIFESTRESOURCE, CLT_GENERICPARAM,
               CLT_GENERICPARAMCONSTRAINT, CLT_METHODSPEC, CLT_DOCUMENT, CLT_LOCALSCOPE, CLT_LOCALVARIABLE,
               CLT_LOCALCONSTANT, CLT_IMPORTSCOPE } },
};

#define U8_(n) { n, CK_U8, 0 }
#define U16(n) { n, CK_U16, 0 }
#define U32(n) { n, CK_U32, 0 }
#define STR(n) { n, CK_STR, 0 }
#define GUID(n) { n, CK_GUID, 0 }
#define BLOB(n) { n, CK_BLOB, 0 }
#define TAB(n, t) { n, CK_TAB, t }
#define COD(n, c) { n, CK_CODED, c }

const CliTableDesc TABLES[CLT_COUNT] = {
    /*00*/ { "Module", 5, { U16("Generation"), STR("Name"), GUID("Mvid"), GUID("EncId"), GUID("EncBaseId") } },
    /*01*/ { "TypeRef", 3, { COD("ResolutionScope", CLC_RESOLUTIONSCOPE), STR("TypeName"), STR("TypeNamespace") } },
    /*02*/ { "TypeDef", 6, { U32("Flags"), STR("TypeName"), STR("TypeNamespace"), COD("Extends", CLC_TYPEDEFORREF),
                            TAB("FieldList", CLT_FIELD), TAB("MethodList", CLT_METHODDEF) } },
    /*03*/ { "FieldPtr", 1, { TAB("Field", CLT_FIELD) } },
    /*04*/ { "Field", 3, { U16("Flags"), STR("Name"), BLOB("Signature") } },
    /*05*/ { "MethodPtr", 1, { TAB("Method", CLT_METHODDEF) } },
    /*06*/ { "MethodDef", 6, { U32("RVA"), U16("ImplFlags"), U16("Flags"), STR("Name"), BLOB("Signature"),
                              TAB("ParamList", CLT_PARAM) } },
    /*07*/ { "ParamPtr", 1, { TAB("Param", CLT_PARAM) } },
    /*08*/ { "Param", 3, { U16("Flags"), U16("Sequence"), STR("Name") } },
    /*09*/ { "InterfaceImpl", 2, { TAB("Class", CLT_TYPEDEF), COD("Interface", CLC_TYPEDEFORREF) } },
    /*0A*/ { "MemberRef", 3, { COD("Class", CLC_MEMBERREFPARENT), STR("Name"), BLOB("Signature") } },
    /*0B*/ { "Constant", 3, { U8_("Type"), COD("Parent", CLC_HASCONSTANT), BLOB("Value") } },
    /*0C*/ { "CustomAttribute", 3, { COD("Parent", CLC_HASCUSTOMATTRIBUTE), COD("Type", CLC_CUSTOMATTRIBUTETYPE), BLOB("Value") } },
    /*0D*/ { "FieldMarshal", 2, { COD("Parent", CLC_HASFIELDMARSHAL), BLOB("NativeType") } },
    /*0E*/ { "DeclSecurity", 3, { U16("Action"), COD("Parent", CLC_HASDECLSECURITY), BLOB("PermissionSet") } },
    /*0F*/ { "ClassLayout", 3, { U16("PackingSize"), U32("ClassSize"), TAB("Parent", CLT_TYPEDEF) } },
    /*10*/ { "FieldLayout", 2, { U32("Offset"), TAB("Field", CLT_FIELD) } },
    /*11*/ { "StandAloneSig", 1, { BLOB("Signature") } },
    /*12*/ { "EventMap", 2, { TAB("Parent", CLT_TYPEDEF), TAB("EventList", CLT_EVENT) } },
    /*13*/ { "EventPtr", 1, { TAB("Event", CLT_EVENT) } },
    /*14*/ { "Event", 3, { U16("EventFlags"), STR("Name"), COD("EventType", CLC_TYPEDEFORREF) } },
    /*15*/ { "PropertyMap", 2, { TAB("Parent", CLT_TYPEDEF), TAB("PropertyList", CLT_PROPERTY) } },
    /*16*/ { "PropertyPtr", 1, { TAB("Property", CLT_PROPERTY) } },
    /*17*/ { "Property", 3, { U16("Flags"), STR("Name"), BLOB("Type") } },
    /*18*/ { "MethodSemantics", 3, { U16("Semantics"), TAB("Method", CLT_METHODDEF), COD("Association", CLC_HASSEMANTICS) } },
    /*19*/ { "MethodImpl", 3, { TAB("Class", CLT_TYPEDEF), COD("MethodBody", CLC_METHODDEFORREF),
                               COD("MethodDeclaration", CLC_METHODDEFORREF) } },
    /*1A*/ { "ModuleRef", 1, { STR("Name") } },
    /*1B*/ { "TypeSpec", 1, { BLOB("Signature") } },
    /*1C*/ { "ImplMap", 4, { U16("MappingFlags"), COD("MemberForwarded", CLC_MEMBERFORWARDED), STR("ImportName"),
                            TAB("ImportScope", CLT_MODULEREF) } },
    /*1D*/ { "FieldRva", 2, { U32("RVA"), TAB("Field", CLT_FIELD) } },
    /*1E*/ { "EncLog", 2, { U32("Token"), U32("FuncCode") } },
    /*1F*/ { "EncMap", 1, { U32("Token") } },
    /*20*/ { "Assembly", 9, { U32("HashAlgId"), U16("MajorVersion"), U16("MinorVersion"), U16("BuildNumber"),
                             U16("RevisionNumber"), U32("Flags"), BLOB("PublicKey"), STR("Name"), STR("Culture") } },
    /*21*/ { "AssemblyProcessor", 1, { U32("Processor") } },
    /*22*/ { "AssemblyOS", 3, { U32("OSPlatformId"), U32("OSMajorVersion"), U32("OSMinorVersion") } },
    /*23*/ { "AssemblyRef", 9, { U16("MajorVersion"), U16("MinorVersion"), U16("BuildNumber"), U16("RevisionNumber"),
                                U32("Flags"), BLOB("PublicKeyOrToken"), STR("Name"), STR("Culture"), BLOB("HashValue") } },
    /*24*/ { "AssemblyRefProcessor", 2, { U32("Processor"), TAB("AssemblyRef", CLT_ASSEMBLYREF) } },
    /*25*/ { "AssemblyRefOS", 4, { U32("OSPlatformId"), U32("OSMajorVersion"), U32("OSMinorVersion"),
                                  TAB("AssemblyRef", CLT_ASSEMBLYREF) } },
    /*26*/ { "File", 3, { U32("Flags"), STR("Name"), BLOB("HashValue") } },
    /*27*/ { "ExportedType", 5, { U32("Flags"), U32("TypeDefId"), STR("TypeName"), STR("TypeNamespace"),
                                 COD("Implementation", CLC_IMPLEMENTATION) } },
    /*28*/ { "ManifestResource", 4, { U32("Offset"), U32("Flags"), STR("Name"), COD("Implementation", CLC_IMPLEMENTATION) } },
    /*29*/ { "NestedClass", 2, { TAB("NestedClass", CLT_TYPEDEF), TAB("EnclosingClass", CLT_TYPEDEF) } },
    /*2A*/ { "GenericParam", 4, { U16("Number"), U16("Flags"), COD("Owner", CLC_TYPEORMETHODDEF), STR("Name") } },
    /*2B*/ { "MethodSpec", 2, { COD("Method", CLC_METHODDEFORREF), BLOB("Instantiation") } },
    /*2C*/ { "GenericParamConstraint", 2, { TAB("Owner", CLT_GENERICPARAM), COD("Constraint", CLC_TYPEDEFORREF) } },
    /*2D*/ {}, /*2E*/ {}, /*2F*/ {},
    /*30*/ { "Document", 4, { BLOB("Name"), GUID("HashAlgorithm"), BLOB("Hash"), GUID("Language") } },
    /*31*/ { "MethodDebugInformation", 2, { TAB("Document", CLT_DOCUMENT), BLOB("SequencePoints") } },
    /*32*/ { "LocalScope", 6, { TAB("Method", CLT_METHODDEF), TAB("ImportScope", CLT_IMPORTSCOPE),
                               TAB("VariableList", CLT_LOCALVARIABLE), TAB("ConstantList", CLT_LOCALCONSTANT),
                               U32("StartOffset"), U32("Length") } },
    /*33*/ { "LocalVariable", 3, { U16("Attributes"), U16("Index"), STR("Name") } },
    /*34*/ { "LocalConstant", 2, { STR("Name"), BLOB("Signature") } },
    /*35*/ { "ImportScope", 2, { TAB("Parent", CLT_IMPORTSCOPE), BLOB("Imports") } },
    /*36*/ { "StateMachineMethod", 2, { TAB("MoveNextMethod", CLT_METHODDEF), TAB("KickoffMethod", CLT_METHODDEF) } },
    /*37*/ { "CustomDebugInformation", 3, { COD("Parent", CLC_HASCUSTOMDEBUGINFO), GUID("Kind"), BLOB("Value") } },
};

// Rows that count for index widths: own rows, else (portable PDB) the type-system rows from #Pdb.
u32 width_rows(const CliMeta* m, u8 t) { return m->t[t].rows ? m->t[t].rows : m->ext_rows[t]; }

u8 ptr_table_for_list(u8 owner_table, u8 col_idx) {
    if (owner_table == CLT_TYPEDEF && col_idx == 4) return CLT_FIELDPTR;
    if (owner_table == CLT_TYPEDEF && col_idx == 5) return CLT_METHODPTR;
    if (owner_table == CLT_METHODDEF && col_idx == 5) return CLT_PARAMPTR;
    if (owner_table == CLT_EVENTMAP && col_idx == 1) return CLT_EVENTPTR;
    if (owner_table == CLT_PROPERTYMAP && col_idx == 1) return CLT_PROPERTYPTR;
    return NO_TABLE;
}

u8 col_size(const CliMeta* m, u8 table, u8 col_idx, const CliColDesc& c) {
    if (m->jtd && c.kind >= CK_STR) return 4;
    switch (c.kind) {
        case CK_U8: return 2;                           // Constant.Type: 1 byte + 1 padding byte
        case CK_U16: return 2;
        case CK_U32: return 4;
        case CK_STR: return m->heap_sizes & 1 ? 4 : 2;
        case CK_GUID: return m->heap_sizes & 2 ? 4 : 2;
        case CK_BLOB: return m->heap_sizes & 4 ? 4 : 2;
        case CK_TAB: {
            const u8 pt = ptr_table_for_list(table, col_idx);
            const u32 rows = pt != NO_TABLE && m->t[pt].rows ? m->t[pt].rows : width_rows(m, c.arg);
            return rows >= 0x10000 ? 4 : 2;
        }
        case CK_CODED: {
            const CodedDesc& d = CODED[c.arg];
            u32 mx = 0;
            for (u32 i = 0; i < d.count; ++i)
                if (d.tables[i] != NO_TABLE && width_rows(m, d.tables[i]) > mx) mx = width_rows(m, d.tables[i]);
            return mx >= (1u << (16 - d.bits)) ? 4 : 2;
        }
    }
    return 2;
}

}  // namespace

const CliTableDesc* cli_table_desc(u8 table) { return table < CLT_COUNT && TABLES[table].name ? &TABLES[table] : nullptr; }

const char* cli_table_name(u8 table) {
    static char names[CLT_COUNT][12];
    if (const CliTableDesc* d = cli_table_desc(table)) return d->name;
    if (table >= CLT_COUNT) return "?";
    if (!names[table][0]) snprintf(names[table], sizeof(names[table]), "Table0x%02X", table);
    return names[table];
}

bool cli_meta_parse(const u8* p, u32 n, CliMeta* m, char* err, u32 err_cap) {
    *m = {};
    if (n < 20 || rd32(p) != 0x424A5342) { snprintf(err, err_cap, "no metadata root (BSJB)"); return false; }
    m->root = p;
    m->root_size = n;
    m->major = rd16(p + 4);
    m->minor = rd16(p + 6);
    const u32 vlen = rd32(p + 12);
    if (vlen > 255 || 16ull + vlen + 4 > n) { snprintf(err, err_cap, "bad metadata version length %u", vlen); return false; }
    u32 k = 0;
    while (k < vlen && k + 1 < sizeof(m->version) && p[16 + k]) { m->version[k] = (char)p[16 + k]; ++k; }
    m->version[k] = 0;
    u32 at = 16 + ((vlen + 3) & ~3u);
    if (at + 4 > n) { snprintf(err, err_cap, "truncated metadata header"); return false; }
    const u32 nstreams = rd16(p + at + 2);
    at += 4;
    bool have_tables = false;
    for (u32 s = 0; s < nstreams && s < 256; ++s) {
        if (at + 8 > n) { warn(m, "truncated stream headers"); break; }
        const u32 off = rd32(p + at), size = rd32(p + at + 4);
        at += 8;
        char name[33];
        u32 j = 0;
        while (at + j < n && j < 32 && p[at + j]) { name[j] = (char)p[at + j]; ++j; }
        name[j] = 0;
        if (at + j >= n || j >= 32) { warn(m, "unterminated stream name"); break; }
        at += (j + 1 + 3) & ~3u;
        if (off > n || size > n - off) {
            char w[96];
            snprintf(w, sizeof(w), "stream %s outside the metadata", name);
            warn(m, w);
            continue;
        }
        const CliHeap h = { p + off, size };
        if (!strcmp(name, "#Strings")) {
            m->strings = h;
            while (m->strings.size >= 2 && !h.p[m->strings.size - 1] && !h.p[m->strings.size - 2]) --m->strings.size;   // padding
        }
        else if (!strcmp(name, "#US")) m->us = h;
        else if (!strcmp(name, "#Blob")) m->blob = h;
        else if (!strcmp(name, "#GUID")) m->guid = h;
        else if (!strcmp(name, "#Pdb")) { m->pdb = h; m->has_pdb_stream = true; }
        else if (!strcmp(name, "#JTD")) m->jtd = true;
        else if (!strcmp(name, "#~") || !strcmp(name, "#-")) {
            if (have_tables) { warn(m, "second table stream ignored"); continue; }
            m->tables = h;
            m->uncompressed = name[1] == '-';
            have_tables = true;
        }
    }
    // #Pdb: id (20), entry point (4), referenced type-system tables (8), their row counts.
    if (m->has_pdb_stream && m->pdb.size >= 32) {
        memcpy(m->pdb_id, m->pdb.p, 20);
        m->pdb_entry = rd32(m->pdb.p + 20);
        u64 refd = 0;
        memcpy(&refd, m->pdb.p + 24, 8);
        u32 q = 32;
        for (u32 t = 0; t < 64; ++t) {
            if (!(refd >> t & 1)) continue;
            if (q + 4 > m->pdb.size) { warn(m, "truncated #Pdb row counts"); break; }
            m->ext_rows[t] = rd32(m->pdb.p + q);
            q += 4;
        }
    }
    if (!have_tables) {
        if (m->has_pdb_stream) return true;
        snprintf(err, err_cap, "no #~ / #- table stream");
        return false;
    }
    const u8* t = m->tables.p;
    const u32 tn = m->tables.size;
    if (tn < 24) { snprintf(err, err_cap, "truncated table stream header"); return false; }
    m->tables_major = t[4];
    m->tables_minor = t[5];
    m->heap_sizes = t[6];
    memcpy(&m->valid, t + 8, 8);
    memcpy(&m->sorted, t + 16, 8);
    u32 q = 24;
    for (u32 i = 0; i < 64; ++i) {
        if (!(m->valid >> i & 1)) continue;
        if (q + 4 > tn) { snprintf(err, err_cap, "truncated table row counts"); return false; }
        m->t[i].rows = rd32(t + q);
        q += 4;
    }
    if (m->heap_sizes & 0x40) q += 4;               // extra data (EnC)
    for (u32 i = 0; i < CLT_COUNT; ++i) {
        CliTableInfo& ti = m->t[i];
        if (!ti.rows) continue;
        const CliTableDesc* d = cli_table_desc((u8)i);
        if (!d) {                                   // unknown table: row size unknown, nothing after it can be placed
            char w[96];
            snprintf(w, sizeof(w), "unknown metadata table 0x%02X: later tables dropped", i);
            warn(m, w);
            for (u32 j = i; j < CLT_COUNT; ++j) m->t[j].rows = 0;
            break;
        }
        u32 off = 0;
        for (u32 c = 0; c < d->col_count; ++c) {
            ti.col_off[c] = (u8)off;
            ti.col_size[c] = col_size(m, (u8)i, (u8)c, d->cols[c]);
            off += ti.col_size[c];
        }
        ti.row_size = off;
    }
    for (u32 i = 0; i < CLT_COUNT; ++i) {
        CliTableInfo& ti = m->t[i];
        if (!ti.rows) continue;
        const u64 bytes = (u64)ti.rows * ti.row_size;
        if (q > tn || bytes > tn - q) {
            char w[96];
            snprintf(w, sizeof(w), "table %s truncated (%u rows)", cli_table_name((u8)i), ti.rows);
            warn(m, w);
            for (u32 j = i; j < CLT_COUNT; ++j) { m->t[j].rows = 0; m->t[j].data = nullptr; }
            break;
        }
        ti.data = t + q;
        ti.offset = (u32)(t + q - p);
        q += (u32)bytes;
    }
    return true;
}

u32 cli_cell(const CliMeta* m, u8 table, u32 row, u8 col) {
    if (table >= CLT_COUNT) return 0;
    const CliTableInfo& t = m->t[table];
    if (!row || row > t.rows || !t.data) return 0;
    const CliTableDesc* d = cli_table_desc(table);
    if (!d || col >= d->col_count) return 0;
    const u8* c = t.data + (u64)(row - 1) * t.row_size + t.col_off[col];
    switch (t.col_size[col]) {
        case 1: return c[0];
        case 2: return d->cols[col].kind == CK_U8 ? c[0] : rd16(c);
        default: return rd32(c);
    }
}

u32 cli_coded_token(u8 coded, u32 value) {
    if (coded >= CLC_COUNT) return 0;
    const CodedDesc& d = CODED[coded];
    const u32 tag = value & ((1u << d.bits) - 1), rid = value >> d.bits;
    if (tag >= d.count || d.tables[tag] == NO_TABLE || !rid || rid > 0xFFFFFF) return 0;   // null references: 0
    return cli_tok(d.tables[tag], rid);
}

u32 cli_coded_value(u8 coded, u32 token) {
    if (coded >= CLC_COUNT) return 0xFFFFFFFFu;
    const CodedDesc& d = CODED[coded];
    for (u32 i = 0; i < d.count; ++i)
        if (d.tables[i] == cli_tok_table(token)) return cli_tok_rid(token) << d.bits | i;
    return 0xFFFFFFFFu;
}

bool cli_tok_valid(const CliMeta* m, u32 tok) {
    const u8 t = cli_tok_table(tok);
    const u32 rid = cli_tok_rid(tok);
    return t < CLT_COUNT && rid && rid <= m->t[t].rows;
}

const char* cli_string(const CliMeta* m, u32 idx) {
    if (idx >= m->strings.size) return "";
    const u8* s = m->strings.p + idx;
    return memchr(s, 0, m->strings.size - idx) ? (const char*)s : "";
}

bool cli_uncompress(const u8** pp, const u8* end, u32* out) {
    const u8* p = *pp;
    if (p >= end) return false;
    if (!(p[0] & 0x80)) { *out = p[0]; *pp = p + 1; return true; }
    if ((p[0] & 0xC0) == 0x80) {
        if (end - p < 2) return false;
        *out = (u32)(p[0] & 0x3F) << 8 | p[1];
        *pp = p + 2;
        return true;
    }
    if ((p[0] & 0xE0) == 0xC0) {
        if (end - p < 4) return false;
        *out = (u32)(p[0] & 0x1F) << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3];
        *pp = p + 4;
        return true;
    }
    return false;
}

bool cli_uncompress_signed(const u8** pp, const u8* end, i32* out) {
    const u8* p = *pp;
    u32 v;
    if (!cli_uncompress(&p, end, &v)) return false;
    const u32 len = (u32)(p - *pp);
    const u32 bits = len == 1 ? 7 : len == 2 ? 14 : 29;     // rotated: sign in bit 0
    const bool neg = v & 1;
    v >>= 1;
    *out = neg ? (i32)(v | ~0u << (bits - 1)) : (i32)v;
    *pp = p;
    return true;
}

bool cli_blob(const CliMeta* m, u32 idx, const u8** p, u32* n) {
    *p = nullptr;
    *n = 0;
    if (idx >= m->blob.size) return false;
    const u8* q = m->blob.p + idx;
    const u8* end = m->blob.p + m->blob.size;
    u32 len;
    if (!cli_uncompress(&q, end, &len) || len > (u64)(end - q)) return false;
    *p = q;
    *n = len;
    return true;
}

bool cli_us(const CliMeta* m, u32 idx, const u8** p, u32* units) {
    *p = nullptr;
    *units = 0;
    if (!idx || idx >= m->us.size) return false;
    const u8* q = m->us.p + idx;
    const u8* end = m->us.p + m->us.size;
    u32 len;
    if (!cli_uncompress(&q, end, &len) || len > (u64)(end - q)) return false;
    *p = q;
    *units = len / 2;                               // odd length: the trailing flag byte
    return true;
}

const u8* cli_guid(const CliMeta* m, u32 idx) {
    if (!idx || (u64)idx * 16 > m->guid.size) return nullptr;
    return m->guid.p + (idx - 1) * 16;
}

static u8 ptr_table(u8 target) {
    switch (target) {
        case CLT_FIELD: return CLT_FIELDPTR;
        case CLT_METHODDEF: return CLT_METHODPTR;
        case CLT_PARAM: return CLT_PARAMPTR;
        case CLT_EVENT: return CLT_EVENTPTR;
        case CLT_PROPERTY: return CLT_PROPERTYPTR;
        default: return NO_TABLE;
    }
}

void cli_list(const CliMeta* m, u8 parent, u32 row, u8 col, u8 target, u32* first, u32* end) {
    const u8 pt = ptr_table(target);
    const u32 space = pt != NO_TABLE && cli_rows(m, pt) ? cli_rows(m, pt) : cli_rows(m, target);
    u32 a = cli_cell(m, parent, row, col);
    u32 b = row < cli_rows(m, parent) ? cli_cell(m, parent, row + 1, col) : space + 1;
    if (!a) a = 1;
    if (a > space + 1) a = space + 1;
    if (b > space + 1) b = space + 1;
    if (b < a) b = a;
    *first = a;
    *end = b;
}

u32 cli_list_row(const CliMeta* m, u8 target, u32 idx) {
    const u8 pt = ptr_table(target);
    if (pt != NO_TABLE && cli_rows(m, pt)) return cli_cell(m, pt, idx, 0);
    return idx <= cli_rows(m, target) ? idx : 0;
}

u32 cli_owner_type(const CliMeta* m, u32 tok) {
    const u8 table = cli_tok_table(tok);
    if (table != CLT_METHODDEF && table != CLT_FIELD) return 0;
    const u8 col = table == CLT_METHODDEF ? 5 : 4;
    u32 idx = cli_tok_rid(tok);
    const u8 pt = ptr_table(table);
    if (pt != NO_TABLE && cli_rows(m, pt)) {        // list index of the row through the Ptr table
        idx = 0;
        for (u32 i = 1; i <= cli_rows(m, pt) && !idx; ++i)
            if (cli_cell(m, pt, i, 0) == cli_tok_rid(tok)) idx = i;
    }
    if (!idx) return 0;
    // Last TypeDef whose list starts at or before idx (lists are non-decreasing), with a non-empty list holding it.
    u32 lo = 1, hi = cli_rows(m, CLT_TYPEDEF) + 1;
    while (lo < hi) {
        const u32 mid = lo + (hi - lo) / 2;
        if (cli_cell(m, CLT_TYPEDEF, mid, col) <= idx) lo = mid + 1;
        else hi = mid;
    }
    for (u32 t = lo - 1; t >= 1; --t) {             // skip types with empty lists starting at the same index
        u32 a, b;
        cli_list(m, CLT_TYPEDEF, t, col, table, &a, &b);
        if (idx >= a && idx < b) return t;
        if (b <= idx) return 0;
    }
    return 0;
}

u32 cli_find_first(const CliMeta* m, u8 table, u8 col, u32 key) {
    const u32 rows = cli_rows(m, table);
    if (!rows) return 0;
    if (m->sorted >> table & 1) {
        u32 lo = 1, hi = rows + 1;
        while (lo < hi) {
            const u32 mid = lo + (hi - lo) / 2;
            if (cli_cell(m, table, mid, col) < key) lo = mid + 1;
            else hi = mid;
        }
        return lo <= rows && cli_cell(m, table, lo, col) == key ? lo : 0;
    }
    for (u32 r = 1; r <= rows; ++r)
        if (cli_cell(m, table, r, col) == key) return r;
    return 0;
}

// ---- PE headers ----

bool cli_pe_dir(const Image* img, u32 index, Rva* rva, u32* size) {
    *rva = 0;
    *size = 0;
    if (img->format != FMT_PE || index >= 16 || img->mem_size < 0x40) return false;
    const u8* d = img->mem;
    const u32 n = img->mem_size;
    if (d[0] != 'M' || d[1] != 'Z') return false;
    const u32 nt = rd32(d + 0x3C);
    if (nt > n || n - nt < 24 + 2 || memcmp(d + nt, "PE\0\0", 4)) return false;
    const u32 opt = nt + 24, opt_size = rd16(d + nt + 20);
    const u16 magic = rd16(d + opt);
    const u32 nd_off = opt + (magic == 0x20B ? 108 : 92);
    if ((u64)nd_off + 4 > n || nd_off + 4 > (u64)opt + opt_size) return false;
    const u32 ndirs = rd32(d + nd_off);
    const u64 e = nd_off + 4 + (u64)index * 8;
    if (index >= ndirs || e + 8 > n || e + 8 > (u64)opt + opt_size) return false;
    *rva = rd32(d + e);
    *size = rd32(d + e + 4);
    return *rva && *size;
}

bool cli_header(const Image* img, CliHeader* h) {
    *h = {};
    Rva rva;
    u32 size;
    if (!cli_pe_dir(img, 14, &rva, &size) || rva >= img->mem_size || img->mem_size - rva < 72) return false;
    const u8* c = img->mem + rva;
    h->clr_rva = rva;
    h->cb = rd32(c);
    h->major = rd16(c + 4);
    h->minor = rd16(c + 6);
    h->md_rva = rd32(c + 8);
    h->md_size = rd32(c + 12);
    h->flags = rd32(c + 16);
    h->entry_token = rd32(c + 20);
    h->res_rva = rd32(c + 24);
    h->res_size = rd32(c + 28);
    h->sn_rva = rd32(c + 32);
    h->sn_size = rd32(c + 36);
    h->vtfix_rva = rd32(c + 48);
    h->vtfix_size = rd32(c + 52);
    h->native_rva = rd32(c + 64);
    h->native_size = rd32(c + 68);
    return h->md_rva && h->md_size;
}
