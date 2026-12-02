// Cabinet manifest and metadata tables (docs/MANAGED.md §3.11): header (set, chaining), folders (method, blocks,
// sizes) and files (folder, offset, attributes, DOS time) of a standalone .cab or a cabinet payload (IExpress / SFX).
#include "fmt/installer/cab.h"
#include "fmt/mf.h"
#include "core/lzx.h"
#include <stdio.h>
#include <string.h>

namespace {

const CabInfo* cab_of(const MfSource* src) {
    for (u32 i = 0; i < src->payload_count; ++i)
        if (src->payloads[i].kind == CT_CAB)
            if (const CabInfo* c = cab_info_of(&src->payloads[i])) return c;
    return nullptr;
}

const char* attr_text(u16 a, char* buf, u32 cap) {
    snprintf(buf, cap, "%s%s%s%s%s%s", (a & 1) ? "r" : "-", (a & 2) ? "h" : "-", (a & 4) ? "s" : "-", (a & 0x20) ? "a" : "-",
             (a & 0x40) ? "x" : "-", (a & 0x80) ? "u" : "-");
    return buf;
}

const char* dos_time(u16 date, u16 time, char* buf, u32 cap) {
    snprintf(buf, cap, "%04u-%02u-%02u %02u:%02u:%02u", 1980 + (date >> 9), (date >> 5) & 15, date & 31, time >> 11,
             (time >> 5) & 63, (time & 31) * 2);
    return buf;
}

bool man_cab(const MfSource* src, MfDoc* doc) {
    const CabInfo* c = cab_of(src);
    if (!c) return false;
    const u32 s = mf_section_get(doc, MF_ROOT, "Cabinet");
    mf_kvf(doc, s, "version", "%u.%u", c->version >> 8, c->version & 0xFF);
    mf_kvf(doc, s, "size", "%u", c->size);
    if (c->prev_cab || c->next_cab || c->set_id) mf_kvf(doc, s, "set", "id %u, cabinet #%u", c->set_id, c->index);
    if (c->prev_cab) mf_kv(doc, s, "previous", c->prev_cab);
    if (c->next_cab) mf_kv(doc, s, "next", c->next_cab);
    const u32 l = mf_list(doc, s, "folders");
    for (u32 i = 0; i < c->folder_count; ++i) {
        char m[24];
        u32 files = 0;
        for (u32 k = 0; k < c->file_count; ++k) files += c->files[k].folder == i;
        mf_itemf(doc, l, "%u: %s, %u blocks, %llu -> %llu bytes, %u files%s", i, cab_method_text(c->folders[i].type, m, sizeof(m)),
                 c->folders[i].blocks, (unsigned long long)c->folders[i].packed, (unsigned long long)c->folders[i].unpacked, files,
                 c->folders[i].continued ? ", continues in the next cabinet" : "");
    }
    mf_kvf(doc, s, "files", "%u", c->file_count);
    if (c->warnings[0]) mf_kv(doc, s, "warning", c->warnings);
    return true;
}

bool applies(const MfSource* src) { return cab_of(src) != nullptr; }
void* open_state(const MfSource* src) { return (void*)cab_of(src); }

const MfColumn s_folder_cols[] = { { "folder", MFC_U64, 6 }, { "method", MFC_STR, -10 }, { "blocks", MFC_U64, 6 },
                                   { "packed", MFC_U64, 10 }, { "unpacked", MFC_U64, 10 }, { "data", MFC_HEX, 10 } };
u32 folder_rows(const MfSource*, void* st) { return st ? ((const CabInfo*)st)->folder_count : 0; }
bool folder_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const CabInfo* c = (const CabInfo*)st;
    if (!c || row >= c->folder_count) return false;
    const CabFolder& f = c->folders[row];
    switch (col) {
        case 0: out->num = row; break;
        case 1: out->str = cab_method_text(f.type, buf, cap); break;
        case 2: out->num = f.blocks; break;
        case 3: out->num = f.packed; break;
        case 4: out->num = f.unpacked; break;
        default: out->num = f.data_off; break;
    }
    return true;
}

const MfColumn s_file_cols[] = { { "index", MFC_U64, 5 }, { "folder", MFC_U64, 6 }, { "offset", MFC_U64, 10 },
                                 { "size", MFC_U64, 10 }, { "attr", MFC_STR, -6 }, { "time", MFC_STR, -19 }, { "name", MFC_STR, 0 } };
u32 file_rows(const MfSource*, void* st) { return st ? ((const CabInfo*)st)->file_count : 0; }
bool file_cell(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const CabInfo* c = (const CabInfo*)st;
    if (!c || row >= c->file_count) return false;
    const CabFile& f = c->files[row];
    switch (col) {
        case 0: out->num = row; break;
        case 1: out->num = f.folder; break;
        case 2: out->num = f.offset; break;
        case 3: out->num = f.size; break;
        case 4: out->str = attr_text(f.attribs, buf, cap); break;
        case 5: out->str = dos_time(f.date, f.time, buf, cap); break;
        default: out->str = f.name; break;
    }
    return true;
}

const MfTableDesc s_tables[] = {
    { "cab_folders", "Cabinet folders (compression, CFDATA blocks)", MF_COLS(s_folder_cols), folder_rows, folder_cell },
    { "cab_files", "Cabinet files (folder, offset in the folder, attributes, DOS time)", MF_COLS(s_file_cols), file_rows, file_cell },
};

}  // namespace

static const MfManifestProvider s_cab_man = { "cabinet", 100, man_cab };
MF_MANIFEST_REGISTER(s_cab_man);
static const MfTableProvider s_cab_tab = { "cabinet", applies, open_state, MF_COLS(s_tables) };
MF_TABLES_REGISTER(s_cab_tab);
