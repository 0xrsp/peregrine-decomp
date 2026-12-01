// Types panel (M6): the program's type table (debug info, the user's definitions, library types in use) and the
// bundled libraries, shown with the types agent's types_view_draw, plus a struct editor that regenerates the C
// declaration and applies it with `define_type`. Keys from the listing: `Y` sets a function prototype (on an
// instruction, `set_proto`) or a data type (`apply_type`), `*` makes an array of the item's type, `M` picks an
// enum / constant for an instruction operand (`set_equate`).
#include "app/theme.h"
#include "app/types_view.h"
#include "app/ui.h"
#include "db/db_types.h"
#include "imgui.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
constexpr u32 FIELDS_MAX = 256;
constexpr u32 EQUATES_MAX = 512;
constexpr u32 DECL_MAX = 16384;

struct FieldRow {
    char name[64];
    char type[128];         // C type text without the member name ("char[16]", "int (*)(int)")
    u32 bits;               // bitfield width, 0 = none
    u32 offset, size;       // live layout (se_layout)
};

struct StructEdit {
    bool open;
    bool is_union;
    bool as_text;           // editing the declaration as C text (enums, typedefs, unusual structs)
    bool dirty;             // rows changed: layout and declaration are out of date
    char tag[96];
    FieldRow rows[FIELDS_MAX];
    u32 count;
    i32 sel;
    u32 total;              // struct size from the live layout
    char err[256];
    char decl[DECL_MAX];    // regenerated declaration (or the text being edited)
};

struct EquatePick {
    bool request;
    Rva insn;
    u8 operand, width;
    u64 value;
    DbEquate eq[EQUATES_MAX];
    u32 count;
    char filter[64];
    i32 sel;
    char current[128];      // the operand's equate now ("" = none)
};

struct TypesUi {
    int table;              // 0 = the program's, 1 + i = bundled library i
    TypesViewState view;
    const Session* seen_session;
    u32 seen_types_version;
    StructEdit se;
    EquatePick eq;
};
}  // namespace

static TypesUi s_ty;

void types_ui_shutdown() {
    types_view_free(&s_ty.view);
    s_ty.view = {};
}

static const TypeTable* shown_table(Database* db) {
    TypeLibSet* libs = db_typelibs(db);
    if (s_ty.table > 0 && libs && (u32)s_ty.table <= libs->count) return &libs->libs[s_ty.table - 1];
    s_ty.table = 0;
    return db_types(db);
}

// ---- struct editor ---------------------------------------------------------------------------------------

// A named struct / union / enum somewhere inside (through pointers, arrays, qualifiers) without a name of its own:
// its member text can't be written back as a type name.
static bool has_anon_record(const TypeTable* t, u32 id) {
    for (u32 depth = 0; id && depth < 16; ++depth) {
        const Type* x = type_get(t, id);
        if (x->kind == TK_POINTER || x->kind == TK_ARRAY || x->kind == TK_QUAL) { id = x->base; continue; }
        return (x->kind == TK_STRUCT || x->kind == TK_UNION || x->kind == TK_ENUM) && !x->name;
    }
    return false;
}

static void se_text_mode(const TypeTable* t, u32 id) {
    StructEdit& e = s_ty.se;
    e.as_text = true;
    Vec<char> def = {};
    types_print_def(t, id, &def);
    const u32 n = def.count < DECL_MAX - 1 ? def.count : DECL_MAX - 1;
    if (n) memcpy(e.decl, def.data, n);
    e.decl[n] = 0;
    vec_free(&def);
}

static void se_open(const TypeTable* t, u32 id) {
    StructEdit& e = s_ty.se;
    memset(&e, 0, sizeof(e));
    e.open = true;
    e.dirty = true;
    e.sel = -1;
    const u32 r = types_resolve(t, id);
    const Type* x = type_get(t, r);
    bool rows_ok = (x->kind == TK_STRUCT || x->kind == TK_UNION) && x->name && x->count <= FIELDS_MAX;
    for (u32 i = 0; rows_ok && i < x->count; ++i) {
        const Member& m = type_members(t, x)[i];
        if ((m.flags & MF_ANON) || has_anon_record(t, m.type)) rows_ok = false;
    }
    if (!rows_ok) { se_text_mode(t, id); return; }
    e.is_union = x->kind == TK_UNION;
    snprintf(e.tag, sizeof(e.tag), "%s", type_name(t, r));
    for (u32 i = 0; i < x->count; ++i) {
        const Member& m = type_members(t, x)[i];
        FieldRow& row = e.rows[e.count++];
        snprintf(row.name, sizeof(row.name), "%s", types_str(t, m.name));
        types_print(t, m.type, nullptr, row.type, sizeof(row.type));
        row.bits = (m.flags & MF_BITFIELD) ? m.bit_width : 0;
    }
}

static void se_new() {
    StructEdit& e = s_ty.se;
    memset(&e, 0, sizeof(e));
    e.open = true;
    e.dirty = true;
    e.sel = 0;
    snprintf(e.tag, sizeof(e.tag), "new_struct");
    snprintf(e.rows[0].name, sizeof(e.rows[0].name), "field_0");
    snprintf(e.rows[0].type, sizeof(e.rows[0].type), "int");
    e.count = 1;
}

static const char* trim(char* s) {
    while (*s == ' ' || *s == '\t') ++s;
    u32 n = (u32)strlen(s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t')) s[--n] = 0;
    return s;
}

// "char name[16]", "int (*name)(int)", "unsigned int name : 3" from a row.
static int member_decl(const FieldRow& r, char* out, u32 cap) {
    char ty[128];
    snprintf(ty, sizeof(ty), "%s", r.type);
    const char* t = trim(ty);
    const char* name = r.name;
    int n;
    if (const char* fp = strstr(t, "(*)")) {
        n = snprintf(out, cap, "%.*s(*%s)%s", (int)(fp - t), t, name, fp + 3);
    } else {
        // Trailing array suffixes go after the name.
        u32 cut = (u32)strlen(t);
        while (cut && t[cut - 1] == ']') {
            u32 k = cut - 1;
            while (k && t[k] != '[') --k;
            if (t[k] != '[') break;
            cut = k;
            while (cut && t[cut - 1] == ' ') --cut;
        }
        u32 suffix = cut;
        while (t[suffix] == ' ') ++suffix;
        n = snprintf(out, cap, "%.*s %s%s", (int)cut, t, name, t + suffix);
    }
    if (r.bits && n > 0 && (u32)n < cap) n += snprintf(out + n, cap - (u32)n, " : %u", r.bits);
    return n;
}

static void se_generate() {
    StructEdit& e = s_ty.se;
    u32 n = (u32)snprintf(e.decl, DECL_MAX, "%s %s {\n", e.is_union ? "union" : "struct", e.tag);
    for (u32 i = 0; i < e.count && n < DECL_MAX - 8; ++i) {
        char m[300];
        member_decl(e.rows[i], m, sizeof(m));
        n += (u32)snprintf(e.decl + n, DECL_MAX - n, "    %s;\n", m);
    }
    if (n < DECL_MAX - 4) snprintf(e.decl + n, DECL_MAX - n, "};\n");
}

// Parses the declaration into a scratch table (program types and libraries resolve the field types) for the
// offsets, sizes and the total size; parse errors go to e.err.
static void se_layout(Database* db) {
    StructEdit& e = s_ty.se;
    se_generate();
    e.err[0] = 0;
    e.total = 0;
    for (u32 i = 0; i < e.count; ++i) e.rows[i].offset = e.rows[i].size = 0;
    const TypeTable* prog = db_types(db);
    TypeLibSet* libs = db_typelibs(db);
    const TypeTable* srcs[9];
    u32 ns = 0;
    srcs[ns++] = prog;
    for (u32 i = 0; libs && i < libs->count && ns < 9; ++i) srcs[ns++] = &libs->libs[i];
    TypeTable scratch;
    types_init(&scratch, prog->abi);
    ParseOptions po = {};
    po.libs = srcs;
    po.lib_count = ns;
    po.flags = PARSE_REPLACE | PARSE_NO_EQUATES;
    ParseResult res = {};
    types_parse(&scratch, e.decl, (u32)strlen(e.decl), &po, &res);
    if (res.errors) {
        const char* m = res.messages;
        const char* nl = strchr(m, '\n');
        snprintf(e.err, sizeof(e.err), "%.*s", nl ? (int)(nl - m) : (int)strlen(m), m);
    }
    const u32 id = types_find_tag(&scratch, e.tag);
    const Type* x = type_get(&scratch, id);
    if (id && (x->kind == TK_STRUCT || x->kind == TK_UNION)) {
        e.total = x->size;
        for (u32 i = 0; i < e.count && i < x->count; ++i) {
            const Member& m = type_members(&scratch, x)[i];
            e.rows[i].offset = m.offset;
            e.rows[i].size = type_size(&scratch, m.type);
        }
    }
    types_free(&scratch);
    e.dirty = false;
}

static void se_apply() {
    StructEdit& e = s_ty.se;
    if (!e.as_text) se_generate();
    const char* text = e.decl;
    if (ui_run_args("define_type", 1, &text)) {
        e.dirty = true;
        if (!e.as_text) s_ty.view.selected = 0;     // ids change with the rebuilt table
    }
}

static void row_swap(u32 a, u32 b) {
    FieldRow t = s_ty.se.rows[a];
    s_ty.se.rows[a] = s_ty.se.rows[b];
    s_ty.se.rows[b] = t;
}

static void struct_editor_draw(Database* db) {
    StructEdit& e = s_ty.se;
    if (!e.open) return;
    ImGui::SetNextWindowSize(ImVec2(ImGui::GetFontSize() * 44.0f, ImGui::GetFontSize() * 30.0f), ImGuiCond_FirstUseEver);
    if (!ImGui::Begin("Struct editor", &e.open, ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoDocking)) { ImGui::End(); return; }
    ImFont* mono = ui_mono();
    if (e.as_text) {
        ImGui::TextDisabled("C declaration (struct, union, enum, typedef); Apply adds it to the program's types.");
        ImGui::PushFont(mono, 0.0f);
        ImGui::InputTextMultiline("##decl", e.decl, DECL_MAX, ImVec2(-FLT_MIN, -ImGui::GetFrameHeightWithSpacing() * 1.4f),
                                  ImGuiInputTextFlags_AllowTabInput);
        ImGui::PopFont();
        if (theme_button_primary("Apply")) se_apply();
        ImGui::SameLine();
        if (theme_button("Close")) e.open = false;
        ImGui::End();
        return;
    }
    if (e.dirty) se_layout(db);
    int kind = e.is_union ? 1 : 0;
    ImGui::SetNextItemWidth(ImGui::GetFontSize() * 6.0f);
    if (ImGui::Combo("##kind", &kind, "struct\0union\0")) { e.is_union = kind == 1; e.dirty = true; }
    ImGui::SameLine();
    ImGui::SetNextItemWidth(ImGui::GetFontSize() * 16.0f);
    if (ImGui::InputText("##tag", e.tag, sizeof(e.tag))) e.dirty = true;
    ImGui::SameLine();
    ImGui::TextDisabled("size 0x%X (%u) bytes, %u field%s", e.total, e.total, e.count, e.count == 1 ? "" : "s");

    // Field operations on the selected row.
    const bool has_sel = e.sel >= 0 && (u32)e.sel < e.count;
    if (theme_button("Add") && e.count < FIELDS_MAX) {
        const u32 at = has_sel ? (u32)e.sel + 1 : e.count;
        memmove(&e.rows[at + 1], &e.rows[at], (e.count - at) * sizeof(FieldRow));
        FieldRow& r = e.rows[at];
        r = {};
        const u32 off = at ? e.rows[at - 1].offset + e.rows[at - 1].size : 0;
        snprintf(r.name, sizeof(r.name), "field_%X", off);
        snprintf(r.type, sizeof(r.type), "int");
        ++e.count;
        e.sel = (i32)at;
        e.dirty = true;
    }
    ImGui::SameLine();
    ImGui::BeginDisabled(!has_sel);
    if (theme_button("Remove") && has_sel) {
        memmove(&e.rows[e.sel], &e.rows[e.sel + 1], (e.count - (u32)e.sel - 1) * sizeof(FieldRow));
        --e.count;
        if ((u32)e.sel >= e.count) e.sel = (i32)e.count - 1;
        e.dirty = true;
    }
    ImGui::SameLine();
    if (theme_button("Up") && has_sel && e.sel > 0) { row_swap((u32)e.sel, (u32)e.sel - 1); --e.sel; e.dirty = true; }
    ImGui::SameLine();
    if (theme_button("Down") && has_sel && (u32)e.sel + 1 < e.count) { row_swap((u32)e.sel, (u32)e.sel + 1); ++e.sel; e.dirty = true; }
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::TextDisabled("field size: its type (char[32], WORD, struct X *); bits: bitfield width");

    const f32 list_h = ImGui::GetContentRegionAvail().y * 0.6f;
    if (ImGui::BeginTable("##fields", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV,
                          ImVec2(0.0f, list_h))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Offset", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 5.0f);
        ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 4.0f);
        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthStretch, 1.4f);
        ImGui::TableSetupColumn("Bits", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 4.0f);
        ImGui::TableHeadersRow();
        ImGui::PushFont(mono, 0.0f);
        for (u32 i = 0; i < e.count; ++i) {
            FieldRow& r = e.rows[i];
            ImGui::PushID((int)i);
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            char off[16];
            snprintf(off, sizeof(off), "%04X", r.offset);
            if (ImGui::Selectable(off, e.sel == (i32)i, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap)) e.sel = (i32)i;
            ImGui::TableNextColumn();
            ImGui::Text("%X", r.size);
            ImGui::TableNextColumn();
            ImGui::SetNextItemWidth(-FLT_MIN);
            if (ImGui::InputText("##n", r.name, sizeof(r.name))) e.dirty = true;
            if (ImGui::IsItemActivated()) e.sel = (i32)i;
            ImGui::TableNextColumn();
            ImGui::SetNextItemWidth(-FLT_MIN);
            if (ImGui::InputText("##t", r.type, sizeof(r.type))) e.dirty = true;
            if (ImGui::IsItemActivated()) e.sel = (i32)i;
            ImGui::TableNextColumn();
            ImGui::SetNextItemWidth(-FLT_MIN);
            int bits = (int)r.bits;
            if (ImGui::InputInt("##b", &bits, 0, 0)) { r.bits = bits > 0 && bits <= 64 ? (u32)bits : 0; e.dirty = true; }
            ImGui::PopID();
        }
        ImGui::PopFont();
        ImGui::EndTable();
    }
    if (e.err[0]) ImGui::TextColored(g_pal.error, "%s", e.err);
    ImGui::PushFont(mono, 0.0f);
    ImGui::BeginChild("##declview", ImVec2(0.0f, -ImGui::GetFrameHeightWithSpacing() * 1.2f), ImGuiChildFlags_Borders);
    ImGui::TextUnformatted(e.decl);
    ImGui::EndChild();
    ImGui::PopFont();
    ImGui::BeginDisabled(e.err[0] != 0 || !e.tag[0]);
    if (theme_button_primary("Apply")) se_apply();
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (theme_button("Edit as C")) e.as_text = true;
    ImGui::SameLine();
    if (theme_button("Close")) e.open = false;
    ImGui::End();
}

// ---- panel -------------------------------------------------------------------------------------------------

void types_panel_draw() {
    Session* s = ui_ses();
    if (s && s->loaded) struct_editor_draw(&s->db);
    if (!ui_begin_panel(PANEL_TYPES)) return;
    if (!s || !s->loaded) { ImGui::TextDisabled("No file open."); ImGui::End(); return; }
    Database* db = &s->db;
    if (s != s_ty.seen_session || db->types_version != s_ty.seen_types_version) {
        s_ty.view.built_table = nullptr;        // the program's table was rebuilt: new rows (and ids)
        if (s != s_ty.seen_session) { s_ty.table = 0; s_ty.view.selected = 0; }
        s_ty.seen_session = s;
        s_ty.seen_types_version = db->types_version;
    }
    const TypeTable* t = shown_table(db);
    TypeLibSet* libs = db_typelibs(db);
    char label[128];
    snprintf(label, sizeof(label), "%s", s_ty.table == 0 ? "program" : t->name);
    ImGui::SetNextItemWidth(ImGui::GetFontSize() * 10.0f);
    if (ImGui::BeginCombo("##table", label)) {
        snprintf(label, sizeof(label), "program (%u types)##p", types_count(db_types(db)));
        if (ImGui::Selectable(label, s_ty.table == 0)) { s_ty.table = 0; s_ty.view.selected = 0; }
        for (u32 i = 0; libs && i < libs->count; ++i) {
            snprintf(label, sizeof(label), "%s (%u types)##%u", libs->libs[i].name, types_count(&libs->libs[i]), i);
            if (ImGui::Selectable(label, s_ty.table == (int)i + 1)) { s_ty.table = (int)i + 1; s_ty.view.selected = 0; }
        }
        ImGui::EndCombo();
    }
    t = shown_table(db);
    ImGui::SameLine();
    if (theme_button("New struct")) se_new();
    ImGui::SameLine();
    ImGui::BeginDisabled(!s_ty.view.selected);
    if (theme_button("Edit") && s_ty.view.selected) se_open(t, s_ty.view.selected);
    ImGui::EndDisabled();
    char keys[64], keys2[64], keys3[64];
    ImGui::PushTextWrapPos(0.0f);
    ImGui::TextDisabled("Listing: %s set type, %s array, %s enum / constant for an operand", cmd_keys(CMD_SET_TYPE, keys, sizeof(keys)),
                        cmd_keys(CMD_MAKE_ARRAY, keys2, sizeof(keys2)), cmd_keys(CMD_EQUATE, keys3, sizeof(keys3)));
    ImGui::PopTextWrapPos();
    const char* msgs = db_types_messages(db);
    if (msgs && msgs[0] && s_ty.table == 0) {
        const char* nl = strchr(msgs, '\n');
        ImGui::TextColored(g_pal.error, "%.*s", nl ? (int)(nl - msgs) : (int)strlen(msgs), msgs);
    }
    types_view_draw(t, &s_ty.view, ui_mono());
    ImGui::End();
}

// ---- Y / * from the listing ------------------------------------------------------------------------------

static Rva cursor_item(Session* s, Nav* nv, u8* kind) {
    Rva start = nv->cursor;
    u32 size;
    if (s->lix && listing_item_at(s->lix, nv->cursor, &start, &size)) {
        const u32 line = listing_line_of(s->lix, start);
        const LsLine* l = line != NONE ? listing_line(s->lix, line) : nullptr;
        *kind = l ? l->kind : LK_BYTES;
        return start;
    }
    *kind = LK_BYTES;
    return nv->cursor;
}

void types_ui_set_type() {
    Session* s = ui_ses();
    Nav* nv = ui_nav();
    if (!s || !s->an || !nv) return;
    Database* db = &s->db;
    u8 kind;
    const Rva item = cursor_item(s, nv, &kind);
    const u32 f = an_func_containing(s->an, nv->cursor);
    if (kind == LK_INSN && f != NONE) {
        const Rva start = s->an->funcs[f].start;
        // Prefill: the user's prototype, else the known one (debug info, libraries by name), else "int name()".
        char proto[512] = {}, name[256];
        const char* fname = db_func_name(db, s->an, f, name, sizeof(name));
        if (const UserRec* r = db_find(db, UT_PROTO, start)) snprintf(proto, sizeof(proto), "%s", db_str(db, r->v0));
        else if (const u32 p = db_proto_of(db, start)) types_print(db_types(db), p, fname, proto, sizeof(proto));
        else snprintf(proto, sizeof(proto), "int %s()", fname);
        edit_ui_open_popup(EP_PROTO, start, proto);
        return;
    }
    if (kind == LK_INSN) { ui_status("Set type: an instruction outside a function (create one with P)."); return; }
    // Data: the applied type (the user's text, else the debug info's).
    char text[256] = {};
    if (const UserRec* r = db_find(db, UT_DATATYPE, item)) snprintf(text, sizeof(text), "%s", db_str(db, r->v0));
    else {
        Rva st = RVA_NONE;
        const u32 ty = db_type_at(db, item, &st);
        if (ty && st == item) types_print(db_types(db), ty, nullptr, text, sizeof(text));
    }
    edit_ui_open_popup(EP_DATA_TYPE, item, text);
}

void types_ui_make_array() {
    Session* s = ui_ses();
    Nav* nv = ui_nav();
    if (!s || !s->an || !nv) return;
    Database* db = &s->db;
    u8 kind;
    const Rva item = cursor_item(s, nv, &kind);
    if (kind == LK_INSN) { ui_status("Array: the cursor is on code (undefine it first with U)."); return; }
    TypeTable* t = db_types(db);
    char elem[200] = "unsigned char";
    u32 elem_size = 1, count = 0;
    Rva st = RVA_NONE;
    const u32 ty = db_type_at(db, item, &st);
    if (ty && st == item) {
        const Type* x = type_get(t, types_resolve(t, ty));
        const u32 e = x->kind == TK_ARRAY ? x->base : ty;
        if (x->kind == TK_ARRAY) count = x->count;
        types_print(t, e, nullptr, elem, sizeof(elem));
        elem_size = type_size(t, e);
    } else if (const UserRec* d = db_find(db, UT_DEFINE, item); d && (d->v0 & 0xFF) == DEF_DATA) {
        const u32 es = (d->v0 >> 8) & 0xFF;
        static const char* const names[9] = { "", "unsigned char", "unsigned short", "", "unsigned int", "", "", "", "unsigned long long" };
        if (es == 2 || es == 4 || es == 8) { snprintf(elem, sizeof(elem), "%s", names[es]); elem_size = es; }
    } else if (kind == LK_STRING) {
        snprintf(elem, sizeof(elem), "char");
    }
    if (!elem_size) elem_size = 1;
    if (!count) {
        // Like IDA: up to the next referenced address, code or the segment end (at most 64 KiB).
        const Image* img = &s->prog.img;
        const Segment* seg = image_segment_at(img, item);
        u64 end = seg ? (u64)seg->rva + seg->vsize : img->mem_size;
        if (end > (u64)item + 0x10000) end = (u64)item + 0x10000;
        u64 r = (u64)item + 1;
        while (r < end && !(s->an->bytes[r] & (BF_XREF_TO | BF_CODE)) && !db_user_name(db, (Rva)r)) ++r;
        count = (u32)((r - item) / elem_size);
        if (!count) count = 1;
    }
    char num[16];
    snprintf(num, sizeof(num), "%u", count);
    edit_ui_open_popup(EP_ARRAY, item, num, elem);
}

// ---- M: equate picker ----------------------------------------------------------------------------------------

// What set_equate takes for a constant: its enum's name, or the constant itself (#define / anonymous enum).
static const char* equate_arg(const DbEquate& q) {
    return !q.group || !q.group[0] || !strcmp(q.group, "#define") || !strcmp(q.group, "enum") ? q.name : q.group;
}

void types_ui_equate() {
    Session* s = ui_ses();
    if (!s || !s->an) return;
    Rva insn;
    u8 operand;
    u64 value;
    if (!listing_view_operand(&insn, &operand, &value)) {
        ui_status("Enum / constant: put the cursor on an instruction with a number operand.");
        return;
    }
    types_ui_equate_at(insn, operand, value);
}

void types_ui_equate_at(Rva insn, u8 operand, u64 value) {
    Session* s = ui_ses();
    if (!s || !s->an) return;
    EquatePick& p = s_ty.eq;
    p.insn = insn;
    p.operand = operand;
    p.value = value;
    p.width = p.value > 0xFFFFFFFFull ? 8 : 4;
    p.count = db_equates(&s->db, p.value, p.width, p.eq, EQUATES_MAX);
    if (p.count > EQUATES_MAX) p.count = EQUATES_MAX;
    // One row per choice: an enum once (its first matching enumerator), every #define.
    u32 k = 0;
    for (u32 i = 0; i < p.count; ++i) {
        bool dup = false;
        for (u32 j = 0; j < k && !dup; ++j) dup = !strcmp(equate_arg(p.eq[j]), equate_arg(p.eq[i]));
        if (!dup) p.eq[k++] = p.eq[i];
    }
    p.count = k;
    p.current[0] = 0;
    if (const UserRec* r = db_find(&s->db, UT_EQUATE, p.insn, p.operand)) snprintf(p.current, sizeof(p.current), "%s", db_str(&s->db, r->v0));
    p.filter[0] = 0;
    p.sel = 0;
    p.request = true;
}

static bool equate_visible(const DbEquate& q, const char* filter) {
    if (!filter[0]) return true;
    char row[400];
    snprintf(row, sizeof(row), "%s %s %s", q.name, q.group ? q.group : "", q.lib ? q.lib : "");
    for (const char* a = row; *a; ++a) {
        u32 i = 0;
        while (filter[i] && a[i] && (a[i] | 0x20) == (filter[i] | 0x20)) ++i;
        if (!filter[i]) return true;
    }
    return false;
}

static void set_equate(const char* name) {
    char q[300];
    ui_quote(name, q, sizeof(q));
    ui_run("set_equate 0x%llX %u %s", (unsigned long long)ui_va(s_ty.eq.insn), s_ty.eq.operand, q);
}

void types_ui_draw() {
    EquatePick& p = s_ty.eq;
    const char* title = "Enum / constant";
    if (p.request) {
        p.request = false;
        ImGui::OpenPopup(title);
    }
    ImGui::SetNextWindowSize(ImVec2(ImGui::GetFontSize() * 40.0f, ImGui::GetFontSize() * 24.0f), ImGuiCond_Appearing);
    if (!ImGui::BeginPopupModal(title, nullptr, ImGuiWindowFlags_NoSavedSettings)) return;
    ImGui::TextDisabled("%llX  operand %u  value 0x%llX (%lld)%s%s", (unsigned long long)ui_va(p.insn), p.operand,
                        (unsigned long long)p.value, (long long)p.value, p.current[0] ? "  now: " : "", p.current);
    if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
    ImGui::SetNextItemWidth(-FLT_MIN);
    if (ImGui::InputTextWithHint("##filter", "filter (name, enum, library)", p.filter, sizeof(p.filter))) p.sel = 0;
    // Visible rows: "(none)" first when an equate is set, then the matches.
    i32 rows[EQUATES_MAX + 1];
    u32 nrows = 0;
    if (p.current[0]) rows[nrows++] = -1;
    for (u32 i = 0; i < p.count; ++i)
        if (equate_visible(p.eq[i], p.filter)) rows[nrows++] = (i32)i;
    if (ImGui::IsKeyPressed(ImGuiKey_DownArrow) && p.sel + 1 < (i32)nrows) ++p.sel;
    if (ImGui::IsKeyPressed(ImGuiKey_UpArrow) && p.sel > 0) --p.sel;
    if (p.sel >= (i32)nrows) p.sel = nrows ? (i32)nrows - 1 : 0;
    bool apply = ImGui::IsKeyPressed(ImGuiKey_Enter) || ImGui::IsKeyPressed(ImGuiKey_KeypadEnter);
    if (!nrows) ImGui::TextDisabled(p.count ? "No match." : "No known constant has this value.");
    if (ImGui::BeginTable("##eqlist", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersOuter | ImGuiTableFlags_Resizable,
                          ImVec2(0.0f, -ImGui::GetFrameHeightWithSpacing() * 1.3f))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Shown as", ImGuiTableColumnFlags_WidthStretch, 1.2f);
        ImGui::TableSetupColumn("Enum", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableSetupColumn("Library", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 6.0f);
        ImGui::TableHeadersRow();
        ImGui::PushFont(ui_mono(), 0.0f);
        for (u32 k = 0; k < nrows; ++k) {
            const DbEquate* q = rows[k] >= 0 ? &p.eq[rows[k]] : nullptr;
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::PushID((int)k);
            if (ImGui::Selectable(q ? q->name : "(none: the number)", p.sel == (i32)k,
                                  ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick)) {
                p.sel = (i32)k;
                if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) apply = true;
            }
            ImGui::PopID();
            if (p.sel == (i32)k && (ImGui::IsKeyPressed(ImGuiKey_DownArrow) || ImGui::IsKeyPressed(ImGuiKey_UpArrow))) ImGui::SetScrollHereY();
            ImGui::TableNextColumn();
            ImGui::TextDisabled("%s", q && q->group ? q->group : "");
            ImGui::TableNextColumn();
            ImGui::TextDisabled("%s", q && q->lib ? q->lib : "");
        }
        ImGui::PopFont();
        ImGui::EndTable();
    }
    if (theme_button_primary("OK")) apply = true;
    ImGui::SameLine();
    bool close = theme_button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape);
    ImGui::SameLine();
    ImGui::TextDisabled("%u constant%s; an enum shows its enumerator (or a | b flags)", p.count, p.count == 1 ? "" : "s");
    if (apply && p.sel < (i32)nrows && nrows) {
        set_equate(rows[p.sel] < 0 ? "" : equate_arg(p.eq[rows[p.sel]]));
        close = true;
    }
    if (close) {
        p.count = 0;
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndPopup();
}

const char* types_ui_state() {
    static char buf[160];
    if (ImGui::IsPopupOpen("Enum / constant")) snprintf(buf, sizeof(buf), "equates=%u", s_ty.eq.count);
    else if (s_ty.se.open) snprintf(buf, sizeof(buf), "struct=%s fields=%u size=0x%X%s", s_ty.se.as_text ? "(text)" : s_ty.se.tag,
                                    s_ty.se.count, s_ty.se.total, s_ty.se.err[0] ? " err" : "");
    else snprintf(buf, sizeof(buf), "-");
    return buf;
}
