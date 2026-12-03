// Symbols panel, bytecode modules (docs/MANAGED.md §2.7): "Types" groups the module's types by namespace / package and
// lists each type's fields and methods with language-native signatures; clicking a type, field, or method navigates.
#include "app/mg_ui.h"
#include "app/theme.h"
#include "app/ui.h"
#include "core/vec.h"
#include "decomp/class_fmt.h"
#include "fmt/vm/module.h"
#include "imgui.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct MgSymType {
    u32 type;                   // VmType id
    u32 ns;                     // pool offset of the namespace ("" = none)
    u32 name;                   // pool offset of the name inside the namespace
    u32 first_field, field_count;       // range of MgSymTypes.fields
    u32 first_method, method_count;     // range of MgSymTypes.methods
};

struct MgSymTypes {
    u64 key;
    const void* ses;
    Vec<char> pool;
    Vec<MgSymType> types;       // sorted by (namespace, name)
    Vec<u32> fields;            // field ids grouped by type
    Vec<u32> methods;           // method ids grouped by type
    Vec<u8> type_shown, field_shown, method_shown;
    char shown_filter[128];
    bool shown_valid;
};
}  // namespace
static MgSymTypes s_ty;

static u32 add_str(const char* s, u32 len) {
    const u32 off = s_ty.pool.count;
    for (u32 i = 0; i < len; ++i) vec_push(&s_ty.pool, s[i]);
    vec_push(&s_ty.pool, '\0');
    return off;
}
static const char* str_at(u32 off) { return s_ty.pool.data + off; }

static int cmp_types(const void* x, const void* y) {
    const MgSymType* a = (const MgSymType*)x;
    const MgSymType* b = (const MgSymType*)y;
    const int n = _stricmp(str_at(a->ns), str_at(b->ns));
    if (n) return n;
    const int t = _stricmp(str_at(a->name), str_at(b->name));
    return t ? t : (a->type < b->type ? -1 : 1);
}

// Splits a display name into namespace / package and the rest: the last '.' before any nesting or generic part
// ("java.util.Map$Entry" -> "java.util" + "Map$Entry", "Ns.Outer/Inner" -> "Ns" + "Outer/Inner").
static u32 ns_split(const char* full) {
    u32 cut = 0;
    for (u32 i = 0; full[i]; ++i) {
        const char c = full[i];
        if (c == '/' || c == '<' || c == '(' || c == '[' || c == '`') break;
        if (c == '.') cut = i;
    }
    return cut;
}

static void rebuild(const Session* s, const VmModule* m) {
    s_ty.pool.count = s_ty.types.count = s_ty.fields.count = s_ty.methods.count = 0;
    vec_push(&s_ty.pool, '\0');
    char full[512], ns[512];
    for (u32 i = 0; i < m->type_count; ++i) {
        vm_type_display(m, i, full, sizeof(full));
        u32 ns_off = 0, name_off;
        if (m->types[i].ns && vm_str(m, m->types[i].ns)[0]) {
            vm_name_display(m, vm_str(m, m->types[i].ns), ns, sizeof(ns));
            const size_t nl = strlen(ns);
            ns_off = add_str(ns, (u32)nl);
            const char* rest = !strncmp(full, ns, nl) && full[nl] == '.' ? full + nl + 1 : full;
            name_off = add_str(rest, (u32)strlen(rest));
        } else {
            const u32 cut = ns_split(full);
            if (cut) ns_off = add_str(full, cut);
            const char* rest = cut ? full + cut + 1 : full;
            name_off = add_str(rest[0] ? rest : full, (u32)strlen(rest[0] ? rest : full));
        }
        vec_push(&s_ty.types, MgSymType{ i, ns_off, name_off, 0, 0, 0, 0 });
    }
    if (s_ty.types.count > 1) qsort(s_ty.types.data, s_ty.types.count, sizeof(MgSymType), cmp_types);
    // Fields and methods grouped by type (counting sort over the sorted types).
    Vec<u32> pos = {};
    if (vec_reserve(&pos, m->type_count + 1)) {
        pos.count = m->type_count;
        for (u32 i = 0; i < s_ty.types.count; ++i) pos.data[s_ty.types.data[i].type] = i;
        for (u32 k = 0; k < m->field_count; ++k)
            if (m->fields[k].type < m->type_count) ++s_ty.types.data[pos.data[m->fields[k].type]].field_count;
        u32 fat = 0;
        for (u32 i = 0; i < s_ty.types.count; ++i) {
            s_ty.types.data[i].first_field = fat;
            fat += s_ty.types.data[i].field_count;
            s_ty.types.data[i].field_count = 0;
        }
        if (vec_reserve(&s_ty.fields, fat + 1)) {
            s_ty.fields.count = fat;
            for (u32 k = 0; k < m->field_count; ++k) {
                if (m->fields[k].type >= m->type_count) continue;
                MgSymType& t = s_ty.types.data[pos.data[m->fields[k].type]];
                s_ty.fields.data[t.first_field + t.field_count++] = k;
            }
        }
        for (u32 k = 0; k < m->method_count; ++k)
            if (m->methods[k].type < m->type_count) ++s_ty.types.data[pos.data[m->methods[k].type]].method_count;
        u32 at = 0;
        for (u32 i = 0; i < s_ty.types.count; ++i) {
            s_ty.types.data[i].first_method = at;
            at += s_ty.types.data[i].method_count;
            s_ty.types.data[i].method_count = 0;
        }
        if (vec_reserve(&s_ty.methods, at + 1)) {
            s_ty.methods.count = at;
            for (u32 k = 0; k < m->method_count; ++k) {
                if (m->methods[k].type >= m->type_count) continue;
                MgSymType& t = s_ty.types.data[pos.data[m->methods[k].type]];
                s_ty.methods.data[t.first_method + t.method_count++] = k;
            }
        }
    }
    vec_free(&pos);
    (void)s;
    s_ty.shown_valid = false;
}

static void refilter(const VmModule* m, const char* filter) {
    s_ty.type_shown.count = s_ty.field_shown.count = s_ty.method_shown.count = 0;
    if (!vec_reserve(&s_ty.type_shown, s_ty.types.count + 1) ||
        !vec_reserve(&s_ty.field_shown, s_ty.fields.count + 1) ||
        !vec_reserve(&s_ty.method_shown, s_ty.methods.count + 1)) return;
    s_ty.type_shown.count = s_ty.types.count;
    s_ty.field_shown.count = s_ty.fields.count;
    s_ty.method_shown.count = s_ty.methods.count;
    for (u32 i = 0; i < s_ty.types.count; ++i) {
        const MgSymType& t = s_ty.types.data[i];
        const bool all = !filter[0] || text_matches(str_at(t.ns), filter) || text_matches(str_at(t.name), filter);
        bool any = all;
        for (u32 k = 0; k < t.field_count; ++k) {
            const bool hit = all || text_matches(vm_str(m, m->fields[s_ty.fields.data[t.first_field + k]].name), filter);
            s_ty.field_shown.data[t.first_field + k] = hit;
            any |= hit;
        }
        for (u32 k = 0; k < t.method_count; ++k) {
            const bool hit = all || text_matches(vm_str(m, m->methods[s_ty.methods.data[t.first_method + k]].name), filter);
            s_ty.method_shown.data[t.first_method + k] = hit;
            any |= hit;
        }
        s_ty.type_shown.data[i] = any;
    }
    strncpy_s(s_ty.shown_filter, filter, _TRUNCATE);
    s_ty.shown_valid = true;
}

static void field_leaf(const Session* s, const VmModule* m, u32 id) {
    const VmField& f = m->fields[id];
    ImGui::PushID((int)(id | 0x40000000u));
    char label[400];
    cf_field_tree_label(m, id, label, sizeof(label));
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(g_syn.name));
    if (ImGui::Selectable(label)) {
        Rva target = s && s->an ? cf_field_rva(s->an, id) : RVA_NONE;
        if (target == RVA_NONE && s && s->an && f.type < m->type_count) target = cf_type_rva(s->an, f.type);
        if (target != RVA_NONE) ui_navigate(target);
    }
    ImGui::PopStyleColor();
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) {
        char tname[256];
        if (f.type < m->type_count) vm_type_display(m, f.type, tname, sizeof(tname));
        else tname[0] = 0;
        ImGui::SetTooltip("field %s%s%s\nflags 0x%X", tname, tname[0] ? "." : "", label, f.flags);
    }
    ImGui::PopID();
}

static void method_leaf(const Session* s, const VmModule* m, u32 id) {
    const VmMethod& x = m->methods[id];
    ImGui::PushID((int)id);
    char label[400];
    cf_method_tree_label(m, id, label, sizeof(label));
    const bool code = x.code != RVA_NONE;
    if (!code) ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
    if (ImGui::Selectable(label)) {
        if (code) ui_navigate(x.code);
        else if (s && s->an && x.type < m->type_count) {
            const Rva tr = cf_type_rva(s->an, x.type);
            if (tr != RVA_NONE) ui_navigate(tr);
        }
    }
    if (!code) ImGui::PopStyleColor();
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) {
        if (code) listing_preview_tooltip(x.code);
        else {
            char full[512];
            vm_method_display(m, id, full, sizeof(full));
            ImGui::SetTooltip("%s\n(no code: abstract / native / runtime)", full);
        }
    }
    ImGui::PopID();
}

void mg_symtree_types_draw(const Session* s, const char* filter) {
    const VmModule* m = s && s->loaded ? s->prog.img.vm : nullptr;
    if (!m || !m->type_count) return;
    const u64 key = mg_prog_key(s);
    if (key != s_ty.key || s != s_ty.ses) {
        s_ty.key = key;
        s_ty.ses = s;
        rebuild(s, m);
    }
    if (!s_ty.shown_valid || strcmp(filter, s_ty.shown_filter)) refilter(m, filter);
    const bool filtering = filter[0] != 0;
    u32 shown_types = 0;
    for (u32 i = 0; i < s_ty.type_shown.count; ++i) shown_types += s_ty.type_shown.data[i];
    char label[600];
    snprintf(label, sizeof(label), "Types (%u)###mgtypes", shown_types);
    if (filtering && shown_types && shown_types < 100) ImGui::SetNextItemOpen(true, ImGuiCond_Always);
    if (!ImGui::TreeNode(label)) return;
    for (u32 i = 0; i < s_ty.types.count;) {
        const u32 ns = s_ty.types.data[i].ns;
        u32 n = 1, shown = 0;
        while (i + n < s_ty.types.count && !strcmp(str_at(s_ty.types.data[i + n].ns), str_at(ns))) ++n;
        for (u32 k = 0; k < n; ++k) shown += s_ty.type_shown.data[i + k];
        if (!shown) { i += n; continue; }
        if (filtering && shown < 100) ImGui::SetNextItemOpen(true, ImGuiCond_Always);
        snprintf(label, sizeof(label), "%s (%u)###ns%u", ns ? str_at(ns) : "(no namespace)", shown, i);
        if (ImGui::TreeNode(label)) {
            for (u32 k = 0; k < n; ++k) {
                if (!s_ty.type_shown.data[i + k]) continue;
                const MgSymType& t = s_ty.types.data[i + k];
                const u32 members = t.field_count + t.method_count;
                snprintf(label, sizeof(label), "%s (%u)###t%u", str_at(t.name), members, t.type);
                if (filtering && shown < 30) ImGui::SetNextItemOpen(true, ImGuiCond_Always);
                const ImGuiTreeNodeFlags fl = (members ? 0 : ImGuiTreeNodeFlags_Leaf) | ImGuiTreeNodeFlags_OpenOnArrow | ImGuiTreeNodeFlags_OpenOnDoubleClick;
                const bool open = ImGui::TreeNodeEx(label, fl);
                if (ImGui::IsItemClicked() && !ImGui::IsItemToggledOpen() && s && s->an) {
                    const Rva tr = cf_type_rva(s->an, t.type);
                    if (tr != RVA_NONE) ui_navigate(tr);
                }
                if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) {
                    char full[512], base[512];
                    vm_type_display(m, t.type, full, sizeof(full));
                    vm_name_display(m, vm_str(m, m->types[t.type].base), base, sizeof(base));
                    ImGui::SetTooltip("%s%s%s\nflags 0x%X, %u fields, %u methods", full, base[0] ? " : " : "", base, m->types[t.type].flags,
                                      m->types[t.type].field_count, m->types[t.type].method_count);
                }
                if (open) {
                    for (u32 j = 0; j < t.field_count; ++j)
                        if (s_ty.field_shown.data[t.first_field + j]) field_leaf(s, m, s_ty.fields.data[t.first_field + j]);
                    for (u32 j = 0; j < t.method_count; ++j)
                        if (s_ty.method_shown.data[t.first_method + j]) method_leaf(s, m, s_ty.methods.data[t.first_method + j]);
                    ImGui::TreePop();
                }
            }
            ImGui::TreePop();
        }
        i += n;
    }
    ImGui::TreePop();
}
