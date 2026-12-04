// Summary panel (triage): format / arch / ABI, sections with entropy, what the bytes are (code / data / strings /
// unexplored), imports per DLL, export and analysis counts, timings and loader warnings.
#include "analysis/aot.h"
#include "app/listing.h"
#include "app/mg_ui.h"
#include "app/theme.h"
#include "app/ui.h"
#include "imgui.h"
#include "fmt/ct.h"
#include "fmt/il2cpp/il2.h"
#include "fmt/pe_extra.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/module.h"
#include "imgui_internal.h"
#include "sig/sig.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static constexpr u32 SUMMARY_SEGS = 48;     // sections shown in the table (the Segments panel lists all)

static void kv(const char* key, const char* fmt, ...) IM_FMTARGS(2);
static void kv(const char* key, const char* fmt, ...) {
    ImGui::TextDisabled("%s", key);
    ImGui::SameLine(ImGui::GetFontSize() * 7.5f);
    va_list ap;
    va_start(ap, fmt);
    ImGui::TextV(fmt, ap);
    va_end(ap);
}

static ImU32 class_color(u8 cls) {
    switch (cls) {
        case BC_CODE: return g_syn.ov_code;
        case BC_DATA: return g_syn.ov_data;
        case BC_STRING: return g_syn.ov_string;
        case BC_UNINIT: return g_syn.ov_uninit;
        default: return g_syn.ov_unexplored;
    }
}

// Stacked bar of the byte classes with a legend.
static void class_bar(const ListingIndex* ix) {
    const f32 w = ImGui::GetContentRegionAvail().x, h = floorf(ImGui::GetFontSize() * 0.8f);
    const ImVec2 p = ImGui::GetCursorScreenPos();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    f32 x = p.x;
    static const u8 order[BC_COUNT] = { BC_CODE, BC_DATA, BC_STRING, BC_UNEXPLORED, BC_UNINIT };
    for (u8 c : order) {
        const f32 cw = ix->byte_count ? floorf(w * (f32)((f64)ix->class_bytes[c] / (f64)ix->byte_count)) : 0.0f;
        if (cw > 0.0f) dl->AddRectFilled(ImVec2(x, p.y), ImVec2(x + cw, p.y + h), class_color(c));
        x += cw;
    }
    ImGui::Dummy(ImVec2(w, h));
    for (u8 c : order) {
        const ImVec2 q = ImGui::GetCursorScreenPos();
        const f32 sq = ImGui::GetFontSize() * 0.7f;
        dl->AddRectFilled(ImVec2(q.x, q.y + (ImGui::GetTextLineHeight() - sq) * 0.5f), ImVec2(q.x + sq, q.y + (ImGui::GetTextLineHeight() + sq) * 0.5f),
                          class_color(c), 2.0f);
        ImGui::Dummy(ImVec2(sq + 2.0f, ImGui::GetTextLineHeight()));
        ImGui::SameLine();
        const f64 pct = ix->byte_count ? 100.0 * (f64)ix->class_bytes[c] / (f64)ix->byte_count : 0.0;
        ImGui::Text("%s %.1f%%", byte_class_name(c), pct);
        if (c != BC_UNINIT) ImGui::SameLine(0.0f, ImGui::GetFontSize());
    }
}

static void entropy_cell(f32 bits) {
    if (bits < 0.0f) { ImGui::TextDisabled("-"); return; }
    const f32 t = bits / 8.0f;
    const f32 w = ImGui::GetFontSize() * 4.0f, h = floorf(ImGui::GetFontSize() * 0.6f);
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const f32 y = p.y + (ImGui::GetTextLineHeight() - h) * 0.5f;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(ImVec2(p.x, y), ImVec2(p.x + w, y + h), ImGui::GetColorU32(g_pal.container_highest), 2.0f);
    dl->AddRectFilled(ImVec2(p.x, y), ImVec2(p.x + w * t, y + h), theme_heat(t), 2.0f);
    ImGui::Dummy(ImVec2(w, ImGui::GetTextLineHeight()));
    ImGui::SameLine();
    if (bits > 7.2f) ImGui::TextColored(g_pal.warn, "%.2f packed?", bits);
    else ImGui::Text("%.2f", bits);
}

// PE extras (resources, version info, Rich header, overlay, Authenticode, CLR), parsed once per opened file.
namespace {
struct PeExtraCache {
    const void* file;
    Arena arena;
    bool arena_ok, ok;
    PeExtra x;
};
}  // namespace
static PeExtraCache s_pe;

static const PeExtra* pe_extras(const Program* p) {
    if (p->img.format != FMT_PE) return nullptr;
    if (s_pe.file != p->file.data) {
        s_pe.file = p->file.data;
        if (s_pe.arena_ok) arena_reset(&s_pe.arena);
        else s_pe.arena_ok = arena_init(&s_pe.arena, 1ull << 32);
        s_pe.ok = s_pe.arena_ok && pe_extra_parse(&p->img, &s_pe.arena, &s_pe.x);
    }
    return s_pe.ok ? &s_pe.x : nullptr;
}

static void pe_extra_group(const Program* p) {
    const PeExtra* x = pe_extras(p);
    if (!x) return;
    theme_group_begin("PE extras");
    if (x->version.present) {
        const PeVersionInfo& v = x->version;
        kv("Version", "file %u.%u.%u.%u, product %u.%u.%u.%u", v.file_ms >> 16, v.file_ms & 0xFFFF, v.file_ls >> 16, v.file_ls & 0xFFFF,
           v.product_ms >> 16, v.product_ms & 0xFFFF, v.product_ls >> 16, v.product_ls & 0xFFFF);
        for (u32 i = 0; i < v.string_count; ++i) {
            const char* k = v.strings[i].key ? v.strings[i].key : "";
            if (!strcmp(k, "CompanyName") || !strcmp(k, "FileDescription") || !strcmp(k, "ProductName") || !strcmp(k, "OriginalFilename") ||
                !strcmp(k, "LegalCopyright") || !strcmp(k, "InternalName"))
                kv(k, "%s", v.strings[i].value ? v.strings[i].value : "");
        }
    }
    if (x->cert_count) {
        for (u32 i = 0; i < x->cert_count; ++i)
            kv(i ? "" : "Signed by", "%s%s%s", x->certs[i].signer[0] ? x->certs[i].signer : "(no signer CN)",
               x->certs[i].issuer[0] ? ", issued by " : "", x->certs[i].issuer);
    } else {
        kv("Signature", "none");
    }
    if (x->overlay_size) kv("Overlay", "0x%llX bytes at 0x%llX%s", (unsigned long long)x->overlay_size, (unsigned long long)x->overlay_offset,
                             x->overlay_is_certs ? " (the certificate table)" : "");
    if (x->clr) kv(".NET", "CLR %u.%u %s%s%s", x->clr_major, x->clr_minor, x->clr_version, x->clr_il_only ? ", IL only" : "",
                    x->clr_mixed ? ", mixed mode (native code analysed)" : "");
    if (x->rich_present) {
        kv("Rich header", "%u entries, checksum %s", x->rich_count, x->rich_checksum_ok ? "ok" : "mismatch");
        if (ImGui::TreeNode("Rich header entries")) {
            for (u32 i = 0; i < x->rich_count; ++i)
                ImGui::Text("%-22s build %5u  x%u", x->rich[i].tool ? x->rich[i].tool : "?", x->rich[i].build, x->rich[i].count);
            ImGui::TreePop();
        }
    }
    if (x->res_count) {
        char label[64];
        snprintf(label, sizeof(label), "Resources (%u)", x->res_count);
        if (ImGui::TreeNode(label)) {
            // Grouped by type: the tree is sorted type / name / language.
            for (u32 i = 0; i < x->res_count;) {
                u32 n = 1;
                while (i + n < x->res_count && x->res[i + n].type_id == x->res[i].type_id &&
                       !strcmp(x->res[i + n].type_name ? x->res[i + n].type_name : "", x->res[i].type_name ? x->res[i].type_name : ""))
                    ++n;
                const char* tn = x->res[i].type_name ? x->res[i].type_name : pe_res_type_name(x->res[i].type_id);
                char tl[96];
                if (tn) snprintf(tl, sizeof(tl), "%s (%u)##t%u", tn, n, i);
                else snprintf(tl, sizeof(tl), "type %u (%u)##t%u", x->res[i].type_id, n, i);
                if (ImGui::TreeNode(tl)) {
                    for (u32 k = 0; k < n; ++k) {
                        const PeResource& r = x->res[i + k];
                        char rl[200];
                        if (r.name) snprintf(rl, sizeof(rl), "%s  lang %04X  %u bytes##r%u", r.name, r.lang, r.size, i + k);
                        else snprintf(rl, sizeof(rl), "#%u  lang %04X  %u bytes##r%u", r.name_id, r.lang, r.size, i + k);
                        if (ImGui::Selectable(rl)) ui_navigate(r.rva);
                    }
                    ImGui::TreePop();
                }
                i += n;
            }
            ImGui::TreePop();
        }
    }
    if (x->manifest && ImGui::TreeNode("Manifest")) {
        ImGui::PushFont(ui_mono(), 0.0f);
        ImGui::TextUnformatted(x->manifest);
        ImGui::PopFont();
        ImGui::TreePop();
    }
    if (x->warnings[0]) ImGui::TextColored(g_pal.warn, "%s", x->warnings);
    theme_group_end();
}

// "libcmt.lib (120), libucrt.lib (14)": libraries of the signature matches, most matches first (at most 8).
static void sig_libs(const Analysis* a, char* out, u32 cap) {
    const char* libs[8];
    u32 lens[8], counts[8], n = 0, other = 0;
    for (u32 i = 0; i < a->sig_hit_count; ++i) {
        u32 len;
        const char* lib = sig_lib_name(a->sig_hits[i].lib, &len);
        u32 k = 0;
        while (k < n && (lens[k] != len || memcmp(libs[k], lib, len))) ++k;
        if (k == n) {
            if (n == 8) { ++other; continue; }
            libs[n] = lib;
            lens[n] = len;
            counts[n++] = 0;
        }
        ++counts[k];
    }
    for (u32 i = 1; i < n; ++i)         // by count, descending
        for (u32 j = i; j > 0 && counts[j] > counts[j - 1]; --j) {
            const u32 c = counts[j]; counts[j] = counts[j - 1]; counts[j - 1] = c;
            const char* l = libs[j]; libs[j] = libs[j - 1]; libs[j - 1] = l;
            const u32 ln = lens[j]; lens[j] = lens[j - 1]; lens[j - 1] = ln;
        }
    u32 len = 0;
    out[0] = 0;
    for (u32 i = 0; i < n && len < cap; ++i) {
        const int w = snprintf(out + len, cap - len, "%s%.*s (%u)", i ? ", " : "", (int)lens[i], libs[i], counts[i]);
        if (w < 0) break;
        len += (u32)w;
    }
    if (other && len < cap) snprintf(out + len, cap - len, ", %u more", other);
}

void summary_view_draw() {
    if (!ui_begin_panel(PANEL_SUMMARY)) return;
    Session* s = ui_ses();
    if (!s || !s->loaded) { ImGui::TextDisabled("No file open."); ImGui::End(); return; }
    const Program* p = &s->prog;
    const Image* img = &p->img;
    const Analysis* a = s->an;
    const ListingIndex* ix = s->lix;

    const char* slash = strrchr(p->path, '\\');
    ImGui::PushFont(g_fonts.medium, 0.0f);
    ImGui::TextUnformatted(slash ? slash + 1 : p->path);
    ImGui::PopFont();
    ImGui::PushTextWrapPos(0.0f);
    ImGui::TextDisabled("%s", p->path);
    ImGui::PopTextWrapPos();
    if (img->warnings[0]) {
        const char* w = img->warnings;
        theme_warnings(&w, 1);
    }

    theme_group_begin("File");
    kv("Format", "%s%s", format_name(img->format), img->is_dll ? " (DLL)" : "");
    kv("Arch / ABI", "%s, %s", arch_name(img->arch), abi_name(img->abi));
    kv("Base", "%llX", (unsigned long long)img->base);
    if (img->entry != RVA_NONE) kv("Entry", "%llX", (unsigned long long)ui_va(img->entry));
    kv("Size", "image 0x%X, file %llu bytes", img->mem_size, (unsigned long long)img->file_size);
    if (img->format == FMT_PE) {
        if (img->subsystem) kv("Subsystem", "%u", img->subsystem);
        if (img->timestamp) kv("Timestamp", "%08X", img->timestamp);
        kv("Directories", "pdata %u, relocs %u, CFG %u, TLS %u, SafeSEH %u", img->rtfunc_count, img->reloc_count, img->guard_count,
           img->tls_count, img->seh_count);
    } else if (img->sym_count || img->func_start_count) {
        kv("Symbols", "%u, function starts %u", img->sym_count, img->func_start_count);
    }
    if (img->debug.present) kv("PDB", "%s", img->debug.pdb_path);
    if (!isa_is_native(img->isa) || img->isa_range_count)
        kv("ISA", "%s%s", isa_name(img->isa), img->isa_range_count ? (img->vm ? " + bytecode ranges" : " + mixed ISA ranges") : "");
    if (const VmModule* m = img->vm)
        kv("Module", "%s: %u types, %u methods, %u refs, %u literals", isa_name(m->isa), m->type_count, m->method_count, m->ref_count,
           m->string_count);
    for (u32 i = 0; i < p->payload_count; ++i) {     // docs/MANAGED.md §2.2: "Contains: PyInstaller 6.x (Python 3.12), 214 members"
        char what[200], label[260];
        ct_describe(&p->payloads[i], what, sizeof(what));
        if (p->payloads[i].offset) snprintf(label, sizeof(label), "%s at 0x%llX##contains%u", what, (unsigned long long)p->payloads[i].offset, i);
        else snprintf(label, sizeof(label), "%s##contains%u", what, i);
        ImGui::TextDisabled("Contains");
        ImGui::SameLine(ImGui::GetFontSize() * 7.5f);
        ImGui::PushStyleColor(ImGuiCol_Text, g_pal.primary);
        if (ImGui::Selectable(label, false, ImGuiSelectableFlags_None, ImVec2(ImGui::CalcTextSize(label, nullptr, true).x, 0.0f)))
            ui_focus_panel(PANEL_MEMBERS);
        ImGui::PopStyleColor();
        if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) ImGui::SetTooltip("Show the members");
    }
    if (const Il2Info* il = p->il2) {
        char v[16];
        kv("Unity IL2CPP", "metadata %s, Unity %s, %u images, %u types, %u methods named, %u usage globals",
           il2_ver_text(il->ver, v, sizeof(v)), il->unity_version[0] ? il->unity_version : "?", il->meta.image_count,
           il->meta.type_count, il->named_methods, il->usage_count);
    }
    char rt[256];
    if (aot_summary(p, rt, sizeof(rt))) kv("Runtime", "%s", rt);      // NativeAOT / GraalVM native-image
    theme_group_end();

    pe_extra_group(p);
    mg_summary_manifest(s);

    theme_group_begin("Sections");
    if (ImGui::BeginTable("##secs", 5, ImGuiTableFlags_SizingFixedFit | ImGuiTableFlags_RowBg)) {
        ImGui::TableSetupColumn("Name");
        ImGui::TableSetupColumn("Address");
        ImGui::TableSetupColumn("Size");
        ImGui::TableSetupColumn("Flags");
        ImGui::TableSetupColumn("Entropy", ImGuiTableColumnFlags_WidthStretch);
        theme_table_headers();
        for (u32 i = 0; i < img->seg_count && i < SUMMARY_SEGS; ++i) {     // bundle images: one segment per member
            const Segment& sg = img->segs[i];
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::PushID((int)i);
            if (ImGui::Selectable(seg_display_name(&sg), false, ImGuiSelectableFlags_SpanAllColumns)) ui_navigate(sg.rva);
            ImGui::PopID();
            ImGui::TableNextColumn();
            ImGui::Text("%llX", (unsigned long long)ui_va(sg.rva));
            ImGui::TableNextColumn();
            ImGui::Text("%X", sg.vsize);
            ImGui::TableNextColumn();
            ImGui::Text("%c%c%c", (sg.flags & SEG_READ) ? 'r' : '-', (sg.flags & SEG_WRITE) ? 'w' : '-', (sg.flags & SEG_EXEC) ? 'x' : '-');
            ImGui::TableNextColumn();
            entropy_cell(ix ? ix->seg_entropy[i] : -1.0f);
        }
        ImGui::EndTable();
    }
    if (img->seg_count > SUMMARY_SEGS) ImGui::TextDisabled("... %u more (Segments panel)", img->seg_count - SUMMARY_SEGS);
    theme_group_end();

    if (ix) {
        theme_group_begin("Contents");
        class_bar(ix);
        theme_group_end();
    }

    theme_group_begin("Imports / exports");
    u32 dlls = 0, delayed = 0, forwarders = 0;
    for (u32 i = 0; i < img->import_count; ++i) {
        if (i == 0 || strcmp(img->imports[i].dll ? img->imports[i].dll : "", img->imports[i - 1].dll ? img->imports[i - 1].dll : "")) ++dlls;
        delayed += img->imports[i].delayed;
    }
    for (u32 i = 0; i < img->export_count; ++i) forwarders += img->exports[i].forward != nullptr;
    kv("Imports", "%u from %u DLL%s%s", img->import_count, dlls, dlls == 1 ? "" : "s", delayed ? " (some delay-loaded)" : "");
    kv("Exports", "%u (%u forwarded)", img->export_count, forwarders);
    if (img->import_count && ImGui::BeginTable("##dlls", 2, ImGuiTableFlags_SizingFixedFit | ImGuiTableFlags_RowBg)) {
        ImGui::TableSetupColumn("DLL", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Imports");
        theme_table_headers();
        for (u32 i = 0; i < img->import_count;) {
            const char* dll = img->imports[i].dll ? img->imports[i].dll : "?";
            u32 n = 0;
            while (i + n < img->import_count && !strcmp(img->imports[i + n].dll ? img->imports[i + n].dll : "?", dll)) ++n;
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(dll);
            ImGui::TableNextColumn();
            ImGui::Text("%u%s", n, img->imports[i].delayed ? " (delay)" : "");
            i += n;
        }
        ImGui::EndTable();
    }
    theme_group_end();

    theme_group_begin("Analysis");
    if (a) {
        u32 thunks = 0;
        for (u32 f = 0; f < a->func_count; ++f) thunks += (a->funcs[f].flags & FN_THUNK) != 0;
        kv("Functions", "%u (%u noreturn, %u thunks)", a->func_count, a->stats.noreturn_funcs, thunks);
        kv("Code", "%u blocks, %u instructions", a->block_count, a->insn_count);
        kv("Xrefs", "%u", a->xref_count);
        kv("Strings", "%u", a->string_count);
        kv("Switches", "%u recovered, %u indirect jumps unresolved", a->stats.switches, a->stats.indirect_jumps);
        if (a->stats.sig_sets || a->stats.sig_matches) {
            char libs[512];
            sig_libs(a, libs, sizeof(libs));
            kv("Signatures", "%u functions named from %u set%s%s%s", a->stats.sig_matches, a->stats.sig_sets,
               a->stats.sig_sets == 1 ? "" : "s", libs[0] ? ": " : "", libs);
        }
        if (ix) kv("Listing", "%u lines, %u items, %u chunks", ix->line_count, ix->item_count, ix->chunk_count);
    } else {
        ui_waiting_text();
    }
    theme_group_end();

    theme_group_begin("Database");
    {
        const Database* db = &s->db;
        u32 per_src[SRC_COUNT] = {};
        for (u32 i = 0; i < db->undo_pos; ++i) ++per_src[db->ops.data[i].source < SRC_COUNT ? db->ops.data[i].source : 0];
        kv("File", "%s%s", s->ctx.db_path, db->dirty ? "  (unsaved changes)" : "");
        kv("Edits", "%u (GUI %u, CLI %u, agents %u), %u to redo", db->undo_pos, per_src[SRC_GUI], per_src[SRC_CLI], per_src[SRC_AGENT],
           db->ops.count - db->undo_pos);
        kv("User data", "%u names, %u comments, %u bookmarks, %u defines, %u function edits", db->tables[UT_NAME].count,
           db->tables[UT_COMMENT].count, db->tables[UT_BOOKMARK].count, db->tables[UT_DEFINE].count, db->tables[UT_FUNC].count);
        kv("Types", "%u definitions, %u prototypes, %u typed data, %u equates, %u stack variables", db->tables[UT_TYPE].count,
           db->tables[UT_PROTO].count, db->tables[UT_DATATYPE].count, db->tables[UT_EQUATE].count, db->tables[UT_STACKVAR].count);
        if (db->warning[0]) kv("Warning", "%s", db->warning);
        if (host_ui_pipe()[0]) kv("MCP pipe", "%s  (peregrine-cli mcp --attach)", host_ui_pipe());
    }
    theme_group_end();

    theme_group_begin("Timings");
    kv("Load", "%.1f ms", p->load_ms);
    if (a && s->gen) {
        kv("Analysis", "%.1f ms (%u rounds: discover %.1f, cfg %.1f, xrefs %.1f, strings %.1f)", s->gen->analysis_ms, a->stats.rounds,
           a->stats.ms_discover, a->stats.ms_cfg, a->stats.ms_xrefs, a->stats.ms_strings);
        kv("Listing index", "%.1f ms", s->gen->index_ms);
        kv("Total", "%.1f ms (wall, worker thread)", s->analysis_ms);
    }
    theme_group_end();
    ImGui::End();
}
