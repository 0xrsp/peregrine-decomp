// File > Diff with...: the current file (A) against another one (B). A worker opens and analyses its own copies of
// both programs (so the result never points into a session's generation, which re-analysis may replace) and runs
// diff_run; the Diff window (diff_view.cpp) shows the result. Clicking a match moves the listing to function A.
#include "app/diff_view.h"
#include "diff/port_db.h"
#include "app/ui.h"
#include "core/crash.h"
#include "core/file.h"
#include "db/store.h"
#include "imgui.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <atomic>
#include <new>

namespace {
enum DiffState : int { DS_IDLE, DS_RUNNING, DS_DONE, DS_FAILED };
}  // namespace

namespace {
struct DiffJob {
    Program pa, pb;
    Analysis aa, ab;
    DiffResult res;
    bool has_pa, has_pb, has_aa, has_ab, has_res;
    wchar_t path_a[1024], path_b[1024];
    char err[300];
    void* thread;
    std::atomic<int> state;
    bool open;
    bool announced;         // the result went to the status bar
};
}  // namespace
static DiffJob* s_job;

static DWORD WINAPI diff_thread(void* p) {
#ifdef PG_CRASH_REPORT
    crash_thread_init(L"diff-worker");
#endif
    DiffJob* j = (DiffJob*)p;
    bool ok = (j->has_pa = program_open(&j->pa, j->path_a, j->err, sizeof(j->err))) &&
              (j->has_pb = program_open(&j->pb, j->path_b, j->err, sizeof(j->err)));
    if (ok) ok = (j->has_aa = analysis_run(&j->pa, &j->aa, nullptr)) && (j->has_ab = analysis_run(&j->pb, &j->ab, nullptr));
    if (ok) ok = j->has_res = diff_run(&j->res, &j->aa, &j->ab, nullptr);
    if (!ok && !j->err[0]) snprintf(j->err, sizeof(j->err), "analysis or matching failed (out of memory?)");
    j->state.store(ok ? DS_DONE : DS_FAILED, std::memory_order_release);
    session_notify();
    return 0;
}

static void free_job() {
    if (!s_job) return;
    if (s_job->thread) {
        WaitForSingleObject((HANDLE)s_job->thread, INFINITE);
        CloseHandle((HANDLE)s_job->thread);
    }
    if (s_job->has_res) diff_free(&s_job->res);
    if (s_job->has_aa) analysis_free(&s_job->aa);
    if (s_job->has_ab) analysis_free(&s_job->ab);
    if (s_job->has_pa) program_close(&s_job->pa);
    if (s_job->has_pb) program_close(&s_job->pb);
    s_job->~DiffJob();
    free(s_job);
    s_job = nullptr;
    diff_view_reset();
}

void diff_ui_start(const wchar_t* other_path) {
    Session* s = ui_ses();
    if (!s || !s->loaded) { ui_status("Open a file first: the diff compares it with another one."); return; }
    free_job();
    void* mem = calloc(1, sizeof(DiffJob));
    if (!mem) return;
    s_job = new (mem) DiffJob();
    wide_from_utf8(s_job->path_a, ARRAY_COUNT(s_job->path_a), s->prog.path);
    wcsncpy_s(s_job->path_b, other_path, _TRUNCATE);
    s_job->state.store(DS_RUNNING);
    s_job->open = true;
    s_job->thread = CreateThread(nullptr, 0, diff_thread, s_job, 0, nullptr);
    if (!s_job->thread) s_job->state.store(DS_FAILED);
    ui_status("Diffing...");
}

bool diff_ui_busy() { return s_job && s_job->state.load() == DS_RUNNING; }

const char* diff_ui_state() {
    static char buf[160];
    if (!s_job) return "-";
    const int st = s_job->state.load();
    if (st == DS_RUNNING) return "running";
    if (st == DS_FAILED) { snprintf(buf, sizeof(buf), "failed: %s", s_job->err); return buf; }
    snprintf(buf, sizeof(buf), "matches=%u changed=%u only_a=%u only_b=%u", s_job->res.matches.count, s_job->res.changed,
             s_job->res.unmatched_a.count, s_job->res.unmatched_b.count);
    return buf;
}

// "Port annotations from B": B's database (<B>.pgdb) mapped over the matches into the current tab's database (A),
// one undo step. The result line goes back to the Diff window.
static void port_from_b(bool overwrite) {
    Session* s = ui_ses();
    char a8[1024], b8[1024], dbp[1100], msg[300];
    utf8_from_wide(a8, sizeof(a8), s_job->path_a);
    utf8_from_wide(b8, sizeof(b8), s_job->path_b);
    if (!s || !s->loaded || _stricmp(s->prog.path, a8)) {
        diff_view_set_port_result("Switch to the tab of side A first.");
        return;
    }
    store_db_path(b8, nullptr, dbp, sizeof(dbp));
    if (!store_file_exists(dbp)) {
        snprintf(msg, sizeof(msg), "B has no database (%s).", dbp);
        diff_view_set_port_result(msg);
        return;
    }
    Database bdb;
    if (!db_init(&bdb)) return;
    char err[256];
    if (!db_load(&bdb, &s_job->pb, dbp, err, sizeof(err))) {
        snprintf(msg, sizeof(msg), "Can't load %s: %s", dbp, err);
        diff_view_set_port_result(msg);
        db_free(&bdb);
        return;
    }
    DbPort port = {};
    if (diff_port_db(&s_job->res, true, &bdb, &s->db, true, overwrite, SRC_GUI, &port)) {
        snprintf(msg, sizeof(msg), "%u ported, %u same, %u conflicts%s, %u names taken, %u unmapped", port.applied,
                 port.counts[PA_SAME], port.counts[PA_CONFLICT], overwrite ? " (overwritten)" : "", port.counts[PA_NAME_TAKEN],
                 port.counts[PA_UNMAPPED]);
        ui_status("Ported %u annotations from %s (Ctrl+Z undoes them)", port.applied, dbp);
    } else {
        snprintf(msg, sizeof(msg), "Porting failed (out of memory?)");
    }
    diff_view_set_port_result(msg);
    diff_port_db_free(&port);
    db_free(&bdb);
}

void diff_ui_draw() {
    if (!s_job || !s_job->open) return;
    // A floating window: framed, centered, a usable size the first time.
    const f32 em = ImGui::GetFontSize();
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowSize(ImVec2(em * 60.0f, em * 30.0f), ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x + vp->WorkSize.x * 0.5f, vp->WorkPos.y + vp->WorkSize.y * 0.5f), ImGuiCond_FirstUseEver,
                            ImVec2(0.5f, 0.5f));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 1.0f);
    const int st = s_job->state.load(std::memory_order_acquire);
    if (st == DS_RUNNING || st == DS_FAILED) {
        if (ImGui::Begin("Diff", &s_job->open)) {
            if (st == DS_RUNNING) ImGui::TextDisabled("Analysing both files and matching functions...");
            else ImGui::TextWrapped("Diff failed: %s", s_job->err);
        }
        ImGui::End();
        ImGui::PopStyleVar();
        return;
    }
    if (!s_job->announced) {
        s_job->announced = true;
        ui_status("Diff: %u matched (%u changed), %u only in A, %u only in B", s_job->res.matches.count, s_job->res.changed,
                  s_job->res.unmatched_a.count, s_job->res.unmatched_b.count);
    }
    diff_view_draw(&s_job->res, ui_mono(), &s_job->open);
    ImGui::PopStyleVar();
    u32 m;
    if (diff_view_take_click(&m) && m < s_job->res.matches.count) {
        // Function A of the match, in the current file when it is still A.
        Session* s = ui_ses();
        char a8[1024];
        utf8_from_wide(a8, sizeof(a8), s_job->path_a);
        const u32 fa = s_job->res.matches.data[m].a;
        if (s && s->loaded && !_stricmp(s->prog.path, a8) && fa < s_job->aa.func_count) ui_navigate(s_job->aa.funcs[fa].start);
    }
    bool overwrite;
    if (diff_view_take_port(&overwrite)) port_from_b(overwrite);
    if (!s_job->open) free_job();
}

void diff_ui_close() { free_job(); }
