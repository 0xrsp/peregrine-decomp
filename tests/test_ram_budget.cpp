#include "test.h"
#include "core/ram_budget.h"
#include "core/jobs.h"
#include <windows.h>
#include <atomic>

namespace {

struct RamBudgetGuard {
    ~RamBudgetGuard() {
        ram_budget_set_gb(0);
        ram_budget_set_unload_distant(true);
    }
};

struct InlineCheckCtx {
    DWORD main_tid;
    u32 calls;
    bool all_on_main;
};

void inline_job_fn(void* p) {
    InlineCheckCtx* c = (InlineCheckCtx*)p;
    ++c->calls;
    if (GetCurrentThreadId() != c->main_tid) c->all_on_main = false;
}

struct ForCheckCtx {
    DWORD main_tid = 0;
    std::atomic<u32> counts[128];
    std::atomic<u32> active{0};
    std::atomic<u32> max_active{0};
    std::atomic<bool> all_on_main{true};
};

void reset_for_ctx(ForCheckCtx* c, DWORD main_tid) {
    c->main_tid = main_tid;
    for (u32 i = 0; i < ARRAY_COUNT(c->counts); ++i) c->counts[i].store(0, std::memory_order_relaxed);
    c->active.store(0, std::memory_order_relaxed);
    c->max_active.store(0, std::memory_order_relaxed);
    c->all_on_main.store(true, std::memory_order_relaxed);
}

void for_check_fn(void* p, u32 lo, u32 hi) {
    ForCheckCtx* c = (ForCheckCtx*)p;
    if (GetCurrentThreadId() != c->main_tid) c->all_on_main.store(false, std::memory_order_relaxed);
    const u32 cur = c->active.fetch_add(1, std::memory_order_relaxed) + 1;
    u32 prev = c->max_active.load(std::memory_order_relaxed);
    while (cur > prev && !c->max_active.compare_exchange_weak(prev, cur, std::memory_order_relaxed)) {}
    for (u32 i = lo; i < hi; ++i) {
        c->counts[i].fetch_add(1, std::memory_order_relaxed);
    }
    c->active.fetch_sub(1, std::memory_order_relaxed);
}

struct GateJobCtx {
    DWORD main_tid = 0;
    HANDLE started = nullptr;
    HANDLE release = nullptr;
    std::atomic<u32> ran{0};
};

void gate_job_fn(void* p) {
    GateJobCtx* g = (GateJobCtx*)p;
    g->ran.fetch_add(1, std::memory_order_relaxed);
    if (GetCurrentThreadId() != g->main_tid) {
        SetEvent(g->started);
        WaitForSingleObject(g->release, 5000);
    }
}

void simple_count_fn(void* p) {
    std::atomic<u32>* n = (std::atomic<u32>*)p;
    n->fetch_add(1, std::memory_order_relaxed);
}

}  // namespace

TEST(test_ram_budget_slider, "ram budget: log slider round-trip and clamping") {
    CHECK(ram_gb_to_slider(1) == 0.0f);
    CHECK(ram_gb_to_slider(64) == 1.0f);
    CHECK(ram_gb_to_slider(0) == 0.0f);
    CHECK(ram_gb_to_slider(999) == 1.0f);

    CHECK(ram_slider_to_gb(-1.0f) == 1);
    CHECK(ram_slider_to_gb(0.0f) == 1);
    CHECK(ram_slider_to_gb(1.0f) == 64);
    CHECK(ram_slider_to_gb(2.5f) == 64);

    f32 prev_t = -1.0f;
    for (u32 gb = RAM_LIMIT_MIN_GB; gb <= RAM_LIMIT_MAX_GB; ++gb) {
        const f32 t = ram_gb_to_slider(gb);
        const u32 back = ram_slider_to_gb(t);
        CHECKF(back == gb, "round-trip failed for %u GiB: t=%.6f -> %u", gb, t, back);
        CHECKF(t > prev_t, "slider not strictly monotonic at %u GiB: %.6f <= %.6f", gb, t, prev_t);
        prev_t = t;
    }

    u32 prev_gb = 0;
    for (u32 i = 0; i <= 100; ++i) {
        const f32 t = (f32)i / 100.0f;
        const u32 gb = ram_slider_to_gb(t);
        CHECK(gb >= RAM_LIMIT_MIN_GB && gb <= RAM_LIMIT_MAX_GB);
        CHECKF(gb >= prev_gb, "slider_to_gb not monotonic at step %u: %u < %u", i, gb, prev_gb);
        prev_gb = gb;
    }
}

TEST(test_ram_budget_scaling, "ram budget: scaling across 1..64 GiB") {
    static const u32 gbs[] = { 1, 2, 4, 8, 16, 32, 64 };
    const u32 cpus = 32;
    const u64 low_proc = 64 * MiB;

    RamBudgets prev = {};
    for (u32 i = 0; i < ARRAY_COUNT(gbs); ++i) {
        const u32 gb = gbs[i];
        const RamBudgets b = ram_budget_compute_for(gb, cpus, low_proc, 0, 0);
        CHECK(b.limit_gb == gb);
        CHECK(b.limit_bytes == (u64)gb * GiB);
        CHECK(b.proc_bytes == low_proc);
        CHECK(b.sweep_stop_bytes < b.target_bytes);
        CHECK(b.target_bytes < b.limit_bytes);
        CHECK(b.text_budget > 0 && b.text_budget < b.limit_bytes);
        CHECK(b.out_budget > 0 && b.out_budget < b.limit_bytes);
        CHECK(b.worker_code_budget > 0 && b.worker_code_budget < b.limit_bytes);

        const u32 exp_an = gb < cpus ? gb : cpus;
        const u32 exp_sub = gb < 16u ? gb : 16u;
        CHECKF(b.analysis_threads == exp_an, "gb=%u analysis_threads=%u expected %u", gb, b.analysis_threads, exp_an);
        CHECKF(b.search_threads == exp_sub, "gb=%u search_threads=%u expected %u", gb, b.search_threads, exp_sub);
        CHECKF(b.decomp_workers == exp_sub, "gb=%u decomp_workers=%u expected %u", gb, b.decomp_workers, exp_sub);

        if (i > 0) {
            CHECK(b.text_budget > prev.text_budget);
            CHECK(b.out_budget > prev.out_budget);
            CHECK(b.worker_code_budget >= prev.worker_code_budget);
            CHECK(b.analysis_threads >= prev.analysis_threads);
            CHECK(b.search_threads >= prev.search_threads);
            CHECK(b.decomp_workers >= prev.decomp_workers);
        }
        prev = b;
    }

    // Worker code cache tiers
    CHECK(ram_budget_compute_for(1, cpus, low_proc, 0, 0).worker_code_budget == 8 * MiB);
    CHECK(ram_budget_compute_for(4, cpus, low_proc, 0, 0).worker_code_budget == 16 * MiB);
    CHECK(ram_budget_compute_for(16, cpus, low_proc, 0, 0).worker_code_budget == 32 * MiB);
    CHECK(ram_budget_compute_for(32, cpus, low_proc, 0, 0).worker_code_budget == 64 * MiB);

    // Input clamping
    const RamBudgets b_lo = ram_budget_compute_for(0, 0, 0, 0, 0);
    CHECK(b_lo.limit_gb == RAM_LIMIT_MIN_GB);
    CHECK(b_lo.analysis_threads == 1);
    const RamBudgets b_hi = ram_budget_compute_for(999, cpus, low_proc, 0, 0);
    CHECK(b_hi.limit_gb == RAM_LIMIT_MAX_GB);
}

TEST(test_ram_budget_pressure_hysteresis, "ram budget: high RAM pressure and hysteresis") {
    const u32 cpus = 32;
    const RamBudgets base = ram_budget_compute_for(16, cpus, 64 * MiB, 0, 0);
    CHECK(base.sweep_stop_bytes < base.target_bytes);
    CHECK(base.target_bytes < base.limit_bytes);
    CHECK(base.analysis_threads == 16);
    CHECK(base.search_threads == 16);
    CHECK(base.decomp_workers == 16);

    // Hysteresis zone: [sweep_stop_bytes, target_bytes) halves concurrency
    const u64 mid = base.sweep_stop_bytes + (base.target_bytes - base.sweep_stop_bytes) / 2;
    const RamBudgets at_sweep = ram_budget_compute_for(16, cpus, base.sweep_stop_bytes, 0, 0);
    const RamBudgets in_hyst = ram_budget_compute_for(16, cpus, mid, 0, 0);
    CHECK(at_sweep.analysis_threads == 8);
    CHECK(at_sweep.search_threads == 8);
    CHECK(at_sweep.decomp_workers == 8);
    CHECK(in_hyst.analysis_threads == 8);
    CHECK(in_hyst.search_threads == 8);
    CHECK(in_hyst.decomp_workers == 8);

    // Hysteresis floor never drops below 1 thread
    const RamBudgets one_gb = ram_budget_compute_for(1, cpus, 0, 0, 0);
    const RamBudgets one_hyst = ram_budget_compute_for(1, cpus, one_gb.sweep_stop_bytes, 0, 0);
    CHECK(one_hyst.analysis_threads == 1);
    CHECK(one_hyst.search_threads == 1);
    CHECK(one_hyst.decomp_workers == 1);

    // High RAM pressure: proc_bytes >= target_bytes (no pool) -> zero budgets, 1 thread
    const RamBudgets at_target = ram_budget_compute_for(16, cpus, base.target_bytes, 0, 0);
    CHECK(at_target.out_budget == 0);
    CHECK(at_target.text_budget == 0);
    CHECK(at_target.analysis_threads == 1);
    CHECK(at_target.search_threads == 1);
    CHECK(at_target.decomp_workers == 1);

    // Extreme RAM pressure: other_bytes > limit_bytes even with non-zero pool
    const RamBudgets over_limit = ram_budget_compute_for(
        4, cpus, 5 * GiB, 256 * MiB, 128 * MiB);
    CHECK(over_limit.out_budget == 0);
    CHECK(over_limit.text_budget == 0);
    CHECK(over_limit.analysis_threads == 1);
    CHECK(over_limit.search_threads == 1);
    CHECK(over_limit.decomp_workers == 1);
}

TEST(test_ram_budget_live_and_jobs, "ram budget: live sample and job concurrency limits") {
    RamBudgetGuard guard;

    const RamUsage u = ram_budget_sample(true);
    CHECK(u.working_set > 0);
    CHECK(u.private_bytes > 0);
    CHECK(u.total_phys > 0);

    const u32 def_gb = ram_budget_default_gb();
    CHECK(def_gb >= 2 && def_gb <= 32);

    const RamBudgets live = ram_budget_compute(0, 0, false);
    CHECK(live.limit_gb >= RAM_LIMIT_MIN_GB && live.limit_gb <= RAM_LIMIT_MAX_GB);
    CHECK(live.proc_bytes > 0);
    CHECK(live.sweep_stop_bytes < live.target_bytes);
    CHECK(live.target_bytes < live.limit_bytes);

    ram_budget_set_unload_distant(false);
    CHECK(!ram_budget_unload_distant());
    ram_budget_set_unload_distant(true);
    CHECK(ram_budget_unload_distant());

    // Limit = 1 GiB -> strictly single-threaded jobs, inline execution
    ram_budget_set_gb(1);
    CHECK(ram_budget_get_gb() == 1);
    CHECK(ram_budget_analysis_threads() == 1);
    CHECK(job_threads(32) == 1);

    InlineCheckCtx ic = { GetCurrentThreadId(), 0, true };
    Job j_inline = {};
    job_start(&j_inline, inline_job_fn, &ic);
    CHECK(j_inline.thread == nullptr);
    job_wait(&j_inline);
    CHECK(ic.calls == 1);
    CHECK(ic.all_on_main);

    ForCheckCtx fc1;
    reset_for_ctx(&fc1, GetCurrentThreadId());
    job_for(64, 4, 32, for_check_fn, &fc1);
    CHECK(fc1.all_on_main.load(std::memory_order_relaxed));
    CHECK(fc1.max_active.load(std::memory_order_relaxed) == 1);
    for (u32 i = 0; i < 64; ++i) {
        CHECK(fc1.counts[i].load(std::memory_order_relaxed) == 1);
    }

    // Limit = 2 GiB -> at most 2 threads
    ram_budget_set_gb(2);
    CHECK(ram_budget_get_gb() == 2);
    const u32 jt2 = job_threads(32);
    CHECK(jt2 >= 1 && jt2 <= 2);

    ForCheckCtx fc2;
    reset_for_ctx(&fc2, GetCurrentThreadId());
    job_for(128, 4, 32, for_check_fn, &fc2);
    CHECK(fc2.max_active.load(std::memory_order_relaxed) <= 2);
    for (u32 i = 0; i < 128; ++i) {
        CHECK(fc2.counts[i].load(std::memory_order_relaxed) == 1);
    }

    // Verify job_start throttles additional concurrent jobs to inline once budget - 1 workers are active
    if (ram_budget_analysis_threads() == 2 && jt2 == 2) {
        GateJobCtx gate;
        gate.main_tid = GetCurrentThreadId();
        gate.started = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        gate.release = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (gate.started && gate.release) {
            Job j0 = {}, j1 = {};
            std::atomic<u32> extra_ran{0};
            job_start(&j0, gate_job_fn, &gate);
            if (j0.thread) {
                WaitForSingleObject(gate.started, 5000);
                job_start(&j1, simple_count_fn, &extra_ran);
                CHECK(j1.thread == nullptr);
                CHECK(extra_ran.load(std::memory_order_relaxed) == 1);
                SetEvent(gate.release);
            } else {
                job_start(&j1, simple_count_fn, &extra_ran);
                CHECK(extra_ran.load(std::memory_order_relaxed) == 1);
            }
            job_wait(&j0);
            job_wait(&j1);
            CHECK(gate.ran.load(std::memory_order_relaxed) == 1);
        }
        if (gate.started) CloseHandle(gate.started);
        if (gate.release) CloseHandle(gate.release);
    }

    // Explicitly restore global state
    ram_budget_set_gb(0);
    CHECK(ram_budget_get_gb() == 0);
    CHECK(ram_budget_analysis_threads() == 0);
}

TEST(test_ram_budget_sys_low_ram, "ram budget: system low-RAM invisible cap and hysteresis") {
    const u64 total_32 = 32 * GiB;          // 10% floor = 3.2 GiB, clear = 3.2 + 1.5 = 4.7 GiB
    const u32 cpus = 16;

    // Plenty of system RAM: guard stays inactive, effective cap == configured limit.
    const RamBudgets ok = ram_budget_compute_for(16, cpus, 8 * GiB, 2 * GiB, 256 * MiB, total_32, 10 * GiB, false);
    CHECK(!ok.sys_low_ram);
    CHECK(ok.effective_limit_bytes == 16 * GiB);
    CHECK(ok.limit_gb == 16);
    CHECK(ok.decomp_workers > 1);

    // System free RAM drops below 3.2 GiB floor (2.0 GiB free, process holds 10 GiB):
    // invisible cap engages below configured 16 GiB (10 + 2 - 3.2 = 8.8 GiB), user limit_gb stays 16.
    const RamBudgets low = ram_budget_compute_for(16, cpus, 10 * GiB, 3 * GiB, 512 * MiB, total_32, 2 * GiB, false);
    CHECK(low.sys_low_ram);
    CHECK(low.limit_gb == 16);
    CHECK(low.limit_bytes == 16 * GiB);
    CHECK(low.effective_limit_bytes < low.limit_bytes);
    CHECK(low.effective_limit_bytes < 10 * GiB);
    CHECK(low.target_bytes < low.proc_bytes);
    CHECK(low.decomp_workers == 1);
    CHECK(low.analysis_threads == 1);

    // Hysteresis: while prev_low_ram is true, 3.8 GiB free (< 4.7 GiB clear) stays in LOW RAM state.
    const RamBudgets hyst = ram_budget_compute_for(16, cpus, 6 * GiB, 1 * GiB, 128 * MiB, total_32, 3900 * MiB, true);
    CHECK(hyst.sys_low_ram);
    CHECK(hyst.effective_limit_bytes < hyst.limit_bytes);
    CHECK(hyst.decomp_workers == 1);

    // Recovery: >= 4.7 GiB free clears LOW RAM and restores the full configured limit.
    const RamBudgets rec = ram_budget_compute_for(16, cpus, 6 * GiB, 1 * GiB, 128 * MiB, total_32, 6 * GiB, true);
    CHECK(!rec.sys_low_ram);
    CHECK(rec.effective_limit_bytes == 16 * GiB);
    CHECK(rec.decomp_workers > 1);

    // Invisible cap never raises above user's configured limit even if safe_cap > limit_bytes.
    const RamBudgets small_lim = ram_budget_compute_for(2, cpus, 4 * GiB, 512 * MiB, 64 * MiB, total_32, 2 * GiB, false);
    CHECK(small_lim.sys_low_ram);
    CHECK(small_lim.effective_limit_bytes <= 2 * GiB);
}
