#include "core/ram_budget.h"
#include "core/timer.h"
#include <windows.h>
#include <psapi.h>
#include <math.h>
#include <atomic>

static std::atomic<u32> s_limit_gb{0};
static std::atomic<bool> s_unload_distant{true};

static SRWLOCK s_sample_lock = SRWLOCK_INIT;
static RamUsage s_cached_usage = {};
static f64 s_cached_time = 0.0;
static bool s_have_sample = false;

static u32 clamp_u32(u32 v, u32 lo, u32 hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static u64 clamp_u64(u64 v, u64 lo, u64 hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static u32 min_u32(u32 a, u32 b) { return a < b ? a : b; }
static u64 min_u64(u64 a, u64 b) { return a < b ? a : b; }

static u32 cached_cpu_count() {
    static std::atomic<u32> s_cpus{0};
    u32 c = s_cpus.load(std::memory_order_relaxed);
    if (c) return c;
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    c = si.dwNumberOfProcessors ? (u32)si.dwNumberOfProcessors : 1u;
    s_cpus.store(c, std::memory_order_relaxed);
    return c;
}

u32 ram_budget_default_gb() {
    MEMORYSTATUSEX ms = {};
    ms.dwLength = sizeof(ms);
    if (!GlobalMemoryStatusEx(&ms) || ms.ullTotalPhys == 0) return 4;
    const u64 gb = (ms.ullTotalPhys + GiB - 1) / GiB;
    return (u32)clamp_u64(gb / 2, 2, 32);
}

void ram_budget_set_gb(u32 gb) {
    if (gb != 0) gb = clamp_u32(gb, RAM_LIMIT_MIN_GB, RAM_LIMIT_MAX_GB);
    s_limit_gb.store(gb, std::memory_order_relaxed);
}

u32 ram_budget_get_gb() {
    return s_limit_gb.load(std::memory_order_relaxed);
}

void ram_budget_set_unload_distant(bool enable) {
    s_unload_distant.store(enable, std::memory_order_relaxed);
}

bool ram_budget_unload_distant() {
    return s_unload_distant.load(std::memory_order_relaxed);
}

RamUsage ram_budget_sample(bool force) {
    const f64 now = timer_now();
    if (!force) {
        AcquireSRWLockShared(&s_sample_lock);
        const bool fresh = s_have_sample && (now - s_cached_time) < 0.200;
        const RamUsage cached = s_cached_usage;
        ReleaseSRWLockShared(&s_sample_lock);
        if (fresh) return cached;
    }

    AcquireSRWLockExclusive(&s_sample_lock);
    if (!force && s_have_sample && (now - s_cached_time) < 0.200) {
        const RamUsage cached = s_cached_usage;
        ReleaseSRWLockExclusive(&s_sample_lock);
        return cached;
    }

    RamUsage u = {};
    PROCESS_MEMORY_COUNTERS_EX pmc = {};
    pmc.cb = sizeof(pmc);
    if (K32GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS*)&pmc, sizeof(pmc))) {
        u.working_set = (u64)pmc.WorkingSetSize;
        u.private_bytes = (u64)pmc.PrivateUsage;
        u.peak_working_set = (u64)pmc.PeakWorkingSetSize;
    }
    MEMORYSTATUSEX ms = {};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        u.total_phys = ms.ullTotalPhys;
        u.avail_phys = ms.ullAvailPhys;
    }
    s_cached_usage = u;
    s_cached_time = now;
    s_have_sample = true;
    ReleaseSRWLockExclusive(&s_sample_lock);
    return u;
}

RamBudgets ram_budget_compute_for(u32 limit_gb, u32 cpus, u64 proc_bytes, u64 pool_text_bytes, u64 pool_out_bytes) {
    limit_gb = clamp_u32(limit_gb, RAM_LIMIT_MIN_GB, RAM_LIMIT_MAX_GB);
    const u32 c = cpus ? cpus : 1u;
    const u64 limit_bytes = (u64)limit_gb * GiB;

    const u64 margin = clamp_u64(limit_bytes / 16, 48 * MiB, 384 * MiB);
    const u64 target_bytes = limit_bytes > margin ? limit_bytes - margin : limit_bytes * 7 / 8;

    const u64 hyst = clamp_u64(limit_bytes / 32, 32 * MiB, 256 * MiB);
    const u64 sweep_stop_bytes = target_bytes > hyst ? target_bytes - hyst : target_bytes * 7 / 8;

    const u64 pool_bytes = pool_text_bytes > UINT64_MAX - pool_out_bytes ? UINT64_MAX : pool_text_bytes + pool_out_bytes;
    const u64 other_bytes = proc_bytes > pool_bytes ? proc_bytes - pool_bytes : 0;
    const u64 headroom = target_bytes > other_bytes ? target_bytes - other_bytes : 0;

    u64 out_budget = min_u64(min_u64(headroom / 3, limit_bytes / 4), 16 * GiB);
    if (headroom >= 48 * MiB && out_budget < 16 * MiB) out_budget = 16 * MiB;

    const u64 out_reserve = headroom > 128 * MiB ? min_u64(out_budget, 64 * MiB) : headroom / 4;
    const u64 text_budget = headroom > out_reserve ? headroom - out_reserve : 0;

    u64 worker_code_budget = 64 * MiB;
    if (limit_gb <= 1) worker_code_budget = 8 * MiB;
    else if (limit_gb <= 4) worker_code_budget = 16 * MiB;
    else if (limit_gb <= 16) worker_code_budget = 32 * MiB;

    const u32 base_an = min_u32(c, limit_gb);
    const u32 base_search = min_u32(min_u32(c, 16u), limit_gb);
    const u32 base_dc = min_u32(min_u32(c, 16u), limit_gb);

    u32 analysis_threads = base_an ? base_an : 1u;
    u32 search_threads = base_search ? base_search : 1u;
    u32 decomp_workers = base_dc ? base_dc : 1u;

    if (proc_bytes >= target_bytes) {
        analysis_threads = 1;
        search_threads = 1;
        decomp_workers = 1;
    } else if (proc_bytes >= sweep_stop_bytes) {
        analysis_threads = analysis_threads > 1 ? analysis_threads / 2 : 1;
        search_threads = search_threads > 1 ? search_threads / 2 : 1;
        decomp_workers = decomp_workers > 1 ? decomp_workers / 2 : 1;
    }

    RamBudgets b = {};
    b.limit_gb = limit_gb;
    b.limit_bytes = limit_bytes;
    b.proc_bytes = proc_bytes;
    b.target_bytes = target_bytes;
    b.sweep_stop_bytes = sweep_stop_bytes;
    b.text_budget = text_budget;
    b.out_budget = out_budget;
    b.worker_code_budget = worker_code_budget;
    b.analysis_threads = analysis_threads;
    b.search_threads = search_threads;
    b.decomp_workers = decomp_workers;
    return b;
}

RamBudgets ram_budget_compute(u64 pool_text_bytes, u64 pool_out_bytes, bool force_sample) {
    u32 gb = s_limit_gb.load(std::memory_order_relaxed);
    if (!gb) gb = ram_budget_default_gb();
    const RamUsage u = ram_budget_sample(force_sample);
    const u64 proc = u.working_set > u.private_bytes ? u.working_set : u.private_bytes;
    return ram_budget_compute_for(gb, cached_cpu_count(), proc, pool_text_bytes, pool_out_bytes);
}

u32 ram_budget_analysis_threads() {
    const u32 gb = s_limit_gb.load(std::memory_order_relaxed);
    if (!gb) return 0;
    const RamUsage u = ram_budget_sample(false);
    const u64 proc = u.working_set > u.private_bytes ? u.working_set : u.private_bytes;
    return ram_budget_compute_for(gb, cached_cpu_count(), proc, 0, 0).analysis_threads;
}

u32 ram_budget_search_threads() {
    const u32 cpus = cached_cpu_count();
    const u32 gb = s_limit_gb.load(std::memory_order_relaxed);
    if (!gb) return min_u32(cpus, 16u);
    const RamUsage u = ram_budget_sample(false);
    const u64 proc = u.working_set > u.private_bytes ? u.working_set : u.private_bytes;
    return ram_budget_compute_for(gb, cpus, proc, 0, 0).search_threads;
}

u32 ram_budget_decomp_workers() {
    const u32 cpus = cached_cpu_count();
    const u32 gb = s_limit_gb.load(std::memory_order_relaxed);
    if (!gb) return min_u32(cpus, 16u);
    const RamUsage u = ram_budget_sample(false);
    const u64 proc = u.working_set > u.private_bytes ? u.working_set : u.private_bytes;
    return ram_budget_compute_for(gb, cpus, proc, 0, 0).decomp_workers;
}

f32 ram_gb_to_slider(u32 gb) {
    gb = clamp_u32(gb, RAM_LIMIT_MIN_GB, RAM_LIMIT_MAX_GB);
    return log2f((f32)gb) / 6.0f;
}

u32 ram_slider_to_gb(f32 t) {
    if (!(t > 0.0f)) t = 0.0f;
    if (t > 1.0f) t = 1.0f;
    long v = lroundf(powf(2.0f, t * 6.0f));
    if (v < (long)RAM_LIMIT_MIN_GB) v = (long)RAM_LIMIT_MIN_GB;
    if (v > (long)RAM_LIMIT_MAX_GB) v = (long)RAM_LIMIT_MAX_GB;
    return (u32)v;
}
