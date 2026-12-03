#include "core/jobs.h"
#include "core/crash.h"
#include "core/ram_budget.h"
#include <windows.h>
#include <atomic>

// Workers are kept once started: a job is handed to an idle one (or a new one when all are busy, e.g. jobs that start
// jobs), so short parallel passes don't pay thread creation and the loader's per-thread attach / detach.
namespace {
struct JobWorker {
    HANDLE go, done;                    // auto-reset: a job was handed over / the job finished
    Job* job;
    JobWorker* next_idle;
};
}  // namespace

static SRWLOCK s_lock = SRWLOCK_INIT;
static JobWorker* s_idle;
static std::atomic<u32> s_active_jobs{0};

static DWORD WINAPI worker_main(void* p) {
#ifdef PG_CRASH_REPORT
    crash_thread_init(L"job-worker");
#endif
    JobWorker* w = (JobWorker*)p;
    for (;;) {
        WaitForSingleObject(w->go, INFINITE);
        Job* j = w->job;
        j->fn(j->arg);
        s_active_jobs.fetch_sub(1, std::memory_order_release);
        SetEvent(w->done);
    }
}

static JobWorker* new_worker() {
    JobWorker* w = (JobWorker*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(JobWorker));
    if (!w) return nullptr;
    w->go = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    w->done = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    HANDLE t = w->go && w->done ? CreateThread(nullptr, 0, worker_main, w, 0, nullptr) : nullptr;
    if (!t) {
        if (w->go) CloseHandle(w->go);
        if (w->done) CloseHandle(w->done);
        HeapFree(GetProcessHeap(), 0, w);
        return nullptr;
    }
    CloseHandle(t);                     // the worker lives until the process ends
    return w;
}

static bool jobs_enabled() {
    static const bool enabled = GetEnvironmentVariableA("PG_NO_JOBS", nullptr, 0) == 0;
    return enabled;
}

static void job_start_impl(Job* j, void (*fn)(void* arg), void* arg, bool honor_budget) {
    j->fn = fn;
    j->arg = arg;
    j->thread = nullptr;
    if (!jobs_enabled()) { fn(arg); return; }
    const u32 budget = honor_budget ? ram_budget_analysis_threads() : 0u;
    if (budget == 1) { fn(arg); return; }
    if (budget > 1) {
        u32 cur = s_active_jobs.load(std::memory_order_relaxed);
        for (;;) {
            if (cur >= budget - 1) { fn(arg); return; }
            if (s_active_jobs.compare_exchange_weak(cur, cur + 1, std::memory_order_acquire, std::memory_order_relaxed))
                break;
        }
    } else {
        s_active_jobs.fetch_add(1, std::memory_order_relaxed);
    }
    AcquireSRWLockExclusive(&s_lock);
    JobWorker* w = s_idle;
    if (w) s_idle = w->next_idle;
    ReleaseSRWLockExclusive(&s_lock);
    if (!w) w = new_worker();
    if (!w) {
        s_active_jobs.fetch_sub(1, std::memory_order_relaxed);
        fn(arg);
        return;
    }
    w->job = j;
    j->thread = w;
    SetEvent(w->go);
}

void job_start(Job* j, void (*fn)(void* arg), void* arg) { job_start_impl(j, fn, arg, true); }
void job_start_raw(Job* j, void (*fn)(void* arg), void* arg) { job_start_impl(j, fn, arg, false); }

u32 job_threads_raw(u32 cap) {
    if (!jobs_enabled()) return 1;
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    u32 n = si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1;
    if (cap < n) n = cap;
    return n;
}

u32 job_threads(u32 cap) {
    u32 n = job_threads_raw(cap);
    if (n <= 1) return n;
    const u32 budget = ram_budget_analysis_threads();
    if (budget && budget < n) n = budget;
    return n;
}

void job_wait(Job* j) {
    if (!j->thread) return;
    JobWorker* w = (JobWorker*)j->thread;
    WaitForSingleObject(w->done, INFINITE);
    j->thread = nullptr;
    AcquireSRWLockExclusive(&s_lock);
    w->next_idle = s_idle;
    s_idle = w;
    ReleaseSRWLockExclusive(&s_lock);
}

namespace {
struct ForWork {
    void (*fn)(void* arg, u32 lo, u32 hi);
    void* arg;
    u32 n, block, blocks;
    volatile LONG next;
};
}  // namespace

static void for_worker(void* p) {
    ForWork* w = (ForWork*)p;
    for (u32 b; (b = (u32)InterlockedIncrement(&w->next) - 1) < w->blocks;) {
        const u32 lo = b * w->block;
        w->fn(w->arg, lo, w->n - lo < w->block ? w->n : lo + w->block);
    }
}

void job_for(u32 n, u32 block, u32 cap, void (*fn)(void* arg, u32 lo, u32 hi), void* arg) {
    if (!n) return;
    if (!block) block = 1;
    ForWork w = { fn, arg, n, block, (u32)(((u64)n + block - 1) / block), 0 };
    constexpr u32 MAX_JOBS = 64;
    u32 t = job_threads(cap < MAX_JOBS ? cap : MAX_JOBS);
    if (t > w.blocks) t = w.blocks;
    Job jobs[MAX_JOBS];
    for (u32 i = 1; i < t; ++i) job_start(&jobs[i], for_worker, &w);
    for_worker(&w);
    for (u32 i = 1; i < t; ++i) job_wait(&jobs[i]);
}
