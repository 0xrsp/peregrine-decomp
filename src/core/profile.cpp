// Sampling thread and stack walks. The report is written by profile_report.cpp.
#include "core/profile.h"
#include "core/profile_int.h"
#include "core/timer.h"
#include <windows.h>
#include <intrin.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>

namespace {
// Function tables of a loaded module, so that nothing is asked of the loader while a thread is suspended.
struct ProfModule {
    u64 base, end;
    const RUNTIME_FUNCTION* funcs;          // .pdata, sorted by start
    u32 func_count;
};
struct ProfThread {
    DWORD id;
    u64 cycles;                             // at the last sample
};
typedef LONG(NTAPI* NtGetNextThreadFn)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, HANDLE*);

struct Sampler {
    ProfData d;
    HANDLE thread, stop;
    u32 hz;
    u64 start_ticks, start_tsc;
    u64 start_faults;
    u64 phase_ticks;
    u64 phase_faults;
    u64 phase_ws;
    SRWLOCK meta_lock;
    u32 phase_stack[16];
    u32 phase_depth;
    NtGetNextThreadFn next_thread;
    ProfModule modules[256];
    u32 module_count;
    bool modules_stale;                     // an address outside the known modules was seen
    ProfThread threads[512];
    u32 thread_count;
    volatile LONG phase;
};
}  // namespace

static Sampler s_prof;
static bool s_running;
bool g_prof_active;

static void read_modules() {
    HMODULE mods[256];
    DWORD need = 0;
    s_prof.module_count = 0;
    s_prof.modules_stale = false;
    if (!K32EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &need)) return;
    u32 n = need / (u32)sizeof(HMODULE);
    if (n > ARRAY_COUNT(mods)) n = ARRAY_COUNT(mods);
    for (u32 i = 0; i < n; ++i) {
        const u8* base = (const u8*)mods[i];
        const IMAGE_NT_HEADERS64* nt = (const IMAGE_NT_HEADERS64*)(base + ((const IMAGE_DOS_HEADER*)base)->e_lfanew);
        const IMAGE_DATA_DIRECTORY& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        s_prof.modules[s_prof.module_count++] = { (u64)base, (u64)base + nt->OptionalHeader.SizeOfImage,
                                                  (const RUNTIME_FUNCTION*)(base + dir.VirtualAddress),
                                                  dir.Size / (u32)sizeof(RUNTIME_FUNCTION) };
    }
}

static const ProfModule* find_module(u64 pc) {
    for (u32 i = 0; i < s_prof.module_count; ++i)
        if (pc >= s_prof.modules[i].base && pc < s_prof.modules[i].end) return &s_prof.modules[i];
    return nullptr;
}

static const RUNTIME_FUNCTION* find_function(const ProfModule* m, u32 rva) {
    u32 lo = 0, hi = m->func_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (m->funcs[mid].EndAddress <= rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < m->func_count && m->funcs[lo].BeginAddress <= rva ? &m->funcs[lo] : nullptr;
}

// Code addresses of a suspended thread, innermost first. Takes no lock and allocates nothing.
static u32 walk_stack(CONTEXT* c, u64* out, u32 cap) {
    u32 n = 0;
    __try {
        while (n < cap && c->Rip) {
            const ProfModule* m = find_module(c->Rip);
            if (!m) {
                s_prof.modules_stale = true;
                break;
            }
            out[n++] = c->Rip;
            const u64 sp = c->Rsp;
            // The return address of a noreturn call can lie past its function: look up the call instead.
            const RUNTIME_FUNCTION* f = find_function(m, (u32)(c->Rip - m->base) - (n > 1 ? 1 : 0));
            if (f) {
                void* handler_data;
                u64 frame;
                RtlVirtualUnwind(UNW_FLAG_NHANDLER, m->base, c->Rip, (RUNTIME_FUNCTION*)f, c, &handler_data, &frame, nullptr);
            } else {                        // leaf function
                c->Rip = *(const u64*)c->Rsp;
                c->Rsp += 8;
            }
            if (c->Rsp <= sp) break;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return n;
}

// Cycles the thread used since its last sample (all of them when it is new).
static u64 take_cycles(HANDLE h) {
    u64 now = 0;
    if (!QueryThreadCycleTime(h, &now)) return 0;
    const DWORD id = GetThreadId(h);
    for (u32 i = 0; i < s_prof.thread_count; ++i) {
        ProfThread& t = s_prof.threads[i];
        if (t.id != id) continue;
        const u64 used = now >= t.cycles ? now - t.cycles : now;    // less than before: the id was reused
        t.cycles = now;
        return used;
    }
    static u32 evict;                       // full: replace entries round robin (mostly finished threads)
    const u32 at = s_prof.thread_count < ARRAY_COUNT(s_prof.threads) ? s_prof.thread_count++ : evict++ % ARRAY_COUNT(s_prof.threads);
    s_prof.threads[at] = { id, now };
    s_prof.d.threads++;
    return now;
}

static void sample_thread(HANDLE h, DWORD tid) {
    static u64 frames[PROF_MAX_FRAMES];
    if (SuspendThread(h) == (DWORD)-1) return;
    CONTEXT c;
    c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    const bool got = GetThreadContext(h, &c) != 0;                  // also waits until the thread has really stopped
    const u64 cycles = take_cycles(h);
    const u32 n = got && cycles ? walk_stack(&c, frames, ARRAY_COUNT(frames)) : 0;
    ResumeThread(h);
    if (!cycles) return;
    ProfData& d = s_prof.d;
    u64* copy = n ? (u64*)arena_push(&d.frames, n * sizeof(u64), sizeof(u64)) : nullptr;
    ProfSample* s = (ProfSample*)arena_push(&d.samples, sizeof(ProfSample), alignof(ProfSample));
    if (!s) return;
    s->cycles = cycles;
    s->phase = (u32)s_prof.phase;
    s->tid = tid;
    if (copy) {
        memcpy(copy, frames, n * sizeof(u64));
        s->first = (u64)(copy - (const u64*)d.frames.base);
        s->count = n;
    }
    d.sample_count++;
}

static void sample_all(bool baseline) {
    const ACCESS_MASK access = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION;
    const DWORD self_tid = GetCurrentThreadId();
    HANDLE prev = nullptr, h = nullptr;
    while (s_prof.next_thread(GetCurrentProcess(), prev, access, 0, 0, &h) >= 0) {
        if (prev) CloseHandle(prev);
        prev = h;
        if (baseline) take_cycles(h);
        else {
            const DWORD tid = GetThreadId(h);
            if (tid != self_tid) sample_thread(h, tid);
        }
    }
    if (prev) CloseHandle(prev);
}

static DWORD WINAPI sampler_thread(void*) {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    HANDLE timer = CreateWaitableTimerExW(nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    HANDLE waits[2] = { s_prof.stop, timer };
    for (;;) {
        LARGE_INTEGER due;
        due.QuadPart = -(i64)(10000000 / s_prof.hz);                // relative, 100 ns units
        if (timer) SetWaitableTimer(timer, &due, 0, nullptr, nullptr, FALSE);
        const DWORD r = WaitForMultipleObjects(timer ? 2 : 1, waits, FALSE, timer ? INFINITE : 1);
        if (r == WAIT_OBJECT_0 || r == WAIT_FAILED) break;
        if (s_prof.modules_stale) read_modules();
        sample_all(false);
    }
    if (timer) CloseHandle(timer);
    return 0;
}

static void mem_snap(u64* faults, u64* ws, u64* peak_ws) {
    PROCESS_MEMORY_COUNTERS m = {};
    m.cb = sizeof(m);
    if (K32GetProcessMemoryInfo(GetCurrentProcess(), &m, sizeof(m))) {
        *faults = m.PageFaultCount;
        *ws = m.WorkingSetSize;
        if (peak_ws) *peak_ws = m.PeakWorkingSetSize;
    } else {
        *faults = 0;
        *ws = 0;
        if (peak_ws) *peak_ws = 0;
    }
}

static void close_current_phase_locked() {
    const u64 now_t = timer_ticks();
    u64 now_f = 0, now_ws = 0;
    mem_snap(&now_f, &now_ws, nullptr);
    const u32 cur = (u32)s_prof.phase;
    if (cur < s_prof.d.phase_count) {
        ProfPhaseInfo& p = s_prof.d.phases[cur];
        p.wall_ticks += now_t - s_prof.phase_ticks;
        if (now_f >= s_prof.phase_faults) p.page_faults += now_f - s_prof.phase_faults;
        p.ws_delta_bytes += (i64)now_ws - (i64)s_prof.phase_ws;
    }
    s_prof.phase_ticks = now_t;
    s_prof.phase_faults = now_f;
    s_prof.phase_ws = now_ws;
}

static u32 find_or_add_phase_locked(const char* name) {
    ProfData& d = s_prof.d;
    u32 i = 0;
    while (i < d.phase_count && strcmp(d.phases[i].name, name)) ++i;
    if (i == d.phase_count) {
        if (i == PROF_MAX_PHASES) return (u32)s_prof.phase;
        strncpy_s(d.phases[i].name, name, _TRUNCATE);
        d.phase_count++;
    }
    return i;
}

bool prof_running() { return s_running; }

bool prof_start(u32 hz) {
    if (s_running) return false;
    memset(&s_prof, 0, sizeof(s_prof));
    InitializeSRWLock(&s_prof.meta_lock);
    s_prof.hz = hz < 10 ? 10 : hz > 10000 ? 10000 : hz;
    s_prof.next_thread = (NtGetNextThreadFn)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtGetNextThread");
    if (!s_prof.next_thread || !arena_init(&s_prof.d.samples, 4 * GiB)) return false;
    if (!arena_init(&s_prof.d.frames, 64 * GiB)) {
        arena_free(&s_prof.d.samples);
        return false;
    }
    strcpy_s(s_prof.d.phases[0].name, "run");
    s_prof.d.phases[0].entries = 1;
    s_prof.d.phase_count = 1;
    read_modules();
    sample_all(true);
    s_prof.stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    s_prof.start_ticks = timer_ticks();
    s_prof.start_tsc = __rdtsc();
    s_prof.phase_ticks = s_prof.start_ticks;
    mem_snap(&s_prof.start_faults, &s_prof.phase_ws, nullptr);
    s_prof.phase_faults = s_prof.start_faults;
    s_prof.thread = CreateThread(nullptr, 0, sampler_thread, nullptr, 0, nullptr);
    s_running = s_prof.thread != nullptr;
    g_prof_active = s_running;
    return s_running;
}

void prof_phase(const char* name) {
    if (!s_running) return;
    AcquireSRWLockExclusive(&s_prof.meta_lock);
    close_current_phase_locked();
    const u32 i = find_or_add_phase_locked(name);
    s_prof.d.phases[i].entries++;
    s_prof.phase_depth = 0;
    InterlockedExchange(&s_prof.phase, (LONG)i);
    ReleaseSRWLockExclusive(&s_prof.meta_lock);
}

void prof_phase_push(const char* name) {
    if (!s_running) return;
    AcquireSRWLockExclusive(&s_prof.meta_lock);
    close_current_phase_locked();
    if (s_prof.phase_depth < ARRAY_COUNT(s_prof.phase_stack))
        s_prof.phase_stack[s_prof.phase_depth++] = (u32)s_prof.phase;
    const u32 i = find_or_add_phase_locked(name);
    s_prof.d.phases[i].entries++;
    InterlockedExchange(&s_prof.phase, (LONG)i);
    ReleaseSRWLockExclusive(&s_prof.meta_lock);
}

void prof_phase_pop() {
    if (!s_running) return;
    AcquireSRWLockExclusive(&s_prof.meta_lock);
    close_current_phase_locked();
    if (s_prof.phase_depth > 0) {
        const u32 prev = s_prof.phase_stack[--s_prof.phase_depth];
        InterlockedExchange(&s_prof.phase, (LONG)prev);
    }
    ReleaseSRWLockExclusive(&s_prof.meta_lock);
}

void prof_count_add(const char* name, u64 delta) {
    if (!s_running || !delta) return;
    AcquireSRWLockExclusive(&s_prof.meta_lock);
    ProfData& d = s_prof.d;
    u32 i = 0;
    while (i < d.counter_count && strcmp(d.counters[i].name, name)) ++i;
    if (i == d.counter_count) {
        if (i < PROF_MAX_COUNTERS) {
            strncpy_s(d.counters[i].name, name, _TRUNCATE);
            d.counters[i].value = delta;
            d.counter_count++;
        }
    } else {
        d.counters[i].value += delta;
    }
    ReleaseSRWLockExclusive(&s_prof.meta_lock);
}

bool prof_stop(const wchar_t* path, const char* what, char* err, u32 err_cap) {
    if (!s_running) {
        snprintf(err, err_cap, "the profiler is not running");
        return false;
    }
    g_prof_active = false;
    SetEvent(s_prof.stop);
    WaitForSingleObject(s_prof.thread, INFINITE);
    CloseHandle(s_prof.thread);
    CloseHandle(s_prof.stop);
    s_running = false;
    close_current_phase_locked();
    u64 end_faults = 0, end_ws = 0, peak_ws = 0;
    mem_snap(&end_faults, &end_ws, &peak_ws);
    ProfData& d = s_prof.d;
    d.hz = s_prof.hz;
    d.tick_ms = timer_tick_seconds() * 1000.0;
    d.wall_ms = (f64)(timer_ticks() - s_prof.start_ticks) * d.tick_ms;
    d.ms_per_cycle = d.wall_ms / (f64)(__rdtsc() - s_prof.start_tsc);      // thread cycle times count at the TSC rate
    d.total_faults = end_faults >= s_prof.start_faults ? end_faults - s_prof.start_faults : 0;
    d.peak_ws_bytes = peak_ws;
    const bool ok = prof_report(&d, path, what, err, err_cap);
    arena_free(&d.samples);
    arena_free(&d.frames);
    return ok;
}
