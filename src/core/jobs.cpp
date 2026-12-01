#include "core/jobs.h"
#include <windows.h>

static DWORD WINAPI job_thread(void* p) {
    Job* j = (Job*)p;
    j->fn(j->arg);
    return 0;
}

static bool jobs_enabled() {
    static const bool enabled = GetEnvironmentVariableA("PG_NO_JOBS", nullptr, 0) == 0;
    return enabled;
}

void job_start(Job* j, void (*fn)(void* arg), void* arg) {
    j->fn = fn;
    j->arg = arg;
    j->thread = jobs_enabled() ? CreateThread(nullptr, 0, job_thread, j, 0, nullptr) : nullptr;
    if (!j->thread) fn(arg);
}

u32 job_threads(u32 cap) {
    if (!jobs_enabled()) return 1;
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    const u32 n = si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1;
    return n < cap ? n : cap;
}

void job_wait(Job* j) {
    if (!j->thread) return;
    WaitForSingleObject((HANDLE)j->thread, INFINITE);
    CloseHandle((HANDLE)j->thread);
    j->thread = nullptr;
}
