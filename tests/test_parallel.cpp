// Parallel test runs: every test in a process of its own (`peregrine-tests --run-test <index>`), N at a time. The tests
// share counters, environment variables and the fuzz watchdog, so threads inside one process are not an option; a
// process per test also turns a crash into one failed test. Output is captured and printed in table order.
#include "test.h"
#include "core/vec.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Last line a child prints; without it the test didn't finish.
static const char RESULT_TAG[] = "@@test-result ";

namespace {
struct ParTest {
    const char* name;
    Vec<char> out;              // captured stdout + stderr, zero-terminated once finished
    u32 checks, failures;
    u32 ms;
    HANDLE done;                // event: the fields above are final
};

struct ParRun {
    ParTest* tests;
    const u32* index;           // position in `tests` -> index for --run-test
    u32 count;
    volatile LONG next;
    HANDLE job;                 // kills the children when the runner goes away
    SRWLOCK spawn_lock;         // a child must not inherit the pipe ends of another one being started
    wchar_t exe[MAX_PATH];
};
}  // namespace

void par_child_result() {
    printf("\n%s%u %u\n", RESULT_TAG, g_checks, g_failures);
    fflush(stdout);
}

static bool par_spawn(ParRun* r, u32 index, HANDLE* process, HANDLE* read_end) {
    AcquireSRWLockExclusive(&r->spawn_lock);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), nullptr, TRUE };
    HANDLE rd = nullptr, wr = nullptr;
    bool ok = CreatePipe(&rd, &wr, &sa, 0);
    if (ok) {
        SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
        wchar_t cmd[MAX_PATH + 64];
        swprintf(cmd, ARRAY_COUNT(cmd), L"\"%ls\" --run-test %u%ls", r->exe, index, g_verbose ? L" -v" : L"");
        STARTUPINFOW si = {};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = si.hStdError = wr;
        PROCESS_INFORMATION pi = {};
        ok = CreateProcessW(nullptr, cmd, nullptr, nullptr, TRUE, CREATE_SUSPENDED, nullptr, nullptr, &si, &pi);
        if (ok) {
            if (r->job) AssignProcessToJobObject(r->job, pi.hProcess);
            ResumeThread(pi.hThread);
            CloseHandle(pi.hThread);
            *process = pi.hProcess;
            *read_end = rd;
        } else {
            CloseHandle(rd);
        }
        CloseHandle(wr);
    }
    ReleaseSRWLockExclusive(&r->spawn_lock);
    return ok;
}

// Takes the result line off the end of the output. A missing one (crash, hang watchdog, exit()) is a failure.
static void par_parse_result(ParTest* t, u32 exit_code) {
    vec_push(&t->out, '\0');
    char* tag = nullptr;
    for (char* p = t->out.data; (p = strstr(p, RESULT_TAG)) != nullptr; ++p) tag = p;
    if (tag && sscanf_s(tag + sizeof(RESULT_TAG) - 1, "%u %u", &t->checks, &t->failures) == 2) {
        if (tag > t->out.data && tag[-1] == '\n') --tag;
        *tag = 0;
        if (exit_code == (t->failures ? 1u : 0u)) return;
    }
    char msg[96];
    snprintf(msg, sizeof(msg), "  FAIL the test process ended with code 0x%X\n", exit_code);
    t->out.count = (u32)strlen(t->out.data);
    for (const char* c = msg; *c; ++c) vec_push(&t->out, *c);
    vec_push(&t->out, '\0');
    ++t->failures;
}

static DWORD WINAPI par_worker(void* param) {
    ParRun* r = (ParRun*)param;
    for (;;) {
        const u32 i = (u32)InterlockedIncrement(&r->next) - 1;
        if (i >= r->count) return 0;
        ParTest* t = &r->tests[i];
        const u64 t0 = GetTickCount64();
        HANDLE process, rd;
        u32 exit_code = 0;
        if (par_spawn(r, r->index[i], &process, &rd)) {
            char buf[4096];
            DWORD n;
            while (ReadFile(rd, buf, sizeof(buf), &n, nullptr) && n)
                for (DWORD k = 0; k < n; ++k)
                    if (buf[k] != '\r' && buf[k]) vec_push(&t->out, buf[k]);
            CloseHandle(rd);
            WaitForSingleObject(process, INFINITE);
            DWORD code = ~0u;
            GetExitCodeProcess(process, &code);
            CloseHandle(process);
            exit_code = code;
        } else {
            exit_code = GetLastError();
        }
        par_parse_result(t, exit_code);
        t->ms = (u32)(GetTickCount64() - t0);
        SetEvent(t->done);
    }
}

u32 par_default_jobs() {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    const u32 n = si.dwNumberOfProcessors / 2;      // analysis starts threads of its own
    return n < 1 ? 1 : n > 8 ? 8 : n;
}

void par_run(const char* const* names, const u32* index, u32 count, u32 jobs) {
    static ParRun r;
    r.index = index;
    r.count = count;
    r.tests = (ParTest*)calloc(count, sizeof(ParTest));
    if (!r.tests) { check_failed(__FILE__, __LINE__, "out of memory"); return; }
    GetModuleFileNameW(nullptr, r.exe, ARRAY_COUNT(r.exe));
    r.job = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = {};
    li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (r.job) SetInformationJobObject(r.job, JobObjectExtendedLimitInformation, &li, sizeof(li));
    for (u32 i = 0; i < count; ++i) {
        r.tests[i].name = names[i];
        r.tests[i].done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }
    const u64 t0 = GetTickCount64();
    u32 started = 0;
    for (u32 i = 0; i < jobs; ++i)
        if (HANDLE h = CreateThread(nullptr, 0, par_worker, &r, 0, nullptr)) { CloseHandle(h); ++started; }
    if (!started) par_worker(&r);

    u64 sum = 0;
    for (u32 i = 0; i < count; ++i) {
        ParTest* t = &r.tests[i];
        WaitForSingleObject(t->done, INFINITE);
        fputs(t->out.data, stdout);
        fflush(stdout);
        g_checks += t->checks;
        g_failures += t->failures;
        sum += t->ms;
        vec_free(&t->out);
        CloseHandle(t->done);
    }
    printf("\n%u tests, %u at a time: %.1f s (%.1f s summed). Slowest:\n", count, jobs, (f64)(GetTickCount64() - t0) / 1000.0, (f64)sum / 1000.0);
    for (u32 k = 0; k < 8 && k < count; ++k) {
        u32 best = 0;
        for (u32 i = 1; i < count; ++i)
            if (r.tests[i].ms > r.tests[best].ms) best = i;
        printf("  %6.1f s  %s\n", (f64)r.tests[best].ms / 1000.0, r.tests[best].name);
        r.tests[best].ms = 0;
    }
    // The failures again: in a long log they are easy to miss.
    for (u32 i = 0; i < count; ++i)
        if (r.tests[i].failures) printf("  FAILED  %s (%u)\n", r.tests[i].name, r.tests[i].failures);
    if (r.job) CloseHandle(r.job);
    free(r.tests);
}
