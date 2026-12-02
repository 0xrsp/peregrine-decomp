// A poor man's sampling profiler for corpus runs (docs/notes/mg-harden.md): with HD_PROFILE=<file>, a thread suspends
// the main thread every millisecond, unwinds its stack (x64 unwind data, RtlVirtualUnwind) and writes one line per
// sample: the frames as exe-relative RVAs in hex, innermost first. tools/hd_prof.py symbolizes them with
// llvm-symbolizer (build with debug info: see the notes) and prints self / inclusive tops.
#include "test.h"
#include <windows.h>
#include <stdio.h>

namespace {

HANDLE s_target, s_thread;
FILE* s_out;
volatile LONG s_stop;
u64 s_base, s_end;

DWORD WINAPI prof_main(void*) {
    CONTEXT ctx;
    // Sleep(1) wakes every ~15.6 ms at the default timer resolution; a high-resolution waitable timer gives ~1 ms.
    HANDLE timer = CreateWaitableTimerExW(nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    while (!s_stop) {
        LARGE_INTEGER due;
        due.QuadPart = -10000;                          // 1 ms, relative
        if (timer && SetWaitableTimer(timer, &due, 0, nullptr, nullptr, FALSE)) WaitForSingleObject(timer, INFINITE);
        else Sleep(1);
        if (SuspendThread(s_target) == (DWORD)-1) continue;
        ctx = {};
        ctx.ContextFlags = CONTEXT_FULL;
        u64 frames[32];
        u32 n = 0;
        if (GetThreadContext(s_target, &ctx)) {
            for (u32 depth = 0; depth < 32 && ctx.Rip; ++depth) {
                if (ctx.Rip >= s_base && ctx.Rip < s_end) frames[n++] = ctx.Rip - s_base;
                DWORD64 image = 0;
                PRUNTIME_FUNCTION fn = RtlLookupFunctionEntry(ctx.Rip, &image, nullptr);
                if (!fn) {                                  // leaf: return address at rsp
                    if (!ctx.Rsp) break;
                    ctx.Rip = *(const DWORD64*)ctx.Rsp;
                    ctx.Rsp += 8;
                    continue;
                }
                void* handler_data = nullptr;
                DWORD64 establisher = 0;
                RtlVirtualUnwind(UNW_FLAG_NHANDLER, image, ctx.Rip, fn, &ctx, &handler_data, &establisher, nullptr);
            }
        }
        ResumeThread(s_target);
        for (u32 i = 0; i < n; ++i) fprintf(s_out, i ? " %llx" : "%llx", (unsigned long long)frames[i]);
        if (n) fputc('\n', s_out);
    }
    if (timer) CloseHandle(timer);
    return 0;
}

}  // namespace

void hd_prof_start() {
    char path[1024];
    const DWORD n = GetEnvironmentVariableA("HD_PROFILE", path, sizeof(path));
    if (!n || n >= sizeof(path) || s_out) return;
    s_out = fopen(path, "w");
    if (!s_out) return;
    const HMODULE exe = GetModuleHandleW(nullptr);
    const IMAGE_NT_HEADERS* nt = (const IMAGE_NT_HEADERS*)((const u8*)exe + ((const IMAGE_DOS_HEADER*)exe)->e_lfanew);
    s_base = (u64)exe;
    s_end = s_base + nt->OptionalHeader.SizeOfImage;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &s_target, 0, FALSE, DUPLICATE_SAME_ACCESS);
    s_thread = CreateThread(nullptr, 256 * 1024, prof_main, nullptr, 0, nullptr);
    if (s_thread) SetThreadPriority(s_thread, THREAD_PRIORITY_HIGHEST);
}

void hd_prof_stop() {
    if (!s_out) return;
    InterlockedExchange(&s_stop, 1);
    WaitForSingleObject(s_thread, INFINITE);
    fclose(s_out);
    s_out = nullptr;
}
