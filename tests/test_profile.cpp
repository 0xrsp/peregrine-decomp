// Sampling profiler (core/profile.h) and the TOON writer / reader it and `bench` use (core/toon.h).
#include "test.h"
#include "zc/file.h"
#include "core/profile.h"
#include "zc/timer.h"
#include "core/toon.h"
#include <windows.h>
#include <stdlib.h>
#include <string.h>

static void temp_file(const wchar_t* name, wchar_t* out, u32 cap) {
    wchar_t dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf_s(out, cap, L"%spg_%lu_%s", dir, GetCurrentProcessId(), name);
}

TEST(test_toon, "toon round trip") {
    wchar_t path[MAX_PATH + 64];
    temp_file(L"t.toon", path, ARRAY_COUNT(path));
    FILE* f = nullptr;
    CHECK(_wfopen_s(&f, path, L"wb") == 0);
    if (!f) return;
    const char* const names[] = { "plain", "std::pair<a,b>", "quote\" back\\slash", "12", "", "true", "a b" };
    toon_str(f, 0, "title", "x: y");
    toon_table(f, 0, "rows", (u32)ARRAY_COUNT(names), "name,ms");
    for (u32 i = 0; i < ARRAY_COUNT(names); ++i) {
        ToonRow r = toon_row(f, 1);
        toon_cell_str(&r, names[i]);
        toon_cell_num(&r, i + 0.25);
        toon_row_end(&r);
    }
    fclose(f);

    ToonReader r;
    char err[256], text[64];
    char* buf = toon_read_file(path, &r, err, sizeof(err));
    CHECKF(buf != nullptr, "%s", err);
    if (!buf) return;
    const char *s, *e;
    u32 indent;
    ToonLine l;
    CHECK(toon_next_line(&r, &s, &e, &indent) && toon_parse_key(s, e, &l) && !strcmp(l.key, "title") && !l.array);
    toon_decode(l.value, l.value_end, text, sizeof(text));
    CHECK(!strcmp(text, "x: y"));
    CHECK(toon_next_line(&r, &s, &e, &indent) && toon_parse_key(s, e, &l));
    CHECK(l.array && l.count == ARRAY_COUNT(names) && l.field_count == 2 && !strcmp(l.fields[1], "ms"));
    for (u32 i = 0; i < ARRAY_COUNT(names); ++i) {
        char c[3][TOON_CELL];
        CHECK(toon_next_line(&r, &s, &e, &indent) && indent == 2);
        CHECK(toon_split(s, e, c, 3) == 2);
        CHECKF(!strcmp(c[0], names[i]), "'%s' read back as '%s'", names[i], c[0]);
        CHECK(atof(c[1]) == i + 0.25);
    }
    CHECK(!toon_next_line(&r, &s, &e, &indent));
    toon_free_file(buf);
    DeleteFileW(path);
}

static volatile u64 s_sink;
// CPU seconds of this thread: on a loaded machine (parallel tests) the wall time stretches, the CPU charged doesn't.
static void burn(f64 seconds) {
    const f64 end = thread_cpu_ms() + seconds * 1000.0;
    while (thread_cpu_ms() < end)
        for (u32 i = 0; i < 1000; ++i) s_sink = s_sink * 31 + i;
}

static DWORD WINAPI idle_thread(void* ev) {
    WaitForSingleObject((HANDLE)ev, INFINITE);
    return 0;
}

// A busy thread is charged about its CPU time, a waiting one nothing; phases and the tree add up.
TEST(test_profile, "sampling profiler") {
    wchar_t path[MAX_PATH + 64];
    temp_file(L"p.toon", path, ARRAY_COUNT(path));
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE th = CreateThread(nullptr, 0, idle_thread, ev, 0, nullptr);
    CHECK(prof_start(1000));
    CHECK(!prof_start(1000));
    prof_phase("first");
    burn(0.1);
    {
        ProfScope ps("nested");
        burn(0.05);
        prof_count("cache_hits", 42);
    }
    prof_phase("second");
    burn(0.1);
    char err[256] = "";
    CHECKF(prof_stop(path, "test", err, sizeof(err)), "%s", err);
    CHECK(!prof_running());
    CHECK(!prof_stop(path, "test", err, sizeof(err)));
    SetEvent(ev);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    CloseHandle(ev);

    ToonReader r;
    char* buf = toon_read_file(path, &r, err, sizeof(err));
    CHECKF(buf != nullptr, "%s", err);
    if (!buf) return;
    f64 cpu = 0, tree = 0;
    u32 roots = 0;
    bool saw_cat = false, saw_counter = false, saw_nested = false;
    char table[64] = "";
    const char *s, *e;
    u32 indent;
    while (toon_next_line(&r, &s, &e, &indent)) {
        ToonLine l;
        if (!indent) {
            CHECK(toon_parse_key(s, e, &l));
            strcpy_s(table, l.array ? l.key : "");
            if (!strcmp(l.key, "cpu_ms")) cpu = atof(l.value);
            continue;
        }
        char c[12][TOON_CELL];
        const u32 n = toon_split(s, e, c, 12);
        if (!strcmp(table, "phases") && n >= 10 && !strcmp(c[0], "nested")) saw_nested = atof(c[1]) > 10.0;
        if (!strcmp(table, "categories") && n == 4) saw_cat = true;
        if (!strcmp(table, "counters") && n == 2 && !strcmp(c[0], "cache_hits") && atof(c[1]) == 42.0) saw_counter = true;
        if (strcmp(table, "tree")) continue;
        CHECK(n == 4);
        if (strcmp(c[0], "0")) continue;
        ++roots;
        tree += atof(c[1]);
    }
    toon_free_file(buf);
    DeleteFileW(path);
    CHECK(saw_nested);
    CHECK(saw_cat);
    CHECK(saw_counter);
    CHECKF(cpu > 80 && cpu < 500, "%.1f ms of CPU sampled, expected about 250", cpu);       // loaded machines get less
    CHECKF(roots >= 3 && tree > cpu * 0.9 && tree < cpu * 1.01, "%u roots, %.1f ms in the tree, %.1f ms sampled", roots, tree, cpu);
}
