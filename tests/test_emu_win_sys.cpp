// Windows sandbox system-call layer (src/emu/win/sys.h): VFS, registry hive, handle / wait semantics, memory, sections
// and image mapping, files, console, process / system / token information. Handlers are called directly with their
// arguments placed like the syscall stub leaves them (r10 rdx r8 r9, then the stack), guest memory from a scratch area.
#include "test.h"
#include "emu_win_expect.h"
#include "core/arena.h"
#include "core/file.h"
#include "emu/emu.h"
#include "emu/win/sys.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

namespace {

constexpr u64 SCRATCH = 0x10000000, SCRATCH_SIZE = 4 * MiB;
constexpr u64 STACK = 0x20000000, STACK_SIZE = 256 * KiB;

struct SysT {
    Emu e;
    WinProcess p;
    u64 next;           // scratch bump pointer
};

// A thread in the bring-up's tables (WinThread + WinThreadBoot), as win_thread_create leaves it, without a stack.
void add_thread(SysT* t, u32 tid) {
    WinThread* th = vec_push(&t->p.threads);
    th->tid = tid;
    th->state = WIN_THREAD_READY;
    WinThreadBoot* tb = vec_push(&t->p.boot->tb);
    tb->timeout_status = WIN_STATUS_TIMEOUT;
}

// A process with the bring-up's bookkeeping (WinBoot: clock, wait records) but no images: the handlers run as in a
// sandboxed process, the scheduler is played by the test.
bool sys_setup(SysT* t, const WinSysConfig* cfg = nullptr) {
    memset(&t->p, 0, sizeof(t->p));
    if (!emu_init(&t->e, nullptr)) return false;
    t->p.emu = &t->e;
    t->p.pid = 0x1A4;
    t->p.peb = 0x7FF7FFFF0000ull;
    t->p.boot = (WinBoot*)calloc(1, sizeof(WinBoot));
    if (!t->p.boot) return false;
    t->p.boot->start_time = 134116992000000000ull;
    t->p.boot->next_tid = 0x1AC;
    add_thread(t, 0x1A8);
    t->p.threads.data[0].state = WIN_THREAD_RUNNING;
    t->p.cur = 0;
    if (!win_sys_init(&t->p, cfg)) return false;
    if (emu_mem_map(&t->e.mem, SCRATCH, SCRATCH_SIZE, EMU_PROT_RW) != EMU_MEM_OK) return false;
    if (emu_mem_map(&t->e.mem, STACK, STACK_SIZE, EMU_PROT_RW) != EMU_MEM_OK) return false;
    t->e.cpu.gpr[EMU_RSP] = STACK + STACK_SIZE - 0x1000;
    t->e.cpu.rip = 0x1000;
    t->next = SCRATCH;
    return true;
}

void sys_teardown(SysT* t) {
    win_sys_free(&t->p);
    if (WinBoot* b = t->p.boot) {
        vec_free(&b->tb);
        vec_free(&b->modules);
        free(b);
        t->p.boot = nullptr;
    }
    win_handles_free(&t->p);
    vec_free(&t->p.threads);
    emu_free(&t->e);
}

u32 sys_call(SysT* t, const char* name, u32 n, const u64* a) {
    const WinSyscallFn fn = win_syscall_find(name);
    if (!fn) {
        printf("  no handler for %s\n", name);
        return 0xDEADDEAD;
    }
    EmuCpu& c = t->e.cpu;
    const EmuGpr regs[4] = { EMU_R10, EMU_RDX, EMU_R8, EMU_R9 };
    for (u32 i = 0; i < 4; ++i) c.gpr[regs[i]] = i < n ? a[i] : 0;
    for (u32 i = 4; i < n; ++i) emu_mem_poke(&t->e.mem, c.gpr[EMU_RSP] + 0x28 + 8 * (u64)(i - 4), &a[i], 8);
    WinSyscall sc = {};
    sc.proc = &t->p;
    sc.thread = &t->p.threads.data[t->p.cur];
    sc.e = &t->e;
    sc.name = name;
    t->e.stop_pending = 0;
    return fn(&sc);
}

template <class... A> u32 sys(SysT* t, const char* name, A... a) {
    const u64 v[] = { (u64)a..., 0 };
    return sys_call(t, name, sizeof...(a), v);
}

u64 galloc(SysT* t, u64 size) {
    const u64 va = t->next;
    t->next = (t->next + size + 15) & ~15ull;
    return va;
}

u64 gput(SysT* t, const void* data, u32 size) {
    const u64 va = galloc(t, size);
    emu_mem_poke(&t->e.mem, va, data, size);
    return va;
}

u64 gu64(SysT* t, u64 va) {
    u64 v = 0;
    emu_mem_peek(&t->e.mem, va, &v, 8);
    return v;
}

u32 gu32(SysT* t, u64 va) {
    u32 v = 0;
    emu_mem_peek(&t->e.mem, va, &v, 4);
    return v;
}

void gset64(SysT* t, u64 va, u64 v) { emu_mem_poke(&t->e.mem, va, &v, 8); }

u64 gustr(SysT* t, const wchar_t* s) {
    const u32 n = (u32)wcslen(s);
    const u64 buf = gput(t, s, (n + 1) * 2);
    struct { u16 len, max; u32 pad; u64 buf; } us = { (u16)(n * 2), (u16)(n * 2 + 2), 0, buf };
    return gput(t, &us, sizeof(us));
}

u64 goa(SysT* t, const wchar_t* name, u64 root = 0, u32 attrs = 0x40) {
    struct { u32 len, pad; u64 root, name; u32 attrs, pad2; u64 sd, qos; } oa = { 0x30, 0, root, name ? gustr(t, name) : 0, attrs, 0, 0, 0 };
    return gput(t, &oa, sizeof(oa));
}

// NtCreateFile wrapper: returns status, handle in *h.
u32 create_file(SysT* t, const wchar_t* path, u32 access, u32 disposition, u32 options, u64* h) {
    const u64 ph = galloc(t, 8), iosb = galloc(t, 16);
    const u32 st = sys(t, "NtCreateFile", ph, access, goa(t, path), iosb, 0, 0x80, 7, disposition, options, 0, 0);
    *h = gu64(t, ph);
    return st;
}

}  // namespace

TEST(test_emu_win_vfs, "emu: win VFS") {
    WinVfs* v = win_vfs_create();
    CHECK(v);
    if (!v) return;
    win_vfs_set_now(v, 1000);
    const u32 d = win_vfs_mkdir(v, L"C:\\Users\\user\\Desktop");
    CHECK(d && win_vfs_lookup(v, L"\\??\\c:\\users\\USER\\desktop", 25) == d);
    const char hello[] = "hello";
    const u32 f = win_vfs_add_file(v, L"C:\\Users\\user\\Desktop\\a.txt", hello, 5);
    CHECK(f);
    // the same node through every path form
    const wchar_t* forms[] = { L"C:\\Users\\user\\Desktop\\a.txt", L"\\??\\C:\\Users\\user\\Desktop\\A.TXT",
                               L"\\\\?\\C:\\Users\\user\\Desktop\\a.txt", L"\\Device\\HarddiskVolume3\\Users\\user\\Desktop\\a.txt",
                               L"\\DosDevices\\C:/Users/user/./Desktop/../Desktop/a.txt", L"\\GLOBAL??\\C:\\Users\\user\\Desktop\\a.txt" };
    for (const wchar_t* p : forms) CHECKF(win_vfs_lookup(v, p, (u32)wcslen(p)) == f, "%ls", p);
    u32 st;
    CHECK(!win_vfs_lookup_at(v, 0, L"C:\\Nope\\a.txt", 13, &st) && st == WIN_STATUS_OBJECT_PATH_NOT_FOUND);
    CHECK(!win_vfs_lookup_at(v, 0, L"C:\\Users\\b.txt", 14, &st) && st == WIN_STATUS_OBJECT_NAME_NOT_FOUND);
    CHECK(!win_vfs_lookup_at(v, 0, L"C:\\Users\\b*.txt", 15, &st) && st == WIN_STATUS_OBJECT_NAME_INVALID);
    CHECK(!win_vfs_lookup_at(v, 0, L"C:\\Users\\user\\Desktop\\a.txt\\x", 29, &st) && st == WIN_STATUS_OBJECT_PATH_NOT_FOUND);
    // relative to a directory node
    CHECK(win_vfs_lookup_at(v, d, L"a.txt", 5, &st) == f);

    // dispositions
    u32 node, action;
    const wchar_t* b = L"C:\\Users\\user\\Desktop\\b.txt";
    const u32 bl = (u32)wcslen(b);
    CHECK(win_vfs_open(v, b, bl, WIN_FILE_OPEN, 0, &node, &action) == WIN_STATUS_OBJECT_NAME_NOT_FOUND);
    CHECK(win_vfs_open(v, b, bl, WIN_FILE_CREATE, 0, &node, &action) == 0 && action == WIN_FILE_CREATED);
    const u32 bn = node;
    CHECK(win_vfs_open(v, b, bl, WIN_FILE_CREATE, 0, &node, &action) == WIN_STATUS_OBJECT_NAME_COLLISION);
    CHECK(win_vfs_open(v, b, bl, WIN_FILE_OPEN_IF, 0, &node, &action) == 0 && node == bn && action == WIN_FILE_OPENED);
    CHECK(win_vfs_open(v, b, bl, WIN_FILE_OPEN, WIN_FILE_DIRECTORY_FILE, &node, &action) == WIN_STATUS_NOT_A_DIRECTORY);
    CHECK(win_vfs_open(v, L"C:\\Users", 8, WIN_FILE_OPEN, WIN_FILE_NON_DIRECTORY_FILE, &node, &action) == WIN_STATUS_FILE_IS_A_DIRECTORY);

    // read / write with offsets, holes, truncation
    u32 put, got;
    char buf[64];
    CHECK(win_vfs_write(v, bn, 4, "xyz", 3, &put) == 0 && put == 3);
    WinVfsInfo info;
    CHECK(win_vfs_query(v, bn, &info) == 0 && info.size == 7 && !info.is_dir);
    CHECK(win_vfs_read(v, bn, 0, buf, sizeof(buf), &got) == 0 && got == 7 && !memcmp(buf, "\0\0\0\0xyz", 7));
    CHECK(win_vfs_read(v, bn, 7, buf, 4, &got) == WIN_STATUS_END_OF_FILE && got == 0);
    CHECK(win_vfs_set_size(v, bn, 5) == 0 && win_vfs_query(v, bn, &info) == 0 && info.size == 5);
    CHECK(win_vfs_open(v, b, bl, WIN_FILE_OVERWRITE_IF, 0, &node, &action) == 0 && action == WIN_FILE_OVERWRITTEN);
    CHECK(win_vfs_query(v, bn, &info) == 0 && info.size == 0);

    // listing order is creation order; rename / delete
    wchar_t name[64];
    CHECK(win_vfs_enum(v, d, 0, name, 64, &info) == 0 && !wcscmp(name, L"a.txt") && info.size == 5);
    CHECK(win_vfs_enum(v, d, 1, name, 64, nullptr) == 0 && !wcscmp(name, L"b.txt"));
    CHECK(win_vfs_enum(v, d, 2, name, 64, nullptr) == WIN_STATUS_NO_MORE_ENTRIES);
    CHECK(win_vfs_rename(v, bn, L"C:\\Users\\user\\Desktop\\a.txt", 27, false) == WIN_STATUS_OBJECT_NAME_COLLISION);
    CHECK(win_vfs_rename(v, bn, L"C:\\Users\\user\\c.txt", 19, false) == 0);
    wchar_t path[260];
    CHECK(win_vfs_path(v, bn, path, 260) && !wcscmp(path, L"C:\\Users\\user\\c.txt"));
    CHECK(win_vfs_rename(v, bn, L"C:\\Users\\user\\Desktop\\a.txt", 27, true) == 0);
    CHECK(win_vfs_lookup(v, L"C:\\Users\\user\\Desktop\\a.txt", 27) == bn);
    CHECK(win_vfs_delete(v, d) == WIN_STATUS_DIRECTORY_NOT_EMPTY);
    CHECK(win_vfs_delete(v, bn) == 0 && !win_vfs_lookup(v, L"C:\\Users\\user\\Desktop\\a.txt", 27));
    CHECK(win_vfs_open(v, L"C:\\New", 6, WIN_FILE_CREATE, WIN_FILE_DIRECTORY_FILE, &node, &action) == 0);
    CHECK(win_vfs_query(v, node, &info) == 0 && info.is_dir);
    CHECK(win_vfs_open(v, L"D:\\x", 4, WIN_FILE_CREATE, 0, &node, &action) == WIN_STATUS_OBJECT_PATH_NOT_FOUND);
    // created through a rewritten prefix (the name lives in a temporary buffer while the path is walked)
    const wchar_t* dev = L"\\Device\\HarddiskVolume3\\Users\\user\\Desktop\\dev.txt";
    CHECK(win_vfs_open(v, dev, (u32)wcslen(dev), WIN_FILE_CREATE, 0, &node, &action) == 0);
    CHECK(win_vfs_path(v, node, path, 260) && !wcscmp(path, L"C:\\Users\\user\\Desktop\\dev.txt"));

    // change log: b.txt created + written + renamed + deleted (original a.txt replaced -> deleted), C:\New created
    CHECK(win_vfs_changed_count(v) >= 3);
    bool saw_new = false, saw_deleted = false;
    for (u32 i = 0; i < win_vfs_changed_count(v); ++i) {
        WinVfsReport r;
        CHECK(win_vfs_report_at(v, i, &r));
        if (!wcscmp(r.path, L"C:\\New")) saw_new = (r.change & WIN_VFS_CREATED) && r.exists;
        if (r.node == bn) saw_deleted = (r.change & WIN_VFS_DELETED) && !r.exists && (r.change & WIN_VFS_CREATED);
    }
    CHECK(saw_new && saw_deleted);

    // host read-through (System32): read-only, contents on demand
    wchar_t sysdir[MAX_PATH];
    if (GetSystemDirectoryW(sysdir, MAX_PATH)) {
        const u32 s32 = win_vfs_add_host_dir(v, L"C:\\Windows\\System32", sysdir);
        CHECK(s32);
        const u32 nt = win_vfs_lookup(v, L"\\??\\C:\\Windows\\System32\\NTDLL.dll", 33);
        CHECK(nt);
        CHECK(win_vfs_read(v, nt, 0, buf, 2, &got) == 0 && got == 2 && buf[0] == 'M' && buf[1] == 'Z');
        CHECK(win_vfs_write(v, nt, 0, "x", 1, &put) == WIN_STATUS_ACCESS_DENIED);
        CHECK(win_vfs_delete(v, nt) == WIN_STATUS_CANNOT_DELETE);
        CHECK(win_vfs_open(v, L"C:\\Windows\\System32\\evil.dll", 28, WIN_FILE_CREATE, 0, &node, &action) == WIN_STATUS_ACCESS_DENIED);
        u64 size;
        CHECK(win_vfs_data(v, nt, &size) && size > 100000);
    }
    win_vfs_destroy(v);
}

TEST(test_emu_win_reg, "emu: win registry hive") {
    WinReg* r = win_reg_create();
    CHECK(r);
    if (!r) return;
    CHECK(win_reg_seed_default(r, 10, 0, 26100, 1234, WIN_SYS_USER_SID));
    u32 key;
    bool created;
    const wchar_t* cv = L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    CHECK(win_reg_open(r, 0, cv, (u32)wcslen(cv), false, &key, &created) == 0 && key);
    wchar_t data[64];
    u32 type, size;
    CHECK(win_reg_query_value(r, key, L"CurrentBuildNumber", 18, &type, data, sizeof(data), &size) == 0);
    CHECK(type == WIN_REG_SZ && !wcscmp(data, L"26100") && size == 12);
    u32 ubr;
    CHECK(win_reg_query_value(r, key, L"ubr", 3, &type, &ubr, 4, &size) == 0 && type == WIN_REG_DWORD && ubr == 1234);
    CHECK(win_reg_query_value(r, key, L"ProductName", 11, &type, data, 4, &size) == WIN_STATUS_BUFFER_OVERFLOW && size > 4);
    // IFEO exists, the per-exe key doesn't
    u32 ifeo;
    CHECK(win_reg_open(r, key, L"Image File Execution Options", 28, false, &ifeo, &created) == 0);
    CHECK(win_reg_open(r, ifeo, L"sample.exe", 10, false, &key, &created) == WIN_STATUS_OBJECT_NAME_NOT_FOUND);
    CHECK(win_reg_open(r, 0, L"\\Registry\\Machine\\Nope\\Deeper", 29, false, &key, &created) == WIN_STATUS_OBJECT_NAME_NOT_FOUND);
    // user hive under the token's SID
    wchar_t user[200];
    _snwprintf_s(user, 200, _TRUNCATE, L"\\REGISTRY\\USER\\%hs\\Environment", WIN_SYS_USER_SID);
    CHECK(win_reg_open(r, 0, user, (u32)wcslen(user), false, &key, &created) == 0);
    CHECK(win_reg_query_value(r, key, L"TEMP", 4, &type, data, sizeof(data), &size) == 0 && type == WIN_REG_EXPAND_SZ);

    // guest writes: create one level, set / enumerate / delete values, log
    u32 sw;
    CHECK(win_reg_open(r, 0, L"\\Registry\\Machine\\Software", 26, false, &sw, &created) == 0);
    u32 mine;
    CHECK(win_reg_open(r, sw, L"Zed\\Sub", 7, true, &mine, &created) == WIN_STATUS_OBJECT_PATH_NOT_FOUND);
    CHECK(win_reg_open(r, sw, L"Zed", 3, true, &mine, &created) == 0 && created);
    CHECK(win_reg_open(r, sw, L"Apple", 5, true, &key, &created) == 0 && created);
    const u32 v1 = 7;
    CHECK(win_reg_set_value(r, mine, L"b", 1, WIN_REG_DWORD, &v1, 4) == 0);
    CHECK(win_reg_set_value(r, mine, L"a", 1, WIN_REG_SZ, L"x", 4) == 0);
    wchar_t name[64];
    u32 len;
    CHECK(win_reg_enum_value(r, mine, 0, name, 64, &len, &type, nullptr, 0, &size) == 0 && !wcscmp(name, L"b"));
    CHECK(win_reg_enum_value(r, mine, 1, name, 64, &len, &type, nullptr, 0, &size) == 0 && !wcscmp(name, L"a"));
    CHECK(win_reg_enum_value(r, mine, 2, name, 64, &len, &type, nullptr, 0, &size) == WIN_STATUS_NO_MORE_ENTRIES);
    // subkeys enumerate sorted
    CHECK(win_reg_enum_key(r, sw, 0, name, 64, &len) == 0 && !wcscmp(name, L"Apple"));
    CHECK(win_reg_delete_key(r, sw) == WIN_STATUS_CANNOT_DELETE);
    CHECK(win_reg_delete_value(r, mine, L"B", 1) == 0);
    CHECK(win_reg_delete_key(r, mine) == 0 && win_reg_set_value(r, mine, L"c", 1, WIN_REG_DWORD, &v1, 4) == WIN_STATUS_KEY_DELETED);
    wchar_t path[256];
    CHECK(win_reg_key_path(r, sw, path, 256) && !wcscmp(path, L"\\REGISTRY\\MACHINE\\Software"));
    CHECK(win_reg_changed_count(r) == 6);
    WinRegChange c;
    CHECK(win_reg_changed_at(r, 0, &c) && c.op == WIN_REG_OP_CREATE_KEY && !wcscmp(c.key, L"\\REGISTRY\\MACHINE\\Software\\Zed"));
    CHECK(win_reg_changed_at(r, 2, &c) && c.op == WIN_REG_OP_SET_VALUE && !wcscmp(c.value, L"b") && c.size == 4 && c.head[0] == 7);
    u32 bad = 0;
    CHECK(!win_reg_load_text(r, "[\\Registry\\Machine\\X]\n\"a\"=dword:zz\n", &bad) && bad == 2);
    win_reg_destroy(r);
}

TEST(test_emu_win_sync, "emu: win handles + waits") {
    SysT t;
    CHECK(sys_setup(&t));
    // events: auto-reset consumed by one wait; zero timeout polls
    const u64 ph = galloc(&t, 8), zero = galloc(&t, 8);
    gset64(&t, zero, 0);
    CHECK(sys(&t, "NtCreateEvent", ph, 0x1F0003, 0, 1, 1) == 0);
    const u64 ev = gu64(&t, ph);
    CHECK(sys(&t, "NtWaitForSingleObject", ev, 0, zero) == WIN_STATUS_WAIT_0);
    CHECK(sys(&t, "NtWaitForSingleObject", ev, 0, zero) == WIN_STATUS_TIMEOUT);
    CHECK(sys(&t, "NtSetEvent", ev, galloc(&t, 4)) == 0);
    // named: a second create opens the same object; NtOpenEvent finds it
    CHECK(sys(&t, "NtCreateEvent", ph, 0x1F0003, goa(&t, L"\\BaseNamedObjects\\E1"), 0, 0) == 0);
    const u64 named = gu64(&t, ph);
    CHECK(sys(&t, "NtCreateEvent", ph, 0x1F0003, goa(&t, L"\\BaseNamedObjects\\e1"), 0, 0) == WIN_STATUS_OBJECT_NAME_EXISTS);
    CHECK(win_handle_obj(&t.p, gu64(&t, ph)) == win_handle_obj(&t.p, named));
    CHECK(sys(&t, "NtOpenEvent", ph, 0x1F0003, goa(&t, L"\\BaseNamedObjects\\E1")) == 0);
    CHECK(sys(&t, "NtOpenEvent", ph, 0x1F0003, goa(&t, L"\\BaseNamedObjects\\E2")) == WIN_STATUS_OBJECT_NAME_NOT_FOUND);
    // duplicate + close source
    const u64 pdup = galloc(&t, 8);
    CHECK(sys(&t, "NtDuplicateObject", WIN_CURRENT_PROCESS, ev, WIN_CURRENT_PROCESS, pdup, 0, 0, 3) == 0);
    const u64 dup = gu64(&t, pdup);
    CHECK(dup && dup != ev && sys(&t, "NtClose", ev) == WIN_STATUS_INVALID_HANDLE);
    CHECK(sys(&t, "NtWaitForSingleObject", dup, 0, zero) == WIN_STATUS_WAIT_0);    // set state kept
    CHECK(sys(&t, "NtClose", dup) == 0 && sys(&t, "NtClose", dup) == WIN_STATUS_INVALID_HANDLE);
    // wait-any returns the index of the first signaled; wait-all needs every one
    u64 hs[3];
    for (u32 i = 0; i < 3; ++i) {
        CHECK(sys(&t, "NtCreateEvent", ph, 0x1F0003, 0, 0, i == 2) == 0);
        hs[i] = gu64(&t, ph);
    }
    const u64 arr = gput(&t, hs, sizeof(hs));
    CHECK(sys(&t, "NtWaitForMultipleObjects", 3, arr, 1, 0, zero) == WIN_STATUS_WAIT_0 + 2);
    CHECK(sys(&t, "NtWaitForMultipleObjects", 3, arr, 0, 0, zero) == WIN_STATUS_TIMEOUT);
    // mutant: recursive ownership, release by the owner only
    CHECK(sys(&t, "NtCreateMutant", ph, 0x1F0001, 0, 1) == 0);
    const u64 mu = gu64(&t, ph);
    CHECK(sys(&t, "NtWaitForSingleObject", mu, 0, zero) == WIN_STATUS_WAIT_0);
    CHECK(sys(&t, "NtReleaseMutant", mu, 0) == 0 && sys(&t, "NtReleaseMutant", mu, 0) == 0);
    CHECK(sys(&t, "NtReleaseMutant", mu, 0) == WIN_STATUS_MUTANT_NOT_OWNED);
    // semaphore: count and limit
    CHECK(sys(&t, "NtCreateSemaphore", ph, 0x1F0003, 0, 1, 2) == 0);
    const u64 se = gu64(&t, ph);
    CHECK(sys(&t, "NtWaitForSingleObject", se, 0, zero) == 0 && sys(&t, "NtWaitForSingleObject", se, 0, zero) == WIN_STATUS_TIMEOUT);
    CHECK(sys(&t, "NtReleaseSemaphore", se, 3, 0) == WIN_STATUS_SEMAPHORE_LIMIT_EXCEEDED);
    CHECK(sys(&t, "NtReleaseSemaphore", se, 2, 0) == 0);
    // a wait that can't complete blocks through the scheduler (win_wait_begin): deadline, polled wait function
    WinBoot* bt = t.p.boot;
    WinThread* t0 = &t.p.threads.data[0];
    const u64 rel = galloc(&t, 8);
    gset64(&t, rel, (u64)-10000000);    // 1 s relative = 1e9 instructions on the bring-up clock
    CHECK(sys(&t, "NtWaitForSingleObject", hs[0], 0, rel) == WIN_STATUS_PENDING);
    CHECK(t0->state == WIN_THREAD_WAITING && t0->wake_at == win_now(&t.p) + 1000000000ull && bt->tb.data[0].wait_fn);
    // another thread sets the event: the waiter is ready with rax = WAIT_0
    CHECK(sys(&t, "NtSetEvent", hs[0], 0) == 0);
    CHECK(t0->state == WIN_THREAD_READY && t0->ctx.gpr[EMU_RAX] == WIN_STATUS_WAIT_0);
    t0->state = WIN_THREAD_RUNNING;
    // Sleep: times out with SUCCESS; Sleep(0) yields
    CHECK(sys(&t, "NtDelayExecution", 0, rel) == WIN_STATUS_PENDING && bt->tb.data[0].timeout_status == WIN_STATUS_SUCCESS);
    t0->state = WIN_THREAD_RUNNING;
    CHECK(sys(&t, "NtDelayExecution", 0, zero) == 0 && bt->switch_pending);
    bt->switch_pending = false;
    // timer: the wait wakes at its due time and the poll finds it signaled
    CHECK(sys(&t, "NtCreateTimer", ph, 0x1F0003, 0, 0) == 0);
    const u64 tm = gu64(&t, ph);
    const u64 due = galloc(&t, 8);
    gset64(&t, due, (u64)-5000000);
    CHECK(sys(&t, "NtSetTimer", tm, due, 0, 0, 0, 0, 0) == 0);
    CHECK(sys(&t, "NtWaitForSingleObject", tm, 0, zero) == WIN_STATUS_TIMEOUT);
    CHECK(sys(&t, "NtWaitForSingleObject", tm, 0, 0) == WIN_STATUS_PENDING && t0->wake_at == win_now(&t.p) + 500000000ull);
    CHECK(!bt->tb.data[0].wait_fn(&t.p, t0, bt->tb.data[0].wait_data));
    bt->idle_insns += 500000000ull;     // what the scheduler does when nothing can run
    CHECK(bt->tb.data[0].wait_fn(&t.p, t0, bt->tb.data[0].wait_data) && t0->ctx.gpr[EMU_RAX] == WIN_STATUS_WAIT_0);
    t0->state = WIN_THREAD_RUNNING;
    const u64 pt = galloc(&t, 8);
    CHECK(sys(&t, "NtQuerySystemTime", pt) == 0 && gu64(&t, pt) == win_system_time(&t.p));
    // keyed events between two threads: the releaser wakes the waiter with the same key
    add_thread(&t, 0x1AC);
    t0 = &t.p.threads.data[0];
    CHECK(sys(&t, "NtWaitForKeyedEvent", 0, 0x100, 0, 0) == WIN_STATUS_PENDING && t0->state == WIN_THREAD_WAITING);
    t.p.cur = 1;
    CHECK(sys(&t, "NtReleaseKeyedEvent", 0, 0x102, 0, zero) == WIN_STATUS_TIMEOUT);        // other key: nobody
    CHECK(sys(&t, "NtReleaseKeyedEvent", 0, 0x100, 0, 0) == 0);
    CHECK(t0->state == WIN_THREAD_READY && t0->ctx.gpr[EMU_RAX] == 0);
    // alert by thread id: thread 0 waits, thread 1 alerts it
    t.p.cur = 0;
    t0->state = WIN_THREAD_RUNNING;
    CHECK(sys(&t, "NtWaitForAlertByThreadId", 0, 0) == WIN_STATUS_PENDING);
    t.p.cur = 1;
    CHECK(sys(&t, "NtAlertThreadByThreadId", 0x1A8) == 0);
    CHECK(t0->state == WIN_THREAD_READY && t0->ctx.gpr[EMU_RAX] == WIN_STATUS_ALERTED);
    t.p.cur = 0;
    t0->state = WIN_THREAD_RUNNING;
    CHECK(sys(&t, "NtWaitForAlertByThreadId", 0, zero) == WIN_STATUS_TIMEOUT);
    // I/O completion port: FIFO packets
    CHECK(sys(&t, "NtCreateIoCompletion", ph, 0x1F0003, 0, 0) == 0);
    const u64 io = gu64(&t, ph);
    CHECK(sys(&t, "NtSetIoCompletion", io, 11, 22, 0, 33) == 0 && sys(&t, "NtSetIoCompletion", io, 44, 55, 0, 66) == 0);
    const u64 k = galloc(&t, 8), a = galloc(&t, 8), iosb = galloc(&t, 16);
    CHECK(sys(&t, "NtRemoveIoCompletion", io, k, a, iosb, zero) == 0 && gu64(&t, k) == 11 && gu64(&t, a) == 22 && gu64(&t, iosb + 8) == 33);
    CHECK(sys(&t, "NtRemoveIoCompletion", io, k, a, iosb, zero) == 0 && gu64(&t, k) == 44);
    CHECK(sys(&t, "NtRemoveIoCompletion", io, k, a, iosb, zero) == WIN_STATUS_TIMEOUT);
    // without the bring-up scheduler, an infinite wait nobody can satisfy stops the run at the syscall
    t.p.boot = nullptr;
    t.e.cpu.rip = 0x2002;
    sys(&t, "NtWaitForSingleObject", hs[1], 0, 0);
    CHECK(t.e.stop_pending && strstr(t.e.stop.msg, "deadlock") && t.e.cpu.rip == 0x2000);
    t.p.boot = bt;
    // query object type name
    const u64 qb = galloc(&t, 256);
    CHECK(sys(&t, "NtQueryObject", se, 2, qb, 256, 0) == 0);
    wchar_t tn[16] = {};
    emu_mem_peek(&t.e.mem, gu64(&t, qb + 8), tn, gu32(&t, qb) & 0xFFFF);
    CHECK(!wcscmp(tn, L"Semaphore"));
    // thread exit of the last thread ends the process
    CHECK(sys(&t, "NtTerminateProcess", WIN_CURRENT_PROCESS, 42) == 0 && t.p.exited && t.p.exit_code == 42);
    sys_teardown(&t);
}

TEST(test_emu_win_mem, "emu: win virtual memory calls") {
    SysT t;
    CHECK(sys_setup(&t));
    const u64 pb = galloc(&t, 8), ps = galloc(&t, 8), po = galloc(&t, 4);
    gset64(&t, pb, 0);
    gset64(&t, ps, 0x3000);
    CHECK(sys(&t, "NtAllocateVirtualMemory", WIN_CURRENT_PROCESS, pb, 0, ps, 0x3000, 0x04) == 0);
    const u64 base = gu64(&t, pb);
    CHECK(base && (base & 0xFFFF) == 0 && gu64(&t, ps) == 0x3000);
    CHECK(win_write(&t.p, base + 0x2FF8, "12345678", 8));
    // protect: old protection reported, region rounded to pages
    gset64(&t, pb, base + 0x1010);
    gset64(&t, ps, 0x10);
    CHECK(sys(&t, "NtProtectVirtualMemory", WIN_CURRENT_PROCESS, pb, ps, 0x02, po) == 0);
    CHECK(gu32(&t, po) == 0x04 && gu64(&t, pb) == base + 0x1000 && gu64(&t, ps) == 0x1000);
    CHECK(!win_write(&t.p, base + 0x1000, "x", 1));
    // query: three runs (RW, R, RW), then reserved, then free
    const u64 mbi = galloc(&t, 0x30), rl = galloc(&t, 8);
    CHECK(sys(&t, "NtQueryVirtualMemory", WIN_CURRENT_PROCESS, base + 0x1800, 0, mbi, 0x30, rl) == 0);
    CHECK(gu64(&t, mbi) == base + 0x1000 && gu64(&t, mbi + 8) == base && gu64(&t, mbi + 0x18) == 0x1000);
    CHECK(gu32(&t, mbi + 0x20) == 0x1000 && gu32(&t, mbi + 0x24) == 0x02 && gu32(&t, mbi + 0x28) == 0x20000);
    CHECK(gu32(&t, mbi + 0x10) == 0x04);
    CHECK(sys(&t, "NtQueryVirtualMemory", WIN_CURRENT_PROCESS, base, 0, mbi, 0x2F, rl) == WIN_STATUS_INFO_LENGTH_MISMATCH);
    // reserve then commit inside
    gset64(&t, pb, 0);
    gset64(&t, ps, 0x100000);
    CHECK(sys(&t, "NtAllocateVirtualMemory", WIN_CURRENT_PROCESS, pb, 0, ps, 0x2000, 0x04) == 0);
    const u64 res = gu64(&t, pb);
    CHECK(sys(&t, "NtQueryVirtualMemory", WIN_CURRENT_PROCESS, res, 0, mbi, 0x30, rl) == 0 && gu32(&t, mbi + 0x20) == 0x2000);
    gset64(&t, pb, res + 0x5000);
    gset64(&t, ps, 0x1000);
    CHECK(sys(&t, "NtAllocateVirtualMemory", WIN_CURRENT_PROCESS, pb, 0, ps, 0x1000, 0x40) == 0 && gu64(&t, pb) == res + 0x5000);
    CHECK(win_write(&t.p, res + 0x5000, "x", 1) && !win_write(&t.p, res + 0x4000, "x", 1));
    // commit over free memory, release off-base, decommit, release
    gset64(&t, pb, 0x7FF000000000ull);
    gset64(&t, ps, 0x1000);
    CHECK(sys(&t, "NtAllocateVirtualMemory", WIN_CURRENT_PROCESS, pb, 0, ps, 0x1000, 0x04) == WIN_STATUS_CONFLICTING_ADDRESSES);
    gset64(&t, pb, res + 0x5000);
    gset64(&t, ps, 0);
    CHECK(sys(&t, "NtFreeVirtualMemory", WIN_CURRENT_PROCESS, pb, ps, 0x8000) == WIN_STATUS_FREE_VM_NOT_AT_BASE);
    gset64(&t, pb, res + 0x5000);
    gset64(&t, ps, 0x1000);
    CHECK(sys(&t, "NtFreeVirtualMemory", WIN_CURRENT_PROCESS, pb, ps, 0x4000) == 0 && !win_write(&t.p, res + 0x5000, "x", 1));
    gset64(&t, pb, res);
    gset64(&t, ps, 0);
    CHECK(sys(&t, "NtFreeVirtualMemory", WIN_CURRENT_PROCESS, pb, ps, 0x8000) == 0 && gu64(&t, ps) == 0x100000);
    CHECK(sys(&t, "NtQueryVirtualMemory", WIN_CURRENT_PROCESS, res, 0, mbi, 0x30, rl) == 0 && gu32(&t, mbi + 0x20) == 0x10000);
    // read / write own memory
    const u64 got = galloc(&t, 8), dst = galloc(&t, 16);
    CHECK(sys(&t, "NtReadVirtualMemory", WIN_CURRENT_PROCESS, base + 0x2FF8, dst, 8, got) == 0 && gu64(&t, got) == 8);
    CHECK(gu64(&t, dst) == 0x3837363534333231ull);
    CHECK(sys(&t, "NtReadVirtualMemory", WIN_CURRENT_PROCESS, base + 0x2FF8, dst, 16, got) == WIN_STATUS_PARTIAL_COPY);
    // ZeroBits: below 2 GiB
    gset64(&t, pb, 0);
    gset64(&t, ps, 0x1000);
    CHECK(sys(&t, "NtAllocateVirtualMemory", WIN_CURRENT_PROCESS, pb, 1, ps, 0x3000, 0x04) == 0 && gu64(&t, pb) < 0x80000000ull);
    sys_teardown(&t);
}

TEST(test_emu_win_files, "emu: win file calls") {
    SysT t;
    CHECK(sys_setup(&t));
    const wchar_t* tmp = L"\\??\\C:\\Users\\user\\AppData\\Local\\Temp\\t1.txt";
    u64 h;
    CHECK(create_file(&t, tmp, 0xC0100080, WIN_FILE_CREATE, 0x60, &h) == 0 && h);   // GENERIC_READ|WRITE, sync, non-dir
    const u64 iosb = galloc(&t, 16), data = gput(&t, "hello world", 11);
    CHECK(sys(&t, "NtWriteFile", h, 0, 0, 0, iosb, data, 11, 0, 0) == 0 && gu64(&t, iosb + 8) == 11);
    // position / standard / name info
    const u64 info = galloc(&t, 512);
    CHECK(sys(&t, "NtQueryInformationFile", h, iosb, info, 8, 14) == 0 && gu64(&t, info) == 11);
    CHECK(sys(&t, "NtQueryInformationFile", h, iosb, info, 24, 5) == 0 && gu64(&t, info + 8) == 11);
    CHECK(sys(&t, "NtQueryInformationFile", h, iosb, info, 512, 9) == 0);
    wchar_t name[64] = {};
    emu_mem_peek(&t.e.mem, info + 4, name, gu32(&t, info));
    CHECK(!wcscmp(name, L"\\Users\\User\\AppData\\Local\\Temp\\t1.txt"));
    CHECK(sys(&t, "NtQueryInformationFile", h, iosb, info, 6, 9) == WIN_STATUS_BUFFER_OVERFLOW);
    CHECK(sys(&t, "NtQueryInformationFile", h, iosb, info, 512, 18) == 0 && gu64(&t, info + 0x30) == 11);
    // read at an explicit offset, then from the position (end: EOF)
    const u64 off = galloc(&t, 8), rbuf = galloc(&t, 32);
    gset64(&t, off, 6);
    CHECK(sys(&t, "NtReadFile", h, 0, 0, 0, iosb, rbuf, 32, off, 0) == 0 && gu64(&t, iosb + 8) == 5);
    char got[8] = {};
    emu_mem_peek(&t.e.mem, rbuf, got, 5);
    CHECK(!memcmp(got, "world", 5));
    CHECK(sys(&t, "NtReadFile", h, 0, 0, 0, iosb, rbuf, 32, 0, 0) == WIN_STATUS_END_OF_FILE);
    // set position + end of file
    gset64(&t, info, 2);
    CHECK(sys(&t, "NtSetInformationFile", h, iosb, info, 8, 14) == 0);
    CHECK(sys(&t, "NtReadFile", h, 0, 0, 0, iosb, rbuf, 3, 0, 0) == 0 && gu64(&t, iosb + 8) == 3);
    gset64(&t, info, 4);
    CHECK(sys(&t, "NtSetInformationFile", h, iosb, info, 8, 20) == 0);
    CHECK(sys(&t, "NtQueryInformationFile", h, iosb, info, 24, 5) == 0 && gu64(&t, info + 8) == 4);
    // attributes by name
    const u64 basic = galloc(&t, 0x40);
    CHECK(sys(&t, "NtQueryAttributesFile", goa(&t, tmp), basic) == 0 && gu32(&t, basic + 32) == WIN_FILE_ATTRIBUTE_ARCHIVE);
    CHECK(sys(&t, "NtQueryFullAttributesFile", goa(&t, tmp), basic) == 0 && gu64(&t, basic + 40) == 4);
    CHECK(sys(&t, "NtQueryAttributesFile", goa(&t, L"\\??\\C:\\nope.txt"), basic) == WIN_STATUS_OBJECT_NAME_NOT_FOUND);
    // a second file, then list the folder with a pattern
    u64 h2;
    CHECK(create_file(&t, L"\\??\\C:\\Users\\user\\AppData\\Local\\Temp\\t2.dat", 0xC0100080, WIN_FILE_CREATE, 0x60, &h2) == 0);
    u64 hd;
    CHECK(create_file(&t, L"\\??\\C:\\Users\\user\\AppData\\Local\\Temp", 0x100001, WIN_FILE_OPEN, 0x21, &hd) == 0);
    const u64 dbuf = galloc(&t, 4096);
    CHECK(sys(&t, "NtQueryDirectoryFile", hd, 0, 0, 0, iosb, dbuf, 4096, 3, 0, gustr(&t, L"*.txt"), 1) == 0);
    CHECK(gu32(&t, dbuf) == 0 && gu32(&t, dbuf + 0x3C) == 12 && gu64(&t, dbuf + 0x28) == 4);       // one entry, t1.txt
    CHECK(sys(&t, "NtQueryDirectoryFile", hd, 0, 0, 0, iosb, dbuf, 4096, 3, 0, 0, 0) == WIN_STATUS_NO_MORE_FILES);
    CHECK(sys(&t, "NtQueryDirectoryFile", hd, 0, 0, 0, iosb, dbuf, 4096, 1, 0, gustr(&t, L"*"), 1) == 0);
    u32 count = 0;
    for (u64 e = dbuf;; e += gu32(&t, e)) {
        ++count;
        if (!gu32(&t, e)) break;
    }
    CHECK(count == 4);      // . .. t1.txt t2.dat
    CHECK(sys(&t, "NtQueryDirectoryFileEx", hd, 0, 0, 0, iosb, dbuf, 4096, 1, 3, gustr(&t, L"<.DAT")) == 0);
    CHECK(gu32(&t, dbuf) == 0 && gu32(&t, dbuf + 0x3C) == 12);
    CHECK(sys(&t, "NtQueryDirectoryFileEx", hd, 0, 0, 0, iosb, dbuf, 4096, 1, 1, gustr(&t, L"zz*")) == WIN_STATUS_NO_SUCH_FILE);
    // rename t2 (bare name: same folder), delete t1 on close
    u8 ren[64] = {};
    ren[0] = 1;
    const wchar_t* nn = L"t3.dat";
    const u32 nl = 12;
    memcpy(ren + 16, &nl, 4);
    memcpy(ren + 20, nn, nl);
    CHECK(sys(&t, "NtSetInformationFile", h2, iosb, gput(&t, ren, sizeof(ren)), 20 + nl, 10) == 0);
    CHECK(sys(&t, "NtQueryAttributesFile", goa(&t, L"\\??\\C:\\Users\\user\\AppData\\Local\\Temp\\t3.dat"), basic) == 0);
    const u8 del = 1;
    CHECK(sys(&t, "NtSetInformationFile", h, iosb, gput(&t, &del, 1), 1, 13) == 0);
    CHECK(sys(&t, "NtQueryAttributesFile", goa(&t, tmp), basic) == 0);           // still there while open
    CHECK(sys(&t, "NtClose", h) == 0);
    CHECK(sys(&t, "NtQueryAttributesFile", goa(&t, tmp), basic) == WIN_STATUS_OBJECT_NAME_NOT_FOUND);
    // POSIX delete: gone at once
    const u32 posix = 3;
    CHECK(sys(&t, "NtSetInformationFile", h2, iosb, gput(&t, &posix, 4), 4, 64) == 0);
    CHECK(sys(&t, "NtQueryAttributesFile", goa(&t, L"\\??\\C:\\Users\\user\\AppData\\Local\\Temp\\t3.dat"), basic) == WIN_STATUS_OBJECT_NAME_NOT_FOUND);
    // volume information
    const u64 vol = galloc(&t, 64);
    CHECK(sys(&t, "NtQueryVolumeInformationFile", hd, iosb, vol, 64, 4) == 0 && gu32(&t, vol) == 7);
    CHECK(sys(&t, "NtQueryVolumeInformationFile", hd, iosb, vol, 64, 5) == 0 && gu32(&t, vol + 8) == 8);
    // the DLL folder: readable, not writable; relative open through a directory handle
    u64 hs;
    CHECK(create_file(&t, L"\\??\\C:\\Windows\\System32\\kernel32.dll", 0x40000000, WIN_FILE_OPEN, 0x60, &hs) == WIN_STATUS_ACCESS_DENIED);
    u64 hsys;
    CHECK(create_file(&t, L"\\??\\C:\\Windows\\System32", 0x100001, WIN_FILE_OPEN, 0x21, &hsys) == 0);
    const u64 ph = galloc(&t, 8);
    CHECK(sys(&t, "NtOpenFile", ph, 0x100021, goa(&t, L"kernel32.dll", hsys), iosb, 5, 0x60) == 0);
    const u64 hk = gu64(&t, ph);
    CHECK(sys(&t, "NtReadFile", hk, 0, 0, 0, iosb, rbuf, 2, 0, 0) == 0);
    emu_mem_peek(&t.e.mem, rbuf, got, 2);
    CHECK(got[0] == 'M' && got[1] == 'Z');
    // \Device\Null swallows writes
    u64 hn;
    CHECK(create_file(&t, L"\\Device\\Null", 0x40000000, WIN_FILE_OPEN, 0x20, &hn) == 0);
    CHECK(sys(&t, "NtWriteFile", hn, 0, 0, 0, iosb, data, 11, 0, 0) == 0);
    // the change report lists the created / deleted files
    bool saw = false;
    for (u32 i = 0; i < win_vfs_changed_count(t.p.vfs); ++i) {
        WinVfsReport r;
        win_vfs_report_at(t.p.vfs, i, &r);
        if (wcsstr(r.path, L"t1.txt")) saw = (r.change & WIN_VFS_DELETED) && (r.change & WIN_VFS_WRITTEN);
    }
    CHECK(saw);
    sys_teardown(&t);
}

TEST(test_emu_win_sections, "emu: win sections + image mapping") {
    SysT t;
    CHECK(sys_setup(&t));
    const u64 ph = galloc(&t, 8), iosb = galloc(&t, 16);
    CHECK(sys(&t, "NtOpenFile", ph, 0x100021, goa(&t, L"\\??\\C:\\Windows\\System32\\kernel32.dll"), iosb, 5, 0x60) == 0);
    const u64 hf = gu64(&t, ph);
    CHECK(sys(&t, "NtCreateSection", ph, 0xF001F, 0, 0, 0x10, 0x1000000, hf) == 0);     // SEC_IMAGE, PAGE_EXECUTE
    const u64 hs = gu64(&t, ph);
    const u64 si = galloc(&t, 0x40);
    CHECK(sys(&t, "NtQuerySection", hs, 1, si, 0x40, 0) == 0 && (gu32(&t, si + 0x30) & 0xFFFF) == 0x8664);
    const u64 pb = galloc(&t, 8), ps = galloc(&t, 8);
    gset64(&t, pb, 0);
    gset64(&t, ps, 0);
    CHECK(sys(&t, "NtMapViewOfSection", hs, WIN_CURRENT_PROCESS, pb, 0, 0, 0, ps, 1, 0, 0x04) == 0);
    const u64 base = gu64(&t, pb);
    CHECK(base >= 0x7FF000000000ull && (base & 0xFFFF) == 0 && gu64(&t, ps) > 0x10000);
    // headers: MZ, relocated ImageBase; the entry point in the image info lies inside the view
    u8 hdr[0x400];
    CHECK(emu_mem_peek(&t.e.mem, base, hdr, sizeof(hdr)) == sizeof(hdr) && hdr[0] == 'M' && hdr[1] == 'Z');
    u32 lfanew;
    memcpy(&lfanew, hdr + 0x3C, 4);
    u64 ib = 0;
    if (lfanew < 0x300) memcpy(&ib, hdr + lfanew + 24 + 24, 8);
    CHECK(ib == base);
    const u64 entry = gu64(&t, si);
    CHECK(entry > 0x180000000ull);  // section info reports the file's preferred base
    // memory info: image type, image information, file name
    const u64 mbi = galloc(&t, 0x400);
    CHECK(sys(&t, "NtQueryVirtualMemory", WIN_CURRENT_PROCESS, base + 0x1000, 0, mbi, 0x30, 0) == 0);
    CHECK(gu32(&t, mbi + 0x28) == 0x1000000 && gu64(&t, mbi + 8) == base && gu32(&t, mbi + 0x10) == 0x80);
    CHECK((gu32(&t, mbi + 0x24) & 0xF0) != 0);      // .text is executable
    CHECK(sys(&t, "NtQueryVirtualMemory", WIN_CURRENT_PROCESS, base + 0x1000, 6, mbi, 0x18, 0) == 0 && gu64(&t, mbi) == base);
    CHECK(sys(&t, "NtQueryVirtualMemory", WIN_CURRENT_PROCESS, base, 2, mbi, 0x400, 0) == 0);
    wchar_t fname[128] = {};
    emu_mem_peek(&t.e.mem, gu64(&t, mbi + 8), fname, (u32)(gu32(&t, mbi) & 0xFFFF));
    CHECK(wcsstr(fname, L"\\Device\\HarddiskVolume3\\Windows\\System32\\") != nullptr);
    // a second view maps elsewhere; unmapping releases it
    gset64(&t, pb, 0);
    CHECK(sys(&t, "NtMapViewOfSection", hs, WIN_CURRENT_PROCESS, pb, 0, 0, 0, ps, 1, 0, 0x04) == 0 && gu64(&t, pb) != base);
    CHECK(sys(&t, "NtUnmapViewOfSection", WIN_CURRENT_PROCESS, gu64(&t, pb)) == 0);
    CHECK(sys(&t, "NtUnmapViewOfSection", WIN_CURRENT_PROCESS, gu64(&t, pb)) == WIN_STATUS_NOT_MAPPED_VIEW);
    // KnownDlls never has sections: the loader falls back to the file
    CHECK(sys(&t, "NtOpenDirectoryObject", ph, 3, goa(&t, L"\\KnownDlls")) == 0);
    const u64 kd = gu64(&t, ph);
    CHECK(sys(&t, "NtOpenSection", ph, 0xD, goa(&t, L"kernel32.dll", kd)) == WIN_STATUS_OBJECT_NAME_NOT_FOUND);
    // pagefile-backed data section, named
    const u64 max = galloc(&t, 8);
    gset64(&t, max, 0x2345);
    CHECK(sys(&t, "NtCreateSection", ph, 0xF001F, goa(&t, L"\\BaseNamedObjects\\map1"), max, 0x04, 0x8000000, 0) == 0);
    const u64 hd = gu64(&t, ph);
    CHECK(sys(&t, "NtOpenSection", ph, 0xF001F, goa(&t, L"\\BaseNamedObjects\\map1")) == 0);
    gset64(&t, pb, 0);
    gset64(&t, ps, 0);
    CHECK(sys(&t, "NtMapViewOfSection", hd, WIN_CURRENT_PROCESS, pb, 0, 0, 0, ps, 1, 0, 0x04) == 0 && gu64(&t, ps) == 0x3000);
    CHECK(win_write(&t.p, gu64(&t, pb) + 0x2000, "x", 1));
    sys_teardown(&t);
}

TEST(test_emu_win_registry_calls, "emu: win registry calls") {
    SysT t;
    CHECK(sys_setup(&t));
    const u64 ph = galloc(&t, 8);
    CHECK(sys(&t, "NtOpenKey", ph, 0x20019, goa(&t, L"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion")) == 0);
    const u64 hk = gu64(&t, ph);
    const u64 out = galloc(&t, 256), rl = galloc(&t, 4);
    CHECK(sys(&t, "NtQueryValueKey", hk, gustr(&t, L"CurrentMajorVersionNumber"), 2, out, 256, rl) == 0);
    CHECK(gu32(&t, out + 4) == WIN_REG_DWORD && gu32(&t, out + 8) == 4 && gu32(&t, out + 12) == t.p.sys->cfg.os_major);
    CHECK(sys(&t, "NtQueryValueKey", hk, gustr(&t, L"ProductName"), 2, out, 14, rl) == WIN_STATUS_BUFFER_OVERFLOW && gu32(&t, rl) > 14);
    CHECK(sys(&t, "NtQueryValueKey", hk, gustr(&t, L"ProductName"), 2, out, 8, rl) == WIN_STATUS_BUFFER_TOO_SMALL);
    CHECK(sys(&t, "NtQueryValueKey", hk, gustr(&t, L"Nope"), 2, out, 256, rl) == WIN_STATUS_OBJECT_NAME_NOT_FOUND);
    // full information: data offset honoured
    CHECK(sys(&t, "NtQueryValueKey", hk, gustr(&t, L"CurrentBuild"), 1, out, 256, rl) == 0);
    wchar_t build[16] = {};
    emu_mem_peek(&t.e.mem, out + gu32(&t, out + 8), build, gu32(&t, out + 12));
    wchar_t want[16];
    _snwprintf_s(want, 16, _TRUNCATE, L"%u", t.p.sys->cfg.os_build);
    CHECK(!wcscmp(build, want));
    // key info + enumeration
    CHECK(sys(&t, "NtQueryKey", hk, 2, out, 256, rl) == 0 && gu32(&t, out + 32) > 5);
    CHECK(sys(&t, "NtQueryKey", hk, 3, out, 256, rl) == 0);
    wchar_t path[100] = {};
    emu_mem_peek(&t.e.mem, out + 4, path, gu32(&t, out));
    CHECK(!wcscmp(path, L"\\REGISTRY\\MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion"));
    CHECK(sys(&t, "NtEnumerateKey", hk, 0, 0, out, 256, rl) == 0);
    CHECK(sys(&t, "NtEnumerateKey", hk, 1000, 0, out, 256, rl) == WIN_STATUS_NO_MORE_ENTRIES);
    // relative create + set, recorded in the change log
    const u64 disp = galloc(&t, 4);
    CHECK(sys(&t, "NtCreateKey", ph, 0xF003F, goa(&t, L"Sandbox", hk), 0, 0, 0, disp) == 0 && gu32(&t, disp) == 1);
    const u64 hn = gu64(&t, ph);
    const u32 v = 0x1234;
    CHECK(sys(&t, "NtSetValueKey", hn, gustr(&t, L"Seen"), 0, WIN_REG_DWORD, gput(&t, &v, 4), 4) == 0);
    CHECK(sys(&t, "NtEnumerateValueKey", hn, 0, 2, out, 256, rl) == 0 && gu32(&t, out + 12) == 0x1234);
    CHECK(win_reg_changed_count(t.p.reg) == 2);
    CHECK(sys(&t, "NtOpenKey", ph, 0x20019, goa(&t, L"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sample.exe")) == WIN_STATUS_OBJECT_NAME_NOT_FOUND);
    CHECK(sys(&t, "NtQueryValueKey", ph, gustr(&t, L"x"), 2, out, 256, rl) != 0);
    sys_teardown(&t);
}

TEST(test_emu_win_console, "emu: win console") {
    // pipe mode: plain reads / writes, GetFileType sees a pipe
    {
        SysT t;
        WinSysConfig cfg = {};
        cfg.stdin_data = "line one\nline two\n";
        cfg.stdin_size = 18;
        CHECK(sys_setup(&t, &cfg));
        u64 in, out, err, server;
        CHECK(win_console_std_handles(&t.p, &in, &out, &err, &server) && in && out && err && !server);
        const u64 iosb = galloc(&t, 16), msg = gput(&t, "hi\n", 3), buf = galloc(&t, 64);
        CHECK(sys(&t, "NtWriteFile", out, 0, 0, 0, iosb, msg, 3, 0, 0) == 0);
        CHECK(sys(&t, "NtWriteFile", err, 0, 0, 0, iosb, msg, 2, 0, 0) == 0);
        u32 n;
        const u8* o = win_console_output(t.p.sys->con, WIN_CON_STDOUT, &n);
        CHECK(n == 3 && !memcmp(o, "hi\n", 3));
        o = win_console_output(t.p.sys->con, WIN_CON_STDERR, &n);
        CHECK(n == 2);
        CHECK(sys(&t, "NtReadFile", in, 0, 0, 0, iosb, buf, 64, 0, 0) == 0 && gu64(&t, iosb + 8) == 18);
        CHECK(sys(&t, "NtReadFile", in, 0, 0, 0, iosb, buf, 64, 0, 0) == WIN_STATUS_PIPE_BROKEN);
        const u64 vol = galloc(&t, 8);
        CHECK(sys(&t, "NtQueryVolumeInformationFile", out, iosb, vol, 8, 4) == 0 && gu32(&t, vol) == 0x11);
        // ConDrv messages are refused (GetConsoleMode fails as for a redirected handle)
        CHECK(sys(&t, "NtDeviceIoControlFile", out, 0, 0, 0, iosb, 0x500016, galloc(&t, 64), 0x30, 0, 0) == WIN_STATUS_INVALID_DEVICE_REQUEST);
        sys_teardown(&t);
    }
    // console mode: kernelbase's GetConsoleMode / WriteConsoleW messages (layout read from its code)
    {
        SysT t;
        WinSysConfig cfg = {};
        cfg.console_mode = true;
        CHECK(sys_setup(&t, &cfg));
        u64 in, out, err, server;
        CHECK(win_console_std_handles(&t.p, &in, &out, &err, &server) && server);
        const u64 iosb = galloc(&t, 16);
        // GetConsoleMode(out): sent on the server handle, Client = out
        const u32 m[3] = { 0x01000001, 4, 0 };
        const u64 msg = gput(&t, m, 12);
        const u64 desc = msg + 8;
        const u64 io[6] = { out, (1ull | 1ull << 32), 12, msg, 4, desc };
        CHECK(sys(&t, "NtDeviceIoControlFile", server, 0, 0, 0, iosb, 0x500016, gput(&t, io, sizeof(io)), 0x30, 0, 0) == 0);
        CHECK(gu32(&t, desc) == 3);
        // WriteConsoleW(out, L"ok"): sent on the output handle, Client = 0, input 1 = text
        const u32 w[4] = { 0x01000006, 8, 0, 1 };
        const u64 wmsg = gput(&t, w, 16), text = gput(&t, L"ok\x00e9", 6);
        const u64 wio[8] = { 0, (2ull | 1ull << 32), 16, wmsg, 6, text, 8, wmsg + 8 };
        CHECK(sys(&t, "NtDeviceIoControlFile", out, 0, 0, 0, iosb, 0x500016, gput(&t, wio, sizeof(wio)), 0x40, 0, 0) == 0);
        CHECK(gu32(&t, wmsg + 8) == 6);
        u32 n;
        const u8* o = win_console_output(t.p.sys->con, WIN_CON_STDOUT, &n);
        CHECK(n == 4 && !memcmp(o, "ok\xC3\xA9", 4));
        const u64 vol = galloc(&t, 8);
        CHECK(sys(&t, "NtQueryVolumeInformationFile", out, iosb, vol, 8, 4) == 0 && gu32(&t, vol) == 0x50);
        sys_teardown(&t);
    }
}

TEST(test_emu_win_info, "emu: win process / system / token info") {
    SysT t;
    CHECK(sys_setup(&t));
    const u64 b = galloc(&t, 4096), rl = galloc(&t, 4);
    CHECK(sys(&t, "NtQueryInformationProcess", WIN_CURRENT_PROCESS, 0, b, 0x30, rl) == 0);
    CHECK(gu64(&t, b + 8) == t.p.peb && gu64(&t, b + 0x20) == t.p.pid && gu32(&t, rl) == 0x30);
    CHECK(sys(&t, "NtQueryInformationProcess", WIN_CURRENT_PROCESS, 7, b, 8, 0) == 0 && gu64(&t, b) == 0);
    CHECK(sys(&t, "NtQueryInformationProcess", WIN_CURRENT_PROCESS, 30, b, 8, 0) == WIN_STATUS_PORT_NOT_SET);
    CHECK(sys(&t, "NtQueryInformationProcess", WIN_CURRENT_PROCESS, 27, b, 4096, rl) == 0);
    wchar_t name[200] = {};
    emu_mem_peek(&t.e.mem, gu64(&t, b + 8), name, gu32(&t, b) & 0xFFFF);
    CHECK(!wcscmp(name, L"\\Device\\HarddiskVolume3\\Users\\User\\Desktop\\sample.exe"));
    CHECK(sys(&t, "NtQueryInformationProcess", WIN_CURRENT_PROCESS, 0, b, 0x20, rl) == WIN_STATUS_INFO_LENGTH_MISMATCH);
    CHECK(sys(&t, "NtQueryInformationProcess", WIN_CURRENT_PROCESS, 9999, b, 8, rl) == WIN_STATUS_INVALID_INFO_CLASS);
    CHECK(win_sys_note_at(&t.p, 0) && strstr(win_sys_note_at(&t.p, 0), "9999"));
    // system
    CHECK(sys(&t, "NtQuerySystemInformation", 0, b, 0x40, rl) == 0 && gu32(&t, b + 8) == 4096 && gu32(&t, b + 0x18) == 0x10000);
    CHECK(sys(&t, "NtQuerySystemInformation", 35, b, 2, rl) == 0 && (gu32(&t, b) & 0xFFFF) == 0x0100);
    CHECK(sys(&t, "NtQuerySystemInformation", 5, b, 4096, rl) == 0 && gu32(&t, b) != 0);
    const u32 rel = 0xFFFF;
    CHECK(sys(&t, "NtQuerySystemInformationEx", 107, gput(&t, &rel, 4), 4, b, 4096, rl) == 0 && gu32(&t, rl) == 0x30 * 3 + 0x38 * 3 + 0x50);
    // thread / time
    CHECK(sys(&t, "NtQueryInformationThread", WIN_CURRENT_THREAD, 0, b, 0x30, 0) == 0 && gu64(&t, b + 0x18) == 0x1A8);
    const u64 c = galloc(&t, 8), f = galloc(&t, 8);
    CHECK(sys(&t, "NtQueryPerformanceCounter", c, f) == 0 && gu64(&t, f) == 10000000);
    // token: the user SID, medium integrity, not elevated
    const u64 ph = galloc(&t, 8);
    CHECK(sys(&t, "NtOpenProcessToken", WIN_CURRENT_PROCESS, 8, ph) == 0);
    const u64 tok = gu64(&t, ph);
    CHECK(sys(&t, "NtQueryInformationToken", tok, 1, b, 8, rl) == WIN_STATUS_BUFFER_TOO_SMALL && gu32(&t, rl) == 16 + 28);
    CHECK(sys(&t, "NtQueryInformationToken", tok, 1, b, 256, rl) == 0);
    u8 sid[28];
    emu_mem_peek(&t.e.mem, gu64(&t, b), sid, sizeof(sid));
    u32 rid;
    memcpy(&rid, sid + 24, 4);
    CHECK(sid[0] == 1 && sid[1] == 5 && sid[7] == 5 && rid == 1001);
    CHECK(sys(&t, "NtQueryInformationToken", tok, 20, b, 4, rl) == 0 && gu32(&t, b) == 0);
    CHECK(sys(&t, "NtQueryInformationToken", ~0ull - 3, 25, b, 64, rl) == 0);
    CHECK(sys(&t, "NtOpenThreadToken", WIN_CURRENT_THREAD, 8, 0, ph) == WIN_STATUS_NO_TOKEN);
    const u16 lang = 0;
    const u64 pl = gput(&t, &lang, 2);
    CHECK(sys(&t, "NtQueryDefaultUILanguage", pl) == 0 && (gu32(&t, pl) & 0xFFFF) == 0x409);
    sys_teardown(&t);
}

// The dummy programs exist, are x64, emu_sys_nocrt imports nothing but kernel32 / advapi32, and each maps through the
// sandbox's image mapper (relocated: the exes are ASLR images).
TEST(test_emu_win_dummies, "emu: win dummy programs") {
    SysT t;
    CHECK(sys_setup(&t));
    for (const EmuWinExpect& x : g_emu_win_expect) {
        char path[512];
        wchar_t wpath[512];
        fixture_path(x.exe, path, sizeof(path));
        wide_from_utf8(wpath, 512, path);
        MappedFile mf = {};
        CHECKF(file_map(&mf, wpath), "%s", path);
        if (!mf.data) continue;
        Arena arena;
        CHECK(arena_init(&arena, 64 * MiB));
        Image img;
        char err[256];
        CHECK(image_load(&img, &arena, mf.data, mf.size, nullptr, err, sizeof(err)));
        CHECK(img.arch == ARCH_X64 && !img.is_dll);
        if (!strcmp(x.exe, "emu_sys_nocrt.exe"))
            for (u32 i = 0; i < img.import_count; ++i)
                CHECKF(!_stricmp(img.imports[i].dll, "kernel32.dll") || !_stricmp(img.imports[i].dll, "advapi32.dll"), "%s",
                       img.imports[i].dll);
        const u64 base = 0x50000000ull + 0x1000000ull * (u64)(&x - g_emu_win_expect);
        WinImageInfo info;
        const u32 mst = win_map_image(&t.p, mf.data, mf.size, base, L"sample.exe", &info);
        CHECKF(mst == 0 && info.base == base && info.size >= img.mem_size, "%s: 0x%X", x.exe, mst);
        u8 entry[16];
        CHECK(emu_mem_peek(&t.e.mem, base + img.entry, entry, 16) == 16 && !memcmp(entry, img.mem + img.entry, 4));
        EmuMemInfo mi;
        CHECK(emu_mem_query(&t.e.mem, base + img.entry, &mi) && (mi.prot & EMU_PROT_X) && mi.type == EMU_MEM_IMAGE);
        CHECK(x.out_len > 10 && x.exit_code);
        image_free(&img);
        arena_free(&arena);
        file_unmap(&mf);
    }
    sys_teardown(&t);
}

// The dummy programs run in the sandbox from LdrInitializeThunk to exit on the host's real DLLs: exit code, exact
// standard output, the temp file created and deleted again. Skipped (not failed) while the instruction set of this
// build can't get there yet (EMU_STOP_UNIMPLEMENTED), so the test is meaningful once every emulator part is merged.
TEST(test_emu_win_programs, "emu: win sandbox runs the dummy programs") {
    for (const EmuWinExpect& x : g_emu_win_expect) {
        char path[512];
        wchar_t wpath[512], wname[64];
        fixture_path(x.exe, path, sizeof(path));
        wide_from_utf8(wpath, 512, path);
        wide_from_utf8(wname, 64, x.exe);
        MappedFile mf = {};
        if (!file_map(&mf, wpath)) {
            CHECKF(false, "%s missing", path);
            continue;
        }
        Emu e;
        WinProcess p = {};
        char err[300];
        CHECK(emu_init(&e, nullptr));
        const bool ok = win_process_create(&p, &e, mf.data, mf.size, wname, nullptr, err, sizeof(err));
        CHECKF(ok, "%s: %s", x.exe, err);
        if (ok) {
            CHECK(p.sys && p.vfs && p.reg);
            CHECK(win_sys_set_sample(&p, mf.data, mf.size));
            WinRunOpts ro = {};
            ro.max_insns = 200000000;
            ro.time_ms = 60000;
            const u8 why = win_process_run(&p, &ro);
            if (why == EMU_STOP_UNIMPLEMENTED) {
                printf("  %s: skipped, %s\n", x.exe, p.boot->stop_msg);
            } else {
                CHECKF(p.exited && p.exit_code == x.exit_code, "%s: %s, exit %u", x.exe, p.boot->stop_msg, p.exit_code);
                u32 n;
                const u8* out = win_console_output(p.sys->con, WIN_CON_STDOUT, &n);
                CHECKF(n == x.out_len && out && !memcmp(out, x.out, n), "%s: stdout %u bytes: %.*s", x.exe, n, (int)n,
                       out ? (const char*)out : "");
                if (x.temp_file) {
                    bool gone = false;
                    for (u32 i = 0; i < win_vfs_changed_count(p.vfs); ++i) {
                        WinVfsReport r;
                        win_vfs_report_at(p.vfs, i, &r);
                        if (wcsstr(r.path, x.temp_file))
                            gone = (r.change & WIN_VFS_CREATED) && (r.change & WIN_VFS_DELETED) && !r.exists;
                    }
                    CHECKF(gone, "%s: %ls not created + deleted", x.exe, x.temp_file);
                }
                if (g_verbose) printf("  %s: %llu instructions\n", x.exe, (unsigned long long)e.icount);
            }
        }
        win_process_free(&p);
        emu_free(&e);
        file_unmap(&mf);
    }
}

// Every handler bound to the host ntdll's numbers, called with hostile arguments (random values, null / unmapped /
// read-only / scratch pointers, scratch memory full of random bytes): no host crash, no hang. Deterministic seed.
TEST(test_emu_win_sys_fuzz, "emu: win syscall argument fuzz") {
    wchar_t dir[MAX_PATH], path[MAX_PATH];
    if (!GetSystemDirectoryW(dir, MAX_PATH)) return;
    _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\ntdll.dll", dir);
    MappedFile mf = {};
    if (!file_map(&mf, path)) return;
    Arena arena;
    CHECK(arena_init(&arena, 256 * MiB));
    Image nt;
    char err[256];
    if (!image_load(&nt, &arena, mf.data, mf.size, nullptr, err, sizeof(err))) {
        arena_free(&arena);
        file_unmap(&mf);
        return;
    }
    SysT t;
    CHECK(sys_setup(&t));
    win_syscalls_bind(&t.p, &nt, nullptr);
    emu_mem_map(&t.e.mem, 0x30000000, 0x1000, EMU_PROT_R);         // read-only page
    u64 seed = 0x5EED5EED12345ull;
    auto rnd = [&]() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        return seed;
    };
    u32 calls = 0;
    for (u32 round = 0; round < 48; ++round) {
        // scratch: random bytes, with some plausible UNICODE_STRINGs / OBJECT_ATTRIBUTES / handles mixed in
        u8 junk[4096];
        for (u64 off = 0; off < SCRATCH_SIZE / 4; off += sizeof(junk)) {
            for (u32 i = 0; i < sizeof(junk); i += 8) {
                u64 v = rnd();
                switch (v & 7) {
                    case 0: v = SCRATCH + (v >> 8) % (SCRATCH_SIZE / 4); break;     // pointer into scratch
                    case 1: v = (v >> 8) & 0xFF; break;                             // small (handles, lengths)
                    case 2: v = 0; break;
                    default: break;
                }
                memcpy(junk + i, &v, 8);
            }
            emu_mem_poke(&t.e.mem, SCRATCH + off, junk, sizeof(junk));
        }
        const u64 oa = goa(&t, L"\\??\\C:\\Users\\User\\AppData\\Local\\Temp\\fuzz.txt");
        const u64 okey = goa(&t, L"\\Registry\\Machine\\Software\\Fuzz");
        for (u32 nr = 0; nr < t.p.sys_count; ++nr) {
            const WinSyscallFn fn = t.p.sys_fn[nr];
            const char* name = t.p.sys_name[nr];
            if (!fn || !strcmp(name, "NtTerminateProcess") || !strcmp(name, "NtTerminateThread") ||
                !strcmp(name, "NtCreateThreadEx") || !strcmp(name, "NtContinue") || !strcmp(name, "NtContinueEx") ||
                !strcmp(name, "NtRaiseException"))
                continue;
            u64 a[12];
            for (u32 i = 0; i < 12; ++i) {
                const u64 r = rnd();
                switch (r % 9) {
                    case 0: a[i] = 0; break;
                    case 1: a[i] = SCRATCH + (r >> 8) % SCRATCH_SIZE; break;
                    case 2: a[i] = 0x30000000 + ((r >> 8) & 0xFFF); break;              // read-only
                    case 3: a[i] = 0x40000000 + ((r >> 8) & 0xFFFFF); break;            // unmapped
                    case 4: a[i] = (r >> 8) & 0x3C; break;                              // handle-like
                    case 5: a[i] = i == 2 ? oa : okey; break;
                    case 6: a[i] = ~0ull - ((r >> 8) & 7); break;                       // pseudo handles, -1
                    case 7: a[i] = (r >> 8) & 0xFFFF; break;                            // lengths / classes
                    default: a[i] = r; break;
                }
            }
            t.e.cpu.rip = 0x2002;
            t.p.cur = 0;
            t.p.exited = false;
            t.p.threads.data[0].state = WIN_THREAD_RUNNING;
            t.p.boot->tb.data[0].wait_fn = nullptr;
            sys_call(&t, name, 12, a);
            ++calls;
        }
        // keep the tables from filling up with leaked handles: close everything
        for (u32 h = 1; h <= t.p.handles.count; ++h) win_sys_close(&t.p, (u64)h * 4);
    }
    CHECKF(calls > 4000, "%u calls", calls);
    if (g_verbose) printf("  %u hostile calls\n", calls);
    win_syscalls_free(&t.p);
    sys_teardown(&t);
    image_free(&nt);
    arena_free(&arena);
    file_unmap(&mf);
}

// How much of the host ntdll's system-call surface has a handler (informational; the bring-up part runs programs).
TEST(test_emu_win_coverage, "emu: win syscall coverage") {
    u32 handled = 0;
    const char* names[] = { "NtClose", "NtCreateFile", "NtOpenFile", "NtReadFile", "NtWriteFile", "NtAllocateVirtualMemory",
                            "NtProtectVirtualMemory", "NtQueryVirtualMemory", "NtCreateSection", "NtMapViewOfSection",
                            "NtOpenKey", "NtQueryValueKey", "NtQueryInformationProcess", "NtQuerySystemInformation",
                            "NtWaitForSingleObject", "NtTerminateProcess", "NtCreateEvent", "NtSetEvent",
                            "NtQueryAttributesFile", "NtQueryDirectoryFileEx", "NtDeviceIoControlFile" };
    for (const char* n : names) {
        if (win_syscall_find(n)) ++handled;
        else printf("  missing %s\n", n);
    }
    CHECK(handled == ARRAY_COUNT(names));
    // against the host's ntdll stubs
    wchar_t dir[MAX_PATH], path[MAX_PATH];
    if (!GetSystemDirectoryW(dir, MAX_PATH)) return;
    _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\ntdll.dll", dir);
    MappedFile mf = {};
    if (!file_map(&mf, path)) return;
    Arena arena;
    CHECK(arena_init(&arena, 256 * MiB));
    Image nt;
    char err[256];
    if (image_load(&nt, &arena, mf.data, mf.size, nullptr, err, sizeof(err))) {
        WinProcess p = {};
        const u32 bound = win_syscalls_bind(&p, &nt, nullptr);
        u32 impl = 0;
        for (u32 i = 0; i < p.sys_count; ++i)
            if (p.sys_fn[i]) ++impl;
        if (g_verbose) printf("  %u of %u ntdll system calls have handlers\n", impl, bound);
        CHECKF(impl >= 200, "%u of %u handled", impl, bound);
        win_syscalls_free(&p);
        image_free(&nt);
    }
    arena_free(&arena);
    file_unmap(&mf);
}
