#pragma once
// System-call layer of the Windows sandbox (DESIGN.md §6.18, docs/notes/emu-win-sys.md): the state behind
// WinProcess.sys (struct WinSys), shared helpers of the Nt* handlers in sys_*.cpp / objects.cpp / console.cpp, and the
// seams the process bring-up part plugs into (thread creation, scheduler wake-ups, image mapping).
//
//   win_sys_init(p, &cfg);            // after p->emu is set: VFS, registry, console, objects; p->vfs / p->reg / p->sys
//   ... win_syscalls_bind + run ...   // handlers come from WIN_SYSCALL rows (no list)
//   win_sys_free(p);
//
// Guest time is the instruction clock: win_sys_now() = boot time + icount / insns_per_tick + skew (100 ns units).
// Waits of a single-threaded guest that would block forever stop the run ("deadlock"); timed ones advance the skew.
#include "emu/win/console.h"
#include "emu/win/reg.h"
#include "emu/win/vfs.h"
#include "emu/win/win.h"

// More NTSTATUS values used by the handlers (win.h has the common ones).
constexpr u32 WIN_STATUS_WAIT_0 = 0x00000000;
constexpr u32 WIN_STATUS_ABANDONED_WAIT_0 = 0x00000080;
constexpr u32 WIN_STATUS_USER_APC = 0x000000C0;
constexpr u32 WIN_STATUS_ALERTED = 0x00000101;
constexpr u32 WIN_STATUS_IMAGE_NOT_AT_BASE = 0x40000003;
constexpr u32 WIN_STATUS_OBJECT_NAME_EXISTS = 0x40000000;
constexpr u32 WIN_STATUS_NO_MORE_FILES = 0x80000006;
constexpr u32 WIN_STATUS_PARTIAL_COPY = 0x8000000D;
constexpr u32 WIN_STATUS_INVALID_DEVICE_REQUEST = 0xC0000010;
constexpr u32 WIN_STATUS_END_OF_FILE = 0xC0000011;
constexpr u32 WIN_STATUS_NO_SUCH_FILE = 0xC000000F;
constexpr u32 WIN_STATUS_NOT_COMMITTED = 0xC000002D;
constexpr u32 WIN_STATUS_INVALID_PAGE_PROTECTION = 0xC0000045;
constexpr u32 WIN_STATUS_MUTANT_NOT_OWNED = 0xC0000046;
constexpr u32 WIN_STATUS_SEMAPHORE_LIMIT_EXCEEDED = 0xC0000047;
constexpr u32 WIN_STATUS_PORT_NOT_SET = 0xC0000353;
constexpr u32 WIN_STATUS_DELETE_PENDING = 0xC0000056;
constexpr u32 WIN_STATUS_MEMORY_NOT_ALLOCATED = 0xC00000A0;
constexpr u32 WIN_STATUS_FILE_IS_A_DIRECTORY = 0xC00000BA;
constexpr u32 WIN_STATUS_NOT_A_DIRECTORY = 0xC0000103;
constexpr u32 WIN_STATUS_DIRECTORY_NOT_EMPTY = 0xC0000101;
constexpr u32 WIN_STATUS_NO_TOKEN = 0xC000007C;
constexpr u32 WIN_STATUS_INVALID_IMAGE_FORMAT = 0xC000007B;
constexpr u32 WIN_STATUS_INVALID_IMAGE_NOT_MZ = 0xC000012F;
constexpr u32 WIN_STATUS_SECTION_NOT_IMAGE = 0xC0000049;
constexpr u32 WIN_STATUS_INVALID_VIEW_SIZE = 0xC000001F;
constexpr u32 WIN_STATUS_NOT_MAPPED_VIEW = 0xC0000019;
constexpr u32 WIN_STATUS_UNABLE_TO_FREE_VM = 0xC000001A;
constexpr u32 WIN_STATUS_FREE_VM_NOT_AT_BASE = 0xC000009F;
constexpr u32 WIN_STATUS_NOT_FOUND = 0xC0000225;
constexpr u32 WIN_STATUS_NOT_SAME_OBJECT = 0xC00001AC;
constexpr u32 WIN_STATUS_PROCESS_NOT_IN_JOB = 0x00000123;
constexpr u32 WIN_STATUS_CANNOT_DELETE = 0xC0000121;
constexpr u32 WIN_STATUS_KEY_DELETED = 0xC000017C;
constexpr u32 WIN_STATUS_PIPE_BROKEN = 0xC000014B;
constexpr u32 WIN_STATUS_DISK_FULL = 0xC000007F;
constexpr u32 WIN_STATUS_INVALID_ADDRESS = 0xC0000141;
constexpr u32 WIN_STATUS_PRIVILEGE_NOT_HELD = 0xC0000061;
constexpr u32 WIN_STATUS_OBJECT_PATH_SYNTAX_BAD = 0xC000003B;
constexpr u32 WIN_STATUS_OBJECT_PATH_INVALID = 0xC0000039;

// EmuAlloc.tag of a mapped view: WIN_SYS_VIEW_TAG | section index (sections stay alive while views exist).
constexpr u32 WIN_SYS_VIEW_TAG = 0x10000000u;

// Optional seams filled by the process bring-up part (null: the defaults below).
struct WinSysHooks {
    // NtCreateThreadEx / worker-factory threads: create a guest thread starting at `start(arg)` (suspended when
    // `suspended`), stack sizes 0 = image defaults. Returns its WinThread index or ~0u. Null: STATUS_NOT_SUPPORTED.
    u32 (*create_thread)(WinProcess* p, u64 start, u64 arg, u64 stack_commit, u64 stack_reserve, bool suspended,
                         void* user);
    void* user;
};

struct WinSysConfig {
    const wchar_t* dll_dir;         // host folder whose files appear read-only as C:\Windows\System32 (null: GetSystemDirectoryW)
    const wchar_t* image_path;      // guest DOS path of the main image (C:\Users\user\Desktop\sample.exe)
    const wchar_t* image_host;      // host file backing it (read-only), may be null
    const wchar_t* command_line;    // informational (process parameters are the bring-up's)
    const void* stdin_data;         // served to reads of the standard input
    u32 stdin_size;
    u64 boot_time;                  // FILETIME of insns 0 (default 2026-01-01 00:00 UTC)
    u32 insns_per_tick;             // instructions per 100 ns tick (default 10: 100 M instructions = 1 s)
    u16 os_major, os_minor;         // 0: read from the DLL folder's ntdll version resource (else 10.0)
    u32 os_build, os_ubr;
    bool console_mode;              // std handles answer the ConDrv console protocol (else they look like pipes)
    bool worker_threads;            // worker factories start threads through hooks.create_thread (else never)
    u32 cookie;                     // ProcessCookie (default fixed)
};

enum WinSysWaitKind : u8 {
    WIN_WAIT_NONE,
    WIN_WAIT_OBJECTS,       // NtWaitForSingle/MultipleObjects, NtRemoveIoCompletion (objs)
    WIN_WAIT_DELAY,         // NtDelayExecution
    WIN_WAIT_ALERT,         // NtWaitForAlertByThreadId
    WIN_WAIT_KEYED,         // NtWaitForKeyedEvent: wake by a release with the same key
    WIN_WAIT_KEYED_RELEASE, // NtReleaseKeyedEvent: wake when a waiter with the key arrives
    WIN_WAIT_IOCP,          // NtRemoveIoCompletion(Ex) / NtWaitForWorkViaWorkerFactory: objs[0] = the port
};

constexpr u32 WIN_WAIT_MAX = 64;

// Per guest thread (index = WinProcess.threads index).
struct WinSysThread {
    u8 kind;                // WinSysWaitKind while the thread waits
    u8 all;                 // wait-all
    u8 alertable;
    u8 alerted;             // NtAlertThreadByThreadId pending
    u32 count;
    u32 objs[WIN_WAIT_MAX]; // object indices + 1
    u64 deadline;           // win_sys_now() value; ~0 = infinite
    u64 key;                // keyed events: key; iocp: guest out pointers (see objects.cpp)
    u64 out[4];             // completion outputs for IOCP waits
    u32 keyed_obj;          // keyed event object (+1, 0 = the global one)
};

struct WinSysName {         // named object (events, sections ... created with a name)
    wchar_t* name;
    u32 len;
    u32 obj;                // object index + 1
};

struct WinSysFile {         // per open file object (WinObject.data2 = index + 1)
    u32 node;               // VFS node (0 for devices)
    u32 options;            // CreateOptions
    u32 access;
    u8 device;              // WinSysDevice
    u8 delete_on_close;
    u8 pad[2];
    u32 enum_index;         // NtQueryDirectoryFile cursor
    wchar_t* pattern;       // NtQueryDirectoryFile mask (heap), null = "*"
    u32 pattern_len;
    u32 live;
};

enum WinSysDevice : u8 {
    WIN_DEV_NONE,           // a VFS file / directory
    WIN_DEV_NULL,           // \Device\Null
    WIN_DEV_CON_IN,         // console / std streams
    WIN_DEV_CON_OUT,
    WIN_DEV_CON_ERR,
    WIN_DEV_CON_SERVER,     // \Device\ConDrv connection (ProcessParameters->ConsoleHandle in console mode)
};

struct WinSysImageFacts {   // SECTION_IMAGE_INFORMATION source
    u64 image_base;         // preferred
    u32 size_of_image;
    u32 entry_rva;
    u64 stack_reserve, stack_commit;
    u16 subsystem, subsystem_major, subsystem_minor;
    u16 os_major, os_minor;
    u16 characteristics, dll_characteristics, machine;
    u32 loader_flags, checksum, file_size;
    bool has_code;
    bool relocatable;       // may map at another base (IMAGE_FILE_RELOCS_STRIPPED clear)
};

struct WinSysSection {
    u32 node;               // VFS node of the file (0 = pagefile-backed)
    u32 live;
    u64 size;               // MaximumSize / file size
    u32 prot;               // SectionPageProtection (PAGE_*)
    u32 attrs;              // AllocationAttributes (SEC_*)
    bool image;
    WinSysImageFacts img;
    u32 views;              // mapped views (keeps the record alive)
    u32 obj_refs;           // section objects referring to it (0 + no views: free)
};

struct WinSysPacket { u64 key, apc_ctx, info; u32 status; };
struct WinSysIocp {         // I/O completion port queue (WinObject.data = index + 1)
    Vec<WinSysPacket> q;
    u32 head;               // next packet to remove
    u32 live;
};
struct WinSysWorker {       // worker factory (WIN_OBJ_OTHER / WIN_OTHER_WORKER_FACTORY, data = index + 1)
    u32 iocp_obj;           // its completion port object (+1)
    u64 start, param;       // worker thread routine and argument
    u32 max_threads, threads;
    u64 stack_reserve, stack_commit;
};

// WinObject.flags of WIN_OBJ_OTHER objects
enum WinSysOtherKind : u16 {
    WIN_OTHER_KEYED_EVENT = 1,
    WIN_OTHER_WORKER_FACTORY,
    WIN_OTHER_SYMLINK,      // object-manager symbolic link: data = symlink table index
    WIN_OTHER_JOB,
    WIN_OTHER_DEBUG,
    WIN_OTHER_WAIT_COMPLETION,
    WIN_OTHER_PARTITION,
};

// Fake identity of the guest user (token, registry hive, profile).
constexpr const char* WIN_SYS_USER_SID = "S-1-5-21-1004336348-1177238915-682003330-1001";

struct WinSys {
    WinSysConfig cfg;
    WinSysHooks hooks;
    wchar_t dll_dir[260];
    wchar_t image_path[260];        // DOS path
    u64 skew;                       // ticks added to the instruction clock (timed waits of a lone thread)
    Vec<WinSysThread> threads;
    Vec<WinSysName> names;
    Vec<WinSysFile> files;
    Vec<WinSysSection> sections;
    Vec<WinSysIocp> iocps;
    Vec<WinSysWorker> workers;
    WinConsole* con;
    u64 next_luid;
    u32 keyed_global;               // object index + 1 of the implicit keyed event (handle 0)
    // Notes on things the guest asked for that are not implemented (unknown info classes ...), de-duplicated.
    Vec<char> notes;
    u32 note_count;
    u64 nls_locale_base, nls_locale_size;
};

bool win_sys_init(WinProcess* p, const WinSysConfig* cfg);       // cfg may be null (defaults)
void win_sys_free(WinProcess* p);
// Runs another registered handler on the same arguments (aliases such as NtCreateDirectoryObject).
u32 win_sys_syscall_call(WinSyscall* sc, const char* name);

// ---- clock (100 ns units) ----
u64 win_sys_now(const WinProcess* p);               // system time (FILETIME)
u64 win_sys_uptime(const WinProcess* p);            // interrupt time since boot
// Absolute deadline of an NT timeout (null = infinite ~0; negative = relative; positive = absolute system time).
u64 win_sys_deadline(const WinProcess* p, u64 timeout_ptr_value, bool has_timeout);

// ---- waits and the scheduler seam ----
// For a scheduler (bring-up part): after a slice, a thread whose state is WIN_THREAD_WAITING blocked inside a system
// call. win_sys_wake completes every wait that is now satisfied or timed out (rax = status in the thread's ctx, state
// = READY) and returns how many woke. win_sys_idle advances the clock to the earliest deadline when no thread can run
// (false: deadlock, every thread waits forever).
u32 win_sys_wake(WinProcess* p);
bool win_sys_idle(WinProcess* p);
bool win_sys_others_ready(const WinProcess* p);     // a thread other than the current one could run
WinSysThread* win_sys_thread(WinProcess* p, u32 index);
// Marks thread `index` terminated, signals its object, ends the process when it was the last one.
void win_sys_thread_exit(WinProcess* p, u32 index, u32 code);
// Ends the process: p->exited, exit code, the run stops (EMU_STOP_HOOK, "process exited ...").
void win_sys_process_exit(WinProcess* p, u32 code);

// ---- objects ----
WinObject* win_sys_obj(WinProcess* p, u32 obj);     // by index + 1
// Closes a handle with last-close actions (delete-on-close files, names, sections).
bool win_sys_close(WinProcess* p, u64 handle);
// Name of an object from OBJECT_ATTRIBUTES (NT path, root handle ignored for named objects).
u32 win_sys_name_find(WinProcess* p, const wchar_t* name, u32 len);     // object index + 1 or 0
bool win_sys_name_add(WinProcess* p, const wchar_t* name, u32 len, u32 obj);
bool win_sys_signaled(WinProcess* p, WinObject* o, u32 tid);   // would a wait on it succeed now (timers update)

// ---- guest structures ----
struct WinObjAttr {
    u64 root;               // RootDirectory handle
    u32 attributes;         // OBJ_*
    wchar_t name[1024];
    u32 len;                // chars; 0 = no name
};
// Reads OBJECT_ATTRIBUTES at `va` (0 allowed when `optional`). False: STATUS_ACCESS_VIOLATION / name too long.
u32 win_sys_read_oa(WinSyscall* sc, u64 va, WinObjAttr* oa, bool optional);
bool win_sys_put_iosb(WinSyscall* sc, u64 iosb, u32 status, u64 info);
bool win_sys_put_u32(WinSyscall* sc, u64 va, u32 v);
bool win_sys_put_u64(WinSyscall* sc, u64 va, u64 v);
bool win_sys_get_u64(WinSyscall* sc, u64 va, u64* v);
bool win_sys_get_u32(WinSyscall* sc, u64 va, u32* v);
// Writes `size` bytes of `data` to an output buffer of `cap` bytes (+ the needed size to ret_len if not 0).
// Returns SUCCESS, INFO_LENGTH_MISMATCH (cap < size; nothing written) or ACCESS_VIOLATION.
u32 win_sys_put_info(WinSyscall* sc, u64 buf, u32 cap, u64 ret_len, const void* data, u32 size);
// Records a one-line note about something unimplemented the guest asked for (shown by tools, de-duplicated).
void win_sys_note(WinProcess* p, const char* fmt, ...);
const char* win_sys_note_at(const WinProcess* p, u32 i);

// ---- memory protections ----
u8 win_prot_to_emu(u32 page_prot, bool* ok);        // PAGE_* -> EmuProt
u32 win_prot_from_emu(u8 prot, u8 type);            // EmuProt -> PAGE_*
bool win_sys_is_self(WinProcess* p, u64 process_handle);

// ---- images and sections (sys_section.cpp) ----
// Parses PE headers of a file image (bounds-checked). False: not a PE / unsupported.
bool win_image_facts(const u8* file, u64 size, WinSysImageFacts* out, u32* status);
// Maps a PE file as SEC_IMAGE does: headers + sections laid out at `base` (0: preferred base if free, else a free
// slot top-down below 0x7FF000000000, relocated like the kernel's ASLR mapping: header ImageBase updated). Pages are
// EMU_MEM_IMAGE with `tag`. Returns an NTSTATUS; *base / *size the view.
u32 win_image_map(WinProcess* p, const u8* file, u64 file_size, u64* base, u64* size, u32 tag);
// File contents of a VFS node for mapping (loads host-backed files). Null on failure.
const u8* win_sys_node_bytes(WinProcess* p, u32 node, u64* size);

// ---- files (sys_file.cpp / console.cpp) ----
WinSysFile* win_sys_file(WinProcess* p, u64 handle, WinObject** obj);     // file record of a file handle
u32 win_console_ioctl(WinSyscall* sc, WinSysFile* f, u32 code, u64 in, u32 in_len, u64* info);
// Reads a little-endian 4-byte FILETIME-ish version of a PE file's VS_FIXEDFILEINFO (FileVersion) from the host.
bool win_sys_file_version(const wchar_t* host_path, u16* major, u16* minor, u16* build, u16* ubr);
