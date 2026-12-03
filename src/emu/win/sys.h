#pragma once
// System-call layer of the Windows sandbox (DESIGN.md §6.18): the state behind
// WinProcess.sys (struct WinSys) and the helpers shared by the Nt* handlers in sys_*.cpp / objects.cpp / console.cpp.
// Built on the process bring-up (boot.h): its clock (win_now / win_system_time), scheduler (win_wait_begin, thread
// creation and exit) and SEC_IMAGE mapper (win_map_image).
//
// A bring-up process gets everything through setup hooks (sys_util.cpp: WIN_PROCESS_SETUP): the VFS / registry /
// objects at WIN_SETUP_ENV, the standard handles at WIN_SETUP_CONSOLE. Without the bring-up (unit tests, tools):
//   win_sys_init(p, &cfg);            // after p->emu is set: VFS, registry, console; p->vfs / p->reg / p->sys
//   win_sys_free(p);
#include "emu/win/boot.h"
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

struct WinSysConfig {
    const wchar_t* dll_dir;         // host folder whose files appear read-only as C:\Windows\System32 (null: GetSystemDirectoryW)
    const wchar_t* image_path;      // guest DOS path of the main image (default C:\Users\User\Desktop\sample.exe)
    const void* image_data;         // the sample's bytes for the VFS (copied), may be null
    u64 image_size;
    const wchar_t* command_line;    // ProcessCommandLineInformation (process parameters are the bring-up's)
    const void* stdin_data;         // served to reads of the standard input
    u32 stdin_size;
    u16 os_major, os_minor;         // 0: read from the DLL folder's ntdll version resource (else 10.0)
    u32 os_build, os_ubr;
    bool console_mode;              // std handles answer the ConDrv console protocol (else they look like pipes)
    bool worker_threads;            // worker factories start threads (win_thread_create) when work is posted
    u32 cookie;                     // ProcessCookie (default fixed)
};

enum WinSysWaitKind : u8 {
    WIN_WAIT_NONE,
    WIN_WAIT_OBJECTS,       // NtWaitForSingle/MultipleObjects: objs
    WIN_WAIT_DELAY,         // NtDelayExecution
    WIN_WAIT_ALERT,         // NtWaitForAlertByThreadId
    WIN_WAIT_KEYED,         // NtWaitForKeyedEvent: woken by a release with the same key
    WIN_WAIT_KEYED_RELEASE, // NtReleaseKeyedEvent: woken when a waiter with the key arrives
    WIN_WAIT_IOCP,          // NtRemoveIoCompletion(Ex) / NtWaitForWorkViaWorkerFactory: objs[0] = the port
};

constexpr u32 WIN_WAIT_MAX = 64;

// Wait record per guest thread (index = WinProcess.threads index): what a blocked thread waits for. The bring-up
// scheduler polls it through the WinWaitFn given to win_wait_begin.
struct WinSysThread {
    u8 kind;                // WinSysWaitKind while the thread waits
    u8 all;                 // wait-all
    u8 alertable;
    u8 alerted;             // NtAlertThreadByThreadId pending
    u32 count;
    u32 objs[WIN_WAIT_MAX]; // object indices + 1
    u64 key;                // keyed events: key; IOCP: 0 = NtRemoveIoCompletion outputs, 1 = entry array outputs
    u64 out[4];             // IOCP wait outputs (guest pointers / count)
    u32 keyed_obj;          // keyed event object (+1, 0 = the implicit one)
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
    WIN_DEV_KSEC,           // \Device\KsecDD (bcryptprimitives' random seed)
    WIN_DEV_CMAPI,          // \Device\DeviceApi\CMApi (cfgmgr32 opens it in DllMain; no devices behind it)
    WIN_DEV_CON_IN,         // console / std streams
    WIN_DEV_CON_OUT,
    WIN_DEV_CON_ERR,
    WIN_DEV_CON_SERVER,     // \Device\ConDrv connection (ProcessParameters->ConsoleHandle in console mode)
};

struct WinSysSection {
    u32 node;               // VFS node of the file (0 = pagefile-backed)
    u32 live;
    u64 size;               // MaximumSize / file size
    u32 prot;               // SectionPageProtection (PAGE_*)
    u32 attrs;              // AllocationAttributes (SEC_*)
    bool image;
    WinImageInfo img;       // SEC_IMAGE: parsed headers (win_image_parse)
    u32 views;              // mapped views (keeps the record alive)
    u32 obj_refs;           // section objects referring to it (0 + no views: free)
    u8* init;               // pagefile-backed: initial contents (heap, `init_size` bytes; the CSR shared section), or null
    u64 init_size;          // allocated byte size of `init`
    u64 prefer_base;        // map views here when free (0 = anywhere)
};

struct WinSysView {         // a mapped view of a section
    u64 base;
    u32 section;            // WinSys.sections index
    bool image;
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
    u32 live;
};

struct WinSysWaitPacket {   // NtAssociateWaitCompletionPacket on an object not yet signalled (objects.cpp)
    u32 packet_obj, iocp_obj, target_obj;   // object indexes + 1
    u32 status;
    u64 key, apc, info;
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
    WIN_OTHER_PORT,         // LPC / ALPC port (CSR: data = 1)
};

// Fake identity of the guest user (token, registry hive, profile), consistent with the bring-up's environment
// (USERNAME=User, USERPROFILE=C:\Users\User, COMPUTERNAME=DESKTOP-PG01).
constexpr const char* WIN_SYS_USER_SID = "S-1-5-21-1004336348-1177238915-682003330-1001";

struct WinSys {
    WinSysConfig cfg;
    wchar_t dll_dir[260];
    wchar_t image_path[260];        // DOS path
    Vec<WinSysThread> threads;
    Vec<WinSysName> names;
    Vec<WinSysFile> files;
    Vec<WinSysSection> sections;
    Vec<WinSysView> views;
    Vec<WinSysIocp> iocps;
    Vec<WinSysWorker> workers;
    WinConsole* con;
    u64 next_luid;
    // Notes on things the guest asked for that are not implemented (unknown info classes ...), de-duplicated.
    Vec<char> notes;
    u32 note_count;
    u64 user_shared;                // win32k's read-only shared view for user32 (sys_user.cpp), 0 = not yet
    u64 ksec_rng;                   // \Device\KsecDD random stream position (deterministic)
    Vec<WinSysWaitPacket> wait_packets;   // pending thread-pool waits: posted when the target is signalled
};

bool win_sys_init(WinProcess* p, const WinSysConfig* cfg);       // cfg may be null (defaults)
void win_sys_free(WinProcess* p);
// Adds the sample's bytes to the VFS at its image path (what a bring-up process needs after win_process_create so
// the program can open its own file: the setup hooks don't see the exe bytes).
bool win_sys_set_sample(WinProcess* p, const void* data, u64 size);
// FILETIME of the process start (instruction 0).
u64 win_sys_start_time(const WinProcess* p);
// Runs another registered handler on the same arguments (aliases such as NtCreateDirectoryObject).
u32 win_sys_syscall_call(WinSyscall* sc, const char* name);

// ---- waits ----
WinSysThread* win_sys_thread(WinProcess* p, u32 index);
// Marks thread `index` terminated (win_thread_exit), abandons its mutants.
void win_sys_thread_exit(WinProcess* p, u32 index, u32 code);
// Ends the process: p->exited, exit code, the run stops (EMU_STOP_HOOK, "process exited ...").
void win_sys_process_exit(WinProcess* p, u32 code);

// ---- objects ----
WinObject* win_sys_obj(WinProcess* p, u32 obj);     // by index + 1
// Closes a handle with last-close actions (delete-on-close files, names, sections).
bool win_sys_close(WinProcess* p, u64 handle);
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
// Reads OBJECT_ATTRIBUTES at `va` (0 allowed when `optional`). Returns an NTSTATUS (ACCESS_VIOLATION, name invalid).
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

// ---- CSR (sys_csr.cpp): the client side of csrss that kernelbase's initialization needs ----
// NtOpenSection of \Sessions\<n>\Windows\SharedSection: creates the read-only shared section (static server data
// for basesrv). Returns NTSTATUS, or WIN_STATUS_OBJECT_NAME_NOT_FOUND for other names.
u32 win_sys_csr_open_section(WinSyscall* sc, const WinObjAttr* oa, u32 access, u64 out_handle);
// user32's CsrClientConnectToServer(server DLL 3): fills the USERCONNECT at `info` (`size` bytes, guest memory) with
// the SHAREDINFO of a minimal win32k (sys_user.cpp). Returns an NTSTATUS.
u32 win_user_connect(WinSyscall* sc, u64 info, u32 size);

// ---- sections (sys_section.cpp) ----
WinSysSection* win_sys_section(WinProcess* p, u64 handle, u32* index);  // section of a section handle
// Maps a view of section `index`: *base 0 = anywhere (or the section's preferred base); data views: offset / size
// (size 0 = to the end). NTSTATUS.
u32 win_sys_map_view(WinSyscall* sc, u32 index, u64* base, u64 offset, u64* size, u32 win_prot, u32 alloc_type);
u32 win_sys_view_node(WinProcess* p, u64 alloc_base);                 // VFS node behind a mapped view, 0 = none
void win_sys_image_info(u8* out_0x40, const WinImageInfo& info, u64 base);  // SECTION_IMAGE_INFORMATION

// ---- files (sys_file.cpp / console.cpp) ----
// File contents of a VFS node for mapping (loads host-backed files). Null on failure.
const u8* win_sys_node_bytes(WinProcess* p, u32 node, u64* size);
WinSysFile* win_sys_file(WinProcess* p, u64 handle, WinObject** obj);     // file record of a file handle
u32 win_console_ioctl(WinSyscall* sc, WinSysFile* f, u32 code, u64 in, u32 in_len, u64* info);
// Guest output to stdout (stream 1) / stderr (2): the console buffer and the bring-up's capture.
void win_console_put(WinProcess* p, u32 stream, const void* data, u32 size);
