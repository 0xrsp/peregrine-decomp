#pragma once
// Windows x64 process bring-up (DESIGN.md §6.18 "Windows bring-up", step 3).
//
// Builds what the NT kernel builds before the first user-mode instruction of a new process, from the real DLLs of a
// DLL folder (default: the host's System32, only READ): the sample and ntdll mapped as SEC_IMAGE views,
// KUSER_SHARED_DATA at 0x7FFE0000, the ApiSet schema map, PEB, RTL_USER_PROCESS_PARAMETERS, the main thread's TEB /
// stack and ntdll!LdrSystemDllInitBlock; then the thread starts at ntdll!LdrInitializeThunk with a CONTEXT whose rip is
// ntdll!RtlUserThreadStart (rcx = image entry, rdx = PEB), as on hardware. From there the real loader runs; only NT
// system calls are emulated (WIN_SYSCALL, win.h). Also here: user-mode exception delivery through
// KiUserExceptionDispatcher (NtContinue / NtRaiseException), the instruction-count clock (KUSER time fields), the
// deterministic thread scheduler and the NLS system calls.
//
//   WinProcess p = {};  Emu e;  emu_init(&e, nullptr);
//   WinProcessOpts o = {};                                       // defaults: System32, C:\Users\User\Desktop\<name>
//   if (!win_process_create(&p, &e, exe_bytes, exe_size, L"sample.exe", &o, err, sizeof(err))) ...
//   WinRunOpts r = {};  r.max_insns = 100000000;
//   u8 why = win_process_run(&p, &r);                            // EmuStopReason; p.boot->stop_msg, p.exited ...
//   win_process_free(&p);  emu_free(&e);
//
// Every value reaching the guest is deterministic: nothing comes from the host clock, host randomness or host
// machine facts (the DLL folder's version resource decides the OS version fields).
#include "core/file.h"
#include "emu/win/win.h"

// ---- guest layouts (x64, Windows 10 / 11; tests compare them with the host's own structures) ----

constexpr u64 WIN_KUSD_VA = 0x7FFE0000;     // KUSER_SHARED_DATA (read-only page)

enum : u32 {                                // PEB
    WIN_PEB_BITFIELD = 0x003, WIN_PEB_MUTANT = 0x008, WIN_PEB_IMAGE_BASE = 0x010, WIN_PEB_LDR = 0x018,
    WIN_PEB_PROCESS_PARAMETERS = 0x020, WIN_PEB_PROCESS_HEAP = 0x030, WIN_PEB_API_SET_MAP = 0x068,
    WIN_PEB_ANSI_CODE_PAGE_DATA = 0x0A0, WIN_PEB_OEM_CODE_PAGE_DATA = 0x0A8, WIN_PEB_UNICODE_CASE_TABLE = 0x0B0,
    WIN_PEB_NUMBER_OF_PROCESSORS = 0x0B8, WIN_PEB_NT_GLOBAL_FLAG = 0x0BC, WIN_PEB_CRITSEC_TIMEOUT = 0x0C0,
    WIN_PEB_HEAP_SEGMENT_RESERVE = 0x0C8, WIN_PEB_HEAP_SEGMENT_COMMIT = 0x0D0, WIN_PEB_HEAP_DECOMMIT_TOTAL = 0x0D8,
    WIN_PEB_HEAP_DECOMMIT_BLOCK = 0x0E0, WIN_PEB_NUMBER_OF_HEAPS = 0x0E8, WIN_PEB_MAX_HEAPS = 0x0EC,
    WIN_PEB_OS_MAJOR = 0x118, WIN_PEB_OS_MINOR = 0x11C, WIN_PEB_OS_BUILD = 0x120, WIN_PEB_OS_CSD = 0x122,
    WIN_PEB_OS_PLATFORM = 0x124, WIN_PEB_SUBSYSTEM = 0x128, WIN_PEB_SUBSYSTEM_MAJOR = 0x12C,
    WIN_PEB_SUBSYSTEM_MINOR = 0x130, WIN_PEB_AFFINITY = 0x138, WIN_PEB_SESSION_ID = 0x2C0,
    WIN_PEB_ACTIVE_CODE_PAGE = 0x34C, WIN_PEB_OEM_CODE_PAGE = 0x34E, WIN_PEB_USE_CASE_MAPPING = 0x350,
    WIN_PEB_SIZE = 0x7D0,
};

enum : u32 {                                // TEB
    WIN_TEB_EXCEPTION_LIST = 0x000, WIN_TEB_STACK_BASE = 0x008, WIN_TEB_STACK_LIMIT = 0x010,
    WIN_TEB_VERSION = 0x020, WIN_TEB_SELF = 0x030, WIN_TEB_CLIENT_ID = 0x040, WIN_TEB_TLS_POINTER = 0x058,
    WIN_TEB_PEB = 0x060, WIN_TEB_LAST_ERROR = 0x068, WIN_TEB_CURRENT_LOCALE = 0x108, WIN_TEB_RNG_STATE = 0x260,
    WIN_TEB_EXCEPTION_CODE = 0x2C0, WIN_TEB_TXFS_CONTEXT = 0x2E8, WIN_TEB_REAL_CLIENT_ID = 0x7D8,
    WIN_TEB_LAST_STATUS = 0x1250, WIN_TEB_STATIC_UNICODE = 0x1258, WIN_TEB_STATIC_UNICODE_BUF = 0x1268,
    WIN_TEB_DEALLOCATION_STACK = 0x1478, WIN_TEB_TLS_SLOTS = 0x1480, WIN_TEB_TLS_LINKS = 0x1680,
    WIN_TEB_TLS_EXPANSION = 0x1780, WIN_TEB_SAME_TEB_FLAGS = 0x17EE, WIN_TEB_GROUP_AFFINITY = 0x1860,
    WIN_TEB_SIZE = 0x1878,
};

enum : u32 {                                // RTL_USER_PROCESS_PARAMETERS
    WIN_PP_MAX_LENGTH = 0x000, WIN_PP_LENGTH = 0x004, WIN_PP_FLAGS = 0x008, WIN_PP_CONSOLE_HANDLE = 0x010,
    WIN_PP_CONSOLE_FLAGS = 0x018, WIN_PP_STDIN = 0x020, WIN_PP_STDOUT = 0x028, WIN_PP_STDERR = 0x030,
    WIN_PP_CURDIR = 0x038, WIN_PP_CURDIR_HANDLE = 0x048, WIN_PP_DLL_PATH = 0x050, WIN_PP_IMAGE_PATH = 0x060,
    WIN_PP_COMMAND_LINE = 0x070, WIN_PP_ENVIRONMENT = 0x080, WIN_PP_SHOW_WINDOW = 0x0A8,
    WIN_PP_WINDOW_TITLE = 0x0B0, WIN_PP_DESKTOP = 0x0C0, WIN_PP_SHELL_INFO = 0x0D0, WIN_PP_RUNTIME_DATA = 0x0E0,
    WIN_PP_ENV_SIZE = 0x3F0, WIN_PP_ENV_VERSION = 0x3F8, WIN_PP_SIZE = 0x450,   // strings follow at 0x450
};

enum : u32 {                                // KUSER_SHARED_DATA
    WIN_KUSD_TICK_MULTIPLIER = 0x004, WIN_KUSD_INTERRUPT_TIME = 0x008, WIN_KUSD_SYSTEM_TIME = 0x014,
    WIN_KUSD_TIME_ZONE_BIAS = 0x020, WIN_KUSD_IMAGE_NUMBER_LOW = 0x02C, WIN_KUSD_IMAGE_NUMBER_HIGH = 0x02E,
    WIN_KUSD_NT_SYSTEM_ROOT = 0x030, WIN_KUSD_MAX_STACK_TRACE = 0x238, WIN_KUSD_TIME_ZONE_ID = 0x240,
    WIN_KUSD_LARGE_PAGE_MIN = 0x244, WIN_KUSD_RNG_SEED_VERSION = 0x250, WIN_KUSD_NT_BUILD = 0x260,
    WIN_KUSD_PRODUCT_TYPE = 0x264, WIN_KUSD_PRODUCT_VALID = 0x268, WIN_KUSD_NATIVE_ARCH = 0x26A,
    WIN_KUSD_NT_MAJOR = 0x26C, WIN_KUSD_NT_MINOR = 0x270, WIN_KUSD_PROCESSOR_FEATURES = 0x274,
    WIN_KUSD_RESERVED1 = 0x2B4, WIN_KUSD_RESERVED3 = 0x2B8, WIN_KUSD_BOOT_ID = 0x2C4, WIN_KUSD_SUITE_MASK = 0x2D0,
    WIN_KUSD_KD_DEBUGGER = 0x2D4, WIN_KUSD_MITIGATION_POLICIES = 0x2D5, WIN_KUSD_CYCLES_PER_YIELD = 0x2D6,
    WIN_KUSD_ACTIVE_CONSOLE = 0x2D8, WIN_KUSD_COMPLUS = 0x2E0, WIN_KUSD_PHYS_PAGES = 0x2E8,
    WIN_KUSD_SAFE_BOOT = 0x2EC, WIN_KUSD_SHARED_DATA_FLAGS = 0x2F0, WIN_KUSD_TEST_RET = 0x2F8,
    WIN_KUSD_QPC_FREQUENCY = 0x300, WIN_KUSD_SYSTEM_CALL = 0x308, WIN_KUSD_FULL_PHYS_PAGES = 0x310,
    WIN_KUSD_TICK_COUNT = 0x320, WIN_KUSD_COOKIE = 0x330, WIN_KUSD_CONSOLE_FG_PID = 0x338,
    WIN_KUSD_UNPARKED_COUNT = 0x36A, WIN_KUSD_LANG_GENERATION = 0x3A4, WIN_KUSD_INTERRUPT_TIME_BIAS = 0x3B0,
    WIN_KUSD_QPC_BIAS = 0x3B8, WIN_KUSD_ACTIVE_PROCESSORS = 0x3C0, WIN_KUSD_ACTIVE_GROUPS = 0x3C4,
    WIN_KUSD_QPC_DATA = 0x3C6, WIN_KUSD_XSTATE = 0x3D8, WIN_KUSD_SIZE = 0x738,
};

enum : u32 {                                // ntdll!LdrSystemDllInitBlock (PS_SYSTEM_DLL_INIT_BLOCK)
    WIN_IB_SIZE = 0x00, WIN_IB_WOW_RELOCATION = 0x08, WIN_IB_NATIVE_RELOCATION = 0x10, WIN_IB_WOW64_INFO = 0x18,
    WIN_IB_RNG_DATA = 0x98, WIN_IB_FLAGS = 0x9C, WIN_IB_MITIGATION_OPTIONS = 0xA0, WIN_IB_CFG_BITMAP = 0xB8,
    WIN_IB_CFG_BITMAP_SIZE = 0xC0, WIN_IB_MITIGATION_AUDIT = 0xD8, WIN_IB_SCP_CFG_CHECK = 0xF0,
};

enum : u32 {                                // CONTEXT (AMD64)
    WIN_CTX_P1HOME = 0x00, WIN_CTX_FLAGS = 0x30, WIN_CTX_MXCSR = 0x34, WIN_CTX_SEGCS = 0x38, WIN_CTX_SEGDS = 0x3A,
    WIN_CTX_SEGES = 0x3C, WIN_CTX_SEGFS = 0x3E, WIN_CTX_SEGGS = 0x40, WIN_CTX_SEGSS = 0x42, WIN_CTX_EFLAGS = 0x44,
    WIN_CTX_DR0 = 0x48, WIN_CTX_RAX = 0x78,     // rax rcx rdx rbx rsp rbp rsi rdi r8..r15: 8 bytes each from 0x78
    WIN_CTX_RIP = 0xF8, WIN_CTX_FLTSAVE = 0x100, WIN_CTX_XMM0 = 0x1A0, WIN_CTX_VECTOR_CONTROL = 0x4A0,
    WIN_CTX_SIZE = 0x4D0,
    WIN_CTX_EX_SIZE = 0x20,                     // CONTEXT_EX after the CONTEXT in exception frames (+ alignment)
};

enum : u32 {                                // CONTEXT.ContextFlags
    WIN_CONTEXT_AMD64 = 0x100000, WIN_CONTEXT_CONTROL = 0x100001, WIN_CONTEXT_INTEGER = 0x100002,
    WIN_CONTEXT_SEGMENTS = 0x100004, WIN_CONTEXT_FLOATING_POINT = 0x100008, WIN_CONTEXT_DEBUG_REGISTERS = 0x100010,
    WIN_CONTEXT_FULL = 0x10000B, WIN_CONTEXT_ALL = 0x10001F, WIN_CONTEXT_XSTATE = 0x100040,
};

enum : u32 {                                // EXCEPTION_RECORD (64-bit)
    WIN_ER_CODE = 0x00, WIN_ER_FLAGS = 0x04, WIN_ER_RECORD = 0x08, WIN_ER_ADDRESS = 0x10, WIN_ER_NPARAMS = 0x18,
    WIN_ER_INFO = 0x20, WIN_ER_SIZE = 0x98, WIN_ER_MAX_PARAMS = 15,
};

// Exception codes (NTSTATUS) the bring-up raises or recognizes.
constexpr u32 WIN_EXC_GUARD_PAGE = 0x80000001;
constexpr u32 WIN_EXC_DATATYPE_MISALIGNMENT = 0x80000002;
constexpr u32 WIN_EXC_BREAKPOINT = 0x80000003;
constexpr u32 WIN_EXC_SINGLE_STEP = 0x80000004;
constexpr u32 WIN_EXC_ACCESS_VIOLATION = 0xC0000005;
constexpr u32 WIN_EXC_ILLEGAL_INSTRUCTION = 0xC000001D;
constexpr u32 WIN_EXC_NONCONTINUABLE = 0xC0000025;
constexpr u32 WIN_EXC_INT_DIVIDE_BY_ZERO = 0xC0000094;
constexpr u32 WIN_EXC_INT_OVERFLOW = 0xC0000095;
constexpr u32 WIN_EXC_PRIVILEGED_INSTRUCTION = 0xC0000096;
constexpr u32 WIN_EXC_STACK_OVERFLOW = 0xC00000FD;
constexpr u32 WIN_EXC_FLOAT_DENORMAL = 0xC000008D;
constexpr u32 WIN_EXC_FLOAT_DIVIDE_BY_ZERO = 0xC000008E;
constexpr u32 WIN_EXC_FLOAT_INEXACT = 0xC000008F;
constexpr u32 WIN_EXC_FLOAT_INVALID = 0xC0000090;
constexpr u32 WIN_EXC_FLOAT_OVERFLOW = 0xC0000091;
constexpr u32 WIN_EXC_FLOAT_STACK_CHECK = 0xC0000092;
constexpr u32 WIN_EXC_FLOAT_UNDERFLOW = 0xC0000093;
constexpr u32 WIN_EXC_ASSERTION_FAILURE = 0xC0000420;
constexpr u32 WIN_EXC_STACK_BUFFER_OVERRUN = 0xC0000409;   // __fastfail (int 0x29)
constexpr u32 WIN_EXCEPTION_NONCONTINUABLE = 1;            // ExceptionFlags

// Other statuses of this part (prefixed apart from win.h's list so the syscall part can add its own).
constexpr u32 WIN_BOOT_STATUS_ALERTED = 0x00000101;
constexpr u32 WIN_BOOT_STATUS_IMAGE_NOT_AT_BASE = 0x40000003;
constexpr u32 WIN_BOOT_STATUS_INVALID_IMAGE_FORMAT = 0xC000007B;
constexpr u32 WIN_BOOT_STATUS_INVALID_IMAGE_NOT_MZ = 0xC000012F;
constexpr u32 WIN_BOOT_STATUS_IMAGE_MACHINE_MISMATCH = 0xC0000221;  // STATUS_IMAGE_MACHINE_TYPE_MISMATCH

// ---- images ----

// What NtCreateSection(SEC_IMAGE) / NtQuerySection(SectionImageInformation) need and what the mapping produced.
struct WinImageInfo {
    u64 base;               // where it was mapped (0 when only parsed)
    u64 size;               // SizeOfImage rounded to pages
    u64 preferred_base;     // OptionalHeader.ImageBase as in the file
    u64 entry;              // VA of AddressOfEntryPoint (0 = none); RVA when only parsed
    u64 stack_reserve, stack_commit, heap_reserve, heap_commit;
    u32 entry_rva;
    u32 headers_size;
    u32 checksum;
    u32 loader_flags;
    u32 file_size;
    u16 machine;            // IMAGE_FILE_MACHINE_*
    u16 characteristics;    // IMAGE_FILE_*
    u16 dll_characteristics;
    u16 subsystem;
    u16 subsystem_major, subsystem_minor;
    u16 os_major, os_minor;
    bool relocated;         // relocations were applied (base != preferred_base)
    bool has_code;
    u32 reloc_skipped;      // relocation entries of types we don't apply (warnings)
};

// Parses a PE file (bytes as on disk) without mapping it: NTSTATUS (SUCCESS, INVALID_IMAGE_NOT_MZ,
// INVALID_IMAGE_FORMAT, IMAGE_MACHINE_MISMATCH for non-x64).
u32 win_image_parse(const u8* file, u64 size, WinImageInfo* out);

// Maps a PE file the way NtMapViewOfSection maps a SEC_IMAGE section: headers + sections at their RVAs (raw data
// copied, the rest zero), section protections (copy-on-write pages are plain writable), relocations applied by the
// "kernel" when the base differs from the preferred one (OptionalHeader.ImageBase in the mapped headers is updated,
// as the kernel does, so ntdll never relocates twice). `base` 0: DLLs with DYNAMIC_BASE go top-down into the DLL
// region below 0x7FFF00000000, everything else at its preferred base, else the lowest free 64 KiB-aligned range.
// `name` (file name, optional) is recorded in the module list. Returns an NTSTATUS (SUCCESS even when relocated).
u32 win_map_image(WinProcess* p, const u8* file, u64 size, u64 base, const wchar_t* name, WinImageInfo* out);
// The loader unmapped an image view (NtUnmapViewOfSection): drops it from the module list.
void win_module_unmapped(WinProcess* p, u64 base);

struct WinModule {
    u64 base, size;
    u64 entry;
    wchar_t name[64];
};
const WinModule* win_module_at(const WinProcess* p, u64 va);     // module containing va, or null
// Name ("kernel32.dll") and base of the image mapped at va: the module list, else any EMU_MEM_IMAGE allocation's
// export directory name (DLLs the loader mapped through sections). False when va is not in an image.
bool win_image_name_at(WinProcess* p, u64 va, char* name, u32 cap, u64* base);
// Exported function / data address by name, read from the mapped image in guest memory (0 = not found / forwarder).
u64 win_export_find(WinProcess* p, u64 image_base, const char* name);

// Reads a file of the DLL folder (READ only, memory-mapped). `name` is a file name ("kernel32.dll"); no paths.
bool win_dll_read(const WinProcess* p, const wchar_t* name, MappedFile* out);
// FileVersion / ProductVersion from a PE file's version resource (VS_FIXEDFILEINFO): major.minor.build.revision.
bool win_pe_version(const u8* file, u64 size, u16 ver[4]);

// ---- process ----

struct WinSandboxConfig;
struct WinSandbox;

struct WinProcessOpts {
    const wchar_t* dll_dir;         // host folder with the real DLLs (READ only); null = GetSystemDirectoryW
    const wchar_t* image_path;      // guest path; null = C:\Users\User\Desktop\<name>
    const wchar_t* command_line;    // null = "\"<image path>\""
    const wchar_t* current_dir;     // null = the image's directory (with a trailing backslash)
    const wchar_t* const* env;      // extra "NAME=value" entries overriding the defaults, null-terminated; may be null
    u64 start_time;                 // guest UTC FILETIME at instruction 0; 0 = 2026-01-01 00:00:00
    u32 quantum;                    // instructions per thread time slice; 0 = 100 000
    bool stop_on_unknown_syscall;   // stop at the first system call without handler
    // For setup hooks (WinBoot.opts; the system call part's): the host file behind the sample, standard input, console
    // vs pipe std handles. The bytes given to win_process_create are in WinBoot.image_data as well.
    const wchar_t* image_host;
    const void* stdin_data;
    u32 stdin_size;
    bool console_mode;
    const WinSandboxConfig* sandbox;            // fake network / API trace / report (sandbox.h); null = defaults
};

struct WinRunOpts {
    u64 max_insns;                  // 0 = Emu.default_max_insns (total for this call, all threads)
    u32 time_ms;                    // wall clock for this call; 0 = Emu.default_time_ms
};

// Waits: a system call that blocks sets sc->block and calls win_wait_begin. The scheduler polls `fn` (if any) each
// time it looks for a runnable thread; fn returns true when the wait is satisfied after writing the result to
// t->ctx.gpr[EMU_RAX]. A deadline (win_now units, 0 = none) ends the wait with STATUS_TIMEOUT. The system call
// part's object waits (objects.cpp) are built on this.
typedef bool (*WinWaitFn)(WinProcess* p, WinThread* t, const u64* data);

struct WinThreadBoot {              // per-thread bring-up / scheduler state (same index as WinProcess.threads)
    WinWaitFn wait_fn;
    u64 wait_data[6];
    u32 timeout_status;             // rax when the deadline ends the wait
    u32 suspend;                    // suspend count (win_thread_create's `suspended`; the system call part models
                                    // suspension as WAITING without a wait instead)
    u64 stack_reserve_lo;           // DeallocationStack: bottom of the stack reservation
};

struct WinSysStat {
    const char* name;
    u32 nr;
    u32 calls;
};

struct WinNlsView {
    u32 type, data;
    u64 va, size;
};

struct WinSetupReg;
struct WinApiStubState;

struct WinBoot {
    wchar_t dll_dir[260];
    wchar_t image_name[64];
    wchar_t image_path[260];        // guest path of the sample (the VFS exposes it there)
    Arena arena;                    // Images of ntdll / the sample (export tables, syscall binding)
    MappedFile ntdll_file;
    Image ntdll_img;
    bool ntdll_loaded;
    u16 version[4];                 // ntdll FileVersion: major minor build revision
    u64 image_base, image_entry;
    WinImageInfo image_info;
    u64 ntdll_base;
    u64 ldr_initialize_thunk, rtl_user_thread_start, ki_user_exception_dispatcher, ki_user_apc_dispatcher;
    u64 init_block;                 // ntdll!LdrSystemDllInitBlock
    u64 peb;
    u64 params;
    u64 api_set_map, api_set_size;
    Vec<WinModule> modules;
    Vec<WinThreadBoot> tb;
    Vec<WinNlsView> nls;
    Vec<WinSysStat> unimplemented;  // system calls that had no handler, with counts
    // clock
    u64 start_time;                 // FILETIME at instruction 0
    u64 idle_insns;                 // clock skipped while every thread waited (win_now = icount + idle_insns)
    u32 quantum;
    u64 slices, switches;
    u32 last_run;                   // thread index of the last slice
    // console handles for the process parameters (set by the system call part's setup hook)
    u64 console_handle, std_handle[3];
    // the caller's options and the sample's bytes, for setup hooks (pointers valid while the caller keeps them)
    WinProcessOpts opts;
    const u8* image_data;
    u64 image_size;
    // exceptions
    u64 exceptions;                 // delivered to KiUserExceptionDispatcher
    u32 last_exception_code;
    u64 last_exception_address;
    // run
    bool switch_pending;            // the running thread blocked / exited: pick another
    char stop_msg[256];
    u32 next_tid;
    WinApiStubState* api_stubs;     // DLL-boundary stub hooks (apistub.cpp)
    WinSandbox* sandbox;            // sandbox environment: network, events for the run report (sandbox.h)
};

bool win_process_create(WinProcess* p, Emu* e, const u8* exe, u64 exe_size, const wchar_t* exe_name,
                        const WinProcessOpts* o, char* err, u32 err_cap);
void win_process_free(WinProcess* p);
// Runs threads until the process exits, a limit is reached, or something stops the run. Returns the EmuStopReason;
// p->exited / p->exit_code after exit, p->boot->stop_msg says why it stopped.
u8 win_process_run(WinProcess* p, const WinRunOpts* o);

// ---- threads and the clock ----

// Creates a thread like the kernel: stack (reserve / commit, 3 guard pages), TEB, initial context at
// LdrInitializeThunk with the CONTEXT for RtlUserThreadStart(start, arg). Returns the thread index or ~0u.
u32 win_thread_create(WinProcess* p, u64 start, u64 arg, u64 stack_reserve, u64 stack_commit, bool suspended);
WinThreadBoot* win_thread_boot(WinProcess* p, u32 index);
void win_thread_exit(WinProcess* p, u32 index, u32 code);        // marks it terminated (frees nothing guest-side)
// Blocks the calling thread (sets sc->block): woken by `fn` returning true, by win_thread_wake, or at `deadline`
// with rax = timeout_status (STATUS_TIMEOUT for waits; NtDelayExecution passes STATUS_SUCCESS).
void win_wait_begin(WinSyscall* sc, u64 deadline, WinWaitFn fn, const u64* data, u32 count,
                    u32 timeout_status = WIN_STATUS_TIMEOUT);
// Ends thread i's wait from outside (another thread signalled the object): rax = status, runnable again.
void win_thread_wake(WinProcess* p, u32 i, u32 status);
// Ends the caller's time slice after this system call (NtYieldExecution, Sleep(0)).
void win_yield(WinSyscall* sc);
// Clock: win_now = instructions retired + instructions skipped while every thread waited; the OS clock is
// win_now / 100 in 100 ns ticks (one instruction = 1 ns). One clock for KUSER_SHARED_DATA, NtQuerySystemTime, QPC,
// timers and timeouts. Boot is at instruction 0: interrupt time starts at 0.
u64 win_now(const WinProcess* p);                   // instructions
u64 win_interrupt_time(const WinProcess* p);        // 100 ns units since boot
u64 win_system_time(const WinProcess* p);           // FILETIME (UTC)
u64 win_qpc(const WinProcess* p);                   // performance counter (frequency 10 MHz)
// NT timeout (negative = relative 100 ns, positive = absolute FILETIME) -> win_now deadline; 0 = no timeout.
u64 win_deadline(const WinProcess* p, i64 nt_timeout);
void win_clock_update(WinProcess* p);               // writes the KUSER_SHARED_DATA time fields

// ---- exceptions ----

struct WinExceptionRecord {
    u32 code, flags;
    u64 record;             // nested record (guest pointer)
    u64 address;
    u32 nparams;
    u64 params[WIN_ER_MAX_PARAMS];
};
// CONTEXT (WIN_CTX_SIZE bytes) <-> CPU state for the parts in `flags` (WIN_CONTEXT_*).
void win_context_from_cpu(const EmuCpu* c, u32 flags, u8* ctx);
void win_cpu_from_context(EmuCpu* c, const u8* ctx);    // uses the record's ContextFlags
// Delivers an exception to the current thread as the kernel does: CONTEXT (from `state`) + CONTEXT_EX +
// EXCEPTION_RECORD + machine frame on the guest stack, rip = KiUserExceptionDispatcher. False if the stack is not
// writable (the process dies: the run stops).
bool win_exception_deliver(WinProcess* p, const WinExceptionRecord* r, const EmuCpu* state);
// Emu exception hook (installed by win_process_create): hardware exception -> NTSTATUS record -> delivery.
u32 win_exception_hook(Emu* e, EmuException* x, void* user);
// Grows thread `ti`'s stack when `va` hit its guard region (as the kernel does on a guard-page fault in a stack):
// pages down to va become read / write, three guard pages go below, TEB.StackLimit follows. False when va is not in
// that thread's stack reservation; *overflow when the guard region no longer fits (STATUS_STACK_OVERFLOW).
bool win_stack_grow(WinProcess* p, u32 ti, u64 va, bool* overflow);

// ---- setup hooks: other parts plug into process creation without a central list ----
//     WIN_PROCESS_SETUP(tracer, WIN_SETUP_LATE) { ...; return true; }
// Called in `order` after images, KUSER_SHARED_DATA, PEB and the ApiSet map exist and before the process parameters
// are written: the system call part creates p->vfs / p->reg / p->sys at WIN_SETUP_ENV and sets boot->console_handle /
// std_handle at WIN_SETUP_CONSOLE (sys_util.cpp).
enum WinSetupOrder : u32 { WIN_SETUP_ENV = 100, WIN_SETUP_CONSOLE = 200, WIN_SETUP_LATE = 300 };
typedef bool (*WinSetupFn)(WinProcess* p, char* err, u32 err_cap);
struct WinSetupReg {
    const char* name;
    u32 order;
    WinSetupFn fn;
    void (*free)(WinProcess* p);    // optional: called by win_process_free
    WinSetupReg* next;
};
void win_setup_register(WinSetupReg* r);
struct WinSetupAutoReg {
    WinSetupAutoReg(WinSetupReg* r) { win_setup_register(r); }
};
#define WIN_PROCESS_SETUP(Name, Order)                                               \
    static bool win_setup_##Name(WinProcess* p, char* err, u32 err_cap);             \
    static WinSetupReg win_setup_##Name##_reg = { #Name, Order, win_setup_##Name, nullptr, nullptr }; \
    static WinSetupAutoReg win_setup_##Name##_auto(&win_setup_##Name##_reg);         \
    static bool win_setup_##Name(WinProcess* p, char* err, u32 err_cap)
