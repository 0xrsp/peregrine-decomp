# Windows process bring-up (emu-win-process, 2026-12-01)

Step 3 part 1 of the emulator sandbox (DESIGN.md §6.18, PLAN.md "Emulator sandbox"): everything the NT kernel builds
before the first user-mode instruction of a new x64 process, from the real DLLs of a DLL folder (default System32,
only read), then the real `ntdll!LdrInitializeThunk` runs. Also the user-mode exception delivery, the deterministic
scheduler and instruction clock, the NLS / TLS system calls that touch bring-up structures, and the `emu_run`
command. For the integrator: "Decisions" and "Measured" go to DESIGN.md §12 / §14, "How to" to §6.18; the PLAN.md
step 3 item stays open (see "Where a run stops today").

**This branch contains a merge of `wt/emu-win-sys` (commits 8119e2f, 1fe1c1a)**: the bring-up is wired to the system
call part (VFS, registry, console, object waits, clock), see "Joined with the system call part". No file of that
part was edited.

## File map

| File | What |
|---|---|
| `src/emu/win/boot.h` | Public API: guest layout constants (PEB / TEB / process parameters / KUSER_SHARED_DATA / init block / CONTEXT / EXCEPTION_RECORD), `WinBoot`, `WinProcessOpts`, process / thread / clock / exception / image functions, `WIN_PROCESS_SETUP` hooks |
| `src/emu/win/process_int.h` | Internals shared by the bring-up files (constants, small writers, init steps) |
| `src/emu/win/process.cpp` | `win_process_create` / `win_process_free`: DLL folder, ntdll version + syscall binding, `win_sys_init`, image mapping, `LdrSystemDllInitBlock`, setup hooks, console handles, main thread |
| `src/emu/win/loader.cpp` | SEC_IMAGE mapping (`win_image_parse`, `win_map_image`), module list, export lookup in guest memory, image name at an address, DLL folder reads, version resource |
| `src/emu/win/peb.cpp` | KUSER_SHARED_DATA, ApiSet map, PEB, RTL_USER_PROCESS_PARAMETERS (+ environment), TEB |
| `src/emu/win/peb_nls.cpp` | `NtGetNlsSectionPtr` / `NtInitializeNlsFiles` (bound by name into bring-up processes) |
| `src/emu/win/peb_tls.cpp` | `NtSetInformationProcess(ProcessTlsInformation)` on the TEBs; other classes forward to the registered handler |
| `src/emu/win/except.cpp` | Hardware exception -> NTSTATUS record, delivery to `KiUserExceptionDispatcher`, `NtContinue`, `NtContinueEx`, `NtRaiseException`, CONTEXT conversion, stack growth through guard pages |
| `src/emu/win/sched.cpp` | Clock (KUSER time fields), threads (`win_thread_create` ...), waits, the scheduler (`win_process_run`), the syscall entry wrapper |
| `src/api/cmds_emu_run.cpp` | `emu_run <exe> [--dlls dir] [--max-insns N] [--time-ms N] [--trace syscalls\|api] [--trace-limit N] [--args "..."] [--stdin "..."] [--console] [--stop-on-unknown]` |
| `tests/test_emu_win_process.cpp` | 10 tests: layouts vs SDK headers and vs the host kernel's own structures, mapping / relocation, exceptions, stack growth, NLS, TLS info, scheduler / clock, fixtures, a run into ntdll |
| `tests/fixtures/emu_win.cmake`, `emu_nocrt.c`, `emu_hello.c` | Sandbox targets: no-CRT (kernel32 only: console write, file round trip, exit 42) and static-CRT hello world (printf, stdio file, exit 7) |

## How to use

```c++
Emu e;  emu_init(&e, nullptr);
WinProcess p = {};
WinProcessOpts o = {};                 // System32, C:\Users\User\Desktop\<name>, 2026-01-01, quantum 100 000
o.image_host = L"K:\\samples\\a.exe";  // the VFS serves the sample from there
char err[256];
if (!win_process_create(&p, &e, bytes, size, L"a.exe", &o, err, sizeof(err))) { ... }
WinRunOpts r = {};  r.max_insns = 100000000;  r.time_ms = 30000;
u8 why = win_process_run(&p, &r);      // EMU_STOP_NONE = the process exited (p.exited, p.exit_code)
// p.boot->stop_msg, p.boot->unimplemented (system calls without handler), win_console_output(p.sys->con, ...)
win_process_free(&p);  emu_free(&e);
```

CLI: `peregrine-cli emu_run build/release/fixtures/emu_nocrt_x64.exe --trace syscalls` prints image / ntdll / PEB,
the stop reason with `module+offset`, instruction count, exit code, captured stdout / stderr, the system call trace
(caller `module+offset`, object names of OBJECT_ATTRIBUTES / UNICODE_STRING arguments, status), the system calls
that had no handler and the system call part's notes.

## What the bring-up builds (order of `win_process_create`)

1. ntdll from the DLL folder: version resource (ProductVersion: OS major / minor / build / UBR), system call numbers
   (ntdll + win32u stubs, `win_syscalls_bind`), the bring-up's NLS / TLS handlers bound by name.
2. `win_sys_init` (system call part): VFS with the DLL folder as `C:\Windows\System32`, the sample at its guest path,
   registry hive, console, objects; clock = boot time + icount / 10.
3. KUSER_SHARED_DATA at 0x7FFE0000 (read-only page): versions, `C:\Windows`, processor features from the CPUID model,
   QPC 10 MHz without rdtsc bypass, XState zero, 1 processor, cookie, 8 GiB, time fields from the clock.
4. The sample (SEC_IMAGE, preferred base when free) and ntdll (DLL region top-down from 0x7FFF00000000).
5. `ntdll!LdrSystemDllInitBlock`: Size per build (0x128 on 26100+), NativeRelocation = ntdll base - preferred base,
   RngData constant, no mitigations, CfgBitMap 0 (CFG not enforced), SCP fields 0.
6. ApiSet map: `apisetschema.dll`'s `.apiset` section, read-only, PEB->ApiSetMap.
7. PEB (one page): as the kernel leaves it (values observed on a suspended child process of the host, see Measured).
8. Console handles from the system call part (pipe mode: ConsoleHandle = -1 detached; `--console`: ConDrv server).
9. Setup hooks (`WIN_PROCESS_SETUP(name, order)`), then process parameters: normalized, strings after the 0x450-byte
   structure, environment (defaults + `WinProcessOpts.env`, sorted, `=C:` entry), LoaderThreads = 1.
10. Main thread: 1 MiB (image SizeOfStackReserve) stack, image commit + 3 guard pages, TEB (two pages), thread object;
    CONTEXT { rip = RtlUserThreadStart, rcx = image entry, rdx = PEB, rsp = StackBase - 0x158 } on the stack, rip =
    LdrInitializeThunk, rcx = &CONTEXT, rdx = ntdll base, rsp = CONTEXT - 8 (entered like a called function).
11. Hooks: `e->syscall_hook` = the bring-up wrapper (clock, statistics, dispatch, thread switches),
    `e->exc_hook` = exception delivery.

## How to extend

- **More process state at creation**: `WIN_PROCESS_SETUP(myhook, WIN_SETUP_LATE) { ...; return true; }` in any
  `.cpp` (no list). Runs after the system call part, before the process parameters (may change console handles).
- **Threads from system calls**: `win_thread_create(p, start, arg, reserve, commit, suspended)` (stack + TEB + initial
  context, thread object); the system call part's `NtCreateThreadEx` reaches it through `WinSysHooks.create_thread`.
- **Blocking handlers outside objects.cpp**: `win_wait_begin(sc, deadline, fn, data, n, timeout_status)` (deadline
  from `win_deadline(p, nt_timeout)`), `win_thread_wake`, `win_yield`. Object waits go through the system call part's
  engine; the scheduler drives both (`win_sys_wake` / `win_sys_idle` at slice boundaries).
- **Exceptions from handlers**: build a `WinExceptionRecord` and call `win_exception_deliver(p, &r, &cpu)`;
  CONTEXT conversion: `win_context_from_cpu` / `win_cpu_from_context`.
- **Images**: `win_image_parse` (SECTION_IMAGE_INFORMATION facts), `win_map_image` (maps + relocates, adds to the module
  list), `win_export_find`, `win_image_name_at` (any EMU_MEM_IMAGE allocation, by export-directory name).

## Joined with the system call part

- One clock: `win_interrupt_time` / `win_system_time` are `win_sys_uptime` / `win_sys_now` when `p->sys` exists (boot
  time = `WinProcessOpts.start_time`, 10 instructions per 100 ns tick); KUSER InterruptTime / SystemTime / TickCount
  are rewritten from it at every system call and slice.
- Scheduler: `win_sys_wake` before picking a thread, `win_sys_idle` when nothing can run (advances its skew to the
  next deadline), our own `win_wait_begin` waits alongside; "deadlock" when neither has a deadline.
- The syscall wrapper ends a slice when the current thread blocked / ended / yielded (a handler that stopped the run
  while another thread can run is a yield; when no other thread can run, a handler's stop is a real stop: the
  system call part's single-thread deadlock report).
- Suspended threads created through `create_thread` follow the system call part's model (WAITING without a wait).
- Duplicate system call names: the bring-up **binds** its `NtGetNlsSectionPtr` / `NtInitializeNlsFiles` /
  `NtSetInformationProcess` (TLS class) into the process's table by name instead of registering them, so the system
  call part's registered versions stay unique and processes without the bring-up keep using them. The bring-up's
  `NtTestAlert` was dropped (the system call part has one). Recommendation: delete the system call part's NLS handlers
  (`sys_section.cpp`): they use section type 9 for normalization and lack type 14 (casing table, `l_intl.nls`), which
  ntdll 26100 asks for during init (types read from ntdll: 11 code page, 12 normalization, 14 casing; see Decisions),
  and they map a new view per call.
- Two image mappers exist: `win_map_image` (bring-up: the sample + ntdll, module list) and the system call part's
  `win_image_map` (NtMapViewOfSection of SEC_IMAGE sections). Both relocate like the kernel and update the mapped
  OptionalHeader.ImageBase. Keeping one is a cleanup for later (the module list then also covers loader-mapped DLLs;
  `win_image_name_at` already names them from their export directory).

## Decisions

- **Build number from ntdll's version resource**: the host kernel reports 26300 (PEB / KUSER of a suspended child) but
  every DLL in System32, ntoskrnl included, says 10.0.26100.9974. The task says "from ntdll's version resource", so
  the guest sees 26100 (PEB OSBuildNumber, KUSER NtBuildNumber, the system call part's registry). Tests compare the
  build with the resource, everything else with the host.
- **Structure values from the real kernel**: a test program created a suspended child of itself and dumped PEB /
  TEB / process parameters / initial CONTEXT / stack before any user-mode code ran (research only, no host code in the
  product). The bring-up writes the same fields: PEB Mutant -1, BitField 4 only when relocated, CriticalSectionTimeout
  -30 days, heap thresholds 0x100000 / 0x2000 / 0x10000 / 0x1000, MaximumNumberOfHeaps 16, platform 2, session 1,
  ActiveCodePage 1252 / OemCodePage 437 / UseCaseMapping 0x6A5; **the NLS data pointers (AnsiCodePageData ...) stay
  null** — current ntdll gets the tables through `NtGetNlsSectionPtr` (types read from its code: 11 = `C_<cp>.NLS`,
  12 = normalization `norm*.nls`, 14 = `l_intl.nls`) and `NtInitializeNlsFiles` (`locale.nls`), so "wiring them to the
  PEB" is done by those calls. TEB: Version 0x1E00, TxFsContext 0xFFFE, StaticUnicodeString { 0, 0x20A, buffer },
  RealClientId, DeallocationStack, SameTebFlags.InitialThread for the first thread, RngState (deterministic from the
  tid), CurrentLocale 0x409. Process parameters: Flags 0x4001, strings right after the structure.
- **Initial thread state**: GetThreadContext of the suspended child shows rip = RtlUserThreadStart, rcx = entry, rdx =
  PEB, rsp = StackBase - 0x158, EFLAGS 0x200, MXCSR 0x1F80, CS 0x33 / SS 0x2B; LdrInitializeThunk's code (`push rbx;
  sub rsp, 0x20; mov rbx, rcx; call LdrpInitialize; NtContinue(rbx, TRUE)`) needs rcx = that CONTEXT and a called-
  function stack alignment, so the CONTEXT goes below the initial rsp and LdrInitializeThunk starts at CONTEXT - 8.
- **CFG off through the init block**: CfgBitMap = 0 makes `LdrControlFlowGuardEnforced` false, so guard check /
  dispatch pointers keep their no-op defaults; no bitmap is built. The host's own init block also has CfgBitMap 0 on
  26300. The 24H2 SCP fields (0xF0..) are 0: ntdll falls back to its built-in routines (`cmovnz` on each).
- **No mitigations** (both mitigation maps 0): no CET shadow stacks, no strict handle checks.
- **XState disabled**: KUSER XState all zero, PF_XSAVE_ENABLED not set; kernel-built contexts never carry
  CONTEXT_XSTATE.
- **Processor features match the CPU core's default CPUID model** (emu-flow notes): SSE..SSE4.2, CX8 / CX16, RDTSC(P),
  NX, PAE, fastfail; not RDRAND (ntdll executes `rdrand` when PF_RDRAND is set — found by running), not AVX / XSAVE /
  FSGSBASE. One processor (PEB, KUSER, affinity) as the task asks; **the CPUID model reports 4 logical processors** —
  one of the two should change (a mismatch is a detection vector).
- **Exception frames as KiDispatchException builds them**: machine frame at (rsp - 0x28) & ~15, the record 0xA0 below
  it, CONTEXT + CONTEXT_EX (0x4F0) below that, rsp = CONTEXT; matches `KiUserExceptionDispatcher` (record at rsp +
  0x4F0) and its unwind data (machine frame at rsp + 0x590). CONTEXT_EX = { All -0x4D0 / 0x4F0, Legacy -0x4D0 / 0x4D0,
  XState 0x20 / 0 }. ContextFlags = CONTEXT_FULL | CONTEXT_SEGMENTS. Codes: #PF -> ACCESS_VIOLATION { 0 read / 1 write /
  8 execute, address } (guard pages outside stacks -> GUARD_PAGE_VIOLATION), non-canonical / other #GP ->
  ACCESS_VIOLATION at -1, privileged instructions -> PRIVILEGED_INSTRUCTION, #UD -> ILLEGAL_INSTRUCTION, #DE -> divide
  by zero vs overflow by the divisor, int3 -> BREAKPOINT at the int3 (1 parameter), #DB -> SINGLE_STEP, #AC ->
  DATATYPE_MISALIGNMENT, #XM -> the FLOAT_* code of the highest-priority MXCSR flag, `int 0x2c` -> ASSERTION_FAILURE,
  `int 0x2d` -> BREAKPOINT after the instruction, `int 0x29` (fastfail) -> the process ends with
  STACK_BUFFER_OVERRUN (never dispatched), other `int n` -> ACCESS_VIOLATION. A frame that can't be written ends the
  process (stop with a message).
- **Stack growth like the kernel**: a guard fault inside a thread's stack reservation commits the page(s), puts three
  guard pages below, moves TEB.StackLimit and retries the instruction; when the guard region no longer fits above the
  reservation's last page, STATUS_STACK_OVERFLOW is raised once. Exception frames probe the stack the same way.
- **NtRaiseException second chance ends the process** with the exception code (no debugger, no WER).
- **Clock**: 10 instructions per 100 ns tick (the system call part's default: 100 M instructions = 1 s, about real time
  at interpreter speed), boot at instruction 0, start 2026-01-01 UTC. KUSER QpcBypassEnabled = 0 so QPC goes through
  `NtQueryPerformanceCounter` (one clock, deterministic).
- **Scheduler**: round robin in thread order, quantum 100 000 instructions, waits polled at slice boundaries; when no
  thread can run the clock jumps to the earliest deadline; the slice boundaries depend only on instruction counts.
- **Image placement**: the sample at its preferred base (static analysis addresses stay valid), DLLs with ASLR top-down
  from 0x7FFF00000000 (Windows-like addresses), everything else lowest free 64 KiB. Relocation happens at map time
  and the mapped header's ImageBase is updated (as the kernel does), so the loader never relocates twice.
- **Images mapped from a host copy**: the image is laid out and relocated in a VirtualAlloc'd host buffer, then poked
  into guest memory in one call; section protections from characteristics (write-copy = writable), headers and gaps
  read-only, section alignment below a page = one RWX view.
- **ApiSet map = the file's `.apiset` section**: the host kernel's copy is 0x144 bytes larger on 26300 (registered
  schema extensions merged in); headers agree. Extension sets are therefore unknown to the guest for now.
- **LoaderThreads = 1** in the process parameters (no parallel loader workers to schedule).
- **Bring-up handlers bound by name, not registered** (see "Joined"): deterministic regardless of static-init order.
- **The system call part merged into this branch** so the glue could be written and tested where the internals are
  known; their files are untouched.

## Measured (2026-12-01, release, machine shared with ~15 agent builds)

- `peregrine-cli emu_run C:/Windows/System32/whoami.exe --max-insns 1`: 88 ms wall for the whole CLI run (startup,
  ntdll load + syscall binding, system call part init, KUSER / PEB / TEB / ApiSet / mapping, teardown).
- On this branch alone (core instruction set only) a run stops after 14 instructions at ntdll's first `xadd`
  (ALU part); the tests check that it stops cleanly.
- With the CPU parts merged (scratch integration of `wt/emu-alu`, `wt/emu-flow`, `wt/emu-sse`, `wt/emu-win-sys` and this
  branch, not committed): `emu_run emu_nocrt_x64.exe` runs **5.3 M instructions** of the real loader:
  LdrpInitializeProcess, heap creation, NLS, KnownDlls lookup, thread pool, mapping kernel32 + kernelbase, TLS
  (ProcessTlsInformation), then kernelbase's DllMain — and stops there with STATUS_DLL_INIT_FAILED (see below).
  Two system-call-part gaps had to be patched in that scratch tree to get there:
  `NtQuerySystemInformation(SystemNumaProcessorMap = 55)` and `NtQueryVirtualMemory(class 14 =
  MemoryImageExtensionInformation, "none" for ntdll / the sample)`.

## Where a run stops today (next steps for "hello world reaches main")

1. **CSR connection** (the blocker after the scratch patches): kernelbase's DllMain calls
   `CsrClientConnectToServer(L"\\Sessions\\1\\Windows", ...)` (ntdll `sub_180069448` on 26100): `NtOpenSection
   ("\Sessions\1\Windows\SharedSection")`, `NtCreateSection` (64 KiB port memory), `NtConnectPort("...\ApiPort")`
   with a CSR_API_CONNECTINFO, `NtMapViewOfSection` of the shared section, then PEB->ReadOnlySharedMemoryBase (0x88),
   ReadOnlyStaticServerData (0x98, array: [1] = BASE_STATIC_SERVER_DATA) and CsrServerReadOnlySharedMemoryBase (0x380)
   are set from the connect info, and kernelbase reads BASE_STATIC_SERVER_DATA (WindowsDirectory "C:\WINDOWS",
   WindowsSystemDirectory, NamedObjectDirectory "\Sessions\1\BaseNamedObjects" as the first three UNICODE_STRINGs,
   then time zone, NLS user info, SIDs ...: ~0xA00 bytes, layout readable from any host process's own copy at
   PEB->ReadOnlyStaticServerData[1] translated by (ReadOnlySharedMemoryBase - CsrServerReadOnlySharedMemoryBase)).
   Needs: a named SharedSection object with that content, `NtConnectPort` / `NtAlpcConnectPort` for ApiPort,
   probably `NtRequestWaitReplyPort` / `NtAlpcSendWaitReceivePort` answers for CsrClientCallServer messages.
2. The two scratch patches above (system call part).
3. After the CPU parts merge, `win_context_from_cpu` / `win_cpu_from_context` should also copy the x87 / MMX state
   now in `EmuCpu` (fcw, fsw, ftw, fop, fip, fdp, st[8]) into / from CONTEXT.FltSave (offsets: XMM_SAVE_AREA32 at
   0x100: ControlWord +0, StatusWord +2, TagWord +4 (abridged), ErrorOpcode +6, ErrorOffset +8, DataOffset +0x10,
   FloatRegisters +0x20).

## Known gaps

- APCs: none are queued (NtTestAlert is the system call part's, returns SUCCESS); KiUserApcDispatcher /
  NtQueueApcThread delivery is not implemented.
- `win_map_image` handles DIR64 / HIGHLOW / HIGH / LOW relocations; other types are counted (`reloc_skipped`), dynamic
  value relocations (ARM64X / retpoline DVRT) are ignored. No image signature / CI checks.
- No SystemDefaultActivationContextData / pShimData (the parent's CreateProcess would provide them): SxS manifests of
  the sample are not applied by a "csrss".
- ApiSet schema extensions are not merged; KnownDlls depend on the system call part's object namespace.
- KUSER fields not updated over time beyond the clock (e.g. no time zone changes); TickCount starts at 0 (fresh boot).
- `emu_run --trace api` prints the system call trace (API tracing at DLL boundaries is step 4).
- `win_thread_create` stack sizes: image defaults when 0; the 0x158 initial offset is the observed main-thread value
  and used for every thread.
