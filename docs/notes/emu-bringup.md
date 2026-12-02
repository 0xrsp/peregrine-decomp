# Emulator bring-up: real Windows user-mode startup end to end (emu-bringup, 2026-12-01)

Step 3 completion of the emulator sandbox (DESIGN.md §6.18, PLAN.md "Emulator sandbox"): the merged emulator (core +
ALU + flow + SSE + target + Windows process + Windows system calls, `int/emu`) runs real Windows user-mode startup —
`ntdll!LdrInitializeThunk` -> loader -> kernel32 / kernelbase / CRT init -> the program -> `ExitProcess` — on the host's
real DLLs (only read). This unit verified that on the dummy programs, added end-to-end tests, five more dummy programs
(threads, thread pool, C++ exceptions, dynamic CRT, typical sample behaviour), debugging tools (API trace, instruction trace, a
replay differential of every instruction the real DLLs ran), then ran ~60 real System32 console tools and fixed what
stopped them. For the integrator: "Decisions" and "Measured" go to DESIGN.md §12 / §14, the blocker log's knowledge to
§6.18; PLAN.md step 3 ("done when a console hello world reaches main") is done, and two step-4 seams exist now
(DLL-boundary stubs, the API trace).

## State at the start (int/emu 0477724)

All three dummy programs already ran to exit with the right output on the merged tree (the system call part's notes
said so; confirmed): `emu_nocrt_x64` (no CRT: console write, file round trip, exit 42), `emu_hello_x64` (static CRT:
printf, stdio file, argv, exit 7), `emu_sys_files` (static CRT: files, `_wfindfirst`, getenv, `__try` / `__except` on an
access violation and a divide by zero, exit 3). The task's "emu_files.exe" is `emu_sys_files.exe` (the system call part
named its fixtures `emu_sys_*`; no separate `emu_files` fixture was added). Everything below is what came after.

## File map

| File | What |
|---|---|
| `tests/test_emu_bringup.cpp` | 10 tests: the nine programs end to end (exit code, exact stdout, empty stderr, VFS changes + file contents, exception count, instruction-count bounds; `-v` prints instructions / ms / instructions per second), System32 console tools (cmd, findstr, sort, reg, tar: stable output prefixes), console mode, mutated samples (fuzz; `PG_EMU_FUZZ=N`), CPU regressions (rdssp / incssp / trap flag), replay differential (`PG_EMU_REPLAY=N`), determinism. Skipped when the host DLL folder has no ntdll.dll; a missing tool is skipped |
| `tests/fixtures/emu_bringup.cmake` | `emu_tpool_x64` (thread-pool work, timer, registered wait; exit 13), `emu_threads_x64` (4 threads, critical section, interlocked, TLS, event, Sleep / GetTickCount64, exit 5), `emu_cppeh_x64` (C++ throw / rethrow / destructors, exit 9), `emu_hello_md_x64` (emu_hello.c with /MD: vcruntime140 + ucrtbase), `emu_behave_x64` (generated code, vectored handler for int3 / guard page / single step, LoadLibrary + GetProcAddress, registry round trip, file mapping, GetUserName, system facts, anti-debug queries; exit 11) |
| `tests/emu_diff.h/.cpp` | + `emu_diff_supported(code, len)` (the replay test's filter) |
| `src/emu/win/apistub.h/.cpp` | DLL-boundary stubs: `WIN_API_STUB(id, "dll", "Export") { ... }` hooks that export whenever the DLL is mapped (`win_map_image`), Win64 arguments in, rax out, or fall through to the real code |
| `src/emu/win/stub_identity.cpp` | GetUserNameW/A, sspicli!GetUserNameExW, LookupAccountSidW/A, sechost!LookupAccountSidLocalW, LookupPrivilegeValue / Name / DisplayName (W/A): answered from the fake identity instead of lsass RPC |
| `src/emu/win/stub_user.cpp` | MessageBox(Ex / Timeout)(A/W): the default button "is pressed", caption + text go to the notes |
| `src/emu/win/apitrace.h/.cpp` | DLL-boundary API trace (`WinApiTrace`): every transfer into an export of another module, with caller, rcx..r9, instruction count; export tables read from guest memory on first entry |
| `src/emu/win/sys_user.cpp` | Minimal win32k for user32's DllMain: USERCONNECT / SHAREDINFO, read-only shared view with SERVERINFO (ANSI / OEM tables), empty handle table, DISPLAYINFO with one 1920x1080 96-DPI monitor |
| `src/emu/win/sys_csr.cpp` | + CSR calls over `NtAlpcSendWaitReceivePort`, `CsrpClientConnect` (API 0) by server DLL, SxS activation contexts answered "no manifest" |
| `src/emu/win/sys_file.cpp` | + `\Device\KsecDD` (deterministic RNG stream), `\Device\DeviceApi\CMApi` (opens; no devices), ConDrv objects opened with FILE_CREATE |
| `src/emu/win/sys_util.cpp` | + the sample's `<lang>\<name>.mui` exposed next to the guest image |
| `src/emu/win/sys_proc.cpp` | + token claim / security-attribute classes 33 / 34 / 39; system classes 115, 182, 192, 250 |
| `src/emu/win/reg.cpp`, `reg_seed.cpp` | missing keys are NAME_NOT_FOUND at any depth; NetworkProvider order keys |
| `src/emu/win/sched.cpp` | KUSER clock written before every slice |
| `src/emu/win/objects.cpp`, `sys.h` | pending wait completion packets (`WinSys.wait_packets`) fire when their object is signalled |
| `src/emu/run.cpp`, `ops_alu_bits.cpp`, `win/except.cpp` | trap flag: single-step #DB after each instruction started with TF; popf ends its block; the kernel clears TF in the dispatched context |
| `src/emu/ops_system.cpp` | + CET shadow-stack instructions (rdssp NOP, the rest #UD / #GP) |
| `src/emu/win/boot.h`, `loader.cpp` | + `WinBoot.api_stubs`; `win_map_image` / `win_module_unmapped` attach / detach stubs |
| `src/api/cmds_emu_run.cpp` | + `--trace api` / `api-all`, `--itrace FROM:COUNT` |

## How to debug a run that stops (the workflow that found every blocker below)

1. `peregrine-cli emu-run <exe> [--args ...] [--stdin ...] [--console]`: stop reason, `rip` as `module+offset`, exit
   code, stdout / stderr, system calls without handler, notes (unknown info classes, devices, message boxes ...).
2. `--trace syscalls --trace-limit 100000`: every system call with object names and caller. For
   STATUS_DLL_INIT_FAILED (0xC0000142, `NtRaiseHardError 0xC0000145`) look at the calls just before
   `NtRaiseHardError`: the failing DllMain's last requests are there.
3. `--trace api` (calls made by the sample into DLL exports) / `--trace api-all` (every cross-module export call): what
   the program did right before the failure (e.g. `GetTokenInformation(.., 0x21, ..)` then `FormatMessageW`).
4. `--itrace FROM:COUNT`: every instruction with icount in the window, disassembled, with the registers that changed;
   take FROM from the API trace's instruction counts. Found the zeroed argv in findstr (CharToOemA reading SERVERINFO).
   Note: icount excludes idle time (a Sleep that blocks shows as a few instructions).
5. Static side: `peregrine-cli disasm <dll> --at <va|name> --func` / `xrefs` on the real DLL to read what the code
   expects (structure offsets, which call fails).
6. A suspected CPU bug: reproduce with `emu_diff_check("db 0x..", ...)` (differential vs the host); bring-up regressions
   go to `test_emu_bringup_cpu` as raw bytes. `PG_EMU_REPLAY=8 peregrine-tests replay` replays every distinct encoding
   the programs and System32 tools executed.
7. A behaviour question about the real kernel (which status, which layout): ask the host (a P/Invoke probe of
   NtOpenKey / NtQuerySystemInformation in a PowerShell `Add-Type` snippet; research only, nothing in the product).

## Blocker log (Windows 11 DLLs 10.0.26100.9974, host kernel 26300)

Each entry: program, where it stopped, cause, fix. In the order found.

1. **cmd.exe**: `unimplemented instruction rdsspq` at ucrtbase+0xED59F (setjmp / longjmp shadow-stack handling). With
   CET off (no mitigation in the init block, no CET_SS in cpuid) `rdssp` is in the reserved-NOP space and leaves its
   destination unchanged; callers preset 0 and skip `incssp`. Fix: rdssp = NOP, incssp / saveprevssp / rstorssp /
   wrss / wruss #UD, setssbsy / clrssbsy #GP (`ops_system.cpp`); regression test. Then `cmd /c echo hi` works.
2. **cmd.exe, hostname.exe, every System32 tool**: "The system cannot find message text for message number 0x2350":
   their strings live in `<image dir>\en-US\<name>.mui`, and the sandbox puts the sample on the Desktop. Fix: when the
   host file has `<dir>\en-US\<name>.mui` (or `en\`), the VFS exposes it read-only at the guest image's folder.
   Interactive `cmd` with `--stdin "ver\r\nexit\r\n"` then prints the banner, prompt and version.
3. **where / whoami / findstr / expand / timeout / choice** (anything importing user32): STATUS_DLL_INIT_FAILED.
   user32's DllMain (`UserClientDllInitialize`) calls `CsrClientConnectToServer(L"\Sessions\1\Windows", 3, ...)`; the
   CSR connection already exists (kernelbase), so ntdll sends `CsrpClientConnect` (API number 0) through
   **`NtAlpcSendWaitReceivePort(port, 0x20000 = ALPC_MSGFLG_SYNC_REQUEST, msg, 0, msg, &len, 0, 0)`** — ntdll 26100's
   CsrClientCallServer uses ALPC, not NtRequestWaitReplyPort. Fix: the CSR port answers ALPC sync requests like
   NtRequestWaitReplyPort (reply = request with ReturnValue, type LPC_REPLY, *BufferLength = total length).
4. **user32 then faulted** at user32+0x69B82 (`test byte [psi], 4`): it copies `USERCONNECT.siClient` (SHAREDINFO,
   0x240 bytes at +8 of the 0x248-byte connect info; `CSR_CLIENT_CONNECT { ServerId @0x40, ConnectionInfo @0x48 (in
   the port memory), Size @0x50 }`) into gSharedInfo and reads `psi->dwSRVIFlags`. Fix (`sys_user.cpp`): a read-only
   "win32k shared" view (0x40000 bytes, top-down) with SERVERINFO at +0, HANDLEENTRY table at +0x10000 (HeEntrySize
   0x18), DISPLAYINFO at +0x30000, ulSharedDelta 0. user32 initializes (later calls `NtUserGetThreadState`,
   `NtGdiInit2`: unimplemented, harmless so far). `where notepad.exe` then finds `C:\Windows\System32\notepad.exe`
   (300 M instructions: it lists all of System32 through the VFS).
5. **findstr /n b**: "No search strings": argv was all zeros after `CharToOemA(arg, arg)`, which converts through
   `psi->acAnsiToOem` (SERVERINFO+0x664; `acOemToAnsi` at +0x564, read from user32's OemToCharA / CharToOemA). Found
   with `--trace api` + `--itrace`. Fix: both tables built like win32k does (byte -> Unicode -> other code page, 1252
   / 437 = PEB ActiveCodePage / OemCodePage, best fit).
6. **whoami**: "ERROR: The parameter is incorrect": `GetTokenInformation(TokenUserClaimAttributes = 33)` got
   INVALID_INFO_CLASS. Fix: classes 33 / 34 / 39 return an empty CLAIM / TOKEN_SECURITY_ATTRIBUTES_INFORMATION (version
   1, no entries; the host returns the same 16 bytes for 33 / 34). Then see 14.
7. **tar / curl** (bcrypt users): STATUS_DLL_INIT_FAILED after "open of device \Device\KsecDD": bcryptprimitives seeds
   its PRNG from KsecDD. Fix: the device opens and answers every IOCTL with an output buffer with a deterministic
   stream (splitmix64 over the sandbox cookie + position). `tar --version` and `curl --version` work.
8. **xcopy / label / fsutil**: cfgmgr32's DllMain opens `\Device\DeviceApi\CMApi`. Fix: the device opens (no devices
   behind it; IOCTLs INVALID_DEVICE_REQUEST + note).
9. **net / tasklist / systeminfo / driverquery / getmac**: mpr.dll's DllMain reads
   `HKLM\System\CurrentControlSet\Control\NetworkProvider\HwOrder` and the **`ProviderOrder` key** (values = provider
   names with DWORD order). Fix: both seeded (RDPNP, LanmanWorkstation, webclient). net then reports "System error 5"
   (it starts net1.exe: child processes are refused); the WMI tools fail with E_OUTOFMEMORY from COM (combase / RPC).
10. **certutil**: exit STATUS_OBJECT_PATH_NOT_FOUND from the loader. A DLL with a manifest resource (cryptui) makes
    kernel32 create an activation context; on the way `RtlGetThreadPreferredUILanguages` opened
    `...\MUI\Settings\LanguageConfiguration`, and the registry answered **OBJECT_PATH_NOT_FOUND for a missing
    intermediate key** — the real NtOpenKey answers OBJECT_NAME_NOT_FOUND at any depth (checked on the host:
    `\Registry\Machine\Software\NoSuchKey123\Deeper` -> 0xC0000034, RegOpenKeyEx -> 2). Fix in `reg.cpp` (+ the unit
    test that encoded the old status). Then **CSR API 0x1001E** (basesrv's SxS activation context creation, sent by
    CreateActCtxW) got "success" with an empty reply -> STATUS_INVALID_PARAMETER: now answered
    STATUS_RESOURCE_DATA_NOT_FOUND, which the loader's manifest probe treats as "no manifest" (System32 comctl32 5.82
    loads). Then comctl32's DllMain faulted in user32 (+0x9F56) on a null `DISPLAYINFO.pMonitorPrimary` (+0x08): one
    monitor added (rcMonitor @0x1C, rcWork @0x2C, DPI words @0x3C / 0x3E). certutil reaches main (its commands need
    RPC / CryptoAPI services: exit 87).
11. **Console mode** (`--console`, std handles are ConDrv objects): kernelbase's console init opens `\Connect` relative
    to ProcessParameters->ConsoleHandle **with FILE_CREATE**, which the file layer refused (OBJECT_NAME_COLLISION, as
    for an existing file). Fix: ConDrv objects ignore the disposition. Console mode now runs the dummy programs, cmd,
    and `timeout /t 1` (which needs a real console).
12. **emu_threads** (new fixture): `Sleep(50)` measured 0 ms with GetTickCount64. The scheduler skips idle time when
    every thread waits (`idle_insns`), but KUSER_SHARED_DATA was rewritten only at system calls and slice ends, so the
    woken thread read the tick count from before the jump. Fix: `win_clock_update` before every slice. (Threads,
    critical sections, interlocked ops, TLS, events, WaitForMultipleObjects, exit codes all worked at once.)
13. **emu_behave** (new fixture): (a) a single step requested with TF through RtlRestoreContext never arrived: TF was
    stored but not modelled. Fix: the run loop single-steps blocks entered with TF and raises #DB (vector 1, DR6.BS)
    after the instruction, popf ends its block when it sets TF, the Windows layer reports STATUS_SINGLE_STEP at the next
    instruction with TF cleared in the dispatched CONTEXT (as the kernel clears it in the trap frame); unit test + the
    ALU part's popf test now expects the trap. (b) GetUserNameW returned nothing: advapi32 -> sspicli!GetUserNameExW ->
    lsass over RPC. Fix: DLL-boundary stubs (see 14). (c) GlobalMemoryStatusEx said < 1 GiB: it queries system class
    182 (SystemMemoryUsageInformation, 56 bytes); answered for an 8 GiB machine like KUSER.
14. **whoami**: after 6, `LookupAccountSid` / `LookupPrivilegeValueW` go to lsass (`\RPC Control\LSARPC_ENDPOINT` not
    found -> "The handle is invalid"). Fix: `WIN_API_STUB` mechanism + identity stubs. `whoami` prints
    `desktop-pg01\user`, `whoami /groups` and `/all` print user, groups and privileges like the real tool; `/all` ends
    with "Unable to get user claims information" (LsaConnectUntrusted + Kerberos package call, not stubbed).
15. **Every process**: system information classes 115 (SystemErrorPortTimeouts), 192 (SystemFlushInformation), 250 (16
    zero bytes) were INVALID_INFO_CLASS + note; answered like the host kernel.
16. **regsvr32 /?** (GUI path): integer divide by zero in user32 drawing a message box (zero metrics). Fix:
    MessageBox* stubbed at the DLL boundary (default button pressed, text to the notes).
17. **emu_tpool** (new fixture): SubmitThreadpoolWork deadlocked ("every thread waits without a timeout"): worker
    factories never started threads (`cfg.worker_threads` was off by default), and wait completion packets on objects
    not yet signalled never fired (the thread pool's timers and RegisterWaitForSingleObject use them:
    `NtCreateTimer2` + `NtAssociateWaitCompletionPacket(packet, port, timer)`). Fix: bring-up processes start
    worker-factory threads (`setup_sys`), pending associations are kept (`WinSys.wait_packets`) and posted to their port
    when the target is signalled (checked on every signal and before IOCP waits look at their queue; a port waiter's
    deadline includes the due time of timers behind its packets), NtCancelWaitCompletionPacket drops them. Work, timer
    and registered-wait callbacks run. Left: `QueueUserWorkItem` posts to the pool without any system call while the
    worker waits in `NtWaitForWorkViaWorkerFactory`, and the item never runs (ntdll's idle-worker accounting expects
    something of the worker factory not modelled; returning from the wait with 0 packets makes ntdll index packet -1).

## Real System32 tools in the sandbox (after the fixes)

Run to a correct-looking exit: cmd (`/c echo`, `/c ver`, interactive with stdin), findstr, sort, reg query, tar
--version, curl --version, where, whoami (`/groups`, `/all` up to the claims), attrib, fc, comp, find, choice, expand,
help, ipconfig, cipher, compact, mountvol, fltmc, bcdedit (store not found, as without admin), klist, nslookup, netsh,
icacls, robocopy /?, xcopy, label, openfiles, clip, takeown, forfiles, w32tm /tz, route print, timeout (console mode).
Stop early, by design for now: tasklist / systeminfo / driverquery / getmac / schtasks (COM / WMI over RPC), hostname /
ping / arp (Winsock: AFD), net (child process net1.exe), sc (service control manager RPC), certutil commands (RPC /
CryptoAPI), tzutil (time zone id API), regsvr32 / msiexec / mshta (GUI).

## Decisions

- **No separate emu_files fixture**: `emu_sys_files.exe` already covers files, environment and SEH; the bring-up test
  runs it with its expectation from `tests/emu_win_expect.h`. Four new fixtures (own cmake file, emu_* names) cover
  threads, C++ EH, the dynamic CRT and typical sample behaviour.
- **Tests check stable facts only** for System32 tools (output prefixes, exit codes), so they survive Windows updates;
  instruction-count bounds for the dummy programs are wide (1 M .. 30 / 40 M) for other DLL builds.
- **MUI next to the sample** instead of placing System32 tools at a System32 guest path: samples keep their Desktop
  path (what malware sees), and a sample shipped with MUI files behaves the same.
- **ANSI / OEM tables from the host's code page conversion** (MultiByteToWideChar / WideCharToMultiByte on 1252 / 437):
  standard code pages, identical on every Windows host, so still deterministic; the guest's code pages are fixed.
- **win32k is a data stand-in, not a syscall layer**: only what user32 reads without a system call (character tables,
  one monitor); NtUser* / NtGdi* stay unimplemented; dialogs are stubbed at the DLL boundary instead.
- **DLL-boundary stubs as code hooks on the export address**, attached when `win_map_image` maps the DLL (export found
  in guest memory by name, so forwarders and API sets resolve naturally; internal calls to the same function are caught
  too). A stub may decline (return false) to run the real code. Kept small: only services the sandbox lacks (lsass
  name lookups, dialogs). This is the seam PLAN step 4 names for win32k / AFD / ALPC; a typed API trace and more stubs
  belong there.
- **Identity answers mirror the token**: User / DESKTOP-PG01 / the token's SID, well-known group names from the
  documented SIDs, privilege LUIDs and display names from winnt.h / the LSA strings.
- **Message boxes press the default button** (IDOK, IDYES, IGNORE for abort/retry/ignore, CONTINUE for
  cancel/try/continue): never blocks, the program goes on; caption + text are logged as notes.
- **SxS activation contexts answered "no manifest"** (STATUS_RESOURCE_DATA_NOT_FOUND for CSR 0x1001E) rather than
  generating ACTIVATION_CONTEXT_DATA: DLL manifests mostly ask for comctl32 v6; the System32 v5.82 loads instead.
  Consequence: GetVersionExW reports 10.0 where Windows reports 6.2 to a program without a manifest (the switchback
  context comes from the activation context); recorded in the behave fixture's expectation.
- **Trap flag in the interpreter**: checked once per block (a block entered with TF runs one instruction), popf with TF
  ends its block, iretq / NtContinue end blocks anyway: no per-instruction cost when TF is clear. A rep string chunk
  traps once per chunk (hardware traps per iteration).
- **Thread-pool workers on by default** in bring-up processes (`WinSysConfig.worker_threads`): the scheduler is
  deterministic, so worker threads cost nothing in reproducibility; programs using the thread pool need them. No process
  of the test set starts a worker it didn't before (thread counts and instruction counts unchanged).
- **Merged `wt/emu-verify`** (round 2, CPU verification) into this branch to resolve the one conflict early: its
  checked-prefix fast path and this unit's single-step code share the block loop in run.cpp; its CET rows (ops_misc.cpp)
  replaced this unit's (ops_system.cpp), which were the same apart from setssbsy / clrssbsy (#UD with CR4.CET = 0 is
  right).
- **KsecDD bytes deterministic** (seeded by the sandbox cookie), like rdrand.
- **API trace = code hook over the user range** (every instruction pays a hook call while tracing; acceptable for a
  debugging aid). Module exports are indexed on first entry; a module unmapped and replaced at the same base keeps its
  old index (rare; noted).
- **Replay differential filters**: branches / rip-relative / fs / gs (harness limits), absolute addresses (KUSER is
  mapped natively), `[rsp + large disp]` and `[rsp + index]` (the harness syncs only +-512 bytes around rsp), segment
  register writes / wrfsbase / wrgsbase (would corrupt the host thread).
- **Edits in other units' files** (all small, for bugs found by running): ops_system.cpp, ops_alu_bits.cpp, run.cpp,
  sys_csr.cpp, sys_file.cpp, sys_proc.cpp, sys_util.cpp, objects.cpp, reg.cpp, reg_seed.cpp, sched.cpp, except.cpp, loader.cpp,
  boot.h (one field), sys.h (three WinSys fields, WinSysWaitPacket, two device enum values, one declaration),
  cmds_emu_run.cpp, tests/emu_diff.*,
  tests/test_emu_win_sys.cpp (registry status), tests/test_emu_alu.cpp (popf + TF).

## Measured (2026-12-01, release, machine shared with ~15 agent builds)

`peregrine-tests -v bring-up` (wall time = process creation + run + teardown, host DLLs of Windows 11 26100.9974; the
first rows before, behave / tpool after merging emu-verify's faster run loop, ~85-95 M instructions/s for all):

| Program | Instructions | Wall | Instructions/s |
|---|---|---|---|
| emu_nocrt_x64 | 5.99 M | 84 ms | 72 M |
| emu_hello_x64 (2 args) | 7.15 M | 99 ms | 72 M |
| emu_sys_files | 7.30 M | 102 ms | 72 M |
| emu_threads_x64 (5 threads) | 7.40 M | 102 ms | 73 M |
| emu_cppeh_x64 | 7.21 M | 103 ms | 70 M |
| emu_hello_md_x64 (/MD) | 8.02 M | 113 ms | 71 M |
| emu_behave_x64 | 9.11 M | 101 ms | 90 M |
| emu_tpool_x64 (2 threads) | 7.15 M | 74 ms | 96 M |
| cmd /c echo hi | 11.42 M | 155 ms | 74 M |
| findstr /n b (stdin) | 10.27 M | 138 ms | 74 M |
| sort (stdin) | 8.84 M | 122 ms | 72 M |
| reg query | 7.97 M | 113 ms | 71 M |
| tar --version | 10.87 M | 147 ms | 74 M |
| where notepad.exe (CLI) | 298.7 M | 3.9 s | 76 M |

- Startup cost: ntdll + kernel32 + kernelbase init is ~5.3 M instructions of the ~6 M of the no-CRT program; the static
  CRT adds ~1.2 M, the dynamic CRT ~2 M.
- Replay differential: the programs + 5 tools executed 69.8 M instructions with 43 928 distinct encodings; 21 152
  testable ones x 8 random states vs the host CPU: **0 mismatches** (11 s). The default test run samples every 16th
  slot (~1 000 encodings x 2 states, ~2 s).
- Mutation fuzz: 400 mutated emu_nocrt samples (1-8 byte flips, half in the headers): 376 created, 372 ran to exit, no
  host crash / hang / ERROR stop (34 s).
- `peregrine-tests bring-up` (all 9 bring-up tests + the bring-up part's): ~8 s.

## Known gaps / next steps

- RPC / ALPC services: COM / WMI (combase), the service control manager, lsass beyond the stubbed name lookups
  (LsaConnectUntrusted / LsaCallAuthenticationPackage). Plan step 4's DLL-boundary stubs: the mechanism is here.
- Winsock (AFD device) for hostname / ping / arp: step 4 fake network.
- Child processes (net -> net1, cmd running programs) are refused (ACCESS_DENIED).
- QueueUserWorkItem items never run (see blocker 17); thread-pool I/O completion (async file I/O) completes
  synchronously as before.
- win32k beyond user32's DllMain and message boxes: SERVERINFO is zero apart from the character tables (system
  metrics, colors); no windows, no GDI. `NtUserGetThreadState`, `NtGdiInit2`, `NtGetMUIRegistryInfo` unimplemented.
- GetVersionEx compatibility (6.2 for manifest-less programs) needs a process default activation context (SxS).
- The CPUID model reports 4 logical processors, the OS 1 (PEB, KUSER, GetSystemInfo): a detection vector, noted by the
  bring-up part; left as is (the user's call: either side can change).
- The trap flag traps once per rep-string chunk, not per iteration.
- `emu_behave` shows the sandbox fingerprint a sample sees: user `User`, computer `DESKTOP-PG01`, 1 processor, 8 GiB,
  CPU brand "Peregrine Virtual CPU" (registry / class 105, the system call part's choice): realistic values are a
  later decision.
