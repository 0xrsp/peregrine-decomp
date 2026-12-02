# Emulator Windows system calls, VFS, registry, console (emu-win-sys, 2026-12-01)

Step 3 part 2 + step 4 groundwork of the emulator sandbox (DESIGN.md §6.18, PLAN.md "Emulator sandbox"): the Nt*
system calls a console program needs between `LdrInitializeThunk` and `ExitProcess`, the virtual file system, the
registry hive, the fake console / std handles, the CSR client connection kernelbase insists on, three dummy programs
with byte-exact expected output, and tests. Built on emu-core (handlers, handles, binding) and emu-win-process (the
bring-up: images, PEB / TEB / KUSER, scheduler, clock, exceptions), whose branch is merged into this one (its contract
in `boot.h` is used directly).

**Result**: with every emulator branch merged (core + ALU + flow + SSE + bring-up + this), all five dummy programs run
from `LdrInitializeThunk` to exit on the host's real `ntdll` / `kernel32` / `kernelbase` / CRT, with the right exit
code and byte-exact console output — the no-CRT one (files, find, environment, VirtualAlloc / Protect, registry through
advapi32), the static-CRT printf one, and the CRT file / `_wfindfirst` / `__try` / `__except` one (access violation and
integer divide by zero caught). See "Measured". On this branch alone the instruction set stops early (`xadd`), so the
end-to-end test reports "skipped" until the integrator merges the ALU / flow / SSE parts.

## File map

| File | What |
|---|---|
| `src/emu/win/sys.h` | `struct WinSys` (behind `WinProcess.sys`), config, wait records, file / section / view / IOCP / worker tables, shared helpers, extra NTSTATUS values |
| `src/emu/win/sys_util.cpp` | `win_sys_init / free`, the bring-up setup hooks (VFS / registry at `WIN_SETUP_ENV`, std handles at `WIN_SETUP_CONSOLE`), `win_sys_set_sample`, OBJECT_ATTRIBUTES / IO_STATUS_BLOCK / info-buffer helpers, notes, PAGE_* ↔ EmuProt, names, last-close actions |
| `src/emu/win/objects.cpp` | NtClose / NtDuplicateObject / NtQueryObject / NtCompareObjects, events, mutants, semaphores, timers (1 and 2), keyed events, alert-by-thread-id, I/O completion ports, wait completion packets, worker factories, the wait engine, object-manager directories / symbolic links, NtCreateThreadEx, NtTerminateThread / Process, suspend / resume |
| `src/emu/win/sys_mem.cpp` | NtAllocateVirtualMemory(Ex) / Free (incl. partial MEM_RELEASE) / Protect / Query (basic, mapped file name, region, working set ex, image; class 14 = NOT_SUPPORTED) / Read / Write / flushes |
| `src/emu/win/sys_section.cpp` | NtCreateSection(Ex) / NtOpenSection / NtMapViewOfSection(Ex) / NtUnmapViewOfSection(Ex) / NtQuerySection / NtExtendSection / NtAreMappedFilesTheSame; SEC_IMAGE views through the bring-up's `win_map_image` |
| `src/emu/win/sys_file.cpp` | NtCreateFile / NtOpenFile / NtReadFile / NtWriteFile / NtQuery- / NtSetInformationFile / NtQueryDirectoryFile(Ex) / NtQuery(Full)AttributesFile / NtQueryInformationByName / NtQueryVolumeInformationFile / NtFsControlFile / NtDeviceIoControlFile / NtDeleteFile / flush / lock / cancel |
| `src/emu/win/sys_reg.cpp` | NtOpenKey(Ex) / NtCreateKey / NtQueryValueKey / NtSetValueKey / NtEnumerateKey / NtEnumerateValueKey / NtQueryKey / NtDeleteKey / NtDeleteValueKey / notify (pending forever) |
| `src/emu/win/sys_proc.cpp` | NtQueryInformationProcess / Thread, NtSetInformationProcess (incl. ProcessTlsInformation) / Thread, NtQuerySystemInformation(Ex), time / performance counter / timer resolution, locale / UI language, tokens (user, groups, privileges, integrity, elevation, security attributes ...), LUIDs / UUIDs, ETW / apphelp / hot patch / WNF / hard error / job stubs, NtOpenProcess / NtOpenThread |
| `src/emu/win/sys_csr.cpp` | The csrss client side: `\Sessions\<n>\Windows\SharedSection` (BASE_STATIC_SERVER_DATA), NtConnectPort / NtSecureConnectPort for `ApiPort`, NtRequestWaitReplyPort, ALPC connects (not found) |
| `src/emu/win/vfs.h/.cpp` | Virtual file system (replaces `vfs_stub.cpp`) |
| `src/emu/win/reg.h/.cpp`, `reg_seed.cpp` | Registry hive + text seed loader (replaces `reg_stub.cpp`), the default hive |
| `src/emu/win/console.h/.cpp` | Console capture / stdin, std handles, ConDrv user-IO messages |
| `tests/test_emu_win_sys.cpp` | Unit tests (VFS, hive, waits, memory, files, sections, registry calls, console, info), dummy programs mapped, end-to-end sandbox runs, hostile-argument fuzz over every bound handler, coverage |
| `tests/emu_win_expect.h` | Expected exit code / exact stdout / temp file of each dummy program |
| `tests/fixtures/emu_sys.cmake`, `emu_sys_nocrt.c`, `emu_sys_hello.c`, `emu_sys_files.c` | The dummy programs (named `emu_sys_*`: the bring-up part owns `emu_nocrt` / `emu_hello` / `emu_win.cmake`) |

## How to use

A bring-up process needs nothing extra: `win_process_create` runs the setup hooks (VFS / registry / console come up,
the std handles go into the process parameters). Afterwards, so the program can open its own file:

```c++
win_process_create(&p, &e, exe, size, L"sample.exe", &opts, err, sizeof(err));
win_sys_set_sample(&p, exe, size);                 // the sample's bytes at its image path in the VFS
win_process_run(&p, &ro);
win_console_output(p.sys->con, WIN_CON_STDOUT, &n);      // also in p.boot->con_out (emu_run prints that)
for (i < win_vfs_changed_count(p.vfs)) win_vfs_report_at(p.vfs, i, &r);  // path, change bits, size, sha256, head
for (i < win_reg_changed_count(p.reg)) win_reg_changed_at(p.reg, i, &c);
for (i; win_sys_note_at(&p, i); ++i) ...           // unimplemented info classes, unknown ports / sections ...
```

`PG_EMU_SYS_NOTES=1` in the host environment echoes notes to stderr as they happen (bring-up diagnostics). Without the
bring-up (tools, tests): `win_sys_init(&p, &cfg)` after `p.emu` is set (`WinSysConfig`: DLL folder, image path and
bytes, command line, stdin bytes, OS version (default: the DLL folder's ntdll version resource), console mode, worker
threads, cookie). The unit tests give such a process a bare `WinBoot` so waits use the bring-up's wait records.

## How to extend

- A new system call: `WIN_SYSCALL(NtX) { ... }` in the matching `sys_*.cpp`; arguments `win_sys_arg(sc, i)`; guest
  memory only through `win_read / win_write / win_sys_put_*`; structures written whole from a host buffer
  (`win_sys_put_info` for fixed-size info classes: INFO_LENGTH_MISMATCH + ReturnLength like the kernel). Unknown info
  classes: `win_sys_note` + `STATUS_INVALID_INFO_CLASS`.
- A blocking call: fill the thread's `WinSysThread` (`cur_wait`), then `do_wait(sc, w, deadline, poll)`: completes now
  or calls the bring-up's `win_wait_begin` with the polled `wait_poll`; extend `try_complete` for a new wait kind.
- New registry content: lines in `reg_seed.cpp` (`[\Registry\...]`, `"Name"="text" | dword: | qword: | hex: | expand:
  | multi:`, `@` default value); `{MAJOR} {MINOR} {BUILD} {UBR} {SID}` are substituted.
- New VFS content: `win_vfs_add_file` (bytes), `win_vfs_add_host_file` / `win_vfs_add_host_dir` (read-only host
  backing, read lazily), `win_vfs_mkdir`.
- More CSR calls: `NtRequestWaitReplyPort` in `sys_csr.cpp` sees `ApiNumber` at +0x30 of the CSR_API_MESSAGE.

## Decisions (with reasons)

- **Merged the bring-up branch (`wt/emu-win-process`) into this one and coded against its `boot.h`** instead of
  stubbing seams: the task named its contract (`win_map_image`, the scheduler); using it for real let the dummy
  programs run end to end tonight. Consequences: waits use `win_wait_begin` + a polled `WinWaitFn` (`wait_poll` reads
  this part's per-thread `WinSysThread` record), the clock is `win_now` (1 instruction = 1 ns), threads come from
  `win_thread_create` / `win_thread_exit` / `WinThreadBoot.suspend`, SEC_IMAGE views from `win_map_image` (+
  `win_module_unmapped`), the console writes also go to `win_console_capture`. The NLS calls
  (`NtGetNlsSectionPtr`, `NtInitializeNlsFiles`) and `NtTestAlert` / `NtContinue` / `NtRaiseException` are the
  bring-up's; this part dropped its own copies.
- **Fixtures renamed `emu_sys_*`** with their own `emu_sys.cmake`: both parts were told they own `emu_win.cmake` /
  `emu_nocrt` / `emu_hello`; distinct names avoid the add/add merge conflict. The bring-up's programs also run.
- **Without a scheduler** (no `WinBoot`), a wait that can't complete returns its timeout status at once, or (no
  timeout) stops the run with "deadlock" and rewinds rip to the `syscall` so a resume retries it.
- **Timers in waits**: the wait's wake-up deadline is min(timeout, timer due) and the poll sees the timer signaled
  first; a wait-all whose timer fires before the other objects ends early with TIMEOUT (rare; noted gap).
- **NtPulseEvent / event signals** complete satisfied waits immediately (`wake_waiters`) rather than at the next
  scheduler pass, so a pulse isn't lost.
- **Std handles: pipe mode by default**: file objects that look like anonymous pipes (`FILE_DEVICE_NAMED_PIPE`), so
  `GetFileType` = PIPE, `GetConsoleMode` fails and kernelbase / the CRT only ever call `NtWriteFile` / `NtReadFile`;
  `ConsoleHandle` = `(HANDLE)-1` (CONSOLE_DETACHED_PROCESS: kernelbase neither attaches nor spawns conhost).
  Console mode (`cfg.console_mode`) answers `IOCTL_CONDRV_ISSUE_USER_IO` with the layout read from kernelbase 26100
  (GetConsoleMode, WriteConsoleW: `CD_USER_DEFINED_IO { Client; InputCount; OutputCount; {Size, Buffer}[] }`, buffer 0
  = `{ApiNumber, DescriptorSize, descriptor}`, output 0 = descriptor): unit-tested, not yet run end to end (kernelbase's
  `\Connect` handshake for an attached console is not modelled).
- **CSR**: kernelbase's DllMain fails (STATUS_DLL_INIT_FAILED) without `CsrClientConnectToServer`. Read from ntdll /
  kernelbase 26100 what they need and answer it: the shared section holds `SharedStaticServerData[1]` →
  BASE_STATIC_SERVER_DATA with the Windows / system directories (+0x00 / +0x10), named-object directory (+0x20),
  version (+0x30) and its own server address at +0x9E8 (kernelbase translates string pointers through it); the
  connection info reports the section's server base = where its view will go (pre-picked top-down). Other CSR calls
  get STATUS_SUCCESS and a note. No other ALPC port exists (STATUS_OBJECT_NAME_NOT_FOUND + note).
- **KnownDlls**: `NtOpenDirectoryObject` always succeeds (empty directories), `\KnownDlls\KnownDllPath` resolves to
  `C:\Windows\System32`, `NtOpenSection` relative to a directory is never found: the loader maps every DLL from its
  file through the VFS.
- **Loader thread pool**: worker factories and completion ports exist, but no worker thread is ever started unless
  `cfg.worker_threads` (then `win_thread_create` on demand); the loader's main thread drains its own work queue, which
  is what happened in every run (no hang). Wait completion packets on unsignaled objects never fire (noted).
- **ETW** (`NtTraceControl`) returns STATUS_NOT_SUPPORTED (providers stay unregistered), `NtTraceEvent` succeeds;
  `NtApphelpCacheControl` NOT_FOUND; `NtManageHotPatch` NOT_SUPPORTED; `NtQueryLicenseValue` not found; WNF queries
  return no data, subscriptions never fire; `NtQueryVirtualMemory` class 14 (image extensions) NOT_SUPPORTED (ntdll
  treats exactly that as "none"; INVALID_INFO_CLASS made process init fail).
- **Partial MEM_RELEASE** (ntdll trims aligned reservations): the kept parts become reservations of their own with
  the same protections and contents (all-zero pages stay demand-zero); emu-core's region model has no split.
- **ProcessTlsInformation**: layout read from ntdll 26100's LdrpHandleTlsData (16-byte header, 24-byte entries
  `{Flags, data (new in / old out), ThreadId}`, Flags bit 1 = used); the kernel side is applied to every thread's TEB.
- **VFS**: one flat node table, child lookup by hash of (parent, upper-cased name) with a list walk as fallback;
  names case-insensitive (ASCII folding). System32 is a read-only host-backed folder listed lazily (≤ 20 000 entries
  per folder, reparse points skipped), files read on first access; host timestamps are not used (fixed time) so runs
  don't differ between machines. Deleted nodes keep their data for open handles. Delete-on-close per file object;
  POSIX disposition unlinks at once. Directory listings include "." / ".." except in a drive root. DOS wildcards
  `< > "` follow FsRtlIsNameInExpression. Caps: 2 GiB per file, 1 GiB of contents in memory (DISK_FULL), 1 M nodes.
- **Registry**: flat key table with sorted sibling lists (enumeration order = Windows'), values in insertion order;
  `CurrentControlSet` is a real key (no symbolic links); the user hive lives at `\Registry\User\<SID>` (the token's
  SID) and `.Default`; IFEO exists but has no per-image keys. Caps: 1 MiB per value, 64 MiB of value data.
- **Identity**: user `User` / `S-1-5-21-1004336348-1177238915-682003330-1001`, medium integrity, not elevated,
  standard-user privileges; computer `DESKTOP-PG01`; 1 x64 processor (core / NUMA / package / cache topology);
  en-US / UTC; profile `C:\Users\User` (matches the bring-up's environment block).
- **Sections are copies**: data views get the file's bytes when mapped; writes don't reach the file; two views of one
  pagefile section don't share memory (EmuMem can't alias a frame at two addresses).
- **Every guest pointer / size is untrusted**: reads / writes through `win_read / win_write` (fail →
  ACCESS_VIOLATION), host buffers capped (64 MiB per NtRead/WriteFile call, 1 MiB per directory query / registry
  value, 256 MiB saved for a partial release), the fuzz test calls every bound handler with hostile arguments.

## Measured (2026-12-01, release, machine shared with ~15 agent builds)

- Dummy programs in the sandbox (all emulator branches merged, host DLLs of Windows 11 build 26100.9974 / 26300):
  `emu_sys_nocrt` 8.37 M instructions, `emu_sys_hello` 7.11 M, `emu_sys_files` 7.30 M (2 exceptions delivered),
  the bring-up's `emu_nocrt_x64` 5.97 M and `emu_hello_x64` 7.12 M. Exit codes and stdout byte-exact.
- Syscall coverage: 216 of the 489 Nt* stubs of the host ntdll have a handler (this part + bring-up).
- Fuzz: 48 rounds × ~210 handlers ≈ 10 000 hostile calls in ~0.1 s, no crash (400 rounds / 84 000 calls tried once).
- Unit tests of this part: ~570 checks across 14 tests.

## Known gaps

- Console mode not exercised end to end (attached-console `\Connect` handshake); stdin in pipe mode only via
  NtReadFile.
- CSR: only the connection and generic success replies; `BaseSrv*` calls that return data (process creation, SxS,
  NLS cache) get zeros. No other ALPC / RPC services (`combase`, `rpcrt4` will need DLL-boundary stubs, plan step 4).
- No APC delivery (NtQueueApcThread, alertable waits returning STATUS_USER_APC, timer APCs, I/O completion APCs);
  asynchronous file I/O completes synchronously and posts nothing to completion ports.
- Wait completion packets only fire for already-signaled objects; worker-factory threads only with
  `cfg.worker_threads`.
- Section views are copies (no shared memory between views / with files); no `SEC_BASED`, no image views of data
  sections; `NtExtendSection` doesn't grow mapped views.
- Registry: no symbolic links, no change notifications, no transactions / hive loading; security descriptors are
  empty, access checks always pass (except read-only System32 files).
- Information classes outside the lists above return STATUS_INVALID_INFO_CLASS + a note (seen in runs: system classes
  192, 197, 250 — harmless so far).
- Child processes (`NtCreateUserProcess`) are refused (ACCESS_DENIED + note).
- Real System32 tools tried in the full merge: `hostname.exe` runs to exit but prints nothing (exit 1): its message
  strings come from `en-US\hostname.exe.mui` next to the image, and the sample lives on the Desktop
  (`NtGetMUIRegistryInfo` is also unimplemented); `whoami.exe` / `where.exe` fail DLL initialization on ALPC
  (`NtAlpcSendWaitReceivePort`: RPC / combase, plan step 4's DLL-boundary stubs).
- The bring-up's own test ("bring-up of the emu fixtures") uses a 5 M instruction limit that the fixtures now exceed
  (they reach exit at 6–8 M): the integrator should raise it.
- Merge conflicts the integrator will meet combining all branches (seen in a scratch merge, not caused by this part):
  `src/emu/cpu.h` (`fcw, fsw` added by both flow and SSE: keep one), `src/emu/cpu.cpp` (initial `fcw` 0x27F vs 0x37F:
  Windows threads use 0x27F), `tests/emu_diff.h` (`ED_OWN_UNDEF` vs `ED_ALIGN16` / `ED_MXCSR_EXC` share values).
