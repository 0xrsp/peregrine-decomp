# Emulator bring-up: real Windows user-mode startup end to end (emu-bringup, 2026-12-01)

Step 3 completion of the emulator sandbox (DESIGN.md §6.18, PLAN.md "Emulator sandbox"): the merged emulator (core +
ALU + flow + SSE + target + Windows process + Windows system calls, `int/emu`) runs real Windows user-mode startup —
`ntdll!LdrInitializeThunk` -> loader -> kernel32 / kernelbase / CRT init -> the program -> `ExitProcess` — on the host's
real DLLs (only read). This unit verified that on the dummy programs, added the end-to-end tests and two debugging
tools (API trace, instruction trace), then pushed on with ~40 real System32 console tools and fixed what stopped them.
For the integrator: "Decisions" and "Measured" go to DESIGN.md §12 / §14, the blocker log's knowledge to §6.18; PLAN.md
step 3 ("done when a console hello world reaches main") is done.

## State at the start (int/emu 0477724)

All three dummy programs already ran to exit with the right output on the merged tree (the system call part's notes
said so; confirmed): `emu_nocrt_x64` (no CRT: console write, file round trip, exit 42), `emu_hello_x64` (static CRT:
printf, stdio file, argv, exit 7), `emu_sys_files` (static CRT: files, `_wfindfirst`, getenv, `__try` / `__except` on an
access violation and a divide by zero, exit 3). The task's "emu_files.exe" is `emu_sys_files.exe` (the system call part
named its fixtures `emu_sys_*`; no separate `emu_files` fixture was added).

## File map

| File | What |
|---|---|
| `tests/test_emu_bringup.cpp` | End-to-end runs of the three programs (exit code, exact stdout, empty stderr, VFS changes + file contents, exception count, instruction-count bounds), System32 console tools (cmd, findstr, sort, reg, tar: stable output prefixes), CPU regressions found by bring-up (rdssp / incssp), determinism (two runs: same instruction count and output). `-v` prints instructions / ms / instructions per second. Skipped when the host DLL folder has no ntdll.dll; a missing tool is skipped |
| `src/emu/win/apitrace.h/.cpp` | DLL-boundary API trace (`WinApiTrace`): every transfer into an export of another module, with caller, rcx..r9, instruction count; export tables read from guest memory on first entry |
| `src/emu/win/sys_user.cpp` | Minimal win32k for user32's DllMain: USERCONNECT / SHAREDINFO, read-only shared view with SERVERINFO (ANSI / OEM tables), empty handle table, empty DISPLAYINFO |
| `src/emu/win/sys_csr.cpp` | + CSR calls over `NtAlpcSendWaitReceivePort`, `CsrpClientConnect` (API 0) dispatch by server DLL |
| `src/emu/win/sys_file.cpp` | + `\Device\KsecDD` (deterministic RNG stream), `\Device\DeviceApi\CMApi` (opens; no devices) |
| `src/emu/win/sys_util.cpp` | + the sample's `<lang>\<name>.mui` exposed next to the guest image |
| `src/emu/ops_system.cpp` | + CET shadow-stack instructions (rdssp NOP, the rest #UD / #GP) |
| `src/emu/win/sys_proc.cpp`, `reg_seed.cpp` | + token claim / security-attribute classes; NetworkProvider order keys |
| `src/api/cmds_emu_run.cpp` | + `--trace api` / `api-all`, `--itrace FROM:COUNT` |

## How to debug a run that stops (workflow that found every blocker below)

1. `peregrine-cli emu-run <exe> [--args ...] [--stdin ...]`: stop reason, `rip` as `module+offset`, exit code,
   stdout / stderr, system calls without handler, the system call part's notes (unknown info classes, devices ...).
2. `--trace syscalls --trace-limit 100000`: every system call with object names and caller. For
   STATUS_DLL_INIT_FAILED (0xC0000142, `NtRaiseHardError 0xC0000145`) look at the calls just before
   `NtRaiseHardError`: the failing DllMain's last requests are there.
3. `--trace api` (calls made by the sample into DLL exports) / `--trace api-all` (every cross-module export call): what
   the program did right before the failure (e.g. `GetTokenInformation(.., 0x21, ..)` then `FormatMessageW`).
4. `--itrace FROM:COUNT`: every instruction with icount in the window, disassembled, with the registers that changed;
   take FROM from the API trace's instruction counts. Found the zeroed argv in findstr (CharToOemA reading SERVERINFO).
5. Static side: `peregrine-cli disasm <dll> --at <va|name> --func` / `xrefs` on the real DLL to read what the code
   expects (structure offsets, which call fails).
6. A suspected CPU bug: reproduce the instruction with `emu_diff_check("text", ...)` in a test (differential vs the
   host); bring-up regressions go to `test_emu_bringup_cpu` as raw bytes.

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
   1, no entries). Next blocker (not fixed): `LookupAccountSid` goes to lsass over RPC (rpcrt4 binding fails with
   0xC0020003, "The handle is invalid") — needs the plan's ALPC / RPC DLL-boundary stubs (step 4).
7. **tar / curl** (bcrypt users): STATUS_DLL_INIT_FAILED after "open of device \Device\KsecDD": bcryptprimitives seeds
   its PRNG from KsecDD. Fix: the device opens and answers every IOCTL with an output buffer with a deterministic
   stream (splitmix64 over the sandbox cookie + position). `tar --version` works; curl then fails in WSAStartup (AFD,
   step 4 network).
8. **xcopy / label / fsutil**: cfgmgr32's DllMain opens `\Device\DeviceApi\CMApi`. Fix: the device opens (no devices
   behind it; IOCTLs INVALID_DEVICE_REQUEST + note).
9. **net / tasklist / systeminfo / driverquery / getmac**: mpr.dll's DllMain reads
   `HKLM\System\CurrentControlSet\Control\NetworkProvider\HwOrder` and the **`ProviderOrder` key** (values = provider
   names with DWORD order). Fix: both seeded (RDPNP, LanmanWorkstation, webclient). net then reports "System error 5"
   (it starts net1.exe: child processes are refused); the WMI tools fail with E_OUTOFMEMORY from COM (combase / RPC,
   step 4).

## Real System32 tools in the sandbox (after the fixes, no arguments unless shown)

Run to a correct-looking exit: cmd (`/c echo`, interactive with stdin), findstr, sort, reg query, tar --version, where,
attrib, fc, comp, find, choice /?, expand, help, ipconfig, cipher, compact, mountvol, fltmc, bcdedit (store not found,
as without admin), sc, klist, nslookup, netsh, icacls, robocopy /?, xcopy, label, openfiles, clip, takeown.
Stop early: whoami (LSA over RPC), tasklist / systeminfo / driverquery / getmac (COM / WMI), hostname / ping / arp /
route / curl (Winsock: AFD), net (child process), timeout (needs a real console: `--console`), msiexec (access
violation in a GUI path), schtasks (COM), certutil (STATUS_OBJECT_PATH_NOT_FOUND, not investigated).

## Decisions

- **No separate emu_files fixture**: `emu_sys_files.exe` already covers files, environment and SEH; the bring-up test
  runs it with its expectation from `tests/emu_win_expect.h`.
- **Tests check stable facts only** for System32 tools (output prefixes, exit codes), so they survive Windows updates;
  instruction-count bounds for the dummy programs are wide (1 M .. 30 / 40 M) for other DLL builds.
- **MUI next to the sample** instead of placing System32 tools at a System32 guest path: samples keep their Desktop
  path (what malware sees), and a sample shipped with MUI files behaves the same.
- **ANSI / OEM tables from the host's code page conversion** (MultiByteToWideChar / WideCharToMultiByte on 1252 / 437):
  standard code pages, identical on every Windows host, so still deterministic; the guest's code pages are fixed.
- **win32k is a data stand-in, not a syscall layer**: only what user32's DllMain reads without a system call; NtUser* /
  NtGdi* calls stay unimplemented until a GUI step needs them.
- **KsecDD bytes deterministic** (seeded by the sandbox cookie), like rdrand.
- **API trace = code hook over the user range** (every instruction pays a hook call while tracing; about 2-3x slower,
  acceptable for a debugging aid). Module exports are indexed on first entry; a module unmapped and replaced at the same
  base keeps its old index (rare; noted).

## Measured (2026-12-01, release, machine shared with ~15 agent builds)

`peregrine-tests -v bring-up` (wall time = process creation + run + teardown, host DLLs of Windows 11 26100.9974):

| Program | Instructions | Wall | Instructions/s |
|---|---|---|---|
| emu_nocrt_x64 | 5.99 M | 88–93 ms | 64–68 M |
| emu_hello_x64 (2 args) | 7.15 M | 102–107 ms | 67–70 M |
| emu_sys_files | 7.30 M | 117–119 ms | 62 M |
| cmd /c echo hi | 11.70 M | 164 ms | 71 M |
| findstr /n b (stdin) | 10.24 M | 155 ms | 66 M |
| sort (stdin) | 8.98 M | 130 ms | 69 M |
| reg query | 8.10 M | 121 ms | 67 M |
| tar --version | 10.87 M | 158 ms | 69 M |
| where notepad.exe (CLI) | 298.7 M | 3.9 s | 76 M |

`peregrine-cli emu-run` of each dummy program: 111–137 ms for the whole CLI process.

## Known gaps / next steps

- RPC / ALPC services (lsass for LookupAccountSid, COM / WMI through combase): plan step 4's DLL-boundary stubs; the
  API trace (`WinApiTrace`) is the natural place to hang export hooks.
- Winsock (AFD device) for hostname / ping / curl: step 4 fake network.
- Child processes (net -> net1, cmd running programs) are refused (ACCESS_DENIED).
- win32k beyond user32's DllMain: SERVERINFO is zero apart from the character tables (system metrics, colors);
  `NtUserGetThreadState`, `NtGdiInit2`, `NtGetMUIRegistryInfo` unimplemented.
