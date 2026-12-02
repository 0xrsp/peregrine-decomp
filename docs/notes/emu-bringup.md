# Emulator bring-up: real Windows user-mode startup end to end (emu-bringup, 2026-12-01)

Step 3 completion of the emulator sandbox (DESIGN.md §6.18, PLAN.md "Emulator sandbox"): the merged emulator (core +
ALU + flow + SSE + target + Windows process + Windows system calls, `int/emu`) runs real Windows user-mode startup —
`ntdll!LdrInitializeThunk` -> loader -> kernel32 / kernelbase / CRT init -> the program -> `ExitProcess` — on the host's
real DLLs (only read). This unit verifies that on the dummy programs, adds the end-to-end test, then pushes on with real
System32 console tools and fixes what stops them. For the integrator: "Decisions" and "Measured" go to DESIGN.md §12 /
§14, the blocker log's knowledge to §6.18.

## State at the start (int/emu 0477724)

All three dummy programs already ran to exit with the right output on the merged tree (the system call part's notes
said so; confirmed): `emu_nocrt_x64` (no CRT: console write, file round trip, exit 42), `emu_hello_x64` (static CRT:
printf, stdio file, argv, exit 7), `emu_sys_files` (static CRT: files, `_wfindfirst`, getenv, `__try` / `__except` on an
access violation and a divide by zero, exit 3). The task's "emu_files.exe" is `emu_sys_files.exe` (the system call part
named its fixtures `emu_sys_*`; no separate `emu_files` fixture was added).

## File map

| File | What |
|---|---|
| `tests/test_emu_bringup.cpp` | End-to-end runs of the three programs (exit code, exact stdout, empty stderr, VFS changes + file contents, exception count, instruction-count bounds), determinism (two runs: same instruction count and output); `-v` prints instructions / ms / instructions per second. Skipped when the host DLL folder has no ntdll.dll |
| `docs/notes/emu-bringup.md` | This file |

## Blocker log (what the real loader / DLLs needed, on Windows 11 26100.9974 DLLs)

Each entry: program, where it stopped, cause, fix.

(see below, in the order found)

## Measured (2026-12-01, release, machine shared with ~15 agent builds)

`peregrine-tests -v bring-up` (wall time = process creation + run + teardown, host DLLs of Windows 11 26100.9974):

| Program | Instructions | Wall | Instructions/s |
|---|---|---|---|
| emu_nocrt_x64 | 5.99 M | 88 ms | 68 M |
| emu_hello_x64 (2 args) | 7.15 M | 102 ms | 70 M |
| emu_sys_files | 7.30 M | 119 ms | 62 M |

`peregrine-cli emu-run` of each: 111–137 ms for the whole CLI process.
