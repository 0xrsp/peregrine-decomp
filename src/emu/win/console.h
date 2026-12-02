#pragma once
// Fake console of the Windows sandbox (DESIGN.md §6.18, docs/notes/emu-win-sys.md): captures what the guest writes to
// its standard output / error and serves its standard input from a buffer. Two shapes:
//   - pipe mode (default): the std handles are file objects that look like anonymous pipes (GetFileType = PIPE,
//     GetConsoleMode fails), so kernelbase / the CRT only ever call NtWriteFile / NtReadFile on them;
//   - console mode: they look like \Device\ConDrv handles (FILE_TYPE_CHAR) and answer kernelbase's
//     IOCTL_CONDRV_ISSUE_USER_IO messages (GetConsoleMode, WriteConsoleW, ReadConsoleW, GetConsoleCP ...).
// The bring-up part puts the handles from win_console_std_handles into the process parameters (StandardInput /
// Output / Error; ConsoleHandle = the server handle in console mode, (HANDLE)-1 "detached" in pipe mode).
#include "core/types.h"

struct WinConsole;
struct WinProcess;

constexpr u32 WIN_CON_STDOUT = 1, WIN_CON_STDERR = 2;
constexpr u32 WIN_IOCTL_CONDRV_ISSUE_USER_IO = 0x500016;

WinConsole* win_console_create(const void* stdin_data, u32 stdin_size, bool console_mode);
void win_console_destroy(WinConsole* c);
bool win_console_mode(const WinConsole* c);

// Captured output of a stream (WIN_CON_STDOUT / STDERR); valid until the next write.
const u8* win_console_output(const WinConsole* c, u32 stream, u32* size);
// Appends guest output (capped at 16 MiB per stream; the rest is counted as dropped). Returns bytes accepted.
u32 win_console_write(WinConsole* c, u32 stream, const void* data, u32 size);
// Serves standard input: up to `size` bytes; 0 at the end.
u32 win_console_read(WinConsole* c, void* buf, u32 size);
u32 win_console_input_left(const WinConsole* c);

// Creates the standard handles in `p` (needs win_sys_init). server is 0 in pipe mode.
bool win_console_std_handles(WinProcess* p, u64* in, u64* out, u64* err, u64* server);
