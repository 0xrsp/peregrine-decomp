#pragma once
// Expected results of the emulator sandbox dummy programs (tests/fixtures/emu_sys_*.c, built by
// tests/fixtures/emu_sys.cmake) for the Windows bring-up tests: run the fixture in the sandbox, then compare the exit
// code, the captured standard output (win_console_output, pipe mode: the bytes exactly as the program wrote them, CRT
// text mode turns "\n" into "\r\n") and the VFS change report.
//
// Byte-exact outputs were captured from native runs on Windows 11 (2026-12-01) with these environment values, which
// the sandbox's process environment must provide too:
//   SystemRoot=C:\Windows   TEMP=TMP=C:\Users\User\AppData\Local\Temp   (the native run printed C:\WINDOWS)
// and the default registry hive (CurrentMajorVersionNumber = 10). Each program creates one file in TEMP and deletes it
// again: the VFS report lists it as created + written + deleted, nothing else changes.
#include "core/types.h"

struct EmuWinExpect {
    const char* exe;            // fixture file name (in PG_FIXTURE_DIR)
    u32 exit_code;
    const char* out;            // standard output, exact bytes
    u32 out_len;
    const wchar_t* temp_file;   // name created and deleted in TEMP
};

#define EMU_WIN_EXPECT_TEXT(s) s, (u32)(sizeof(s) - 1)

static const EmuWinExpect g_emu_win_expect[] = {
    { "emu_sys_nocrt.exe", 42,
      EMU_WIN_EXPECT_TEXT("hello\n"
                          "wrote 13, read 'data'\n"
                          "attributes ok\n"
                          "found emu_sys_nocrt_1.txt size 13\n"
                          "found 1 file(s)\n"
                          "deleted\n"
                          "SystemRoot=C:\\Windows\n"
                          "memory ok\n"
                          "windows major 10\n"
                          "bye\n"),
      L"emu_sys_nocrt_1.txt" },
    { "emu_sys_hello.exe", 7,
      EMU_WIN_EXPECT_TEXT("hello from emu_sys_hello\r\n"
                          "42 str 3.25 beef\r\n"
                          "argc 1\r\n"),
      nullptr },
    { "emu_sys_files.exe", 3,
      EMU_WIN_EXPECT_TEXT("read 16 bytes\r\n"
                          "line 1\r\r\n"
                          "line 2\r\r\n"
                          "found emu_sys_files_1.txt (16 bytes)\r\n"
                          "found 1\r\n"
                          "remove 0\r\n"
                          "exists after remove 0\r\n"
                          "caught access violation\r\n"
                          "caught divide by zero\r\n"
                          "SystemRoot=C:\\Windows\r\n"),
      L"emu_sys_files_1.txt" },
};
