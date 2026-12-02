#pragma once
// Argument / stub lists of the emulator commands (emu_call, emu_trace, emu_start, the GUI's Emulate dialog):
// "1,0x20,main,buf:64,str:text,wstr:text,hex:0011aa" and "GetTickCount=5,kernel32!Sleep=0,sub_140001000=1".
// Buffers are allocated in the target's guest memory (labelled "arg i"); names resolve through the program's
// database / analysis to addresses in the mapped image.
#include "api/api.h"
#include "target/tg_emu.h"

enum EmuArgKind : u8 { EMU_ARG_VALUE, EMU_ARG_BUF, EMU_ARG_STR, EMU_ARG_WSTR, EMU_ARG_HEX };

struct EmuArgSpec {
    u8 kind;                // EmuArgKind
    u64 value;              // the register / stack value (buffer address for buffers)
    u64 size;               // buffer bytes
    char label[24];         // "buf 64", "str 5" ...
};

constexpr u32 EMU_ARGS_MAX = 16;
constexpr u64 EMU_ARG_BUF_MAX = 16 * MiB;

// Decimal (optionally negative) or 0x hex. False for anything else.
bool emu_parse_num(const char* s, u64* out);
// Splits at commas ('\,' and '\\' escape) and calls fn per item; false when fn fails (or out of memory).
bool emu_split_list(const char* text, bool (*fn)(void* user, char* item), void* user);
// Parses the argument list into call->args / argc (appending) and specs[0..EMU_ARGS_MAX). Errors go to `o`.
bool emu_parse_call_args(TgTarget* t, CmdCtx* ctx, const char* text, EmuCallArgs* call, EmuArgSpec* specs, CmdOut* o);
// Installs the stub list (imports by name / ordinal, functions by name / address). Errors go to `o`.
bool emu_parse_stubs(TgTarget* t, CmdCtx* ctx, const char* text, CmdOut* o);

// Run options shared by the emulator commands that set up a function call (ArgDesc rows).
#define EMU_RUN_ARGS                                                                                                   \
    { "args", ARG_STRING, 0,                                                                                           \
      "Comma-separated arguments: numbers (0x hex, negative decimal), names / addresses, buf:N (zeroed N-byte buffer), " \
      "str:text, wstr:text (UTF-16), hex:00112233 (bytes); '\\,' for a comma inside text" },                          \
    { "abi", ARG_STRING, 0, "Calling convention: win64 (default for PE) or sysv" },                                    \
    { "stub", ARG_STRING, 0,                                                                                           \
      "Comma-separated answers for imports / functions: name=value, dll!name=value, #ordinal=value, or a function name " \
      "/ address =value (that function is not run)" },                                                                 \
    { "unhooked", ARG_STRING, 0, "Imports without a stub: 'stop' (default: the run stops there) or the value they return" }, \
    { "max_insns", ARG_U32, 0, "Instruction limit (default 10 000 000)" },                                             \
    { "time_ms", ARG_U32, 0, "Wall-clock limit in milliseconds (default 10 000)" },                                    \
    { "base", ARG_STRING, 0, "Map the image at this base instead of its preferred one" }
