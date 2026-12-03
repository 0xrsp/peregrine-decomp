// Fake console (console.h): output capture, input buffer, the std handles and kernelbase's ConDrv user-IO messages.
//
// ConDrv protocol as kernelbase (Windows 11 26100+) issues it, read from its GetConsoleMode / WriteConsoleW code:
// NtDeviceIoControlFile(handle, IOCTL_CONDRV_ISSUE_USER_IO = 0x500016, in = CD_USER_DEFINED_IO, out = none) with
//   CD_USER_DEFINED_IO { u64 Client; u32 InputCount; u32 OutputCount; { u64 Size; u64 Buffer } [In + Out] }
// Client = the console object (GetConsoleMode sends on ProcessParameters->ConsoleHandle with Client = the handle;
// WriteConsoleW sends on the output handle with Client = 0). Input buffer 0 = { u32 ApiNumber; u32 DescriptorSize;
// descriptor }, output buffer 0 = the descriptor written back; further inputs carry data (WriteConsole text), further
// outputs receive data (ReadConsole). API numbers are (layer << 24) | index (conhost's conmsgl1.h / l2 / l3).
#include "emu/win/console.h"
#include "core/vec.h"
#include "emu/win/sys.h"
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_OUT = 16u << 20;
constexpr u32 MAX_IO_BUFFERS = 8;

// Layer 1 (conmsgl1.h)
constexpr u32 API_GET_CP = 0x01000000, API_GET_MODE = 0x01000001, API_SET_MODE = 0x01000002,
              API_GET_INPUT_EVENTS = 0x01000003, API_GET_INPUT = 0x01000004, API_READ = 0x01000005,
              API_WRITE = 0x01000006, API_NOTIFY_LAST_CLOSE = 0x01000007, API_GET_LANGID = 0x01000008;
// Layer 2 (conmsgl2.h)
constexpr u32 API_SET_CP = 0x02000004, API_GET_SCREEN_INFO = 0x02000007, API_GET_TITLE = 0x02000014,
              API_SET_TITLE = 0x02000015;

}  // namespace

struct WinConsole {
    Vec<u8> out[2];
    u32 dropped[2];
    u8* in;
    u32 in_size, in_pos;
    bool console_mode;
    u32 in_mode, out_mode;
    u32 cp, out_cp;
};

WinConsole* win_console_create(const void* stdin_data, u32 stdin_size, bool console_mode) {
    WinConsole* c = (WinConsole*)calloc(1, sizeof(WinConsole));
    if (!c) return nullptr;
    if (stdin_size) {
        c->in = (u8*)malloc(stdin_size);
        if (!c->in) {
            free(c);
            return nullptr;
        }
        memcpy(c->in, stdin_data, stdin_size);
        c->in_size = stdin_size;
    }
    c->console_mode = console_mode;
    c->in_mode = 0x1F7;     // ENABLE_PROCESSED_INPUT | LINE | ECHO | INSERT | QUICK_EDIT | EXTENDED_FLAGS | AUTO_POSITION
    c->out_mode = 0x3;      // ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT
    c->cp = c->out_cp = 437;
    return c;
}

void win_console_destroy(WinConsole* c) {
    if (!c) return;
    vec_free(&c->out[0]);
    vec_free(&c->out[1]);
    free(c->in);
    free(c);
}

bool win_console_mode(const WinConsole* c) { return c && c->console_mode; }

const u8* win_console_output(const WinConsole* c, u32 stream, u32* size) {
    *size = 0;
    if (!c || stream < 1 || stream > 2) return nullptr;
    *size = c->out[stream - 1].count;
    return c->out[stream - 1].data;
}

u32 win_console_write(WinConsole* c, u32 stream, const void* data, u32 size) {
    if (!c || stream < 1 || stream > 2) return 0;
    Vec<u8>* v = &c->out[stream - 1];
    u32 take = size;
    if (v->count + take > MAX_OUT) take = MAX_OUT - v->count;
    if (take && vec_reserve(v, v->count + take)) {
        memcpy(v->data + v->count, data, take);
        v->count += take;
    } else {
        take = 0;
    }
    c->dropped[stream - 1] += size - take;
    return size;            // the guest always sees its write succeed
}

void win_console_put(WinProcess* p, u32 stream, const void* data, u32 size) {
    if (p->sys) win_console_write(p->sys->con, stream, data, size);     // emu_run prints it from win_console_output
}

u32 win_console_read(WinConsole* c, void* buf, u32 size) {
    if (!c) return 0;
    const u32 left = c->in_size - c->in_pos;
    const u32 k = left < size ? left : size;
    if (k) memcpy(buf, c->in + c->in_pos, k);
    c->in_pos += k;
    return k;
}

u32 win_console_input_left(const WinConsole* c) { return c ? c->in_size - c->in_pos : 0; }

bool win_console_std_handles(WinProcess* p, u64* in, u64* out, u64* err, u64* server) {
    WinSys* s = p->sys;
    if (!s) return false;
    const u8 devs[4] = { WIN_DEV_CON_IN, WIN_DEV_CON_OUT, WIN_DEV_CON_ERR, WIN_DEV_CON_SERVER };
    u64* outs[4] = { in, out, err, server };
    for (u32 i = 0; i < 4; ++i) {
        if (!outs[i]) continue;
        *outs[i] = 0;
        if (i == 3 && !s->cfg.console_mode) continue;
        WinSysFile* f = vec_push(&s->files);
        if (!f) return false;
        f->device = devs[i];
        f->live = 1;
        f->access = 0x12019F;      // FILE_GENERIC_READ | FILE_GENERIC_WRITE
        f->options = 0x20;         // FILE_SYNCHRONOUS_IO_NONALERT
        const u64 h = win_handle_new(p, WIN_OBJ_FILE, 0, 0x12019F);
        if (!h) return false;
        win_handle_get(p, h, WIN_OBJ_FILE)->data2 = s->files.count;
        *outs[i] = h;
    }
    return true;
}

// NtDeviceIoControlFile on a console handle (sys_file.cpp forwards here).
u32 win_console_ioctl(WinSyscall* sc, WinSysFile* f, u32 code, u64 in, u32 in_len, u64* info) {
    WinProcess* p = sc->proc;
    WinConsole* c = p->sys->con;
    *info = 0;
    if (!c->console_mode) return WIN_STATUS_INVALID_DEVICE_REQUEST;     // pipes don't speak ConDrv
    if (code != WIN_IOCTL_CONDRV_ISSUE_USER_IO) {
        win_sys_note(p, "console ioctl 0x%X", code);
        return WIN_STATUS_SUCCESS;
    }
    struct { u64 client; u32 nin, nout; } hdr;
    if (in_len < 16 || !win_read(p, in, &hdr, sizeof(hdr))) return WIN_STATUS_INVALID_PARAMETER;
    if (!hdr.nin || hdr.nin > MAX_IO_BUFFERS || hdr.nout > MAX_IO_BUFFERS || hdr.nin + hdr.nout > MAX_IO_BUFFERS ||
        in_len < 16 + 16 * (hdr.nin + hdr.nout))
        return WIN_STATUS_INVALID_PARAMETER;
    const u32 n = hdr.nin + hdr.nout;
    struct { u64 size, buf; } b[MAX_IO_BUFFERS];
    if (!win_read(p, in + 16, b, 16 * n)) return WIN_STATUS_ACCESS_VIOLATION;
    // the target object: Client, else the handle the request was sent on
    u8 dev = f->device;
    if (hdr.client) {
        WinObject* o = win_handle_get(p, hdr.client, WIN_OBJ_FILE);
        if (!o || !o->data2 || o->data2 > p->sys->files.count) return WIN_STATUS_INVALID_HANDLE;
        dev = p->sys->files.data[o->data2 - 1].device;
    }
    if (b[0].size < 8 || b[0].size > 4096) return WIN_STATUS_INVALID_PARAMETER;
    u8 msg[4096] = {};
    if (!win_read(p, b[0].buf, msg, (u32)b[0].size)) return WIN_STATUS_ACCESS_VIOLATION;
    u32 api, desc_size;
    memcpy(&api, msg, 4);
    memcpy(&desc_size, msg + 4, 4);
    if (desc_size > b[0].size - 8) return WIN_STATUS_INVALID_PARAMETER;
    u8* d = msg + 8;                 // descriptor (in / out)
    const u32 out0 = hdr.nin;        // index of the first output buffer
    u32 st = WIN_STATUS_SUCCESS;
    auto put32 = [&](u32 off, u32 v) {
        if (off + 4 <= desc_size) memcpy(d + off, &v, 4);
    };
    switch (api) {
        case API_GET_CP: put32(0, (desc_size >= 5 && d[4]) ? c->out_cp : c->cp); break;
        case API_GET_MODE: put32(0, dev == WIN_DEV_CON_IN ? c->in_mode : c->out_mode); break;
        case API_SET_MODE: {
            u32 m = 0;
            if (desc_size >= 4) memcpy(&m, d, 4);
            if (dev == WIN_DEV_CON_IN) c->in_mode = m;
            else c->out_mode = m;
            break;
        }
        case API_GET_INPUT_EVENTS: put32(0, win_console_input_left(c) ? 1 : 0); break;
        case API_GET_LANGID: if (desc_size >= 2) { d[0] = 0x09; d[1] = 0x04; } break;
        case API_SET_CP: {
            u32 cp = 0;
            if (desc_size >= 4) memcpy(&cp, d, 4);
            if (desc_size >= 5 && d[4]) c->out_cp = cp;
            else c->cp = cp;
            break;
        }
        case API_WRITE: {
            // input 1 = the text (bytes), descriptor: NumBytes (out), Unicode
            u32 total = 0;
            const bool unicode = desc_size >= 5 && d[4];
            for (u32 i = 1; i < hdr.nin; ++i) {
                u8 buf[4096];
                u64 left = b[i].size > (64u << 20) ? (64u << 20) : b[i].size;
                u64 at = b[i].buf;
                while (left) {
                    const u32 k = (u32)(left < sizeof(buf) ? left : sizeof(buf));
                    if (!win_read(p, at, buf, k)) return WIN_STATUS_ACCESS_VIOLATION;
                    if (unicode) {
                        // capture as UTF-8 (the guest's text is UTF-16)
                        char u8buf[sizeof(buf) * 2];
                        u32 o = 0;
                        for (u32 j = 0; j + 1 < k; j += 2) {
                            const u32 ch = (u32)buf[j] | (u32)buf[j + 1] << 8;
                            if (ch < 0x80) u8buf[o++] = (char)ch;
                            else if (ch < 0x800) {
                                u8buf[o++] = (char)(0xC0 | ch >> 6);
                                u8buf[o++] = (char)(0x80 | (ch & 0x3F));
                            } else {
                                u8buf[o++] = (char)(0xE0 | ch >> 12);
                                u8buf[o++] = (char)(0x80 | (ch >> 6 & 0x3F));
                                u8buf[o++] = (char)(0x80 | (ch & 0x3F));
                            }
                        }
                        win_console_put(p, dev == WIN_DEV_CON_ERR ? WIN_CON_STDERR : WIN_CON_STDOUT, u8buf, o);
                    } else {
                        win_console_put(p, dev == WIN_DEV_CON_ERR ? WIN_CON_STDERR : WIN_CON_STDOUT, buf, k);
                    }
                    at += k;
                    left -= k;
                    total += k;
                }
            }
            put32(0, total);
            *info = total;
            break;
        }
        case API_READ: {
            // last output buffer receives the bytes; descriptor NumBytes at 0x10 (out)
            const bool unicode = desc_size >= 1 && d[0];
            u32 got = 0;
            if (hdr.nout >= 2) {
                const u32 bi = hdr.nin + hdr.nout - 1;
                const u32 cap = (u32)(b[bi].size > (1u << 20) ? (1u << 20) : b[bi].size);
                u8 buf[4096];
                // one line at a time like a cooked console read
                while (got + (unicode ? 2u : 1u) <= cap && win_console_input_left(c)) {
                    u8 ch;
                    win_console_read(c, &ch, 1);
                    u32 k = 0;
                    buf[k++] = ch;
                    if (unicode) buf[k++] = 0;
                    if (!win_write(p, b[bi].buf + got, buf, k)) return WIN_STATUS_ACCESS_VIOLATION;
                    got += k;
                    if (ch == '\n') break;
                }
            }
            put32(0x10, got);
            *info = got;
            break;
        }
        case API_GET_SCREEN_INFO: {
            // COORD Size; Cursor; ScrollPosition; USHORT Attributes; COORD WindowSize; MaxWindowSize ...
            const u16 vals[] = { 120, 9001, 0, 0, 0, 0, 7, 120, 30, 120, 30 };
            for (u32 i = 0; i < ARRAY_COUNT(vals) && (i + 1) * 2 <= desc_size; ++i) memcpy(d + i * 2, &vals[i], 2);
            break;
        }
        case API_GET_TITLE: put32(0, 0); break;
        case API_SET_TITLE:
        case API_NOTIFY_LAST_CLOSE:
        case API_GET_INPUT: break;
        default:
            win_sys_note(p, "console api 0x%08X", api);
            break;
    }
    if (hdr.nout && b[out0].size) {
        const u32 k = (u32)(b[out0].size < desc_size ? b[out0].size : desc_size);
        if (k && !win_write(p, b[out0].buf, d, k)) return WIN_STATUS_ACCESS_VIOLATION;
    }
    return st;
}
