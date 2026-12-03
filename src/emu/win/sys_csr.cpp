// The client side of csrss as kernelbase's initialization uses it (sys.h): there is no csrss in the sandbox, so the
// system calls answer for it. ntdll's CsrClientConnectToServer (read from ntdll 26100):
//   1. NtOpenSection(\Sessions\<n>\Windows\SharedSection, SECTION_MAP_READ): csrss' read-only shared memory;
//   2. NtCreateSection(64 KiB): the port memory both sides see;
//   3. NtConnectPort(\Sessions\<n>\Windows\ApiPort, ClientView = that section, ConnectionInformation (0x30 bytes):
//      +0x00 SharedSectionBase, +0x08 SharedStaticServerData (server addresses), +0x10 server process id,
//      +0x20 / +0x28 basesrv's connect data in, +0x24 basesrv's connect status out);
//   4. NtMapViewOfSection(shared section): PEB.ReadOnlySharedMemoryBase (+0x88), PEB.CsrServerReadOnlySharedMemoryBase
//      (+0x380) = SharedSectionBase, PEB.ReadOnlyStaticServerData (+0x98) translated to the view.
// kernelbase then reads BASE_STATIC_SERVER_DATA = ReadOnlyStaticServerData[1] (translated the same way): Windows /
// system directory strings at +0x00 / +0x10 (their Buffers are server addresses, translated through the structure's
// own server address at +0x9E8), the named-object directory at +0x20, version numbers at +0x30.
// Later CSR calls (NtRequestWaitReplyPort with a CSR_API_MESSAGE) are answered with STATUS_SUCCESS and noted.
#include "emu/win/sys.h"
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

namespace {

constexpr u64 CSR_SECTION_SIZE = 0x10000;
constexpr u32 STATIC_DATA_OFF = 0x100;      // SharedStaticServerData: pointer per server DLL
constexpr u32 BASE_DATA_OFF = 0x1000;       // BASE_STATIC_SERVER_DATA (basesrv = server DLL 1)
constexpr u32 STRINGS_OFF = 0x3000;
constexpr u64 CSR_PID = 0x2A8;

bool ends_with_ci(const wchar_t* s, u32 len, const wchar_t* tail) {
    const u32 n = (u32)wcslen(tail);
    if (len < n) return false;
    for (u32 i = 0; i < n; ++i) {
        wchar_t a = s[len - n + i], b = tail[i];
        if (a >= 'a' && a <= 'z') a -= 32;
        if (b >= 'a' && b <= 'z') b -= 32;
        if (a != b) return false;
    }
    return true;
}

bool starts_ci(const wchar_t* s, u32 len, const wchar_t* head) {
    const u32 n = (u32)wcslen(head);
    if (len < n) return false;
    for (u32 i = 0; i < n; ++i) {
        wchar_t a = s[i], b = head[i];
        if (a >= 'a' && a <= 'z') a -= 32;
        if (b >= 'a' && b <= 'z') b -= 32;
        if (a != b) return false;
    }
    return true;
}

// The CSR shared section record, if created.
u32 csr_section(WinProcess* p) {
    for (u32 i = 0; i < p->sys->sections.count; ++i)
        if (p->sys->sections.data[i].live && p->sys->sections.data[i].init) return i + 1;
    return 0;
}

// Builds the shared section's contents for server base `sb` (where its view will be mapped).
u8* csr_build(WinProcess* p, u64 sb) {
    u8* d = (u8*)calloc(1, CSR_SECTION_SIZE);
    if (!d) return nullptr;
    auto p64 = [&](u32 off, u64 v) { memcpy(d + off, &v, 8); };
    auto p16 = [&](u32 off, u16 v) { memcpy(d + off, &v, 2); };
    u32 str = STRINGS_OFF;
    auto ustr = [&](u32 off, const wchar_t* s) {
        const u32 n = (u32)wcslen(s);
        p16(off, (u16)(n * 2));
        p16(off + 2, (u16)(n * 2 + 2));
        p64(off + 8, sb + str);
        memcpy(d + str, s, n * 2);
        str += (n + 1) * 2;
        str = (str + 15) & ~15u;
    };
    p64(STATIC_DATA_OFF + 8 * 1, sb + BASE_DATA_OFF);      // basesrv
    const u32 b = BASE_DATA_OFF;
    ustr(b + 0x00, L"C:\\Windows");
    ustr(b + 0x10, L"C:\\Windows\\system32");
    ustr(b + 0x20, L"\\Sessions\\1\\BaseNamedObjects");
    const WinSys* s = p->sys;
    p16(b + 0x30, s->cfg.os_major);
    p16(b + 0x32, s->cfg.os_minor);
    p16(b + 0x34, (u16)s->cfg.os_build);
    p64(b + 0x9E8, sb + BASE_DATA_OFF);     // the structure's own server address (string pointer translation)
    return d;
}

}  // namespace

u32 win_sys_csr_open_section(WinSyscall* sc, const WinObjAttr* oa, u32 access, u64 out_handle) {
    WinProcess* p = sc->proc;
    WinSys* s = p->sys;
    if (!starts_ci(oa->name, oa->len, L"\\Sessions\\") || !ends_with_ci(oa->name, oa->len, L"\\Windows\\SharedSection"))
        return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
    u32 idx = csr_section(p);
    if (!idx) {
        // where the view will go: a free range near the top, as csrss' shared section sits high
        u64 base;
        if (!emu_mem_find_free(&sc->e->mem, 0x10000, 0x7FF000000000ull, CSR_SECTION_SIZE, 0x10000, true, &base))
            return WIN_STATUS_NO_MEMORY;
        WinSysSection sec = {};
        sec.prot = 0x02;
        sec.attrs = 0x8000000;      // SEC_COMMIT
        sec.size = CSR_SECTION_SIZE;
        sec.live = 1;
        sec.prefer_base = base;
        sec.init = csr_build(p, base);
        sec.init_size = CSR_SECTION_SIZE;
        if (!sec.init || !vec_push(&s->sections, sec)) {
            free(sec.init);
            return WIN_STATUS_NO_MEMORY;
        }
        idx = s->sections.count;
    }
    const u64 h = win_handle_new(p, WIN_OBJ_SECTION, idx, access);
    if (!h) return WIN_STATUS_NO_MEMORY;
    ++s->sections.data[idx - 1].obj_refs;
    if (!win_sys_put_u64(sc, out_handle, h)) {
        win_sys_close(p, h);
        return WIN_STATUS_ACCESS_VIOLATION;
    }
    return WIN_STATUS_SUCCESS;
}

namespace {

// NtConnectPort / NtSecureConnectPort common part: only csrss' ApiPort exists.
u32 connect_port(WinSyscall* sc, u64 out_handle, u64 name_us, u64 client_view, u64 server_view, u64 max_len,
                 u64 conn_info, u64 conn_len_ptr) {
    WinProcess* p = sc->proc;
    wchar_t name[512];
    u32 len;
    if (!win_read_ustr(p, name_us, name, ARRAY_COUNT(name), &len)) return WIN_STATUS_ACCESS_VIOLATION;
    if (!ends_with_ci(name, len, L"\\Windows\\ApiPort")) {
        win_sys_note(p, "port %.80ls: not found", name);
        return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    const u32 csr = csr_section(p);
    if (!csr) return WIN_STATUS_OBJECT_NAME_NOT_FOUND;     // ntdll opens the shared section first
    // client view: map the port memory section; the "server" sees it at the same address
    if (client_view) {
        u64 v[6];       // Length, SectionHandle, SectionOffset, ViewSize, ViewBase, ViewRemoteBase
        if (!win_read(p, client_view, v, sizeof(v))) return WIN_STATUS_ACCESS_VIOLATION;
        u32 index;
        if (!win_sys_section(p, v[1], &index)) return WIN_STATUS_INVALID_HANDLE;
        u64 base = 0, size = v[3];
        const u32 st = win_sys_map_view(sc, index, &base, v[2] & 0xFFFFFFFF, &size, 0x04, 0);
        if (st & 0x80000000u) return st;
        v[3] = size;
        v[4] = v[5] = base;
        if (!win_write(p, client_view, v, sizeof(v))) return WIN_STATUS_ACCESS_VIOLATION;
    }
    if (server_view) {
        const u64 zero[2] = {};
        if (!win_write(p, server_view + 8, zero, 16)) return WIN_STATUS_ACCESS_VIOLATION;
    }
    if (max_len) win_sys_put_u32(sc, max_len, 0x200);
    if (conn_info) {
        u32 clen = 0;
        if (conn_len_ptr && !win_sys_get_u32(sc, conn_len_ptr, &clen)) return WIN_STATUS_ACCESS_VIOLATION;
        if (clen >= 0x28) {
            const WinSysSection& sec = p->sys->sections.data[csr - 1];
            const u64 info[3] = { sec.prefer_base, sec.prefer_base + STATIC_DATA_OFF, CSR_PID };
            const u32 status = 0;
            if (!win_write(p, conn_info, info, sizeof(info)) || !win_write(p, conn_info + 0x24, &status, 4))
                return WIN_STATUS_ACCESS_VIOLATION;
        }
    }
    const u64 h = win_handle_new(p, WIN_OBJ_OTHER, 1, 0x1F0001);
    if (!h) return WIN_STATUS_NO_MEMORY;
    win_handle_get(p, h, WIN_OBJ_NONE)->flags = WIN_OTHER_PORT;
    return win_sys_put_u64(sc, out_handle, h) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}

bool is_port(WinSyscall* sc, u64 h) {
    WinObject* o = win_handle_get(sc->proc, h, WIN_OBJ_OTHER);
    return o && o->flags == WIN_OTHER_PORT;
}

}  // namespace

// NtConnectPort(*PortHandle, PortName, SecurityQos, ClientView, ServerView, *MaxMessageLength, ConnectionInformation,
//               *ConnectionInformationLength)
WIN_SYSCALL(NtConnectPort) {
    return connect_port(sc, win_sys_arg(sc, 0), win_sys_arg(sc, 1), win_sys_arg(sc, 3), win_sys_arg(sc, 4),
                        win_sys_arg(sc, 5), win_sys_arg(sc, 6), win_sys_arg(sc, 7));
}

// NtSecureConnectPort(..., ServerView, RequiredServerSid, *MaxMessageLength, ConnectionInformation, *Length)
WIN_SYSCALL(NtSecureConnectPort) {
    return connect_port(sc, win_sys_arg(sc, 0), win_sys_arg(sc, 1), win_sys_arg(sc, 3), win_sys_arg(sc, 4),
                        win_sys_arg(sc, 6), win_sys_arg(sc, 7), win_sys_arg(sc, 8));
}

// ALPC ports (RPC, other services): none exist.
WIN_SYSCALL(NtAlpcConnectPort) {
    wchar_t name[512];
    u32 len = 0;
    if (win_sys_arg(sc, 1) && win_read_ustr(sc->proc, win_sys_arg(sc, 1), name, ARRAY_COUNT(name), &len))
        win_sys_note(sc->proc, "ALPC port %.80ls: not found", name);
    return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
}
WIN_SYSCALL(NtAlpcConnectPortEx) {
    wchar_t name[512];
    u32 len = 0;
    struct { u32 length, pad; u64 root, name; } oa;
    if (win_read(sc->proc, win_sys_arg(sc, 1), &oa, sizeof(oa)) && oa.name &&
        win_read_ustr(sc->proc, oa.name, name, ARRAY_COUNT(name), &len))
        win_sys_note(sc->proc, "ALPC port %.80ls: not found", name);
    return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
}

namespace {

// A CSR_API_MESSAGE (PORT_MESSAGE 0x28, CaptureBuffer, ApiNumber @0x30, ReturnValue @0x34, data @0x40) at `req`,
// answered with STATUS_SUCCESS and the request's data at `reply` (*reply_cap bytes there when given).
u32 csr_answer(WinSyscall* sc, u64 req, u64 reply, u64 reply_cap) {
    WinProcess* p = sc->proc;
    u8 msg[0x400];
    u16 total;
    if (!win_read(p, req + 2, &total, 2)) return WIN_STATUS_ACCESS_VIOLATION;
    if (total < 0x38 || total > sizeof(msg)) return WIN_STATUS_INVALID_PARAMETER;
    if (!win_read(p, req, msg, total)) return WIN_STATUS_ACCESS_VIOLATION;
    if (reply_cap && reply_cap < total) return WIN_STATUS_BUFFER_TOO_SMALL;
    u32 api;
    memcpy(&api, msg + 0x30, 4);
    u32 result = WIN_STATUS_SUCCESS;
    if (api == 0 && total >= 0x58) {
        // CsrpClientConnect: CSR_CLIENT_CONNECT { ServerId @0x40, ConnectionInfo @0x48 (in the port memory, same
        // address on both sides here), ConnectionInfoSize @0x50 }; user32 connects to server DLL 3 (winsrv)
        u32 server, size;
        u64 info;
        memcpy(&server, msg + 0x40, 4);
        memcpy(&info, msg + 0x48, 8);
        memcpy(&size, msg + 0x50, 4);
        if (server == 3) result = win_user_connect(sc, info, size);
        else win_sys_note(p, "CSR connect to server DLL %u answered with success", server);
    } else if (api == 0x1001E) {
        // basesrv's SxS activation context generation (CreateActCtxW -> BasepCreateActCtx, read from kernel32 26100:
        // the loader's DLL manifest probe for DLLs with a manifest resource, e.g. certutil's cryptui). No csrss / sxs
        // here: "resource data not found" makes the probe treat the DLL as having no manifest, so the System32
        // versions of its dependencies load (comctl32 5.82 instead of the WinSxS 6.0 one).
        result = 0xC0000089;    // STATUS_RESOURCE_DATA_NOT_FOUND
        win_sys_note(p, "SxS activation context requested (answered: no manifest)");
    } else {
        win_sys_note(p, "CSR call 0x%08X answered with success", api);
    }
    memcpy(msg + 0x34, &result, 4);
    const u16 reply_type = 2;   // LPC_REPLY
    memcpy(msg + 4, &reply_type, 2);
    return win_write(p, reply, msg, total) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}

}  // namespace

// NtRequestWaitReplyPort(PortHandle, RequestMessage, ReplyMessage).
WIN_SYSCALL(NtRequestWaitReplyPort) {
    if (!is_port(sc, win_sys_arg(sc, 0))) return WIN_STATUS_INVALID_HANDLE;
    return csr_answer(sc, win_sys_arg(sc, 1), win_sys_arg(sc, 2), 0);
}

// NtAlpcSendWaitReceivePort(PortHandle, Flags, SendMessage, SendAttributes, ReceiveMessage, *BufferLength,
// ReceiveAttributes, Timeout): ntdll 26100's CsrClientCallServer sends its CSR_API_MESSAGEs this way (flags 0x20000 =
// ALPC_MSGFLG_SYNC_REQUEST, user32's CsrClientConnectToServer for server DLL 3). Only the CSR port exists: a
// synchronous request is answered like NtRequestWaitReplyPort; a send without receive buffer succeeds.
WIN_SYSCALL(NtAlpcSendWaitReceivePort) {
    WinProcess* p = sc->proc;
    if (!is_port(sc, win_sys_arg(sc, 0))) return WIN_STATUS_INVALID_HANDLE;
    const u64 send = win_sys_arg(sc, 2), recv = win_sys_arg(sc, 4), len_ptr = win_sys_arg(sc, 5);
    if (!send) {
        win_sys_note(p, "ALPC receive on the CSR port (nothing is ever sent)");
        return WIN_STATUS_NOT_SUPPORTED;
    }
    if (!recv) return csr_answer(sc, send, send, 0) == WIN_STATUS_SUCCESS ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
    u64 cap = 0;
    if (len_ptr && !win_read(p, len_ptr, &cap, 8)) return WIN_STATUS_ACCESS_VIOLATION;
    const u32 st = csr_answer(sc, send, recv, len_ptr ? (cap ? cap : 1) : 0);
    if (st == WIN_STATUS_SUCCESS && len_ptr) {
        u16 total = 0;
        win_read(p, recv + 2, &total, 2);
        const u64 n = total;
        if (!win_write(p, len_ptr, &n, 8)) return WIN_STATUS_ACCESS_VIOLATION;
    }
    return st;
}
