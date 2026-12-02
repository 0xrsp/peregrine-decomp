// File system calls over the VFS (vfs.h) and the fake devices (console, \Device\Null): NtCreateFile / NtOpenFile,
// NtReadFile / NtWriteFile, NtQuery / NtSetInformationFile, NtQueryDirectoryFile(Ex), NtQuery(Full)AttributesFile,
// NtQueryVolumeInformationFile, NtFsControlFile, NtDeviceIoControlFile, NtQueryInformationByName, NtDeleteFile.
// All I/O is synchronous: calls complete before returning (IO_STATUS_BLOCK + optional event set).
#include "emu/win/sys.h"
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

namespace {

constexpr u32 FILE_WRITE_DATA = 0x2, FILE_APPEND_DATA = 0x4, DELETE_ACCESS = 0x10000,
              GENERIC_WRITE = 0x40000000, GENERIC_ALL = 0x10000000, WRITE_DAC = 0x40000, WRITE_OWNER = 0x80000,
              FILE_WRITE_EA = 0x10;
constexpr u32 MAX_IO = 64u << 20;           // per NtReadFile / NtWriteFile call
constexpr u64 USE_POSITION = 0xFFFFFFFFFFFFFFFEull, WRITE_TO_END = 0xFFFFFFFFFFFFFFFFull;
constexpr u32 FILE_DEVICE_DISK = 0x7, FILE_DEVICE_NAMED_PIPE = 0x11, FILE_DEVICE_NULL = 0x15,
              FILE_DEVICE_CONSOLE = 0x50;
constexpr u32 VOLUME_SERIAL = 0x5EED1234;

wchar_t up(wchar_t c) { return c >= 'a' && c <= 'z' ? (wchar_t)(c - 32) : c; }

bool eq_ci(const wchar_t* a, u32 al, const wchar_t* b) {
    const u32 bl = (u32)wcslen(b);
    if (al != bl) return false;
    for (u32 i = 0; i < al; ++i)
        if (up(a[i]) != up(b[i])) return false;
    return true;
}

bool starts_ci(const wchar_t* a, u32 al, const wchar_t* b) {
    const u32 bl = (u32)wcslen(b);
    if (al < bl) return false;
    for (u32 i = 0; i < bl; ++i)
        if (up(a[i]) != up(b[i])) return false;
    return true;
}

// Device named by an object name (absolute, or relative to a console handle). WIN_DEV_NONE = a VFS path.
u8 device_of(const wchar_t* n, u32 len, bool rel_console) {
    if (eq_ci(n, len, L"\\Device\\Null") || eq_ci(n, len, L"\\??\\NUL") || eq_ci(n, len, L"\\\\.\\NUL")) return WIN_DEV_NULL;
    if (eq_ci(n, len, L"\\Device\\KsecDD")) return WIN_DEV_KSEC;
    if (eq_ci(n, len, L"\\Device\\DeviceApi\\CMApi")) return WIN_DEV_CMAPI;
    const wchar_t* tail = n;
    u32 tl = len;
    if (starts_ci(n, len, L"\\Device\\ConDrv")) {
        tail = n + 14;
        tl = len - 14;
    } else if (!rel_console) {
        if (eq_ci(n, len, L"\\??\\CONOUT$") || eq_ci(n, len, L"CONOUT$")) return WIN_DEV_CON_OUT;
        if (eq_ci(n, len, L"\\??\\CONIN$") || eq_ci(n, len, L"CONIN$")) return WIN_DEV_CON_IN;
        if (eq_ci(n, len, L"\\??\\CON") || eq_ci(n, len, L"CON")) return WIN_DEV_CON_OUT;
        return WIN_DEV_NONE;
    }
    if (eq_ci(tail, tl, L"\\Output") || eq_ci(tail, tl, L"\\CurrentOut") || eq_ci(tail, tl, L"\\ScreenBuffer"))
        return WIN_DEV_CON_OUT;
    if (eq_ci(tail, tl, L"\\Input") || eq_ci(tail, tl, L"\\CurrentIn")) return WIN_DEV_CON_IN;
    return WIN_DEV_CON_SERVER;      // \Connect, \Server, \Reference, \KernelConnect ...
}

bool wants_write(u32 access) {
    return access & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL | DELETE_ACCESS | WRITE_DAC |
                     WRITE_OWNER | FILE_WRITE_EA);
}

u32 new_file_handle(WinProcess* p, u32 node, u8 device, u32 access, u32 options, u64* h) {
    WinSys* s = p->sys;
    u32 slot = 0;
    while (slot < s->files.count && s->files.data[slot].live) ++slot;
    if (slot == s->files.count && !vec_push(&s->files)) return WIN_STATUS_NO_MEMORY;
    WinSysFile* f = &s->files.data[slot];
    *f = {};
    f->node = node;
    f->device = device;
    f->access = access;
    f->options = options;
    f->live = 1;
    f->delete_on_close = (options & WIN_FILE_DELETE_ON_CLOSE) != 0;
    *h = win_handle_new(p, WIN_OBJ_FILE, node, access);
    if (!*h) {
        f->live = 0;
        return WIN_STATUS_NO_MEMORY;
    }
    WinObject* o = win_handle_get(p, *h, WIN_OBJ_FILE);
    o->data2 = slot + 1;
    o->signaled = 1;
    return WIN_STATUS_SUCCESS;
}

u32 open_file(WinSyscall* sc, u64 out_handle, u32 access, u64 oa_va, u64 iosb, u32 attributes, u32 disposition,
              u32 options) {
    WinProcess* p = sc->proc;
    WinObjAttr oa;
    if (const u32 st = win_sys_read_oa(sc, oa_va, &oa, false)) return st;
    u32 root = 0;
    bool rel_console = false;
    if (oa.root) {
        WinObject* ro;
        WinSysFile* rf = win_sys_file(p, oa.root, &ro);
        if (!rf) return WIN_STATUS_INVALID_HANDLE;
        if (rf->device != WIN_DEV_NONE) rel_console = rf->device >= WIN_DEV_CON_IN;
        else root = rf->node;
    }
    win_vfs_set_now(p->vfs, win_system_time(p));
    u8 dev = (rel_console || !oa.root) ? device_of(oa.name, oa.len, rel_console) : WIN_DEV_NONE;
    u32 node = 0, action = WIN_FILE_OPENED;
    if (dev == WIN_DEV_NONE) {
        if (starts_ci(oa.name, oa.len, L"\\Device\\") && !starts_ci(oa.name, oa.len, L"\\Device\\HarddiskVolume")) {
            win_sys_note(p, "open of device %.60ls", oa.name);
            return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
        }
        if (starts_ci(oa.name, oa.len, L"\\??\\pipe\\") || starts_ci(oa.name, oa.len, L"\\??\\UNC\\") ||
            starts_ci(oa.name, oa.len, L"\\??\\Volume{") || starts_ci(oa.name, oa.len, L"\\??\\MAILSLOT\\"))
            return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
        if (!oa.len && !root) return WIN_STATUS_OBJECT_NAME_INVALID;
        const u32 st = win_vfs_open_at(p->vfs, root, oa.name, oa.len, disposition, options, attributes, &node, &action);
        if (st) return st;
        WinVfsInfo info;
        win_vfs_query(p->vfs, node, &info);
        if (info.read_only && wants_write(access)) return WIN_STATUS_ACCESS_DENIED;     // the DLL folder
    } else if (disposition == WIN_FILE_CREATE && dev < WIN_DEV_CON_IN) {
        return WIN_STATUS_OBJECT_NAME_COLLISION;
    }   // ConDrv objects are opened with FILE_CREATE (kernelbase's "\Connect" relative to the ConsoleHandle)
    u64 h;
    if (const u32 st = new_file_handle(p, node, dev, access, options, &h)) return st;
    if (!win_sys_put_u64(sc, out_handle, h)) {
        win_sys_close(p, h);
        return WIN_STATUS_ACCESS_VIOLATION;
    }
    win_sys_put_iosb(sc, iosb, WIN_STATUS_SUCCESS, action);
    return WIN_STATUS_SUCCESS;
}

void signal_event(WinSyscall* sc, u64 event) {
    if (!event) return;
    WinObject* o = win_handle_get(sc->proc, event, WIN_OBJ_EVENT);
    if (o) {
        o->signaled = 1;
        
    }
}

}  // namespace

// NtCreateFile(*FileHandle, DesiredAccess, ObjectAttributes, *IoStatusBlock, *AllocationSize, FileAttributes,
//              ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength)
WIN_SYSCALL(NtCreateFile) {
    return open_file(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), win_sys_arg(sc, 3),
                     (u32)win_sys_arg(sc, 5), (u32)win_sys_arg(sc, 7), (u32)win_sys_arg(sc, 8));
}

// NtOpenFile(*FileHandle, DesiredAccess, ObjectAttributes, *IoStatusBlock, ShareAccess, OpenOptions)
WIN_SYSCALL(NtOpenFile) {
    return open_file(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), win_sys_arg(sc, 3), 0,
                     WIN_FILE_OPEN, (u32)win_sys_arg(sc, 5));
}

// NtReadFile(FileHandle, Event, ApcRoutine, ApcContext, *IoStatusBlock, Buffer, Length, *ByteOffset, *Key)
WIN_SYSCALL(NtReadFile) {
    WinProcess* p = sc->proc;
    WinObject* o;
    WinSysFile* f = win_sys_file(p, win_sys_arg(sc, 0), &o);
    if (!f) return WIN_STATUS_INVALID_HANDLE;
    const u64 iosb = win_sys_arg(sc, 4), buf = win_sys_arg(sc, 5), off_ptr = win_sys_arg(sc, 7);
    u32 len = (u32)win_sys_arg(sc, 6);
    if (len > MAX_IO) len = MAX_IO;
    u8 tmp[16384];
    u32 total = 0, st = WIN_STATUS_SUCCESS;
    if (f->device == WIN_DEV_CON_IN) {
        while (total < len) {
            const u32 k = win_console_read(p->sys->con, tmp, len - total < sizeof(tmp) ? len - total : (u32)sizeof(tmp));
            if (!k) break;
            if (!win_write(p, buf + total, tmp, k)) return WIN_STATUS_ACCESS_VIOLATION;
            total += k;
            if (win_console_mode(p->sys->con) && tmp[k - 1] == '\n') break;
        }
        if (!total && len) st = win_console_mode(p->sys->con) ? WIN_STATUS_SUCCESS : WIN_STATUS_PIPE_BROKEN;
    } else if (f->device == WIN_DEV_NULL) {
        st = WIN_STATUS_END_OF_FILE;
    } else if (f->device != WIN_DEV_NONE) {
        return WIN_STATUS_INVALID_DEVICE_REQUEST;
    } else {
        u64 off = o->value;
        if (off_ptr) {
            u64 v;
            if (!win_sys_get_u64(sc, off_ptr, &v)) return WIN_STATUS_ACCESS_VIOLATION;
            if (v != USE_POSITION) off = v;
        }
        while (total < len) {
            u32 got = 0;
            const u32 want = len - total < sizeof(tmp) ? len - total : (u32)sizeof(tmp);
            const u32 r = win_vfs_read(p->vfs, f->node, off + total, tmp, want, &got);
            if (r == WIN_STATUS_END_OF_FILE) {
                if (!total) st = r;
                break;
            }
            if (r) return r;
            if (!win_write(p, buf + total, tmp, got)) return WIN_STATUS_ACCESS_VIOLATION;
            total += got;
            if (got < want) break;
        }
        win_handle_get(p, win_sys_arg(sc, 0), WIN_OBJ_FILE)->value = off + total;
    }
    win_sys_put_iosb(sc, iosb, st, total);
    signal_event(sc, win_sys_arg(sc, 1));
    return st;
}

// NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext, *IoStatusBlock, Buffer, Length, *ByteOffset, *Key)
WIN_SYSCALL(NtWriteFile) {
    WinProcess* p = sc->proc;
    WinObject* o;
    WinSysFile* f = win_sys_file(p, win_sys_arg(sc, 0), &o);
    if (!f) return WIN_STATUS_INVALID_HANDLE;
    const u64 iosb = win_sys_arg(sc, 4), buf = win_sys_arg(sc, 5), off_ptr = win_sys_arg(sc, 7);
    const u32 len = (u32)win_sys_arg(sc, 6);
    if (len > MAX_IO) return WIN_STATUS_INVALID_PARAMETER;
    u8 tmp[16384];
    u32 total = 0;
    if (f->device == WIN_DEV_CON_OUT || f->device == WIN_DEV_CON_ERR || f->device == WIN_DEV_NULL) {
        while (total < len) {
            const u32 k = len - total < sizeof(tmp) ? len - total : (u32)sizeof(tmp);
            if (!win_read(p, buf + total, tmp, k)) return WIN_STATUS_ACCESS_VIOLATION;
            if (f->device != WIN_DEV_NULL)
                win_console_put(p, f->device == WIN_DEV_CON_ERR ? WIN_CON_STDERR : WIN_CON_STDOUT, tmp, k);
            total += k;
        }
    } else if (f->device != WIN_DEV_NONE) {
        return WIN_STATUS_INVALID_DEVICE_REQUEST;
    } else {
        if (!(f->access & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL | 0x02000000)))
            return WIN_STATUS_ACCESS_DENIED;
        WinVfsInfo info;
        win_vfs_query(p->vfs, f->node, &info);
        u64 off = o->value;
        bool append = (f->access & FILE_APPEND_DATA) && !(f->access & (FILE_WRITE_DATA | GENERIC_WRITE | GENERIC_ALL));
        if (off_ptr) {
            u64 v;
            if (!win_sys_get_u64(sc, off_ptr, &v)) return WIN_STATUS_ACCESS_VIOLATION;
            if (v == WRITE_TO_END) append = true;
            else if (v != USE_POSITION) off = v;
        }
        if (append) off = info.size;
        win_vfs_set_now(p->vfs, win_system_time(p));
        while (total < len) {
            const u32 k = len - total < sizeof(tmp) ? len - total : (u32)sizeof(tmp);
            if (!win_read(p, buf + total, tmp, k)) return WIN_STATUS_ACCESS_VIOLATION;
            u32 put;
            const u32 st = win_vfs_write(p->vfs, f->node, off + total, tmp, k, &put);
            if (st) return st;
            total += put;
        }
        win_handle_get(p, win_sys_arg(sc, 0), WIN_OBJ_FILE)->value = off + total;
    }
    win_sys_put_iosb(sc, iosb, WIN_STATUS_SUCCESS, total);
    signal_event(sc, win_sys_arg(sc, 1));
    return WIN_STATUS_SUCCESS;
}

namespace {

// ---- information classes ----

struct InfoBuf {
    u8 b[8192];
    u32 n;
    void put(u32 off, const void* v, u32 size) {
        if (off + size <= sizeof(b)) {
            memcpy(b + off, v, size);
            if (off + size > n) n = off + size;
        }
    }
    void u32_(u32 off, u32 v) { put(off, &v, 4); }
    void u64_(u32 off, u64 v) { put(off, &v, 8); }
};

u32 file_name(WinProcess* p, const WinSysFile* f, wchar_t* out, u32 cap) {
    if (f->device != WIN_DEV_NONE) {
        const wchar_t* n = f->device == WIN_DEV_NULL ? L"\\Null" : L"\\ConDrv";
        wcscpy_s(out, cap, n);
        return (u32)wcslen(n);
    }
    wchar_t dos[1024];
    const u32 k = win_vfs_path(p->vfs, f->node, dos, ARRAY_COUNT(dos));
    if (k < 2) return 0;
    // without the drive: "\Users\user\x.txt" ("\" for the root)
    const u32 n = k == 3 ? 1 : k - 2;
    if (n + 1 > cap) return 0;
    memcpy(out, dos + 2, n * 2);
    out[n] = 0;
    return n;
}

void put_basic(InfoBuf* ib, u32 at, const WinVfsInfo& i) {
    ib->u64_(at + 0, i.ctime);
    ib->u64_(at + 8, i.atime);
    ib->u64_(at + 16, i.mtime);
    ib->u64_(at + 24, i.chtime);
    ib->u32_(at + 32, i.attributes ? i.attributes : WIN_FILE_ATTRIBUTE_NORMAL);
    ib->u32_(at + 36, 0);
}

void put_standard(InfoBuf* ib, u32 at, const WinVfsInfo& i, bool delete_pending) {
    ib->u64_(at + 0, i.alloc_size);
    ib->u64_(at + 8, i.size);
    ib->u32_(at + 16, 1);                                               // NumberOfLinks
    ib->u32_(at + 20, (u32)delete_pending | (u32)i.is_dir << 8);        // DeletePending, Directory, padding
}

u32 mode_of(const WinSysFile* f) { return f->options & (0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x1000); }

// Fills a FILE_INFORMATION_CLASS for an open file (or a looked-up node: f->node set, device NONE).
u32 query_file(WinProcess* p, const WinSysFile* f, u64 pos, u32 cls, InfoBuf* ib) {
    WinVfsInfo i = {};
    if (f->device == WIN_DEV_NONE) {
        if (win_vfs_query(p->vfs, f->node, &i)) return WIN_STATUS_INVALID_HANDLE;
    } else {
        i.attributes = WIN_FILE_ATTRIBUTE_NORMAL;
    }
    const bool del = f->delete_on_close || i.deleted;
    wchar_t name[1100];
    switch (cls) {
        case 4: put_basic(ib, 0, i); return WIN_STATUS_SUCCESS;                                  // FileBasicInformation
        case 5: put_standard(ib, 0, i, del); ib->n = 24; return WIN_STATUS_SUCCESS;              // FileStandardInformation
        case 6: ib->u64_(0, f->node); return WIN_STATUS_SUCCESS;                                 // FileInternalInformation
        case 7: ib->u32_(0, 0); return WIN_STATUS_SUCCESS;                                       // FileEaInformation
        case 8: ib->u32_(0, f->access); return WIN_STATUS_SUCCESS;                               // FileAccessInformation
        case 9:                                                                                  // FileNameInformation
        case 48: {                                                                               // FileNormalizedNameInformation
            const u32 n = file_name(p, f, name, ARRAY_COUNT(name));
            ib->u32_(0, n * 2);
            ib->put(4, name, n * 2);
            if (ib->n < 8) ib->n = 8;
            return WIN_STATUS_SUCCESS;
        }
        case 14: ib->u64_(0, pos); return WIN_STATUS_SUCCESS;                                    // FilePositionInformation
        case 16: ib->u32_(0, mode_of(f)); return WIN_STATUS_SUCCESS;                             // FileModeInformation
        case 17: ib->u32_(0, 0); return WIN_STATUS_SUCCESS;                                      // FileAlignmentInformation
        case 18: {                                                                               // FileAllInformation
            put_basic(ib, 0, i);
            put_standard(ib, 0x28, i, del);
            ib->u64_(0x40, f->node);
            ib->u32_(0x48, 0);
            ib->u32_(0x4C, f->access);
            ib->u64_(0x50, pos);
            ib->u32_(0x58, mode_of(f));
            ib->u32_(0x5C, 0);
            const u32 n = file_name(p, f, name, ARRAY_COUNT(name));
            ib->u32_(0x60, n * 2);
            ib->put(0x64, name, n * 2);
            if (ib->n < 0x68) ib->n = 0x68;
            return WIN_STATUS_SUCCESS;
        }
        case 22: {                                                                               // FileStreamInformation
            if (i.is_dir || f->device != WIN_DEV_NONE) return WIN_STATUS_SUCCESS;
            ib->u32_(0, 0);
            ib->u32_(4, 14);
            ib->u64_(8, i.size);
            ib->u64_(16, i.alloc_size);
            ib->put(24, L"::$DATA", 14);
            return WIN_STATUS_SUCCESS;
        }
        case 28: ib->u64_(0, i.size); ib->u64_(8, 0); return WIN_STATUS_SUCCESS;                 // FileCompressionInformation
        case 34:                                                                                 // FileNetworkOpenInformation
            ib->u64_(0, i.ctime);
            ib->u64_(8, i.atime);
            ib->u64_(16, i.mtime);
            ib->u64_(24, i.chtime);
            ib->u64_(32, i.alloc_size);
            ib->u64_(40, i.size);
            ib->u32_(48, i.attributes);
            ib->u32_(52, 0);
            return WIN_STATUS_SUCCESS;
        case 35: ib->u32_(0, i.attributes); ib->u32_(4, 0); return WIN_STATUS_SUCCESS;           // FileAttributeTagInformation
        case 51: { const u8 z = 0; ib->put(0, &z, 1); return WIN_STATUS_SUCCESS; }               // FileIsRemoteDeviceInformation
        case 59:                                                                                 // FileIdInformation
            ib->u64_(0, VOLUME_SERIAL);
            ib->u64_(8, f->node);
            ib->u64_(16, 0);
            return WIN_STATUS_SUCCESS;
        case 68:                                                                                 // FileStatInformation
        case 70: {                                                                               // FileStatLxInformation
            ib->u64_(0, f->node);
            ib->u64_(8, i.ctime);
            ib->u64_(16, i.atime);
            ib->u64_(24, i.mtime);
            ib->u64_(32, i.chtime);
            ib->u64_(40, i.alloc_size);
            ib->u64_(48, i.size);
            ib->u32_(56, i.attributes);
            ib->u32_(60, 0);
            ib->u32_(64, 1);
            ib->u32_(68, f->access);
            if (cls == 70) {
                ib->u32_(0x48, 0);
                ib->u32_(0x4C, 0);
                ib->u32_(0x50, 0);
                ib->u32_(0x54, 0);
                ib->u32_(0x58, 0);
                ib->u32_(0x5C, 0);
                ib->u32_(0x60, 0);
            }
            return WIN_STATUS_SUCCESS;
        }
        case 71: ib->u32_(0, 0); return WIN_STATUS_SUCCESS;                                      // FileCaseSensitiveInformation
    }
    return WIN_STATUS_INVALID_INFO_CLASS;
}

// Minimum sizes of the fixed parts (output shorter than this: INFO_LENGTH_MISMATCH).
u32 min_size(u32 cls) {
    switch (cls) {
        case 4: return 40;
        case 5: return 24;
        case 6: case 14: case 28: return 8;
        case 7: case 8: case 16: case 17: case 71: return 4;
        case 9: case 48: return 4;
        case 18: return 0x68;
        case 22: return 0;
        case 34: return 56;
        case 35: return 8;
        case 51: return 1;
        case 59: return 24;
        case 68: return 72;
        case 70: return 0x68;
    }
    return 0;
}

// Writes an info result honouring the variable-length classes (names: BUFFER_OVERFLOW with what fits).
u32 put_result(WinSyscall* sc, u64 buf, u32 len, u64 iosb, u32 cls, const InfoBuf* ib) {
    const u32 need = ib->n;
    if (len < min_size(cls)) return WIN_STATUS_INFO_LENGTH_MISMATCH;
    const u32 k = need < len ? need : len;
    if (k && !win_write(sc->proc, buf, ib->b, k)) return WIN_STATUS_ACCESS_VIOLATION;
    const u32 st = k < need ? WIN_STATUS_BUFFER_OVERFLOW : WIN_STATUS_SUCCESS;
    win_sys_put_iosb(sc, iosb, st, k);
    return st;
}

}  // namespace

// NtQueryInformationFile(FileHandle, *IoStatusBlock, FileInformation, Length, FileInformationClass)
WIN_SYSCALL(NtQueryInformationFile) {
    WinProcess* p = sc->proc;
    WinObject* o;
    WinSysFile* f = win_sys_file(p, win_sys_arg(sc, 0), &o);
    if (!f) return WIN_STATUS_INVALID_HANDLE;
    const u32 cls = (u32)win_sys_arg(sc, 4);
    InfoBuf* ib = (InfoBuf*)calloc(1, sizeof(InfoBuf));
    if (!ib) return WIN_STATUS_NO_MEMORY;
    u32 st = query_file(p, f, o->value, cls, ib);
    if (st == WIN_STATUS_INVALID_INFO_CLASS) {
        win_sys_note(p, "NtQueryInformationFile class %u", cls);
    } else if (!st) {
        st = put_result(sc, win_sys_arg(sc, 2), (u32)win_sys_arg(sc, 3), win_sys_arg(sc, 1), cls, ib);
    }
    free(ib);
    return st;
}

// NtQueryInformationByName(ObjectAttributes, *IoStatusBlock, FileInformation, Length, FileInformationClass)
WIN_SYSCALL(NtQueryInformationByName) {
    WinProcess* p = sc->proc;
    WinObjAttr oa;
    if (const u32 st = win_sys_read_oa(sc, win_sys_arg(sc, 0), &oa, false)) return st;
    u32 root = 0;
    if (oa.root) {
        WinSysFile* rf = win_sys_file(p, oa.root, nullptr);
        if (!rf || rf->device != WIN_DEV_NONE) return WIN_STATUS_INVALID_HANDLE;
        root = rf->node;
    }
    u32 st;
    const u32 node = win_vfs_lookup_at(p->vfs, root, oa.name, oa.len, &st);
    if (!node) return st;
    WinSysFile f = {};
    f.node = node;
    f.access = 0x120089;
    const u32 cls = (u32)win_sys_arg(sc, 4);
    InfoBuf* ib = (InfoBuf*)calloc(1, sizeof(InfoBuf));
    if (!ib) return WIN_STATUS_NO_MEMORY;
    st = query_file(p, &f, 0, cls, ib);
    if (st == WIN_STATUS_INVALID_INFO_CLASS) win_sys_note(p, "NtQueryInformationByName class %u", cls);
    else if (!st) st = put_result(sc, win_sys_arg(sc, 2), (u32)win_sys_arg(sc, 3), win_sys_arg(sc, 1), cls, ib);
    free(ib);
    return st;
}

namespace {

u32 attributes_query(WinSyscall* sc, bool full) {
    WinProcess* p = sc->proc;
    WinObjAttr oa;
    if (const u32 st = win_sys_read_oa(sc, win_sys_arg(sc, 0), &oa, false)) return st;
    u32 root = 0;
    if (oa.root) {
        WinSysFile* rf = win_sys_file(p, oa.root, nullptr);
        if (!rf || rf->device != WIN_DEV_NONE) return WIN_STATUS_INVALID_HANDLE;
        root = rf->node;
    }
    if (!root && device_of(oa.name, oa.len, false) != WIN_DEV_NONE) {
        InfoBuf ib = {};
        WinVfsInfo i = {};
        i.attributes = WIN_FILE_ATTRIBUTE_NORMAL;
        put_basic(&ib, 0, i);
        return win_write(p, win_sys_arg(sc, 1), ib.b, full ? 56 : 40) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
    }
    u32 st;
    const u32 node = win_vfs_lookup_at(p->vfs, root, oa.name, oa.len, &st);
    if (!node) return st;
    WinSysFile f = {};
    f.node = node;
    InfoBuf ib = {};
    query_file(p, &f, 0, full ? 34 : 4, &ib);
    return win_write(p, win_sys_arg(sc, 1), ib.b, full ? 56 : 40) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}

}  // namespace

// NtQueryAttributesFile(ObjectAttributes, *FILE_BASIC_INFORMATION)
WIN_SYSCALL(NtQueryAttributesFile) { return attributes_query(sc, false); }
// NtQueryFullAttributesFile(ObjectAttributes, *FILE_NETWORK_OPEN_INFORMATION)
WIN_SYSCALL(NtQueryFullAttributesFile) { return attributes_query(sc, true); }

// NtSetInformationFile(FileHandle, *IoStatusBlock, FileInformation, Length, FileInformationClass)
WIN_SYSCALL(NtSetInformationFile) {
    WinProcess* p = sc->proc;
    const u64 h = win_sys_arg(sc, 0), iosb = win_sys_arg(sc, 1), buf = win_sys_arg(sc, 2);
    const u32 len = (u32)win_sys_arg(sc, 3), cls = (u32)win_sys_arg(sc, 4);
    WinObject* o;
    WinSysFile* f = win_sys_file(p, h, &o);
    if (!f) return WIN_STATUS_INVALID_HANDLE;
    win_vfs_set_now(p->vfs, win_system_time(p));
    u8 b[4096];
    const u32 n = len < sizeof(b) ? len : (u32)sizeof(b);
    if (n && !win_read(p, buf, b, n)) return WIN_STATUS_ACCESS_VIOLATION;
    u32 st = WIN_STATUS_SUCCESS;
    auto need = [&](u32 k) { return n >= k; };
    switch (cls) {
        case 4: {   // FileBasicInformation
            if (!need(40)) return WIN_STATUS_INFO_LENGTH_MISMATCH;
            if (f->device != WIN_DEV_NONE) break;
            u64 t[4];
            u32 attrs;
            memcpy(t, b, 32);
            memcpy(&attrs, b + 32, 4);
            st = win_vfs_set_basic(p->vfs, f->node, t[0], t[1], t[2], t[3], attrs);
            break;
        }
        case 14: {  // FilePositionInformation
            if (!need(8)) return WIN_STATUS_INFO_LENGTH_MISMATCH;
            u64 pos;
            memcpy(&pos, b, 8);
            if ((i64)pos < 0) return WIN_STATUS_INVALID_PARAMETER;
            o->value = pos;
            break;
        }
        case 13: {  // FileDispositionInformation { BOOLEAN DeleteFile }
            if (!need(1)) return WIN_STATUS_INFO_LENGTH_MISMATCH;
            if (f->device != WIN_DEV_NONE) return WIN_STATUS_INVALID_PARAMETER;
            if (b[0]) {
                WinVfsInfo i;
                win_vfs_query(p->vfs, f->node, &i);
                if (i.read_only || (i.attributes & WIN_FILE_ATTRIBUTE_READONLY)) return WIN_STATUS_CANNOT_DELETE;
                if (i.is_dir) {
                    wchar_t tmp[4];
                    if (!win_vfs_enum(p->vfs, f->node, 0, tmp, 4, nullptr)) return WIN_STATUS_DIRECTORY_NOT_EMPTY;
                }
            }
            f->delete_on_close = b[0] != 0;
            break;
        }
        case 64: {  // FileDispositionInformationEx { ULONG Flags }: DELETE 1, POSIX_SEMANTICS 2, ...
            if (!need(4)) return WIN_STATUS_INFO_LENGTH_MISMATCH;
            if (f->device != WIN_DEV_NONE) return WIN_STATUS_INVALID_PARAMETER;
            u32 flags;
            memcpy(&flags, b, 4);
            if (flags & 1) {
                WinVfsInfo i;
                win_vfs_query(p->vfs, f->node, &i);
                if (i.read_only || ((i.attributes & WIN_FILE_ATTRIBUTE_READONLY) && !(flags & 0x10)))
                    return WIN_STATUS_CANNOT_DELETE;
                if (i.is_dir) {
                    wchar_t tmp[4];
                    if (!win_vfs_enum(p->vfs, f->node, 0, tmp, 4, nullptr)) return WIN_STATUS_DIRECTORY_NOT_EMPTY;
                }
                if (flags & 2) {
                    st = win_vfs_delete(p->vfs, f->node);       // POSIX: the name goes away now
                    f->delete_on_close = 0;
                } else {
                    f->delete_on_close = 1;
                }
            } else {
                f->delete_on_close = 0;
            }
            break;
        }
        case 10:    // FileRenameInformation { BOOLEAN ReplaceIfExists / ULONG Flags; HANDLE RootDirectory; ULONG
        case 65: {  // FileNameLength; WCHAR FileName[] }   (Ex: Flags REPLACE_IF_EXISTS 1, POSIX 2)
            if (!need(20)) return WIN_STATUS_INFO_LENGTH_MISMATCH;
            if (f->device != WIN_DEV_NONE) return WIN_STATUS_INVALID_PARAMETER;
            u32 flags, name_len;
            u64 root;
            memcpy(&flags, b, 4);
            memcpy(&root, b + 8, 8);
            memcpy(&name_len, b + 16, 4);
            const bool replace = cls == 10 ? (flags & 0xFF) != 0 : (flags & 1) != 0;
            if (name_len > n - 20 || (name_len & 1) || name_len > 2048) return WIN_STATUS_INVALID_PARAMETER;
            wchar_t name[1100];
            memcpy(name, b + 20, name_len);
            u32 nl = name_len / 2;
            name[nl] = 0;
            wchar_t full[1100];
            if (root) {
                WinSysFile* rf = win_sys_file(p, root, nullptr);
                if (!rf || rf->device != WIN_DEV_NONE) return WIN_STATUS_INVALID_HANDLE;
                const u32 k = win_vfs_path(p->vfs, rf->node, full, ARRAY_COUNT(full));
                if (!k || k + 1 + nl >= ARRAY_COUNT(full)) return WIN_STATUS_OBJECT_NAME_INVALID;
                u32 at = k;
                if (full[at - 1] != '\\') full[at++] = '\\';
                memcpy(full + at, name, nl * 2);
                nl += at;
                full[nl] = 0;
            } else if (nl && name[0] != '\\') {
                // a bare name: same directory
                const u32 k = win_vfs_path(p->vfs, win_vfs_parent(p->vfs, f->node), full, ARRAY_COUNT(full));
                if (!k || k + 1 + nl >= ARRAY_COUNT(full)) return WIN_STATUS_OBJECT_NAME_INVALID;
                u32 at = k;
                if (full[at - 1] != '\\') full[at++] = '\\';
                memcpy(full + at, name, nl * 2);
                nl += at;
                full[nl] = 0;
            } else {
                memcpy(full, name, (nl + 1) * 2);
            }
            st = win_vfs_rename(p->vfs, f->node, full, nl, replace);
            break;
        }
        case 19:    // FileAllocationInformation
            if (!need(8)) return WIN_STATUS_INFO_LENGTH_MISMATCH;
            break;
        case 20: {  // FileEndOfFileInformation
            if (!need(8)) return WIN_STATUS_INFO_LENGTH_MISMATCH;
            if (f->device != WIN_DEV_NONE) break;
            u64 size;
            memcpy(&size, b, 8);
            if (size > (1ull << 31)) return WIN_STATUS_DISK_FULL;
            st = win_vfs_set_size(p->vfs, f->node, size);
            break;
        }
        case 16:    // FileModeInformation
        case 39:    // FileValidDataLengthInformation
        case 30:    // FileCompletionInformation (no async completions: accepted)
        case 61:    // FileIoCompletionNotificationInformation
        case 71:    // FileCaseSensitiveInformation
        case 23:    // FilePipeInformation
            break;
        default:
            win_sys_note(p, "NtSetInformationFile class %u", cls);
            return WIN_STATUS_INVALID_INFO_CLASS;
    }
    if (!st) win_sys_put_iosb(sc, iosb, st, 0);
    return st;
}

namespace {

// FsRtlIsNameInExpression semantics, case-insensitive: * ? and the DOS wildcards < > " that kernelbase produces.
bool match(const wchar_t* e, u32 el, const wchar_t* n, u32 nl, u32* budget) {
    if (!(*budget)--) return false;
    while (el) {
        const wchar_t c = e[0];
        if (c == '*') {
            for (u32 k = 0; k <= nl; ++k)
                if (match(e + 1, el - 1, n + k, nl - k, budget)) return true;
            return false;
        }
        if (c == '<') {     // DOS_STAR: any run that doesn't pass the last '.'
            u32 last_dot = nl;
            for (u32 k = 0; k < nl; ++k)
                if (n[k] == '.') last_dot = k;
            for (u32 k = 0; k <= nl; ++k) {
                if (match(e + 1, el - 1, n + k, nl - k, budget)) return true;
                if (k == last_dot) break;
            }
            return false;
        }
        if (c == '>') {     // DOS_QM: one char, or nothing at a '.' / the end
            if (!nl || n[0] == '.') {
                ++e;
                --el;
                continue;
            }
            ++e, --el, ++n, --nl;
            continue;
        }
        if (c == '"') {     // DOS_DOT: '.' or nothing at the end
            if (nl && n[0] == '.') {
                ++n;
                --nl;
            } else if (nl) {
                return false;
            }
            ++e;
            --el;
            continue;
        }
        if (!nl) return false;
        if (c != '?' && up(c) != up(n[0])) return false;
        ++e, --el, ++n, --nl;
    }
    return nl == 0;
}

// Entry `index` of a directory as the guest sees it ("." and ".." first, except in a drive root).
bool dir_entry(WinProcess* p, u32 dir, u32 index, wchar_t* name, u32* nl, WinVfsInfo* info) {
    const bool root = win_vfs_parent(p->vfs, win_vfs_parent(p->vfs, dir)) == 0;
    if (!root && index < 2) {
        win_vfs_query(p->vfs, index == 0 ? dir : win_vfs_parent(p->vfs, dir), info);
        name[0] = name[1] = '.';
        *nl = index + 1;
        name[*nl] = 0;
        return true;
    }
    const u32 i = root ? index : index - 2;
    return win_vfs_enum_ex(p->vfs, dir, i, name, 256, nl, info) == WIN_STATUS_SUCCESS;
}

// Bytes of one entry of `cls` (fixed part + name), 0 = unsupported class.
u32 entry_fixed(u32 cls) {
    switch (cls) {
        case 1: return 0x40;    // FileDirectoryInformation
        case 2: return 0x44;    // FileFullDirectoryInformation
        case 3: return 0x5E;    // FileBothDirectoryInformation
        case 12: return 0x0C;   // FileNamesInformation
        case 37: return 0x68;   // FileIdBothDirectoryInformation
        case 38: return 0x50;   // FileIdFullDirectoryInformation
        case 60: return 0x60;   // FileIdExtdDirectoryInformation
    }
    return 0;
}

void put_entry(u8* d, u32 cls, u32 index, const wchar_t* name, u32 nl, const WinVfsInfo& i) {
    const u32 fixed = entry_fixed(cls);
    memset(d, 0, fixed);
    memcpy(d + 4, &index, 4);
    const u32 nbytes = nl * 2;
    if (cls == 12) {
        memcpy(d + 8, &nbytes, 4);
    } else {
        memcpy(d + 0x08, &i.ctime, 8);
        memcpy(d + 0x10, &i.atime, 8);
        memcpy(d + 0x18, &i.mtime, 8);
        memcpy(d + 0x20, &i.chtime, 8);
        memcpy(d + 0x28, &i.size, 8);
        memcpy(d + 0x30, &i.alloc_size, 8);
        const u32 attrs = i.attributes ? i.attributes : WIN_FILE_ATTRIBUTE_NORMAL;
        memcpy(d + 0x38, &attrs, 4);
        memcpy(d + 0x3C, &nbytes, 4);
        const u64 id = i.node;
        if (cls == 37) memcpy(d + 0x60, &id, 8);
        if (cls == 38) memcpy(d + 0x48, &id, 8);
        if (cls == 60) memcpy(d + 0x48, &id, 8);
    }
    memcpy(d + fixed, name, nbytes);
}

// NtQueryDirectoryFile(Ex) common part.
u32 query_dir(WinSyscall* sc, u64 h, u64 event, u64 iosb, u64 buf, u32 len, u32 cls, bool single, u64 mask_us, bool restart,
              bool index_given) {
    WinProcess* p = sc->proc;
    WinSysFile* f = win_sys_file(p, h, nullptr);
    if (!f) return WIN_STATUS_INVALID_HANDLE;
    if (f->device != WIN_DEV_NONE) return WIN_STATUS_INVALID_PARAMETER;
    WinVfsInfo di;
    if (win_vfs_query(p->vfs, f->node, &di) || !di.is_dir) return WIN_STATUS_INVALID_PARAMETER;
    const u32 fixed = entry_fixed(cls);
    if (!fixed) {
        win_sys_note(p, "NtQueryDirectoryFile class %u", cls);
        return WIN_STATUS_INVALID_INFO_CLASS;
    }
    if (len < fixed) return WIN_STATUS_INFO_LENGTH_MISMATCH;
    (void)index_given;
    const bool first = !f->pattern || restart;
    if (first) {
        free(f->pattern);
        f->pattern = nullptr;
        f->pattern_len = 0;
        f->enum_index = 0;
        wchar_t pat[512];
        u32 pl = 0;
        if (mask_us && !win_read_ustr(p, mask_us, pat, ARRAY_COUNT(pat), &pl)) return WIN_STATUS_ACCESS_VIOLATION;
        if (!pl) {
            pat[0] = '*';
            pl = 1;
        }
        f->pattern = (wchar_t*)malloc((pl + 1) * 2);
        if (!f->pattern) return WIN_STATUS_NO_MEMORY;
        memcpy(f->pattern, pat, pl * 2);
        f->pattern[pl] = 0;
        f->pattern_len = pl;
    }
    if (len > (1u << 20)) len = 1u << 20;
    u8* out = (u8*)calloc(1, len);
    if (!out) return WIN_STATUS_NO_MEMORY;
    u32 used = 0, last = ~0u, count = 0;
    const bool started = f->enum_index > 0;
    for (;;) {
        wchar_t name[260];
        u32 nl;
        WinVfsInfo info;
        if (!dir_entry(p, f->node, f->enum_index, name, &nl, &info)) break;
        u32 budget = 100000;
        if (!match(f->pattern, f->pattern_len, name, nl, &budget)) {
            ++f->enum_index;
            continue;
        }
        const u32 at = (used + 7) & ~7u;
        const u32 size = fixed + nl * 2;
        if (at + size > len) {
            if (!count) {
                // not even one entry fits: report the overflow with the fixed part
                free(out);
                win_sys_put_iosb(sc, iosb, WIN_STATUS_BUFFER_OVERFLOW, 0);
                return WIN_STATUS_BUFFER_OVERFLOW;
            }
            break;
        }
        if (last != ~0u) {
            const u32 next = at - last;
            memcpy(out + last, &next, 4);
        }
        put_entry(out + at, cls, f->enum_index, name, nl, info);
        last = at;
        used = at + size;
        ++count;
        ++f->enum_index;
        if (single) break;
    }
    u32 st = WIN_STATUS_SUCCESS;
    if (!count) st = started || !first ? WIN_STATUS_NO_MORE_FILES : WIN_STATUS_NO_SUCH_FILE;
    else if (!win_write(p, buf, out, used)) st = WIN_STATUS_ACCESS_VIOLATION;
    free(out);
    if (st != WIN_STATUS_ACCESS_VIOLATION) win_sys_put_iosb(sc, iosb, st, count ? used : 0);
    signal_event(sc, event);
    return st;
}

}  // namespace

// NtQueryDirectoryFile(FileHandle, Event, ApcRoutine, ApcContext, *IoStatusBlock, FileInformation, Length,
//                      FileInformationClass, ReturnSingleEntry, FileName, RestartScan)
WIN_SYSCALL(NtQueryDirectoryFile) {
    return query_dir(sc, win_sys_arg(sc, 0), win_sys_arg(sc, 1), win_sys_arg(sc, 4), win_sys_arg(sc, 5),
                     (u32)win_sys_arg(sc, 6), (u32)win_sys_arg(sc, 7), (u8)win_sys_arg(sc, 8) != 0, win_sys_arg(sc, 9),
                     (u8)win_sys_arg(sc, 10) != 0, false);
}

// NtQueryDirectoryFileEx(FileHandle, Event, ApcRoutine, ApcContext, *IoStatusBlock, FileInformation, Length,
//                        FileInformationClass, QueryFlags, FileName)
WIN_SYSCALL(NtQueryDirectoryFileEx) {
    const u32 flags = (u32)win_sys_arg(sc, 8);
    return query_dir(sc, win_sys_arg(sc, 0), win_sys_arg(sc, 1), win_sys_arg(sc, 4), win_sys_arg(sc, 5),
                     (u32)win_sys_arg(sc, 6), (u32)win_sys_arg(sc, 7), (flags & 2) != 0, win_sys_arg(sc, 9),
                     (flags & 1) != 0, (flags & 4) != 0);
}

// NtQueryVolumeInformationFile(FileHandle, *IoStatusBlock, FsInformation, Length, FsInformationClass)
WIN_SYSCALL(NtQueryVolumeInformationFile) {
    WinProcess* p = sc->proc;
    WinSysFile* f = win_sys_file(p, win_sys_arg(sc, 0), nullptr);
    if (!f) return WIN_STATUS_INVALID_HANDLE;
    const u32 cls = (u32)win_sys_arg(sc, 4), len = (u32)win_sys_arg(sc, 3);
    const u64 buf = win_sys_arg(sc, 2), iosb = win_sys_arg(sc, 1);
    InfoBuf ib = {};
    u32 min = 0;
    const bool disk = f->device == WIN_DEV_NONE;
    switch (cls) {
        case 1:     // FileFsVolumeInformation
            ib.u64_(0, win_sys_start_time(p));
            ib.u32_(8, VOLUME_SERIAL);
            ib.u32_(12, 0);
            ib.n = 0x18;
            min = 0x12;
            break;
        case 3:     // FileFsSizeInformation
            ib.u64_(0, 64ull << 18);        // 64 GiB of 4 KiB clusters
            ib.u64_(8, 32ull << 18);
            ib.u32_(16, 8);
            ib.u32_(20, 512);
            min = 24;
            break;
        case 4: {   // FileFsDeviceInformation
            const u32 type = disk ? FILE_DEVICE_DISK
                           : f->device == WIN_DEV_NULL ? FILE_DEVICE_NULL
                           : win_console_mode(p->sys->con) ? FILE_DEVICE_CONSOLE : FILE_DEVICE_NAMED_PIPE;
            ib.u32_(0, type);
            ib.u32_(4, disk ? 0x20 : 0);    // FILE_DEVICE_IS_MOUNTED
            min = 8;
            break;
        }
        case 5:     // FileFsAttributeInformation
            if (!disk) return WIN_STATUS_INVALID_DEVICE_REQUEST;
            ib.u32_(0, 0x03E700FF);         // case-preserving, unicode, ACLs, streams, object ids ... (NTFS)
            ib.u32_(4, 255);
            ib.u32_(8, 8);
            ib.put(12, L"NTFS", 8);
            min = 12;
            break;
        case 7:     // FileFsFullSizeInformation
            ib.u64_(0, 64ull << 18);
            ib.u64_(8, 32ull << 18);
            ib.u64_(16, 32ull << 18);
            ib.u32_(24, 8);
            ib.u32_(28, 512);
            min = 32;
            break;
        case 11:    // FileFsSectorSizeInformation
            ib.u32_(0, 512);
            ib.u32_(4, 4096);
            ib.u32_(8, 4096);
            ib.u32_(12, 4096);
            ib.u32_(16, 0);
            ib.u32_(20, 0);
            ib.u32_(24, 0);
            min = 28;
            break;
        default:
            win_sys_note(p, "NtQueryVolumeInformationFile class %u", cls);
            return WIN_STATUS_INVALID_INFO_CLASS;
    }
    if (len < min) return WIN_STATUS_INFO_LENGTH_MISMATCH;
    const u32 k = ib.n < len ? ib.n : len;
    if (!win_write(p, buf, ib.b, k)) return WIN_STATUS_ACCESS_VIOLATION;
    const u32 st = k < ib.n && cls != 1 ? WIN_STATUS_BUFFER_OVERFLOW : WIN_STATUS_SUCCESS;
    win_sys_put_iosb(sc, iosb, st, k);
    return st;
}

WIN_SYSCALL(NtSetVolumeInformationFile) { return WIN_STATUS_ACCESS_DENIED; }

// NtFsControlFile(FileHandle, Event, ApcRoutine, ApcContext, *IoStatusBlock, FsControlCode, In, InLen, Out, OutLen)
WIN_SYSCALL(NtFsControlFile) {
    WinProcess* p = sc->proc;
    if (!win_sys_file(p, win_sys_arg(sc, 0), nullptr)) return WIN_STATUS_INVALID_HANDLE;
    const u32 code = (u32)win_sys_arg(sc, 5);
    if (code == 0x900A8) return 0xC0000275;     // FSCTL_GET_REPARSE_POINT: STATUS_NOT_A_REPARSE_POINT
    win_sys_note(p, "NtFsControlFile 0x%X", code);
    return WIN_STATUS_INVALID_DEVICE_REQUEST;
}

// NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext, *IoStatusBlock, IoControlCode, InputBuffer,
//                       InputBufferLength, OutputBuffer, OutputBufferLength)
WIN_SYSCALL(NtDeviceIoControlFile) {
    WinProcess* p = sc->proc;
    WinSysFile* f = win_sys_file(p, win_sys_arg(sc, 0), nullptr);
    if (!f) {
        if (win_handle_get(p, win_sys_arg(sc, 0), WIN_OBJ_NONE)) return WIN_STATUS_OBJECT_TYPE_MISMATCH;
        return WIN_STATUS_INVALID_HANDLE;
    }
    const u32 code = (u32)win_sys_arg(sc, 5);
    if (f->device >= WIN_DEV_CON_IN) {
        u64 info = 0;
        const u32 st = win_console_ioctl(sc, f, code, win_sys_arg(sc, 6), (u32)win_sys_arg(sc, 7), &info);
        win_sys_put_iosb(sc, win_sys_arg(sc, 4), st, info);
        signal_event(sc, win_sys_arg(sc, 1));
        return st;
    }
    if (f->device == WIN_DEV_KSEC) {
        // bcryptprimitives seeds its PRNG from the kernel's (IOCTL_KSEC_RNG 0x390004 and friends): every request with
        // an output buffer gets bytes of a deterministic stream (splitmix64 over the sandbox cookie and position)
        const u64 out = win_sys_arg(sc, 8);
        const u32 n = (u32)win_sys_arg(sc, 9);
        if (n > 0x100000) return WIN_STATUS_INVALID_PARAMETER;
        u8 buf[4096];
        for (u32 done = 0; done < n;) {
            const u32 k = n - done < sizeof(buf) ? n - done : (u32)sizeof(buf);
            for (u32 i = 0; i < k; i += 8) {
                u64 x = (p->sys->ksec_rng++ + p->sys->cfg.cookie) * 0x9E3779B97F4A7C15ull;
                x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
                x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
                x ^= x >> 31;
                memcpy(buf + i, &x, k - i < 8 ? k - i : 8);
            }
            if (!win_write(p, out + done, buf, k)) return WIN_STATUS_ACCESS_VIOLATION;
            done += k;
        }
        win_sys_put_iosb(sc, win_sys_arg(sc, 4), WIN_STATUS_SUCCESS, n);
        signal_event(sc, win_sys_arg(sc, 1));
        return WIN_STATUS_SUCCESS;
    }
    win_sys_note(p, "NtDeviceIoControlFile 0x%X", code);
    return WIN_STATUS_INVALID_DEVICE_REQUEST;
}

WIN_SYSCALL(NtFlushBuffersFile) {
    if (!win_sys_file(sc->proc, win_sys_arg(sc, 0), nullptr)) return WIN_STATUS_INVALID_HANDLE;
    win_sys_put_iosb(sc, win_sys_arg(sc, 1), WIN_STATUS_SUCCESS, 0);
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtFlushBuffersFileEx) {
    if (!win_sys_file(sc->proc, win_sys_arg(sc, 0), nullptr)) return WIN_STATUS_INVALID_HANDLE;
    win_sys_put_iosb(sc, win_sys_arg(sc, 4), WIN_STATUS_SUCCESS, 0);
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtCancelIoFile) {
    win_sys_put_iosb(sc, win_sys_arg(sc, 1), WIN_STATUS_SUCCESS, 0);
    return WIN_STATUS_SUCCESS;
}
WIN_SYSCALL(NtCancelIoFileEx) { return 0xC0000225; }       // STATUS_NOT_FOUND: nothing pending
WIN_SYSCALL(NtCancelSynchronousIoFile) { return 0xC0000225; }

// NtLockFile / NtUnlockFile: one process, no contention
WIN_SYSCALL(NtLockFile) {
    if (!win_sys_file(sc->proc, win_sys_arg(sc, 0), nullptr)) return WIN_STATUS_INVALID_HANDLE;
    win_sys_put_iosb(sc, win_sys_arg(sc, 4), WIN_STATUS_SUCCESS, 0);
    return WIN_STATUS_SUCCESS;
}
WIN_SYSCALL(NtUnlockFile) {
    if (!win_sys_file(sc->proc, win_sys_arg(sc, 0), nullptr)) return WIN_STATUS_INVALID_HANDLE;
    win_sys_put_iosb(sc, win_sys_arg(sc, 1), WIN_STATUS_SUCCESS, 0);
    return WIN_STATUS_SUCCESS;
}

WIN_SYSCALL(NtQueryEaFile) { return 0xC0000052; }      // STATUS_NO_EAS_ON_FILE

// NtDeleteFile(ObjectAttributes)
WIN_SYSCALL(NtDeleteFile) {
    WinProcess* p = sc->proc;
    WinObjAttr oa;
    if (const u32 st = win_sys_read_oa(sc, win_sys_arg(sc, 0), &oa, false)) return st;
    u32 root = 0;
    if (oa.root) {
        WinSysFile* rf = win_sys_file(p, oa.root, nullptr);
        if (!rf || rf->device != WIN_DEV_NONE) return WIN_STATUS_INVALID_HANDLE;
        root = rf->node;
    }
    u32 st;
    const u32 node = win_vfs_lookup_at(p->vfs, root, oa.name, oa.len, &st);
    if (!node) return st;
    win_vfs_set_now(p->vfs, win_system_time(p));
    return win_vfs_delete(p->vfs, node);
}
