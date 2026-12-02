// System-call layer state (sys.h): setup of the sandbox environment (VFS tree, registry hive, console), the guest
// clock, guest-structure helpers shared by the Nt* handlers, protections, names and last-close actions.
#include "emu/win/sys.h"
#include "core/file.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

namespace {

constexpr u64 DEFAULT_BOOT_TIME = 133801632000000000ull;     // 2025-01-01 00:00:00 UTC as FILETIME
constexpr u32 MAX_NOTES = 256;

void mkdirs(WinVfs* v) {
    static const wchar_t* const dirs[] = {
        L"C:\\Windows\\Temp",
        L"C:\\Windows\\Fonts",
        L"C:\\Users\\user\\Desktop",
        L"C:\\Users\\user\\Documents",
        L"C:\\Users\\user\\Downloads",
        L"C:\\Users\\user\\AppData\\Local\\Temp",
        L"C:\\Users\\user\\AppData\\Roaming",
        L"C:\\Users\\Public",
        L"C:\\ProgramData",
        L"C:\\Program Files\\Common Files",
        L"C:\\Program Files (x86)",
    };
    for (const wchar_t* d : dirs) win_vfs_mkdir(v, d);
}

}  // namespace

bool win_sys_file_version(const wchar_t* host_path, u16* major, u16* minor, u16* build, u16* ubr) {
    MappedFile mf = {};
    if (!file_map(&mf, host_path)) return false;
    bool found = false;
    // VS_FIXEDFILEINFO: dwSignature 0xFEEF04BD, dwStrucVersion, dwFileVersionMS, dwFileVersionLS ...
    for (u64 i = 0; i + 16 <= mf.size && !found; i += 4) {
        u32 sig;
        memcpy(&sig, mf.data + i, 4);
        if (sig != 0xFEEF04BD) continue;
        u32 ms, ls;
        memcpy(&ms, mf.data + i + 8, 4);
        memcpy(&ls, mf.data + i + 12, 4);
        *major = (u16)(ms >> 16);
        *minor = (u16)ms;
        *build = (u16)(ls >> 16);
        *ubr = (u16)ls;
        found = true;
    }
    file_unmap(&mf);
    return found;
}

bool win_sys_init(WinProcess* p, const WinSysConfig* cfg) {
    win_sys_free(p);
    WinSys* s = (WinSys*)calloc(1, sizeof(WinSys));
    if (!s) return false;
    if (cfg) s->cfg = *cfg;
    if (!s->cfg.boot_time) s->cfg.boot_time = DEFAULT_BOOT_TIME;
    if (!s->cfg.insns_per_tick) s->cfg.insns_per_tick = 10;
    if (!s->cfg.cookie) s->cfg.cookie = 0x5EED0C00;
    s->next_luid = 0x10000;
    if (s->cfg.dll_dir)
        wcsncpy_s(s->dll_dir, ARRAY_COUNT(s->dll_dir), s->cfg.dll_dir, _TRUNCATE);
    else if (!GetSystemDirectoryW(s->dll_dir, ARRAY_COUNT(s->dll_dir)))
        wcscpy_s(s->dll_dir, ARRAY_COUNT(s->dll_dir), L"C:\\Windows\\System32");
    if (s->cfg.image_path) wcsncpy_s(s->image_path, ARRAY_COUNT(s->image_path), s->cfg.image_path, _TRUNCATE);
    else wcscpy_s(s->image_path, ARRAY_COUNT(s->image_path), L"C:\\Users\\user\\Desktop\\sample.exe");
    if (!s->cfg.os_major) {
        wchar_t nt[300];
        u16 ma = 10, mi = 0, bu = 19045, ub = 0;
        if (_snwprintf_s(nt, ARRAY_COUNT(nt), _TRUNCATE, L"%s\\ntdll.dll", s->dll_dir) > 0)
            win_sys_file_version(nt, &ma, &mi, &bu, &ub);
        s->cfg.os_major = ma;
        s->cfg.os_minor = mi;
        s->cfg.os_build = bu;
        s->cfg.os_ubr = ub;
    }
    p->sys = s;

    WinVfs* v = win_vfs_create();
    WinReg* r = win_reg_create();
    s->con = win_console_create(s->cfg.stdin_data, s->cfg.stdin_size, s->cfg.console_mode);
    p->vfs = v;
    p->reg = r;
    if (!v || !r || !s->con) {
        win_sys_free(p);
        return false;
    }
    const u64 now = win_sys_now(p);
    win_vfs_set_now(v, now);
    win_reg_set_now(r, now);
    mkdirs(v);
    win_vfs_add_host_dir(v, L"C:\\Windows\\System32", s->dll_dir);
    // the sample's folder (writable) and the sample itself (read from the host on first access)
    if (s->cfg.image_host) {
        if (!win_vfs_add_host_file(v, s->image_path, s->cfg.image_host)) win_sys_note(p, "sample not added to the VFS");
    } else {
        wchar_t dir[260];
        wcscpy_s(dir, ARRAY_COUNT(dir), s->image_path);
        wchar_t* cut = wcsrchr(dir, '\\');
        if (cut) {
            *cut = 0;
            win_vfs_mkdir(v, dir);
        }
    }
    if (!win_reg_seed_default(r, s->cfg.os_major, s->cfg.os_minor, s->cfg.os_build, s->cfg.os_ubr, WIN_SYS_USER_SID)) {
        win_sys_free(p);
        return false;
    }
    return true;
}

void win_sys_free(WinProcess* p) {
    WinSys* s = p->sys;
    if (s) {
        for (u32 i = 0; i < s->names.count; ++i) free(s->names.data[i].name);
        for (u32 i = 0; i < s->files.count; ++i) free(s->files.data[i].pattern);
        for (u32 i = 0; i < s->iocps.count; ++i) vec_free(&s->iocps.data[i].q);
        vec_free(&s->threads);
        vec_free(&s->names);
        vec_free(&s->files);
        vec_free(&s->sections);
        vec_free(&s->iocps);
        vec_free(&s->workers);
        vec_free(&s->notes);
        win_console_destroy(s->con);
        free(s);
    }
    p->sys = nullptr;
    win_vfs_destroy(p->vfs);
    win_reg_destroy(p->reg);
    p->vfs = nullptr;
    p->reg = nullptr;
}

u32 win_sys_syscall_call(WinSyscall* sc, const char* name) {
    const WinSyscallFn fn = win_syscall_find(name);
    return fn ? fn(sc) : WIN_STATUS_NOT_IMPLEMENTED;
}

// ---- clock ----

u64 win_sys_uptime(const WinProcess* p) {
    const WinSys* s = p->sys;
    const u64 ipt = s && s->cfg.insns_per_tick ? s->cfg.insns_per_tick : 10;
    return (p->emu ? p->emu->icount / ipt : 0) + (s ? s->skew : 0);
}

u64 win_sys_now(const WinProcess* p) {
    return (p->sys ? p->sys->cfg.boot_time : DEFAULT_BOOT_TIME) + win_sys_uptime(p);
}

u64 win_sys_deadline(const WinProcess* p, u64 t, bool has_timeout) {
    if (!has_timeout) return ~0ull;
    const i64 v = (i64)t;
    const u64 now = win_sys_now(p);
    if (v < 0) {
        const u64 rel = (u64)(-(v + 1)) + 1;    // no overflow for INT64_MIN
        return rel > ~0ull - 1 - now ? ~0ull - 1 : now + rel;
    }
    return (u64)v;          // absolute (0 = now: polls)
}

// ---- notes ----

void win_sys_note(WinProcess* p, const char* fmt, ...) {
    WinSys* s = p->sys;
    if (!s || s->note_count >= MAX_NOTES) return;
    char buf[200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    for (u32 i = 0, off = 0; i < s->note_count; ++i) {
        if (!strcmp(s->notes.data + off, buf)) return;
        off += (u32)strlen(s->notes.data + off) + 1;
    }
    const u32 n = (u32)strlen(buf) + 1;
    if (!vec_reserve(&s->notes, s->notes.count + n)) return;
    memcpy(s->notes.data + s->notes.count, buf, n);
    s->notes.count += n;
    ++s->note_count;
}

const char* win_sys_note_at(const WinProcess* p, u32 i) {
    const WinSys* s = p->sys;
    if (!s || i >= s->note_count) return nullptr;
    u32 off = 0;
    for (u32 k = 0; k < i; ++k) off += (u32)strlen(s->notes.data + off) + 1;
    return s->notes.data + off;
}

// ---- guest structures ----

u32 win_sys_read_oa(WinSyscall* sc, u64 va, WinObjAttr* oa, bool optional) {
    oa->root = 0;
    oa->attributes = 0;
    oa->len = 0;
    oa->name[0] = 0;
    if (!va) return optional ? WIN_STATUS_SUCCESS : WIN_STATUS_INVALID_PARAMETER;
    struct {
        u32 length, pad;
        u64 root, name;
        u32 attributes, pad2;
        u64 sd, qos;
    } raw;
    if (!win_read(sc->proc, va, &raw, sizeof(raw))) return WIN_STATUS_ACCESS_VIOLATION;
    oa->root = raw.root;
    oa->attributes = raw.attributes;
    if (!raw.name) return WIN_STATUS_SUCCESS;
    struct { u16 length, max; u32 pad; u64 buffer; } us;
    if (!win_read(sc->proc, raw.name, &us, sizeof(us))) return WIN_STATUS_ACCESS_VIOLATION;
    if (us.length & 1) return WIN_STATUS_OBJECT_NAME_INVALID;
    const u32 n = us.length / 2;
    if (n >= ARRAY_COUNT(oa->name)) return WIN_STATUS_OBJECT_NAME_INVALID;
    if (n && !win_read(sc->proc, us.buffer, oa->name, n * 2)) return WIN_STATUS_ACCESS_VIOLATION;
    oa->name[n] = 0;
    oa->len = n;
    return WIN_STATUS_SUCCESS;
}

bool win_sys_put_iosb(WinSyscall* sc, u64 iosb, u32 status, u64 info) {
    if (!iosb) return true;
    const u64 v[2] = { (u64)status, info };
    return win_write(sc->proc, iosb, v, 16);
}

bool win_sys_put_u32(WinSyscall* sc, u64 va, u32 v) { return va && win_write(sc->proc, va, &v, 4); }
bool win_sys_put_u64(WinSyscall* sc, u64 va, u64 v) { return va && win_write(sc->proc, va, &v, 8); }
bool win_sys_get_u64(WinSyscall* sc, u64 va, u64* v) { return va && win_read(sc->proc, va, v, 8); }
bool win_sys_get_u32(WinSyscall* sc, u64 va, u32* v) { return va && win_read(sc->proc, va, v, 4); }

u32 win_sys_put_info(WinSyscall* sc, u64 buf, u32 cap, u64 ret_len, const void* data, u32 size) {
    if (ret_len && !win_sys_put_u32(sc, ret_len, size)) return WIN_STATUS_ACCESS_VIOLATION;
    if (cap < size) return WIN_STATUS_INFO_LENGTH_MISMATCH;
    if (size && !win_write(sc->proc, buf, data, size)) return WIN_STATUS_ACCESS_VIOLATION;
    return WIN_STATUS_SUCCESS;
}

// ---- protections ----

u8 win_prot_to_emu(u32 pp, bool* ok) {
    *ok = true;
    u8 guard = (pp & 0x100) ? EMU_PROT_GUARD : 0;
    switch (pp & 0xFF) {
        case 0x01: return EMU_PROT_NONE | guard;
        case 0x02: return EMU_PROT_R | guard;
        case 0x04:
        case 0x08: return EMU_PROT_RW | guard;
        case 0x10:
        case 0x20: return EMU_PROT_RX | guard;
        case 0x40:
        case 0x80: return EMU_PROT_RWX | guard;
    }
    *ok = false;
    return EMU_PROT_NONE;
}

u32 win_prot_from_emu(u8 prot, u8 type) {
    u32 r;
    switch (prot & EMU_PROT_RWX) {
        case EMU_PROT_NONE: r = 0x01; break;
        case EMU_PROT_R: r = 0x02; break;
        case EMU_PROT_RW: r = 0x04; break;
        case EMU_PROT_X:
        case EMU_PROT_RX: r = 0x20; break;
        case EMU_PROT_RWX: r = 0x40; break;
        default: r = 0x04; break;   // write-only is not a Windows protection
    }
    (void)type;
    if (prot & EMU_PROT_GUARD) r |= 0x100;
    return r;
}

bool win_sys_is_self(WinProcess* p, u64 h) {
    if (h == WIN_CURRENT_PROCESS) return true;
    WinObject* o = win_handle_get(p, h, WIN_OBJ_PROCESS);
    return o != nullptr;
}

// ---- objects ----

WinObject* win_sys_obj(WinProcess* p, u32 obj) {
    return obj && obj <= p->objects.count && p->objects.data[obj - 1].refs ? &p->objects.data[obj - 1] : nullptr;
}

u32 win_sys_name_find(WinProcess* p, const wchar_t* name, u32 len) {
    WinSys* s = p->sys;
    for (u32 i = 0; i < s->names.count; ++i) {
        const WinSysName& n = s->names.data[i];
        if (n.len != len || !win_sys_obj(p, n.obj)) continue;
        bool eq = true;
        for (u32 k = 0; k < len && eq; ++k) {
            wchar_t a = n.name[k], b = name[k];
            if (a >= 'a' && a <= 'z') a -= 32;
            if (b >= 'a' && b <= 'z') b -= 32;
            eq = a == b;
        }
        if (eq) return n.obj;
    }
    return 0;
}

bool win_sys_name_add(WinProcess* p, const wchar_t* name, u32 len, u32 obj) {
    WinSys* s = p->sys;
    wchar_t* copy = (wchar_t*)malloc((len + 1) * sizeof(wchar_t));
    if (!copy) return false;
    memcpy(copy, name, len * 2);
    copy[len] = 0;
    WinSysName* n = vec_push(&s->names);
    if (!n) {
        free(copy);
        return false;
    }
    n->name = copy;
    n->len = len;
    n->obj = obj;
    return true;
}

namespace {

void last_close(WinProcess* p, u32 obj) {
    WinSys* s = p->sys;
    WinObject* o = &p->objects.data[obj - 1];
    for (u32 i = 0; i < s->names.count;) {
        if (s->names.data[i].obj == obj) {
            free(s->names.data[i].name);
            s->names.data[i] = s->names.data[--s->names.count];
        } else {
            ++i;
        }
    }
    if (o->type == WIN_OBJ_FILE && o->data2 && o->data2 <= s->files.count) {
        WinSysFile* f = &s->files.data[o->data2 - 1];
        if (f->delete_on_close && f->node) {
            win_vfs_set_now(p->vfs, win_sys_now(p));
            win_vfs_delete(p->vfs, f->node);
        }
        free(f->pattern);
        *f = {};
    } else if (o->type == WIN_OBJ_SECTION && o->data && o->data <= s->sections.count) {
        WinSysSection* sec = &s->sections.data[o->data - 1];
        if (sec->obj_refs) --sec->obj_refs;
        if (!sec->obj_refs && !sec->views) sec->live = 0;
    } else if (o->type == WIN_OBJ_IOCP && o->data && o->data <= s->iocps.count) {
        WinSysIocp* q = &s->iocps.data[o->data - 1];
        vec_free(&q->q);
        q->head = 0;
        q->live = 0;
    }
}

}  // namespace

bool win_sys_close(WinProcess* p, u64 handle) {
    const u32 obj = win_handle_obj(p, handle);
    if (!obj || !win_sys_obj(p, obj)) return false;
    if (p->objects.data[obj - 1].refs == 1 && p->sys) last_close(p, obj);
    return win_handle_close(p, handle);
}

// ---- files ----

WinSysFile* win_sys_file(WinProcess* p, u64 handle, WinObject** obj) {
    WinObject* o = win_handle_get(p, handle, WIN_OBJ_FILE);
    if (obj) *obj = o;
    if (!o || !o->data2 || o->data2 > p->sys->files.count) return nullptr;
    return &p->sys->files.data[o->data2 - 1];
}

const u8* win_sys_node_bytes(WinProcess* p, u32 node, u64* size) { return win_vfs_data(p->vfs, node, size); }
