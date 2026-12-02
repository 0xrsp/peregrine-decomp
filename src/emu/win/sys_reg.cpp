// Registry system calls over the in-memory hive (reg.h): NtOpenKey(Ex) / NtCreateKey / NtQueryValueKey /
// NtSetValueKey / NtEnumerateKey / NtEnumerateValueKey / NtQueryKey / NtDeleteKey / NtDeleteValueKey / notifications.
#include "emu/win/sys.h"
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_VALUE = 1u << 20;

u32 key_of(WinSyscall* sc, u64 h, u32* key) {
    WinObject* o = win_handle_get(sc->proc, h, WIN_OBJ_KEY);
    if (!o) return win_handle_get(sc->proc, h, WIN_OBJ_NONE) ? WIN_STATUS_OBJECT_TYPE_MISMATCH : WIN_STATUS_INVALID_HANDLE;
    *key = o->data;
    return WIN_STATUS_SUCCESS;
}

u32 open_key(WinSyscall* sc, u64 out, u32 access, u64 oa_va, bool create, u64 disp_ptr) {
    WinProcess* p = sc->proc;
    WinObjAttr oa;
    if (const u32 st = win_sys_read_oa(sc, oa_va, &oa, false)) return st;
    u32 parent = 0;
    if (oa.root) {
        if (const u32 st = key_of(sc, oa.root, &parent)) return st;
    } else if (!oa.len) {
        return WIN_STATUS_OBJECT_PATH_SYNTAX_BAD;
    }
    win_reg_set_now(p->reg, win_system_time(p));
    u32 key;
    bool created = false;
    u32 st = win_reg_open(p->reg, parent, oa.name, oa.len, create, &key, &created);
    if (st == WIN_STATUS_OBJECT_PATH_NOT_FOUND && create) st = WIN_STATUS_OBJECT_NAME_NOT_FOUND;
    if (st) return st;
    const u64 h = win_handle_new(p, WIN_OBJ_KEY, key, access);
    if (!h) return WIN_STATUS_NO_MEMORY;
    if (!win_sys_put_u64(sc, out, h)) {
        win_sys_close(p, h);
        return WIN_STATUS_ACCESS_VIOLATION;
    }
    if (disp_ptr) win_sys_put_u32(sc, disp_ptr, created ? 1 : 2);     // REG_CREATED_NEW_KEY / REG_OPENED_EXISTING_KEY
    return WIN_STATUS_SUCCESS;
}

// Value name from a UNICODE_STRING pointer (null = the default value).
bool value_name(WinSyscall* sc, u64 us, wchar_t* name, u32 cap, u32* len) {
    *len = 0;
    name[0] = 0;
    if (!us) return true;
    return win_read_ustr(sc->proc, us, name, cap, len);
}

struct ValueOut {
    u8* b;
    u32 n;
};

// Builds a KEY_VALUE_*_INFORMATION record. Returns the needed size; *fixed the header size; 0 = unknown class.
u32 build_value(u32 cls, const wchar_t* name, u32 nlen, u32 type, const u8* data, u32 size, u8* out, u32 cap, u32* fixed) {
    const u32 nb = nlen * 2;
    u32 need = 0, data_off = 0;
    switch (cls) {
        case 0: *fixed = 12; need = 12 + nb; break;                                     // Basic
        case 1: *fixed = 20; data_off = (20 + nb + 7) & ~7u; need = data_off + size; break;  // Full
        case 2: *fixed = 12; data_off = 12; need = 12 + size; break;                     // Partial
        case 3: *fixed = 20; data_off = (20 + nb + 7) & ~7u; need = data_off + size; break;  // FullAlign64
        case 4: *fixed = 8; data_off = 8; need = 8 + size; break;                        // PartialAlign64
        default: return 0;
    }
    if (need > cap) return need;
    memset(out, 0, need);
    auto w32 = [&](u32 off, u32 v) { memcpy(out + off, &v, 4); };
    switch (cls) {
        case 0: w32(4, type); w32(8, nb); memcpy(out + 12, name, nb); break;
        case 1:
        case 3: w32(4, type); w32(8, data_off); w32(12, size); w32(16, nb); memcpy(out + 20, name, nb);
                if (size) memcpy(out + data_off, data, size);
                break;
        case 2: w32(4, type); w32(8, size); if (size) memcpy(out + 12, data, size); break;
        case 4: w32(0, type); w32(4, size); if (size) memcpy(out + 8, data, size); break;
    }
    return need;
}

u32 put_value(WinSyscall* sc, u32 cls, const wchar_t* name, u32 nlen, u32 type, const u8* data, u32 size, u64 buf,
              u32 len, u64 ret) {
    u32 fixed;
    const u32 need = build_value(cls, name, nlen, type, data, size, nullptr, 0, &fixed);    // size only
    if (!need) {
        win_sys_note(sc->proc, "registry value information class %u", cls);
        return WIN_STATUS_INVALID_INFO_CLASS;
    }
    u8* tmp = (u8*)malloc(need);
    if (!tmp) return WIN_STATUS_NO_MEMORY;
    build_value(cls, name, nlen, type, data, size, tmp, need, &fixed);
    u32 st;
    {
        if (ret) win_sys_put_u32(sc, ret, need);
        if (len < fixed) st = WIN_STATUS_BUFFER_TOO_SMALL;
        else if (len < need) st = win_write(sc->proc, buf, tmp, fixed) ? WIN_STATUS_BUFFER_OVERFLOW : WIN_STATUS_ACCESS_VIOLATION;
        else st = win_write(sc->proc, buf, tmp, need) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
    }
    free(tmp);
    return st;
}

// KEY_*_INFORMATION for NtQueryKey / NtEnumerateKey.
u32 put_key(WinSyscall* sc, u32 key, u32 cls, u64 buf, u32 len, u64 ret) {
    WinProcess* p = sc->proc;
    WinRegKeyInfo ki;
    if (const u32 st = win_reg_key_info(p->reg, key, &ki)) return st;
    wchar_t name[1100];
    u32 nlen = cls == 3 ? win_reg_key_path(p->reg, key, name, ARRAY_COUNT(name)) : win_reg_key_name(p->reg, key, name, ARRAY_COUNT(name));
    const u32 nb = nlen * 2;
    u8 b[0x30 + sizeof(name)] = {};
    u32 fixed, need;
    auto w32 = [&](u32 off, u32 v) { memcpy(b + off, &v, 4); };
    auto w64 = [&](u32 off, u64 v) { memcpy(b + off, &v, 8); };
    switch (cls) {
        case 0:     // KeyBasicInformation
            fixed = 16;
            w64(0, ki.last_write);
            w32(12, nb);
            memcpy(b + 16, name, nb);
            need = 16 + nb;
            break;
        case 1:     // KeyNodeInformation
            fixed = 24;
            w64(0, ki.last_write);
            w32(12, 0xFFFFFFFF);
            w32(16, 0);
            w32(20, nb);
            memcpy(b + 24, name, nb);
            need = 24 + nb;
            break;
        case 2:     // KeyFullInformation
            fixed = 44;
            w64(0, ki.last_write);
            w32(12, 44);
            w32(16, 0);
            w32(20, ki.subkeys);
            w32(24, ki.max_name);
            w32(28, 0);
            w32(32, ki.values);
            w32(36, ki.max_value_name);
            w32(40, ki.max_value_data);
            need = 44;
            break;
        case 3:     // KeyNameInformation
            fixed = 4;
            w32(0, nb);
            memcpy(b + 4, name, nb);
            need = 4 + nb;
            break;
        case 4:     // KeyCachedInformation
            fixed = 40;
            w64(0, ki.last_write);
            w32(12, ki.subkeys);
            w32(16, ki.max_name);
            w32(20, ki.values);
            w32(24, ki.max_value_name);
            w32(28, ki.max_value_data);
            w32(32, ki.name_len * 2);
            need = 40;
            break;
        case 5:     // KeyFlagsInformation
        case 7:     // KeyHandleTagsInformation
            fixed = cls == 5 ? 12 : 4;
            need = fixed;
            break;
        default:
            win_sys_note(p, "registry key information class %u", cls);
            return WIN_STATUS_INVALID_INFO_CLASS;
    }
    if (ret) win_sys_put_u32(sc, ret, need);
    if (len < fixed) return WIN_STATUS_BUFFER_TOO_SMALL;
    if (len < need) return win_write(p, buf, b, fixed) ? WIN_STATUS_BUFFER_OVERFLOW : WIN_STATUS_ACCESS_VIOLATION;
    return win_write(p, buf, b, need) ? WIN_STATUS_SUCCESS : WIN_STATUS_ACCESS_VIOLATION;
}

}  // namespace

// NtOpenKey(*KeyHandle, DesiredAccess, ObjectAttributes)
WIN_SYSCALL(NtOpenKey) { return open_key(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), false, 0); }
// NtOpenKeyEx(*KeyHandle, DesiredAccess, ObjectAttributes, OpenOptions)
WIN_SYSCALL(NtOpenKeyEx) { return open_key(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), false, 0); }
WIN_SYSCALL(NtOpenKeyTransacted) { return open_key(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), false, 0); }
WIN_SYSCALL(NtOpenKeyTransactedEx) { return open_key(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), false, 0); }

// NtCreateKey(*KeyHandle, DesiredAccess, ObjectAttributes, TitleIndex, Class, CreateOptions, *Disposition)
WIN_SYSCALL(NtCreateKey) {
    return open_key(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), true, win_sys_arg(sc, 6));
}
WIN_SYSCALL(NtCreateKeyTransacted) {
    return open_key(sc, win_sys_arg(sc, 0), (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), true, win_sys_arg(sc, 7));
}

// NtQueryValueKey(KeyHandle, *ValueName, KeyValueInformationClass, KeyValueInformation, Length, *ResultLength)
WIN_SYSCALL(NtQueryValueKey) {
    WinProcess* p = sc->proc;
    u32 key;
    if (const u32 st = key_of(sc, win_sys_arg(sc, 0), &key)) return st;
    wchar_t name[16384];
    u32 nlen;
    if (!value_name(sc, win_sys_arg(sc, 1), name, ARRAY_COUNT(name), &nlen)) return WIN_STATUS_ACCESS_VIOLATION;
    u8* data = (u8*)malloc(MAX_VALUE);
    if (!data) return WIN_STATUS_NO_MEMORY;
    u32 type = 0, size = 0;
    u32 st = win_reg_query_value(p->reg, key, name, nlen, &type, data, MAX_VALUE, &size);
    if (!st) st = put_value(sc, (u32)win_sys_arg(sc, 2), name, nlen, type, data, size, win_sys_arg(sc, 3),
                            (u32)win_sys_arg(sc, 4), win_sys_arg(sc, 5));
    free(data);
    return st;
}

// NtEnumerateValueKey(KeyHandle, Index, KeyValueInformationClass, KeyValueInformation, Length, *ResultLength)
WIN_SYSCALL(NtEnumerateValueKey) {
    WinProcess* p = sc->proc;
    u32 key;
    if (const u32 st = key_of(sc, win_sys_arg(sc, 0), &key)) return st;
    wchar_t name[16384];
    u32 nlen = 0, type = 0, size = 0;
    u8* data = (u8*)malloc(MAX_VALUE);
    if (!data) return WIN_STATUS_NO_MEMORY;
    u32 st = win_reg_enum_value(p->reg, key, (u32)win_sys_arg(sc, 1), name, ARRAY_COUNT(name), &nlen, &type, data,
                                MAX_VALUE, &size);
    if (!st) st = put_value(sc, (u32)win_sys_arg(sc, 2), name, nlen, type, data, size, win_sys_arg(sc, 3),
                            (u32)win_sys_arg(sc, 4), win_sys_arg(sc, 5));
    free(data);
    return st;
}

// NtEnumerateKey(KeyHandle, Index, KeyInformationClass, KeyInformation, Length, *ResultLength)
WIN_SYSCALL(NtEnumerateKey) {
    WinProcess* p = sc->proc;
    u32 key;
    if (const u32 st = key_of(sc, win_sys_arg(sc, 0), &key)) return st;
    wchar_t name[300];
    u32 nlen;
    if (const u32 st = win_reg_enum_key(p->reg, key, (u32)win_sys_arg(sc, 1), name, ARRAY_COUNT(name), &nlen)) return st;
    u32 sub;
    bool created;
    if (win_reg_open(p->reg, key, name, nlen, false, &sub, &created)) return WIN_STATUS_UNSUCCESSFUL;
    return put_key(sc, sub, (u32)win_sys_arg(sc, 2), win_sys_arg(sc, 3), (u32)win_sys_arg(sc, 4), win_sys_arg(sc, 5));
}

// NtQueryKey(KeyHandle, KeyInformationClass, KeyInformation, Length, *ResultLength)
WIN_SYSCALL(NtQueryKey) {
    u32 key;
    if (const u32 st = key_of(sc, win_sys_arg(sc, 0), &key)) return st;
    return put_key(sc, key, (u32)win_sys_arg(sc, 1), win_sys_arg(sc, 2), (u32)win_sys_arg(sc, 3), win_sys_arg(sc, 4));
}

// NtSetValueKey(KeyHandle, *ValueName, TitleIndex, Type, Data, DataSize)
WIN_SYSCALL(NtSetValueKey) {
    WinProcess* p = sc->proc;
    u32 key;
    if (const u32 st = key_of(sc, win_sys_arg(sc, 0), &key)) return st;
    wchar_t name[16384];
    u32 nlen;
    if (!value_name(sc, win_sys_arg(sc, 1), name, ARRAY_COUNT(name), &nlen)) return WIN_STATUS_ACCESS_VIOLATION;
    const u32 size = (u32)win_sys_arg(sc, 5);
    if (size > MAX_VALUE) return WIN_STATUS_INVALID_PARAMETER;
    u8* data = (u8*)malloc(size ? size : 1);
    if (!data) return WIN_STATUS_NO_MEMORY;
    u32 st = size && !win_read(p, win_sys_arg(sc, 4), data, size) ? WIN_STATUS_ACCESS_VIOLATION : WIN_STATUS_SUCCESS;
    win_reg_set_now(p->reg, win_system_time(p));
    if (!st) st = win_reg_set_value(p->reg, key, name, nlen, (u32)win_sys_arg(sc, 3), data, size);
    free(data);
    return st;
}

// NtDeleteValueKey(KeyHandle, *ValueName)
WIN_SYSCALL(NtDeleteValueKey) {
    u32 key;
    if (const u32 st = key_of(sc, win_sys_arg(sc, 0), &key)) return st;
    wchar_t name[16384];
    u32 nlen;
    if (!value_name(sc, win_sys_arg(sc, 1), name, ARRAY_COUNT(name), &nlen)) return WIN_STATUS_ACCESS_VIOLATION;
    win_reg_set_now(sc->proc->reg, win_system_time(sc->proc));
    return win_reg_delete_value(sc->proc->reg, key, name, nlen);
}

WIN_SYSCALL(NtDeleteKey) {
    u32 key;
    if (const u32 st = key_of(sc, win_sys_arg(sc, 0), &key)) return st;
    return win_reg_delete_key(sc->proc->reg, key);
}

WIN_SYSCALL(NtFlushKey) {
    u32 key;
    return key_of(sc, win_sys_arg(sc, 0), &key);
}

// Change notifications never fire (nothing else writes the hive): pending forever.
WIN_SYSCALL(NtNotifyChangeKey) {
    u32 key;
    if (const u32 st = key_of(sc, win_sys_arg(sc, 0), &key)) return st;
    return WIN_STATUS_PENDING;
}
WIN_SYSCALL(NtNotifyChangeMultipleKeys) {
    u32 key;
    if (const u32 st = key_of(sc, win_sys_arg(sc, 0), &key)) return st;
    return WIN_STATUS_PENDING;
}

WIN_SYSCALL(NtQueryOpenSubKeys) {
    if (win_sys_arg(sc, 1)) win_sys_put_u32(sc, win_sys_arg(sc, 1), 0);
    return WIN_STATUS_SUCCESS;
}
WIN_SYSCALL(NtRenameKey) { return WIN_STATUS_NOT_SUPPORTED; }
WIN_SYSCALL(NtLoadKey) { return WIN_STATUS_PRIVILEGE_NOT_HELD; }
WIN_SYSCALL(NtLoadKeyEx) { return WIN_STATUS_PRIVILEGE_NOT_HELD; }
WIN_SYSCALL(NtSaveKey) { return WIN_STATUS_PRIVILEGE_NOT_HELD; }
WIN_SYSCALL(NtUnloadKey) { return WIN_STATUS_PRIVILEGE_NOT_HELD; }
