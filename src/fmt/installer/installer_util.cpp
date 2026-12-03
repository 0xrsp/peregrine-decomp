// Helpers shared by the installer readers, see installer_util.h.
#include "fmt/installer/installer_util.h"
#include "fmt/container.h"
#include "fmt/vm/vm_format.h"
#include "core/arena.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

const char* inst_to_utf8(const u8* s, u32 n, u32 cp, Arena* arena, u32* out_len) {
    if (out_len) *out_len = 0;
    if (!s || !n || n > 0x7FFFFFFFu) return "";
    bool ascii = true;
    for (u32 i = 0; i < n && ascii; ++i) ascii = s[i] < 0x80;
    if (ascii || cp == 65001) {
        char* o = arena_strdup(arena, (const char*)s, n);
        if (o && out_len) *out_len = n;
        return o ? o : "";
    }
    if (!cp || !IsValidCodePage(cp)) cp = 1252;
    const int wn = MultiByteToWideChar(cp, 0, (const char*)s, (int)n, nullptr, 0);
    wchar_t* w = wn > 0 ? arena_push_array<wchar_t>(arena, (u64)wn + 1) : nullptr;
    if (!w || MultiByteToWideChar(cp, 0, (const char*)s, (int)n, w, wn) != wn) return "";
    const int un = WideCharToMultiByte(CP_UTF8, 0, w, wn, nullptr, 0, nullptr, nullptr);
    char* o = un > 0 ? (char*)arena_push(arena, (u64)un + 1, 1) : nullptr;
    if (!o || WideCharToMultiByte(CP_UTF8, 0, w, wn, o, un, nullptr, nullptr) != un) return "";
    o[un] = 0;
    if (out_len) *out_len = (u32)un;
    return o;
}

u8 inst_classify_name(const char* name) {
    const char* dot = name ? strrchr(name, '.') : nullptr;
    if (!dot || strchr(dot, '/') || strchr(dot, '\\')) return 0;
    static const char* const images[] = { ".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr", ".drv", ".efi", ".com", ".ax",
                                          ".mui", ".node", ".pyd" };
    static const char* const containers[] = { ".cab", ".msi", ".msm", ".msp", ".mst", ".zip", ".jar", ".apk", ".msix",
                                              ".appx", ".nupkg" };
    for (const char* e : images)
        if (!_stricmp(dot, e)) return CE_IMAGE;
    for (const char* e : containers)
        if (!_stricmp(dot, e)) return CE_CONTAINER;
    return 0;
}

u8 inst_classify_bytes(const u8* p, u64 n) {
    if (!p || n < 4) return 0;
    if (vm_format_detect(p, n)) return CE_VM;
    if (container_detect(p, n) != CT_NONE) return CE_CONTAINER;
    const Format f = image_detect(p, n);
    return f == FMT_PE || f == FMT_TE || f == FMT_ELF || f == FMT_MACHO ? CE_IMAGE : 0;
}

void inst_warn(char* buf, u32 cap, const char* fmt, ...) {
    char msg[200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    const size_t used = strlen(buf);
    if (strstr(buf, msg) || used + strlen(msg) + 3 >= cap) return;
    snprintf(buf + used, cap - used, "%s%s", used ? "; " : "", msg);
}
