// Install paths from the Directory / Component / File tables, see msi.h.
#include "fmt/installer/msi.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 NO_ROW = 0xFFFFFFFFu;
constexpr u32 MAX_DIR_DEPTH = 64;

// Directory properties that Windows Installer sets itself: their paths are shown as the property.
const char* const SYSTEM_FOLDERS[] = {
    "AdminToolsFolder", "AppDataFolder", "CommonAppDataFolder", "CommonFiles64Folder", "CommonFilesFolder",
    "CommonFilesArm64Folder", "DesktopFolder", "FavoritesFolder", "FontsFolder", "LocalAppDataFolder",
    "MyPicturesFolder", "NetHoodFolder", "PersonalFolder", "PrintHoodFolder", "ProgramFiles64Folder",
    "ProgramFilesArm64Folder", "ProgramFilesFolder", "ProgramMenuFolder", "RecentFolder", "SendToFolder",
    "StartMenuFolder", "StartupFolder", "System16Folder", "System64Folder", "SystemFolder", "TempFolder",
    "TemplateFolder", "WindowsFolder", "WindowsVolume", "ROOTDRIVE",
};

bool is_system_folder(const char* d) {
    for (const char* s : SYSTEM_FOLDERS)
        if (!strcmp(s, d)) return true;
    return false;
}

void append(char* buf, u32 cap, u32* len, const char* s) {
    const u32 n = (u32)strlen(s);
    if (*len + n + 1 >= cap) return;
    memcpy(buf + *len, s, n + 1);
    *len += n;
}

}  // namespace

const char* msi_long_name(const char* s, char* buf, u32 cap) {
    if (!cap) return "";
    if (!s) { buf[0] = 0; return buf; }
    const char* bar = strchr(s, '|');
    snprintf(buf, cap, "%s", bar ? bar + 1 : s);
    return buf;
}

const char* msi_dir_path(const MsiDb* db, const char* dir, char* buf, u32 cap) {
    if (!cap) return "";
    buf[0] = 0;
    if (!dir) return buf;
    const MsiTable* t = msi_table(db, "Directory");
    const i32 cp = msi_col(t, "Directory_Parent"), cd = msi_col(t, "DefaultDir");
    // Walk up to the root, collecting the target names; then print them root first.
    const char* names[MAX_DIR_DEPTH];
    u32 depth = 0;
    const char* root = dir;
    const char* cur = dir;
    while (depth < MAX_DIR_DEPTH) {
        root = cur;
        if (is_system_folder(cur)) break;
        const u32 r = msi_find_row(db, t, cur);
        if (r == NO_ROW || cp < 0 || cd < 0) break;
        const char* parent = msi_str(db, t, r, (u32)cp);
        if (!parent || !strcmp(parent, cur)) break;            // a root: shown as its property
        const char* def = msi_str(db, t, r, (u32)cd);
        names[depth++] = def ? def : ".";
        cur = parent;
    }
    u32 len = 0;
    buf[0] = 0;
    char tmp[300];
    snprintf(tmp, sizeof(tmp), "[%s]", root);
    append(buf, cap, &len, tmp);
    while (depth) {
        // DefaultDir = "target[:source]", each "short|long"; "." = the parent itself.
        char target[300];
        snprintf(target, sizeof(target), "%s", names[--depth]);
        if (char* colon = strchr(target, ':')) *colon = 0;
        char name[300];
        msi_long_name(target, name, sizeof(name));
        if (!name[0] || !strcmp(name, ".")) continue;
        append(buf, cap, &len, "\\");
        append(buf, cap, &len, name);
    }
    return buf;
}

const char* msi_file_path(const MsiDb* db, u32 file_row, char* buf, u32 cap) {
    if (!cap) return "";
    buf[0] = 0;
    const MsiTable* f = msi_table(db, "File");
    const MsiTable* c = msi_table(db, "Component");
    const i32 fc = msi_col(f, "Component_"), fn = msi_col(f, "FileName"), cdir = msi_col(c, "Directory_");
    if (!f || fc < 0 || fn < 0 || file_row >= f->rows) return buf;
    const char* comp = msi_str(db, f, file_row, (u32)fc);
    const u32 cr = msi_find_row(db, c, comp);
    char dir[700];
    msi_dir_path(db, cr != NO_ROW && cdir >= 0 ? msi_str(db, c, cr, (u32)cdir) : nullptr, dir, sizeof(dir));
    char name[300];
    msi_long_name(msi_str(db, f, file_row, (u32)fn), name, sizeof(name));
    snprintf(buf, cap, "%s%s%s", dir, dir[0] ? "\\" : "", name);
    return buf;
}

const char* msi_reg_root(i32 root) {
    switch (root) {
        case -1: return "HKMU";
        case 0: return "HKCR";
        case 1: return "HKCU";
        case 2: return "HKLM";
        case 3: return "HKU";
        default: return "?";
    }
}
