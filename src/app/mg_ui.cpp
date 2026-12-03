// Shared bits of the managed-format panels (app/mg_ui.h): which hotkey commands they take, the program key their
// caches use, the dev state line.
#include "app/mg_ui.h"
#include "app/ui.h"
#include <stdio.h>
#include <string.h>

// The session, its file mapping, its image and the load time: a reload (memory map edits) maps the file again.
u64 mg_prog_key(const Session* s) {
    if (!s) return 0;
    u64 lm;
    memcpy(&lm, &s->prog.load_ms, sizeof(lm));
    return (u64)(uintptr_t)s->prog.file.data * 31 + (u64)(uintptr_t)s->prog.img.mem * 17 + lm * 7 + (u64)(uintptr_t)s;
}

bool mg_ui_panel(u8 panel) { return panel == PANEL_MEMBERS || panel == PANEL_MANIFEST || panel == PANEL_METADATA || panel == PANEL_CLASSES; }

bool mg_ui_command(u8 panel, u8 cmd) {
    switch (cmd) {      // the list / navigation keys; everything else (panels, zoom, files ...) works as anywhere
        case CMD_UP: case CMD_DOWN: case CMD_PAGE_UP: case CMD_PAGE_DOWN: case CMD_HOME: case CMD_END: case CMD_FIRST: case CMD_LAST:
        case CMD_LEFT: case CMD_RIGHT: case CMD_FOLLOW: case CMD_COPY: case CMD_FILTER: case CMD_CLEAR_FILTER: case CMD_REVERT_PATCH:
            break;
        default: return false;
    }
    if (panel == PANEL_MEMBERS) return mg_members_command(cmd);
    if (panel == PANEL_METADATA) return mg_metadata_command(cmd);
    if (panel == PANEL_MANIFEST) return mg_manifest_command(cmd);
    if (panel == PANEL_CLASSES) return java_tree_command(cmd);
    return false;
}

const char* mg_ui_state() {
    static char buf[3200];
    char a[1200], b[400], c[700], d[700];
    snprintf(buf, sizeof(buf), "%s\n  %s\n  %s\n  %s", mg_members_state(a, sizeof(a)), mg_manifest_state(b, sizeof(b)),
             mg_metadata_state(c, sizeof(c)), java_tree_state(d, sizeof(d)));
    return buf;
}
