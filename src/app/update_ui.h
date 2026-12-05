#pragma once
// GUI self-updater over libextupdate: startup check, update prompt modal, status bar notice, and Settings integration.
// Linked into peregrine.exe (GUI) only; peregrine_core and peregrine-cli make no network requests.
#include "core/types.h"

// Calls extup_init with Peregrine's repository config and persisted skip_tag. Returns ExtupInitResult
// (EXTUP_INIT_EXIT means an update was applied and the new version launched: exit immediately).
u8 update_ui_init();
// Starts a silent background startup check (respects skip_tag; never shows errors/up-to-date modals).
void update_ui_start_auto_check();
// Manual "Check for updates" action (Help menu / Settings): ignores skip_tag and opens the update modal.
void update_ui_check_manual();
// Opens the update modal without starting a new check (e.g. clicking the status bar update notice).
void update_ui_open_modal();
// Persists `tag` (null or "" clears) to g_settings.skip_tag and updates libextupdate's live skip_tag.
void update_ui_set_skip_tag(const char* tag);
// True while the update modal is open and a background check / download is active (keeps progress smooth).
bool update_ui_busy();
// Draws the update modal when requested or when an unprompted update becomes available. Sets *quit on "Restart now".
void update_ui_draw(bool* quit);
// Draws a subtle status bar notice (updated_to banner, available / downloading / ready indicator).
void update_ui_draw_status(f32 base_y);
// Draws the status + action controls inside Settings -> Updates.
void update_ui_draw_settings_status();
// Stops any running worker and applies a scheduled at-exit update (relaunching if requested).
void update_ui_shutdown();
