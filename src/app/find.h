#pragma once
// The find bar's search (Ctrl+F in a listing; UI: find_ui.cpp, matching: find_text.h). It searches what the listing
// shows, as text: every line of the disassembly, or (C on) the C of every function.
//
// Threads: a scan thread formats and matches listing lines / matches C text in slices of about a millisecond, and a
// pool of decompiler threads fills the C text in the background, nearest functions first. Everything here is guarded
// by the database lock (ui_db_lock, held by the UI thread while it runs), except the decompiling itself; hits can be
// read by the UI thread at any time. C text is kept per analysis, so closing the bar or switching tabs loses nothing.
#include "app/find_text.h"
#include "app/session.h"

constexpr u32 FIND_HITS_MAX = 100000;           // kept; more are only counted

struct FindHit {
    u32 func;                   // C: the function; NONE: a listing line
    u32 line;                   // listing line, or line of the function's C
    Rva rva;                    // the line's address (C: its first instruction, else the function's start)
    LsLine ln;                  // listing line
    u32 text_off;               // streamed C hit: byte offset in find's streamed line buffer, else NONE
    u32 text_len;               // streamed C hit: line length in bytes
};

struct FindStatus {
    u32 hits;                   // in find_hits
    u32 more;                   // found beyond FIND_HITS_MAX
    bool done;                  // the whole text was searched
    u32 pos, total;             // listing lines searched / all
    u32 c_done, c_failed, c_total;      // functions searched (cached + streamed), failed, all
    u64 c_bytes;                // compressed C text kept
    bool c_full;                // text cache reached budget
    bool c_streaming;           // streaming uncached functions past budget
};

// Once per frame while the bar is open (UI thread): what to search. Restarts only when something changed.
void find_update(Session* s, const char* query, bool match_case, bool c, Rva near_rva);
void find_stop();                               // bar closed: the threads sleep, results and C text stay
bool find_busy();                               // searching or decompiling: the UI should refresh
FindStatus find_status();
const FindHit* find_hits(u32* count);           // in listing / address order, valid this frame
u32 find_hit_lower_bound(const FindHit& key);   // first hit not before (key.func, key.line)
const FindQuery* find_query();                  // the running query, null if there is none
// Text of a C hit's line ("" when it is gone); `kinds` (may be null): its DcTokKind per byte.
const char* find_c_line(const FindHit& h, u32* len, const u8** kinds = nullptr);

void find_before_free(const Analysis* a);       // called by decomp_ui's g_before_free_analysis hook
void find_shutdown();
