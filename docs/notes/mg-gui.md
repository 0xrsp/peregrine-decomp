# mg-gui: GUI for the managed / bytecode / packaged formats

Agent notes (2026-12-01), docs/MANAGED.md §2.7 (GUI bullet) on top of mg-found (docs/notes/mg-found.md). Everything is
generic over the registries of fmt/ct.h (containers), fmt/mf.h (manifest / table providers) and fmt/vm/module.h (module
tables): a format agent that registers rows gets these panels without touching src/app.

## 1. What was built

| Piece | What |
|---|---|
| **Members panel** (rewritten) | One tree of every container of the current file: whole-file containers (zip / jar / apk, UEFI, option ROM, ar, fat), payloads of native programs (one header row per payload when there are several), and **nested containers expanded on demand** (`a.xapk!base.apk`, `boot.jar!BOOT-INF/lib/app.jar`; arrow / Right). Folders are made from the `/` paths (zip has no directory entries) or from the lists' parent links (UEFI); explicit `CE_DIR` entries merge with them. Columns: member, size, packed, kind (folder / program / bytecode / container / file, encrypted / unsupported). Filter box (Ctrl+F, ImGuiTextFilter syntax) shows matching members flat by full `!` path across every level listed so far. Toolbar: **Open**, **Extract...**, **Extract all...**; right-click: show in the listing (bundle members), open in a new tab, open as... (Open-as dialog with the member filled in), show members / collapse, extract, extract every member of the container, copy member path. The tab's own member is revealed (levels expanded, row selected) when the tab opens. |
| **Manifest panel** (new) | The `MfDoc` of `mf_build_manifest` as a Key / Value tree table: sections (open to depth 2), lists (open up to 12 items), values wrapped. Filter over keys and values (keeps the ancestors of matches). "Copy all" / right-click copy (value, part, whole manifest; same text layout as the `manifest` command). |
| **Metadata panel** (new) | Generic view of every table of every applying `MfTableProvider`: table picker (grouped by provider, row counts, help as tooltip; Left / Right = previous / next table), filter over every cell, **sorting by any column** (header click; numbers numerically, `MFC_I64` signed, strings case-insensitive, stable, third click = file order), columns hideable / reorderable / resizable with per-table settings (table id = `provider.table`), numbers right-aligned, `MFC_RVA` cells colored and previewed on hover, double-click / Enter = go to the row's first address inside the image, Ctrl+C = row as TSV. |
| **Symbols: Types** | New first category for bytecode modules: namespace / package → type → methods (name + descriptor when the signature is text). Namespace = `VmType.ns` when set, else the display name up to the last `.` before any `/ < ( [ \``. Methods without code are greyed (tooltip says so); click = go to the code. Filter matches namespaces, types and method names. |
| **Summary** | "Contains" lines are links to the Members panel (with the payload offset); new **Manifest** group: every top-level section but "Contains" with its first 5 values / list heads (24 lines max) and a button to the Manifest panel. The Sections table uses `seg_display_name` (bundle member paths) and stops at 48 rows (+ "N more"). |
| **Segments list** | Shows long segment names (member paths) with a tooltip `long (short)`; wider name column for bundle images. |
| **Hotkeys** (`src/app/hotkeys.cpp`) | Ctrl+Alt+M Members, Ctrl+Alt+F Manifest, Ctrl+Alt+T Metadata (View menu + F1 print from the table). The list keys (Up / Down / PageUp / PageDown / Home / End / Ctrl+Home / Ctrl+End / Enter / Ctrl+C / Ctrl+F / Esc) work in the three panels; Left / Right collapse / expand (Members) and switch tables (Metadata). Scopes `KS_LIST`, `KS_NAV`, `KS_CODE` include the panels (help text updated). |
| **Folder picker** | `FileDialogSpec.folder` → `IFileOpenDialog` with `FOS_PICKFOLDERS` in `main_gui.cpp` (Extract all). |
| **Dev script tokens** | `member:<path>` (reveal + select in the Members tree), `mdtable:<name>` (show a Metadata table), `file:extract:<path>` / `file:extractall:<dir>` (what the dialogs return; act on the Members selection when the panel didn't ask), and a state line `members: rows= nodes= levels= sel= filter= pending=` / `manifest: built= providers= nodes= sections= values= filter=` / `metadata: tables= table= rows= shown= sort=<col><a|d> sel= filter=`. |

## 2. File map

| File | What |
|---|---|
| `src/app/mg_ui.h` | The panels' API (Mg prefix, functions only) |
| `src/app/mg_ui.cpp` | Key dispatch for the three panels, `mg_prog_key`, dev state |
| `src/app/members_view.cpp` | Members tree (replaces the flat list that was in `load_ui.cpp`) |
| `src/app/manifest_view.cpp` | Manifest panel + cached `MfDoc` (`mg_manifest_doc`) + Summary group |
| `src/app/metadata_view.cpp` | Metadata panel |
| `src/app/mg_symtree.cpp` | Types category of the Symbols panel |

Small edits: `ui.h` (`PANEL_MANIFEST`, `PANEL_METADATA` before `PANEL_LISTING`; `FD_EXTRACT_MEMBER`, `FD_EXTRACT_ALL`;
`load_ui_open_member`), `views.h` (`FileDialogSpec.folder`, token docs), `views.cpp` (names, layout, scopes, dispatch,
menus, dialogs, script tokens, state line), `hotkeys.h/.cpp` (3 commands, 3 chords, texts), `main_gui.cpp` (folder
picker), `load_ui.cpp` (old Members code removed, member field 1024 bytes), `summary_view.cpp`, `symtree_view.cpp` (one
call), `lists_view.cpp` (segment names).

## 3. How to extend

- Nothing to do in the GUI for a new format: register `CT_REGISTER` / `MF_MANIFEST_REGISTER` / `MF_TABLES_REGISTER` /
  `VM_FORMAT_REGISTER` rows (mg-found guide). Set `CE_CONTAINER` on members that are containers (the tree offers to
  expand them; `CE_IMAGE` members can be expanded too, for payloads inside member programs) and give columns sensible
  types: `MFC_RVA` makes a column navigable, numeric types sort numerically, `width` sets the initial column width.
- Long names: give bundle segments `long_name` (the listing, status bar, Segments, Summary, Members "show in the listing"
  all use `seg_display_name` / the long name).
- Testing the GUI with a bytecode ISA before a real format exists: copy the toy rows of `tests/test_vm_seam.cpp` (ISA +
  format, without `test.h`) into an uncommitted `src/app/zz_toy_dev.cpp`, build, open a toy file or a zip of `.toy`
  members. That is how the listing / hex / xrefs / Types / Metadata checks below were made; the file was removed again.

## 4. Decisions (with reasons)

1. **Extraction goes through the `extract` command row** (`ui_run_args("extract", path, --out=, --member= / --all)`),
   not GUI code: one implementation of path sanitizing, the decompression budget and the writes (CLAUDE.md "one function
   + one row"). The status bar shows the command's first line ("wrote 20084 bytes to ..."). Values are passed as
   `--opt=value` so paths starting with `-` can't be taken for options.
2. **Extract all = the container the selection belongs to** (an expanded container row: its own members); extracting
   only one folder of a container is not offered (the command has no prefix option; adding one means editing
   `cmds_managed.cpp`, owned by mg-found — left as a gap).
3. **Double-click / Enter on a member opens it in a new tab** (it is a program); folders and headers toggle; containers
   expand with the arrow / Right. Exception: in a **bundle image** (jar / apk / PYZ opened as one program) a member that
   is a segment of this program **goes to its segment** instead ("Open in a new tab" stays in the menu).
4. **Tree order = container order** (folders appear where their first member is), not sorted: PyInstaller TOCs, NSIS
   file order and zip order are meaningful and match the CLI `members` / `metadata` output.
5. **Nested levels are listed on the UI thread when expanded** (`ct_lists_at` from the outer file: every level is
   decoded again into the panel's arena). Simple and bounded by the budget; a big solid archive nested deep would stall
   a frame on expansion — move to a worker if that shows up.
6. **Root lists reuse `Program.payloads`** for a native program opened without a member (no second probe pass); member
   tabs list the outer file again with `ct_lists_of`.
7. **Caches are keyed by `mg_prog_key`** (session pointer, file mapping, image memory, load time) rather than by the
   analysis generation: the Members / Manifest / Metadata panels work while the analysis is still running, and a reload
   (memory map edits remap the file) invalidates them.
8. **One panel state for all tabs** (switching tabs rebuilds the tree and forgets expansions) — same as the other
   panels' caches; cheap (63 000 members build in ~17 ms).
9. **Metadata formats only visible rows per frame**; filtering formats every cell once per filter change, sorting
   formats the sort column once (strings copied into a temporary pool). No per-table text cache (memory stays flat for
   500k-row tables).
10. **Provider `open` runs for every applying provider when the panel first shows a program** (row counts for the picker).
    The CLI opens lazily per table; the GUI needs the counts.
11. **Panels default open** like every other panel; Manifest docks with Summary (left top), Metadata with the listing
    (main area: tables are wide). Older saved layouts place them through `layout_sibling`.
12. **Hotkeys**: Ctrl+Alt+M / F / T (free chords, `HK_IN_TEXT` like the other panel keys). No new key scopes: the panels
    join the existing list / navigation scopes, and `mg_ui_command` swallows the list keys there (Ctrl+Alt+R "revert patch"
    included, so it can't act on the listing while a tree has the focus).
13. **Folder picker** with the common item dialog (Win32 COM, no new dependency); `__uuidof(FileOpenDialog)` so no extra
    import library is needed.
14. **Manifest summary skips the "Contains" section** (the Summary already has one link per payload) and caps at 24 lines.
15. The filter of the Members panel searches only the levels listed so far (expanding every nested container to search
    would decode them all).

## 5. Measured (release, shared 16-thread machine, ~15 agents)

- Exe + appended zip with 63 000 members (60 000 in 3 folder levels): Members tree build ~17 ms (first frame), filter
  `file0123` ~6 ms per keystroke, Metadata filter over 63 000 rows × 8 columns ~23 ms; normal frames < 0.5 ms.
- Exe + zip with a nested Spring Boot jar and an xapk: revealing `lib/inner.jar!BOOT-INF/lib/app.jar` (2 levels) and
  extracting it gives a byte-identical copy of `tests/fixtures/managed/java/jars/app.jar`; extract-all of the jar writes
  13 members, of the xapk 3; `../evil.txt` is shown as stored and written sanitized by the command.
- Toy bundle (zip of two `.toy` members with 60-character paths): listing (segment headers with the member paths,
  labels, `ldstr` literals, `callext` imports, xrefs), hex, Xrefs, Segments, Types tree, Metadata (`module.methods`
  sorted by size asc / desc), Manifest and Summary checked by screenshots (dark and light themes).

## 6. Known gaps / left

- No GUI unit tests (the GUI is not linked into `peregrine-tests`); checked with `--keys` scripts and screenshots only.
- Extract a single folder of a container (needs a `--prefix` option on `extract`).
- `resources` (MfResProvider) has no panel yet: PE resources are in the Summary; a Resources panel on the Metadata view
  pattern would be small.
- Members: expansions are forgotten when switching tabs; no sync from the listing cursor to the member row of a bundle.
- Graph / IL / decompiler panels for bytecode: T4 (the decompiler refuses bytecode functions).
- Real formats (class / dex / wasm / pyc / .NET / installers) were not available in this base: the panels were checked with
  zip containers, the module tables of the toy format and the built-in providers.
