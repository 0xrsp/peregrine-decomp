---
name: peregrine
description: Reverse-engineer x86/x86-64 binaries (PE, ELF, Mach-O, COFF, raw/firmware), managed bytecode (.NET, Java, Android DEX/APK, WebAssembly, Python .pyc), installers/wrappers, and emulate x64 functions or Windows programs using Peregrine via its MCP server or CLI.
---

# Peregrine Binary Analysis & Reverse Engineering

Use Peregrine (`peregrine-cli.exe`) to inspect, disassemble, decompile, search, annotate, patch, diff, and emulate binaries through its built-in MCP server (129 tools) or CLI.

- **Full machine-readable tool schemas:** `references/tools.json` (generated directly from `peregrine-cli.exe mcp`)
- **MCP client configuration templates:** `references/mcp-configs.json`

## 1. Connecting to Peregrine

Register `peregrine-cli.exe` as a **stdio MCP server**:

- **Standalone (default):** `peregrine-cli.exe mcp` — call `open_binary` to load a target.
- **Preloaded binary / DB / project:** `peregrine-cli.exe mcp <path>` — target is open immediately.
- **Live GUI session:** `peregrine-cli.exe mcp --attach [pid]` — bridges stdio to a running `peregrine.exe` window over `\\.\pipe\peregrine-mcp-<pid>`. Agent edits appear live in the GUI and are undoable with `Ctrl+Z`.
- **CLI fallback (no MCP client):** `peregrine-cli.exe <command> <file> [args] [--json]`. Run `peregrine-cli.exe help [command]` for CLI syntax. Note that MCP names use underscores (`list_functions`, `emu_call`) while some CLI commands use short names or hyphens (`funcs`, `emu-call`); interactive emulator session tools (`emu_start` ... `emu_close`) are MCP-only.

## 2. Core Rules & Conventions

1. **Open a binary first:** If no program is loaded, call `open_binary` with `path` (supports executables, DLLs, `.so`, `.dylib`, `.obj`/`.lib`, `.pgdb`, `.pgproj`, managed modules, and containers).
   - For archives, fat Mach-O, APKs, or installers, inspect with `list_members` first and pass `member` (use `!` for nested containers, e.g. `app.xapk!base.apk!classes.dex`).
   - For raw blobs / firmware, pass `format: "raw"`, `arch` (`x86-16`, `x86`, `x64`), `base`, and `entry`.
   - For Unity IL2CPP, pass `metadata` if `global-metadata.dat` is not next to `GameAssembly.dll` / `libil2cpp.so`.
2. **Addresses:** Pass hex virtual addresses as strings (`"0x140001000"` or `"140001000"`) or symbol names (exports, imports, `sub_<va>`, `loc_<va>`, user names). Always treat addresses as strings, never JS numbers.
3. **Output format & paging:**
   - Default output is compact text sized for LLM context budgets. Pass `json: true` to **any** tool to get structured JSON (`structuredContent` + JSON text).
   - List and search tools page via `cursor` and `limit` (MCP defaults to `limit: 100` and caps page size). Always check for `next_cursor` and narrow queries with `filter` / `from` / `to` / `scope` before paging through large tables.
4. **Annotations, undo & saving:**
   - All edits (`rename`, `rename_variable`, `set_comment`, `set_function_type`, `define_type`, `apply_type`, `define`, `create_function`, `patch*`, etc.) are tagged `source=agent`, grouped in the undo log (`history`, `undo`, `redo`), and re-run affected analysis automatically.
   - Call `save` to flush edits to the `.pgdb` database (standalone MCP also saves dirty databases on clean exit or before switching files via `open_binary` / `open_program`).

## 3. Recommended Workflows

### A. Triage & Orientation
1. `open_binary` -> `program_info` (format, arch, entry, sections, timings, counts).
2. `manifest` (module metadata, versions, dependencies, embedded payloads) and `list_segments`.
3. `list_imports`, `list_exports`, `list_dynamic_imports` (finds `LoadLibrary`/`GetProcAddress`/`dlsym` and export-name hashes like `lazy_importer`, Metasploit, SysWhispers, HashDB).
4. `list_strings` (with `filter`) or `search_strings`, plus `list_crypto` and `list_syscalls` for quick signal.

### B. Function Analysis & Decompilation
1. Locate targets with `list_functions(filter=...)`, `search_names`, or `xrefs(address=...)`.
2. Inspect structure with `get_function`, `get_callers`, `get_callees`, `get_callgraph`, or `get_proximity`.
3. Decompile with `decompile(address=...)`:
   - Use `inline: "small"` or `"none"` to adjust helper inlining.
   - Use `il: "lifted"`, `"ssa"`, or `"final"` (or `get_il`) to inspect IR when C output looks suspicious.
   - Use `project: true` to resolve cross-binary names in a `.pgproj`.
4. Check exact instructions when needed: `disassemble(address=..., func=true)`, `get_cfg`, `get_frame`, `get_eh`, `read_bytes`, `show_data`.
5. For debug-info binaries, inspect `pdb_info`, `get_locals`, `get_inlines`, and `source_lines`.
6. For C++ binaries, inspect `list_classes`, `class_info`, `list_vtables`, and synthesize structs with `rtti_types`.

### C. Refining & Annotating Analysis
1. Add types via `define_type` or `parse_header` (bundled Win32 / UCRT / POSIX / UEFI / Darwin libraries are already available via `list_types` / `get_type` / `get_prototype`).
2. Apply prototypes and data types: `set_function_type`, `apply_type`, `set_stack_var`, `set_equate`.
3. Fix disassembly boundaries if needed: `define` (`code`/`data`/`string`/`undefine`), `create_function`, `delete_function`, `set_function_end`.
4. Label findings: `rename`, `rename_variable`, `set_comment` (`kind`: `eol`, `pre`, `func`, or `decomp`), `bookmark`, `tag`, `set_inline`.
5. Persist with `save` (or export via `export_pseudo_c`, `export_listing`, `export_c_header`, `export_json`, `export_binexport`).

### D. Containers, Installers & Managed Formats
- **Inspect / unpack containers:** `list_members(path=...)` (works on archives, zip, fat Mach-O, PyInstaller, py2exe, cx_Freeze, Nuitka, NSIS, Inno Setup, MSI/CAB/MSIX, Node SEA/pkg/Bun/Deno/asar, APK/XAPK, firmware) -> `open_binary(path, member=...)` or `extract_members(path, out=...)`.
- **Managed metadata:** `manifest`, `metadata(table=...)`, `list_classes`, `list_resources`, `android_xml`, `il2cpp_info`, `runtime_metadata` (NativeAOT / GraalVM).

### E. Emulation & Unpacking (x86-64 Sandbox)
Nothing executes on the host CPU or host OS.

- **Single function (string decryption, hash calculation, indirect jump resolution):**
  Use `emu_call(function=..., args=..., stub=..., unhooked=...)`.
  - `args` syntax (comma-separated): hex/decimal integers, symbol names/addresses, `buf:N` (zeroed N-byte buffer), `str:text`, `wstr:text` (UTF-16LE), `hex:00112233` (escape literal commas as `\,`).
  - `stub` syntax: `name=value`, `dll!name=value`, `#ordinal=value`, or `func_or_va=value`.
  - Inspect memory layout with `emu_regions` or trace execution with `emu_trace`.
- **Whole Windows x64 executable in sandbox:**
  Use `emu_run(report=true, trace="api", ...)` — runs real system DLLs on emulated syscalls with virtual FS, registry, and network (`sinkhole`, `net_reply`).
- **Interactive debugging / unpacking session (MCP-only, one session per open program):**
  1. Start with `emu_start(function=...)` (single function) or `emu_start_process(...)` (full sandboxed process).
  2. Control execution: `emu_bp`, `emu_continue`, `emu_run_to`, `emu_step`, `emu_step_over`, `emu_step_out`, `emu_snapshot`.
  3. Inspect & modify state: `emu_state`, `emu_read`, `emu_write`, `emu_set_reg`, `emu_calls`, `emu_console`, `emu_coverage`.
  4. Feed results back into static analysis:
     - `emu_apply_targets` adds functions/code/comments for resolved indirect calls & jumps.
     - `emu_dump(address=...)` dumps unpacked guest memory as a PE file and adds it to the project.
  5. Clean up with `emu_close`.

### F. Patching, Diffing & Multi-Binary Projects
- **Patching:** Verify encoding with `assemble`, apply via `patch` (`asm: true` for Intel syntax separated by `;`, or hex bytes), `patch_nop`, `patch_invert`, `patch_always`, `patch_never`, `patch_revert`, inspect with `list_patches`, write binary with `export_patched`.
- **Diffing & similarity:** `diff`, `diff_function`, `port_annotations`, `corpus`.
- **Multi-binary projects (`.pgproj`):** `project_create`, `project_add`, `project_remove`, `project_list`, `list_programs`, `open_program`, `resolve_import`, `xrefs(project=true)`.

## 4. Tool Index (129 Tools)

Consult `references/tools.json` for exact parameter names, types, required fields, and annotations.

| Category | Tools |
|---|---|
| **Session & Program** | `open_binary`, `program_info`, `manifest`, `list_segments`, `read_bytes`, `pdb_info`, `demangle`, `signatures`, `apply_sigs` |
| **Containers & Managed** | `list_members`, `extract_members`, `metadata`, `list_resources`, `android_xml`, `il2cpp_info`, `runtime_metadata` |
| **Lists & Discovery** | `list_functions`, `list_imports`, `list_exports`, `list_dynamic_imports`, `list_strings`, `list_names`, `list_classes`, `class_info`, `list_vtables`, `list_crypto`, `list_switches`, `list_syscalls`, `list_overlaps`, `list_annotations`, `list_patches` |
| **Search** | `search_bytes`, `search_text`, `search_regex`, `search_strings`, `search_names`, `search_scalar`, `search_insn` |
| **Code, IR & Graphs** | `get_function`, `disassemble`, `decompile`, `get_il`, `get_cfg`, `xrefs`, `get_callers`, `get_callees`, `get_callgraph`, `get_proximity`, `get_frame`, `get_eh`, `get_locals`, `get_inlines`, `source_lines`, `show_data` |
| **Types & Equates** | `list_types`, `get_type`, `get_prototype`, `define_type`, `parse_header`, `apply_type`, `rtti_types`, `list_equates`, `set_equate`, `typelib_export` |
| **Editing & Undo** | `rename`, `rename_variable`, `set_comment`, `bookmark`, `tag`, `set_function_type`, `set_stack_var`, `set_inline`, `define`, `create_function`, `delete_function`, `set_function_end`, `import_symbols`, `undo`, `redo`, `history` |
| **Patching** | `assemble`, `patch`, `patch_nop`, `patch_invert`, `patch_always`, `patch_never`, `patch_revert` |
| **Emulator (One-Shot)** | `emu_call`, `emu_trace`, `emu_regions`, `emu_run` |
| **Emulator (Session)** | `emu_start`, `emu_start_process`, `emu_state`, `emu_bp`, `emu_continue`, `emu_run_to`, `emu_step`, `emu_step_over`, `emu_step_out`, `emu_read`, `emu_write`, `emu_set_reg`, `emu_calls`, `emu_console`, `emu_coverage`, `emu_snapshot`, `emu_apply_targets`, `emu_dump`, `emu_close` |
| **Database & Export** | `save`, `oplog`, `export_listing`, `export_pseudo_c`, `export_c_header`, `export_json`, `export_binexport`, `export_patched` |
| **Projects & Diffing** | `project_create`, `project_add`, `project_remove`, `project_list`, `list_programs`, `open_program`, `resolve_import`, `diff`, `diff_function`, `port_annotations`, `corpus` |

## 5. Keeping `tools.json` Up to Date

When Peregrine commands are added or changed, regenerate the schema dump from the repo root:

```powershell
powershell -File tools/gen_mcp_schema.ps1
powershell -File tools/gen_mcp_schema.ps1 -Check
```
