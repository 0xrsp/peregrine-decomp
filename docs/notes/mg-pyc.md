# mg-pyc: Python bytecode (.pyc), MANAGED.md §3.8 T3 / M17 (pyc half)

Agent notes (2026-12-01). Everything is new files plus nothing shared: the format row, ISA row and providers
self-register. Status: **`dis` output is reproduced exactly** for every committed fixture (CPython 3.5 – 3.14, 49 pyc
files, 818 code objects: instruction stream, argreprs, labels, line numbers, exception tables, code object fields and
constant reprs) and for a 316-module stdlib corpus (31 705 code objects, 10 interpreters).

## 1. File map

| File | What |
|---|---|
| `src/fmt/python/pyc.h` | Public API: magic ↔ version, header size / rebuild (`py_pyc_header_build`, `py_pyc_header_from_magic`), `py_version_parse`, `py_pyc_detect`, `py_dis_text` |
| `src/fmt/python/marshal.h/.cpp` | marshal reader: every type code (0 – 5, Py2 + Py3), FLAG_REF order, Py2 string refs, code objects per version (2.x / 3.0–3.7 / 3.8–3.10 / 3.11+ layouts, 3.11+ varnames / cellvars / freevars synthesized from localsplus) into flat tables (`PyObj`, `items`, `PyCode`) |
| `src/fmt/python/pyc_internal.h` | Shared internals: generated table types (`PyOpRow`, `PyOpTable`, `PyMagicRow`), `PyOut` text sink, repr, line / exception tables, `PyIns` decoding, labels, `PyFile` / `PyModuleInfo` (VmModule.user) |
| `src/fmt/python/pyc_opcodes.inc` | **Generated** (committed): 16 opcode tables (2.7, 3.0 – 3.14), cmp_op / BINARY_OP / intrinsic / common-constant / special-method / function-flag name lists, 228 magic numbers with version + release tag, str.isprintable() ranges (Unicode 16) |
| `src/fmt/python/pyc_version.cpp` | Table lookups, magic → version (exact / pre-release / unknown-in-range), header build / detect, `PyOut` |
| `src/fmt/python/pyc_repr.cpp` | CPython `repr()`: shortest round-trip floats ('r' format), complex, unicode_repr (quote choice, escapes, printable table), bytes, big ints (base 2^15 → decimal), tuples / lists / sets / dicts / slices, code objects (`at 0x0`) |
| `src/fmt/python/pyc_code.cpp` | `dis` semantics per version: `py_decode` (_unpack_opargs: variable-length ≤ 3.5, wordcode, hidden caches, EXTENDED_ARG incl. 3.11+ signed wrap), `py_jump_target`, `py_argrepr`, `py_line_starts` (lnotab / 3.10 linetable / 3.11+ location table with co_lines merging), `py_exc_table`, labels, `py_dis_code` (Instruction._disassemble ≤ 3.12, Formatter 3.13+) |
| `src/fmt/python/pyc_format.cpp` | `VM_FORMAT_REGISTER` row "Python bytecode" (FMT_PYC, flat + bundle members `*.pyc`): code objects → VmMethods, str constants → literals, imports → VmRefs, 3.11+ handlers → VmEh, per-file EXTENDED_ARG / line / import tables, display override |
| `src/fmt/python/pyc_isa.cpp` | `ISA_REGISTER` row ISA_PYC: decode (flow, jump targets, refs to string constants / nested code / import slots), dis-style tokens with `# line N` comments, `op_name` |
| `src/fmt/python/pyc_meta.cpp` | Manifest section "Python" + metadata tables `code`, `consts`, `exceptions`, `dis` |
| `tools/pyc/gen_pyc_opcodes.py` + `opcode_dump.py` | Generator of `pyc_opcodes.inc` (see §3) |
| `tools/pyc/gen_stdlib_corpus.py` | Stdlib ground truth into `%PEREGRINE_CORPUS%/python/stdlib/<X.Y>/` (uses `tools/managed_fixtures/py_dump.py`) |
| `tests/test_pyc.cpp` | Exact comparison vs `.insns.txt` / `.dis.txt` (fixtures + stdlib corpus) |
| `tests/test_pyc_marshal.cpp` | 241 marshal blobs vs `marshal.loads`, malformed input, magic / header API |
| `tests/test_pyc_load.cpp` | Program / analysis / listing, bundle (mixed versions, rebuilt header), hand-made 2.7 pyc, 4 fuzz targets |

## 2. Using it

- `peregrine-cli info|funcs|disasm|xrefs|strings|imports x.pyc`; `manifest x.pyc` (Python version, magic, PEP 552
  invalidation mode, source mtime / size or hash, imports); `metadata x.pyc --table code|consts|exceptions|dis`
  (`dis` = CPython's exact `dis` text of every code object, `--filter` works).
- Functions: one per code object, named by qualname (co_qualname 3.11+, rebuilt with `.<locals>.` before), bundle
  members prefixed `module:` (`app.util:Cls.method`); nested code objects have `VmMethod.parent`. Listing:
  `LOAD_CONST 3 (walrus)` (nested code → clickable function), `POP_JUMP_IF_FALSE 15 (to loc_11F)`,
  `LOAD_CONST 2 ('n=')` with a string xref, `IMPORT_FROM 5 (OrderedDict)` with an import-slot xref, `# line 7`.
- **For the PyInstaller / PYZ agent (mg-pywrap)**: PYZ / CArchive members are marshal data without a header. Give
  them their header back and name them `*.pyc`; the bundle loader then takes them (row `bundle_member` = `*.pyc`):
  ```cpp
  #include "fmt/python/pyc.h"
  u8 hdr[16];
  u32 n = py_pyc_header_from_magic(pyz_magic, hdr, sizeof(hdr));       // the 4 bytes after "PYZ\0" / in the cookie
  if (!n) n = py_pyc_header_build(py_version_parse("python312.dll"), hdr, sizeof(hdr));   // from the bundled DLL name
  // member bytes = hdr[0..n) + marshal data
  ```
  `py_version_for_magic(magic, &exact)` names the Python version for the "Contains:" line. Module names come from
  member paths (`pkg/sub/mod.pyc` → `pkg.sub.mod`, `__pycache__/x.cpython-312.pyc` → `x`); a member whose module name
  contains `__main__` (or a single member) becomes the image entry.
- Adding a CPython version: install it in `.toolchains` (uv), run
  `python -I tools/pyc/gen_pyc_opcodes.py [--toolchains DIR] [--cache DIR]` (the newest interpreter's
  `pycore_magic_number.h` gives the magic history), regenerate the fixtures (`gen_managed_fixtures.ps1 -Only python`)
  and, if `dis` changed its text, adjust `py_argrepr` / `py_dis_code` (version checks are `ver >= 0x030D` style).

## 3. Decisions (with reasons)

1. **Opcode tables generated from each interpreter itself** (`opcode`, `dis`, `_opcode_metadata` via
   `opcode_dump.py`, run with `-I`), for 2.7 / 3.0 – 3.4 (no interpreters) from `Lib/opcode.py` of the release tag,
   downloaded once and **parsed as text, never executed**. Downloaded sources are not committed (only the generated
   `.inc`). Per opcode: name, argument kind (const / name / jabs / jrel / local / free / compare / nargs), has-arg,
   backward-jump flag, inline cache count, flow class, and a "special" id for the few opcodes whose argrepr is
   computed (LOAD_GLOBAL, BINARY_OP, FORMAT_VALUE …).
2. **Magic table from CPython's own history** (`Include/internal/pycore_magic_number.h` of 3.14: 2.x and 3.x, 228
   magics with release tags). A pre-release magic decodes with its version's final table and a warning; an unlisted
   3.x magic maps by range (3.11+: `2900 + 50 * minor`), newer than 3.14 → the 3.14 table + warning; 1.x → unsupported.
   Detection requires `\r\n`, a known / in-range magic, PEP 552 flags ≤ 3 (3.7+) and a code-object type byte.
3. **Exactness target = `dis` of the version that wrote the file**, including its quirks: 3.5 `findlabels` ignores
   EXTENDED_ARG; 3.5 – 3.9 show no argrepr for absolute jumps; 3.6 – 3.9 keep a pending EXTENDED_ARG across no-arg
   opcodes; 3.11 resolves only LOAD_CONST (not KW_NAMES); 3.11 / 3.12 backward jumps by substring
   (`POP_JUMP_BACKWARD_IF_*`); 3.12 jump targets add caches; 3.13+ labels (get_instructions numbers jump targets only,
   Bytecode.dis also exception start / end / target); "NULL + x" (3.11 / 3.12) vs "x + NULL" (3.13+); 3.7+ grow the
   line / offset columns; 3.4 / 3.5 "N positional, M keyword pair". 2.7 / 3.0 – 3.3 have no `Instruction` API: their
   text uses the 3.4 / 3.5 layout (no ground truth exists; one hand-made 2.7 pyc is tested).
4. **EXTENDED_ARG is its own instruction** (as dis shows it from 3.6; 3.5 too); the value it carries into the next
   instruction is precomputed per file at load (`PyFile.ext`, sorted by rva) so the stateless ISA decoder stays exact
   — scanning backwards is ambiguous for variable-length ≤ 3.5 code.
5. **Inline CACHE entries are part of the instruction before them** (`VmInsn.len` = 2 + 2·caches; hidden like dis).
   `Insn.mnemonic` = table index << 8 | opcode so `op_name` works without the version.
6. **Flow**: RETURN_* = ret, RAISE_VARARGS / RERAISE = trap, the unconditional jump family = jmp, every other jump-kind
   opcode (POP_JUMP_IF_*, FOR_ITER, SEND, SETUP_* before 3.11) = conditional so handlers / loop exits become blocks;
   END_ASYNC_FOR (3.14 "from") = no flow; BREAK_LOOP = indirect (target only known from the block stack); a target
   outside the code object degrades to indirect / fall-through. 3.11+ exception-table entries become VmEh clauses.
   No CFG beyond that (MANAGED.md: branch labels only).
7. **frozenset constants print in marshal order** (= iteration order in the writer's process). CPython prints them
   in hash order of the reading process, which for strings depends on the hash seed — not a property of the file;
   the corpus test compares frozenset contents order-insensitively (int-only sets in the fixtures match exactly).
8. **Marshal object table**: flat ids, contiguous child lists, strings / bytes / long digits referenced by offset into
   the member (the code bytes literally are the methods' code, so no copies). `PyFile.m.data` is stale after
   `vm_module_finish` grows `Image.mem` — always go through `py_file_marshal(f, img)` (that bug was found by `disasm`).
   Recursion cap 1000 (CPython 2000), object cap = input size; a reference to a code object / frozenset still being
   read is rejected like CPython, references to tuples / lists being read are allowed (cycles; repr caps depth 300).
9. **Strings**: str constants (also nested in constant tuples / frozensets; Python 2 `str`) are literals (UTF-8);
   names / varnames are not (they are identifiers). Ints > 1000 15-bit digits print as `<int of N bits>` (CPython
   refuses str() beyond 4300 digits; the conversion is quadratic).
10. **Imports** come from IMPORT_NAME / IMPORT_FROM operands (level from the preceding LOAD_CONST / LOAD_SMALL_INT:
    `from .. import parent` → `..parent`), one VmRef per (module, name) with an import slot; the display override
    joins `scope.name` without doubling the dot of relative scopes.
11. **No VmTypes for class bodies**: a class body's methods are not contiguous in the method table (nested functions
    interleave), and Python classes are code objects anyway; `classes` stays empty for pyc.
12. **Metadata `dis` table** prints CPython's dis text per code object (one row per line, built on first use, 4 MiB
    cap) — the exact output users compare against `python -m dis`.

## 4. Measured (2026-12-01, release, shared 16-thread machine)

- Fixtures: 49 pyc (3.5 – 3.14), 818 code objects: insns / header / dis all exact; test ~0.3 s.
- Stdlib corpus (`gen_stdlib_corpus.py`, 36 large modules per version; 3.5 – 3.7 compile the 3.8 sources their
  grammar accepts: 16 / 26 / 26): 316 files, 31 705 code objects, 0 differences; 171 MB of ground truth in
  `.corpus/python/stdlib`, generation 1 m 45 s, test 1.9 s.
- marshal: 241 blobs (3.5 / 3.11 / 3.14 × formats 0 – 5) identical to `marshal.loads` (shown via py_marshal's `show`).
- `_pydecimal.pyc` (3.14, 230 KB): 266 functions, 15 623 instructions, 2 082 blocks, 473 literals; `info` total
  3.6 ms (load 1.2 ms); `metadata --table dis` (18 702 lines) 0.10 s; `disasm` of everything 0.14 s.
- `peregrine-tests` (release, with corpus): 409 546 checks, 0 failed, 42 s. `--fuzz 1500 77`: 0 crashes (all targets
  incl. the 4 pyc ones: 3.12, 3.14, 3.5, hand-made 2.7), 87 s.

## 5. Known gaps / left

- No ground truth for 2.7 / 3.0 – 3.4 (no interpreters): tables are generated from their `opcode.py`, the code object
  layouts follow marshal.c, the dis text uses the 3.4 / 3.5 layout (2.7's own `dis` prints differently).
  Python ≤ 2.6 pycs load with the 2.7 table only when their magic is in the 2.x list (warning), 1.x is rejected.
- frozenset order (decision 7); `dis` of a pyc whose frozensets hold strings differs in element order from a CPython
  run with a different hash seed (as two CPython runs do).
- Pre-release magics decode with the final table of their version (opcode numbering changed during alphas).
- No class model (decision 11), no CFG beyond branch labels, no decompilation (MANAGED.md: not planned).
- `show_caches` / adaptive (specialized) bytecode views of dis are not reproduced (pycs never contain them).
- Python 3.14 positions (`show_positions`) are not shown; the location table is only used for line numbers.
