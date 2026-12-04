# Future Plan: Unified Own ISA Engine (`pgisa`) — Replacing Zydis & VIXL Together

## 1. Why Build Our Own Unified Encoder + Decoder Library?

Today Peregrine uses two separate third-party instruction libraries:
- **Zydis** (`third_party/zydis/`) for x86-16 / x86-32 / x86-64 decoding, formatting, and encoding (plus our own hot-path bypass `src/arch/x86_fast.cpp` because Zydis's generic decode/format dominated 25–40% of `an:prepare`, `an:xrefs`, and `export-listing` CPU time).
- **ARM VIXL** (`third_party/vixl/`) for AArch64 (A64) and AArch32 (A32 + T32/Thumb-2) decoding, disassembling, and assembling (which pulls in C++ `std::unordered_map`, `std::string`, `<iostream>`/`<iomanip>`, virtual visitor dispatch, and heap allocations inside its disassemblers).

Building one self-contained, zero-dependency, data-oriented C/C++ ISA engine (**`pgisa`**) covering **x86-16, x86-32, x86-64, ARM32 (A32), Thumb / Thumb-2 (T32), and ARM64 (A64)** solves all of these at once:
1. **Zero third-party ISA dependencies**: removes both `third_party/zydis/` and `third_party/vixl/`, eliminating C++ STL/iostream/virtual-dispatch overhead in hot analysis & disassembly loops.
2. **One flat, POD data model**: uniform `PgInsn` / `PgOp` / `PgReg` / `PgMeta` records (stack-allocated, zero heap allocations, thread-safe by construction with zero `thread_local` disassembler objects).
3. **First-class speed by design**:
   - **Tier 0 (Fast Flow/Summary Decode)**: direct lookup tables producing Peregrine's 16-byte `Insn` (`len`, `flow`, `mnemonic`, `target`, `mem_access`) in ~5–12 ns/insn — subsuming `x86_fast.cpp` into the generated engine for *all* architectures.
   - **Tier 1 (Full Structured Decode)**: exact operand trees, implicit register/flag read-write masks, shift/extend/predicate/lane details, and CPU feature sets for PIR lifting, VSA, emulation, and diffing.
   - **Tier 2 (Direct Tokenized Formatter)**: emits `VmTokBuf` (syntax-highlighted tokens + clickable symbolized `VT_ADDR` refs) or plain UTF-8 text directly without building intermediate `std::string`/`std::ostringstream` buffers.
   - **Tier 3 (Encoder + Assembler + Branch Relaxation)**: encodes from `PgInsn` (for patching, quick patches, recompiler stubs, and assembler) AND parses Intel x86 syntax + UAL ARM/AArch64 syntax into `PgInsn`, with multi-pass branch/literal-pool relaxation.
4. **Guaranteed semantic fidelity**: we can differentially fuzz and exhaustively verify every instruction against **both** Zydis / VIXL (before removing them) and LLVM (`llvm-mc` / `llvm-objdump`) across every encoding space.

---

## 2. Architecture of `pgisa`

```
tools/isa_gen/                  # Offline Python generator (build-time / checked-in tables)
  specs/
    x86.spec                    # Derived from Intel XED / SDM + AMD APM + APX/AVX-512/AMX tables
    arm64.spec                  # Derived from Arm Architecture Exploration Tools (A64 XML/JSON ASL)
    arm32.spec                  # Derived from Arm A32 / T32 XML/JSON specs (incl. VFPv3/NEON)
  gen_tables.py                 # Generates compact static C++ decision trees, bit-masks & encode tables
  gen_tests.py                  # Generates exhaustive boundary & random corpus vectors

src/isa/                        # Self-contained library (no dependency on src/analysis or src/ir)
  pgisa.h                       # Public POD structs, enums, decode/format/encode APIs
  pgisa_regs.h                  # Flat register ids & properties (size, parent, sub-reg offset, class)
  pgisa_x86_dec.cpp             # Generated + hand-tuned x86-16/32/64 decoder (Tier 0 + Tier 1)
  pgisa_x86_enc.cpp             # x86-16/32/64 encoder (prefix/REX/VEX/EVEX/ModRM/SIB/disp/imm)
  pgisa_x86_fmt.cpp             # Direct Intel-syntax text + VmTokBuf formatter
  pgisa_arm64_dec.cpp           # Generated A64 decision-tree decoder (Tier 0 + Tier 1, incl. SVE/PAC/BTI/LSE)
  pgisa_arm64_enc.cpp           # A64 encoder (bitmask imm, FP8 imm, PC-rel fixup descriptors)
  pgisa_arm64_fmt.cpp           # Direct UAL text + VmTokBuf formatter (aliases: MOV/CMP/LSL/CSET/...)
  pgisa_arm32_dec.cpp           # Generated A32 + T16/T32 decoder (incl. IT block state, VFP/NEON)
  pgisa_arm32_enc.cpp           # A32 + T16/T32 encoder (ThumbExpandImm, 16-vs-32 narrowing)
  pgisa_arm32_fmt.cpp           # Direct UAL text + VmTokBuf formatter
  pgisa_asm.cpp                 # Unified text assembler frontend (Intel x86 + UAL ARM32/ARM64)
  generated/                    # Compact static tables (.inc, compressed bit-trie / perfect hash)
```

### 2.1 Public Data Model (`src/isa/pgisa.h`)
- **`PgArch`**: `PG_X86_16, PG_X86_32, PG_X86_64, PG_ARM32, PG_THUMB, PG_ARM64`
- **`PgInsn`** (~96–128 bytes POD, zero pointers/allocations):
  - `u16 op` (per-arch dense mnemonic enum — fits directly into Peregrine's `Insn.mnemonic`!)
  - `u8 arch, len, flow, cond, nops, flags` (`setflags`, `rep`, `lock`, `writeback`, `is_fp`, `is_vec`, `target_thumb`, `it_state`)
  - `u8 mem_size, mem_access` (`MEM_NONE / READ / WRITE / RW / OFFSET`)
  - `u64 target` (resolved PC-relative VA when applicable, or `~0ull`)
  - `u64 reg_read_mask, reg_write_mask` (fast precomputed bitmasks for liveness, `x86_code`, `arm64_code`, `calls.cpp`)
  - `u16 flag_read_mask, flag_write_mask` (exact CPU flag dependencies for lazy-flag PIR lifting & emulator!)
  - `PgOp ops[6]` (reg + width + sub-offset, imm64, fimm64, mem `{ base, index, scale, disp, seg, addr_mode, shift_kind, shift_amt }`, reglist, rel, sysreg, vec_arr/lane)
- **Fast-path API**:
  - `u32 pgisa_decode_fast(PgArch arch, const u8* buf, u32 avail, u64 va, u64 cs_base, Insn* out)` — directly populates Peregrine's 16-byte `Insn` with zero `PgInsn` materialization.
  - `bool pgisa_decode(PgArch arch, const u8* buf, u32 avail, u64 va, PgInsn* out, u32 flags)` — full decode.
  - `u32 pgisa_format(const PgInsn* in, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user)` & `pgisa_format_toks(...)`.
  - `u32 pgisa_encode(const PgInsn* in, u64 va, u8* out, u32 cap, PgFixup* fixup)` — encodes one instruction and optionally reports a PC-relative relocation/fixup slot for branch relaxation.

### 2.2 Table-Driven Decode Generation (Why It Beats Both Zydis & VIXL)
- **AArch64 (A64)**: Fixed 32-bit instructions with clean orthogonal bitmasks. Our offline generator (`tools/isa_gen/gen_tables.py`) reads Arm's official machine-readable A64 XML/JSON ISA specification (`ISA_A64_xml`) and compiles an optimal **minimal-depth mask-and-switch bit decision tree** (average 3–4 table lookups / branches per instruction, ~35–60 KB total static tables, zero `std::unordered_map`, zero heap). Alias rules (`MOV`/`CMP`/`TST`/`CSET`/`LSL`/`UBFX`...) are compiled straight into post-decode checks.
- **ARM32 (A32 + T32)**: Same generator consumes Arm's A32/T32 XML specification (`ISA_AArch32_xml`), producing separate A32 (32-bit), T16 (16-bit), and T32 (32-bit) decision trees plus clean `IT` state passed as an explicit 1-byte `u8 it_state` input/output parameter (stateless, thread-safe!).
- **x86-16 / x86-32 / x86-64**: Consumes structured x86 tables (Intel XED / SDM datafiles — Apache-2.0 for XED datafiles) to generate compact prefix + opcode-map (`0F`, `0F 38`, `0F 3A`, `VEX`, `EVEX`, `XOP`, `3DNow!`, `REX2`/APX) trie tables + ModRM/SIB decoders + implicit register/flag masks. Tier 0 (`pgisa_decode_fast`) is generated directly from the same tables so fast-path and full-path **cannot drift**.

---

## 3. Phased Migration & Verification Roadmap

| Phase | Deliverable | Verification Gate |
|---|---|---|
| **P0 — Seam & Spec Prep** | Ensure all Peregrine callers go through `src/arch/arch.h`, `src/arch/x86.h`, `src/arch/arm64.h`, `src/arch/arm32.h` (no direct Zydis/VIXL leakage outside `src/arch/` and `src/emu/`). Finalize `PgInsn` POD contract. | `test_odr`, grep confirms zero Zydis/VIXL headers in `analysis/`, `decomp/`, `app/`, `fmt/`. |
| **P1 — Generator + AArch64 (`pgisa_arm64`)** | Build `tools/isa_gen/` from Arm A64 XML; generate `pgisa_arm64_dec/enc/fmt`. | **Exhaustive 32-bit sweep**: test all $2^{32}$ 32-bit words (takes ~15 s on 16 threads!) or stratified equivalence against **VIXL** + **`llvm-objdump` / `llvm-mc`** — 0 mismatches on valid encodings, round-trip `decode -> encode -> decode` identity. |
| **P2 — ARM32 & Thumb-2 (`pgisa_arm32`)** | Generate A32 + T16 + T32 decoders, formatters, encoders + `IT` block handling. | Exhaustive 16-bit T16 sweep ($2^{16}$) + stratified A32/T32 differential suite vs **VIXL** + **`llvm-objdump` / `llvm-mc`** — 0 mismatches; swap `src/arch/arm32.*` & `src/arch/arm64.*` off VIXL -> **remove `third_party/vixl/`**. |
| **P3 — x86-16 / x86-32 / x86-64 Decoder + Formatter (`pgisa_x86_dec/fmt`)** | Generate complete x86-16/32/64 decoder (incl. SSE/AVX/AVX-512/AMX/APX), Tier 0 fast-path, and Intel-syntax formatter with exact flag/register masks. | Differential fuzzing (10M+ random & structured prefix/VEX/EVEX byte streams) + full System32/SysWOW64/fixture corpus comparison against **Zydis** (length, mnemonic, operands, flag masks, formatted text) — 0 diffs. |
| **P4 — x86 Encoder + Unified Assembler (`pgisa_x86_enc`, `pgisa_asm`)** | Replace Zydis encoder calls in `src/arch/asm.cpp` and add UAL ARM32/ARM64 assembly support for patching (`export/patch.cpp`, `crecompile.cpp`). | `asm: fixture round trip` (100% exact/same-text on all PE/ELF/Mach-O x86 + ARM fixtures) + differential check against `llvm-mc`. |
| **P5 — Emulator & Decompiler Cutover + Remove Zydis** | Migrate `src/ir/x86_code.cpp`, `src/ir/lift.cpp`, `src/emu/` from `ZydisMnemonic`/`ZydisRegister` to `PgInsn`/`PgReg`. Delete `third_party/zydis/` and `src/arch/x86_fast.cpp`. | Full `peregrine-tests.exe` (incl. emulator lockstep vs host CPU), `peregrine-cli bench --baseline` proving **0 output diffs** and equal-or-faster wall/CPU time, ASan/libFuzzer clean. |

---

## 4. Performance & Size Targets
- **Binary footprint**: `< 400 KB` compressed static tables for all 6 ISA modes combined (vs. Zydis + VIXL ~2.5 MB+ code/tables).
- **Decode speed**:
  - Tier 0 (`pgisa_decode_fast`): `>= 250M insns/s` on A64/A32, `>= 150M insns/s` on x86-64 (1T).
  - Tier 1 (`pgisa_decode`): `>= 80M insns/s` on A64, `>= 50M insns/s` on x86-64 (1T), zero heap allocations.
- **Formatting speed**: `>= 2x` faster than VIXL on ARM64/ARM32 and parity with `x86_fast` on x86-64.
- **Safety**: every decoder bounds-checks `avail`, never aborts or throws (`VIXL_CHECK`/`abort()` completely eliminated), and handles arbitrary untrusted/fuzzed byte streams cleanly.
