# Emulator integer instructions (emu-alu, 2026-12-01)

Step 1 of the emulator sandbox (DESIGN.md §6.18, PLAN.md "Emulator sandbox"): every general-purpose integer
instruction the core (docs/notes/emu-core.md) left for the ALU group, with exact flags, each operand form checked
against the host CPU by the differential harness. For the integrator: fold "Decisions" / "Measured" into DESIGN.md
§12 / §14 and the CPUID list into the cpuid policy of §6.18.

## File map

| File | What |
|---|---|
| `src/emu/ops_alu.cpp` | adc sbb, shl shr sar rol ror rcl rcr, shld shrd, mul imul (1 / 2 / 3 operands) div idiv, xadd cmpxchg cmpxchg8b cmpxchg16b, cbw cwde cdqe cwd cdq cqo |
| `src/emu/ops_alu_bits.cpp` | bt bts btr btc, bsf bsr tzcnt lzcnt popcnt, bswap, movbe, crc32, adcx adox, lahf sahf, pushf / pushfq, popf / popfq, clc stc cmc cld std |
| `src/emu/ops_alu_bmi.cpp` | BMI1 / BMI2: andn bextr blsi blsmsk blsr bzhi pdep pext rorx sarx shlx shrx mulx |
| `tests/test_emu_alu.cpp` | 407 differential forms (every instruction x sizes 8 / 16 / 32 / 64 incl. ah..bh, register / memory / immediate / cl, lock forms), AMD-only undefined-result forms, unit tests (far / negative bit offsets, gs / addr32 operands, cmpxchg8b / 16b success paths and alignment, #DE, popf rules, CRC-32C check value, lock on a register) |
| `tests/emu_diff.h/.cpp` | +3 lines: `ED_OWN_UNDEF` (the form's `undef` is the whole undefined-flag mask; Zydis' table not applied) |

## Instructions and flag rules

All 8 / 16 / 32 / 64-bit forms, high-byte registers (ah ch dh bh) where encodable, `lock` on the memory forms
(trivially atomic: guest threads never run concurrently; `lock` on a register destination is rejected by Zydis'
decoder and becomes #UD, unit-tested). Memory operands that are read and written fault as writes (`EMU_OPF_RMW`).

- **adc / sbb**: core helpers with carry in.
- **Shifts / rotates**: count masked to 5 bits (6 for 64-bit). Masked count 0: no flags, no write, but a 32-bit
  register destination is still zero-extended (matches the host). shl / shr / sar set SF ZF PF CF, OF for count 1
  (shl: MSB(r) xor CF; shr: MSB(original); sar: 0); AF undefined (0 here). shl / shr of 8 / 16-bit operands by
  >= the width: result 0 (sar: all sign bits), CF undefined (shl / shr) — sar's CF is the sign. rol / ror change only
  CF / OF (CF = LSB / MSB of the result even when count mod width is 0). rcl / rcr rotate through CF over
  width + 1 bits, 8 / 16-bit counts mod 9 / 17; rcr's OF uses the value before the rotation.
- **shld / shrd**: SF ZF PF CF, OF on sign change (count 1), AF undefined. 16-bit counts 17..31 are undefined:
  we produce what AMD cores do (measured on the dev host): a 48-bit window dest:src:src (shld) / src:src:dest (shrd)
  and CF = 0. Checked by "emu-alu: undefined results as AMD cores produce them", which runs on AMD hosts only.
- **mul / imul**: one-operand forms write ax / dx:ax / edx:eax / rdx:rax; CF = OF = significant upper half
  (signed for imul); SF ZF PF undefined (set from the low half), AF = 0. 64-bit products via `unsigned __int128`.
- **div / idiv**: #DE (`EMU_EXC_DE`, a guest exception, rip at the instruction, nothing written) for a zero divisor
  or a quotient that does not fit (incl. INT_MIN / -1). 128 / 64 division by a 64-step restoring loop (no
  `__udivti3`: clang-cl links no compiler-rt). Flags undefined: left unchanged.
- **xadd**: memory first; register form writes the source (old destination) before the destination, so
  `xadd rax, rax` leaves the sum. **cmpxchg**: flags of `cmp acc, dest`; equal: dest = src (accumulator untouched);
  not equal: accumulator = dest (zero-extended at 32 bits), a register destination is not written (its upper half
  stays), a memory destination is written back unchanged (locked semantics). **cmpxchg8b / 16b**: only ZF; failure
  loads edx:eax / rdx:rax (32-bit halves zero-extend); cmpxchg16b needs 16-byte alignment (#GP otherwise).
- **bt / bts / btr / btc**: register / immediate offsets are masked to the operand; a memory operand with a
  register offset takes it signed and accesses the operand-sized word at `ea + (offset >> log2(bits)) * size`
  (16-bit offsets reach +-4 KiB, 64-bit ones anywhere; fault addresses match the host). CF = the bit; ZF unchanged,
  OF SF AF PF undefined (unchanged).
- **bsf / bsr**: zero source: ZF = 1 and the destination is not written (also not zero-extended: matches the host
  and AMD's documentation); CF OF SF AF PF undefined (unchanged). **tzcnt / lzcnt**: CF = (src == 0),
  ZF = (result == 0). **popcnt**: ZF = (src == 0), the other five cleared.
- **bswap**: 32 / 64; the undefined 16-bit form clears the 16-bit register (what Intel and AMD cores do; matches the
  host). **movbe**: memory forms 16 / 32 / 64. **crc32**: CRC-32C (polynomial 0x82F63B78 reflected, no inversion),
  r32 / r64 destination always written as 32 bits zero-extended; table built at compile time.
- **adcx / adox**: add with carry through CF / OF only, the other flags untouched.
- **lahf / sahf**: AH <-> SF ZF AF PF CF (bit 1 = 1 in lahf). **pushf(q)**: 16 / 64-bit image with RF and VM
  cleared. **popf(q)**: user-mode rules (CPL 3, IOPL 0): CF PF AF ZF SF TF DF OF NT AC ID load, IF / IOPL / VM /
  VIF / VIP keep their values, RF cleared, bit 1 forced; the 16-bit form changes the low word only.
- **BMI1 / BMI2**: andn (SF ZF, CF = OF = 0), bextr (ZF, CF = OF = 0; start / length from the control's two low
  bytes, saturating), blsi (CF = src != 0), blsmsk (CF = src == 0, ZF = 0), blsr (CF = src == 0), bzhi
  (CF = index >= width), pdep / pext / rorx / sarx / shlx / shrx / mulx no flags; mulx with both destinations equal
  keeps the high half. 32-bit forms zero-extend.

## CPUID (for the flow / cpuid owner)

Implemented and verified against the host, so CPUID may report them (derive the bits from `emu_ops_has` so they
stay true): leaf 1 ECX: POPCNT (bit 23), MOVBE (22), SSE4.2's CRC32 needs the SSE4.2 bit (20, which also implies
the vector part); leaf 7 EBX: BMI1 (bit 3), BMI2 (8), ADX (19); leaf 0x80000001 ECX: LAHF/SAHF in 64-bit mode
(bit 0), ABM / LZCNT (bit 5). CMPXCHG16B is leaf 1 ECX bit 13, CMPXCHG8B leaf 1 EDX bit 8.

```c++
const bool bmi2 = emu_ops_has(emu_mnemonic_find("pdep")) && emu_ops_has(emu_mnemonic_find("mulx"));
```

## How to extend / test

- New integer instruction: a row in the matching `ops_alu*.cpp` table (aux = variant), handler per
  docs/notes/emu-core.md (read all, write memory, then registers / flags; flags through `emu_flags_*` /
  `emu_flags_put`).
- Differential forms: add to the tables in `tests/test_emu_alu.cpp` with `F("text", undefined-mask)` (per the SDM's
  "Flags Affected"; `FS` = rcx in [0, 32], for zero sources / small bit offsets / small counts). Each form runs 64
  states in the shared "emu: differential vs host" test and 1 000 in "emu-alu: differential vs host";
  `peregrine-tests --emu-diff N [seed]` for long runs.
- `ED_OWN_UNDEF`: Zydis' flag tables mark OF undefined for every shift / rotate count (and other coarse cases), so
  the ALU forms state their own mask; other groups can use it too.

## Decisions

- **Undefined flags are our own deterministic choice, masked in the tests per the SDM** (not "follow the host"):
  measured on the dev host (AMD Zen) the undefined bits differ from ours for mul / imul (SF ZF PF from other
  intermediate values), div / idiv (AMD sets fixed-looking patterns), shifts (AMD sets AF = 1), bsf / bsr / lzcnt /
  tzcnt (AMD clears / sets them), BMI1 AF / PF, rcr OF for counts > 1. Intel differs again; tests stay
  vendor-independent. Matching one vendor's undefined flags exactly is possible later per instruction if a sample
  depends on it (anti-emulation tricks).
- **Undefined results follow the dev host (AMD Zen)**: bswap r16 = 0, bsf / bsr with zero source leave the
  destination (no zero-extension), 16-bit shld / shrd with count > 16 as AMD (an earlier guess, Intel's
  dest:src:dest, failed against the host). The registered forms only exercise the first two (commonly reported as
  the same on Intel); the shld / shrd forms run on AMD hosts only.
- **bt with register offset** accesses the operand-sized word that holds the bit (SDM "may access" form), not an
  aligned dword: fault addresses match the host for 16 / 32 / 64-bit forms.
- **div 128 / 64** by a bit loop (64 steps) instead of `unsigned __int128` division (needs `__udivti3` from
  compiler-rt, not linked under clang-cl) or `_udiv128` (MSVC-only intrinsic).
- **TF / AC**: popf stores TF and AC, but single-step traps and alignment checks are not modelled (the run loop's
  part; see gaps).
- **Lock**: no handler checks `EMU_PFX_LOCK`; invalid lock uses never reach a handler (Zydis reports
  `ILLEGAL_LOCK` -> #UD).
- **Shared harness edit** limited to one flag (`ED_OWN_UNDEF`) and one line in `emu_diff.cpp`.

## Measured (2026-12-01, release, machine shared with ~15 agent builds)

- Differential harness: 547 registered forms (140 core + 407 ALU) x 10 000 random states (seed 424242) in 21 s,
  0 mismatches; also x 1 000 with seed 7 and the per-form defaults. The ALU deep test (407 forms x 1 000) takes
  ~1.6 s; the whole test suite still passes (820 919 checks).
- Strictness check: flipping the ROL count-1 OF formula makes all five `rol .., 1` forms fail (283-300 / 300), and a
  wrong cbw / cwde / cdqe result fails 300 / 300: the masks do not hide defined bits.

## Known gaps

- TF single-step trap after popf / an instruction with TF set, and #AC alignment checks with AC = 1, belong in the
  run loop (not modelled).
- Undefined flags differ from both vendors in places (above). Everything was verified on one AMD Zen host only;
  an Intel run of the tests is still to do (the masks follow the SDM, so only the undefined *results* above could
  differ there).
- `movnti` (SSE2 group, integer store) is left to the SSE part to avoid a duplicate row; AMD TBM (blcfill ...) and
  other AMD-only instructions not implemented.
- popf is unit-tested only (random stack data would set TF natively and trap inside the harness stub).
