# Emulator SSE (emu-sse, 2026-12-01)

Legacy (non-VEX) SSE, SSE2, SSE3, SSSE3, SSE4.1 and SSE4.2 on xmm registers for the emulator core (DESIGN.md §6.18,
PLAN.md "Emulator sandbox" step 1), `ldmxcsr` / `stmxcsr`, `fxsave` / `fxrstor`, with a differential test for every
form against the host CPU. `crc32` / `popcnt` belong to emu-alu, `cpuid` / fences / prefetch to emu-flow. For the
integrator: fold "Decisions" into DESIGN.md §12, "Measured" into §14, "How it works" into §6.18.

## File map

| File | What |
|---|---|
| `src/emu/ops_sse.h` | Shared helpers: MXCSR bits, aligned / unaligned vector read / write (`SSE_RD`, `SSE_RDU`), imm8, movsd / cmpsd predicate |
| `src/emu/ops_sse_mov.cpp` | mov* (aps apd dqa dqu ups upd ss sd d q hps hpd lps lpd hlps lhps ddup sldup shdup), movnt* (ps pd dq dqa i), lddqu, movmskps / pd, pmovmskb, maskmovdqu, ldmxcsr, stmxcsr, emms, fxsave / fxrstor (+64) |
| `src/emu/ops_sse_int.cpp` | Packed integer / logical / shuffle / unpack / blend / insert / extract: one `op_vec` with an operation switch (aux) + ptest, pinsr*, pextr*, extractps |
| `src/emu/ops_sse_fp.cpp` | Floating point through the host SSE unit (below): add sub mul div min max sqrt rcp rsqrt (ps ss pd sd), hadd / hsub / addsub, cmp* (imm8 0..7), round* (imm8 0..15), cvt* (all xmm / GPR forms, truncating ones), comis / ucomis, dpps / dppd |
| `src/emu/ops_sse_str.cpp` | pcmpestri / pcmpestrm / pcmpistri / pcmpistrm, every imm8 mode (software, from the SDM's definition) |
| `src/emu/cpu.h` / `cpu.cpp` | +x87 / MMX state as fxsave stores it (`fcw fsw ftw fop fip fdp st[8][16]`), `fcw = 0x027F` on reset (Windows x64 threads; integration merge) |
| `tests/test_emu_sse.cpp` | 530 differential forms, pcmpXstrX vs host intrinsics for all 128 imm8 values with structured strings, fxsave / fxrstor, #XM, alignment, speed |
| `tests/emu_diff.h/.cpp` | +`ED_ALIGN16`, +`ED_MXCSR_EXC` (unmasked exceptions; compares MXCSR and XMM from the fault context after #XM), Windows' single-exception `STATUS_FLOAT_*` codes count as #XM |

## Instruction list

- **SSE**: movaps movups movss movhps movlps movhlps movlhps movmskps movntps addps/ss subps/ss mulps/ss divps/ss
  minps/ss maxps/ss sqrtps/ss rcpps/ss rsqrtps/ss cmpps/ss comiss ucomiss cvtsi2ss cvtss2si cvttss2si andps andnps
  orps xorps shufps unpcklps unpckhps ldmxcsr stmxcsr; the xmm forms of pavgb pavgw pextrw pinsrw pmaxsw pmaxub
  pminsw pminub pmovmskb pmulhuw psadbw.
- **SSE2**: every pd / sd counterpart, movapd movupd movhpd movlpd movmskpd movsd (xmm) cmpsd (xmm) comisd ucomisd,
  cvtdq2pd cvtdq2ps cvtpd2dq cvtpd2ps cvtps2dq cvtps2pd cvtsd2si cvtsd2ss cvtsi2sd cvtss2sd cvttpd2dq cvttps2dq
  cvttsd2si, movdqa movdqu movd movq movntdq movntpd movnti maskmovdqu, all packed integer ops on xmm (padd* psub*
  padds* paddus* psubs* psubus* pcmpeq* pcmpgt* pmullw pmulhw pmulhuw pmuludq pmaddwd psadbw pavg* pmin/pmax
  ub/sw, psll/psrl/psra by xmm / m128 / imm8, pslldq psrldq, packsswb packssdw packuswb, punpck*, pshufd pshufhw
  pshuflw, pand pandn por pxor, pextrw pinsrw).
- **SSE3**: addsubps/pd haddps/pd hsubps/pd lddqu movddup movshdup movsldup.
- **SSSE3**: pshufb palignr phadd(w d sw) phsub(w d sw) pmaddubsw pmulhrsw psign(b w d) pabs(b w d).
- **SSE4.1**: blendps blendpd blendvps blendvpd pblendvb pblendw dpps dppd extractps insertps movntdqa mpsadbw
  packusdw pcmpeqq pextrb/d/q pinsrb/d/q phminposuw pmax/pmin (sb sd ud uw) pmovsx* pmovzx* pmuldq pmulld ptest
  roundps/pd/ss/sd.
- **SSE4.2**: pcmpestri pcmpestrm pcmpistri pcmpistrm pcmpgtq.
- **Also**: pclmulqdq (cheap, software; reporting it in CPUID is emu-flow's call), emms (clears the tag word),
  fxsave / fxsave64 / fxrstor / fxrstor64.

Not implemented: MMX-register forms of any of these (paddb mm, pshufw, movq2dq, cvtpi2ps ...: decode with
`EMU_OPK_OTHER` operands and stop as unimplemented), x87, AVX / VEX (own mnemonics, no rows), AES-NI, SHA, SSE4a
(extrq / insertq / movntss / movntsd), monitor / mwait.

## How it works

- **Integer / data movement**: plain software on `EmuXmm` lanes. `op_vec(dst, src, imm)` covers everything shaped
  `dst = f(dst, src[, imm])` through one switch; adding an operation = one enum value + one case + one `VROW`.
- **Floating point runs on the host's SSE unit**: each guest FP instruction executes the same instruction register
  to register on the host (`h_ADDPS` ... generated from `FP_XX_LIST` / `HOST_*` macros), inside one asm statement
  that saves the host MXCSR, loads the guest's (rounding, DAZ, FTZ, masks; flags cleared), runs the instruction,
  stores the resulting MXCSR and restores the host's. The raised flags are ORed into the guest MXCSR. Memory sources
  are read first (alignment, faults) and passed in a register: same result. Imm8 forms (cmp*, round*) have one
  template instance per immediate.
- **Unmasked exceptions**: when the guest unmasks any exception, the host runs with the guest's masks inside an SEH
  `__try` (`host_guarded`, a separate noinline call so the fault is inside a call). A host #XM is caught, the MXCSR
  at the fault (its flags) goes into the guest MXCSR, the destination stays unchanged and the guest gets
  `EMU_EXC_XM` with `exc.code` = the flags. When every exception is masked (Windows' default) the host can't fault
  and no SEH frame is involved.
- **dpps / dppd** run as the hardware stages them: one packed multiply (unselected lanes multiply 0 * 0), then
  horizontal adds (`haddps` twice / `haddpd`). Each stage reports exceptions like the packed instruction; per-lane
  scalar decomposition got the flags of unmasked exceptions wrong (the diff test showed it).
- **Alignment**: legacy SSE 16-byte memory operands must be 16-byte aligned (#GP, before any page fault) except
  movups / movupd / movdqu / lddqu / pcmpXstrX (`SSE_RDU` / `unaligned`). Scalar and m64 / m32 / m16 forms never
  check. fxsave / fxrstor: 16-byte aligned area.
- **pcmpXstrX**: lengths from eax / edx (rax / rdx with REX.W, set at decode time by a row setup), |len| saturated
  to the element count, or the first zero element; BoolRes overrides per the SDM table (invalid needle element
  matches for equal-ordered, both-invalid matches for equal-each); polarity, index (lsb / msb, none = 16 / 8) or mask
  (bit mask / expanded) output; CF = result != 0, ZF / SF = operand 2 / operand 1 shorter than the element count,
  OF = result bit 0, AF = PF = 0.
- **fxsave / fxrstor**: the 64-bit format (fxsave64) stores FIP / FDP as 64-bit values, the plain format as 32-bit
  offsets with CS / DS selectors. Bytes 0..415 are written (FCW, FSW, abridged FTW, FOP, FIP, FDP, MXCSR, MXCSR_MASK
  = 0xFFFF, ST0-7 / MM0-7, XMM0-15), 416..511 are left alone (reserved / available to software). The whole 512-byte
  area must be writable before anything is written (`emu_mem_read_rmw` of 512 bytes, then the write). fxrstor #GPs
  on reserved MXCSR bits (bits 16..31) and leaves the state unchanged.
- **movsd / cmpsd** share their Zydis mnemonic with the string instructions: the SSE rows carry the predicate
  `emu_sse_has_xmm`, so the string rows (emu-flow) stay catch-alls without a conflict. **movnti** (a GPR store) is a
  predicate row too, in case the ALU group also registers it.

## How to extend

- New integer op: add `V_X` to the enum in `ops_sse_int.cpp`, a `case V_X:` in `compute`, and `VROW(MNEMONIC, X)`.
- New FP op `op xmm, xmm/mem`: add `X(NAME, "mnemonic")` to `FP_XX_LIST` in `ops_sse_fp.cpp` (generates the host
  function, the id and the row). Other shapes: `HOST_XXI` (imm8 template), `HOST_XG` / `HOST_GX` (GPR in / out),
  `HOST_CMPFLAGS`; call through `HOST_RUN(fn, &x, &y)`, which handles flags and #XM.
- Tests: add a form to `s_sse_forms` (`F` = float specials + random rounding / DAZ / FTZ + random exception masks,
  `A` = mostly-aligned m128). `peregrine-tests --emu-diff N [seed]` for long runs.

## Decisions

- **Host FP execution instead of a soft-float library**: results, flags, NaN rules, DAZ / FTZ, integer-indefinite
  conversions and the rcp / rsqrt approximations match the host bit for bit by construction (the task: "match host
  results: the differential test decides"). Cost: rcpps / rsqrtps results are CPU-vendor specific (Intel and AMD
  tables differ), so a trace recorded on one vendor can diverge on the other at those two instructions; everything
  else is IEEE-exact and identical on every x86-64 host. Only fixed host instructions run on guest data, never guest
  code. If cross-vendor determinism becomes a requirement, replace `h_RCP*` / `h_RSQRT*` with a table model of one
  vendor.
- **Unmasked exceptions via a guarded host run (SEH), not a software model**: the SDM's per-element rules for
  unmasked #O / #U / #P (an exact tiny result raises #U only when unmasked, an unmasked #U / #O hides that element's
  #P, pre-computation exceptions suppress post-computation ones) are subtle; letting the host CPU fault gives exactly
  what hardware reports. The fault happens on the host thread: a debugger attached to Peregrine sees a first-chance
  float exception, and vectored handlers installed in the host process are called before our `__except` (the diff
  harness's VEH ignores addresses outside its stub). Only when the guest unmasks exceptions (Windows never does by
  default). Host MXCSR is restored in the handler.
- **asm, not intrinsics + `_mm_setcsr`**: compilers treat FP intrinsics as pure and may move them across `ldmxcsr`;
  one asm statement pins the order. Outputs written before the final `stmxcsr` are early-clobber (`=&r`): a plain
  `=r` output was allocated to the register holding the MXCSR slot's address and the `stmxcsr` wrote through the
  clobbered pointer (found by the diff test on comiss).
- **x87 / MMX state minimal**: `EmuCpu` gained the fxsave fields (control / status / tag / opcode / pointers / 8 raw
  80-bit registers) so fxsave / fxrstor round-trip a CONTEXT's FltSave (RtlCaptureContext / NtContinue use them);
  no x87 / MMX instruction uses it yet. Reset FCW = 0x037F (FNINIT); the Windows personality should set 0x027F for
  new threads (Windows x64 default). Appending these fields grows `EmuCpu` by 160 bytes (thread switches copy it).
- **MXCSR_MASK = 0xFFFF** (DAZ supported, no AMD misaligned-exception bit): ldmxcsr / fxrstor #GP on bits 16..31.
- **MMX forms unimplemented**: no MMX state machine; 64-bit Windows code doesn't use MMX (the ABI marks it volatile
  and compilers don't emit it). They stop as unimplemented instead of executing wrongly.
- **pclmulqdq implemented** although it's not SSE4.2 (separate CPUID bit): cheap and used by crypto / CRC code;
  CPUID policy is emu-flow's.
- **maskmovdqu** accesses only the span between the first and last selected byte (RMW of that span: unselected bytes
  inside it are rewritten with their own value, invisible single-threaded); all-zero mask touches nothing.
- **Diff harness changes** (shared file, small): `ED_ALIGN16` (aligned addresses 7 of 8 times, so m128 forms aren't
  mostly #GP), `ED_MXCSR_EXC` (random exception masks; after a native #XM the MXCSR and XMM registers from the fault
  CONTEXT are compared), and Windows' single-exception codes (`STATUS_FLOAT_DENORMAL_OPERAND` .. `UNDERFLOW`) count
  as #XM.

## For the Windows exception part: #XM as Windows reports it (measured, Windows 11 26300)

`ExceptionCode` by the unmasked flags that are set, first match: IE or DE -> `STATUS_FLOAT_INVALID_OPERATION`
(0xC0000090; a denormal operand is reported as invalid), ZE -> `STATUS_FLOAT_DIVIDE_BY_ZERO` (0xC000008E), OE ->
`STATUS_FLOAT_OVERFLOW` (0xC0000091), UE -> `STATUS_FLOAT_UNDERFLOW` (0xC0000093), PE ->
`STATUS_FLOAT_INEXACT_RESULT` (0xC000008F). `NumberParameters` = 2, `ExceptionInformation` = { 0, MXCSR at the
fault }, `ExceptionAddress` = the instruction (a fault), CONTEXT.MxCsr has the flags set. (OE+PE unmasked and both
set -> OVERFLOW; UE+PE -> UNDERFLOW. The IE-vs-ZE order was not observed together; IE first is the assumption.)
The emulator's `exc.code` holds all flags the fault reported (masked ones too); the personality combines it with
the guest MXCSR masks.

## Measured (2026-12-01, release, machine shared with ~15 agent builds)

- Differential: 530 SSE forms (+140 core) x 3 000 random states, seed 7: 0 mismatches, 6.6 s for the whole
  registered set; seeds 1, 2, 3 x 300 also clean. The default test run does 64 per form.
- pcmpXstrX vs host intrinsics: 128 imm8 values x 150 structured inputs x 4 instructions (76 800 checks), 0
  mismatches, first try.
- Interpreter speed: strlen-style loop (movdqa, pcmpeqb, pmovmskb, por, movdqa store, test, dec, jnz) 135 M
  instructions/s; float loop (mulps, addps, sqrtss, cvttss2si, minps, dec, jnz) 111 M instructions/s (host FP with
  two MXCSR switches per instruction).

## Known gaps

- MMX register forms, x87, AVX / VEX, AES-NI, SHA, SSE4a.
- rcpps / rsqrtps: host-vendor-specific (see Decisions).
- No `#XM` for the guest when CR4.OSXMMEXCPT would be clear (always treated as set, as on Windows).
- The register table (`emu_reg_*`) doesn't list fcw / fsw / st0-7 yet (debugger views).
- Denormal-operand flag behavior of the dpps / dppd intermediate steps is the host's (confirmed equal by the diff
  test on this machine only).
