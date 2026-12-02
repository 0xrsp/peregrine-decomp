// AMD SSE4a: extrq / insertq (immediate and register forms), movntss / movntsd (DESIGN.md §6.18). Bit fields of the
// low quadword; length 0 means 64. The APM leaves length + index > 64 and the upper quadword undefined: Zen 4 zeroes
// the upper quadword and computes the field with 6-bit length / index as below (tests/test_emu_crypto.cpp compares
// every form with the host).
#include "emu/ops_sse.h"

namespace {

inline u64 field_mask(u32 len) { return len ? (1ull << len) - 1 : ~0ull; }

// extrq xmm1, imm8 (length), imm8 (index) / extrq xmm1, xmm2 (length = xmm2[5:0], index = xmm2[13:8]).
u32 op_extrq(Emu* e, const EmuInsn* in) {
    EmuXmm* d = emu_xmm(e, &in->op[0]);
    u32 len, idx;
    if (in->op[1].kind == EMU_OPK_IMM) {
        len = (u32)in->op[1].val & 63;
        idx = (u32)in->op[2].val & 63;
    } else {
        const u64 c = emu_xmm(e, &in->op[1])->q[0];
        len = (u32)c & 63;
        idx = (u32)(c >> 8) & 63;
    }
    d->q[0] = (d->q[0] >> idx) & field_mask(len);
    d->q[1] = 0;
    return EMU_EX_NEXT;
}

// insertq xmm1, xmm2, imm8 (length), imm8 (index) / insertq xmm1, xmm2 (length = xmm2[69:64], index = xmm2[77:72]).
u32 op_insertq(Emu* e, const EmuInsn* in) {
    EmuXmm* d = emu_xmm(e, &in->op[0]);
    const EmuXmm s = *emu_xmm(e, &in->op[1]);
    u32 len, idx;
    if (in->opcount >= 4 && in->op[2].kind == EMU_OPK_IMM) {
        len = (u32)in->op[2].val & 63;
        idx = (u32)in->op[3].val & 63;
    } else {
        len = (u32)s.q[1] & 63;
        idx = (u32)(s.q[1] >> 8) & 63;
    }
    const u64 m = field_mask(len);
    d->q[0] = (d->q[0] & ~(m << idx)) | ((s.q[0] & m) << idx);
    d->q[1] = 0;
    return EMU_EX_NEXT;
}

// movntss / movntsd (aux = 4 / 8): store the low element, no alignment requirement.
u32 op_movnts(Emu* e, const EmuInsn* in) {
    EMU_WR(&in->op[0], emu_xmm(e, &in->op[1])->q[0] & emu_mask(in->aux));
    return EMU_EX_NEXT;
}

const EmuOpRow s_sse4a_rows[] = {
    { ZYDIS_MNEMONIC_EXTRQ, op_extrq },
    { ZYDIS_MNEMONIC_INSERTQ, op_insertq },
    { ZYDIS_MNEMONIC_MOVNTSS, op_movnts, 4 },
    { ZYDIS_MNEMONIC_MOVNTSD, op_movnts, 8 },
};

}  // namespace

EMU_OPS_REGISTER(s_sse4a_rows);
