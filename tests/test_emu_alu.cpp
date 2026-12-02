// Integer instructions of the emulator (src/emu/ops_alu*.cpp): differential forms against the host CPU for every
// operand form, plus unit tests for what random states rarely reach (bit offsets far outside the operand, the
// success paths of cmpxchg8b / 16b, popf's privileged bits, #DE as a guest exception, lock on a register).
#include "emu_diff.h"
#include "test.h"
#include "arch/asm.h"
#include "emu/emu.h"
#include <intrin.h>
#include <stdio.h>
#include <string.h>

namespace {

// Undefined flags per the Intel SDM, owned by each form (ED_OWN_UNDEF: Zydis' tables mark OF undefined for every
// shift / rotate count, which would leave the defined count-1 OF unchecked).
constexpr u64 CF = 1ull << 0, PF = 1ull << 2, AF = 1ull << 4, ZF = 1ull << 6, SF = 1ull << 7, OF = 1ull << 11;
constexpr u64 U_SH1 = AF;                       // shl / shr / sar by 1
constexpr u64 U_SH = OF | AF;                   // by cl / imm: OF is defined for count 1 only
constexpr u64 U_SHB = OF | AF | CF;             // shl / shr of 8 / 16-bit operands: CF undefined for count >= width
constexpr u64 U_ROT = OF;                       // rol / ror / rcl / rcr by cl / imm
constexpr u64 U_MUL = SF | ZF | AF | PF;
constexpr u64 U_DIV = CF | OF | SF | ZF | AF | PF;
constexpr u64 U_BT = OF | SF | AF | PF;
constexpr u64 U_BSF = CF | OF | SF | AF | PF;
constexpr u64 U_CNT = OF | SF | AF | PF;        // tzcnt / lzcnt
constexpr u64 U_BMI = AF | PF;                  // andn blsi blsmsk blsr bzhi
constexpr u64 U_BEXTR = AF | SF | PF;

#define F(text, undef) { text, ED_OWN_UNDEF, undef }
#define FS(text, undef) { text, ED_OWN_UNDEF | ED_SMALL_RCX, undef }     // rcx in [0, 32]

const EdForm s_alu_forms[] = {
    // adc / sbb
    F("adc rax, rbx", 0), F("adc eax, ecx", 0), F("adc ax, dx", 0), F("adc al, bl", 0), F("adc ah, bh", 0),
    F("adc sil, dil", 0), F("adc r8, -1", 0), F("adc ecx, 0x7FFFFFFF", 0), F("adc al, 0x80", 0),
    F("adc qword ptr [rbx], rcx", 0), F("adc edx, dword ptr [rbx + 4]", 0), F("adc word ptr [rsi], 0x1234", 0),
    F("adc byte ptr [rdi], cl", 0), F("lock adc qword ptr [rbx], rdx", 0),
    F("sbb rax, rbx", 0), F("sbb eax, ecx", 0), F("sbb ax, dx", 0), F("sbb al, bl", 0), F("sbb ch, dl", 0),
    F("sbb r9b, r10b", 0), F("sbb r8, 1", 0), F("sbb ecx, -0x80", 0), F("sbb qword ptr [rbx], rcx", 0),
    F("sbb rdx, qword ptr [rbx]", 0), F("sbb byte ptr [rcx], 0x7F", 0), F("lock sbb dword ptr [rbx], eax", 0),
    F("sbb eax, eax", 0), F("sbb rcx, rcx", 0),

    // shifts / rotates by 1 (OF defined)
    F("shl rax, 1", U_SH1), F("shl eax, 1", U_SH1), F("shl ax, 1", U_SH1), F("shl al, 1", U_SH1), F("shl ah, 1", U_SH1),
    F("shl qword ptr [rbx], 1", U_SH1),
    F("shr rax, 1", U_SH1), F("shr ecx, 1", U_SH1), F("shr dx, 1", U_SH1), F("shr bl, 1", U_SH1), F("shr byte ptr [rbx], 1", U_SH1),
    F("sar rax, 1", U_SH1), F("sar ecx, 1", U_SH1), F("sar dx, 1", U_SH1), F("sar bh, 1", U_SH1), F("sar dword ptr [rbx], 1", U_SH1),
    F("rol rax, 1", 0), F("rol ecx, 1", 0), F("rol dx, 1", 0), F("rol bl, 1", 0), F("rol word ptr [rbx], 1", 0),
    F("ror rax, 1", 0), F("ror ecx, 1", 0), F("ror dx, 1", 0), F("ror ah, 1", 0), F("ror qword ptr [rbx], 1", 0),
    F("rcl rax, 1", 0), F("rcl ecx, 1", 0), F("rcl dx, 1", 0), F("rcl bl, 1", 0), F("rcl byte ptr [rbx], 1", 0),
    F("rcr rax, 1", 0), F("rcr ecx, 1", 0), F("rcr dx, 1", 0), F("rcr bl, 1", 0), F("rcr dword ptr [rbx], 1", 0),
    F("shl rax, 1", U_SH1), F("db 0xC1, 0xE0, 0x01", U_SH1),                 // shl eax, 1 in the imm8 encoding
    // by cl (random counts: 0, 1, the width, above it)
    F("shl rax, cl", U_SH), F("shl edx, cl", U_SH), F("shl dx, cl", U_SHB), F("shl bl, cl", U_SHB), F("shl ah, cl", U_SHB),
    F("shl qword ptr [rbx], cl", U_SH), F("shl word ptr [rbx], cl", U_SHB),
    F("shr rax, cl", U_SH), F("shr edx, cl", U_SH), F("shr dx, cl", U_SHB), F("shr bl, cl", U_SHB),
    F("shr dword ptr [rbx], cl", U_SH), F("shr byte ptr [rbx], cl", U_SHB),
    F("sar rax, cl", U_SH), F("sar edx, cl", U_SH), F("sar dx, cl", U_SH), F("sar bl, cl", U_SH), F("sar bh, cl", U_SH),
    F("sar qword ptr [rbx], cl", U_SH),
    F("rol rax, cl", U_ROT), F("rol edx, cl", U_ROT), F("rol dx, cl", U_ROT), F("rol bl, cl", U_ROT), F("rol byte ptr [rbx], cl", U_ROT),
    F("ror rax, cl", U_ROT), F("ror edx, cl", U_ROT), F("ror dx, cl", U_ROT), F("ror bl, cl", U_ROT), F("ror dword ptr [rbx], cl", U_ROT),
    F("rcl rax, cl", U_ROT), F("rcl edx, cl", U_ROT), F("rcl dx, cl", U_ROT), F("rcl bl, cl", U_ROT), F("rcl ah, cl", U_ROT),
    F("rcl word ptr [rbx], cl", U_ROT),
    F("rcr rax, cl", U_ROT), F("rcr edx, cl", U_ROT), F("rcr dx, cl", U_ROT), F("rcr bl, cl", U_ROT), F("rcr qword ptr [rbx], cl", U_ROT),
    FS("shl eax, cl", U_SH), FS("shr al, cl", U_SHB), FS("rcl ax, cl", U_ROT), FS("rcr al, cl", U_ROT), FS("rol rax, cl", U_ROT),
    // by immediates (0, width - 1, width, rcl / rcr mod 9 / 17)
    F("shl rax, 0", 0), F("shl eax, 0", 0), F("shl eax, 31", U_SH), F("shl rax, 63", U_SH), F("shl al, 8", U_SHB),
    F("shl cx, 17", U_SHB), F("shl ecx, 32", 0), F("shr rax, 4", U_SH), F("shr al, 7", U_SH), F("shr ax, 16", U_SHB),
    F("sar eax, 31", U_SH), F("sar al, 9", U_SH), F("sar r8w, 20", U_SH), F("rol al, 8", U_ROT), F("rol ax, 3", U_ROT),
    F("rol eax, 0", 0), F("ror r9, 33", U_ROT), F("ror bl, 16", U_ROT), F("rcl al, 9", U_ROT), F("rcl al, 10", U_ROT),
    F("rcl ax, 17", U_ROT), F("rcl ax, 18", U_ROT), F("rcl eax, 31", U_ROT), F("rcr al, 9", U_ROT), F("rcr cl, 8", U_ROT),
    F("rcr ax, 16", U_ROT), F("rcr rax, 63", U_ROT), F("rcr byte ptr [rbx], 5", U_ROT),

    // shld / shrd (16-bit counts above 16 are undefined: immediates only)
    F("shld rax, rbx, cl", U_SH), F("shld eax, ebx, cl", U_SH), F("shld rax, rbx, 1", U_SH1), F("shld eax, ebx, 1", U_SH1),
    F("shld ax, bx, 1", U_SH1), F("shld ax, bx, 7", U_SH), F("shld ax, bx, 16", U_SH), F("shld rax, rbx, 63", U_SH),
    F("shld eax, ebx, 0", 0), F("shld qword ptr [rbx], rcx, cl", U_SH), F("shld word ptr [rbx], dx, 9", U_SH),
    F("shrd rax, rbx, cl", U_SH), F("shrd eax, ebx, cl", U_SH), F("shrd rax, rbx, 1", U_SH1), F("shrd eax, ebx, 1", U_SH1),
    F("shrd ax, bx, 1", U_SH1), F("shrd ax, bx, 11", U_SH), F("shrd ax, bx, 16", U_SH), F("shrd r10, r11, 40", U_SH),
    F("shrd dword ptr [rbx], ecx, cl", U_SH), F("shrd word ptr [rbx], dx, 3", U_SH), FS("shld eax, edx, cl", U_SH),

    // mul / imul / div / idiv (random dividends mostly raise #DE: compared as faults; the deep test reaches the rest)
    F("mul rcx", U_MUL), F("mul ecx", U_MUL), F("mul cx", U_MUL), F("mul cl", U_MUL), F("mul ch", U_MUL),
    F("mul qword ptr [rbx]", U_MUL), F("mul byte ptr [rbx]", U_MUL), F("mul rax", U_MUL), F("mul edx", U_MUL),
    F("imul rcx", U_MUL), F("imul ecx", U_MUL), F("imul cx", U_MUL), F("imul cl", U_MUL), F("imul bh", U_MUL),
    F("imul dword ptr [rbx]", U_MUL), F("imul word ptr [rbx]", U_MUL),
    F("imul rax, rcx", U_MUL), F("imul eax, ecx", U_MUL), F("imul ax, cx", U_MUL), F("imul r8, qword ptr [rbx]", U_MUL),
    F("imul edx, dword ptr [rbx]", U_MUL), F("imul rax, rcx, 7", U_MUL), F("imul rax, rcx, -1", U_MUL),
    F("imul eax, ecx, 0x12345678", U_MUL), F("imul ax, cx, -300", U_MUL), F("imul r9d, dword ptr [rbx], 100", U_MUL),
    F("imul cx, word ptr [rbx], 3", U_MUL), F("imul rax, rax", U_MUL), FS("imul ecx, ecx, -0x10", U_MUL),
    F("div rcx", U_DIV), F("div ecx", U_DIV), F("div cx", U_DIV), F("div cl", U_DIV), F("div bh", U_DIV),
    F("div qword ptr [rbx]", U_DIV), F("div byte ptr [rbx]", U_DIV), F("div r8d", U_DIV), FS("div rcx", U_DIV),
    FS("div cl", U_DIV),
    F("idiv rcx", U_DIV), F("idiv ecx", U_DIV), F("idiv cx", U_DIV), F("idiv cl", U_DIV), F("idiv ch", U_DIV),
    F("idiv qword ptr [rbx]", U_DIV), F("idiv word ptr [rbx]", U_DIV), F("idiv r15", U_DIV), FS("idiv ecx", U_DIV),

    // xadd / cmpxchg (cmpxchg with the accumulator as destination always takes the equal path)
    F("xadd rax, rbx", 0), F("xadd ecx, edx", 0), F("xadd cx, dx", 0), F("xadd al, bl", 0), F("xadd ah, ch", 0),
    F("xadd rax, rax", 0), F("xadd qword ptr [rbx], rcx", 0), F("lock xadd dword ptr [rbx], ecx", 0),
    F("lock xadd byte ptr [rbx], dl", 0),
    F("cmpxchg rcx, rdx", 0), F("cmpxchg ecx, edx", 0), F("cmpxchg cx, dx", 0), F("cmpxchg cl, dl", 0), F("cmpxchg ch, dl", 0),
    F("cmpxchg rax, rdx", 0), F("cmpxchg eax, edx", 0), F("cmpxchg ax, dx", 0), F("cmpxchg al, dl", 0), F("cmpxchg rdx, rax", 0),
    F("cmpxchg ecx, eax", 0), F("cmpxchg qword ptr [rbx], rcx", 0), F("lock cmpxchg dword ptr [rbx], ecx", 0),
    F("lock cmpxchg word ptr [rbx], cx", 0), F("lock cmpxchg byte ptr [rbx], cl", 0),
    F("cmpxchg8b qword ptr [rbx]", 0), F("lock cmpxchg8b qword ptr [rsi + 8]", 0), F("cmpxchg16b xmmword ptr [rbx]", 0),
    F("lock cmpxchg16b xmmword ptr [rdi]", 0),

    // accumulator sign extension
    F("cbw", 0), F("cwde", 0), F("cdqe", 0), F("cwd", 0), F("cdq", 0), F("cqo", 0),
};

const EdForm s_bits_forms[] = {
    // bt family: register, immediate (masked to the operand), memory with an immediate, memory with a register offset
    // (small rcx: up to 32 bits past the operand; 16-bit offsets reach +-4 KiB around the buffer)
    F("bt rax, rcx", U_BT), F("bt eax, ecx", U_BT), F("bt ax, cx", U_BT), F("bt rax, 63", U_BT), F("bt eax, 33", U_BT),
    F("bt ax, 17", U_BT), F("bt qword ptr [rbx], 5", U_BT), F("bt dword ptr [rbx], 40", U_BT), F("bt word ptr [rbx], 15", U_BT),
    FS("bt qword ptr [rbx], rcx", U_BT), FS("bt dword ptr [rbx], ecx", U_BT), F("bt word ptr [rbx], cx", U_BT),
    F("bts rax, rcx", U_BT), F("bts ecx, edx", U_BT), F("bts dx, ax", U_BT), F("bts r8, 7", U_BT), F("bts ecx, 31", U_BT),
    F("bts qword ptr [rbx], 70", U_BT), FS("bts qword ptr [rbx], rcx", U_BT), FS("lock bts dword ptr [rbx], ecx", U_BT),
    F("bts word ptr [rbx], cx", U_BT), F("lock bts word ptr [rbx], 3", U_BT),
    F("btr rax, rcx", U_BT), F("btr ecx, edx", U_BT), F("btr dx, ax", U_BT), F("btr r8, 7", U_BT), F("btr ecx, 0", U_BT),
    F("btr dword ptr [rbx], 9", U_BT), FS("btr qword ptr [rbx], rcx", U_BT), FS("lock btr qword ptr [rbx], rcx", U_BT),
    F("btr word ptr [rbx], cx", U_BT),
    F("btc rax, rcx", U_BT), F("btc ecx, edx", U_BT), F("btc dx, ax", U_BT), F("btc r8, 7", U_BT), F("btc ecx, 63", U_BT),
    F("btc word ptr [rbx], 1", U_BT), FS("btc dword ptr [rbx], ecx", U_BT), F("lock btc qword ptr [rbx], 60", U_BT),
    F("btc word ptr [rbx], cx", U_BT),

    // scans and counts (small rcx: a zero source now and then)
    F("bsf rax, rbx", U_BSF), F("bsf eax, ebx", U_BSF), F("bsf ax, bx", U_BSF), FS("bsf rax, rcx", U_BSF),
    FS("bsf eax, ecx", U_BSF), FS("bsf dx, cx", U_BSF), F("bsf rdx, qword ptr [rbx]", U_BSF), F("bsf edx, dword ptr [rbx]", U_BSF),
    F("bsr rax, rbx", U_BSF), F("bsr eax, ebx", U_BSF), F("bsr ax, bx", U_BSF), FS("bsr rax, rcx", U_BSF),
    FS("bsr eax, ecx", U_BSF), FS("bsr dx, cx", U_BSF), F("bsr r9, qword ptr [rbx]", U_BSF),
    F("tzcnt rax, rbx", U_CNT), F("tzcnt eax, ebx", U_CNT), F("tzcnt ax, bx", U_CNT), FS("tzcnt rax, rcx", U_CNT),
    FS("tzcnt eax, ecx", U_CNT), FS("tzcnt dx, cx", U_CNT), F("tzcnt r8, qword ptr [rbx]", U_CNT),
    F("lzcnt rax, rbx", U_CNT), F("lzcnt eax, ebx", U_CNT), F("lzcnt ax, bx", U_CNT), FS("lzcnt rax, rcx", U_CNT),
    FS("lzcnt eax, ecx", U_CNT), FS("lzcnt dx, cx", U_CNT), F("lzcnt edx, dword ptr [rbx]", U_CNT),
    F("popcnt rax, rbx", 0), F("popcnt eax, ebx", 0), F("popcnt ax, bx", 0), FS("popcnt rax, rcx", 0),
    FS("popcnt eax, ecx", 0), F("popcnt r10w, word ptr [rbx]", 0),

    // byte order
    F("bswap rax", 0), F("bswap ecx", 0), F("bswap r9", 0), F("bswap r10d", 0), F("db 0x66, 0x0F, 0xC8", 0),   // bswap ax
    F("movbe rax, qword ptr [rbx]", 0), F("movbe ecx, dword ptr [rbx]", 0), F("movbe dx, word ptr [rbx]", 0),
    F("movbe qword ptr [rbx], rax", 0), F("movbe dword ptr [rbx], ecx", 0), F("movbe word ptr [rbx], dx", 0),

    // crc32
    F("crc32 eax, bl", 0), F("crc32 eax, bx", 0), F("crc32 eax, ebx", 0), F("crc32 rax, bl", 0), F("crc32 rax, rbx", 0),
    F("crc32 ecx, byte ptr [rbx]", 0), F("crc32 ecx, word ptr [rbx]", 0), F("crc32 ecx, dword ptr [rbx]", 0),
    F("crc32 rcx, qword ptr [rbx]", 0), F("crc32 ecx, ah", 0), F("crc32 r9d, r10b", 0),

    // adcx / adox
    F("adcx rax, rbx", 0), F("adcx eax, ebx", 0), F("adcx rcx, qword ptr [rbx]", 0), F("adcx edx, dword ptr [rbx]", 0),
    F("adox rax, rbx", 0), F("adox eax, ebx", 0), F("adox rcx, qword ptr [rbx]", 0), F("adox edx, dword ptr [rbx]", 0),

    // flag instructions (popf is unit-tested: random stack data would set TF on the host)
    F("lahf", 0), F("sahf", 0), F("pushfq", 0), F("db 0x66, 0x9C", 0), F("clc", 0), F("stc", 0), F("cmc", 0),
    { "cld", ED_OWN_UNDEF | ED_DF, 0 }, { "std", ED_OWN_UNDEF | ED_DF, 0 },
};

const EdForm s_bmi_forms[] = {
    F("andn rax, rbx, rcx", U_BMI), F("andn eax, ebx, ecx", U_BMI), F("andn r8, r9, qword ptr [rbx]", U_BMI),
    F("andn edx, eax, dword ptr [rbx]", U_BMI),
    F("bextr rax, rbx, rcx", U_BEXTR), F("bextr eax, ebx, ecx", U_BEXTR), F("bextr rax, qword ptr [rbx], rcx", U_BEXTR),
    F("bextr eax, ebx, edx", U_BEXTR),
    F("blsi rax, rbx", U_BMI), F("blsi eax, ebx", U_BMI), F("blsi rax, qword ptr [rbx]", U_BMI), FS("blsi eax, ecx", U_BMI),
    F("blsmsk rax, rbx", U_BMI), F("blsmsk eax, ebx", U_BMI), F("blsmsk rax, qword ptr [rbx]", U_BMI), FS("blsmsk eax, ecx", U_BMI),
    F("blsr rax, rbx", U_BMI), F("blsr eax, ebx", U_BMI), F("blsr rax, qword ptr [rbx]", U_BMI), FS("blsr eax, ecx", U_BMI),
    F("bzhi rax, rbx, rcx", U_BMI), F("bzhi eax, ebx, ecx", U_BMI), FS("bzhi rax, rbx, rcx", U_BMI),
    FS("bzhi eax, dword ptr [rbx], ecx", U_BMI), FS("bzhi rdx, rax, rcx", U_BMI),
    F("pdep rax, rbx, rcx", 0), F("pdep eax, ebx, ecx", 0), F("pdep rax, rbx, qword ptr [rsi]", 0),
    F("pext rax, rbx, rcx", 0), F("pext eax, ebx, ecx", 0), F("pext rax, rbx, qword ptr [rsi]", 0),
    F("rorx rax, rbx, 5", 0), F("rorx eax, ebx, 31", 0), F("rorx rax, qword ptr [rbx], 63", 0), F("rorx eax, ebx, 0", 0),
    F("rorx eax, ebx, 33", 0),
    F("sarx rax, rbx, rcx", 0), F("sarx eax, ebx, ecx", 0), F("sarx rax, qword ptr [rbx], rcx", 0),
    F("shlx rax, rbx, rcx", 0), F("shlx eax, ebx, ecx", 0), F("shlx eax, dword ptr [rbx], ecx", 0),
    F("shrx rax, rbx, rcx", 0), F("shrx eax, ebx, ecx", 0), F("shrx rax, qword ptr [rbx], rcx", 0),
    F("mulx rax, rbx, rcx", 0), F("mulx eax, ebx, ecx", 0), F("mulx rax, rax, rcx", 0), F("mulx r8, r9, qword ptr [rbx]", 0),
    F("mulx rdx, rcx, rdx", 0),
};

#undef F
#undef FS

constexpr u64 CODE = 0x10000, DATA = 0x20000, STACK = 0x30000;

bool setup(Emu* e, const char* text) {
    if (!emu_init(e, nullptr)) return false;
    u8 buf[4096];
    AsmOpts o;
    o.va = CODE;
    AsmResult r;
    if (!asm_assemble(&o, text, buf, sizeof(buf), &r)) {
        printf("  asm error line %u: %s\n", r.err_line, r.err);
        emu_free(e);
        return false;
    }
    bool ok = emu_mem_map(&e->mem, CODE, 0x1000, EMU_PROT_RWX) == EMU_MEM_OK;
    ok = ok && emu_mem_poke(&e->mem, CODE, buf, r.size) == r.size;
    ok = ok && emu_mem_map(&e->mem, DATA, 0x2000, EMU_PROT_RW) == EMU_MEM_OK;
    ok = ok && emu_mem_map(&e->mem, STACK, 0x10000, EMU_PROT_RW) == EMU_MEM_OK;
    e->cpu.rip = CODE;
    e->cpu.gpr[EMU_RSP] = STACK + 0x8000;
    if (!ok) emu_free(e);
    return ok;
}

u64 peek64(Emu* e, u64 va) {
    u64 v = 0;
    emu_mem_peek(&e->mem, va, &v, 8);
    return v;
}

void poke64(Emu* e, u64 va, u64 v) { emu_mem_poke(&e->mem, va, &v, 8); }

}  // namespace

EMU_DIFF_REGISTER(s_alu_forms);
EMU_DIFF_REGISTER(s_bits_forms);
EMU_DIFF_REGISTER(s_bmi_forms);

TEST(test_emu_alu_deep, "emu-alu: differential vs host (1000 states per form)") {
    // The shared test runs every form with 64 states; the integer forms get more (rare paths: zero sources, the
    // equal path of cmpxchg, non-faulting divisions).
    const EdForm* tables[] = { s_alu_forms, s_bits_forms, s_bmi_forms };
    const u32 counts[] = { ARRAY_COUNT(s_alu_forms), ARRAY_COUNT(s_bits_forms), ARRAY_COUNT(s_bmi_forms) };
    u32 bad = 0;
    for (u32 t = 0; t < 3; ++t)
        for (u32 i = 0; i < counts[t]; ++i) {
            const EdForm& f = tables[t][i];
            const u32 fails = emu_diff_check(f.text, 1000, f.flags, f.undef, 0x5EED0000ull + i * 131 + t);
            if (fails) {
                ++bad;
                printf("  %-40s %u / 1000 mismatching\n", f.text, fails);
            }
        }
    CHECK(bad == 0);
}

TEST(test_emu_alu_bitoffset, "emu-alu: bt family with far / negative bit offsets") {
    // bts [rbx], rcx with offsets far outside the operand: the access moves by (offset >> 6) * 8 bytes (signed).
    Emu e;
    if (!setup(&e, "bts qword ptr [rbx], rcx\nbtr dword ptr [rbx], ecx\nbtc word ptr [rbx], cx\nbt qword ptr [rbx], rcx\nint3")) {
        CHECK(false);
        return;
    }
    const u64 base = DATA + 0x1000;
    e.cpu.gpr[EMU_RBX] = base;
    e.cpu.gpr[EMU_RCX] = (u64)-1;                       // bit 63 of the qword at base - 8
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT);
    CHECK(peek64(&e, base - 8) == 0x8000000000000000ull && !(e.cpu.rflags & EMU_CF));
    poke64(&e, base + 0x200, 0xFFFFFFFFFFFFFFFFull);
    e.cpu.gpr[EMU_RCX] = 0x200 * 8 + 33;                // dword at base + 0x204, bit 1
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT);
    CHECK(peek64(&e, base + 0x200) == 0xFFFFFFFDFFFFFFFFull && (e.cpu.rflags & EMU_CF));
    CHECK(e.cpu.gpr[EMU_RCX] == 0x200 * 8 + 33);        // bt never writes the offset register
    e.cpu.gpr[EMU_RCX] = 0xFFF0;                         // cx = -16: the word at base - 2, bit 0
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT);
    CHECK(peek64(&e, base - 8) == 0x8001000000000000ull && !(e.cpu.rflags & EMU_CF));
    e.cpu.gpr[EMU_RCX] = 0x7FFFFFFFFFFFFFFFull;         // far beyond the mapping: #PF at the computed address
    CHECK(emu_step(&e) == EMU_STOP_EXCEPTION);
    CHECK(e.stop.exc.vector == EMU_EXC_PF || e.stop.exc.vector == EMU_EXC_GP);
    CHECK(e.cpu.rip == CODE + 4 + 3 + 4);
    emu_free(&e);
}

TEST(test_emu_alu_segaddr, "emu-alu: gs-based and 32-bit-address operands (bt offset, cmpxchg16b)") {
    // The harness refuses fs / gs / addr32 forms: check the address arithmetic here.
    Emu e;
    if (!setup(&e, "bts qword ptr gs:[rbx], rcx\nbt dword ptr [ebx], ecx\nlock cmpxchg16b xmmword ptr gs:[0x300]\nint3")) {
        CHECK(false);
        return;
    }
    e.cpu.gs_base = DATA;
    e.cpu.gpr[EMU_RBX] = 0x100;
    e.cpu.gpr[EMU_RCX] = 64 + 3;                        // qword at gs:0x108, bit 3
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT && peek64(&e, DATA + 0x108) == 8);
    e.cpu.gpr[EMU_RBX] = 0xFFFFFFFF00000000ull | (DATA + 0x100);    // addr32: the upper half is ignored
    e.cpu.gpr[EMU_RCX] = 2 * 32 + 3;                    // dword at +0x108 again, bit 3: set above
    e.cpu.rflags &= ~EMU_CF;
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT && (e.cpu.rflags & EMU_CF));
    poke64(&e, DATA + 0x300, 1);
    poke64(&e, DATA + 0x308, 2);
    e.cpu.gpr[EMU_RAX] = 1;
    e.cpu.gpr[EMU_RDX] = 2;
    e.cpu.gpr[EMU_RBX] = 0xB;
    e.cpu.gpr[EMU_RCX] = 0xC;
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT && (e.cpu.rflags & EMU_ZF));
    CHECK(peek64(&e, DATA + 0x300) == 0xB && peek64(&e, DATA + 0x308) == 0xC);
    emu_free(&e);
}

TEST(test_emu_alu_cmpxchg, "emu-alu: cmpxchg / cmpxchg8b / cmpxchg16b paths") {
    Emu e;
    if (!setup(&e, "lock cmpxchg qword ptr [rbx], rcx\nlock cmpxchg8b qword ptr [rbx]\ncmpxchg16b xmmword ptr [rbx]\n"
                   "cmpxchg16b xmmword ptr [rbx + 8]\nint3")) {
        CHECK(false);
        return;
    }
    const u64 m = DATA + 0x100;
    e.cpu.gpr[EMU_RBX] = m;
    poke64(&e, m, 0x1111);
    e.cpu.gpr[EMU_RAX] = 0x1111;
    e.cpu.gpr[EMU_RCX] = 0x2222;
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT);
    CHECK(peek64(&e, m) == 0x2222 && (e.cpu.rflags & EMU_ZF) && e.cpu.gpr[EMU_RAX] == 0x1111);
    // cmpxchg8b equal: memory = ecx:ebx, rdx:rax untouched
    poke64(&e, m, 0xAAAAAAAABBBBBBBBull);
    e.cpu.gpr[EMU_RAX] = 0xFFFFFFFFBBBBBBBBull;
    e.cpu.gpr[EMU_RDX] = 0x12345678AAAAAAAAull;
    e.cpu.gpr[EMU_RBX] = m;                              // ebx is also the low half stored: use its value
    e.cpu.gpr[EMU_RCX] = 0x99999999CCCCCCCCull;
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT);
    CHECK(peek64(&e, m) == (0xCCCCCCCC00000000ull | (m & 0xFFFFFFFF)) && (e.cpu.rflags & EMU_ZF));
    CHECK(e.cpu.gpr[EMU_RAX] == 0xFFFFFFFFBBBBBBBBull && e.cpu.gpr[EMU_RDX] == 0x12345678AAAAAAAAull);
    // cmpxchg16b equal and different
    poke64(&e, m, 5);
    poke64(&e, m + 8, 6);
    e.cpu.gpr[EMU_RAX] = 5;
    e.cpu.gpr[EMU_RDX] = 6;
    e.cpu.gpr[EMU_RCX] = 0x77;
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT);
    CHECK(peek64(&e, m) == m && peek64(&e, m + 8) == 0x77 && (e.cpu.rflags & EMU_ZF));
    // misaligned cmpxchg16b: #GP, nothing changed
    const u64 rip = e.cpu.rip;
    CHECK(emu_step(&e) == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_GP && e.cpu.rip == rip);
    e.cpu.gpr[EMU_RBX] = m - 8;                          // aligned now: compare fails, rdx:rax loaded
    e.cpu.gpr[EMU_RAX] = 0;
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT);
    CHECK(!(e.cpu.rflags & EMU_ZF) && e.cpu.gpr[EMU_RAX] == m && e.cpu.gpr[EMU_RDX] == 0x77);
    emu_free(&e);
}

TEST(test_emu_alu_divide, "emu-alu: #DE is a guest exception") {
    Emu e;
    if (!setup(&e, "div rcx\nidiv rcx\nint3")) {
        CHECK(false);
        return;
    }
    e.cpu.gpr[EMU_RAX] = 100;
    e.cpu.gpr[EMU_RDX] = 0;
    e.cpu.gpr[EMU_RCX] = 0;
    CHECK(emu_step(&e) == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_DE && e.cpu.rip == CODE);
    CHECK(e.cpu.gpr[EMU_RAX] == 100);
    e.cpu.gpr[EMU_RCX] = 7;
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT && e.cpu.gpr[EMU_RAX] == 14 && e.cpu.gpr[EMU_RDX] == 2);
    // idiv: INT64_MIN / -1 overflows
    e.cpu.gpr[EMU_RAX] = 0x8000000000000000ull;
    e.cpu.gpr[EMU_RDX] = ~0ull;
    e.cpu.gpr[EMU_RCX] = ~0ull;
    const u64 at = e.cpu.rip;
    CHECK(emu_step(&e) == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_DE && e.cpu.rip == at);
    // 128-bit dividend: (2^64 + 5) / 3 and -(2^64 + 5) / 3
    e.cpu.gpr[EMU_RAX] = 5;
    e.cpu.gpr[EMU_RDX] = 1;
    e.cpu.gpr[EMU_RCX] = 3;
    e.cpu.rip = CODE;
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT && e.cpu.gpr[EMU_RAX] == 0x5555555555555557ull && e.cpu.gpr[EMU_RDX] == 0);
    e.cpu.gpr[EMU_RAX] = (u64)-5;
    e.cpu.gpr[EMU_RDX] = (u64)-2;                       // -(2^64 + 5)
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT && e.cpu.gpr[EMU_RAX] == (u64)-0x5555555555555557ll && e.cpu.gpr[EMU_RDX] == 0);
    emu_free(&e);
}

TEST(test_emu_alu_popf, "emu-alu: pushf / popf privileged bits") {
    Emu e;
    if (!setup(&e, "popfq\npushfq\ndb 0x66, 0x9D\nint3")) {
        CHECK(false);
        return;
    }
    const u64 sp = e.cpu.gpr[EMU_RSP];
    // every bit set: IF / IOPL / VM / VIF / VIP / RF stay as they were, the user-changeable bits load
    poke64(&e, sp, ~0ull);
    e.cpu.rflags = 0x202;
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT);
    const u64 want = 0x202 | 0xFD5 | (1ull << 8) | (1ull << 10) | (1ull << 14) | (1ull << 18) | (1ull << 21);
    CHECKF(e.cpu.rflags == want, "rflags %llX want %llX", (unsigned long long)e.cpu.rflags, (unsigned long long)want);
    // TF is now set: pushfq completes, then the single-step trap (#DB) stops the run past it
    CHECK(emu_step(&e) == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_DB && peek64(&e, sp) == want &&
          e.cpu.gpr[EMU_RSP] == sp);
    e.cpu.rflags &= ~EMU_TF;
    // 16-bit popf: only the low word changes, rsp moves by 2
    u16 w = 0x0001;
    emu_mem_poke(&e.mem, sp, &w, 2);
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT);
    CHECK(e.cpu.gpr[EMU_RSP] == sp + 2);
    CHECK(e.cpu.rflags == (0x203 | (1ull << 18) | (1ull << 21)));
    emu_free(&e);
}

TEST(test_emu_alu_misc, "emu-alu: crc32 vector, lock on a register, registered mnemonics") {
    Emu e;
    // CRC-32C("123456789") = 0xE3069283 (with the usual ~0 init / final xor around the instruction)
    if (!setup(&e, "mov eax, -1\nmov rsi, rbx\nmov ecx, 9\nl: crc32 eax, byte ptr [rsi]\ninc rsi\ndec ecx\njnz l\nnot eax\nint3")) {
        CHECK(false);
        return;
    }
    emu_mem_poke(&e.mem, DATA, "123456789", 9);
    e.cpu.gpr[EMU_RBX] = DATA;
    EmuRunOpts o = {};
    o.max_insns = 1000;
    CHECK(emu_run(&e, &o) == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_BP);
    CHECKF(e.cpu.gpr[EMU_RAX] == 0xE3069283ull, "crc %llX", (unsigned long long)e.cpu.gpr[EMU_RAX]);
    emu_free(&e);

    // lock with a register destination is #UD (the decoder rejects it)
    if (!setup(&e, "db 0xF0, 0x48, 0x0F, 0xC1, 0xD8\nint3")) {      // lock xadd rax, rbx
        CHECK(false);
        return;
    }
    CHECK(emu_step(&e) == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_UD);
    emu_free(&e);

    static const char* const names[] = { "adc", "sbb", "shl", "shr", "sar", "rol", "ror", "rcl", "rcr", "shld", "shrd",
        "mul", "imul", "div", "idiv", "xadd", "cmpxchg", "cmpxchg8b", "cmpxchg16b", "cbw", "cwde", "cdqe", "cwd", "cdq",
        "cqo", "bt", "bts", "btr", "btc", "bsf", "bsr", "tzcnt", "lzcnt", "popcnt", "bswap", "movbe", "crc32", "adcx",
        "adox", "lahf", "sahf", "pushf", "pushfq", "popf", "popfq", "clc", "stc", "cmc", "cld", "std", "andn", "bextr",
        "blsi", "blsmsk", "blsr", "bzhi", "pdep", "pext", "rorx", "sarx", "shlx", "shrx", "mulx" };
    for (u32 i = 0; i < ARRAY_COUNT(names); ++i) CHECKF(emu_ops_has(emu_mnemonic_find(names[i])), "%s has no handler", names[i]);
}

TEST(test_emu_alu_amd, "emu-alu: undefined results as AMD cores produce them (AMD hosts only)") {
    // 16-bit shld / shrd with counts 17..31: undefined per the SDM; we follow AMD (dest:src:src / src:src:dest
    // window, CF = 0), so this only runs where the host is AMD.
    int r[4];
    __cpuid(r, 0);
    if (!(r[1] == 0x68747541 && r[3] == 0x69746E65 && r[2] == 0x444D4163)) return;     // "AuthenticAMD"
    static const char* const forms[] = { "shld ax, bx, cl", "shrd ax, bx, cl", "shld word ptr [rbx], dx, cl",
                                         "shrd word ptr [rbx], si, cl" };
    for (u32 i = 0; i < ARRAY_COUNT(forms); ++i)
        CHECK(emu_diff_check(forms[i], 1000, ED_OWN_UNDEF | ED_SMALL_RCX, OF | AF) == 0);
}
