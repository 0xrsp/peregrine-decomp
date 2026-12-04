// WebAssembly instruction decoder + text-format style formatter: the ISA_WASM row (docs/MANAGED.md §3.1 T3).
// Covers MVP, sign-extension, saturating conversions, multi-value, bulk memory, reference types, SIMD (0xFD incl.
// relaxed SIMD), threads / atomics (0xFE), exceptions (legacy try / catch / delegate and try_table / throw_ref),
// tail calls, typed function references, memory64, multi-memory and the GC (0xFB) opcodes. Opcode numbers and
// immediate shapes follow the WebAssembly 3.0 spec (binary format, §5.4) and the proposal overviews.
//
// Structured control flow: branch targets and nesting depth come from the per-function block table built at load
// (wasm_scan_blocks, WasmBlk): `br N` jumps to the `end` of the Nth enclosing block, or to the `loop` instruction.
#include "fmt/vm/wasm.h"
#include "core/vec.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/reader.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

namespace {

struct OpRow {
    const char* name;
    u8 imm;                     // WasmImm
    u8 nat;                     // natural alignment (log2) of memory ops
};

// ---- one-byte opcodes ----

struct MainRow { u8 op; u8 imm; u8 nat; const char* name; };
const MainRow MAIN_ROWS[] = {
    { 0x00, WI_NONE, 0, "unreachable" }, { 0x01, WI_NONE, 0, "nop" }, { 0x02, WI_BLOCK, 0, "block" },
    { 0x03, WI_BLOCK, 0, "loop" }, { 0x04, WI_BLOCK, 0, "if" }, { 0x05, WI_NONE, 0, "else" },
    { 0x06, WI_BLOCK, 0, "try" }, { 0x07, WI_TAG, 0, "catch" }, { 0x08, WI_TAG, 0, "throw" },
    { 0x09, WI_LABEL, 0, "rethrow" }, { 0x0A, WI_NONE, 0, "throw_ref" }, { 0x0B, WI_NONE, 0, "end" },
    { 0x0C, WI_LABEL, 0, "br" }, { 0x0D, WI_LABEL, 0, "br_if" }, { 0x0E, WI_BR_TABLE, 0, "br_table" },
    { 0x0F, WI_NONE, 0, "return" }, { 0x10, WI_FUNC, 0, "call" }, { 0x11, WI_CALL_IND, 0, "call_indirect" },
    { 0x12, WI_FUNC, 0, "return_call" }, { 0x13, WI_CALL_IND, 0, "return_call_indirect" },
    { 0x14, WI_TYPE, 0, "call_ref" }, { 0x15, WI_TYPE, 0, "return_call_ref" }, { 0x18, WI_LABEL, 0, "delegate" },
    { 0x19, WI_NONE, 0, "catch_all" }, { 0x1A, WI_NONE, 0, "drop" }, { 0x1B, WI_NONE, 0, "select" },
    { 0x1C, WI_SELECT_T, 0, "select" }, { 0x1F, WI_TRY_TABLE, 0, "try_table" },
    { 0x20, WI_LOCAL, 0, "local.get" }, { 0x21, WI_LOCAL, 0, "local.set" }, { 0x22, WI_LOCAL, 0, "local.tee" },
    { 0x23, WI_GLOBAL, 0, "global.get" }, { 0x24, WI_GLOBAL, 0, "global.set" },
    { 0x25, WI_TABLE, 0, "table.get" }, { 0x26, WI_TABLE, 0, "table.set" },
    { 0x28, WI_MEMARG, 2, "i32.load" }, { 0x29, WI_MEMARG, 3, "i64.load" }, { 0x2A, WI_MEMARG, 2, "f32.load" },
    { 0x2B, WI_MEMARG, 3, "f64.load" }, { 0x2C, WI_MEMARG, 0, "i32.load8_s" }, { 0x2D, WI_MEMARG, 0, "i32.load8_u" },
    { 0x2E, WI_MEMARG, 1, "i32.load16_s" }, { 0x2F, WI_MEMARG, 1, "i32.load16_u" }, { 0x30, WI_MEMARG, 0, "i64.load8_s" },
    { 0x31, WI_MEMARG, 0, "i64.load8_u" }, { 0x32, WI_MEMARG, 1, "i64.load16_s" }, { 0x33, WI_MEMARG, 1, "i64.load16_u" },
    { 0x34, WI_MEMARG, 2, "i64.load32_s" }, { 0x35, WI_MEMARG, 2, "i64.load32_u" }, { 0x36, WI_MEMARG, 2, "i32.store" },
    { 0x37, WI_MEMARG, 3, "i64.store" }, { 0x38, WI_MEMARG, 2, "f32.store" }, { 0x39, WI_MEMARG, 3, "f64.store" },
    { 0x3A, WI_MEMARG, 0, "i32.store8" }, { 0x3B, WI_MEMARG, 1, "i32.store16" }, { 0x3C, WI_MEMARG, 0, "i64.store8" },
    { 0x3D, WI_MEMARG, 1, "i64.store16" }, { 0x3E, WI_MEMARG, 2, "i64.store32" },
    { 0x3F, WI_MEM, 0, "memory.size" }, { 0x40, WI_MEM, 0, "memory.grow" },
    { 0x41, WI_I32, 0, "i32.const" }, { 0x42, WI_I64, 0, "i64.const" }, { 0x43, WI_F32, 0, "f32.const" },
    { 0x44, WI_F64, 0, "f64.const" },
    { 0xD0, WI_HEAP, 0, "ref.null" }, { 0xD1, WI_NONE, 0, "ref.is_null" }, { 0xD2, WI_FUNC, 0, "ref.func" },
    { 0xD3, WI_NONE, 0, "ref.eq" }, { 0xD4, WI_NONE, 0, "ref.as_non_null" }, { 0xD5, WI_LABEL, 0, "br_on_null" },
    { 0xD6, WI_LABEL, 0, "br_on_non_null" },
};

// 0x45 .. 0xC4: numeric instructions without immediates, in opcode order.
const char* const NUMERIC[] = {
    "i32.eqz", "i32.eq", "i32.ne", "i32.lt_s", "i32.lt_u", "i32.gt_s", "i32.gt_u", "i32.le_s", "i32.le_u", "i32.ge_s", "i32.ge_u",
    "i64.eqz", "i64.eq", "i64.ne", "i64.lt_s", "i64.lt_u", "i64.gt_s", "i64.gt_u", "i64.le_s", "i64.le_u", "i64.ge_s", "i64.ge_u",
    "f32.eq", "f32.ne", "f32.lt", "f32.gt", "f32.le", "f32.ge",
    "f64.eq", "f64.ne", "f64.lt", "f64.gt", "f64.le", "f64.ge",
    "i32.clz", "i32.ctz", "i32.popcnt", "i32.add", "i32.sub", "i32.mul", "i32.div_s", "i32.div_u", "i32.rem_s", "i32.rem_u",
    "i32.and", "i32.or", "i32.xor", "i32.shl", "i32.shr_s", "i32.shr_u", "i32.rotl", "i32.rotr",
    "i64.clz", "i64.ctz", "i64.popcnt", "i64.add", "i64.sub", "i64.mul", "i64.div_s", "i64.div_u", "i64.rem_s", "i64.rem_u",
    "i64.and", "i64.or", "i64.xor", "i64.shl", "i64.shr_s", "i64.shr_u", "i64.rotl", "i64.rotr",
    "f32.abs", "f32.neg", "f32.ceil", "f32.floor", "f32.trunc", "f32.nearest", "f32.sqrt", "f32.add", "f32.sub", "f32.mul",
    "f32.div", "f32.min", "f32.max", "f32.copysign",
    "f64.abs", "f64.neg", "f64.ceil", "f64.floor", "f64.trunc", "f64.nearest", "f64.sqrt", "f64.add", "f64.sub", "f64.mul",
    "f64.div", "f64.min", "f64.max", "f64.copysign",
    "i32.wrap_i64", "i32.trunc_f32_s", "i32.trunc_f32_u", "i32.trunc_f64_s", "i32.trunc_f64_u", "i64.extend_i32_s",
    "i64.extend_i32_u", "i64.trunc_f32_s", "i64.trunc_f32_u", "i64.trunc_f64_s", "i64.trunc_f64_u", "f32.convert_i32_s",
    "f32.convert_i32_u", "f32.convert_i64_s", "f32.convert_i64_u", "f32.demote_f64", "f64.convert_i32_s", "f64.convert_i32_u",
    "f64.convert_i64_s", "f64.convert_i64_u", "f64.promote_f32", "i32.reinterpret_f32", "i64.reinterpret_f64",
    "f32.reinterpret_i32", "f64.reinterpret_i64",
    "i32.extend8_s", "i32.extend16_s", "i64.extend8_s", "i64.extend16_s", "i64.extend32_s",
};
static_assert(ARRAY_COUNT(NUMERIC) == 0xC4 - 0x45 + 1, "numeric opcode table");

// ---- 0xFC ----
const OpRow FC_ROWS[WOP_FC_MAX] = {
    { "i32.trunc_sat_f32_s", WI_NONE, 0 }, { "i32.trunc_sat_f32_u", WI_NONE, 0 }, { "i32.trunc_sat_f64_s", WI_NONE, 0 },
    { "i32.trunc_sat_f64_u", WI_NONE, 0 }, { "i64.trunc_sat_f32_s", WI_NONE, 0 }, { "i64.trunc_sat_f32_u", WI_NONE, 0 },
    { "i64.trunc_sat_f64_s", WI_NONE, 0 }, { "i64.trunc_sat_f64_u", WI_NONE, 0 }, { "memory.init", WI_MEM_INIT, 0 },
    { "data.drop", WI_DATA, 0 }, { "memory.copy", WI_MEM_COPY, 0 }, { "memory.fill", WI_MEM, 0 },
    { "table.init", WI_TABLE_INIT, 0 }, { "elem.drop", WI_ELEM, 0 }, { "table.copy", WI_TABLE_COPY, 0 },
    { "table.grow", WI_TABLE, 0 }, { "table.size", WI_TABLE, 0 }, { "table.fill", WI_TABLE, 0 },
    { nullptr, 0, 0 },
    { "i64.add128", WI_NONE, 0 }, { "i64.sub128", WI_NONE, 0 },
    { "i64.mul_wide_s", WI_NONE, 0 }, { "i64.mul_wide_u", WI_NONE, 0 },
};

// ---- 0xFD (SIMD + relaxed SIMD), names indexed by sub-opcode; null = reserved ----
const char* const FD_NAMES[WOP_FD_MAX] = {
    /*00*/ "v128.load", "v128.load8x8_s", "v128.load8x8_u", "v128.load16x4_s", "v128.load16x4_u", "v128.load32x2_s",
    "v128.load32x2_u", "v128.load8_splat", "v128.load16_splat", "v128.load32_splat", "v128.load64_splat", "v128.store",
    /*0C*/ "v128.const", "i8x16.shuffle", "i8x16.swizzle", "i8x16.splat", "i16x8.splat", "i32x4.splat", "i64x2.splat",
    "f32x4.splat", "f64x2.splat",
    /*15*/ "i8x16.extract_lane_s", "i8x16.extract_lane_u", "i8x16.replace_lane", "i16x8.extract_lane_s",
    "i16x8.extract_lane_u", "i16x8.replace_lane", "i32x4.extract_lane", "i32x4.replace_lane", "i64x2.extract_lane",
    "i64x2.replace_lane", "f32x4.extract_lane", "f32x4.replace_lane", "f64x2.extract_lane", "f64x2.replace_lane",
    /*23*/ "i8x16.eq", "i8x16.ne", "i8x16.lt_s", "i8x16.lt_u", "i8x16.gt_s", "i8x16.gt_u", "i8x16.le_s", "i8x16.le_u",
    "i8x16.ge_s", "i8x16.ge_u",
    /*2D*/ "i16x8.eq", "i16x8.ne", "i16x8.lt_s", "i16x8.lt_u", "i16x8.gt_s", "i16x8.gt_u", "i16x8.le_s", "i16x8.le_u",
    "i16x8.ge_s", "i16x8.ge_u",
    /*37*/ "i32x4.eq", "i32x4.ne", "i32x4.lt_s", "i32x4.lt_u", "i32x4.gt_s", "i32x4.gt_u", "i32x4.le_s", "i32x4.le_u",
    "i32x4.ge_s", "i32x4.ge_u",
    /*41*/ "f32x4.eq", "f32x4.ne", "f32x4.lt", "f32x4.gt", "f32x4.le", "f32x4.ge",
    /*47*/ "f64x2.eq", "f64x2.ne", "f64x2.lt", "f64x2.gt", "f64x2.le", "f64x2.ge",
    /*4D*/ "v128.not", "v128.and", "v128.andnot", "v128.or", "v128.xor", "v128.bitselect", "v128.any_true",
    /*54*/ "v128.load8_lane", "v128.load16_lane", "v128.load32_lane", "v128.load64_lane", "v128.store8_lane",
    "v128.store16_lane", "v128.store32_lane", "v128.store64_lane", "v128.load32_zero", "v128.load64_zero",
    /*5E*/ "f32x4.demote_f64x2_zero", "f64x2.promote_low_f32x4",
    /*60*/ "i8x16.abs", "i8x16.neg", "i8x16.popcnt", "i8x16.all_true", "i8x16.bitmask", "i8x16.narrow_i16x8_s",
    "i8x16.narrow_i16x8_u", "f32x4.ceil", "f32x4.floor", "f32x4.trunc", "f32x4.nearest", "i8x16.shl", "i8x16.shr_s",
    "i8x16.shr_u", "i8x16.add", "i8x16.add_sat_s",
    /*70*/ "i8x16.add_sat_u", "i8x16.sub", "i8x16.sub_sat_s", "i8x16.sub_sat_u", "f64x2.ceil", "f64x2.floor", "i8x16.min_s",
    "i8x16.min_u", "i8x16.max_s", "i8x16.max_u", "f64x2.trunc", "i8x16.avgr_u", "i16x8.extadd_pairwise_i8x16_s",
    "i16x8.extadd_pairwise_i8x16_u", "i32x4.extadd_pairwise_i16x8_s", "i32x4.extadd_pairwise_i16x8_u",
    /*80*/ "i16x8.abs", "i16x8.neg", "i16x8.q15mulr_sat_s", "i16x8.all_true", "i16x8.bitmask", "i16x8.narrow_i32x4_s",
    "i16x8.narrow_i32x4_u", "i16x8.extend_low_i8x16_s", "i16x8.extend_high_i8x16_s", "i16x8.extend_low_i8x16_u",
    "i16x8.extend_high_i8x16_u", "i16x8.shl", "i16x8.shr_s", "i16x8.shr_u", "i16x8.add", "i16x8.add_sat_s",
    /*90*/ "i16x8.add_sat_u", "i16x8.sub", "i16x8.sub_sat_s", "i16x8.sub_sat_u", "f64x2.nearest", "i16x8.mul", "i16x8.min_s",
    "i16x8.min_u", "i16x8.max_s", "i16x8.max_u", nullptr, "i16x8.avgr_u", "i16x8.extmul_low_i8x16_s",
    "i16x8.extmul_high_i8x16_s", "i16x8.extmul_low_i8x16_u", "i16x8.extmul_high_i8x16_u",
    /*A0*/ "i32x4.abs", "i32x4.neg", nullptr, "i32x4.all_true", "i32x4.bitmask", nullptr, nullptr,
    "i32x4.extend_low_i16x8_s", "i32x4.extend_high_i16x8_s", "i32x4.extend_low_i16x8_u", "i32x4.extend_high_i16x8_u",
    "i32x4.shl", "i32x4.shr_s", "i32x4.shr_u", "i32x4.add", nullptr,
    /*B0*/ nullptr, "i32x4.sub", nullptr, nullptr, nullptr, "i32x4.mul", "i32x4.min_s", "i32x4.min_u", "i32x4.max_s",
    "i32x4.max_u", "i32x4.dot_i16x8_s", nullptr, "i32x4.extmul_low_i16x8_s", "i32x4.extmul_high_i16x8_s",
    "i32x4.extmul_low_i16x8_u", "i32x4.extmul_high_i16x8_u",
    /*C0*/ "i64x2.abs", "i64x2.neg", nullptr, "i64x2.all_true", "i64x2.bitmask", nullptr, nullptr,
    "i64x2.extend_low_i32x4_s", "i64x2.extend_high_i32x4_s", "i64x2.extend_low_i32x4_u", "i64x2.extend_high_i32x4_u",
    "i64x2.shl", "i64x2.shr_s", "i64x2.shr_u", "i64x2.add", nullptr,
    /*D0*/ nullptr, "i64x2.sub", nullptr, nullptr, nullptr, "i64x2.mul", "i64x2.eq", "i64x2.ne", "i64x2.lt_s", "i64x2.gt_s",
    "i64x2.le_s", "i64x2.ge_s", "i64x2.extmul_low_i32x4_s", "i64x2.extmul_high_i32x4_s", "i64x2.extmul_low_i32x4_u",
    "i64x2.extmul_high_i32x4_u",
    /*E0*/ "f32x4.abs", "f32x4.neg", nullptr, "f32x4.sqrt", "f32x4.add", "f32x4.sub", "f32x4.mul", "f32x4.div", "f32x4.min",
    "f32x4.max", "f32x4.pmin", "f32x4.pmax", "f64x2.abs", "f64x2.neg", nullptr, "f64x2.sqrt",
    /*F0*/ "f64x2.add", "f64x2.sub", "f64x2.mul", "f64x2.div", "f64x2.min", "f64x2.max", "f64x2.pmin", "f64x2.pmax",
    "i32x4.trunc_sat_f32x4_s", "i32x4.trunc_sat_f32x4_u", "f32x4.convert_i32x4_s", "f32x4.convert_i32x4_u",
    "i32x4.trunc_sat_f64x2_s_zero", "i32x4.trunc_sat_f64x2_u_zero", "f64x2.convert_low_i32x4_s",
    "f64x2.convert_low_i32x4_u",
    /*100*/ "i8x16.relaxed_swizzle", "i32x4.relaxed_trunc_f32x4_s", "i32x4.relaxed_trunc_f32x4_u",
    "i32x4.relaxed_trunc_f64x2_s_zero", "i32x4.relaxed_trunc_f64x2_u_zero", "f32x4.relaxed_madd", "f32x4.relaxed_nmadd",
    "f64x2.relaxed_madd", "f64x2.relaxed_nmadd", "i8x16.relaxed_laneselect", "i16x8.relaxed_laneselect",
    "i32x4.relaxed_laneselect", "i64x2.relaxed_laneselect", "f32x4.relaxed_min", "f32x4.relaxed_max", "f64x2.relaxed_min",
    /*110*/ "f64x2.relaxed_max", "i16x8.relaxed_q15mulr_s", "i16x8.relaxed_dot_i8x16_i7x16_s",
    "i32x4.relaxed_dot_i8x16_i7x16_add_s",
};
static_assert(ARRAY_COUNT(FD_NAMES) == WOP_FD_MAX, "simd opcode table");

// ---- 0xFB (GC) ----
const OpRow FB_ROWS[WOP_FB_MAX] = {
    { "struct.new", WI_TYPE, 0 }, { "struct.new_default", WI_TYPE, 0 }, { "struct.get", WI_TYPE_FIELD, 0 },
    { "struct.get_s", WI_TYPE_FIELD, 0 }, { "struct.get_u", WI_TYPE_FIELD, 0 }, { "struct.set", WI_TYPE_FIELD, 0 },
    { "array.new", WI_TYPE, 0 }, { "array.new_default", WI_TYPE, 0 }, { "array.new_fixed", WI_TYPE_U32, 0 },
    { "array.new_data", WI_TYPE_DATA, 0 }, { "array.new_elem", WI_TYPE_ELEM, 0 }, { "array.get", WI_TYPE, 0 },
    { "array.get_s", WI_TYPE, 0 }, { "array.get_u", WI_TYPE, 0 }, { "array.set", WI_TYPE, 0 }, { "array.len", WI_NONE, 0 },
    { "array.fill", WI_TYPE, 0 }, { "array.copy", WI_TYPE_TYPE, 0 }, { "array.init_data", WI_TYPE_DATA, 0 },
    { "array.init_elem", WI_TYPE_ELEM, 0 }, { "ref.test", WI_HEAP, 0 }, { "ref.test", WI_HEAP, 0 },
    { "ref.cast", WI_HEAP, 0 }, { "ref.cast", WI_HEAP, 0 }, { "br_on_cast", WI_BR_CAST, 0 },
    { "br_on_cast_fail", WI_BR_CAST, 0 }, { "any.convert_extern", WI_NONE, 0 }, { "extern.convert_any", WI_NONE, 0 },
    { "ref.i31", WI_NONE, 0 }, { "i31.get_s", WI_NONE, 0 }, { "i31.get_u", WI_NONE, 0 },
    { "struct.new_desc", WI_TYPE, 0 }, { "struct.new_default_desc", WI_TYPE, 0 }, { "ref.get_desc", WI_TYPE, 0 },
    { "ref.cast_desc_eq", WI_HEAP, 0 }, { "ref.cast_desc_eq_null", WI_HEAP, 0 },
    { "br_on_cast_desc_eq", WI_BR_CAST, 0 }, { "br_on_cast_desc_eq_fail", WI_BR_CAST, 0 },
};

struct Tables {
    OpRow main[256];
    OpRow fd[WOP_FD_MAX];
    OpRow fe[WOP_FE_MAX];
    char fe_names[WOP_FE_MAX][32];
};

u8 fd_imm(u32 sub) {
    if (sub <= 11 || sub == 0x5C || sub == 0x5D) return WI_MEMARG;
    if (sub == 12) return WI_V128;
    if (sub == 13) return WI_SHUFFLE;
    if (sub >= 0x15 && sub <= 0x22) return WI_LANE;
    if (sub >= 0x54 && sub <= 0x5B) return WI_MEMARG_LANE;
    return WI_NONE;
}

u8 fd_nat(u32 sub) {
    static const u8 load_nat[12] = { 4, 3, 3, 3, 3, 3, 3, 0, 1, 2, 3, 4 };
    if (sub <= 11) return load_nat[sub];
    if (sub >= 0x54 && sub <= 0x5B) return (u8)((sub - 0x54) & 3);
    if (sub == 0x5C) return 2;
    if (sub == 0x5D) return 3;
    return 0;
}

Tables build_tables() {
    Tables t = {};
    for (const MainRow& r : MAIN_ROWS) t.main[r.op] = OpRow{ r.name, r.imm, r.nat };
    for (u32 i = 0; i < ARRAY_COUNT(NUMERIC); ++i) t.main[0x45 + i] = OpRow{ NUMERIC[i], WI_NONE, 0 };
    for (u32 i = 0; i < WOP_FD_MAX; ++i) t.fd[i] = OpRow{ FD_NAMES[i], fd_imm(i), fd_nat(i) };
    // 0xFE: notify / wait / fence, then loads, stores and the read-modify-write groups (7 widths each).
    snprintf(t.fe_names[0], 32, "memory.atomic.notify");
    snprintf(t.fe_names[1], 32, "memory.atomic.wait32");
    snprintf(t.fe_names[2], 32, "memory.atomic.wait64");
    snprintf(t.fe_names[3], 32, "atomic.fence");
    t.fe[0] = OpRow{ t.fe_names[0], WI_MEMARG, 2 };
    t.fe[1] = OpRow{ t.fe_names[1], WI_MEMARG, 2 };
    t.fe[2] = OpRow{ t.fe_names[2], WI_MEMARG, 3 };
    t.fe[3] = OpRow{ t.fe_names[3], WI_FENCE, 0 };
    static const char* const LD[7] = { "i32.atomic.load", "i64.atomic.load", "i32.atomic.load8_u", "i32.atomic.load16_u",
                                       "i64.atomic.load8_u", "i64.atomic.load16_u", "i64.atomic.load32_u" };
    static const char* const ST[7] = { "i32.atomic.store", "i64.atomic.store", "i32.atomic.store8", "i32.atomic.store16",
                                       "i64.atomic.store8", "i64.atomic.store16", "i64.atomic.store32" };
    static const u8 NAT[7] = { 2, 3, 0, 1, 0, 1, 2 };
    static const char* const RMW[7] = { "add", "sub", "and", "or", "xor", "xchg", "cmpxchg" };
    static const char* const WIDTH[7] = { "i32.atomic.rmw.%s", "i64.atomic.rmw.%s", "i32.atomic.rmw8.%s_u",
                                          "i32.atomic.rmw16.%s_u", "i64.atomic.rmw8.%s_u", "i64.atomic.rmw16.%s_u",
                                          "i64.atomic.rmw32.%s_u" };
    for (u32 i = 0; i < 7; ++i) {
        snprintf(t.fe_names[0x10 + i], 32, "%s", LD[i]);
        snprintf(t.fe_names[0x17 + i], 32, "%s", ST[i]);
        t.fe[0x10 + i] = OpRow{ t.fe_names[0x10 + i], WI_MEMARG, NAT[i] };
        t.fe[0x17 + i] = OpRow{ t.fe_names[0x17 + i], WI_MEMARG, NAT[i] };
    }
    for (u32 g = 0; g < 7; ++g)
        for (u32 i = 0; i < 7; ++i) {
            const u32 sub = 0x1E + g * 7 + i;
            snprintf(t.fe_names[sub], 32, WIDTH[i], RMW[g]);
            t.fe[sub] = OpRow{ t.fe_names[sub], WI_MEMARG, NAT[i] };
        }
    return t;
}

const Tables& tables() {
    static const Tables t = build_tables();
    return t;
}

const OpRow* row_of(u16 op) {
    const Tables& t = tables();
    if (op < 0x100) return t.main[op].name ? &t.main[op] : nullptr;
    if (op >= WOP_FC && op < WOP_FC + WOP_FC_MAX) return FC_ROWS[op - WOP_FC].name ? &FC_ROWS[op - WOP_FC] : nullptr;
    if (op >= WOP_FD && op < WOP_FD + WOP_FD_MAX) return t.fd[op - WOP_FD].name ? &t.fd[op - WOP_FD] : nullptr;
    if (op >= WOP_FE && op < WOP_FE + WOP_FE_MAX) return t.fe[op - WOP_FE].name ? &t.fe[op - WOP_FE] : nullptr;
    if (op >= WOP_FB && op < WOP_FB + WOP_FB_MAX) return FB_ROWS[op - WOP_FB].name ? &FB_ROWS[op - WOP_FB] : nullptr;
    return nullptr;
}

bool is_store(u16 op) {
    if (op >= 0x36 && op <= 0x3E) return true;
    if (op == WOP_FD + 11 || (op >= WOP_FD + 0x58 && op <= WOP_FD + 0x5B)) return true;
    return op >= WOP_FE + 0x17 && op < WOP_FE + WOP_FE_MAX;     // atomic stores + read-modify-write
}

}  // namespace

const char* wasm_op_name(u16 op) {
    const OpRow* r = row_of(op);
    return r ? r->name : nullptr;
}

// ---- types ----

bool wasm_read_heap(VmReader* r, i32* out) {
    const i64 v = vr_sleb(r, 33);
    if (r->bad || v < -0x40 || v >= 0x7FFFFFFF) return false;          // abstract heap types are single-byte negative codes
    *out = v < 0 ? (i32)(u8)(v & 0x7F) | (i32)0x80000000 : (i32)v;
    return true;
}

bool wasm_read_val(VmReader* r, WasmVal* out) {
    const u8 b = vr_u8(r);
    if (r->bad) return false;
    if (b == 0x63 || b == 0x64) {
        i32 h;
        if (!wasm_read_heap(r, &h)) return false;
        *out = (WasmVal)b | (WasmVal)(u32)h << 32;
        return true;
    }
    // numeric / vector / abstract reference shorthands
    if ((b >= 0x7B && b <= 0x7F) || (b >= 0x68 && b <= 0x75) || b == 0x78 || b == 0x77) {
        *out = b;
        return true;
    }
    return false;
}

bool wasm_read_blocktype(VmReader* r, i64* bt, WasmVal* val) {
    *val = 0;
    if (!vr_has(r, 1)) return vr_fail(r);
    const u8 b = r->p[r->pos];
    if (b == 0x40) { ++r->pos; *bt = -64; return true; }
    if (b == 0x63 || b == 0x64 || (b & 0xC0) == 0x40) {     // a value type (single-byte negative, or a ref type)
        if (!wasm_read_val(r, val)) return false;
        *bt = -(i64)(0x80 - (b & 0x7F));
        return true;
    }
    const i64 v = vr_sleb(r, 33);
    if (r->bad || v < 0) return false;
    *bt = v;
    return true;
}

static const char* abstract_heap(u8 code) {
    switch (code) {
        case 0x70: return "func"; case 0x6F: return "extern"; case 0x6E: return "any"; case 0x6D: return "eq";
        case 0x6C: return "i31"; case 0x6B: return "struct"; case 0x6A: return "array"; case 0x71: return "none";
        case 0x72: return "noextern"; case 0x73: return "nofunc"; case 0x74: return "noexn"; case 0x69: return "exn";
        case 0x68: return "cont"; case 0x75: return "nocont";
        default: return nullptr;
    }
}

const char* wasm_heap_name(i32 heap, char* buf, u32 cap) {
    if (heap < 0) {
        const char* n = abstract_heap((u8)(heap & 0x7F));
        snprintf(buf, cap, "%s", n ? n : "?");
    } else {
        snprintf(buf, cap, "%d", heap);
    }
    return buf;
}

const char* wasm_val_name(WasmVal v, char* buf, u32 cap) {
    const u8 c = wv_code(v);
    const char* n = nullptr;
    switch (c) {
        case 0x7F: n = "i32"; break; case 0x7E: n = "i64"; break; case 0x7D: n = "f32"; break; case 0x7C: n = "f64"; break;
        case 0x7B: n = "v128"; break; case 0x78: n = "i8"; break; case 0x77: n = "i16"; break;
        case 0x70: n = "funcref"; break; case 0x6F: n = "externref"; break; case 0x6E: n = "anyref"; break;
        case 0x6D: n = "eqref"; break; case 0x6C: n = "i31ref"; break; case 0x6B: n = "structref"; break;
        case 0x6A: n = "arrayref"; break; case 0x71: n = "nullref"; break; case 0x72: n = "nullexternref"; break;
        case 0x73: n = "nullfuncref"; break; case 0x74: n = "nullexnref"; break; case 0x69: n = "exnref"; break;
        case 0x68: n = "contref"; break; case 0x75: n = "nullcontref"; break;
        default: break;
    }
    if (n) { snprintf(buf, cap, "%s", n); return buf; }
    if (c == 0x63 || c == 0x64) {
        char h[24];
        snprintf(buf, cap, "(ref %s%s)", c == 0x63 ? "null " : "", wasm_heap_name(wv_heap(v), h, sizeof(h)));
        return buf;
    }
    snprintf(buf, cap, "?%02X", c);
    return buf;
}

const char* wasm_type_text(const WasmInfo* w, u32 type, char* buf, u32 cap) {
    if (!cap) return buf;
    buf[0] = 0;
    if (!w || type >= w->type_count) { snprintf(buf, cap, "(type %u)", type); return buf; }
    const WasmType& t = w->types[type];
    u32 n = 0;
    auto put = [&](const char* s) {
        const u32 l = (u32)strlen(s);
        if (n + l + 1 > cap) return;
        memcpy(buf + n, s, l + 1);
        n += l;
    };
    char tmp[48];
    auto list = [&](u32 first, u32 count) {
        put("(");
        for (u32 i = 0; i < count && first + i < w->val_count; ++i) {
            if (i) put(", ");
            if (n + 64 > cap) { put("..."); break; }
            put(wasm_val_name(w->vals[first + i], tmp, sizeof(tmp)));
        }
        put(")");
    };
    if (t.form == WTF_FUNC) {
        list(t.first, t.params);
        put(" -> ");
        if (t.results == 1 && t.first + t.params < w->val_count) put(wasm_val_name(w->vals[t.first + t.params], tmp, sizeof(tmp)));
        else if (!t.results) put("nil");
        else list(t.first + t.params, t.results);
    } else {
        put(t.form == WTF_STRUCT ? "struct " : t.form == WTF_ARRAY ? "array " : "cont ");
        list(t.first, t.params);
    }
    return buf;
}

// ---- instruction decoding ----

bool wasm_decode_op(const u8* p, u32 avail, WasmOp* out) {
    *out = {};
    VmReader r = vr_make(p, avail);
    const u8 b = vr_u8(&r);
    if (r.bad) return false;
    u16 op = b;
    if (b == 0xFC || b == 0xFD || b == 0xFE || b == 0xFB) {
        const u32 sub = vr_uleb32(&r);
        if (r.bad) return false;
        const u32 base = b == 0xFC ? WOP_FC : b == 0xFD ? WOP_FD : b == 0xFE ? WOP_FE : WOP_FB;
        const u32 max = b == 0xFC ? WOP_FC_MAX : b == 0xFD ? WOP_FD_MAX : b == 0xFE ? WOP_FE_MAX : WOP_FB_MAX;
        if (sub >= max) return false;
        op = (u16)(base + sub);
    }
    const OpRow* row = row_of(op);
    if (!row) return false;
    out->op = op;
    out->imm = row->imm;
    auto memarg = [&]() {
        u32 flags = vr_uleb32(&r);
        if (flags >= 128) return vr_fail(&r);
        if (flags & 0x40) { out->c = vr_uleb32(&r); flags &= ~0x40u; }
        out->vec_off = (u32)r.pos;             // where the offset LEB starts (relocation sites)
        out->a = flags;
        out->b = vr_uleb(&r, 64);
        return !r.bad;
    };
    switch (row->imm) {
        case WI_NONE: break;
        case WI_BLOCK:
            if (!wasm_read_blocktype(&r, &out->bt, &out->bt_val)) return false;
            break;
        case WI_LABEL: case WI_FUNC: case WI_TYPE: case WI_LOCAL: case WI_GLOBAL: case WI_TABLE: case WI_TAG: case WI_DATA:
        case WI_ELEM: case WI_MEM:
            out->a = vr_uleb32(&r);
            break;
        case WI_BR_TABLE: {
            const u32 n = vr_uleb32(&r);
            if (r.bad || n > vr_left(&r)) return false;
            out->vec_off = (u32)r.pos;
            out->vec_count = n;
            for (u32 i = 0; i < n && !r.bad; ++i) vr_uleb32(&r);
            out->a = vr_uleb32(&r);            // default label
            break;
        }
        case WI_CALL_IND: case WI_MEM_INIT: case WI_MEM_COPY: case WI_TABLE_INIT: case WI_TABLE_COPY: case WI_TYPE_FIELD:
        case WI_TYPE_U32: case WI_TYPE_TYPE: case WI_TYPE_DATA: case WI_TYPE_ELEM:
            out->a = vr_uleb32(&r);
            out->b = vr_uleb32(&r);
            break;
        case WI_MEMARG:
            if (!memarg()) return false;
            break;
        case WI_MEMARG_LANE:
            if (!memarg()) return false;
            out->bt = vr_u8(&r);
            break;
        case WI_I32: out->a = (u64)(i64)vr_sleb(&r, 32); break;
        case WI_I64: out->a = (u64)vr_sleb(&r, 64); break;
        case WI_F32: out->a = vr_u32(&r); break;
        case WI_F64: out->a = vr_u64(&r); break;
        case WI_SELECT_T: {
            const u32 n = vr_uleb32(&r);
            if (r.bad || n > vr_left(&r)) return false;
            out->vec_off = (u32)r.pos;
            out->vec_count = n;
            for (u32 i = 0; i < n; ++i) {
                WasmVal v;
                if (!wasm_read_val(&r, &v)) return false;
                if (!i) out->bt_val = v;
            }
            break;
        }
        case WI_HEAP: {
            i32 h;
            if (!wasm_read_heap(&r, &h)) return false;
            out->a = (u64)(u32)h;
            break;
        }
        case WI_TRY_TABLE: {
            if (!wasm_read_blocktype(&r, &out->bt, &out->bt_val)) return false;
            const u32 n = vr_uleb32(&r);
            if (r.bad || n > vr_left(&r)) return false;
            out->vec_off = (u32)r.pos;
            out->vec_count = n;
            for (u32 i = 0; i < n && !r.bad; ++i) {
                const u8 k = vr_u8(&r);
                if (k > 3) return false;
                if (k < 2) vr_uleb32(&r);      // tag
                vr_uleb32(&r);                 // label
            }
            break;
        }
        case WI_V128: case WI_SHUFFLE:
            out->vec_off = (u32)r.pos;
            vr_skip(&r, 16);
            break;
        case WI_LANE: out->a = vr_u8(&r); break;
        case WI_FENCE: out->a = vr_u8(&r); break;
        case WI_BR_CAST: {
            out->a = vr_u8(&r);                // flags: bit 0 source nullable, bit 1 target nullable
            out->b = vr_uleb32(&r);            // label
            i32 h1, h2;
            if (!wasm_read_heap(&r, &h1) || !wasm_read_heap(&r, &h2)) return false;
            out->c = (u64)(u32)h1 | (u64)(u32)h2 << 32;
            break;
        }
        default: return false;
    }
    if (r.bad || !r.pos) return false;
    out->len = (u32)r.pos;
    out->len_ok = 1;
    return true;
}

// ---- structured blocks ----

static bool opens_block(u16 op) { return op == 0x02 || op == 0x03 || op == 0x04 || op == 0x06 || op == 0x1F; }

bool wasm_scan_blocks(const u8* mem, Rva code, Rva end, Vec<WasmBlk>* out, u32* unbalanced) {
    constexpr u32 MAX_DEPTH = 0xFFFF;
    const u32 body = out->count;
    WasmBlk b = { code, RVA_NONE, RVA_NONE, VM_NONE, 0, 0 };
    if (!vec_push(out, b)) return false;
    u32 top = body;                                     // innermost open block
    bool ok = true;
    for (Rva r = code; r < end;) {
        WasmOp op;
        if (!wasm_decode_op(mem + r, end - r, &op)) { ok = false; break; }
        if (opens_block(op.op)) {
            const u16 depth = out->data[top].depth;
            if (depth >= MAX_DEPTH - 1) { ok = false; break; }
            WasmBlk n = { r, RVA_NONE, RVA_NONE, top, (u16)(depth + 1), (u8)op.op };
            if (!vec_push(out, n)) return false;
            top = out->count - 1;
        } else if (op.op == 0x05 || op.op == 0x07 || op.op == 0x19) {          // else / catch / catch_all
            if (out->data[top].mid == RVA_NONE && top != body) out->data[top].mid = r;
        } else if (op.op == 0x0B || op.op == 0x18) {                            // end / delegate
            out->data[top].end = r;
            if (top == body) {
                if (r + op.len != end) ok = false;      // trailing bytes after the body's end
                break;
            }
            top = out->data[top].parent;
        }
        r += op.len;
    }
    if (out->data[body].end == RVA_NONE) ok = false;
    if (!ok && unbalanced) ++*unbalanced;
    return ok;
}

u32 wasm_func_of_method(const WasmInfo* w, u32 method) {
    if (!w || method == VM_NONE) return VM_NONE;
    const u64 f = (u64)method + w->func_imports;
    return f < w->func_count && w->funcs[f].method == method ? (u32)f : VM_NONE;
}

u32 wasm_blk_at(const WasmInfo* w, const WasmFunc* f, Rva rva) {
    if (!w || !f || !f->blk_count || f->first_blk + f->blk_count > w->blk_count) return VM_NONE;
    const WasmBlk* b = w->blks + f->first_blk;
    u32 lo = 1, hi = f->blk_count;                      // last nested block starting before rva
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b[mid].start < rva) lo = mid + 1;
        else hi = mid;
    }
    u32 k = f->first_blk + lo - 1;
    for (u32 guard = 0; guard <= 0x10000 && k != VM_NONE; ++guard) {
        const WasmBlk& x = w->blks[k];
        if (k == f->first_blk) return k;
        if (x.start < rva && (x.end == RVA_NONE || rva <= x.end)) return k;
        k = x.parent;
    }
    return f->first_blk;
}

Rva wasm_branch_target(const WasmInfo* w, const WasmFunc* f, Rva rva, u64 depth) {
    u32 k = wasm_blk_at(w, f, rva);
    if (k == VM_NONE) return RVA_NONE;
    if (k != f->first_blk && w->blks[k].end == rva) k = w->blks[k].parent;    // a branch can't sit on its block's end
    for (u64 i = 0; i < depth; ++i) {
        if (k == VM_NONE || k == f->first_blk) return RVA_NONE;
        k = w->blks[k].parent;
    }
    if (k == VM_NONE) return RVA_NONE;
    const WasmBlk& x = w->blks[k];
    return x.op == 0x03 ? x.start : x.end;
}

static u32 blk_starting(const WasmInfo* w, const WasmFunc* f, Rva rva) {
    if (!w || !f || !f->blk_count || f->first_blk + f->blk_count > w->blk_count) return VM_NONE;
    const WasmBlk* b = w->blks + f->first_blk;
    u32 lo = 1, hi = f->blk_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b[mid].start < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < f->blk_count && b[lo].start == rva ? f->first_blk + lo : VM_NONE;
}

// ---- the ISA row ----

namespace {

const WasmFunc* func_of(const IsaCtx* c, const WasmInfo* w) {
    const u32 f = wasm_func_of_method(w, c->method);
    return f == VM_NONE ? nullptr : &w->funcs[f];
}

Rva func_target(const IsaCtx* c, const WasmInfo* w, u64 index, bool* import) {
    *import = false;
    if (!w || index >= w->func_count) return RVA_NONE;
    const WasmFunc& f = w->funcs[index];
    if (f.ref != VM_NONE && f.ref < c->mod->ref_count) { *import = true; return c->mod->refs[f.ref].slot; }
    if (f.method != VM_NONE && f.method < c->mod->method_count) return c->mod->methods[f.method].code;
    return RVA_NONE;
}

Rva global_slot(const IsaCtx* c, const WasmInfo* w, u64 index) {
    if (!w || index >= w->global_count) return RVA_NONE;
    const WasmGlobal& g = w->globals[index];
    if (g.ref != VM_NONE && g.ref < c->mod->ref_count) return c->mod->refs[g.ref].slot;
    return g.slot;
}

// Linear address -> Rva when it falls inside a placed data segment (strict: constants are mostly not addresses), or
// anywhere in the mapped linear memory (`any_mapped`: memarg offsets above the lowest data segment).
Rva data_addr(const WasmInfo* w, u32 mem_idx, u64 addr, bool any_mapped) {
    if (!w) return RVA_NONE;
    Rva mbase = RVA_NONE;
    u64 mmapped = 0;
    u64 dlow = ~0ull;
    const u32* by_off = nullptr;
    u32 by_off_count = 0;
    if (w->mem_maps && mem_idx < w->mem_count) {
        const WasmMemMap& mm = w->mem_maps[mem_idx];
        mbase = mm.base;
        mmapped = mm.mapped;
        dlow = mm.data_low;
        by_off = mm.data_by_off;
        by_off_count = mm.data_by_off_count;
    } else if (mem_idx == 0) {
        mbase = w->mem_base;
        mmapped = w->mem_mapped;
        dlow = w->data_low;
        by_off = w->data_by_off;
        by_off_count = w->data_by_off_count;
    }
    if (mbase == RVA_NONE || addr >= mmapped) return RVA_NONE;
    if (any_mapped) return addr >= dlow ? mbase + (Rva)addr : RVA_NONE;
    u32 lo = 0, hi = by_off_count;           // last placed segment starting at or before addr
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (w->datas[by_off[mid]].offset <= addr) lo = mid + 1;
        else hi = mid;
    }
    if (!lo) return RVA_NONE;
    const WasmData& d = w->datas[by_off[lo - 1]];
    return addr - d.offset < d.size ? mbase + (Rva)addr : RVA_NONE;
}

bool reloc_site(const WasmInfo* w, Rva at) {
    u32 lo = 0, hi = w->addr_site_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (w->addr_sites[mid] < at) lo = mid + 1;
        else hi = mid;
    }
    return lo < w->addr_site_count && w->addr_sites[lo] == at;
}

bool wasm_isa_decode(const IsaCtx* c, const u8* p, u32 avail, Rva rva, VmInsn* out) {
    WasmOp op;
    if (!wasm_decode_op(p, avail, &op)) return false;
    out->len = op.len;
    out->op = op.op;
    const WasmInfo* w = wasm_info(c->mod);
    const WasmFunc* f = w ? func_of(c, w) : nullptr;
    out->nops = 0;
    switch (op.op) {
        case 0x00: case 0x08: case 0x09: case 0x0A: out->flow = FLOW_TRAP; break;      // unreachable / throw*
        case 0x0F: out->flow = FLOW_RET; break;
        case 0x0C: case 0x0D: case 0xD5: case 0xD6:
            out->flow = op.op == 0x0C ? FLOW_JMP : FLOW_JCC;
            out->target = f ? wasm_branch_target(w, f, rva, op.a) : RVA_NONE;
            if (out->target == RVA_NONE) out->flow = op.op == 0x0C ? FLOW_JMP_IND : FLOW_NONE;
            break;
        case WOP_FB + 24: case WOP_FB + 25:
            out->flow = FLOW_JCC;
            out->target = f ? wasm_branch_target(w, f, rva, op.b) : RVA_NONE;
            if (out->target == RVA_NONE) out->flow = FLOW_NONE;
            break;
        case 0x0E:
            out->flow = FLOW_JMP_TABLE;
            out->flags = VMI_SWITCH;
            break;
        case 0x04: {                                    // if: false edge to the else branch / the end
            const u32 k = f ? blk_starting(w, f, rva) : VM_NONE;
            if (k != VM_NONE) {
                const WasmBlk& b = w->blks[k];
                out->target = b.mid != RVA_NONE ? b.mid + 1 : b.end;
                if (out->target != RVA_NONE) out->flow = FLOW_JCC;
            }
            break;
        }
        case 0x05: case 0x07: case 0x19: {             // else / catch / catch_all: the previous arm jumps to the end
            const u32 k = f ? wasm_blk_at(w, f, rva) : VM_NONE;
            if (k != VM_NONE && k != f->first_blk && w->blks[k].end != RVA_NONE) {
                out->flow = FLOW_JMP;
                out->target = w->blks[k].end;
            }
            break;
        }
        case 0x0B:
            if (c->func != RVA_NONE && c->func_size && rva + 1 == c->func + c->func_size) out->flow = FLOW_RET;
            break;
        case 0x10: case 0x12: {
            bool imp;
            out->target = func_target(c, w, op.a, &imp);
            out->flow = op.op == 0x10 ? FLOW_CALL : FLOW_RET;      // return_call: tail call (jump xref to the callee)
            if (imp) out->flags |= VMI_CALL_IMPORT;
            if (out->target == RVA_NONE && op.op == 0x10) out->flow = FLOW_CALL_IND;
            break;
        }
        case 0x11: case 0x14: out->flow = FLOW_CALL_IND; break;
        case 0x13: case 0x15: out->flow = FLOW_RET; break;
        case 0xD2: {
            bool imp;
            out->ref = func_target(c, w, op.a, &imp);
            out->ref_kind = VACC_OFFSET;
            break;
        }
        case 0x23: case 0x24:
            out->ref = global_slot(c, w, op.a);
            out->ref_kind = op.op == 0x24 ? VACC_WRITE : VACC_READ;
            break;
        case 0x41: case 0x42: {
            const u64 v = op.op == 0x41 ? (u64)(u32)op.a : op.a;
            if (w && w->relocatable && !reloc_site(w, rva + 1)) break;     // objects: only relocated constants
            out->ref = data_addr(w, 0, v, w && w->relocatable);
            out->ref_kind = VACC_OFFSET;
            break;
        }
        case WOP_FC + 8: {                              // memory.init data, mem -> data xref to placed/passive segment
            if (w && op.a < w->data_count && w->datas[op.a].rva != RVA_NONE) {
                out->ref = w->datas[op.a].rva;
                out->ref_kind = VACC_READ;
            }
            break;
        }
        default:
            if ((op.imm == WI_MEMARG || op.imm == WI_MEMARG_LANE) && op.b && w && op.c < w->mem_count &&
                (!w->relocatable || reloc_site(w, rva + op.vec_off))) {
                // constant address in the memarg offset (wasm-ld code: i32.const 0; i32.load offset=<global>)
                out->ref = data_addr(w, (u32)op.c, op.b, true);
                out->ref_kind = is_store(op.op) ? VACC_WRITE : VACC_READ;
            }
            break;
    }
    out->ops[0] = (u32)op.a;
    out->ops[1] = (u32)op.b;
    out->nops = 2;
    return true;
}

u32 wasm_isa_targets(const IsaCtx* c, const VmInsn* in, Rva* out, u32 cap) {
    const WasmInfo* w = wasm_info(c->mod);
    if (!w || !c->img || in->rva >= c->img->mem_size) return 0;
    u32 avail = c->img->mem_size - in->rva;
    if (c->func != RVA_NONE && in->rva >= c->func && in->rva - c->func < c->func_size) {
        const u32 func_avail = c->func_size - (in->rva - c->func);
        if (func_avail < avail) avail = func_avail;
    }
    WasmOp op;
    if (!wasm_decode_op(c->img->mem + in->rva, avail, &op)) return 0;
    if (op.op == 0x0E) {
        const WasmFunc* f = func_of(c, w);
        if (!f) return 0;
        VmReader r = vr_make(c->img->mem + in->rva, op.len, op.vec_off);
        const u32 total = op.vec_count + 1;
        for (u32 i = 0; i <= op.vec_count; ++i) {
            const u32 label = vr_uleb32(&r);
            if (i < cap) out[i] = wasm_branch_target(w, f, in->rva, label);
        }
        return total;
    }
    if ((op.op == 0x11 || op.op == 0x13) && w->table_maps && op.b < w->table_count) {
        const WasmTableMap& tm = w->table_maps[op.b];
        u32 n = 0;
        for (u32 s = 0; s < tm.count && tm.first + s < w->table_func_count && n < 256; ++s) {
            const u32 fi = w->table_funcs[tm.first + s];
            if (fi == VM_NONE || fi >= w->func_count || !wasm_types_equal(w, w->funcs[fi].type, (u32)op.a)) continue;
            bool imp;
            const Rva tr = func_target(c, w, fi, &imp);
            if (tr == RVA_NONE) continue;
            bool dup = false;
            const u32 check = n < cap ? n : cap;
            for (u32 k = 0; k < check && !dup; ++k) dup = out[k] == tr;
            if (dup) continue;
            if (n < cap) out[n] = tr;
            ++n;
        }
        return n;
    }
    return 0;
}

void put_float(VmTokBuf* t, f64 v, bool is32, u64 bits) {
    if (isnan(v)) {
        const u64 payload = is32 ? bits & 0x7FFFFF : bits & 0xFFFFFFFFFFFFFull;
        const bool neg = is32 ? (bits >> 31) & 1 : (bits >> 63) & 1;
        const u64 canon = is32 ? 0x400000 : 0x8000000000000ull;
        if (payload == canon) vt_put(t, VT_NUM, "%snan", neg ? "-" : "");
        else vt_put(t, VT_NUM, "%snan:0x%llx", neg ? "-" : "", (unsigned long long)payload);
    } else if (isinf(v)) {
        vt_put(t, VT_NUM, v < 0 ? "-inf" : "inf");
    } else {
        vt_put(t, VT_NUM, is32 ? "%.9g" : "%.17g", v);
    }
}

void put_name_or_index(VmTokBuf* t, const VmModule* m, u32 name, u64 index) {
    if (name) vt_put(t, VT_NAME, "$%s", vm_str(m, name));
    else vt_put(t, VT_NUM, "%llu", (unsigned long long)index);
}

void put_blocktype(VmTokBuf* t, const WasmInfo* w, const WasmOp& op) {
    if (op.bt == -64) return;
    char tmp[64];
    if (op.bt >= 0) {
        vt_put(t, VT_TEXT, "(type %lld)", (long long)op.bt);
        if (w && (u64)op.bt < w->type_count) {
            char sig[160];
            vt_put(t, VT_COMMENT, " ;; %s", wasm_type_text(w, (u32)op.bt, sig, sizeof(sig)));
        }
    } else {
        vt_put(t, VT_TEXT, "(result %s)", wasm_val_name(op.bt_val, tmp, sizeof(tmp)));
    }
}

u32 indent_of(const WasmInfo* w, const WasmFunc* f, Rva rva, u16 op) {
    const u32 k = wasm_blk_at(w, f, rva);
    if (k == VM_NONE) return 0;
    const WasmBlk& b = w->blks[k];
    u32 d = b.depth;
    const bool boundary = op == 0x0B || op == 0x18 || ((op == 0x05 || op == 0x07 || op == 0x19) && k != f->first_blk);
    if (boundary && d) --d;
    return d;
}

u32 wasm_isa_format(const IsaCtx* c, const VmInsn* in, VmTokBuf* t) {
    const WasmInfo* w = wasm_info(c->mod);
    const WasmFunc* f = w ? func_of(c, w) : nullptr;
    const VmModule* m = c->mod;
    WasmOp op;
    const u32 avail = c->func != RVA_NONE && in->rva >= c->func && in->rva - c->func < c->func_size
                          ? c->func + c->func_size - in->rva : c->img->mem_size - in->rva;
    if (in->rva >= c->img->mem_size || !wasm_decode_op(c->img->mem + in->rva, avail, &op)) return 0;
    const u8* p = c->img->mem + in->rva;
    if (f) {
        u32 d = indent_of(w, f, in->rva, op.op);
        if (d > 16) d = 16;
        if (d) vt_put(t, VT_TEXT, "%*s", (int)(d * 2), "");
    }
    vt_put(t, VT_MNEMONIC, "%s", wasm_op_name(op.op));
    char tmp[96];
    auto label = [&](u64 depth, Rva target) {
        vt_put(t, VT_NUM, "%llu", (unsigned long long)depth);
        if (target != RVA_NONE) {
            vt_text(t, VT_TEXT, " -> ", 4);
            vt_addr(t, target);
        }
    };
    auto memarg = [&]() {
        if (op.c) vt_put(t, VT_NUM, "%llu", (unsigned long long)op.c);
        if (op.b) vt_put(t, VT_TEXT, "%soffset=%llu", op.c ? " " : "", (unsigned long long)op.b);
        const OpRow* row = row_of(op.op);
        if (row && op.a != row->nat) vt_put(t, VT_TEXT, "%salign=%llu", op.c || op.b ? " " : "", 1ull << (op.a & 63));
        if (in->ref != RVA_NONE) {
            vt_text(t, VT_COMMENT, " ;; ", 4);
            vt_addr(t, in->ref);
        }
    };
    switch (op.imm) {
        case WI_NONE: break;
        case WI_BLOCK: {
            const u32 k = f ? blk_starting(w, f, in->rva) : VM_NONE;
            const u32 nm = k != VM_NONE ? wasm_label_name(w, (u32)(f - w->funcs), k - f->first_blk - 1) : 0;
            if (nm) vt_put(t, VT_NAME, "$%s%s", vm_str(m, nm), op.bt != -64 ? " " : "");
            put_blocktype(t, w, op);
            break;
        }
        case WI_LABEL:
            if (op.op == 0x0C || op.op == 0x0D || op.op == 0xD5 || op.op == 0xD6) label(op.a, in->target);
            else vt_put(t, VT_NUM, "%llu", (unsigned long long)op.a);
            break;
        case WI_BR_TABLE: {
            VmReader r = vr_make(p, op.len, op.vec_off);
            char buf[512];
            u32 n = 0;
            for (u32 i = 0; i <= op.vec_count; ++i) {
                const u32 l = vr_uleb32(&r);
                if (n + 24 > sizeof(buf)) { n += snprintf(buf + n, sizeof(buf) - n, " ..."); break; }
                n += snprintf(buf + n, sizeof(buf) - n, "%s%u", i ? " " : "", l);
            }
            vt_text(t, VT_NUM, buf, n);
            break;
        }
        case WI_FUNC: {
            bool imp;
            const Rva target = func_target(c, w, op.a, &imp);
            if (target != RVA_NONE) vt_addr(t, target);
            else vt_put(t, VT_NUM, "%llu", (unsigned long long)op.a);
            break;
        }
        case WI_CALL_IND:
            if (op.b) vt_put(t, VT_NUM, "%llu", (unsigned long long)op.b);
            vt_put(t, VT_TEXT, "%s(type %llu)", op.b ? " " : "", (unsigned long long)op.a);
            if (w && op.a < w->type_count) {
                char sig[160];
                vt_put(t, VT_COMMENT, " ;; %s", wasm_type_text(w, (u32)op.a, sig, sizeof(sig)));
            }
            break;
        case WI_TYPE:
            vt_put(t, VT_NUM, "%llu", (unsigned long long)op.a);
            break;
        case WI_LOCAL: {
            const u32 fi = f ? (u32)(f - w->funcs) : VM_NONE;
            put_name_or_index(t, m, fi != VM_NONE ? wasm_local_name(w, fi, (u32)op.a) : 0, op.a);
            break;
        }
        case WI_GLOBAL: {
            const Rva s = global_slot(c, w, op.a);
            if (s != RVA_NONE) vt_addr(t, s);
            else vt_put(t, VT_NUM, "%llu", (unsigned long long)op.a);
            break;
        }
        case WI_TABLE:
            put_name_or_index(t, m, w && op.a < w->table_count ? w->tables[op.a].name : 0, op.a);
            break;
        case WI_TAG:
            put_name_or_index(t, m, w && op.a < w->tag_count ? w->tags[op.a].name : 0, op.a);
            break;
        case WI_MEM:
            if (op.a) put_name_or_index(t, m, w && op.a < w->mem_count ? w->mems[op.a].name : 0, op.a);
            break;
        case WI_DATA: case WI_ELEM:
            vt_put(t, VT_NUM, "%llu", (unsigned long long)op.a);
            break;
        case WI_MEMARG: memarg(); break;
        case WI_MEMARG_LANE:
            memarg();
            vt_put(t, VT_NUM, "%s%u", op.c || op.b || t->count > 1 ? " " : "", (u32)op.bt);
            break;
        case WI_I32:
            vt_put(t, VT_NUM, "%d", (i32)op.a);
            if (in->ref != RVA_NONE) {
                vt_text(t, VT_COMMENT, " ;; ", 4);
                vt_addr(t, in->ref);
            }
            break;
        case WI_I64:
            vt_put(t, VT_NUM, "%lld", (long long)op.a);
            if (in->ref != RVA_NONE) {
                vt_text(t, VT_COMMENT, " ;; ", 4);
                vt_addr(t, in->ref);
            }
            break;
        case WI_F32: {
            f32 v;
            const u32 bits = (u32)op.a;
            memcpy(&v, &bits, 4);
            put_float(t, v, true, bits);
            break;
        }
        case WI_F64: {
            f64 v;
            memcpy(&v, &op.a, 8);
            put_float(t, v, false, op.a);
            break;
        }
        case WI_SELECT_T: {
            VmReader r = vr_make(p, op.len, op.vec_off);
            char buf[256];
            u32 n = snprintf(buf, sizeof(buf), "(result");
            for (u32 i = 0; i < op.vec_count && n + 40 < sizeof(buf); ++i) {
                WasmVal v = 0;
                wasm_read_val(&r, &v);
                n += snprintf(buf + n, sizeof(buf) - n, " %s", wasm_val_name(v, tmp, sizeof(tmp)));
            }
            n += snprintf(buf + n, sizeof(buf) - n, ")");
            vt_text(t, VT_TEXT, buf, n);
            break;
        }
        case WI_HEAP: {
            const bool null_ = op.op == WOP_FB + 21 || op.op == WOP_FB + 23;
            if (op.op == 0xD0) vt_put(t, VT_TEXT, "%s", wasm_heap_name((i32)(u32)op.a, tmp, sizeof(tmp)));
            else vt_put(t, VT_TEXT, "(ref %s%s)", null_ ? "null " : "", wasm_heap_name((i32)(u32)op.a, tmp, sizeof(tmp)));
            break;
        }
        case WI_TRY_TABLE: {
            put_blocktype(t, w, op);
            VmReader r = vr_make(p, op.len, op.vec_off);
            static const char* const K[4] = { "catch", "catch_ref", "catch_all", "catch_all_ref" };
            for (u32 i = 0; i < op.vec_count && !t->full; ++i) {
                const u8 k = vr_u8(&r);
                const u32 tag = k < 2 ? vr_uleb32(&r) : 0;
                const u32 l = vr_uleb32(&r);
                if (k > 3) break;
                if (k < 2) vt_put(t, VT_TEXT, "%s(%s %u %u)", i || op.bt != -64 ? " " : "", K[k], tag, l);
                else vt_put(t, VT_TEXT, "%s(%s %u)", i || op.bt != -64 ? " " : "", K[k], l);
            }
            break;
        }
        case WI_MEM_INIT:                               // binary: data, memory; text: [memory] data
            if (op.b) vt_put(t, VT_NUM, "%llu %llu", (unsigned long long)op.b, (unsigned long long)op.a);
            else vt_put(t, VT_NUM, "%llu", (unsigned long long)op.a);
            break;
        case WI_MEM_COPY: case WI_TABLE_COPY:
            if (op.a || op.b) vt_put(t, VT_NUM, "%llu %llu", (unsigned long long)op.a, (unsigned long long)op.b);
            break;
        case WI_TABLE_INIT:                             // binary: elem, table; text: [table] elem
            if (op.b) vt_put(t, VT_NUM, "%llu %llu", (unsigned long long)op.b, (unsigned long long)op.a);
            else vt_put(t, VT_NUM, "%llu", (unsigned long long)op.a);
            break;
        case WI_V128: {
            u32 v[4];
            memcpy(v, p + op.vec_off, 16);
            vt_put(t, VT_NUM, "i32x4 0x%08x 0x%08x 0x%08x 0x%08x", v[0], v[1], v[2], v[3]);
            break;
        }
        case WI_SHUFFLE: {
            char buf[80];
            u32 n = 0;
            for (u32 i = 0; i < 16; ++i) n += snprintf(buf + n, sizeof(buf) - n, "%s%u", i ? " " : "", p[op.vec_off + i]);
            vt_text(t, VT_NUM, buf, n);
            break;
        }
        case WI_LANE: case WI_FENCE:
            if (op.imm == WI_LANE) vt_put(t, VT_NUM, "%llu", (unsigned long long)op.a);
            break;
        case WI_TYPE_FIELD: case WI_TYPE_U32: case WI_TYPE_TYPE: case WI_TYPE_DATA: case WI_TYPE_ELEM:
            vt_put(t, VT_NUM, "%llu %llu", (unsigned long long)op.a, (unsigned long long)op.b);
            break;
        case WI_BR_CAST: {
            char h1[24], h2[24];
            label(op.b, in->target);
            vt_put(t, VT_TEXT, " (ref %s%s) (ref %s%s)", op.a & 1 ? "null " : "", wasm_heap_name((i32)(u32)op.c, h1, sizeof(h1)),
                   op.a & 2 ? "null " : "", wasm_heap_name((i32)(u32)(op.c >> 32), h2, sizeof(h2)));
            break;
        }
        default: break;
    }
    return t->count;
}

const IsaDesc s_wasm_isa = { ISA_WASM, "Wasm", 0, wasm_isa_decode, wasm_isa_format, wasm_isa_targets, wasm_op_name, nullptr,
                             nullptr };
ISA_REGISTER(s_wasm_isa);

}  // namespace
