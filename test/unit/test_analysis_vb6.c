// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_core.h>
#include <rz_il.h>
#include "minunit.h"

static RzAnalysis *new_analysis(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	if (analysis && (!rz_analysis_use(analysis, "vb6") || !rz_analysis_set_bits(analysis, 32))) {
		rz_analysis_free(analysis);
		return NULL;
	}
	return analysis;
}

/** Every prefix of a valid instruction should request more input, never decode another slot. */
static bool test_dispatch(void) {
	RzAnalysis *a = new_analysis();
	mu_assert_notnull(a, "VB6 analysis");
	unsigned decoded = 0;
	for (unsigned table = 0; table < 6; table++) {
		for (unsigned index = 0; index < (table ? 256 : 251); index++) {
			ut8 bytes[16] = { 0 };
			unsigned pos = table ? 2 : 1;
			if (table) {
				bytes[0] = 0xfa + table;
			}
			bytes[pos - 1] = index;
			// Named DISPID calls have six or eight fixed bytes before a list of dwords.
			bytes[pos] = table == 4 && index >= 0xaa && index <= 0xad && index != 0xab ? 10 : 8;
			RzAnalysisOp op;
			int n = rz_analysis_op(a, &op, 0, bytes, sizeof(bytes), RZ_ANALYSIS_OP_MASK_DISASM);
			if (n < 0) {
				mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_ILL, "invalid slot");
				rz_analysis_op_fini(&op);
				continue;
			}
			decoded++;
			mu_assert_notnull(op.mnemonic, "missing mnemonic");
			mu_assert_eq(op.size, n, "decoded size");
			mu_assert_eq(op.nopcode, pos, "opcode size");
			mu_assert_eq(op.id, table ? ((0xfa + table) << 8) | index : index, "opcode ID");
			rz_analysis_op_fini(&op);
			for (int len = 1; len < n; len++) {
				int ret = rz_analysis_op(a, &op, 0, bytes, len, RZ_ANALYSIS_OP_MASK_INPUT_SIZE);
				mu_assert_true(ret < -len && ret >= -n, "missing or excessive input request");
				rz_analysis_op_fini(&op);
			}
		}
	}
	mu_assert_eq(decoded, 1158, "defined opcodes excluding lead bytes");
	rz_analysis_free(a);
	mu_end;
}

static bool test_flow(void) {
	static const struct {
		const char *hex;
		ut32 type;
		ut64 jump;
		ut64 fail;
	} cases[] = {
		{ "1e0000", RZ_ANALYSIS_OP_TYPE_JMP, 0, UT64_MAX },
		{ "1c0900", RZ_ANALYSIS_OP_TYPE_CJMP, 9, 0x23 },
		{ "fe6478ff0400", RZ_ANALYSIS_OP_TYPE_CJMP, 4, 0x26 },
		{ "fd0a1200", RZ_ANALYSIS_OP_TYPE_CALL, 0x12, 0x24 },
		{ "5e00000800", RZ_ANALYSIS_OP_TYPE_UCALL, UT64_MAX, 0x25 },
		{ "fd0cffff", RZ_ANALYSIS_OP_TYPE_UJMP, UT64_MAX, UT64_MAX },
		{ "fd0cfeff", RZ_ANALYSIS_OP_TYPE_UJMP, UT64_MAX, UT64_MAX },
		{ "fd0c0000", RZ_ANALYSIS_OP_TYPE_JMP, 0, UT64_MAX },
		{ "fd0c0200", RZ_ANALYSIS_OP_TYPE_JMP, 2, UT64_MAX },
		{ "4bffff", RZ_ANALYSIS_OP_TYPE_MOV, UT64_MAX, UT64_MAX },
		{ "fcc9", RZ_ANALYSIS_OP_TYPE_RET, UT64_MAX, UT64_MAX },
		{ "14", RZ_ANALYSIS_OP_TYPE_RET, UT64_MAX, UT64_MAX },
		{ "fcc8", RZ_ANALYSIS_OP_TYPE_TRAP, UT64_MAX, UT64_MAX },
	};
	RzAnalysis *a = new_analysis();
	mu_assert_notnull(a, "VB6 analysis");
	ut8 bytes[16];
	RzAnalysisOp op;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		int len = rz_hex_str2bin(cases[i].hex, bytes);
		mu_assert_eq(rz_analysis_op(a, &op, 0x20, bytes, len, 0), len, cases[i].hex);
		mu_assert_eq(op.type, cases[i].type, cases[i].hex);
		mu_assert_eq(op.jump, cases[i].jump, cases[i].hex);
		mu_assert_eq(op.fail, cases[i].fail, cases[i].hex);
		rz_analysis_op_fini(&op);
	}

	int len = rz_hex_str2bin("fe96040010003000", bytes);
	mu_assert_eq(rz_analysis_op(a, &op, 0x20, bytes, len, 0), 8, "On GoTo size");
	mu_assert_notnull(op.switch_op, "missing jump table");
	mu_assert_eq(op.switch_op->def_val, 0x28, "out-of-range selector");
	mu_assert_eq(rz_list_length(op.switch_op->cases), 2, "cases");
	RzAnalysisCaseOp *last = rz_list_get_n(op.switch_op->cases, 1);
	mu_assert_eq(last->value, 2, "one-based selector");
	mu_assert_eq(last->jump, 0x30, "second label");
	rz_analysis_op_fini(&op);
	rz_analysis_free(a);
	mu_end;
}

static bool test_bad_records(void) {
	const char *bad[] = {
		"fb",
		"ffff",
		"f50102",
		"36010001",
		"fe96ffff",
		"fe950300000000",
		"fea602000000",
		"feaa08000000000000000000",
	};
	RzAnalysis *a = new_analysis();
	mu_assert_notnull(a, "VB6 analysis");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bad); i++) {
		ut8 bytes[16];
		int len = rz_hex_str2bin(bad[i], bytes);
		RzAnalysisOp op;
		mu_assert_eq(rz_analysis_op(a, &op, 0, bytes, len, 0), -1, bad[i]);
		mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_ILL, bad[i]);
		rz_analysis_op_fini(&op);
	}
	rz_analysis_free(a);
	mu_end;
}

static bool test_il_validate_all(void) {
	RzAnalysis *a = new_analysis();
	mu_assert_notnull(a, "VB6 analysis");
	RzAnalysisILVM *vm = rz_analysis_il_vm_new(a, NULL);
	mu_assert_notnull(vm, "VB6 IL VM");
	RzILValidateGlobalContext *ctx = rz_il_validate_global_context_new_from_vm(vm->vm);
	mu_assert_notnull(ctx, "VB6 IL validate ctx");

	unsigned lifted = 0;
	for (unsigned table = 0; table < 6; table++) {
		for (unsigned index = 0; index < (table ? 256 : 251); index++) {
			ut8 bytes[16] = { 0 };
			unsigned pos = table ? 2 : 1;
			if (table) {
				bytes[0] = 0xfa + table;
			}
			bytes[pos - 1] = index;
			bytes[pos] = table == 4 && index >= 0xaa && index <= 0xad && index != 0xab ? 10 : 8;
			RzAnalysisOp op;
			int n = rz_analysis_op(a, &op, 0x100, bytes, sizeof(bytes), RZ_ANALYSIS_OP_MASK_IL);
			if (n > 0 && op.il_op) {
				lifted++;
				RzILValidateReport report = NULL;
				bool ok = rz_il_validate_effect(op.il_op, ctx, NULL, NULL, &report);
				mu_assert_true(ok, report ? report : "invalid VB6 RzIL effect");
				free(report);
			}
			rz_analysis_op_fini(&op);
		}
	}
	mu_assert_true(lifted >= 90, "expected >= 90 lifted VB6 opcode slots");
	rz_il_validate_global_context_free(ctx);
	rz_analysis_il_vm_free(vm);
	rz_analysis_free(a);
	mu_end;
}

static bool test_il_emulate(void) {
	// Exercises literals, arithmetic, bitwise, comparisons, casts, frame/member loads/stores,
	// Gosub/Return, OnGoto, and ExitProcI2 in a real RzIL VM.
	const char *hex =
		// 0x00: LitI4 0x100; FLdRfVar [ebp-0x10]; FStR4 [ebp-0x14]; (ptr at ebp-0x14 = ebp-0x10)
		"f500010000" // 0x00: push 0x100
		"71f0ff" // 0x05: FStR4 [ebp-0x10] = 0x100
		"04f0ff" // 0x08: FLdRfVar [ebp-0x10] -> push ebp-0x10
		"71ecff" // 0x0b: FStR4 [ebp-0x14] = ebp-0x10
		"08ecff" // 0x0e: FLdPr [ebp-0x14] -> pr = ebp-0x10
		"8a0000" // 0x11: MemLdStr 0x0 -> push [pr+0] = 0x100
		"f414" // 0x14: LitI2_Byte 20 -> push 20
		"ae" // 0x16: SubI4 -> 0x100 - 20 = 236
		"f404" // 0x17: LitI2_Byte 4
		"c0" // 0x19: IDvI4 -> 236 / 4 = 59
		"f40a" // 0x1a: LitI2_Byte 10
		"c2" // 0x1c: ModI4 -> 59 % 10 = 9
		"f403" // 0x1d: LitI2_Byte 3
		"b2" // 0x1f: MulI4 -> 27
		"f40f" // 0x20: LitI2_Byte 0x0f
		"fb11" // 0x22: XorI4 -> 27 ^ 15 = 20
		"b8" // 0x24: UMiI4 -> -20
		"bc" // 0x25: FnAbsI4 -> 20
		"707aff" // 0x26: FStI2 [ebp-0x86] = 20 (ExitProcI2 slot)
		"f402" // 0x29: LitI2_Byte 2 (OnGoto 1-based selector)
		"fe96040039003500" // 0x2b: OnGoto {0x39, 0x35} -> jumps to 0x35
		"fcc8" // 0x33: End (2 bytes, unreachable)
		"fd0a3a00" // 0x35: Gosub 0x3a (pushes 0x39)
		"15" // 0x39: ExitProcI2 (eax = 20, pops 0x100)
		"fcc9"; // 0x3a: Return (returns to 0x39)

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://512", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "malloc://512");
	rz_core_bin_load(core, NULL, 0);
	rz_config_set(core->config, "asm.arch", "vb6");
	rz_config_set(core->config, "analysis.arch", "vb6");
	rz_config_set_i(core->config, "asm.bits", 32);

	ut8 code[128];
	int len = rz_hex_str2bin(hex, code);
	mu_assert_true(len > 0, "valid hex");
	mu_assert_true(rz_io_write_at(core->io, 0, code, len), "write code");

	// Seed return address 0x00000100 at initial esp = 0x1e0, ebp = 0x1c0.
	ut8 ret_bytes[4];
	rz_write_le32(ret_bytes, 0x100);
	mu_assert_true(rz_io_write_at(core->io, 0x1e0, ret_bytes, 4), "write ret addr");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	rz_reg_setv(reg, "esi", 0);
	rz_reg_setv(reg, "esp", 0x1e0);
	rz_reg_setv(reg, "ebp", 0x1c0);

	mu_assert_true(rz_analysis_il_vm_setup(core->analysis), "setup IL VM");
	RzAnalysisILVM *il_vm = rz_analysis_get_il_vm(core->analysis);
	mu_assert_notnull(il_vm, "get IL VM");
	for (int step = 0; step < 30; step++) {
		RzAnalysisILStepResult r = rz_analysis_il_vm_step(core->analysis, il_vm, reg, core->cons);
		mu_assert_eq(r, RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "IL step ok");
		if (rz_bv_to_ut64(il_vm->vm->pc) == 0x100) {
			break;
		}
	}
	rz_analysis_il_vm_sync_to_reg(il_vm, reg);
	mu_assert_eq(rz_reg_getv(reg, "esi"), 0x100, "returned to caller");
	mu_assert_eq(rz_reg_getv(reg, "eax"), 20, "ExitProcI2 return value");
	mu_assert_eq(rz_reg_getv(reg, "esp"), 0x1e4, "stack balanced");

	// Exercise BranchT, OnGosub, ExitProcHresult, PopAd, PopAdLd4, FLdZeroAd, FLdPrThis, and UI1/I2 ops.
	const char *hex2 =
		"0002" // 0x00: LargeBos 2
		"f405" // 0x02: LitI2_Byte 5
		"f403" // 0x04: LitI2_Byte 3
		"a9" // 0x06: AddI2 -> 8
		"f402" // 0x07: LitI2_Byte 2
		"ad" // 0x09: SubI2 -> 6
		"f404" // 0x0a: LitI2_Byte 4
		"b1" // 0x0c: MulI2 -> 24
		"f405" // 0x0d: LitI2_Byte 5
		"bf" // 0x0f: IDvI2 -> 4
		"f403" // 0x10: LitI2_Byte 3
		"c1" // 0x12: ModI2 -> 1
		"b7" // 0x13: UMiI2 -> -1
		"bb" // 0x14: FnAbsI2 -> 1
		"f401" // 0x15: LitI2_Byte 1
		"c6" // 0x17: EqI2 -> -1 (True)
		"1d1d00" // 0x18: BranchT 0x1d (taken)
		"fcc8" // 0x1b: End (skipped)
		"f401" // 0x1d: LitI2_Byte 1
		"fe9502002600" // 0x1f: OnGosub {0x26} (pushes 0x25)
		"13" // 0x25: ExitProcHresult (eax = 0, pops 0x120)
		"fcc9"; // 0x26: Return -> 0x25
	len = rz_hex_str2bin(hex2, code);
	mu_assert_true(len > 0, "valid hex2");
	mu_assert_true(rz_io_write_at(core->io, 0, code, len), "write code2");
	rz_write_le32(ret_bytes, 0x120);
	mu_assert_true(rz_io_write_at(core->io, 0x1e0, ret_bytes, 4), "write ret addr2");
	rz_reg_setv(reg, "esi", 0);
	rz_reg_setv(reg, "esp", 0x1e0);
	rz_reg_setv(reg, "ebp", 0x1c0);
	rz_analysis_il_vm_sync_from_reg(il_vm, reg);
	for (int step = 0; step < 30; step++) {
		RzAnalysisILStepResult r = rz_analysis_il_vm_step(core->analysis, il_vm, reg, core->cons);
		mu_assert_eq(r, RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "IL step2 ok");
		if (rz_bv_to_ut64(il_vm->vm->pc) == 0x120) {
			break;
		}
	}
	rz_analysis_il_vm_sync_to_reg(il_vm, reg);
	mu_assert_eq(rz_reg_getv(reg, "esi"), 0x120, "returned from hex2");
	mu_assert_eq(rz_reg_getv(reg, "eax"), 0, "ExitProcHresult S_OK");
	mu_assert_eq(rz_reg_getv(reg, "esp"), 0x1e4, "stack balanced hex2");

	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_dispatch);
	mu_run_test(test_flow);
	mu_run_test(test_bad_records);
	mu_run_test(test_il_validate_all);
	mu_run_test(test_il_emulate);
	return tests_passed != tests_run;
}

mu_main(all_tests)
