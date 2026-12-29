// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "minunit.h"

static bool test_rz_core_bb_starts_in_middle_basic(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core should be allocated");

	// Empty bb_tree returns 0
	mu_assert_eq(rz_core_bb_starts_in_middle(core, 0x1000, 5), 0, "empty tree");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "fcn_basic", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "function created");

	RzAnalysisBlock *bb0 = rz_analysis_create_block(core->analysis, 0x1000, 4);
	mu_assert_notnull(bb0, "bb0 created");
	rz_analysis_function_add_block(fcn, bb0);
	rz_analysis_block_unref(bb0);

	// Block starting at exact `at` is not in the middle
	mu_assert_eq(rz_core_bb_starts_in_middle(core, 0x1000, 5), 0, "block at exact start");

	// Adjacent block at `at + oplen` is not strictly inside (at, at + oplen)
	RzAnalysisBlock *bb5 = rz_analysis_create_block(core->analysis, 0x1005, 4);
	mu_assert_notnull(bb5, "bb5 created");
	rz_analysis_function_add_block(fcn, bb5);
	rz_analysis_block_unref(bb5);
	mu_assert_eq(rz_core_bb_starts_in_middle(core, 0x1000, 5), 0, "adjacent block at at+oplen");
	// With larger oplen=6, 0x1005 falls strictly inside (0x1000, 0x1006)
	mu_assert_eq(rz_core_bb_starts_in_middle(core, 0x1000, 6), 5, "block inside wider oplen");

	// oplen <= 1 never has interior bytes
	mu_assert_eq(rz_core_bb_starts_in_middle(core, 0x1000, 1), 0, "oplen == 1");
	mu_assert_eq(rz_core_bb_starts_in_middle(core, 0x1000, 0), 0, "oplen == 0");
	mu_assert_eq(rz_core_bb_starts_in_middle(core, 0x1000, -4), 0, "oplen < 0");

	// 1-byte block strictly inside (at, at + oplen)
	RzAnalysisBlock *bb4 = rz_analysis_create_block(core->analysis, 0x1004, 1);
	mu_assert_notnull(bb4, "bb4 created");
	rz_analysis_function_add_block(fcn, bb4);
	rz_analysis_block_unref(bb4);
	mu_assert_eq(rz_core_bb_starts_in_middle(core, 0x1000, 5), 4, "1-byte block at at+4");

	rz_core_free(core);
	mu_end;
}

static bool test_rz_core_bb_starts_in_middle_nested_overlapping(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core should be allocated");

	RzAnalysisFunction *fcn1 = rz_analysis_create_function(core->analysis, "fcn1", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *fcn2 = rz_analysis_create_function(core->analysis, "fcn2", 0x1002, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn1, "fcn1 created");
	mu_assert_notnull(fcn2, "fcn2 created");

	// Outer block spanning [0x0ff0, 0x1020) in fcn1
	RzAnalysisBlock *outer = rz_analysis_create_block(core->analysis, 0x0ff0, 0x30);
	mu_assert_notnull(outer, "outer block created");
	rz_analysis_function_add_block(fcn1, outer);
	rz_analysis_block_unref(outer);

	// Nested 1-byte block at 0x1003 in fcn1
	RzAnalysisBlock *inner_late = rz_analysis_create_block(core->analysis, 0x1003, 1);
	mu_assert_notnull(inner_late, "inner_late created");
	rz_analysis_function_add_block(fcn1, inner_late);
	rz_analysis_block_unref(inner_late);

	mu_assert_eq(rz_core_bb_starts_in_middle(core, 0x1000, 5), 3, "nested 1-byte block at +3");

	// Earlier overlapping block at 0x1002 belonging to a different function fcn2
	RzAnalysisBlock *inner_early = rz_analysis_create_block(core->analysis, 0x1002, 6);
	mu_assert_notnull(inner_early, "inner_early created");
	rz_analysis_function_add_block(fcn2, inner_early);
	rz_analysis_block_unref(inner_early);

	// Must return the earliest starting block strictly inside (0x1000, 0x1005)
	mu_assert_eq(rz_core_bb_starts_in_middle(core, 0x1000, 5), 2, "earliest overlapping block at +2");
	// Starting from 0x1002, the next interior block is 0x1003 (+1)
	mu_assert_eq(rz_core_bb_starts_in_middle(core, 0x1002, 5), 1, "subsequent nested block at +1");
	// Starting from 0x1003, no block starts inside (0x1003, 0x1008)
	mu_assert_eq(rz_core_bb_starts_in_middle(core, 0x1003, 5), 0, "no block after 0x1003");

	rz_core_free(core);
	mu_end;
}

static bool test_rz_core_bb_starts_in_middle_orphan_and_zero_size(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core should be allocated");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "fcn_orphan", 0x2000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "fcn created");

	// Orphan block (not attached to any function) must be ignored
	RzAnalysisBlock *orphan = rz_analysis_create_block(core->analysis, 0x2001, 4);
	mu_assert_notnull(orphan, "orphan created");
	mu_assert_eq(rz_core_bb_starts_in_middle(core, 0x2000, 5), 0, "orphan block ignored");

	// Zero-sized block attached to a function must also be ignored
	RzAnalysisBlock *zero = rz_analysis_create_block(core->analysis, 0x2002, 0);
	mu_assert_notnull(zero, "zero-sized block created");
	rz_analysis_function_add_block(fcn, zero);
	rz_analysis_block_unref(zero);
	mu_assert_eq(rz_core_bb_starts_in_middle(core, 0x2000, 5), 0, "zero-sized block ignored");

	// A valid function-owned block after both orphan (+1) and zero-sized (+2) must still be found
	RzAnalysisBlock *valid = rz_analysis_create_block(core->analysis, 0x2004, 2);
	mu_assert_notnull(valid, "valid block created");
	rz_analysis_function_add_block(fcn, valid);
	rz_analysis_block_unref(valid);
	mu_assert_eq(rz_core_bb_starts_in_middle(core, 0x2000, 5), 4, "skips orphan and zero-sized blocks");

	rz_analysis_block_unref(orphan);
	rz_core_free(core);
	mu_end;
}

static bool test_rz_core_bb_starts_in_middle_ut64_max(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core should be allocated");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "fcn_edge", 0x0, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "fcn created");

	// Blocks near 0x0 must never match via ut64 wraparound from UT64_MAX-adjacent addresses
	RzAnalysisBlock *bb0 = rz_analysis_create_block(core->analysis, 0x0, 4);
	RzAnalysisBlock *bb1 = rz_analysis_create_block(core->analysis, 0x1, 4);
	mu_assert_notnull(bb0, "bb0 created");
	mu_assert_notnull(bb1, "bb1 created");
	rz_analysis_function_add_block(fcn, bb0);
	rz_analysis_function_add_block(fcn, bb1);
	rz_analysis_block_unref(bb0);
	rz_analysis_block_unref(bb1);

	mu_assert_eq(rz_core_bb_starts_in_middle(core, UT64_MAX, 5), 0, "at == UT64_MAX does not wrap");
	mu_assert_eq(rz_core_bb_starts_in_middle(core, UT64_MAX - 2, 5), 0, "at near UT64_MAX does not wrap");

	// Valid block at UT64_MAX - 1 (size 1) is found when at == UT64_MAX - 2
	RzAnalysisBlock *bb_near_max = rz_analysis_create_block(core->analysis, UT64_MAX - 1, 1);
	mu_assert_notnull(bb_near_max, "bb_near_max created");
	rz_analysis_function_add_block(fcn, bb_near_max);
	rz_analysis_block_unref(bb_near_max);

	mu_assert_eq(rz_core_bb_starts_in_middle(core, UT64_MAX - 2, 5), 1, "finds valid block at UT64_MAX - 1");
	mu_assert_eq(rz_core_bb_starts_in_middle(core, UT64_MAX - 1, 5), 0, "no block after UT64_MAX - 1");

	// Sentinel block at UT64_MAX must be rejected
	rz_analysis_function_remove_block(fcn, bb_near_max);
	RzAnalysisBlock *bb_max = rz_analysis_create_block(core->analysis, UT64_MAX, 1);
	mu_assert_notnull(bb_max, "bb_max created");
	rz_analysis_function_add_block(fcn, bb_max);
	rz_analysis_block_unref(bb_max);

	mu_assert_eq(rz_core_bb_starts_in_middle(core, UT64_MAX - 2, 5), 0, "block at UT64_MAX rejected");

	rz_core_free(core);
	mu_end;
}

static bool test_rz_core_disasm_midbb_true(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core should be allocated");

	mu_assert_true(rz_core_file_open_load(core, "malloc://32", 0, RZ_PERM_RWX, true), "malloc file opened");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_i(core->config, "scr.color", 0);
	rz_config_set_b(core->config, "analysis.nopskip", false);
	rz_config_set_b(core->config, "analysis.jmp.mid", true);

	// 0x0: b8 21 00 00 c1  mov eax, 0xc1000021
	// 0x5: eb fd           jmp 0x4 (middle of mov -> overlapping bb at 0x4: c1 eb fd = shr ebx, 0xfd)
	// 0x7: bb 2c 00 00 00  mov ebx, 0x2c
	// 0xc: cc              int3
	ut8 code[] = {
		0xb8, 0x21, 0x00, 0x00, 0xc1, 0xeb, 0xfd, 0xbb, 0x2c, 0x00, 0x00, 0x00, 0xcc
	};
	mu_assert_true(rz_io_write_at(core->io, 0, code, sizeof(code)), "write code bytes");
	rz_core_seek(core, 0, true);
	rz_core_analysis_fcn(core, 0, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	// With asm.bb.middle=true, pdj 2 realigns to offset 4 (shr ebx, 0xfd)
	rz_config_set_b(core->config, "asm.bb.middle", true);
	PJ *pj = pj_new();
	mu_assert_notnull(pj, "pj allocated");
	pj_a(pj);
	rz_core_print_disasm_json(core, 0, code, sizeof(code), 2, pj);
	pj_end(pj);
	char *out_mid_on = pj_drain(pj);
	mu_assert_notnull(out_mid_on, "pdj output with midbb=true");
	mu_assert("midbb=true realigns to offset 4", strstr(out_mid_on, "\"offset\":4") != NULL);
	mu_assert("midbb=true disassembles shr ebx", strstr(out_mid_on, "shr ebx") != NULL);
	free(out_mid_on);

	// With asm.bb.middle=false, pdj 2 advances to offset 5 (jmp 4)
	rz_config_set_b(core->config, "asm.bb.middle", false);
	pj = pj_new();
	mu_assert_notnull(pj, "pj allocated");
	pj_a(pj);
	rz_core_print_disasm_json(core, 0, code, sizeof(code), 2, pj);
	pj_end(pj);
	char *out_mid_off = pj_drain(pj);
	mu_assert_notnull(out_mid_off, "pdj output with midbb=false");
	mu_assert("midbb=false advances to offset 5", strstr(out_mid_off, "\"offset\":5") != NULL);
	mu_assert("midbb=false does not realign to offset 4", strstr(out_mid_off, "\"offset\":4") == NULL);
	free(out_mid_off);

	rz_core_free(core);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_rz_core_bb_starts_in_middle_basic);
	mu_run_test(test_rz_core_bb_starts_in_middle_nested_overlapping);
	mu_run_test(test_rz_core_bb_starts_in_middle_orphan_and_zero_size);
	mu_run_test(test_rz_core_bb_starts_in_middle_ut64_max);
	mu_run_test(test_rz_core_disasm_midbb_true);
	return tests_passed != tests_run;
}

mu_main(all_tests)
