// SPDX-FileCopyrightText: 2025 KarlisS <karlis3p70l1ij@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../unit/minunit.h"
#include "rz_analysis.h"
#include "rz_config.h"
#include "rz_types_base.h"

/**
 * Test the function analysis on >64K function.
 */
static bool test_analysis_fcn_large() {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "init core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://240000", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open 0 file");
	rz_core_bin_load(core, NULL, 0);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	rz_core_analysis_fcn(core, 0, -1, RZ_ANALYSIS_XREF_TYPE_NULL, 5);

	RzAnalysisFunction *f = rz_analysis_get_function_at(core->analysis, 0);
	mu_assert_notnull(f, "Function not found");

	// no point in rest of test if some sanity check limited function size smaller than this
	mu_assert_eq(rz_analysis_function_linear_size(f), 240000, "function cut short");

	mu_assert_eq(rz_core_prevop_addr_force(core, 0x22202, 1), 0x22200, "Prev not working");

	ut64 end = 0;
	RzAnalysisBlock *block = rz_analysis_fcn_bbget_at(core->analysis, f, 0);
	while (block) {
		end = RZ_MAX(end, block->addr + block->size);
		if (block->jump != UT64_MAX) {
			mu_assert_eq(block->jump, block->addr + block->size, "blocks aren't chained");
			block = rz_analysis_fcn_bbget_at(core->analysis, f, block->jump);
		} else {
			block = NULL;
		}
	}
	mu_assert_eq(end, 240000, "Blocks don't cover whole function");

	rz_core_free(core);
	mu_end;
}

static bool always_valid(RzIO *io, ut64 addr, int r) {
	return true;
}

static bool test_analysis_xrefs_comment() {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new failed");

	mu_assert_notnull(rz_core_file_open(core, "malloc://1024", RZ_PERM_RWX, 0), "file open failed");

	RzAnalysis *analysis = core->analysis;
	mu_assert_notnull(analysis, "analysis is null");
	RzIOBind *iob = rz_analysis_get_io_bind(analysis);
	iob->is_valid_offset = always_valid;

	mu_assert_true(rz_analysis_set_bits(analysis, 64), "set bits failed");
	mu_assert_true(rz_analysis_use(analysis, "x86"), "use x86 failed");

	RzAnalysisFunction *f_src = rz_analysis_create_function(analysis, "src_fcn", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f_src, "create src function");
	ut64 target = 0x200;

	rz_analysis_xrefs_set(analysis, 0x100, target, RZ_ANALYSIS_XREF_TYPE_CODE);
	char *res = rz_core_get_xref_comment(core, target);
	mu_assert_streq(res, "; CODE XREF from src_fcn @ ", "xref prefix failed");
	free(res);

	rz_analysis_xrefs_set(analysis, 0x102, target, RZ_ANALYSIS_XREF_TYPE_CODE);
	res = rz_core_get_xref_comment(core, target);
	mu_assert_streq(res, "; CODE XREFS from src_fcn @ , +0x2", "xref join failed");
	free(res);

	rz_analysis_xrefs_set(analysis, 0x104, target, RZ_ANALYSIS_XREF_TYPE_CODE);
	rz_config_set_i(core->config, "asm.xrefs.max", 2);
	res = rz_core_get_xref_comment(core, target);
	mu_assert_streq(res, "; XREFS(3)", "asm.xrefs.max failed");
	free(res);

	rz_config_set_i(core->config, "asm.xrefs.max", 10);
	rz_config_set_i(core->config, "asm.xrefs.fold", 2);

	res = rz_core_get_xref_comment(core, target);
	const char *exp = "; XREFS: CODE 0x00000100  CODE 0x00000102  CODE 0x00000104  ";
	mu_assert_streq(res, exp, "asm.xrefs.fold failed");
	free(res);

	rz_core_free(core);
	mu_end;
}

#define THUMB1_UQI_FCN_ADDR          0x1000
#define THUMB1_UQI_BLOCK_SIZE        0x10
#define THUMB1_UQI_JMP_ADDR          0x1004
#define THUMB1_UQI_TABLE_ADDR        0x1010
#define THUMB1_UQI_HALFWORD_SIZE     2
#define THUMB1_UQI_TABLE_COUNT       300
#define THUMB1_UQI_LAST_INDEX        (THUMB1_UQI_TABLE_COUNT - 1)
#define THUMB1_UQI_CASE_HALFWORD_OFF 150
#define THUMB1_UQI_LAST_HALFWORD_OFF 151
#define THUMB1_UQI_DEFAULT_MAXCOUNT  512
#define THUMB1_UQI_MOCK_READ_LIMIT   600

static size_t thumb1_uqi_reads = 0;

static bool mock_thumb1_uqi_read_at(RzAnalysis *analysis, ut64 addr, ut8 *buf, int len) {
	thumb1_uqi_reads++;
	if (thumb1_uqi_reads > THUMB1_UQI_MOCK_READ_LIMIT) {
		return false;
	}
	if (addr >= THUMB1_UQI_TABLE_ADDR) {
		ut64 idx = addr - THUMB1_UQI_TABLE_ADDR;
		for (int i = 0; i < len; i++) {
			buf[i] = (idx + (ut64)i == THUMB1_UQI_LAST_INDEX)
				? THUMB1_UQI_LAST_HALFWORD_OFF
				: THUMB1_UQI_CASE_HALFWORD_OFF;
		}
		return true;
	}
	memset(buf, THUMB1_UQI_CASE_HALFWORD_OFF, len);
	return true;
}

static bool test_analysis_arm_thumb1_case_uqi_no_wrap(void) {
	thumb1_uqi_reads = 0;
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	rz_analysis_get_options(analysis)->jmptbl_maxcount = THUMB1_UQI_DEFAULT_MAXCOUNT;
	rz_analysis_get_callbacks(analysis)->read_at = mock_thumb1_uqi_read_at;

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "thumb1_uqi", THUMB1_UQI_FCN_ADDR, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "function");
	RzAnalysisBlock *block = rz_analysis_create_block(analysis, THUMB1_UQI_FCN_ADDR, THUMB1_UQI_BLOCK_SIZE);
	mu_assert_notnull(block, "block");
	rz_analysis_function_add_block(fcn, block);

	// Explicit table_count > 255: entries 0..(count-2) share one target, final entry jumps past it.
	// Must walk all entries without ut8 wraparound and record the final case target.
	RzVector /*<RzAnalysisTaskItem>*/ tasks;
	rz_vector_init(&tasks, sizeof(RzAnalysisTaskItem), NULL, NULL);
	RzAnalysisJmpTableParams params = {
		.jmp_address = THUMB1_UQI_JMP_ADDR,
		.jmptbl_loc = THUMB1_UQI_TABLE_ADDR,
		.entry_size = sizeof(ut8),
		.table_count = THUMB1_UQI_TABLE_COUNT,
		.default_case = UT64_MAX,
		.tasks = &tasks,
		.sp = 0,
	};

	bool ok = rz_analysis_walkthrough_arm_thumb1_case_uqi_table(analysis, fcn, block, &params);
	mu_assert_true(ok, "thumb1 case_uqi table walkthrough succeeds for 300 cases");
	mu_assert_eq(thumb1_uqi_reads, THUMB1_UQI_TABLE_COUNT, "thumb1 case_uqi walks all entries without ut8 wraparound");
	mu_assert_eq(params.table_count, THUMB1_UQI_TABLE_COUNT, "explicit table_count preserved");
	mu_assert_eq(rz_vector_len(&tasks), 2, "both deduplicated targets queued");
	const ut64 case_target = THUMB1_UQI_TABLE_ADDR + THUMB1_UQI_CASE_HALFWORD_OFF * THUMB1_UQI_HALFWORD_SIZE;
	const ut64 last_target = THUMB1_UQI_TABLE_ADDR + THUMB1_UQI_LAST_HALFWORD_OFF * THUMB1_UQI_HALFWORD_SIZE;
	bool saw_case_target = false;
	bool saw_last_target = false;
	RzAnalysisTaskItem *item;
	rz_vector_foreach (&tasks, item) {
		if (item->start_address == case_target) {
			saw_case_target = true;
		} else if (item->start_address == last_target) {
			saw_last_target = true;
		}
	}
	mu_assert_true(saw_case_target, "default case target recorded");
	mu_assert_true(saw_last_target, "final case target recorded");

	// Default jmptbl_maxcount (table_count == 0) must also terminate cleanly without wrapping.
	thumb1_uqi_reads = 0;
	rz_vector_clear(&tasks);
	params.table_count = 0;
	ok = rz_analysis_walkthrough_arm_thumb1_case_uqi_table(analysis, fcn, block, &params);
	mu_assert_true(ok, "thumb1 case_uqi default jmptbl_maxcount terminates cleanly");
	mu_assert_eq(thumb1_uqi_reads, THUMB1_UQI_DEFAULT_MAXCOUNT, "thumb1 case_uqi walks default maxcount without wrapping");

	rz_vector_fini(&tasks);
	rz_analysis_block_unref(block);
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_rust_resolve_strings(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new failed");
	RzCoreFile *cf = rz_core_file_open(core, "bins/elf/analysis/rust_full", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open rust_full");
	mu_assert_true(rz_core_bin_load(core, "bins/elf/analysis/rust_full", UT64_MAX), "load rust_full");
	ut32 first = rz_core_analysis_resolve_rust_strings(core);
	mu_assert_eq(first, 201, "resolve_rust_strings recovers 201 strings");
	// Re-run to exercise existing string deduplication/update paths
	ut32 second = rz_core_analysis_resolve_rust_strings(core);
	mu_assert_eq(second, 201, "resolve_rust_strings idempotent on repeat");
	rz_core_free(core);
	mu_end;
}

#undef THUMB1_UQI_FCN_ADDR
#undef THUMB1_UQI_BLOCK_SIZE
#undef THUMB1_UQI_JMP_ADDR
#undef THUMB1_UQI_TABLE_ADDR
#undef THUMB1_UQI_HALFWORD_SIZE
#undef THUMB1_UQI_TABLE_COUNT
#undef THUMB1_UQI_LAST_INDEX
#undef THUMB1_UQI_CASE_HALFWORD_OFF
#undef THUMB1_UQI_LAST_HALFWORD_OFF
#undef THUMB1_UQI_DEFAULT_MAXCOUNT
#undef THUMB1_UQI_MOCK_READ_LIMIT

#define TEST_MSVC_RDATA_HDR_OFF 0x220
#define TEST_MSVC_RDATA_HDR_LEN 8
#define TEST_MSVC_BADDR         0x400000
#define TEST_MSVC_VTABLE_COUNT  5
#define TEST_MSVC_FIRST_VTABLE  0x41210c
#define TEST_ELF_RODATA_STR_OFF 0x21e8
#define TEST_ELF_RODATA_STR_LEN 7
#define TEST_ELF_VTABLE_COUNT   3

static RzCore *open_patched_core_binary(const char *path, size_t patch_off, const void *patch, size_t patch_len, ut64 baddr) {
	size_t size = 0;
	ut8 *data = (ut8 *)rz_file_slurp(path, &size);
	if (!data || patch_off > size || patch_len > size - patch_off) {
		free(data);
		return NULL;
	}
	memcpy(data + patch_off, patch, patch_len);

	RzCore *core = rz_core_new();
	if (!core) {
		free(data);
		return NULL;
	}
	char *uri = rz_str_newf("malloc://%" PFMTSZu, size);
	RzCoreFile *cf = rz_core_file_open(core, uri, RZ_PERM_RWX, 0);
	free(uri);
	if (!cf || !rz_io_pwrite_at(core->io, 0, data, (int)size)) {
		free(data);
		rz_core_free(core);
		return NULL;
	}
	free(data);

	if (!rz_core_bin_load(core, NULL, baddr)) {
		rz_core_free(core);
		return NULL;
	}
	return core;
}

static bool test_vtable_non_rdata_and_metadata_sections(void) {
	// Real MSVC PE with .rdata renamed to custom .const: all 5 vtables still recovered
	RzCore *core = open_patched_core_binary("bins/pe/cpp-msvc-x86.exe",
		TEST_MSVC_RDATA_HDR_OFF, ".const\0\0", TEST_MSVC_RDATA_HDR_LEN, TEST_MSVC_BADDR);
	mu_assert_notnull(core, "open patched MSVC PE (.const)");
	rz_core_analysis_refs(core, 0);
	RVTableContext ctx;
	mu_assert_true(rz_analysis_vtable_begin(core->analysis, &ctx), "msvc vtable begin (.const)");
	RzList /*<RVTableInfo *>*/ *vtables = rz_analysis_vtable_search(&ctx);
	mu_assert_notnull(vtables, "MSVC vtables found in custom .const section");
	mu_assert_eq(rz_list_length(vtables), TEST_MSVC_VTABLE_COUNT, "all 5 MSVC vtables found in .const");
	RVTableInfo *vt0 = rz_list_first_val(vtables);
	mu_assert_eq(vt0->saddr, TEST_MSVC_FIRST_VTABLE, "first MSVC vtable address matches");
	rz_list_free(vtables);
	rz_core_free(core);

	// Same real MSVC PE with .rdata renamed to metadata .rsrc: skipped cleanly
	core = open_patched_core_binary("bins/pe/cpp-msvc-x86.exe",
		TEST_MSVC_RDATA_HDR_OFF, ".rsrc\0\0\0", TEST_MSVC_RDATA_HDR_LEN, TEST_MSVC_BADDR);
	mu_assert_notnull(core, "open patched MSVC PE (.rsrc)");
	rz_core_analysis_refs(core, 0);
	mu_assert_true(rz_analysis_vtable_begin(core->analysis, &ctx), "msvc vtable begin (.rsrc)");
	vtables = rz_analysis_vtable_search(&ctx);
	mu_assert_null(vtables, "metadata .rsrc section skipped");
	rz_core_free(core);

	// Real Itanium ELF with .rodata renamed to .custom: fallback recovers all 3 vtables
	core = open_patched_core_binary("bins/elf/analysis/elf-virtualtable",
		TEST_ELF_RODATA_STR_OFF, ".custom", TEST_ELF_RODATA_STR_LEN, UT64_MAX);
	mu_assert_notnull(core, "open patched ELF (.custom)");
	mu_assert_true(rz_analysis_vtable_begin(core->analysis, &ctx), "itanium vtable begin (.custom)");
	vtables = rz_analysis_vtable_search(&ctx);
	mu_assert_notnull(vtables, "Itanium fallback recovers vtables from custom RO section");
	mu_assert_eq(rz_list_length(vtables), TEST_ELF_VTABLE_COUNT, "all 3 Itanium vtables found in .custom");
	rz_list_free(vtables);
	rz_core_free(core);

	// Same real Itanium ELF with .rodata renamed to metadata .debug1: skipped cleanly
	core = open_patched_core_binary("bins/elf/analysis/elf-virtualtable",
		TEST_ELF_RODATA_STR_OFF, ".debug1", TEST_ELF_RODATA_STR_LEN, UT64_MAX);
	mu_assert_notnull(core, "open patched ELF (.debug1)");
	mu_assert_true(rz_analysis_vtable_begin(core->analysis, &ctx), "itanium vtable begin (.debug1)");
	vtables = rz_analysis_vtable_search(&ctx);
	mu_assert_null(vtables, "metadata .debug1 section skipped");
	rz_core_free(core);

	mu_end;
}

#undef TEST_MSVC_RDATA_HDR_OFF
#undef TEST_MSVC_RDATA_HDR_LEN
#undef TEST_MSVC_BADDR
#undef TEST_MSVC_VTABLE_COUNT
#undef TEST_MSVC_FIRST_VTABLE
#undef TEST_ELF_RODATA_STR_OFF
#undef TEST_ELF_RODATA_STR_LEN
#undef TEST_ELF_VTABLE_COUNT

static RzCoreFile *open_mutable_copy(RzCore *core, const char *path) {
	size_t sz = 0;
	char *buf = rz_file_slurp(path, &sz);
	if (!buf || !sz) {
		free(buf);
		return NULL;
	}
	char *uri = rz_str_newf("malloc://%" PFMT64u, (ut64)sz);
	RzCoreFile *f = uri ? rz_core_file_open(core, uri, RZ_PERM_RW, 0) : NULL;
	free(uri);
	if (f && !rz_io_pwrite_at(core->io, 0, (const ut8 *)buf, sz)) {
		f = NULL;
	}
	free(buf);
	return f;
}

static bool test_af_function_range_bounds(void) {
	/* 1. Real PE64 (.pdata): standalone af @ 0x140001310 clamps tail-jmp to 0x140001329
	 *    while still recursing into direct callees and restoring unset analysis limits. */
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *f = rz_core_file_open(core, "bins/pe/seh_x64.exe", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open bins/pe/seh_x64.exe");
	mu_assert_true(rz_core_bin_load(core, NULL, UT64_MAX), "load bins/pe/seh_x64.exe");

	RzBinFile *bf = rz_bin_cur(rz_core_get_bin(core));
	mu_assert_notnull(bf, "cur binfile");
	bool is_vaddr = false;
	const RzVector *franges = rz_bin_file_get_function_ranges(bf, &is_vaddr);
	mu_assert_true(is_vaddr, "function ranges are virtual addresses");
	mu_assert_notnull(franges, "function ranges vector");
	mu_assert_eq(rz_vector_len(franges), 31, "31 .pdata ranges");
	for (size_t i = 1; i < rz_vector_len(franges); i++) {
		const RzInterval *prev = rz_vector_index_ptr(franges, i - 1);
		const RzInterval *curr = rz_vector_index_ptr(franges, i);
		mu_assert_true(prev->addr <= curr->addr, "function ranges sorted by start");
	}

	/* Entry 7 [0x140001310, 0x140001329): calls 0x1400019d4 and tail-jmps 0x140001ce4 */
	rz_core_analysis_fcn(core, 0x140001310ULL, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 4);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x140001310ULL);
	mu_assert_notnull(fcn, "af creates function at 0x140001310");
	mu_assert_true(rz_analysis_function_max_addr(fcn) <= 0x140001329ULL,
		"standalone af clamps tail-jmp function to range end");
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x1400019d4ULL),
		"standalone af restores limits before recursing into direct callee");
	mu_assert_false(rz_analysis_has_valid_limits(core->analysis),
		"analysis limits restored to unset after af");

	/* Entry 4 [0x1400011f0, 0x140001245): calls unlisted leaf function at 0x140001000 */
	rz_core_analysis_fcn(core, 0x1400011f0ULL, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 4);
	RzAnalysisFunction *fcn4 = rz_analysis_get_function_at(core->analysis, 0x1400011f0ULL);
	mu_assert_notnull(fcn4, "af creates function at 0x1400011f0");
	mu_assert_true(rz_analysis_function_max_addr(fcn4) <= 0x140001245ULL,
		"entry 4 bounded by range end");
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x140001000ULL),
		"standalone af recurses into unlisted leaf callee");

	/* 2. Tighter user analysis.limits is honored and restored */
	rz_analysis_function_delete_all(core->analysis);
	rz_analysis_set_limits(core->analysis, 0x140001310ULL, 0x14000131eULL);
	rz_core_analysis_fcn(core, 0x140001310ULL, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	fcn = rz_analysis_get_function_at(core->analysis, 0x140001310ULL);
	mu_assert_notnull(fcn, "af with tighter user limits");
	mu_assert_true(rz_analysis_function_max_addr(fcn) <= 0x14000131eULL,
		"tighter user limit honored");
	ut64 lim_from = 0, lim_to = 0;
	rz_analysis_get_limits(core->analysis, &lim_from, &lim_to);
	mu_assert_eq(lim_from, 0x140001310ULL, "tighter user limit from restored");
	mu_assert_eq(lim_to, 0x14000131eULL, "tighter user limit to restored");

	/* Wider user analysis.limits is tightened to range end during af and restored afterward */
	rz_analysis_function_delete_all(core->analysis);
	rz_analysis_set_limits(core->analysis, 0x140000000ULL, 0x140005000ULL);
	rz_core_analysis_fcn(core, 0x140001310ULL, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	fcn = rz_analysis_get_function_at(core->analysis, 0x140001310ULL);
	mu_assert_notnull(fcn, "af with wider user limits");
	mu_assert_true(rz_analysis_function_max_addr(fcn) <= 0x140001329ULL,
		"wider user limit tightened to range end");
	rz_analysis_get_limits(core->analysis, &lim_from, &lim_to);
	mu_assert_eq(lim_from, 0x140000000ULL, "wider user limit from restored");
	mu_assert_eq(lim_to, 0x140005000ULL, "wider user limit to restored");

	/* Out-of-range user analysis.limits rejects af */
	rz_analysis_function_delete_all(core->analysis);
	rz_analysis_set_limits(core->analysis, 0x140002000ULL, 0x140003000ULL);
	rz_core_analysis_fcn(core, 0x140001310ULL, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	mu_assert_null(rz_analysis_get_function_at(core->analysis, 0x140001310ULL),
		"out-of-range user limit rejects af");
	rz_core_free(core);

	/* 3. io.va=false with shifted base clamps standalone af @ paddr 0x710 to <= 0x729 */
	core = rz_core_new();
	rz_config_set_bool(core->config, "io.va", false);
	f = rz_core_file_open(core, "bins/pe/seh_x64.exe", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open bins/pe/seh_x64.exe for io.va=false");
	mu_assert_true(rz_core_bin_load(core, NULL, 0x200000000ULL),
		"load seh_x64.exe shifted base io.va=false");
	rz_core_analysis_fcn(core, 0x710, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	fcn = rz_analysis_get_function_at(core->analysis, 0x710);
	mu_assert_notnull(fcn, "af creates entry 7 in io.va=false");
	mu_assert_true(rz_analysis_function_max_addr(fcn) <= 0x729,
		"io.va=false af clamps entry 7 to paddr end");
	rz_core_free(core);

	/* 4. Unsorted .pdata entries in real PE64 (in-memory copy swap) are sorted on load */
	core = rz_core_new();
	f = open_mutable_copy(core, "bins/pe/seh_x64.exe");
	mu_assert_notnull(f, "open mutable copy of bins/pe/seh_x64.exe");
	ut8 pdata_pair[24] = { 0 };
	mu_assert_true(rz_io_pread_at(core->io, 0x2400, pdata_pair, sizeof(pdata_pair)),
		"read first two .pdata entries");
	ut8 swapped[24];
	memcpy(swapped, pdata_pair + 12, 12);
	memcpy(swapped + 12, pdata_pair, 12);
	mu_assert_true(rz_io_pwrite_at(core->io, 0x2400, swapped, sizeof(swapped)),
		"swap first two .pdata entries in memory");
	mu_assert_true(rz_core_bin_load(core, NULL, UT64_MAX),
		"load seh_x64.exe with swapped .pdata");
	bf = rz_bin_cur(rz_core_get_bin(core));
	franges = rz_bin_file_get_function_ranges(bf, NULL);
	mu_assert_notnull(franges, "sorted function ranges after swap");
	mu_assert_eq(rz_vector_len(franges), 31, "31 sorted ranges after swap");
	const RzInterval *fr0 = rz_vector_index_ptr(franges, 0);
	const RzInterval *fr1 = rz_vector_index_ptr(franges, 1);
	mu_assert_eq(fr0->addr, 0x140001010ULL, "sorted range 0 start");
	mu_assert_eq(fr1->addr, 0x1400010b0ULL, "sorted range 1 start");
	rz_core_free(core);

	/* 5. Real PE64 contiguous shrink-wrapped UNW_FLAG_CHAININFO extends fr->size */
	core = rz_core_new();
	f = rz_core_file_open(core, "bins/pe/testapp-msvc64.exe", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open bins/pe/testapp-msvc64.exe");
	mu_assert_true(rz_core_bin_load(core, NULL, UT64_MAX), "load testapp-msvc64.exe");
	bf = rz_bin_cur(rz_core_get_bin(core));
	franges = rz_bin_file_get_function_ranges(bf, NULL);
	mu_assert_notnull(franges, "testapp-msvc64.exe function ranges");
	const RzInterval *contig_fr = NULL;
	const RzInterval *fr;
	rz_vector_foreach (franges, fr) {
		if (fr->addr == 0x140009940ULL) {
			contig_fr = fr;
			break;
		}
	}
	mu_assert_notnull(contig_fr, "found chained primary range 0x140009940");
	mu_assert_eq(contig_fr->size, 0x140009a0cULL - 0x140009940ULL, "contiguous chained chunks extend fr->size");
	rz_core_analysis_fcn(core, 0x140009940ULL, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	fcn = rz_analysis_get_function_at(core->analysis, 0x140009940ULL);
	mu_assert_notnull(fcn, "af creates coalesced shrink-wrapped function");
	mu_assert_true(rz_analysis_function_max_addr(fcn) > 0x140009957ULL,
		"af extends past primary chunk into contiguous chained chunks");
	mu_assert_true(rz_analysis_function_max_addr(fcn) <= 0x140009a0cULL,
		"af remains bounded by coalesced range end");
	rz_core_free(core);

	/* 6. Non-contiguous hot/cold split UNW_FLAG_CHAININFO leaves fr->size open (0) */
	core = rz_core_new();
	f = open_mutable_copy(core, "bins/pe/testapp-msvc64.exe");
	mu_assert_notnull(f, "open mutable copy of bins/pe/testapp-msvc64.exe");
	ut8 split_entry[8];
	rz_write_le32(split_entry, 0x9a10);
	rz_write_le32(split_entry + 4, 0x9a20);
	mu_assert_true(rz_io_pwrite_at(core->io, 0x15dc0, split_entry, sizeof(split_entry)),
		"move second chained entry past a gap to simulate hot/cold split");
	mu_assert_true(rz_core_bin_load(core, NULL, UT64_MAX), "load testapp-msvc64.exe split");
	bf = rz_bin_cur(rz_core_get_bin(core));
	franges = rz_bin_file_get_function_ranges(bf, NULL);
	mu_assert_notnull(franges, "split testapp-msvc64.exe function ranges");
	const RzInterval *split_fr = NULL;
	rz_vector_foreach (franges, fr) {
		if (fr->addr == 0x140009940ULL) {
			split_fr = fr;
			break;
		}
	}
	mu_assert_notnull(split_fr, "found hot/cold split primary range 0x140009940");
	mu_assert_eq(split_fr->size, 0, "non-contiguous cold chunk leaves fr->size open (0)");
	rz_core_analysis_fcn(core, 0x140009940ULL, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	fcn = rz_analysis_get_function_at(core->analysis, 0x140009940ULL);
	mu_assert_notnull(fcn, "af creates hot/cold split function");
	mu_assert_true(rz_analysis_function_max_addr(fcn) > 0x140009957ULL,
		"af does not truncate hot/cold split function at primary chunk end");
	/* Open-ended hot/cold split with active analysis.limits must not raise lower bound to addr */
	rz_analysis_function_delete_all(core->analysis);
	ut8 jmp_below[5] = { 0xe9, 0x00, 0x00, 0x00, 0x00 };
	rz_write_le32(jmp_below + 1, (ut32)(st32)(0x140009930ULL - (0x140009940ULL + 5)));
	ut64 primary_paddr = rz_bin_object_v2p(bf->o, 0x140009940ULL);
	ut64 cold_paddr = rz_bin_object_v2p(bf->o, 0x140009930ULL);
	ut8 cold_ret = 0xc3;
	mu_assert_true(primary_paddr != UT64_MAX && cold_paddr != UT64_MAX, "v2p for hot/cold split");
	mu_assert_true(rz_io_pwrite_at(core->io, primary_paddr, jmp_below, sizeof(jmp_below)),
		"patch jmp to cold block below primary entry");
	mu_assert_true(rz_io_pwrite_at(core->io, cold_paddr, &cold_ret, 1),
		"patch cold block ret below primary entry");
	rz_analysis_set_limits(core->analysis, 0x140009900ULL, 0x140009b00ULL);
	rz_core_analysis_all(core);
	fcn = rz_analysis_get_function_at(core->analysis, 0x140009940ULL);
	mu_assert_notnull(fcn, "aa creates hot/cold split function under analysis.limits");
	mu_assert_eq(rz_analysis_function_min_addr(fcn), 0x140009930ULL,
		"aa preserves cold block below primary entry when fr->size == 0");
	rz_analysis_get_limits(core->analysis, &lim_from, &lim_to);
	mu_assert_eq(lim_from, 0x140009900ULL, "aa restores analysis.limits from");
	mu_assert_eq(lim_to, 0x140009b00ULL, "aa restores analysis.limits to");
	rz_core_free(core);
	mu_end;
}

static bool test_golang_rename_and_nopskip(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_config_set_b(core->config, "scr.interactive", false);
	rz_config_set_b(core->config, "analysis.nopskip", true);

	RzCoreFile *cf = rz_core_file_open(core, "bins/golang/go-re-sample-windows-amd64-go121.exe", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open go-re-sample-windows-amd64-go121.exe");
	mu_assert_true(rz_core_bin_load(core, "bins/golang/go-re-sample-windows-amd64-go121.exe", UT64_MAX), "load bin");

	// Simulate pre-existing auto-named function + functions-space flag (e.g. from .pdata / aa before aalg).
	const ut64 auto_addr = 0x004047a0;
	RzAnalysisFunction *pre_auto = rz_analysis_create_function(core->analysis, "fcn.004047a0", auto_addr, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(pre_auto, "pre-seed auto fcn");
	rz_flag_space_push(core->flags, RZ_FLAGS_FS_FUNCTIONS);
	rz_flag_set(core->flags, "fcn.004047a0", auto_addr, 16);
	rz_flag_space_pop(core->flags);

	// Pre-existing explicitly named function must not be overwritten by sym.go.*.
	const ut64 keep_addr = 0x00409600;
	RzAnalysisFunction *pre_named = rz_analysis_create_function(core->analysis, "custom_keep", keep_addr, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(pre_named, "pre-seed custom named fcn");

	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover golang functions");
	mu_assert_true(rz_config_get_b(core->config, "analysis.nopskip"), "analysis.nopskip restored");

	// Pre-existing auto-named fcn.* renamed to sym.go.*, marked SYM, and stale fcn.* flag removed.
	RzAnalysisFunction *renamed = rz_analysis_get_function_at(core->analysis, auto_addr);
	mu_assert_notnull(renamed, "renamed function exists at auto_addr");
	mu_assert_streq(renamed->name, "sym.go.runtime.inUserArenaChunk", "auto fcn renamed to sym.go.*");
	mu_assert_eq(renamed->type, RZ_ANALYSIS_FCN_TYPE_SYM, "renamed fcn marked as SYM");
	mu_assert_null(rz_flag_get(core->flags, "fcn.004047a0"), "stale fcn.* flag removed");
	RzFlagItem *sym_flag = rz_flag_get(core->flags, "sym.go.runtime.inUserArenaChunk");
	mu_assert_notnull(sym_flag, "sym.go.* flag preserved");
	mu_assert_notnull(sym_flag->space, "sym.go.* flag space");
	mu_assert_streq(sym_flag->space->name, RZ_FLAGS_FS_SYMBOLS, "sym.go.* stays in symbols space");

	// Explicit non-auto function name preserved.
	RzAnalysisFunction *kept = rz_analysis_get_function_at(core->analysis, keep_addr);
	mu_assert_notnull(kept, "custom named function exists");
	mu_assert_streq(kept->name, "custom_keep", "explicit function name not clobbered");

	// Leading-NOP Go function starts at exact pclntab entry (0x004010e0), not +1 (0x004010e1).
	const ut64 nop_entry = 0x004010e0;
	RzAnalysisFunction *nop_fcn = rz_analysis_get_function_at(core->analysis, nop_entry);
	mu_assert_notnull(nop_fcn, "leading-NOP Go function anchored at exact pclntab entry");
	mu_assert_streq(nop_fcn->name, "sym.internal_abi.__Type_.Len", "leading-NOP Go function keeps exact symbol name");
	mu_assert_null(rz_analysis_get_function_at(core->analysis, nop_entry + 1), "no +1 nopskip ghost function");

	rz_core_free(core);
	mu_end;
}

static bool verify_stripped_golang_source_lines(const char *path, ut64 main_addr, const char *expected_suffix, ut32 expected_line) {
	RzCore *core = rz_core_new();
	if (!core) {
		return false;
	}
	rz_config_set_b(core->config, "scr.interactive", false);
	rz_config_set_b(core->config, "scr.prompt", false);
	rz_config_set_b(core->config, "analysis.golang.fcns", false);

	RzCoreFile *cf = rz_core_file_open(core, path, RZ_PERM_R, 0);
	if (!cf) {
		rz_core_free(core);
		return false;
	}
	if (!rz_core_bin_load(core, path, UT64_MAX)) {
		rz_core_free(core);
		return false;
	}
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf || !bf->o) {
		rz_core_free(core);
		return false;
	}
	// Stripped fixture has no DWARF line info prior to Go pclntab recovery
	bool initially_empty = (!bf->o->lines || bf->o->lines->samples_count == 0);
	bool recovered = rz_core_analysis_recover_golang_functions(core);
	bool ok = initially_empty && recovered && bf->o->lines && bf->o->lines->samples_count > 1000;
	if (ok) {
		const RzBinSourceLineSample *s = rz_bin_source_line_info_get_first_at(bf->o->lines, main_addr);
		ok = s && s->file && rz_str_endswith(s->file, expected_suffix) && s->line == expected_line;
	}
	if (ok) {
		rz_core_seek(core, main_addr, true);
		char *ix_out = rz_core_cmd_str(core, "ix.");
		ok = ix_out && strstr(ix_out, expected_suffix) != NULL;
		free(ix_out);
	}
	rz_core_free(core);
	return ok;
}

static bool test_analysis_golang_pclntab_source_lines(void) {
	// Verify Go 1.18, 1.16, and 1.12 stripped binaries all recover source file:line info from pclntab
	mu_assert_true(verify_stripped_golang_source_lines("bins/golang/example-server-1.18-stripped", 0x63df40, "main.go", 19),
		"Go 1.18 stripped pclntab source lines");
	mu_assert_true(verify_stripped_golang_source_lines("bins/golang/example-server-1.16-stripped", 0x66d4c0, "main.go", 19),
		"Go 1.16 stripped pclntab source lines");
	mu_assert_true(verify_stripped_golang_source_lines("bins/golang/example-server-1.12-stripped", 0x65d7d0, "main.go", 19),
		"Go 1.12 stripped pclntab source lines");
	mu_end;
}

bool all_tests() {
	mu_run_test(test_analysis_fcn_large);
	mu_run_test(test_analysis_xrefs_comment);
	mu_run_test(test_analysis_arm_thumb1_case_uqi_no_wrap);
	mu_run_test(test_rust_resolve_strings);
	mu_run_test(test_vtable_non_rdata_and_metadata_sections);
	mu_run_test(test_af_function_range_bounds);
	mu_run_test(test_golang_rename_and_nopskip);
	mu_run_test(test_analysis_golang_pclntab_source_lines);
	return tests_passed != tests_run;
}

mu_main(all_tests)
