// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_endian.h>
#include "minunit.h"

#define RUST_TEST_RAW_BUF_SIZE        64
#define RUST_TEST_MEM_SIZE            0x3000
#define RUST_TEST_TEXT_VA             0x1000
#define RUST_TEST_TEXT_SIZE           0x100
#define RUST_TEST_RODATA_VA           0x2000
#define RUST_TEST_RODATA_SIZE         0x100
#define RUST_TEST_STR2_OFF            0x40
#define RUST_TEST_USER_MAIN_VA        0x1040
#define RUST_TEST_LANG_START_SHORT_VA 0x1020
#define RUST_TEST_LANG_START_VA       0x1080
#define RUST_TEST_ARCH_BITS_64        64
#define RUST_TEST_ARCH_BITS_32        32
#define RUST_TEST_X64_LEA_LEN         7
#define RUST_TEST_X64_CALL_LEN        5
#define RUST_TEST_X64_JMP_REL8_LEN    2
#define RUST_TEST_X64_WRAPPER_MIN_PAD 16
#define RUST_TEST_ARM64_GAP_BB_SZ     9
#define RUST_TEST_ARM64_ALIGNED_PC    0x100c
#define RUST_TEST_ARM64_INSN_SZ       4
#define RUST_TEST_ARM64_ADRP_P1_X0    0xb0000000U
#define RUST_TEST_ARM64_ADRP_P1_X1    0xb0000001U
#define RUST_TEST_ARM64_ADD_X0_0      0x91000000U
#define RUST_TEST_ARM64_ADD_X1_0      0x91000021U
#define RUST_TEST_ARM64_CMP_X0_0      0xf100001fU
#define RUST_TEST_ARM64_ADD_X0_SP_8   0x910023e0U
#define RUST_TEST_ARM64_ADR_X8_40     0x10000208U
#define RUST_TEST_ARM64_ADR_X0_40     0x10000200U
#define RUST_TEST_ARM64_STR_X8_SP_8   0xf90007e8U
#define RUST_TEST_ARM64_STR_XZR_SP_8  0xf90007ffU
#define RUST_TEST_ARM64_MOVZ_X0_0     0xd2800000U
#define RUST_TEST_ARM64_MOVZ_X1       0xd2800001U
#define RUST_TEST_ARM64_IMM16_SH      5
#define RUST_TEST_ARM64_BL_OP         0x94000000U
#define RUST_TEST_ARM64_RET           0xd65f03c0U

static RzCore *rust_test_core_new(const char *arch, const ut8 *mem, size_t mem_size) {
	RzCore *core = rz_core_new();
	if (!core) {
		return NULL;
	}
	rz_config_set_bool(core->config, "scr.interactive", false);
	char uri[RUST_TEST_RAW_BUF_SIZE];
	rz_strf(uri, "malloc://%" PFMTSZu, mem_size);
	RzCoreFile *cf = rz_core_file_open(core, uri, RZ_PERM_RWX, 0);
	if (!cf) {
		rz_core_free(core);
		return NULL;
	}
	rz_core_bin_load(core, uri, 0);
	rz_io_write_at(core->io, 0, mem, (int)mem_size);

	RzBin *bin = rz_core_get_bin(core);
	RzBinFile *bf = rz_bin_cur(bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "synthetic_rust";
		rz_bin_open_io(bin, &opt);
		bf = rz_bin_cur(bin);
	}
	rz_config_set_string(core->config, "asm.arch", arch);
	rz_config_set_integer(core->config, "asm.bits", RUST_TEST_ARCH_BITS_64);
	if (!bf || !bf->o) {
		rz_core_free(core);
		return NULL;
	}
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	if (!bf->o->strings) {
		bf->o->strings = rz_bin_string_database_new(NULL);
	}
	RzBinSection *text = RZ_NEW0(RzBinSection);
	RzBinSection *rodata = RZ_NEW0(RzBinSection);
	if (!bf->o->sections || !bf->o->strings || !text || !rodata) {
		rz_bin_section_free(text);
		rz_bin_section_free(rodata);
		rz_core_free(core);
		return NULL;
	}
	text->name = rz_str_dup(".text");
	text->vaddr = RUST_TEST_TEXT_VA;
	text->paddr = RUST_TEST_TEXT_VA;
	text->vsize = RUST_TEST_TEXT_SIZE;
	text->size = RUST_TEST_TEXT_SIZE;
	text->perm = RZ_PERM_RX;
	rz_pvector_push(bf->o->sections, text);

	rodata->name = rz_str_dup(".rodata");
	rodata->vaddr = RUST_TEST_RODATA_VA;
	rodata->paddr = RUST_TEST_RODATA_VA;
	rodata->vsize = RUST_TEST_RODATA_SIZE;
	rodata->size = RUST_TEST_RODATA_SIZE;
	rodata->perm = RZ_PERM_R;
	rz_pvector_push(bf->o->sections, rodata);
	return core;
}

static size_t emit_x64_lea_rip(ut8 *dst, ut8 modrm, ut64 pc, ut64 target) {
	dst[0] = 0x48;
	dst[1] = 0x8d;
	dst[2] = modrm;
	rz_write_le32(dst + 3, (ut32)(st32)(target - (pc + RUST_TEST_X64_LEA_LEN)));
	return RUST_TEST_X64_LEA_LEN;
}

static size_t emit_x64_lea_rax_rip(ut8 *dst, ut64 pc, ut64 target) {
	return emit_x64_lea_rip(dst, 0x05, pc, target);
}

static size_t emit_x64_call_rel32(ut8 *dst, ut64 pc, ut64 target) {
	dst[0] = 0xe8;
	rz_write_le32(dst + 1, (ut32)(st32)(target - (pc + RUST_TEST_X64_CALL_LEN)));
	return RUST_TEST_X64_CALL_LEN;
}

static ut32 arm64_encode_bl(ut64 pc, ut64 target) {
	ut32 imm26 = (ut32)(((st64)(target - pc) >> 2) & 0x03ffffffU);
	return RUST_TEST_ARM64_BL_OP | imm26;
}

static bool test_rust_metadata_api_edge_cases(void) {
	rz_core_rust_info_free(NULL);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");

	/* No bin object loaded: returns NULL / 0 cleanly */
	mu_assert_null(rz_core_analysis_recover_rust_metadata(core), "recover without bin returns NULL");
	mu_assert_eq(rz_core_analysis_resolve_rust_strings(core), 0, "resolve_rust_strings without bin");

	/* Raw IO buffer with no bin object */
	RzCoreFile *cf = rz_core_file_open(core, "malloc://64", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc://64");
	mu_assert_notnull(rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0, RUST_TEST_RAW_BUF_SIZE), "map malloc://64");
	rz_config_set_integer(core->config, "asm.bits", RUST_TEST_ARCH_BITS_32);
	mu_assert_null(rz_core_analysis_recover_rust_metadata(core), "recover on raw buffer returns NULL");
	mu_assert_eq(rz_core_analysis_resolve_rust_strings(core), 0, "resolve_rust_strings on raw buffer");

	rz_core_free(core);
	mu_end;
}

static bool test_rust_x64_indirect_jmp_resets_stack_slots(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "alloc mem");

	const char *s1 = "stack_pair_ok";
	const char *s2 = "stale_after_jmp";
	const ut64 s1_va = RUST_TEST_RODATA_VA;
	const ut64 s2_va = RUST_TEST_RODATA_VA + RUST_TEST_STR2_OFF;
	memcpy(mem + s1_va, s1, strlen(s1));
	memcpy(mem + s2_va, s2, strlen(s2));

	ut64 pc = RUST_TEST_TEXT_VA;
	ut8 *p = mem + RUST_TEST_TEXT_VA;

	/* Valid stack pair: lea rax, [s1]; mov [rsp+0x10], rax; mov qword [rsp+0x18], len(s1) */
	size_t n = emit_x64_lea_rax_rip(p, pc, s1_va);
	p += n;
	pc += n;
	const ut8 store_ptr1[] = { 0x48, 0x89, 0x44, 0x24, 0x10 };
	memcpy(p, store_ptr1, sizeof(store_ptr1));
	p += sizeof(store_ptr1);
	pc += sizeof(store_ptr1);
	const ut8 store_len1_hdr[] = { 0x48, 0xc7, 0x44, 0x24, 0x18 };
	memcpy(p, store_len1_hdr, sizeof(store_len1_hdr));
	p += sizeof(store_len1_hdr);
	rz_write_le32(p, (ut32)strlen(s1));
	p += sizeof(ut32);
	pc += sizeof(store_len1_hdr) + sizeof(ut32);

	/* Indirect JMP between ptr store and len store must clear stack slots */
	n = emit_x64_lea_rax_rip(p, pc, s2_va);
	p += n;
	pc += n;
	const ut8 store_ptr2[] = { 0x48, 0x89, 0x44, 0x24, 0x20 };
	memcpy(p, store_ptr2, sizeof(store_ptr2));
	p += sizeof(store_ptr2);
	pc += sizeof(store_ptr2);
	const ut8 jmp_rax[] = { 0xff, 0xe0 };
	memcpy(p, jmp_rax, sizeof(jmp_rax));
	p += sizeof(jmp_rax);
	pc += sizeof(jmp_rax);
	const ut8 store_len2_hdr[] = { 0x48, 0xc7, 0x44, 0x24, 0x28 };
	memcpy(p, store_len2_hdr, sizeof(store_len2_hdr));
	p += sizeof(store_len2_hdr);
	rz_write_le32(p, (ut32)strlen(s2));
	p += sizeof(ut32);
	*p++ = 0xc3; /* ret */
	ut64 bb_size = (ut64)(p - (mem + RUST_TEST_TEXT_VA));

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new x86");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "sym.test_x64",
		RUST_TEST_TEXT_VA, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, RUST_TEST_TEXT_VA, bb_size);
	mu_assert_notnull(fcn, "create x64 fcn");
	mu_assert_notnull(bb, "create x64 bb");
	rz_analysis_block_analyze_ops(bb);
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 metadata");
	mu_assert_eq(info->code_strings_recovered, 1, "only pre-jmp stack pair recovered");
	mu_assert_notnull(rz_flag_get_i(core->flags, s1_va), "valid stack pair flagged");
	mu_assert_null(rz_flag_get_i(core->flags, s2_va), "stale post-indirect-jmp slot not paired");

	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_arm64_unaligned_gap_recovery(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "alloc mem");

	const char *s = "arm64_gap_str";
	memcpy(mem + RUST_TEST_RODATA_VA, s, strlen(s));

	/* Uncovered gap starts at 0x1009 after a 9-byte block; code begins at 4-byte aligned 0x100c */
	ut8 *p = mem + RUST_TEST_ARM64_ALIGNED_PC;
	rz_write_le32(p, RUST_TEST_ARM64_ADRP_P1_X0);
	p += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_ADD_X0_0);
	p += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_MOVZ_X1 | ((ut32)strlen(s) << RUST_TEST_ARM64_IMM16_SH));
	p += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_RET);

	RzCore *core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new arm");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "sym.test_arm64",
		RUST_TEST_TEXT_VA, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, RUST_TEST_TEXT_VA, RUST_TEST_ARM64_GAP_BB_SZ);
	mu_assert_notnull(fcn, "create arm64 fcn");
	mu_assert_notnull(bb, "create arm64 bb");
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm64 metadata");
	mu_assert_eq(info->code_strings_recovered, 1, "arm64 uncovered gap aligned to 4 bytes");
	mu_assert_notnull(rz_flag_get_i(core->flags, RUST_TEST_RODATA_VA), "arm64 gap string flagged");

	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_x64_push_imm8_pop_not_clobbered(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "alloc mem");

	const char *s = "push_pop_str1";
	const ut64 s_va = RUST_TEST_RODATA_VA;
	memcpy(mem + s_va, s, strlen(s));

	ut64 pc = RUST_TEST_TEXT_VA;
	ut8 *p = mem + RUST_TEST_TEXT_VA;

	/* push len(s); pop rdx; lea rax, [rip+s]; ret */
	*p++ = 0x6a;
	*p++ = (ut8)strlen(s);
	*p++ = 0x5a; /* pop rdx */
	pc += 3;
	size_t n = emit_x64_lea_rax_rip(p, pc, s_va);
	p += n;
	*p++ = 0xc3; /* ret */
	ut64 bb_size = (ut64)(p - (mem + RUST_TEST_TEXT_VA));

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new x86 push/pop");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "sym.test_push_pop",
		RUST_TEST_TEXT_VA, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, RUST_TEST_TEXT_VA, bb_size);
	mu_assert_notnull(fcn, "create push/pop fcn");
	mu_assert_notnull(bb, "create push/pop bb");
	rz_analysis_block_analyze_ops(bb);
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 push/pop metadata");
	mu_assert_eq(info->code_strings_recovered, 1, "push imm8; pop rdx followed by lea rax recovered");
	mu_assert_notnull(rz_flag_get_i(core->flags, s_va), "push/pop string flagged");

	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_x64_rex_mov32_clobber_and_fast_push_pop(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "alloc mem");

	const char *s1 = "clobbered_r8_str";
	const char *s2 = "fast_push_pop_r8";
	const char *s3 = "fast_push_pop_rdx";
	const ut64 s1_va = RUST_TEST_RODATA_VA;
	const ut64 s2_va = RUST_TEST_RODATA_VA + RUST_TEST_STR2_OFF;
	const ut64 s3_va = RUST_TEST_RODATA_VA + RUST_TEST_STR2_OFF * 2;
	memcpy(mem + s1_va, s1, strlen(s1));
	memcpy(mem + s2_va, s2, strlen(s2));
	memcpy(mem + s3_va, s3, strlen(s3));

	ut64 pc = RUST_TEST_TEXT_VA;
	ut8 *p = mem + RUST_TEST_TEXT_VA;

	/* Analyzed block: push len(s1); pop r8; mov r8d, eax; lea rdx, [rip+s1]; ret */
	*p++ = 0x6a;
	*p++ = (ut8)strlen(s1);
	*p++ = 0x41;
	*p++ = 0x58; /* pop r8 */
	*p++ = 0x41;
	*p++ = 0x89;
	*p++ = 0xc0; /* mov r8d, eax (clobbers r8) */
	pc += 7;
	p[0] = 0x48;
	p[1] = 0x8d;
	p[2] = 0x15; /* lea rdx, [rip+disp32] */
	rz_write_le32(p + 3, (ut32)(st32)(s1_va - (pc + RUST_TEST_X64_LEA_LEN)));
	p += RUST_TEST_X64_LEA_LEN;
	pc += RUST_TEST_X64_LEA_LEN;
	*p++ = 0xc3; /* ret */
	pc += 1;
	ut64 bb_size = (ut64)(p - (mem + RUST_TEST_TEXT_VA));

	/* Uncovered fast scan: push len(s2); pop r8; lea rdx, [rip+s2]; ret */
	*p++ = 0x6a;
	*p++ = (ut8)strlen(s2);
	*p++ = 0x41;
	*p++ = 0x58; /* pop r8 */
	pc += 4;
	p[0] = 0x48;
	p[1] = 0x8d;
	p[2] = 0x15; /* lea rdx, [rip+disp32] */
	rz_write_le32(p + 3, (ut32)(st32)(s2_va - (pc + RUST_TEST_X64_LEA_LEN)));
	p += RUST_TEST_X64_LEA_LEN;
	pc += RUST_TEST_X64_LEA_LEN;
	*p++ = 0xc3; /* ret */
	pc += 1;

	/* Uncovered fast scan: push len(s3); pop rdx; lea rax, [rip+s3]; ret */
	*p++ = 0x6a;
	*p++ = (ut8)strlen(s3);
	*p++ = 0x5a; /* pop rdx */
	pc += 3;
	size_t n = emit_x64_lea_rax_rip(p, pc, s3_va);
	p += n;
	*p++ = 0xc3; /* ret */

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new x86 rex mov32");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "sym.test_rex_mov32",
		RUST_TEST_TEXT_VA, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, RUST_TEST_TEXT_VA, bb_size);
	mu_assert_notnull(fcn, "create rex mov32 fcn");
	mu_assert_notnull(bb, "create rex mov32 bb");
	rz_analysis_block_analyze_ops(bb);
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 rex mov32 metadata");
	mu_assert_eq(info->code_strings_recovered, 2, "clobbered r8 skipped and both fast push/pop pairs recovered");
	mu_assert_null(rz_flag_get_i(core->flags, s1_va), "clobbered r8 string not flagged");
	mu_assert_notnull(rz_flag_get_i(core->flags, s2_va), "fast push/pop r8 string flagged");
	mu_assert_notnull(rz_flag_get_i(core->flags, s3_va), "fast push/pop rdx string flagged");

	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_x64_main_jmp_rel8_and_clobber(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "alloc mem");
	memset(mem + RUST_TEST_TEXT_VA, 0x90, RUST_TEST_X64_WRAPPER_MIN_PAD);

	/* Valid wrapper: lea rdi, [rip+user_main]; jmp rel8 lang_start */
	ut64 pc = RUST_TEST_TEXT_VA;
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	size_t n = emit_x64_lea_rip(p, 0x3d, pc, RUST_TEST_USER_MAIN_VA);
	p += n;
	pc += n;
	p[0] = 0xeb;
	p[1] = (ut8)(st8)(RUST_TEST_LANG_START_SHORT_VA - (pc + RUST_TEST_X64_JMP_REL8_LEN));

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new x86 jmp rel8");
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 jmp rel8 main");
	mu_assert_eq(info->main_addr, RUST_TEST_USER_MAIN_VA, "x64 jmp rel8 user main");
	mu_assert_eq(info->lang_start_addr, RUST_TEST_LANG_START_SHORT_VA, "x64 jmp rel8 lang_start");
	mu_assert_notnull(rz_flag_get(core->flags, "sym.rust.main"), "sym.rust.main flagged");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* Clobbered arg0: lea rdi, [rip+user_main]; xor edi, edi; jmp rel8 lang_start */
	memset(mem + RUST_TEST_TEXT_VA, 0x90, RUST_TEST_X64_WRAPPER_MIN_PAD);
	pc = RUST_TEST_TEXT_VA;
	p = mem + RUST_TEST_TEXT_VA;
	n = emit_x64_lea_rip(p, 0x3d, pc, RUST_TEST_USER_MAIN_VA);
	p += n;
	pc += n;
	p[0] = 0x31; /* xor edi, edi */
	p[1] = 0xff;
	p += 2;
	pc += 2;
	p[0] = 0xeb;
	p[1] = (ut8)(st8)(RUST_TEST_LANG_START_SHORT_VA - (pc + RUST_TEST_X64_JMP_REL8_LEN));

	core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new x86 clobber");
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 clobber metadata");
	mu_assert_eq(info->main_addr, UT64_MAX, "clobbered rdi does not recover main");
	mu_assert_eq(info->lang_start_addr, UT64_MAX, "clobbered rdi does not recover lang_start");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_x64_main_stack_fat_ptr_and_clobber(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "alloc mem");

	/* Stack fat-pointer wrapper: lea rax, user_main; mov [rsp+8], rax; lea rdi, [rsp+8]; lea rsi, vtable; call lang_start */
	ut64 pc = RUST_TEST_TEXT_VA;
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	size_t n = emit_x64_lea_rax_rip(p, pc, RUST_TEST_USER_MAIN_VA);
	p += n;
	pc += n;
	const ut8 mov_rsp8_rax[] = { 0x48, 0x89, 0x44, 0x24, 0x08 };
	memcpy(p, mov_rsp8_rax, sizeof(mov_rsp8_rax));
	p += sizeof(mov_rsp8_rax);
	pc += sizeof(mov_rsp8_rax);
	const ut8 lea_rdi_rsp8[] = { 0x48, 0x8d, 0x7c, 0x24, 0x08 };
	memcpy(p, lea_rdi_rsp8, sizeof(lea_rdi_rsp8));
	p += sizeof(lea_rdi_rsp8);
	pc += sizeof(lea_rdi_rsp8);
	/* Writing SysV argv (rcx) after lea rdi, [rsp+8] must not clobber arg0_stack_reg */
	const ut8 mov_rcx_rbx[] = { 0x48, 0x89, 0xd9 };
	memcpy(p, mov_rcx_rbx, sizeof(mov_rcx_rbx));
	p += sizeof(mov_rcx_rbx);
	pc += sizeof(mov_rcx_rbx);
	n = emit_x64_lea_rip(p, 0x35, pc, RUST_TEST_RODATA_VA);
	p += n;
	pc += n;
	n = emit_x64_call_rel32(p, pc, RUST_TEST_LANG_START_VA);
	p += n;
	*p++ = 0xc3;

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new x86 fat ptr");
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 fat ptr main");
	mu_assert_eq(info->main_addr, RUST_TEST_USER_MAIN_VA, "x64 stack fat ptr user main");
	mu_assert_eq(info->lang_start_addr, RUST_TEST_LANG_START_VA, "x64 stack fat ptr lang_start");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* Overwriting [rsp+8] with non-text register rbx invalidates stack_fn_va */
	memset(mem + RUST_TEST_TEXT_VA, 0, RUST_TEST_TEXT_SIZE);
	pc = RUST_TEST_TEXT_VA;
	p = mem + RUST_TEST_TEXT_VA;
	n = emit_x64_lea_rax_rip(p, pc, RUST_TEST_USER_MAIN_VA);
	p += n;
	pc += n;
	memcpy(p, mov_rsp8_rax, sizeof(mov_rsp8_rax));
	p += sizeof(mov_rsp8_rax);
	pc += sizeof(mov_rsp8_rax);
	const ut8 mov_rsp8_rbx[] = { 0x48, 0x89, 0x5c, 0x24, 0x08 };
	memcpy(p, mov_rsp8_rbx, sizeof(mov_rsp8_rbx));
	p += sizeof(mov_rsp8_rbx);
	pc += sizeof(mov_rsp8_rbx);
	memcpy(p, lea_rdi_rsp8, sizeof(lea_rdi_rsp8));
	p += sizeof(lea_rdi_rsp8);
	pc += sizeof(lea_rdi_rsp8);
	n = emit_x64_lea_rip(p, 0x35, pc, RUST_TEST_RODATA_VA);
	p += n;
	pc += n;
	n = emit_x64_call_rel32(p, pc, RUST_TEST_LANG_START_VA);
	p += n;
	*p++ = 0xc3;

	core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new x86 fat ptr clobber");
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 fat ptr clobber metadata");
	mu_assert_eq(info->main_addr, UT64_MAX, "overwritten stack slot does not recover main");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_arm64_main_adr_str_sp_and_clobber(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "alloc mem");

	/* Valid ARM64 wrapper: ADR x8, user_main; STR x8, [sp, #8]; ADD x0, sp, #8; ADRP+ADD x1, vtable; BL lang_start */
	ut64 pc = RUST_TEST_TEXT_VA;
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	rz_write_le32(p, RUST_TEST_ARM64_ADR_X8_40);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_STR_X8_SP_8);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_ADD_X0_SP_8);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_ADRP_P1_X1);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_ADD_X1_0);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	/* CMP x0, #0 (SUBS xzr, x0, #0) writes XZR (rd=31, S=1) and must not wipe SP slot */
	rz_write_le32(p, RUST_TEST_ARM64_CMP_X0_0);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, arm64_encode_bl(pc, RUST_TEST_LANG_START_VA));
	p += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_RET);

	RzCore *core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new arm adr/str");
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm64 adr/str main");
	mu_assert_eq(info->main_addr, RUST_TEST_USER_MAIN_VA, "arm64 ADR+STR[sp] user main");
	mu_assert_eq(info->lang_start_addr, RUST_TEST_LANG_START_VA, "arm64 ADR+STR[sp] lang_start");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* Stack slot overwritten by STR xzr, [sp, #8] must invalidate stack_fn_va */
	memset(mem + RUST_TEST_TEXT_VA, 0, RUST_TEST_TEXT_SIZE);
	pc = RUST_TEST_TEXT_VA;
	p = mem + RUST_TEST_TEXT_VA;
	rz_write_le32(p, RUST_TEST_ARM64_ADR_X8_40);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_STR_X8_SP_8);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_STR_XZR_SP_8);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_ADD_X0_SP_8);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_ADRP_P1_X1);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_ADD_X1_0);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	/* CMP x0, #0 (SUBS xzr, x0, #0) writes XZR (rd=31, S=1) and must not wipe SP slot */
	rz_write_le32(p, RUST_TEST_ARM64_CMP_X0_0);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, arm64_encode_bl(pc, RUST_TEST_LANG_START_VA));
	p += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_RET);

	core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new arm str clobber");
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm64 str clobber metadata");
	mu_assert_eq(info->main_addr, UT64_MAX, "STR xzr clobbers tracked stack slot");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* Direct ADR x0 clobbered by MOVZ x0, #0 must invalidate x0 */
	memset(mem + RUST_TEST_TEXT_VA, 0, RUST_TEST_TEXT_SIZE);
	pc = RUST_TEST_TEXT_VA;
	p = mem + RUST_TEST_TEXT_VA;
	rz_write_le32(p, RUST_TEST_ARM64_ADR_X0_40);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_MOVZ_X0_0);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, arm64_encode_bl(pc, RUST_TEST_LANG_START_VA));
	p += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_RET);

	core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new arm movz clobber");
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm64 movz clobber metadata");
	mu_assert_eq(info->main_addr, UT64_MAX, "MOVZ x0 clobbers ADR x0 candidate");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_x86_32_strings_and_main(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "calloc mem");

	static const char s_pic[] = "rust_x86_32_pic_str";
	static const char s_push[] = "rust_x86_32_push_str";
	memcpy(mem + RUST_TEST_RODATA_VA, s_pic, sizeof(s_pic) - 1);
	memcpy(mem + RUST_TEST_RODATA_VA + RUST_TEST_STR2_OFF, s_push, sizeof(s_push) - 1);

	/*
	 * main @ 0x1000: PIC lang_start_internal wrapper + code &str literals:
	 *   call $+5; pop ebx; add ebx, 0x1000  -> ebx = 0x2005 (GOT)
	 *   lea edx, [ebx - 0x1005 + 0x40]      -> edx = 0x1040 (user_main)
	 *   mov [ebp - 0xc], edx
	 *   lea edx, [ebx - 5]                  -> edx = 0x2000 (vtable in .rodata)
	 *   lea esi, [ebp - 0xc]
	 *   push edx; push esi; call 0x1080     -> lang_start_internal
	 *   ret
	 */
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	// call $+5 (0x1005)
	*p++ = 0xe8;
	rz_write_le32(p, 0);
	p += 4;
	// pop ebx (ebx = 0x1005)
	*p++ = 0x5b;
	// add ebx, 0x1000 (ebx = 0x2005)
	*p++ = 0x81;
	*p++ = 0xc3;
	rz_write_le32(p, 0x1000);
	p += 4;
	// lea edx, [ebx + (0x1040 - 0x2005)]
	*p++ = 0x8d;
	*p++ = 0x93;
	rz_write_le32(p, (ut32)(RUST_TEST_USER_MAIN_VA - 0x2005));
	p += 4;
	// mov [ebp - 0xc], edx
	*p++ = 0x89;
	*p++ = 0x55;
	*p++ = 0xf4;
	// lea edx, [ebx - 5] -> 0x2000 (.rodata vtable)
	*p++ = 0x8d;
	*p++ = 0x93;
	rz_write_le32(p, (ut32)(RUST_TEST_RODATA_VA - 0x2005));
	p += 4;
	// lea esi, [ebp - 0xc]
	*p++ = 0x8d;
	*p++ = 0x75;
	*p++ = 0xf4;
	// push edx; push esi; call 0x1080; ret
	*p++ = 0x52;
	*p++ = 0x56;
	ut64 call_pc = (ut64)(p - mem);
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(RUST_TEST_LANG_START_VA - (call_pc + 5)));
	p += 4;
	*p++ = 0xc3;

	/* user_main @ 0x1040: PIC LEA + MOV imm32 &str, and cdecl PUSH len; PUSH ptr &str */
	p = mem + RUST_TEST_USER_MAIN_VA;
	// call $+5 (0x1045); pop ebx; add ebx, 0xfbb -> ebx = 0x2000
	*p++ = 0xe8;
	rz_write_le32(p, 0);
	p += 4;
	*p++ = 0x5b;
	*p++ = 0x81;
	*p++ = 0xc3;
	rz_write_le32(p, 0x2000 - 0x1045);
	p += 4;
	// lea eax, [ebx + 0] (0x2000); mov edx, len(s_pic)
	*p++ = 0x8d;
	*p++ = 0x83;
	rz_write_le32(p, 0);
	p += 4;
	*p++ = 0xba;
	rz_write_le32(p, (ut32)(sizeof(s_pic) - 1));
	p += 4;
	// push imm8 len(s_push); push imm32 (0x2040)
	*p++ = 0x6a;
	*p++ = (ut8)(sizeof(s_push) - 1);
	*p++ = 0x68;
	rz_write_le32(p, RUST_TEST_RODATA_VA + RUST_TEST_STR2_OFF);
	p += 4;
	*p++ = 0xc3;

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new x86-32");
	rz_config_set_integer(core->config, "asm.bits", RUST_TEST_ARCH_BITS_32);
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x86-32 rust metadata");
	mu_assert_eq(info->main_addr, RUST_TEST_USER_MAIN_VA, "x86-32 PIC user main recovered");
	mu_assert_eq(info->lang_start_addr, RUST_TEST_LANG_START_VA, "x86-32 PIC lang_start recovered");
	mu_assert_true(info->code_strings_recovered >= 2, "x86-32 PIC + push code strings recovered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, RUST_TEST_RODATA_VA),
		"x86-32 PIC string registered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, RUST_TEST_RODATA_VA + RUST_TEST_STR2_OFF),
		"x86-32 push string registered");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_arm32_strings_and_main(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "calloc mem");

	static const char s_arm[] = "rust_arm32_literal";
	memcpy(mem + RUST_TEST_RODATA_VA, s_arm, sizeof(s_arm) - 1);

	/*
	 * main @ 0x1000: ARM32 PIC literal-pool lang_start_internal wrapper:
	 *   0x1000: ldr r0, [pc, #0x24]   ; lit @ 0x102c = 0x1040 - 0x1010 = 0x30
	 *   0x1004: ldr r1, [pc, #0x24]   ; lit @ 0x1030 = 0x2000 - 0x1018 = 0xfe8
	 *   0x1008: add r0, pc, r0        ; pc+8 = 0x1010 -> r0 = 0x1040
	 *   0x100c: str r0, [sp, #4]
	 *   0x1010: add r1, pc, r1        ; pc+8 = 0x1018 -> r1 = 0x2000 (.rodata vtable)
	 *   0x1014: add r0, sp, #4
	 *   0x1018: bl  0x1080            ; lang_start_internal
	 *   0x101c: bx  lr
	 */
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	rz_write_le32(p + 0x00, 0xe59f0024U); // ldr r0, [pc, #0x24]
	rz_write_le32(p + 0x04, 0xe59f1024U); // ldr r1, [pc, #0x24]
	rz_write_le32(p + 0x08, 0xe08f0000U); // add r0, pc, r0
	rz_write_le32(p + 0x0c, 0xe58d0004U); // str r0, [sp, #4]
	rz_write_le32(p + 0x10, 0xe08f1001U); // add r1, pc, r1
	rz_write_le32(p + 0x14, 0xe28d0004U); // add r0, sp, #4
	// bl 0x1080 from 0x1018: (0x1080 - (0x1018 + 8)) >> 2 = 0x60 >> 2 = 0x18
	rz_write_le32(p + 0x18, 0xeb000018U);
	rz_write_le32(p + 0x1c, 0xe12fff1eU); // bx lr
	rz_write_le32(p + 0x2c, RUST_TEST_USER_MAIN_VA - 0x1010);
	rz_write_le32(p + 0x30, RUST_TEST_RODATA_VA - 0x1018);

	/* user_main @ 0x1040: MOVW/MOVT r0, 0x2000; MOV r1, #len; BX LR */
	p = mem + RUST_TEST_USER_MAIN_VA;
	// movw r0, #0x2000: cond=e, 00110000, imm4=2, rd=0, imm12=0 -> 0xe3020000
	rz_write_le32(p + 0x00, 0xe3020000U);
	// movt r0, #0x0000: 0xe3400000
	rz_write_le32(p + 0x04, 0xe3400000U);
	// mov r1, #(sizeof(s_arm) - 1)
	rz_write_le32(p + 0x08, 0xe3a01000U | (ut32)(sizeof(s_arm) - 1));
	rz_write_le32(p + 0x0c, 0xe12fff1eU); // bx lr

	RzCore *core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new arm32");
	rz_config_set_integer(core->config, "asm.bits", RUST_TEST_ARCH_BITS_32);
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm32 rust metadata");
	mu_assert_eq(info->main_addr, RUST_TEST_USER_MAIN_VA, "arm32 PIC user main recovered");
	mu_assert_eq(info->lang_start_addr, RUST_TEST_LANG_START_VA, "arm32 PIC lang_start recovered");
	mu_assert_true(info->code_strings_recovered >= 1, "arm32 code string recovered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, RUST_TEST_RODATA_VA),
		"arm32 string registered");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_stripped_panic_noreturn_propagation(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "calloc mem");

	/* Place a core::panic::Location at 0x2000 pointing to "src/app.rs" at 0x2020 */
	static const char path[] = "src/app.rs";
	const ut64 loc_va = RUST_TEST_RODATA_VA;
	const ut64 path_va = RUST_TEST_RODATA_VA + 0x20;
	memcpy(mem + path_va, path, sizeof(path) - 1);
	rz_write_le64(mem + loc_va, path_va);
	rz_write_le64(mem + loc_va + 8, sizeof(path) - 1);
	rz_write_le32(mem + loc_va + 16, 42);
	rz_write_le32(mem + loc_va + 20, 5);

	/*
	 * Two panic sites calling stripped diverging panic fn @ 0x1060 (no RET, ends in ud2),
	 * and two sites calling a returning #[track_caller] fn @ 0x1080 (contains RET).
	 */
	const ut64 panic_fn_va = 0x1060;
	const ut64 track_caller_va = 0x1080;
	ut8 *p = mem + RUST_TEST_TEXT_VA;

	// Site 1 @ 0x1000: lea rdi, [rip + disp -> 0x2000]; call 0x1060
	ut64 pc = (ut64)(p - mem);
	*p++ = 0x48;
	*p++ = 0x8d;
	*p++ = 0x3d;
	rz_write_le32(p, (ut32)(loc_va - (pc + 7)));
	p += 4;
	pc = (ut64)(p - mem);
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(panic_fn_va - (pc + 5)));
	p += 4;

	// Site 2 @ 0x100c: lea rdi, [rip + disp -> 0x2000]; call 0x1060
	pc = (ut64)(p - mem);
	*p++ = 0x48;
	*p++ = 0x8d;
	*p++ = 0x3d;
	rz_write_le32(p, (ut32)(loc_va - (pc + 7)));
	p += 4;
	pc = (ut64)(p - mem);
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(panic_fn_va - (pc + 5)));
	p += 4;

	// Track-caller site 1 @ 0x1018: lea rdi, [rip + disp -> 0x2000]; call 0x1080
	pc = (ut64)(p - mem);
	*p++ = 0x48;
	*p++ = 0x8d;
	*p++ = 0x3d;
	rz_write_le32(p, (ut32)(loc_va - (pc + 7)));
	p += 4;
	pc = (ut64)(p - mem);
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(track_caller_va - (pc + 5)));
	p += 4;

	// Track-caller site 2 @ 0x1024: lea rdi, [rip + disp -> 0x2000]; call 0x1080
	pc = (ut64)(p - mem);
	*p++ = 0x48;
	*p++ = 0x8d;
	*p++ = 0x3d;
	rz_write_le32(p, (ut32)(loc_va - (pc + 7)));
	p += 4;
	pc = (ut64)(p - mem);
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(track_caller_va - (pc + 5)));
	p += 4;
	*p++ = 0xc3;

	// Stripped diverging panic callee @ 0x1060: ud2 (0f 0b)
	mem[panic_fn_va] = 0x0f;
	mem[panic_fn_va + 1] = 0x0b;

	// Returning #[track_caller] callee @ 0x1080: xor eax, eax; ret
	mem[track_caller_va] = 0x31;
	mem[track_caller_va + 1] = 0xc0;
	mem[track_caller_va + 2] = 0xc3;

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new noreturn");

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover noreturn metadata");
	mu_assert_eq(info->noreturn_panics_marked, 1, "exactly 1 diverging panic callee marked noreturn");
	mu_assert_true(rz_analysis_noreturn_at_addr(core->analysis, panic_fn_va),
		"diverging panic callee marked noreturn");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, track_caller_va),
		"returning #[track_caller] callee must NOT be marked noreturn");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_noreturn_false_positive_guards(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "calloc mem");

	static const char path[] = "src/guard.rs";
	const ut64 loc_va = RUST_TEST_RODATA_VA;
	const ut64 path_va = RUST_TEST_RODATA_VA + 0x20;
	memcpy(mem + path_va, path, sizeof(path) - 1);
	rz_write_le64(mem + loc_va, path_va);
	rz_write_le64(mem + loc_va + 8, sizeof(path) - 1);
	rz_write_le32(mem + loc_va + 16, 10);
	rz_write_le32(mem + loc_va + 20, 1);

	const ut64 helper_va = 0x1050;
	const ut64 long_ret_va = 0x1060; // >48 NOPs + call helper + ret (must NOT be noreturn)
	const ut64 ujmp_va = 0x10b0; // jmp rax (must NOT be noreturn)
	const ut64 jmp_ret_va = 0x10b8; // jmp helper (must NOT be noreturn)
	const ut64 data_only_target_va = 0x10c0; // ud2, only referenced from non-exec .rodata
	const ut64 trap_va = 0x10c8; // ud2 (noreturn)
	const ut64 tail_trap_va = 0x10d0; // jmp trap_va (fixed-point noreturn)

	// helper @ 0x1050: ret
	mem[helper_va] = 0xc3;
	// long_ret @ 0x1060: call helper; 50x nop; ret
	mem[long_ret_va] = 0xe8;
	rz_write_le32(mem + long_ret_va + 1, (ut32)(helper_va - (long_ret_va + 5)));
	memset(mem + long_ret_va + 5, 0x90, 50);
	mem[long_ret_va + 55] = 0xc3;
	// ujmp @ 0x10b0: jmp rax (ff e0)
	mem[ujmp_va] = 0xff;
	mem[ujmp_va + 1] = 0xe0;
	// jmp_ret @ 0x10b8: jmp helper
	mem[jmp_ret_va] = 0xe9;
	rz_write_le32(mem + jmp_ret_va + 1, (ut32)(helper_va - (jmp_ret_va + 5)));
	// data_only_target @ 0x10c0: ud2
	mem[data_only_target_va] = 0x0f;
	mem[data_only_target_va + 1] = 0x0b;
	// trap @ 0x10c8: ud2
	mem[trap_va] = 0x0f;
	mem[trap_va + 1] = 0x0b;
	// tail_trap @ 0x10d0: jmp trap_va
	mem[tail_trap_va] = 0xe9;
	rz_write_le32(mem + tail_trap_va + 1, (ut32)(trap_va - (tail_trap_va + 5)));

	// Call sites in .text (each with trailing ud2 so call_count >= 1 suffices)
	const ut64 targets[] = { long_ret_va, ujmp_va, jmp_ret_va, trap_va, tail_trap_va };
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(targets); i++) {
		ut64 pc = (ut64)(p - mem);
		*p++ = 0x48;
		*p++ = 0x8d;
		*p++ = 0x3d;
		rz_write_le32(p, (ut32)(loc_va - (pc + 7)));
		p += 4;
		pc = (ut64)(p - mem);
		*p++ = 0xe8;
		rz_write_le32(p, (ut32)(targets[i] - (pc + 5)));
		p += 4;
		*p++ = 0x0f;
		*p++ = 0x0b;
	}

	// Non-executable bytes in .rodata @ 0x2080 decoding as: call data_only_target_va; ud2
	const ut64 data_xref_pc = RUST_TEST_RODATA_VA + 0x80;
	mem[data_xref_pc] = 0xe8;
	rz_write_le32(mem + data_xref_pc + 1, (ut32)(data_only_target_va - (data_xref_pc + 5)));
	mem[data_xref_pc + 5] = 0x0f;
	mem[data_xref_pc + 6] = 0x0b;

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new noreturn guards");
	rz_analysis_xrefs_set(core->analysis, data_xref_pc, loc_va, RZ_ANALYSIS_XREF_TYPE_DATA);

	// Tier 1 symbol checks: payload/drop_in_place rejected, real panic & v0 rust_begin_unwind accepted
	const ut64 sym_payload_va = 0x10d8;
	const ut64 sym_drop_va = 0x10dc;
	const ut64 sym_real_va = 0x10e0;
	const ut64 sym_v0_va = 0x10e4;
	rz_analysis_create_function(core->analysis,
		"<std::panicking::begin_panic::PanicPayload<A> as core::panic::PanicPayload>::take_box",
		sym_payload_va, RZ_ANALYSIS_FCN_TYPE_FCN);
	rz_analysis_create_function(core->analysis,
		"core::ptr::drop_in_place<std::panicking::begin_panic_handler::FormatStringPayload>",
		sym_drop_va, RZ_ANALYSIS_FCN_TYPE_FCN);
	rz_analysis_create_function(core->analysis,
		"std::panicking::begin_panic::h1234", sym_real_va, RZ_ANALYSIS_FCN_TYPE_FCN);
	rz_analysis_create_function(core->analysis,
		"__rustc[8068f81614cfe5c]::rust_begin_unwind", sym_v0_va, RZ_ANALYSIS_FCN_TYPE_FCN);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover noreturn guards metadata");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, long_ret_va),
		"long returning callee with call must NOT be noreturn");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, ujmp_va),
		"indirect-jmp thunk must NOT be noreturn");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, jmp_ret_va),
		"tail-jmp to returning helper must NOT be noreturn");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, data_only_target_va),
		"non-exec xref source must NOT propagate noreturn");
	mu_assert_true(rz_analysis_noreturn_at_addr(core->analysis, trap_va),
		"trap callee marked noreturn");
	mu_assert_true(rz_analysis_noreturn_at_addr(core->analysis, tail_trap_va),
		"tail-jmp to known noreturn callee marked noreturn");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, sym_payload_va),
		"PanicPayload::take_box must NOT be noreturn");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, sym_drop_va),
		"drop_in_place<FormatStringPayload> must NOT be noreturn");
	mu_assert_true(rz_analysis_noreturn_at_addr(core->analysis, sym_real_va),
		"std::panicking::begin_panic marked noreturn");
	mu_assert_true(rz_analysis_noreturn_at_addr(core->analysis, sym_v0_va),
		"v0 __rustc::rust_begin_unwind marked noreturn");

	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_arm_thumb_skip_and_cret(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "calloc mem");

	static const char s_arm[] = "rust_thumb_guard";
	memcpy(mem + RUST_TEST_RODATA_VA, s_arm, sizeof(s_arm) - 1);

	// Valid ARM32 MOVW/MOVT + MOV r1, #len @ 0x1000
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	rz_write_le32(p + 0x00, 0xe3020000U); // movw r0, #0x2000
	rz_write_le32(p + 0x04, 0xe3400000U); // movt r0, #0x0000
	rz_write_le32(p + 0x08, 0xe3a01000U | (ut32)(sizeof(s_arm) - 1));
	rz_write_le32(p + 0x0c, 0xe12fff1eU); // bx lr

	// Thumb mode (asm.bits == 16): ARM32 decoder must NOT run
	RzCore *thumb = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(thumb, "rust_test_core_new arm thumb");
	rz_config_set_integer(thumb->config, "asm.bits", 16);
	RzCoreRustInfo *tinfo = rz_core_analysis_recover_rust_metadata(thumb);
	mu_assert_notnull(tinfo, "recover thumb metadata");
	mu_assert_eq(tinfo->code_strings_recovered, 0, "ARM32 decoder must not run in Thumb mode");
	rz_core_rust_info_free(tinfo);
	rz_core_free(thumb);

	// ARM32 analyzed callee with conditional return popeq {r4, pc} (0x08bd8010)
	memset(mem, 0, RUST_TEST_MEM_SIZE);
	static const char path[] = "src/arm.rs";
	const ut64 loc_va = RUST_TEST_RODATA_VA;
	const ut64 path_va = RUST_TEST_RODATA_VA + 0x10;
	memcpy(mem + path_va, path, sizeof(path) - 1);
	rz_write_le32(mem + loc_va, (ut32)path_va);
	rz_write_le32(mem + loc_va + 4, (ut32)(sizeof(path) - 1));
	rz_write_le32(mem + loc_va + 8, 7);
	rz_write_le32(mem + loc_va + 12, 2);

	const ut64 cret_fn_va = 0x1040;
	rz_write_le32(mem + cret_fn_va, 0x08bd8010U); // popeq {r4, pc}
	rz_write_le32(mem + cret_fn_va + 4, 0xe7f000f0U); // udf (trap)
	// Call site @ 0x1000: bl 0x1040; bl 0x1040 (via two xrefs)
	rz_write_le32(mem + RUST_TEST_TEXT_VA, 0xeb00000eU); // bl 0x1040
	rz_write_le32(mem + RUST_TEST_TEXT_VA + 4, 0xe7f000f0U); // udf

	RzCore *arm = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(arm, "rust_test_core_new arm32 cret");
	rz_config_set_integer(arm->config, "asm.bits", RUST_TEST_ARCH_BITS_32);
	RzAnalysisFunction *fcn = rz_analysis_create_function(arm->analysis, "sym.cret_fn",
		cret_fn_va, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(arm->analysis, cret_fn_va, 8);
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);
	rz_analysis_xrefs_set(arm->analysis, RUST_TEST_TEXT_VA, loc_va, RZ_ANALYSIS_XREF_TYPE_DATA);

	RzCoreRustInfo *ainfo = rz_core_analysis_recover_rust_metadata(arm);
	mu_assert_notnull(ainfo, "recover arm32 cret metadata");
	mu_assert_false(rz_analysis_noreturn_at_addr(arm->analysis, cret_fn_va),
		"ARM32 function with conditional return (CRET) must NOT be noreturn");
	rz_core_rust_info_free(ainfo);
	rz_core_free(arm);
	mu_end;
}

static bool test_rust_x86_32_got_eax_and_clobbers(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "calloc mem");

	static const char s_stale[] = "stale_got_str";
	memcpy(mem + RUST_TEST_RODATA_VA, s_stale, sizeof(s_stale) - 1);

	/*
	 * main @ 0x1000 using 5-byte ADD eax, imm32 (0x05):
	 *   call $+5 (0x1005); pop eax; add eax, 0x0ffb -> eax = 0x2000
	 *   lea edx, [eax - 0xfc0] -> 0x1040 (user_main)
	 *   push edx; call 0x1080; ret
	 */
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	*p++ = 0xe8;
	rz_write_le32(p, 0);
	p += 4;
	*p++ = 0x58; // pop eax
	*p++ = 0x05; // add eax, imm32
	rz_write_le32(p, 0x2000 - 0x1005);
	p += 4;
	*p++ = 0x8d; // lea edx, [eax + disp32]
	*p++ = 0x90;
	rz_write_le32(p, (ut32)(RUST_TEST_USER_MAIN_VA - 0x2000));
	p += 4;
	*p++ = 0x52; // push edx
	ut64 call_pc = (ut64)(p - mem);
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(RUST_TEST_LANG_START_VA - (call_pc + 5)));
	p += 4;
	*p++ = 0xc3;

	/* user_main @ 0x1040: lea ebx, [ebx + 0x100] must NOT keep old GOT base */
	p = mem + RUST_TEST_USER_MAIN_VA;
	*p++ = 0xe8;
	rz_write_le32(p, 0);
	p += 4;
	*p++ = 0x5b; // pop ebx (0x1045)
	*p++ = 0x81;
	*p++ = 0xc3;
	rz_write_le32(p, 0x2000 - 0x1045); // ebx = 0x2000
	p += 4;
	*p++ = 0x8d;
	*p++ = 0x9b; // lea ebx, [ebx + 0x100] -> overwrites ebx (outside .rodata)
	rz_write_le32(p, 0x100);
	p += 4;
	*p++ = 0x8d;
	*p++ = 0x83; // lea eax, [ebx + 0] -> must NOT resolve to 0x2000
	rz_write_le32(p, 0);
	p += 4;
	*p++ = 0xba;
	rz_write_le32(p, (ut32)(sizeof(s_stale) - 1));
	p += 4;
	*p++ = 0xc3;

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new x86-32 got");
	rz_config_set_integer(core->config, "asm.bits", RUST_TEST_ARCH_BITS_32);
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x86-32 got metadata");
	mu_assert_eq(info->main_addr, RUST_TEST_USER_MAIN_VA, "x86-32 ADD eax, imm32 wrapper recovered");
	mu_assert_eq(info->lang_start_addr, RUST_TEST_LANG_START_VA, "x86-32 ADD eax, imm32 lang_start recovered");
	mu_assert_eq(info->code_strings_recovered, 0, "stale GOT base after self-LEA must not emit string");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_panic_tail_call_thunk_not_noreturn(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	if (!mem) {
		mu_fail("calloc mem");
		return false;
	}

	static const char path[] = "src/tail_thunk.rs";
	const ut64 loc_va = RUST_TEST_RODATA_VA;
	const ut64 path_va = RUST_TEST_RODATA_VA + 0x20;
	memcpy(mem + path_va, path, sizeof(path) - 1);
	rz_write_le64(mem + loc_va, path_va);
	rz_write_le64(mem + loc_va + 8, (ut64)(sizeof(path) - 1));
	rz_write_le32(mem + loc_va + 16, 42);
	rz_write_le32(mem + loc_va + 20, 5);

	const ut64 call1_va = 0x1000;
	const ut64 call2_va = 0x1010;
	const ut64 call3_va = 0x1020;
	const ut64 call4_va = 0x1030;
	const ut64 direct_thunk_va = 0x1040;
	const ut64 indirect_thunk_va = 0x1050;
	const ut64 returning_helper_va = 0x1060;
	const ut64 real_panic_va = 0x1070;
	const ut64 panic_thunk_va = 0x1080;

	/* Call sites followed by ud2 (has_trap_after = true) */
	emit_x64_call_rel32(mem + call1_va, call1_va, direct_thunk_va);
	mem[call1_va + 5] = 0x0f;
	mem[call1_va + 6] = 0x0b; /* ud2 */

	emit_x64_call_rel32(mem + call2_va, call2_va, indirect_thunk_va);
	mem[call2_va + 5] = 0x0f;
	mem[call2_va + 6] = 0x0b; /* ud2 */

	emit_x64_call_rel32(mem + call3_va, call3_va, real_panic_va);
	mem[call3_va + 5] = 0x0f;
	mem[call3_va + 6] = 0x0b; /* ud2 */

	emit_x64_call_rel32(mem + call4_va, call4_va, panic_thunk_va);
	mem[call4_va + 5] = 0x0f;
	mem[call4_va + 6] = 0x0b; /* ud2 */

	/* direct_thunk @ 0x1040: jmp returning_helper (0x1060) */
	mem[direct_thunk_va] = 0xe9;
	rz_write_le32(mem + direct_thunk_va + 1, (ut32)(st32)(returning_helper_va - (direct_thunk_va + 5)));

	/* indirect_thunk @ 0x1050: jmp rax (UJMP) */
	mem[indirect_thunk_va] = 0xff;
	mem[indirect_thunk_va + 1] = 0xe0;

	/* returning_helper @ 0x1060: xor eax, eax; ret */
	mem[returning_helper_va] = 0x31;
	mem[returning_helper_va + 1] = 0xc0;
	mem[returning_helper_va + 2] = 0xc3;

	/* real_panic @ 0x1070: ud2 */
	mem[real_panic_va] = 0x0f;
	mem[real_panic_va + 1] = 0x0b;

	/* panic_thunk @ 0x1080: jmp real_panic (0x1070) */
	mem[panic_thunk_va] = 0xe9;
	rz_write_le32(mem + panic_thunk_va + 1, (ut32)(st32)(real_panic_va - (panic_thunk_va + 5)));

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new x86 tail thunk");

	RzAnalysisFunction *f_direct = rz_analysis_create_function(core->analysis, "sym.direct_thunk",
		direct_thunk_va, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb_direct = rz_analysis_create_block(core->analysis, direct_thunk_va, 5);
	rz_analysis_function_add_block(f_direct, bb_direct);
	rz_analysis_block_unref(bb_direct);

	RzAnalysisFunction *f_indirect = rz_analysis_create_function(core->analysis, "sym.indirect_thunk",
		indirect_thunk_va, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb_indirect = rz_analysis_create_block(core->analysis, indirect_thunk_va, 2);
	rz_analysis_function_add_block(f_indirect, bb_indirect);
	rz_analysis_block_unref(bb_indirect);

	RzAnalysisFunction *f_helper = rz_analysis_create_function(core->analysis, "sym.returning_helper",
		returning_helper_va, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb_helper = rz_analysis_create_block(core->analysis, returning_helper_va, 3);
	rz_analysis_function_add_block(f_helper, bb_helper);
	rz_analysis_block_unref(bb_helper);

	RzAnalysisFunction *f_panic = rz_analysis_create_function(core->analysis, "sym.real_panic",
		real_panic_va, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb_panic = rz_analysis_create_block(core->analysis, real_panic_va, 2);
	rz_analysis_function_add_block(f_panic, bb_panic);
	rz_analysis_block_unref(bb_panic);

	RzAnalysisFunction *f_pthunk = rz_analysis_create_function(core->analysis, "sym.panic_thunk",
		panic_thunk_va, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb_pthunk = rz_analysis_create_block(core->analysis, panic_thunk_va, 5);
	rz_analysis_function_add_block(f_pthunk, bb_pthunk);
	rz_analysis_block_unref(bb_pthunk);

	rz_analysis_xrefs_set(core->analysis, call1_va, loc_va, RZ_ANALYSIS_XREF_TYPE_DATA);
	rz_analysis_xrefs_set(core->analysis, call2_va, loc_va, RZ_ANALYSIS_XREF_TYPE_DATA);
	rz_analysis_xrefs_set(core->analysis, call3_va, loc_va, RZ_ANALYSIS_XREF_TYPE_DATA);
	rz_analysis_xrefs_set(core->analysis, call4_va, loc_va, RZ_ANALYSIS_XREF_TYPE_DATA);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 tail thunk metadata");
	mu_assert_false(f_direct->is_noreturn, "direct tail-call thunk to returning helper must NOT be noreturn");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, direct_thunk_va),
		"direct tail-call thunk address must NOT be noreturn");
	mu_assert_false(f_indirect->is_noreturn, "indirect UJMP tail-call thunk must NOT be noreturn");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, indirect_thunk_va),
		"indirect UJMP tail-call thunk address must NOT be noreturn");
	mu_assert_true(f_panic->is_noreturn, "real panic function marked noreturn");
	mu_assert_true(f_pthunk->is_noreturn, "tail-call thunk to noreturn panic propagated");

	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_macho_text_const_and_bind_relocs(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	if (!mem) {
		mu_fail("calloc mem");
		return false;
	}

	/*
	 * Layout:
	 *   0.__TEXT.__text       @ 0x1000..0x1100 (RX)
	 *   3.__TEXT.__const      @ 0x2000..0x2080 (RX - inherits X from __TEXT!)
	 *   5.__TEXT.__cstring    @ 0x2080..0x2100 (RX - inherits X from __TEXT!)
	 *   9.__DATA_CONST.__const@ 0x2200..0x2300 (RW - panic::Location + static &str + import bind)
	 */
	static const char path[] = "src/macho_app.rs";
	static const char code_s[] = "macho_code_str";
	static const char cstr_s[] = "macho_cstring_data";
	const ut64 path_va = 0x2000;
	const ut64 code_s_va = 0x2020;
	const ut64 cstr_s_va = 0x2080;
	const ut64 loc_va = 0x2200;
	const ut64 pair_va = 0x2220;
	const ut64 bind_va = 0x2240;

	memcpy(mem + path_va, path, sizeof(path) - 1);
	memcpy(mem + code_s_va, code_s, sizeof(code_s) - 1);
	memcpy(mem + cstr_s_va, cstr_s, sizeof(cstr_s) - 1);

	/* core::panic::Location at 0x2200 -> 0x2000 (in __TEXT.__const) */
	rz_write_le64(mem + loc_va, path_va);
	rz_write_le64(mem + loc_va + 8, sizeof(path) - 1);
	rz_write_le32(mem + loc_va + 16, 17);
	rz_write_le32(mem + loc_va + 20, 3);

	/* Static &str pair at 0x2220 -> 0x2080 (in __TEXT.__cstring) */
	rz_write_le64(mem + pair_va, cstr_s_va);
	rz_write_le64(mem + pair_va + 8, sizeof(cstr_s) - 1);

	/* ARM64 code @ 0x1000: ADRP x0, 0x2000; ADD x0, x0, #0x20; MOVZ x1, #len(code_s);
	 * ADRP x2, 0x2000; ADD x2, x2, #0x200 (panic::Location); RET */
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	rz_write_le32(p + 0x00, RUST_TEST_ARM64_ADRP_P1_X0);
	rz_write_le32(p + 0x04, RUST_TEST_ARM64_ADD_X0_0 | (0x20U << 10));
	rz_write_le32(p + 0x08, RUST_TEST_ARM64_MOVZ_X1 | ((ut32)(sizeof(code_s) - 1) << RUST_TEST_ARM64_IMM16_SH));
	rz_write_le32(p + 0x0c, 0xb0000002U); /* adrp x2, 0x2000 */
	rz_write_le32(p + 0x10, 0x91000042U | (0x200U << 10)); /* add x2, x2, #0x200 */
	rz_write_le32(p + 0x14, RUST_TEST_ARM64_RET);

	RzCore *core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new macho");

	RzBin *bin = rz_core_get_bin(core);
	RzBinFile *bf = rz_bin_cur(bin);
	mu_assert_notnull(bf, "macho bin file");
	mu_assert_notnull(bf->o, "macho bin obj");

	/* Replace ELF sections with Mach-O sections where __TEXT.__const/.__cstring have RZ_PERM_RX */
	rz_pvector_clear(bf->o->sections);
	const struct {
		const char *name;
		ut64 vaddr;
		ut64 size;
		ut32 perm;
	} mach_secs[] = {
		{ "0.__TEXT.__text", RUST_TEST_TEXT_VA, RUST_TEST_TEXT_SIZE, RZ_PERM_RX },
		{ "3.__TEXT.__const", 0x2000, 0x80, RZ_PERM_RX },
		{ "5.__TEXT.__cstring", 0x2080, 0x80, RZ_PERM_RX },
		{ "9.__DATA_CONST.__const", 0x2200, 0x100, RZ_PERM_RW },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(mach_secs); i++) {
		RzBinSection *s = RZ_NEW0(RzBinSection);
		mu_assert_notnull(s, "alloc macho section");
		s->name = rz_str_dup(mach_secs[i].name);
		s->vaddr = mach_secs[i].vaddr;
		s->paddr = mach_secs[i].vaddr;
		s->vsize = mach_secs[i].size;
		s->size = mach_secs[i].size;
		s->perm = mach_secs[i].perm;
		rz_pvector_push(bf->o->sections, s);
	}

	/* Add an external bind reloc inside __DATA_CONST.__const (must NOT force has_relocs=true) */
	RzBinImport *imp = RZ_NEW0(RzBinImport);
	RzBinReloc *rel = RZ_NEW0(RzBinReloc);
	RzPVector *relocs = rz_pvector_new(free);
	mu_assert_notnull(imp, "alloc macho bind import");
	mu_assert_notnull(rel, "alloc macho bind reloc");
	mu_assert_notnull(relocs, "alloc macho reloc pvec");
	imp->name = rz_str_dup("_NSGetArgv");
	rel->vaddr = bind_va;
	rel->paddr = bind_va;
	rel->type = RZ_BIN_RELOC_64;
	rel->import = imp;
	rz_pvector_push(relocs, rel);
	rz_bin_reloc_storage_free(bf->o->relocs);
	bf->o->relocs = rz_bin_reloc_storage_new(relocs);
	mu_assert_notnull(bf->o->relocs, "reloc storage");

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover macho metadata");
	mu_assert_eq(rz_pvector_len(info->panic_locs), 1, "Mach-O panic location recovered from __DATA_CONST -> __TEXT.__const");
	mu_assert_eq(info->code_strings_recovered, 1, "Mach-O ARM64 code string in __TEXT.__const recovered");
	mu_assert_true(info->data_strings_recovered >= 2, "Mach-O path and __TEXT.__cstring static &str recovered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, code_s_va), "__TEXT.__const string registered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, cstr_s_va), "__TEXT.__cstring string registered");
	const char *cmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, RUST_TEST_TEXT_VA + 0x0c);
	mu_assert_notnull(cmt, "Mach-O panic comment attached");
	mu_assert_notnull(strstr(cmt, "src/macho_app.rs:17:3"), "Mach-O panic comment content");

	rz_bin_import_free(imp);
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_x86_32_cross_bb_got_spill_and_thunk(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	if (!mem) {
		mu_fail("calloc mem");
		return false;
	}

	static const char s_bb1[] = "x86_cross_bb_str1";
	static const char s_bb2[] = "x86_spilled_got_s2";
	static const char s_cold[] = "x86_cold_tail_str3";
	static const char s_split[] = "x86_split_call5_s4";
	static const char path[] = "src/pic32.rs";
	const ut64 s1_va = RUST_TEST_RODATA_VA;
	const ut64 s2_va = RUST_TEST_RODATA_VA + 0x20;
	const ut64 s3_va = RUST_TEST_RODATA_VA + 0x40;
	const ut64 s4_va = RUST_TEST_RODATA_VA + 0xa0;
	const ut64 path_va = RUST_TEST_RODATA_VA + 0x60;
	const ut64 loc_va = RUST_TEST_RODATA_VA + 0x80;
	memcpy(mem + s1_va, s_bb1, sizeof(s_bb1) - 1);
	memcpy(mem + s2_va, s_bb2, sizeof(s_bb2) - 1);
	memcpy(mem + s3_va, s_cold, sizeof(s_cold) - 1);
	memcpy(mem + s4_va, s_split, sizeof(s_split) - 1);
	memcpy(mem + path_va, path, sizeof(path) - 1);
	rz_write_le32(mem + loc_va, (ut32)path_va);
	rz_write_le32(mem + loc_va + 4, (ut32)(sizeof(path) - 1));
	rz_write_le32(mem + loc_va + 8, 99);
	rz_write_le32(mem + loc_va + 12, 4);

	/* __x86.get_pc_thunk.bx @ 0x1000: mov ebx, [esp]; ret (8b 1c 24 c3) */
	const ut64 thunk_va = 0x1000;
	mem[thunk_va + 0] = 0x8b;
	mem[thunk_va + 1] = 0x1c;
	mem[thunk_va + 2] = 0x24;
	mem[thunk_va + 3] = 0xc3;

	/* Analyzed function @ 0x1010 with 3 BBs:
	 *   BB0 (entry @ 0x1010): call thunk_va; add ebx, (0x2000 - 0x1015); mov [ebp-0x10], ebx; jmp bb1
	 *   BB1 (@ 0x1028): lea eax, [ebx + 0]; mov edx, len(s_bb1); ret
	 *   BB2 (@ 0x1038): xor ebx, ebx; mov ebx, [ebp-0x10]; lea eax, [ebx + 0x20]; mov edx, len(s_bb2); lea ecx, [ebx + 0x80]; ret
	 */
	const ut64 fcn_va = 0x1010;
	const ut64 bb1_va = 0x1028;
	const ut64 bb2_va = 0x1038;
	ut8 *p = mem + fcn_va;
	ut64 pc = fcn_va;
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(thunk_va - (pc + 5)));
	p += 4;
	pc += 5;
	*p++ = 0x81;
	*p++ = 0xc3;
	rz_write_le32(p, (ut32)(RUST_TEST_RODATA_VA - pc));
	p += 4;
	/* mov [ebp - 0x10], ebx (89 5d f0) */
	*p++ = 0x89;
	*p++ = 0x5d;
	*p++ = 0xf0;
	/* jmp rel8 to bb1 */
	pc = (ut64)(p - mem);
	*p++ = 0xeb;
	*p++ = (ut8)(st8)(bb1_va - (pc + 2));
	ut64 bb0_sz = (ut64)(p - (mem + fcn_va));

	p = mem + bb1_va;
	*p++ = 0x8d;
	*p++ = 0x83;
	rz_write_le32(p, 0);
	p += 4;
	*p++ = 0xba;
	rz_write_le32(p, (ut32)(sizeof(s_bb1) - 1));
	p += 4;
	*p++ = 0xc3;
	ut64 bb1_sz = (ut64)(p - (mem + bb1_va));

	p = mem + bb2_va;
	*p++ = 0x31;
	*p++ = 0xdb; /* xor ebx, ebx (clobbers ebx) */
	*p++ = 0x8b;
	*p++ = 0x5d;
	*p++ = 0xf0; /* mov ebx, [ebp - 0x10] (reload spilled GOT) */
	*p++ = 0x8d;
	*p++ = 0x83;
	rz_write_le32(p, 0x20);
	p += 4;
	*p++ = 0xba;
	rz_write_le32(p, (ut32)(sizeof(s_bb2) - 1));
	p += 4;
	const ut64 panic_lea_pc = (ut64)(p - mem);
	*p++ = 0x8d;
	*p++ = 0x8b;
	rz_write_le32(p, 0x80);
	p += 4;
	*p++ = 0xc3;
	ut64 bb2_sz = (ut64)(p - (mem + bb2_va));

	/* main wrapper @ 0x1060 using external __x86.get_pc_thunk.bx */
	const ut64 main_va = 0x1060;
	const ut64 user_main_va = 0x10b0;
	const ut64 lang_start_va = 0x10c0;
	p = mem + main_va;
	pc = main_va;
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(thunk_va - (pc + 5)));
	p += 4;
	pc += 5;
	*p++ = 0x81;
	*p++ = 0xc3;
	rz_write_le32(p, (ut32)(RUST_TEST_RODATA_VA - pc));
	p += 4;
	*p++ = 0x8d;
	*p++ = 0x93;
	rz_write_le32(p, (ut32)(user_main_va - RUST_TEST_RODATA_VA));
	p += 4;
	*p++ = 0x52; /* push edx */
	pc = (ut64)(p - mem);
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(lang_start_va - (pc + 5)));
	p += 4;
	*p++ = 0xc3;

	/* Uncovered function @ 0x1080 with EBP GOT spill and hot ret followed by cold panic block */
	p = mem + 0x1080;
	*p++ = 0x55;
	*p++ = 0x89;
	*p++ = 0xe5; /* push ebp; mov ebp, esp */
	pc = (ut64)(p - mem);
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(thunk_va - (pc + 5)));
	p += 4;
	pc += 5;
	*p++ = 0x81;
	*p++ = 0xc3;
	rz_write_le32(p, (ut32)(RUST_TEST_RODATA_VA - pc));
	p += 4;
	*p++ = 0x89;
	*p++ = 0x5d;
	*p++ = 0xf4; /* mov [ebp - 0xc], ebx (linear spill) */
	*p++ = 0x5b; /* pop ebx */
	*p++ = 0xc3; /* ret */
	/* Cold tail after ret: mov ebx, [ebp - 0xc]; lea eax, [ebx + 0x40]; mov edx, len(s_cold) */
	*p++ = 0x8b;
	*p++ = 0x5d;
	*p++ = 0xf4;
	*p++ = 0x8d;
	*p++ = 0x83;
	rz_write_le32(p, 0x40);
	p += 4;
	*p++ = 0xba;
	rz_write_le32(p, (ut32)(sizeof(s_cold) - 1));
	p += 4;
	*p++ = 0xcc; /* int3 */

	/* Split-BB function (aac splits at `pop ebx` target after `call $+5`):
	 *   0x10d0: call $+5 (e8 00 00 00 00)
	 *   0x10d5: pop ebx; add ebx, (0x2000 - 0x10d5); lea eax, [ebx + 0xa0]; mov edx, len(s_split); ret
	 */
	const ut64 split_call_va = 0x10d0;
	const ut64 split_pop_va = 0x10d5;
	p = mem + split_call_va;
	*p++ = 0xe8;
	rz_write_le32(p, 0);
	p += 4;
	*p++ = 0x5b; /* pop ebx */
	*p++ = 0x81;
	*p++ = 0xc3;
	rz_write_le32(p, (ut32)(RUST_TEST_RODATA_VA - split_pop_va));
	p += 4;
	*p++ = 0x8d;
	*p++ = 0x83;
	rz_write_le32(p, 0xa0);
	p += 4;
	*p++ = 0xba;
	rz_write_le32(p, (ut32)(sizeof(s_split) - 1));
	p += 4;
	*p++ = 0xc3;
	ut64 split_pop_sz = (ut64)(p - (mem + split_pop_va));

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new x86-32 cross-bb");
	rz_config_set_integer(core->config, "asm.bits", RUST_TEST_ARCH_BITS_32);
	rz_flag_set(core->flags, "main", main_va, 1);

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "sym.pic_fcn",
		fcn_va, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *b0 = rz_analysis_create_block(core->analysis, fcn_va, bb0_sz);
	RzAnalysisBlock *b1 = rz_analysis_create_block(core->analysis, bb1_va, bb1_sz);
	RzAnalysisBlock *b2 = rz_analysis_create_block(core->analysis, bb2_va, bb2_sz);
	mu_assert_notnull(fcn, "create cross-bb fcn");
	mu_assert_notnull(b0, "create cross-bb b0");
	mu_assert_notnull(b1, "create cross-bb b1");
	mu_assert_notnull(b2, "create cross-bb b2");
	rz_analysis_function_add_block(fcn, b0);
	rz_analysis_function_add_block(fcn, b1);
	rz_analysis_function_add_block(fcn, b2);
	rz_analysis_block_unref(b0);
	rz_analysis_block_unref(b1);
	rz_analysis_block_unref(b2);

	RzAnalysisFunction *split_fcn = rz_analysis_create_function(core->analysis, "sym.split_pop",
		split_pop_va, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bs = rz_analysis_create_block(core->analysis, split_pop_va, split_pop_sz);
	mu_assert_notnull(split_fcn, "create split_pop fcn");
	mu_assert_notnull(bs, "create split_pop bb");
	rz_analysis_function_add_block(split_fcn, bs);
	rz_analysis_block_unref(bs);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x86-32 cross-bb metadata");
	mu_assert_eq(info->main_addr, user_main_va, "x86-32 get_pc_thunk main recovered");
	mu_assert_eq(info->lang_start_addr, lang_start_va, "x86-32 get_pc_thunk lang_start recovered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, s1_va),
		"cross-BB inherited GOT string recovered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, s2_va),
		"spilled GOT reloaded in non-entry BB recovered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, s3_va),
		"cold tail after ret string recovered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, s4_va),
		"split-BB call $+5; pop ebx string recovered");
	const char *cmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, panic_lea_pc);
	mu_assert_notnull(cmt, "panic comment recovered via reloaded GOT spill");
	mu_assert_notnull(strstr(cmt, "src/pic32.rs:99:4"), "panic comment content");

	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_overlapping_mega_string_trim_and_remove(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	if (!mem) {
		mu_fail("calloc mem");
		return false;
	}

	/* Run-on mega-string 1 @ 0x2000: "prefix_str" (10B) + "bounded_slice" (13B) */
	static const char mega1[] = "prefix_strbounded_slice";
	const ut64 mega1_va = RUST_TEST_RODATA_VA;
	const ut64 slice1_va = RUST_TEST_RODATA_VA + 10;
	const ut64 slice1_len = 13;
	memcpy(mem + mega1_va, mega1, sizeof(mega1) - 1);

	/* Run-on mega-string 2 @ 0x2040: "X" (1B remnant < min) + "after_one_byte" (14B) */
	static const char mega2[] = "Xafter_one_byte";
	const ut64 mega2_va = RUST_TEST_RODATA_VA + 0x40;
	const ut64 slice2_va = mega2_va + 1;
	const ut64 slice2_len = 14;
	memcpy(mem + mega2_va, mega2, sizeof(mega2) - 1);

	/* x86-64 code referencing both inner bounded slices */
	ut64 pc = RUST_TEST_TEXT_VA;
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	size_t n = emit_x64_lea_rip(p, 0x3d, pc, slice1_va); /* lea rdi, [rip + slice1] */
	p += n;
	pc += n;
	*p++ = 0xbe; /* mov esi, slice1_len */
	rz_write_le32(p, (ut32)slice1_len);
	p += 4;
	pc += 5;
	*p++ = 0xc3; /* ret (reset register tracking between test slices) */
	pc += 1;
	n = emit_x64_lea_rip(p, 0x3d, pc, slice2_va); /* lea rdi, [rip + slice2] */
	p += n;
	pc += n;
	*p++ = 0xbe; /* mov esi, slice2_len */
	rz_write_le32(p, (ut32)slice2_len);
	p += 4;
	*p++ = 0xc3;

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new mega-string");

	RzBin *bin = rz_core_get_bin(core);
	RzBinFile *bf = rz_bin_cur(bin);
	mu_assert_notnull(bf, "bin file");
	mu_assert_notnull(bf->o, "bin obj");
	mu_assert_notnull(bf->o->strings, "bin strings db");

	/* Pre-populate both run-on strings across RzBinStrDb, RZ_META_TYPE_STRING, and RZ_FLAGS_FS_STRINGS */
	const struct {
		ut64 va;
		const char *s;
		ut32 len;
		const char *fname;
	} pre[] = {
		{ mega1_va, mega1, (ut32)(sizeof(mega1) - 1), "str.prefix_strbounded_slice" },
		{ mega2_va, mega2, (ut32)(sizeof(mega2) - 1), "str.Xafter_one_byte" },
	};
	rz_flag_space_push(core->flags, RZ_FLAGS_FS_STRINGS);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(pre); i++) {
		RzBinString *bs = RZ_NEW0(RzBinString);
		mu_assert_notnull(bs, "alloc pre bin string");
		bs->vaddr = pre[i].va;
		bs->paddr = pre[i].va;
		bs->size = pre[i].len;
		bs->length = pre[i].len;
		bs->type = RZ_STRING_ENC_UTF8;
		bs->string = rz_str_dup(pre[i].s);
		mu_assert_true(rz_bin_string_database_add(bf->o->strings, bs), "add pre bin string");
		rz_meta_set_with_subtype(core->analysis, RZ_META_TYPE_STRING,
			RZ_STRING_ENC_UTF8, pre[i].va, pre[i].len, pre[i].s);
		rz_flag_set(core->flags, pre[i].fname, pre[i].va, pre[i].len);
	}
	rz_flag_space_pop(core->flags);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover mega-string metadata");
	mu_assert_eq(info->code_strings_recovered, 2, "both inner bounded slices recovered");

	/* Mega-string 1 trimmed cleanly to "prefix_str" (10B) */
	RzBinString *bs1 = rz_bin_object_get_string_at(bf->o, mega1_va, true);
	mu_assert_notnull(bs1, "mega1 bin string retained after trim");
	mu_assert_eq(bs1->size, 10, "mega1 bin string trimmed to 10B");
	mu_assert_streq(bs1->string, "prefix_str", "mega1 bin string text trimmed");
	ut64 meta1_sz = 0;
	RzAnalysisMetaItem *m1 = rz_meta_get_at(core->analysis, mega1_va, RZ_META_TYPE_STRING, &meta1_sz);
	mu_assert_notnull(m1, "mega1 meta retained");
	mu_assert_eq(meta1_sz, 10, "mega1 meta trimmed to 10B");
	mu_assert_streq(m1->str, "prefix_str", "mega1 meta text trimmed");
	RzFlagItem *f1 = rz_flag_get_by_spaces(core->flags, mega1_va, RZ_FLAGS_FS_STRINGS, NULL);
	mu_assert_notnull(f1, "mega1 flag updated");
	mu_assert_eq(f1->size, 10, "mega1 flag size trimmed to 10B");
	mu_assert_streq(f1->name, "str.prefix_str", "mega1 flag renamed to trimmed prefix");

	/* Slice 1 registered cleanly at 0x200a */
	RzBinString *bss1 = rz_bin_object_get_string_at(bf->o, slice1_va, true);
	mu_assert_notnull(bss1, "slice1 bin string registered");
	mu_assert_eq(bss1->size, slice1_len, "slice1 bin string size");
	mu_assert_streq(bss1->string, "bounded_slice", "slice1 bin string text");

	/* Mega-string 2 had 1B remnant (< min) -> completely removed from db, meta, and flags */
	mu_assert_null(rz_bin_object_get_string_at(bf->o, mega2_va, true), "1B remnant removed from bin string db");
	mu_assert_null(rz_meta_get_at(core->analysis, mega2_va, RZ_META_TYPE_STRING, NULL), "1B remnant removed from meta");
	mu_assert_null(rz_flag_get_by_spaces(core->flags, mega2_va, RZ_FLAGS_FS_STRINGS, NULL), "1B remnant flag unset");
	RzBinString *bss2 = rz_bin_object_get_string_at(bf->o, slice2_va, true);
	mu_assert_notnull(bss2, "slice2 bin string registered");
	mu_assert_streq(bss2->string, "after_one_byte", "slice2 bin string text");

	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_thumb2_strings_and_panic_loc(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	if (!mem) {
		mu_fail("calloc mem");
		return false;
	}

	static const char s_movw[] = "thumb2_movw_str";
	static const char s_lit[] = "thumb2_pcrel_str";
	static const char s_stack[] = "thumb2_stack_str";
	static const char path[] = "src/thumb_app.rs";
	const ut64 s_movw_va = RUST_TEST_RODATA_VA;
	const ut64 s_lit_va = RUST_TEST_RODATA_VA + 0x20;
	const ut64 s_stack_va = RUST_TEST_RODATA_VA + 0x40;
	const ut64 path_va = RUST_TEST_RODATA_VA + 0x60;
	const ut64 loc_va = RUST_TEST_RODATA_VA + 0x80;

	memcpy(mem + s_movw_va, s_movw, sizeof(s_movw) - 1);
	memcpy(mem + s_lit_va, s_lit, sizeof(s_lit) - 1);
	memcpy(mem + s_stack_va, s_stack, sizeof(s_stack) - 1);
	memcpy(mem + path_va, path, sizeof(path) - 1);
	rz_write_le32(mem + loc_va, (ut32)path_va);
	rz_write_le32(mem + loc_va + 4, (ut32)(sizeof(path) - 1));
	rz_write_le32(mem + loc_va + 8, 12);
	rz_write_le32(mem + loc_va + 12, 3);

	/*
	 * Analyzed BB @ 0x1000:
	 *   0x1000: movw r0, #0x2000; movt r0, #0; movs r1, #len(s_movw); bx lr
	 */
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	rz_write_le16(p + 0x00, 0xf242); /* movw r0, #0x2000 */
	rz_write_le16(p + 0x02, 0x0000);
	rz_write_le16(p + 0x04, 0xf2c0); /* movt r0, #0 */
	rz_write_le16(p + 0x06, 0x0000);
	rz_write_le16(p + 0x08, (ut16)(0x2100U | (sizeof(s_movw) - 1))); /* movs r1, #len */
	rz_write_le16(p + 0x0a, 0x4770); /* bx lr */

	/*
	 * Uncovered Thumb-2 @ 0x1010:
	 *   0x1010: ldr r0, [pc, #0x2c]   ; lit @ 0x1040 -> (s_lit_va - (0x1012 + 4))
	 *   0x1012: add r0, pc            ; r0 = 0x1016 + lit = s_lit_va
	 *   0x1014: mov.w r1, #len(s_lit)
	 *   0x1018: ldr.w r2, [pc, #0x28] ; lit @ 0x1044 -> loc_va (base_pc = 0x101c)
	 *   0x101c: movw r0, #0x2040; movt r0, #0
	 *   0x1024: mov r2, r0
	 *   0x1026: movs r1, #len(s_stack)
	 *   0x1028: str r2, [sp, #0]
	 *   0x102a: str r1, [sp, #4]
	 *   0x102c: str.w r2, [sp, #8]
	 *   0x1030: str.w r1, [sp, #12]
	 *   0x1034: bx lr
	 */
	const ut64 panic_ldr_pc = RUST_TEST_TEXT_VA + 0x18;
	p = mem + RUST_TEST_TEXT_VA + 0x10;
	rz_write_le16(p + 0x00, 0x480b); /* ldr r0, [pc, #0x2c] -> ((0x1010+4)&~3)+0x2c = 0x1040 */
	rz_write_le16(p + 0x02, 0x4478); /* add r0, pc (pc+4 = 0x1016) */
	rz_write_le16(p + 0x04, 0xf04f); /* mov.w r1, #len(s_lit) */
	rz_write_le16(p + 0x06, (ut16)(0x0100U | (sizeof(s_lit) - 1)));
	rz_write_le16(p + 0x08, 0xf8df); /* ldr.w r2, [pc, #0x28] -> 0x101c+0x28 = 0x1044 */
	rz_write_le16(p + 0x0a, 0x2028);
	rz_write_le16(p + 0x0c, 0xf242); /* movw r0, #0x2040 */
	rz_write_le16(p + 0x0e, 0x0040);
	rz_write_le16(p + 0x10, 0xf2c0); /* movt r0, #0 */
	rz_write_le16(p + 0x12, 0x0000);
	rz_write_le16(p + 0x14, 0x4602); /* mov r2, r0 */
	rz_write_le16(p + 0x16, (ut16)(0x2100U | (sizeof(s_stack) - 1))); /* movs r1, #len */
	rz_write_le16(p + 0x18, 0x9200); /* str r2, [sp, #0] */
	rz_write_le16(p + 0x1a, 0x9101); /* str r1, [sp, #4] */
	rz_write_le16(p + 0x1c, 0xf8cd); /* str.w r2, [sp, #8] */
	rz_write_le16(p + 0x1e, 0x2008);
	rz_write_le16(p + 0x20, 0xf8cd); /* str.w r1, [sp, #12] */
	rz_write_le16(p + 0x22, 0x100c);
	rz_write_le16(p + 0x24, 0xf44f); /* mov.w r2, #0x100 (rotated imm) */
	rz_write_le16(p + 0x26, 0x7280);
	rz_write_le16(p + 0x28, 0xf000); /* b.w +4 (wide branch reset) */
	rz_write_le16(p + 0x2a, 0xb800);
	rz_write_le16(p + 0x2c, 0x4770); /* bx lr */
	rz_write_le32(mem + RUST_TEST_TEXT_VA + 0x40, (ut32)(s_lit_va - (RUST_TEST_TEXT_VA + 0x16)));
	rz_write_le32(mem + RUST_TEST_TEXT_VA + 0x44, (ut32)loc_va);

	RzCore *core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new thumb2");
	rz_config_set_integer(core->config, "asm.bits", 16);

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "sym.thumb_fn",
		RUST_TEST_TEXT_VA, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, RUST_TEST_TEXT_VA, 12);
	mu_assert_notnull(fcn, "create thumb2 fcn");
	mu_assert_notnull(bb, "create thumb2 bb");
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover thumb2 metadata");
	mu_assert_eq(info->code_strings_recovered, 3, "Thumb-2 movw/movt, ldr+add pc, and stack strings recovered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, s_movw_va), "thumb2 movw str");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, s_lit_va), "thumb2 pc-rel str");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, s_stack_va), "thumb2 stack str");
	const char *cmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, panic_ldr_pc);
	mu_assert_notnull(cmt, "thumb2 panic comment attached");
	mu_assert_notnull(strstr(cmt, "src/thumb_app.rs:12:3"), "thumb2 panic comment content");

	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_riscv64_strings_and_panic_loc(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	if (!mem) {
		mu_fail("calloc mem");
		return false;
	}

	static const char s_auipc[] = "rv64_auipc_str";
	static const char s_cli[] = "rv64_cli_str";
	static const char s_stack[] = "rv64_stack_str";
	static const char path[] = "src/rv64_app.rs";
	const ut64 s_auipc_va = RUST_TEST_RODATA_VA;
	const ut64 s_cli_va = RUST_TEST_RODATA_VA + 0x20;
	const ut64 s_stack_va = RUST_TEST_RODATA_VA + 0x40;
	const ut64 path_va = RUST_TEST_RODATA_VA + 0x60;
	const ut64 loc_va = RUST_TEST_RODATA_VA + 0x80;

	memcpy(mem + s_auipc_va, s_auipc, sizeof(s_auipc) - 1);
	memcpy(mem + s_cli_va, s_cli, sizeof(s_cli) - 1);
	memcpy(mem + s_stack_va, s_stack, sizeof(s_stack) - 1);
	memcpy(mem + path_va, path, sizeof(path) - 1);
	rz_write_le64(mem + loc_va, path_va);
	rz_write_le64(mem + loc_va + 8, sizeof(path) - 1);
	rz_write_le32(mem + loc_va + 16, 27);
	rz_write_le32(mem + loc_va + 20, 9);

	/*
	 * Analyzed BB @ 0x1000:
	 *   0x1000: auipc a0, 1           ; a0 = 0x2000
	 *   0x1004: addi  a0, a0, 0       ; a0 = 0x2000 (page-aligned!)
	 *   0x1008: addi  a1, x0, len     ; a1 = 14 -> recovers s_auipc
	 *   0x100c: c.jr  ra              ; reset regs
	 */
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	rz_write_le32(p + 0x00, (1U << 12) | (10U << 7) | 0x17U); /* auipc a0, 1 */
	rz_write_le32(p + 0x04, (10U << 15) | (10U << 7) | 0x13U); /* addi a0, a0, 0 */
	rz_write_le32(p + 0x08, (((ut32)(sizeof(s_auipc) - 1)) << 20) | (11U << 7) | 0x13U);
	rz_write_le16(p + 0x0c, 0x8082U); /* c.jr ra */

	/*
	 * Uncovered RV64+RVC @ 0x1010:
	 *   0x1010: lui   a2, 2           ; a2 = 0x2000
	 *   0x1014: addi  a2, a2, 0x20    ; a2 = 0x2020 (s_cli_va)
	 *   0x1018: c.li  a3, len(s_cli)  ; a3 = 12 -> recovers s_cli
	 *   0x101a: auipc a4, 1           ; a4 = 0x201a
	 *   0x101e: addi  a4, a4, 0x66    ; a4 = 0x2080 (loc_va) -> panic comment at 0x101a
	 *   0x1022: lui   t0, 2           ; t0(x5) = 0x2000
	 *   0x1026: addi  t0, t0, 0x40    ; t0 = 0x2040 (s_stack_va)
	 *   0x102a: c.mv  t1, t0          ; t1(x6) = s_stack_va
	 *   0x102c: c.li  t2, len(s_stack); t2(x7) = 14
	 *   0x102e: sd    t1, 0(sp)       ; [sp+0] = ptr
	 *   0x1032: c.sdsp t2, 8(sp)      ; [sp+8] = len -> recovers s_stack
	 *   0x1034: c.jr  ra
	 */
	const ut64 panic_auipc_pc = RUST_TEST_TEXT_VA + 0x1a;
	p = mem + RUST_TEST_TEXT_VA + 0x10;
	rz_write_le32(p + 0x00, (2U << 12) | (12U << 7) | 0x37U); /* lui a2, 2 */
	rz_write_le32(p + 0x04, (0x20U << 20) | (12U << 15) | (12U << 7) | 0x13U); /* addi a2, a2, 0x20 */
	rz_write_le16(p + 0x08, (ut16)((2U << 13) | (13U << 7) | ((sizeof(s_cli) - 1) << 2) | 1U)); /* c.li a3, 12 */
	rz_write_le32(p + 0x0a, (1U << 12) | (14U << 7) | 0x17U); /* auipc a4, 1 */
	rz_write_le32(p + 0x0e, (0x66U << 20) | (14U << 15) | (14U << 7) | 0x13U); /* addi a4, a4, 0x66 */
	rz_write_le32(p + 0x12, (2U << 12) | (5U << 7) | 0x37U); /* lui t0, 2 */
	rz_write_le32(p + 0x16, (0x40U << 20) | (5U << 15) | (5U << 7) | 0x13U); /* addi t0, t0, 0x40 */
	rz_write_le16(p + 0x1a, (ut16)((4U << 13) | (6U << 7) | (5U << 2) | 2U)); /* c.mv t1, t0 */
	rz_write_le16(p + 0x1c, (ut16)((2U << 13) | (7U << 7) | ((sizeof(s_stack) - 1) << 2) | 1U)); /* c.li t2, 14 */
	rz_write_le32(p + 0x1e, (6U << 20) | (2U << 15) | (3U << 12) | 0x23U); /* sd t1, 0(sp) */
	rz_write_le16(p + 0x22, (ut16)((7U << 13) | (1U << 10) | (7U << 2) | 2U)); /* c.sdsp t2, 8(sp) */
	/* Also cover c.lui + c.addi, addi mv (imm12=0), sd imm, c.j, and jal branch flushes */
	rz_write_le16(p + 0x24, (ut16)((3U << 13) | (8U << 7) | (2U << 2) | 1U)); /* c.lui s0, 2 */
	rz_write_le16(p + 0x26, (ut16)((0U << 13) | (8U << 7) | (0x10U << 2) | 1U)); /* c.addi s0, 0x10 -> 0x2010 */
	rz_write_le32(p + 0x28, (8U << 15) | (9U << 7) | 0x13U); /* addi s1, s0, 0 (mv) */
	rz_write_le32(p + 0x2c, (7U << 20) | (2U << 15) | (3U << 12) | (0x10U << 7) | 0x23U); /* sd t2, 16(sp) */
	rz_write_le16(p + 0x30, (ut16)((5U << 13) | (1U << 3) | 1U)); /* c.j +2 */
	rz_write_le32(p + 0x32, 0x0040006fU); /* jal x0, +4 */
	rz_write_le16(p + 0x36, 0x8082U); /* c.jr ra */

	RzCore *core = rust_test_core_new("riscv", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new riscv64");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "sym.rv64_fn",
		RUST_TEST_TEXT_VA, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, RUST_TEST_TEXT_VA, 14);
	mu_assert_notnull(fcn, "create rv64 fcn");
	mu_assert_notnull(bb, "create rv64 bb");
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover rv64 metadata");
	mu_assert_eq(info->code_strings_recovered, 3, "RV64 auipc+addi, lui+c.li, and stack strings recovered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, s_auipc_va), "rv64 auipc str");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, s_cli_va), "rv64 c.li str");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, s_stack_va), "rv64 stack str");
	const char *cmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, panic_auipc_pc);
	mu_assert_notnull(cmt, "rv64 panic comment attached");
	mu_assert_notnull(strstr(cmt, "src/rv64_app.rs:27:9"), "rv64 panic comment content");

	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool run_ppc64_endian_case(bool big_endian) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	if (!mem) {
		mu_fail("calloc mem");
		return false;
	}

	static const char s_lis[] = "ppc64_lis_str";
	static const char s_toc[] = "ppc64_toc_str";
	static const char s_stack[] = "ppc64_stack_s";
	static const char path[] = "src/ppc_app.rs";
	const ut64 s_lis_va = RUST_TEST_RODATA_VA;
	const ut64 s_toc_va = RUST_TEST_RODATA_VA + 0x20;
	const ut64 s_stack_va = RUST_TEST_RODATA_VA + 0x40;
	const ut64 path_va = RUST_TEST_RODATA_VA + 0x60;
	const ut64 loc_va = RUST_TEST_RODATA_VA + 0x80;

	memcpy(mem + s_lis_va, s_lis, sizeof(s_lis) - 1);
	memcpy(mem + s_toc_va, s_toc, sizeof(s_toc) - 1);
	memcpy(mem + s_stack_va, s_stack, sizeof(s_stack) - 1);
	memcpy(mem + path_va, path, sizeof(path) - 1);
	rz_write_ble64(mem + loc_va, path_va, big_endian);
	rz_write_ble64(mem + loc_va + 8, sizeof(path) - 1, big_endian);
	rz_write_ble32(mem + loc_va + 16, 55, big_endian);
	rz_write_ble32(mem + loc_va + 20, 2, big_endian);

	/*
	 * Analyzed BB @ 0x1000:
	 *   0x1000: lis r3, 0; ori r3, r3, 0x2000; li r4, len(s_lis); blr
	 */
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	rz_write_ble32(p + 0x00, (15U << 26) | (3U << 21), big_endian); /* lis r3, 0 */
	rz_write_ble32(p + 0x04, (24U << 26) | (3U << 21) | (3U << 16) | 0x2000U, big_endian); /* ori r3, r3, 0x2000 */
	rz_write_ble32(p + 0x08, (14U << 26) | (4U << 21) | (ut32)(sizeof(s_lis) - 1), big_endian); /* li r4, len */
	rz_write_ble32(p + 0x0c, 0x4e800020U, big_endian); /* blr */

	/*
	 * Uncovered PPC64 @ 0x1010:
	 *   0x1010: addis r2, r12, 0; addi r2, r2, 0x0ff0  ; TOC = 0x1010 + 0xff0 = 0x2000
	 *   0x1018: addi  r5, r2, 0x20                     ; s_toc_va
	 *   0x101c: li    r6, len(s_toc)                   ; recovers s_toc
	 *   0x1020: addi  r7, r2, 0x80                     ; loc_va -> panic comment at 0x1020
	 *   0x1024: addi  r8, r2, 0x40                     ; s_stack_va
	 *   0x1028: mr    r9, r8
	 *   0x102c: li    r10, len(s_stack)
	 *   0x1030: std   r9, 0x20(r1)
	 *   0x1034: std   r10, 0x28(r1)                    ; recovers s_stack
	 *   0x1038: blr
	 */
	const ut64 panic_pc = RUST_TEST_TEXT_VA + 0x20;
	p = mem + RUST_TEST_TEXT_VA + 0x10;
	rz_write_ble32(p + 0x00, (15U << 26) | (2U << 21) | (12U << 16), big_endian); /* addis r2, r12, 0 */
	rz_write_ble32(p + 0x04, (14U << 26) | (2U << 21) | (2U << 16) | 0x0ff0U, big_endian); /* addi r2, r2, 0xff0 */
	rz_write_ble32(p + 0x08, (14U << 26) | (5U << 21) | (2U << 16) | 0x0020U, big_endian); /* addi r5, r2, 0x20 */
	rz_write_ble32(p + 0x0c, (14U << 26) | (6U << 21) | (ut32)(sizeof(s_toc) - 1), big_endian);
	rz_write_ble32(p + 0x10, (14U << 26) | (7U << 21) | (2U << 16) | 0x0080U, big_endian); /* addi r7, r2, 0x80 */
	rz_write_ble32(p + 0x14, (14U << 26) | (8U << 21) | (2U << 16) | 0x0040U, big_endian); /* addi r8, r2, 0x40 */
	rz_write_ble32(p + 0x18, 0x7c000378U | (8U << 21) | (9U << 16) | (8U << 11), big_endian); /* mr r9, r8 */
	rz_write_ble32(p + 0x1c, (14U << 26) | (10U << 21) | (ut32)(sizeof(s_stack) - 1), big_endian);
	rz_write_ble32(p + 0x20, 0xf8010020U | (9U << 21), big_endian); /* std r9, 0x20(r1) */
	rz_write_ble32(p + 0x24, 0xf8010028U | (10U << 21), big_endian); /* std r10, 0x28(r1) */
	rz_write_ble32(p + 0x28, 0x4e800020U, big_endian); /* blr */

	RzCore *core = rust_test_core_new("ppc", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new ppc64");
	rz_config_set_bool(core->config, "cfg.bigendian", big_endian);
	RzBinFile *bf = rz_bin_cur(rz_core_get_bin(core));
	mu_assert_notnull(bf, "ppc64 bin file");
	RzBinSection *toc = RZ_NEW0(RzBinSection);
	mu_assert_notnull(toc, "alloc ppc64 .toc");
	toc->name = rz_str_dup(".toc");
	toc->vaddr = 0x2800;
	toc->paddr = 0x2800;
	toc->vsize = 0x40;
	toc->size = 0x40;
	toc->perm = RZ_PERM_RW;
	rz_pvector_push(bf->o->sections, toc);

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "sym.ppc_fn",
		RUST_TEST_TEXT_VA, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, RUST_TEST_TEXT_VA, 16);
	mu_assert_notnull(fcn, "create ppc64 fcn");
	mu_assert_notnull(bb, "create ppc64 bb");
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover ppc64 metadata");
	mu_assert_eq(info->code_strings_recovered, 3, "PPC64 lis+ori, TOC, and stack strings recovered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, s_lis_va), "ppc64 lis+ori str");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, s_toc_va), "ppc64 toc str");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, s_stack_va), "ppc64 stack str");
	const char *cmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, panic_pc);
	mu_assert_notnull(cmt, "ppc64 panic comment attached");
	mu_assert_notnull(strstr(cmt, "src/ppc_app.rs:55:2"), "ppc64 panic comment content");

	rz_core_rust_info_free(info);
	rz_core_free(core);
	return true;
}

static bool test_rust_ppc64_le_and_be_strings_and_panic_loc(void) {
	mu_assert_true(run_ppc64_endian_case(false), "PPC64 little-endian recovery");
	mu_assert_true(run_ppc64_endian_case(true), "PPC64 big-endian recovery");
	mu_end;
}

static bool test_rust_lto_main_and_entry0_fallback(void) {
	/* 1. x86-64 LTO-inlined main (> RUST_WRAPPER_MAX_CALLS init calls) calling trampoline */
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	if (!mem) {
		mu_fail("calloc mem");
		return false;
	}
	const ut64 main_va = 0x1000;
	const ut64 init_va = 0x10e0;
	const ut64 tramp_va = 0x10b0;
	const ut64 user_main_va = 0x10d0;
	ut8 *p = mem + main_va;
	*p++ = 0x48;
	*p++ = 0x83;
	*p++ = 0xec;
	*p++ = 0x28; /* sub rsp, 0x28 */
	for (int i = 0; i < 3; i++) {
		ut64 cpc = (ut64)(p - mem);
		p += emit_x64_call_rel32(p, cpc, init_va);
	}
	ut64 pc = (ut64)(p - mem);
	p += emit_x64_lea_rip(p, 0x3d, pc, user_main_va); /* lea rdi, [rip + user_main] */
	pc = (ut64)(p - mem);
	p += emit_x64_call_rel32(p, pc, tramp_va); /* call __rust_begin_short_backtrace */
	*p++ = 0x31;
	*p++ = 0xc0; /* xor eax, eax */
	*p++ = 0xc3; /* ret */

	/* Trampoline @ 0x10b0: push rax; call rdi; pop rax; ret */
	mem[tramp_va + 0] = 0x50;
	mem[tramp_va + 1] = 0xff;
	mem[tramp_va + 2] = 0xd7;
	mem[tramp_va + 3] = 0x58;
	mem[tramp_va + 4] = 0xc3;
	mem[user_main_va] = 0xc3;
	mem[init_va] = 0xc3;

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new x64 lto");
	rz_config_set_string(core->config, "bin.lang", "rust");
	rz_flag_set(core->flags, "main", main_va, 1);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 lto main");
	mu_assert_eq(info->main_addr, user_main_va, "x64 LTO user_main recovered");
	mu_assert_eq(info->lang_start_addr, tramp_va, "x64 LTO trampoline recovered");
	rz_core_rust_info_free(info);

	/* Negative guard: non-trampoline callee (no indirect call rdi) must NOT match */
	ut8 non_tramp[] = { 0x31, 0xc0, 0xc3, 0x90, 0x90 };
	rz_io_write_at(core->io, tramp_va, non_tramp, sizeof(non_tramp));
	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 negative lto");
	mu_assert_eq(info->main_addr, UT64_MAX, "non-trampoline callee must not match LTO main");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* 2. x86-64 entry0 2-hop CRT startup -> __tmainCRTStartup -> LTO main (no `main` flag!) */
	memset(mem, 0, RUST_TEST_MEM_SIZE);
	const ut64 entry_va = 0x1000;
	const ut64 crt_va = 0x1010;
	const ut64 lto_va = 0x1020;
	const ut64 tramp2_va = 0x10b0;
	const ut64 umain2_va = 0x10d0;
	p = mem + entry_va;
	p += emit_x64_call_rel32(p, entry_va, crt_va);
	*p++ = 0xc3;
	p = mem + crt_va;
	p += emit_x64_call_rel32(p, crt_va, lto_va);
	*p++ = 0xc3;
	p = mem + lto_va;
	for (int i = 0; i < 3; i++) {
		ut64 cpc = (ut64)(p - mem);
		p += emit_x64_call_rel32(p, cpc, init_va);
	}
	pc = (ut64)(p - mem);
	p += emit_x64_lea_rip(p, 0x3d, pc, umain2_va);
	pc = (ut64)(p - mem);
	p += emit_x64_call_rel32(p, pc, tramp2_va);
	*p++ = 0xc3;
	mem[tramp2_va + 0] = 0x50;
	mem[tramp2_va + 1] = 0xff;
	mem[tramp2_va + 2] = 0xd7;
	mem[tramp2_va + 3] = 0x58;
	mem[tramp2_va + 4] = 0xc3;
	mem[umain2_va] = 0xc3;
	mem[init_va] = 0xc3;

	core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new x64 entry0");
	rz_config_set_string(core->config, "bin.lang", "rust");
	rz_flag_set(core->flags, "entry0", entry_va, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 entry0");
	mu_assert_eq(info->main_addr, umain2_va, "entry0 2-hop CRT -> LTO main recovered");
	mu_assert_eq(info->lang_start_addr, tramp2_va, "entry0 2-hop trampoline recovered");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* 3. ARM64 LTO-inlined main (> RUST_WRAPPER_MAX_CALLS) with adrp+add+mov+cbz & negative guard */
	memset(mem, 0, RUST_TEST_MEM_SIZE);
	rz_write_le32(mem + 0x1000, arm64_encode_bl(0x1000, init_va));
	rz_write_le32(mem + 0x1004, arm64_encode_bl(0x1004, init_va));
	rz_write_le32(mem + 0x1008, arm64_encode_bl(0x1008, init_va));
	/* 0x100c: cbz x2, +4; adrp x1, 0x1000; add x1, x1, #0xc0; mov x0, x1; bl 0x10a0; ret */
	rz_write_le32(mem + 0x100c, 0xb4000022U); /* cbz x2, +4 */
	rz_write_le32(mem + 0x1010, 0x90000001U); /* adrp x1, 0x1000 */
	rz_write_le32(mem + 0x1014, 0x91030021U); /* add x1, x1, #0xc0 -> 0x10c0 */
	rz_write_le32(mem + 0x1018, 0xaa0103e0U); /* mov x0, x1 */
	rz_write_le32(mem + 0x101c, arm64_encode_bl(0x101c, 0x10a0));
	rz_write_le32(mem + 0x1020, RUST_TEST_ARM64_RET);
	/* Trampoline @ 0x10a0: blr x0; ret */
	rz_write_le32(mem + 0x10a0, 0xd63f0000U); /* blr x0 */
	rz_write_le32(mem + 0x10a4, RUST_TEST_ARM64_RET);
	rz_write_le32(mem + 0x10c0, RUST_TEST_ARM64_RET);
	rz_write_le32(mem + init_va, RUST_TEST_ARM64_RET);

	core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new arm64 lto");
	rz_config_set_string(core->config, "bin.lang", "rust");
	rz_flag_set(core->flags, "main", 0x1000, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm64 lto main");
	mu_assert_eq(info->main_addr, 0x10c0, "ARM64 LTO user_main recovered");
	mu_assert_eq(info->lang_start_addr, 0x10a0, "ARM64 LTO trampoline recovered");
	rz_core_rust_info_free(info);

	/* ARM64 negative non-trampoline guard (direct bl inside callee -> rejected) */
	ut8 arm64_bad[8];
	rz_write_le32(arm64_bad, arm64_encode_bl(0x10a0, init_va));
	rz_write_le32(arm64_bad + 4, RUST_TEST_ARM64_RET);
	rz_io_write_at(core->io, 0x10a0, arm64_bad, sizeof(arm64_bad));
	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm64 negative lto");
	mu_assert_eq(info->main_addr, UT64_MAX, "ARM64 non-trampoline must not match LTO main");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* 3b. ARM64 entry0 -> 2 init calls + adrp+add x0, C_main; bl __libc_start_main -> hop1_ptrs
	 * (>2 calls prevents direct entry0 wrapper match; 1-call user_main verifies no over-peeling) */
	memset(mem, 0, RUST_TEST_MEM_SIZE);
	/* entry0 @ 0x1000: bl init; bl init; adrp x0, 0x1000; add x0, x0, #0x40; bl 0x10c0; ret */
	rz_write_le32(mem + 0x1000, arm64_encode_bl(0x1000, init_va));
	rz_write_le32(mem + 0x1004, arm64_encode_bl(0x1004, init_va));
	rz_write_le32(mem + 0x1008, 0x90000000U); /* adrp x0, 0x1000 */
	rz_write_le32(mem + 0x100c, 0x91010000U); /* add x0, x0, #0x40 */
	rz_write_le32(mem + 0x1010, arm64_encode_bl(0x1010, 0x10c0));
	rz_write_le32(mem + 0x1014, RUST_TEST_ARM64_RET);
	/* C main wrapper @ 0x1040: adr x0, 0x1080 (+0x40); bl 0x10a0; ret */
	rz_write_le32(mem + 0x1040, RUST_TEST_ARM64_ADR_X0_40);
	rz_write_le32(mem + 0x1044, arm64_encode_bl(0x1044, 0x10a0));
	rz_write_le32(mem + 0x1048, RUST_TEST_ARM64_RET);
	/* 1-call user_main @ 0x1080 passing callback 0x10d0 (+0x50) to helper 0x10e0 (must NOT be peeled) */
	rz_write_le32(mem + 0x1080, 0x10000280U); /* adr x0, 0x10d0 */
	rz_write_le32(mem + 0x1084, arm64_encode_bl(0x1084, init_va));
	rz_write_le32(mem + 0x1088, RUST_TEST_ARM64_RET);
	rz_write_le32(mem + 0x10a0, RUST_TEST_ARM64_RET);
	rz_write_le32(mem + 0x10c0, RUST_TEST_ARM64_RET);
	rz_write_le32(mem + 0x10d0, RUST_TEST_ARM64_RET);
	rz_write_le32(mem + init_va, RUST_TEST_ARM64_RET);

	core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new arm64 entry0");
	rz_config_set_string(core->config, "bin.lang", "rust");
	rz_flag_set(core->flags, "entry0", 0x1000, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm64 entry0");
	mu_assert_eq(info->main_addr, 0x1080, "ARM64 entry0 hop1_ptrs -> C main -> 1-call user_main preserved");
	mu_assert_eq(info->lang_start_addr, 0x10a0, "ARM64 entry0 lang_start recovered");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* 3c. x86-64 entry0 -> endbr64 + 2 init calls + lea rdi, [rip + C_main]; call __libc_start_main; hlt
	 * (verifies hop1_ptrs + 1-call user_main non-overwrite) */
	memset(mem, 0, RUST_TEST_MEM_SIZE);
	p = mem + 0x1000;
	*p++ = 0xf3;
	*p++ = 0x0f;
	*p++ = 0x1e;
	*p++ = 0xfa; /* endbr64 */
	p += emit_x64_call_rel32(p, (ut64)(p - mem), init_va);
	p += emit_x64_call_rel32(p, (ut64)(p - mem), init_va);
	p += emit_x64_lea_rip(p, 0x3d, (ut64)(p - mem), 0x1040);
	p += emit_x64_call_rel32(p, (ut64)(p - mem), 0x10c0);
	*p++ = 0xf4; /* hlt */
	p = mem + 0x1040;
	p += emit_x64_lea_rip(p, 0x3d, 0x1040, 0x1080);
	p += emit_x64_call_rel32(p, 0x1047, 0x10a0);
	*p++ = 0xc3;
	/* 1-call user_main @ 0x1080 passing callback 0x10d0 to helper 0x10e0 */
	p = mem + 0x1080;
	p += emit_x64_lea_rip(p, 0x3d, 0x1080, 0x10d0);
	p += emit_x64_call_rel32(p, 0x1087, init_va);
	*p++ = 0xc3;
	mem[0x10a0] = 0xc3;
	mem[0x10c0] = 0xc3;
	mem[0x10d0] = 0xc3;
	mem[init_va] = 0xc3;

	core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new x64 entry0 ptr");
	rz_config_set_string(core->config, "bin.lang", "rust");
	rz_flag_set(core->flags, "entry0", 0x1000, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 entry0 ptr");
	mu_assert_eq(info->main_addr, 0x1080, "x64 entry0 hop1_ptrs -> C main -> 1-call user_main preserved");
	mu_assert_eq(info->lang_start_addr, 0x10a0, "x64 entry0 lea rdi lang_start recovered");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* 3d. x86-64 -fno-plt _start (endbr64; lea rdi, C_main; call [rip+external_got]; hlt)
	 * -> LTO C_main -> CET endbr64 + repz ret trampoline -> 1-call user_main */
	memset(mem, 0, RUST_TEST_MEM_SIZE);
	p = mem + 0x1000;
	*p++ = 0xf3;
	*p++ = 0x0f;
	*p++ = 0x1e;
	*p++ = 0xfa; /* endbr64 */
	p += emit_x64_lea_rip(p, 0x3d, (ut64)(p - mem), 0x1040);
	/* call qword ptr [rip + (0x2000 - next_pc)] where [0x2000] == 0 (external __libc_start_main) */
	ut64 call_got_pc = (ut64)(p - mem);
	*p++ = 0xff;
	*p++ = 0x15;
	rz_write_le32(p, (ut32)(st32)(RUST_TEST_RODATA_VA - (call_got_pc + 6)));
	p += 4;
	*p++ = 0xf4; /* hlt */
	/* LTO C_main @ 0x1040 calling CET trampoline @ 0x10b0 */
	p = mem + 0x1040;
	for (int i = 0; i < 3; i++) {
		p += emit_x64_call_rel32(p, (ut64)(p - mem), init_va);
	}
	p += emit_x64_lea_rip(p, 0x3d, (ut64)(p - mem), 0x1080);
	p += emit_x64_call_rel32(p, (ut64)(p - mem), 0x10b0);
	*p++ = 0xc3;
	/* CET trampoline @ 0x10b0: endbr64; push rax; call rdi; pop rax; repz ret */
	p = mem + 0x10b0;
	*p++ = 0xf3;
	*p++ = 0x0f;
	*p++ = 0x1e;
	*p++ = 0xfa; /* endbr64 */
	*p++ = 0x50; /* push rax */
	*p++ = 0xff;
	*p++ = 0xd7; /* call rdi */
	*p++ = 0x58; /* pop rax */
	*p++ = 0xf3;
	*p++ = 0xc3; /* repz ret */
	/* 1-call user_main @ 0x1080 */
	p = mem + 0x1080;
	p += emit_x64_lea_rip(p, 0x3d, 0x1080, 0x10d0);
	p += emit_x64_call_rel32(p, 0x1087, init_va);
	*p++ = 0xc3;
	mem[0x10d0] = 0xc3;
	mem[init_va] = 0xc3;

	core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new x64 fno-plt");
	rz_config_set_string(core->config, "bin.lang", "rust");
	rz_flag_set(core->flags, "entry0", 0x1000, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 fno-plt");
	mu_assert_eq(info->main_addr, 0x1080, "x64 -fno-plt ff 15 + CET endbr64 + repz ret recovered user_main");
	mu_assert_eq(info->lang_start_addr, 0x10b0, "x64 -fno-plt CET trampoline recovered");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* 3e. Negative guard: unpeeled _start -> __libc_start_main(non_rust_C_main) must be rejected */
	memset(mem, 0, RUST_TEST_MEM_SIZE);
	p = mem + 0x1000;
	p += emit_x64_lea_rip(p, 0x3d, 0x1000, 0x1040);
	p += emit_x64_call_rel32(p, 0x1007, 0x10c0);
	*p++ = 0xf4; /* hlt */
	mem[0x1040] = 0x31;
	mem[0x1041] = 0xc0; /* xor eax, eax */
	mem[0x1042] = 0xc3; /* ret */
	mem[0x10c0] = 0xc3;

	core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new x64 unpeeled start");
	rz_config_set_string(core->config, "bin.lang", "rust");
	rz_flag_set(core->flags, "entry0", 0x1000, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 unpeeled start");
	mu_assert_eq(info->main_addr, UT64_MAX, "unpeeled _start must not recover C_main");
	mu_assert_eq(info->lang_start_addr, UT64_MAX, "unpeeled _start must not label __libc_start_main");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* 4. ARM32 entry0 -> _start_c (PC-rel ldr+add) -> C main wrapper -> user_main (CRT peel test) */
	memset(mem, 0, RUST_TEST_MEM_SIZE);
	/* entry0 @ 0x1000: bl 0x1010 */
	rz_write_le32(mem + 0x1000, 0xeb000002U); /* bl 0x1010 */
	rz_write_le32(mem + 0x1004, 0xe12fff1eU); /* bx lr */
	/* _start_c @ 0x1010: ldr r0, [pc, #0x10] (lit @ 0x1028); add r0, pc, r0 (0x101c+0x24=0x1040);
	 * bl 0x10a0 (__libc_start_main); bx lr */
	rz_write_le32(mem + 0x1010, 0xe59f0010U); /* ldr r0, [pc, #0x10] -> 0x1028 */
	rz_write_le32(mem + 0x1014, 0xe08f0000U); /* add r0, pc, r0 -> 0x101c + 0x24 = 0x1040 */
	rz_write_le32(mem + 0x1018, 0xeb000020U); /* bl 0x10a0 */
	rz_write_le32(mem + 0x101c, 0xe12fff1eU); /* bx lr */
	rz_write_le32(mem + 0x1028, 0x24U);
	/* C main wrapper @ 0x1040: movw r0, #0x1080; movt r0, #0; str r0, [sp, #4];
	 * movw r1, #0x2000; movt r1, #0; add r0, sp, #4; bl 0x10c0; bx lr */
	rz_write_le32(mem + 0x1040, 0xe3010080U); /* movw r0, #0x1080 */
	rz_write_le32(mem + 0x1044, 0xe3400000U); /* movt r0, #0 */
	rz_write_le32(mem + 0x1048, 0xe58d0004U); /* str r0, [sp, #4] */
	rz_write_le32(mem + 0x104c, 0xe3021000U); /* movw r1, #0x2000 (.rodata vtable) */
	rz_write_le32(mem + 0x1050, 0xe3401000U); /* movt r1, #0 */
	rz_write_le32(mem + 0x1054, 0xe28d0004U); /* add r0, sp, #4 */
	rz_write_le32(mem + 0x1058, 0xeb000018U); /* bl 0x10c0 */
	rz_write_le32(mem + 0x105c, 0xe12fff1eU); /* bx lr */
	rz_write_le32(mem + 0x1080, 0xe12fff1eU);
	rz_write_le32(mem + 0x10a0, 0xe12fff1eU);
	rz_write_le32(mem + 0x10c0, 0xe12fff1eU);

	core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new arm32 entry0");
	rz_config_set_integer(core->config, "asm.bits", RUST_TEST_ARCH_BITS_32);
	rz_config_set_string(core->config, "bin.lang", "rust");
	rz_flag_set(core->flags, "entry0", 0x1000, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm32 entry0");
	mu_assert_eq(info->main_addr, 0x1080, "ARM32 entry0 peeled _start_c -> C main -> user_main");
	mu_assert_eq(info->lang_start_addr, 0x10c0, "ARM32 entry0 lang_start recovered");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* 5. x86-32 entry0 -> _start_c (push C_main; call __libc_start_main) -> C main -> user_main */
	memset(mem, 0, RUST_TEST_MEM_SIZE);
	/* entry0 @ 0x1000: call $+5 (0x1005, skipped); call 0x1010 (_start_c); ret */
	p = mem + 0x1000;
	*p++ = 0xe8;
	rz_write_le32(p, 0);
	p += 4;
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(0x1010 - 0x100a));
	p += 4;
	*p++ = 0xc3;
	/* _start_c @ 0x1010: push 0x1030 (C main); call 0x10a0 (__libc_start_main); ret */
	p = mem + 0x1010;
	*p++ = 0x68;
	rz_write_le32(p, 0x1030);
	p += 4;
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(0x10a0 - 0x101a));
	p += 4;
	*p++ = 0xc3;
	/* C main wrapper @ 0x1030: push 0x1080 (user_main); call 0x10c0 (lang_start); ret */
	p = mem + 0x1030;
	*p++ = 0x68;
	rz_write_le32(p, 0x1080);
	p += 4;
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(0x10c0 - 0x103a));
	p += 4;
	*p++ = 0xc3;
	mem[0x1080] = 0xc3;
	mem[0x10a0] = 0xc3;
	mem[0x10c0] = 0xc3;

	core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new x86-32 entry0");
	rz_config_set_integer(core->config, "asm.bits", RUST_TEST_ARCH_BITS_32);
	rz_config_set_string(core->config, "bin.lang", "rust");
	rz_flag_set(core->flags, "entry0", 0x1000, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x86-32 entry0");
	mu_assert_eq(info->main_addr, 0x1080, "x86-32 entry0 _start_c -> C main -> user_main");
	mu_assert_eq(info->lang_start_addr, 0x10c0, "x86-32 entry0 lang_start recovered");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_user_functions_and_aaa_config(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	if (!mem) {
		mu_fail("calloc mem");
		return false;
	}

	static const char user_path[] = "src/my_app.rs";
	static const char std_path[] = "library/core/src/panicking.rs";
	const ut64 user_path_va = RUST_TEST_RODATA_VA;
	const ut64 std_path_va = RUST_TEST_RODATA_VA + 0x20;
	const ut64 user_loc_va = RUST_TEST_RODATA_VA + 0x60;
	const ut64 std_loc_va = RUST_TEST_RODATA_VA + 0x80;

	memcpy(mem + user_path_va, user_path, sizeof(user_path) - 1);
	memcpy(mem + std_path_va, std_path, sizeof(std_path) - 1);
	rz_write_le64(mem + user_loc_va, user_path_va);
	rz_write_le64(mem + user_loc_va + 8, sizeof(user_path) - 1);
	rz_write_le32(mem + user_loc_va + 16, 10);
	rz_write_le32(mem + user_loc_va + 20, 2);

	rz_write_le64(mem + std_loc_va, std_path_va);
	rz_write_le64(mem + std_loc_va + 8, sizeof(std_path) - 1);
	rz_write_le32(mem + std_loc_va + 16, 5);
	rz_write_le32(mem + std_loc_va + 20, 1);

	/* user_fn_a @ 0x1000: 1 xref to user_loc */
	ut8 *p = mem + 0x1000;
	p += emit_x64_lea_rip(p, 0x3d, 0x1000, user_loc_va);
	*p++ = 0xc3;

	/* user_fn_b @ 0x1040: 2 xrefs to user_loc (must deduplicate to 1 entry) */
	p = mem + 0x1040;
	p += emit_x64_lea_rip(p, 0x3d, 0x1040, user_loc_va);
	p += emit_x64_lea_rip(p, 0x3d, 0x1047, user_loc_va);
	*p++ = 0xc3;

	/* std_fn @ 0x1080: xref to std_loc (must NOT appear in user_functions) */
	p = mem + 0x1080;
	p += emit_x64_lea_rip(p, 0x3d, 0x1080, std_loc_va);
	*p++ = 0xc3;

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new user_functions");

	/* analysis.rust config defaults to true */
	mu_assert_true(rz_config_get_b(core->config, "analysis.rust"), "analysis.rust defaults to true");

	RzAnalysisFunction *fb = rz_analysis_create_function(core->analysis, "sym.user_fn_b",
		0x1040, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb_b = rz_analysis_create_block(core->analysis, 0x1040, 15);
	rz_analysis_function_add_block(fb, bb_b);
	rz_analysis_block_unref(bb_b);

	RzAnalysisFunction *fa = rz_analysis_create_function(core->analysis, "sym.user_fn_a",
		0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb_a = rz_analysis_create_block(core->analysis, 0x1000, 8);
	rz_analysis_function_add_block(fa, bb_a);
	rz_analysis_block_unref(bb_a);

	RzAnalysisFunction *fs = rz_analysis_create_function(core->analysis, "sym.std_fn",
		0x1080, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb_s = rz_analysis_create_block(core->analysis, 0x1080, 8);
	rz_analysis_function_add_block(fs, bb_s);
	rz_analysis_block_unref(bb_s);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover user_functions metadata");
	mu_assert_eq(rz_pvector_len(info->user_functions), 2, "exactly 2 deduplicated user functions recovered");
	const RzCoreRustUserFcn *uf0 = rz_pvector_at(info->user_functions, 0);
	const RzCoreRustUserFcn *uf1 = rz_pvector_at(info->user_functions, 1);
	mu_assert_notnull(uf0, "uf0");
	mu_assert_notnull(uf1, "uf1");
	mu_assert_eq(uf0->addr, 0x1000, "sorted ascending: uf0 is user_fn_a");
	mu_assert_streq(uf0->name, "sym.user_fn_a", "uf0 name");
	mu_assert_streq(uf0->file, "src/my_app.rs", "uf0 file");
	mu_assert_eq(uf1->addr, 0x1040, "sorted ascending: uf1 is user_fn_b");
	mu_assert_streq(uf1->name, "sym.user_fn_b", "uf1 name");
	mu_assert_streq(uf1->file, "src/my_app.rs", "uf1 file");

	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_mixed_arm_thumb_clobbers_and_comments(void) {
	/* 1. Mixed ARM32 + Thumb-2 per-BB hint dispatch, MOVS.W, CBZ, PUSH, and reg clobbers */
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	if (!mem) {
		mu_fail("calloc mem");
		return false;
	}
	static const char s_arm[] = "mixed_arm32_str";
	static const char s_thumb[] = "mixed_thumb2_s";
	static const char s_clob[] = "clobbered_thumb";
	static const char s_cbz[] = "post_cbz_stale";
	static const char s_push[] = "post_push_stale";
	memcpy(mem + RUST_TEST_RODATA_VA + 0x00, s_arm, sizeof(s_arm) - 1);
	memcpy(mem + RUST_TEST_RODATA_VA + 0x20, s_thumb, sizeof(s_thumb) - 1);
	memcpy(mem + RUST_TEST_RODATA_VA + 0x40, s_clob, sizeof(s_clob) - 1);
	memcpy(mem + RUST_TEST_RODATA_VA + 0x60, s_cbz, sizeof(s_cbz) - 1);
	memcpy(mem + RUST_TEST_RODATA_VA + 0x80, s_push, sizeof(s_push) - 1);

	/* ARM32 BB @ 0x1000 */
	ut8 *p = mem + 0x1000;
	rz_write_le32(p + 0x00, 0xe3020000U); /* movw r0, #0x2000 */
	rz_write_le32(p + 0x04, 0xe3400000U); /* movt r0, #0 */
	rz_write_le32(p + 0x08, 0xe3a01000U | (ut32)(sizeof(s_arm) - 1));
	rz_write_le32(p + 0x0c, 0xe12fff1eU); /* bx lr */

	/* Thumb-2 BB @ 0x1020 (hinted 16-bit while global asm.bits == 32) */
	p = mem + 0x1020;
	rz_write_le16(p + 0x00, 0xf242); /* movw r0, #0x2020 */
	rz_write_le16(p + 0x02, 0x0020);
	rz_write_le16(p + 0x04, 0xf2c0); /* movt r0, #0 */
	rz_write_le16(p + 0x06, 0x0000);
	rz_write_le16(p + 0x08, 0xf05f); /* movs.w r1, #len(s_thumb) (tests widened 0xfbef mask) */
	rz_write_le16(p + 0x0a, (ut16)(0x0100U | (sizeof(s_thumb) - 1)));
	/* Clobber r0 with ADDS r0, #1 -> must NOT pair s_clob */
	rz_write_le16(p + 0x0c, 0xf242);
	rz_write_le16(p + 0x0e, 0x0040);
	rz_write_le16(p + 0x10, 0xf2c0);
	rz_write_le16(p + 0x12, 0x0000);
	rz_write_le16(p + 0x14, 0x3001); /* adds r0, #1 */
	rz_write_le16(p + 0x16, (ut16)(0x2100U | (sizeof(s_clob) - 1)));
	rz_write_le16(p + 0x18, 0x2100); /* movs r1, #0 */
	/* CBZ resets regs -> must NOT pair s_cbz */
	rz_write_le16(p + 0x1a, 0xf242);
	rz_write_le16(p + 0x1c, 0x0060);
	rz_write_le16(p + 0x1e, 0xf2c0);
	rz_write_le16(p + 0x20, 0x0000);
	rz_write_le16(p + 0x22, 0xb112); /* cbz r2, +4 */
	rz_write_le16(p + 0x24, (ut16)(0x2100U | (sizeof(s_cbz) - 1)));
	rz_write_le16(p + 0x26, 0x2100); /* movs r1, #0 */
	/* PUSH clears stack slots -> must NOT pair s_push (use non-adjacent r3 + r1) */
	rz_write_le16(p + 0x28, 0xf242); /* movw r3, #0x2080 */
	rz_write_le16(p + 0x2a, 0x0380);
	rz_write_le16(p + 0x2c, 0xf2c0); /* movt r3, #0 */
	rz_write_le16(p + 0x2e, 0x0300);
	rz_write_le16(p + 0x30, 0x9300); /* str r3, [sp, #0] */
	rz_write_le16(p + 0x32, 0xb410); /* push {r4} */
	rz_write_le16(p + 0x34, (ut16)(0x2100U | (sizeof(s_push) - 1)));
	rz_write_le16(p + 0x36, 0x9101); /* str r1, [sp, #4] */
	rz_write_le16(p + 0x38, 0x469f); /* mov pc, r3 */

	RzCore *core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new mixed arm");
	rz_config_set_integer(core->config, "asm.bits", RUST_TEST_ARCH_BITS_32);
	RzAnalysisFunction *fa = rz_analysis_create_function(core->analysis, "sym.arm_fn",
		0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *ba = rz_analysis_create_block(core->analysis, 0x1000, 16);
	rz_analysis_function_add_block(fa, ba);
	rz_analysis_block_unref(ba);
	RzAnalysisFunction *ft = rz_analysis_create_function(core->analysis, "sym.thumb_fn",
		0x1020, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bt = rz_analysis_create_block(core->analysis, 0x1020, 0x3a);
	rz_analysis_function_add_block(ft, bt);
	rz_analysis_block_unref(bt);
	rz_analysis_hint_set_bits(core->analysis, 0x1020, 16);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover mixed arm/thumb");
	mu_assert_eq(info->code_strings_recovered, 2, "only valid ARM32 + Thumb-2 MOVS.W strings recovered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, RUST_TEST_RODATA_VA + 0x00), "mixed arm32 str");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, RUST_TEST_RODATA_VA + 0x20), "mixed thumb2 movs.w str");
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, RUST_TEST_RODATA_VA + 0x40), "clobbered thumb str skipped");
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, RUST_TEST_RODATA_VA + 0x60), "post-cbz thumb str skipped");
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, RUST_TEST_RODATA_VA + 0x80), "post-push thumb str skipped");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* 2. Panic comment preservation and idempotence */
	memset(mem, 0, RUST_TEST_MEM_SIZE);
	static const char path[] = "src/preserve.rs";
	const ut64 path_va = RUST_TEST_RODATA_VA;
	const ut64 loc_va = RUST_TEST_RODATA_VA + 0x20;
	memcpy(mem + path_va, path, sizeof(path) - 1);
	rz_write_le64(mem + loc_va, path_va);
	rz_write_le64(mem + loc_va + 8, sizeof(path) - 1);
	rz_write_le32(mem + loc_va + 16, 7);
	rz_write_le32(mem + loc_va + 20, 3);
	p = mem + 0x1000;
	p += emit_x64_lea_rip(p, 0x3d, 0x1000, loc_va);
	*p++ = 0xc3;

	core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new comment preserve");
	rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, 0x1000, "user note");

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover comment preserve 1");
	const char *cmt1 = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x1000);
	mu_assert_streq(cmt1, "user note\nrust panic: src/preserve.rs:7:3", "existing comment preserved and merged");
	rz_core_rust_info_free(info);

	/* Re-running must not duplicate the rust panic comment */
	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover comment preserve 2");
	const char *cmt2 = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x1000);
	mu_assert_streq(cmt2, "user note\nrust panic: src/preserve.rs:7:3", "re-run does not duplicate panic comment");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* 3. ARM64 LTO MOV Xd, Xm page propagation + LDP clobber guard */
	memset(mem, 0, RUST_TEST_MEM_SIZE);
	rz_write_le32(mem + 0x1000, arm64_encode_bl(0x1000, 0x10e0));
	rz_write_le32(mem + 0x1004, arm64_encode_bl(0x1004, 0x10e0));
	rz_write_le32(mem + 0x1008, arm64_encode_bl(0x1008, 0x10e0));
	rz_write_le32(mem + 0x100c, 0x90000002U); /* adrp x2, 0x1000 */
	rz_write_le32(mem + 0x1010, 0xaa0203e1U); /* mov x1, x2 (copies page) */
	rz_write_le32(mem + 0x1014, 0x91030020U); /* add x0, x1, #0xc0 -> 0x10c0 */
	rz_write_le32(mem + 0x1018, arm64_encode_bl(0x1018, 0x10a0));
	rz_write_le32(mem + 0x101c, RUST_TEST_ARM64_RET);
	rz_write_le32(mem + 0x10a0, 0xd63f0000U); /* blr x0 */
	rz_write_le32(mem + 0x10a4, RUST_TEST_ARM64_RET);
	rz_write_le32(mem + 0x10c0, RUST_TEST_ARM64_RET);
	rz_write_le32(mem + 0x10e0, RUST_TEST_ARM64_RET);

	core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new arm64 lto mov page");
	rz_config_set_string(core->config, "bin.lang", "rust");
	rz_flag_set(core->flags, "main", 0x1000, 1);
	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm64 lto mov page");
	mu_assert_eq(info->main_addr, 0x10c0, "ARM64 LTO MOV propagates ADRP page");
	rz_core_rust_info_free(info);

	/* Insert LDP x0, x3, [sp] before BL -> clobbers x0 */
	ut8 ldp_bl[12];
	rz_write_le32(ldp_bl + 0, 0xa9400fe0U); /* ldp x0, x3, [sp] */
	rz_write_le32(ldp_bl + 4, arm64_encode_bl(0x101c, 0x10a0));
	rz_write_le32(ldp_bl + 8, RUST_TEST_ARM64_RET);
	rz_io_write_at(core->io, 0x1018, ldp_bl, sizeof(ldp_bl));
	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm64 lto ldp clobber");
	mu_assert_eq(info->main_addr, UT64_MAX, "ARM64 LTO LDP clobbers x0");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* 4. RV64 RVC clobbers (C.ADDIW, C.ANDI, C.SLLI, RV64A) & SP slot reset (C.MV sp) */
	memset(mem, 0, RUST_TEST_MEM_SIZE);
	static const char s_rv_clob[] = "rv64_clob_str";
	static const char s_rv_sp[] = "rv64_sp_stale";
	memcpy(mem + RUST_TEST_RODATA_VA + 0x00, s_rv_clob, sizeof(s_rv_clob) - 1);
	memcpy(mem + RUST_TEST_RODATA_VA + 0x20, s_rv_sp, sizeof(s_rv_sp) - 1);
	p = mem + 0x1000;
	rz_write_le32(p + 0x00, (2U << 12) | (10U << 7) | 0x37U); /* lui a0, 2 -> 0x2000 */
	rz_write_le32(p + 0x04, (10U << 15) | (10U << 7) | 0x13U); /* addi a0, a0, 0 */
	rz_write_le16(p + 0x08, (ut16)((1U << 13) | (10U << 7) | (1U << 2) | 1U)); /* c.addiw a0, 1 (clobbers a0) */
	rz_write_le16(p + 0x0a, (ut16)((2U << 13) | (11U << 7) | ((sizeof(s_rv_clob) - 1) << 2) | 1U)); /* c.li a1, len */
	rz_write_le32(p + 0x0c, (2U << 12) | (5U << 7) | 0x37U); /* lui t0, 2 */
	rz_write_le32(p + 0x10, (0x20U << 20) | (5U << 15) | (5U << 7) | 0x13U); /* addi t0, t0, 0x20 */
	rz_write_le32(p + 0x14, (5U << 20) | (2U << 15) | (3U << 12) | 0x23U); /* sd t0, 0(sp) */
	rz_write_le16(p + 0x18, (ut16)((4U << 13) | (2U << 7) | (8U << 2) | 2U)); /* c.mv sp, s0 (clears slots) */
	rz_write_le16(p + 0x1a, (ut16)((2U << 13) | (6U << 7) | ((sizeof(s_rv_sp) - 1) << 2) | 1U)); /* c.li t1, len */
	rz_write_le16(p + 0x1c, (ut16)((7U << 13) | (1U << 10) | (6U << 2) | 2U)); /* c.sdsp t1, 8(sp) */
	rz_write_le16(p + 0x1e, 0x8082U); /* c.jr ra */

	core = rust_test_core_new("riscv", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new rv64 clobbers");
	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover rv64 clobbers");
	mu_assert_eq(info->code_strings_recovered, 0, "RV64 C.ADDIW clobber and C.MV sp reset prevent stale pairs");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* 5. PPC64 .got preferred over .toc + stdu r1 slot reset + rlwinm clobber */
	memset(mem, 0, RUST_TEST_MEM_SIZE);
	static const char s_got[] = "ppc64_got_pref";
	static const char s_ppc_stdu[] = "ppc64_stdu_st";
	memcpy(mem + RUST_TEST_RODATA_VA + 0x20, s_got, sizeof(s_got) - 1);
	memcpy(mem + RUST_TEST_RODATA_VA + 0x40, s_ppc_stdu, sizeof(s_ppc_stdu) - 1);
	p = mem + 0x1000;
	/* .got @ 0x2000 -> default TOC = 0xa000; addi r3, r2, -0x7fe0 -> 0x2020 */
	rz_write_le32(p + 0x00, (14U << 26) | (3U << 21) | (2U << 16) | 0x8020U);
	rz_write_le32(p + 0x04, (14U << 26) | (4U << 21) | (ut32)(sizeof(s_got) - 1));
	/* addi r9, r2, -0x7fc0 -> 0x2040; std r9, 0x20(r1); stdu r1, -0x20(r1); li r6, len; std r6, 0x28(r1) */
	rz_write_le32(p + 0x08, (14U << 26) | (9U << 21) | (2U << 16) | 0x8040U);
	rz_write_le32(p + 0x0c, 0xf8010020U | (9U << 21)); /* std r9, 0x20(r1) */
	rz_write_le32(p + 0x10, 0xf821ffe1U); /* stdu r1, -0x20(r1) (clears slots) */
	rz_write_le32(p + 0x14, (14U << 26) | (6U << 21) | (ut32)(sizeof(s_ppc_stdu) - 1));
	rz_write_le32(p + 0x18, 0xf8010028U | (6U << 21)); /* std r6, 0x28(r1) */
	/* rlwinm clobber test on r7 */
	rz_write_le32(p + 0x1c, (14U << 26) | (7U << 21) | (2U << 16) | 0x8040U);
	rz_write_le32(p + 0x20, (21U << 26) | (7U << 21) | (7U << 16)); /* rlwinm r7, r7, 0, 0, 0 */
	rz_write_le32(p + 0x24, (14U << 26) | (8U << 21) | (ut32)(sizeof(s_ppc_stdu) - 1));
	rz_write_le32(p + 0x28, 0x4e800020U); /* blr */

	core = rust_test_core_new("ppc", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new ppc64 got pref");
	RzBinFile *bf = rz_bin_cur(rz_core_get_bin(core));
	mu_assert_notnull(bf, "ppc64 bin file");
	/* Push .toc BEFORE .got so ppc64_detect_default_toc() must explicitly prefer .got */
	RzBinSection *toc = RZ_NEW0(RzBinSection);
	RzBinSection *got = RZ_NEW0(RzBinSection);
	mu_assert_notnull(toc, "alloc .toc");
	mu_assert_notnull(got, "alloc .got");
	toc->name = rz_str_dup(".toc");
	toc->vaddr = 0x2800;
	toc->paddr = 0x2800;
	toc->vsize = 0x40;
	toc->size = 0x40;
	toc->perm = RZ_PERM_RW;
	got->name = rz_str_dup(".got");
	got->vaddr = 0x2000;
	got->paddr = 0x2000;
	got->vsize = 0x40;
	got->size = 0x40;
	got->perm = RZ_PERM_RW;
	rz_pvector_push(bf->o->sections, toc);
	rz_pvector_push(bf->o->sections, got);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover ppc64 got pref");
	mu_assert_eq(info->code_strings_recovered, 1, "PPC64 prefers .got over .toc and stdu/rlwinm block stale pairs");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, RUST_TEST_RODATA_VA + 0x20), "ppc64 .got str recovered");
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, RUST_TEST_RODATA_VA + 0x40), "ppc64 stdu/rlwinm stale str skipped");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_rust_metadata_api_edge_cases);
	mu_run_test(test_rust_x64_indirect_jmp_resets_stack_slots);
	mu_run_test(test_rust_x64_push_imm8_pop_not_clobbered);
	mu_run_test(test_rust_x64_rex_mov32_clobber_and_fast_push_pop);
	mu_run_test(test_rust_arm64_unaligned_gap_recovery);
	mu_run_test(test_rust_x64_main_jmp_rel8_and_clobber);
	mu_run_test(test_rust_x64_main_stack_fat_ptr_and_clobber);
	mu_run_test(test_rust_arm64_main_adr_str_sp_and_clobber);
	mu_run_test(test_rust_x86_32_strings_and_main);
	mu_run_test(test_rust_arm32_strings_and_main);
	mu_run_test(test_rust_stripped_panic_noreturn_propagation);
	mu_run_test(test_rust_noreturn_false_positive_guards);
	mu_run_test(test_rust_arm_thumb_skip_and_cret);
	mu_run_test(test_rust_x86_32_got_eax_and_clobbers);
	mu_run_test(test_rust_panic_tail_call_thunk_not_noreturn);
	mu_run_test(test_rust_macho_text_const_and_bind_relocs);
	mu_run_test(test_rust_x86_32_cross_bb_got_spill_and_thunk);
	mu_run_test(test_rust_overlapping_mega_string_trim_and_remove);
	mu_run_test(test_rust_thumb2_strings_and_panic_loc);
	mu_run_test(test_rust_riscv64_strings_and_panic_loc);
	mu_run_test(test_rust_ppc64_le_and_be_strings_and_panic_loc);
	mu_run_test(test_rust_lto_main_and_entry0_fallback);
	mu_run_test(test_rust_user_functions_and_aaa_config);
	mu_run_test(test_rust_mixed_arm_thumb_clobbers_and_comments);
	return tests_passed != tests_run;
}

mu_main(all_tests)
