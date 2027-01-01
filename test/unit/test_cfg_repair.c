// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "minunit.h"

static RzCore *setup_mem_core(const char *arch, int bits, ut64 base, const ut8 *code, size_t len, bool enable_deobf) {
	RzCore *core = rz_core_new();
	if (!core) {
		return NULL;
	}
	rz_config_set(core->config, "asm.arch", arch);
	rz_config_set_i(core->config, "asm.bits", bits);
	rz_config_set_b(core->config, "analysis.deobf.cfg", enable_deobf);

	char uri[64];
	rz_strf(uri, "malloc://%" PFMTSZu, len > 0x200 ? len : (size_t)0x200);
	RzIOMap *map = NULL;
	RzIODesc *desc = rz_io_open_at(core->io, uri, RZ_PERM_RWX, 0, base, &map);
	if (!desc) {
		rz_core_free(core);
		return NULL;
	}
	rz_io_write_at(core->io, base, code, (int)len);
	if (map) {
		map->perm = RZ_PERM_RX;
	}
	return core;
}

bool test_cfg_repair_push_add_ret_x64(void) {
	/*
	 * 0x1000: push 0x1020          ; 68 20 10 00 00
	 * 0x1005: add qword [rsp], 0x10; 48 83 04 24 10
	 * 0x100a: ret                  ; c3
	 * 0x100b: junk                 ; ff ff
	 * ...
	 * 0x1030: mov eax, 1           ; b8 01 00 00 00
	 * 0x1035: ret                  ; c3
	 */
	ut8 code[0x40];
	memset(code, 0x90, sizeof(code));
	const ut8 blk0[] = {
		0x68, 0x20, 0x10, 0x00, 0x00,
		0x48, 0x83, 0x04, 0x24, 0x10,
		0xc3,
		0xff, 0xff
	};
	const ut8 blk1[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, blk0, sizeof(blk0));
	memcpy(code + 0x30, blk1, sizeof(blk1));

	RzCore *core = setup_mem_core("x86", 64, 0x1000, code, sizeof(code), true);
	mu_assert_notnull(core, "core");
	rz_core_analysis_fcn(core, 0x1000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x1000);
	mu_assert_notnull(fcn, "fcn created");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 2, "resolved push+add+ret into 2 BBs");
	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x1000);
	mu_assert_notnull(b0, "bb0");
	mu_assert_eq(b0->jump, 0x1030, "bb0 jumps to 0x1030");
	mu_assert_eq(b0->fail, UT64_MAX, "bb0 has no fail edge");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x1030), "target bb at 0x1030");

	/* Verify jump hint was recorded */
	RzAnalysisHint *hint = rz_analysis_hint_get(core->analysis, 0x100a);
	mu_assert_notnull(hint, "hint recorded on ret");
	mu_assert_eq(hint->jump, 0x1030, "hint jump matches proven target");
	rz_analysis_hint_free(hint);

	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_call_getpc_indirect_jmp_x64(void) {
	/*
	 * 0x2000: call 0x2005          ; e8 00 00 00 00
	 * 0x2005: pop rax              ; 58
	 * 0x2006: add rax, 0x1b        ; 48 83 c0 1b   -> 0x2005 + 0x1b = 0x2020
	 * 0x200a: jmp rax              ; ff e0
	 * 0x200c: junk                 ; ff ff
	 * 0x2020: xor eax, eax         ; 31 c0
	 * 0x2022: ret                  ; c3
	 */
	ut8 code[0x30];
	memset(code, 0x90, sizeof(code));
	const ut8 blk0[] = {
		0xe8, 0x00, 0x00, 0x00, 0x00,
		0x58,
		0x48, 0x83, 0xc0, 0x1b,
		0xff, 0xe0,
		0xff, 0xff
	};
	const ut8 blk1[] = { 0x31, 0xc0, 0xc3 };
	memcpy(code, blk0, sizeof(blk0));
	memcpy(code + 0x20, blk1, sizeof(blk1));

	RzCore *core = setup_mem_core("x86", 64, 0x2000, code, sizeof(code), true);
	mu_assert_notnull(core, "core");
	rz_core_analysis_fcn(core, 0x2000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x2000);
	mu_assert_notnull(fcn, "fcn");
	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x2000);
	mu_assert_notnull(b0, "bb0");
	mu_assert_eq(b0->jump, 0x2020, "call$+5 + pop + add + jmp rax resolves to 0x2020");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x2020), "target bb at 0x2020");

	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_opaque_and_non_opaque_cjmp_x64(void) {
	/*
	 * Opaque:
	 * 0x3000: xor eax, eax         ; 31 c0
	 * 0x3002: jz 0x3010            ; 74 0c
	 * 0x3004: junk bytes           ; e8 ff ff ff ff
	 * 0x3010: mov eax, 7           ; b8 07 00 00 00
	 * 0x3015: ret                  ; c3
	 */
	ut8 code[0x40];
	memset(code, 0x90, sizeof(code));
	const ut8 blk0[] = { 0x31, 0xc0, 0x74, 0x0c, 0xe8, 0xff, 0xff, 0xff, 0xff };
	const ut8 blk1[] = { 0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, blk0, sizeof(blk0));
	memcpy(code + 0x10, blk1, sizeof(blk1));

	RzCore *core = setup_mem_core("x86", 64, 0x3000, code, sizeof(code), true);
	mu_assert_notnull(core, "core");
	rz_core_analysis_fcn(core, 0x3000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x3000);
	mu_assert_notnull(fcn, "fcn");
	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x3000);
	mu_assert_notnull(b0, "bb0");
	mu_assert_eq(b0->jump, 0x3010, "opaque jz folds to live target 0x3010");
	mu_assert_eq(b0->fail, UT64_MAX, "dead fallthrough junk pruned");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x3004), "junk block not created");
	rz_core_free(core);

	/* Non-opaque: test edi, edi; jz 0x3010 -> both edges must be preserved */
	memset(code, 0x90, sizeof(code));
	const ut8 non_op[] = { 0x85, 0xff, 0x74, 0x0c, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, non_op, sizeof(non_op));
	memcpy(code + 0x10, blk1, sizeof(blk1));

	core = setup_mem_core("x86", 64, 0x3000, code, sizeof(code), true);
	mu_assert_notnull(core, "core non-opaque");
	rz_core_analysis_fcn(core, 0x3000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	b0 = rz_analysis_get_block_at(core->analysis, 0x3000);
	mu_assert_notnull(b0, "non-opaque bb0");
	mu_assert_eq(b0->jump, 0x3010, "non-opaque jump intact");
	mu_assert_eq(b0->fail, 0x3004, "non-opaque fail intact");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_disabled_by_default(void) {
	ut8 code[0x40];
	memset(code, 0x90, sizeof(code));
	const ut8 blk0[] = {
		0x68, 0x20, 0x10, 0x00, 0x00,
		0x48, 0x83, 0x04, 0x24, 0x10,
		0xc3
	};
	memcpy(code, blk0, sizeof(blk0));

	RzCore *core = setup_mem_core("x86", 64, 0x1000, code, sizeof(code), false);
	mu_assert_notnull(core, "core disabled");
	rz_core_analysis_fcn(core, 0x1000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x1000);
	mu_assert_notnull(b0, "bb0");
	mu_assert_eq(b0->jump, UT64_MAX, "disabled mode does not rewrite ret");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_arm64_adr_add_br(void) {
	/*
	 * 0x4000: adr x0, 0x4010       ; 80 00 00 10
	 * 0x4004: add x0, x0, #0x10    ; 00 40 00 91 -> 0x4020
	 * 0x4008: br x0                ; 00 00 1f d6
	 * 0x4020: ret                  ; c0 03 5f d6
	 */
	ut8 code[0x30];
	memset(code, 0, sizeof(code));
	const ut8 blk0[] = {
		0x80, 0x00, 0x00, 0x10,
		0x00, 0x40, 0x00, 0x91,
		0x00, 0x00, 0x1f, 0xd6
	};
	const ut8 blk1[] = { 0xc0, 0x03, 0x5f, 0xd6 };
	memcpy(code, blk0, sizeof(blk0));
	memcpy(code + 0x20, blk1, sizeof(blk1));

	RzCore *core = setup_mem_core("arm", 64, 0x4000, code, sizeof(code), true);
	mu_assert_notnull(core, "arm64 core");
	rz_core_analysis_fcn(core, 0x4000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x4000);
	mu_assert_notnull(b0, "arm64 bb0");
	mu_assert_eq(b0->jump, 0x4020, "arm64 adr+add+br resolves to 0x4020");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x4020), "arm64 target bb");

	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_ro_mem_and_thunk(void) {
	/*
	 * x86-64 RO-memory indirect jump:
	 * 0x5000: mov rax, qword [rip + 0x19] ; 48 8b 05 19 00 00 00 -> reads [0x5020] = 0x5030
	 * 0x5007: jmp rax                     ; ff e0
	 * 0x5020: dq 0x0000000000005030
	 * 0x5030: ret                         ; c3
	 */
	ut8 code[0x40];
	memset(code, 0x90, sizeof(code));
	const ut8 blk0[] = { 0x48, 0x8b, 0x05, 0x19, 0x00, 0x00, 0x00, 0xff, 0xe0 };
	memcpy(code, blk0, sizeof(blk0));
	rz_write_le64(code + 0x20, 0x5030ULL);
	code[0x30] = 0xc3;

	RzCore *core = setup_mem_core("x86", 64, 0x5000, code, sizeof(code), true);
	mu_assert_notnull(core, "ro core");
	rz_config_set_i(core->config, "analysis.deobf.max_window", 16);
	rz_config_set_b(core->config, "analysis.deobf.ro_mem", true);
	rz_core_analysis_fcn(core, 0x5000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x5000);
	mu_assert_notnull(b0, "ro bb0");
	mu_assert_eq(b0->jump, 0x5030, "RO memory indirect jump resolves to 0x5030");
	rz_core_free(core);

	/* Same binary with ro_mem=false must NOT resolve the memory load */
	core = setup_mem_core("x86", 64, 0x5000, code, sizeof(code), true);
	mu_assert_notnull(core, "no-ro core");
	rz_config_set_b(core->config, "analysis.deobf.ro_mem", false);
	rz_core_analysis_fcn(core, 0x5000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	b0 = rz_analysis_get_block_at(core->analysis, 0x5000);
	mu_assert_notnull(b0, "no-ro bb0");
	mu_assert_eq(b0->jump, UT64_MAX, "ro_mem=false keeps indirect jump unresolved");
	rz_core_free(core);

	/* x86-32 get-PC thunk: call 0x6040 (mov eax, [esp]; ret); add eax, 0x1b; jmp eax -> 0x6020 */
	ut8 code32[0x50];
	memset(code32, 0x90, sizeof(code32));
	const ut8 blk32[] = {
		0xe8, 0x3b, 0x00, 0x00, 0x00, /* 0x6000: call 0x6040 (ret_addr=0x6005) */
		0x83, 0xc0, 0x1b, /* 0x6005: add eax, 0x1b -> 0x6020 */
		0xff, 0xe0 /* 0x6008: jmp eax */
	};
	const ut8 thunk32[] = { 0x8b, 0x04, 0x24, 0xc3 }; /* 0x6040: mov eax, [esp]; ret */
	memcpy(code32, blk32, sizeof(blk32));
	code32[0x20] = 0xc3;
	memcpy(code32 + 0x40, thunk32, sizeof(thunk32));

	core = setup_mem_core("x86", 32, 0x6000, code32, sizeof(code32), true);
	mu_assert_notnull(core, "x86-32 thunk core");
	rz_core_analysis_fcn(core, 0x6000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	b0 = rz_analysis_get_block_at(core->analysis, 0x6000);
	mu_assert_notnull(b0, "x86-32 thunk bb0");
	mu_assert_eq(b0->jump, 0x6020, "x86-32 get-PC thunk resolves jmp eax to 0x6020");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_ucall_havoc_and_self_loop_x64(void) {
	/*
	 * Indirect call (UCALL) must clobber volatile registers so post-call test/jz is NOT pruned:
	 * 0x7000: 31 c0          xor eax, eax
	 * 0x7002: ff d3          call rbx
	 * 0x7004: 85 c0          test eax, eax
	 * 0x7006: 74 18          jz 0x7020
	 * 0x7008: c3             ret
	 * 0x7020: c3             ret
	 */
	ut8 code[0x30];
	memset(code, 0x90, sizeof(code));
	const ut8 ucall_seq[] = { 0x31, 0xc0, 0xff, 0xd3, 0x85, 0xc0, 0x74, 0x18, 0xc3 };
	memcpy(code, ucall_seq, sizeof(ucall_seq));
	code[0x20] = 0xc3;

	RzCore *core = setup_mem_core("x86", 64, 0x7000, code, sizeof(code), true);
	mu_assert_notnull(core, "ucall core");
	rz_core_analysis_fcn(core, 0x7000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x7000);
	mu_assert_notnull(b0, "ucall bb0");
	mu_assert_eq(b0->jump, 0x7020, "post-UCALL jz keeps jump target");
	mu_assert_eq(b0->fail, 0x7008, "post-UCALL jz keeps fail target (not falsely pruned)");
	rz_core_free(core);

	/*
	 * Self-loop backward branch must NOT be pruned using pre-loop register state:
	 * 0x7100: 31 c0          xor eax, eax
	 * 0x7102: ff c0          inc eax
	 * 0x7104: 83 f8 05       cmp eax, 5
	 * 0x7107: 72 f9          jb 0x7102
	 * 0x7109: c3             ret
	 */
	ut8 loop_code[0x20];
	memset(loop_code, 0x90, sizeof(loop_code));
	const ut8 loop_seq[] = { 0x31, 0xc0, 0xff, 0xc0, 0x83, 0xf8, 0x05, 0x72, 0xf9, 0xc3 };
	memcpy(loop_code, loop_seq, sizeof(loop_seq));

	core = setup_mem_core("x86", 64, 0x7100, loop_code, sizeof(loop_code), true);
	mu_assert_notnull(core, "loop core");
	rz_core_analysis_fcn(core, 0x7100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *bloop = rz_analysis_get_block_at(core->analysis, 0x7102);
	mu_assert_notnull(bloop, "loop header block split at 0x7102");
	mu_assert_eq(bloop->jump, 0x7102, "self-loop jb keeps back-edge");
	mu_assert_eq(bloop->fail, 0x7109, "self-loop jb keeps loop-exit fallthrough");
	rz_core_free(core);

	/*
	 * Unlifted empty-IL instruction (cpuid) must clobber registers so post-cpuid test/jz is NOT pruned:
	 * 0x7200: 31 c9          xor ecx, ecx
	 * 0x7202: 0f a2          cpuid
	 * 0x7204: 85 c9          test ecx, ecx
	 * 0x7206: 74 18          jz 0x7220
	 * 0x7208: c3             ret
	 * 0x7220: c3             ret
	 */
	ut8 cpuid_code[0x30];
	memset(cpuid_code, 0x90, sizeof(cpuid_code));
	const ut8 cpuid_seq[] = { 0x31, 0xc9, 0x0f, 0xa2, 0x85, 0xc9, 0x74, 0x18, 0xc3 };
	memcpy(cpuid_code, cpuid_seq, sizeof(cpuid_seq));
	cpuid_code[0x20] = 0xc3;

	core = setup_mem_core("x86", 64, 0x7200, cpuid_code, sizeof(cpuid_code), true);
	mu_assert_notnull(core, "cpuid core");
	rz_core_analysis_fcn(core, 0x7200, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	b0 = rz_analysis_get_block_at(core->analysis, 0x7200);
	mu_assert_notnull(b0, "cpuid bb0");
	mu_assert_eq(b0->jump, 0x7220, "post-cpuid jz keeps jump target");
	mu_assert_eq(b0->fail, 0x7208, "post-cpuid jz keeps fail target");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_trampoline_folding_x86(void) {
	/*
	 * SmokeLoader-style chained unconditional jump trampolines over junk bytes:
	 * 0x8000: 85 c0          test eax, eax
	 * 0x8002: 74 08          jz 0x800c          (-> tramp1 -> tramp2 -> 0x8020)
	 * 0x8004: eb 12          jmp 0x8018         (fallthrough tramp3 -> 0x8028)
	 * 0x8006: ff ff ff ff ff ff  junk
	 * 0x800c: eb 06          jmp 0x8014         (tramp1)
	 * 0x800e: cc cc cc cc cc cc  junk
	 * 0x8014: eb 0a          jmp 0x8020         (tramp2 -> real_true)
	 * 0x8016: cc cc
	 * 0x8018: eb 0e          jmp 0x8028         (tramp3 -> real_false)
	 * ...
	 * 0x8020: b8 01 00 00 00 mov eax, 1
	 * 0x8025: c3             ret
	 * 0x8028: b8 02 00 00 00 mov eax, 2
	 * 0x802d: c3             ret
	 */
	ut8 code[0x40];
	memset(code, 0xcc, sizeof(code));
	const ut8 entry[] = { 0x85, 0xc0, 0x74, 0x08, 0xeb, 0x12 };
	const ut8 tramp1[] = { 0xeb, 0x06 };
	const ut8 tramp2[] = { 0xeb, 0x0a };
	const ut8 tramp3[] = { 0xeb, 0x0e };
	const ut8 real_t[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 real_f[] = { 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, entry, sizeof(entry));
	memcpy(code + 0x0c, tramp1, sizeof(tramp1));
	memcpy(code + 0x14, tramp2, sizeof(tramp2));
	memcpy(code + 0x18, tramp3, sizeof(tramp3));
	memcpy(code + 0x20, real_t, sizeof(real_t));
	memcpy(code + 0x28, real_f, sizeof(real_f));

	RzCore *core = setup_mem_core("x86", 32, 0x8000, code, sizeof(code), true);
	mu_assert_notnull(core, "trampoline core");
	rz_core_analysis_fcn(core, 0x8000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x8000);
	mu_assert_notnull(fcn, "trampoline fcn");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 3, "all 4 intermediate trampolines collapsed and pruned");
	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x8000);
	mu_assert_notnull(b0, "entry bb");
	mu_assert_eq(b0->jump, 0x8020, "jump arm bypassed tramp1->tramp2 to 0x8020");
	mu_assert_eq(b0->fail, 0x8028, "fail arm bypassed tramp0->tramp3 to 0x8028");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x800c), "tramp1 pruned");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x8014), "tramp2 pruned");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x8018), "tramp3 pruned");
	rz_core_free(core);

	/* Trampoline cycle (T1 <-> T2) must terminate safely without infinite loop */
	ut8 cyc[0x20];
	memset(cyc, 0x90, sizeof(cyc));
	const ut8 cyc_entry[] = { 0x85, 0xc0, 0x74, 0x04, 0xc3 }; /* 0x8100: test eax,eax; jz 0x8108; ret */
	const ut8 cyc_t1[] = { 0xeb, 0x02 }; /* 0x8108: jmp 0x810c */
	const ut8 cyc_t2[] = { 0xeb, 0xfa }; /* 0x810c: jmp 0x8108 */
	memcpy(cyc, cyc_entry, sizeof(cyc_entry));
	memcpy(cyc + 0x08, cyc_t1, sizeof(cyc_t1));
	memcpy(cyc + 0x0c, cyc_t2, sizeof(cyc_t2));

	core = setup_mem_core("x86", 32, 0x8100, cyc, sizeof(cyc), true);
	mu_assert_notnull(core, "cycle core");
	rz_core_analysis_fcn(core, 0x8100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	b0 = rz_analysis_get_block_at(core->analysis, 0x8100);
	mu_assert_notnull(b0, "cycle entry bb");
	mu_assert_eq(b0->jump, 0x8108, "trampoline cycle left untouched");
	mu_assert_eq(b0->fail, 0x8104, "non-cycle arm intact");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_arm64_tbz_opaque(void) {
	/*
	 * ARM64 TBZ lifts as BRANCH(bit, NULL, JMP(tgt)) (jump in false_eff).
	 * Case 1 (taken): bit 0 of x0 == 0 -> jump to 0x4114, prune fallthrough 0x4108.
	 *   0x4100: mov x0, #0          ; 00 00 80 d2
	 *   0x4104: tbz x0, #0, 0x4114  ; 80 00 00 36
	 *   0x4108: mov x0, #2          ; 40 00 80 d2
	 *   0x410c: ret                 ; c0 03 5f d6
	 *   0x4114: mov x0, #7          ; e0 00 80 d2
	 *   0x4118: ret                 ; c0 03 5f d6
	 */
	ut8 code[0x30];
	memset(code, 0, sizeof(code));
	const ut8 taken_seq[] = {
		0x00, 0x00, 0x80, 0xd2,
		0x80, 0x00, 0x00, 0x36,
		0x40, 0x00, 0x80, 0xd2,
		0xc0, 0x03, 0x5f, 0xd6
	};
	const ut8 tgt_seq[] = {
		0xe0, 0x00, 0x80, 0xd2,
		0xc0, 0x03, 0x5f, 0xd6
	};
	memcpy(code, taken_seq, sizeof(taken_seq));
	memcpy(code + 0x14, tgt_seq, sizeof(tgt_seq));

	RzCore *core = setup_mem_core("arm", 64, 0x4100, code, sizeof(code), true);
	mu_assert_notnull(core, "arm64 tbz taken core");
	rz_core_analysis_fcn(core, 0x4100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x4100);
	mu_assert_notnull(b0, "arm64 tbz taken bb0");
	mu_assert_eq(b0->jump, 0x4114, "opaque taken tbz folds to jump target 0x4114");
	mu_assert_eq(b0->fail, UT64_MAX, "opaque taken tbz drops fail edge");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x4114), "live tbz target kept");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x4108), "dead tbz fallthrough pruned");
	rz_core_free(core);

	/*
	 * Case 2 (not-taken): bit 0 of x0 == 1 -> fall through to 0x4208, prune 0x4214.
	 *   0x4200: mov x0, #1          ; 20 00 80 d2
	 *   0x4204: tbz x0, #0, 0x4214  ; 80 00 00 36
	 *   0x4208: mov x0, #2          ; 40 00 80 d2
	 *   0x420c: ret                 ; c0 03 5f d6
	 *   0x4214: mov x0, #7          ; e0 00 80 d2
	 *   0x4218: ret                 ; c0 03 5f d6
	 */
	memset(code, 0, sizeof(code));
	const ut8 not_taken_seq[] = {
		0x20, 0x00, 0x80, 0xd2,
		0x80, 0x00, 0x00, 0x36,
		0x40, 0x00, 0x80, 0xd2,
		0xc0, 0x03, 0x5f, 0xd6
	};
	memcpy(code, not_taken_seq, sizeof(not_taken_seq));
	memcpy(code + 0x14, tgt_seq, sizeof(tgt_seq));

	core = setup_mem_core("arm", 64, 0x4200, code, sizeof(code), true);
	mu_assert_notnull(core, "arm64 tbz not-taken core");
	rz_core_analysis_fcn(core, 0x4200, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	b0 = rz_analysis_get_block_at(core->analysis, 0x4200);
	mu_assert_notnull(b0, "arm64 tbz not-taken bb0");
	mu_assert_eq(b0->jump, 0x4208, "opaque not-taken tbz folds to fallthrough 0x4208");
	mu_assert_eq(b0->fail, UT64_MAX, "opaque not-taken tbz drops dead target");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x4208), "live tbz fallthrough kept");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x4214), "dead tbz jump target pruned");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_shared_epilogue_not_rewritten(void) {
	/*
	 * Two predecessors share `jmp rax` at 0x900c:
	 *   0x9000: test edi, edi           ; 85 ff
	 *   0x9002: jz 0x9012               ; 74 0e
	 *   0x9004: mov rax, 0x9030         ; 48 c7 c0 30 90 00 00
	 *   0x900b: nop                     ; 90
	 *   0x900c: jmp rax                 ; ff e0       <-- shared join point
	 *   0x9012: mov rax, rbx            ; 48 89 d8
	 *   0x9015: jmp 0x900c              ; eb f5
	 *   0x9030: ret                     ; c3
	 */
	ut8 code[0x40];
	memset(code, 0x90, sizeof(code));
	const ut8 jmp_seq[] = {
		0x85, 0xff,
		0x74, 0x0e,
		0x48, 0xc7, 0xc0, 0x30, 0x90, 0x00, 0x00,
		0x90,
		0xff, 0xe0
	};
	const ut8 other_jmp[] = { 0x48, 0x89, 0xd8, 0xeb, 0xf5 };
	memcpy(code, jmp_seq, sizeof(jmp_seq));
	memcpy(code + 0x12, other_jmp, sizeof(other_jmp));
	code[0x30] = 0xc3;

	RzCore *core = setup_mem_core("x86", 64, 0x9000, code, sizeof(code), true);
	mu_assert_notnull(core, "shared jmp core");
	rz_core_analysis_fcn(core, 0x9000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *shared_jmp = rz_analysis_get_block_at(core->analysis, 0x900c);
	mu_assert_notnull(shared_jmp, "shared jmp rax split into own block");
	mu_assert_eq(shared_jmp->jump, UT64_MAX, "shared jmp rax not falsely rewritten to 0x9030");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x9030), "spurious target block not created");
	RzAnalysisHint *hint = rz_analysis_hint_get(core->analysis, 0x900c);
	mu_assert_true(!hint || hint->jump == UT64_MAX, "no spurious jump hint on shared jmp rax");
	rz_analysis_hint_free(hint);
	rz_core_free(core);

	/*
	 * Two predecessors share `ret` at 0x9109:
	 *   0x9100: test edi, edi           ; 85 ff
	 *   0x9102: jz 0x910c               ; 74 08
	 *   0x9104: push 0x9130             ; 68 30 91 00 00
	 *   0x9109: ret                     ; c3          <-- shared join point
	 *   0x910c: nop                     ; 90
	 *   0x910d: jmp 0x9109              ; eb fa
	 *   0x9130: ret                     ; c3
	 */
	memset(code, 0x90, sizeof(code));
	const ut8 ret_seq[] = {
		0x85, 0xff,
		0x74, 0x08,
		0x68, 0x30, 0x91, 0x00, 0x00,
		0xc3
	};
	const ut8 other_ret[] = { 0x90, 0xeb, 0xfa };
	memcpy(code, ret_seq, sizeof(ret_seq));
	memcpy(code + 0x0c, other_ret, sizeof(other_ret));
	code[0x30] = 0xc3;

	core = setup_mem_core("x86", 64, 0x9100, code, sizeof(code), true);
	mu_assert_notnull(core, "shared ret core");
	rz_core_analysis_fcn(core, 0x9100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *shared_ret = rz_analysis_get_block_at(core->analysis, 0x9109);
	mu_assert_notnull(shared_ret, "shared ret split into own block");
	mu_assert_eq(shared_ret->jump, UT64_MAX, "shared ret not falsely rewritten to 0x9130");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x9130), "spurious ret target block not created");
	hint = rz_analysis_hint_get(core->analysis, 0x9109);
	mu_assert_true(!hint || hint->jump == UT64_MAX, "no spurious jump hint on shared ret");
	rz_analysis_hint_free(hint);
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_config_max_window_clamp(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set_i(core->config, "analysis.deobf.max_window", 0);
	mu_assert_eq(rz_config_get_i(core->config, "analysis.deobf.max_window"), 1, "clamped low value synced to config node");
	mu_assert_eq(rz_analysis_get_options(core->analysis)->deobf_max_window, 1, "clamped low value synced to analysis opt");

	rz_config_set_i(core->config, "analysis.deobf.max_window", 999);
	mu_assert_eq(rz_config_get_i(core->config, "analysis.deobf.max_window"), 256, "clamped high value synced to config node");
	mu_assert_eq(rz_analysis_get_options(core->analysis)->deobf_max_window, 256, "clamped high value synced to analysis opt");

	rz_core_free(core);
	mu_end;
}

static void add_test_bin_section(RzBinObject *obj, const char *name, ut64 vaddr, ut64 vsize, ut32 perm) {
	RzBinSection *sec = RZ_NEW0(RzBinSection);
	if (!sec) {
		return;
	}
	sec->name = rz_str_dup(name);
	sec->vaddr = vaddr;
	sec->vsize = vsize;
	sec->size = vsize;
	sec->perm = perm;
	sec->is_segment = false;
	rz_pvector_push(obj->sections, sec);
}

bool test_cfg_repair_bin_sections_rebase_and_perms(void) {
	/*
	 * Simulate a PIE/rebased binary (baddr_shift = 0x400000) mapped into a single RX IO map:
	 *   .text                 : vaddr 0x1000 -> 0x401000 (RZ_PERM_RX)
	 *   .rodata               : vaddr 0x2000 -> 0x402000 (RZ_PERM_R)
	 *   __DATA_CONST.__auth_got: vaddr 0x3000 -> 0x403000 (RZ_PERM_R, dynamic reloc section)
	 */
	const ut64 baddr = 0x400000;
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set_b(core->config, "scr.interactive", false);
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x4000", RZ_PERM_RWX, baddr);
	mu_assert_notnull(cf, "open malloc");
	rz_core_bin_load(core, "malloc://0x4000", baddr);
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, baddr, 0, false);
		opt.filename = "rebased_test";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	mu_assert_notnull(bf, "bin file");
	mu_assert_notnull(bf->o, "bin object");

	bf->o->baddr_shift = baddr;
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	add_test_bin_section(bf->o, ".text", 0x1000, 0x1000, RZ_PERM_RX);
	add_test_bin_section(bf->o, ".rodata", 0x2000, 0x1000, RZ_PERM_R);
	add_test_bin_section(bf->o, "__DATA_CONST.__auth_got", 0x3000, 0x1000, RZ_PERM_R);

	/* Ensure IO map is RX so non-X target rejection must come from section perm check */
	RzIOMap *map = rz_io_map_get(core->io, baddr + 0x1000);
	mu_assert_notnull(map, "io map");
	map->perm = RZ_PERM_RX;

	/*
	 * 0x401000: mov rax, qword [rip + 0xff9] ; reads [0x402000] = 0x401030 (.rodata)
	 * 0x401007: jmp rax
	 * 0x401030: ret
	 * 0x401100: mov rax, qword [rip + 0x1ef9]; reads [0x403000] = 0x401030 (__auth_got)
	 * 0x401107: jmp rax
	 */
	ut8 ro_fn[] = { 0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0xff, 0xe0 };
	ut8 got_fn[] = { 0x48, 0x8b, 0x05, 0xf9, 0x1e, 0x00, 0x00, 0xff, 0xe0 };
	ut8 ret_op[] = { 0xc3 };
	ut8 ptr_buf[8];
	rz_write_le64(ptr_buf, baddr + 0x1030);

	map->perm = RZ_PERM_RWX;
	rz_io_write_at(core->io, baddr + 0x1000, ro_fn, sizeof(ro_fn));
	rz_io_write_at(core->io, baddr + 0x1030, ret_op, sizeof(ret_op));
	rz_io_write_at(core->io, baddr + 0x1100, got_fn, sizeof(got_fn));
	rz_io_write_at(core->io, baddr + 0x2000, ptr_buf, sizeof(ptr_buf));
	rz_io_write_at(core->io, baddr + 0x3000, ptr_buf, sizeof(ptr_buf));
	map->perm = RZ_PERM_RX;

	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "analysis.deobf.cfg", true);
	rz_config_set_b(core->config, "analysis.deobf.ro_mem", true);

	/* Target validation must accept .text (RX) and reject .rodata (R-only inside RX IO map) */
	mu_assert_true(rz_analysis_cfg_repair_is_valid_target(core->analysis, baddr + 0x1030), ".text target accepted");
	mu_assert_false(rz_analysis_cfg_repair_is_valid_target(core->analysis, baddr + 0x2000), ".rodata target rejected despite RX IO map");

	/* Rebased .rodata pointer load resolves */
	rz_core_analysis_fcn(core, baddr + 0x1000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *b_ro = rz_analysis_get_block_at(core->analysis, baddr + 0x1000);
	mu_assert_notnull(b_ro, "rodata bb");
	mu_assert_eq(b_ro->jump, baddr + 0x1030, "rebased .rodata indirect jump resolves");

	/* Mach-O __DATA_CONST.__auth_got pointer load is rejected */
	rz_core_analysis_fcn(core, baddr + 0x1100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *b_got = rz_analysis_get_block_at(core->analysis, baddr + 0x1100);
	mu_assert_notnull(b_got, "auth_got bb");
	mu_assert_eq(b_got->jump, UT64_MAX, "Mach-O __auth_got indirect jump stays unresolved");

	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_multiblock_diamond_targets_x64(void) {
	/*
	 * 0x7000: test edi, edi           ; 85 ff
	 * 0x7002: jz 0x7010               ; 74 0c
	 * 0x7004: mov rax, 0x7030         ; 48 c7 c0 30 70 00 00
	 * 0x700b: jmp 0x7020              ; eb 13
	 * 0x7010: mov rax, 0x7040         ; 48 c7 c0 40 70 00 00
	 * 0x7017: jmp 0x7020              ; eb 07
	 * 0x7020: jmp rax                 ; ff e0  -> recovers {0x7030, 0x7040}
	 * 0x7030: mov eax, 1; ret         ; b8 01 00 00 00 c3
	 * 0x7040: mov eax, 2; ret         ; b8 02 00 00 00 c3
	 */
	ut8 code[0x60];
	memset(code, 0x90, sizeof(code));
	const ut8 b0[] = { 0x85, 0xff, 0x74, 0x0c };
	const ut8 b1[] = { 0x48, 0xc7, 0xc0, 0x30, 0x70, 0x00, 0x00, 0xeb, 0x13 };
	const ut8 b2[] = { 0x48, 0xc7, 0xc0, 0x40, 0x70, 0x00, 0x00, 0xeb, 0x07 };
	const ut8 disp[] = { 0xff, 0xe0 };
	const ut8 t1[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 t2[] = { 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code + 0x00, b0, sizeof(b0));
	memcpy(code + 0x04, b1, sizeof(b1));
	memcpy(code + 0x10, b2, sizeof(b2));
	memcpy(code + 0x20, disp, sizeof(disp));
	memcpy(code + 0x30, t1, sizeof(t1));
	memcpy(code + 0x40, t2, sizeof(t2));

	RzCore *core = setup_mem_core("x86", 64, 0x7000, code, sizeof(code), true);
	mu_assert_notnull(core, "diamond core");
	rz_core_analysis_fcn(core, 0x7000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *db = rz_analysis_get_block_at(core->analysis, 0x7020);
	mu_assert_notnull(db, "dispatch bb");
	mu_assert_notnull(db->switch_op, "diamond switch_op created");
	mu_assert_eq(rz_pvector_len(db->switch_op->cases), 2, "2 switch targets recovered");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x7030), "target 0x7030 created");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x7040), "target 0x7040 created");

	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_encrypted_jmptbl_x64(void) {
	/*
	 * Obfuscated XOR-encoded indirect branch table in RO memory (64-bit cmp):
	 * 0x8000: cmp rdi, 2                      ; 48 83 ff 02
	 * 0x8004: ja 0x8050                       ; 77 4a
	 * 0x8006: lea rax, [rip + 0x53]           ; 48 8d 05 53 00 00 00  -> 0x8060
	 * 0x800d: mov rax, [rax + rdi*8]          ; 48 8b 04 f8
	 * 0x8011: xor rax, 0x5555                 ; 48 35 55 55 00 00
	 * 0x8017: jmp rax                         ; ff e0
	 * 0x8030: mov eax, 1; ret
	 * 0x8040: mov eax, 2; ret
	 * 0x8050: mov eax, 3; ret
	 * 0x8060: dq 0x8030^0x5555, 0x8040^0x5555, 0x8050^0x5555
	 */
	ut8 code[0x90];
	memset(code, 0x90, sizeof(code));
	const ut8 hdr[] = {
		0x48, 0x83, 0xff, 0x02,
		0x77, 0x4a,
		0x48, 0x8d, 0x05, 0x53, 0x00, 0x00, 0x00,
		0x48, 0x8b, 0x04, 0xf8,
		0x48, 0x35, 0x55, 0x55, 0x00, 0x00,
		0xff, 0xe0
	};
	const ut8 t0[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 t1[] = { 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 t2[] = { 0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, hdr, sizeof(hdr));
	memcpy(code + 0x30, t0, sizeof(t0));
	memcpy(code + 0x40, t1, sizeof(t1));
	memcpy(code + 0x50, t2, sizeof(t2));
	rz_write_le64(code + 0x60, 0x8030ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x68, 0x8040ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x70, 0x8050ULL ^ 0x5555ULL);

	RzCore *core = setup_mem_core("x86", 64, 0x8000, code, sizeof(code), true);
	mu_assert_notnull(core, "enc jmptbl core");
	rz_core_analysis_fcn(core, 0x8000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *db = rz_analysis_get_block_at(core->analysis, 0x8006);
	mu_assert_notnull(db, "dispatch bb");
	mu_assert_notnull(db->switch_op, "XOR jmptbl switch_op created");
	mu_assert_eq(rz_pvector_len(db->switch_op->cases), 3, "3 XOR-decoded targets recovered");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x8030), "case 0 bb");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x8040), "case 1 bb");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x8050), "case 2 bb");
	rz_core_free(core);

	/* 32-bit cmp edi, 2 with explicit zero-extending mov ecx, edi in dispatch bb succeeds */
	memset(code, 0x90, sizeof(code));
	const ut8 hdr32[] = {
		0x83, 0xff, 0x02, /* 0x8100: cmp edi, 2 */
		0x77, 0x4b, /* 0x8103: ja 0x8150 */
		0x89, 0xf9, /* 0x8105: mov ecx, edi */
		0x48, 0x8d, 0x05, 0x52, 0x00, 0x00, 0x00, /* 0x8107: lea rax, [rip + 0x52] -> 0x8160 */
		0x48, 0x8b, 0x04, 0xc8, /* 0x810e: mov rax, [rax + rcx*8] */
		0x48, 0x35, 0x55, 0x55, 0x00, 0x00, /* 0x8112: xor rax, 0x5555 */
		0xff, 0xe0 /* 0x8118: jmp rax */
	};
	memcpy(code, hdr32, sizeof(hdr32));
	memcpy(code + 0x30, t0, sizeof(t0));
	memcpy(code + 0x40, t1, sizeof(t1));
	memcpy(code + 0x50, t2, sizeof(t2));
	rz_write_le64(code + 0x60, 0x8130ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x68, 0x8140ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x70, 0x8150ULL ^ 0x5555ULL);

	core = setup_mem_core("x86", 64, 0x8100, code, sizeof(code), true);
	mu_assert_notnull(core, "enc jmptbl 32-bit zext core");
	rz_core_analysis_fcn(core, 0x8100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	db = rz_analysis_get_block_at(core->analysis, 0x8105);
	mu_assert_notnull(db, "32-bit zext dispatch bb");
	mu_assert_notnull(db->switch_op, "32-bit cmp + mov ecx, edi recovers switch_op");
	mu_assert_eq(rz_pvector_len(db->switch_op->cases), 3, "3 targets recovered via zero-extended 32-bit index");
	rz_core_free(core);

	/* Negative fail-closed test: corrupt entry 1 to unmapped address -> must reject entire table */
	memset(code, 0x90, sizeof(code));
	memcpy(code, hdr, sizeof(hdr));
	memcpy(code + 0x30, t0, sizeof(t0));
	memcpy(code + 0x40, t1, sizeof(t1));
	memcpy(code + 0x50, t2, sizeof(t2));
	rz_write_le64(code + 0x60, 0x8030ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x68, 0xdeadbeefULL ^ 0x5555ULL);
	rz_write_le64(code + 0x70, 0x8050ULL ^ 0x5555ULL);
	core = setup_mem_core("x86", 64, 0x8000, code, sizeof(code), true);
	mu_assert_notnull(core, "corrupt jmptbl core");
	rz_core_analysis_fcn(core, 0x8000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	db = rz_analysis_get_block_at(core->analysis, 0x8006);
	mu_assert_notnull(db, "corrupt dispatch bb");
	mu_assert_null(db->switch_op, "corrupt table fails closed with no switch_op");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_bounded_table_exclusive_bounds_x64(void) {
	ut8 code[0x90];
	const ut8 t0[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 t1[] = { 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 t2[] = { 0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3 };

	/*
	 * Exclusive upper bound via jae (HS): cmp rdi, 2; jae default -> strictly 0..1.
	 * XOR-encoded so built-in analysis.jmptbl cannot match; slot [2] is deliberately
	 * corrupt (0xdeadbeef) to verify index 2 is NOT read.
	 */
	memset(code, 0x90, sizeof(code));
	const ut8 jae_seq[] = {
		0x48, 0x83, 0xff, 0x02, /* 0x8200: cmp rdi, 2 */
		0x73, 0x4a, /* 0x8204: jae 0x8250 */
		0x48, 0x8d, 0x05, 0x53, 0x00, 0x00, 0x00, /* 0x8206: lea rax, [rip + 0x53] -> 0x8260 */
		0x48, 0x8b, 0x04, 0xf8, /* 0x820d: mov rax, [rax + rdi*8] */
		0x48, 0x35, 0x55, 0x55, 0x00, 0x00, /* 0x8211: xor rax, 0x5555 */
		0xff, 0xe0 /* 0x8217: jmp rax */
	};
	memcpy(code, jae_seq, sizeof(jae_seq));
	memcpy(code + 0x30, t0, sizeof(t0));
	memcpy(code + 0x40, t1, sizeof(t1));
	memcpy(code + 0x50, t2, sizeof(t2));
	rz_write_le64(code + 0x60, 0x8230ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x68, 0x8240ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x70, 0xdeadbeefULL ^ 0x5555ULL);

	RzCore *core = setup_mem_core("x86", 64, 0x8200, code, sizeof(code), true);
	mu_assert_notnull(core, "jae core");
	rz_core_analysis_fcn(core, 0x8200, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *db = rz_analysis_get_block_at(core->analysis, 0x8206);
	mu_assert_notnull(db, "jae dispatch bb");
	mu_assert_notnull(db->switch_op, "jae switch_op created");
	mu_assert_eq(rz_pvector_len(db->switch_op->cases), 2, "jae enumerates strictly 0..N-1 (2 cases)");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x8230), "jae case 0");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x8240), "jae case 1");
	rz_core_free(core);

	/*
	 * Exclusive upper bound via jb (LO): cmp rdi, 2; jb in_bounds -> strictly 0..1.
	 * Slot [2] is deliberately corrupt (0xdeadbeef) to verify index 2 is NOT read.
	 */
	memset(code, 0x90, sizeof(code));
	const ut8 jb_hdr[] = {
		0x48, 0x83, 0xff, 0x02, /* 0x8300: cmp rdi, 2 */
		0x72, 0x0a, /* 0x8304: jb 0x8310 */
		0xc3 /* 0x8306: ret (default) */
	};
	const ut8 jb_disp[] = {
		0x48, 0x8d, 0x05, 0x49, 0x00, 0x00, 0x00, /* 0x8310: lea rax, [rip + 0x49] -> 0x8360 */
		0x48, 0x8b, 0x04, 0xf8, /* 0x8317: mov rax, [rax + rdi*8] */
		0x48, 0x35, 0x55, 0x55, 0x00, 0x00, /* 0x831b: xor rax, 0x5555 */
		0xff, 0xe0 /* 0x8321: jmp rax */
	};
	memcpy(code, jb_hdr, sizeof(jb_hdr));
	memcpy(code + 0x10, jb_disp, sizeof(jb_disp));
	memcpy(code + 0x30, t0, sizeof(t0));
	memcpy(code + 0x40, t1, sizeof(t1));
	rz_write_le64(code + 0x60, 0x8330ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x68, 0x8340ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x70, 0xdeadbeefULL ^ 0x5555ULL);

	core = setup_mem_core("x86", 64, 0x8300, code, sizeof(code), true);
	mu_assert_notnull(core, "jb core");
	rz_core_analysis_fcn(core, 0x8300, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	db = rz_analysis_get_block_at(core->analysis, 0x8310);
	mu_assert_notnull(db, "jb dispatch bb");
	mu_assert_notnull(db->switch_op, "jb switch_op created");
	mu_assert_eq(rz_pvector_len(db->switch_op->cases), 2, "jb enumerates strictly 0..N-1 (2 cases)");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x8330), "jb case 0");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x8340), "jb case 1");
	rz_core_free(core);

	/* Inclusive upper bound via jbe (LS): cmp rdi, 2; jbe in_bounds -> 0..2 (3 cases) */
	memset(code, 0x90, sizeof(code));
	ut8 jbe_hdr[sizeof(jb_hdr)];
	memcpy(jbe_hdr, jb_hdr, sizeof(jb_hdr));
	jbe_hdr[4] = 0x76; /* jbe */
	memcpy(code, jbe_hdr, sizeof(jbe_hdr));
	memcpy(code + 0x10, jb_disp, sizeof(jb_disp));
	memcpy(code + 0x30, t0, sizeof(t0));
	memcpy(code + 0x40, t1, sizeof(t1));
	memcpy(code + 0x50, t2, sizeof(t2));
	rz_write_le64(code + 0x60, 0x8430ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x68, 0x8440ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x70, 0x8450ULL ^ 0x5555ULL);

	core = setup_mem_core("x86", 64, 0x8400, code, sizeof(code), true);
	mu_assert_notnull(core, "jbe core");
	rz_core_analysis_fcn(core, 0x8400, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	db = rz_analysis_get_block_at(core->analysis, 0x8410);
	mu_assert_notnull(db, "jbe dispatch bb");
	mu_assert_notnull(db->switch_op, "jbe switch_op created");
	mu_assert_eq(rz_pvector_len(db->switch_op->cases), 3, "jbe enumerates 0..N (3 cases)");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_bounded_table_negative_conds_x64(void) {
	ut8 code[0x90];
	const ut8 t0[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 t1[] = { 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 t2[] = { 0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3 };

	/* 1. Wrong polarity: cmp rdi, 2; ja bb (bb is out-of-bounds default arm > 2) */
	memset(code, 0x90, sizeof(code));
	const ut8 wrong_pol_hdr[] = {
		0x48, 0x83, 0xff, 0x02, /* 0x8500: cmp rdi, 2 */
		0x77, 0x0a, /* 0x8504: ja 0x8510 */
		0xc3 /* 0x8506: ret */
	};
	const ut8 disp_at_10[] = {
		0x48, 0x8d, 0x05, 0x49, 0x00, 0x00, 0x00, /* +0x10: lea rax, [rip + 0x49] -> +0x60 */
		0x48, 0x8b, 0x04, 0xf8, /* +0x17: mov rax, [rax + rdi*8] */
		0x48, 0x35, 0x55, 0x55, 0x00, 0x00, /* +0x1b: xor rax, 0x5555 */
		0xff, 0xe0 /* +0x21: jmp rax */
	};
	memcpy(code, wrong_pol_hdr, sizeof(wrong_pol_hdr));
	memcpy(code + 0x10, disp_at_10, sizeof(disp_at_10));
	memcpy(code + 0x30, t0, sizeof(t0));
	memcpy(code + 0x40, t1, sizeof(t1));
	memcpy(code + 0x50, t2, sizeof(t2));
	rz_write_le64(code + 0x60, 0x8530ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x68, 0x8540ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x70, 0x8550ULL ^ 0x5555ULL);

	RzCore *core = setup_mem_core("x86", 64, 0x8500, code, sizeof(code), true);
	mu_assert_notnull(core, "wrong polarity core");
	rz_core_analysis_fcn(core, 0x8500, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *db = rz_analysis_get_block_at(core->analysis, 0x8510);
	mu_assert_notnull(db, "wrong polarity dispatch bb");
	mu_assert_null(db->switch_op, "ja bb (out-of-bounds arm) must NOT be enumerated");
	rz_core_free(core);

	/* 2. Signed jg / jge and equality je / jne must NOT be enumerated */
	const ut8 rejected_opcodes[] = {
		0x7f, /* jg default (signed <= 2 allows negative indices) */
		0x7d, /* jge default (signed < 2 allows negative indices) */
		0x74, /* je default (neq 2) */
		0x75 /* jne default (eq 2) */
	};
	for (size_t k = 0; k < RZ_ARRAY_SIZE(rejected_opcodes); k++) {
		memset(code, 0x90, sizeof(code));
		ut8 seq[] = {
			0x48, 0x83, 0xff, 0x02, /* 0x8600: cmp rdi, 2 */
			rejected_opcodes[k], 0x4a, /* 0x8604: jcc 0x8650 */
			0x48, 0x8d, 0x05, 0x53, 0x00, 0x00, 0x00, /* 0x8606: lea rax, [rip + 0x53] -> 0x8660 */
			0x48, 0x8b, 0x04, 0xf8, /* 0x860d: mov rax, [rax + rdi*8] */
			0x48, 0x35, 0x55, 0x55, 0x00, 0x00, /* 0x8611: xor rax, 0x5555 */
			0xff, 0xe0 /* 0x8617: jmp rax */
		};
		memcpy(code, seq, sizeof(seq));
		memcpy(code + 0x30, t0, sizeof(t0));
		memcpy(code + 0x40, t1, sizeof(t1));
		memcpy(code + 0x50, t2, sizeof(t2));
		rz_write_le64(code + 0x60, 0x8630ULL ^ 0x5555ULL);
		rz_write_le64(code + 0x68, 0x8640ULL ^ 0x5555ULL);
		rz_write_le64(code + 0x70, 0x8650ULL ^ 0x5555ULL);

		core = setup_mem_core("x86", 64, 0x8600, code, sizeof(code), true);
		mu_assert_notnull(core, "rejected cond core");
		rz_core_analysis_fcn(core, 0x8600, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
		db = rz_analysis_get_block_at(core->analysis, 0x8606);
		mu_assert_notnull(db, "rejected cond dispatch bb");
		mu_assert_null(db->switch_op, "signed/equality branch must NOT be enumerated");
		rz_core_free(core);
	}

	/* 3. Multi-predecessor non-dominating cmp must NOT be enumerated */
	memset(code, 0x90, sizeof(code));
	const ut8 non_dom_entry[] = {
		0x85, 0xf6, /* 0x8700: test esi, esi */
		0x74, 0x16, /* 0x8702: jz 0x871a (bypasses cmp directly into dispatch!) */
		0x48, 0x83, 0xff, 0x02, /* 0x8704: cmp rdi, 2 */
		0x77, 0x46, /* 0x8708: ja 0x8750 */
		0xeb, 0x0e /* 0x870a: jmp 0x871a */
	};
	const ut8 non_dom_disp[] = {
		0x48, 0x8d, 0x05, 0x3f, 0x00, 0x00, 0x00, /* 0x871a: lea rax, [rip + 0x3f] -> 0x8760 */
		0x48, 0x8b, 0x04, 0xf8, /* 0x8721: mov rax, [rax + rdi*8] */
		0x48, 0x35, 0x55, 0x55, 0x00, 0x00, /* 0x8725: xor rax, 0x5555 */
		0xff, 0xe0 /* 0x872b: jmp rax */
	};
	memcpy(code, non_dom_entry, sizeof(non_dom_entry));
	memcpy(code + 0x1a, non_dom_disp, sizeof(non_dom_disp));
	memcpy(code + 0x30, t0, sizeof(t0));
	memcpy(code + 0x40, t1, sizeof(t1));
	memcpy(code + 0x50, t2, sizeof(t2));
	rz_write_le64(code + 0x60, 0x8730ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x68, 0x8740ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x70, 0x8750ULL ^ 0x5555ULL);

	core = setup_mem_core("x86", 64, 0x8700, code, sizeof(code), true);
	mu_assert_notnull(core, "non-dom core");
	rz_core_analysis_fcn(core, 0x8700, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	db = rz_analysis_get_block_at(core->analysis, 0x871a);
	mu_assert_notnull(db, "non-dom dispatch bb");
	mu_assert_null(db->switch_op, "non-dominating multi-pred cmp must NOT be enumerated");
	rz_core_free(core);

	/* 4. Narrow 8-bit cmp al, 2 with unzeroed upper rax must NOT fabricate upper zeros */
	memset(code, 0x90, sizeof(code));
	const ut8 narrow_seq[] = {
		0x3c, 0x02, /* 0x8800: cmp al, 2 */
		0x77, 0x4c, /* 0x8802: ja 0x8850 */
		0x48, 0x8d, 0x0d, 0x55, 0x00, 0x00, 0x00, /* 0x8804: lea rcx, [rip + 0x55] -> 0x8860 */
		0x48, 0x8b, 0x04, 0xc1, /* 0x880b: mov rax, [rcx + rax*8] */
		0x48, 0x35, 0x55, 0x55, 0x00, 0x00, /* 0x880f: xor rax, 0x5555 */
		0xff, 0xe0 /* 0x8815: jmp rax */
	};
	memcpy(code, narrow_seq, sizeof(narrow_seq));
	memcpy(code + 0x30, t0, sizeof(t0));
	memcpy(code + 0x40, t1, sizeof(t1));
	memcpy(code + 0x50, t2, sizeof(t2));
	rz_write_le64(code + 0x60, 0x8830ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x68, 0x8840ULL ^ 0x5555ULL);
	rz_write_le64(code + 0x70, 0x8850ULL ^ 0x5555ULL);

	core = setup_mem_core("x86", 64, 0x8800, code, sizeof(code), true);
	mu_assert_notnull(core, "narrow cmp al core");
	rz_core_analysis_fcn(core, 0x8800, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	db = rz_analysis_get_block_at(core->analysis, 0x8804);
	mu_assert_notnull(db, "narrow cmp al dispatch bb");
	mu_assert_null(db->switch_op, "cmp al, 2 with unzeroed upper rax must NOT fabricate upper zeros");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_strategy1_safety_and_sp_x64(void) {
	/*
	 * 1. End-of-block SP propagation across multi-block indirect dispatch:
	 *   0xa400: test edi, edi           ; 85 ff
	 *   0xa402: jz 0xa410               ; 74 0c
	 *   0xa404: mov rax, 0xa430         ; 48 c7 c0 30 a4 00 00
	 *   0xa40b: jmp 0xa420              ; eb 13
	 *   0xa410: mov rax, 0xa440         ; 48 c7 c0 40 a4 00 00
	 *   0xa417: jmp 0xa420              ; eb 07
	 *   0xa420: sub rsp, 0x20           ; 48 83 ec 20
	 *   0xa424: jmp rax                 ; ff e0
	 *   0xa430: add rsp, 0x20; ret      ; 48 83 c4 20 c3
	 *   0xa440: add rsp, 0x20; ret      ; 48 83 c4 20 c3
	 */
	ut8 code[0x60];
	memset(code, 0x90, sizeof(code));
	const ut8 b0[] = { 0x85, 0xff, 0x74, 0x0c };
	const ut8 b1[] = { 0x48, 0xc7, 0xc0, 0x30, 0xa4, 0x00, 0x00, 0xeb, 0x13 };
	const ut8 b2[] = { 0x48, 0xc7, 0xc0, 0x40, 0xa4, 0x00, 0x00, 0xeb, 0x07 };
	const ut8 disp[] = { 0x48, 0x83, 0xec, 0x20, 0xff, 0xe0 };
	const ut8 epil[] = { 0x48, 0x83, 0xc4, 0x20, 0xc3 };
	memcpy(code + 0x00, b0, sizeof(b0));
	memcpy(code + 0x04, b1, sizeof(b1));
	memcpy(code + 0x10, b2, sizeof(b2));
	memcpy(code + 0x20, disp, sizeof(disp));
	memcpy(code + 0x30, epil, sizeof(epil));
	memcpy(code + 0x40, epil, sizeof(epil));

	RzCore *core = setup_mem_core("x86", 64, 0xa400, code, sizeof(code), true);
	mu_assert_notnull(core, "sp core");
	rz_core_analysis_fcn(core, 0xa400, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *t1 = rz_analysis_get_block_at(core->analysis, 0xa430);
	RzAnalysisBlock *t2 = rz_analysis_get_block_at(core->analysis, 0xa440);
	mu_assert_notnull(t1, "sp target 0xa430 created");
	mu_assert_notnull(t2, "sp target 0xa440 created");
	mu_assert_eq(t1->sp_entry, -0x20, "target 0xa430 inherits end-of-block sp (-0x20)");
	mu_assert_eq(t2->sp_entry, -0x20, "target 0xa440 inherits end-of-block sp (-0x20)");
	rz_core_free(core);

	/*
	 * 2. Pass ordering: opaque branch pruning must run BEFORE multi-block resolution
	 * so a dead branch with unknown rax does not block Strategy 1.
	 *   0xa500: xor ecx, ecx            ; 31 c9
	 *   0xa502: jz 0xa510               ; 74 0c (always taken -> live branch)
	 *   0xa504: mov rax, rbx            ; 48 89 d8 (dead branch with unknown rax)
	 *   0xa507: jmp 0xa520              ; eb 17
	 *   0xa510: mov rax, 0xa530         ; 48 c7 c0 30 a5 00 00
	 *   0xa517: jmp 0xa520              ; eb 07
	 *   0xa520: jmp rax                 ; ff e0 -> resolves to 0xa530 once dead arm pruned
	 *   0xa530: ret                     ; c3
	 */
	memset(code, 0x90, sizeof(code));
	const ut8 ord_b0[] = { 0x31, 0xc9, 0x74, 0x0c };
	const ut8 ord_dead[] = { 0x48, 0x89, 0xd8, 0xeb, 0x17 };
	const ut8 ord_live[] = { 0x48, 0xc7, 0xc0, 0x30, 0xa5, 0x00, 0x00, 0xeb, 0x07 };
	const ut8 ord_disp[] = { 0xff, 0xe0 };
	memcpy(code + 0x00, ord_b0, sizeof(ord_b0));
	memcpy(code + 0x04, ord_dead, sizeof(ord_dead));
	memcpy(code + 0x10, ord_live, sizeof(ord_live));
	memcpy(code + 0x20, ord_disp, sizeof(ord_disp));
	code[0x30] = 0xc3;

	core = setup_mem_core("x86", 64, 0xa500, code, sizeof(code), true);
	mu_assert_notnull(core, "pass order core");
	rz_core_analysis_fcn(core, 0xa500, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *ord_db = rz_analysis_get_block_at(core->analysis, 0xa520);
	mu_assert_notnull(ord_db, "pass order dispatch bb");
	mu_assert_eq(ord_db->jump, 0xa530, "opaque pruning unblocks multi-block indirect resolution");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xa530), "resolved target 0xa530");
	rz_core_free(core);

	/*
	 * 3. Direct Strategy 1 safety rejections:
	 *    - function entry block (bb->addr == fcn->addr)
	 *    - self-loop (bb->jump == bb->addr)
	 *    - switch predecessor (cand->switch_op->cases targets bb->addr)
	 */
	memset(code, 0x90, sizeof(code));
	const ut8 pred_mov[] = { 0x48, 0xc7, 0xc0, 0x30, 0xa6, 0x00, 0x00, 0xeb, 0x07 }; /* 0xa600: mov rax, 0xa630; jmp 0xa610 */
	const ut8 jmp_rax[] = { 0xff, 0xe0 }; /* 0xa610: jmp rax */
	memcpy(code + 0x00, pred_mov, sizeof(pred_mov));
	memcpy(code + 0x10, jmp_rax, sizeof(jmp_rax));
	code[0x30] = 0xc3;

	core = setup_mem_core("x86", 64, 0xa600, code, sizeof(code), true);
	mu_assert_notnull(core, "safety core");
	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "safety_fcn", 0xa600, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "safety fcn");
	RzAnalysisBlock *b_pred = rz_analysis_create_block(core->analysis, 0xa600, sizeof(pred_mov));
	RzAnalysisBlock *b_disp = rz_analysis_create_block(core->analysis, 0xa610, sizeof(jmp_rax));
	mu_assert_notnull(b_pred, "b_pred");
	mu_assert_notnull(b_disp, "b_disp");
	b_pred->ninstr = 2;
	rz_analysis_block_set_op_offset(b_pred, 0, 0);
	rz_analysis_block_set_op_offset(b_pred, 1, 7);
	b_pred->jump = 0xa610;
	b_disp->ninstr = 1;
	rz_analysis_block_set_op_offset(b_disp, 0, 0);
	rz_analysis_function_add_block(fcn, b_pred);
	rz_analysis_function_add_block(fcn, b_disp);

	RzAnalysisOp term = { 0 };
	rz_analysis_op_init(&term);
	mu_assert_true(rz_analysis_op(core->analysis, &term, 0xa610, jmp_rax, sizeof(jmp_rax),
			       RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_IL) > 0,
		"lift jmp rax");

	/* Baseline: valid single pred resolves to 0xa630 */
	RzVector targets;
	rz_vector_init(&targets, sizeof(ut64), NULL, NULL);
	mu_assert_true(rz_analysis_cfg_repair_resolve_indirect(core->analysis, fcn, b_disp, &term, &targets),
		"baseline Strategy 1 resolves");
	mu_assert_eq(rz_vector_len(&targets), 1, "baseline resolves 1 target");
	rz_vector_clear(&targets);

	/* Reject when bb->addr == fcn->addr */
	fcn->addr = 0xa610;
	mu_assert_false(rz_analysis_cfg_repair_resolve_indirect(core->analysis, fcn, b_disp, &term, &targets),
		"Strategy 1 rejects function entry block");
	fcn->addr = 0xa600;
	rz_vector_clear(&targets);

	/* Reject self-loop (bb->fail == bb->addr) */
	b_disp->fail = 0xa610;
	mu_assert_false(rz_analysis_cfg_repair_resolve_indirect(core->analysis, fcn, b_disp, &term, &targets),
		"Strategy 1 rejects self-loop block");
	b_disp->fail = UT64_MAX;
	rz_vector_clear(&targets);

	/* Reject when a switch_op predecessor targets bb->addr */
	b_pred->jump = UT64_MAX;
	rz_analysis_block_add_switch_case(b_pred, 0xa607, 0, 0xa610);
	mu_assert_false(rz_analysis_cfg_repair_resolve_indirect(core->analysis, fcn, b_disp, &term, &targets),
		"Strategy 1 rejects switch predecessor");

	rz_vector_fini(&targets);
	rz_analysis_op_fini(&term);
	rz_analysis_block_unref(b_pred);
	rz_analysis_block_unref(b_disp);
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_binary_select_ro_table_x64(void) {
	/*
	 * OLLVM/Rust indirect-branch obfuscation:
	 * 0xb000: lea rax, [rip + 0x79] -> 0xb080 (table[0])
	 * 0xb007: lea rdx, [rip + 0x76] -> 0xb084 (table[1])
	 * 0xb00e: cmp esi, ebp
	 * 0xb010: cmovz rdx, rax
	 * 0xb014: movsxd rax, dword [rdx]
	 * 0xb017: lea r14, [rip + 0x32] -> 0xb050 (base)
	 * 0xb01e: add rax, r14
	 * 0xb021: jmp rax
	 *
	 * Target 0 (0xb030): chained setnz + shl 4 using r14 from entry:
	 * 0xb030: xor r11d, r11d
	 * 0xb033: cmp rax, rcx
	 * 0xb036: setnz r11b
	 * 0xb03a: shl r11d, 2
	 * 0xb03e: lea r12, [rip + 0x43] -> 0xb088 (table2[0..1])
	 * 0xb045: movsxd rcx, dword [r12 + r11]
	 * 0xb049: add rcx, r14
	 * 0xb04c: jmp rcx
	 *
	 * Target 1 (0xb050): mov eax, 1; ret
	 * Target 2 (0xb060): mov eax, 2; ret
	 * Target 3 (0xb070): mov eax, 3; ret
	 */
	ut8 code[0xa0];
	memset(code, 0x90, sizeof(code));
	const ut8 blk0[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, /* 0xb000: lea rax, [rip+0x79] -> 0xb080 */
		0x48, 0x8d, 0x15, 0x76, 0x00, 0x00, 0x00, /* 0xb007: lea rdx, [rip+0x76] -> 0xb084 */
		0x39, 0xee, /* 0xb00e: cmp esi, ebp */
		0x48, 0x0f, 0x44, 0xd0, /* 0xb010: cmovz rdx, rax */
		0x48, 0x63, 0x02, /* 0xb014: movsxd rax, dword [rdx] */
		0x4c, 0x8d, 0x35, 0x32, 0x00, 0x00, 0x00, /* 0xb017: lea r14, [rip+0x32] -> 0xb050 */
		0x4c, 0x01, 0xf0, /* 0xb01e: add rax, r14 */
		0xff, 0xe0 /* 0xb021: jmp rax */
	};
	const ut8 blk1[] = {
		0x45, 0x31, 0xdb, /* 0xb030: xor r11d, r11d */
		0x48, 0x39, 0xc8, /* 0xb033: cmp rax, rcx */
		0x41, 0x0f, 0x95, 0xc3, /* 0xb036: setnz r11b */
		0x41, 0xc1, 0xe3, 0x02, /* 0xb03a: shl r11d, 2 */
		0x4c, 0x8d, 0x25, 0x43, 0x00, 0x00, 0x00, /* 0xb03e: lea r12, [rip+0x43] -> 0xb088 */
		0x4b, 0x63, 0x0c, 0x1c, /* 0xb045: movsxd rcx, dword [r12 + r11] */
		0x4c, 0x01, 0xf1, /* 0xb049: add rcx, r14 */
		0xff, 0xe1 /* 0xb04c: jmp rcx */
	};
	const ut8 ret1[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 ret2[] = { 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 ret3[] = { 0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, blk0, sizeof(blk0));
	memcpy(code + 0x30, blk1, sizeof(blk1));
	memcpy(code + 0x50, ret1, sizeof(ret1));
	memcpy(code + 0x60, ret2, sizeof(ret2));
	memcpy(code + 0x70, ret3, sizeof(ret3));
	/* Relative int32 offsets from base 0xb050 */
	rz_write_le32(code + 0x80, (ut32)(st32)(0xb030 - 0xb050)); /* -0x20 -> 0xb030 */
	rz_write_le32(code + 0x84, (ut32)(st32)(0xb050 - 0xb050)); /*  0x00 -> 0xb050 */
	rz_write_le32(code + 0x88, (ut32)(st32)(0xb060 - 0xb050)); /* +0x10 -> 0xb060 */
	rz_write_le32(code + 0x8c, (ut32)(st32)(0xb070 - 0xb050)); /* +0x20 -> 0xb070 */

	RzCore *core = setup_mem_core("x86", 64, 0xb000, code, sizeof(code), true);
	mu_assert_notnull(core, "binary-select core");
	rz_core_analysis_fcn(core, 0xb000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0xb000);
	mu_assert_notnull(b0, "entry cmovz bb");
	mu_assert_notnull(b0->switch_op, "entry cmovz switch_op created");
	mu_assert_eq(rz_pvector_len(b0->switch_op->cases), 2, "entry cmovz resolves 2 targets");

	RzAnalysisBlock *b1 = rz_analysis_get_block_at(core->analysis, 0xb030);
	mu_assert_notnull(b1, "chained setnz bb discovered");
	mu_assert_notnull(b1->switch_op, "chained setnz switch_op created");
	mu_assert_eq(rz_pvector_len(b1->switch_op->cases), 2, "chained setnz resolves 2 targets");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xb050), "target 0xb050 discovered");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xb060), "target 0xb060 discovered");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xb070), "target 0xb070 discovered");
	rz_core_free(core);

	/* Negative fail-closed test: corrupt one entry to unmapped target -> reject */
	rz_write_le32(code + 0x84, (ut32)(st32)0x12345678);
	core = setup_mem_core("x86", 64, 0xb000, code, sizeof(code), true);
	mu_assert_notnull(core, "corrupt binary-select core");
	rz_core_analysis_fcn(core, 0xb000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	b0 = rz_analysis_get_block_at(core->analysis, 0xb000);
	mu_assert_notnull(b0, "corrupt entry bb");
	mu_assert_null(b0->switch_op, "corrupt binary-select fails closed");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_fcn_invariant_after_call_and_merge_x64(void) {
	/*
	 * Callee-saved entry constant (r14 = 0xc060) survives both CALL and 2-pred merge:
	 * 0xc000: lea r14, [rip + 0x59] -> 0xc060
	 * 0xc007: test edi, edi
	 * 0xc009: jz 0xc014
	 * 0xc00b: call 0xc050; jmp 0xc020
	 * 0xc014: call 0xc050; jmp 0xc020
	 * 0xc020: lea rax, [rip+0x59] (0xc080); lea rdx, [rip+0x56] (0xc084)
	 *         test esi, esi; cmovz rdx, rax; movsxd rax, [rdx]; add rax, r14; jmp rax
	 */
	ut8 code[0xa0];
	memset(code, 0x90, sizeof(code));
	const ut8 entry[] = {
		0x4c, 0x8d, 0x35, 0x59, 0x00, 0x00, 0x00,
		0x85, 0xff,
		0x74, 0x09,
		0xe8, 0x40, 0x00, 0x00, 0x00,
		0xeb, 0x0e
	};
	const ut8 pred2_ok[] = {
		0xe8, 0x37, 0x00, 0x00, 0x00,
		0xeb, 0x05
	};
	const ut8 disp[] = {
		0x48, 0x8d, 0x05, 0x59, 0x00, 0x00, 0x00,
		0x48, 0x8d, 0x15, 0x56, 0x00, 0x00, 0x00,
		0x85, 0xf6,
		0x48, 0x0f, 0x44, 0xd0,
		0x48, 0x63, 0x02,
		0x4c, 0x01, 0xf0,
		0xff, 0xe0
	};
	const ut8 ret1[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 ret2[] = { 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, entry, sizeof(entry));
	memcpy(code + 0x14, pred2_ok, sizeof(pred2_ok));
	memcpy(code + 0x20, disp, sizeof(disp));
	code[0x50] = 0xc3;
	memcpy(code + 0x60, ret1, sizeof(ret1));
	memcpy(code + 0x70, ret2, sizeof(ret2));
	rz_write_le32(code + 0x80, 0);
	rz_write_le32(code + 0x84, 0x10);

	RzCore *core = setup_mem_core("x86", 64, 0xc000, code, sizeof(code), true);
	mu_assert_notnull(core, "invariant core");
	rz_core_analysis_fcn(core, 0xc000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *db = rz_analysis_get_block_at(core->analysis, 0xc020);
	mu_assert_notnull(db, "merge dispatch bb");
	mu_assert_notnull(db->switch_op, "invariant r14 resolves post-call merge switch_op");
	mu_assert_eq(rz_pvector_len(db->switch_op->cases), 2, "2 targets recovered via invariant r14");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xc060), "target 0xc060 discovered");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xc070), "target 0xc070 discovered");
	rz_core_free(core);

	/* Negative test: clobber r14 in pred2 -> r14 is NOT invariant -> must fail closed */
	const ut8 pred2_clobber[] = {
		0x49, 0x89, 0xce, /* mov r14, rcx */
		0xeb, 0x07 /* jmp 0xc020 */
	};
	memset(code + 0x14, 0x90, 0x0c);
	memcpy(code + 0x14, pred2_clobber, sizeof(pred2_clobber));
	core = setup_mem_core("x86", 64, 0xc000, code, sizeof(code), true);
	mu_assert_notnull(core, "clobbered invariant core");
	rz_core_analysis_fcn(core, 0xc000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	db = rz_analysis_get_block_at(core->analysis, 0xc020);
	mu_assert_notnull(db, "clobbered dispatch bb");
	mu_assert_null(db->switch_op, "clobbered r14 is not treated as invariant");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_multi_cmov_binary_select_x64(void) {
	/*
	 * Two chained cmovcc instructions selecting among 3 RO relative-table pointers:
	 * 0xc100: lea rax, [rip+0x79] (0xc180); lea rcx, [rip+0x76] (0xc184); lea rdx, [rip+0x73] (0xc188)
	 * 0xc115: test edi, edi; cmovz rax, rcx; test esi, esi; cmovnz rax, rdx
	 * 0xc121: movsxd rax, dword [rax]; lea r14, [rip+0x25] (0xc150); add rax, r14; jmp rax
	 */
	ut8 code[0xa0];
	memset(code, 0x90, sizeof(code));
	const ut8 blk[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00,
		0x48, 0x8d, 0x0d, 0x76, 0x00, 0x00, 0x00,
		0x48, 0x8d, 0x15, 0x73, 0x00, 0x00, 0x00,
		0x85, 0xff,
		0x48, 0x0f, 0x44, 0xc1,
		0x85, 0xf6,
		0x48, 0x0f, 0x45, 0xc2,
		0x48, 0x63, 0x00,
		0x4c, 0x8d, 0x35, 0x25, 0x00, 0x00, 0x00,
		0x4c, 0x01, 0xf0,
		0xff, 0xe0
	};
	const ut8 ret1[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 ret2[] = { 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 ret3[] = { 0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, blk, sizeof(blk));
	memcpy(code + 0x50, ret1, sizeof(ret1));
	memcpy(code + 0x60, ret2, sizeof(ret2));
	memcpy(code + 0x70, ret3, sizeof(ret3));
	rz_write_le32(code + 0x80, 0x00);
	rz_write_le32(code + 0x84, 0x10);
	rz_write_le32(code + 0x88, 0x20);

	RzCore *core = setup_mem_core("x86", 64, 0xc100, code, sizeof(code), true);
	mu_assert_notnull(core, "multi-cmov core");
	rz_core_analysis_fcn(core, 0xc100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0xc100);
	mu_assert_notnull(b0, "multi-cmov bb");
	mu_assert_notnull(b0->switch_op, "multi-cmov switch_op created");
	mu_assert_eq(rz_pvector_len(b0->switch_op->cases), 3, "multi-cmov resolves all 3 targets");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xc150), "target 0xc150");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xc160), "target 0xc160");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xc170), "target 0xc170");
	rz_core_free(core);

	/* Negative test: corrupt 3rd slot -> fails closed */
	rz_write_le32(code + 0x88, 0x12345678);
	core = setup_mem_core("x86", 64, 0xc100, code, sizeof(code), true);
	mu_assert_notnull(core, "corrupt multi-cmov core");
	rz_core_analysis_fcn(core, 0xc100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	b0 = rz_analysis_get_block_at(core->analysis, 0xc100);
	mu_assert_notnull(b0, "corrupt multi-cmov bb");
	mu_assert_null(b0->switch_op, "corrupt multi-cmov fails closed");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_small_domain_mba_switch_x64(void) {
	/*
	 * MBA-masked small-domain switch index with opaque-zero mod-2^32 addition and
	 * XOR-encoded RO delta table (unmatchable by legacy jmptbl.c):
	 * 0xc200: shr edx, 29
	 * 0xc203: mov ecx, 0x400d427a; xor ecx, 0x400d4279   ; ecx = 3
	 * 0xc20e: and edx, ecx                                ; 2 unknown bits -> {0..3}
	 * 0xc210: add edx, 0xca8107b5; add edx, 0x357ef84b    ; +0 mod 2^32
	 * 0xc21c: lea rcx, [rip + 0x5d]                       ; 0xc280
	 * 0xc223: movsxd rax, dword [rcx + rdx*4]
	 * 0xc227: add rax, rcx
	 * 0xc22a: xor rax, 0x5555
	 * 0xc230: jmp rax
	 */
	ut8 code[0xa0];
	memset(code, 0x90, sizeof(code));
	const ut8 blk[] = {
		0xc1, 0xea, 0x1d,
		0xb9, 0x7a, 0x42, 0x0d, 0x40,
		0x81, 0xf1, 0x79, 0x42, 0x0d, 0x40,
		0x21, 0xca,
		0x81, 0xc2, 0xb5, 0x07, 0x81, 0xca,
		0x81, 0xc2, 0x4b, 0xf8, 0x7e, 0x35,
		0x48, 0x8d, 0x0d, 0x5d, 0x00, 0x00, 0x00,
		0x48, 0x63, 0x04, 0x91,
		0x48, 0x01, 0xc8,
		0x48, 0x35, 0x55, 0x55, 0x00, 0x00,
		0xff, 0xe0
	};
	const ut8 ret1[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 ret2[] = { 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 ret3[] = { 0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 ret4[] = { 0xb8, 0x04, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, blk, sizeof(blk));
	memcpy(code + 0x40, ret1, sizeof(ret1));
	memcpy(code + 0x50, ret2, sizeof(ret2));
	memcpy(code + 0x60, ret3, sizeof(ret3));
	memcpy(code + 0x70, ret4, sizeof(ret4));
	rz_write_le32(code + 0x80, (ut32)(st32)((st64)(0xc240ULL ^ 0x5555ULL) - (st64)0xc280ULL));
	rz_write_le32(code + 0x84, (ut32)(st32)((st64)(0xc250ULL ^ 0x5555ULL) - (st64)0xc280ULL));
	rz_write_le32(code + 0x88, (ut32)(st32)((st64)(0xc260ULL ^ 0x5555ULL) - (st64)0xc280ULL));
	rz_write_le32(code + 0x8c, (ut32)(st32)((st64)(0xc270ULL ^ 0x5555ULL) - (st64)0xc280ULL));

	RzCore *core = setup_mem_core("x86", 64, 0xc200, code, sizeof(code), true);
	mu_assert_notnull(core, "small-domain mba core");
	rz_core_analysis_fcn(core, 0xc200, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0xc200);
	mu_assert_notnull(b0, "small-domain bb");
	mu_assert_notnull(b0->switch_op, "small-domain switch_op created");
	mu_assert_eq(rz_pvector_len(b0->switch_op->cases), 4, "small-domain recovers all 4 MBA targets");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xc240), "case 0");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xc250), "case 1");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xc260), "case 2");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xc270), "case 3");
	rz_core_free(core);

	/* Negative test: corrupt slot 3 -> fails closed */
	rz_write_le32(code + 0x8c, 0x12345678);
	core = setup_mem_core("x86", 64, 0xc200, code, sizeof(code), true);
	mu_assert_notnull(core, "corrupt small-domain core");
	rz_core_analysis_fcn(core, 0xc200, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	b0 = rz_analysis_get_block_at(core->analysis, 0xc200);
	mu_assert_notnull(b0, "corrupt small-domain bb");
	mu_assert_null(b0->switch_op, "corrupt small-domain fails closed");
	rz_core_free(core);

	/*
	 * Oversized legacy heuristic switch replacement:
	 * `and edx, 1` bounds index strictly to {0, 1}, while 4 valid deltas follow at 0xc380.
	 * cfg_repair replaces any oversized heuristic switch with the exact 2 proven targets
	 * and prunes unreachable decoy blocks.
	 */
	memset(code, 0x90, sizeof(code));
	const ut8 ov_blk[] = {
		0x83, 0xe2, 0x01, /* 0xc300: and edx, 1 */
		0x48, 0x8d, 0x0d, 0x76, 0x00, 0x00, 0x00, /* 0xc303: lea rcx, [rip + 0x76] -> 0xc380 */
		0x48, 0x63, 0x04, 0x91, /* 0xc30a: movsxd rax, dword [rcx + rdx*4] */
		0x48, 0x01, 0xc8, /* 0xc30e: add rax, rcx */
		0xff, 0xe0 /* 0xc311: jmp rax */
	};
	memcpy(code, ov_blk, sizeof(ov_blk));
	memcpy(code + 0x40, ret1, sizeof(ret1));
	memcpy(code + 0x50, ret2, sizeof(ret2));
	memcpy(code + 0x60, ret3, sizeof(ret3));
	memcpy(code + 0x70, ret4, sizeof(ret4));
	rz_write_le32(code + 0x80, (ut32)(st32)(0xc340 - 0xc380));
	rz_write_le32(code + 0x84, (ut32)(st32)(0xc350 - 0xc380));
	rz_write_le32(code + 0x88, (ut32)(st32)(0xc360 - 0xc380));
	rz_write_le32(code + 0x8c, (ut32)(st32)(0xc370 - 0xc380));

	core = setup_mem_core("x86", 64, 0xc300, code, sizeof(code), true);
	mu_assert_notnull(core, "override legacy switch core");
	rz_core_analysis_fcn(core, 0xc300, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	b0 = rz_analysis_get_block_at(core->analysis, 0xc300);
	mu_assert_notnull(b0, "override bb");
	mu_assert_notnull(b0->switch_op, "override switch_op created");
	mu_assert_eq(rz_pvector_len(b0->switch_op->cases), 2, "proven 2-case domain replaces heuristic switch");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xc340), "proven case 0 kept");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xc350), "proven case 1 kept");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0xc360), "unreachable decoy case 2 pruned");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0xc370), "unreachable decoy case 3 pruned");
	rz_core_free(core);
	mu_end;
}

static bool test_cfg_repair_stack_spill_and_simd_invariants_x64(void) {
	/*
	 * Positive test 1: Stack-spilled constant base [rsp+0x18] written in entry BB,
	 * surviving a diamond merge, an ABI call, and unlifted AVX2 SIMD ops (vpsrld/vmovaps).
	 * Layout @ 0xc400:
	 *   0xc400: sub rsp, 0x40                     (4)
	 *   0xc404: lea rax, [rip + 0x75] (-> 0xc480) (7)
	 *   0xc40b: mov qword [rsp + 0x18], rax       (5)
	 *   0xc410: vmovaps xmmword [rsp+0x20], xmm6  (6)
	 *   0xc416: test edi, edi                     (2)
	 *   0xc418: jz 0xc420                         (2)
	 *   0xc41a: call 0xc470 (helper)              (5)
	 *   0xc41f: nop                               (1)
	 *   0xc420: vpsrld xmm0, xmm1, 0x19           (5) ; unlifted AVX2 op
	 *   0xc425: mov r10, qword [rsp + 0x18]       (5) ; reload stack-spilled base
	 *   0xc42a: xor eax, eax                      (2)
	 *   0xc42c: test edi, edi                     (2)
	 *   0xc42e: setnz al                          (3)
	 *   0xc431: movsxd rax, dword [r10 + rax*4]   (4)
	 *   0xc435: add rax, r10                      (3)
	 *   0xc438: jmp rax                           (2) -> {0xc450, 0xc460}
	 *   0xc450: add rsp, 0x40; ret
	 *   0xc460: add rsp, 0x40; ret
	 *   0xc470: ret (callee)
	 *   0xc480: int32 deltas to 0xc450, 0xc460
	 */
	ut8 code[0x100];
	memset(code, 0x90, sizeof(code));
	const ut8 entry_and_merge[] = {
		0x48, 0x83, 0xec, 0x40, /* 0xc400: sub rsp, 0x40 */
		0x48, 0x8d, 0x05, 0x75, 0x00, 0x00, 0x00, /* 0xc404: lea rax, [0xc480] */
		0x48, 0x89, 0x44, 0x24, 0x18, /* 0xc40b: mov [rsp+0x18], rax */
		0xc5, 0xf8, 0x29, 0x74, 0x24, 0x20, /* 0xc410: vmovaps [rsp+0x20], xmm6 */
		0x85, 0xff, /* 0xc416: test edi, edi */
		0x74, 0x06, /* 0xc418: jz 0xc420 */
		0xe8, 0x51, 0x00, 0x00, 0x00, /* 0xc41a: call 0xc470 */
		0x90, /* 0xc41f: nop */
		0xc5, 0xf9, 0x72, 0xd1, 0x19, /* 0xc420: vpsrld xmm0, xmm1, 0x19 */
		0x4c, 0x8b, 0x54, 0x24, 0x18, /* 0xc425: mov r10, [rsp+0x18] */
		0x31, 0xc0, /* 0xc42a: xor eax, eax */
		0x85, 0xff, /* 0xc42c: test edi, edi */
		0x0f, 0x95, 0xc0, /* 0xc42e: setnz al */
		0x49, 0x63, 0x04, 0x82, /* 0xc431: movsxd rax, dword [r10+rax*4] */
		0x4c, 0x01, 0xd0, /* 0xc435: add rax, r10 */
		0xff, 0xe0 /* 0xc438: jmp rax */
	};
	const ut8 epi[] = { 0x48, 0x83, 0xc4, 0x40, 0xc3 };
	memcpy(code, entry_and_merge, sizeof(entry_and_merge));
	memcpy(code + 0x50, epi, sizeof(epi));
	memcpy(code + 0x60, epi, sizeof(epi));
	code[0x70] = 0xc3;
	rz_write_le32(code + 0x80, (ut32)(st32)(0xc450 - 0xc480));
	rz_write_le32(code + 0x84, (ut32)(st32)(0xc460 - 0xc480));

	RzCore *core = setup_mem_core("x86", 64, 0xc400, code, sizeof(code), true);
	mu_assert_notnull(core, "stack-spill core");
	rz_core_analysis_fcn(core, 0xc400, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *join_bb = rz_analysis_get_block_at(core->analysis, 0xc420);
	mu_assert_notnull(join_bb, "join bb exists");
	mu_assert_notnull(join_bb->switch_op, "stack-spill + AVX2 invariant resolves 2-way switch");
	mu_assert_eq(rz_pvector_len(join_bb->switch_op->cases), 2, "2 targets from stack spill");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xc450), "target 0xc450");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xc460), "target 0xc460");
	rz_core_free(core);

	/* Negative test: overwriting [rsp+0x18] in non-entry branch invalidates stack-spill invariant */
	const ut8 clobber[] = { 0x48, 0x89, 0x4c, 0x24, 0x18 }; /* mov [rsp+0x18], rcx */
	memcpy(code + 0x1a, clobber, sizeof(clobber));
	core = setup_mem_core("x86", 64, 0xc400, code, sizeof(code), true);
	mu_assert_notnull(core, "clobbered stack-spill core");
	rz_core_analysis_fcn(core, 0xc400, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	join_bb = rz_analysis_get_block_at(core->analysis, 0xc420);
	mu_assert_notnull(join_bb, "clobbered join bb");
	mu_assert_null(join_bb->switch_op, "overwritten stack spill must fail closed");
	rz_core_free(core);

	/* Positive test 2: rbp callee-saved constant base surviving call + diamond merge */
	memset(code, 0x90, sizeof(code));
	const ut8 rbp_test[] = {
		0x48, 0x8d, 0x2d, 0x79, 0x00, 0x00, 0x00, /* 0xc500: lea rbp, [0xc580] */
		0x85, 0xff, /* 0xc507: test edi, edi */
		0x74, 0x05, /* 0xc509: jz 0xc510 */
		0xe8, 0x60, 0x00, 0x00, 0x00, /* 0xc50b: call 0xc570 */
		0x31, 0xc0, /* 0xc510: xor eax, eax */
		0x85, 0xff, /* 0xc512: test edi, edi */
		0x0f, 0x95, 0xc0, /* 0xc514: setnz al */
		0x48, 0x63, 0x44, 0x85, 0x00, /* 0xc517: movsxd rax, dword [rbp+rax*4] */
		0x48, 0x01, 0xe8, /* 0xc51c: add rax, rbp */
		0xff, 0xe0 /* 0xc51f: jmp rax */
	};
	memcpy(code, rbp_test, sizeof(rbp_test));
	code[0x50] = 0xc3;
	code[0x60] = 0xc3;
	code[0x70] = 0xc3;
	rz_write_le32(code + 0x80, (ut32)(st32)(0xc550 - 0xc580));
	rz_write_le32(code + 0x84, (ut32)(st32)(0xc560 - 0xc580));
	core = setup_mem_core("x86", 64, 0xc500, code, sizeof(code), true);
	mu_assert_notnull(core, "rbp invariant core");
	rz_core_analysis_fcn(core, 0xc500, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *rbp_join = rz_analysis_get_block_at(core->analysis, 0xc510);
	mu_assert_notnull(rbp_join, "rbp join bb");
	mu_assert_notnull(rbp_join->switch_op, "rbp callee-saved invariant resolves switch");
	mu_assert_eq(rz_pvector_len(rbp_join->switch_op->cases), 2, "2 targets via rbp");
	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_cfg_repair_push_add_ret_x64);
	mu_run_test(test_cfg_repair_call_getpc_indirect_jmp_x64);
	mu_run_test(test_cfg_repair_opaque_and_non_opaque_cjmp_x64);
	mu_run_test(test_cfg_repair_disabled_by_default);
	mu_run_test(test_cfg_repair_arm64_adr_add_br);
	mu_run_test(test_cfg_repair_ro_mem_and_thunk);
	mu_run_test(test_cfg_repair_ucall_havoc_and_self_loop_x64);
	mu_run_test(test_cfg_repair_trampoline_folding_x86);
	mu_run_test(test_cfg_repair_arm64_tbz_opaque);
	mu_run_test(test_cfg_repair_shared_epilogue_not_rewritten);
	mu_run_test(test_cfg_repair_config_max_window_clamp);
	mu_run_test(test_cfg_repair_bin_sections_rebase_and_perms);
	mu_run_test(test_cfg_repair_multiblock_diamond_targets_x64);
	mu_run_test(test_cfg_repair_encrypted_jmptbl_x64);
	mu_run_test(test_cfg_repair_bounded_table_exclusive_bounds_x64);
	mu_run_test(test_cfg_repair_bounded_table_negative_conds_x64);
	mu_run_test(test_cfg_repair_strategy1_safety_and_sp_x64);
	mu_run_test(test_cfg_repair_binary_select_ro_table_x64);
	mu_run_test(test_cfg_repair_fcn_invariant_after_call_and_merge_x64);
	mu_run_test(test_cfg_repair_multi_cmov_binary_select_x64);
	mu_run_test(test_cfg_repair_small_domain_mba_switch_x64);
	mu_run_test(test_cfg_repair_stack_spill_and_simd_invariants_x64);
	return tests_passed != tests_run;
}

mu_main(all_tests)
