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
	 * Obfuscated XOR-encoded indirect branch table in RO memory:
	 * 0x8000: cmp edi, 2                      ; 83 ff 02
	 * 0x8003: ja 0x8050                       ; 77 4b
	 * 0x8005: lea rax, [rip + 0x54]           ; 48 8d 05 54 00 00 00  -> 0x8060
	 * 0x800c: mov rax, [rax + rdi*8]          ; 48 8b 04 f8
	 * 0x8010: xor rax, 0x5555                 ; 48 35 55 55 00 00
	 * 0x8016: jmp rax                         ; ff e0
	 * 0x8030: mov eax, 1; ret
	 * 0x8040: mov eax, 2; ret
	 * 0x8050: mov eax, 3; ret
	 * 0x8060: dq 0x8030^0x5555, 0x8040^0x5555, 0x8050^0x5555
	 */
	ut8 code[0x90];
	memset(code, 0x90, sizeof(code));
	const ut8 hdr[] = {
		0x83, 0xff, 0x02,
		0x77, 0x4b,
		0x48, 0x8d, 0x05, 0x54, 0x00, 0x00, 0x00,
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

	RzAnalysisBlock *db = rz_analysis_get_block_at(core->analysis, 0x8005);
	mu_assert_notnull(db, "dispatch bb");
	mu_assert_notnull(db->switch_op, "XOR jmptbl switch_op created");
	mu_assert_eq(rz_pvector_len(db->switch_op->cases), 3, "3 XOR-decoded targets recovered");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x8030), "case 0 bb");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x8040), "case 1 bb");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x8050), "case 2 bb");
	rz_core_free(core);

	/* Negative fail-closed test: corrupt entry 1 to unmapped address -> must reject entire table */
	rz_write_le64(code + 0x68, 0xdeadbeefULL ^ 0x5555ULL);
	core = setup_mem_core("x86", 64, 0x8000, code, sizeof(code), true);
	mu_assert_notnull(core, "corrupt jmptbl core");
	rz_core_analysis_fcn(core, 0x8000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	db = rz_analysis_get_block_at(core->analysis, 0x8005);
	mu_assert_notnull(db, "corrupt dispatch bb");
	mu_assert_null(db->switch_op, "corrupt table fails closed with no switch_op");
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
	mu_run_test(test_cfg_repair_multiblock_diamond_targets_x64);
	mu_run_test(test_cfg_repair_encrypted_jmptbl_x64);
	return tests_passed != tests_run;
}

mu_main(all_tests)
