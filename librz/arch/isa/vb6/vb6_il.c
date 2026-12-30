// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "vb6_il.h"
#include <rz_il/rz_il_opbuilder_begin.h>

#define VB6_ADDR_SIZE     32
#define VB6_SLOT_BYTES    4
#define VB6_SWITCH_MAX_IL 64

static const char *vb6_registers[] = {
	"esp",
	"ebp",
	"pr",
	"eax",
	NULL
};

RZ_IPI RZ_OWN RzAnalysisILConfig *vb6_il_config(RZ_BORROW RZ_NONNULL RzAnalysis *analysis) {
	rz_return_val_if_fail(analysis, NULL);
	RzAnalysisILConfig *cfg = rz_analysis_il_config_new(VB6_ADDR_SIZE, false, VB6_ADDR_SIZE);
	if (!cfg) {
		return NULL;
	}
	cfg->reg_bindings = vb6_registers;
	return cfg;
}

static RZ_OWN RzILOpBitVector *frame_addr(ut64 raw_off) {
	return ADD(VARG("ebp"), S32((st16)raw_off));
}

static RZ_OWN RzILOpBitVector *member_addr(ut64 raw_off) {
	return ADD(VARG("pr"), U32((ut16)raw_off));
}

static RZ_OWN RzILOpBitVector *fmem_addr(ut64 frame_off, ut64 mem_off) {
	return ADD(LOADW(32, frame_addr(frame_off)), U32((ut16)mem_off));
}

static RZ_OWN RzILOpEffect *push32(RZ_OWN RzILOpBitVector *val) {
	return SEQ2(
		SETG("esp", SUB(VARG("esp"), U32(VB6_SLOT_BYTES))),
		STOREW(VARG("esp"), val));
}

static RZ_OWN RzILOpEffect *push64(RZ_OWN RzILOpBitVector *val) {
	return SEQ2(
		SETG("esp", SUB(VARG("esp"), U32(VB6_SLOT_BYTES * 2))),
		STOREW(VARG("esp"), val));
}

static RZ_OWN RzILOpEffect *pop_store(RZ_OWN RzILOpBitVector *addr, ut32 width) {
	RzILOpEffect *st = width == 8
		? STORE(addr, UNSIGNED(8, VARL("v")))
		: STOREW(addr, width == 16 ? UNSIGNED(16, VARL("v")) : VARL("v"));
	return SEQ3(
		SETL("v", LOADW(32, VARG("esp"))),
		SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
		st);
}

static RZ_OWN RzILOpEffect *load_push(RZ_OWN RzILOpBitVector *addr, ut32 width, bool sign_ext) {
	RzILOpBitVector *val;
	if (width == 8) {
		val = UNSIGNED(32, LOAD(addr));
	} else if (width == 16) {
		RzILOpBitVector *w = LOADW(16, addr);
		val = sign_ext ? SIGNED(32, w) : UNSIGNED(32, w);
	} else {
		val = LOADW(32, addr);
	}
	return push32(val);
}

static RZ_OWN RzILOpBitVector *vb6_bool(RZ_OWN RzILOpBool *cond) {
	return ITE(cond, U32(UT32_MAX), U32(0));
}

typedef enum {
	VB6_BIN_ADD,
	VB6_BIN_SUB,
	VB6_BIN_MUL,
	VB6_BIN_DIV,
	VB6_BIN_MOD,
	VB6_BIN_AND,
	VB6_BIN_OR,
	VB6_BIN_XOR,
	VB6_BIN_EQV,
	VB6_BIN_IMP,
} Vb6BinOp;

static RZ_OWN RzILOpEffect *lift_binop(Vb6BinOp kind, ut32 width, bool is_signed) {
	RzILOpBitVector *lhs = width == 32 ? VARL("lhs") : UNSIGNED(width, VARL("lhs"));
	RzILOpBitVector *rhs = width == 32 ? VARL("rhs") : UNSIGNED(width, VARL("rhs"));
	RzILOpBitVector *res = NULL;
	switch (kind) {
	case VB6_BIN_ADD:
		res = ADD(lhs, rhs);
		break;
	case VB6_BIN_SUB:
		res = SUB(lhs, rhs);
		break;
	case VB6_BIN_MUL:
		res = MUL(lhs, rhs);
		break;
	case VB6_BIN_DIV:
		res = is_signed ? SDIV(lhs, rhs) : DIV(lhs, rhs);
		break;
	case VB6_BIN_MOD:
		res = is_signed ? SMOD(lhs, rhs) : MOD(lhs, rhs);
		break;
	case VB6_BIN_AND:
		res = LOGAND(lhs, rhs);
		break;
	case VB6_BIN_OR:
		res = LOGOR(lhs, rhs);
		break;
	case VB6_BIN_XOR:
		res = LOGXOR(lhs, rhs);
		break;
	case VB6_BIN_EQV:
		res = LOGNOT(LOGXOR(lhs, rhs));
		break;
	case VB6_BIN_IMP:
		res = LOGOR(LOGNOT(lhs), rhs);
		break;
	}
	if (width < 32) {
		res = is_signed ? SIGNED(32, res) : UNSIGNED(32, res);
	}
	return SEQ4(
		SETL("rhs", LOADW(32, VARG("esp"))),
		SETL("lhs", LOADW(32, ADD(VARG("esp"), U32(VB6_SLOT_BYTES)))),
		SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
		STOREW(VARG("esp"), res));
}

typedef enum {
	VB6_CMP_EQ,
	VB6_CMP_NE,
	VB6_CMP_LT,
	VB6_CMP_LE,
	VB6_CMP_GT,
	VB6_CMP_GE,
} Vb6CmpOp;

static RZ_OWN RzILOpEffect *lift_cmp(Vb6CmpOp kind, ut32 width, bool is_signed) {
	RzILOpBitVector *lhs = width == 32 ? VARL("lhs") : UNSIGNED(width, VARL("lhs"));
	RzILOpBitVector *rhs = width == 32 ? VARL("rhs") : UNSIGNED(width, VARL("rhs"));
	RzILOpBool *cond = NULL;
	switch (kind) {
	case VB6_CMP_EQ:
		cond = EQ(lhs, rhs);
		break;
	case VB6_CMP_NE:
		cond = NE(lhs, rhs);
		break;
	case VB6_CMP_LT:
		cond = is_signed ? SLT(lhs, rhs) : ULT(lhs, rhs);
		break;
	case VB6_CMP_LE:
		cond = is_signed ? SLE(lhs, rhs) : ULE(lhs, rhs);
		break;
	case VB6_CMP_GT:
		cond = is_signed ? SGT(lhs, rhs) : UGT(lhs, rhs);
		break;
	case VB6_CMP_GE:
		cond = is_signed ? SGE(lhs, rhs) : UGE(lhs, rhs);
		break;
	}
	return SEQ4(
		SETL("rhs", LOADW(32, VARG("esp"))),
		SETL("lhs", LOADW(32, ADD(VARG("esp"), U32(VB6_SLOT_BYTES)))),
		SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
		STOREW(VARG("esp"), vb6_bool(cond)));
}

static RZ_OWN RzILOpEffect *lift_switch(RZ_NONNULL const Vb6Instruction *insn, ut64 addr, bool is_gosub) {
	ut32 limit = RZ_MIN(insn->count, VB6_SWITCH_MAX_IL);
	RzILOpEffect *chain = NOP();
	for (int i = (int)limit - 1; i >= 0; i--) {
		ut64 target = vb6_branch_target(insn, 'L', rz_read_le16(insn->list + sizeof(ut16) * i));
		if (target == UT64_MAX) {
			continue;
		}
		RzILOpEffect *hit = is_gosub
			? SEQ3(
				  SETG("esp", SUB(VARG("esp"), U32(VB6_SLOT_BYTES))),
				  STOREW(VARG("esp"), U32((ut32)(addr + insn->size))),
				  JMP(U32((ut32)target)))
			: JMP(U32((ut32)target));
		chain = BRANCH(EQ(VARL("sel"), U32((ut32)(i + 1))), hit, chain);
	}
	return SEQ3(
		SETL("sel", LOADW(32, VARG("esp"))),
		SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
		chain);
}

static RZ_OWN RzILOpEffect *lift_exit_proc(RZ_OWN RzILOpBitVector *ret_val) {
	return SEQ4(
		SETG("eax", ret_val),
		SETL("ret", LOADW(32, VARG("esp"))),
		SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
		JMP(VARL("ret")));
}

typedef enum {
	IL_NOP = 0,
	IL_POP_DROP,
	IL_BRANCH,
	IL_BRANCH_COND,
	IL_GOSUB,
	IL_RETURN,
	IL_SWITCH,
	IL_EXIT_HRESULT,
	IL_EXIT_RETVAL,
	IL_IMP_CALL,
	IL_LIT_I2_BYTE,
	IL_LIT_I2,
	IL_LIT_I4,
	IL_LIT_CY,
	IL_LIT_CY4,
	IL_LIT_ZERO,
	IL_LIT_STR,
	IL_FLD_RF,
	IL_FLD,
	IL_FLD_ZERO,
	IL_FLD_PR,
	IL_FLD_PR_THIS,
	IL_FST,
	IL_FST_NOPOP,
	IL_ILD,
	IL_IST,
	IL_MEM_LD_RF,
	IL_MEM_LD_PR,
	IL_MEM_LD,
	IL_MEM_ST,
	IL_FMEM_LD_RF,
	IL_FMEM_LD_PR,
	IL_FMEM_LD,
	IL_FMEM_ST,
	IL_IMP_LD_RF,
	IL_IMP_LD_PR,
	IL_IMP_LD,
	IL_IMP_ST,
	IL_POP_AD_LD4,
	IL_BINOP,
	IL_CMP,
	IL_UMI,
	IL_ABS,
	IL_NOT,
	IL_CI2I4,
	IL_TRUNC8,
	IL_CBOOL,
} Vb6IlKind;

typedef struct {
	const char *name;
	ut8 kind;
	ut8 sub;
	ut8 width;
	bool flag;
} Vb6IlRule;

// Strictly sorted by ASCII strcmp order for O(log N) lookup in vb6_il_lift().
static const Vb6IlRule vb6_il_rules[] = {
	{ "AddI2", IL_BINOP, VB6_BIN_ADD, 16, true },
	{ "AddI4", IL_BINOP, VB6_BIN_ADD, 32, true },
	{ "AddUI1", IL_BINOP, VB6_BIN_ADD, 8, false },
	{ "AndI4", IL_BINOP, VB6_BIN_AND, 32, true },
	{ "AndUI1", IL_BINOP, VB6_BIN_AND, 8, false },
	{ "Branch", IL_BRANCH, 0, 0, false },
	{ "BranchF", IL_BRANCH_COND, 0, 0, true },
	{ "BranchT", IL_BRANCH_COND, 0, 0, false },
	{ "CBoolI4", IL_CBOOL, 0, 32, false },
	{ "CBoolUI1", IL_CBOOL, 0, 8, false },
	{ "CI2I4", IL_CI2I4, 0, 0, false },
	{ "CI2UI1", IL_TRUNC8, 0, 0, false },
	{ "CI4UI1", IL_TRUNC8, 0, 0, false },
	{ "CUI1I2", IL_TRUNC8, 0, 0, false },
	{ "CUI1I4", IL_TRUNC8, 0, 0, false },
	{ "End", IL_NOP, 0, 0, false },
	{ "EqI2", IL_CMP, VB6_CMP_EQ, 16, true },
	{ "EqI4", IL_CMP, VB6_CMP_EQ, 32, true },
	{ "EqvI4", IL_BINOP, VB6_BIN_EQV, 32, true },
	{ "EqvUI1", IL_BINOP, VB6_BIN_EQV, 8, false },
	{ "Error", IL_POP_DROP, 0, 0, false },
	{ "ExitProc", IL_EXIT_RETVAL, 0x88, 32, false },
	{ "ExitProcHresult", IL_EXIT_HRESULT, 0, 0, false },
	{ "ExitProcI2", IL_EXIT_RETVAL, 0x86, 16, true },
	{ "ExitProcStr", IL_EXIT_RETVAL, 0x88, 32, false },
	{ "ExitProcUI1", IL_EXIT_RETVAL, 0x86, 8, false },
	{ "FLdI2", IL_FLD, 0, 16, true },
	{ "FLdPr", IL_FLD_PR, 0, 0, false },
	{ "FLdPrThis", IL_FLD_PR_THIS, 0, 0, false },
	{ "FLdR4", IL_FLD, 0, 32, false },
	{ "FLdRfVar", IL_FLD_RF, 0, 0, false },
	{ "FLdUI1", IL_FLD, 0, 8, false },
	{ "FLdZeroAd", IL_FLD_ZERO, 0, 0, false },
	{ "FMemLdI2", IL_FMEM_LD, 0, 16, true },
	{ "FMemLdPr", IL_FMEM_LD_PR, 0, 0, false },
	{ "FMemLdR4", IL_FMEM_LD, 0, 32, false },
	{ "FMemLdRf", IL_FMEM_LD_RF, 0, 0, false },
	{ "FMemStI2", IL_FMEM_ST, 0, 16, false },
	{ "FMemStI4", IL_FMEM_ST, 0, 32, false },
	{ "FMemStStr", IL_FMEM_ST, 0, 32, false },
	{ "FMemStStrCopy", IL_FMEM_ST, 0, 32, false },
	{ "FStAdFunc", IL_FST, 0, 32, false },
	{ "FStAdFuncNoPop", IL_FST_NOPOP, 0, 0, false },
	{ "FStI2", IL_FST, 0, 16, false },
	{ "FStR4", IL_FST, 0, 32, false },
	{ "FStStr", IL_FST, 0, 32, false },
	{ "FStStrCopy", IL_FST, 0, 32, false },
	{ "FStStrNoPop", IL_FST_NOPOP, 0, 0, false },
	{ "FStUI1", IL_FST, 0, 8, false },
	{ "FnAbsI2", IL_ABS, 0, 16, false },
	{ "FnAbsI4", IL_ABS, 0, 32, false },
	{ "GeI2", IL_CMP, VB6_CMP_GE, 16, true },
	{ "GeI4", IL_CMP, VB6_CMP_GE, 32, true },
	{ "GeUI1", IL_CMP, VB6_CMP_GE, 8, false },
	{ "Gosub", IL_GOSUB, 0, 0, false },
	{ "GtI2", IL_CMP, VB6_CMP_GT, 16, true },
	{ "GtI4", IL_CMP, VB6_CMP_GT, 32, true },
	{ "GtUI1", IL_CMP, VB6_CMP_GT, 8, false },
	{ "IDvI2", IL_BINOP, VB6_BIN_DIV, 16, true },
	{ "IDvI4", IL_BINOP, VB6_BIN_DIV, 32, true },
	{ "IDvUI1", IL_BINOP, VB6_BIN_DIV, 8, false },
	{ "ILdI2", IL_ILD, 0, 16, true },
	{ "ILdI4", IL_ILD, 0, 32, false },
	{ "ILdRf", IL_FLD, 0, 32, false },
	{ "IStI2", IL_IST, 0, 16, false },
	{ "IStI4", IL_IST, 0, 32, false },
	{ "ImpAdCallCbFrame", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallCy", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallFPR4", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallHresult", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallI2", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallI4", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallNonVirt", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallR4", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallR8", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallUI1", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdLdI2", IL_IMP_LD, 0, 16, true },
	{ "ImpAdLdI4", IL_IMP_LD, 0, 32, false },
	{ "ImpAdLdPr", IL_IMP_LD_PR, 0, 0, false },
	{ "ImpAdLdRf", IL_IMP_LD_RF, 0, 0, false },
	{ "ImpAdStI2", IL_IMP_ST, 0, 16, false },
	{ "ImpAdStR4", IL_IMP_ST, 0, 32, false },
	{ "ImpI4", IL_BINOP, VB6_BIN_IMP, 32, true },
	{ "ImpUI1", IL_BINOP, VB6_BIN_IMP, 8, false },
	{ "LargeBos", IL_NOP, 0, 0, false },
	{ "LeI2", IL_CMP, VB6_CMP_LE, 16, true },
	{ "LeI4", IL_CMP, VB6_CMP_LE, 32, true },
	{ "LeUI1", IL_CMP, VB6_CMP_LE, 8, false },
	{ "LitCy", IL_LIT_CY, 0, 0, false },
	{ "LitCy4", IL_LIT_CY4, 0, 0, false },
	{ "LitI2", IL_LIT_I2, 0, 0, false },
	{ "LitI2_Byte", IL_LIT_I2_BYTE, 0, 0, false },
	{ "LitI4", IL_LIT_I4, 0, 0, false },
	{ "LitNothing", IL_LIT_ZERO, 0, 0, false },
	{ "LitStr", IL_LIT_STR, 0, 0, false },
	{ "LtI2", IL_CMP, VB6_CMP_LT, 16, true },
	{ "LtI4", IL_CMP, VB6_CMP_LT, 32, true },
	{ "LtUI1", IL_CMP, VB6_CMP_LT, 8, false },
	{ "MemLdI2", IL_MEM_LD, 0, 16, false },
	{ "MemLdPr", IL_MEM_LD_PR, 0, 0, false },
	{ "MemLdRfVar", IL_MEM_LD_RF, 0, 0, false },
	{ "MemLdStr", IL_MEM_LD, 0, 32, false },
	{ "MemStI2", IL_MEM_ST, 0, 16, false },
	{ "MemStI4", IL_MEM_ST, 0, 32, false },
	{ "MemStStr", IL_MEM_ST, 0, 32, false },
	{ "MemStStrCopy", IL_MEM_ST, 0, 32, false },
	{ "ModI2", IL_BINOP, VB6_BIN_MOD, 16, true },
	{ "ModI4", IL_BINOP, VB6_BIN_MOD, 32, true },
	{ "ModUI1", IL_BINOP, VB6_BIN_MOD, 8, false },
	{ "MulI2", IL_BINOP, VB6_BIN_MUL, 16, true },
	{ "MulI4", IL_BINOP, VB6_BIN_MUL, 32, true },
	{ "MulUI1", IL_BINOP, VB6_BIN_MUL, 8, false },
	{ "NeI2", IL_CMP, VB6_CMP_NE, 16, true },
	{ "NeI4", IL_CMP, VB6_CMP_NE, 32, true },
	{ "NeUI1", IL_CMP, VB6_CMP_NE, 8, false },
	{ "NotI4", IL_NOT, 0, 32, false },
	{ "NotUI1", IL_NOT, 0, 8, false },
	{ "OnGosub", IL_SWITCH, 0, 0, true },
	{ "OnGoto", IL_SWITCH, 0, 0, false },
	{ "OrI2", IL_BINOP, VB6_BIN_OR, 16, true },
	{ "OrI4", IL_BINOP, VB6_BIN_OR, 32, true },
	{ "PopAd", IL_POP_DROP, 0, 0, false },
	{ "PopAdLd4", IL_POP_AD_LD4, 0, 0, false },
	{ "Return", IL_RETURN, 0, 0, false },
	{ "Stop", IL_NOP, 0, 0, false },
	{ "SubI2", IL_BINOP, VB6_BIN_SUB, 16, true },
	{ "SubI4", IL_BINOP, VB6_BIN_SUB, 32, true },
	{ "SubUI1", IL_BINOP, VB6_BIN_SUB, 8, false },
	{ "UMiI2", IL_UMI, 0, 16, false },
	{ "UMiI4", IL_UMI, 0, 32, false },
	{ "XorI4", IL_BINOP, VB6_BIN_XOR, 32, true },
};

static const Vb6IlRule *find_il_rule(RZ_NONNULL const char *name) {
	ut8 first = (ut8)name[0];
	size_t lo = 0;
	size_t hi = RZ_ARRAY_SIZE(vb6_il_rules);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		const char *cur = vb6_il_rules[mid].name;
		int cmp = (int)(ut8)cur[0] - (int)first;
		if (!cmp) {
			cmp = strcmp(cur, name);
		}
		if (!cmp) {
			return &vb6_il_rules[mid];
		}
		if (cmp < 0) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	return NULL;
}

/**
 * \brief Lift a decoded VB6 P-code instruction into an RzIL effect.
 *
 * Returns NULL for high-level COM/Variant/runtime opcodes without a direct
 * register/stack/memory semantics model.
 */
RZ_IPI RZ_OWN RzILOpEffect *vb6_il_lift(RZ_NONNULL const Vb6Instruction *insn, ut64 addr) {
	rz_return_val_if_fail(insn && insn->opcode && insn->opcode->name, NULL);
	const Vb6IlRule *rule = find_il_rule(insn->opcode->name);
	if (!rule) {
		return NULL;
	}
	switch ((Vb6IlKind)rule->kind) {
	case IL_NOP:
		return NOP();
	case IL_POP_DROP:
		return SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES)));
	case IL_BRANCH: {
		ut64 target = vb6_branch_target(insn, 'l', (ut16)insn->args[0]);
		return target != UT64_MAX ? JMP(U32((ut32)target)) : NULL;
	}
	case IL_BRANCH_COND: {
		ut64 target = vb6_branch_target(insn, 'l', (ut16)insn->args[0]);
		if (target == UT64_MAX) {
			return NULL;
		}
		RzILOpBool *cond = rule->flag
			? IS_ZERO(UNSIGNED(16, VARL("c")))
			: NON_ZERO(UNSIGNED(16, VARL("c")));
		return SEQ3(
			SETL("c", LOADW(32, VARG("esp"))),
			SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
			BRANCH(cond, JMP(U32((ut32)target)), NOP()));
	}
	case IL_GOSUB: {
		ut64 target = vb6_branch_target(insn, 'l', (ut16)insn->args[0]);
		if (target == UT64_MAX) {
			return NULL;
		}
		return SEQ3(
			SETG("esp", SUB(VARG("esp"), U32(VB6_SLOT_BYTES))),
			STOREW(VARG("esp"), U32((ut32)(addr + insn->size))),
			JMP(U32((ut32)target)));
	}
	case IL_RETURN:
		return SEQ3(
			SETL("ret", LOADW(32, VARG("esp"))),
			SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
			JMP(VARL("ret")));
	case IL_SWITCH:
		return lift_switch(insn, addr, rule->flag);
	case IL_EXIT_HRESULT:
		return lift_exit_proc(U32(0));
	case IL_EXIT_RETVAL: {
		RzILOpBitVector *slot = SUB(VARG("ebp"), U32(rule->sub));
		RzILOpBitVector *val = rule->width == 8
			? UNSIGNED(32, LOAD(slot))
			: (rule->width == 16 ? SIGNED(32, LOADW(16, slot)) : LOADW(32, slot));
		return lift_exit_proc(val);
	}
	case IL_IMP_CALL:
		if (insn->callee == UT64_MAX) {
			return NULL;
		}
		return SEQ3(
			SETG("esp", SUB(VARG("esp"), U32(VB6_SLOT_BYTES))),
			STOREW(VARG("esp"), U32((ut32)(addr + insn->size))),
			JMP(U32((ut32)insn->callee)));
	case IL_LIT_I2_BYTE:
		return push32(S32((st8)insn->args[0]));
	case IL_LIT_I2:
		return push32(S32((st16)insn->args[0]));
	case IL_LIT_I4:
		return push32(U32((ut32)insn->args[0]));
	case IL_LIT_CY:
		return push64(U64(insn->args[0]));
	case IL_LIT_CY4:
		return push64(S64((st32)insn->args[0]));
	case IL_LIT_ZERO:
		return push32(U32(0));
	case IL_LIT_STR:
		return push32(U32(insn->ptr != UT64_MAX ? (ut32)insn->ptr : 0));
	case IL_FLD_RF:
		return push32(frame_addr(insn->args[0]));
	case IL_FLD:
		return load_push(frame_addr(insn->args[0]), rule->width, rule->flag);
	case IL_FLD_ZERO:
		return SEQ4(
			SETL("a", frame_addr(insn->args[0])),
			SETL("v", LOADW(32, VARL("a"))),
			STOREW(VARL("a"), U32(0)),
			push32(VARL("v")));
	case IL_FLD_PR:
		return SETG("pr", LOADW(32, frame_addr(insn->args[0])));
	case IL_FLD_PR_THIS:
		return SETG("pr", LOADW(32, ADD(VARG("ebp"), U32(8))));
	case IL_FST:
		return pop_store(frame_addr(insn->args[0]), rule->width);
	case IL_FST_NOPOP:
		return STOREW(frame_addr(insn->args[0]), LOADW(32, VARG("esp")));
	case IL_ILD:
		return load_push(LOADW(32, frame_addr(insn->args[0])), rule->width, rule->flag);
	case IL_IST:
		return pop_store(LOADW(32, frame_addr(insn->args[0])), rule->width);
	case IL_MEM_LD_RF:
		return push32(member_addr(insn->args[0]));
	case IL_MEM_LD_PR:
		return SETG("pr", LOADW(32, member_addr(insn->args[0])));
	case IL_MEM_LD:
		return load_push(member_addr(insn->args[0]), rule->width, rule->flag);
	case IL_MEM_ST:
		return pop_store(member_addr(insn->args[0]), rule->width);
	case IL_FMEM_LD_RF:
		return push32(fmem_addr(insn->args[0], insn->args[1]));
	case IL_FMEM_LD_PR:
		return SETG("pr", LOADW(32, fmem_addr(insn->args[0], insn->args[1])));
	case IL_FMEM_LD:
		return load_push(fmem_addr(insn->args[0], insn->args[1]), rule->width, rule->flag);
	case IL_FMEM_ST:
		return pop_store(fmem_addr(insn->args[0], insn->args[1]), rule->width);
	case IL_IMP_LD_RF:
		return insn->ptr != UT64_MAX ? push32(U32((ut32)insn->ptr)) : NULL;
	case IL_IMP_LD_PR:
		return insn->ptr != UT64_MAX ? SETG("pr", U32((ut32)insn->ptr)) : NULL;
	case IL_IMP_LD:
		return insn->ptr != UT64_MAX ? load_push(U32((ut32)insn->ptr), rule->width, rule->flag) : NULL;
	case IL_IMP_ST:
		return insn->ptr != UT64_MAX ? pop_store(U32((ut32)insn->ptr), rule->width) : NULL;
	case IL_POP_AD_LD4:
		return STOREW(VARG("esp"), LOADW(32, LOADW(32, VARG("esp"))));
	case IL_BINOP:
		return lift_binop((Vb6BinOp)rule->sub, rule->width, rule->flag);
	case IL_CMP:
		return lift_cmp((Vb6CmpOp)rule->sub, rule->width, rule->flag);
	case IL_UMI:
		return rule->width == 16
			? STOREW(VARG("esp"), SIGNED(32, NEG(UNSIGNED(16, LOADW(32, VARG("esp"))))))
			: STOREW(VARG("esp"), NEG(LOADW(32, VARG("esp"))));
	case IL_ABS:
		return rule->width == 16
			? SEQ2(
				  SETL("v", UNSIGNED(16, LOADW(32, VARG("esp")))),
				  STOREW(VARG("esp"), SIGNED(32, ITE(SLT(VARL("v"), S16(0)), NEG(VARL("v")), VARL("v")))))
			: SEQ2(
				  SETL("v", LOADW(32, VARG("esp"))),
				  STOREW(VARG("esp"), ITE(SLT(VARL("v"), S32(0)), NEG(VARL("v")), VARL("v"))));
	case IL_NOT:
		return rule->width == 8
			? STOREW(VARG("esp"), UNSIGNED(32, LOGNOT(UNSIGNED(8, LOADW(32, VARG("esp"))))))
			: STOREW(VARG("esp"), LOGNOT(LOADW(32, VARG("esp"))));
	case IL_CI2I4:
		return STOREW(VARG("esp"), SIGNED(32, UNSIGNED(16, LOADW(32, VARG("esp")))));
	case IL_TRUNC8:
		return STOREW(VARG("esp"), UNSIGNED(32, UNSIGNED(8, LOADW(32, VARG("esp")))));
	case IL_CBOOL:
		return STOREW(VARG("esp"),
			vb6_bool(NON_ZERO(rule->width == 8 ? UNSIGNED(8, LOADW(32, VARG("esp"))) : LOADW(32, VARG("esp")))));
	}
	return NULL;
}

#include <rz_il/rz_il_opbuilder_end.h>
