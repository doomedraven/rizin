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

/**
 * \brief Lift a decoded VB6 P-code instruction into an RzIL effect.
 *
 * Returns NULL for high-level COM/Variant/runtime opcodes without a direct
 * register/stack/memory semantics model.
 */
RZ_IPI RZ_OWN RzILOpEffect *vb6_il_lift(RZ_NONNULL const Vb6Instruction *insn, ut64 addr) {
	rz_return_val_if_fail(insn && insn->opcode && insn->opcode->name, NULL);
	const char *name = insn->opcode->name;

	// Statement boundary and traps.
	if (RZ_STR_EQ(name, "LargeBos") || RZ_STR_EQ(name, "End") || RZ_STR_EQ(name, "Stop")) {
		return NOP();
	}
	if (RZ_STR_EQ(name, "Error")) {
		return SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES)));
	}

	// Control flow.
	if (RZ_STR_EQ(name, "Branch")) {
		ut64 target = vb6_branch_target(insn, 'l', (ut16)insn->args[0]);
		return target != UT64_MAX ? JMP(U32((ut32)target)) : NULL;
	}
	if (RZ_STR_EQ(name, "BranchF") || RZ_STR_EQ(name, "BranchT")) {
		ut64 target = vb6_branch_target(insn, 'l', (ut16)insn->args[0]);
		if (target == UT64_MAX) {
			return NULL;
		}
		bool on_false = RZ_STR_EQ(name, "BranchF");
		RzILOpBool *cond = on_false
			? IS_ZERO(UNSIGNED(16, VARL("c")))
			: NON_ZERO(UNSIGNED(16, VARL("c")));
		return SEQ3(
			SETL("c", LOADW(32, VARG("esp"))),
			SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
			BRANCH(cond, JMP(U32((ut32)target)), NOP()));
	}
	if (RZ_STR_EQ(name, "Gosub")) {
		ut64 target = vb6_branch_target(insn, 'l', (ut16)insn->args[0]);
		if (target == UT64_MAX) {
			return NULL;
		}
		return SEQ3(
			SETG("esp", SUB(VARG("esp"), U32(VB6_SLOT_BYTES))),
			STOREW(VARG("esp"), U32((ut32)(addr + insn->size))),
			JMP(U32((ut32)target)));
	}
	if (RZ_STR_EQ(name, "Return")) {
		return SEQ3(
			SETL("ret", LOADW(32, VARG("esp"))),
			SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
			JMP(VARL("ret")));
	}
	if (RZ_STR_EQ(name, "OnGoto") || RZ_STR_EQ(name, "OnGosub")) {
		return lift_switch(insn, addr, RZ_STR_EQ(name, "OnGosub"));
	}
	if (RZ_STR_EQ(name, "ExitProcHresult")) {
		return lift_exit_proc(U32(0));
	}
	if (RZ_STR_EQ(name, "ExitProc") || RZ_STR_EQ(name, "ExitProcStr")) {
		return lift_exit_proc(LOADW(32, SUB(VARG("ebp"), U32(0x88))));
	}
	if (RZ_STR_EQ(name, "ExitProcI2")) {
		return lift_exit_proc(SIGNED(32, LOADW(16, SUB(VARG("ebp"), U32(0x86)))));
	}
	if (RZ_STR_EQ(name, "ExitProcUI1")) {
		return lift_exit_proc(UNSIGNED(32, LOAD(SUB(VARG("ebp"), U32(0x86)))));
	}
	if (rz_str_startswith(name, "ImpAdCall") && insn->callee != UT64_MAX) {
		return SEQ3(
			SETG("esp", SUB(VARG("esp"), U32(VB6_SLOT_BYTES))),
			STOREW(VARG("esp"), U32((ut32)(addr + insn->size))),
			JMP(U32((ut32)insn->callee)));
	}

	// Literals.
	if (RZ_STR_EQ(name, "LitI2_Byte")) {
		return push32(S32((st8)insn->args[0]));
	}
	if (RZ_STR_EQ(name, "LitI2")) {
		return push32(S32((st16)insn->args[0]));
	}
	if (RZ_STR_EQ(name, "LitI4")) {
		return push32(U32((ut32)insn->args[0]));
	}
	if (RZ_STR_EQ(name, "LitCy")) {
		return push64(U64(insn->args[0]));
	}
	if (RZ_STR_EQ(name, "LitCy4")) {
		return push64(S64((st32)insn->args[0]));
	}
	if (RZ_STR_EQ(name, "LitNothing")) {
		return push32(U32(0));
	}
	if (RZ_STR_EQ(name, "LitStr")) {
		return push32(U32(insn->ptr != UT64_MAX ? (ut32)insn->ptr : 0));
	}

	// Frame / indirect / member / constant-pool loads and stores.
	if (RZ_STR_EQ(name, "FLdRfVar")) {
		return push32(frame_addr(insn->args[0]));
	}
	if (RZ_STR_EQ(name, "FLdUI1")) {
		return load_push(frame_addr(insn->args[0]), 8, false);
	}
	if (RZ_STR_EQ(name, "FLdI2")) {
		return load_push(frame_addr(insn->args[0]), 16, true);
	}
	if (RZ_STR_EQ(name, "ILdRf") || RZ_STR_EQ(name, "FLdR4")) {
		return load_push(frame_addr(insn->args[0]), 32, false);
	}
	if (RZ_STR_EQ(name, "FLdZeroAd")) {
		return SEQ4(
			SETL("a", frame_addr(insn->args[0])),
			SETL("v", LOADW(32, VARL("a"))),
			STOREW(VARL("a"), U32(0)),
			push32(VARL("v")));
	}
	if (RZ_STR_EQ(name, "FLdPr")) {
		return SETG("pr", LOADW(32, frame_addr(insn->args[0])));
	}
	if (RZ_STR_EQ(name, "FLdPrThis")) {
		return SETG("pr", LOADW(32, ADD(VARG("ebp"), U32(8))));
	}
	if (RZ_STR_EQ(name, "FStUI1")) {
		return pop_store(frame_addr(insn->args[0]), 8);
	}
	if (RZ_STR_EQ(name, "FStI2")) {
		return pop_store(frame_addr(insn->args[0]), 16);
	}
	if (RZ_STR_EQ(name, "FStR4") || RZ_STR_EQ(name, "FStStr") ||
		RZ_STR_EQ(name, "FStStrCopy") || RZ_STR_EQ(name, "FStAdFunc")) {
		return pop_store(frame_addr(insn->args[0]), 32);
	}
	if (RZ_STR_EQ(name, "FStStrNoPop") || RZ_STR_EQ(name, "FStAdFuncNoPop")) {
		return STOREW(frame_addr(insn->args[0]), LOADW(32, VARG("esp")));
	}
	if (RZ_STR_EQ(name, "ILdI2")) {
		return load_push(LOADW(32, frame_addr(insn->args[0])), 16, true);
	}
	if (RZ_STR_EQ(name, "ILdI4")) {
		return load_push(LOADW(32, frame_addr(insn->args[0])), 32, false);
	}
	if (RZ_STR_EQ(name, "IStI2")) {
		return pop_store(LOADW(32, frame_addr(insn->args[0])), 16);
	}
	if (RZ_STR_EQ(name, "IStI4")) {
		return pop_store(LOADW(32, frame_addr(insn->args[0])), 32);
	}
	if (RZ_STR_EQ(name, "MemLdRfVar")) {
		return push32(member_addr(insn->args[0]));
	}
	if (RZ_STR_EQ(name, "MemLdPr")) {
		return SETG("pr", LOADW(32, member_addr(insn->args[0])));
	}
	if (RZ_STR_EQ(name, "MemLdI2")) {
		return load_push(member_addr(insn->args[0]), 16, false);
	}
	if (RZ_STR_EQ(name, "MemLdStr")) {
		return load_push(member_addr(insn->args[0]), 32, false);
	}
	if (RZ_STR_EQ(name, "MemStI2")) {
		return pop_store(member_addr(insn->args[0]), 16);
	}
	if (RZ_STR_EQ(name, "MemStI4") || RZ_STR_EQ(name, "MemStStr") || RZ_STR_EQ(name, "MemStStrCopy")) {
		return pop_store(member_addr(insn->args[0]), 32);
	}
	if (RZ_STR_EQ(name, "FMemLdRf")) {
		return push32(fmem_addr(insn->args[0], insn->args[1]));
	}
	if (RZ_STR_EQ(name, "FMemLdPr")) {
		return SETG("pr", LOADW(32, fmem_addr(insn->args[0], insn->args[1])));
	}
	if (RZ_STR_EQ(name, "FMemLdI2")) {
		return load_push(fmem_addr(insn->args[0], insn->args[1]), 16, true);
	}
	if (RZ_STR_EQ(name, "FMemLdR4")) {
		return load_push(fmem_addr(insn->args[0], insn->args[1]), 32, false);
	}
	if (RZ_STR_EQ(name, "FMemStI2")) {
		return pop_store(fmem_addr(insn->args[0], insn->args[1]), 16);
	}
	if (RZ_STR_EQ(name, "FMemStI4") || RZ_STR_EQ(name, "FMemStStr") || RZ_STR_EQ(name, "FMemStStrCopy")) {
		return pop_store(fmem_addr(insn->args[0], insn->args[1]), 32);
	}
	if (insn->ptr != UT64_MAX) {
		if (RZ_STR_EQ(name, "ImpAdLdRf")) {
			return push32(U32((ut32)insn->ptr));
		}
		if (RZ_STR_EQ(name, "ImpAdLdPr")) {
			return SETG("pr", U32((ut32)insn->ptr));
		}
		if (RZ_STR_EQ(name, "ImpAdLdI2")) {
			return load_push(U32((ut32)insn->ptr), 16, true);
		}
		if (RZ_STR_EQ(name, "ImpAdLdI4")) {
			return load_push(U32((ut32)insn->ptr), 32, false);
		}
		if (RZ_STR_EQ(name, "ImpAdStI2")) {
			return pop_store(U32((ut32)insn->ptr), 16);
		}
		if (RZ_STR_EQ(name, "ImpAdStR4")) {
			return pop_store(U32((ut32)insn->ptr), 32);
		}
	}
	if (RZ_STR_EQ(name, "PopAd")) {
		return SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES)));
	}
	if (RZ_STR_EQ(name, "PopAdLd4")) {
		return STOREW(VARG("esp"), LOADW(32, LOADW(32, VARG("esp"))));
	}

	// Integer arithmetic and bitwise operations.
	if (RZ_STR_EQ(name, "AddUI1")) {
		return lift_binop(VB6_BIN_ADD, 8, false);
	}
	if (RZ_STR_EQ(name, "AddI2")) {
		return lift_binop(VB6_BIN_ADD, 16, true);
	}
	if (RZ_STR_EQ(name, "AddI4")) {
		return lift_binop(VB6_BIN_ADD, 32, true);
	}
	if (RZ_STR_EQ(name, "SubUI1")) {
		return lift_binop(VB6_BIN_SUB, 8, false);
	}
	if (RZ_STR_EQ(name, "SubI2")) {
		return lift_binop(VB6_BIN_SUB, 16, true);
	}
	if (RZ_STR_EQ(name, "SubI4")) {
		return lift_binop(VB6_BIN_SUB, 32, true);
	}
	if (RZ_STR_EQ(name, "MulUI1")) {
		return lift_binop(VB6_BIN_MUL, 8, false);
	}
	if (RZ_STR_EQ(name, "MulI2")) {
		return lift_binop(VB6_BIN_MUL, 16, true);
	}
	if (RZ_STR_EQ(name, "MulI4")) {
		return lift_binop(VB6_BIN_MUL, 32, true);
	}
	if (RZ_STR_EQ(name, "IDvUI1")) {
		return lift_binop(VB6_BIN_DIV, 8, false);
	}
	if (RZ_STR_EQ(name, "IDvI2")) {
		return lift_binop(VB6_BIN_DIV, 16, true);
	}
	if (RZ_STR_EQ(name, "IDvI4")) {
		return lift_binop(VB6_BIN_DIV, 32, true);
	}
	if (RZ_STR_EQ(name, "ModUI1")) {
		return lift_binop(VB6_BIN_MOD, 8, false);
	}
	if (RZ_STR_EQ(name, "ModI2")) {
		return lift_binop(VB6_BIN_MOD, 16, true);
	}
	if (RZ_STR_EQ(name, "ModI4")) {
		return lift_binop(VB6_BIN_MOD, 32, true);
	}
	if (RZ_STR_EQ(name, "AndUI1")) {
		return lift_binop(VB6_BIN_AND, 8, false);
	}
	if (RZ_STR_EQ(name, "AndI4")) {
		return lift_binop(VB6_BIN_AND, 32, true);
	}
	if (RZ_STR_EQ(name, "OrI2")) {
		return lift_binop(VB6_BIN_OR, 16, true);
	}
	if (RZ_STR_EQ(name, "OrI4")) {
		return lift_binop(VB6_BIN_OR, 32, true);
	}
	if (RZ_STR_EQ(name, "XorI4")) {
		return lift_binop(VB6_BIN_XOR, 32, true);
	}
	if (RZ_STR_EQ(name, "EqvUI1")) {
		return lift_binop(VB6_BIN_EQV, 8, false);
	}
	if (RZ_STR_EQ(name, "EqvI4")) {
		return lift_binop(VB6_BIN_EQV, 32, true);
	}
	if (RZ_STR_EQ(name, "ImpUI1")) {
		return lift_binop(VB6_BIN_IMP, 8, false);
	}
	if (RZ_STR_EQ(name, "ImpI4")) {
		return lift_binop(VB6_BIN_IMP, 32, true);
	}

	// Unary arithmetic and bitwise operations.
	if (RZ_STR_EQ(name, "UMiI2")) {
		return STOREW(VARG("esp"), SIGNED(32, NEG(UNSIGNED(16, LOADW(32, VARG("esp"))))));
	}
	if (RZ_STR_EQ(name, "UMiI4")) {
		return STOREW(VARG("esp"), NEG(LOADW(32, VARG("esp"))));
	}
	if (RZ_STR_EQ(name, "FnAbsI2")) {
		return SEQ2(
			SETL("v", UNSIGNED(16, LOADW(32, VARG("esp")))),
			STOREW(VARG("esp"), SIGNED(32, ITE(SLT(VARL("v"), S16(0)), NEG(VARL("v")), VARL("v")))));
	}
	if (RZ_STR_EQ(name, "FnAbsI4")) {
		return SEQ2(
			SETL("v", LOADW(32, VARG("esp"))),
			STOREW(VARG("esp"), ITE(SLT(VARL("v"), S32(0)), NEG(VARL("v")), VARL("v"))));
	}
	if (RZ_STR_EQ(name, "NotUI1")) {
		return STOREW(VARG("esp"), UNSIGNED(32, LOGNOT(UNSIGNED(8, LOADW(32, VARG("esp"))))));
	}
	if (RZ_STR_EQ(name, "NotI4")) {
		return STOREW(VARG("esp"), LOGNOT(LOADW(32, VARG("esp"))));
	}

	// Comparisons (VB6 Boolean: 0 = False, -1 = True).
	if (RZ_STR_EQ(name, "EqUI1")) {
		return lift_cmp(VB6_CMP_EQ, 8, false);
	}
	if (RZ_STR_EQ(name, "EqI2")) {
		return lift_cmp(VB6_CMP_EQ, 16, true);
	}
	if (RZ_STR_EQ(name, "EqI4")) {
		return lift_cmp(VB6_CMP_EQ, 32, true);
	}
	if (RZ_STR_EQ(name, "NeUI1")) {
		return lift_cmp(VB6_CMP_NE, 8, false);
	}
	if (RZ_STR_EQ(name, "NeI2")) {
		return lift_cmp(VB6_CMP_NE, 16, true);
	}
	if (RZ_STR_EQ(name, "NeI4")) {
		return lift_cmp(VB6_CMP_NE, 32, true);
	}
	if (RZ_STR_EQ(name, "LtUI1")) {
		return lift_cmp(VB6_CMP_LT, 8, false);
	}
	if (RZ_STR_EQ(name, "LtI2")) {
		return lift_cmp(VB6_CMP_LT, 16, true);
	}
	if (RZ_STR_EQ(name, "LtI4")) {
		return lift_cmp(VB6_CMP_LT, 32, true);
	}
	if (RZ_STR_EQ(name, "LeUI1")) {
		return lift_cmp(VB6_CMP_LE, 8, false);
	}
	if (RZ_STR_EQ(name, "LeI2")) {
		return lift_cmp(VB6_CMP_LE, 16, true);
	}
	if (RZ_STR_EQ(name, "LeI4")) {
		return lift_cmp(VB6_CMP_LE, 32, true);
	}
	if (RZ_STR_EQ(name, "GtUI1")) {
		return lift_cmp(VB6_CMP_GT, 8, false);
	}
	if (RZ_STR_EQ(name, "GtI2")) {
		return lift_cmp(VB6_CMP_GT, 16, true);
	}
	if (RZ_STR_EQ(name, "GtI4")) {
		return lift_cmp(VB6_CMP_GT, 32, true);
	}
	if (RZ_STR_EQ(name, "GeUI1")) {
		return lift_cmp(VB6_CMP_GE, 8, false);
	}
	if (RZ_STR_EQ(name, "GeI2")) {
		return lift_cmp(VB6_CMP_GE, 16, true);
	}
	if (RZ_STR_EQ(name, "GeI4")) {
		return lift_cmp(VB6_CMP_GE, 32, true);
	}

	// Scalar integer/boolean conversions.
	if (RZ_STR_EQ(name, "CI2I4")) {
		return STOREW(VARG("esp"), SIGNED(32, UNSIGNED(16, LOADW(32, VARG("esp")))));
	}
	if (RZ_STR_EQ(name, "CI2UI1") || RZ_STR_EQ(name, "CI4UI1") ||
		RZ_STR_EQ(name, "CUI1I2") || RZ_STR_EQ(name, "CUI1I4")) {
		return STOREW(VARG("esp"), UNSIGNED(32, UNSIGNED(8, LOADW(32, VARG("esp")))));
	}
	if (RZ_STR_EQ(name, "CBoolUI1")) {
		return STOREW(VARG("esp"), vb6_bool(NON_ZERO(UNSIGNED(8, LOADW(32, VARG("esp"))))));
	}
	if (RZ_STR_EQ(name, "CBoolI4")) {
		return STOREW(VARG("esp"), vb6_bool(NON_ZERO(LOADW(32, VARG("esp")))));
	}

	return NULL;
}

#include <rz_il/rz_il_opbuilder_end.h>
