// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Bounded RzIL abstract-evaluation CFG repair for obfuscated control flow
 */

#include "analysis_private.h"
#include <limits.h>
#include <rz_il/rz_il_abstract.h>
#include <rz_types_overflow.h>
#include <string.h>

#define CFG_REPAIR_MAX_INSN_BYTES      32
#define CFG_REPAIR_DEFAULT_WINDOW      32
#define CFG_REPAIR_MAX_WINDOW          256
#define CFG_REPAIR_MAX_PREDS           8
#define CFG_REPAIR_MAX_TARGETS         16
#define CFG_REPAIR_MAX_ENUM_CASES      64
#define CFG_REPAIR_MAX_SELECTS         3
#define CFG_REPAIR_MAX_INV_REGS        12
#define CFG_REPAIR_MAX_INV_SLOTS       8
#define CFG_REPAIR_MAX_INV_BBS         2048
#define CFG_REPAIR_MAX_INV_OPS         32768
#define CFG_REPAIR_MAX_DOMAIN_UNK_BITS 5
#define CFG_REPAIR_MAX_DOMAIN_CANDS    4

typedef struct {
	char name[16];
	ut64 val;
	ut32 width;
} CfgRepairConstReg;

typedef struct {
	st64 rel_sp_delta;
	ut64 val;
	ut32 width;
} CfgRepairConstStackSlot;

struct cfg_repair_fcn_invariants_t {
	bool computed;
	CfgRepairConstReg regs[CFG_REPAIR_MAX_INV_REGS];
	size_t count;
	CfgRepairConstStackSlot slots[CFG_REPAIR_MAX_INV_SLOTS];
	size_t slot_count;
	bool has_fp;
	char fp_name[16];
	st64 fp_rel_sp_delta;
};

typedef struct {
	size_t idx;
	bool is_setcc;
	char reg[32];
	bool merge_low8;
} CfgRepairSelectOp;

typedef struct {
	size_t op_idx;
	char reg[32];
	ut32 width;
	ut64 zeros;
	ut64 ones;
	ut32 unk_bits;
} CfgRepairSmallDomainCand;

static bool cfg_repair_is_dynamic_reloc_section(const char *name) {
	if (!name) {
		return false;
	}
	return RZ_STR_EQ(name, ".got") || RZ_STR_EQ(name, ".got.plt") ||
		RZ_STR_EQ(name, ".plt.got") || RZ_STR_EQ(name, ".idata") ||
		RZ_STR_EQ(name, ".dynamic") || RZ_STR_EQ(name, ".data.rel.ro") ||
		rz_str_endswith(name, ".__got") || rz_str_endswith(name, ".__auth_got") ||
		rz_str_endswith(name, ".__auth_ptr") || rz_str_endswith(name, ".__nl_symbol_ptr") ||
		rz_str_endswith(name, ".__la_symbol_ptr") || rz_str_endswith(name, ".__got.plt");
}

static bool cfg_repair_read_ro(ut64 addr, RZ_OUT RZ_NONNULL ut8 *buf, size_t len, RZ_NULLABLE void *user) {
	RzAnalysis *analysis = user;
	if (!analysis || !analysis->iob.io || !analysis->iob.read_at || len == 0 ||
		len > INT_MAX || UT64_ADD_OVFCHK(addr, len)) {
		return false;
	}
	/* When a binary object is loaded, check section permissions directly:
	 * file-backed IO maps opened read-only mask out RZ_PERM_W even for .data/.got.
	 */
	RzBinObject *obj = (analysis->binb.bin && analysis->binb.get_bin_object && analysis->binb.get_vsect_at)
		? analysis->binb.get_bin_object(analysis->binb.bin)
		: NULL;
	if (obj) {
		RzBinSection *sec = analysis->binb.get_vsect_at(analysis->binb.bin, addr);
		bool allow_rw_rdata = sec && sec->name && RZ_STR_EQ(sec->name, ".rdata");
		if (!sec || !(sec->perm & RZ_PERM_R) || ((sec->perm & RZ_PERM_W) && !allow_rw_rdata) ||
			cfg_repair_is_dynamic_reloc_section(sec->name)) {
			return false;
		}
		ut64 sec_vaddr = rz_bin_object_addr_with_base(obj, sec->vaddr);
		if (addr < sec_vaddr || (addr - sec_vaddr) > sec->vsize ||
			len > sec->vsize - (addr - sec_vaddr)) {
			return false;
		}
	} else if (analysis->iob.map_get) {
		RzIOMap *map = analysis->iob.map_get(analysis->iob.io, addr);
		if (!map) {
			return false;
		}
		if (!(map->perm & RZ_PERM_R) || (map->perm & RZ_PERM_W)) {
			return false;
		}
		ut64 map_start = rz_io_map_get_from(map);
		ut64 map_size = rz_itv_size(map->itv);
		if (addr < map_start || (addr - map_start) > map_size || len > map_size - (addr - map_start)) {
			return false;
		}
	} else {
		return false;
	}
	memset(buf, 0, len);
	if (analysis->iob.nread_at) {
		return analysis->iob.nread_at(analysis->iob.io, addr, buf, (int)len) == (int)len;
	}
	return analysis->iob.read_at(analysis->iob.io, addr, buf, (int)len);
}

/**
 * \brief Check whether \p target is a valid mapped executable address.
 */
RZ_API bool rz_analysis_cfg_repair_is_valid_target(RZ_NONNULL RzAnalysis *analysis, ut64 target) {
	rz_return_val_if_fail(analysis, false);
	if (!analysis->iob.io || target == 0 || target == UT64_MAX) {
		return false;
	}
	if (analysis->iob.is_valid_offset && !analysis->iob.is_valid_offset(analysis->iob.io, target, 0)) {
		return false;
	}
	if (analysis->iob.map_get) {
		RzIOMap *map = analysis->iob.map_get(analysis->iob.io, target);
		if (map && !(map->perm & RZ_PERM_X)) {
			return false;
		}
	}
	if (analysis->binb.bin && analysis->binb.get_vsect_at) {
		RzBinSection *sec = analysis->binb.get_vsect_at(analysis->binb.bin, target);
		if (sec && !(sec->perm & RZ_PERM_X)) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Return true if \p call_op is a local get-PC call targeting the immediately following instruction.
 */
RZ_API bool rz_analysis_cfg_repair_is_getpc_call(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL const RzAnalysisOp *call_op) {
	rz_return_val_if_fail(analysis && call_op, false);
	if (call_op->type != RZ_ANALYSIS_OP_TYPE_CALL || call_op->size <= 0) {
		return false;
	}
	if (UT64_ADD_OVFCHK(call_op->addr, (ut64)call_op->size)) {
		return false;
	}
	return call_op->jump == call_op->addr + (ut64)call_op->size;
}

static bool lift_insn_at(RzAnalysis *analysis, ut64 addr, RzAnalysisOp *op_out) {
	ut8 buf[CFG_REPAIR_MAX_INSN_BYTES] = { 0 };
	int nread = 0;
	if (analysis->iob.nread_at) {
		nread = analysis->iob.nread_at(analysis->iob.io, addr, buf, sizeof(buf));
	} else if (analysis->iob.read_at && analysis->iob.read_at(analysis->iob.io, addr, buf, sizeof(buf))) {
		nread = sizeof(buf);
	}
	if (nread <= 0) {
		return false;
	}
	rz_analysis_op_init(op_out);
	int sz = rz_analysis_op(analysis, op_out, addr, buf, nread, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_IL);
	if (sz <= 0) {
		rz_analysis_op_fini(op_out);
		return false;
	}
	return true;
}

static bool try_eval_getpc_thunk(RzAnalysis *analysis, RzILAbsState *st, const RzAnalysisOp *call_op) {
	if (!call_op->il_op || call_op->size <= 0 ||
		UT64_ADD_OVFCHK(call_op->addr, (ut64)call_op->size) ||
		!rz_analysis_cfg_repair_is_valid_target(analysis, call_op->jump)) {
		return false;
	}
	RzAnalysisOp op1 = { 0 };
	RzAnalysisOp op2 = { 0 };
	bool ok = false;
	if (!lift_insn_at(analysis, call_op->jump, &op1) || !op1.il_op) {
		goto out;
	}
	ut32 t1 = op1.type & RZ_ANALYSIS_OP_TYPE_MASK;
	if (t1 != RZ_ANALYSIS_OP_TYPE_MOV && t1 != RZ_ANALYSIS_OP_TYPE_POP && t1 != RZ_ANALYSIS_OP_TYPE_LOAD) {
		goto out;
	}
	if (op1.size <= 0 || UT64_ADD_OVFCHK(op1.addr, (ut64)op1.size)) {
		goto out;
	}
	if (!lift_insn_at(analysis, op1.addr + (ut64)op1.size, &op2) || !op2.il_op) {
		goto out;
	}
	if ((op2.type & RZ_ANALYSIS_OP_TYPE_MASK) != RZ_ANALYSIS_OP_TYPE_RET) {
		goto out;
	}
	/* Evaluate call push + thunk mov/pop + thunk ret on state */
	RzILAbsStepResult step = { 0 };
	if (!rz_il_abs_state_eval_effect(st, call_op->il_op, &step) || step.unmodeled) {
		goto out;
	}
	if (!rz_il_abs_state_eval_effect(st, op1.il_op, &step) || step.unmodeled) {
		goto out;
	}
	if (!rz_il_abs_state_eval_effect(st, op2.il_op, &step) || step.unmodeled) {
		goto out;
	}
	if (step.has_jmp && step.jmp_is_const && step.jmp_target == call_op->addr + (ut64)call_op->size) {
		ok = true;
	}
out:
	rz_analysis_op_fini(&op1);
	rz_analysis_op_fini(&op2);
	return ok;
}

static RzILAbsState *new_seeded_state(RzAnalysis *analysis, ut32 pc_bits) {
	RzILAbsState *st = rz_il_abs_state_new(pc_bits, analysis->big_endian);
	if (!st) {
		return NULL;
	}
	if (analysis->reg) {
		const char *sp_name = rz_reg_get_name(analysis->reg, RZ_REG_NAME_SP);
		if (sp_name) {
			rz_il_abs_state_seed_sp(st, sp_name, pc_bits);
		}
	}
	/* In 32-bit flat x86 mode, x86 RzIL adds (ss << 4) to [esp] memory addresses. */
	if (pc_bits == 32 && analysis->cur && RZ_STR_EQ(analysis->cur->arch, "x86")) {
		RzILAbsVal seg0;
		rz_il_abs_val_init_const(&seg0, 16, 0);
		rz_il_abs_state_set_global(st, "ss", &seg0);
		rz_il_abs_state_set_global(st, "ds", &seg0);
		rz_il_abs_state_set_global(st, "es", &seg0);
		rz_il_abs_state_set_global(st, "cs", &seg0);
	}
	if (analysis->opt.deobf_ro_mem) {
		rz_il_abs_state_set_ro_mem(st, cfg_repair_read_ro, analysis);
	}
	return st;
}

typedef struct {
	RzAnalysisOp op;
	bool valid;
} CfgRepairLiftedInsn;

static void cfg_repair_lifted_insn_fini(void *e, void *user) {
	(void)user;
	CfgRepairLiftedInsn *item = e;
	if (item->valid) {
		rz_analysis_op_fini(&item->op);
	}
}

static size_t get_callee_saved_candidates(const RzAnalysis *analysis, RZ_NULLABLE const RzAnalysisFunction *fcn,
	ut32 pc_bits, const char *out[CFG_REPAIR_MAX_INV_REGS]) {
	if (!analysis || !analysis->cur || !analysis->cur->arch) {
		return 0;
	}
	size_t n = 0;
	if (RZ_STR_EQ(analysis->cur->arch, "x86")) {
		if (pc_bits == 64) {
			out[n++] = "rbx";
			out[n++] = "rbp";
			out[n++] = "r12";
			out[n++] = "r13";
			out[n++] = "r14";
			out[n++] = "r15";
			bool is_win = (fcn && fcn->cc && RZ_STR_EQ(fcn->cc, "ms")) ||
				(analysis->os && rz_str_startswith(analysis->os, "win"));
			if (is_win) {
				out[n++] = "rdi";
				out[n++] = "rsi";
			}
		} else if (pc_bits == 32) {
			out[n++] = "ebx";
			out[n++] = "ebp";
			out[n++] = "esi";
			out[n++] = "edi";
		}
	} else if (RZ_STR_EQ(analysis->cur->arch, "arm") && pc_bits == 64) {
		static const char *const arm64_cs[] = { "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28" };
		for (size_t i = 0; i < RZ_ARRAY_SIZE(arm64_cs) && n < CFG_REPAIR_MAX_INV_REGS; i++) {
			out[n++] = arm64_cs[i];
		}
	}
	return n;
}

static bool is_simd_reg_name(const RzAnalysis *analysis, const char *name) {
	if (!name || !*name) {
		return false;
	}
	if (analysis && analysis->reg && rz_reg_get(analysis->reg, name, RZ_REG_TYPE_GPR)) {
		return false;
	}
	return rz_str_startswith(name, "xmm") || rz_str_startswith(name, "ymm") ||
		rz_str_startswith(name, "zmm") || rz_str_startswith(name, "mm");
}

typedef enum {
	CFG_EMPTY_OP_UNKNOWN = 0,
	CFG_EMPTY_OP_SIMD_REG,
	CFG_EMPTY_OP_SIMD_STORE,
	CFG_EMPTY_OP_SETCC,
} CfgRepairEmptyOpKind;

static CfgRepairEmptyOpKind classify_empty_il_op(RzAnalysis *analysis, ut64 addr, ut32 pc_bits,
	RZ_NULLABLE char *setcc_parent_out, size_t setcc_sz,
	RZ_NULLABLE st64 *store_sp_delta_out, RZ_NULLABLE ut32 *store_bytes_out,
	RZ_NULLABLE bool *store_is_fp_out) {
	if (setcc_parent_out && setcc_sz > 0) {
		setcc_parent_out[0] = '\0';
	}
	if (store_sp_delta_out) {
		*store_sp_delta_out = 0;
	}
	if (store_bytes_out) {
		*store_bytes_out = 0;
	}
	if (store_is_fp_out) {
		*store_is_fp_out = false;
	}
	if (!analysis || !analysis->iob.io) {
		return CFG_EMPTY_OP_UNKNOWN;
	}
	ut8 buf[CFG_REPAIR_MAX_INSN_BYTES] = { 0 };
	int nread = analysis->iob.nread_at
		? analysis->iob.nread_at(analysis->iob.io, addr, buf, sizeof(buf))
		: (analysis->iob.read_at && analysis->iob.read_at(analysis->iob.io, addr, buf, sizeof(buf)) ? (int)sizeof(buf) : 0);
	if (nread <= 0) {
		return CFG_EMPTY_OP_UNKNOWN;
	}
	RzAnalysisOp vop = { 0 };
	rz_analysis_op_init(&vop);
	int sz = rz_analysis_op(analysis, &vop, addr, buf, nread,
		RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_ACCESS);
	CfgRepairEmptyOpKind kind = CFG_EMPTY_OP_UNKNOWN;
	if (sz > 0) {
		ut32 vtype = vop.type & RZ_ANALYSIS_OP_TYPE_MASK;
		if (vtype == RZ_ANALYSIS_OP_TYPE_CMOV && analysis->reg &&
			vop.dst && !vop.dst->memref && vop.dst->reg && vop.dst->reg->name &&
			vop.dst->reg->size == 8) {
			RzRegItem *ri = rz_reg_get(analysis->reg, vop.dst->reg->name, RZ_REG_TYPE_GPR);
			RzRegItem *parent = ri ? rz_reg_get_at(analysis->reg, RZ_REG_TYPE_GPR, (int)pc_bits, BITS2BYTES(ri->offset)) : NULL;
			if (parent && parent->name && parent->offset == ri->offset) {
				if (setcc_parent_out && setcc_sz > 0) {
					rz_str_ncpy(setcc_parent_out, parent->name, setcc_sz);
				}
				kind = CFG_EMPTY_OP_SETCC;
			}
		} else if (vtype != RZ_ANALYSIS_OP_TYPE_CMP && vop.access) {
			/* Inspect op->access (populated even for RZ_ANALYSIS_OP_TYPE_NULL AVX/SIMD ops) */
			const char *pc_name = analysis->reg ? rz_reg_get_name(analysis->reg, RZ_REG_NAME_PC) : NULL;
			const char *sp_name = analysis->reg ? rz_reg_get_name(analysis->reg, RZ_REG_NAME_SP) : NULL;
			const char *bp_name = analysis->reg ? rz_reg_get_name(analysis->reg, RZ_REG_NAME_BP) : NULL;
			bool has_simd_write = false;
			bool has_simd_read = false;
			bool has_non_simd_reg_write = false;
			bool has_mem_write = false;
			bool has_unknown_mem_write = false;
			st64 mem_w_delta = 0;
			ut32 mem_w_bytes = 0;
			bool mem_w_is_fp = false;
			bool mem_w_known_stack = false;
			RzListIter *ait;
			RzAnalysisValue *av;
			rz_list_foreach (vop.access, ait, av) {
				if (!av) {
					continue;
				}
				if (av->type == RZ_ANALYSIS_VAL_REG) {
					if (!av->reg || !av->reg->name) {
						if (av->access & RZ_ANALYSIS_ACC_W) {
							has_non_simd_reg_write = true;
						}
						continue;
					}
					if (pc_name && RZ_STR_EQ(av->reg->name, pc_name)) {
						continue;
					}
					bool simd = is_simd_reg_name(analysis, av->reg->name);
					if (av->access & RZ_ANALYSIS_ACC_W) {
						if (simd) {
							has_simd_write = true;
						} else {
							has_non_simd_reg_write = true;
						}
					} else if (simd) {
						has_simd_read = true;
					}
				} else if (av->type == RZ_ANALYSIS_VAL_MEM) {
					if ((av->access & RZ_ANALYSIS_ACC_W) || av->access == RZ_ANALYSIS_ACC_UNKNOWN) {
						has_mem_write = true;
						ut32 nbytes = av->memref >= 8 ? (ut32)(av->memref / 8) : (ut32)av->memref;
						if (av->reg && av->reg->name && !av->regdelta && nbytes > 0) {
							if (sp_name && RZ_STR_EQ(av->reg->name, sp_name)) {
								mem_w_delta = av->delta;
								mem_w_bytes = nbytes;
								mem_w_is_fp = false;
								mem_w_known_stack = true;
							} else if (bp_name && RZ_STR_EQ(av->reg->name, bp_name)) {
								mem_w_delta = av->delta;
								mem_w_bytes = nbytes;
								mem_w_is_fp = true;
								mem_w_known_stack = true;
							} else {
								has_unknown_mem_write = true;
							}
						} else {
							has_unknown_mem_write = true;
						}
					}
				}
			}
			if (has_simd_write && !has_non_simd_reg_write && !has_mem_write) {
				kind = CFG_EMPTY_OP_SIMD_REG;
			} else if (has_mem_write && has_simd_read && !has_non_simd_reg_write && !has_simd_write) {
				kind = CFG_EMPTY_OP_SIMD_STORE;
				if (mem_w_known_stack && !has_unknown_mem_write) {
					if (store_sp_delta_out) {
						*store_sp_delta_out = mem_w_delta;
					}
					if (store_bytes_out) {
						*store_bytes_out = mem_w_bytes;
					}
					if (store_is_fp_out) {
						*store_is_fp_out = mem_w_is_fp;
					}
				}
			}
		}
	}
	rz_analysis_op_fini(&vop);
	return kind;
}

static bool seed_invariants_into_state(const RzAnalysis *analysis, RzILAbsState *st, ut32 pc_bits,
	RZ_NULLABLE const CfgRepairFcnInvariants *inv) {
	if (!st || !inv) {
		return true;
	}
	for (size_t i = 0; i < inv->count; i++) {
		RzILAbsVal v;
		rz_il_abs_val_init_const(&v, inv->regs[i].width, inv->regs[i].val);
		if (!rz_il_abs_state_set_global(st, inv->regs[i].name, &v)) {
			return false;
		}
	}
	if (inv->has_fp && inv->fp_name[0]) {
		RzILAbsVal fpv;
		rz_il_abs_val_init_stack_off(&fpv, pc_bits, inv->fp_rel_sp_delta);
		if (!rz_il_abs_state_set_global(st, inv->fp_name, &fpv)) {
			return false;
		}
	}
	if (inv->slot_count > 0 && analysis && analysis->reg) {
		const char *sp_name = rz_reg_get_name(analysis->reg, RZ_REG_NAME_SP);
		if (sp_name) {
			for (size_t i = 0; i < inv->slot_count; i++) {
				const CfgRepairConstStackSlot *slot = &inv->slots[i];
				RzILOpPure *sp_var = rz_il_op_new_var(sp_name, RZ_IL_VAR_KIND_GLOBAL);
				RzILOpPure *off_bv = rz_il_op_new_bitv_from_ut64(pc_bits, (ut64)slot->rel_sp_delta);
				RzILOpPure *val_bv = rz_il_op_new_bitv_from_ut64(slot->width, slot->val);
				if (!sp_var || !off_bv || !val_bv) {
					rz_il_op_pure_free(sp_var);
					rz_il_op_pure_free(off_bv);
					rz_il_op_pure_free(val_bv);
					return false;
				}
				RzILOpPure *addr_expr = rz_il_op_new_add(sp_var, off_bv);
				if (!addr_expr) {
					rz_il_op_pure_free(val_bv);
					return false;
				}
				RzILOpEffect *store_eff = rz_il_op_new_storew(0, addr_expr, val_bv);
				if (!store_eff) {
					return false;
				}
				RzILAbsStepResult dummy = { 0 };
				bool ok = rz_il_abs_state_eval_effect(st, store_eff, &dummy);
				rz_il_op_effect_free(store_eff);
				if (!ok) {
					return false;
				}
			}
		}
	}
	return true;
}

static void save_callee_saved_consts(const RzAnalysis *analysis, RZ_NULLABLE const RzAnalysisFunction *fcn,
	const RzILAbsState *st, ut32 pc_bits, CfgRepairFcnInvariants *saved_out) {
	memset(saved_out, 0, sizeof(*saved_out));
	if (!st) {
		return;
	}
	const char *cands[CFG_REPAIR_MAX_INV_REGS];
	size_t ncands = get_callee_saved_candidates(analysis, fcn, pc_bits, cands);
	for (size_t i = 0; i < ncands && saved_out->count < CFG_REPAIR_MAX_INV_REGS; i++) {
		const RzILAbsVal *v = rz_il_abs_state_get_global(st, cands[i]);
		ut64 c = 0;
		if (v && rz_il_abs_val_is_const_u64(v, &c)) {
			CfgRepairConstReg *dst = &saved_out->regs[saved_out->count++];
			rz_str_ncpy(dst->name, cands[i], sizeof(dst->name));
			dst->val = c;
			dst->width = v->width;
		}
	}
}

static bool eval_lifted_op_into_state_ex(RzAnalysis *analysis, RZ_NULLABLE const RzAnalysisFunction *fcn,
	RZ_NULLABLE const CfgRepairFcnInvariants *inv,
	RzILAbsState **st_ptr, const CfgRepairLiftedInsn *item, ut32 pc_bits, bool preserve_callee_saved) {
	if (!item->valid) {
		/* Unliftable instruction: conservatively reset state */
		rz_il_abs_state_free(*st_ptr);
		*st_ptr = new_seeded_state(analysis, pc_bits);
		return *st_ptr != NULL;
	}
	const RzAnalysisOp *wop = &item->op;
	ut32 wtype = wop->type & RZ_ANALYSIS_OP_TYPE_MASK;
	if (wtype == RZ_ANALYSIS_OP_TYPE_CALL) {
		if (rz_analysis_cfg_repair_is_getpc_call(analysis, wop)) {
			RzILAbsStepResult wstep = { 0 };
			if (!wop->il_op || !rz_il_abs_state_eval_effect(*st_ptr, wop->il_op, &wstep) || wstep.unmodeled) {
				rz_il_abs_state_free(*st_ptr);
				*st_ptr = new_seeded_state(analysis, pc_bits);
				return *st_ptr != NULL;
			}
		} else if (!try_eval_getpc_thunk(analysis, *st_ptr, wop)) {
			/* Arbitrary callee clobbers volatile registers and stack; preserve proven ABI
			 * callee-saved constants, stack-pointer delta, and proven stack-spill invariants
			 * when explicitly requested by indirect-branch resolution. */
			CfgRepairFcnInvariants saved = { 0 };
			bool has_sp_delta = false;
			st64 saved_sp_delta = 0;
			const char *sp_name = analysis->reg ? rz_reg_get_name(analysis->reg, RZ_REG_NAME_SP) : NULL;
			if (preserve_callee_saved) {
				save_callee_saved_consts(analysis, fcn, *st_ptr, pc_bits, &saved);
				if (sp_name) {
					const RzILAbsVal *spv = rz_il_abs_state_get_global(*st_ptr, sp_name);
					if (spv && spv->kind == RZ_IL_ABS_STACK_OFF) {
						has_sp_delta = true;
						saved_sp_delta = spv->data.stack_delta;
					}
				}
				if (inv) {
					saved.slot_count = inv->slot_count;
					memcpy(saved.slots, inv->slots, inv->slot_count * sizeof(saved.slots[0]));
					saved.has_fp = inv->has_fp;
					rz_str_ncpy(saved.fp_name, inv->fp_name, sizeof(saved.fp_name));
					saved.fp_rel_sp_delta = inv->fp_rel_sp_delta;
				}
			}
			rz_il_abs_state_free(*st_ptr);
			*st_ptr = new_seeded_state(analysis, pc_bits);
			if (!*st_ptr) {
				return false;
			}
			if (preserve_callee_saved && has_sp_delta && sp_name) {
				RzILAbsVal spv;
				rz_il_abs_val_init_stack_off(&spv, pc_bits, saved_sp_delta);
				if (!rz_il_abs_state_set_global(*st_ptr, sp_name, &spv)) {
					return false;
				}
			}
			if (preserve_callee_saved && !seed_invariants_into_state(analysis, *st_ptr, pc_bits, &saved)) {
				return false;
			}
		}
		return true;
	}
	if (wtype == RZ_ANALYSIS_OP_TYPE_UCALL || wtype == RZ_ANALYSIS_OP_TYPE_RCALL ||
		wtype == RZ_ANALYSIS_OP_TYPE_ICALL || wtype == RZ_ANALYSIS_OP_TYPE_IRCALL ||
		wtype == RZ_ANALYSIS_OP_TYPE_CCALL || wtype == RZ_ANALYSIS_OP_TYPE_UCCALL) {
		CfgRepairFcnInvariants saved = { 0 };
		bool has_sp_delta = false;
		st64 saved_sp_delta = 0;
		const char *sp_name = analysis->reg ? rz_reg_get_name(analysis->reg, RZ_REG_NAME_SP) : NULL;
		if (preserve_callee_saved) {
			save_callee_saved_consts(analysis, fcn, *st_ptr, pc_bits, &saved);
			if (sp_name) {
				const RzILAbsVal *spv = rz_il_abs_state_get_global(*st_ptr, sp_name);
				if (spv && spv->kind == RZ_IL_ABS_STACK_OFF) {
					has_sp_delta = true;
					saved_sp_delta = spv->data.stack_delta;
				}
			}
			if (inv) {
				saved.slot_count = inv->slot_count;
				memcpy(saved.slots, inv->slots, inv->slot_count * sizeof(saved.slots[0]));
				saved.has_fp = inv->has_fp;
				rz_str_ncpy(saved.fp_name, inv->fp_name, sizeof(saved.fp_name));
				saved.fp_rel_sp_delta = inv->fp_rel_sp_delta;
			}
		}
		rz_il_abs_state_free(*st_ptr);
		*st_ptr = new_seeded_state(analysis, pc_bits);
		if (!*st_ptr) {
			return false;
		}
		if (preserve_callee_saved && has_sp_delta && sp_name) {
			RzILAbsVal spv;
			rz_il_abs_val_init_stack_off(&spv, pc_bits, saved_sp_delta);
			if (!rz_il_abs_state_set_global(*st_ptr, sp_name, &spv)) {
				return false;
			}
		}
		if (preserve_callee_saved && !seed_invariants_into_state(analysis, *st_ptr, pc_bits, &saved)) {
			return false;
		}
		return true;
	}
	if (wtype == RZ_ANALYSIS_OP_TYPE_SWI || wtype == RZ_ANALYSIS_OP_TYPE_TRAP || !wop->il_op) {
		rz_il_abs_state_free(*st_ptr);
		*st_ptr = new_seeded_state(analysis, pc_bits);
		return *st_ptr != NULL;
	}
	if (wop->il_op->code == RZ_IL_OP_EMPTY && wtype != RZ_ANALYSIS_OP_TYPE_NOP) {
		CfgRepairEmptyOpKind ek = classify_empty_il_op(analysis, wop->addr, pc_bits, NULL, 0, NULL, NULL, NULL);
		if (ek == CFG_EMPTY_OP_SIMD_REG) {
			return true;
		}
		if (ek == CFG_EMPTY_OP_SIMD_STORE && preserve_callee_saved) {
			/* SIMD register store (e.g. vmovdqa [rsp+off], xmm15) leaves all GPRs intact */
			return true;
		}
		/* Unlifted ops such as cpuid/setcc/rdtsc may clobber GPRs or flags. */
		rz_il_abs_state_free(*st_ptr);
		*st_ptr = new_seeded_state(analysis, pc_bits);
		return *st_ptr != NULL;
	}
	RzILAbsStepResult wstep = { 0 };
	if (!rz_il_abs_state_eval_effect(*st_ptr, wop->il_op, &wstep) || wstep.unmodeled) {
		rz_il_abs_state_free(*st_ptr);
		*st_ptr = new_seeded_state(analysis, pc_bits);
		return *st_ptr != NULL;
	}
	return true;
}

static bool eval_lifted_op_into_state(RzAnalysis *analysis, RzILAbsState **st_ptr,
	const CfgRepairLiftedInsn *item, ut32 pc_bits) {
	return eval_lifted_op_into_state_ex(analysis, NULL, NULL, st_ptr, item, pc_bits, false);
}

static bool lift_bb_prefix_ops(RzAnalysis *analysis, const RzAnalysisBlock *bb,
	ut64 stop_addr, ut32 max_win, RzVector /*<CfgRepairLiftedInsn>*/ *ops_out) {
	int end_idx = bb->ninstr;
	if (stop_addr != UT64_MAX && end_idx > 0 &&
		rz_analysis_block_get_op_addr((RzAnalysisBlock *)bb, end_idx - 1) == stop_addr) {
		end_idx--;
	}
	int start_idx = end_idx > (int)max_win ? (end_idx - (int)max_win) : 0;

	for (int i = start_idx; i < end_idx; i++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			return false;
		}
		ut64 iaddr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)bb, i);
		if (iaddr == UT64_MAX) {
			break;
		}
		CfgRepairLiftedInsn item = { 0 };
		item.valid = lift_insn_at(analysis, iaddr, &item.op);
		if (!rz_vector_push(ops_out, &item)) {
			if (item.valid) {
				rz_analysis_op_fini(&item.op);
			}
			return false;
		}
	}
	return true;
}

static bool eval_lifted_ops_into_state(RzAnalysis *analysis, RzILAbsState **st_ptr,
	const RzVector /*<CfgRepairLiftedInsn>*/ *ops, ut32 pc_bits) {
	const CfgRepairLiftedInsn *item;
	rz_vector_foreach (ops, item) {
		if (!eval_lifted_op_into_state(analysis, st_ptr, item, pc_bits)) {
			return false;
		}
	}
	return true;
}

static bool eval_bb_prefix_into_state(RzAnalysis *analysis, RzILAbsState **st_ptr,
	const RzAnalysisBlock *bb, ut64 stop_addr, ut32 pc_bits, ut32 max_win) {
	int end_idx = bb->ninstr;
	if (stop_addr != UT64_MAX && end_idx > 0 &&
		rz_analysis_block_get_op_addr((RzAnalysisBlock *)bb, end_idx - 1) == stop_addr) {
		end_idx--;
	}
	int start_idx = end_idx > (int)max_win ? (end_idx - (int)max_win) : 0;

	for (int i = start_idx; i < end_idx; i++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			return false;
		}
		ut64 iaddr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)bb, i);
		if (iaddr == UT64_MAX) {
			break;
		}
		CfgRepairLiftedInsn item = { 0 };
		item.valid = lift_insn_at(analysis, iaddr, &item.op);
		bool ok = eval_lifted_op_into_state(analysis, st_ptr, &item, pc_bits);
		if (item.valid) {
			rz_analysis_op_fini(&item.op);
		}
		if (!ok) {
			return false;
		}
	}
	return true;
}

static bool eval_term_op_in_state(RzAnalysis *analysis, RzILAbsState *st,
	const RzAnalysisOp *term_op, RzILAbsStepResult *res_out) {
	if (term_op->il_op) {
		return rz_il_abs_state_eval_effect(st, term_op->il_op, res_out);
	}
	RzAnalysisOp lifted = { 0 };
	bool ok = false;
	if (lift_insn_at(analysis, term_op->addr, &lifted) && lifted.il_op) {
		ok = rz_il_abs_state_eval_effect(st, lifted.il_op, res_out);
	}
	rz_analysis_op_fini(&lifted);
	return ok;
}

/**
 * \brief Evaluate a bounded backward window of \p bb ending at \p term_op via RzIL abstract interpretation.
 *
 * Returns true if \p term_op was lifted and evaluated without internal errors.
 */
RZ_API bool rz_analysis_cfg_repair_eval_bb(RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL const RzAnalysisBlock *bb, RZ_NONNULL const RzAnalysisOp *term_op,
	RZ_OUT RZ_NONNULL RzILAbsStepResult *res_out) {
	rz_return_val_if_fail(analysis && bb && term_op && res_out, false);
	memset(res_out, 0, sizeof(*res_out));
	if (!analysis->cur || !analysis->cur->il_config || !analysis->iob.io) {
		return false;
	}
	ut32 pc_bits = analysis->bits > 0 ? (ut32)analysis->bits : 64;
	ut32 max_win = analysis->opt.deobf_max_window ? analysis->opt.deobf_max_window : CFG_REPAIR_DEFAULT_WINDOW;
	if (max_win > CFG_REPAIR_MAX_WINDOW) {
		max_win = CFG_REPAIR_MAX_WINDOW;
	}

	RzILAbsState *st = new_seeded_state(analysis, pc_bits);
	if (!st) {
		return false;
	}
	bool ok = eval_bb_prefix_into_state(analysis, &st, bb, term_op->addr, pc_bits, max_win);
	if (ok) {
		ok = eval_term_op_in_state(analysis, st, term_op, res_out);
	}
	rz_il_abs_state_free(st);
	return ok;
}

static bool vec_add_unique_u64(RzVector /*<ut64>*/ *vec, ut64 val) {
	ut64 *it;
	rz_vector_foreach (vec, it) {
		if (*it == val) {
			return true;
		}
	}
	return rz_vector_push(vec, &val) != NULL;
}

static bool seed_index_reg(RzAnalysis *analysis, RzILAbsState *st, const char *reg_name,
	ut32 pc_bits, ut64 idx, RZ_NULLABLE ut32 *reg_bits_out) {
	if (!reg_name || !*reg_name || pc_bits == 0 || pc_bits > 64) {
		return false;
	}
	if (!analysis->reg) {
		RzILAbsVal v;
		rz_il_abs_val_init_const(&v, pc_bits, idx);
		if (reg_bits_out) {
			*reg_bits_out = pc_bits;
		}
		return rz_il_abs_state_set_global(st, reg_name, &v);
	}
	RzRegItem *ri = rz_reg_get(analysis->reg, reg_name, RZ_REG_TYPE_GPR);
	if (!ri || ri->size <= 0 || ri->size > 64 || (ut32)ri->size > pc_bits || (ri->offset % 8) != 0) {
		return false;
	}
	ut32 reg_bits = (ut32)ri->size;
	if (reg_bits_out) {
		*reg_bits_out = reg_bits;
	}
	if (reg_bits == pc_bits) {
		RzILAbsVal v;
		rz_il_abs_val_init_const(&v, pc_bits, idx);
		return rz_il_abs_state_set_global(st, ri->name, &v);
	}
	/* Narrow low subregisters (e.g. eax/di/al on x86-64, w0 on arm64):
	 * constrain only the low reg_bits of the full-width parent register and
	 * preserve any already-proven upper bits in st without fabricating 0s.
	 * Reject high-byte / shifted subregisters (e.g. ah) and big-endian aliasing.
	 */
	if (analysis->big_endian) {
		return false;
	}
	RzRegItem *parent = rz_reg_get_at(analysis->reg, RZ_REG_TYPE_GPR, (int)pc_bits, BITS2BYTES(ri->offset));
	if (!parent || !parent->name || parent->offset != ri->offset) {
		return false;
	}
	ut64 low_mask = (1ULL << reg_bits) - 1ULL;
	ut64 old_zeros = 0;
	ut64 old_ones = 0;
	const RzILAbsVal *cur = rz_il_abs_state_get_global(st, parent->name);
	if (cur && cur->kind == RZ_IL_ABS_KNOWN_BITS && cur->width == pc_bits) {
		old_zeros = cur->data.bits.zeros;
		old_ones = cur->data.bits.ones;
	}
	ut64 new_zeros = (old_zeros & ~low_mask) | ((~idx) & low_mask);
	ut64 new_ones = (old_ones & ~low_mask) | (idx & low_mask);
	RzILAbsVal v;
	rz_il_abs_val_init_known_bits(&v, pc_bits, new_zeros, new_ones);
	if (!rz_il_abs_state_set_global(st, parent->name, &v)) {
		return false;
	}
	if (!RZ_STR_EQ(parent->name, ri->name)) {
		RzILAbsVal sub_v;
		rz_il_abs_val_init_const(&sub_v, reg_bits, idx);
		if (!rz_il_abs_state_set_global(st, ri->name, &sub_v)) {
			return false;
		}
	}
	return true;
}

static bool state_index_reg_matches(RzAnalysis *analysis, const RzILAbsState *st,
	const char *reg_name, ut32 pc_bits, ut32 reg_bits, ut64 expected) {
	const char *query_name = reg_name;
	if (analysis->reg && reg_bits < pc_bits) {
		RzRegItem *ri = rz_reg_get(analysis->reg, reg_name, RZ_REG_TYPE_GPR);
		if (!ri) {
			return false;
		}
		RzRegItem *parent = rz_reg_get_at(analysis->reg, RZ_REG_TYPE_GPR, (int)pc_bits, BITS2BYTES(ri->offset));
		if (!parent || !parent->name || parent->offset != ri->offset) {
			return false;
		}
		query_name = parent->name;
	}
	const RzILAbsVal *val = rz_il_abs_state_get_global(st, query_name);
	if (!val || val->kind != RZ_IL_ABS_KNOWN_BITS || val->width > 64) {
		return false;
	}
	ut64 mask = reg_bits >= 64 ? UT64_MAX : ((1ULL << reg_bits) - 1ULL);
	if (((val->data.bits.zeros | val->data.bits.ones) & mask) != mask) {
		return false;
	}
	return (val->data.bits.ones & mask) == (expected & mask);
}

/* Probe pred[cmp_idx .. cjmp] for a concrete index value:
 * returns 1 if branch concretely targets bb_addr, 0 if other_addr, -1 if unknown/invalid. */
static int probe_pred_branch_dir(RzAnalysis *analysis, const RzVector /*<CfgRepairLiftedInsn>*/ *cmp_ops,
	const RzAnalysisOp *cjmp, const char *cmpreg, ut32 pc_bits, ut64 probe_val,
	ut64 bb_addr, ut64 other_addr, RZ_NULLABLE ut32 *reg_bits_out) {
	RzILAbsState *st = new_seeded_state(analysis, pc_bits);
	if (!st) {
		return -1;
	}
	ut32 reg_bits = pc_bits;
	bool ok = seed_index_reg(analysis, st, cmpreg, pc_bits, probe_val, &reg_bits);
	if (ok && reg_bits_out) {
		*reg_bits_out = reg_bits;
	}
	if (ok) {
		ok = eval_lifted_ops_into_state(analysis, &st, cmp_ops, pc_bits);
	}
	/* Reject if an instruction between cmp and cjmp overwrote the index register */
	if (ok && rz_vector_len(cmp_ops) > 1 &&
		!state_index_reg_matches(analysis, st, cmpreg, pc_bits, reg_bits, probe_val)) {
		ok = false;
	}
	RzILAbsStepResult step = { 0 };
	if (ok) {
		ok = rz_il_abs_state_eval_effect(st, cjmp->il_op, &step);
	}
	rz_il_abs_state_free(st);
	if (!ok || step.unmodeled || !step.has_branch || !step.branch_known) {
		return -1;
	}
	ut64 taken = UT64_MAX;
	if (step.has_jmp) {
		if (step.jmp_is_const) {
			taken = step.jmp_target;
		}
	} else {
		taken = cjmp->fail;
	}
	if (taken == bb_addr) {
		return 1;
	}
	if (taken == other_addr) {
		return 0;
	}
	return -1;
}

static bool extract_pred_unsigned_bound(RzAnalysis *analysis, const RzAnalysisBlock *pred,
	const RzAnalysisBlock *bb, ut32 pc_bits, char *reg_buf, size_t reg_buf_sz, ut64 *max_idx_out) {
	if (!pred || pred->ninstr < 2) {
		return false;
	}
	ut64 cjmp_addr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)pred, pred->ninstr - 1);
	if (cjmp_addr == UT64_MAX) {
		return false;
	}
	RzAnalysisOp cjmp = { 0 };
	if (!lift_insn_at(analysis, cjmp_addr, &cjmp)) {
		return false;
	}
	bool ok = false;
	RzVector /*<CfgRepairLiftedInsn>*/ cmp_ops;
	rz_vector_init(&cmp_ops, sizeof(CfgRepairLiftedInsn), cfg_repair_lifted_insn_fini, NULL);

	if ((cjmp.type & RZ_ANALYSIS_OP_TYPE_MASK) != RZ_ANALYSIS_OP_TYPE_CJMP || !cjmp.il_op ||
		cjmp.jump == UT64_MAX || cjmp.fail == UT64_MAX || cjmp.jump == cjmp.fail) {
		goto out;
	}
	bool bb_is_jump = (cjmp.jump == bb->addr);
	bool bb_is_fail = (cjmp.fail == bb->addr);
	if (bb_is_jump == bb_is_fail) {
		goto out;
	}
	ut64 other_addr = bb_is_jump ? cjmp.fail : cjmp.jump;

	/* Syntactic condition & polarity check.
	 * Note: x86 Zydis maps unsigned JA/JBE/JAE/JB onto GT/LE/GE/LT, so we accept
	 * those alongside HI/LS/HS/LO here and prove unsignedness (rejecting signed
	 * JG/JLE/JGE/JL) via concrete RzIL boundary probes below. */
	bool inclusive = false;
	if ((bb_is_fail && (cjmp.cond == RZ_TYPE_COND_HI || cjmp.cond == RZ_TYPE_COND_GT)) ||
		(bb_is_jump && (cjmp.cond == RZ_TYPE_COND_LS || cjmp.cond == RZ_TYPE_COND_LE))) {
		inclusive = true;
	} else if ((bb_is_fail && (cjmp.cond == RZ_TYPE_COND_HS || cjmp.cond == RZ_TYPE_COND_GE)) ||
		(bb_is_jump && (cjmp.cond == RZ_TYPE_COND_LO || cjmp.cond == RZ_TYPE_COND_LT))) {
		inclusive = false;
	} else {
		goto out;
	}

	/* Locate the comparison feeding cjmp (last CMP within 4 instructions before cjmp) */
	int min_cmp_idx = pred->ninstr > 5 ? (pred->ninstr - 5) : 0;
	int cmp_idx = -1;
	ut64 cmpval = UT64_MAX;
	char cmpreg[32] = { 0 };
	for (int i = pred->ninstr - 2; i >= min_cmp_idx; i--) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			goto out;
		}
		ut64 caddr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)pred, i);
		if (caddr == UT64_MAX) {
			break;
		}
		ut8 buf[CFG_REPAIR_MAX_INSN_BYTES] = { 0 };
		int nread = 0;
		if (analysis->iob.nread_at) {
			nread = analysis->iob.nread_at(analysis->iob.io, caddr, buf, sizeof(buf));
		} else if (analysis->iob.read_at && analysis->iob.read_at(analysis->iob.io, caddr, buf, sizeof(buf))) {
			nread = sizeof(buf);
		}
		if (nread <= 0) {
			break;
		}
		RzAnalysisOp cand = { 0 };
		rz_analysis_op_init(&cand);
		int sz = rz_analysis_op(analysis, &cand, caddr, buf, nread,
			RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_IL);
		if (sz > 0 && (cand.type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_CMP && cand.il_op) {
			const char *rname = NULL;
			if (cand.dst && !cand.dst->memref && cand.dst->reg && cand.dst->reg->name) {
				rname = cand.dst->reg->name;
			} else if (cand.src[0] && !cand.src[0]->memref && cand.src[0]->reg && cand.src[0]->reg->name) {
				rname = cand.src[0]->reg->name;
			} else if (cand.reg) {
				rname = cand.reg;
			}
			ut64 val = UT64_MAX;
			if (cand.val != UT64_MAX) {
				val = cand.val;
			} else if (cand.src[1] && !cand.src[1]->reg && !cand.src[1]->memref) {
				val = cand.src[1]->imm;
			} else if (cand.ptr != UT64_MAX) {
				val = cand.ptr;
			}
			if (rname && *rname && val > 0 && val <= CFG_REPAIR_MAX_ENUM_CASES) {
				rz_str_ncpy(cmpreg, rname, sizeof(cmpreg));
				cmpval = val;
				cmp_idx = i;
			}
			rz_analysis_op_fini(&cand);
			break;
		}
		rz_analysis_op_fini(&cand);
	}
	if (cmp_idx < 0 || cmpval == 0 || cmpval == UT64_MAX) {
		goto out;
	}
	ut64 max_idx = inclusive ? cmpval : (cmpval - 1);
	if (max_idx >= CFG_REPAIR_MAX_ENUM_CASES) {
		goto out;
	}

	/* Lift pred[cmp_idx .. pred->ninstr - 2] once for semantic boundary probing */
	for (int i = cmp_idx; i < pred->ninstr - 1; i++) {
		ut64 iaddr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)pred, i);
		if (iaddr == UT64_MAX) {
			goto out;
		}
		CfgRepairLiftedInsn item = { 0 };
		item.valid = lift_insn_at(analysis, iaddr, &item.op);
		if (!item.valid || !rz_vector_push(&cmp_ops, &item)) {
			if (item.valid) {
				rz_analysis_op_fini(&item.op);
			}
			goto out;
		}
	}

	/* Semantically prove unsigned [0..max_idx] bound on pred[cmp_idx..cjmp]:
	 * - 0 and max_idx MUST enter bb
	 * - (max_idx + 1), INT_MIN, and UINT_MAX (-1) MUST take other_addr (rejects signed jg/jge/jl/jle) */
	ut32 reg_bits = pc_bits;
	if (probe_pred_branch_dir(analysis, &cmp_ops, &cjmp, cmpreg, pc_bits, 0,
		    bb->addr, other_addr, &reg_bits) != 1) {
		goto out;
	}
	if (reg_bits < 8 || reg_bits > 64) {
		goto out;
	}
	ut64 v_sign = 1ULL << (reg_bits - 1);
	ut64 v_max = reg_bits == 64 ? UT64_MAX : ((1ULL << reg_bits) - 1ULL);
	if (max_idx + 1 >= v_sign) {
		goto out;
	}
	if (max_idx > 0 &&
		probe_pred_branch_dir(analysis, &cmp_ops, &cjmp, cmpreg, pc_bits, max_idx,
			bb->addr, other_addr, NULL) != 1) {
		goto out;
	}
	if (probe_pred_branch_dir(analysis, &cmp_ops, &cjmp, cmpreg, pc_bits, max_idx + 1,
		    bb->addr, other_addr, NULL) != 0) {
		goto out;
	}
	if (probe_pred_branch_dir(analysis, &cmp_ops, &cjmp, cmpreg, pc_bits, v_sign,
		    bb->addr, other_addr, NULL) != 0) {
		goto out;
	}
	if (probe_pred_branch_dir(analysis, &cmp_ops, &cjmp, cmpreg, pc_bits, v_max,
		    bb->addr, other_addr, NULL) != 0) {
		goto out;
	}

	rz_str_ncpy(reg_buf, cmpreg, reg_buf_sz);
	*max_idx_out = max_idx;
	ok = true;
out:
	rz_vector_fini(&cmp_ops);
	rz_analysis_op_fini(&cjmp);
	return ok;
}

static bool try_enumerate_bounded_table(RzAnalysis *analysis, const RzAnalysisBlock *pred,
	const RzAnalysisBlock *bb, const RzAnalysisOp *term_op, const char *cmpreg,
	ut64 max_idx, ut32 pc_bits, ut32 max_win, RzVector /*<ut64>*/ *targets_out) {
	if (!pred || !cmpreg || max_idx >= CFG_REPAIR_MAX_ENUM_CASES) {
		return false;
	}
	RzILAbsState *pred_state = new_seeded_state(analysis, pc_bits);
	if (!pred_state) {
		return false;
	}
	bool ok = eval_bb_prefix_into_state(analysis, &pred_state, pred, UT64_MAX, pc_bits, max_win);
	if (!ok) {
		rz_il_abs_state_free(pred_state);
		return false;
	}

	RzVector /*<CfgRepairLiftedInsn>*/ bb_ops;
	rz_vector_init(&bb_ops, sizeof(CfgRepairLiftedInsn), cfg_repair_lifted_insn_fini, NULL);
	RzAnalysisOp term_lifted = { 0 };
	const RzAnalysisOp *eval_term = term_op;
	RzVector /*<ut64>*/ tmp;
	rz_vector_init(&tmp, sizeof(ut64), NULL, NULL);
	bool res = false;

	if (!lift_bb_prefix_ops(analysis, bb, term_op->addr, max_win, &bb_ops)) {
		goto out;
	}
	if (!term_op->il_op) {
		if (!lift_insn_at(analysis, term_op->addr, &term_lifted) || !term_lifted.il_op) {
			goto out;
		}
		eval_term = &term_lifted;
	}

	for (ut64 idx = 0; idx <= max_idx; idx++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			goto out;
		}
		RzILAbsState *st = rz_il_abs_state_clone(pred_state);
		if (!st) {
			goto out;
		}
		bool step_ok = seed_index_reg(analysis, st, cmpreg, pc_bits, idx, NULL);
		if (step_ok) {
			step_ok = eval_lifted_ops_into_state(analysis, &st, &bb_ops, pc_bits);
		}
		RzILAbsStepResult step = { 0 };
		if (step_ok) {
			step_ok = eval_term_op_in_state(analysis, st, eval_term, &step);
		}
		rz_il_abs_state_free(st);
		if (!step_ok || step.unmodeled || !step.has_jmp || !step.jmp_is_const ||
			step.jmp_target == term_op->addr ||
			!rz_analysis_cfg_repair_is_valid_target(analysis, step.jmp_target)) {
			goto out;
		}
		if (!rz_vector_push(&tmp, &step.jmp_target)) {
			goto out;
		}
	}

	ut64 *t;
	rz_vector_foreach (&tmp, t) {
		if (!rz_vector_push(targets_out, t)) {
			goto out;
		}
	}
	res = rz_vector_len(targets_out) > 0;
out:
	rz_vector_fini(&tmp);
	rz_analysis_op_fini(&term_lifted);
	rz_vector_fini(&bb_ops);
	rz_il_abs_state_free(pred_state);
	return res;
}

/* Check whether an instruction is a binary select (cmovcc BRANCH, lifted setcc SET with ITE,
 * or unlifted x86 setcc r8 with RZ_ANALYSIS_OP_TYPE_CMOV + RZ_IL_OP_EMPTY). */
static bool is_binary_select_insn(RzAnalysis *analysis, const RzAnalysisOp *op, ut32 pc_bits,
	bool *is_setcc_out, char *reg_buf, size_t reg_buf_sz, bool *merge_low8_out) {
	if (!op || !op->il_op) {
		return false;
	}
	const RzILOpEffect *eff = op->il_op;
	if (eff->code == RZ_IL_OP_BRANCH && eff->op.branch.true_eff && eff->op.branch.false_eff) {
		*is_setcc_out = false;
		reg_buf[0] = '\0';
		*merge_low8_out = false;
		return true;
	}
	if (eff->code == RZ_IL_OP_SET && !eff->op.set.is_local && eff->op.set.v && eff->op.set.x) {
		const RzILOpPure *rhs = eff->op.set.x;
		if (rhs->code == RZ_IL_OP_ITE) {
			*is_setcc_out = true;
			rz_str_ncpy(reg_buf, eff->op.set.v, reg_buf_sz);
			*merge_low8_out = false;
			return true;
		}
		if (rhs->code == RZ_IL_OP_LOGOR && rhs->op.logor.y &&
			rhs->op.logor.y->code == RZ_IL_OP_CAST &&
			rhs->op.logor.y->op.cast.val &&
			rhs->op.logor.y->op.cast.val->code == RZ_IL_OP_ITE) {
			*is_setcc_out = true;
			rz_str_ncpy(reg_buf, eff->op.set.v, reg_buf_sz);
			*merge_low8_out = true;
			return true;
		}
	}
	if (eff->code == RZ_IL_OP_EMPTY && (op->type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_CMOV &&
		analysis->reg && analysis->iob.io) {
		ut8 buf[CFG_REPAIR_MAX_INSN_BYTES] = { 0 };
		int nread = analysis->iob.nread_at
			? analysis->iob.nread_at(analysis->iob.io, op->addr, buf, sizeof(buf))
			: (analysis->iob.read_at && analysis->iob.read_at(analysis->iob.io, op->addr, buf, sizeof(buf)) ? (int)sizeof(buf) : 0);
		if (nread > 0) {
			RzAnalysisOp vop = { 0 };
			rz_analysis_op_init(&vop);
			int sz = rz_analysis_op(analysis, &vop, op->addr, buf, nread, RZ_ANALYSIS_OP_MASK_VAL);
			bool matched = false;
			if (sz > 0 && vop.dst && !vop.dst->memref && vop.dst->reg && vop.dst->reg->name &&
				vop.dst->reg->size == 8) {
				RzRegItem *ri = rz_reg_get(analysis->reg, vop.dst->reg->name, RZ_REG_TYPE_GPR);
				RzRegItem *parent = ri ? rz_reg_get_at(analysis->reg, RZ_REG_TYPE_GPR, (int)pc_bits, BITS2BYTES(ri->offset)) : NULL;
				if (parent && parent->name && parent->offset == ri->offset) {
					*is_setcc_out = true;
					rz_str_ncpy(reg_buf, parent->name, reg_buf_sz);
					*merge_low8_out = true;
					matched = true;
				}
			}
			rz_analysis_op_fini(&vop);
			if (matched) {
				return true;
			}
		}
	}
	return false;
}

static void inv_remove_reg(CfgRepairFcnInvariants *inv, const char *reg_name) {
	if (!inv || !reg_name) {
		return;
	}
	for (size_t i = 0; i < inv->count;) {
		if (RZ_STR_EQ(inv->regs[i].name, reg_name)) {
			inv->regs[i] = inv->regs[--inv->count];
		} else {
			i++;
		}
	}
}

static void effect_prune_written_invs(const RzILOpEffect *eff, CfgRepairFcnInvariants *inv, int depth) {
	if (!eff || !inv || inv->count == 0 || depth > 32) {
		return;
	}
	switch (eff->code) {
	case RZ_IL_OP_SET:
		if (!eff->op.set.is_local && eff->op.set.v) {
			inv_remove_reg(inv, eff->op.set.v);
		}
		break;
	case RZ_IL_OP_SEQ:
		effect_prune_written_invs(eff->op.seq.x, inv, depth + 1);
		effect_prune_written_invs(eff->op.seq.y, inv, depth + 1);
		break;
	case RZ_IL_OP_BRANCH:
		effect_prune_written_invs(eff->op.branch.true_eff, inv, depth + 1);
		effect_prune_written_invs(eff->op.branch.false_eff, inv, depth + 1);
		break;
	case RZ_IL_OP_REPEAT:
		effect_prune_written_invs(eff->op.repeat.data_eff, inv, depth + 1);
		break;
	default:
		break;
	}
}

static bool fcn_contains_bb_addr(const RzAnalysisFunction *fcn, ut64 addr) {
	if (!fcn || !fcn->bbs || addr == UT64_MAX) {
		return false;
	}
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		const RzAnalysisBlock *b = *it;
		if (b && b->addr == addr) {
			return true;
		}
	}
	return false;
}

/* Return true only if bb provably cannot transfer control to any other block inside fcn
 * (e.g. a leaf RET epilogue or direct tail-call outside fcn, never an unresolved indirect jump). */
static bool bb_is_leaf_exit(RzAnalysis *analysis, const RzAnalysisFunction *fcn, const RzAnalysisBlock *bb) {
	if (!bb || !bb->ninstr || bb->switch_op || bb->fail != UT64_MAX) {
		return false;
	}
	if (bb->jump != UT64_MAX) {
		return !fcn_contains_bb_addr(fcn, bb->jump);
	}
	ut64 last_addr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)bb, bb->ninstr - 1);
	if (last_addr == UT64_MAX) {
		return false;
	}
	ut8 buf[CFG_REPAIR_MAX_INSN_BYTES] = { 0 };
	int nread = analysis->iob.nread_at
		? analysis->iob.nread_at(analysis->iob.io, last_addr, buf, sizeof(buf))
		: (analysis->iob.read_at && analysis->iob.read_at(analysis->iob.io, last_addr, buf, sizeof(buf)) ? (int)sizeof(buf) : 0);
	if (nread <= 0) {
		return false;
	}
	RzAnalysisOp op = { 0 };
	rz_analysis_op_init(&op);
	int sz = rz_analysis_op(analysis, &op, last_addr, buf, nread, RZ_ANALYSIS_OP_MASK_BASIC);
	ut32 otype = op.type & RZ_ANALYSIS_OP_TYPE_MASK;
	bool leaf = sz > 0 &&
		((otype == RZ_ANALYSIS_OP_TYPE_RET && op.cond == RZ_TYPE_COND_AL) ||
			otype == RZ_ANALYSIS_OP_TYPE_TRAP || otype == RZ_ANALYSIS_OP_TYPE_ILL);
	rz_analysis_op_fini(&op);
	return leaf;
}

static bool slot_ranges_overlap(st64 a_lo, ut32 a_bytes, st64 b_lo, ut32 b_bytes) {
	if (a_bytes == 0 || b_bytes == 0) {
		return false;
	}
	st64 a_hi = a_lo + (st64)a_bytes;
	st64 b_hi = b_lo + (st64)b_bytes;
	return a_lo < b_hi && b_lo < a_hi;
}

static void inv_prune_slot_range(CfgRepairFcnInvariants *inv, st64 lo, ut32 nbytes) {
	if (!inv || inv->slot_count == 0 || nbytes == 0) {
		return;
	}
	for (size_t i = 0; i < inv->slot_count;) {
		ut32 sbytes = inv->slots[i].width / 8;
		if (slot_ranges_overlap(inv->slots[i].rel_sp_delta, sbytes, lo, nbytes)) {
			inv->slots[i] = inv->slots[--inv->slot_count];
		} else {
			i++;
		}
	}
}

static bool effect_writes_var(const RzILOpEffect *eff, const char *name, int depth) {
	if (!eff || !name || depth > 32) {
		return false;
	}
	switch (eff->code) {
	case RZ_IL_OP_SET:
		return !eff->op.set.is_local && eff->op.set.v && RZ_STR_EQ(eff->op.set.v, name);
	case RZ_IL_OP_SEQ:
		return effect_writes_var(eff->op.seq.x, name, depth + 1) ||
			effect_writes_var(eff->op.seq.y, name, depth + 1);
	case RZ_IL_OP_BRANCH:
		return effect_writes_var(eff->op.branch.true_eff, name, depth + 1) ||
			effect_writes_var(eff->op.branch.false_eff, name, depth + 1);
	case RZ_IL_OP_REPEAT:
		return effect_writes_var(eff->op.repeat.data_eff, name, depth + 1);
	default:
		return false;
	}
}

static bool effect_has_store(const RzILOpEffect *eff, int depth) {
	if (!eff || depth > 32) {
		return false;
	}
	switch (eff->code) {
	case RZ_IL_OP_STORE:
	case RZ_IL_OP_STOREW:
		return true;
	case RZ_IL_OP_SEQ:
		return effect_has_store(eff->op.seq.x, depth + 1) ||
			effect_has_store(eff->op.seq.y, depth + 1);
	case RZ_IL_OP_BRANCH:
		return effect_has_store(eff->op.branch.true_eff, depth + 1) ||
			effect_has_store(eff->op.branch.false_eff, depth + 1);
	case RZ_IL_OP_REPEAT:
		return effect_has_store(eff->op.repeat.data_eff, depth + 1);
	default:
		return false;
	}
}

static void record_entry_stack_effect(RzILAbsState *st, const RzILOpEffect *eff,
	RZ_NULLABLE const char *sp_name, RZ_NULLABLE const char *bp_name,
	CfgRepairFcnInvariants *raw_slots, bool *saw_sp_escape_all,
	st64 *escaped_deltas, size_t *n_escaped, size_t max_escaped) {
	if (!st || !eff) {
		return;
	}
	if (eff->code == RZ_IL_OP_STOREW && eff->op.storew.key && eff->op.storew.value) {
		RzILAbsVal kval = { 0 };
		RzILAbsVal vval = { 0 };
		rz_il_abs_state_eval_pure(st, eff->op.storew.key, &kval);
		rz_il_abs_state_eval_pure(st, eff->op.storew.value, &vval);
		if (kval.kind == RZ_IL_ABS_STACK_OFF) {
			ut32 nbytes = vval.width >= 8 ? (vval.width / 8) : 8;
			inv_prune_slot_range(raw_slots, kval.data.stack_delta, nbytes);
			ut64 cval = 0;
			if ((vval.width == 32 || vval.width == 64) &&
				rz_il_abs_val_is_const_u64(&vval, &cval) &&
				raw_slots->slot_count < CFG_REPAIR_MAX_INV_SLOTS) {
				CfgRepairConstStackSlot *dst = &raw_slots->slots[raw_slots->slot_count++];
				dst->rel_sp_delta = kval.data.stack_delta;
				dst->val = cval;
				dst->width = vval.width;
			}
		}
		rz_il_abs_val_fini(&kval);
		rz_il_abs_val_fini(&vval);
	} else if (eff->code == RZ_IL_OP_STORE && eff->op.store.key) {
		RzILAbsVal kval = { 0 };
		rz_il_abs_state_eval_pure(st, eff->op.store.key, &kval);
		if (kval.kind == RZ_IL_ABS_STACK_OFF) {
			inv_prune_slot_range(raw_slots, kval.data.stack_delta, 1);
		}
		rz_il_abs_val_fini(&kval);
	} else if (eff->code == RZ_IL_OP_SET && !eff->op.set.is_local && eff->op.set.v && eff->op.set.x) {
		if ((!sp_name || !RZ_STR_EQ(eff->op.set.v, sp_name)) &&
			(!bp_name || !RZ_STR_EQ(eff->op.set.v, bp_name))) {
			RzILAbsVal vval = { 0 };
			rz_il_abs_state_eval_pure(st, eff->op.set.x, &vval);
			if (vval.kind == RZ_IL_ABS_STACK_OFF) {
				if (*n_escaped < max_escaped) {
					escaped_deltas[(*n_escaped)++] = vval.data.stack_delta;
				} else {
					*saw_sp_escape_all = true;
				}
			}
			rz_il_abs_val_fini(&vval);
		}
	} else if (eff->code == RZ_IL_OP_SEQ && effect_has_store(eff, 0)) {
		/* Compound sequence with memory store (e.g. push/cmpxchg): conservatively clear
		 * any slot overwritten by push/SP store via SP delta when simple, else keep
		 * only after checking top-level push pattern. */
		if (eff->op.seq.x && eff->op.seq.x->code == RZ_IL_OP_SET &&
			sp_name && eff->op.seq.x->op.set.v && RZ_STR_EQ(eff->op.seq.x->op.set.v, sp_name)) {
			/* push reg writes below previous SP, cannot overwrite existing higher slots */
		} else if (eff->op.seq.y && eff->op.seq.y->code == RZ_IL_OP_STOREW) {
			record_entry_stack_effect(st, eff->op.seq.y, sp_name, bp_name, raw_slots,
				saw_sp_escape_all, escaped_deltas, n_escaped, max_escaped);
		}
	}
}

static void prune_non_entry_stack_access(RzAnalysis *analysis, ut64 iaddr, ut32 otype,
	const char *sp_name, RZ_NULLABLE const char *bp_name, CfgRepairFcnInvariants *inv_out) {
	if (!inv_out || inv_out->slot_count == 0 || !sp_name) {
		return;
	}
	ut8 buf[CFG_REPAIR_MAX_INSN_BYTES] = { 0 };
	int nread = analysis->iob.nread_at
		? analysis->iob.nread_at(analysis->iob.io, iaddr, buf, sizeof(buf))
		: (analysis->iob.read_at && analysis->iob.read_at(analysis->iob.io, iaddr, buf, sizeof(buf)) ? (int)sizeof(buf) : 0);
	if (nread <= 0) {
		inv_out->slot_count = 0;
		return;
	}
	RzAnalysisOp vop = { 0 };
	rz_analysis_op_init(&vop);
	int sz = rz_analysis_op(analysis, &vop, iaddr, buf, nread, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
	if (sz <= 0) {
		rz_analysis_op_fini(&vop);
		inv_out->slot_count = 0;
		return;
	}
	if (otype == RZ_ANALYSIS_OP_TYPE_LEA) {
		/* If a non-SP/non-FP register takes the address of a stack offset, prune any
		 * spill slot that could alias that escaped local address. */
		if (vop.src[0] && vop.src[0]->reg && vop.src[0]->reg->name) {
			const char *base = vop.src[0]->reg->name;
			bool is_sp = RZ_STR_EQ(base, sp_name);
			bool is_fp = inv_out->has_fp && bp_name && RZ_STR_EQ(base, bp_name);
			if (is_sp || is_fp) {
				bool dst_is_sp_or_fp = vop.dst && vop.dst->reg && vop.dst->reg->name &&
					(RZ_STR_EQ(vop.dst->reg->name, sp_name) ||
						(bp_name && RZ_STR_EQ(vop.dst->reg->name, bp_name)));
				if (!dst_is_sp_or_fp) {
					if (vop.src[0]->regdelta) {
						inv_out->slot_count = 0;
					} else {
						st64 base_off = is_sp ? 0 : inv_out->fp_rel_sp_delta;
						st64 esc = base_off + vop.src[0]->delta;
						inv_prune_slot_range(inv_out, esc - 8, 0x208);
					}
				}
			}
		}
		rz_analysis_op_fini(&vop);
		return;
	}
	if (vop.dst && vop.dst->memref) {
		ut32 nbytes = vop.dst->memref >= 8 ? (ut32)(vop.dst->memref / 8) : (ut32)vop.dst->memref;
		if (nbytes == 0) {
			nbytes = 8;
		}
		if (vop.dst->reg && vop.dst->reg->name) {
			const char *base = vop.dst->reg->name;
			bool is_sp = RZ_STR_EQ(base, sp_name);
			bool is_fp = bp_name && RZ_STR_EQ(base, bp_name);
			if (is_sp) {
				if (vop.dst->regdelta) {
					inv_out->slot_count = 0;
				} else {
					inv_prune_slot_range(inv_out, vop.dst->delta, nbytes);
				}
			} else if (is_fp) {
				if (!inv_out->has_fp || vop.dst->regdelta) {
					inv_out->slot_count = 0;
				} else {
					inv_prune_slot_range(inv_out, inv_out->fp_rel_sp_delta + vop.dst->delta, nbytes);
				}
			}
		} else {
			inv_out->slot_count = 0;
		}
	}
	rz_analysis_op_fini(&vop);
}

/* Compute ABI callee-saved registers and fixed-frame stack-spill constants proven at the end
 * of fcn->addr and never overwritten in any non-entry, non-exit basic block of fcn. */
static void collect_fcn_invariants(RzAnalysis *analysis, const RzAnalysisFunction *fcn,
	ut32 pc_bits, ut32 max_win, CfgRepairFcnInvariants *inv_out) {
	memset(inv_out, 0, sizeof(*inv_out));
	inv_out->computed = true;
	if (!analysis || !fcn || !fcn->bbs || rz_pvector_len(fcn->bbs) > CFG_REPAIR_MAX_INV_BBS) {
		return;
	}
	const RzAnalysisBlock *entry_bb = NULL;
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		const RzAnalysisBlock *b = *it;
		if (b && b->addr == fcn->addr) {
			entry_bb = b;
			break;
		}
	}
	if (!entry_bb || !entry_bb->ninstr) {
		return;
	}
	RzILAbsState *st = new_seeded_state(analysis, pc_bits);
	if (!st) {
		return;
	}
	const char *sp_name = analysis->reg ? rz_reg_get_name(analysis->reg, RZ_REG_NAME_SP) : NULL;
	const char *bp_name = analysis->reg ? rz_reg_get_name(analysis->reg, RZ_REG_NAME_BP) : NULL;
	CfgRepairFcnInvariants raw_slots = { 0 };
	st64 escaped_deltas[16] = { 0 };
	size_t n_escaped = 0;
	bool saw_sp_escape_all = false;

	ut64 stop_addr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)entry_bb, entry_bb->ninstr - 1);
	int end_idx = entry_bb->ninstr;
	if (stop_addr != UT64_MAX && end_idx > 0) {
		end_idx--;
	}
	/* Entry prologues often load callee-saved table bases and stack spills early in
	 * large entry blocks; walk up to CFG_REPAIR_MAX_WINDOW instructions from index 0. */
	ut32 entry_win = max_win < CFG_REPAIR_MAX_WINDOW ? CFG_REPAIR_MAX_WINDOW : max_win;
	int start_idx = end_idx > (int)entry_win ? (end_idx - (int)entry_win) : 0;
	for (int i = start_idx; i < end_idx; i++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			rz_il_abs_state_free(st);
			return;
		}
		ut64 iaddr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)entry_bb, i);
		if (iaddr == UT64_MAX) {
			break;
		}
		CfgRepairLiftedInsn item = { 0 };
		item.valid = lift_insn_at(analysis, iaddr, &item.op);
		if (item.valid && item.op.il_op) {
			if (item.op.il_op->code == RZ_IL_OP_EMPTY &&
				(item.op.type & RZ_ANALYSIS_OP_TYPE_MASK) != RZ_ANALYSIS_OP_TYPE_NOP) {
				st64 simd_sp_delta = 0;
				ut32 simd_bytes = 0;
				bool simd_is_fp = false;
				CfgRepairEmptyOpKind ek = classify_empty_il_op(analysis, iaddr, pc_bits,
					NULL, 0, &simd_sp_delta, &simd_bytes, &simd_is_fp);
				if (ek == CFG_EMPTY_OP_SIMD_STORE && raw_slots.slot_count > 0) {
					const RzILAbsVal *base_v = (!simd_is_fp && sp_name)
						? rz_il_abs_state_get_global(st, sp_name)
						: ((simd_is_fp && bp_name) ? rz_il_abs_state_get_global(st, bp_name) : NULL);
					if (simd_bytes > 0 && base_v && base_v->kind == RZ_IL_ABS_STACK_OFF) {
						inv_prune_slot_range(&raw_slots, base_v->data.stack_delta + simd_sp_delta, simd_bytes);
					} else {
						raw_slots.slot_count = 0;
					}
				} else if (ek != CFG_EMPTY_OP_SIMD_REG) {
					raw_slots.slot_count = 0;
				}
			} else {
				record_entry_stack_effect(st, item.op.il_op, sp_name, bp_name, &raw_slots,
					&saw_sp_escape_all, escaped_deltas, &n_escaped, RZ_ARRAY_SIZE(escaped_deltas));
			}
		}
		bool ok = eval_lifted_op_into_state_ex(analysis, fcn, NULL, &st, &item, pc_bits, true);
		if (item.valid) {
			rz_analysis_op_fini(&item.op);
		}
		if (!ok) {
			rz_il_abs_state_free(st);
			return;
		}
	}
	save_callee_saved_consts(analysis, fcn, st, pc_bits, inv_out);
	inv_out->computed = true;

	/* Convert surviving entry stack spills from SP_0-relative to entry-exit-SP-relative */
	if (sp_name && raw_slots.slot_count > 0 && !saw_sp_escape_all) {
		const RzILAbsVal *spv = rz_il_abs_state_get_global(st, sp_name);
		if (spv && spv->kind == RZ_IL_ABS_STACK_OFF) {
			st64 entry_sp_delta = spv->data.stack_delta;
			for (size_t si = 0; si < raw_slots.slot_count; si++) {
				st64 abs_d = raw_slots.slots[si].rel_sp_delta;
				ut32 sbytes = raw_slots.slots[si].width / 8;
				bool escaped = false;
				for (size_t ei = 0; ei < n_escaped; ei++) {
					if (slot_ranges_overlap(abs_d, sbytes, escaped_deltas[ei] - 8, 0x208)) {
						escaped = true;
						break;
					}
				}
				if (!escaped && inv_out->slot_count < CFG_REPAIR_MAX_INV_SLOTS) {
					CfgRepairConstStackSlot *dst = &inv_out->slots[inv_out->slot_count++];
					dst->rel_sp_delta = abs_d - entry_sp_delta;
					dst->val = raw_slots.slots[si].val;
					dst->width = raw_slots.slots[si].width;
				}
			}
			if (bp_name && inv_out->slot_count > 0) {
				const RzILAbsVal *bpv = rz_il_abs_state_get_global(st, bp_name);
				if (bpv && bpv->kind == RZ_IL_ABS_STACK_OFF) {
					inv_out->has_fp = true;
					rz_str_ncpy(inv_out->fp_name, bp_name, sizeof(inv_out->fp_name));
					inv_out->fp_rel_sp_delta = bpv->data.stack_delta - entry_sp_delta;
				}
			}
		}
	}
	rz_il_abs_state_free(st);
	if (inv_out->count == 0 && inv_out->slot_count == 0) {
		return;
	}

	/* Verify none of the candidate callee-saved registers or stack slots are written
	 * in any non-entry, non-exit BB. */
	size_t scanned_ops = 0;
	rz_pvector_foreach (fcn->bbs, it) {
		if ((inv_out->count == 0 && inv_out->slot_count == 0) || rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		const RzAnalysisBlock *b = *it;
		if (!b || b == entry_bb || !b->ninstr || bb_is_leaf_exit(analysis, fcn, b)) {
			continue;
		}
		for (int i = 0; i < b->ninstr && (inv_out->count > 0 || inv_out->slot_count > 0); i++) {
			if (++scanned_ops > CFG_REPAIR_MAX_INV_OPS || rz_interrupt_is_breaked(analysis->intr)) {
				inv_out->count = 0;
				inv_out->slot_count = 0;
				inv_out->has_fp = false;
				return;
			}
			ut64 iaddr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)b, i);
			if (iaddr == UT64_MAX) {
				inv_out->count = 0;
				inv_out->slot_count = 0;
				inv_out->has_fp = false;
				return;
			}
			RzAnalysisOp op = { 0 };
			if (!lift_insn_at(analysis, iaddr, &op)) {
				inv_out->count = 0;
				inv_out->slot_count = 0;
				inv_out->has_fp = false;
				return;
			}
			ut32 otype = op.type & RZ_ANALYSIS_OP_TYPE_MASK;
			if (otype == RZ_ANALYSIS_OP_TYPE_CALL || otype == RZ_ANALYSIS_OP_TYPE_UCALL ||
				otype == RZ_ANALYSIS_OP_TYPE_RCALL || otype == RZ_ANALYSIS_OP_TYPE_ICALL ||
				otype == RZ_ANALYSIS_OP_TYPE_IRCALL || otype == RZ_ANALYSIS_OP_TYPE_CCALL ||
				otype == RZ_ANALYSIS_OP_TYPE_UCCALL) {
				/* ABI callee-saved registers and non-escaped stack slots survive calls */
				rz_analysis_op_fini(&op);
				continue;
			}
			if (otype == RZ_ANALYSIS_OP_TYPE_SWI || otype == RZ_ANALYSIS_OP_TYPE_TRAP || !op.il_op) {
				rz_analysis_op_fini(&op);
				inv_out->count = 0;
				inv_out->slot_count = 0;
				inv_out->has_fp = false;
				return;
			}
			if (op.il_op->code == RZ_IL_OP_EMPTY) {
				if (otype == RZ_ANALYSIS_OP_TYPE_NOP) {
					rz_analysis_op_fini(&op);
					continue;
				}
				char setcc_parent[32] = { 0 };
				st64 simd_sp_delta = 0;
				ut32 simd_bytes = 0;
				bool simd_is_fp = false;
				CfgRepairEmptyOpKind ek = classify_empty_il_op(analysis, iaddr, pc_bits,
					setcc_parent, sizeof(setcc_parent),
					&simd_sp_delta, &simd_bytes, &simd_is_fp);
				rz_analysis_op_fini(&op);
				if (ek == CFG_EMPTY_OP_SIMD_REG) {
					continue;
				}
				if (ek == CFG_EMPTY_OP_SIMD_STORE) {
					if (inv_out->slot_count > 0) {
						if (simd_bytes > 0 && !simd_is_fp) {
							inv_prune_slot_range(inv_out, simd_sp_delta, simd_bytes);
						} else if (simd_bytes > 0 && simd_is_fp && inv_out->has_fp) {
							inv_prune_slot_range(inv_out, inv_out->fp_rel_sp_delta + simd_sp_delta, simd_bytes);
						} else {
							inv_out->slot_count = 0;
						}
					}
					continue;
				}
				if (ek == CFG_EMPTY_OP_SETCC && setcc_parent[0]) {
					inv_remove_reg(inv_out, setcc_parent);
					continue;
				}
				inv_out->count = 0;
				inv_out->slot_count = 0;
				inv_out->has_fp = false;
				return;
			}
			effect_prune_written_invs(op.il_op, inv_out, 0);
			if (inv_out->slot_count > 0) {
				if (sp_name && effect_writes_var(op.il_op, sp_name, 0)) {
					/* Non-fixed stack frame invalidates entry-SP-relative slots */
					inv_out->slot_count = 0;
					inv_out->has_fp = false;
				} else {
					if (inv_out->has_fp && effect_writes_var(op.il_op, inv_out->fp_name, 0)) {
						inv_out->has_fp = false;
					}
					if (otype == RZ_ANALYSIS_OP_TYPE_LEA || effect_has_store(op.il_op, 0)) {
						prune_non_entry_stack_access(analysis, iaddr, otype, sp_name, bp_name, inv_out);
					}
				}
			}
			rz_analysis_op_fini(&op);
		}
	}
}

static bool eval_ops_range_into_state_ex(RzAnalysis *analysis, RZ_NULLABLE const RzAnalysisFunction *fcn,
	RZ_NULLABLE const CfgRepairFcnInvariants *inv,
	RzILAbsState **st_ptr, const RzVector /*<CfgRepairLiftedInsn>*/ *ops, size_t start_idx,
	size_t end_idx, ut32 pc_bits, bool preserve_callee_saved) {
	for (size_t i = start_idx; i < end_idx; i++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			return false;
		}
		const CfgRepairLiftedInsn *li = rz_vector_index_ptr((RzVector *)ops, i);
		if (li && !eval_lifted_op_into_state_ex(analysis, fcn, inv, st_ptr, li, pc_bits, preserve_callee_saved)) {
			return false;
		}
	}
	return true;
}

static bool eval_bb_prefix_into_state_ex(RzAnalysis *analysis, RZ_NULLABLE const RzAnalysisFunction *fcn,
	RZ_NULLABLE const CfgRepairFcnInvariants *inv,
	RzILAbsState **st_ptr, const RzAnalysisBlock *bb, ut64 stop_addr, ut32 pc_bits, ut32 max_win,
	bool preserve_callee_saved) {
	int end_idx = bb->ninstr;
	if (stop_addr != UT64_MAX && end_idx > 0 &&
		rz_analysis_block_get_op_addr((RzAnalysisBlock *)bb, end_idx - 1) == stop_addr) {
		end_idx--;
	}
	int start_idx = end_idx > (int)max_win ? (end_idx - (int)max_win) : 0;

	for (int i = start_idx; i < end_idx; i++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			return false;
		}
		ut64 iaddr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)bb, i);
		if (iaddr == UT64_MAX) {
			break;
		}
		CfgRepairLiftedInsn item = { 0 };
		item.valid = lift_insn_at(analysis, iaddr, &item.op);
		bool ok = eval_lifted_op_into_state_ex(analysis, fcn, inv, st_ptr, &item, pc_bits, preserve_callee_saved);
		if (item.valid) {
			rz_analysis_op_fini(&item.op);
		}
		if (!ok) {
			return false;
		}
	}
	return true;
}

static bool eval_single_pred_chain_into_state(RzAnalysis *analysis, const RzAnalysisFunction *fcn,
	RZ_NULLABLE const CfgRepairFcnInvariants *inv,
	const RzAnalysisBlock *pred, RzILAbsState **st_ptr, ut32 pc_bits, ut32 max_win,
	bool preserve_callee_saved) {
	/* Walk back up to 3 single-predecessor ancestors so callee-saved table bases
	 * (e.g. r14/r12 set in entry or earlier block) propagate into chained indirect branches. */
	const RzAnalysisBlock *chain[4];
	size_t depth = 0;
	const RzAnalysisBlock *cur = pred;
	while (cur && depth < 4) {
		bool dup = false;
		for (size_t k = 0; k < depth; k++) {
			if (chain[k] == cur) {
				dup = true;
				break;
			}
		}
		if (dup) {
			break;
		}
		chain[depth++] = cur;
		if (cur->addr == fcn->addr) {
			break;
		}
		const RzAnalysisBlock *only_pred = NULL;
		size_t pcount = 0;
		void **it;
		rz_pvector_foreach (fcn->bbs, it) {
			const RzAnalysisBlock *cand = *it;
			if (!cand || cand == cur) {
				continue;
			}
			bool hits = (cand->jump == cur->addr || cand->fail == cur->addr);
			if (!hits && cand->switch_op && cand->switch_op->cases) {
				void **cit;
				rz_pvector_foreach (cand->switch_op->cases, cit) {
					const RzAnalysisCaseOp *cop = *cit;
					if (cop && cop->jump == cur->addr) {
						hits = true;
						break;
					}
				}
			}
			if (hits) {
				only_pred = cand;
				pcount++;
				if (pcount > 1) {
					break;
				}
			}
		}
		if (pcount != 1) {
			break;
		}
		cur = only_pred;
	}
	for (size_t idx = depth; idx > 0; idx--) {
		if (!eval_bb_prefix_into_state_ex(analysis, fcn, inv, st_ptr, chain[idx - 1], UT64_MAX, pc_bits, max_win, preserve_callee_saved)) {
			return false;
		}
	}
	return true;
}

static bool eval_multi_select_path(RzAnalysis *analysis, const RzAnalysisFunction *fcn,
	RZ_NULLABLE const RzAnalysisBlock *pred, RZ_NULLABLE const CfgRepairFcnInvariants *inv,
	const RzVector /*<CfgRepairLiftedInsn>*/ *bb_ops,
	const CfgRepairSelectOp *sels, size_t n_sels, ut32 dir_mask,
	const RzAnalysisOp *eval_term, ut32 pc_bits, ut32 max_win, ut64 *target_out) {
	RzILAbsState *st = new_seeded_state(analysis, pc_bits);
	if (!st) {
		return false;
	}
	bool preserve_cs = inv != NULL;
	bool ok = seed_invariants_into_state(analysis, st, pc_bits, inv);
	if (ok && pred) {
		ok = eval_single_pred_chain_into_state(analysis, fcn, inv, pred, &st, pc_bits, max_win, preserve_cs);
	}
	size_t cursor = 0;
	for (size_t si = 0; ok && si < n_sels; si++) {
		const CfgRepairSelectOp *so = &sels[si];
		ok = eval_ops_range_into_state_ex(analysis, fcn, inv, &st, bb_ops, cursor, so->idx, pc_bits, preserve_cs);
		if (!ok) {
			break;
		}
		int dir = (dir_mask >> si) & 1;
		const CfgRepairLiftedInsn *sel = rz_vector_index_ptr((RzVector *)bb_ops, so->idx);
		if (!sel || !sel->op.il_op) {
			ok = false;
		} else if (!so->is_setcc) {
			RzILOpEffect *chosen = dir ? sel->op.il_op->op.branch.true_eff : sel->op.il_op->op.branch.false_eff;
			RzILAbsStepResult sstep = { 0 };
			ok = rz_il_abs_state_eval_effect(st, chosen, &sstep) && !sstep.unmodeled;
		} else if (so->reg[0]) {
			RzILAbsVal v;
			if (so->merge_low8) {
				const RzILAbsVal *cur = rz_il_abs_state_get_global(st, so->reg);
				ut64 old_zeros = 0;
				ut64 old_ones = 0;
				if (cur && cur->kind == RZ_IL_ABS_KNOWN_BITS && cur->width == pc_bits) {
					old_zeros = cur->data.bits.zeros;
					old_ones = cur->data.bits.ones;
				}
				ut64 low_mask = 0xffULL;
				ut64 val = dir ? 1ULL : 0ULL;
				ut64 new_zeros = (old_zeros & ~low_mask) | ((~val) & low_mask);
				ut64 new_ones = (old_ones & ~low_mask) | (val & low_mask);
				rz_il_abs_val_init_known_bits(&v, pc_bits, new_zeros, new_ones);
			} else {
				rz_il_abs_val_init_const(&v, pc_bits, dir ? 1ULL : 0ULL);
			}
			ok = rz_il_abs_state_set_global(st, so->reg, &v);
		} else {
			ok = false;
		}
		cursor = so->idx + 1;
	}
	if (ok) {
		ok = eval_ops_range_into_state_ex(analysis, fcn, inv, &st, bb_ops, cursor, rz_vector_len(bb_ops), pc_bits, preserve_cs);
	}
	RzILAbsStepResult step = { 0 };
	if (ok) {
		ok = eval_term_op_in_state(analysis, st, eval_term, &step);
	}
	rz_il_abs_state_free(st);
	if (!ok || step.unmodeled || !step.has_jmp || !step.jmp_is_const ||
		step.jmp_target == eval_term->addr ||
		!rz_analysis_cfg_repair_is_valid_target(analysis, step.jmp_target)) {
		return false;
	}
	*target_out = step.jmp_target;
	return true;
}

static bool try_resolve_binary_select_indirect(RzAnalysis *analysis, const RzAnalysisFunction *fcn,
	const RzAnalysisBlock *bb, const RzAnalysisOp *term_op,
	const RzAnalysisBlock *const *preds, size_t n_preds,
	RZ_NULLABLE const CfgRepairFcnInvariants *inv, ut32 pc_bits, ut32 max_win,
	RzVector /*<ut64>*/ *targets_out) {
	RzVector /*<CfgRepairLiftedInsn>*/ bb_ops;
	rz_vector_init(&bb_ops, sizeof(CfgRepairLiftedInsn), cfg_repair_lifted_insn_fini, NULL);
	RzAnalysisOp term_lifted = { 0 };
	const RzAnalysisOp *eval_term = term_op;
	RzVector /*<ut64>*/ found;
	rz_vector_init(&found, sizeof(ut64), NULL, NULL);
	bool resolved = false;

	if (!lift_bb_prefix_ops(analysis, bb, term_op->addr, max_win, &bb_ops)) {
		goto beach;
	}
	if (!term_op->il_op) {
		if (!lift_insn_at(analysis, term_op->addr, &term_lifted) || !term_lifted.il_op) {
			goto beach;
		}
		eval_term = &term_lifted;
	}

	/* Collect up to CFG_REPAIR_MAX_SELECTS binary-select ops (cmovcc/setcc) near the end of bb_ops */
	size_t n_ops = rz_vector_len(&bb_ops);
	CfgRepairSelectOp rev_sels[CFG_REPAIR_MAX_SELECTS];
	size_t n_rev = 0;
	for (size_t i = n_ops; i > 0 && n_rev < CFG_REPAIR_MAX_SELECTS; i--) {
		const CfgRepairLiftedInsn *li = rz_vector_index_ptr(&bb_ops, i - 1);
		CfgRepairSelectOp cand = { 0 };
		if (li && is_binary_select_insn(analysis, &li->op, pc_bits, &cand.is_setcc, cand.reg, sizeof(cand.reg), &cand.merge_low8)) {
			cand.idx = i - 1;
			rev_sels[n_rev++] = cand;
		}
	}
	if (n_rev == 0) {
		goto beach;
	}

	/* Try k = 1 (last select, 2 paths), then k = 2 (4 paths), then k = 3 (8 paths) */
	for (size_t k = 1; k <= n_rev && !resolved; k++) {
		CfgRepairSelectOp sels[CFG_REPAIR_MAX_SELECTS];
		for (size_t j = 0; j < k; j++) {
			sels[j] = rev_sels[k - 1 - j]; /* ascending op order */
		}
		ut32 n_combos = 1U << k;
		rz_vector_clear(&found);
		bool ok_k = true;
		if (n_preds == 0) {
			for (ut32 mask = 0; ok_k && mask < n_combos; mask++) {
				ut64 t = UT64_MAX;
				if (!eval_multi_select_path(analysis, fcn, NULL, inv, &bb_ops, sels, k, mask, eval_term, pc_bits, max_win, &t)) {
					ok_k = false;
				} else if (rz_vector_len(&found) >= CFG_REPAIR_MAX_TARGETS || !vec_add_unique_u64(&found, t)) {
					ok_k = false;
				}
			}
		} else {
			for (size_t pi = 0; ok_k && pi < n_preds; pi++) {
				for (ut32 mask = 0; ok_k && mask < n_combos; mask++) {
					ut64 t = UT64_MAX;
					if (!eval_multi_select_path(analysis, fcn, preds[pi], inv, &bb_ops, sels, k, mask, eval_term, pc_bits, max_win, &t)) {
						ok_k = false;
					} else if (rz_vector_len(&found) >= CFG_REPAIR_MAX_TARGETS || !vec_add_unique_u64(&found, t)) {
						ok_k = false;
					}
				}
			}
		}
		if (ok_k && rz_vector_len(&found) > 0) {
			ut64 *t;
			resolved = true;
			rz_vector_foreach (&found, t) {
				if (!rz_vector_push(targets_out, t)) {
					resolved = false;
					break;
				}
			}
		}
	}

beach:
	rz_vector_fini(&found);
	rz_analysis_op_fini(&term_lifted);
	rz_vector_fini(&bb_ops);
	return resolved;
}

static ut32 popcount_u64(ut64 x) {
	ut32 c = 0;
	while (x) {
		x &= x - 1;
		c++;
	}
	return c;
}

static void record_effect_small_domains(const RzAnalysis *analysis, const RzILAbsState *st,
	const RzILOpEffect *eff, size_t op_idx, CfgRepairSmallDomainCand *cands, size_t *n_cands, int depth) {
	if (!eff || !st || depth > 16) {
		return;
	}
	switch (eff->code) {
	case RZ_IL_OP_SET: {
		if (eff->op.set.is_local || !eff->op.set.v) {
			return;
		}
		if (analysis->reg) {
			RzRegItem *ri = rz_reg_get(analysis->reg, eff->op.set.v, RZ_REG_TYPE_GPR);
			if (!ri) {
				return;
			}
			const char *sp = rz_reg_get_name(analysis->reg, RZ_REG_NAME_SP);
			const char *pc = rz_reg_get_name(analysis->reg, RZ_REG_NAME_PC);
			if ((sp && RZ_STR_EQ(eff->op.set.v, sp)) || (pc && RZ_STR_EQ(eff->op.set.v, pc))) {
				return;
			}
		}
		const RzILAbsVal *val = rz_il_abs_state_get_global(st, eff->op.set.v);
		if (!val || val->kind != RZ_IL_ABS_KNOWN_BITS || val->width == 0 || val->width > 64) {
			return;
		}
		ut64 wmask = val->width == 64 ? UT64_MAX : ((1ULL << val->width) - 1ULL);
		ut64 unk = (~(val->data.bits.zeros | val->data.bits.ones)) & wmask;
		ut32 n_unk = popcount_u64(unk);
		if (n_unk < 1 || n_unk > CFG_REPAIR_MAX_DOMAIN_UNK_BITS) {
			return;
		}
		CfgRepairSmallDomainCand cand = { 0 };
		cand.op_idx = op_idx;
		rz_str_ncpy(cand.reg, eff->op.set.v, sizeof(cand.reg));
		cand.width = val->width;
		cand.zeros = val->data.bits.zeros & wmask;
		cand.ones = val->data.bits.ones & wmask;
		cand.unk_bits = n_unk;
		if (*n_cands < CFG_REPAIR_MAX_DOMAIN_CANDS) {
			cands[(*n_cands)++] = cand;
		} else {
			memmove(cands, cands + 1, (CFG_REPAIR_MAX_DOMAIN_CANDS - 1) * sizeof(*cands));
			cands[CFG_REPAIR_MAX_DOMAIN_CANDS - 1] = cand;
		}
		break;
	}
	case RZ_IL_OP_SEQ:
		record_effect_small_domains(analysis, st, eff->op.seq.x, op_idx, cands, n_cands, depth + 1);
		record_effect_small_domains(analysis, st, eff->op.seq.y, op_idx, cands, n_cands, depth + 1);
		break;
	default:
		break;
	}
}

/* Strategy 4: Soundly enumerate a GPR whose known-bits mask has <= 5 unknown bits (<= 32 values),
 * e.g. masked switch indices followed by MBA/opaque-zero arithmetic such as
 * ((edx >> 29) & 3) + C1 + C2 where C1 + C2 == 0 mod 2^32. */
static bool try_resolve_small_domain_indirect(RzAnalysis *analysis, const RzAnalysisFunction *fcn,
	const RzAnalysisBlock *bb, const RzAnalysisOp *term_op,
	RZ_NULLABLE const RzAnalysisBlock *pred, RZ_NULLABLE const CfgRepairFcnInvariants *inv,
	ut32 pc_bits, ut32 max_win, RzVector /*<ut64>*/ *targets_out) {
	RzVector /*<CfgRepairLiftedInsn>*/ bb_ops;
	rz_vector_init(&bb_ops, sizeof(CfgRepairLiftedInsn), cfg_repair_lifted_insn_fini, NULL);
	RzAnalysisOp term_lifted = { 0 };
	const RzAnalysisOp *eval_term = term_op;
	RzILAbsState *st = NULL;
	RzVector /*<ut64>*/ found;
	rz_vector_init(&found, sizeof(ut64), NULL, NULL);
	bool resolved = false;
	bool preserve_cs = inv != NULL;

	if (!lift_bb_prefix_ops(analysis, bb, term_op->addr, max_win, &bb_ops)) {
		goto beach;
	}
	if (!term_op->il_op) {
		if (!lift_insn_at(analysis, term_op->addr, &term_lifted) || !term_lifted.il_op) {
			goto beach;
		}
		eval_term = &term_lifted;
	}

	st = new_seeded_state(analysis, pc_bits);
	if (!st || !seed_invariants_into_state(analysis, st, pc_bits, inv)) {
		goto beach;
	}
	if (pred && !eval_single_pred_chain_into_state(analysis, fcn, inv, pred, &st, pc_bits, max_win, preserve_cs)) {
		goto beach;
	}

	CfgRepairSmallDomainCand cands[CFG_REPAIR_MAX_DOMAIN_CANDS];
	size_t n_cands = 0;
	size_t n_ops = rz_vector_len(&bb_ops);
	for (size_t i = 0; i < n_ops; i++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			goto beach;
		}
		const CfgRepairLiftedInsn *li = rz_vector_index_ptr(&bb_ops, i);
		if (!li || !eval_lifted_op_into_state_ex(analysis, fcn, inv, &st, li, pc_bits, preserve_cs)) {
			goto beach;
		}
		if (li->valid && li->op.il_op) {
			record_effect_small_domains(analysis, st, li->op.il_op, i, cands, &n_cands, 0);
		}
	}
	rz_il_abs_state_free(st);
	st = NULL;

	for (size_t ci = n_cands; ci > 0 && !resolved; ci--) {
		const CfgRepairSmallDomainCand *cand = &cands[ci - 1];
		ut64 wmask = cand->width == 64 ? UT64_MAX : ((1ULL << cand->width) - 1ULL);
		ut64 unk = (~(cand->zeros | cand->ones)) & wmask;
		ut32 bit_pos[CFG_REPAIR_MAX_DOMAIN_UNK_BITS];
		ut32 nb = 0;
		for (ut32 b = 0; b < cand->width && nb < CFG_REPAIR_MAX_DOMAIN_UNK_BITS; b++) {
			if ((unk >> b) & 1ULL) {
				bit_pos[nb++] = b;
			}
		}
		if (nb == 0 || nb != cand->unk_bits) {
			continue;
		}
		RzILAbsState *base = new_seeded_state(analysis, pc_bits);
		if (!base) {
			continue;
		}
		bool ok_base = seed_invariants_into_state(analysis, base, pc_bits, inv);
		if (ok_base && pred) {
			ok_base = eval_single_pred_chain_into_state(analysis, fcn, inv, pred, &base, pc_bits, max_win, preserve_cs);
		}
		if (ok_base) {
			ok_base = eval_ops_range_into_state_ex(analysis, fcn, inv, &base, &bb_ops, 0, cand->op_idx + 1, pc_bits, preserve_cs);
		}
		if (!ok_base) {
			rz_il_abs_state_free(base);
			continue;
		}

		ut32 n_vals = 1U << nb;
		rz_vector_clear(&found);
		bool all_ok = true;
		for (ut32 m = 0; all_ok && m < n_vals; m++) {
			if (rz_interrupt_is_breaked(analysis->intr)) {
				all_ok = false;
				break;
			}
			ut64 concrete = cand->ones;
			for (ut32 j = 0; j < nb; j++) {
				if ((m >> j) & 1U) {
					concrete |= (1ULL << bit_pos[j]);
				}
			}
			RzILAbsState *cur = rz_il_abs_state_clone(base);
			if (!cur) {
				all_ok = false;
				break;
			}
			RzILAbsVal cv;
			rz_il_abs_val_init_const(&cv, cand->width, concrete);
			bool step_ok = rz_il_abs_state_set_global(cur, cand->reg, &cv);
			if (step_ok) {
				step_ok = eval_ops_range_into_state_ex(analysis, fcn, inv, &cur, &bb_ops, cand->op_idx + 1, n_ops, pc_bits, preserve_cs);
			}
			RzILAbsStepResult step = { 0 };
			if (step_ok) {
				step_ok = eval_term_op_in_state(analysis, cur, eval_term, &step);
			}
			rz_il_abs_state_free(cur);
			if (!step_ok || step.unmodeled || !step.has_jmp || !step.jmp_is_const ||
				step.jmp_target == eval_term->addr ||
				!rz_analysis_cfg_repair_is_valid_target(analysis, step.jmp_target)) {
				all_ok = false;
				break;
			}
			if (rz_vector_len(&found) >= CFG_REPAIR_MAX_ENUM_CASES || !vec_add_unique_u64(&found, step.jmp_target)) {
				all_ok = false;
				break;
			}
		}
		rz_il_abs_state_free(base);
		if (all_ok && rz_vector_len(&found) > 0) {
			ut64 *t;
			resolved = true;
			rz_vector_foreach (&found, t) {
				if (!rz_vector_push(targets_out, t)) {
					resolved = false;
					break;
				}
			}
		}
	}

beach:
	rz_il_abs_state_free(st);
	rz_vector_fini(&found);
	rz_analysis_op_fini(&term_lifted);
	rz_vector_fini(&bb_ops);
	return resolved;
}

RZ_IPI RZ_OWN CfgRepairFcnInvariants *rz_analysis_cfg_repair_invariants_new(void) {
	return RZ_NEW0(CfgRepairFcnInvariants);
}

RZ_IPI void rz_analysis_cfg_repair_invariants_free(RZ_NULLABLE CfgRepairFcnInvariants *inv) {
	free(inv);
}

static const CfgRepairFcnInvariants *get_or_collect_invariants(RzAnalysis *analysis,
	const RzAnalysisFunction *fcn, ut32 pc_bits, ut32 max_win,
	RZ_NULLABLE CfgRepairFcnInvariants *cache, CfgRepairFcnInvariants *local_buf) {
	if (cache) {
		if (!cache->computed) {
			collect_fcn_invariants(analysis, fcn, pc_bits, max_win, cache);
		}
		return cache;
	}
	collect_fcn_invariants(analysis, fcn, pc_bits, max_win, local_buf);
	return local_buf;
}

/**
 * \brief Resolve an indirect jump strictly from intra-block semantics (single concrete
 * target, intra-block cmovcc/setcc select, or intra-block small-domain mask).
 */
RZ_IPI bool rz_analysis_cfg_repair_resolve_indirect_intrablock(RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL const RzAnalysisFunction *fcn, RZ_NONNULL const RzAnalysisBlock *bb,
	RZ_NONNULL const RzAnalysisOp *term_op, RZ_OUT RZ_NONNULL RzVector /*<ut64>*/ *targets_out) {
	rz_return_val_if_fail(analysis && fcn && bb && term_op && targets_out, false);
	if (!analysis->cur || !analysis->cur->il_config || !analysis->iob.io) {
		return false;
	}
	ut32 pc_bits = analysis->bits > 0 ? (ut32)analysis->bits : 64;
	ut32 max_win = analysis->opt.deobf_max_window ? analysis->opt.deobf_max_window : CFG_REPAIR_DEFAULT_WINDOW;
	if (max_win > CFG_REPAIR_MAX_WINDOW) {
		max_win = CFG_REPAIR_MAX_WINDOW;
	}
	ut32 eval_win = bb->addr == fcn->addr ? CFG_REPAIR_MAX_WINDOW : max_win;

	/* Fast check: single concrete target (e.g. mov eax, 1; lea rdx, [tbl]; jmp rax) */
	RzILAbsStepResult step = { 0 };
	if (rz_analysis_cfg_repair_eval_bb(analysis, bb, term_op, &step) &&
		!step.unmodeled && step.has_jmp && step.jmp_is_const &&
		step.jmp_target != term_op->addr &&
		rz_analysis_cfg_repair_is_valid_target(analysis, step.jmp_target)) {
		return rz_vector_push(targets_out, &step.jmp_target) != NULL;
	}

	CfgRepairFcnInvariants empty_inv = { 0 };
	if (try_resolve_binary_select_indirect(analysis, fcn, bb, term_op, NULL, 0, &empty_inv, pc_bits, eval_win, targets_out)) {
		return true;
	}
	return try_resolve_small_domain_indirect(analysis, fcn, bb, term_op, NULL, &empty_inv, pc_bits, eval_win, targets_out);
}

/**
 * \brief Resolve an indirect jump terminator using optional cached per-function invariants.
 */
RZ_IPI bool rz_analysis_cfg_repair_resolve_indirect_cached(RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL const RzAnalysisFunction *fcn, RZ_NONNULL const RzAnalysisBlock *bb,
	RZ_NONNULL const RzAnalysisOp *term_op, RZ_INOUT RZ_NULLABLE CfgRepairFcnInvariants *inv_cache,
	RZ_OUT RZ_NONNULL RzVector /*<ut64>*/ *targets_out) {
	rz_return_val_if_fail(analysis && fcn && bb && term_op && targets_out, false);
	if (!analysis->cur || !analysis->cur->il_config || !analysis->iob.io || !fcn->bbs) {
		return false;
	}
	ut32 pc_bits = analysis->bits > 0 ? (ut32)analysis->bits : 64;
	ut32 max_win = analysis->opt.deobf_max_window ? analysis->opt.deobf_max_window : CFG_REPAIR_DEFAULT_WINDOW;
	if (max_win > CFG_REPAIR_MAX_WINDOW) {
		max_win = CFG_REPAIR_MAX_WINDOW;
	}
	/* For function entry blocks (or blocks shared across functions), only intra-block
	 * binary-select / small-domain recovery with zero predecessor assumptions is sound. */
	if (bb->addr == fcn->addr || (bb->fcns && rz_list_length(bb->fcns) > 1)) {
		ut32 eval_win = bb->addr == fcn->addr ? CFG_REPAIR_MAX_WINDOW : max_win;
		CfgRepairFcnInvariants empty_inv = { 0 };
		if (try_resolve_binary_select_indirect(analysis, fcn, bb, term_op, NULL, 0, &empty_inv, pc_bits, eval_win, targets_out)) {
			return true;
		}
		return try_resolve_small_domain_indirect(analysis, fcn, bb, term_op, NULL, &empty_inv, pc_bits, eval_win, targets_out);
	}

	/* Collect immediate predecessors of bb in fcn, including switch edges and self-loops */
	const RzAnalysisBlock *preds[CFG_REPAIR_MAX_PREDS];
	size_t n_preds = 0;
	bool too_many_preds = false;
	bool has_self_loop = (bb->jump == bb->addr || bb->fail == bb->addr);
	bool has_switch_pred = false;
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		const RzAnalysisBlock *cand = *it;
		if (!cand) {
			continue;
		}
		bool targets_bb = (cand->jump == bb->addr || cand->fail == bb->addr);
		if (!targets_bb && cand->switch_op && cand->switch_op->cases) {
			void **cit;
			rz_pvector_foreach (cand->switch_op->cases, cit) {
				const RzAnalysisCaseOp *cop = *cit;
				if (cop && cop->jump == bb->addr) {
					targets_bb = true;
					has_switch_pred = true;
					break;
				}
			}
		}
		if (!targets_bb) {
			continue;
		}
		if (cand == bb) {
			has_self_loop = true;
			continue;
		}
		if (n_preds >= CFG_REPAIR_MAX_PREDS) {
			too_many_preds = true;
			break;
		}
		preds[n_preds++] = cand;
	}
	if (has_self_loop || n_preds == 0 || too_many_preds) {
		CfgRepairFcnInvariants local_inv = { 0 };
		const CfgRepairFcnInvariants *inv = get_or_collect_invariants(analysis, fcn, pc_bits, max_win, inv_cache, &local_inv);
		if (try_resolve_binary_select_indirect(analysis, fcn, bb, term_op, NULL, 0, inv, pc_bits, max_win, targets_out)) {
			return true;
		}
		return try_resolve_small_domain_indirect(analysis, fcn, bb, term_op, NULL, inv, pc_bits, max_win, targets_out);
	}

	/* Strategy 1: Every immediate predecessor path proves a concrete executable target */
	if (!has_switch_pred) {
		RzVector /*<CfgRepairLiftedInsn>*/ bb_ops;
		rz_vector_init(&bb_ops, sizeof(CfgRepairLiftedInsn), cfg_repair_lifted_insn_fini, NULL);
		RzAnalysisOp term_lifted = { 0 };
		const RzAnalysisOp *eval_term = term_op;
		RzVector /*<ut64>*/ found;
		rz_vector_init(&found, sizeof(ut64), NULL, NULL);

		bool prep_ok = lift_bb_prefix_ops(analysis, bb, term_op->addr, max_win, &bb_ops);
		if (prep_ok && !term_op->il_op) {
			if (!lift_insn_at(analysis, term_op->addr, &term_lifted) || !term_lifted.il_op) {
				prep_ok = false;
			} else {
				eval_term = &term_lifted;
			}
		}

		bool all_proven = prep_ok;
		for (size_t i = 0; all_proven && i < n_preds; i++) {
			if (rz_interrupt_is_breaked(analysis->intr)) {
				all_proven = false;
				break;
			}
			RzILAbsState *st = new_seeded_state(analysis, pc_bits);
			if (!st) {
				all_proven = false;
				break;
			}
			bool ok = eval_bb_prefix_into_state(analysis, &st, preds[i], UT64_MAX, pc_bits, max_win);
			if (ok) {
				ok = eval_lifted_ops_into_state(analysis, &st, &bb_ops, pc_bits);
			}
			RzILAbsStepResult step = { 0 };
			if (ok) {
				ok = eval_term_op_in_state(analysis, st, eval_term, &step);
			}
			rz_il_abs_state_free(st);
			if (!ok || step.unmodeled || !step.has_jmp || !step.jmp_is_const ||
				step.jmp_target == term_op->addr ||
				!rz_analysis_cfg_repair_is_valid_target(analysis, step.jmp_target)) {
				all_proven = false;
				break;
			}
			if (rz_vector_len(&found) >= CFG_REPAIR_MAX_TARGETS || !vec_add_unique_u64(&found, step.jmp_target)) {
				all_proven = false;
				break;
			}
		}
		if (all_proven && rz_vector_len(&found) > 0) {
			ut64 *t;
			bool pushed = true;
			rz_vector_foreach (&found, t) {
				if (!rz_vector_push(targets_out, t)) {
					pushed = false;
					break;
				}
			}
			rz_vector_fini(&found);
			rz_analysis_op_fini(&term_lifted);
			rz_vector_fini(&bb_ops);
			return pushed;
		}
		rz_vector_fini(&found);
		rz_analysis_op_fini(&term_lifted);
		rz_vector_fini(&bb_ops);
	}

	/* Strategy 2: Single immediate dominating bounds check (cmp reg, N; ja/jae/jb/jbe) -> enumerate idx = 0..max_idx */
	if (n_preds == 1 && !has_switch_pred) {
		char cmpreg_buf[32] = { 0 };
		ut64 max_idx = UT64_MAX;
		if (extract_pred_unsigned_bound(analysis, preds[0], bb, pc_bits,
			    cmpreg_buf, sizeof(cmpreg_buf), &max_idx)) {
			if (try_enumerate_bounded_table(analysis, preds[0], bb, term_op, cmpreg_buf,
				    max_idx, pc_bits, max_win, targets_out)) {
				return true;
			}
		}
	}
	/* Strategy 3: Binary-select (cmovcc/setcc) RO-table indirect branch */
	if (try_resolve_binary_select_indirect(analysis, fcn, bb, term_op, preds, n_preds, NULL, pc_bits, max_win, targets_out)) {
		return true;
	}
	if (try_resolve_binary_select_indirect(analysis, fcn, bb, term_op, NULL, 0, NULL, pc_bits, max_win, targets_out)) {
		return true;
	}
	/* Strategy 4 (fast intra-block): Known-bits small-domain enumeration */
	if (try_resolve_small_domain_indirect(analysis, fcn, bb, term_op, n_preds == 1 ? preds[0] : NULL, NULL, pc_bits, max_win, targets_out)) {
		return true;
	}

	/* Lazy fallback with proven function-invariant callee-saved entry constants and
	 * fixed-frame stack-spill constants (surviving multi-predecessor merges and calls). */
	CfgRepairFcnInvariants local_inv = { 0 };
	const CfgRepairFcnInvariants *inv = get_or_collect_invariants(analysis, fcn, pc_bits, max_win, inv_cache, &local_inv);
	if (try_resolve_binary_select_indirect(analysis, fcn, bb, term_op, preds, n_preds, inv, pc_bits, max_win, targets_out)) {
		return true;
	}
	if (try_resolve_binary_select_indirect(analysis, fcn, bb, term_op, NULL, 0, inv, pc_bits, max_win, targets_out)) {
		return true;
	}
	if (try_resolve_small_domain_indirect(analysis, fcn, bb, term_op, n_preds == 1 ? preds[0] : NULL, inv, pc_bits, max_win, targets_out)) {
		return true;
	}
	return false;
}

/**
 * \brief Resolve an indirect jump terminator by analyzing immediate predecessor paths or a
 * single dominating unsigned bounds check, or an intra-block binary select (cmovcc/setcc).
 *
 * Returns true if a non-empty, completely proven set of valid executable targets was written
 * to \p targets_out (an initialized RzVector of ut64).
 */
RZ_API bool rz_analysis_cfg_repair_resolve_indirect(RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL const RzAnalysisFunction *fcn, RZ_NONNULL const RzAnalysisBlock *bb,
	RZ_NONNULL const RzAnalysisOp *term_op, RZ_OUT RZ_NONNULL RzVector /*<ut64>*/ *targets_out) {
	return rz_analysis_cfg_repair_resolve_indirect_cached(analysis, fcn, bb, term_op, NULL, targets_out);
}
