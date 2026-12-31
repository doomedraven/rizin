// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Bounded RzIL abstract-evaluation CFG repair for obfuscated control flow
 */

#include "analysis_private.h"
#include <rz_il/rz_il_abstract.h>
#include <rz_types_overflow.h>
#include <string.h>

#define CFG_REPAIR_MAX_INSN_BYTES 32
#define CFG_REPAIR_DEFAULT_WINDOW 32
#define CFG_REPAIR_MAX_WINDOW     256
#define CFG_REPAIR_MAX_PREDS      8
#define CFG_REPAIR_MAX_TARGETS    16
#define CFG_REPAIR_MAX_ENUM_CASES 64

static bool cfg_repair_is_dynamic_reloc_section(const char *name) {
	if (!name) {
		return false;
	}
	return RZ_STR_EQ(name, ".got") || RZ_STR_EQ(name, ".got.plt") ||
		RZ_STR_EQ(name, ".plt.got") || RZ_STR_EQ(name, ".idata") ||
		RZ_STR_EQ(name, ".dynamic") || RZ_STR_EQ(name, ".data.rel.ro");
}

static bool cfg_repair_read_ro(ut64 addr, RZ_OUT RZ_NONNULL ut8 *buf, size_t len, RZ_NULLABLE void *user) {
	RzAnalysis *analysis = user;
	if (!analysis || !analysis->iob.io || !analysis->iob.read_at || len == 0 ||
		UT64_ADD_OVFCHK(addr, len)) {
		return false;
	}
	/* When a binary object is loaded, check section permissions directly:
	 * file-backed IO maps opened read-only mask out RZ_PERM_W even for .data/.got.
	 */
	if (analysis->binb.bin && analysis->binb.get_bin_object &&
		analysis->binb.get_bin_object(analysis->binb.bin) && analysis->binb.get_vsect_at) {
		RzBinSection *sec = analysis->binb.get_vsect_at(analysis->binb.bin, addr);
		if (!sec || !(sec->perm & RZ_PERM_R) || (sec->perm & RZ_PERM_W) ||
			cfg_repair_is_dynamic_reloc_section(sec->name)) {
			return false;
		}
		if (addr < sec->vaddr || (addr - sec->vaddr) > sec->vsize ||
			len > sec->vsize - (addr - sec->vaddr)) {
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
	if (!call_op->il_op || !rz_analysis_cfg_repair_is_valid_target(analysis, call_op->jump)) {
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
	if (UT64_ADD_OVFCHK(op1.addr, (ut64)op1.size)) {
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
	if (!rz_il_abs_state_eval_effect(st, call_op->il_op, &step)) {
		goto out;
	}
	if (!rz_il_abs_state_eval_effect(st, op1.il_op, &step)) {
		goto out;
	}
	if (!rz_il_abs_state_eval_effect(st, op2.il_op, &step)) {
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

static bool eval_bb_prefix_into_state(RzAnalysis *analysis, RzILAbsState **st_ptr,
	const RzAnalysisBlock *bb, ut64 stop_addr, ut32 pc_bits, ut32 max_win) {
	int end_idx = bb->ninstr;
	if (stop_addr != UT64_MAX && end_idx > 0 &&
		rz_analysis_block_get_op_addr((RzAnalysisBlock *)bb, end_idx - 1) == stop_addr) {
		end_idx--;
	}
	int start_idx = end_idx > (int)max_win ? (end_idx - (int)max_win) : 0;

	for (int i = start_idx; i < end_idx; i++) {
		ut64 iaddr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)bb, i);
		if (iaddr == UT64_MAX) {
			break;
		}
		RzAnalysisOp wop = { 0 };
		if (!lift_insn_at(analysis, iaddr, &wop)) {
			rz_il_abs_state_free(*st_ptr);
			*st_ptr = new_seeded_state(analysis, pc_bits);
			if (!*st_ptr) {
				return false;
			}
			continue;
		}
		ut32 wtype = wop.type & RZ_ANALYSIS_OP_TYPE_MASK;
		if (wtype == RZ_ANALYSIS_OP_TYPE_CALL) {
			if (rz_analysis_cfg_repair_is_getpc_call(analysis, &wop)) {
				if (wop.il_op) {
					rz_il_abs_state_eval_effect(*st_ptr, wop.il_op, NULL);
				}
			} else if (!try_eval_getpc_thunk(analysis, *st_ptr, &wop)) {
				rz_il_abs_state_free(*st_ptr);
				*st_ptr = new_seeded_state(analysis, pc_bits);
				rz_analysis_op_fini(&wop);
				if (!*st_ptr) {
					return false;
				}
				continue;
			}
			rz_analysis_op_fini(&wop);
			continue;
		}
		if (wtype == RZ_ANALYSIS_OP_TYPE_UCALL || wtype == RZ_ANALYSIS_OP_TYPE_RCALL ||
			wtype == RZ_ANALYSIS_OP_TYPE_ICALL || wtype == RZ_ANALYSIS_OP_TYPE_IRCALL ||
			wtype == RZ_ANALYSIS_OP_TYPE_CCALL || wtype == RZ_ANALYSIS_OP_TYPE_UCCALL ||
			wtype == RZ_ANALYSIS_OP_TYPE_SWI || wtype == RZ_ANALYSIS_OP_TYPE_TRAP ||
			!wop.il_op ||
			(wop.il_op->code == RZ_IL_OP_EMPTY && wtype != RZ_ANALYSIS_OP_TYPE_NOP)) {
			rz_il_abs_state_free(*st_ptr);
			*st_ptr = new_seeded_state(analysis, pc_bits);
			rz_analysis_op_fini(&wop);
			if (!*st_ptr) {
				return false;
			}
			continue;
		}
		if (wop.il_op) {
			rz_il_abs_state_eval_effect(*st_ptr, wop.il_op, NULL);
		}
		rz_analysis_op_fini(&wop);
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

static bool vec_add_unique_u64(RzVector *vec, ut64 val) {
	ut64 *it;
	rz_vector_foreach (vec, it) {
		if (*it == val) {
			return true;
		}
	}
	return rz_vector_push(vec, &val) != NULL;
}

static void seed_index_reg(RzAnalysis *analysis, RzILAbsState *st, const char *reg_name, ut32 pc_bits, ut64 idx) {
	if (!reg_name || !*reg_name) {
		return;
	}
	RzILAbsVal v;
	rz_il_abs_val_init_const(&v, pc_bits, idx);
	rz_il_abs_state_set_global(st, reg_name, &v);
	/* Map 32-bit x86 subregister names (eax..r15d) to 64-bit RzIL global names */
	if (pc_bits == 64 && analysis->reg) {
		RzRegItem *ri = rz_reg_get(analysis->reg, reg_name, RZ_REG_TYPE_GPR);
		if (ri && ri->size < 64) {
			RzRegItem *parent = rz_reg_get_at(analysis->reg, RZ_REG_TYPE_GPR, 64, BITS2BYTES(ri->offset));
			if (parent && parent->name && !RZ_STR_EQ(parent->name, reg_name)) {
				rz_il_abs_state_set_global(st, parent->name, &v);
			}
		}
	}
}

static bool try_enumerate_bounded_table(RzAnalysis *analysis, const RzAnalysisBlock *pred,
	const RzAnalysisBlock *bb, const RzAnalysisOp *term_op, const char *cmpreg,
	ut64 cmpval, ut32 pc_bits, ut32 max_win, RzVector *targets_out) {
	if (!cmpreg || cmpval == 0 || cmpval == UT64_MAX || cmpval >= CFG_REPAIR_MAX_ENUM_CASES) {
		return false;
	}
	RzVector tmp;
	rz_vector_init(&tmp, sizeof(ut64), NULL, NULL);
	for (ut64 idx = 0; idx <= cmpval; idx++) {
		RzILAbsState *st = new_seeded_state(analysis, pc_bits);
		if (!st) {
			rz_vector_fini(&tmp);
			return false;
		}
		bool ok = true;
		if (pred && pred != bb) {
			ok = eval_bb_prefix_into_state(analysis, &st, pred, UT64_MAX, pc_bits, max_win);
		}
		if (ok) {
			seed_index_reg(analysis, st, cmpreg, pc_bits, idx);
			ok = eval_bb_prefix_into_state(analysis, &st, bb, term_op->addr, pc_bits, max_win);
		}
		RzILAbsStepResult step = { 0 };
		if (ok) {
			ok = eval_term_op_in_state(analysis, st, term_op, &step);
		}
		rz_il_abs_state_free(st);
		if (!ok || !step.has_jmp || !step.jmp_is_const ||
			!rz_analysis_cfg_repair_is_valid_target(analysis, step.jmp_target)) {
			rz_vector_fini(&tmp);
			return false;
		}
		if (!rz_vector_push(&tmp, &step.jmp_target)) {
			rz_vector_fini(&tmp);
			return false;
		}
	}
	ut64 *t;
	rz_vector_foreach (&tmp, t) {
		if (!rz_vector_push(targets_out, t)) {
			rz_vector_fini(&tmp);
			return false;
		}
	}
	rz_vector_fini(&tmp);
	return rz_vector_len(targets_out) > 0;
}

static bool extract_pred_cmp_bound(RzAnalysis *analysis, const RzAnalysisBlock *pred,
	char *reg_buf, size_t reg_buf_sz, ut64 *bound_out) {
	if (pred->cmpval != UT64_MAX && pred->cmpval > 0 && pred->cmpval < CFG_REPAIR_MAX_ENUM_CASES && pred->cmpreg) {
		rz_str_ncpy(reg_buf, pred->cmpreg, reg_buf_sz);
		*bound_out = pred->cmpval;
		return true;
	}
	if (pred->ninstr < 2) {
		return false;
	}
	ut64 caddr = rz_analysis_block_get_op_addr((RzAnalysisBlock *)pred, pred->ninstr - 2);
	if (caddr == UT64_MAX) {
		return false;
	}
	ut8 buf[CFG_REPAIR_MAX_INSN_BYTES] = { 0 };
	int nread = 0;
	if (analysis->iob.nread_at) {
		nread = analysis->iob.nread_at(analysis->iob.io, caddr, buf, sizeof(buf));
	} else if (analysis->iob.read_at && analysis->iob.read_at(analysis->iob.io, caddr, buf, sizeof(buf))) {
		nread = sizeof(buf);
	}
	if (nread <= 0) {
		return false;
	}
	RzAnalysisOp cmp = { 0 };
	rz_analysis_op_init(&cmp);
	bool ok = false;
	if (rz_analysis_op(analysis, &cmp, caddr, buf, nread, RZ_ANALYSIS_OP_MASK_VAL) > 0 &&
		(cmp.type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_CMP &&
		cmp.dst && !cmp.dst->memref && cmp.dst->reg && cmp.dst->reg->name &&
		cmp.val > 0 && cmp.val < CFG_REPAIR_MAX_ENUM_CASES) {
		rz_str_ncpy(reg_buf, cmp.dst->reg->name, reg_buf_sz);
		*bound_out = cmp.val;
		ok = true;
	}
	rz_analysis_op_fini(&cmp);
	return ok;
}

/**
 * \brief Resolve indirect jump targets at \p term_op via bounded multi-block predecessor
 * slicing or dominating bounds-checked index enumeration.
 *
 * Returns true if a non-empty, completely proven set of valid executable targets was written
 * to \p targets_out (an initialized RzVector of ut64).
 */
RZ_API bool rz_analysis_cfg_repair_resolve_indirect(RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL const RzAnalysisFunction *fcn, RZ_NONNULL const RzAnalysisBlock *bb,
	RZ_NONNULL const RzAnalysisOp *term_op, RZ_OUT RZ_NONNULL RzVector /*<ut64>*/ *targets_out) {
	rz_return_val_if_fail(analysis && fcn && bb && term_op && targets_out, false);
	if (!analysis->cur || !analysis->cur->il_config || !analysis->iob.io || !fcn->bbs) {
		return false;
	}
	ut32 pc_bits = analysis->bits > 0 ? (ut32)analysis->bits : 64;
	ut32 max_win = analysis->opt.deobf_max_window ? analysis->opt.deobf_max_window : CFG_REPAIR_DEFAULT_WINDOW;
	if (max_win > CFG_REPAIR_MAX_WINDOW) {
		max_win = CFG_REPAIR_MAX_WINDOW;
	}

	/* Collect immediate predecessors of bb in fcn */
	const RzAnalysisBlock *preds[CFG_REPAIR_MAX_PREDS];
	size_t n_preds = 0;
	bool too_many_preds = false;
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		const RzAnalysisBlock *cand = *it;
		if (!cand || cand == bb) {
			continue;
		}
		if (cand->jump == bb->addr || cand->fail == bb->addr) {
			if (n_preds >= CFG_REPAIR_MAX_PREDS) {
				too_many_preds = true;
				break;
			}
			preds[n_preds++] = cand;
		}
	}

	/* Strategy 1: Every immediate predecessor path proves a concrete executable target */
	if (n_preds > 0 && !too_many_preds) {
		RzVector found;
		rz_vector_init(&found, sizeof(ut64), NULL, NULL);
		bool all_proven = true;
		for (size_t i = 0; i < n_preds; i++) {
			RzILAbsState *st = new_seeded_state(analysis, pc_bits);
			if (!st) {
				all_proven = false;
				break;
			}
			bool ok = eval_bb_prefix_into_state(analysis, &st, preds[i], UT64_MAX, pc_bits, max_win);
			if (ok) {
				ok = eval_bb_prefix_into_state(analysis, &st, bb, term_op->addr, pc_bits, max_win);
			}
			RzILAbsStepResult step = { 0 };
			if (ok) {
				ok = eval_term_op_in_state(analysis, st, term_op, &step);
			}
			rz_il_abs_state_free(st);
			if (!ok || !step.has_jmp || !step.jmp_is_const ||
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
			rz_vector_foreach (&found, t) {
				if (!rz_vector_push(targets_out, t)) {
					rz_vector_fini(&found);
					return false;
				}
			}
			rz_vector_fini(&found);
			return true;
		}
		rz_vector_fini(&found);
	}

	/* Strategy 2: Dominating bounds check (cmp reg, N; ja default) -> enumerate idx = 0..N */
	char cmpreg_buf[32] = { 0 };
	ut64 cmp_bound = UT64_MAX;
	if (extract_pred_cmp_bound(analysis, bb, cmpreg_buf, sizeof(cmpreg_buf), &cmp_bound)) {
		if (try_enumerate_bounded_table(analysis, NULL, bb, term_op, cmpreg_buf,
			    cmp_bound, pc_bits, max_win, targets_out)) {
			return true;
		}
	}
	for (size_t i = 0; i < n_preds; i++) {
		if (extract_pred_cmp_bound(analysis, preds[i], cmpreg_buf, sizeof(cmpreg_buf), &cmp_bound)) {
			if (try_enumerate_bounded_table(analysis, preds[i], bb, term_op, cmpreg_buf,
				    cmp_bound, pc_bits, max_win, targets_out)) {
				return true;
			}
		}
	}
	return false;
}
