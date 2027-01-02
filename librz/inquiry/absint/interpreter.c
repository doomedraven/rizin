// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Core abstract interpretation
 *
 * The implementation here delegates the actual value abstraction to pluggable RzAbsIntValueDomains
 * and requests information from rizin through callbacks. It is thus able to run on arbitrary threads
 * if the callbacks behave accordingly.
 */

// Our analysis loop works by first performing abstract interpretation until a fixpoint is reached,
// and only in a second pass collecting analysis information from it such as xrefs.
// That is because before the fixpoint, abstract states will not yet represent all possible concrete states.
//
// Other approaches are conceivable, such as doing analysis every time a block is evaluated and if
// it is evaluated again, throwing away the previous results, so we encapsulate the logic for when to
// do what in these functions:

#include "absint_priv.h"
#include <rz_il/rz_il_abstract.h>
#include <rz_types_overflow.h>

typedef enum {
	EVAL_RESULT_OK,
	EVAL_RESULT_ERROR,
	EVAL_RESULT_BREAK
} EvalResult;

/**
 * Runs of a repeat's body in a row while its condition stays true. Past them
 * the condition is taken as unknown: a loop the code never leaves, such as one
 * polling memory, which is not modelled, would run forever otherwise.
 */
#define REPEAT_RUNS_MAX 0x1000

#define ABSINT_PURE_EQ_MAX_DEPTH 4
#define ABSINT_WIDEN_THRESHOLD   4

static bool absint_pure_vars_exist(const RzAbsIntInstance *inst, const RzAbsIntState *astate, const RzILOpPure *p, ut32 depth) {
	if (!inst || !astate || !p || depth > ABSINT_PURE_EQ_MAX_DEPTH) {
		return false;
	}
	switch (p->code) {
	case RZ_IL_OP_B0:
	case RZ_IL_OP_B1:
		return true;
	case RZ_IL_OP_BITV:
		return p->op.bitv.value != NULL;
	case RZ_IL_OP_VAR: {
		if (p->op.var.kind == RZ_IL_VAR_KIND_GLOBAL) {
			return (astate->globals && ht_up_find(astate->globals, p->op.var.hash, NULL) != NULL) ||
				(inst->var_name_hashes && ht_up_find(inst->var_name_hashes, p->op.var.hash, NULL) != NULL);
		}
		HtUP *ht_vals = NULL;
		switch (p->op.var.kind) {
		case RZ_IL_VAR_KIND_LOCAL:
			ht_vals = astate->locals;
			break;
		case RZ_IL_VAR_KIND_LOCAL_PURE:
			ht_vals = astate->lets;
			break;
		default:
			return false;
		}
		return ht_vals && ht_up_find(ht_vals, p->op.var.hash, NULL) != NULL;
	}
	case RZ_IL_OP_MSB:
	case RZ_IL_OP_LSB:
	case RZ_IL_OP_INV:
	case RZ_IL_OP_LOGNOT:
	case RZ_IL_OP_NEG:
	case RZ_IL_OP_IS_ZERO:
		return absint_pure_vars_exist(inst, astate, p->op.unop.x, depth + 1);
	case RZ_IL_OP_CAST:
		return absint_pure_vars_exist(inst, astate, p->op.cast.fill, depth + 1) &&
			absint_pure_vars_exist(inst, astate, p->op.cast.val, depth + 1);
	case RZ_IL_OP_APPEND:
		return absint_pure_vars_exist(inst, astate, p->op.append.high, depth + 1) &&
			absint_pure_vars_exist(inst, astate, p->op.append.low, depth + 1);
	case RZ_IL_OP_SHIFTL:
	case RZ_IL_OP_SHIFTR:
		return absint_pure_vars_exist(inst, astate, p->op.shift.fill_bit, depth + 1) &&
			absint_pure_vars_exist(inst, astate, p->op.shift.x, depth + 1) &&
			absint_pure_vars_exist(inst, astate, p->op.shift.y, depth + 1);
	case RZ_IL_OP_AND:
	case RZ_IL_OP_OR:
	case RZ_IL_OP_XOR:
	case RZ_IL_OP_LOGAND:
	case RZ_IL_OP_LOGOR:
	case RZ_IL_OP_LOGXOR:
	case RZ_IL_OP_ADD:
	case RZ_IL_OP_SUB:
	case RZ_IL_OP_MUL:
	case RZ_IL_OP_DIV:
	case RZ_IL_OP_SDIV:
	case RZ_IL_OP_MOD:
	case RZ_IL_OP_SMOD:
	case RZ_IL_OP_EQ:
	case RZ_IL_OP_ULE:
	case RZ_IL_OP_SLE:
		return absint_pure_vars_exist(inst, astate, p->op.binop.x, depth + 1) &&
			absint_pure_vars_exist(inst, astate, p->op.binop.y, depth + 1);
	case RZ_IL_OP_ITE:
		return absint_pure_vars_exist(inst, astate, p->op.ite.condition, depth + 1) &&
			absint_pure_vars_exist(inst, astate, p->op.ite.x, depth + 1) &&
			absint_pure_vars_exist(inst, astate, p->op.ite.y, depth + 1);
	default:
		return false;
	}
}

static ut32 absint_pure_bv_width_rec(const RzAbsIntRunContext *ctx, const RzILOpPure *px, ut32 depth) {
	if (!px || depth > ABSINT_PURE_EQ_MAX_DEPTH) {
		return 0;
	}
	switch (px->code) {
	case RZ_IL_OP_CAST:
		return px->op.cast.length;
	case RZ_IL_OP_BITV:
		return px->op.bitv.value ? rz_bv_len(px->op.bitv.value) : 0;
	case RZ_IL_OP_VAR: {
		if (px->op.var.kind == RZ_IL_VAR_KIND_GLOBAL) {
			if (!ctx->inst->var_bit_widths) {
				return 0;
			}
			const char *rname = ht_up_find(ctx->inst->var_name_hashes, px->op.var.hash, NULL);
			if (!rname || !RZ_STR_EQ(rname, px->op.var.v)) {
				return 0;
			}
			bool found = false;
			ut64 sz = ht_uu_find(ctx->inst->var_bit_widths, px->op.var.hash, &found);
			// Size-1 bound registers are booleans, not bitvectors.
			return (found && sz > 1) ? (ut32)sz : 0;
		}
		HtUP *ht_vals = NULL;
		if (px->op.var.kind == RZ_IL_VAR_KIND_LOCAL) {
			ht_vals = ctx->astate->locals;
		} else if (px->op.var.kind == RZ_IL_VAR_KIND_LOCAL_PURE) {
			ht_vals = ctx->astate->lets;
		}
		if (!ht_vals || !val_domain(ctx->inst)->val_bit_width) {
			return 0;
		}
		const RzAbsIntVal *av = ht_up_find(ht_vals, px->op.var.hash, NULL);
		return av ? val_domain(ctx->inst)->val_bit_width(av) : 0;
	}
	case RZ_IL_OP_LOGNOT:
	case RZ_IL_OP_NEG:
		return absint_pure_bv_width_rec(ctx, px->op.unop.x, depth + 1);
	case RZ_IL_OP_SHIFTL:
	case RZ_IL_OP_SHIFTR:
		return absint_pure_bv_width_rec(ctx, px->op.shift.x, depth + 1);
	case RZ_IL_OP_LOGAND:
	case RZ_IL_OP_LOGOR:
	case RZ_IL_OP_LOGXOR:
	case RZ_IL_OP_ADD:
	case RZ_IL_OP_SUB:
	case RZ_IL_OP_MUL:
	case RZ_IL_OP_DIV:
	case RZ_IL_OP_SDIV:
	case RZ_IL_OP_MOD:
	case RZ_IL_OP_SMOD: {
		ut32 w = absint_pure_bv_width_rec(ctx, px->op.binop.x, depth + 1);
		return w ? w : absint_pure_bv_width_rec(ctx, px->op.binop.y, depth + 1);
	}
	case RZ_IL_OP_APPEND: {
		ut32 wh = absint_pure_bv_width_rec(ctx, px->op.append.high, depth + 1);
		ut32 wl = absint_pure_bv_width_rec(ctx, px->op.append.low, depth + 1);
		if (!wh || !wl || UT32_ADD_OVFCHK(wh, wl)) {
			return 0;
		}
		return wh + wl;
	}
	case RZ_IL_OP_ITE: {
		ut32 wx = absint_pure_bv_width_rec(ctx, px->op.ite.x, depth + 1);
		return wx ? wx : absint_pure_bv_width_rec(ctx, px->op.ite.y, depth + 1);
	}
	default:
		return 0;
	}
}

static ut32 absint_pure_bv_width(const RzAbsIntRunContext *ctx, const RzILOpPure *px) {
	return absint_pure_bv_width_rec(ctx, px, 0);
}

static const RzILOpPure *absint_pure_complement_base(const RzILOpPure *a, const RzILOpPure *b, RzILOpPureCode inv_code) {
	if (!a || !b) {
		return NULL;
	}
	if (b->code == inv_code && rz_il_op_pure_struct_eq(a, b->op.unop.x, ABSINT_PURE_EQ_MAX_DEPTH)) {
		return a;
	}
	if (a->code == inv_code && rz_il_op_pure_struct_eq(b, a->op.unop.x, ABSINT_PURE_EQ_MAX_DEPTH)) {
		return b;
	}
	return NULL;
}

static bool absint_pure_is_bv_const_odd(const RzILOpPure *op) {
	if (!op || op->code != RZ_IL_OP_BITV || !op->op.bitv.value) {
		return false;
	}
	return rz_bv_len(op->op.bitv.value) > 0 && rz_bv_lsb(op->op.bitv.value);
}

static bool absint_pure_is_adjacent_to(const RzILOpPure *base, const RzILOpPure *other) {
	if (!base || !other) {
		return false;
	}
	if (other->code == RZ_IL_OP_SUB) {
		return rz_il_op_pure_struct_eq(base, other->op.binop.x, ABSINT_PURE_EQ_MAX_DEPTH) &&
			absint_pure_is_bv_const_odd(other->op.binop.y);
	}
	if (other->code == RZ_IL_OP_ADD) {
		return (rz_il_op_pure_struct_eq(base, other->op.binop.x, ABSINT_PURE_EQ_MAX_DEPTH) &&
			       absint_pure_is_bv_const_odd(other->op.binop.y)) ||
			(rz_il_op_pure_struct_eq(base, other->op.binop.y, ABSINT_PURE_EQ_MAX_DEPTH) &&
				absint_pure_is_bv_const_odd(other->op.binop.x));
	}
	return false;
}

static bool absint_pure_is_consecutive_mul_pair(const RzILOpPure *a, const RzILOpPure *b) {
	/* x * (x +/- odd) always has bit 0 equal to 0 */
	return absint_pure_is_adjacent_to(a, b) || absint_pure_is_adjacent_to(b, a);
}

static bool set_const_bv_fill(RzAbsIntInstance *inst, RzAbsIntVal *out, ut32 width, bool all_ones) {
	if (width == 0) {
		return false;
	}
	RzBitVector *bv = rz_bv_new(width);
	if (!bv) {
		return false;
	}
	if (all_ones) {
		rz_bv_set_all(bv, true);
	}
	val_domain(inst)->set_const_bv(out, bv);
	rz_bv_free(bv);
	return true;
}

static EvalResult eval_pure_binop_identities(RzAbsIntRunContext *ctx, RzILOpPureCode code,
	const RzILOpPure *px, const RzILOpPure *py, RzAbsIntVal *out) {
	if (rz_il_op_pure_struct_eq(px, py, ABSINT_PURE_EQ_MAX_DEPTH)) {
		if (!absint_pure_vars_exist(ctx->inst, ctx->astate, px, 0)) {
			return EVAL_RESULT_ERROR;
		}
		if (code == RZ_IL_OP_EQ || code == RZ_IL_OP_ULE || code == RZ_IL_OP_SLE) {
			val_domain(ctx->inst)->set_const_bool(out, true);
			return EVAL_RESULT_OK;
		}
		if (code == RZ_IL_OP_XOR) {
			val_domain(ctx->inst)->set_const_bool(out, false);
			return EVAL_RESULT_OK;
		}
		if (code == RZ_IL_OP_LOGXOR || code == RZ_IL_OP_SUB) {
			ut32 width = absint_pure_bv_width(ctx, px);
			if (set_const_bv_fill(ctx->inst, out, width, false)) {
				return EVAL_RESULT_OK;
			}
		}
		return EVAL_RESULT_ERROR;
	}

	if (code == RZ_IL_OP_AND || code == RZ_IL_OP_OR || code == RZ_IL_OP_XOR) {
		const RzILOpPure *base = absint_pure_complement_base(px, py, RZ_IL_OP_INV);
		if (base && absint_pure_vars_exist(ctx->inst, ctx->astate, base, 0)) {
			val_domain(ctx->inst)->set_const_bool(out, code != RZ_IL_OP_AND);
			return EVAL_RESULT_OK;
		}
	} else if (code == RZ_IL_OP_LOGAND || code == RZ_IL_OP_LOGOR || code == RZ_IL_OP_LOGXOR) {
		const RzILOpPure *base = absint_pure_complement_base(px, py, RZ_IL_OP_LOGNOT);
		if (base && absint_pure_vars_exist(ctx->inst, ctx->astate, base, 0)) {
			ut32 width = absint_pure_bv_width(ctx, base);
			if (set_const_bv_fill(ctx->inst, out, width, code != RZ_IL_OP_LOGAND)) {
				return EVAL_RESULT_OK;
			}
		}
	}
	return EVAL_RESULT_ERROR;
}

/**
 * \brief Adds a comment to \p addr.
 * If there is already a comment at this address \p cmt will be appended to it.
 */
static void interp_add_comment(RzAbsIntRunContext *ctx, ut64 addr, const char *cmt) {
	// building the commment string passed to this function is expensive, so assert that it is only called
	// when actually requested.
	rz_return_if_fail(interp_is_analyzing(ctx) && (ctx->res_dimen & RZ_ABSINT_RESULT_DIMEN_COMMENTS));
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	char *existing = ht_up_find(ctx->res->comments, addr, NULL);
	if (existing) {
		rz_strbuf_appendf(&sb, "%s; ", existing);
	}
	rz_strbuf_append(&sb, cmt);
	char *val = rz_strbuf_drain_nofree(&sb);
	if (!ht_up_update(ctx->res->comments, addr, val)) {
		free(val);
	}
}

RZ_API RZ_OWN RzAbsIntInstance *rz_absint_instance_new(RzAnalysis *analysis, RZ_NONNULL RZ_BORROW const RzAbsIntConfig *config) {
	rz_return_val_if_fail(analysis && config && config->val_domain && config->io_read && config->lift_block, NULL);

	RzAbsIntInstance *inst = RZ_NEW0(RzAbsIntInstance);
	if (!inst) {
		return NULL;
	}
	inst->config = *config;

	const RzAnalysisPlugin *cur = rz_analysis_plugin_current(analysis);
	if (!cur || !cur->arch) {
		goto err_inst;
	}
	if (!cur->il_config) {
		RZ_LOG_ERROR("Plugin %s does not support RzIL.\n", rz_str_get_null(cur->arch));
		goto err_inst;
	}
	inst->arch_name = cur->arch;

	RzAnalysisILContext *il_ctx = rz_analysis_il_context_resolve(analysis);
	if (!il_ctx) {
		RZ_LOG_ERROR("Failed to create analysis IL context.\n");
		goto err_inst;
	}

	inst->il_ctx = il_ctx;
	rz_pvector_init(&inst->val_pool, NULL);
	rz_pvector_init(&inst->state_pool, NULL);

	inst->var_name_hashes = ht_up_new(NULL, free);
	if (!inst->var_name_hashes) {
		goto err_il_ctx;
	}
	inst->var_bit_widths = ht_uu_new();
	if (!inst->var_bit_widths) {
		goto err_var_name_hashes;
	}
	for (size_t i = 0; i < il_ctx->reg_binding->regs_count; i++) {
		const char *rname = il_ctx->reg_binding->regs[i].name;
		ut64 reg_hash = rz_il_var_name_hash(rname);
		if (!ht_up_insert(inst->var_name_hashes, reg_hash, rz_str_dup(rname))) {
			RZ_LOG_ERROR("Hash collision of the register name %s. Hash = 0x%" PFMT64x "\n",
				rname, reg_hash);
			goto err_var_bit_widths;
		}
		ht_uu_insert(inst->var_bit_widths, reg_hash, il_ctx->reg_binding->regs[i].size);
	}

	RzReg *reg = rz_analysis_get_reg(analysis);
	const char *sp_name = reg ? rz_reg_get_name(reg, RZ_REG_NAME_SP) : NULL;
	if (sp_name) {
		ut64 sp_hash = rz_il_var_name_hash(sp_name);
		bool found = false;
		ut64 sp_bits = ht_uu_find(inst->var_bit_widths, sp_hash, &found);
		if (found && sp_bits > 0) {
			inst->sp_reg_hash = sp_hash;
			inst->sp_reg_bits = (ut32)sp_bits;
		}
	}

	return inst;
err_var_bit_widths:
	ht_uu_free(inst->var_bit_widths);
err_var_name_hashes:
	ht_up_free(inst->var_name_hashes);
err_il_ctx:
	rz_analysis_il_context_free(il_ctx);
err_inst:
	free(inst);
	return NULL;
}

RZ_API void rz_absint_instance_free(RZ_OWN RZ_NULLABLE RzAbsIntInstance *inst) {
	if (!inst) {
		return;
	}
	void **it;
	rz_pvector_foreach (&inst->state_pool, it) {
		rz_absint_state_free(inst, *it);
	}
	rz_pvector_fini(&inst->state_pool);
	rz_pvector_foreach (&inst->val_pool, it) {
		val_domain(inst)->val_free(*it);
	}
	rz_pvector_fini(&inst->val_pool);
	ht_uu_free(inst->var_bit_widths);
	ht_up_free(inst->var_name_hashes);
	rz_analysis_il_context_free(inst->il_ctx);
	free(inst);
}

#define val_pool_acquire rz_absint_val_pool_acquire
#define val_pool_release rz_absint_val_pool_release
/*
 * \brief Register a newly discovered state
 *
 * This will join the state with the already known one at the same pc and add it to the
 * queue for further interpretation if there were changes.
 *
 * \param ctx The runtime context of the interpereter.
 * \param as The abstract state to add. It will be joined with all other states at the same PC.
 * \param is_fallthrough True if the PC of \p as is the starting address of the neighboring block (block didn't branch to some other location in the code).
 */
RZ_API void rz_absint_run_push(RZ_BORROW RZ_NONNULL RzAbsIntRunContext *ctx, RZ_BORROW RZ_NONNULL RzAbsIntState *as, bool is_fallthrough) {
	rz_return_if_fail(interp_is_collecting_states(ctx));
	if (as->pc_state == RZ_ABSINT_PC_ANY) {
		RZ_LOG_DEBUG("Encountered state with unknown/top pc\n");
		return;
	}
	if (as->pc_state != RZ_ABSINT_PC_CONST) {
		rz_warn_if_reached();
		return;
	}
	if (ctx->inst->config.trace_opts & RZ_ABSINT_TRACE_EVAL_BLOCK) {
		RZ_LOG_INFO("  push successor state @ 0x%" PFMT64x "\n", as->pc);
	}
	RzAbsIntBlock *block = rz_absint_block_at(ctx, as->pc);
	if (block) {
		bool changed = (block->join_count >= ABSINT_WIDEN_THRESHOLD && val_domain(ctx->inst)->widen)
			? widen_state(ctx->inst, block->entry_state, as)
			: join_state(ctx->inst, block->entry_state, as);
		if (changed) {
			if (block->join_count < UT32_MAX) {
				block->join_count++;
			}
			interp_block_mark_uninterpreted(ctx, block);
		}
	} else {
		block = rz_absint_block_create(ctx->inst, &ctx->blocks, as);
		if (!block) {
			return;
		}
		interp_block_mark_uninterpreted(ctx, block);
	}
	if (!is_fallthrough) {
		block->non_fallthrough_in = true;
	}
}

/**
 * \brief Pops a an block from the work queue to interpret it.
 * RzAbsIntBlock->uninterpret is set to false,
 * implying that the block is from now on interpreted.
 *
 * \param ctx The current run context.
 *
 * \return The block to interpret or NULL if the work queue is empty (a fixed point was reached).
 */
RZ_IPI RZ_OWN RzAbsIntBlock *rz_absint_run_pop(RZ_BORROW RZ_NONNULL RzAbsIntRunContext *ctx) {
	rz_return_val_if_fail(ctx, NULL);
	RzAbsIntBlock *r = rz_list_pop(ctx->workqueue);
	if (!r) {
		return NULL;
	}
	r->uninterpreted = false;
	return r;
}

static void report_yield_xref(
	RzAbsIntRunContext *ctx,
	size_t insn_pkt_size,
	ut64 from,
	const RzAbsIntVal *to,
	RzAnalysisXRefType type) {
	if (!interp_is_analyzing(ctx) || !(ctx->res_dimen & RZ_ABSINT_RESULT_DIMEN_XREFS) ||
		val_domain(ctx->inst)->is_top(to)) {
		return;
	}
	RzBitVector to_bv;
	rz_bv_init(&to_bv, 64);
	if (!val_domain(ctx->inst)->to_concrete_const(to, &to_bv) || rz_bv_len(&to_bv) > 64) {
		// Isn't reported
		// TODO: we might also want to report multiple values here depending on the value domain
		goto cleanup;
	}
	if (type == RZ_ANALYSIS_XREF_TYPE_CODE &&
		RZ_STR_EQ(ctx->inst->arch_name, "hexagon") &&
		from + insn_pkt_size == rz_bv_to_ut64(&to_bv)) {
		// Ugly work around.
		// Because we don't have RzArch yet the Hexagon plugin adds a JUMP at the
		// end of each and every instruction packet.
		// This is necessary because the RzIL VM would otherwise just add 4 to the PC,
		// which is too little for a packet with 2+ instructions.
		// We don't want to report the code references to the next instruction
		// packet. So skip them here.
		goto cleanup;
	}

	ut64 to_addr = rz_bv_to_ut64(&to_bv);
	RzAnalysisXRef *xref = rz_vector_push(&ctx->res->xrefs, NULL);
	if (!xref) {
		goto cleanup;
	}
	xref->from = from;
	xref->to = to_addr;
	xref->type = type;
cleanup:
	rz_bv_fini(&to_bv);
}

static void write_var_to_state(RzAbsIntInstance *inst,
	RzAbsIntState *astate,
	RzILVarKind kind,
	ut64 var_id,
	const RzAbsIntVal *data) {
	const RzAbsIntValueDomain *dom = val_domain(inst);
	if (kind == RZ_IL_VAR_KIND_GLOBAL) {
		if (dom->is_top(data)) {
			if (ht_up_size(astate->globals)) {
				RzAbsIntVal *av = ht_up_find(astate->globals, var_id, NULL);
				if (av) {
					val_pool_release(inst, av);
					ht_up_delete(astate->globals, var_id);
				}
			}
			return;
		}
		RzAbsIntVal *av = ht_up_size(astate->globals) ? ht_up_find(astate->globals, var_id, NULL) : NULL;
		if (av) {
			dom->copy(av, data);
			return;
		}
		if (!ht_up_find(inst->var_name_hashes, var_id, NULL)) {
			RZ_LOG_WARN("New global variable created: 0x%" PFMT64x "\n", var_id)
			return;
		}
		av = val_pool_acquire(inst);
		if (!av) {
			rz_warn_if_reached();
			return;
		}
		dom->copy(av, data);
		if (!ht_up_insert(astate->globals, var_id, av)) {
			val_pool_release(inst, av);
		}
		return;
	}
	if (kind != RZ_IL_VAR_KIND_LOCAL) {
		rz_warn_if_reached();
		return;
	}
	RzAbsIntVal *av = ht_up_find(astate->locals, var_id, NULL);
	if (!av) {
		av = val_pool_acquire(inst);
		if (!av) {
			rz_warn_if_reached();
			return;
		}
		if (!ht_up_insert(astate->locals, var_id, av)) {
			val_pool_release(inst, av);
			return;
		}
	}
	dom->copy(av, data);
}

static bool read_var_from_state(RzAbsIntInstance *inst,
	RzAbsIntState *astate,
	RzILVarKind kind,
	ut64 var_id,
	RZ_OUT RzAbsIntVal *data) {
	const RzAbsIntValueDomain *dom = val_domain(inst);
	if (kind == RZ_IL_VAR_KIND_GLOBAL) {
		RzAbsIntVal *av = ht_up_size(astate->globals) ? ht_up_find(astate->globals, var_id, NULL) : NULL;
		if (av) {
			dom->copy(data, av);
			return true;
		}
		if (!ht_up_find(inst->var_name_hashes, var_id, NULL)) {
			// Variable doesn't exist.
			// This should never happen and is a bug.
			rz_warn_if_reached();
			return false;
		}
		if (dom->set_top_sized) {
			bool found = false;
			ut64 width = inst->var_bit_widths ? ht_uu_find(inst->var_bit_widths, var_id, &found) : 0;
			dom->set_top_sized(data, found ? (ut32)width : 0);
		} else {
			dom->set_top(data);
		}
		return true;
	}
	HtUP *ht_vals;
	switch (kind) {
	default:
		rz_warn_if_reached();
		return false;
	case RZ_IL_VAR_KIND_LOCAL:
		ht_vals = astate->locals;
		break;
	case RZ_IL_VAR_KIND_LOCAL_PURE:
		ht_vals = astate->lets;
		break;
	}
	RzAbsIntVal *av = ht_up_find(ht_vals, var_id, NULL);
	if (!av) {
		// Variable doesn't exist.
		// This should never happen and is a bug.
		rz_warn_if_reached();
		return false;
	}
	dom->copy(data, av);
	return true;
}

static bool addr_in_synthetic_stack(const RzAbsIntInstance *inst, ut64 addr) {
	if (!inst->config.mem_policy || !inst->config.mem_policy->tracked || inst->config.mem_policy->stack_base == 0) {
		return false;
	}
	ut64 base = inst->config.mem_policy->stack_base;
	if (inst->sp_reg_bits == (ut32)(sizeof(ut64) * CHAR_BIT)) {
		// Match LOAD/STORE bit-63 normalization until #7270 lands.
		base &= 0x7fffffffffffffffULL;
	}
	if (base == 0) {
		return false;
	}
	ut64 lo = base > RZ_ABSINT_STACK_XREF_WINDOW ? base - RZ_ABSINT_STACK_XREF_WINDOW : 0;
	ut64 hi = UT64_ADD_OVFCHK(base, RZ_ABSINT_STACK_XREF_WINDOW) ? UT64_MAX : base + RZ_ABSINT_STACK_XREF_WINDOW;
	return addr >= lo && addr <= hi;
}

static bool addr_range_is_ro(const RzAbsIntInstance *inst, ut64 addr, ut32 n_bits) {
	const RzAbsIntMemPolicy *policy = inst->config.mem_policy;
	if (!policy) {
		return true; // no policy: every load reads from the image
	}
	const RzAbsIntROMem *ro_mem = &policy->ro_mem;
	ut64 size = rz_absint_bits_to_bytes(n_bits);
	switch (ro_mem->kind) {
	case RZ_ABSINT_MEM_RO_ALL:
		return rz_sorted_merged_range_set_disjoint(&ro_mem->all.exclude, addr, size);
	case RZ_ABSINT_MEM_RO_NONE:
		return rz_sorted_merged_range_set_contains(&ro_mem->none.include, addr, size);
	case RZ_ABSINT_MEM_RO_SOME:
		return rz_sorted_merged_range_set_disjoint(&ro_mem->some.exclude, addr, size) &&
			rz_sorted_merged_range_set_contains(&ro_mem->some.include, addr, size);
	}
	return false;
}

static void store_abstr_data(
	RzAbsIntRunContext *ctx,
	RzILMemIndex mem_idx,
	bool addr_is_const,
	ut64 addr_u64,
	ut32 n_bits,
	const RzAbsIntVal *src) {
	if (mem_idx > 0 || !absint_mem_is_tracked(ctx->inst)) {
		return;
	}
	if (!addr_is_const) {
		// Unknown store address: soundly invalidate all tracked writable slots.
		absint_mem_clear(ctx->inst, ctx->astate->mem);
		return;
	}
	if (n_bits > 0 && addr_range_is_ro(ctx->inst, addr_u64, n_bits)) {
		// Keep RO image memory and tracked writable slots strictly disjoint.
		return;
	}
	absint_mem_store(ctx->inst, ctx->astate, addr_u64, n_bits, src);
}

static EvalResult load_abstr_data(
	RzAbsIntRunContext *ctx,
	RzILMemIndex mem_idx,
	const RzBitVector *addr,
	size_t n_bits,
	RZ_OUT RzAbsIntVal *out) {
	RzAbsIntInstance *inst = ctx->inst;
	if (mem_idx > 0) {
		// Memories other than 0 are mostly unused and have unclear RO constraints.
		if (val_domain(inst)->set_top_sized) {
			val_domain(inst)->set_top_sized(out, n_bits <= UT32_MAX ? (ut32)n_bits : 0);
		} else {
			val_domain(inst)->set_top(out);
		}
		return EVAL_RESULT_OK;
	}
	ut64 ld_addr = rz_bv_to_ut64(addr);
	if (!addr_range_is_ro(inst, ld_addr, (ut32)n_bits)) {
		// Non-RO range: consult tracked writable memory and return top on miss
		// (never fall through to io_read, keeping join/widening sound and monotonic).
		if (!absint_mem_is_tracked(inst) || !absint_mem_load(inst, ctx->astate, ld_addr, (ut32)n_bits, out)) {
			if (val_domain(inst)->set_top_sized) {
				val_domain(inst)->set_top_sized(out, n_bits <= UT32_MAX ? (ut32)n_bits : 0);
			} else {
				val_domain(inst)->set_top(out);
			}
		}
		return EVAL_RESULT_OK;
	}

	RzAbsIntIOReadRequest io_req = { 0 };

	RzBitVector out_bv;
	rz_bv_init(&out_bv, n_bits);

	io_req.addr = addr;
	io_req.ld_data = &out_bv;
	io_req.mem_idx = mem_idx;
	io_req.n_bits = n_bits;
	io_req.big_endian = inst->il_ctx->config->big_endian;
	RzAbsIntIOReadResult read_res = inst->config.io_read(&io_req, inst->config.cb_user);
	if (read_res == RZ_ABSINT_IO_READ_RESULT_BREAK) {
		rz_bv_fini(&out_bv);
		return EVAL_RESULT_BREAK;
	}
	if (read_res != RZ_ABSINT_IO_READ_RESULT_OK) {
		rz_bv_fini(&out_bv);
		if (val_domain(inst)->set_top_sized) {
			val_domain(inst)->set_top_sized(out, n_bits <= UT32_MAX ? (ut32)n_bits : 0);
		} else {
			val_domain(inst)->set_top(out);
		}
		return EVAL_RESULT_OK;
	}
	val_domain(inst)->set_const_bv(out, &out_bv);

	char *bytes = rz_bv_as_hex_string(&out_bv, true);
	RZ_LOG_DEBUG("prototype: READ @ mem:%" PFMT32d " 0x%" PFMT64x " : %s\n", mem_idx, rz_bv_to_ut64(io_req.addr), bytes);
	free(bytes);
	rz_bv_fini(&out_bv);
	return EVAL_RESULT_OK;
}

static bool set_abstr_pc(RzAbsIntInstance *inst, RzAbsIntState *state, RzAbsIntVal *pc) {
	rz_return_val_if_fail(state && pc, false);
	RzBitVector pc_bv;
	rz_bv_init(&pc_bv, 64);
	if (val_domain(inst)->to_concrete_const(pc, &pc_bv)) {
		state->pc_state = RZ_ABSINT_PC_CONST;
		state->pc = rz_bv_to_ut64(&pc_bv);
	} else {
		state->pc_state = RZ_ABSINT_PC_ANY;
	}
	rz_bv_fini(&pc_bv);
	RZ_LOG_DEBUG("prototype: set_abstr_pc() - Set PC: 0x%" PFMT64x " (%s)\n",
		state->pc, state->pc_state == RZ_ABSINT_PC_CONST ? "Constant" : "Top");
	return true;
}

/**
 * \brief Decide whether the given value, when stored, may be assumed to be a return address
 *
 * We define a call as a jump that is preceded by a store (to register or memory) of some value
 * that may be a matching return address. The store and jump must happen in the same block
 * and not have any in-edges or other jumps in between them.
 * This function's implementation defines our notion of what "matching return address" means.
 * As new edge-cases, e.g. in different architectures, are discovered, it may be refined successively.
 *
 * The overall idea of this kind of call identification is from:
 * Rev.ng: a unified binary analysis framework to recover CFGs and function boundaries (CC 2017)
 * https://doi.org/10.1145/3033019.3033028
 * https://web.archive.org/web/20250904202421/https://hexhive.epfl.ch/publications/files/17CC.pdf
 */
static bool value_indicates_ret_addr_write(RzAbsIntRunContext *ctx, RzAbsIntVal *val) {
	if (val_domain(ctx->inst)->is_top(val)) {
		return false;
	}
	RzBitVector bv;
	rz_bv_init(&bv, 64);
	// Hint: pc addrs coming from the lifters are currently just opaque bitvectors.
	// So we do not know whether the constant contents of val are actually taken from the architecture's
	// pc register or match the instruction address by chance only.
	// We could add a flag to RzILOpArgsBV that would be set by lifters to indicate that the constant value
	// originates from the pc and use that here.
	// This may also help with the sparc workaround.
	// The downside is that a pattern like this in non-relocatable code would not be detected as call:
	// 0x42 mov lr, 0x4a
	// 0x46 mov pc, r0
	// 0x4a ...
	// but it is questionable whether that should be even detected at all, since there is no way to know
	// if it is intended as call or jump.
	bool ret = val_domain(ctx->inst)->to_concrete_const(val, &bv) &&
		(rz_bv_to_ut64(&bv) == ctx->il_block_end ||
			// Sparc stores the call instruction PC into o8.
			// The return instruction jumps then to o7+8.
			(rz_str_startswith(ctx->inst->arch_name, "sparc") && rz_bv_to_ut64(&bv) == ctx->astate->pc - 4));
	rz_bv_fini(&bv);
	return ret;
}

static void defuse_collect_pure_uses(RzAbsIntRunContext *ctx, const RzILOpPure *pure);

static EvalResult eval_pure(RzAbsIntRunContext *ctx, const RzILOpPure *pure, RZ_OUT RzAbsIntVal *out) {
#define EVAL_SUB_OR_RETURN_CLEANUP(op, out, cleanup) \
	do { \
		EvalResult res = eval_pure(ctx, (op), (out)); \
		if (RZ_UNLIKELY(res == EVAL_RESULT_BREAK)) { \
			cleanup return EVAL_RESULT_BREAK; \
		} \
		if (RZ_UNLIKELY(res != EVAL_RESULT_OK)) { \
			RZ_LOG_ERROR("eval_pure failed to evaluate " #op "\n"); \
			cleanup goto map_to_top; \
		} \
	} while (0)
#define EVAL_SUB_OR_RETURN(op, out) EVAL_SUB_OR_RETURN_CLEANUP(op, out, )
	switch (pure->code) {
	default:
	case RZ_IL_OP_VAR: {
		if (!read_var_from_state(ctx->inst, ctx->astate, pure->op.var.kind, pure->op.var.hash, out)) {
			RZ_LOG_ERROR("prototype: VAR failed to evaluate. The %s '%s' doesn't exist.\n",
				rz_il_var_kind_name(pure->op.var.kind),
				pure->op.var.v);
			return EVAL_RESULT_ERROR;
		}
		if (ctx->cur_defuse && pure->op.var.kind == RZ_IL_VAR_KIND_GLOBAL) {
			RzAbsIntSliceLoc loc = {
				.kind = RZ_ABSINT_SLICE_LOC_VAR,
				.var = { .hash = pure->op.var.hash }
			};
			absint_defuse_record_use(ctx, &loc);
		}
		break;
	}
	case RZ_IL_OP_LET: {
		const RzAbsIntValueDomain *dom = val_domain(ctx->inst);
		HtUP *lets = ctx->astate->lets;
		ut64 vhash = pure->op.let.hash;
		EVAL_SUB_OR_RETURN(pure->op.let.exp, out);

		// Bind the variable for the duration of the body.
		// The values in the table are heap allocated, so bound stays valid
		// even if LETs nested in the body insert new names into the table.
		RzAbsIntVal *new = val_pool_acquire(ctx->inst);
		if (!new) {
			goto map_to_top;
		}
		RzAbsIntVal *bound = ht_up_find(lets, vhash, NULL);
		RzAbsIntVal *shadowed = NULL;
		if (bound) {
			// The name is already bound, e.g. by an enclosing LET.
			// Save that value, it must be visible again after the body.
			shadowed = new;
			dom->copy(shadowed, bound);
		} else {
			bound = new;
			if (!ht_up_insert(lets, vhash, bound)) {
				val_pool_release(ctx->inst, bound);
				goto map_to_top;
			}
		}
		dom->copy(bound, out);

		EvalResult body_res = eval_pure(ctx, pure->op.let.body, out);

		// Leave the scope, the table must look exactly like before the LET.
		if (shadowed) {
			dom->copy(bound, shadowed);
			val_pool_release(ctx->inst, shadowed);
		} else {
			// Unbound names are removed again instead of being kept for reuse,
			// otherwise every clone of the state would also clone these dead values.
			ht_up_delete(lets, vhash);
			val_pool_release(ctx->inst, bound);
		}

		if (RZ_UNLIKELY(body_res == EVAL_RESULT_BREAK)) {
			return EVAL_RESULT_BREAK;
		}
		if (RZ_UNLIKELY(body_res != EVAL_RESULT_OK)) {
			RZ_LOG_ERROR("eval_pure failed to evaluate pure->op.let.body\n");
			goto map_to_top;
		}
		break;
	}
	case RZ_IL_OP_ITE: {
		EVAL_SUB_OR_RETURN(pure->op.ite.condition, out);
		bool may_be_true = val_domain(ctx->inst)->may_be_bool(out, true);
		bool may_be_false = val_domain(ctx->inst)->may_be_bool(out, false);
		if (may_be_true && !may_be_false) {
			// the condition is definitely true
			EVAL_SUB_OR_RETURN(pure->op.ite.x, out);
		} else if (may_be_false && !may_be_true) {
			// the condition is definitely false
			EVAL_SUB_OR_RETURN(pure->op.ite.y, out);
		} else {
			// Can't decide which pure to evaluate
			// Must eval both and join, as the TOP condition may concretize to either true or false
			EVAL_SUB_OR_RETURN(pure->op.ite.x, out);
			// false arm
			RzAbsIntVal *another = val_pool_acquire(ctx->inst);
			if (!another) {
				goto map_to_top;
			}
			EVAL_SUB_OR_RETURN_CLEANUP(pure->op.ite.y, another, { val_pool_release(ctx->inst, another); });

			val_domain(ctx->inst)->join(out, another);
			val_pool_release(ctx->inst, another);
		}
		break;
	}
	case RZ_IL_OP_B0:
		val_domain(ctx->inst)->set_const_bool(out, false);
		break;
	case RZ_IL_OP_B1:
		val_domain(ctx->inst)->set_const_bool(out, true);
		break;
	case RZ_IL_OP_CAST: {
		EVAL_SUB_OR_RETURN(pure->op.cast.val, out);
		RzAbsIntVal *fill_bit = val_pool_acquire(ctx->inst);
		if (!fill_bit) {
			return EVAL_RESULT_ERROR;
		}
		EVAL_SUB_OR_RETURN_CLEANUP(pure->op.cast.fill, fill_bit, {
			val_pool_release(ctx->inst, fill_bit);
		});
		val_domain(ctx->inst)->eval_cast(pure->op.cast.length, fill_bit, out);
		val_pool_release(ctx->inst, fill_bit);
		break;
	}
	case RZ_IL_OP_BITV:
		val_domain(ctx->inst)->set_const_bv(out, pure->op.bitv.value);
		break;
	case RZ_IL_OP_APPEND:
	case RZ_IL_OP_LOGAND:
	case RZ_IL_OP_AND:
	case RZ_IL_OP_LOGOR:
	case RZ_IL_OP_OR:
	case RZ_IL_OP_LOGXOR:
	case RZ_IL_OP_XOR:
	case RZ_IL_OP_ADD:
	case RZ_IL_OP_SUB:
	case RZ_IL_OP_SLE:
	case RZ_IL_OP_ULE:
	case RZ_IL_OP_EQ:
	case RZ_IL_OP_MUL:
	case RZ_IL_OP_MOD:
	case RZ_IL_OP_SMOD:
	case RZ_IL_OP_DIV:
	case RZ_IL_OP_SDIV: {
		RzILOpPure *px;
		RzILOpPure *py;
		if (pure->code == RZ_IL_OP_APPEND) {
			// we use low as the x/out value because in the case of constant operands,
			// appending high bits to a bitvector is more efficient than prepending
			// low bits in place.
			px = pure->op.append.low;
			py = pure->op.append.high;
		} else {
			px = pure->op.binop.x;
			py = pure->op.binop.y;
		}
		if (pure->code != RZ_IL_OP_APPEND &&
			eval_pure_binop_identities(ctx, pure->code, px, py, out) == EVAL_RESULT_OK) {
			if (ctx->cur_defuse) {
				defuse_collect_pure_uses(ctx, px);
				defuse_collect_pure_uses(ctx, py);
			}
			break;
		}
		EVAL_SUB_OR_RETURN(px, out);
		// Hint: As an optimization, we could short-circuit if out is top here.
		// However it entirely depends on the plugin whether this is possible, or we lose a lot of precision by doing so.
		RzAbsIntVal *y = val_pool_acquire(ctx->inst);
		if (!y) {
			return EVAL_RESULT_ERROR;
		}
		EVAL_SUB_OR_RETURN_CLEANUP(py, y, {
			val_pool_release(ctx->inst, y);
		});
		val_domain(ctx->inst)->eval_binop(pure->code, out, y);
		if (pure->code == RZ_IL_OP_MUL && absint_pure_is_consecutive_mul_pair(px, py)) {
			ut32 width = val_domain(ctx->inst)->val_bit_width
				? val_domain(ctx->inst)->val_bit_width(out)
				: 0;
			if (!width) {
				width = absint_pure_bv_width(ctx, px);
			}
			if (width > 0) {
				RzBitVector *even_mask = rz_bv_new(width);
				if (even_mask) {
					rz_bv_set_all(even_mask, true);
					rz_bv_set(even_mask, 0, false);
					val_domain(ctx->inst)->set_const_bv(y, even_mask);
					val_domain(ctx->inst)->eval_binop(RZ_IL_OP_LOGAND, out, y);
					rz_bv_free(even_mask);
				}
			}
		}
		val_pool_release(ctx->inst, y);
		break;
	}
	case RZ_IL_OP_LOGNOT:
	case RZ_IL_OP_INV:
	case RZ_IL_OP_IS_ZERO:
	case RZ_IL_OP_LSB:
	case RZ_IL_OP_MSB:
	case RZ_IL_OP_NEG: {
		EVAL_SUB_OR_RETURN(pure->op.unop.x, out);
		val_domain(ctx->inst)->eval_unop(pure->code, out);
		break;
	}
	case RZ_IL_OP_SHIFTL:
	case RZ_IL_OP_SHIFTR: {
		RzILOpPure *px = pure->code == RZ_IL_OP_SHIFTR ? pure->op.shiftr.x : pure->op.shiftl.x;
		RzILOpPure *py = pure->code == RZ_IL_OP_SHIFTR ? pure->op.shiftr.y : pure->op.shiftl.y;
		RzILOpPure *pfill_bit = pure->code == RZ_IL_OP_SHIFTR ? pure->op.shiftr.fill_bit : pure->op.shiftl.fill_bit;
		EVAL_SUB_OR_RETURN(px, out);
		// Hint: As an optimization, we could short-circuit if out is top here.
		// However it entirely depends on the plugin whether this is possible, or we lose a lot of precision by doing so.
		RzAbsIntVal *y = val_pool_acquire(ctx->inst);
		if (!y) {
			return EVAL_RESULT_ERROR;
		}
		EVAL_SUB_OR_RETURN_CLEANUP(py, y, {
			val_pool_release(ctx->inst, y);
		});
		RzAbsIntVal *fill_bit = val_pool_acquire(ctx->inst);
		if (!fill_bit) {
			val_pool_release(ctx->inst, y);
			return EVAL_RESULT_ERROR;
		}
		EVAL_SUB_OR_RETURN_CLEANUP(pfill_bit, fill_bit, {
			val_pool_release(ctx->inst, y);
			val_pool_release(ctx->inst, fill_bit);
		});
		val_domain(ctx->inst)->eval_shift(pure->code == RZ_IL_OP_SHIFTR, out, y, fill_bit);
		val_pool_release(ctx->inst, y);
		val_pool_release(ctx->inst, fill_bit);
		break;
	}
	case RZ_IL_OP_LOADW:
	case RZ_IL_OP_LOAD: {
		RzILOpPure *key = pure->code == RZ_IL_OP_LOAD ? pure->op.load.key : pure->op.loadw.key;
		RzILMemIndex mem_idx = pure->code == RZ_IL_OP_LOAD ? pure->op.load.mem : pure->op.loadw.mem;
		EVAL_SUB_OR_RETURN(key, out);

		// Hint: Instead of supporting only a single constant load addr and mapping all other
		// loads to top, if the concrete set of the address is reasonably small, we could load
		// from all possible addresses and join the results.
		size_t n_bits = pure->code == RZ_IL_OP_LOAD ? CHAR_BIT : pure->op.loadw.n_bits;
		RzBitVector ld_addr;
		rz_bv_init(&ld_addr, 64);
		if (!val_domain(ctx->inst)->to_concrete_const(out, &ld_addr)) {
			if (ctx->cur_defuse && mem_idx == 0) {
				ctx->cur_defuse->uses_unknown_mem = true;
			}
			rz_bv_fini(&ld_addr);
			if (val_domain(ctx->inst)->set_top_sized) {
				val_domain(ctx->inst)->set_top_sized(out, n_bits <= UT32_MAX ? (ut32)n_bits : 0);
				break;
			}
			goto map_to_top;
		}
		if (rz_bv_len(&ld_addr) == 64) {
			// TODO: Remove normalization.
			// Unset bit 63 is required, because the RzBuffer API only supports
			// st64 addresses.
			RzBitVector mask = { 0 };
			rz_bv_init(&mask, 64);
			rz_bv_set_from_ut64(&mask, 0x7fffffffffffffff);
			rz_bv_and_inplace(&ld_addr, &mask);
		}

		ut64 ld_addr_u64 = rz_bv_to_ut64(&ld_addr);
		if (ctx->cur_defuse && mem_idx == 0) {
			RzAbsIntSliceLoc loc = rz_absint_slice_loc_mem(ld_addr_u64, (ut32)rz_absint_bits_to_bytes((ut32)n_bits));
			absint_defuse_record_use(ctx, &loc);
		}
		if (!addr_in_synthetic_stack(ctx->inst, ld_addr_u64)) {
			report_yield_xref(ctx, 0, ctx->insn_addr, out, RZ_ANALYSIS_XREF_TYPE_MEM_READ);
		}
		EvalResult res = load_abstr_data(ctx, mem_idx, &ld_addr, n_bits, out);
		rz_bv_fini(&ld_addr);
		if (res == EVAL_RESULT_BREAK) {
			return EVAL_RESULT_BREAK;
		}
		if (res != EVAL_RESULT_OK) {
			goto map_to_top;
		}
		break;
	}
	case RZ_IL_OP_FLOAT:
	case RZ_IL_OP_FBITS:
	case RZ_IL_OP_IS_FINITE:
	case RZ_IL_OP_IS_NAN:
	case RZ_IL_OP_IS_INF:
	case RZ_IL_OP_IS_FZERO:
	case RZ_IL_OP_IS_FNEG:
	case RZ_IL_OP_IS_FPOS:
	case RZ_IL_OP_FNEG:
	case RZ_IL_OP_FABS:
	case RZ_IL_OP_FCAST_INT:
	case RZ_IL_OP_FCAST_SINT:
	case RZ_IL_OP_FCAST_FLOAT:
	case RZ_IL_OP_FCAST_SFLOAT:
	case RZ_IL_OP_FCONVERT:
	case RZ_IL_OP_FREQUAL:
	case RZ_IL_OP_FSUCC:
	case RZ_IL_OP_FPRED:
	case RZ_IL_OP_FORDER:
	case RZ_IL_OP_FROUND:
	case RZ_IL_OP_FSQRT:
	case RZ_IL_OP_FRSQRT:
	case RZ_IL_OP_FADD:
	case RZ_IL_OP_FSUB:
	case RZ_IL_OP_FMUL:
	case RZ_IL_OP_FDIV:
	case RZ_IL_OP_FMOD:
	case RZ_IL_OP_FHYPOT:
	case RZ_IL_OP_FPOW:
	case RZ_IL_OP_FMAD:
	case RZ_IL_OP_FROOTN:
	case RZ_IL_OP_FPOWN:
	case RZ_IL_OP_FCOMPOUND:
	case RZ_IL_OP_FEXCEPT:
		RZ_LOG_WARN("Unhandled pure %" PFMT32d "\n", pure->code);
		// Not implemented.
		goto map_to_top;
	}
	return EVAL_RESULT_OK;

map_to_top:
	val_domain(ctx->inst)->set_top(out);
	return EVAL_RESULT_OK;
#undef EVAL_SUB_OR_RETURN_CLEANUP
#undef EVAL_SUB_OR_RETURN
}

static void eval_call(RzAbsIntRunContext *ctx) {
	// For calls, assume control flow will continue like fallthrough.
	// But any data that may be modified by the callee must be set to top.
	// TODO: this should depend on the ABI, some data may be preserved.
	rz_absint_state_clear_globals(ctx->inst, ctx->astate);
	absint_mem_clear(ctx->inst, ctx->astate->mem);
	if (ctx->cur_defuse) {
		ctx->cur_defuse->is_call = true;
	}
}

static void defuse_collect_pure_uses(RzAbsIntRunContext *ctx, const RzILOpPure *pure);

static void defuse_collect_rmode_uses(RzAbsIntRunContext *ctx, const RzILOpArgFloatRMode *rmode) {
	if (rmode->kind == RZ_IL_OP_ARG_FLOAT_RMODE_DYNAMIC) {
		defuse_collect_pure_uses(ctx, rmode->value.dynamic_mode);
	}
}

static void defuse_collect_pure_uses(RzAbsIntRunContext *ctx, const RzILOpPure *pure) {
	if (!pure || !ctx->cur_defuse) {
		return;
	}
	switch (pure->code) {
	case RZ_IL_OP_VAR:
		if (pure->op.var.kind == RZ_IL_VAR_KIND_GLOBAL) {
			RzAbsIntSliceLoc loc = {
				.kind = RZ_ABSINT_SLICE_LOC_VAR,
				.var = { .hash = pure->op.var.hash }
			};
			absint_defuse_record_use(ctx, &loc);
		}
		break;
	case RZ_IL_OP_ITE:
		defuse_collect_pure_uses(ctx, pure->op.ite.condition);
		defuse_collect_pure_uses(ctx, pure->op.ite.x);
		defuse_collect_pure_uses(ctx, pure->op.ite.y);
		break;
	case RZ_IL_OP_LET:
		defuse_collect_pure_uses(ctx, pure->op.let.exp);
		defuse_collect_pure_uses(ctx, pure->op.let.body);
		break;
	case RZ_IL_OP_B0:
	case RZ_IL_OP_B1:
	case RZ_IL_OP_BITV:
	case RZ_IL_OP_FREQUAL:
		break;
	case RZ_IL_OP_INV:
	case RZ_IL_OP_MSB:
	case RZ_IL_OP_LSB:
	case RZ_IL_OP_IS_ZERO:
	case RZ_IL_OP_NEG:
	case RZ_IL_OP_LOGNOT:
		defuse_collect_pure_uses(ctx, pure->op.unop.x);
		break;
	case RZ_IL_OP_AND:
	case RZ_IL_OP_OR:
	case RZ_IL_OP_XOR:
	case RZ_IL_OP_ADD:
	case RZ_IL_OP_SUB:
	case RZ_IL_OP_MUL:
	case RZ_IL_OP_DIV:
	case RZ_IL_OP_SDIV:
	case RZ_IL_OP_MOD:
	case RZ_IL_OP_SMOD:
	case RZ_IL_OP_LOGAND:
	case RZ_IL_OP_LOGOR:
	case RZ_IL_OP_LOGXOR:
	case RZ_IL_OP_EQ:
	case RZ_IL_OP_SLE:
	case RZ_IL_OP_ULE:
		defuse_collect_pure_uses(ctx, pure->op.binop.x);
		defuse_collect_pure_uses(ctx, pure->op.binop.y);
		break;
	case RZ_IL_OP_SHIFTL:
	case RZ_IL_OP_SHIFTR:
		defuse_collect_pure_uses(ctx, pure->op.shift.fill_bit);
		defuse_collect_pure_uses(ctx, pure->op.shift.x);
		defuse_collect_pure_uses(ctx, pure->op.shift.y);
		break;
	case RZ_IL_OP_CAST:
		defuse_collect_pure_uses(ctx, pure->op.cast.fill);
		defuse_collect_pure_uses(ctx, pure->op.cast.val);
		break;
	case RZ_IL_OP_APPEND:
		defuse_collect_pure_uses(ctx, pure->op.append.high);
		defuse_collect_pure_uses(ctx, pure->op.append.low);
		break;
	case RZ_IL_OP_LOAD:
		if (pure->op.load.mem == 0) {
			ctx->cur_defuse->uses_unknown_mem = true;
		}
		defuse_collect_pure_uses(ctx, pure->op.load.key);
		break;
	case RZ_IL_OP_LOADW:
		if (pure->op.loadw.mem == 0) {
			ctx->cur_defuse->uses_unknown_mem = true;
		}
		defuse_collect_pure_uses(ctx, pure->op.loadw.key);
		break;
	case RZ_IL_OP_FLOAT:
		defuse_collect_pure_uses(ctx, pure->op.float_.bv);
		break;
	case RZ_IL_OP_FBITS:
	case RZ_IL_OP_IS_FINITE:
	case RZ_IL_OP_IS_NAN:
	case RZ_IL_OP_IS_INF:
	case RZ_IL_OP_IS_FZERO:
	case RZ_IL_OP_IS_FNEG:
	case RZ_IL_OP_IS_FPOS:
	case RZ_IL_OP_FNEG:
	case RZ_IL_OP_FABS:
	case RZ_IL_OP_FSUCC:
	case RZ_IL_OP_FPRED:
		defuse_collect_pure_uses(ctx, pure->op.unop_float.f);
		break;
	case RZ_IL_OP_FCAST_INT:
	case RZ_IL_OP_FCAST_SINT:
		defuse_collect_rmode_uses(ctx, &pure->op.fcast_int.rmode);
		defuse_collect_pure_uses(ctx, pure->op.fcast_int.f);
		break;
	case RZ_IL_OP_FCONVERT:
		defuse_collect_rmode_uses(ctx, &pure->op.fconvert.rmode);
		defuse_collect_pure_uses(ctx, pure->op.fconvert.f);
		break;
	case RZ_IL_OP_FCAST_FLOAT:
	case RZ_IL_OP_FCAST_SFLOAT:
		defuse_collect_rmode_uses(ctx, &pure->op.fcast_float.rmode);
		defuse_collect_pure_uses(ctx, pure->op.fcast_float.bv);
		break;
	case RZ_IL_OP_FORDER:
		defuse_collect_pure_uses(ctx, pure->op.forder.x);
		defuse_collect_pure_uses(ctx, pure->op.forder.y);
		break;
	case RZ_IL_OP_FROUND:
	case RZ_IL_OP_FSQRT:
	case RZ_IL_OP_FRSQRT:
		defuse_collect_rmode_uses(ctx, &pure->op.fround.rmode);
		defuse_collect_pure_uses(ctx, pure->op.fround.f);
		break;
	case RZ_IL_OP_FEXCEPT:
		defuse_collect_pure_uses(ctx, pure->op.fexcept.x);
		break;
	case RZ_IL_OP_FADD:
	case RZ_IL_OP_FSUB:
	case RZ_IL_OP_FMUL:
	case RZ_IL_OP_FDIV:
	case RZ_IL_OP_FMOD:
	case RZ_IL_OP_FHYPOT:
	case RZ_IL_OP_FPOW:
		defuse_collect_rmode_uses(ctx, &pure->op.fadd.rmode);
		defuse_collect_pure_uses(ctx, pure->op.fadd.x);
		defuse_collect_pure_uses(ctx, pure->op.fadd.y);
		break;
	case RZ_IL_OP_FMAD:
		defuse_collect_rmode_uses(ctx, &pure->op.fmad.rmode);
		defuse_collect_pure_uses(ctx, pure->op.fmad.x);
		defuse_collect_pure_uses(ctx, pure->op.fmad.y);
		defuse_collect_pure_uses(ctx, pure->op.fmad.z);
		break;
	case RZ_IL_OP_FROOTN:
	case RZ_IL_OP_FPOWN:
	case RZ_IL_OP_FCOMPOUND:
		defuse_collect_rmode_uses(ctx, &pure->op.fcompound.rmode);
		defuse_collect_pure_uses(ctx, pure->op.fcompound.f);
		defuse_collect_pure_uses(ctx, pure->op.fcompound.n);
		break;
	default:
		break;
	}
}

// Set every variable \p effect may write to top. Returns false when \p effect
// holds a store and memory tracking is disabled.
static bool set_written_vars_to_top(RzAbsIntRunContext *ctx, const RzILOpEffect *effect) {
	if (!effect) {
		return true;
	}
	bool all = true;
	switch (effect->code) {
	case RZ_IL_OP_SET: {
		if (ctx->cur_defuse) {
			defuse_collect_pure_uses(ctx, effect->op.set.x);
		}
		if (!effect->op.set.is_local) {
			if (ht_up_size(ctx->astate->globals)) {
				RzAbsIntVal *av = ht_up_find(ctx->astate->globals, effect->op.set.hash, NULL);
				if (av) {
					val_pool_release(ctx->inst, av);
					ht_up_delete(ctx->astate->globals, effect->op.set.hash);
				}
			}
			if (ctx->cur_defuse) {
				RzAbsIntSliceLoc loc = {
					.kind = RZ_ABSINT_SLICE_LOC_VAR,
					.var = { .hash = effect->op.set.hash }
				};
				absint_defuse_record_def(ctx, &loc, false);
			}
		} else {
			const RzAbsIntValueDomain *dom = val_domain(ctx->inst);
			RzAbsIntVal *av = ht_up_find(ctx->astate->locals, effect->op.set.hash, NULL);
			if (av) {
				if (dom->set_top_sized && dom->val_bit_width) {
					dom->set_top_sized(av, dom->val_bit_width(av));
				} else {
					dom->set_top(av);
				}
			} else {
				av = val_pool_acquire(ctx->inst);
				if (av && !ht_up_insert(ctx->astate->locals, effect->op.set.hash, av)) {
					val_pool_release(ctx->inst, av);
				}
			}
		}
		break;
	}
	case RZ_IL_OP_SEQ:
		all = set_written_vars_to_top(ctx, effect->op.seq.x);
		all = set_written_vars_to_top(ctx, effect->op.seq.y) && all;
		break;
	case RZ_IL_OP_BRANCH:
		if (ctx->cur_defuse) {
			defuse_collect_pure_uses(ctx, effect->op.branch.condition);
		}
		all = set_written_vars_to_top(ctx, effect->op.branch.true_eff);
		all = set_written_vars_to_top(ctx, effect->op.branch.false_eff) && all;
		break;
	case RZ_IL_OP_REPEAT:
		if (ctx->cur_defuse) {
			defuse_collect_pure_uses(ctx, effect->op.repeat.condition);
		}
		all = set_written_vars_to_top(ctx, effect->op.repeat.data_eff);
		break;
	case RZ_IL_OP_BLK:
		all = set_written_vars_to_top(ctx, effect->op.blk.data_eff);
		all = set_written_vars_to_top(ctx, effect->op.blk.ctrl_eff) && all;
		break;
	case RZ_IL_OP_JMP:
		if (ctx->cur_defuse) {
			defuse_collect_pure_uses(ctx, effect->op.jmp.dst);
		}
		break;
	case RZ_IL_OP_STORE:
	case RZ_IL_OP_STOREW: {
		RzILMemIndex mem_idx = effect->code == RZ_IL_OP_STORE ? effect->op.store.mem : effect->op.storew.mem;
		if (ctx->cur_defuse) {
			RzILOpPure *key = effect->code == RZ_IL_OP_STORE ? effect->op.store.key : effect->op.storew.key;
			RzILOpPure *val = effect->code == RZ_IL_OP_STORE ? effect->op.store.value : effect->op.storew.value;
			defuse_collect_pure_uses(ctx, key);
			defuse_collect_pure_uses(ctx, val);
			if (mem_idx == 0) {
				ctx->cur_defuse->defs_unknown_mem = true;
			}
		}
		if (absint_mem_is_tracked(ctx->inst)) {
			if (mem_idx == 0) {
				absint_mem_clear(ctx->inst, ctx->astate->mem);
			}
			break;
		}
		all = false;
		break;
	}
	default:
		break;
	}
	return all;
}

static bool effect_is_pure_pc_or_noop(RZ_NULLABLE const RzILOpEffect *eff) {
	if (!eff) {
		return true;
	}
	switch (eff->code) {
	case RZ_IL_OP_EMPTY:
	case RZ_IL_OP_NOP:
	case RZ_IL_OP_JMP:
		return true;
	case RZ_IL_OP_SEQ:
		return effect_is_pure_pc_or_noop(eff->op.seq.x) && effect_is_pure_pc_or_noop(eff->op.seq.y);
	default:
		return false;
	}
}

static EvalResult eval_effect(RzAbsIntRunContext *ctx, const RzILOpEffect *effect, size_t insn_pkt_size) {
	rz_return_val_if_fail(ctx->astate->pc_state == RZ_ABSINT_PC_CONST, EVAL_RESULT_ERROR);
#define EVAL_SUB_OR_RETURN_CLEANUP(op, cleanup_local) \
	do { \
		res = eval_effect(ctx, (op), insn_pkt_size); \
		if (RZ_UNLIKELY(res != EVAL_RESULT_OK)) { \
			if (res != EVAL_RESULT_BREAK) { \
				RZ_LOG_ERROR("eval_effect failed to evaluate " #op "\n"); \
			} \
			cleanup_local goto cleanup; \
		} \
	} while (0)
#define EVAL_SUB_OR_RETURN(op) EVAL_SUB_OR_RETURN_CLEANUP(op, )
#define EVAL_PURE_OR_RETURN_CLEANUP(op, dst, cleanup_local) \
	do { \
		dst = val_pool_acquire(ctx->inst); \
		if (RZ_UNLIKELY(!(dst))) { \
			res = EVAL_RESULT_ERROR; \
			cleanup_local goto cleanup; \
		} \
		res = eval_pure(ctx, (op), (dst)); \
		if (RZ_UNLIKELY(res != EVAL_RESULT_OK)) { \
			if (res != EVAL_RESULT_BREAK) { \
				RZ_LOG_ERROR("eval_effect failed to evaluate " #op "\n"); \
			} \
			cleanup_local goto cleanup; \
		} \
	} while (0);
#define EVAL_PURE_OR_RETURN(op) EVAL_PURE_OR_RETURN_CLEANUP(op, eval_out, )
	RzAbsIntVal *eval_out = NULL;
	EvalResult res = EVAL_RESULT_OK;

	switch (effect->code) {
	default:
	case RZ_IL_OP_EMPTY:
		break;
	case RZ_IL_OP_NOP: {
		break;
	}
	case RZ_IL_OP_SEQ: {
		EVAL_SUB_OR_RETURN(effect->op.seq.x);
		EVAL_SUB_OR_RETURN(effect->op.seq.y);
		break;
	}
	case RZ_IL_OP_SET: {
		ut64 vhash = effect->op.set.hash;
		EVAL_PURE_OR_RETURN(effect->op.set.x);
		RzILVarKind kind = effect->op.set.is_local ? RZ_IL_VAR_KIND_LOCAL : RZ_IL_VAR_KIND_GLOBAL;
		write_var_to_state(ctx->inst, ctx->astate, kind, vhash, eval_out);
		if (ctx->cur_defuse && kind == RZ_IL_VAR_KIND_GLOBAL) {
			RzAbsIntSliceLoc loc = {
				.kind = RZ_ABSINT_SLICE_LOC_VAR,
				.var = { .hash = vhash }
			};
			absint_defuse_record_def(ctx, &loc, true);
		}
		if (value_indicates_ret_addr_write(ctx, eval_out) &&
			kind == RZ_IL_VAR_KIND_GLOBAL) {
			// Hint: this ret-addr store detection currently only works across a single interp block.
			// Consider the following ARMv4 code for an indirect call (blx was introduced in ARMv5):
			// ```
			// A> mov lr, pc
			// B> mov pc, r0
			// C> ...
			// ```
			//
			// both A and B are block entries.
			//
			// 1. If A is discovered before B, the call is recognized at that point. Once B is detected, C will not be
			//    reached by fallthrough anymore.
			// 2. If B is discovered before A, the call is not recognized in the first place because A and B are two
			//    separate blocks already.
			//
			// It is inconvenient that we may have a fixpoint where C could be considered only partially evaluated,
			// but as long as we don't find a practical example where this happens and thus also don't have a good
			// example for the expected analysis outcome, we leave it as-is.
			//
			// Making C reachable even with the in-edge at B could work by for example by marking A as ret-addr-storing
			// and using that information when evaluating B.
			ctx->block_stores_ret_addr = true;
			if (ctx->inst->config.trace_opts & RZ_ABSINT_TRACE_EVAL_BLOCK) {
				RZ_LOG_INFO("  set: value indicates ret addr write\n");
			}
		}
		break;
	}
	case RZ_IL_OP_JMP: {
		EVAL_PURE_OR_RETURN(effect->op.jmp.dst);
		RzBitVector eval_out_bv;
		rz_bv_init(&eval_out_bv, 64);
		bool is_const = val_domain(ctx->inst)->to_concrete_const(eval_out, &eval_out_bv);
		if (!is_const) {
			RZ_LOG_DEBUG("PC is going to be set to an abstract value! Current PC = 0x%" PFMT64x "\n", ctx->astate->pc);
		}
		bool is_call = ctx->block_stores_ret_addr;

		if (is_const) {
			RZ_LOG_DEBUG("prototype: JMP - Set PC: 0x%" PFMT64x " -> 0x%" PFMT64x "\n", ctx->astate->pc, rz_bv_to_ut64(&eval_out_bv));
			RzAnalysisXRefType xref_type = RZ_ANALYSIS_XREF_TYPE_CODE;
			if (is_call) {
				xref_type = RZ_ANALYSIS_XREF_TYPE_CALL;
			}
			report_yield_xref(ctx, insn_pkt_size, ctx->insn_addr, eval_out, xref_type);
		}

		if (is_call) {
			if (ctx->inst->config.trace_opts & RZ_ABSINT_TRACE_EVAL_BLOCK) {
				RZ_LOG_INFO("  call detected\n");
			}
			eval_call(ctx);
		} else {
			set_abstr_pc(ctx->inst, ctx->astate, eval_out);
		}
		rz_bv_fini(&eval_out_bv);
		break;
	}
	case RZ_IL_OP_BRANCH: {
		EVAL_PURE_OR_RETURN(effect->op.branch.condition);
		bool may_be_true = val_domain(ctx->inst)->may_be_bool(eval_out, true);
		bool may_be_false = val_domain(ctx->inst)->may_be_bool(eval_out, false);
		ut64 fallthrough_pc = ctx->astate->pc;
		if (may_be_true && may_be_false) {
			if (!ctx->block_stores_ret_addr &&
				effect_is_pure_pc_or_noop(effect->op.branch.true_eff) &&
				effect_is_pure_pc_or_noop(effect->op.branch.false_eff)) {
				// Pure control-flow branch (no data writes, no call clobber): evaluate both arms
				// against ctx->astate by saving/restoring only pc and pc_state, avoiding a state clone.
				RzAbsIntPCState orig_pc_state = ctx->astate->pc_state;
				ut64 orig_pc = ctx->astate->pc;
				EVAL_SUB_OR_RETURN_CLEANUP(effect->op.branch.true_eff, {
					ctx->astate->pc_state = orig_pc_state;
					ctx->astate->pc = orig_pc;
				});
				RzAbsIntPCState true_pc_state = ctx->astate->pc_state;
				ut64 true_pc = ctx->astate->pc;
				ctx->astate->pc_state = orig_pc_state;
				ctx->astate->pc = orig_pc;
				EVAL_SUB_OR_RETURN(effect->op.branch.false_eff);
				if ((true_pc_state != ctx->astate->pc_state || true_pc != ctx->astate->pc) &&
					interp_is_collecting_states(ctx)) {
					RzAbsIntPCState false_pc_state = ctx->astate->pc_state;
					ut64 false_pc = ctx->astate->pc;
					ctx->astate->pc_state = true_pc_state;
					ctx->astate->pc = true_pc;
					rz_absint_run_push(ctx, ctx->astate, true_pc_state == RZ_ABSINT_PC_CONST && true_pc == fallthrough_pc);
					if (true_pc_state == RZ_ABSINT_PC_CONST && !rz_vector_contains(&ctx->block->jump_targets, &true_pc)) {
						rz_vector_push(&ctx->block->jump_targets, &true_pc);
					}
					ctx->astate->pc_state = false_pc_state;
					ctx->astate->pc = false_pc;
				}
				break;
			}
			RzAbsIntState *true_state = rz_absint_state_pool_acquire_clone(ctx->inst, ctx->astate);
			if (!true_state) {
				res = EVAL_RESULT_ERROR;
				goto cleanup;
			}
			RzAbsIntState *false_state = ctx->astate;
			ctx->defuse_branch_depth++;
			ctx->astate = true_state;
			EVAL_SUB_OR_RETURN_CLEANUP(effect->op.branch.true_eff, {
				ctx->defuse_branch_depth--;
				ctx->astate = false_state;
				rz_absint_state_pool_release(ctx->inst, true_state);
			});
			ctx->astate = false_state;
			EVAL_SUB_OR_RETURN_CLEANUP(effect->op.branch.false_eff, {
				ctx->defuse_branch_depth--;
				rz_absint_state_pool_release(ctx->inst, true_state);
			});
			ctx->defuse_branch_depth--;
			if (true_state->pc_state == false_state->pc_state && true_state->pc == false_state->pc) {
				// identical target location, simply join the data and continue
				join_state(ctx->inst, false_state, true_state);
			} else if (interp_is_collecting_states(ctx)) {
				// different jump targets, branch rather than resorting to top pc
				rz_absint_run_push(ctx, true_state, true_state->pc_state == RZ_ABSINT_PC_CONST && true_state->pc == fallthrough_pc);
				if (true_state->pc_state == RZ_ABSINT_PC_CONST && !rz_vector_contains(&ctx->block->jump_targets, &true_state->pc)) {
					rz_vector_push(&ctx->block->jump_targets, &true_state->pc);
				}
				// false_state is already in ctx->inst->astate and will be continued automatically
			}
			rz_absint_state_pool_release(ctx->inst, true_state);
		} else if (may_be_true) {
			EVAL_SUB_OR_RETURN(effect->op.branch.true_eff);
		} else if (may_be_false) {
			EVAL_SUB_OR_RETURN(effect->op.branch.false_eff);
		}
		break;
	}
	case RZ_IL_OP_STORE:
	case RZ_IL_OP_STOREW: {
		RzILOpPure *key = effect->code == RZ_IL_OP_STORE ? effect->op.store.key : effect->op.storew.key;
		RzAbsIntVal *st_addr;
		EVAL_PURE_OR_RETURN_CLEANUP(key, st_addr, {
			val_pool_release(ctx->inst, st_addr);
		});
		RzILMemIndex mem_idx = effect->code == RZ_IL_OP_STORE ? effect->op.store.mem : effect->op.storew.mem;
		RzBitVector st_addr_bv;
		rz_bv_init(&st_addr_bv, 64);
		bool st_addr_is_const = val_domain(ctx->inst)->to_concrete_const(st_addr, &st_addr_bv);
		ut64 st_addr_u64 = 0;
		if (st_addr_is_const) {
			if (rz_bv_len(&st_addr_bv) == 64) {
				// TODO: Remove normalization.
				// Unset bit 63 is required, because the RzBuffer API only supports
				// st64 addresses.
				RzBitVector mask = { 0 };
				rz_bv_init(&mask, 64);
				rz_bv_set_from_ut64(&mask, 0x7fffffffffffffff);
				rz_bv_and_inplace(&st_addr_bv, &mask);
			}
			st_addr_u64 = rz_bv_to_ut64(&st_addr_bv);
			if (!addr_in_synthetic_stack(ctx->inst, st_addr_u64)) {
				report_yield_xref(ctx, insn_pkt_size, ctx->insn_addr, st_addr, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE);
			}
		}

		RzILOpPure *pval = effect->code == RZ_IL_OP_STORE ? effect->op.store.value : effect->op.storew.value;
		EVAL_PURE_OR_RETURN_CLEANUP(pval, eval_out, {
			rz_bv_fini(&st_addr_bv);
			val_pool_release(ctx->inst, st_addr);
		});
		if (value_indicates_ret_addr_write(ctx, eval_out)) {
			ctx->block_stores_ret_addr = true;
			if (ctx->inst->config.trace_opts & RZ_ABSINT_TRACE_EVAL_BLOCK) {
				RZ_LOG_INFO("  store/storew: value indicates ret addr write\n");
			}
		}
		ut32 st_n_bits = 0;
		if (effect->code == RZ_IL_OP_STORE) {
			st_n_bits = CHAR_BIT;
		} else {
			RzBitVector val_bv;
			rz_bv_init(&val_bv, 64);
			if (val_domain(ctx->inst)->to_concrete_const(eval_out, &val_bv)) {
				st_n_bits = rz_bv_len(&val_bv);
			} else {
				st_n_bits = absint_pure_bit_width(ctx->inst, pval);
			}
			rz_bv_fini(&val_bv);
		}
		store_abstr_data(ctx, mem_idx, st_addr_is_const, st_addr_u64, st_n_bits, eval_out);
		if (ctx->cur_defuse && mem_idx == 0) {
			if (st_addr_is_const && st_n_bits > 0) {
				RzAbsIntSliceLoc loc = rz_absint_slice_loc_mem(st_addr_u64, (ut32)rz_absint_bits_to_bytes(st_n_bits));
				absint_defuse_record_def(ctx, &loc, true);
			} else {
				ctx->cur_defuse->defs_unknown_mem = true;
			}
		}
		val_pool_release(ctx->inst, st_addr);
		rz_bv_fini(&st_addr_bv);
		break;
	}
	case RZ_IL_OP_REPEAT:
		for (size_t runs = 0;; runs++) {
			EVAL_PURE_OR_RETURN(effect->op.repeat.condition);
			bool may_be_true = val_domain(ctx->inst)->may_be_bool(eval_out, true);
			bool may_be_false = val_domain(ctx->inst)->may_be_bool(eval_out, false);
			val_pool_release(ctx->inst, eval_out);
			eval_out = NULL;
			if (!may_be_true) {
				break;
			}
			if (may_be_false || runs == REPEAT_RUNS_MAX) {
				// The body may run any number of times more. It holds data
				// effects only, so setting what it writes to top covers them all.
				bool all = set_written_vars_to_top(ctx, effect->op.repeat.data_eff);
				if (interp_is_analyzing(ctx) && !all) {
					RZ_LOG_WARN("The repeat at 0x%" PFMT64x " stores to memory, which is not set to top: memory is not modelled yet.\n", ctx->insn_addr);
				}
				break;
			}
			EVAL_SUB_OR_RETURN(effect->op.repeat.data_eff);
		}
		break;
	case RZ_IL_OP_GOTO:
	case RZ_IL_OP_BLK:
		RZ_LOG_WARN("Unhandled effect %" PFMT32d "\n", effect->code);
		// Ignore for now.
		break;
	}
cleanup:
	val_pool_release(ctx->inst, eval_out);
	return res;
#undef EVAL_SUB_OR_RETURN_CLEANUP
#undef EVAL_SUB_OR_RETURN
#undef EVAL_PURE_OR_RETURN_CLEANUP
#undef EVAL_PURE_OR_RETURN
}

static EvalResult eval_block(RZ_NONNULL RzAbsIntRunContext *ctx, RZ_NONNULL RzAbsIntBlock *interp_block, RZ_NONNULL const RzILCacheBlock *il_block) {
	ctx->block = interp_block;
	ctx->il_block_end = il_block->addr + il_block->size;
	ctx->block_stores_ret_addr = false;

	ut64 interp_block_end = rz_absint_block_get_end(ctx->block);

	if (ctx->inst->config.trace_opts & RZ_ABSINT_TRACE_EVAL_BLOCK) {
		RZ_LOG_INFO("Evaluating absint block @ 0x%" PFMT64x "\n", rz_absint_block_get_start(interp_block));
	}

	// Now execute the actual effects of the BLOCK.
	RzAbsIntBlockDefUse *bdu = NULL;
	if (interp_is_analyzing(ctx) && (ctx->res_dimen & RZ_ABSINT_RESULT_DIMEN_DEFUSE) && ctx->res->defuse) {
		ut64 bstart = rz_absint_block_get_start(interp_block);
		bdu = absint_defuse_block_new(bstart);
		if (bdu && !ht_up_update(ctx->res->defuse, bstart, bdu)) {
			absint_defuse_block_free(bdu);
			bdu = NULL;
		}
	}
	RzAbsIntState *astate = ctx->astate;
	void **it;
	rz_pvector_foreach (il_block->il_ops, it) {
		ut64 pc = astate->pc;

		if (pc > interp_block_end) {
			// block is truncated
			break;
		}

		RzILCacheInsnPkt *pkt = *it;
		ctx->insn_addr = pc;

		// Prepare next pc, the evalutation may overwrite this.
		ut64 next_pc = pc + pkt->insn_pkt_size;
		rz_absint_state_set_pc_const(ctx->astate, next_pc);

		if (interp_is_analyzing(ctx) && (ctx->res_dimen & RZ_ABSINT_RESULT_DIMEN_COMMENTS)) {
			RzStrBuf sb;
			rz_strbuf_init(&sb);
			rz_absint_state_as_str_short(ctx->inst, ctx->astate, &sb);
			interp_add_comment(ctx, ctx->insn_addr, rz_strbuf_get(&sb));
			rz_strbuf_fini(&sb);
			if (pc == il_block->addr) {
				interp_add_comment(ctx, ctx->insn_addr, "<-");
			}
			if (rz_vector_index_ptr(&il_block->il_ops->v, rz_pvector_len(il_block->il_ops) - 1) == it) {
				interp_add_comment(ctx, ctx->insn_addr, "->");
			}
		}

		ctx->cur_defuse = bdu ? absint_defuse_block_push_insn(bdu, pc, (ut32)pkt->insn_pkt_size) : NULL;
		ctx->defuse_branch_depth = 0;
		EvalResult res = eval_effect(ctx, pkt->effect, pkt->insn_pkt_size);
		ctx->cur_defuse = NULL;
		ctx->defuse_branch_depth = 0;
		if (RZ_UNLIKELY(res != EVAL_RESULT_OK)) {
			if (res != EVAL_RESULT_BREAK) {
				RZ_LOG_ERROR("Failed to evaluate op at 0x%" PFMT64x "\n", ctx->insn_addr);
			}
			return res;
		}
		if (astate->pc_state != RZ_ABSINT_PC_CONST) {
			// unreachable or unknown jump
			break;
		}
		if (astate->pc != next_pc) {
			// Constant jump other than fallthrough, meaning interpretation will continue in another block
			if (interp_is_collecting_states(ctx)) {
				interp_block_add_non_fallthrough_target(ctx->block, astate->pc);
			}
			break;
		}
	}

	if (interp_is_collecting_states(ctx) && astate->pc_state != RZ_ABSINT_PC_UNREACHABLE) {
		bool fallthrough = false;
		if (astate->pc_state == RZ_ABSINT_PC_CONST && astate->pc == interp_block_end + 1) {
			fallthrough = true;
			ctx->block->is_fallthrough = true;
		}
		rz_absint_run_push(ctx, ctx->astate, fallthrough);
	}

	if (ctx->inst->config.trace_opts & RZ_ABSINT_TRACE_EVAL_BLOCK) {
		RZ_LOG_INFO("Finished evaluating absint block @ 0x%" PFMT64x "\n\n", rz_absint_block_get_start(interp_block));
	}

	return EVAL_RESULT_OK;
}

RZ_API bool rz_absint_run_context_init(RZ_BORROW RZ_NONNULL RzAbsIntRunContext *ctx, RZ_BORROW RZ_NONNULL RzAbsIntInstance *inst) {
	rz_return_val_if_fail(ctx && inst, false);
	ctx->inst = inst;
	ctx->astate = NULL;
	ctx->res = NULL;
	ctx->workqueue = rz_list_new();
	if (!ctx->workqueue) {
		return false;
	}
	interp_blocks_init(ctx);
	return true;
}

RZ_API void rz_absint_run_context_fini(RZ_NULLABLE RzAbsIntRunContext *ctx) {
	if (!ctx) {
		return;
	}
	rz_list_free(ctx->workqueue);
	interp_blocks_fini(ctx->inst, &ctx->blocks);
}

static RzAbsIntLiftBlockResult interp_lift_block(RzAbsIntInstance *inst, ut64 addr, const RzILCacheBlock **block_out) {
	RzAbsIntLiftBlockResult res = inst->config.lift_block(addr, block_out, inst->config.cb_user);
	if (res == RZ_ABSINT_LIFT_BLOCK_RESULT_FAILED) {
		RZ_LOG_ERROR("Failed to lift block at 0x%" PFMT64X "\n", addr);
	}
	return res;
}

/**
 * \brief Run the interpreter from a single entrypoint until a fixpoint is reached.
 * It does not follow calls!
 * The CFG it discovers should be considered a function.
 */
RZ_API RzAbsIntResultCode rz_absint_run(RZ_BORROW RZ_NONNULL RzAbsIntInstance *inst, ut64 entry_point, RzAbsIntResultDimen dimen, RZ_NONNULL RZ_OUT RzAbsIntResult **res_out) {
	rz_return_val_if_fail(inst && res_out, RZ_ABSINT_RESULT_FAILED);

	// Initialization
	RzAbsIntResult *res = NULL;
	RzAbsIntResultCode ret = RZ_ABSINT_RESULT_FAILED;
	RzAbsIntRunContext ctx = { 0 };
	if (!rz_absint_run_context_init(&ctx, inst)) {
		return RZ_ABSINT_RESULT_FAILED;
	}

	// Prepare the initial state from the given entry point
	// Hint: nothing speaks against supporting multiple entry points in a single run
	RzAbsIntState *estate = rz_absint_state_pool_acquire_new(inst);
	if (!estate || !reset_state(inst, estate, entry_point)) {
		rz_absint_state_pool_release(inst, estate);
		goto cleanup;
	}
	rz_absint_run_push(&ctx, estate, false);
	rz_absint_state_pool_release(inst, estate);

	// Loop and interpret until a fixpoint has been reached
	while (true) {
		RzAbsIntBlock *interp_block = rz_absint_run_pop(&ctx);
		if (!interp_block) {
			// No uninterpreted states left, fixpoint reached.
			break;
		}
		if (interp_block->il_lift_failed) {
			continue;
		}
		ctx.astate = rz_absint_state_pool_acquire_clone(inst, interp_block->entry_state);
		if (!ctx.astate) {
			goto cleanup;
		}

		const RzILCacheBlock *il_block = interp_block->il_block;
		if (!il_block) {
			RzAbsIntLiftBlockResult lift_res = interp_lift_block(inst, ctx.astate->pc, &il_block);
			if (lift_res == RZ_ABSINT_LIFT_BLOCK_RESULT_BREAK) {
				ret = RZ_ABSINT_RESULT_BREAK;
				rz_absint_state_pool_release(inst, ctx.astate);
				goto cleanup;
			}
			if (lift_res != RZ_ABSINT_LIFT_BLOCK_RESULT_OK) {
				// Failed lifting, keep the entry state unimplemented
				interp_block->il_lift_failed = true;
				rz_absint_state_pool_release(inst, ctx.astate);
				continue;
			}
			interp_block->il_block = il_block;
		}

		rz_absint_block_resolve_bounds(&ctx, interp_block, il_block);

		// Evaluate the effect on the abstract state.
		if (eval_block(&ctx, interp_block, il_block) == EVAL_RESULT_BREAK) {
			ret = RZ_ABSINT_RESULT_BREAK;
			rz_absint_state_pool_release(inst, ctx.astate);
			goto cleanup;
		}
		rz_absint_state_pool_release(inst, ctx.astate);
	}

	// Fixpoint reached, collect results.
	res = RZ_NEW0(RzAbsIntResult);
	if (!res) {
		goto cleanup;
	}
	res->entry = entry_point;

	if (inst->config.trace_opts & RZ_ABSINT_TRACE_EVAL_BLOCK) {
		RzStrBuf sb = { 0 };
		rz_strbuf_init(&sb);
		interp_block_tree_as_str(&ctx.blocks, &sb);
		RZ_LOG_INFO("%s", rz_strbuf_get(&sb));
		rz_strbuf_fini(&sb);
	}

	const bool drop_entry_states = (dimen & RZ_ABSINT_RESULT_DIMEN_NO_ENTRY_STATES) != 0;
	const bool run_analysis_pass = (dimen & (RZ_ABSINT_RESULT_DIMEN_XREFS | RZ_ABSINT_RESULT_DIMEN_COMMENTS | RZ_ABSINT_RESULT_DIMEN_DEFUSE)) != 0;
	if (run_analysis_pass) {
		if (inst->config.trace_opts & RZ_ABSINT_TRACE_EVAL_BLOCK) {
			RZ_LOG_INFO("=============== analysis pass ===============\n\n");
		}

		// Evaluate all blocks again once to collect analysis information.
		// We do this in an additional pass because until now, the collected abstract states
		// did not fully represent all reachable concrete states.
		if (dimen & RZ_ABSINT_RESULT_DIMEN_XREFS) {
			rz_vector_init(&res->xrefs, sizeof(RzAnalysisXRef), NULL, NULL);
		}
		if (dimen & RZ_ABSINT_RESULT_DIMEN_COMMENTS) {
			res->comments = ht_up_new(NULL, free);
			if (!res->comments) {
				goto cleanup_res;
			}
		}
		if (dimen & RZ_ABSINT_RESULT_DIMEN_DEFUSE) {
			res->defuse = ht_up_new(NULL, absint_defuse_block_free);
			if (!res->defuse) {
				goto cleanup_res;
			}
		}
		ctx.res = res;
		ctx.res_dimen = dimen;
		RzIntervalTreeIter it;
		RzAbsIntBlock *interp_block;
		rz_interval_tree_foreach (&ctx.blocks, it, interp_block) {
			const RzILCacheBlock *il_block = interp_block->il_block;
			if (!il_block) {
				if (interp_block->il_lift_failed) {
					if (drop_entry_states) {
						rz_absint_state_pool_release(inst, interp_block->entry_state);
						interp_block->entry_state = NULL;
					}
					continue;
				}
				RzAbsIntLiftBlockResult lift_res = interp_lift_block(inst, rz_absint_block_get_start(interp_block), &il_block);
				if (lift_res == RZ_ABSINT_LIFT_BLOCK_RESULT_BREAK) {
					ret = RZ_ABSINT_RESULT_BREAK;
					goto cleanup_res;
				}
				if (lift_res != RZ_ABSINT_LIFT_BLOCK_RESULT_OK) {
					interp_block->il_lift_failed = true;
					if (drop_entry_states) {
						rz_absint_state_pool_release(inst, interp_block->entry_state);
						interp_block->entry_state = NULL;
					}
					continue;
				}
				interp_block->il_block = il_block;
			}
			if (drop_entry_states) {
				// Entry states are not needed after analysis, so evaluate in place and recycle into pool.
				ctx.astate = interp_block->entry_state;
				interp_block->entry_state = NULL;
			} else {
				ctx.astate = rz_absint_state_pool_acquire_clone(inst, interp_block->entry_state);
			}
			if (!ctx.astate) {
				goto cleanup_res;
			}
			if (eval_block(&ctx, interp_block, il_block) == EVAL_RESULT_BREAK) {
				ret = RZ_ABSINT_RESULT_BREAK;
				rz_absint_state_pool_release(inst, ctx.astate);
				goto cleanup_res;
			}
			rz_absint_state_pool_release(inst, ctx.astate);
		}
	}

	if (drop_entry_states) {
		interp_blocks_release_states(inst, &ctx.blocks);
	}

	memmove(&res->blocks, &ctx.blocks, sizeof(ctx.blocks));
	memset(&ctx.blocks, 0, sizeof(ctx.blocks));
	ret = RZ_ABSINT_RESULT_OK;
	*res_out = res;
	goto cleanup;

cleanup_res:
	rz_absint_result_free(inst, res);
cleanup:
	interp_blocks_release_states(inst, &ctx.blocks);
	rz_absint_run_context_fini(&ctx);
	return ret;
}

RZ_API void rz_absint_result_free(RZ_NULLABLE RzAbsIntInstance *inst, RZ_OWN RZ_NULLABLE RzAbsIntResult *res) {
	if (!res) {
		return;
	}
	rz_vector_fini(&res->xrefs);
	ht_up_free(res->comments);
	ht_up_free(res->defuse);
	if (inst) {
		interp_blocks_fini(inst, &res->blocks);
	}
	free(res);
}

static void bb_add_target(RzAnalysisBlock *abb, ut64 target) {
	if (abb->jump == UT64_MAX && abb->fail != target) {
		abb->jump = target;
	} else if (abb->fail == UT64_MAX && abb->jump != target) {
		abb->fail = target;
	} else if (abb->fail != target && abb->jump != target) {
		RZ_LOG_WARN("The basic block at 0x%" PFMT64x " has more than two outgoing edges.\n"
			    "\t\tHas jump = 0x%" PFMT64x " fail = 0x%" PFMT64x ". Will miss = 0x%" PFMT64x "\n",
			abb->addr, abb->jump, abb->fail,
			target);
	}
}

static bool try_apply_cached_block_ops(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzAnalysisBlock *abb, RZ_NONNULL const RzPVector /*<RzAbsIntBlock *>*/ *merged_blocks) {
	RzIOBind *iob = rz_analysis_get_io_bind(analysis);
	if (!iob || !iob->read_at) {
		return true;
	}
	if (abb->addr + abb->size <= abb->addr) {
		return true;
	}
	const RzAnalysisPlugin *cur = rz_analysis_plugin_current(analysis);
	int bits = rz_analysis_get_bits(analysis);
	bool is_x86_32_or_64 = cur && cur->arch && RZ_STR_EQ(cur->arch, "x86") && (bits == 32 || bits == 64);

	ut64 cur_addr = abb->addr;
	size_t n_ops = 0;
	void **bit;
	rz_pvector_foreach (merged_blocks, bit) {
		const RzAbsIntBlock *b = *bit;
		if (!b->il_block || !b->il_block->has_op_meta) {
			return false;
		}
		ut64 b_start = b->node->start;
		ut64 b_end_excl = b->node->end + 1;
		if (b_start != cur_addr || b->il_block->addr != b_start || b_end_excl <= b_start) {
			return false;
		}
		void **pit;
		rz_pvector_foreach (b->il_block->il_ops, pit) {
			if (cur_addr >= b_end_excl) {
				break;
			}
			const RzILCacheInsnPkt *pkt = *pit;
			if (pkt->insn_pkt_size == 0 || UT64_ADD_OVFCHK(cur_addr, pkt->insn_pkt_size)) {
				return false;
			}
			if (is_x86_32_or_64 && pkt->needs_sp_track) {
				return false;
			}
			ut64 off = cur_addr - abb->addr;
			if (n_ops > 0 && off >= UT16_MAX) {
				return false;
			}
			cur_addr += pkt->insn_pkt_size;
			n_ops++;
		}
		if (cur_addr != b_end_excl) {
			return false;
		}
	}
	if (cur_addr != abb->addr + abb->size || n_ops == 0) {
		return false;
	}

	RzStackAddr init_sp = abb->sp_entry != RZ_STACK_ADDR_INVALID ? abb->sp_entry : 0;
	RzStackAddr sp = init_sp;
	cur_addr = abb->addr;
	size_t op_idx = 0;
	RzAnalysisOp tmp_op = { 0 };
	rz_pvector_foreach (merged_blocks, bit) {
		const RzAbsIntBlock *b = *bit;
		ut64 b_end_excl = b->node->end + 1;
		void **pit;
		rz_pvector_foreach (b->il_block->il_ops, pit) {
			if (cur_addr >= b_end_excl) {
				break;
			}
			const RzILCacheInsnPkt *pkt = *pit;
			abb->ninstr = (int)(op_idx + 1);
			if (pkt->stackop != RZ_ANALYSIS_STACK_NULL) {
				tmp_op.stackop = (RzAnalysisStackOp)pkt->stackop;
				tmp_op.stackptr = pkt->stackptr;
				sp = rz_analysis_op_apply_sp_effect(&tmp_op, sp);
			}
			rz_analysis_block_set_op_sp_delta(abb, op_idx, (st16)(sp - init_sp));
			if (op_idx > 0) {
				rz_analysis_block_set_op_offset(abb, op_idx, (ut16)(cur_addr - abb->addr));
			}
			op_idx++;
			cur_addr += pkt->insn_pkt_size;
		}
	}
	return true;
}

/**
 * \brief Applies the results of the abstract interpreter to RzAnalysis.
 *
 * It converts the \p res->blocks to a function with name \p fcn_name (or a generated name if NULL).
 * Directly applicable results like xrefs and comments are simply added to RzAnalysis.
 *
 * \param res The results.
 * \param analysis The RzAnalysis instance to add the results to.
 * \param fcn_name Optionally given function name for the function it creates for the \p res->blocks.
 *
 * \return True for success, false in case of failure.
 */
RZ_API bool rz_absint_result_apply_to_analysis(RZ_NONNULL RzAbsIntResult *res, RZ_NONNULL RzAnalysis *analysis, RZ_NULLABLE const char *fcn_name) {
	rz_return_val_if_fail(res && analysis, false);
	char name_alt[32] = { 0 };
	RzAnalysisFunction *func = rz_analysis_create_function(analysis, fcn_name ? fcn_name : rz_strf(name_alt, "inquiry.0x%" PFMT64x, res->entry), res->entry, RZ_ANALYSIS_FCN_TYPE_FCN);
	if (!func) {
		// TODO: handle better than skipping everything
		// rz_analysis_create_function() already prints the more detailed reason if there is any
		RZ_LOG_ERROR("Could not apply analysis result as function @ 0x%" PFMT64x ": func == NULL\n", res->entry);
		return false;
	}
	RzPVector /*<RzAbsIntBlock *>*/ merged_blocks;
	rz_pvector_init(&merged_blocks, NULL);
	RzIntervalTreeIter it;
	RzAbsIntBlock *block;
	rz_interval_tree_foreach (&res->blocks, it, block) {
		if (block->added_to_analysis) {
			// has been merged into the previous already
			continue;
		}
		ut64 start = rz_absint_block_get_start(block);
		ut64 end_excl = rz_absint_block_get_end(block) + 1;
		rz_pvector_clear(&merged_blocks);
		bool merge_tracked = rz_pvector_push(&merged_blocks, block) != NULL;

		// Merge consecutive blocks if there is no in-edge between them.
		// Splits like this happen in the first place because interp blocks only reach until the
		// first jump. This may be a call however, which just falls through.
		RzIntervalTreeIter next_it = it;
		while (block->is_fallthrough && rz_vector_empty(&block->jump_targets)) {
			rz_rbtree_iter_next(&next_it);
			RzIntervalNode *next_node = NULL;
			while (rz_rbtree_iter_has(&next_it)) {
				RzIntervalNode *n = rz_interval_tree_iter_get(&next_it);
				if (n->start >= end_excl) {
					if (n->start == end_excl) {
						next_node = n;
					}
					break;
				}
				rz_rbtree_iter_next(&next_it);
			}
			RzAbsIntBlock *next_block;
			if (!next_node || (next_block = next_node->data)->non_fallthrough_in) {
				// no consecutive block or there is a consecutive block, but is has an in-edge from somewhere else
				break;
			}
			next_block->added_to_analysis = true;
			end_excl = next_node->end + 1;
			block = next_block;
			if (merge_tracked && !rz_pvector_push(&merged_blocks, block)) {
				merge_tracked = false;
			}
		}

		if (rz_analysis_get_block_at(analysis, start)) {
			// TODO: Handle the case of existing blocks better, e.g. just use the existing block
			// and optionally update its contents with some new information we have gained.
			RZ_LOG_ERROR("Failed to create block @ 0x%" PFMT64x " because there is already a block and handling this is not yet implemented\n", start);
			continue;
		}

		RzAnalysisBlock *abb = rz_analysis_create_block(analysis, start, end_excl - start);
		if (!abb) {
			RZ_LOG_ERROR("Failed to create block @ 0x%" PFMT64x "\n", start);
			continue;
		}

		// TODO: analyze_ops should eventually not be used here since it does its own analysis.
		// Instead, we should manually apply our analysis info to it.
		// Keep in mind we might have to add info from multiple merged blocks here (see merging above)
		// and that our interp block works on instruction packets, not instructions
		if (!merge_tracked || !try_apply_cached_block_ops(analysis, abb, &merged_blocks)) {
			rz_analysis_block_analyze_ops(abb);
		}

		rz_analysis_function_add_block(func, abb);
		abb->jump = UT64_MAX;
		abb->fail = UT64_MAX;
		ut64 *target;
		rz_vector_foreach (&block->jump_targets, target) {
			bb_add_target(abb, *target);
		}
		if (block->is_fallthrough) {
			bb_add_target(abb, end_excl);
		}
	}
	rz_pvector_fini(&merged_blocks);

	// Hint: Some of the xrefs, specifically code and call ones, could be determined from
	// the information in blocks as well. So an optimization could be to make the interpreter
	// only emit explicit xref info for all remaining events, e.g. mem read/write.
	RzAnalysisXRef *xref;
	rz_vector_foreach (&res->xrefs, xref) {
		if (!rz_analysis_xrefs_set(analysis, xref->from, xref->to, xref->type)) {
			RZ_LOG_ERROR("failed to set xref\n");
		}
	}

	if (res->comments) {
		RzIterator it = (RzIterator){ 0 };
		if (!ht_up_as_iter_keys(res->comments, &it)) {
			return false;
		}
		ut64 *k;
		rz_iterator_foreach(&it, k) {
			const char *cmt = ht_up_find(res->comments, *k, NULL);
			if (cmt) {
				rz_meta_set_string(analysis, RZ_META_TYPE_COMMENT, *k, cmt);
			}
		}
		rz_iterator_fini(&it);
	}

	return true;
}

extern RZ_IPI RzAbsIntValueDomain rz_absint_value_domain_const;
extern RZ_IPI RzAbsIntValueDomain rz_absint_value_domain_known_bits;

/**
 * \brief Get the inquiry-builtin value domain by its id
 * \return non-null value domain if \p dom is a valid enum member
 */
RZ_API RZ_NULLABLE const RzAbsIntValueDomain *rz_absint_builtin_value_domain(RzAbsIntBuiltinValueDomain dom) {
	// We do not export the domain variables directly because Windows dllexport/dllimport asymmetry
	// would need extra care for it.
	switch (dom) {
	case RZ_ABSINT_VALUE_DOMAIN_CONST:
		return &rz_absint_value_domain_const;
	case RZ_ABSINT_VALUE_DOMAIN_KNOWN_BITS:
		return &rz_absint_value_domain_known_bits;
	}
	return NULL;
}
