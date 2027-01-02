// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "absint_priv.h"

/**
 * \brief Initializes an abstract state.
 */
RZ_API RZ_OWN RzAbsIntState *rz_absint_state_new(
	RZ_NONNULL RzAbsIntInstance *inst) {
	rz_return_val_if_fail(inst, NULL);
	RzAbsIntState *state = RZ_NEW0(RzAbsIntState);
	if (!state) {
		return NULL;
	}
	state->pc_state = RZ_ABSINT_PC_UNREACHABLE;
	// Globals are stored sparsely: any known global absent from state->globals is implicitly TOP.
	state->globals = ht_up_new(NULL, NULL);
	state->locals = ht_up_new(NULL, NULL);
	state->lets = ht_up_new(NULL, NULL);
	state->mem = ht_up_new(NULL, NULL);
	if (!state->globals || !state->locals || !state->lets || !state->mem) {
		rz_absint_state_free(inst, state);
		return NULL;
	}
	return state;
}

static bool var_set_free_val_cb(void *user, const ut64 k, const void *v) {
	const RzAbsIntValueDomain *dom = user;
	dom->val_free((RzAbsIntVal *)v);
	return true;
}

static bool var_set_release_val_cb(void *user, const ut64 k, const void *v) {
	RzAbsIntInstance *inst = user;
	rz_absint_val_pool_release(inst, (RzAbsIntVal *)v);
	return true;
}

static void var_set_clear(RzAbsIntInstance *inst, HtUP *vars) {
	if (!vars || !ht_up_size(vars)) {
		return;
	}
	ht_up_foreach(vars, var_set_release_val_cb, inst);
	ht_up_clear(vars);
}

static void var_set_free(const RzAbsIntInstance *inst, HtUP *vars) {
	if (!vars) {
		return;
	}
	if (ht_up_size(vars)) {
		ht_up_foreach(vars, var_set_free_val_cb, (void *)val_domain(inst));
	}
	ht_up_free(vars);
}

RZ_API void rz_absint_state_free(RZ_BORROW RzAbsIntInstance *inst, RZ_OWN RZ_NULLABLE RzAbsIntState *state) {
	if (!state) {
		return;
	}
	var_set_free(inst, state->globals);
	var_set_free(inst, state->locals);
	var_set_free(inst, state->lets);
	absint_mem_free(inst, state->mem);
	free(state);
}

/**
 * \brief Set the PC of the \p state to the given constant value.
 *
 * \param state The state to set the PC in.
 * \param pc The constant value to set it to.
 */
RZ_API void rz_absint_state_set_pc_const(RzAbsIntState *state, ut64 pc) {
	rz_return_if_fail(state);
	state->pc = pc;
	state->pc_state = RZ_ABSINT_PC_CONST;
}

RZ_IPI void rz_absint_state_clear_globals(RZ_NONNULL RzAbsIntInstance *inst, RZ_NONNULL RzAbsIntState *state) {
	var_set_clear(inst, state->globals);
}

RZ_IPI bool reset_state(RzAbsIntInstance *inst, RZ_BORROW RzAbsIntState *state, ut64 entry_point) {
	state->pc_state = RZ_ABSINT_PC_CONST;
	state->pc = entry_point;

	var_set_clear(inst, state->globals);
	var_set_clear(inst, state->locals);
	var_set_clear(inst, state->lets);
	absint_mem_clear(inst, state->mem);
	if (absint_mem_is_tracked(inst) && inst->config.mem_policy &&
		inst->config.mem_policy->stack_base != 0 && inst->sp_reg_bits > 0) {
		ut64 sp_base = inst->config.mem_policy->stack_base;
		ut32 max_bits = (ut32)(sizeof(ut64) * CHAR_BIT);
		if (inst->sp_reg_bits == max_bits) {
			// Match LOAD/STORE bit-63 normalization until #7270 lands.
			sp_base &= 0x7fffffffffffffffULL;
		}
		if (sp_base != 0 && (inst->sp_reg_bits >= max_bits || sp_base < (1ULL << inst->sp_reg_bits)) &&
			ht_up_find(inst->var_name_hashes, inst->sp_reg_hash, NULL)) {
			RzAbsIntVal *sp_val = rz_absint_val_pool_acquire(inst);
			if (sp_val) {
				RzBitVector sp_bv;
				rz_bv_init(&sp_bv, inst->sp_reg_bits);
				rz_bv_set_from_ut64(&sp_bv, sp_base);
				val_domain(inst)->set_const_bv(sp_val, &sp_bv);
				rz_bv_fini(&sp_bv);
				if (!ht_up_insert(state->globals, inst->sp_reg_hash, sp_val)) {
					rz_absint_val_pool_release(inst, sp_val);
				}
			}
		}
	}
	return true;
}

/**
 * \brief Prints the state as string to \p sb.
 *
 * \param inst The abstract instance for accessing the value domain.
 * \param state The abstract state to print.
 * \param sb The string buffer to output the string into.
 *
 * \return True on success, false otherwise.
 */
RZ_API bool rz_absint_state_as_str(RZ_NONNULL RzAbsIntInstance *inst, RZ_NONNULL const RzAbsIntState *state, RZ_NONNULL RZ_OUT RzStrBuf *sb) {
	rz_return_val_if_fail(inst && state && sb, false);

	rz_strbuf_append(sb, "Globals\n\n");
	rz_strbuf_append(sb, "\tpc = ");
	if (state->pc_state == RZ_ABSINT_PC_CONST) {
		rz_strbuf_appendf(sb, "0x%" PFMT64x, state->pc);
	} else {
		rz_strbuf_append(sb, state->pc_state == RZ_ABSINT_PC_ANY ? RZ_ABSINT_STR_TOP : RZ_ABSINT_STR_BOTTOM);
	}
	rz_strbuf_append(sb, "\n\n");

	RzIterator it = (RzIterator){ 0 };
	if (!ht_up_as_iter_keys(inst->var_name_hashes, &it)) {
		return false;
	}
	ut64 *k;
	rz_iterator_foreach(&it, k) {
		const char *gname = ht_up_find(inst->var_name_hashes, *k, NULL);
		rz_strbuf_appendf(sb, "\t%s = ", gname);
		RzAbsIntVal *av = ht_up_find(state->globals, *k, NULL);
		if (av) {
			val_domain(inst)->val_as_str(av, sb);
		} else {
			rz_strbuf_append(sb, RZ_ABSINT_STR_TOP);
		}
		rz_strbuf_append(sb, "\n");
	}
	rz_iterator_fini(&it);
	return absint_mem_as_str(inst, state->mem, sb);
}

/**
 * \brief Prints the state as a _single line_ string to \p sb.
 * Use rz_absint_state_as_str() to print more details.
 *
 * \param inst The abstract instance for accessing the value domain.
 * \param state The abstract state to print.
 * \param sb The string buffer to output the string into.
 *
 * \return True on success, false otherwise.
 */
RZ_API bool rz_absint_state_as_str_short(RZ_NONNULL RzAbsIntInstance *inst, RZ_NONNULL const RzAbsIntState *astate, RZ_NONNULL RZ_OUT RzStrBuf *sb) {
	rz_return_val_if_fail(inst && astate && sb, false);

	if (!ht_up_size(astate->globals)) {
		rz_strbuf_append(sb, RZ_ABSINT_STR_TOP);
		return true;
	}
	bool first = true;
	RzIterator it = (RzIterator){ 0 };
	if (!ht_up_as_iter_keys(inst->var_name_hashes, &it)) {
		return false;
	}
	ut64 *k;
	bool all_top = true;
	rz_iterator_foreach(&it, k) {
		ut64 reg_hash = *k;
		RzAbsIntVal *av = ht_up_find(astate->globals, reg_hash, NULL);
		if (!av || val_domain(inst)->is_top(av)) {
			continue;
		}
		all_top = false;
		if (!first) {
			rz_strbuf_append(sb, ", ");
		}
		first = false;
		const char *varname = ht_up_find(inst->var_name_hashes, reg_hash, NULL);
		rz_strbuf_appendf(sb, "%s = ", varname);
		val_domain(inst)->val_as_str(av, sb);
	}
	rz_iterator_fini(&it);
	if (all_top) {
		rz_strbuf_append(sb, RZ_ABSINT_STR_TOP);
	}
	return true;
}

typedef struct {
	RzAbsIntInstance *inst;
	const RzAbsIntValueDomain *dom;
	HtUP *dst;
	bool ok;
} VarSetCopyCtx;

static bool var_set_clone_cb(void *user, const ut64 k, const void *v) {
	VarSetCopyCtx *ctx = user;
	RzAbsIntVal *val = rz_absint_val_pool_acquire(ctx->inst);
	if (!val) {
		ctx->ok = false;
		return false;
	}
	ctx->dom->copy(val, v);
	if (!ht_up_insert(ctx->dst, k, val)) {
		rz_absint_val_pool_release(ctx->inst, val);
		ctx->ok = false;
		return false;
	}
	return true;
}

static bool var_set_copy_inplace_cb(void *user, const ut64 k, const void *v) {
	VarSetCopyCtx *ctx = user;
	RzAbsIntVal *dst_val = ht_up_find(ctx->dst, k, NULL);
	if (RZ_LIKELY(dst_val != NULL)) {
		ctx->dom->copy(dst_val, v);
		return true;
	}
	RzAbsIntVal *val = rz_absint_val_pool_acquire(ctx->inst);
	if (!val) {
		ctx->ok = false;
		return false;
	}
	ctx->dom->copy(val, v);
	if (!ht_up_insert(ctx->dst, k, val)) {
		rz_absint_val_pool_release(ctx->inst, val);
		ctx->ok = false;
		return false;
	}
	return true;
}

static HtUP *var_set_clone(RzAbsIntInstance *inst, HtUP *vars) {
	ut32 sz = ht_up_size(vars);
	HtUP *r = sz ? ht_up_new_size(sz, NULL, NULL) : ht_up_new(NULL, NULL);
	if (!r) {
		return NULL;
	}
	if (!sz) {
		return r;
	}
	VarSetCopyCtx ctx = {
		.inst = inst,
		.dom = val_domain(inst),
		.dst = r,
		.ok = true,
	};
	ht_up_foreach(vars, var_set_clone_cb, &ctx);
	if (!ctx.ok) {
		var_set_free(inst, r);
		return NULL;
	}
	return r;
}

RZ_API RZ_OWN RzAbsIntState *rz_absint_state_clone(RZ_NONNULL RzAbsIntInstance *iset, const RzAbsIntState *state) {
	rz_return_val_if_fail(iset && state, NULL);

	RzAbsIntState *r = RZ_NEW0(RzAbsIntState);
	if (!r) {
		return NULL;
	}
	r->pc = state->pc;
	r->pc_state = state->pc_state;
	r->globals = var_set_clone(iset, state->globals);
	r->locals = var_set_clone(iset, state->locals);
	r->lets = var_set_clone(iset, state->lets);
	r->mem = absint_mem_clone(iset, state->mem);
	if (!r->globals || !r->locals || !r->lets || !r->mem) {
		rz_absint_state_free(iset, r);
		return NULL;
	}
	return r;
}

typedef struct {
	ut64 k;
	RzAbsIntVal *v;
} VarSetDropEntry;

#define VAR_SET_DROP_STACK_CAP 32

typedef struct {
	HtUP *keep;
	VarSetDropEntry stack_buf[VAR_SET_DROP_STACK_CAP];
	size_t stack_len;
	RzVector /*<VarSetDropEntry>*/ overflow;
	bool has_overflow;
} VarSetPruneCtx;

static void var_set_prune_push(VarSetPruneCtx *ctx, ut64 k, RzAbsIntVal *v) {
	VarSetDropEntry e = { .k = k, .v = v };
	if (RZ_LIKELY(ctx->stack_len < VAR_SET_DROP_STACK_CAP)) {
		ctx->stack_buf[ctx->stack_len++] = e;
		return;
	}
	if (!ctx->has_overflow) {
		rz_vector_init(&ctx->overflow, sizeof(VarSetDropEntry), NULL, NULL);
		ctx->has_overflow = true;
	}
	rz_vector_push(&ctx->overflow, &e);
}

static void var_set_prune_apply(RzAbsIntInstance *inst, HtUP *ht, VarSetPruneCtx *ctx) {
	for (size_t i = 0; i < ctx->stack_len; i++) {
		rz_absint_val_pool_release(inst, ctx->stack_buf[i].v);
		ht_up_delete(ht, ctx->stack_buf[i].k);
	}
	if (RZ_UNLIKELY(ctx->has_overflow)) {
		VarSetDropEntry *e;
		rz_vector_foreach (&ctx->overflow, e) {
			rz_absint_val_pool_release(inst, e->v);
			ht_up_delete(ht, e->k);
		}
		rz_vector_fini(&ctx->overflow);
	}
}

static bool var_set_prune_missing_cb(void *user, const ut64 k, const void *v) {
	VarSetPruneCtx *ctx = user;
	if (!ht_up_find(ctx->keep, k, NULL)) {
		var_set_prune_push(ctx, k, (RzAbsIntVal *)v);
	}
	return true;
}

/**
 * \brief Copy \p src into an existing pre-allocated state \p dst in place.
 *
 * Reuses \p dst's global value allocations and hash tables without reallocating them.
 * \param inst Abstract interpretation instance.
 * \param dst Destination state to overwrite in place.
 * \param src Source state to copy from.
 * \return true on success, false on allocation failure.
 */
RZ_API bool rz_absint_state_copy(RZ_NONNULL RzAbsIntInstance *inst, RZ_NONNULL RZ_INOUT RzAbsIntState *dst, RZ_NONNULL const RzAbsIntState *src) {
	rz_return_val_if_fail(inst && dst && src, false);
	if (dst == src) {
		return true;
	}
	dst->pc = src->pc;
	dst->pc_state = src->pc_state;

	ut32 src_g_sz = ht_up_size(src->globals);
	ut32 dst_g_sz = ht_up_size(dst->globals);
	if (!src_g_sz) {
		if (dst_g_sz) {
			var_set_clear(inst, dst->globals);
		}
	} else {
		if (dst_g_sz) {
			VarSetPruneCtx pctx = { .keep = src->globals };
			ht_up_foreach(dst->globals, var_set_prune_missing_cb, &pctx);
			var_set_prune_apply(inst, dst->globals, &pctx);
		}
		VarSetCopyCtx gctx = {
			.inst = inst,
			.dom = val_domain(inst),
			.dst = dst->globals,
			.ok = true,
		};
		ht_up_foreach(src->globals, dst_g_sz ? var_set_copy_inplace_cb : var_set_clone_cb, &gctx);
		if (!gctx.ok) {
			return false;
		}
	}

	var_set_clear(inst, dst->locals);
	if (ht_up_size(src->locals)) {
		VarSetCopyCtx lctx = {
			.inst = inst,
			.dom = val_domain(inst),
			.dst = dst->locals,
			.ok = true,
		};
		ht_up_foreach(src->locals, var_set_clone_cb, &lctx);
		if (!lctx.ok) {
			return false;
		}
	}

	var_set_clear(inst, dst->lets);
	if (ht_up_size(src->lets)) {
		VarSetCopyCtx let_ctx = {
			.inst = inst,
			.dom = val_domain(inst),
			.dst = dst->lets,
			.ok = true,
		};
		ht_up_foreach(src->lets, var_set_clone_cb, &let_ctx);
		if (!let_ctx.ok) {
			return false;
		}
	}

	if (dst->mem) {
		absint_mem_clear(inst, dst->mem);
	}
	if (src->mem && ht_up_size(src->mem) > 0) {
		HtUP *cloned_mem = absint_mem_clone(inst, src->mem);
		if (!cloned_mem) {
			return false;
		}
		ht_up_free(dst->mem);
		dst->mem = cloned_mem;
	}
	return true;
}

typedef bool (*ValMergeFn)(RZ_BORROW RZ_INOUT RzAbsIntVal *a, RZ_BORROW RZ_IN const RzAbsIntVal *b);

typedef struct {
	const RzAbsIntValueDomain *dom;
	ValMergeFn merge;
	HtUP *b;
	bool changed;
	VarSetPruneCtx prune;
} MergeVarsSparseCtx;

static bool merge_vars_sparse_cb(void *user, const ut64 k, const void *v) {
	MergeVarsSparseCtx *ctx = user;
	RzAbsIntVal *av = (RzAbsIntVal *)v;
	RzAbsIntVal *bv = ht_up_find(ctx->b, k, NULL);
	if (!bv) {
		// Absent in b means TOP; join/widen(non-top, TOP) = TOP -> drop key from a.
		ctx->changed = true;
		var_set_prune_push(&ctx->prune, k, av);
		return true;
	}
	if (ctx->merge(av, bv)) {
		ctx->changed = true;
		if (ctx->dom->is_top(av)) {
			var_set_prune_push(&ctx->prune, k, av);
		}
	}
	return true;
}

static bool merge_vars_sparse(RzAbsIntInstance *inst, RZ_BORROW RZ_INOUT HtUP *a, RZ_BORROW RZ_IN HtUP *b, ValMergeFn merge) {
	if (!ht_up_size(a)) {
		// Every global in a is already TOP.
		return false;
	}
	if (!ht_up_size(b)) {
		// Every global in b is TOP, so all non-TOP globals in a become TOP.
		var_set_clear(inst, a);
		return true;
	}
	MergeVarsSparseCtx ctx = {
		.dom = val_domain(inst),
		.merge = merge,
		.b = b,
		.changed = false,
	};
	ht_up_foreach(a, merge_vars_sparse_cb, &ctx);
	var_set_prune_apply(inst, a, &ctx.prune);
	return ctx.changed;
}

typedef struct {
	ValMergeFn merge;
	HtUP *b;
	bool changed;
} MergeVarsCtx;

static bool merge_vars_cb(void *user, const ut64 k, const void *v) {
	MergeVarsCtx *ctx = user;
	RzAbsIntVal *bv = ht_up_find(ctx->b, k, NULL);
	if (!v || !bv) {
		return true;
	}
	if (ctx->merge((RzAbsIntVal *)v, bv)) {
		ctx->changed = true;
	}
	return true;
}

/**
 * \brief Merge (join or widen) var sets in place
 * \return True if a was changed
 */
static bool merge_vars(RZ_BORROW RZ_INOUT HtUP *a, RZ_BORROW RZ_IN HtUP *b, ValMergeFn merge) {
	if (!ht_up_size(a) || !ht_up_size(b)) {
		return false;
	}
	MergeVarsCtx ctx = {
		.merge = merge,
		.b = b,
		.changed = false,
	};
	ht_up_foreach(a, merge_vars_cb, &ctx);
	return ctx.changed;
}

RZ_IPI bool join_state(RzAbsIntInstance *inst, RZ_BORROW RZ_INOUT RzAbsIntState *a, RZ_BORROW RZ_IN const RzAbsIntState *b) {
	ValMergeFn merge = val_domain(inst)->join;
	bool global_change = merge_vars_sparse(inst, a->globals, b->globals, merge);
	bool local_change = merge_vars(a->locals, b->locals, merge);
	bool mem_change = (a->mem && b->mem) ? absint_mem_join(inst, a->mem, b->mem) : false;
	// lets are not relevant here since they are immutable within their scope
	return global_change || local_change || mem_change;
}

RZ_IPI bool widen_state(RzAbsIntInstance *inst, RZ_BORROW RZ_INOUT RzAbsIntState *a, RZ_BORROW RZ_IN const RzAbsIntState *b) {
	const RzAbsIntValueDomain *dom = val_domain(inst);
	ValMergeFn merge = dom->widen ? dom->widen : dom->join;
	bool global_change = merge_vars_sparse(inst, a->globals, b->globals, merge);
	bool local_change = merge_vars(a->locals, b->locals, merge);
	bool mem_change = (a->mem && b->mem) ? absint_mem_join(inst, a->mem, b->mem) : false;
	// lets are not relevant here since they are immutable within their scope
	return global_change || local_change || mem_change;
}

typedef struct var_set_eq_ctx_t {
	const RzAbsIntInstance *inst;
	const HtUP /*<RzAbsIntVal *>*/ *b;
	bool eq;
} VarSetEqCtx;

static bool var_set_eq_cb(void *user, const ut64 k, const void *v) {
	VarSetEqCtx *ctx = user;
	const RzAbsIntVal *av = v;
	const RzAbsIntVal *bv = ht_up_find((HtUP *)ctx->b, k, NULL);
	if (!av || !bv || !absint_val_eq(ctx->inst, av, bv)) {
		ctx->eq = false;
		return false;
	}
	return true;
}

static bool var_set_eq(const RzAbsIntInstance *inst, const HtUP /*<RzAbsIntVal *>*/ *a, const HtUP /*<RzAbsIntVal *>*/ *b) {
	if (ht_up_size(a) != ht_up_size(b)) {
		return false;
	}
	if (ht_up_size(a) == 0) {
		return true;
	}
	VarSetEqCtx ctx = {
		.inst = inst,
		.b = b,
		.eq = true
	};
	ht_up_foreach((HtUP *)a, var_set_eq_cb, &ctx);
	return ctx.eq;
}

/**
 * \brief Check lattice equality of two abstract states (PC, globals, locals, and memory).
 */
RZ_API bool rz_absint_state_eq(RZ_NONNULL const RzAbsIntInstance *inst, RZ_NONNULL const RzAbsIntState *a, RZ_NONNULL const RzAbsIntState *b) {
	rz_return_val_if_fail(inst && a && b, false);
	if (a->pc_state != b->pc_state) {
		return false;
	}
	if (a->pc_state == RZ_ABSINT_PC_CONST && a->pc != b->pc) {
		return false;
	}
	return var_set_eq(inst, a->globals, b->globals) &&
		var_set_eq(inst, a->locals, b->locals) &&
		absint_mem_eq(inst, a->mem, b->mem);
}

#define ABSINT_STATE_POOL_MAX_SIZE 256

RZ_IPI RZ_OWN RzAbsIntState *rz_absint_state_pool_acquire_new(RZ_NONNULL RzAbsIntInstance *inst) {
	RzPVector *pool = &inst->state_pool;
	if (RZ_LIKELY(pool->v.len > 0)) {
		return ((void **)pool->v.a)[--pool->v.len];
	}
	return rz_absint_state_new(inst);
}

RZ_IPI RZ_OWN RzAbsIntState *rz_absint_state_pool_acquire_clone(RZ_NONNULL RzAbsIntInstance *inst, RZ_NONNULL const RzAbsIntState *src) {
	RzPVector *pool = &inst->state_pool;
	if (RZ_LIKELY(pool->v.len > 0)) {
		RzAbsIntState *dst = ((void **)pool->v.a)[--pool->v.len];
		if (RZ_LIKELY(rz_absint_state_copy(inst, dst, src))) {
			return dst;
		}
		rz_absint_state_free(inst, dst);
		return NULL;
	}
	return rz_absint_state_clone(inst, src);
}

RZ_IPI void rz_absint_state_pool_release(RZ_NONNULL RzAbsIntInstance *inst, RZ_NULLABLE RZ_OWN RzAbsIntState *state) {
	if (!state) {
		return;
	}
	RzPVector *pool = &inst->state_pool;
	if (pool->v.len >= ABSINT_STATE_POOL_MAX_SIZE) {
		rz_absint_state_free(inst, state);
		return;
	}
	if (RZ_LIKELY(pool->v.len < pool->v.capacity)) {
		((void **)pool->v.a)[pool->v.len++] = state;
		return;
	}
	if (!rz_pvector_push(pool, state)) {
		rz_absint_state_free(inst, state);
	}
}
