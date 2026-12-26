// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Bounded opaque-predicate detection/folding and CFF dispatcher detection.
 */

#include <rz_core.h>
#include <rz_util/ht_uu.h>

#define OBF_MAX_OP_BYTES      16
#define OBF_CFF_MIN_BBS       8
#define OBF_CFF_MIN_INDEG     4
#define OBF_CFF_MIN_CASES     4
#define OBF_CFF_HUB_MIN_INDEG 6

typedef struct {
	ut64 addr;
	ut64 bb_addr;
	const char *kind;
	bool always_taken;
	ut64 target;
	bool folded;
	RzAnalysisBlock *bb; ///< borrowed from RzAnalysisFunction.bbs (used when folding)
} ObfOpaquePredicate;

typedef struct {
	ut64 addr;
	ut32 indegree;
	ut32 cases;
} ObfCffDispatcher;

static bool val_is_plain_reg(RZ_NULLABLE const RzAnalysisValue *v) {
	return v && v->type == RZ_ANALYSIS_VAL_REG && v->memref == 0 && v->reg && RZ_STR_ISNOTEMPTY(v->reg->name);
}

static bool val_is_same_reg(RZ_NULLABLE const RzAnalysisValue *a, RZ_NULLABLE const RzAnalysisValue *b) {
	return val_is_plain_reg(a) && val_is_plain_reg(b) && RZ_STR_EQ(a->reg->name, b->reg->name);
}

static bool val_is_imm(RZ_NULLABLE const RzAnalysisValue *v, st64 expected) {
	return v && v->type == RZ_ANALYSIS_VAL_IMM && v->imm == expected;
}

static bool eval_cond_flags(RzTypeCond cond, bool zf, bool sf, bool cf, bool of, RZ_OUT bool *result) {
	switch (cond) {
	case RZ_TYPE_COND_AL: *result = true; return true;
	case RZ_TYPE_COND_NV: *result = false; return true;
	case RZ_TYPE_COND_EQ: *result = zf; return true;
	case RZ_TYPE_COND_NE: *result = !zf; return true;
	case RZ_TYPE_COND_LT: *result = (sf != of); return true;
	case RZ_TYPE_COND_GE: *result = (sf == of); return true;
	case RZ_TYPE_COND_LE: *result = zf || (sf != of); return true;
	case RZ_TYPE_COND_GT: *result = !zf && (sf == of); return true;
	case RZ_TYPE_COND_LO: *result = cf; return true;
	case RZ_TYPE_COND_HS: *result = !cf; return true;
	case RZ_TYPE_COND_LS: *result = cf || zf; return true;
	case RZ_TYPE_COND_HI: *result = !cf && !zf; return true;
	case RZ_TYPE_COND_MI: *result = sf; return true;
	case RZ_TYPE_COND_PL: *result = !sf; return true;
	case RZ_TYPE_COND_VS: *result = of; return true;
	case RZ_TYPE_COND_VC: *result = !of; return true;
	default:
		return false;
	}
}

static bool decode_op_at(RzCore *core, ut64 addr, ut64 max_len, RzAnalysisOpMask mask, RZ_OUT RzAnalysisOp *op) {
	rz_analysis_op_init(op);
	if (addr == UT64_MAX || max_len == 0) {
		return false;
	}
	ut8 buf[OBF_MAX_OP_BYTES] = { 0 };
	size_t to_read = (size_t)RZ_MIN(max_len, (ut64)sizeof(buf));
	if (!rz_io_read_at_mapped(core->io, addr, buf, to_read)) {
		return false;
	}
	int sz = rz_analysis_op(core->analysis, op, addr, buf, to_read, mask);
	if (sz <= 0) {
		rz_analysis_op_fini(op);
		rz_analysis_op_init(op);
		return false;
	}
	return true;
}

static bool producer_sets_const_flags(const RzAnalysisOp *prev, RZ_OUT bool *zf, RZ_OUT bool *sf, RZ_OUT bool *cf, RZ_OUT bool *of, RZ_OUT const char **kind) {
	if (prev->type & RZ_ANALYSIS_OP_TYPE_MEM) {
		return false;
	}
	const ut32 base = prev->type & RZ_ANALYSIS_OP_TYPE_MASK;
	const bool no_src1 = !prev->src[1] || prev->src[1]->type == RZ_ANALYSIS_VAL_UNK;
	const bool self_reg = val_is_same_reg(prev->src[0], prev->src[1]) ||
		(no_src1 && val_is_same_reg(prev->dst, prev->src[0]));

	if ((base == RZ_ANALYSIS_OP_TYPE_XOR || base == RZ_ANALYSIS_OP_TYPE_SUB) && self_reg) {
		*zf = true;
		*sf = false;
		*cf = false;
		*of = false;
		*kind = "self_zero";
		return true;
	}
	if (base == RZ_ANALYSIS_OP_TYPE_CMP && self_reg) {
		*zf = true;
		*sf = false;
		*cf = false;
		*of = false;
		*kind = "self_cmp";
		return true;
	}
	if ((base == RZ_ANALYSIS_OP_TYPE_ACMP || base == RZ_ANALYSIS_OP_TYPE_AND) &&
		(val_is_imm(prev->src[0], 0) || val_is_imm(prev->src[1], 0))) {
		*zf = true;
		*sf = false;
		*cf = false;
		*of = false;
		*kind = "zero_and";
		return true;
	}
	if (base == RZ_ANALYSIS_OP_TYPE_OR &&
		(val_is_imm(prev->src[0], -1) || val_is_imm(prev->src[1], -1))) {
		*zf = false;
		*sf = true;
		*cf = false;
		*of = false;
		*kind = "or_all_ones";
		return true;
	}
	return false;
}

static bool is_indirect_jmp(ut32 type) {
	const ut32 base = type & RZ_ANALYSIS_OP_TYPE_MASK;
	return base == RZ_ANALYSIS_OP_TYPE_UJMP || base == RZ_ANALYSIS_OP_TYPE_RJMP ||
		base == RZ_ANALYSIS_OP_TYPE_IJMP || base == RZ_ANALYSIS_OP_TYPE_IRJMP;
}

static void ht_uu_inc(HtUU *ht, ut64 key) {
	if (key == UT64_MAX) {
		return;
	}
	bool found = false;
	ut64 cur = ht_uu_find(ht, key, &found);
	ht_uu_update(ht, key, found ? cur + 1 : 1);
}

static bool detect_bb_opaque(RzCore *core, RzAnalysisBlock *bb, RZ_OUT ObfOpaquePredicate *out) {
	if (!bb || bb->ninstr < 1 || bb->size == 0) {
		return false;
	}
	if (bb->jump == UT64_MAX || bb->fail == UT64_MAX) {
		return false;
	}
	ut64 last_addr = rz_analysis_block_get_op_addr(bb, (size_t)bb->ninstr - 1);
	ut64 last_sz = rz_analysis_block_get_op_size(bb, (size_t)bb->ninstr - 1);
	if (last_addr == UT64_MAX) {
		return false;
	}

	if (bb->jump == bb->fail) {
		out->addr = last_addr;
		out->bb_addr = bb->addr;
		out->kind = "same_target";
		out->always_taken = true;
		out->target = bb->jump;
		out->folded = false;
		out->bb = bb;
		return true;
	}

	RzAnalysisOp last_op;
	if (!decode_op_at(core, last_addr, last_sz ? last_sz : OBF_MAX_OP_BYTES, RZ_ANALYSIS_OP_MASK_BASIC, &last_op)) {
		return false;
	}
	const bool is_cjmp = (last_op.type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_CJMP;
	const RzTypeCond cond = last_op.cond;
	rz_analysis_op_fini(&last_op);
	if (!is_cjmp) {
		return false;
	}

	// Complementary pair at fallthrough: e.g. `jz T; jnz T` (SmokeLoader anti-disassembly)
	if (bb->fail != UT64_MAX) {
		RzAnalysisOp next_op;
		if (decode_op_at(core, bb->fail, OBF_MAX_OP_BYTES, RZ_ANALYSIS_OP_MASK_BASIC, &next_op)) {
			const bool next_is_cjmp = (next_op.type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_CJMP;
			const bool match = next_is_cjmp &&
				next_op.jump == bb->jump &&
				next_op.cond == rz_type_cond_invert(cond) &&
				next_op.cond != cond;
			rz_analysis_op_fini(&next_op);
			if (match) {
				out->addr = last_addr;
				out->bb_addr = bb->addr;
				out->kind = "complementary_pair";
				out->always_taken = true;
				out->target = bb->jump;
				out->folded = false;
				out->bb = bb;
				return true;
			}
		}
	}

	// Constant flag producer immediately preceding conditional jump
	if (bb->ninstr >= 2) {
		ut64 prev_addr = rz_analysis_block_get_op_addr(bb, (size_t)bb->ninstr - 2);
		ut64 prev_sz = rz_analysis_block_get_op_size(bb, (size_t)bb->ninstr - 2);
		RzAnalysisOp prev_op;
		if (decode_op_at(core, prev_addr, prev_sz ? prev_sz : OBF_MAX_OP_BYTES,
			    RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL, &prev_op)) {
			bool zf = false, sf = false, cf = false, of = false;
			const char *kind = NULL;
			bool has_const = producer_sets_const_flags(&prev_op, &zf, &sf, &cf, &of, &kind);
			rz_analysis_op_fini(&prev_op);
			bool taken = false;
			if (has_const && eval_cond_flags(cond, zf, sf, cf, of, &taken)) {
				out->addr = last_addr;
				out->bb_addr = bb->addr;
				out->kind = kind;
				out->always_taken = taken;
				out->target = taken ? bb->jump : bb->fail;
				out->folded = false;
				out->bb = bb;
				return true;
			}
		}
	}

	return false;
}

static void detect_fcn_cff(RzCore *core, RzAnalysisFunction *fcn, RzVector /*<ObfCffDispatcher>*/ *out) {
	const size_t nbbs = rz_pvector_len(fcn->bbs);
	if (nbbs < OBF_CFF_MIN_BBS) {
		return;
	}
	HtUU *indeg = ht_uu_new();
	if (!indeg) {
		return;
	}
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		RzAnalysisBlock *bb = *it;
		ht_uu_inc(indeg, bb->jump);
		ht_uu_inc(indeg, bb->fail);
		if (bb->switch_op && bb->switch_op->cases) {
			RzListIter *cit;
			RzAnalysisCaseOp *cop;
			rz_list_foreach (bb->switch_op->cases, cit, cop) {
				ht_uu_inc(indeg, cop->jump);
			}
		}
	}

	rz_pvector_foreach (fcn->bbs, it) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		RzAnalysisBlock *bb = *it;
		bool found = false;
		ut64 deg = ht_uu_find(indeg, bb->addr, &found);
		if (!found || deg < OBF_CFF_MIN_INDEG || deg * 3 < nbbs) {
			continue;
		}
		ut32 ncases = (bb->switch_op && bb->switch_op->cases) ? (ut32)rz_list_length(bb->switch_op->cases) : 0;
		bool indirect = false;
		bool is_branch = (bb->jump != UT64_MAX && bb->fail != UT64_MAX);
		if (bb->ninstr > 0 && ncases < OBF_CFF_MIN_CASES) {
			ut64 last_addr = rz_analysis_block_get_op_addr(bb, (size_t)bb->ninstr - 1);
			ut64 last_sz = rz_analysis_block_get_op_size(bb, (size_t)bb->ninstr - 1);
			RzAnalysisOp op;
			if (decode_op_at(core, last_addr, last_sz ? last_sz : OBF_MAX_OP_BYTES, RZ_ANALYSIS_OP_MASK_BASIC, &op)) {
				indirect = is_indirect_jmp(op.type);
				rz_analysis_op_fini(&op);
			}
		}
		if (ncases >= OBF_CFF_MIN_CASES || indirect ||
			(is_branch && deg >= OBF_CFF_HUB_MIN_INDEG && deg * 2 >= nbbs)) {
			ObfCffDispatcher d = {
				.addr = bb->addr,
				.indegree = (ut32)RZ_MIN(deg, (ut64)UT32_MAX),
				.cases = ncases,
			};
			rz_vector_push(out, &d);
		}
	}
	ht_uu_free(indeg);
}

static void fold_opaque_predicate(RzCore *core, ObfOpaquePredicate *op) {
	if (!op || !op->bb) {
		return;
	}
	if (op->always_taken) {
		op->bb->fail = UT64_MAX;
		char *cmt = rz_str_newf("opaque (%s): always taken -> 0x%" PFMT64x, op->kind, op->target);
		if (cmt) {
			rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, op->addr, cmt);
			free(cmt);
		}
	} else {
		op->bb->jump = op->bb->fail;
		op->bb->fail = UT64_MAX;
		char *cmt = rz_str_newf("opaque (%s): never taken -> 0x%" PFMT64x, op->kind, op->target);
		if (cmt) {
			rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, op->addr, cmt);
			free(cmt);
		}
	}
	op->folded = true;
}

static RzCmdStatus analyze_obfuscation(RzCore *core, bool fold, RzCmdStateOutput *state) {
	RzList *fcns = rz_analysis_function_list(core->analysis);
	if (!fcns) {
		return RZ_CMD_STATUS_ERROR;
	}
	rz_cmd_state_output_array_start(state);
	rz_interrupt_break_push(core->intr, NULL, NULL);

	RzVector opaques;
	RzVector dispatchers;
	rz_vector_init(&opaques, sizeof(ObfOpaquePredicate), NULL, NULL);
	rz_vector_init(&dispatchers, sizeof(ObfCffDispatcher), NULL, NULL);

	RzListIter *fit;
	RzAnalysisFunction *fcn;
	rz_list_foreach (fcns, fit, fcn) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		rz_vector_clear(&opaques);
		rz_vector_clear(&dispatchers);

		void **bit;
		rz_pvector_foreach (fcn->bbs, bit) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			ObfOpaquePredicate hit;
			if (detect_bb_opaque(core, *bit, &hit)) {
				if (fold) {
					fold_opaque_predicate(core, &hit);
				}
				rz_vector_push(&opaques, &hit);
			}
		}
		detect_fcn_cff(core, fcn, &dispatchers);

		if (rz_vector_empty(&opaques) && rz_vector_empty(&dispatchers)) {
			continue;
		}

		if (state->mode == RZ_OUTPUT_MODE_JSON) {
			PJ *pj = state->d.pj;
			pj_o(pj);
			pj_kn(pj, "offset", fcn->addr);
			pj_ks(pj, "name", rz_str_get(fcn->name));
			pj_kb(pj, "obfuscated", true);
			pj_ka(pj, "opaque_predicates");
			ObfOpaquePredicate *op;
			rz_vector_foreach (&opaques, op) {
				pj_o(pj);
				pj_kn(pj, "addr", op->addr);
				pj_kn(pj, "bb", op->bb_addr);
				pj_ks(pj, "kind", op->kind);
				pj_kb(pj, "always_taken", op->always_taken);
				pj_kn(pj, "target", op->target);
				pj_kb(pj, "folded", op->folded);
				pj_end(pj);
			}
			pj_end(pj);
			pj_ka(pj, "cff_dispatchers");
			ObfCffDispatcher *d;
			rz_vector_foreach (&dispatchers, d) {
				pj_o(pj);
				pj_kn(pj, "addr", d->addr);
				pj_kn(pj, "indegree", d->indegree);
				pj_kn(pj, "cases", d->cases);
				pj_end(pj);
			}
			pj_end(pj);
			pj_end(pj);
		} else if (state->mode == RZ_OUTPUT_MODE_QUIET) {
			rz_cons_printf(core->cons, "0x%08" PFMT64x " %s opaque=%" PFMTSZu " cff=%" PFMTSZu "\n",
				fcn->addr, rz_str_get(fcn->name), rz_vector_len(&opaques), rz_vector_len(&dispatchers));
		} else {
			rz_cons_printf(core->cons, "0x%08" PFMT64x " %s (opaque: %" PFMTSZu ", cff: %" PFMTSZu ")\n",
				fcn->addr, rz_str_get(fcn->name), rz_vector_len(&opaques), rz_vector_len(&dispatchers));
			ObfOpaquePredicate *op;
			rz_vector_foreach (&opaques, op) {
				rz_cons_printf(core->cons, "  opaque 0x%08" PFMT64x " [%s] %s -> 0x%08" PFMT64x "%s\n",
					op->addr, op->kind, op->always_taken ? "always-taken" : "never-taken",
					op->target, op->folded ? " (folded)" : "");
			}
			ObfCffDispatcher *d;
			rz_vector_foreach (&dispatchers, d) {
				rz_cons_printf(core->cons, "  cff-dispatcher 0x%08" PFMT64x " indegree=%u cases=%u\n",
					d->addr, d->indegree, d->cases);
			}
		}
	}

	rz_vector_fini(&dispatchers);
	rz_vector_fini(&opaques);
	rz_interrupt_break_pop(core->intr);
	rz_cmd_state_output_array_end(state);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_analyze_all_obfuscation_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	return analyze_obfuscation(core, false, state);
}

RZ_IPI RzCmdStatus rz_analyze_all_obfuscation_fold_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	return analyze_obfuscation(core, true, state);
}
