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
#define OBF_SCAN_CHUNK_BYTES  65536
#define OBF_SCAN_OVERLAP      12
#define OBF_SCAN_MAX_REGION   (64ULL * 1024 * 1024)
#define OBF_SHORT_JCC_MAX_REL 32
#define OBF_NEAR_JCC_MAX_REL  64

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

	// Constant flag producer immediately preceding conditional jump (x86 flag semantics)
	const char *arch = rz_config_get(core->config, "asm.arch");
	const bool is_x86 = arch && RZ_STR_EQ(arch, "x86");
	if (is_x86 && bb->ninstr >= 2) {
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
			void **cit;
			rz_pvector_foreach (bb->switch_op->cases, cit) {
				const RzAnalysisCaseOp *cop = *cit;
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
		ut32 ncases = (bb->switch_op && bb->switch_op->cases) ? (ut32)rz_pvector_len(bb->switch_op->cases) : 0;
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

typedef struct {
	ut64 addr;
	ut64 target;
	ut32 total_len;
	ut32 junk_len;
	const char *kind;
	bool patched;
} ObfRawPair;

static bool patch_x86_pair(RzCore *core, ut64 addr, ut32 total_len, bool is_near, ut32 rel) {
	ut8 patch[6 + OBF_NEAR_JCC_MAX_REL];
	if (total_len == 0 || total_len > sizeof(patch)) {
		return false;
	}
	if (is_near && rz_config_get_i(core->config, "asm.bits") < 32) {
		return false;
	}
	memset(patch, 0x90, total_len);
	if (!is_near) {
		patch[0] = 0xeb;
		patch[1] = (ut8)rel;
	} else {
		patch[0] = 0xe9;
		rz_write_le32(patch + 1, rel + 1);
	}
	return rz_io_write_at(core->io, addr, patch, (int)total_len);
}

static void scan_x86_region(RzCore *core, ut64 base, ut64 region_size, bool do_patch, RzVector /*<ObfRawPair>*/ *hits) {
	if (base == UT64_MAX || region_size < 4) {
		return;
	}
	const bool allow_near = rz_config_get_i(core->config, "asm.bits") >= 32;
	const ut64 capped = RZ_MIN(region_size, OBF_SCAN_MAX_REGION);
	const size_t buf_cap = OBF_SCAN_CHUNK_BYTES + OBF_SCAN_OVERLAP;
	ut8 *buf = calloc(1, buf_cap);
	if (!buf) {
		return;
	}
	ut64 off = 0;
	while (off + 4 <= capped && !rz_interrupt_is_breaked(core->intr)) {
		if (UT64_ADD_OVFCHK(base, off)) {
			break;
		}
		ut64 avail = capped - off;
		size_t to_read = (size_t)RZ_MIN(avail, (ut64)buf_cap);
		memset(buf, 0, to_read);
		if (!rz_io_read_at_mapped(core->io, base + off, buf, to_read)) {
			break;
		}
		size_t step_limit = avail > (ut64)OBF_SCAN_CHUNK_BYTES ? OBF_SCAN_CHUNK_BYTES : to_read;
		size_t i = 0;
		while (i < step_limit && !rz_interrupt_is_breaked(core->intr)) {
			bool matched = false;
			bool is_near = false;
			ut32 rel = 0;
			ut32 total_len = 0;
			ut32 junk_len = 0;
			const char *kind = NULL;

			// Short Jcc pair: 70..7F <r0> (op^1) <r0-2>
			if (i + 4 <= to_read && buf[i] >= 0x70 && buf[i] <= 0x7f && buf[i + 2] == (buf[i] ^ 1)) {
				ut32 r0 = buf[i + 1];
				ut32 r1 = buf[i + 3];
				if (r0 >= 2 && r0 <= OBF_SHORT_JCC_MAX_REL && r1 == r0 - 2 &&
					off + (ut64)i + 2 + r0 <= capped) {
					matched = true;
					is_near = false;
					rel = r0;
					total_len = 2 + r0;
					junk_len = r0 - 2;
					kind = "short_jcc_pair";
				}
			}
			// Near Jcc pair: 0F 80..8F <r0_le32> 0F (op^1) <r0-6_le32> (32/64-bit mode only)
			if (!matched && allow_near && i + 12 <= to_read && buf[i] == 0x0f &&
				buf[i + 1] >= 0x80 && buf[i + 1] <= 0x8f &&
				buf[i + 6] == 0x0f && buf[i + 7] == (buf[i + 1] ^ 1)) {
				ut32 r0 = rz_read_le32(buf + i + 2);
				ut32 r1 = rz_read_le32(buf + i + 8);
				if (r0 >= 6 && r0 <= OBF_NEAR_JCC_MAX_REL && r1 == r0 - 6 &&
					off + (ut64)i + 6 + r0 <= capped) {
					matched = true;
					is_near = true;
					rel = r0;
					total_len = 6 + r0;
					junk_len = r0 - 6;
					kind = "near_jcc_pair";
				}
			}

			if (matched) {
				ut64 hit_addr = base + off + (ut64)i;
				ObfRawPair hit = {
					.addr = hit_addr,
					.target = hit_addr + total_len,
					.total_len = total_len,
					.junk_len = junk_len,
					.kind = kind,
					.patched = false,
				};
				if (do_patch) {
					hit.patched = patch_x86_pair(core, hit_addr, total_len, is_near, rel);
				}
				rz_vector_push(hits, &hit);
				i += total_len;
			} else {
				i++;
			}
		}
		if (avail <= (ut64)OBF_SCAN_CHUNK_BYTES) {
			break;
		}
		off += i > 0 ? (ut64)i : (ut64)OBF_SCAN_CHUNK_BYTES;
	}
	free(buf);
}

static RzCmdStatus scan_obfuscation(RzCore *core, bool do_patch, RzCmdStateOutput *state) {
	if (do_patch) {
		RzIODesc *desc = core->file ? rz_io_desc_get(core->io, core->file->fd) : NULL;
		const bool can_write = rz_config_get_b(core->config, "io.cache") ||
			rz_config_get_b(core->config, "io.pcache.write") ||
			(desc && (desc->perm & RZ_PERM_W));
		if (!can_write) {
			RZ_LOG_ERROR("core: aaosp requires io.cache=true or write mode (-w)\n");
			return RZ_CMD_STATUS_ERROR;
		}
	}

	rz_cmd_state_output_array_start(state);
	const char *arch = rz_config_get(core->config, "asm.arch");
	if (!arch || !RZ_STR_EQ(arch, "x86")) {
		rz_cmd_state_output_array_end(state);
		return RZ_CMD_STATUS_OK;
	}

	RzVector hits;
	rz_vector_init(&hits, sizeof(ObfRawPair), NULL, NULL);
	rz_interrupt_break_push(core->intr, NULL, NULL);

	bool scanned_section = false;
	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	RzPVector *secs = obj ? rz_bin_object_get_sections(obj) : NULL;
	if (secs && !rz_pvector_empty(secs)) {
		const bool use_va = rz_config_get_b(core->config, "io.va");
		void **it;
		rz_pvector_foreach (secs, it) {
			RzBinSection *sec = *it;
			if (!(sec->perm & RZ_PERM_X)) {
				continue;
			}
			ut64 addr = use_va ? rz_bin_object_addr_with_base(obj, sec->vaddr) : sec->paddr;
			ut64 sz = use_va ? sec->vsize : sec->size;
			if (sz > 0) {
				scanned_section = true;
				scan_x86_region(core, addr, sz, do_patch, &hits);
			}
		}
	}
	rz_pvector_free(secs);

	if (!scanned_section && core->file) {
		RzIODesc *desc = rz_io_desc_get(core->io, core->file->fd);
		if (desc) {
			ut64 sz = rz_io_desc_size(desc);
			if (sz > 0 && sz != UT64_MAX) {
				scan_x86_region(core, 0, sz, do_patch, &hits);
			}
		}
	}

	rz_interrupt_break_pop(core->intr);

	ObfRawPair *h;
	rz_vector_foreach (&hits, h) {
		if (state->mode == RZ_OUTPUT_MODE_JSON) {
			PJ *pj = state->d.pj;
			pj_o(pj);
			pj_kn(pj, "addr", h->addr);
			pj_kn(pj, "target", h->target);
			pj_kn(pj, "size", h->total_len);
			pj_kn(pj, "junk_size", h->junk_len);
			pj_ks(pj, "kind", h->kind);
			pj_kb(pj, "patched", h->patched);
			pj_end(pj);
		} else if (state->mode == RZ_OUTPUT_MODE_QUIET) {
			rz_cons_printf(core->cons, "0x%08" PFMT64x " -> 0x%08" PFMT64x "\n", h->addr, h->target);
		} else {
			rz_cons_printf(core->cons, "0x%08" PFMT64x " [%s] junk=%u -> 0x%08" PFMT64x "%s\n",
				h->addr, h->kind, h->junk_len, h->target, h->patched ? " (patched)" : "");
		}
	}

	rz_vector_fini(&hits);
	rz_cmd_state_output_array_end(state);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_analyze_all_obfuscation_scan_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	return scan_obfuscation(core, false, state);
}

RZ_IPI RzCmdStatus rz_analyze_all_obfuscation_scan_patch_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	return scan_obfuscation(core, true, state);
}
