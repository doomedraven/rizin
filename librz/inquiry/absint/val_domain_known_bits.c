// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Known-Bits Value Domain for RzAbsInt backed by RzILAbsVal
 */

#include <rz_il/rz_il_abstract.h>
#include <rz_inquiry/rz_absint.h>

#define KB_AD(av) ((RzILAbsVal *)rz_absint_val_unpack(av))

static RZ_OWN RzAbsIntVal *kb_val_new_top(void) {
	RzILAbsVal *v = RZ_NEW0(RzILAbsVal);
	if (!v) {
		return NULL;
	}
	rz_il_abs_val_init_top(v, 0);
	return rz_absint_val_pack(v);
}

static void kb_val_free(RzAbsIntVal *val) {
	if (!val) {
		return;
	}
	RzILAbsVal *v = KB_AD(val);
	rz_il_abs_val_fini(v);
	free(v);
}

static bool kb_val_is_top(RZ_NONNULL const RzAbsIntVal *val) {
	return rz_il_abs_val_is_top(KB_AD(val));
}

static bool kb_val_may_be_bool(RZ_NONNULL const RzAbsIntVal *val, bool value) {
	return rz_il_abs_val_may_be_bool(KB_AD(val), value);
}

static void kb_val_set_top(RZ_OUT RZ_NONNULL RzAbsIntVal *dst) {
	RzILAbsVal *v = KB_AD(dst);
	rz_il_abs_val_fini(v);
	rz_il_abs_val_init_top(v, 0);
}

static void kb_val_set_const_bool(RZ_OUT RZ_NONNULL RzAbsIntVal *dst, bool src) {
	RzILAbsVal *v = KB_AD(dst);
	rz_il_abs_val_fini(v);
	rz_il_abs_val_init_const_bool(v, src);
}

static void kb_val_set_const_bv(RZ_OUT RZ_NONNULL RzAbsIntVal *dst, RZ_IN RZ_NONNULL RzBitVector *src) {
	RzILAbsVal *v = KB_AD(dst);
	rz_il_abs_val_fini(v);
	if (!rz_il_abs_val_init_bv(v, src)) {
		rz_il_abs_val_init_top(v, rz_bv_len(src));
	}
}

static bool kb_to_concrete_const(RZ_NONNULL const RzAbsIntVal *val, RZ_NULLABLE RZ_OUT RzBitVector *out) {
	return rz_il_abs_val_to_bv(KB_AD(val), out);
}

static void kb_val_copy(RzAbsIntVal *dst_val, const RzAbsIntVal *src_val) {
	RzILAbsVal *dst = KB_AD(dst_val);
	const RzILAbsVal *src = KB_AD(src_val);
	if (dst == src) {
		return;
	}
	RzILAbsVal tmp;
	if (!rz_il_abs_val_copy(&tmp, src)) {
		rz_il_abs_val_fini(dst);
		rz_il_abs_val_init_top(dst, 0);
		return;
	}
	rz_il_abs_val_fini(dst);
	*dst = tmp;
}

static bool kb_join_val(RZ_BORROW RZ_INOUT RzAbsIntVal *a, RZ_BORROW RZ_IN const RzAbsIntVal *b) {
	return rz_il_abs_val_join(KB_AD(a), KB_AD(b));
}

static bool kb_val_as_str(RZ_NONNULL const RzAbsIntVal *val, RZ_NONNULL RZ_OUT RzStrBuf *sb) {
	if (rz_il_abs_val_is_top(KB_AD(val))) {
		return rz_strbuf_append(sb, RZ_ABSINT_STR_TOP);
	}
	return rz_il_abs_val_as_str(KB_AD(val), sb);
}

static void kb_eval_cast(ut32 length, RZ_NONNULL const RzAbsIntVal *fill, RZ_INOUT RZ_NONNULL RzAbsIntVal *val) {
	rz_il_abs_val_eval_cast(length, KB_AD(fill), KB_AD(val));
}

static void kb_eval_shift(bool right, RZ_NONNULL RZ_INOUT RzAbsIntVal *x, RZ_NONNULL const RzAbsIntVal *y, RZ_NONNULL const RzAbsIntVal *fill_bit) {
	rz_il_abs_val_eval_shift(right, KB_AD(x), KB_AD(y), KB_AD(fill_bit));
}

static void kb_eval_binop(RzILOpPureCode code, RZ_NONNULL RZ_INOUT RzAbsIntVal *x, RZ_NONNULL const RzAbsIntVal *y) {
	rz_il_abs_val_eval_binop(code, KB_AD(x), KB_AD(y));
}

static void kb_eval_unop(RzILOpPureCode code, RZ_NONNULL RZ_INOUT RzAbsIntVal *val) {
	rz_il_abs_val_eval_unop(code, KB_AD(val));
}

RZ_IPI RzAbsIntValueDomain rz_absint_value_domain_known_bits = {
	.name = "known_bits",
	.val_new_top = kb_val_new_top,
	.val_free = kb_val_free,
	.set_top = kb_val_set_top,
	.set_const_bool = kb_val_set_const_bool,
	.set_const_bv = kb_val_set_const_bv,
	.is_top = kb_val_is_top,
	.may_be_bool = kb_val_may_be_bool,
	.to_concrete_const = kb_to_concrete_const,
	.copy = kb_val_copy,
	.join = kb_join_val,
	.val_as_str = kb_val_as_str,
	.eval_cast = kb_eval_cast,
	.eval_shift = kb_eval_shift,
	.eval_binop = kb_eval_binop,
	.eval_unop = kb_eval_unop
};
