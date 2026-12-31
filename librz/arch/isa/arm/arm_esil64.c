// SPDX-FileCopyrightText: 2013-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>

#if CC_SUPPORTS_W_ENUM_COMPARE
#pragma GCC diagnostic ignored "-Wenum-compare"
#endif

#ifdef CC_SUPPORTS_W_ENUM_CONVERION
#pragma GCC diagnostic ignored "-Wenum-conversion"
#endif

#define CAPSTONE_AARCH64_COMPAT_HEADER
#include <capstone/capstone.h>

#include "arm_cs.h"
#include "arm_accessors64.h"

#define REG64(x)      rz_str_get_null(cs_reg_name(*handle, insn->detail->arm64.operands[x].reg))
#define MEMBASE64(x)  rz_str_get_null(insn->detail->arm64.operands[x].mem.base == ARM64_REG_INVALID ? "0" : cs_reg_name(*handle, insn->detail->arm64.operands[x].mem.base))
#define MEMINDEX64(x) rz_str_get_null(cs_reg_name(*handle, insn->detail->arm64.operands[x].mem.index))

/**
 * \brief Lightweight stack-backed ESIL string builder for AArch64.
 *
 * Avoids `vsnprintf` format-string parsing and repeated cross-DSO `RzStrBuf`
 * calls on the hot instruction-decoding path, spilling transparently to
 * \p sb only when an expression exceeds the inline stack buffer.
 */
typedef struct {
	RzStrBuf *sb;
	char buf[512];
	size_t len;
	bool spilled;
} Arm64EsilBuf;

static inline void eb_init(Arm64EsilBuf *eb, RzStrBuf *sb) {
	eb->sb = sb;
	eb->len = 0;
	eb->spilled = false;
}

static inline void eb_reset(Arm64EsilBuf *eb) {
	eb->len = 0;
	if (eb->spilled) {
		rz_strbuf_fini(eb->sb);
		eb->spilled = false;
	}
}

static void eb_spill_write(Arm64EsilBuf *eb, const char *s, size_t n) {
	if (!eb->spilled) {
		rz_strbuf_setbin(eb->sb, (const ut8 *)eb->buf, eb->len);
		eb->spilled = true;
	}
	rz_strbuf_append_n(eb->sb, s, n);
}

static inline void eb_write(Arm64EsilBuf *eb, const char *s, size_t n) {
	if (!n) {
		return;
	}
	if (!eb->spilled && n <= sizeof(eb->buf) - eb->len) {
		memcpy(eb->buf + eb->len, s, n);
		eb->len += n;
		return;
	}
	eb_spill_write(eb, s, n);
}

#define EB_LIT(eb, lit) eb_write((eb), (lit), sizeof(lit) - 1)

static inline void eb_char(Arm64EsilBuf *eb, char c) {
	if (!eb->spilled && eb->len < sizeof(eb->buf)) {
		eb->buf[eb->len++] = c;
		return;
	}
	eb_spill_write(eb, &c, 1);
}

static inline void eb_str(Arm64EsilBuf *eb, const char *s) {
	if (!s || !*s) {
		return;
	}
	if (!eb->spilled) {
		char *dst = eb->buf + eb->len;
		char *end = eb->buf + sizeof(eb->buf);
		while (*s && dst < end) {
			*dst++ = *s++;
		}
		eb->len = (size_t)(dst - eb->buf);
		if (!*s) {
			return;
		}
	}
	eb_spill_write(eb, s, strlen(s));
}

static inline void eb_u64(Arm64EsilBuf *eb, ut64 v) {
	if (v < 10) {
		eb_char(eb, (char)('0' + v));
		return;
	}
	char tmp[24];
	char *p = tmp + sizeof(tmp);
	do {
		*--p = (char)('0' + (v % 10));
		v /= 10;
	} while (v);
	eb_write(eb, p, (size_t)(tmp + sizeof(tmp) - p));
}

static inline void eb_s64(Arm64EsilBuf *eb, st64 v) {
	if (v < 0) {
		eb_char(eb, '-');
		eb_u64(eb, -(ut64)v);
		return;
	}
	eb_u64(eb, (ut64)v);
}

static inline void eb_int(Arm64EsilBuf *eb, int v) {
	eb_s64(eb, (st64)v);
}

static inline void eb_x64(Arm64EsilBuf *eb, ut64 v) {
	static const char hex[] = "0123456789abcdef";
	if (v < 16) {
		eb_char(eb, hex[v]);
		return;
	}
	char tmp[16];
	char *p = tmp + sizeof(tmp);
	do {
		*--p = hex[v & 0xf];
		v >>= 4;
	} while (v);
	eb_write(eb, p, (size_t)(tmp + sizeof(tmp) - p));
}

static inline void eb_finish(Arm64EsilBuf *eb) {
	if (!eb->spilled && eb->len > 0) {
		if (!eb->sb->ptr && eb->len < sizeof(eb->sb->buf)) {
			memcpy(eb->sb->buf, eb->buf, eb->len);
			eb->sb->buf[eb->len] = '\0';
			eb->sb->len = eb->len;
		} else {
			rz_strbuf_setbin(eb->sb, (const ut8 *)eb->buf, eb->len);
		}
	}
}

static inline void eb_append_arm64_flags(Arm64EsilBuf *eb, int bits) {
	if (bits == 32) {
		EB_LIT(eb, ",$z,zf,:=,31,$s,nf,:=,32,$b,!,cf,:=,31,$o,vf,:=");
	} else {
		EB_LIT(eb, ",$z,zf,:=,63,$s,nf,:=,64,$b,!,cf,:=,63,$o,vf,:=");
	}
}

static const char *arm64_esil_cond_prefix(arm64_cc cond_type) {
	switch (cond_type) {
	case ARM64_CC_EQ:
		return "zf,?{,";
	case ARM64_CC_NE:
		return "zf,!,?{,";
	case ARM64_CC_HS:
		return "cf,?{,";
	case ARM64_CC_LO:
		return "cf,!,?{,";
	case ARM64_CC_MI:
		return "nf,?{,";
	case ARM64_CC_PL:
		return "nf,!,?{,";
	case ARM64_CC_VS:
		return "vf,?{,";
	case ARM64_CC_VC:
		return "vf,!,?{,";
	case ARM64_CC_HI:
		return "cf,zf,!,&,?{,";
	case ARM64_CC_LS:
		return "cf,!,zf,|,?{,";
	case ARM64_CC_GE:
		return "nf,vf,^,!,?{,";
	case ARM64_CC_LT:
		return "nf,vf,^,?{,";
	case ARM64_CC_GT:
		// zf == 0 && nf == vf
		return "zf,!,nf,vf,^,!,&,?{,";
	case ARM64_CC_LE:
		// zf == 1 || nf != vf
		return "zf,nf,vf,^,|,?{,";
	case ARM64_CC_AL:
		// always executed
		return NULL;
	default:
		return NULL;
	}
}

RZ_IPI const char *rz_arm64_cs_esil_prefix_cond(RzAnalysisOp *op, arm64_cc cond_type) {
	const char *prefix = arm64_esil_cond_prefix(cond_type);
	if (prefix) {
		rz_strbuf_set(&op->esil, prefix);
		return ",}";
	}
	return "";
}

static inline const char *arm64_esil_prefix_cond_eb(Arm64EsilBuf *eb, arm64_cc cond_type) {
	const char *prefix = arm64_esil_cond_prefix(cond_type);
	if (prefix) {
		eb_reset(eb);
		eb_str(eb, prefix);
		return ",}";
	}
	return "";
}

static int arm64_reg_width(int reg) {
	switch (reg) {
	case ARM64_REG_W0:
	case ARM64_REG_W1:
	case ARM64_REG_W2:
	case ARM64_REG_W3:
	case ARM64_REG_W4:
	case ARM64_REG_W5:
	case ARM64_REG_W6:
	case ARM64_REG_W7:
	case ARM64_REG_W8:
	case ARM64_REG_W9:
	case ARM64_REG_W10:
	case ARM64_REG_W11:
	case ARM64_REG_W12:
	case ARM64_REG_W13:
	case ARM64_REG_W14:
	case ARM64_REG_W15:
	case ARM64_REG_W16:
	case ARM64_REG_W17:
	case ARM64_REG_W18:
	case ARM64_REG_W19:
	case ARM64_REG_W20:
	case ARM64_REG_W21:
	case ARM64_REG_W22:
	case ARM64_REG_W23:
	case ARM64_REG_W24:
	case ARM64_REG_W25:
	case ARM64_REG_W26:
	case ARM64_REG_W27:
	case ARM64_REG_W28:
	case ARM64_REG_W29:
	case ARM64_REG_W30:
		return 32;
		break;
	default:
		break;
	}
	return 64;
}

static int decode_sign_ext(arm64_extender extender) {
	switch (extender) {
	case ARM64_EXT_UXTB:
	case ARM64_EXT_UXTH:
	case ARM64_EXT_UXTW:
	case ARM64_EXT_UXTX:
		return 0; // nothing needs to be done for unsigned
	case ARM64_EXT_SXTB:
		return 8;
	case ARM64_EXT_SXTH:
		return 16;
	case ARM64_EXT_SXTW:
		return 32;
	case ARM64_EXT_SXTX:
		return 64;
	default:
		break;
	}

	return 0;
}

#define EXT64(x) decode_sign_ext(insn->detail->arm64.operands[x].ext)

static const char *decode_shift_64(arm64_shifter shift) {
	const char *E_OP_SR = ">>";
	const char *E_OP_SL = "<<";
	const char *E_OP_RR = ">>>";
	const char *E_OP_VOID = "";

	switch (shift) {
	case ARM64_SFT_ASR:
	case ARM64_SFT_LSR:
		return E_OP_SR;

	case ARM64_SFT_LSL:
	case ARM64_SFT_MSL:
		return E_OP_SL;

	case ARM64_SFT_ROR:
		return E_OP_RR;

	default:
		break;
	}
	return E_OP_VOID;
}

#define DECODE_SHIFT64(x) decode_shift_64(insn->detail->arm64.operands[x].shift.type)

static int regsize64(cs_insn *insn, int n) {
	unsigned int reg = insn->detail->arm64.operands[n].reg;
	if ((reg >= ARM64_REG_S0 && reg <= ARM64_REG_S31) ||
		(reg >= ARM64_REG_W0 && reg <= ARM64_REG_W30) ||
		reg == ARM64_REG_WZR) {
		return 4;
	}
	if (reg >= ARM64_REG_B0 && reg <= ARM64_REG_B31) {
		return 1;
	}
	if (reg >= ARM64_REG_H0 && reg <= ARM64_REG_H31) {
		return 2;
	}
	if (reg >= ARM64_REG_Q0 && reg <= ARM64_REG_Q31) {
		return 16;
	}
	return 8;
}

#define REGSIZE64(x) regsize64(insn, x)

#define SHIFTED_REG64_APPEND(eb, n) shifted_reg64_append(eb, handle, insn, n)

// do the sign extension here as well, but honestly this whole thing should maybe be redesigned
static void shifted_reg64_append(Arm64EsilBuf *eb, csh *handle, cs_insn *insn, int n) {
	int signext = EXT64(n);
	const char *rn;

	if (HASMEMINDEX64(n)) {
		rn = MEMINDEX64(n);
	} else {
		rn = REG64(n);
	}

	if (LSHIFT2_64(n)) {
		if (insn->detail->arm64.operands[n].shift.type != ARM64_SFT_ASR) {
			if (signext) {
				eb_int(eb, LSHIFT2_64(n));
				eb_char(eb, ',');
				eb_int(eb, signext);
				eb_char(eb, ',');
				eb_str(eb, rn);
				EB_LIT(eb, ",~,");
				eb_str(eb, DECODE_SHIFT64(n));
			} else {
				eb_int(eb, LSHIFT2_64(n));
				eb_char(eb, ',');
				eb_str(eb, rn);
				eb_char(eb, ',');
				eb_str(eb, DECODE_SHIFT64(n));
			}
		} else {
			/* ASR: add the missing ones if negative */
			ut8 index = LSHIFT2_64(n);
			if (!index) {
				return;
			}
			ut64 missing_ones = rz_num_bitmask(index) << (REGSIZE64(n) * 8 - LSHIFT2_64(n));
			if (signext) {
				eb_int(eb, LSHIFT2_64(n));
				eb_char(eb, ',');
				eb_int(eb, signext);
				eb_char(eb, ',');
				eb_str(eb, rn);
				EB_LIT(eb, ",~,");
				eb_str(eb, DECODE_SHIFT64(n));
				EB_LIT(eb, ",1,");
				eb_int(eb, signext);
				eb_char(eb, ',');
				eb_str(eb, REG64(n));
				EB_LIT(eb, ",~,<<<,1,&,?{,");
				eb_u64(eb, missing_ones);
				EB_LIT(eb, ",}{,0,},|");
			} else {
				eb_int(eb, LSHIFT2_64(n));
				eb_char(eb, ',');
				eb_str(eb, rn);
				eb_char(eb, ',');
				eb_str(eb, DECODE_SHIFT64(n));
				EB_LIT(eb, ",1,");
				eb_str(eb, rn);
				EB_LIT(eb, ",<<<,1,&,?{,");
				eb_u64(eb, missing_ones);
				EB_LIT(eb, ",}{,0,},|");
			}
		}
	} else if (signext) {
		eb_int(eb, signext);
		eb_char(eb, ',');
		eb_str(eb, rn);
		EB_LIT(eb, ",~");
	} else {
		eb_str(eb, rn);
	}
}

#define OPCALL(opchar)     arm64math(a, &eb, addr, buf, len, handle, insn, opchar, 0)
#define OPCALL_NEG(opchar) arm64math(a, &eb, addr, buf, len, handle, insn, opchar, 1)

// got rid of the opchar= pattern here because it caused missing operators to fail silently
// and makes things more complicated with very little benefit
static void arm64math(RzAnalysis *a, Arm64EsilBuf *eb, ut64 addr, const ut8 *buf, int len, csh *handle, cs_insn *insn, const char *opchar, int negate) {
	if (ISIMM64(0) || ISIMM64(1)) {
		return;
	}
	const char *r0 = REG64(0);
	const char *r1 = REG64(1);

	if (ISREG64(2)) {
		if (LSHIFT2_64(2) || EXT64(2)) {
			SHIFTED_REG64_APPEND(eb, 2);
			if (negate) {
				EB_LIT(eb, ",-1,^");
			}
			eb_char(eb, ',');
			eb_str(eb, r1);
			eb_char(eb, ',');
			eb_str(eb, opchar);
			eb_char(eb, ',');
			eb_str(eb, r0);
			EB_LIT(eb, ",=");
		} else {
			const char *r2 = REG64(2);
			eb_reset(eb);
			eb_str(eb, r2);
			if (negate) {
				EB_LIT(eb, ",-1,^,");
			} else {
				eb_char(eb, ',');
			}
			eb_str(eb, r1);
			eb_char(eb, ',');
			eb_str(eb, opchar);
			eb_char(eb, ',');
			eb_str(eb, r0);
			EB_LIT(eb, ",=");
		}
	} else {
		ut64 i2 = IMM64(2) << LSHIFT2_64(2);
		eb_reset(eb);
		eb_s64(eb, (st64)i2);
		if (negate) {
			EB_LIT(eb, ",-1,^,");
		} else {
			eb_char(eb, ',');
		}
		eb_str(eb, r1);
		eb_char(eb, ',');
		eb_str(eb, opchar);
		eb_char(eb, ',');
		eb_str(eb, r0);
		EB_LIT(eb, ",=");
	}
}

#if CS_NEXT_VERSION >= 6
static void cmp(Arm64EsilBuf *eb, csh *handle, cs_insn *insn) {
	// update esil, cpu flags
	int bits = arm64_reg_width(REGID64(1));
	if (ISIMM64(2)) {
		eb_reset(eb);
		eb_s64(eb, (st64)(IMM64(2) << LSHIFT2_64(2)));
		eb_char(eb, ',');
		eb_str(eb, REG64(1));
		EB_LIT(eb, ",==");
		eb_append_arm64_flags(eb, bits);
	} else {
		// cmp w10, w11
		SHIFTED_REG64_APPEND(eb, 2);
		eb_char(eb, ',');
		eb_str(eb, REG64(1));
		EB_LIT(eb, ",==");
		eb_append_arm64_flags(eb, bits);
	}
}

static void tst(Arm64EsilBuf *eb, csh *handle, cs_insn *insn) {
	// update esil, cpu flags
	int bits = arm64_reg_width(REGID64(1));
	if (ISIMM64(2)) {
		eb_reset(eb);
		eb_s64(eb, (st64)(IMM64(2) << LSHIFT2_64(2)));
		eb_char(eb, ',');
		eb_str(eb, REG64(1));
		EB_LIT(eb, ",&");
		eb_append_arm64_flags(eb, bits);
	} else {
		// tst w10, w11
		SHIFTED_REG64_APPEND(eb, 2);
		eb_char(eb, ',');
		eb_str(eb, REG64(1));
		EB_LIT(eb, ",&");
		eb_append_arm64_flags(eb, bits);
	}
}

static void bfm(Arm64EsilBuf *eb, csh *handle, cs_insn *insn) {
	ut64 lsb = IMM64(2);
	ut64 width = IMM64(3);
	switch (insn->alias_id) {
	default:
		return;
	case AARCH64_INS_ALIAS_BFI: // bfi w8, w8, 2, 1
		width += 1;
		// TODO Mod depends on (sf && N) bits
		lsb = -lsb % 32;
		break;
	case AARCH64_INS_ALIAS_BFXIL:
		width = width - lsb + 1;
		break;
	}
	ut64 mask = rz_num_bitmask((ut8)width);
	ut64 shift = lsb;
	ut64 notmask = ~(mask << shift);
	const char *r0 = REG64(0);
	// notmask,dst,&,lsb,mask,src,&,<<,|,dst,=
	eb_reset(eb);
	eb_u64(eb, notmask);
	eb_char(eb, ',');
	eb_str(eb, r0);
	EB_LIT(eb, ",&,");
	eb_u64(eb, shift);
	eb_char(eb, ',');
	eb_u64(eb, mask);
	eb_char(eb, ',');
	eb_str(eb, REG64(1));
	EB_LIT(eb, ",&,<<,|,");
	eb_str(eb, r0);
	EB_LIT(eb, ",=");
}

static void subfm(Arm64EsilBuf *eb, csh *handle, cs_insn *insn) {
	ut64 lsb = IMM64(2);
	ut64 width = IMM64(3);
	if (insn->alias_id == AARCH64_INS_ALIAS_SBFIZ) {
		width += 1;
		lsb = -lsb % 64;
		eb_s64(eb, (st64)lsb);
		eb_char(eb, ',');
		eb_s64(eb, (st64)IMM64(3));
		eb_char(eb, ',');
		eb_str(eb, REG64(1));
		eb_char(eb, ',');
		eb_u64(eb, rz_num_bitmask((ut8)width));
		EB_LIT(eb, ",&,~,<<,");
		eb_str(eb, REG64(0));
		EB_LIT(eb, ",=");
	} else if (insn->alias_id == AARCH64_INS_ALIAS_UBFIZ) {
		width += 1;
		lsb = -lsb % 64;
		eb_s64(eb, (st64)lsb);
		eb_char(eb, ',');
		eb_str(eb, REG64(1));
		eb_char(eb, ',');
		eb_u64(eb, rz_num_bitmask((ut8)width));
		EB_LIT(eb, ",&,<<,");
		eb_str(eb, REG64(0));
		EB_LIT(eb, ",=");
	} else if (insn->alias_id == AARCH64_INS_ALIAS_SBFX) {
		width = width - lsb + 1;
		eb_s64(eb, (st64)IMM64(3));
		eb_char(eb, ',');
		eb_s64(eb, (st64)IMM64(2));
		eb_char(eb, ',');
		eb_str(eb, REG64(1));
		eb_char(eb, ',');
		eb_s64(eb, (st64)IMM64(2));
		eb_char(eb, ',');
		eb_u64(eb, rz_num_bitmask((ut8)IMM64(3)));
		EB_LIT(eb, ",<<,&,>>,~,");
		eb_str(eb, REG64(0));
		EB_LIT(eb, ",=");
	} else if (insn->alias_id == AARCH64_INS_ALIAS_UBFX) {
		width = width - lsb + 1;
		eb_s64(eb, (st64)lsb);
		eb_char(eb, ',');
		eb_str(eb, REG64(1));
		eb_char(eb, ',');
		eb_s64(eb, (st64)lsb);
		eb_char(eb, ',');
		eb_u64(eb, rz_num_bitmask((ut8)width));
		EB_LIT(eb, ",<<,&,>>,");
		eb_str(eb, REG64(0));
		EB_LIT(eb, ",=");
	} else if (insn->alias_id == AARCH64_INS_ALIAS_LSL) {
		// imms != 0x1f => mod 32
		// imms != 0x3f => mod 64
		ut32 m = IMM64(3) != 0x1f ? 32 : 64;
		const char *r0 = REG64(0);
		const char *r1 = REG64(1);
		const int size = REGSIZE64(0) * 8;

		if (ISREG64(2)) {
			if (LSHIFT2_64(2) || EXT64(2)) {
				SHIFTED_REG64_APPEND(eb, 2);
				eb_char(eb, ',');
				eb_int(eb, size);
				EB_LIT(eb, ",%,");
				eb_str(eb, r1);
				EB_LIT(eb, ",<<,");
				eb_str(eb, r0);
				EB_LIT(eb, ",=");
			} else {
				const char *r2 = REG64(2);
				eb_reset(eb);
				eb_int(eb, size);
				eb_char(eb, ',');
				eb_str(eb, r2);
				EB_LIT(eb, ",%,");
				eb_str(eb, r1);
				EB_LIT(eb, ",<<,");
				eb_str(eb, r0);
				EB_LIT(eb, ",=");
			}
		} else {
			ut64 i2 = IMM64(2) % m;
			eb_reset(eb);
			eb_s64(eb, (st64)(i2 % (ut64)size));
			eb_char(eb, ',');
			eb_str(eb, r1);
			EB_LIT(eb, ",<<,");
			eb_str(eb, r0);
			EB_LIT(eb, ",=");
		}
	} else if (insn->alias_id == AARCH64_INS_ALIAS_LSR) {
		const char *r0 = REG64(0);
		const char *r1 = REG64(1);
		const int size = REGSIZE64(0) * 8;

		if (ISREG64(2)) {
			if (LSHIFT2_64(2) || EXT64(2)) {
				SHIFTED_REG64_APPEND(eb, 2);
				eb_char(eb, ',');
				eb_int(eb, size);
				EB_LIT(eb, ",%,");
				eb_str(eb, r1);
				EB_LIT(eb, ",>>,");
				eb_str(eb, r0);
				EB_LIT(eb, ",=");
			} else {
				const char *r2 = REG64(2);
				eb_reset(eb);
				eb_int(eb, size);
				eb_char(eb, ',');
				eb_str(eb, r2);
				EB_LIT(eb, ",%,");
				eb_str(eb, r1);
				EB_LIT(eb, ",>>,");
				eb_str(eb, r0);
				EB_LIT(eb, ",=");
			}
		} else {
			ut64 i2 = IMM64(2);
			eb_reset(eb);
			eb_s64(eb, (st64)(i2 % (ut64)size));
			eb_char(eb, ',');
			eb_str(eb, r1);
			EB_LIT(eb, ",>>,");
			eb_str(eb, r0);
			EB_LIT(eb, ",=");
		}
	} else if (insn->alias_id == AARCH64_INS_ALIAS_ASR) {
		const char *r0 = REG64(0);
		const char *r1 = REG64(1);
		const int size = REGSIZE64(0) * 8;

		if (ISREG64(2)) {
			if (LSHIFT2_64(2)) {
				SHIFTED_REG64_APPEND(eb, 2);
				eb_char(eb, ',');
				eb_int(eb, size);
				EB_LIT(eb, ",%,");
				eb_str(eb, r1);
				EB_LIT(eb, ",>>>>,");
				eb_str(eb, r0);
				EB_LIT(eb, ",=");
			} else {
				const char *r2 = REG64(2);
				eb_reset(eb);
				eb_int(eb, size);
				eb_char(eb, ',');
				eb_str(eb, r2);
				EB_LIT(eb, ",%,");
				eb_str(eb, r1);
				EB_LIT(eb, ",>>>>,");
				eb_str(eb, r0);
				EB_LIT(eb, ",=");
			}
		} else {
			ut64 i2 = IMM64(2);
			eb_reset(eb);
			eb_s64(eb, (st64)(i2 % (ut64)size));
			eb_char(eb, ',');
			eb_str(eb, r1);
			EB_LIT(eb, ",>>>>,");
			eb_str(eb, r0);
			EB_LIT(eb, ",=");
		}
	}
	return;
}
#endif

RZ_IPI int rz_arm_cs_analysis_op_64_esil(RzAnalysis *a, RzAnalysisOp *op, ut64 addr, const ut8 *buf, int len, csh *handle, cs_insn *insn) {
	const char *postfix = NULL;

	if (op->esil.ptr || op->esil.len) {
		rz_strbuf_fini(&op->esil);
	} else {
		op->esil.buf[0] = '\0';
	}
	Arm64EsilBuf eb;
	eb_init(&eb, &op->esil);

	postfix = arm64_esil_prefix_cond_eb(&eb, insn->detail->arm64.cc);

	switch (insn->id) {
	case ARM64_INS_REV:
		// these REV* instructions were almost right, except in the cases like rev x0, x0
		// where the use of |= caused copies of the value to be erroneously present
		{
			const char *r0 = REG64(0);
			const char *r1 = REG64(1);
			int size = REGSIZE64(1);
			eb_reset(&eb);
			if (size == 8) {
				EB_LIT(&eb, "56,0xff,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",&,<<,tmp,=,48,0xff,8,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",>>,&,<<,tmp,|=,40,0xff,16,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",>>,&,<<,tmp,|=,32,0xff,24,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",>>,&,<<,tmp,|=,24,0xff,32,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",>>,&,<<,tmp,|=,16,0xff,40,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",>>,&,<<,tmp,|=,8,0xff,48,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",>>,&,<<,tmp,|=,0xff,56,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",>>,&,tmp,|=,tmp,");
				eb_str(&eb, r0);
				EB_LIT(&eb, ",=");
			} else {
				EB_LIT(&eb, "24,0xff,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",&,<<,tmp,=,16,0xff,8,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",>>,&,<<,tmp,|=,8,0xff,16,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",>>,&,<<,tmp,|=,0xff,24,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",>>,&,tmp,|=,tmp,");
				eb_str(&eb, r0);
				EB_LIT(&eb, ",=");
			}
			break;
		}
	case ARM64_INS_REV32: {
		const char *r0 = REG64(0);
		const char *r1 = REG64(1);
		eb_reset(&eb);
		EB_LIT(&eb, "24,0x000000ff000000ff,");
		eb_str(&eb, r1);
		EB_LIT(&eb, ",&,<<,tmp,=,16,0x000000ff000000ff,8,");
		eb_str(&eb, r1);
		EB_LIT(&eb, ",>>,&,<<,tmp,|=,8,0x000000ff000000ff,16,");
		eb_str(&eb, r1);
		EB_LIT(&eb, ",>>,&,<<,tmp,|=,0x000000ff000000ff,24,");
		eb_str(&eb, r1);
		EB_LIT(&eb, ",>>,&,tmp,|=,tmp,");
		eb_str(&eb, r0);
		EB_LIT(&eb, ",=");
		break;
	}
	case ARM64_INS_REV16: {
		const char *r0 = REG64(0);
		const char *r1 = REG64(1);
		eb_reset(&eb);
		EB_LIT(&eb, "8,0xff00ff00ff00ff00,");
		eb_str(&eb, r1);
		EB_LIT(&eb, ",&,>>,tmp,=,8,0x00ff00ff00ff00ff,");
		eb_str(&eb, r1);
		EB_LIT(&eb, ",&,<<,tmp,|=,tmp,");
		eb_str(&eb, r0);
		EB_LIT(&eb, ",=");
		break;
	}
	case ARM64_INS_ADR:
		// TODO: must be 21bit signed
		eb_reset(&eb);
		eb_s64(&eb, (st64)IMM64(1));
		eb_char(&eb, ',');
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
	case ARM64_INS_SMADDL: {
		int size = REGSIZE64(1) * 8;
		eb_reset(&eb);
		eb_int(&eb, size);
		eb_char(&eb, ',');
		eb_str(&eb, REG64(2));
		EB_LIT(&eb, ",~,");
		eb_int(&eb, size);
		eb_char(&eb, ',');
		eb_str(&eb, REG64(1));
		EB_LIT(&eb, ",~,*,");
		eb_str(&eb, REG64(3));
		EB_LIT(&eb, ",+,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
	}
	case ARM64_INS_UMADDL:
	case ARM64_INS_FMADD:
	case ARM64_INS_MADD:
		eb_reset(&eb);
		eb_str(&eb, REG64(2));
		eb_char(&eb, ',');
		eb_str(&eb, REG64(1));
		EB_LIT(&eb, ",*,");
		eb_str(&eb, REG64(3));
		EB_LIT(&eb, ",+,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
	case ARM64_INS_MSUB:
		eb_reset(&eb);
		eb_str(&eb, REG64(2));
		eb_char(&eb, ',');
		eb_str(&eb, REG64(1));
		EB_LIT(&eb, ",*,");
		eb_str(&eb, REG64(3));
		EB_LIT(&eb, ",-,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
#if CS_NEXT_VERSION < 6
	case ARM64_INS_MNEG:
		eb_reset(&eb);
		eb_str(&eb, REG64(2));
		eb_char(&eb, ',');
		eb_str(&eb, REG64(1));
		EB_LIT(&eb, ",*,0,-,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
#endif
	case ARM64_INS_ADD:
	case ARM64_INS_ADC: // Add with carry.
		// case ARM64_INS_ADCS: // Add with carry.
		OPCALL("+");
		break;
	case ARM64_INS_SUB:
		OPCALL("-");
		break;
	case ARM64_INS_SBC:
		// TODO have to check this more, VEX does not work
		eb_reset(&eb);
		eb_str(&eb, REG64(2));
		EB_LIT(&eb, ",cf,+,");
		eb_str(&eb, REG64(1));
		EB_LIT(&eb, ",-,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
	case ARM64_INS_SMULL: {
		int size = REGSIZE64(1) * 8;
		eb_reset(&eb);
		eb_int(&eb, size);
		eb_char(&eb, ',');
		eb_str(&eb, REG64(2));
		EB_LIT(&eb, ",~,");
		eb_int(&eb, size);
		eb_char(&eb, ',');
		eb_str(&eb, REG64(1));
		EB_LIT(&eb, ",~,*,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
	}
	case ARM64_INS_MUL:
		OPCALL("*");
		break;
	case ARM64_INS_AND:
		OPCALL("&");
		break;
	case ARM64_INS_ORR:
		OPCALL("|");
		break;
	case ARM64_INS_EOR:
		OPCALL("^");
		break;
	case ARM64_INS_ORN:
		OPCALL_NEG("|");
		break;
	case ARM64_INS_EON:
		OPCALL_NEG("^");
		break;
	case ARM64_INS_LSR: {
		const char *r0 = REG64(0);
		const char *r1 = REG64(1);
		const int size = REGSIZE64(0) * 8;

		if (ISREG64(2)) {
			if (LSHIFT2_64(2) || EXT64(2)) {
				SHIFTED_REG64_APPEND(&eb, 2);
				eb_char(&eb, ',');
				eb_int(&eb, size);
				EB_LIT(&eb, ",%,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",>>,");
				eb_str(&eb, r0);
				EB_LIT(&eb, ",=");
			} else {
				const char *r2 = REG64(2);
				eb_reset(&eb);
				eb_int(&eb, size);
				eb_char(&eb, ',');
				eb_str(&eb, r2);
				EB_LIT(&eb, ",%,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",>>,");
				eb_str(&eb, r0);
				EB_LIT(&eb, ",=");
			}
		} else {
			ut64 i2 = IMM64(2);
			eb_reset(&eb);
			eb_s64(&eb, (st64)(i2 % (ut64)size));
			eb_char(&eb, ',');
			eb_str(&eb, r1);
			EB_LIT(&eb, ",>>,");
			eb_str(&eb, r0);
			EB_LIT(&eb, ",=");
		}
		break;
	}
	case ARM64_INS_LSL: {
		const char *r0 = REG64(0);
		const char *r1 = REG64(1);
		const int size = REGSIZE64(0) * 8;

		if (ISREG64(2)) {
			if (LSHIFT2_64(2) || EXT64(2)) {
				SHIFTED_REG64_APPEND(&eb, 2);
				eb_char(&eb, ',');
				eb_int(&eb, size);
				EB_LIT(&eb, ",%,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",<<,");
				eb_str(&eb, r0);
				EB_LIT(&eb, ",=");
			} else {
				const char *r2 = REG64(2);
				eb_reset(&eb);
				eb_int(&eb, size);
				eb_char(&eb, ',');
				eb_str(&eb, r2);
				EB_LIT(&eb, ",%,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",<<,");
				eb_str(&eb, r0);
				EB_LIT(&eb, ",=");
			}
		} else {
			ut64 i2 = IMM64(2);
			eb_reset(&eb);
			eb_s64(&eb, (st64)(i2 % (ut64)size));
			eb_char(&eb, ',');
			eb_str(&eb, r1);
			EB_LIT(&eb, ",<<,");
			eb_str(&eb, r0);
			EB_LIT(&eb, ",=");
		}
		break;
	}
	case ARM64_INS_ROR:
		OPCALL(">>>");
		break;
	case ARM64_INS_HINT:
#if CS_NEXT_VERSION < 6
	case ARM64_INS_NOP:
		eb_reset(&eb);
		eb_char(&eb, ',');
		break;
#endif
	case ARM64_INS_FDIV:
		break;
	case ARM64_INS_SDIV: {
		/* TODO: support WZR XZR to specify 32, 64bit op */
		int size = REGSIZE64(1) * 8;
		eb_reset(&eb);
		if (ISREG64(2)) {
			eb_int(&eb, size);
			eb_char(&eb, ',');
			eb_str(&eb, REG64(2));
			EB_LIT(&eb, ",~,");
			eb_int(&eb, size);
			eb_char(&eb, ',');
			eb_str(&eb, REG64(1));
			EB_LIT(&eb, ",~,~/,");
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",=");
		} else {
			const char *r0 = REG64(0);
			eb_int(&eb, size);
			eb_char(&eb, ',');
			eb_str(&eb, REG64(1));
			EB_LIT(&eb, ",~,");
			eb_int(&eb, size);
			eb_char(&eb, ',');
			eb_str(&eb, r0);
			EB_LIT(&eb, ",~,~/,");
			eb_str(&eb, r0);
			EB_LIT(&eb, ",=");
		}
		break;
	}
	case ARM64_INS_UDIV:
		/* TODO: support WZR XZR to specify 32, 64bit op */
		eb_reset(&eb);
		if (ISREG64(2)) {
			eb_str(&eb, REG64(2));
			eb_char(&eb, ',');
			eb_str(&eb, REG64(1));
			EB_LIT(&eb, ",/,");
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",=");
		} else {
			eb_str(&eb, REG64(1));
			eb_char(&eb, ',');
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",/=");
		}
		break;
	case ARM64_INS_BR:
		eb_reset(&eb);
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",pc,=");
		break;
	case ARM64_INS_B:
		/* capstone precompute resulting address, using PC + IMM */
		eb_s64(&eb, (st64)IMM64(0));
		EB_LIT(&eb, ",pc,=");
		break;
	case ARM64_INS_BL:
		eb_reset(&eb);
		EB_LIT(&eb, "pc,lr,=,");
		eb_s64(&eb, (st64)IMM64(0));
		EB_LIT(&eb, ",pc,=");
		break;
	case ARM64_INS_BLR:
		eb_reset(&eb);
		EB_LIT(&eb, "pc,lr,=,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",pc,=");
		break;
	case ARM64_INS_CLZ:;
		int size = 8 * REGSIZE64(0);

		// expression is much more concise with GOTO, but GOTOs should be minimized
		// rz_strbuf_setf (&op->esil, "%s,%s,=,0,DUP,%d,1,<<,%s,&,%d,>,&,?{,%s,=,}{,1,%s,<<=,1,+,4,GOTO,}",
		//	REG64 (1), REG64 (0), size*8 - 1, REG64 (0), REG64 (0), REG64 (0));

		/*
		from https://en.wikipedia.org/wiki/Find_first_set modified for up to size 64
		function clz3 (x)
			if x = 0 return 32
			n ← 0
			if (x & 0xFFFF0000) = 0: n ← n + 16, x ← x << 16
			if (x & 0xFF000000) = 0: n ← n +  8, x ← x <<  8
			if (x & 0xF0000000) = 0: n ← n +  4, x ← x <<  4
			if (x & 0xC0000000) = 0: n ← n +  2, x ← x <<  2
			if (x & 0x80000000) = 0: n ← n +  1
			return n
		*/

		const char *r0 = REG64(0);
		const char *r1 = REG64(1);
		eb_reset(&eb);
		if (size == 32) {
			eb_str(&eb, r1);
			EB_LIT(&eb,
				",tmp,=,0,"
				"tmp,0xffff0000,&,!,?{,16,tmp,<<=,16,+,},"
				"tmp,0xff000000,&,!,?{,8,tmp,<<=,8,+,},"
				"tmp,0xf0000000,&,!,?{,4,tmp,<<=,4,+,},"
				"tmp,0xc0000000,&,!,?{,2,tmp,<<=,2,+,},"
				"tmp,0x80000000,&,!,?{,1,+,},");
			eb_str(&eb, r1);
			EB_LIT(&eb, ",!,?{,32,");
			eb_str(&eb, r0);
			EB_LIT(&eb, ",=,}{,");
			eb_str(&eb, r0);
			EB_LIT(&eb, ",=,}");
		} else {
			eb_str(&eb, r1);
			EB_LIT(&eb,
				",tmp,=,0,"
				"tmp,0xffffffff00000000,&,!,?{,32,tmp,<<=,32,+,},"
				"tmp,0xffff000000000000,&,!,?{,16,tmp,<<=,16,+,},"
				"tmp,0xff00000000000000,&,!,?{,8,tmp,<<=,8,+,},"
				"tmp,0xf000000000000000,&,!,?{,4,tmp,<<=,4,+,},"
				"tmp,0xc000000000000000,&,!,?{,2,tmp,<<=,2,+,},"
				"tmp,0x8000000000000000,&,!,?{,1,+,},");
			eb_str(&eb, r1);
			EB_LIT(&eb, ",!,?{,64,");
			eb_str(&eb, r0);
			EB_LIT(&eb, ",=,}{,");
			eb_str(&eb, r0);
			EB_LIT(&eb, ",=,}");
		}

		break;
	case ARM64_INS_LDRH:
	case ARM64_INS_LDUR:
	case ARM64_INS_LDURB:
	case ARM64_INS_LDURH:
	case ARM64_INS_LDR:
	// case ARM64_INS_LDRSB:
	// case ARM64_INS_LDRSH:
	case ARM64_INS_LDRB:
	// case ARM64_INS_LDRSW:
	// case ARM64_INS_LDURSW:
	case ARM64_INS_LDXR:
	case ARM64_INS_LDXRB:
	case ARM64_INS_LDXRH:
	case ARM64_INS_LDAXR:
	case ARM64_INS_LDAXRB:
	case ARM64_INS_LDAXRH:
	case ARM64_INS_LDAR:
	case ARM64_INS_LDARB:
	case ARM64_INS_LDARH: {
		int size = REGSIZE64(0);
		switch (insn->id) {
		case ARM64_INS_LDRB:
		case ARM64_INS_LDARB:
		case ARM64_INS_LDAXRB:
		case ARM64_INS_LDXRB:
		case ARM64_INS_LDURB:
			size = 1;
			break;
		case ARM64_INS_LDRH:
		case ARM64_INS_LDARH:
		case ARM64_INS_LDXRH:
		case ARM64_INS_LDAXRH:
		case ARM64_INS_LDURH:
			size = 2;
			break;
		case ARM64_INS_LDRSW:
		case ARM64_INS_LDURSW:
			size = 4;
			break;
		default:
			break;
		}

		if (ISMEM64(1)) {
			if (HASMEMINDEX64(1)) {
				if (LSHIFT2_64(1) || EXT64(1)) {
					SHIFTED_REG64_APPEND(&eb, 1);
					eb_char(&eb, ',');
					eb_str(&eb, MEMBASE64(1));
					EB_LIT(&eb, ",+,[");
					eb_int(&eb, size);
					EB_LIT(&eb, "],");
					eb_str(&eb, REG64(0));
					EB_LIT(&eb, ",=");
				} else {
					eb_str(&eb, MEMBASE64(1));
					eb_char(&eb, ',');
					eb_str(&eb, MEMINDEX64(1));
					EB_LIT(&eb, ",+,[");
					eb_int(&eb, size);
					EB_LIT(&eb, "],");
					eb_str(&eb, REG64(0));
					EB_LIT(&eb, ",=");
				}
			} else {
				// I really don't like the DUP / tmp approach but its better than doubling the calculation
				if (LSHIFT2_64(1)) {
					eb_str(&eb, MEMBASE64(1));
					eb_char(&eb, ',');
					eb_int(&eb, LSHIFT2_64(1));
					eb_char(&eb, ',');
					eb_s64(&eb, (st64)MEMDISP64(1));
					eb_char(&eb, ',');
					eb_str(&eb, DECODE_SHIFT64(1));
					EB_LIT(&eb, ",+");
				} else if ((int)MEMDISP64(1) < 0) {
					eb_s64(&eb, (st64)(-(ut64)(st64)MEMDISP64(1)));
					eb_char(&eb, ',');
					eb_str(&eb, MEMBASE64(1));
					EB_LIT(&eb, ",-");
				} else {
					if (insn->detail->arm64.operands[1].mem.base == 0) {
						eb_s64(&eb, (st64)MEMDISP64(1));
					} else {
						eb_s64(&eb, (st64)MEMDISP64(1));
						eb_char(&eb, ',');
						eb_str(&eb, MEMBASE64(1));
						EB_LIT(&eb, ",+");
					}
				}

				EB_LIT(&eb, ",DUP,tmp,=");

				// I assume the DUPs here previously were to handle preindexing
				// but it was never finished?
				if (ISPREINDEX64()) {
					EB_LIT(&eb, ",tmp,");
					eb_str(&eb, REG64(1));
					EB_LIT(&eb, ",=");
				}

				EB_LIT(&eb, ",[");
				eb_int(&eb, size);
				EB_LIT(&eb, "],");
				eb_str(&eb, REG64(0));
				EB_LIT(&eb, ",=");

				if (ISPOSTINDEX64()) {
					if (ISREG64(2)) { // not sure if register valued post indexing exists?
						EB_LIT(&eb, ",tmp,");
						eb_str(&eb, REG64(2));
						EB_LIT(&eb, ",+,");
						eb_str(&eb, REG64(1));
						EB_LIT(&eb, ",=");
					} else {
						EB_LIT(&eb, ",tmp,");
#if CS_NEXT_VERSION < 6
						eb_s64(&eb, (st64)IMM64(2));
						EB_LIT(&eb, ",+,");
						eb_str(&eb, REG64(1));
#else
						eb_s64(&eb, (st64)MEMDISP64(1));
						EB_LIT(&eb, ",+,");
						eb_str(&eb, MEMBASE64(1));
#endif
						EB_LIT(&eb, ",=");
					}
				}
			}
		} else {
			if (ISREG64(1)) {
				if (OPCOUNT64() == 2) {
					eb_reset(&eb);
					eb_str(&eb, REG64(1));
					EB_LIT(&eb, ",[");
					eb_int(&eb, size);
					EB_LIT(&eb, "],");
					eb_str(&eb, REG64(0));
					EB_LIT(&eb, ",=");
				} else if (OPCOUNT64() == 3) {
					/*
						This seems like a capstone bug:
						instructions like
							ldr x16, [x13, x9]
							ldrb w2, [x19, x23]
						are not detected as ARM64_OP_MEM type and
						fall in this case instead.
					*/
					if (ISREG64(2)) {
						eb_reset(&eb);
						eb_str(&eb, REG64(1));
						eb_char(&eb, ',');
						eb_str(&eb, REG64(2));
						EB_LIT(&eb, ",+,[");
						eb_int(&eb, size);
						EB_LIT(&eb, "],");
						eb_str(&eb, REG64(0));
						EB_LIT(&eb, ",=");
					}
				}
			} else {
				eb_reset(&eb);
				eb_s64(&eb, (st64)IMM64(1));
				EB_LIT(&eb, ",[");
				eb_int(&eb, size);
				EB_LIT(&eb, "],");
				eb_str(&eb, REG64(0));
				EB_LIT(&eb, ",=");
			}
		}
		break;
	}
	case ARM64_INS_LDRSB:
	case ARM64_INS_LDRSH:
	case ARM64_INS_LDRSW:
	case ARM64_INS_LDURSB:
	case ARM64_INS_LDURSH:
	case ARM64_INS_LDURSW: {
		// handle the sign extended instrs here
		int size = REGSIZE64(0);
		switch (insn->id) {
		case ARM64_INS_LDRSB:
		case ARM64_INS_LDURSB:
			size = 1;
			break;
		case ARM64_INS_LDRSH:
		case ARM64_INS_LDURSH:
			size = 2;
			break;
		case ARM64_INS_LDRSW:
		case ARM64_INS_LDURSW:
			size = 4;
			break;
		default:
			break;
		}

		if (ISMEM64(1)) {
			if (HASMEMINDEX64(1)) {
				if (LSHIFT2_64(1) || EXT64(1)) {
					eb_int(&eb, size * 8);
					eb_char(&eb, ',');
					eb_str(&eb, MEMBASE64(1));
					eb_char(&eb, ',');
					SHIFTED_REG64_APPEND(&eb, 1);
					EB_LIT(&eb, ",+,[");
					eb_int(&eb, size);
					EB_LIT(&eb, "],~,");
					eb_str(&eb, REG64(0));
					EB_LIT(&eb, ",=");
				} else {
					eb_int(&eb, size * 8);
					eb_char(&eb, ',');
					eb_str(&eb, MEMBASE64(1));
					eb_char(&eb, ',');
					eb_str(&eb, MEMINDEX64(1));
					EB_LIT(&eb, ",+,[");
					eb_int(&eb, size);
					EB_LIT(&eb, "],~,");
					eb_str(&eb, REG64(0));
					EB_LIT(&eb, ",=");
				}
			} else {
				if (LSHIFT2_64(1)) {
					eb_int(&eb, size * 8);
					eb_char(&eb, ',');
					eb_str(&eb, MEMBASE64(1));
					eb_char(&eb, ',');
					eb_int(&eb, LSHIFT2_64(1));
					eb_char(&eb, ',');
					eb_s64(&eb, (st64)MEMDISP64(1));
					eb_char(&eb, ',');
					eb_str(&eb, DECODE_SHIFT64(1));
				} else if ((int)MEMDISP64(1) < 0) {
					eb_int(&eb, size * 8);
					eb_char(&eb, ',');
					eb_s64(&eb, (st64)(-(ut64)(st64)MEMDISP64(1)));
					eb_char(&eb, ',');
					eb_str(&eb, MEMBASE64(1));
					EB_LIT(&eb, ",-");
				} else {
					eb_int(&eb, size * 8);
					eb_char(&eb, ',');
					eb_s64(&eb, (st64)MEMDISP64(1));
					eb_char(&eb, ',');
					eb_str(&eb, MEMBASE64(1));
					EB_LIT(&eb, ",+");
				}

				EB_LIT(&eb, ",DUP,tmp,=");

				// I assume the DUPs here previously were to handle preindexing
				// but it was never finished?
				if (ISPREINDEX64()) {
					EB_LIT(&eb, ",tmp,");
					eb_str(&eb, REG64(1));
					EB_LIT(&eb, ",=");
				}

				EB_LIT(&eb, ",[");
				eb_int(&eb, size);
				EB_LIT(&eb, "],~,");
				eb_str(&eb, REG64(0));
				EB_LIT(&eb, ",=");

				if (ISPOSTINDEX64()) {
					if (ISREG64(2)) { // not sure if register valued post indexing exists?
						EB_LIT(&eb, ",tmp,");
						eb_str(&eb, REG64(2));
						EB_LIT(&eb, ",+,");
						eb_str(&eb, REG64(1));
						EB_LIT(&eb, ",=");
					} else {
						EB_LIT(&eb, ",tmp,");
#if CS_NEXT_VERSION < 6
						eb_s64(&eb, (st64)IMM64(2));
						EB_LIT(&eb, ",+,");
						eb_str(&eb, REG64(1));
#else
						eb_s64(&eb, (st64)MEMDISP64(1));
						EB_LIT(&eb, ",+,");
						eb_str(&eb, MEMBASE64(1));
#endif
						EB_LIT(&eb, ",=");
					}
				}
			}
		} else {
			if (ISREG64(1)) {
				if (OPCOUNT64() == 2) {
					eb_reset(&eb);
					eb_int(&eb, size * 8);
					eb_char(&eb, ',');
					eb_str(&eb, REG64(1));
					EB_LIT(&eb, ",[");
					eb_int(&eb, size);
					EB_LIT(&eb, "],~,");
					eb_str(&eb, REG64(0));
					EB_LIT(&eb, ",=");
				} else if (OPCOUNT64() == 3) {
					/*
						This seems like a capstone bug:
						instructions like
							ldr x16, [x13, x9]
							ldrb w2, [x19, x23]
						are not detected as ARM64_OP_MEM type and
						fall in this case instead.
					*/
					if (ISREG64(2)) {
						eb_reset(&eb);
						eb_int(&eb, size * 8);
						eb_char(&eb, ',');
						eb_str(&eb, REG64(1));
						eb_char(&eb, ',');
						eb_str(&eb, REG64(2));
						EB_LIT(&eb, ",+,[");
						eb_int(&eb, size);
						EB_LIT(&eb, "],~,");
						eb_str(&eb, REG64(0));
						EB_LIT(&eb, ",=");
					}
				}
			} else {
				eb_reset(&eb);
				eb_int(&eb, size * 8);
				eb_char(&eb, ',');
				eb_s64(&eb, (st64)IMM64(1));
				EB_LIT(&eb, ",[");
				eb_int(&eb, size);
				EB_LIT(&eb, "],~,");
				eb_str(&eb, REG64(0));
				EB_LIT(&eb, ",=");
			}
		}
		break;
	}
#if CS_NEXT_VERSION < 6
	case ARM64_INS_TST: // tst w8, 0xd
	{
		// update esil, cpu flags
		int bits = arm64_reg_width(REGID64(0));
		if (ISIMM64(1)) {
			eb_reset(&eb);
			eb_s64(&eb, (st64)(IMM64(1) << LSHIFT2_64(1)));
			eb_char(&eb, ',');
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",&");
			eb_append_arm64_flags(&eb, bits);
		} else {
			// tst w10, w11
			SHIFTED_REG64_APPEND(&eb, 1);
			eb_char(&eb, ',');
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",&");
			eb_append_arm64_flags(&eb, bits);
		}
		break;
	}
#endif
	case ARM64_INS_FCMP:
	case ARM64_INS_CCMP:
	case ARM64_INS_CCMN:
#if CS_NEXT_VERSION < 6
	case ARM64_INS_CMP: // cmp w8, 0xd
	case ARM64_INS_CMN: // cmp w8, 0xd
#endif
	{
		// update esil, cpu flags
		int bits = arm64_reg_width(REGID64(0));
		if (ISIMM64(1)) {
			eb_reset(&eb);
			eb_s64(&eb, (st64)(IMM64(1) << LSHIFT2_64(1)));
			eb_char(&eb, ',');
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",==");
			eb_append_arm64_flags(&eb, bits);
		} else {
			// cmp w10, w11
			SHIFTED_REG64_APPEND(&eb, 1);
			eb_char(&eb, ',');
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",==");
			eb_append_arm64_flags(&eb, bits);
		}
		break;
	}
#if CS_NEXT_VERSION >= 6
	case AARCH64_INS_SUBS:
		if (OPCOUNT64() < 1 || !ISREG64(0) ||
			(REGID64(0) != AARCH64_REG_WZR && REGID64(0) != AARCH64_REG_XZR)) {
			cmp(&eb, handle, insn);
			break;
		}
		// update esil, cpu flags
		{
			int bits = arm64_reg_width(REGID64(1));
			if (ISIMM64(2)) {
				eb_reset(&eb);
				eb_s64(&eb, (st64)(IMM64(2) << LSHIFT2_64(2)));
				eb_char(&eb, ',');
				eb_str(&eb, REG64(1));
				EB_LIT(&eb, ",==");
				eb_append_arm64_flags(&eb, bits);
			} else {
				// cmp w10, w11
				SHIFTED_REG64_APPEND(&eb, 2);
				eb_char(&eb, ',');
				eb_str(&eb, REG64(1));
				EB_LIT(&eb, ",==");
				eb_append_arm64_flags(&eb, bits);
			}
		}
		break;
	case AARCH64_INS_ANDS:
		if (OPCOUNT64() < 1 || !ISREG64(0) ||
			(REGID64(0) != AARCH64_REG_WZR && REGID64(0) != AARCH64_REG_XZR)) {
			tst(&eb, handle, insn);
			break;
		}
		// update esil, cpu flags
		{
			int bits = arm64_reg_width(REGID64(1));
			if (ISIMM64(2)) {
				eb_reset(&eb);
				eb_s64(&eb, (st64)(IMM64(2) << LSHIFT2_64(2)));
				eb_char(&eb, ',');
				eb_str(&eb, REG64(1));
				EB_LIT(&eb, ",&");
				eb_append_arm64_flags(&eb, bits);
			} else {
				// tst w10, w11
				SHIFTED_REG64_APPEND(&eb, 2);
				eb_char(&eb, ',');
				eb_str(&eb, REG64(1));
				EB_LIT(&eb, ",==");
				eb_append_arm64_flags(&eb, bits);
			}
		}
		break;
#endif
	case ARM64_INS_FCSEL:
	case ARM64_INS_CSEL: // csel Wd, Wn, Wm --> Wd := (cond) ? Wn : Wm
		eb_str(&eb, REG64(1));
		EB_LIT(&eb, ",}{,");
		eb_str(&eb, REG64(2));
		EB_LIT(&eb, ",},");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		postfix = "";
		break;
#if CS_NEXT_VERSION < 6
	case ARM64_INS_CSET: // cset Wd --> Wd := (cond) ? 1 : 0
		EB_LIT(&eb, "1,}{,0,},");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		postfix = "";
		break;
	case ARM64_INS_CINC: // cinc Wd, Wn --> Wd := (cond) ? (Wn+1) : Wn
	{
		const char *r1 = REG64(1);
		EB_LIT(&eb, "1,");
		eb_str(&eb, r1);
		EB_LIT(&eb, ",+,}{,");
		eb_str(&eb, r1);
		EB_LIT(&eb, ",},");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		postfix = "";
		break;
	}
	case ARM64_INS_CSINC: // csinc Wd, Wn, Wm --> Wd := (cond) ? Wn : (Wm+1)
		eb_str(&eb, REG64(1));
		EB_LIT(&eb, ",}{,1,");
		eb_str(&eb, REG64(2));
		EB_LIT(&eb, ",+,},");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		postfix = "";
		break;
#else
	case ARM64_INS_CSINC:
		switch (insn->alias_id) {
		default:
			// csinc Wd, Wn, Wm --> Wd := (cond) ? Wn : (Wm+1)
			eb_str(&eb, REG64(1));
			EB_LIT(&eb, ",}{,1,");
			eb_str(&eb, REG64(2));
			EB_LIT(&eb, ",+,},");
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",=");
			postfix = "";
			break;
		case AARCH64_INS_ALIAS_CSET: // cset Wd --> Wd := (cond) ? 1 : 0
			eb_reset(&eb);
			arm64_esil_prefix_cond_eb(&eb, AArch64CC_getInvertedCondCode(insn->detail->arm64.cc));
			EB_LIT(&eb, "1,}{,0,},");
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",=");
			postfix = "";
			break;
		case AARCH64_INS_ALIAS_CINC: { // cinc Wd, Wn --> Wd := (cond) ? (Wn+1) : Wn
			const char *r1 = REG64(1);
			eb_reset(&eb);
			arm64_esil_prefix_cond_eb(&eb, AArch64CC_getInvertedCondCode(insn->detail->arm64.cc));
			EB_LIT(&eb, "1,");
			eb_str(&eb, r1);
			EB_LIT(&eb, ",+,}{,");
			eb_str(&eb, r1);
			EB_LIT(&eb, ",},");
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",=");
			postfix = "";
			break;
		}
		}
		break;
#endif
	case ARM64_INS_STXRB:
	case ARM64_INS_STXRH:
	case ARM64_INS_STXR: {
		int size = REGSIZE64(1);
		if (insn->id == ARM64_INS_STXRB) {
			size = 1;
		} else if (insn->id == ARM64_INS_STXRH) {
			size = 2;
		}
		eb_reset(&eb);
		EB_LIT(&eb, "0,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=,");
		eb_str(&eb, REG64(1));
		eb_char(&eb, ',');
		eb_str(&eb, MEMBASE64(1));
		eb_char(&eb, ',');
		eb_s64(&eb, (st64)MEMDISP64(1));
		EB_LIT(&eb, ",+,=[");
		eb_int(&eb, size);
		eb_char(&eb, ']');
		break;
	}
	case ARM64_INS_STRB:
	case ARM64_INS_STRH:
	case ARM64_INS_STUR:
	case ARM64_INS_STURB:
	case ARM64_INS_STURH:
	case ARM64_INS_STR: // str x6, [x6,0xf90]
	{
		int size = REGSIZE64(0);
		if (insn->id == ARM64_INS_STRB || insn->id == ARM64_INS_STURB) {
			size = 1;
		} else if (insn->id == ARM64_INS_STRH || insn->id == ARM64_INS_STURH) {
			size = 2;
		}
		if (ISMEM64(1)) {
			if (HASMEMINDEX64(1)) {
				if (LSHIFT2_64(1) || EXT64(1)) {
					eb_str(&eb, REG64(0));
					eb_char(&eb, ',');
					eb_str(&eb, MEMBASE64(1));
					eb_char(&eb, ',');
					SHIFTED_REG64_APPEND(&eb, 1);
					EB_LIT(&eb, ",+,=[");
					eb_int(&eb, size);
					eb_char(&eb, ']');
				} else {
					eb_str(&eb, REG64(0));
					eb_char(&eb, ',');
					eb_str(&eb, MEMBASE64(1));
					eb_char(&eb, ',');
					eb_str(&eb, MEMINDEX64(1));
					EB_LIT(&eb, ",+,=[");
					eb_int(&eb, size);
					eb_char(&eb, ']');
				}
			} else {
				if (LSHIFT2_64(1)) {
					eb_str(&eb, REG64(0));
					eb_char(&eb, ',');
					eb_str(&eb, MEMBASE64(1));
					eb_char(&eb, ',');
					eb_int(&eb, LSHIFT2_64(1));
					eb_char(&eb, ',');
					eb_s64(&eb, (st64)MEMDISP64(1));
					eb_char(&eb, ',');
					eb_str(&eb, DECODE_SHIFT64(1));
					EB_LIT(&eb, ",+");
				} else if ((int)MEMDISP64(1) < 0) {
					eb_str(&eb, REG64(0));
					eb_char(&eb, ',');
					eb_s64(&eb, (st64)(-(ut64)(st64)MEMDISP64(1)));
					eb_char(&eb, ',');
					eb_str(&eb, MEMBASE64(1));
					EB_LIT(&eb, ",-");
				} else {
					eb_str(&eb, REG64(0));
					eb_char(&eb, ',');
					eb_s64(&eb, (st64)MEMDISP64(1));
					eb_char(&eb, ',');
					eb_str(&eb, MEMBASE64(1));
					EB_LIT(&eb, ",+");
				}

				EB_LIT(&eb, ",DUP,tmp,=");

				// I assume the DUPs here previously were to handle preindexing
				// but it was never finished?
				if (ISPREINDEX64()) {
					EB_LIT(&eb, ",tmp,");
					eb_str(&eb, REG64(1));
					EB_LIT(&eb, ",=");
				}

				EB_LIT(&eb, ",=[");
				eb_int(&eb, size);
				eb_char(&eb, ']');

				if (ISPOSTINDEX64()) {
					if (ISREG64(2)) { // not sure if register valued post indexing exists?
						EB_LIT(&eb, ",tmp,");
						eb_str(&eb, REG64(2));
						EB_LIT(&eb, ",+,");
						eb_str(&eb, REG64(1));
						EB_LIT(&eb, ",=");
					} else {
						EB_LIT(&eb, ",tmp,");
#if CS_NEXT_VERSION < 6
						eb_s64(&eb, (st64)IMM64(2));
						EB_LIT(&eb, ",+,");
						eb_str(&eb, REG64(1));
#else
						eb_s64(&eb, (st64)MEMDISP64(1));
						EB_LIT(&eb, ",+,");
						eb_str(&eb, MEMBASE64(1));
#endif
						EB_LIT(&eb, ",=");
					}
				}
			}
		} else {
			if (ISREG64(1)) {
				if (OPCOUNT64() == 2) {
					eb_reset(&eb);
					eb_str(&eb, REG64(0));
					eb_char(&eb, ',');
					eb_str(&eb, REG64(1));
					EB_LIT(&eb, ",=[");
					eb_int(&eb, size);
					eb_char(&eb, ']');
				} else if (OPCOUNT64() == 3) {
					/*
						This seems like a capstone bug:
						instructions like
							ldr x16, [x13, x9]
							ldrb w2, [x19, x23]
						are not detected as ARM64_OP_MEM type and
						fall in this case instead.
					*/
					if (ISREG64(2)) {
						eb_reset(&eb);
						eb_str(&eb, REG64(0));
						eb_char(&eb, ',');
						eb_str(&eb, REG64(1));
						eb_char(&eb, ',');
						eb_str(&eb, REG64(2));
						EB_LIT(&eb, ",+,=[");
						eb_int(&eb, size);
						eb_char(&eb, ']');
					}
				}
			} else {
				eb_reset(&eb);
				eb_str(&eb, REG64(0));
				eb_char(&eb, ',');
				eb_s64(&eb, (st64)IMM64(1));
				EB_LIT(&eb, ",=[");
				eb_int(&eb, size);
				eb_char(&eb, ']');
			}
		}
		break;
	}
	case ARM64_INS_BIC:
		if (OPCOUNT64() == 2) {
			if (REGSIZE64(0) == 4) {
				eb_str(&eb, REG64(1));
				EB_LIT(&eb, ",0xffffffff,^,");
				eb_str(&eb, REG64(0));
				EB_LIT(&eb, ",&=");
			} else {
				if (ISREG64(1)) {
					eb_str(&eb, REG64(1));
					EB_LIT(&eb, ",0xffffffffffffffff,^,");
					eb_str(&eb, REG64(0));
					EB_LIT(&eb, ",&=");
				} else {
					EB_LIT(&eb, "0x");
					eb_x64(&eb, IMM64(1));
					EB_LIT(&eb, ",0xffffffffffffffff,^,");
					eb_str(&eb, REG64(0));
					EB_LIT(&eb, ",&=");
				}
			}
		} else {
			if (REGSIZE64(0) == 4) {
				eb_str(&eb, REG64(2));
				EB_LIT(&eb, ",0xffffffff,^,");
				eb_str(&eb, REG64(1));
				EB_LIT(&eb, ",&,");
				eb_str(&eb, REG64(0));
				EB_LIT(&eb, ",=");
			} else {
				eb_str(&eb, REG64(2));
				EB_LIT(&eb, ",0xffffffffffffffff,^,");
				eb_str(&eb, REG64(1));
				EB_LIT(&eb, ",&,");
				eb_str(&eb, REG64(0));
				EB_LIT(&eb, ",=");
			}
		}
		break;
	case ARM64_INS_CBZ:
		eb_reset(&eb);
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",!,?{,");
		eb_s64(&eb, (st64)IMM64(1));
		EB_LIT(&eb, ",pc,=,}");
		break;
	case ARM64_INS_CBNZ:
		eb_reset(&eb);
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",?{,");
		eb_s64(&eb, (st64)IMM64(1));
		EB_LIT(&eb, ",pc,=,}");
		break;
	case ARM64_INS_TBZ:
		// tbnz x0, 4, label
		// if ((1<<4) & x0) goto label;
		eb_reset(&eb);
		eb_s64(&eb, (st64)IMM64(1));
		EB_LIT(&eb, ",1,<<,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",&,!,?{,");
		eb_s64(&eb, (st64)IMM64(2));
		EB_LIT(&eb, ",pc,=,}");
		break;
	case ARM64_INS_TBNZ:
		// tbnz x0, 4, label
		// if ((1<<4) & x0) goto label;
		eb_reset(&eb);
		eb_s64(&eb, (st64)IMM64(1));
		EB_LIT(&eb, ",1,<<,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",&,?{,");
		eb_s64(&eb, (st64)IMM64(2));
		EB_LIT(&eb, ",pc,=,}");
		break;
	case ARM64_INS_STNP:
	case ARM64_INS_STP: // stp x6, x7, [x6,0xf90]
	{
		int disp = (int)MEMDISP64(2);
		char sign = disp >= 0 ? '+' : '-';
		ut64 abs = disp >= 0 ? MEMDISP64(2) : -MEMDISP64(2);
		int size = REGSIZE64(0);
		const char *base = MEMBASE64(2);
		const char *r0 = REG64(0);
		const char *r1 = REG64(1);
		eb_reset(&eb);
		// Pre-index case
		if (ISPREINDEX64()) {
			// "stp x2, x3, [x8, 0x20]!
			// "32,x8,+=,x2,x8,=[8],x3,x8,8,+,=[8]",
			eb_s64(&eb, (st64)abs);
			eb_char(&eb, ',');
			eb_str(&eb, base);
			eb_char(&eb, ',');
			eb_char(&eb, sign);
			EB_LIT(&eb, "=,");
			eb_str(&eb, r0);
			eb_char(&eb, ',');
			eb_str(&eb, base);
			EB_LIT(&eb, ",=[");
			eb_int(&eb, size);
			EB_LIT(&eb, "],");
			eb_str(&eb, r1);
			eb_char(&eb, ',');
			eb_str(&eb, base);
			eb_char(&eb, ',');
			eb_int(&eb, size);
			EB_LIT(&eb, ",+,=[");
			eb_int(&eb, size);
			eb_char(&eb, ']');
			// Post-index case
		} else if (ISPOSTINDEX64()) {
#if CS_NEXT_VERSION < 6
			int val = IMM64(3);
#else
			int val = MEMDISP64(2);
#endif
			sign = val >= 0 ? '+' : '-';
			abs = val >= 0 ? val : -val;
			// "stp x4, x5, [x8], 0x10"
			// "x4,x8,=[],x5,x8,8,+,=[],16,x8,+="
			eb_str(&eb, r0);
			eb_char(&eb, ',');
			eb_str(&eb, base);
			EB_LIT(&eb, ",=[");
			eb_int(&eb, size);
			EB_LIT(&eb, "],");
			eb_str(&eb, r1);
			eb_char(&eb, ',');
			eb_str(&eb, base);
			eb_char(&eb, ',');
			eb_int(&eb, size);
			EB_LIT(&eb, ",+,=[");
			eb_int(&eb, size);
			EB_LIT(&eb, "],");
			eb_s64(&eb, (st64)abs);
			eb_char(&eb, ',');
			eb_str(&eb, base);
			eb_char(&eb, ',');
			eb_char(&eb, sign);
			eb_char(&eb, '=');
			// Everything else
		} else {
			eb_str(&eb, r0);
			eb_char(&eb, ',');
			eb_s64(&eb, (st64)abs);
			eb_char(&eb, ',');
			eb_str(&eb, base);
			eb_char(&eb, ',');
			eb_char(&eb, sign);
			EB_LIT(&eb, ",=[");
			eb_int(&eb, size);
			EB_LIT(&eb, "],");
			eb_str(&eb, r1);
			eb_char(&eb, ',');
			eb_int(&eb, size);
			eb_char(&eb, ',');
			eb_s64(&eb, (st64)abs);
			eb_char(&eb, ',');
			eb_str(&eb, base);
			eb_char(&eb, ',');
			eb_char(&eb, sign);
			EB_LIT(&eb, ",+,=[");
			eb_int(&eb, size);
			eb_char(&eb, ']');
		}
	} break;
	case ARM64_INS_LDP: // ldp x29, x30, [sp], 0x10
	{
		int disp = (int)MEMDISP64(2);
		char sign = disp >= 0 ? '+' : '-';
		ut64 abs = disp >= 0 ? MEMDISP64(2) : -MEMDISP64(2);
		int size = REGSIZE64(0);
		const char *base = MEMBASE64(2);
		const char *r0 = REG64(0);
		const char *r1 = REG64(1);
		eb_reset(&eb);
		// Pre-index case
		// x2,x8,32,+,=[8],x3,x8,32,+,8,+,=[8]
		if (ISPREINDEX64()) {
			// "ldp x0, x1, [x8, -0x10]!"
			// 16,x8,-=,x8,[8],x0,=,x8,8,+,[8],x1,=
			eb_s64(&eb, (st64)abs);
			eb_char(&eb, ',');
			eb_str(&eb, base);
			eb_char(&eb, ',');
			eb_char(&eb, sign);
			EB_LIT(&eb, "=,");
			eb_str(&eb, base);
			EB_LIT(&eb, ",[");
			eb_int(&eb, size);
			EB_LIT(&eb, "],");
			eb_str(&eb, r0);
			EB_LIT(&eb, ",=,");
			eb_int(&eb, size);
			eb_char(&eb, ',');
			eb_str(&eb, base);
			EB_LIT(&eb, ",+,[");
			eb_int(&eb, size);
			EB_LIT(&eb, "],");
			eb_str(&eb, r1);
			EB_LIT(&eb, ",=");
			// Post-index case
		} else if (ISPOSTINDEX64()) {
#if CS_NEXT_VERSION < 6
			int val = IMM64(3);
#else
			int val = MEMDISP64(2);
#endif
			sign = val >= 0 ? '+' : '-';
			abs = val >= 0 ? val : -val;
			// ldp x4, x5, [x8], -0x10
			// x8,[8],x4,=,x8,8,+,[8],x5,=,16,x8,+=
			eb_str(&eb, base);
			EB_LIT(&eb, ",[");
			eb_int(&eb, size);
			EB_LIT(&eb, "],");
			eb_str(&eb, r0);
			EB_LIT(&eb, ",=,");
			eb_str(&eb, base);
			eb_char(&eb, ',');
			eb_int(&eb, size);
			EB_LIT(&eb, ",+,[");
			eb_int(&eb, size);
			EB_LIT(&eb, "],");
			eb_str(&eb, r1);
			EB_LIT(&eb, ",=,");
			eb_s64(&eb, (st64)abs);
			eb_char(&eb, ',');
			eb_str(&eb, base);
			eb_char(&eb, ',');
			eb_char(&eb, sign);
			eb_char(&eb, '=');
		} else {
			eb_s64(&eb, (st64)abs);
			eb_char(&eb, ',');
			eb_str(&eb, base);
			eb_char(&eb, ',');
			eb_char(&eb, sign);
			EB_LIT(&eb, ",[");
			eb_int(&eb, size);
			EB_LIT(&eb, "],");
			eb_str(&eb, r0);
			EB_LIT(&eb, ",=,");
			eb_int(&eb, size);
			eb_char(&eb, ',');
			eb_s64(&eb, (st64)abs);
			eb_char(&eb, ',');
			eb_str(&eb, base);
			eb_char(&eb, ',');
			eb_char(&eb, sign);
			EB_LIT(&eb, ",+,[");
			eb_int(&eb, size);
			EB_LIT(&eb, "],");
			eb_str(&eb, r1);
			EB_LIT(&eb, ",=");
		}
	} break;
	case ARM64_INS_ADRP:
		eb_reset(&eb);
		eb_s64(&eb, (st64)IMM64(1));
		eb_char(&eb, ',');
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
	case ARM64_INS_MOV:
		eb_reset(&eb);
		if (ISREG64(1)) {
			eb_str(&eb, REG64(1));
		} else {
			eb_s64(&eb, (st64)IMM64(1));
		}
		eb_char(&eb, ',');
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
	case ARM64_INS_EXTR:
		// from VEX
		/*
			01 | t0 = GET:I64(x4)
			02 | t1 = GET:I64(x0)
			03 | t4 = Shr64(t1,0x20)
			04 | t5 = Shl64(t0,0x20)
			05 | t3 = Or64(t5,t4)
			06 | PUT(x4) = t3
		*/
		eb_reset(&eb);
		eb_s64(&eb, (st64)IMM64(3));
		eb_char(&eb, ',');
		eb_str(&eb, REG64(2));
		EB_LIT(&eb, ",>>,");
		eb_s64(&eb, (st64)IMM64(3));
		eb_char(&eb, ',');
		eb_str(&eb, REG64(1));
		EB_LIT(&eb, ",<<,|,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
	case ARM64_INS_RBIT:
		// this expression reverses the bits. it does. do not scroll right.
		// Derived from VEX
		eb_reset(&eb);
		rz_strbuf_setf(&op->esil, "0xffffffff00000000,0x20,0xffff0000ffff0000,0x10,0xff00ff00ff00ff00,0x8,0xf0f0f0f0f0f0f0f0,0x4,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,<<,&,0x4,0xf0f0f0f0f0f0f0f0,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,&,>>,|,<<,&,0x8,0xff00ff00ff00ff00,0xf0f0f0f0f0f0f0f0,0x4,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,<<,&,0x4,0xf0f0f0f0f0f0f0f0,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,&,>>,|,&,>>,|,<<,&,0x10,0xffff0000ffff0000,0xff00ff00ff00ff00,0x8,0xf0f0f0f0f0f0f0f0,0x4,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,<<,&,0x4,0xf0f0f0f0f0f0f0f0,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,&,>>,|,<<,&,0x8,0xff00ff00ff00ff00,0xf0f0f0f0f0f0f0f0,0x4,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,<<,&,0x4,0xf0f0f0f0f0f0f0f0,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,&,>>,|,&,>>,|,&,>>,|,<<,&,0x20,0xffffffff00000000,0xffff0000ffff0000,0x10,0xff00ff00ff00ff00,0x8,0xf0f0f0f0f0f0f0f0,0x4,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,<<,&,0x4,0xf0f0f0f0f0f0f0f0,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,&,>>,|,<<,&,0x8,0xff00ff00ff00ff00,0xf0f0f0f0f0f0f0f0,0x4,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,<<,&,0x4,0xf0f0f0f0f0f0f0f0,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,&,>>,|,&,>>,|,<<,&,0x10,0xffff0000ffff0000,0xff00ff00ff00ff00,0x8,0xf0f0f0f0f0f0f0f0,0x4,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,<<,&,0x4,0xf0f0f0f0f0f0f0f0,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,&,>>,|,<<,&,0x8,0xff00ff00ff00ff00,0xf0f0f0f0f0f0f0f0,0x4,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,<<,&,0x4,0xf0f0f0f0f0f0f0f0,0xcccccccccccccccc,0x2,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,<<,&,0x2,0xcccccccccccccccc,0xaaaaaaaaaaaaaaaa,0x1,%1$s,<<,&,0x1,0xaaaaaaaaaaaaaaaa,%1$s,&,>>,|,&,>>,|,&,>>,|,&,>>,|,&,>>,|,&,>>,|,%2$s,=",
			REG64(1), REG64(0));
		eb.spilled = true;
		break;
#if CS_NEXT_VERSION < 6
	case ARM64_INS_MVN:
#endif
	case ARM64_INS_MOVN:
		eb_reset(&eb);
		if (ISREG64(1)) {
			eb_int(&eb, LSHIFT2_64(1));
			eb_char(&eb, ',');
			eb_str(&eb, REG64(1));
			EB_LIT(&eb, ",-1,^,<<,");
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",=");
		} else {
			eb_int(&eb, LSHIFT2_64(1));
			eb_char(&eb, ',');
			eb_s64(&eb, (st64)IMM64(1));
			EB_LIT(&eb, ",<<,-1,^,");
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",=");
		}
		break;
	case ARM64_INS_MOVK: // movk w8, 0x1290
	{
		ut64 shift = LSHIFT2_64(1);
		if (shift > 48) {
			shift = 48;
		}
		ut64 shifted_imm = IMM64(1) << shift;
		ut64 mask = ~(0xffffULL << shift);
		const char *r0 = REG64(0);

		eb_reset(&eb);
		EB_LIT(&eb, "0x");
		eb_x64(&eb, mask);
		eb_char(&eb, ',');
		eb_str(&eb, r0);
		EB_LIT(&eb, ",&,");
		eb_u64(&eb, shifted_imm);
		EB_LIT(&eb, ",|,");
		eb_str(&eb, r0);
		EB_LIT(&eb, ",=");

		break;
	}
	case ARM64_INS_MOVZ:
		eb_reset(&eb);
		eb_u64(&eb, IMM64(1) << LSHIFT2_64(1));
		eb_char(&eb, ',');
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
	/* ASR, SXTB, SXTH and SXTW are alias for SBFM */
	case ARM64_INS_ASR: {
		// OPCALL(">>>>");
		const char *r0 = REG64(0);
		const char *r1 = REG64(1);
		const int size = REGSIZE64(0) * 8;

		if (ISREG64(2)) {
			if (LSHIFT2_64(2)) {
				SHIFTED_REG64_APPEND(&eb, 2);
				eb_char(&eb, ',');
				eb_int(&eb, size);
				EB_LIT(&eb, ",%,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",>>>>,");
				eb_str(&eb, r0);
				EB_LIT(&eb, ",=");
			} else {
				const char *r2 = REG64(2);
				eb_reset(&eb);
				eb_int(&eb, size);
				eb_char(&eb, ',');
				eb_str(&eb, r2);
				EB_LIT(&eb, ",%,");
				eb_str(&eb, r1);
				EB_LIT(&eb, ",>>>>,");
				eb_str(&eb, r0);
				EB_LIT(&eb, ",=");
			}
		} else {
			ut64 i2 = IMM64(2);
			eb_reset(&eb);
			eb_s64(&eb, (st64)(i2 % (ut64)size));
			eb_char(&eb, ',');
			eb_str(&eb, r1);
			EB_LIT(&eb, ",>>>>,");
			eb_str(&eb, r0);
			EB_LIT(&eb, ",=");
		}
		break;
	}
	case ARM64_INS_SXTB:
		eb_reset(&eb);
		if (arm64_reg_width(REGID64(0)) == 32) {
			EB_LIT(&eb, "0xffffffff,8,0xff,");
			eb_str(&eb, REG64(1));
			EB_LIT(&eb, ",&,~,&,");
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",=");
		} else {
			EB_LIT(&eb, "8,0xff,");
			eb_str(&eb, REG64(1));
			EB_LIT(&eb, ",&,~,");
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",=");
		}
		break;
	case ARM64_INS_SXTH: /* halfword */
		eb_reset(&eb);
		if (arm64_reg_width(REGID64(0)) == 32) {
			EB_LIT(&eb, "0xffffffff,16,0xffff,");
			eb_str(&eb, REG64(1));
			EB_LIT(&eb, ",&,~,&,");
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",=");
		} else {
			EB_LIT(&eb, "16,0xffff,");
			eb_str(&eb, REG64(1));
			EB_LIT(&eb, ",&,~,");
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",=");
		}
		break;
	case ARM64_INS_SXTW: /* word */
		eb_reset(&eb);
		EB_LIT(&eb, "32,0xffffffff,");
		eb_str(&eb, REG64(1));
		EB_LIT(&eb, ",&,~,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
	case ARM64_INS_UXTB:
		eb_reset(&eb);
		eb_str(&eb, REG64(1));
		EB_LIT(&eb, ",0xff,&,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
	case ARM64_INS_UMULL:
		eb_reset(&eb);
		eb_str(&eb, REG64(1));
		eb_char(&eb, ',');
		eb_str(&eb, REG64(2));
		EB_LIT(&eb, ",*,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
	case ARM64_INS_UXTH:
		eb_reset(&eb);
		eb_str(&eb, REG64(1));
		EB_LIT(&eb, ",0xffff,&,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
	case ARM64_INS_RET:
		eb_reset(&eb);
		EB_LIT(&eb, "lr,pc,=");
		break;
	case ARM64_INS_ERET:
		eb_reset(&eb);
		EB_LIT(&eb, "lr,pc,=");
		break;
#if CS_NEXT_VERSION < 6
	case ARM64_INS_BFI: // bfi w8, w8, 2, 1
	case ARM64_INS_BFXIL: {
		if (OPCOUNT64() >= 3 && ISIMM64(3) && IMM64(3) > 0) {
			ut64 mask = rz_num_bitmask((ut8)IMM64(3));
			ut64 shift = IMM64(2);
			ut64 notmask = ~(mask << shift);
			const char *r0 = REG64(0);
			// notmask,dst,&,lsb,mask,src,&,<<,|,dst,=
			eb_reset(&eb);
			eb_u64(&eb, notmask);
			eb_char(&eb, ',');
			eb_str(&eb, r0);
			EB_LIT(&eb, ",&,");
			eb_u64(&eb, shift);
			eb_char(&eb, ',');
			eb_u64(&eb, mask);
			eb_char(&eb, ',');
			eb_str(&eb, REG64(1));
			EB_LIT(&eb, ",&,<<,|,");
			eb_str(&eb, r0);
			EB_LIT(&eb, ",=");
		}
		break;
	}
	case ARM64_INS_SBFIZ:
		if (IMM64(3) > 0 && IMM64(3) <= 64 - IMM64(2)) {
			eb_s64(&eb, (st64)IMM64(2));
			eb_char(&eb, ',');
			eb_s64(&eb, (st64)IMM64(3));
			eb_char(&eb, ',');
			eb_str(&eb, REG64(1));
			eb_char(&eb, ',');
			eb_u64(&eb, rz_num_bitmask((ut8)IMM64(3)));
			EB_LIT(&eb, ",&,~,<<,");
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",=");
		}
		break;
	case ARM64_INS_UBFIZ:
		if (IMM64(3) > 0 && IMM64(3) <= 64 - IMM64(2)) {
			eb_s64(&eb, (st64)IMM64(2));
			eb_char(&eb, ',');
			eb_str(&eb, REG64(1));
			eb_char(&eb, ',');
			eb_u64(&eb, rz_num_bitmask((ut8)IMM64(3)));
			EB_LIT(&eb, ",&,<<,");
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",=");
		}
		break;
	case ARM64_INS_SBFX:
		if (IMM64(3) > 0 && IMM64(3) <= 64 - IMM64(2)) {
			eb_s64(&eb, (st64)IMM64(3));
			eb_char(&eb, ',');
			eb_s64(&eb, (st64)IMM64(2));
			eb_char(&eb, ',');
			eb_str(&eb, REG64(1));
			eb_char(&eb, ',');
			eb_s64(&eb, (st64)IMM64(2));
			eb_char(&eb, ',');
			eb_u64(&eb, rz_num_bitmask((ut8)IMM64(3)));
			EB_LIT(&eb, ",<<,&,>>,~,");
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",=");
		}
		break;
	case ARM64_INS_UBFX:
		if (IMM64(3) > 0 && IMM64(3) <= 64 - IMM64(2)) {
			eb_s64(&eb, (st64)IMM64(2));
			eb_char(&eb, ',');
			eb_str(&eb, REG64(1));
			eb_char(&eb, ',');
			eb_s64(&eb, (st64)IMM64(2));
			eb_char(&eb, ',');
			eb_u64(&eb, rz_num_bitmask((ut8)IMM64(3)));
			EB_LIT(&eb, ",<<,&,>>,");
			eb_str(&eb, REG64(0));
			EB_LIT(&eb, ",=");
		}
		break;
#else
	case AARCH64_INS_BFM:
		bfm(&eb, handle, insn);
		break;
	case AARCH64_INS_UBFM:
	case AARCH64_INS_SBFM:
		subfm(&eb, handle, insn);
		break;
#endif
	case ARM64_INS_NEG:
#if CS_NEXT_VERSION < 6
	case ARM64_INS_NEGS:
#endif
		if (LSHIFT2_64(1)) {
			SHIFTED_REG64_APPEND(&eb, 1);
		} else {
			eb_str(&eb, REG64(1));
		}
		EB_LIT(&eb, ",0,-,");
		eb_str(&eb, REG64(0));
		EB_LIT(&eb, ",=");
		break;
	case ARM64_INS_SVC:
		eb_reset(&eb);
		eb_u64(&eb, IMM64(0));
		EB_LIT(&eb, ",$");
		break;
	}

	if (postfix[0]) {
		eb_str(&eb, postfix);
	}
	eb_finish(&eb);

	return 0;
}
