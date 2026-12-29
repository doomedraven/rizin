// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_parse.h>
#include <rz_util.h>
#include <limits.h>
#include "minunit.h"

// Mimic rz_print_colorize_asm_str(): wrap a single token in its own truecolor
// SGR escape, exactly as the disassembler does before the operand is handed to
// rz_parse_filter(). A demangled C++ symbol tokenizes into dozens of such
// tokens, so the colorized operand balloons well past the fixed operand buffer.
static void append_colored_token(RzStrBuf *sb, const char *tok) {
	rz_strbuf_appendf(sb, "\x1b[38;2;204;204;204m%s\x1b[0m", tok);
}

// Return true if `s` (scanned up to `max` bytes, stopping at NUL) contains a CSI
// escape "\x1b[" whose parameter/intermediate bytes are not followed by a final
// byte (0x40-0x7e), i.e. a truncated/garbled escape. Emitting such a fragment is
// what made the terminal answer with a Device-Attributes reply in issue #3831.
static bool has_unterminated_csi(const char *s, size_t max) {
	for (size_t i = 0; i < max && s[i]; i++) {
		if ((unsigned char)s[i] != 0x1b) {
			continue;
		}
		if (i + 1 >= max || s[i + 1] != '[') {
			return true; // lone/unknown ESC
		}
		size_t j = i + 2;
		// CSI parameter (0x30-0x3f) and intermediate (0x20-0x2f) bytes
		while (j < max && s[j] && (unsigned char)s[j] >= 0x20 && (unsigned char)s[j] <= 0x3f) {
			j++;
		}
		if (j >= max || !s[j] || !((unsigned char)s[j] >= 0x40 && (unsigned char)s[j] <= 0x7e)) {
			return true; // no final byte before end -> truncated escape
		}
		i = j;
	}
	return false;
}

// Regression for https://github.com/rizinorg/rizin/issues/3831
// A colored operand longer than the destination buffer must be truncated
// without splitting an ANSI escape and must stay NUL-terminated inside the
// buffer. The plain strncpy() used before neither terminated the buffer (so the
// operand bled into the adjacent strsub[] buffer) nor respected escape
// boundaries (so the cut could land inside "\x1b[38;2;.." and, followed by the
// bled bytes, form a stray "\x1b[..c" Device-Attributes query).
bool test_rz_parse_filter_ansi_truncation_no_partial_escape(void) {
	RzParse *p = rz_parse_new();
	mu_assert_notnull(p, "rz_parse_new");
	// No analysis/flags are bound in this isolated test; keep the substitution
	// branches from consulting them so only the final copy path is exercised.
	p->minval = INT_MAX;

	const int len = 1024; // == sizeof(ds->str) in librz/core/disasm.c
	// 1020 filler bytes followed by a fresh color escape, so that the cut at
	// len-1 deterministically lands inside the "\x1b[38;2;.." parameters.
	RzStrBuf *sb = rz_strbuf_new("");
	for (int i = 0; i < 1020; i++) {
		rz_strbuf_append(sb, "A");
	}
	rz_strbuf_append(sb, "\x1b[38;2;204;204;204mTAIL\x1b[0m");
	char *data = rz_strbuf_drain(sb);
	mu_assert_true(strlen(data) > (size_t)len, "precondition: colored operand overflows the buffer");

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len); // no stale NUL, so a missing terminator is detectable

	rz_parse_filter(p, 0x1000, NULL, NULL, data, str, len, false);

	mu_assert_notnull(memchr(str, 0, len), "filtered string must be NUL-terminated within the buffer");
	mu_assert_false(has_unterminated_csi(str, len), "filtered string must not contain a partial ANSI escape");
	mu_assert_true(strlen(str) <= (size_t)(len - 1), "length stays within the buffer");
	mu_assert_memeq((const ut8 *)str, (const ut8 *)data, strlen(str), "result is a verbatim prefix of the input (no bleed)");

	free(str);
	free(data);
	rz_parse_free(p);
	mu_end;
}

// Same regression, driven by a realistic colorized libc++ demangled operand
// (the kind `pdf` produces with bin.demangle=true and truecolor).
bool test_rz_parse_filter_ansi_truncation_realistic_symbol(void) {
	RzParse *p = rz_parse_new();
	mu_assert_notnull(p, "rz_parse_new");
	p->minval = INT_MAX;

	const int len = 1024;
	static const char *toks[] = {
		"call", "  ", "std", "::", "__1", "::", "vector", "<", "std", "::",
		"__1", "::", "basic_string", "<", "char", ",", " ", "std", "::", "__1",
		"::", "char_traits", "<", "char", ">", ">", ">", "::", "method", "(",
		"std", "::", "__1", "::", "allocator", "<", "char", ">", ")"
	};
	RzStrBuf *sb = rz_strbuf_new("");
	while (rz_strbuf_length(sb) <= (size_t)(len + 64)) {
		for (size_t i = 0; i < RZ_ARRAY_SIZE(toks); i++) {
			append_colored_token(sb, toks[i]);
		}
	}
	char *data = rz_strbuf_drain(sb);
	mu_assert_true(strlen(data) > (size_t)len, "precondition: colored operand overflows the buffer");

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(p, 0x1000, NULL, NULL, data, str, len, false);

	mu_assert_notnull(memchr(str, 0, len), "filtered string must be NUL-terminated within the buffer");
	mu_assert_false(has_unterminated_csi(str, len), "filtered string must not contain a partial ANSI escape");
	mu_assert_memeq((const ut8 *)str, (const ut8 *)data, strlen(str), "result is a verbatim prefix of the input (no bleed)");

	free(str);
	free(data);
	rz_parse_free(p);
	mu_end;
}

// A colored operand that fits within the buffer must be copied through
// unchanged (and NUL-terminated): the fix must not alter the common case.
bool test_rz_parse_filter_ansi_short_passthrough(void) {
	RzParse *p = rz_parse_new();
	mu_assert_notnull(p, "rz_parse_new");
	p->minval = INT_MAX;

	const int len = 1024;
	RzStrBuf *sb = rz_strbuf_new("");
	append_colored_token(sb, "call");
	append_colored_token(sb, "  ");
	append_colored_token(sb, "sym.imp.puts");
	char *data = rz_strbuf_drain(sb);
	mu_assert_true(strlen(data) < (size_t)len, "precondition: colored operand fits in the buffer");

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(p, 0x1000, NULL, NULL, data, str, len, false);

	mu_assert_streq(str, data, "short colored operand must be copied unchanged");

	free(str);
	free(data);
	rz_parse_free(p);
	mu_end;
}

// Shared setup for the substitution tests: a parser bound to a real (x86)
// analysis and a flag space holding one flag at 0x8000 whose name contains a
// dot (so filter()'s isvalidflag() accepts it).
typedef struct {
	RzAnalysis *analysis;
	RzFlag *flags;
	RzParse *p;
} FilterSubstCtx;

static bool filter_subst_ctx_init(FilterSubstCtx *ctx) {
	ctx->analysis = rz_analysis_new(NULL);
	ctx->flags = rz_flag_new();
	ctx->p = rz_parse_new();
	if (!ctx->analysis || !ctx->flags || !ctx->p) {
		return false;
	}
	rz_analysis_use(ctx->analysis, "x86");
	rz_analysis_set_bits(ctx->analysis, 64);
	rz_analysis_bind(ctx->analysis, &ctx->p->analb);
	ctx->p->flag_get = rz_flag_get_i;
	ctx->p->minval = 0x100;
	rz_parse_use(ctx->p, "x86.pseudo");
	mu_assert_notnull(rz_flag_set(ctx->flags, "loc.sub_8000", 0x8000, 1),
		"set flag at 0x8000");
	return true;
}

static void filter_subst_ctx_fini(FilterSubstCtx *ctx) {
	rz_parse_free(ctx->p);
	rz_flag_free(ctx->flags);
	rz_analysis_free(ctx->analysis);
}

// A genuine standalone number in a colored operand must still be substituted
// with the flag at that address (positive control: the identifier-exclusion
// rule must not disable ansi-mode number matching altogether).
bool test_rz_parse_filter_ansi_number_substituted(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	const int len = 1024;
	RzStrBuf *sb = rz_strbuf_new("");
	append_colored_token(sb, "mov");
	append_colored_token(sb, " ");
	append_colored_token(sb, "eax");
	append_colored_token(sb, ", ");
	append_colored_token(sb, "0x8000");
	char *data = rz_strbuf_drain(sb);

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(ctx.p, 0x1000, ctx.flags, NULL, data, str, len, false);

	mu_assert_notnull(strstr(str, "loc.sub_8000"),
		"standalone colored number 0x8000 must be substituted with the flag name");

	free(str);
	free(data);
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

// The default stack-variable naming scheme produces identifiers like
// "var_78h" or "arg_10h" whose hex-offset tail ("78h") is NOT a numeric
// literal. When the disassembler colorizes such an operand, each of "var",
// "_" and "78h" becomes its own SGR-wrapped segment, so "78h" directly
// follows an escape sequence. Picking it up as a number would both evaluate a
// name fragment (potentially substituting a flag in the middle of the
// identifier) and trigger RzNum's deprecated trailing-'h' suffix warning on
// every colored disassembly line. The hex tail must stay untouched.
bool test_rz_parse_filter_ansi_varname_hex_tail_not_number(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	const int len = 1024;
	RzStrBuf *sb = rz_strbuf_new("");
	append_colored_token(sb, "lea");
	append_colored_token(sb, "   ");
	append_colored_token(sb, "rax");
	append_colored_token(sb, ", ");
	append_colored_token(sb, "qword");
	append_colored_token(sb, " [");
	append_colored_token(sb, "var");
	append_colored_token(sb, "_");
	append_colored_token(sb, "8000h");
	append_colored_token(sb, "]");
	char *data = rz_strbuf_drain(sb);

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(ctx.p, 0x1000, ctx.flags, NULL, data, str, len, false);

	mu_assert_streq(str, data,
		"hex-offset tail of a colored stack var name must not be treated as a number");

	free(str);
	free(data);
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

// Same as above, but for the uncolorized operand: the plain-text regex has
// always excluded numbers preceded by '\w' (see issue #4238), so the var name
// must pass through untouched here as well.
bool test_rz_parse_filter_plain_varname_hex_tail_not_number(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	const int len = 1024;
	char *data = rz_str_dup("lea   rax, qword [var_8000h]");

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(ctx.p, 0x1000, ctx.flags, NULL, data, str, len, false);

	mu_assert_streq(str, data,
		"hex-offset tail of a plain stack var name must not be treated as a number");

	free(str);
	free(data);
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

bool test_rz_parse_filter_maxflagnamelen_lea_no_oob(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	const char *long_name = "sym.very_long_namespace::inner::leaf";
	mu_assert_notnull(rz_flag_set(ctx.flags, long_name, 0x9000, 1),
		"set long flag at 0x9000");
	ctx.p->subrel = true;
	ctx.p->subrel_addr = 0x9000;
	ctx.p->maxflagnamelen = 16;

	char *data = rz_str_dup("lea rax, qword [0x9000]");
	const int len = 40;
	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(ctx.p, 0x1000, ctx.flags, NULL, data, str, len, false);
	mu_assert_streq(str, "lea rax, qword (cxx)::leaf",
		"shortened lea flag strips brackets using actual shortened length");

	free(str);
	free(data);
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

bool test_rz_parse_filter_lea_truncated_output_no_oob(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	const char *long_name = "sym.very_long_namespace_symbol_without_delimiters";
	mu_assert_notnull(rz_flag_set(ctx.flags, long_name, 0x9000, 1),
		"set long flag at 0x9000");
	ctx.p->subrel = true;
	ctx.p->subrel_addr = 0x9000;

	char *data = rz_str_dup("lea rax, qword [0x9000]");
	const int len = 24;
	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(ctx.p, 0x1000, ctx.flags, NULL, data, str, len, false);
	mu_assert_eq(strlen(str), (size_t)(len - 1),
		"truncated lea output stays bounded within buffer");

	free(str);
	free(data);
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

static void run_filter_case(FilterSubstCtx *ctx, const char *input, char *out, int out_len) {
	char *data = rz_str_dup(input);
	memset(out, 0xff, out_len);
	rz_parse_filter(ctx->p, 0x1000, ctx->flags, NULL, data, out, out_len, false);
	free(data);
}

bool test_rz_parse_filter_find_next_number_edges(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	char out[1024];

	// Plain: leading number at index 0, hex, decimal (32768 == 0x8000), and after operator
	run_filter_case(&ctx, "0x8000", out, sizeof(out));
	mu_assert_streq(out, "loc.sub_8000", "plain leading hex substituted");

	run_filter_case(&ctx, "mov eax, 32768", out, sizeof(out));
	mu_assert_streq(out, "mov eax, loc.sub_8000", "plain decimal substituted");

	run_filter_case(&ctx, "mov eax, [rax+0x8000]", out, sizeof(out));
	mu_assert_streq(out, "mov eax, [rax+loc.sub_8000]", "plain number after + substituted");

	// Plain exclusions: '.', '*', '\w'
	run_filter_case(&ctx, "jmp case.0x8000.32768", out, sizeof(out));
	mu_assert_streq(out, "jmp case.0x8000.32768", "plain case.<addr>.<num> untouched");

	run_filter_case(&ctx, "mov eax, [eax*32768]", out, sizeof(out));
	mu_assert_streq(out, "mov eax, [eax*32768]", "plain number after * untouched");

	run_filter_case(&ctx, "mov eax, foo0x8000", out, sizeof(out));
	mu_assert_streq(out, "mov eax, foo0x8000", "plain number after word char untouched");

	// ANSI: leading SGR at start of string and multiple consecutive SGRs
	run_filter_case(&ctx, "\x1b[33m0x8000\x1b[0m", out, sizeof(out));
	mu_assert_streq(out, "\x1b[33mloc.sub_8000\x1b[0m", "ansi leading number substituted");

	run_filter_case(&ctx, " \x1b[0m\x1b[33m0x8000\x1b[0m", out, sizeof(out));
	mu_assert_streq(out, " \x1b[0m\x1b[33mloc.sub_8000\x1b[0m", "ansi multi-SGR number substituted");

	run_filter_case(&ctx, " \x1b[m0x8000\x1b[0m", out, sizeof(out));
	mu_assert_streq(out, " \x1b[mloc.sub_8000\x1b[0m", "ansi empty-param SGR number substituted");

	// ANSI exclusions: '.', '*', lone ESC, broken CSI ending in word char vs ';'
	run_filter_case(&ctx, "case.\x1b[0m\x1b[33m0x8000\x1b[0m", out, sizeof(out));
	mu_assert_streq(out, "case.\x1b[0m\x1b[33m0x8000\x1b[0m", "ansi dot-prefixed number untouched");

	run_filter_case(&ctx, "eax*\x1b[33m32768\x1b[0m", out, sizeof(out));
	mu_assert_streq(out, "eax*\x1b[33m32768\x1b[0m", "ansi star-prefixed number untouched");

	run_filter_case(&ctx, "\x1b\x1b[33m0x8000\x1b[0m", out, sizeof(out));
	mu_assert_streq(out, "\x1b\x1b[33m0x8000\x1b[0m", "ansi ESC-prefixed number untouched");

	run_filter_case(&ctx, "\x1b[33\x1b[0m0x8000\x1b[0m", out, sizeof(out));
	mu_assert_streq(out, "\x1b[33\x1b[0m0x8000\x1b[0m", "ansi broken CSI ending in digit untouched");

	run_filter_case(&ctx, "\x1b[33;\x1b[0m0x8000\x1b[0m", out, sizeof(out));
	mu_assert_streq(out, "\x1b[33;\x1b[0mloc.sub_8000\x1b[0m", "ansi broken CSI ending in semicolon substituted");

	// ANSI present elsewhere, uncolored number must not match in ANSI mode
	run_filter_case(&ctx, "\x1b[32mmov\x1b[0m eax, 0x8000", out, sizeof(out));
	mu_assert_streq(out, "\x1b[32mmov\x1b[0m eax, 0x8000", "uncolored number in ansi string untouched");

	filter_subst_ctx_fini(&ctx);
	mu_end;
}

bool test_rz_parse_filter_is_lea_edges(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");
	mu_assert_notnull(rz_flag_set(ctx.flags, "loc.lea_9000", 0x9000, 1), "set flag at 0x9000");
	ctx.p->subrel = true;
	ctx.p->subrel_addr = 0x9000;

	char out[1024];

	// Plain lea (case-insensitive) strips brackets; non-lea keeps brackets
	run_filter_case(&ctx, "lea rax, [0x9000]", out, sizeof(out));
	mu_assert_streq(out, "lea rax, loc.lea_9000", "plain lea strips brackets");

	run_filter_case(&ctx, "LEA rax, [0x9000]", out, sizeof(out));
	mu_assert_streq(out, "LEA rax, loc.lea_9000", "plain uppercase LEA strips brackets");

	run_filter_case(&ctx, "mov rax, [0x9000]", out, sizeof(out));
	mu_assert_streq(out, "mov rax, [loc.lea_9000]", "plain mov keeps brackets");

	run_filter_case(&ctx, "lea ", out, sizeof(out));
	mu_assert_streq(out, "lea ", "short 'lea ' passthrough");

	// ANSI lea with 1, 2, 3 digits and mixed case strips brackets
	run_filter_case(&ctx, "\x1b[1mlea\x1b[0m rax, [\x1b[33m0x9000\x1b[0m]", out, sizeof(out));
	mu_assert_null(strstr(out, "[\x1b"), "ansi 1-digit lea strips brackets");
	mu_assert_notnull(strstr(out, "loc.lea_9000"), "ansi 1-digit lea substitutes flag");

	run_filter_case(&ctx, "\x1b[32mLEA\x1b[0m rax, [\x1b[33m0x9000\x1b[0m]", out, sizeof(out));
	mu_assert_null(strstr(out, "[\x1b"), "ansi 2-digit uppercase LEA strips brackets");

	run_filter_case(&ctx, "\x1b[123mLea\x1b[0m rax, [\x1b[33m0x9000\x1b[0m]", out, sizeof(out));
	mu_assert_null(strstr(out, "[\x1b"), "ansi 3-digit Lea strips brackets");

	// ANSI non-matches: 0 digits, 4 digits, trailing newline after reset, no trailing chars
	run_filter_case(&ctx, "\x1b[mlea\x1b[0m rax, [\x1b[33m0x9000\x1b[0m]", out, sizeof(out));
	mu_assert_notnull(strstr(out, "[\x1b[33mloc.lea_9000\x1b[0m]"), "ansi 0-digit SGR keeps brackets");

	run_filter_case(&ctx, "\x1b[1234mlea\x1b[0m rax, [\x1b[33m0x9000\x1b[0m]", out, sizeof(out));
	mu_assert_notnull(strstr(out, "[\x1b[33mloc.lea_9000\x1b[0m]"), "ansi 4-digit SGR keeps brackets");

	run_filter_case(&ctx, "\x1b[32mlea\x1b[0m\n[\x1b[33m0x9000\x1b[0m]", out, sizeof(out));
	mu_assert_notnull(strstr(out, "[\x1b[33mloc.lea_9000\x1b[0m]"), "ansi lea followed by newline keeps brackets");

	run_filter_case(&ctx, "\x1b[32mlea\x1b[0m", out, sizeof(out));
	mu_assert_streq(out, "\x1b[32mlea\x1b[0m", "ansi lea with no trailing chars passthrough");

	filter_subst_ctx_fini(&ctx);
	mu_end;
}

typedef struct {
	char last_reg[16];
	st64 last_addend;
	int calls;
	bool return_null;
} MockVarExprState;

static MockVarExprState g_mock_var_state;

static RZ_OWN char *mock_var_expr_for_reg_access(RzAnalysisFunction *fcn, ut64 addr, const char *reg, st64 reg_addend) {
	(void)fcn;
	(void)addr;
	g_mock_var_state.calls++;
	rz_str_ncpy(g_mock_var_state.last_reg, reg, sizeof(g_mock_var_state.last_reg));
	g_mock_var_state.last_addend = reg_addend;
	if (g_mock_var_state.return_null) {
		return NULL;
	}
	return rz_str_newf("v_%s_%" PFMT64d, reg, reg_addend);
}

static bool run_subvar_case(RzParse *p, RzAnalysisFunction *fcn, const char *input, char *out, int out_len) {
	memset(&g_mock_var_state, 0, sizeof(g_mock_var_state));
	RzAnalysisOp op = { 0 };
	op.addr = 0x1000;
	op.size = 4;
	char *data = rz_str_dup(input);
	out[0] = '\0';
	bool ok = rz_parse_subvar(p, fcn, &op, data, out, out_len);
	free(data);
	return ok;
}

bool test_rz_parse_subvar_x86(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	RzParse *p = rz_parse_new();
	mu_assert_notnull(analysis, "analysis");
	mu_assert_notnull(p, "parse");
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 64);
	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "fcn", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "fcn");
	mu_assert_true(rz_parse_use(p, "x86.pseudo"), "use x86.pseudo");
	p->var_expr_for_reg_access = mock_var_expr_for_reg_access;
	p->subrel = false;

	char out[256];

	// Intel hex & negative addend (localvar_only=false and true)
	p->localvar_only = false;
	mu_assert_true(run_subvar_case(p, fcn, "mov eax, dword [rbp - 0x42]", out, sizeof(out)), "x86 intel hex");
	mu_assert_eq(g_mock_var_state.calls, 1, "callback invoked once");
	mu_assert_streq(g_mock_var_state.last_reg, "rbp", "reg rbp");
	mu_assert_eq(g_mock_var_state.last_addend, -0x42, "addend -0x42");
	mu_assert_streq(out, "mov eax, dword [rbp - v_rbp_-66]", "intel output");

	p->localvar_only = true;
	mu_assert_true(run_subvar_case(p, fcn, "mov eax, dword [rbp - 0x42]", out, sizeof(out)), "x86 intel localvar_only");
	mu_assert_streq(out, "mov eax, dword [v_rbp_-66]", "intel localvar_only output");

	// Intel MASM trailing 'h' and uppercase
	p->localvar_only = false;
	mu_assert_true(run_subvar_case(p, fcn, "mov eax, dword [rbp + 1234h]", out, sizeof(out)), "x86 masm hex");
	mu_assert_eq(g_mock_var_state.last_addend, 0x1234, "masm addend 0x1234");
	mu_assert_streq(out, "mov eax, dword [rbp + v_rbp_4660]", "masm output");

	mu_assert_true(run_subvar_case(p, fcn, "mov eax, dword [RBP - 0X10H]", out, sizeof(out)), "x86 uppercase masm");
	mu_assert_streq(g_mock_var_state.last_reg, "RBP", "uppercase reg preserved");
	mu_assert_eq(g_mock_var_state.last_addend, -0x10, "uppercase addend -0x10");

	// Intel multiple signs: skips non-matching first sign (rax + rbp), matches rbp - 0x10
	mu_assert_true(run_subvar_case(p, fcn, "mov eax, [rax + rbp - 0x10]", out, sizeof(out)), "x86 multi sign");
	mu_assert_streq(g_mock_var_state.last_reg, "rbp", "multi sign reg rbp");
	mu_assert_eq(g_mock_var_state.last_addend, -0x10, "multi sign addend");
	mu_assert_streq(out, "mov eax, [rax + rbp - v_rbp_-16]", "multi sign output");

	// Intel negative lookahead / non-matches
	const char *intel_nomatch[] = {
		"mov eax, dword [rbp + edx]",
		"mov eax, [rbp + 0x]",
		"mov eax, [rbp + 0xh]",
		"mov eax, [rbp + 0x42g]",
		"mov eax, [rbp + 0x42_foo]",
		"mov eax, [rbp + 1234hh]",
		"mov eax, [rbp + rax]",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(intel_nomatch); i++) {
		mu_assert_true(run_subvar_case(p, fcn, intel_nomatch[i], out, sizeof(out)), "x86 intel nomatch rc");
		mu_assert_eq(g_mock_var_state.calls, 0, "x86 intel nomatch must not invoke callback");
		mu_assert_streq(out, intel_nomatch[i], "x86 intel nomatch unchanged");
	}

	// AT&T syntax (localvar_only=false and true)
	p->localvar_only = false;
	mu_assert_true(run_subvar_case(p, fcn, "mov -0x18(%rbp), %eax", out, sizeof(out)), "x86 att");
	mu_assert_streq(g_mock_var_state.last_reg, "rbp", "att reg");
	mu_assert_eq(g_mock_var_state.last_addend, -0x18, "att addend");
	mu_assert_streq(out, "mov v_rbp_-24(%rbp), %eax", "att output");

	p->localvar_only = true;
	mu_assert_true(run_subvar_case(p, fcn, "mov 0x10(%RSP), %eax", out, sizeof(out)), "x86 att localvar_only");
	mu_assert_streq(g_mock_var_state.last_reg, "RSP", "att uppercase reg");
	mu_assert_eq(g_mock_var_state.last_addend, 0x10, "att positive addend");
	mu_assert_streq(out, "mov v_RSP_16, %eax", "att localvar_only output");

	// AT&T non-matches
	const char *att_nomatch[] = {
		"mov (%rbp), %eax",
		"mov -0x(%rbp), %eax",
		"mov 0x10(%r1), %eax",
		"mov 0x10(%rax, %rbx), %eax",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(att_nomatch); i++) {
		mu_assert_true(run_subvar_case(p, fcn, att_nomatch[i], out, sizeof(out)), "x86 att nomatch rc");
		mu_assert_eq(g_mock_var_state.calls, 0, "x86 att nomatch must not invoke callback");
		mu_assert_streq(out, att_nomatch[i], "x86 att nomatch unchanged");
	}

	rz_parse_free(p);
	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_parse_subvar_arm(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	RzParse *p = rz_parse_new();
	mu_assert_notnull(analysis, "analysis");
	mu_assert_notnull(p, "parse");
	rz_analysis_use(analysis, "arm");
	rz_analysis_set_bits(analysis, 64);
	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "fcn", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "fcn");
	mu_assert_true(rz_parse_use(p, "arm.pseudo"), "use arm.pseudo");
	p->var_expr_for_reg_access = mock_var_expr_for_reg_access;
	p->subrel = false;

	char out[256];

	// Regular ARM/ARM64 syntax (2-char and 3-char regs)
	p->pseudo = false;
	p->localvar_only = false;
	mu_assert_true(run_subvar_case(p, fcn, "ldr r0, [fp, -0x42]", out, sizeof(out)), "arm regular");
	mu_assert_streq(g_mock_var_state.last_reg, "fp", "arm reg fp");
	mu_assert_eq(g_mock_var_state.last_addend, -0x42, "arm addend -0x42");
	mu_assert_streq(out, "ldr r0, [fp - v_fp_-66]", "arm regular output");

	p->localvar_only = true;
	mu_assert_true(run_subvar_case(p, fcn, "ldr x0, [x29, 0x10]", out, sizeof(out)), "arm64 regular");
	mu_assert_streq(g_mock_var_state.last_reg, "x29", "arm64 reg x29");
	mu_assert_eq(g_mock_var_state.last_addend, 0x10, "arm64 addend 0x10");
	mu_assert_streq(out, "ldr x0, [v_x29_16]", "arm64 localvar_only output");

	// Regular non-matches: unbracketed, missing space after comma, empty hex, trailing comma
	const char *arm_nomatch[] = {
		"add r4, sp, 8",
		"ldr r0, [fp,-0x42]",
		"ldr r0, [fp, 0x]",
		"ldr r0, [fp, 0x10, lsl 2]",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(arm_nomatch); i++) {
		mu_assert_true(run_subvar_case(p, fcn, arm_nomatch[i], out, sizeof(out)), "arm nomatch rc");
		mu_assert_eq(g_mock_var_state.calls, 0, "arm nomatch must not invoke callback");
		mu_assert_streq(out, arm_nomatch[i], "arm nomatch unchanged");
	}

	// Pseudo syntax
	p->pseudo = true;
	p->localvar_only = false;
	mu_assert_true(run_subvar_case(p, fcn, "r0 = [fp - 0x42]", out, sizeof(out)), "arm pseudo");
	mu_assert_streq(g_mock_var_state.last_reg, "fp", "arm pseudo reg");
	mu_assert_eq(g_mock_var_state.last_addend, -0x42, "arm pseudo addend");
	mu_assert_streq(out, "r0 = [fp - v_fp_-66]", "arm pseudo output");

	mu_assert_true(run_subvar_case(p, fcn, "r0 = [x29 - -0x10]", out, sizeof(out)), "arm pseudo double minus");
	mu_assert_streq(g_mock_var_state.last_reg, "x29", "arm pseudo reg x29");
	mu_assert_eq(g_mock_var_state.last_addend, 0x10, "arm pseudo double minus -> +0x10");
	mu_assert_streq(out, "r0 = [x29 + v_x29_16]", "arm pseudo double minus output");

	rz_parse_free(p);
	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_parse_subvar_mips(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	RzParse *p = rz_parse_new();
	mu_assert_notnull(analysis, "analysis");
	mu_assert_notnull(p, "parse");
	rz_analysis_use(analysis, "mips");
	rz_analysis_set_bits(analysis, 32);
	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "fcn", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "fcn");
	mu_assert_true(rz_parse_use(p, "mips.pseudo"), "use mips.pseudo");
	p->var_expr_for_reg_access = mock_var_expr_for_reg_access;

	char out[256];

	// Regular MIPS syntax
	p->pseudo = false;
	p->localvar_only = false;
	mu_assert_true(run_subvar_case(p, fcn, "lw v0, -0x18(fp)", out, sizeof(out)), "mips regular");
	mu_assert_streq(g_mock_var_state.last_reg, "fp", "mips reg fp");
	mu_assert_eq(g_mock_var_state.last_addend, -0x18, "mips addend -0x18");
	mu_assert_streq(out, "lw v0, v_fp_-24(fp)", "mips regular output");

	p->localvar_only = true;
	mu_assert_true(run_subvar_case(p, fcn, "sw a0, 0x10(sp)", out, sizeof(out)), "mips localvar_only");
	mu_assert_streq(g_mock_var_state.last_reg, "sp", "mips reg sp");
	mu_assert_eq(g_mock_var_state.last_addend, 0x10, "mips addend 0x10");
	mu_assert_streq(out, "sw a0, (v_sp_16)", "mips localvar_only output");

	// Regular non-matches
	const char *mips_nomatch[] = {
		"lw v0, 0x(fp)",
		"lw v0, (fp)",
		"lw v0, 0x10(s10)",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(mips_nomatch); i++) {
		mu_assert_true(run_subvar_case(p, fcn, mips_nomatch[i], out, sizeof(out)), "mips nomatch rc");
		mu_assert_eq(g_mock_var_state.calls, 0, "mips nomatch must not invoke callback");
		mu_assert_streq(out, mips_nomatch[i], "mips nomatch unchanged");
	}

	// Pseudo MIPS syntax
	p->pseudo = true;
	p->localvar_only = false;
	mu_assert_true(run_subvar_case(p, fcn, "v0 = word [fp - 0x42]", out, sizeof(out)), "mips pseudo");
	mu_assert_streq(g_mock_var_state.last_reg, "fp", "mips pseudo reg");
	mu_assert_eq(g_mock_var_state.last_addend, -0x42, "mips pseudo addend");
	mu_assert_streq(out, "v0 = word [fp - v_fp_-66]", "mips pseudo output");

	mu_assert_true(run_subvar_case(p, fcn, "v0 = word [sp + 10h]", out, sizeof(out)), "mips pseudo trailing h");
	mu_assert_streq(g_mock_var_state.last_reg, "sp", "mips pseudo trailing h reg");
	mu_assert_eq(g_mock_var_state.last_addend, 10, "mips pseudo trailing h strtoll base 0");
	mu_assert_streq(out, "v0 = word [sp + v_sp_10]", "mips pseudo trailing h output");

	// Callback returning NULL leaves string unchanged
	g_mock_var_state.return_null = true;
	RzAnalysisOp op = { 0 };
	op.addr = 0x1000;
	op.size = 4;
	char *null_data = rz_str_dup("v0 = word [fp - 0x42]");
	mu_assert_true(rz_parse_subvar(p, fcn, &op, null_data, out, sizeof(out)), "mips null varstr rc");
	mu_assert_streq(out, "v0 = word [fp - 0x42]", "mips null varstr unchanged");
	free(null_data);
	g_mock_var_state.return_null = false;

	// Backtrack parity: (0x)?[0-9a-f]+h? without lookahead matches "0" on "fp + 0x"
	p->localvar_only = true;
	mu_assert_true(run_subvar_case(p, fcn, "v0 = word [fp + 0x]", out, sizeof(out)), "mips pseudo 0x backtrack");
	mu_assert_eq(g_mock_var_state.calls, 1, "mips pseudo 0x backtrack invokes callback");
	mu_assert_eq(g_mock_var_state.last_addend, 0, "mips pseudo 0x backtrack addend 0");
	mu_assert_streq(out, "v0 = word [v_fp_0x]", "mips pseudo 0x backtrack preserves trailing x");

	rz_parse_free(p);
	rz_analysis_free(analysis);
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_parse_filter_ansi_truncation_no_partial_escape);
	mu_run_test(test_rz_parse_filter_ansi_truncation_realistic_symbol);
	mu_run_test(test_rz_parse_filter_ansi_short_passthrough);
	mu_run_test(test_rz_parse_filter_ansi_number_substituted);
	mu_run_test(test_rz_parse_filter_ansi_varname_hex_tail_not_number);
	mu_run_test(test_rz_parse_filter_plain_varname_hex_tail_not_number);
	mu_run_test(test_rz_parse_filter_maxflagnamelen_lea_no_oob);
	mu_run_test(test_rz_parse_filter_lea_truncated_output_no_oob);
	mu_run_test(test_rz_parse_filter_find_next_number_edges);
	mu_run_test(test_rz_parse_filter_is_lea_edges);
	mu_run_test(test_rz_parse_subvar_x86);
	mu_run_test(test_rz_parse_subvar_arm);
	mu_run_test(test_rz_parse_subvar_mips);
	return tests_passed != tests_run;
}

mu_main(all_tests)
