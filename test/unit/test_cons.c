// SPDX-FileCopyrightText: 2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2026 Maijin <maijin21@gmail.com>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cons.h>
#if __UNIX__ && !EMSCRIPTEN
#include <unistd.h>
#endif
#include "minunit.h"

bool test_rz_cons() {
	// NOTE: not initializing a value here results in UB
	ut8 r = 0, g = 0, b = 0, a = 0;

	rz_cons_rgb_init();

	// all these strdup are for asan/valgrind to have some exact bounds to work with

	char *foo = strdup("___"); // should crash in asan mode
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);

	mu_assert_eq(r, 0, "red color");
	mu_assert_eq(g, 0, "green color");
	mu_assert_eq(b, 0, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	// old school
	foo = strdup("\x1b[32mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 0, "red color");
	mu_assert_eq(g, 127, "green color");
	mu_assert_eq(b, 0, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	foo = strdup("[32mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 0, "red color");
	mu_assert_eq(g, 127, "green color");
	mu_assert_eq(b, 0, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	foo = strdup("32mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 0, "red color");
	mu_assert_eq(g, 127, "green color");
	mu_assert_eq(b, 0, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	// 256
	foo = strdup("\x1b[38;5;213mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 255, "red color");
	mu_assert_eq(g, 135, "green color");
	mu_assert_eq(b, 255, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	foo = strdup("[38;5;213mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 255, "red color");
	mu_assert_eq(g, 135, "green color");
	mu_assert_eq(b, 255, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	foo = strdup("38;5;213mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 255, "red color");
	mu_assert_eq(g, 135, "green color");
	mu_assert_eq(b, 255, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	// 24 bit
	foo = strdup("\x1b[38;2;42;13;37mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 42, "red color");
	mu_assert_eq(g, 13, "green color");
	mu_assert_eq(b, 37, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	foo = strdup("[38;2;42;13;37mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 42, "red color");
	mu_assert_eq(g, 13, "green color");
	mu_assert_eq(b, 37, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	foo = strdup("38;2;42;13;37mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 42, "red color");
	mu_assert_eq(g, 13, "green color");
	mu_assert_eq(b, 37, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	// no over-read
	foo = strdup("38;2");
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);

	foo = strdup("38;5");
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);

	foo = strdup("3");
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);

	mu_end;
}

bool test_cons_justify(void) {
	RzCons *cons = rz_cons_new();
	rz_cons_reset(cons);
	rz_cons_strcat_justify(cons, "Line1\nLine2", 2, '|');
	const char *buf = rz_cons_get_buffer(cons);
	const char *expected = "  | Line1\nLine2";

	mu_assert_streq(buf, expected, "Justify multiple lines");

	rz_cons_reset(cons);
	rz_cons_strcat_justify(cons, "A", 2, '|');
	buf = rz_cons_get_buffer(cons);
	mu_assert_streq(buf, "A", "Justify single char");

	rz_cons_free(cons);
	mu_end;
}

bool test_cons_at(void) {
	RzCons *cons = rz_cons_new();
	rz_cons_reset(cons);
	rz_cons_strcat_at(cons, "Hello", 2, 0, 10, 1);
	const char *buf = rz_cons_get_buffer(cons);
	mu_assert_true(strstr(buf, "Hello") != NULL, "Buffer contains Hello");
	rz_cons_free(cons);
	mu_end;
}

bool test_cons_misc(void) {
	RzCons *cons = rz_cons_new();

	rz_interrupt_break_push(cons->intr, NULL, NULL);
	mu_assert_false(rz_interrupt_is_breaked(cons->intr), "Not breaked initially");
	rz_interrupt_break_pop(cons->intr);

#if __UNIX__
	// Test UTF-8 detection via environment
	const char *env_vars[] = { "LC_ALL", "LC_CTYPE", "LANG" };
	char *old_envs[3];
	for (int i = 0; i < 3; i++) {
		old_envs[i] = rz_sys_getenv(env_vars[i]);
		rz_sys_setenv(env_vars[i], NULL);
	}

	rz_sys_setenv("LANG", "en_US.UTF-8");
	mu_assert_true(rz_cons_is_utf8(), "UTF-8 detected with LANG=en_US.UTF-8");

	rz_sys_setenv("LANG", "C");
	mu_assert_false(rz_cons_is_utf8(), "UTF-8 NOT detected with LANG=C");

	for (int i = 0; i < 3; i++) {
		rz_sys_setenv(env_vars[i], old_envs[i]);
		free(old_envs[i]);
	}
#endif

	// Interactive check
	mu_assert_false(rz_cons_is_interactive(cons), "Unit tests should not be interactive by default");
	rz_cons_set_interactive(cons, true);
	mu_assert_true(rz_cons_is_interactive(cons), "Manually set interactive to true");
	rz_cons_set_interactive(cons, false);
	mu_assert_false(rz_cons_is_interactive(cons), "Manually set interactive to false");

	rz_cons_free(cons);
	mu_end;
}

bool test_cons_highlight(void) {
	RzCons *cons = rz_cons_new();

	rz_cons_reset(cons);
	rz_cons_strcat(cons, "foo bar");
	rz_cons_highlight(cons, "foo");
	mu_assert_streq(rz_cons_get_buffer(cons), "\x1b[7mfoo\x1b[27m bar", "highlight plain word");

	rz_cons_reset(cons);
	rz_cons_strcat(cons, "foo foo");
	rz_cons_highlight(cons, "foo");
	mu_assert_streq(rz_cons_get_buffer(cons), "\x1b[7mfoo\x1b[27m \x1b[7mfoo\x1b[27m", "highlight all occurrences");

	rz_cons_reset(cons);
	rz_cons_strcat(cons, "\x1b[32mfoo\x1b[0m bar");
	rz_cons_highlight(cons, "foo");
	mu_assert_streq(rz_cons_get_buffer(cons), "\x1b[32m\x1b[7mfoo\x1b[27m bar", "highlight word inside ansi");

	// A buffer with only ansi escapes has no visible text, but the word must
	// still be remembered, otherwise rz_cons_flush calls highlight nothing
	rz_cons_reset(cons);
	rz_cons_strcat(cons, "\x1b[32m\x1b[0m");
	rz_cons_highlight(cons, "bar");
	mu_assert_streq(cons->highlight, "bar", "word recorded for ansi-only buffer");
	mu_assert_streq(rz_cons_get_buffer(cons), "\x1b[32m\x1b[0m", "ansi-only buffer unchanged");

	rz_cons_reset(cons);
	rz_cons_strcat(cons, "foo bar");
	rz_cons_highlight(cons, "");
	mu_assert_streq(rz_cons_get_buffer(cons), "foo bar", "empty word does not change buffer");
	mu_assert_null(cons->highlight, "empty word clears highlight");

	rz_cons_reset(cons);
	rz_cons_highlight(cons, "foo");
	mu_assert_null(rz_cons_get_buffer(cons), "empty buffer stays empty");

	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_last_filtered(void) {
	static const struct {
		const char *input;
		const char *filter;
		const char *expected;
	} cases[] = {
		{ "one keep\nzero drop\ntwo keep\n", "keep", "one keep\ntwo keep\n" },
		{ "one keep\nzero drop\ntwo keep\n", "[0]", "one\nzero\ntwo\n" },
		{ "one\ntwo\nthree\n", ":1", "two\n" },
		{ "{\"value\":42}\n", "{.value}", "42\n" },
		{ "one\ntwo\n", "missing", NULL },
	};
	RzCons *cons = rz_cons_new();
	mu_assert_notnull(cons, "create console");
	FILE *sink = rz_sys_fopen(RZ_SYS_DEVNULL, "w");
	mu_assert_notnull(sink, "open output sink");
	cons->fdout = fileno(sink);

	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		rz_cons_println(cons, "previous");
		rz_cons_flush(cons);
		rz_cons_print(cons, cases[i].input);
		rz_cons_grep_process(cons, rz_str_dup(cases[i].filter));
		rz_cons_flush(cons);
		rz_cons_last(cons);
		mu_assert_streq(rz_cons_get_buffer(cons), cases[i].expected, "replay filtered output");
		rz_cons_reset(cons);
	}

	fclose(sink);
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_last_capture(void) {
	RzCons *cons = rz_cons_new();
	mu_assert_notnull(cons, "create console");
	FILE *sink = rz_sys_fopen(RZ_SYS_DEVNULL, "w");
	mu_assert_notnull(sink, "open output sink");
	cons->fdout = fileno(sink);

	rz_cons_last(cons);
	mu_assert_null(rz_cons_get_buffer(cons), "no output to replay initially");
	rz_cons_println(cons, "one keep\nzero drop\ntwo keep");
	rz_cons_flush(cons);
	rz_cons_last(cons);
	rz_cons_grep_process(cons, rz_str_dup("keep"));
	rz_cons_flush(cons);
	rz_cons_last(cons);
	rz_cons_grep_process(cons, rz_str_dup("two"));
	rz_cons_flush(cons);
	rz_cons_last(cons);
	mu_assert_streq(rz_cons_get_buffer(cons), "two keep\n", "successive filters replace saved output");
	rz_cons_flush(cons);
	rz_cons_flush(cons);

	rz_cons_push(cons);
	rz_cons_last(cons);
	rz_cons_grep_process(cons, rz_str_dup("[0]"));
	rz_cons_flush(cons);
	mu_assert_streq(rz_cons_get_buffer(cons), "two keep\n", "nested flush is deferred");
	rz_cons_filter(cons);
	mu_assert_streq(rz_cons_get_buffer(cons), "two\n", "nested capture can filter saved output");
	rz_cons_pop(cons);
	rz_cons_last(cons);
	mu_assert_streq(rz_cons_get_buffer(cons), "two keep\n", "capture and empty flush preserve saved output");
	rz_cons_reset(cons);
	rz_cons_println(cons, "replacement");
	rz_cons_flush(cons);
	rz_cons_last(cons);
	mu_assert_streq(rz_cons_get_buffer(cons), "replacement\n", "capture does not suppress the next snapshot");
	rz_cons_reset(cons);

	cons->context->lastEnabled = false;
	rz_cons_println(cons, "not saved");
	rz_cons_flush(cons);
	rz_cons_last(cons);
	mu_assert_null(rz_cons_get_buffer(cons), "disabled cache cannot be replayed");
	cons->context->lastEnabled = true;
	rz_cons_last(cons);
	mu_assert_streq(rz_cons_get_buffer(cons), "replacement\n", "disabled cache preserves saved output");
	rz_cons_reset(cons);

	const char binary[] = { 'a', '\0', 'b', '\n' };
	rz_cons_memcat(cons, binary, sizeof(binary));
	rz_cons_flush(cons);
	rz_cons_last(cons);
	mu_assert_eq(rz_cons_get_buffer_len(cons), sizeof(binary), "replay preserves binary length");
	mu_assert_memeq((const ut8 *)rz_cons_get_buffer(cons), (const ut8 *)binary, sizeof(binary), "replay preserves binary output");

	fclose(sink);
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_last_sizes(void) {
	// Same, shorter and longer than the saved output, each checked by ASan
	static const char *outputs[] = { "abc\n", "xyz\n", "q\n", "longer\n" };
	RzCons *cons = rz_cons_new();
	mu_assert_notnull(cons, "create console");
	FILE *sink = rz_sys_fopen(RZ_SYS_DEVNULL, "w");
	mu_assert_notnull(sink, "open output sink");
	cons->fdout = fileno(sink);

	for (size_t i = 0; i < RZ_ARRAY_SIZE(outputs); i++) {
		rz_cons_print(cons, outputs[i]);
		rz_cons_flush(cons);
		rz_cons_last(cons);
		mu_assert_eq(rz_cons_get_buffer_len(cons), strlen(outputs[i]), "replay has the length of the output");
		mu_assert_streq(rz_cons_get_buffer(cons), outputs[i], "replay has the output");
		rz_cons_reset(cons);
	}

	fclose(sink);
	rz_cons_free(cons);
	mu_end;
}

// A redraw starts with RZ_CONS_CLEAR_SCREEN, whose carriage return takes no
// column: a line as wide as the console stays whole, a wider one keeps as many
// columns as a line without it.
static bool test_cons_visual_write_carriage_return(void) {
#define CLEAR Color_RESET RZ_CONS_CLEAR_SCREEN "\x1b[0;0H"
	// The line that fits is written twice, as every line homing the cursor;
	// the wider one is cut after 10 columns, as the line without the clear.
	static const char expect[] = CLEAR "0123456789" CLEAR "0123456789"
					   "\n" CLEAR "0123456789" RZ_CONS_CLEAR_FROM_CURSOR_TO_END Color_RESET
					   "\nabcdefghij" RZ_CONS_CLEAR_FROM_CURSOR_TO_END Color_RESET;
	char screen[] = CLEAR "0123456789\n" CLEAR "0123456789AB\nabcdefghijXY\n";
#undef CLEAR
	char *name = NULL;
	int fd = rz_file_mkstemp("rzcons", &name);
	mu_assert_neq((ut64)fd, (ut64)-1, "temporary output");
	RzCons *cons = rz_cons_new();
	mu_assert_notnull(cons, "create console");
	cons->fdout = fd;
	cons->columns = 10;
	cons->rows = 3;
	cons->blankline = false;
	cons->break_lines = false;
	rz_cons_visual_write(cons, screen);
	cons->fdout = 1;
	close(fd);
	size_t size = 0;
	char *out = rz_file_slurp(name, &size);
	rz_file_rm(name);
	free(name);
	mu_assert_notnull(out, "read output");
	mu_assert_eq(size, sizeof(expect) - 1, "length of the output");
	mu_assert_memeq((const ut8 *)out, (const ut8 *)expect, size, "columns of the lines");
	free(out);
	rz_cons_free(cons);
	mu_end;
}

#if __UNIX__ && !EMSCRIPTEN
#define TEST_CONS_DEFAULT_COLUMNS 80
#define TEST_CONS_ENV_COLUMNS     240
#define TEST_CONS_FORCED_COLUMNS  120
static bool test_cons_unix_columns_env(void) {
	int saved_stdin = -1;
	int pfd[2] = { -1, -1 };
	if (isatty(0)) {
		if (pipe(pfd) != 0) {
			mu_fail("pipe failed");
		}
		saved_stdin = dup(0);
		if (saved_stdin < 0 || dup2(pfd[0], 0) < 0) {
			if (saved_stdin >= 0) {
				close(saved_stdin);
			}
			close(pfd[0]);
			close(pfd[1]);
			mu_fail("redirect stdin to pipe failed");
		}
		close(pfd[0]);
		pfd[0] = -1;
	}
	char *saved = rz_sys_getenv("COLUMNS");
	RzCons *cons = rz_cons_new();
	if (!cons) {
		if (saved_stdin >= 0) {
			dup2(saved_stdin, 0);
			close(saved_stdin);
		}
		if (pfd[1] >= 0) {
			close(pfd[1]);
		}
		free(saved);
		mu_fail("create console");
	}

	rz_sys_setenv("COLUMNS", NULL);
	int w_unset = rz_cons_get_size(cons, NULL);

	rz_sys_setenv("COLUMNS", "240");
	int w_valid = rz_cons_get_size(cons, NULL);

	rz_sys_setenv("COLUMNS", "invalid");
	int w_invalid = rz_cons_get_size(cons, NULL);

	rz_sys_setenv("COLUMNS", "0");
	int w_zero = rz_cons_get_size(cons, NULL);

	rz_sys_setenv("COLUMNS", "-10");
	int w_neg = rz_cons_get_size(cons, NULL);

	rz_sys_setenv("COLUMNS", "2147483648");
	int w_overflow = rz_cons_get_size(cons, NULL);

	rz_sys_setenv("COLUMNS", "240");
	cons->force_columns = TEST_CONS_FORCED_COLUMNS;
	int w_forced = rz_cons_get_size(cons, NULL);

	rz_sys_setenv("COLUMNS", saved);
	free(saved);
	rz_cons_free(cons);
	if (saved_stdin >= 0) {
		dup2(saved_stdin, 0);
		close(saved_stdin);
	}
	if (pfd[1] >= 0) {
		close(pfd[1]);
	}

	mu_assert_eq(w_unset, TEST_CONS_DEFAULT_COLUMNS, "unset COLUMNS defaults to 80");
	mu_assert_eq(w_valid, TEST_CONS_ENV_COLUMNS, "valid COLUMNS sets non-TTY width");
	mu_assert_eq(w_invalid, TEST_CONS_DEFAULT_COLUMNS, "invalid COLUMNS falls back to 80");
	mu_assert_eq(w_zero, TEST_CONS_DEFAULT_COLUMNS, "non-positive COLUMNS falls back to 80");
	mu_assert_eq(w_neg, TEST_CONS_DEFAULT_COLUMNS, "negative COLUMNS falls back to 80");
	mu_assert_eq(w_overflow, TEST_CONS_DEFAULT_COLUMNS, "out-of-range COLUMNS falls back to 80");
	mu_assert_eq(w_forced, TEST_CONS_FORCED_COLUMNS, "force_columns overrides COLUMNS");
	mu_end;
}
#undef TEST_CONS_DEFAULT_COLUMNS
#undef TEST_CONS_ENV_COLUMNS
#undef TEST_CONS_FORCED_COLUMNS
#endif

static bool test_cons_push_pop_cleanup(void) {
	RzCons *cons = rz_cons_new();
	mu_assert_notnull(cons, "create console");

	// Popping an empty stack must be a safe no-op.
	rz_cons_pop(cons);

	// Matched push/pop must restore the outer buffer.
	rz_cons_strcat(cons, "outer-matched");
	rz_cons_push(cons);
	rz_cons_strcat(cons, "inner-matched");
	rz_cons_pop(cons);
	mu_assert_notnull(cons->context->buffer, "restored buffer non-NULL");
	mu_assert_streq(cons->context->buffer, "outer-matched", "matched pop restores outer buffer");

	// Pushing without a matching pop with active grep.str and grep.json_path must tear down cleanly.
	rz_cons_reset(cons);
	rz_cons_strcat(cons, "outer");
	cons->context->grep.str = rz_str_dup("needle");
	cons->context->grep.json_path = rz_str_dup("key.sub");
	rz_cons_push(cons);
	rz_cons_strcat(cons, "inner");
	rz_cons_free(cons);

	// Standalone RzConsContext outliving RzCons with unpopped stack entries and active grep fields must not UAF.
	cons = rz_cons_new();
	mu_assert_notnull(cons, "recreate console");
	RzConsContext *ctx = rz_cons_context_new(cons->context);
	mu_assert_notnull(ctx, "create standalone context");
	rz_cons_context_load(cons, ctx);
	rz_cons_strcat(cons, "ctx-outer");
	ctx->grep.str = rz_str_dup("ctx-needle");
	ctx->grep.json_path = rz_str_dup("ctx.path");
	rz_cons_push(cons);
	rz_cons_strcat(cons, "ctx-inner");
	rz_cons_context_reset(cons);
	rz_cons_free(cons);
	rz_cons_context_free(ctx);
	mu_end;
}

static bool test_cons_maxbuf(void) {
	RzCons *cons = rz_cons_new();
	mu_assert_notnull(cons, "create console");

	// Unlimited by default
	mu_assert_eq(rz_cons_get_max_buffer_size(cons), 0, "default maxbuf is unlimited");
	mu_assert_false(rz_cons_is_truncated(cons), "not truncated initially");
	rz_cons_set_max_buffer_size(cons, -5);
	mu_assert_eq(rz_cons_get_max_buffer_size(cons), 0, "negative maxbuf clamps to 0");

	// Exact fit does not truncate
	rz_cons_set_max_buffer_size(cons, 10);
	mu_assert_eq(rz_cons_get_max_buffer_size(cons), 10, "maxbuf set to 10");
	rz_cons_print(cons, "0123456789");
	mu_assert_false(rz_cons_is_truncated(cons), "exact fit is not truncated");
	mu_assert_streq(rz_cons_get_buffer(cons), "0123456789", "exact fit content");

	// Exceeding limit appends truncation marker once and drops subsequent writes
	rz_cons_print(cons, "overflow");
	mu_assert_true(rz_cons_is_truncated(cons), "overflow marks truncated");
	const char *expected = "0123456789\n... [truncated: scr.maxbuf limit reached]\n";
	mu_assert_streq(rz_cons_get_buffer(cons), expected, "truncation marker appended once");
	rz_cons_print(cons, "more-dropped");
	rz_cons_printf(cons, "fmt-%d", 42);
	rz_cons_memset(cons, 'x', 20);
	mu_assert_streq(rz_cons_get_buffer(cons), expected, "subsequent writes dropped after truncation");

	// Reset clears truncation state while keeping maxbuf limit
	rz_cons_reset(cons);
	mu_assert_false(rz_cons_is_truncated(cons), "reset clears truncated flag");
	mu_assert_eq(rz_cons_get_max_buffer_size(cons), 10, "reset keeps maxbuf");

	// rz_cons_printf and rz_cons_memset honor maxbuf
	rz_cons_printf(cons, "num=%d!", 123456789);
	mu_assert_true(rz_cons_is_truncated(cons), "printf exceeding maxbuf truncates");
	mu_assert_streq(rz_cons_get_buffer(cons), "num=123456\n... [truncated: scr.maxbuf limit reached]\n", "printf truncated at 10 bytes");

	rz_cons_reset(cons);
	rz_cons_memset(cons, 'A', 15);
	mu_assert_true(rz_cons_is_truncated(cons), "memset exceeding maxbuf truncates");
	mu_assert_streq(rz_cons_get_buffer(cons), "AAAAAAAAAA\n... [truncated: scr.maxbuf limit reached]\n", "memset truncated at 10 bytes");

	// Push/pop isolates truncation state across nested captures
	rz_cons_push(cons);
	mu_assert_false(rz_cons_is_truncated(cons), "push starts clean truncation state");
	rz_cons_print(cons, "short");
	mu_assert_false(rz_cons_is_truncated(cons), "nested write within limit");
	mu_assert_streq(rz_cons_get_buffer(cons), "short", "nested buffer content");
	rz_cons_pop(cons);
	mu_assert_true(rz_cons_is_truncated(cons), "pop restores outer truncation state");

	// Child context inherits buffer_max
	RzConsContext *child = rz_cons_context_new(cons->context);
	mu_assert_notnull(child, "child context");
	mu_assert_eq(child->buffer_max, 10, "child inherits buffer_max");
	mu_assert_false(child->buffer_truncated, "child starts untruncated");
	rz_cons_context_free(child);

	// Non-interactive rz_cons_any_key returns immediately without blocking
	rz_cons_set_interactive(cons, false);
	mu_assert_eq(rz_cons_any_key(cons, "ignored"), 0, "any_key returns 0 in non-interactive mode");

	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_push_pop_large_buffer(void) {
	RzCons *cons = rz_cons_new();
	mu_assert_notnull(cons, "create console");

	// Push on an unallocated buffer, write via lazy palloc, and restore empty state
	rz_cons_push(cons);
	mu_assert_null(rz_cons_get_buffer(cons), "fresh push has empty buffer");
	mu_assert_eq(rz_cons_get_buffer_len(cons), 0, "fresh push has zero length");
	rz_cons_printf(cons, "lazy-%d", 1);
	mu_assert_streq(rz_cons_get_buffer(cons), "lazy-1", "lazy write inside fresh push");
	mu_assert_eq(rz_cons_get_buffer_len(cons), 6, "lazy write length");
	rz_cons_pop(cons);
	mu_assert_null(rz_cons_get_buffer(cons), "pop restores unallocated buffer");
	mu_assert_eq(rz_cons_get_buffer_len(cons), 0, "pop restores zero length");

	// Grow the parent buffer well past 64 KiB
	const size_t parent_len = 256 * 1024;
	rz_cons_memset(cons, 'P', (int)parent_len);
	rz_cons_strcat(cons, "-END");
	const size_t total_parent_len = parent_len + 4;
	const size_t parent_sz = cons->context->buffer_sz;
	mu_assert_eq(rz_cons_get_buffer_len(cons), (int)total_parent_len, "parent buffer len");
	mu_assert_true(parent_sz > total_parent_len, "parent buffer capacity exceeds len");

	// Push after large parent write: empty, NUL-terminated, bounded child capacity
	rz_cons_push(cons);
	mu_assert_null(rz_cons_get_buffer(cons), "pushed buffer appears empty");
	mu_assert_eq(rz_cons_get_buffer_len(cons), 0, "pushed buffer len is 0");
	mu_assert_notnull(cons->context->buffer, "pushed buffer allocated");
	mu_assert_eq(cons->context->buffer[0], '\0', "pushed buffer NUL-terminated at index 0");
	mu_assert_true(cons->context->buffer_sz < parent_sz, "pushed buffer capacity capped below large parent");

	// C-string readers must operate safely on the empty NUL-terminated pushed buffer
	int rows = -1;
	int col = rz_cons_get_cursor(cons, &rows);
	mu_assert_eq(rows, 0, "cursor rows 0 after push");
	mu_assert_eq(col, 0, "cursor col 0 after push");
	mu_assert_eq(rz_cons_get_column(cons), (int)rz_str_ansi_len(""), "column matches empty string after push");
	int last_len = -1;
	const char *last = rz_cons_lastline(cons, &last_len);
	mu_assert_streq(last, "", "lastline empty after push");
	mu_assert_eq(last_len, 0, "lastline len 0 after push");
	int utf8_len = -1;
	last = rz_cons_lastline_utf8_ansi_len(cons, &utf8_len);
	mu_assert_streq(last, "", "lastline utf8 empty after push");
	mu_assert_eq(utf8_len, 0, "lastline utf8 len 0 after push");

	// Write mixed primitives into level 1
	rz_cons_strcat(cons, "L1:");
	rz_cons_printf(cons, "%s=%d", "bb", 42);
	rz_cons_memset(cons, '!', 3);
	rz_cons_newline(cons);
	mu_assert_streq(rz_cons_get_buffer(cons), "L1:bb=42!!!\n", "level 1 content");
	mu_assert_eq(rz_cons_get_buffer_len(cons), 12, "level 1 length");

	// Nested level 2 push that grows beyond the initial capped child buffer
	rz_cons_push(cons);
	mu_assert_null(rz_cons_get_buffer(cons), "level 2 starts empty");
	mu_assert_eq(cons->context->buffer[0], '\0', "level 2 NUL-terminated");
	const size_t child_large_len = 100 * 1024;
	rz_cons_memset(cons, 'C', (int)child_large_len);
	rz_cons_strcat(cons, "-L2");
	const char *l2 = rz_cons_get_buffer(cons);
	mu_assert_notnull(l2, "level 2 buffer present");
	mu_assert_eq(rz_cons_get_buffer_len(cons), (int)(child_large_len + 3), "level 2 length");
	mu_assert_eq(l2[0], 'C', "level 2 prefix");
	mu_assert_streq(l2 + child_large_len, "-L2", "level 2 suffix NUL-terminated");
	rz_cons_pop(cons);

	// Level 1 restored intact
	mu_assert_streq(rz_cons_get_buffer(cons), "L1:bb=42!!!\n", "level 1 restored after level 2 pop");
	mu_assert_eq(rz_cons_get_buffer_len(cons), 12, "level 1 length restored");
	rz_cons_pop(cons);

	// Parent restored intact
	const char *parent = rz_cons_get_buffer(cons);
	mu_assert_notnull(parent, "parent restored");
	mu_assert_eq(rz_cons_get_buffer_len(cons), (int)total_parent_len, "parent length restored");
	mu_assert_eq(cons->context->buffer_sz, parent_sz, "parent capacity restored");
	mu_assert_eq(parent[0], 'P', "parent start intact");
	mu_assert_eq(parent[parent_len - 1], 'P', "parent body intact");
	mu_assert_streq(parent + parent_len, "-END", "parent suffix intact");

	// Repeated push/pop loop (simulating per-basic-block capture)
	for (int i = 0; i < 64; i++) {
		rz_cons_push(cons);
		mu_assert_eq(cons->context->buffer[0], '\0', "loop push NUL-terminated");
		rz_cons_printf(cons, "block_%d", i);
		char expected[32];
		snprintf(expected, sizeof(expected), "block_%d", i);
		mu_assert_streq(rz_cons_get_buffer(cons), expected, "loop push isolated content");
		rz_cons_pop(cons);
	}
	mu_assert_eq(rz_cons_get_buffer_len(cons), (int)total_parent_len, "parent length intact after loop");
	mu_assert_streq(rz_cons_get_buffer(cons) + parent_len, "-END", "parent suffix intact after loop");

	rz_cons_free(cons);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_rz_cons);
	mu_run_test(test_cons_justify);
	mu_run_test(test_cons_at);
	mu_run_test(test_cons_misc);
	mu_run_test(test_cons_highlight);
	mu_run_test(test_cons_last_filtered);
	mu_run_test(test_cons_last_capture);
	mu_run_test(test_cons_last_sizes);
	mu_run_test(test_cons_visual_write_carriage_return);
#if __UNIX__ && !EMSCRIPTEN
	mu_run_test(test_cons_unix_columns_env);
#endif
	mu_run_test(test_cons_push_pop_cleanup);
	mu_run_test(test_cons_maxbuf);
	mu_run_test(test_cons_push_pop_large_buffer);
	return tests_passed != tests_run;
}

mu_main(all_tests)
