// SPDX-FileCopyrightText: 2026 Maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cons.h>
#include "minunit.h"

bool test_canvas_new_free(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(10, 5, cons);
	mu_assert_notnull(c, "Canvas should be created");
	mu_assert_eq(c->w, 10, "Width should be 10");
	mu_assert_eq(c->h, 5, "Height should be 5");
	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_write_tostring(void) {
	RzCons *cons = rz_cons_new();

	RzConsCanvas *c = rz_cons_canvas_new(10, 3, cons);
	rz_cons_canvas_gotoxy(c, 0, 0);
	rz_cons_canvas_write(c, "Hello");
	rz_cons_canvas_gotoxy(c, 2, 1);
	rz_cons_canvas_write(c, "World");

	char *res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Canvas string should not be null");
	mu_assert_streq_free(res, "Hello\n  World\n", "Canvas content check");

	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_resize(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(5, 2, cons);
	rz_cons_canvas_gotoxy(c, 0, 0);
	rz_cons_canvas_write(c, "Hi");

	bool ret = rz_cons_canvas_resize(c, 10, 4);
	mu_assert_true(ret, "Resize should succeed");
	mu_assert_eq(c->w, 10, "New width 10");
	mu_assert_eq(c->h, 4, "New height 4");

	char *res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Canvas string should not be null");
	mu_assert_streq_free(res, "\n\n\n", "Canvas cleared after resize");

	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_gotoxy_bounds(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(10, 5, cons);
	bool ret;

	ret = rz_cons_canvas_gotoxy(c, 0, 0);
	mu_assert_true(ret, "0,0 is valid");

	ret = rz_cons_canvas_gotoxy(c, 9, 4);
	mu_assert_true(ret, "9,4 is valid");

	ret = rz_cons_canvas_gotoxy(c, 10, 0);
	mu_assert_false(ret, "10,0 is OOB x");

	ret = rz_cons_canvas_gotoxy(c, 0, 5);
	mu_assert_false(ret, "0,5 is OOB y");

	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_fill(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(5, 5, cons);
	rz_cons_canvas_fill(c, 1, 1, 3, 3, 'X');
	char *res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Canvas string should not be null");
	mu_assert_streq_free(res, "\n XXX\n XXX\n XXX\n", "Canvas fill square");
	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_box(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(5, 5, cons);
	rz_cons_canvas_box(c, 0, 0, 5, 5, "");
	char *res = rz_cons_canvas_to_string(c);
	// Default box (ASCII)
	// .---.
	// |   |
	// |   |
	// |   |
	// `---'
	mu_assert_notnull(res, "Box string should not be null");
	mu_assert_streq_free(res, ".---.\n|   |\n|   |\n|   |\n`---'", "Box 5x5 content");

	rz_cons_canvas_resize(c, 3, 3);
	rz_cons_canvas_box(c, 0, 0, 3, 3, "");
	res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Box resized string should not be null");
	mu_assert_streq_free(res, ".-.\n| |\n`-'", "Box 3x3 content");

	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_lines(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(5, 5, cons);
	RzCanvasLineStyle style = { LINE_NONE, LINE_NOSYM_HORIZ, DOT_STYLE_NORMAL };

	// Diagonal line (0,0) to (3,3)
	rz_cons_canvas_line_diagonal(cons, c, 0, 0, 3, 3, &style);
	char *res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Diagonal line string should not be null");
	// Expected based on actual run:
	mu_assert_streq_free(res, "-\n \\\n  \\\n\n   |", "Diagonal line 3x3");

	// Square line
	rz_cons_canvas_resize(c, 3, 3);
	rz_cons_canvas_line_square(cons, c, 0, 0, 2, 2, &style);
	res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Square line string should not be null");
	// Expected:
	// Row 0: -
	// Row 1: '-.
	// Row 2:   |
	mu_assert_streq_free(res, "-\n'-.\n  |", "Square line content");

	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_truncated_utf8_at_eol(void) {
	RzCons *cons = rz_cons_new();
	RzConsCanvas *c = rz_cons_canvas_new(4, 1, cons);
	mu_assert_notnull(c, "Canvas should be created");
	// Fill row 0 to its exact allocation size (blen == bsize) ending in a
	// 2-byte UTF-8 lead byte so ASan catches any 1-byte over-read.
	c->blen[0] = c->bsize[0];
	memset(c->b[0], 'A', c->bsize[0]);
	c->b[0][c->bsize[0] - 1] = (char)0xc2;
	char *res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Canvas string should not be null");
	free(res);
	// Also exercise fullwidth UTF-8 character handling in canvas write/render.
	rz_cons_canvas_clear(c);
	rz_cons_canvas_gotoxy(c, 0, 0);
	rz_cons_canvas_write(c, "\xe3\x80\x80");
	// Move to column 1 (middle of a 2-column fullwidth char) to hit w > rem_cols.
	rz_cons_canvas_gotoxy(c, 1, 0);
	rz_cons_canvas_write(c, "a");
	res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Canvas fullwidth string should not be null");
	free(res);

	// Writing over a row containing an invalid UTF-8 byte hits sz == 0 in canvas_utf8_cols_to_bytes.
	rz_cons_canvas_clear(c);
	c->b[0][0] = (char)0xc2;
	c->b[0][1] = 'B';
	c->blen[0] = 2;
	rz_cons_canvas_gotoxy(c, 1, 0);
	rz_cons_canvas_write(c, "XYZ012345");
	res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Canvas invalid utf8 overwrite should not be null");
	free(res);

	// Multi-line write exercises the newline cursor reset branch in rz_cons_canvas_write.
	rz_cons_canvas_resize(c, 4, 3);
	rz_cons_canvas_gotoxy(c, 1, 0);
	rz_cons_canvas_write(c, "A\nB\n");
	res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "Canvas multiline string should not be null");
	free(res);

	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_utf8_and_fullwidth(void) {
	RzCons *cons = rz_cons_new();
	mu_assert_notnull(cons, "rz_cons_new");
	RzConsCanvas *c = rz_cons_canvas_new(16, 4, cons);
	mu_assert_notnull(c, "canvas new");

	/* Pure ASCII row stays on the single-byte fast path */
	rz_cons_canvas_gotoxy(c, 0, 0);
	rz_cons_canvas_write(c, "Hello");
	rz_cons_canvas_gotoxy(c, 6, 0);
	rz_cons_canvas_write(c, "ASCII");
	mu_assert_false(c->row_utf8[0], "pure ASCII row should not mark row_utf8");

	/* 2-byte UTF-8 ("café") + subsequent column write on the same row */
	rz_cons_canvas_gotoxy(c, 0, 1);
	rz_cons_canvas_write(c, "caf\xc3\xa9");
	mu_assert_true(c->row_utf8[1], "2-byte UTF-8 should mark row_utf8");
	rz_cons_canvas_gotoxy(c, 5, 1);
	rz_cons_canvas_write(c, "ok");

	/* 3-byte fullwidth CJK ("中文" = 4 cols) + subsequent column write */
	rz_cons_canvas_gotoxy(c, 0, 2);
	rz_cons_canvas_write(c, "\xe4\xb8\xad\xe6\x96\x87");
	mu_assert_true(c->row_utf8[2], "fullwidth UTF-8 should mark row_utf8");
	rz_cons_canvas_gotoxy(c, 4, 2);
	rz_cons_canvas_write(c, "!");

	/* Overwrite UTF-8 row with ASCII (exercises negative padding / memmove shrink) */
	rz_cons_canvas_gotoxy(c, 0, 3);
	rz_cons_canvas_write(c, "caf\xc3\xa9"
				"12");
	rz_cons_canvas_gotoxy(c, 0, 3);
	rz_cons_canvas_write(c, "ABCD");

	char *res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "to_string");
	mu_assert_streq_free(res, "Hello ASCII\ncaf\xc3\xa9 ok\n\xe4\xb8\xad\xe6\x96\x87!\nABCD12", "UTF-8 and fullwidth canvas layout");

	/* Clear resets per-row UTF-8 tracking */
	rz_cons_canvas_clear(c);
	for (int y = 0; y < c->h; y++) {
		mu_assert_false(c->row_utf8[y], "clear resets row_utf8");
	}
	rz_cons_canvas_gotoxy(c, 2, 1);
	rz_cons_canvas_write(c, "Z");
	res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "to_string after clear");
	mu_assert_streq_free(res, "\n  Z\n\n", "post-clear ASCII write");

	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool test_canvas_ansi_color_and_runecodes(void) {
	RzCons *cons = rz_cons_new();
	mu_assert_notnull(cons, "rz_cons_new");
	RzConsCanvas *c = rz_cons_canvas_new(12, 3, cons);
	mu_assert_notnull(c, "canvas new");
	c->color = 1;

	/* Multi-segment ANSI color write on row 0 */
	rz_cons_canvas_gotoxy(c, 0, 0);
	rz_cons_canvas_write(c, Color_RED "AB" Color_GREEN "CD" Color_RESET);
	/* Overwrite interior columns to verify attribute deletion */
	rz_cons_canvas_gotoxy(c, 1, 0);
	rz_cons_canvas_write(c, Color_BLUE "XY");

	/* UTF-8 fullwidth + ANSI color on row 1 */
	rz_cons_canvas_gotoxy(c, 0, 1);
	rz_cons_canvas_write(c, Color_RED "\xe4\xb8\xad" Color_RESET "k");

	char *res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "colored to_string");
	mu_assert_streq_free(res,
		Color_RED "A" Color_BLUE "XYD" Color_RESET "\n" Color_RED "\xe4\xb8\xad" Color_RESET "k\n",
		"ANSI attribute stamping and sorted-attr rendering");

	/* Clearing must wipe all attributes cleanly */
	rz_cons_canvas_clear(c);
	c->attr = Color_RESET;
	rz_cons_canvas_gotoxy(c, 0, 0);
	c->color = 0;
	rz_cons_canvas_write(c, "plain");
	c->color = 1;
	res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "to_string after clear");
	mu_assert_streq_free(res, "plain\n\n", "no stale ANSI attrs after clear");

	/* UTF-8 box runes (0xc8..0xd5) stay single-byte in canvas buffer */
	cons->use_utf8 = true;
	c->color = 0;
	rz_cons_canvas_resize(c, 3, 3);
	rz_cons_canvas_box(c, 0, 0, 3, 3, "");
	for (int y = 0; y < c->h; y++) {
		mu_assert_false(c->row_utf8[y], "runecode box rows stay on single-byte fast path");
	}
	res = rz_cons_canvas_to_string(c);
	mu_assert_notnull(res, "utf8 box to_string");
	mu_assert_streq_free(res,
		RUNE_CORNER_TL RUNE_LINE_HORIZ RUNE_CORNER_TR "\n" RUNE_LINE_VERT " " RUNE_LINE_VERT "\n" RUNE_CORNER_BL RUNE_LINE_HORIZ RUNE_CORNER_BR,
		"UTF-8 box runes");

	rz_cons_canvas_free(c);
	rz_cons_free(cons);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_canvas_new_free);
	mu_run_test(test_canvas_write_tostring);
	mu_run_test(test_canvas_resize);
	mu_run_test(test_canvas_gotoxy_bounds);
	mu_run_test(test_canvas_fill);
	mu_run_test(test_canvas_box);
	mu_run_test(test_canvas_lines);
	mu_run_test(test_canvas_truncated_utf8_at_eol);
	mu_run_test(test_canvas_utf8_and_fullwidth);
	mu_run_test(test_canvas_ansi_color_and_runecodes);
	return tests_passed != tests_run;
}

mu_main(all_tests)
