// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <math.h>
#include <rz_cons.h>
#include <rz_util/rz_assert.h>
#include "i/private.h"

#define W(y)    rz_cons_canvas_write(c, y)
#define G(x, y) rz_cons_canvas_gotoxy(c, x, y)

static inline bool __isAnsiSequence(const char *s) {
	return s && s[0] == 033 && s[1] == '[';
}

static int __getAnsiPiece(const char *p, char *chr) {
	const char *q = p;
	if (!p) {
		return 0;
	}
	while (p && *p && *p != '\n' && !__isAnsiSequence(p)) {
		p++;
	}
	if (chr) {
		*chr = *p;
	}
	return p - q;
}

static const char *__attributeAt(RzConsCanvas *c, int loc) {
	if (!c->color) {
		return NULL;
	}
	return ht_up_find(c->attrs, loc, NULL);
}

static void __stampAttribute(RzConsCanvas *c, int loc, int length) {
	if (!c->color) {
		return;
	}
	int i;
	const char *attr = c->attr ? rz_str_constpool_get(&c->constpool, c->attr) : NULL;
	ht_up_update(c->attrs, loc, (void *)attr);
	for (i = 1; i < length; i++) {
		ht_up_delete(c->attrs, loc + i);
	}
}

/* check for ANSI sequences and use them as attr */
static const char *set_attr(RzConsCanvas *c, const char *s) {
	if (!c || !s) {
		return NULL;
	}
	const char *p = s;

	while (__isAnsiSequence(p)) {
		p += 2;
		while (*p && *p != 'J' && *p != 'm' && *p != 'H') {
			p++;
		}
		p++;
	}

	const int slen = p - s;
	if (slen > 0) {
		RzStrBuf tmp;
		rz_strbuf_init(&tmp);
		rz_strbuf_append_n(&tmp, s, slen);
		c->attr = rz_str_constpool_get(&c->constpool, rz_strbuf_get(&tmp));
		rz_strbuf_fini(&tmp);
	}
	return p;
}

static int canvas_utf8_scan(const char *s, int n, int *out_utf8_len, bool *out_has_utf8) {
	int i = 0, cols = 0;
	bool has_utf8 = false;
	while (i < n && s[i]) {
		ut8 ch = (ut8)s[i];
		if (ch < 0x80) {
			cols++;
			i++;
			continue;
		}
		RzCodePoint cp = 0;
		size_t sz = rz_utf8_decode((const ut8 *)(s + i), (size_t)(n - i), &cp, false);
		if (sz > 1) {
			has_utf8 = true;
			cols += rz_unicode_code_point_is_fullwidth(cp) ? 2 : 1;
			i += (int)sz;
		} else {
			if ((ch & 0xc0) != 0x80) {
				cols++;
			} else {
				has_utf8 = true;
			}
			i++;
		}
	}
	if (out_utf8_len) {
		*out_utf8_len = cols;
	}
	if (out_has_utf8) {
		*out_has_utf8 = has_utf8;
	}
	return i;
}

static int canvas_utf8_cols_to_bytes(const char *s, int cols, int left) {
	if (!s || cols <= 0 || left <= 0) {
		return 0;
	}
	size_t i = 0;
	size_t rem_cols = (size_t)cols;
	while (i < (size_t)left && s[i] && rem_cols > 0) {
		ut8 ch = (ut8)s[i];
		if (ch < 0x80) {
			rem_cols--;
			i++;
			continue;
		}
		RzCodePoint cp = 0;
		size_t sz = rz_utf8_decode((const ut8 *)(s + i), (size_t)left - i, &cp, false);
		if (sz == 0) {
			if ((ch & 0xc0) != 0x80) {
				rem_cols--;
			}
			sz = 1;
		} else {
			size_t w = rz_unicode_code_point_is_fullwidth(cp) ? 2 : 1;
			if (w > rem_cols) {
				break;
			}
			rem_cols -= w;
		}
		i += sz;
	}
	return (int)i;
}

static inline int canvas_row_cols_to_bytes(const RzConsCanvas *c, int y, int start_byte, int cols) {
	int left = c->blen[y] - start_byte;
	if (cols >= 0 && left >= 0 && c->row_utf8 && !c->row_utf8[y]) {
		return RZ_MIN(cols, left);
	}
	return canvas_utf8_cols_to_bytes(c->b[y] + start_byte, cols, left);
}

static bool __expandLine(RzConsCanvas *c, int real_len, int utf8_len) {
	if (real_len == 0) {
		return true;
	}
	if (real_len == utf8_len && c->row_utf8 && !c->row_utf8[c->y] && c->x <= c->blen[c->y]) {
		return true;
	}
	int buf_utf8_len = canvas_row_cols_to_bytes(c, c->y, c->x, utf8_len);
	int goback = RZ_MAX(0, (buf_utf8_len - utf8_len));
	int padding = (real_len - utf8_len) - goback;

	if (padding) {
		if (padding > 0 && c->blen[c->y] + padding > c->bsize[c->y]) {
			int newsize = RZ_MAX(c->bsize[c->y] * 1.5, c->blen[c->y] + padding);
			char *newline = realloc(c->b[c->y], sizeof(*c->b[c->y]) * (newsize));
			if (!newline) {
				return false;
			}
			memset(newline + c->bsize[c->y], 0, newsize - c->bsize[c->y]);
			c->b[c->y] = newline;
			c->bsize[c->y] = newsize;
		}
		int size = RZ_MAX(c->blen[c->y] - c->x - goback, 0);
		char *start = c->b[c->y] + c->x + goback;
		if (padding < 0) {
			int lap = RZ_MAX(0, c->b[c->y] - (start + padding));
			if (size > lap) {
				memmove(start + padding + lap, start + lap, size - lap);
			}
			c->blen[c->y] += padding;
			return true;
		}
		if (size > 0) {
			memmove(start + padding, start, size);
		}
		c->blen[c->y] += padding;
	}
	return true;
}

RZ_API void rz_cons_canvas_free(RzConsCanvas *c) {
	if (!c) {
		return;
	}
	if (c->b) {
		for (int y = 0; y < c->h; y++) {
			free(c->b[y]);
		}
		free(c->b);
	}
	free(c->bsize);
	free(c->blen);
	free(c->row_utf8);
	ht_up_free(c->attrs);
	rz_str_constpool_fini(&c->constpool);
	free(c);
}

RZ_API void rz_cons_canvas_clear(RzConsCanvas *c) {
	rz_return_if_fail(c && c->b);
	for (size_t y = 0; y < c->h; y++) {
		memset(c->b[y], '\n', c->bsize[y]);
	}
	if (c->row_utf8) {
		memset(c->row_utf8, 0, sizeof(bool) * c->h);
	}

	if (c->attrs) {
		ht_up_clear(c->attrs);
	}
}

RZ_API bool rz_cons_canvas_gotoxy(RzConsCanvas *c, int x, int y) {
	bool ret = true;
	if (!c) {
		return 0;
	}
	y += c->sy;
	x += c->sx;

	if (y > c->h * 2) {
		return false;
	}
	if (y >= c->h) {
		y = c->h - 1;
		ret = false;
	}
	if (y < 0) {
		y = 0;
		ret = false;
	}
	if (x < 0) {
		// c->x = 0;
		ret = false;
	}
	if (x > c->blen[y] * 2) {
		return false;
	}
	if (x >= c->blen[y]) {
		c->x = c->blen[y];
		ret = false;
	}
	if (x < c->blen[y] && x >= 0) {
		c->x = x;
	}
	if (y < c->h) {
		c->y = y;
	}
	return ret;
}

RZ_API RzConsCanvas *rz_cons_canvas_new(int w, int h, RZ_NONNULL RZ_BORROW RzCons *cons) {
	if (w < 1 || h < 1) {
		return NULL;
	}
	RzConsCanvas *c = RZ_NEW0(RzConsCanvas);
	if (!c) {
		return NULL;
	}
	c->cons = cons;
	c->bsize = NULL;
	c->blen = NULL;
	int i = 0;
	c->color = 0;
	c->sx = 0;
	c->sy = 0;
	c->b = RZ_NEWS(char *, h);
	if (!c->b) {
		goto beach;
	}
	c->blen = RZ_NEWS(int, h);
	if (!c->blen) {
		goto beach;
	}
	c->bsize = RZ_NEWS(int, h);
	if (!c->bsize) {
		goto beach;
	}
	c->row_utf8 = RZ_NEWS0(bool, h);
	if (!c->row_utf8) {
		goto beach;
	}
	for (i = 0; i < h; i++) {
		c->b[i] = malloc(w + 1);
		c->blen[i] = w;
		c->bsize[i] = w + 1;
		if (!c->b[i]) {
			goto beach;
		}
	}
	c->w = w;
	c->h = h;
	c->x = c->y = 0;
	if (!rz_str_constpool_init(&c->constpool)) {
		goto beach;
	}
	c->attrs = ht_up_new(NULL, NULL);
	if (!c->attrs) {
		goto beach;
	}
	c->attr = Color_RESET;
	rz_cons_canvas_clear(c);
	return c;
beach:
	rz_str_constpool_fini(&c->constpool);
	int j;
	for (j = 0; j < i; j++) {
		free(c->b[j]);
	}
	free(c->row_utf8);
	free(c->bsize);
	free(c->blen);
	free(c->b);
	free(c);
	return NULL;
}

RZ_API void rz_cons_canvas_write(RzConsCanvas *c, const char *s) {
	if (!c || !s || !*s || !RZ_BETWEEN(0, c->y, c->h - 1) || !RZ_BETWEEN(0, c->x, c->w - 1)) {
		return;
	}

	char ch;
	int left, slen, attr_len, piece_len;
	int orig_x = c->x, attr_x = c->x;

	c->x = canvas_row_cols_to_bytes(c, c->y, 0, c->x);

	/* split the string into pieces of non-ANSI chars and print them normally,
	** using the ANSI chars to set the attr of the canvas */
	bool intr_pushed = false;
	for (;;) {
		const char *s_part = set_attr(c, s);
		ch = 0;
		piece_len = __getAnsiPiece(s_part, &ch);
		if (piece_len == 0 && ch == '\0' && s_part == s) {
			break;
		}
		left = c->blen[c->y] - c->x;
		slen = piece_len;
		int real_len = 0;
		int utf8_len = 0;
		bool piece_has_utf8 = false;

		if (piece_len > left) {
			int utf8_piece_len = 0;
			int piece_real_len = canvas_utf8_scan(s_part, piece_len, &utf8_piece_len, &piece_has_utf8);
			if (utf8_piece_len > c->w - attr_x) {
				slen = left;
				real_len = canvas_utf8_scan(s_part, slen, &utf8_len, &piece_has_utf8);
			} else {
				real_len = piece_real_len;
				utf8_len = utf8_piece_len;
			}
		} else {
			real_len = canvas_utf8_scan(s_part, slen, &utf8_len, &piece_has_utf8);
		}

		if (piece_has_utf8 && c->row_utf8) {
			c->row_utf8[c->y] = true;
		}

		if (!__expandLine(c, real_len, utf8_len)) {
			break;
		}

		if (G(c->x - c->sx, c->y - c->sy) && slen > 0) {
			memcpy(c->b[c->y] + c->x, s_part, slen);
		}

		attr_len = slen <= 0 && s_part != s ? 1 : utf8_len;
		if (attr_len > 0 && attr_x < c->blen[c->y]) {
			__stampAttribute(c, c->y * c->w + attr_x, attr_len);
		}

		s = s_part;
		if (ch == '\n') {
			c->attr = Color_RESET;
			__stampAttribute(c, c->y * c->w + attr_x, 0);
			c->y++;
			s++;
			if (*s == '\0' || c->y >= c->h) {
				break;
			}
			c->x = canvas_row_cols_to_bytes(c, c->y, 0, orig_x);
			attr_x = orig_x;
		} else {
			c->x += slen;
			attr_x += utf8_len;
		}
		s += piece_len;
		if (!*s) {
			break;
		}
		if (!intr_pushed) {
			rz_interrupt_break_push(c->cons->intr, NULL, NULL);
			intr_pushed = true;
		}
		if (rz_interrupt_is_breaked(c->cons->intr)) {
			break;
		}
	}
	if (intr_pushed) {
		rz_interrupt_break_pop(c->cons->intr);
	}
	c->x = orig_x;
}

typedef struct canvas_attr_entry_t {
	ut64 loc;
	const char *attr;
} CanvasAttrEntry;

typedef struct canvas_attr_collect_ctx_t {
	CanvasAttrEntry *entries;
	size_t count;
	size_t cap;
} CanvasAttrCollectCtx;

static bool canvas_attr_collect_cb(void *user, const ut64 key, const void *value) {
	CanvasAttrCollectCtx *ctx = (CanvasAttrCollectCtx *)user;
	if (!value || ctx->count >= ctx->cap) {
		return true;
	}
	ctx->entries[ctx->count].loc = key;
	ctx->entries[ctx->count].attr = (const char *)value;
	ctx->count++;
	return true;
}

static int canvas_attr_entry_cmp(const void *a, const void *b) {
	const CanvasAttrEntry *ea = (const CanvasAttrEntry *)a;
	const CanvasAttrEntry *eb = (const CanvasAttrEntry *)b;
	return (ea->loc > eb->loc) - (ea->loc < eb->loc);
}

static size_t canvas_attr_lower_bound(const CanvasAttrEntry *entries, size_t n, ut64 target) {
	size_t lo = 0, hi = n;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (entries[mid].loc < target) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	return lo;
}

RZ_API RZ_OWN char *rz_cons_canvas_to_string(RzConsCanvas *c) {
	rz_return_val_if_fail(c, NULL);

	int x, y, olen = 0, attr_x = 0;
	bool is_first = true;

	for (y = 0; y < c->h; y++) {
		olen += c->blen[y] + 1;
	}
	char *o = calloc(1, olen * 4 * CONS_MAX_ATTR_SZ);
	if (!o) {
		return NULL;
	}
	if (!olen) {
		free(o);
		return NULL;
	}

	CanvasAttrEntry *attr_entries = NULL;
	size_t n_attrs = 0;
	size_t attr_idx = 0;
	bool use_sorted_attrs = false;
	if (c->color && c->attrs) {
		ut32 ht_n = ht_up_size(c->attrs);
		if (ht_n == 0) {
			use_sorted_attrs = true;
		} else {
			attr_entries = RZ_NEWS(CanvasAttrEntry, ht_n);
			if (attr_entries) {
				CanvasAttrCollectCtx collect_ctx = {
					.entries = attr_entries,
					.count = 0,
					.cap = ht_n,
				};
				ht_up_foreach(c->attrs, canvas_attr_collect_cb, &collect_ctx);
				n_attrs = collect_ctx.count;
				if (n_attrs > 1) {
					qsort(attr_entries, n_attrs, sizeof(CanvasAttrEntry), canvas_attr_entry_cmp);
				}
				use_sorted_attrs = true;
			}
		}
	}

	olen = 0;
	for (y = 0; y < c->h; y++) {
		if (!is_first) {
			o[olen++] = '\n';
		}
		is_first = false;
		attr_x = 0;
		const char *row = c->b[y];
		const int blen = c->blen[y];
		const bool row_has_utf8 = !c->row_utf8 || c->row_utf8[y];
		if (use_sorted_attrs && n_attrs > 0) {
			ut64 row_start = (ut64)(int)(y * c->w);
			if (attr_idx > 0 && row_start <= attr_entries[attr_idx - 1].loc) {
				attr_idx = canvas_attr_lower_bound(attr_entries, n_attrs, row_start);
			}
		}
		for (x = 0; x < blen; x++) {
			ut8 ch = (ut8)row[x];
			if (!row_has_utf8 || (ch & 0xc0) != 0x80) {
				const char *atr = NULL;
				if (c->color) {
					if (use_sorted_attrs) {
						ut64 loc = (ut64)(int)(y * c->w + attr_x);
						while (attr_idx < n_attrs && attr_entries[attr_idx].loc < loc) {
							attr_idx++;
						}
						if (attr_idx < n_attrs && attr_entries[attr_idx].loc == loc) {
							atr = attr_entries[attr_idx].attr;
							attr_idx++;
						}
					} else {
						atr = __attributeAt(c, y * c->w + attr_x);
					}
				}
				if (atr) {
					size_t len = strlen(atr);
					memcpy(o + olen, atr, len);
					olen += len;
				}
				attr_x++;
				if (row_has_utf8 && ch >= 0xe0 && ch <= 0xf7) {
					RzCodePoint cp = 0;
					if (rz_utf8_decode((const ut8 *)(row + x), (size_t)(blen - x), &cp, false) > 0 &&
						rz_unicode_code_point_is_fullwidth(cp)) {
						attr_x++;
					}
				}
			}
			if (!ch || ch == '\n') {
				o[olen++] = ' ';
				continue;
			}
			if (ch >= RUNECODE_MIN && ch <= RUNECODE_MAX) {
				const char *rune = rz_cons_get_rune(ch);
				if (rune) {
					size_t rune_len = strlen(rune);
					memcpy(o + olen, rune, rune_len + 1);
					olen += rune_len;
					continue;
				}
			}
			o[olen++] = (char)ch;
		}
		while (olen > 0 && o[olen - 1] == ' ') {
			o[--olen] = '\0';
		}
	}
	free(attr_entries);
	o[olen] = '\0';
	return o;
}

RZ_API void rz_cons_canvas_print_region(RZ_NONNULL RZ_BORROW RzCons *cons, RzConsCanvas *c) {
	rz_return_if_fail(cons && c);
	char *o = rz_cons_canvas_to_string(c);
	if (RZ_STR_ISEMPTY(o)) {
		free(o);
		return;
	}
	rz_str_trim_tail(o);
	if (RZ_STR_ISNOTEMPTY(o)) {
		rz_cons_strcat(cons, o);
	}
	free(o);
}

RZ_API void rz_cons_canvas_print(RZ_NONNULL RZ_BORROW RzCons *cons, RzConsCanvas *c) {
	rz_return_if_fail(cons && c);
	char *o = rz_cons_canvas_to_string(c);
	if (!o) {
		return;
	}
	rz_cons_strcat(cons, o);
	free(o);
}

RZ_API int rz_cons_canvas_resize(RzConsCanvas *c, int w, int h) {
	if (!c || w < 0 || h <= 0) {
		return false;
	}
	// If new height is smaller than the old one - free unnecessary lines
	if (h < c->h) {
		for (size_t i = h; i < c->h; i++) {
			free(c->b[i]);
			c->b[i] = NULL;
		}
	}
	int *newblen = realloc(c->blen, sizeof(int) * h);
	if (!newblen) {
		rz_cons_canvas_free(c);
		return false;
	}
	c->blen = newblen;
	int *newbsize = realloc(c->bsize, sizeof(int) * h);
	if (!newbsize) {
		rz_cons_canvas_free(c);
		return false;
	}
	c->bsize = newbsize;
	char **newb = realloc(c->b, sizeof(char *) * h);
	if (!newb) {
		rz_cons_canvas_free(c);
		return false;
	}
	c->b = newb;
	bool *new_row_utf8 = realloc(c->row_utf8, sizeof(bool) * h);
	if (!new_row_utf8) {
		rz_cons_canvas_free(c);
		return false;
	}
	c->row_utf8 = new_row_utf8;
	char *newline = NULL;
	for (size_t i = 0; i < h; i++) {
		if (i < c->h) {
			newline = realloc(c->b[i], sizeof(char) * (w + 1));
		} else {
			newline = RZ_NEWS(char, w + 1);
		}
		c->blen[i] = w;
		c->bsize[i] = w + 1;
		c->b[i] = newline;
		if (!newline) {
			rz_cons_canvas_free(c);
			return false;
		}
	}
	c->w = w;
	c->h = h;
	c->x = 0;
	c->y = 0;
	rz_cons_canvas_clear(c);
	return true;
}

RZ_API void rz_cons_canvas_box(RzConsCanvas *c, int x, int y, int w, int h, const char *color) {
	rz_return_if_fail(c && w && h);

	if (color) {
		c->attr = color;
	}
	if (!c->color) {
		c->attr = Color_RESET;
	}
	char *row = malloc(w + 1);
	if (!row) {
		return;
	}

	bool use_utf8 = c->cons->use_utf8;
	bool use_utf8_curvy = c->cons->use_utf8_curvy;
	const char *hline = use_utf8 ? RUNECODESTR_LINE_HORIZ : "-";
	const char *vtmp = use_utf8 ? RUNECODESTR_LINE_VERT : "|";
	const char *tl_corner = use_utf8 ? (use_utf8_curvy ? RUNECODESTR_CURVE_CORNER_TL : RUNECODESTR_CORNER_TL) : ".";
	const char *tr_corner = use_utf8 ? (use_utf8_curvy ? RUNECODESTR_CURVE_CORNER_TR : RUNECODESTR_CORNER_TR) : ".";
	const char *bl_corner = use_utf8 ? (use_utf8_curvy ? RUNECODESTR_CURVE_CORNER_BL : RUNECODESTR_CORNER_BL) : "`";
	const char *br_corner = use_utf8 ? (use_utf8_curvy ? RUNECODESTR_CURVE_CORNER_BR : RUNECODESTR_CORNER_BR) : "'";
	int i, x_mod;
	int roundcorners = 0;
	char *row_ptr;

	RzStrBuf *vline = rz_strbuf_new(NULL);
	rz_strbuf_appendf(vline, Color_RESET "%s%s", color, vtmp);

	row[0] = roundcorners ? '.' : tl_corner[0];
	if (w > 2) {
		memset(row + 1, hline[0], w - 2);
	}
	if (w > 1) {
		row[w - 1] = roundcorners ? '.' : tr_corner[0];
	}
	row[w] = 0;

	row_ptr = row;
	x_mod = x;
	if (x < -c->sx) {
		x_mod = RZ_MIN(-c->sx, x_mod + w);
		row_ptr += x_mod - x;
	}
	if (G(x_mod, y)) {
		W(row_ptr);
	}
	if (G(x_mod, y + h - 1)) {
		row[0] = roundcorners ? '\'' : bl_corner[0];
		row[w - 1] = roundcorners ? '\'' : br_corner[0];
		W(row_ptr);
	}
	for (i = 1; i < h - 1; i++) {
		if (G(x, y + i)) {
			W(rz_strbuf_get(vline));
		}
		if (G(x + w - 1, y + i)) {
			W(rz_strbuf_get(vline));
		}
	}
	free(row);
	rz_strbuf_free(vline);
	if (color) {
		c->attr = Color_RESET;
	}
}

RZ_API void rz_cons_canvas_fill(RzConsCanvas *c, int x, int y, int w, int h, char ch) {
	int i;
	if (w < 0) {
		return;
	}
	char *row = malloc(w + 1);
	if (!row) {
		return;
	}
	memset(row, ch, w);
	row[w] = 0;
	for (i = 0; i < h; i++) {
		if (G(x, y + i)) {
			W(row);
		}
	}
	free(row);
}

RZ_API void rz_cons_canvas_line(RZ_NONNULL RZ_BORROW RzCons *cons, RzConsCanvas *c, int x, int y, int x2, int y2, RzCanvasLineStyle *style) {
	rz_return_if_fail(cons && c);
	if (c->linemode) {
		rz_cons_canvas_line_square(cons, c, x, y, x2, y2, style);
	} else {
		rz_cons_canvas_line_diagonal(cons, c, x, y, x2, y2, style);
	}
}
