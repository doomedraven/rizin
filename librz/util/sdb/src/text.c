// SPDX-FileCopyrightText: 2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: MIT

#include "sdb.h"

#include <rz_util/rz_log.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#if HAVE_HEADER_SYS_MMAN_H
#include <sys/mman.h>
#endif
#include "sdb_private.h"

/**
 * ********************
 * Plaintext SDB Format
 * ********************
 *
 * Files are UTF-8 and use '\n' line endings. Always.
 *
 * Lines starting with '/' denote the path of the namespace for the following data:
 *
 *   /some/namespace
 *
 * The default path is root, just a slash also means root.
 * These paths are always absolute from the root. Characters that must be escaped in a path are: '/', '\\', '\n', '\r':
 *
 *   /s\/ome/name\nspa\\ce
 *
 * SDB entries are written each as a single k=v line:
 *
 *   somekey=somevalue
 *
 * To distinguish these from path lines, if there is a leading '/' in the key, it must be escaped
 * (slashes later in the line don't have to be escaped):
 *
 *   \/slashedkey=somevalue
 *
 * Other than that, at any postion, '\\', '\n' and '\r' must be escaped:
 *
 *   some\\key=some\nvalue
 *
 * In the key, '=' must also be escaped (not necessary in the value):
 *
 *   some\=key=some=value
 *
 * --------
 * Example:
 *
 *   /
 *   key=intheroot
 *   \/slashedkey=somevalue
 *   some\\key=some\nvalue
 *   some\=key=some=value
 *
 *   /subns
 *   some=stuff in the sub-namespace
 *
 *   /subns/deeper
 *   this=is in /subns/deeper
 *
 */

static int cmp_ns(const void *a, const void *b, void *user) {
	const SdbNs *nsa = a;
	const SdbNs *cia = b;
	return strcmp(nsa->name, cia->name);
}

typedef struct {
	int fd;
	size_t len;
	bool ok;
	char buf[65536];
} SdbTextBuf;

static void text_buf_raw_write(SdbTextBuf *tb, const char *data, size_t sz) {
	if (!tb->ok) {
		return;
	}
	while (sz > 0) {
#if __WINDOWS__
		unsigned int chunk = sz > (size_t)INT_MAX ? (unsigned int)INT_MAX : (unsigned int)sz;
		ssize_t written = write(tb->fd, data, chunk);
#else
		ssize_t written = write(tb->fd, data, sz);
#endif
		if (written < 0) {
			if (errno == EINTR) {
				continue;
			}
			RZ_LOG_ERROR("sdb: write failed: %s\n", strerror(errno));
			tb->ok = false;
			return;
		}
		if (written == 0 || (size_t)written > sz) {
			RZ_LOG_ERROR("sdb: short or invalid write\n");
			tb->ok = false;
			return;
		}
		data += (size_t)written;
		sz -= (size_t)written;
	}
}

static void text_buf_flush(SdbTextBuf *tb) {
	if (tb->len > 0) {
		text_buf_raw_write(tb, tb->buf, tb->len);
		tb->len = 0;
	}
}

static void text_buf_write(SdbTextBuf *tb, const char *data, size_t sz) {
	if (!tb->ok) {
		return;
	}
	if (sz >= sizeof(tb->buf)) {
		text_buf_flush(tb);
		text_buf_raw_write(tb, data, sz);
		return;
	}
	if (tb->len + sz > sizeof(tb->buf)) {
		text_buf_flush(tb);
		if (!tb->ok) {
			return;
		}
	}
	memcpy(tb->buf + tb->len, data, sz);
	tb->len += sz;
}

// n = position we are currently looking at
// p = position until we have already written everything
// flush a block of text that doesn't have to be escaped
#define FLUSH \
	do { \
		if (p != n) { \
			text_buf_write(tb, p, n - p); \
			p = n; \
		} \
	} while (0)
// write and escape a string from str to tb
#define ESCAPE_LOOP(tb, str, escapes) \
	do { \
		const char *p = str; \
		const char *n = p; \
		while (*n) { \
			switch (*n) { escapes } \
			n++; \
		} \
		FLUSH; \
	} while (0)
#define ESCAPE(c, repl, replsz) \
	case c: \
		FLUSH; \
		p++; \
		text_buf_write(tb, "\\" repl, replsz + 1); \
		break;

static void write_path(SdbTextBuf *tb, RzList /*<char *>*/ *path) {
	text_buf_write(tb, "/", 1); // always print a /, even if path is empty
	RzListIter *it;
	const char *path_token;
	bool first = true;
	rz_list_foreach (path, it, path_token) {
		if (first) {
			first = false;
		} else {
			text_buf_write(tb, "/", 1);
		}
		ESCAPE_LOOP(tb, path_token,
			ESCAPE('\\', "\\", 1);
			ESCAPE('/', "/", 1);
			ESCAPE('\n', "n", 1);
			ESCAPE('\r', "r", 1););
	}
}

static void write_key(SdbTextBuf *tb, const char *k) {
	// escape leading '/'
	if (*k == '/') {
		text_buf_write(tb, "\\", 1);
	}
	ESCAPE_LOOP(tb, k,
		ESCAPE('\\', "\\", 1);
		ESCAPE('=', "=", 1);
		ESCAPE('\n', "n", 1);
		ESCAPE('\r', "r", 1););
}

static void write_value(SdbTextBuf *tb, const char *v) {
	ESCAPE_LOOP(tb, v,
		ESCAPE('\\', "\\", 1);
		ESCAPE('\n', "n", 1);
		ESCAPE('\r', "r", 1););
}
#undef FLUSH
#undef ESCAPE_LOOP
#undef ESCAPE

static bool save_kv_cb(void *user, const SdbKv *kv) {
	SdbTextBuf *tb = (SdbTextBuf *)user;
	write_key(tb, sdbkv_key(kv));
	text_buf_write(tb, "=", 1);
	write_value(tb, sdbkv_value(kv));
	text_buf_write(tb, "\n", 1);
	return true;
}

static bool text_save(Sdb *s, SdbTextBuf *tb, bool sort, RzList /*<char *>*/ *path) {
	// path
	write_path(tb, path);
	text_buf_write(tb, "\n", 1);

	// k=v entries
	if (sort) {
		RzPVector *items = sdb_get_items(s, true);
		void **it;
		rz_pvector_foreach (items, it) {
			SdbKv *kv = *it;
			save_kv_cb(tb, kv);
		}
		rz_pvector_free(items);
	} else {
		// This is faster when sorting is not needed.
		sdb_foreach(s, save_kv_cb, tb);
	}

	// sub-namespaces
	RzList *l = s->ns;
	if (sort) {
		l = rz_list_clone(l);
		rz_list_sort(l, cmp_ns, NULL);
	}
	SdbNs *ns;
	RzListIter *it;
	rz_list_foreach (l, it, ns) {
		text_buf_write(tb, "\n", 1);
		rz_list_append(path, ns->name);
		text_save(ns->sdb, tb, sort, path);
		rz_list_pop(path);
	}
	if (l != s->ns) {
		rz_list_free(l);
	}

	return true;
}

/**
 * \brief Save an Sdb database in plaintext format to a file descriptor using buffered writes.
 * \param s Sdb instance to serialize
 * \param fd Destination file descriptor
 * \param sort Whether to sort keys and sub-namespaces lexicographically
 * \return true on success, false on allocation or write failure
 */
RZ_API bool sdb_text_save_fd(Sdb *s, int fd, bool sort) {
	if (!s || fd < 0) {
		return false;
	}
	RzList *path = rz_list_new();
	if (!path) {
		return false;
	}
	SdbTextBuf *tb = malloc(sizeof(SdbTextBuf));
	if (!tb) {
		rz_list_free(path);
		return false;
	}
	tb->fd = fd;
	tb->len = 0;
	tb->ok = true;
	bool r = text_save(s, tb, sort, path);
	text_buf_flush(tb);
	bool ok = r && tb->ok;
	free(tb);
	rz_list_free(path);
	return ok;
}

RZ_API bool sdb_text_save(Sdb *s, const char *file, bool sort) {
	int fd = open(file, O_WRONLY | O_CREAT | O_TRUNC | O_BINARY, 0644);
	if (fd < 0) {
		return false;
	}
	bool r = sdb_text_save_fd(s, fd, sort);
	close(fd);
	return r;
}

static inline char unescape_raw_char(char c) {
	switch (c) {
	case 'n':
		return '\n';
	case 'r':
		return '\r';
	case 't':
		return '\t';
	default:
		return c;
	}
}

static inline void load_set_kv(Sdb *db, const char *k, char *v) {
	if (!*k || !*v) {
		return;
	}
	if (db->fd == -1 && db->db.fd == -1 && !db->db.map) {
		ht_ss_update(db->ht, k, v);
	} else {
		sdb_set(db, k, v);
	}
}

// Process a namespace path line starting with '/' in-place and return the active Sdb.
// Assumes line[0..len] is writable (at least len + 1 bytes).
static Sdb *load_process_path_line(Sdb *root_db, char *line, size_t len) {
	Sdb *cur_db = root_db;
	size_t token_start = 1;
	size_t w = 1;
	bool unescape = false;
	for (size_t i = 1; i < len; i++) {
		char c = line[i];
		if (unescape) {
			line[w++] = unescape_raw_char(c);
			unescape = false;
		} else if (c == '\\') {
			unescape = true;
		} else if (c == '/') {
			line[w] = '\0';
			if (line[token_start]) {
				cur_db = sdb_ns(cur_db, line + token_start, 1);
				if (!cur_db) {
					return root_db;
				}
			}
			token_start = i + 1;
			w = i + 1;
		} else {
			line[w++] = c;
		}
	}
	line[w] = '\0';
	if (line[token_start]) {
		cur_db = sdb_ns(cur_db, line + token_start, 1);
		if (!cur_db) {
			return root_db;
		}
	}
	return cur_db;
}

// Process a k=v line in-place and store it into cur_db.
// Assumes line[0..len] is writable (at least len + 1 bytes).
static void load_process_kv_line(Sdb *cur_db, char *line, size_t len) {
	char *bs = memchr(line, '\\', len);
	if (!bs) {
		char *eq = memchr(line, '=', len);
		if (!eq) {
			return;
		}
		*eq = '\0';
		line[len] = '\0';
		load_set_kv(cur_db, line, eq + 1);
		return;
	}

	size_t bs_off = (size_t)(bs - line);
	char *eq = bs_off ? memchr(line, '=', bs_off) : NULL;
	char *val_start = NULL;
	size_t i = bs_off;
	size_t w = bs_off;
	bool unescape = false;

	if (eq) {
		// Key has no escapes; unescape value starting from the first backslash
		*eq = '\0';
		if (!*line) {
			return;
		}
		val_start = eq + 1;
	} else {
		// Key contains at least one escape; unescape key up to the first unescaped '='
		for (; i < len; i++) {
			char c = line[i];
			if (unescape) {
				line[w++] = unescape_raw_char(c);
				unescape = false;
			} else if (c == '\\') {
				unescape = true;
			} else if (c == '=') {
				line[w] = '\0';
				val_start = line + i + 1;
				i++;
				w = i;
				break;
			} else {
				line[w++] = c;
			}
		}
		if (!val_start || !*line) {
			return;
		}
		char *val_bs = i < len ? memchr(line + i, '\\', len - i) : NULL;
		if (!val_bs) {
			line[len] = '\0';
			load_set_kv(cur_db, line, val_start);
			return;
		}
		i = (size_t)(val_bs - line);
		w = i;
	}

	for (; i < len; i++) {
		char c = line[i];
		if (unescape) {
			line[w++] = unescape_raw_char(c);
			unescape = false;
		} else if (c == '\\') {
			unescape = true;
		} else {
			line[w++] = c;
		}
	}
	line[w] = '\0';
	load_set_kv(cur_db, line, val_start);
}

RZ_API bool sdb_text_load_buf(Sdb *s, char *buf, size_t sz) {
	if (!sz) {
		return true;
	}
	if (!s || !buf) {
		return false;
	}
	Sdb *cur_db = s;
	char *cur = buf;
	char *end = buf + sz;
	char *next_nl = cur;
	bool nl_exhausted = false;

	while (cur < end) {
		if (!nl_exhausted && cur >= next_nl) {
			next_nl = memchr(cur, '\n', (size_t)(end - cur));
			if (!next_nl) {
				nl_exhausted = true;
				next_nl = end;
			}
		}
		char *limit = next_nl;
		char *cr = memchr(cur, '\r', (size_t)(limit - cur));
		char *line_end = cr ? cr : limit;
		size_t len = (size_t)(line_end - cur);

		if (!len) {
			cur = line_end + 1;
			continue;
		}

		if (line_end == end) {
			// Final line without trailing newline needs room for one additional NUL byte
			char *linebuf = malloc(len + 1);
			if (!linebuf) {
				return false;
			}
			memcpy(linebuf, cur, len);
			linebuf[len] = '\0';
			if (linebuf[0] == '/') {
				cur_db = load_process_path_line(s, linebuf, len);
			} else {
				load_process_kv_line(cur_db, linebuf, len);
			}
			free(linebuf);
			break;
		}

		if (cur[0] == '/') {
			cur_db = load_process_path_line(s, cur, len);
		} else {
			load_process_kv_line(cur_db, cur, len);
		}
		cur = line_end + 1;
	}
	return true;
}

RZ_API bool sdb_text_load(Sdb *s, const char *file) {
	int fd = open(file, O_RDONLY | O_BINARY);
	if (fd < 0) {
		return false;
	}
	bool r = false;
	struct stat st;
	if (fstat(fd, &st) || !st.st_size) {
		goto beach;
	}
#if HAVE_HEADER_SYS_MMAN_H
	char *x = mmap(0, st.st_size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	if (x == MAP_FAILED) {
		goto beach;
	}
#else
	char *x = calloc(1, st.st_size);
	if (!x) {
		goto beach;
	}
	if (read(fd, x, st.st_size) != st.st_size) {
		free(x);
		goto beach;
	}
#endif
	r = sdb_text_load_buf(s, x, st.st_size);
#if HAVE_HEADER_SYS_MMAN_H
	munmap(x, st.st_size);
#else
	free(x);
#endif
beach:
	close(fd);
	return r;
}
