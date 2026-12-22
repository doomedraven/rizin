// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2018-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>

#define LANGUAGE_WITH_BLOCKS               " with blocks"
#define language_apply_blocks_mask(x, b)   (b ? (RZ_BIN_LANGUAGE_BLOCKS | (x)) : (x))
#define language_apply_blocks_string(x, b) (RZ_BIN_LANGUAGE_HAS_BLOCKS(x) ? (b LANGUAGE_WITH_BLOCKS) : (b))

static inline bool check_rust(RzBinSymbol *sym) {
	return strstr(sym->name, "_$LT$") ||
		strstr(sym->name, "rust_oom");
}

#define RUST_SECTION_SCAN_LIMIT (8 * 1024 * 1024)
#define RUST_SECTION_CHUNK_SZ   (64 * 1024)
#define RUST_SECTION_OVERLAP    64

typedef struct {
	const char *str;
	size_t len;
	size_t anchor;
} RustMarker;

typedef struct {
	ut8 anchor_ch;
	const RustMarker *markers;
	size_t count;
} RustMarkerGroup;

#define RUST_MARKER_INIT(lit, anc) { lit, sizeof(lit) - 1, anc },
#define RUST_MARKER_CHECK(lit, anc) \
	RZ_STATIC_ASSERT((anc) < sizeof(lit) - 1 && sizeof(lit) - 1 <= RUST_SECTION_OVERLAP);

/**
 * \brief Search \p buf for any marker sharing the anchor byte \p group->anchor_ch.
 */
static bool buf_contains_marker_group(RZ_NONNULL const ut8 *buf, size_t len, RZ_NONNULL const RustMarkerGroup *group) {
	const ut8 *p = buf;
	size_t rem = len;
	while (rem > 0) {
		const ut8 *hit = memchr(p, group->anchor_ch, rem);
		if (!hit) {
			return false;
		}
		size_t pos = (size_t)(hit - buf);
		for (size_t i = 0; i < group->count; i++) {
			const RustMarker *m = &group->markers[i];
			if (pos >= m->anchor && len - (pos - m->anchor) >= m->len &&
				!memcmp(hit - m->anchor, m->str, m->len)) {
				return true;
			}
		}
		size_t adv = (size_t)(hit - p) + 1;
		p += adv;
		rem -= adv;
	}
	return false;
}

#define RUST_MARKER_ANCHOR_UNWRAP_BACKTICK   7
#define RUST_MARKER_ANCHOR_OOB_COLON         19
#define RUST_MARKER_ANCHOR_FATAL_ERROR_COLON 19
#define RUST_MARKER_ANCHOR_LIBRARY_Y         7
#define RUST_MARKER_ANCHOR_CARGO_REGISTRY_Y  14
#define RUST_MARKER_ANCHOR_CORE_PANICKING_K  14
#define RUST_MARKER_ANCHOR_STD_PANICKING_K   13
#define RUST_MARKER_ANCHOR_UNWIND_W          13

#define RUST_MARKERS_BACKTICK(X) \
	X("called `Option::unwrap()` on a `None` value", RUST_MARKER_ANCHOR_UNWRAP_BACKTICK) \
	X("called `Result::unwrap()` on an `Err` value", RUST_MARKER_ANCHOR_UNWRAP_BACKTICK)

#define RUST_MARKERS_COLON(X) \
	X("index out of bounds: the len is ", RUST_MARKER_ANCHOR_OOB_COLON) \
	X("fatal runtime error: Rust ", RUST_MARKER_ANCHOR_FATAL_ERROR_COLON)

#define RUST_MARKERS_Y(X) \
	X("/library/core/src/", RUST_MARKER_ANCHOR_LIBRARY_Y) \
	X("\\library\\core\\src\\", RUST_MARKER_ANCHOR_LIBRARY_Y) \
	X("/library/std/src/", RUST_MARKER_ANCHOR_LIBRARY_Y) \
	X("\\library\\std\\src\\", RUST_MARKER_ANCHOR_LIBRARY_Y) \
	X(".cargo/registry/src/", RUST_MARKER_ANCHOR_CARGO_REGISTRY_Y) \
	X(".cargo\\registry\\src\\", RUST_MARKER_ANCHOR_CARGO_REGISTRY_Y)

#define RUST_MARKERS_K(X) \
	X("core/src/panicking.rs", RUST_MARKER_ANCHOR_CORE_PANICKING_K) \
	X("core\\src\\panicking.rs", RUST_MARKER_ANCHOR_CORE_PANICKING_K) \
	X("std/src/panicking.rs", RUST_MARKER_ANCHOR_STD_PANICKING_K) \
	X("std\\src\\panicking.rs", RUST_MARKER_ANCHOR_STD_PANICKING_K)

#define RUST_MARKERS_W(X) \
	X("rust_begin_unwind", RUST_MARKER_ANCHOR_UNWIND_W)

/**
 * \brief Check whether \p buf contains any Rust runtime, stdlib, or Cargo marker string.
 */
static bool section_has_rust_marker(RZ_NONNULL const ut8 *buf, size_t len) {
	RUST_MARKERS_BACKTICK(RUST_MARKER_CHECK)
	RUST_MARKERS_COLON(RUST_MARKER_CHECK)
	RUST_MARKERS_Y(RUST_MARKER_CHECK)
	RUST_MARKERS_K(RUST_MARKER_CHECK)
	RUST_MARKERS_W(RUST_MARKER_CHECK)
	static const RustMarker backtick_markers[] = { RUST_MARKERS_BACKTICK(RUST_MARKER_INIT) };
	static const RustMarker colon_markers[] = { RUST_MARKERS_COLON(RUST_MARKER_INIT) };
	static const RustMarker y_markers[] = { RUST_MARKERS_Y(RUST_MARKER_INIT) };
	static const RustMarker k_markers[] = { RUST_MARKERS_K(RUST_MARKER_INIT) };
	static const RustMarker w_markers[] = { RUST_MARKERS_W(RUST_MARKER_INIT) };
	static const RustMarkerGroup groups[] = {
		{ '`', backtick_markers, RZ_ARRAY_SIZE(backtick_markers) },
		{ ':', colon_markers, RZ_ARRAY_SIZE(colon_markers) },
		{ 'y', y_markers, RZ_ARRAY_SIZE(y_markers) },
		{ 'k', k_markers, RZ_ARRAY_SIZE(k_markers) },
		{ 'w', w_markers, RZ_ARRAY_SIZE(w_markers) },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(groups); i++) {
		if (buf_contains_marker_group(buf, len, &groups[i])) {
			return true;
		}
	}
	return false;
}

#undef RUST_MARKERS_BACKTICK
#undef RUST_MARKERS_COLON
#undef RUST_MARKERS_Y
#undef RUST_MARKERS_K
#undef RUST_MARKERS_W
#undef RUST_MARKER_INIT
#undef RUST_MARKER_CHECK

#undef RUST_MARKER_ANCHOR_UNWRAP_BACKTICK
#undef RUST_MARKER_ANCHOR_OOB_COLON
#undef RUST_MARKER_ANCHOR_FATAL_ERROR_COLON
#undef RUST_MARKER_ANCHOR_LIBRARY_Y
#undef RUST_MARKER_ANCHOR_CARGO_REGISTRY_Y
#undef RUST_MARKER_ANCHOR_CORE_PANICKING_K
#undef RUST_MARKER_ANCHOR_STD_PANICKING_K
#undef RUST_MARKER_ANCHOR_UNWIND_W

/**
 * \brief Check whether \p o contains a `.rustc` or Mach-O `__rustc` metadata section.
 */
static bool has_rustc_section(RZ_NONNULL const RzBinObject *o) {
	if (!o->sections) {
		return false;
	}
	void **iter;
	RzBinSection *section;
	rz_pvector_foreach (o->sections, iter) {
		section = *iter;
		if (!section || section->is_segment || !section->name) {
			continue;
		}
		if (rz_str_endswith(section->name, ".rustc") ||
			rz_str_endswith(section->name, "__rustc")) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Match standard read-only data sections across ELF, PE, and Mach-O.
 */
static bool is_rust_scan_section(RZ_NULLABLE const RzBinSection *sec) {
	if (!sec || sec->is_segment || !sec->name || !sec->size) {
		return false;
	}
	return strstr(sec->name, "rodata") ||
		strstr(sec->name, "rdata") ||
		rz_str_endswith(sec->name, "__const") ||
		rz_str_endswith(sec->name, "__cstring");
}

/**
 * \brief Return true if \p name is a Mach-O executable code section.
 */
static bool is_macho_code_section(RZ_NONNULL const char *name) {
	return rz_str_endswith(name, "__text") ||
		rz_str_endswith(name, "__stubs") ||
		rz_str_endswith(name, "__stub_helper");
}

/**
 * \brief Match readable non-code sections when a binary has no standard read-only section name.
 */
static bool is_rust_fallback_section(RZ_NULLABLE const RzBinSection *sec, bool is_macho) {
	static const char *const excluded[] = {
		".rsrc",
		".reloc",
		".pdata",
		".idata",
		".eh_frame",
		".symtab",
		".strtab",
		".shstrtab",
	};
	if (!sec || sec->is_segment || !sec->size || !(sec->perm & RZ_PERM_R)) {
		return false;
	}
	if (is_macho ? (sec->name && is_macho_code_section(sec->name)) : (sec->perm & RZ_PERM_X)) {
		return false;
	}
	if (!sec->name) {
		return true;
	}
	if (rz_str_startswith(sec->name, ".debug")) {
		return false;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(excluded); i++) {
		if (RZ_STR_EQ(sec->name, excluded[i])) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Scan up to \p *remaining_budget bytes of \p section in \p buf for Rust marker strings.
 */
static bool scan_section_for_rust_markers(RZ_NONNULL RzBuffer *buf, ut64 buf_size, ut64 loadaddr,
	RZ_NONNULL const RzBinSection *section, RZ_NONNULL ut8 *chunk, RZ_NONNULL RZ_INOUT ut64 *remaining_budget) {
	if (section->paddr < loadaddr) {
		return false;
	}
	ut64 buf_off = section->paddr - loadaddr;
	if (buf_off >= buf_size) {
		return false;
	}
	ut64 avail = buf_size - buf_off;
	ut64 to_scan = RZ_MIN(RZ_MIN(section->size, avail), *remaining_budget);
	ut64 scanned = 0;
	size_t carry = 0;
	bool found = false;
	while (scanned < to_scan) {
		size_t want = (size_t)RZ_MIN(
			(ut64)RUST_SECTION_CHUNK_SZ, to_scan - scanned);
		st64 got = rz_buf_read_at(
			buf, buf_off + scanned, chunk + carry, want);
		if (got <= 0) {
			break;
		}
		size_t total = carry + (size_t)got;
		if (section_has_rust_marker(chunk, total)) {
			found = true;
			break;
		}
		scanned += (ut64)got;
		if (scanned < to_scan) {
			carry = RZ_MIN(total, (size_t)RUST_SECTION_OVERLAP);
			memmove(chunk, chunk + total - carry, carry);
		}
	}
	*remaining_budget -= scanned;
	return found;
}

/**
 * \brief Scan read-only sections of \p binfile (falling back to readable non-code sections) for Rust markers.
 */
static bool check_rust_sections(RZ_NONNULL RzBinFile *binfile, bool is_macho) {
	RzBinObject *o = binfile->o;
	if (!o->sections || rz_pvector_empty(o->sections) || !binfile->buf) {
		return false;
	}
	ut64 buf_size = rz_buf_size(binfile->buf);
	if (!buf_size || buf_size == UT64_MAX) {
		return false;
	}
	ut8 *chunk = malloc(RUST_SECTION_CHUNK_SZ + RUST_SECTION_OVERLAP);
	if (!chunk) {
		return false;
	}
	ut64 loadaddr = o->opts.loadaddr;
	ut64 remaining_budget = RUST_SECTION_SCAN_LIMIT;
	bool found = false;
	bool scanned_named = false;
	void **iter;
	RzBinSection *section;
	rz_pvector_foreach (o->sections, iter) {
		section = *iter;
		if (!is_rust_scan_section(section)) {
			continue;
		}
		ut64 before = remaining_budget;
		if (scan_section_for_rust_markers(
			    binfile->buf, buf_size, loadaddr, section, chunk, &remaining_budget)) {
			found = true;
			break;
		}
		if (remaining_budget < before) {
			scanned_named = true;
		}
		if (!remaining_budget) {
			break;
		}
	}
	if (found || scanned_named) {
		free(chunk);
		return found;
	}
	rz_pvector_foreach (o->sections, iter) {
		section = *iter;
		if (!is_rust_fallback_section(section, is_macho)) {
			continue;
		}
		if (scan_section_for_rust_markers(
			    binfile->buf, buf_size, loadaddr, section, chunk, &remaining_budget)) {
			found = true;
			break;
		}
		if (!remaining_budget) {
			break;
		}
	}
	free(chunk);
	return found;
}

#define RUST_SECTION_CHUNK_SZ (64 * 1024)

/**
 * \brief Marker specification pairing a Rust runtime/stdlib string with a rare
 *        anchor byte used to filter candidate positions via `memchr()`.
 *
 * Entries sharing the same anchor byte must be contiguous so they are grouped
 * into a single `memchr()` pass (5 passes instead of 15, avoiding high-frequency
 * leading characters like `'c'`, `'/'`, or `'s'`).
 */
typedef struct {
	ut8 anchor;
	const char *str;
} RustMarkerSpec;

static const RustMarkerSpec rust_marker_specs[] = {
	{ '`', "called `Option::unwrap()` on a `None` value" },
	{ '`', "called `Result::unwrap()` on an `Err` value" },
	{ ':', "index out of bounds: the len is " },
	{ ':', "fatal runtime error: Rust " },
	{ 'y', "/library/core/src/" },
	{ 'y', "\\library\\core\\src\\" },
	{ 'y', "/library/std/src/" },
	{ 'y', "\\library\\std\\src\\" },
	{ 'y', ".cargo/registry/src/" },
	{ 'y', ".cargo\\registry\\src\\" },
	{ 'k', "core/src/panicking.rs" },
	{ 'k', "core\\src\\panicking.rs" },
	{ 'k', "std/src/panicking.rs" },
	{ 'k', "std\\src\\panicking.rs" },
	{ 'w', "rust_begin_unwind" },
};

typedef struct {
	const char *str;
	size_t len;
	size_t anchor_off;
} RustMarker;

typedef struct {
	ut8 anchor;
	size_t start;
	size_t count;
} RustMarkerGroup;

typedef struct {
	RustMarker markers[RZ_ARRAY_SIZE(rust_marker_specs)];
	RustMarkerGroup groups[RZ_ARRAY_SIZE(rust_marker_specs)];
	size_t n_groups;
	size_t max_len;
} RustMarkerTable;

/**
 * \brief Resolve anchor offsets and group contiguous entries in \c rust_marker_specs.
 */
static void compile_rust_markers(RZ_NONNULL RZ_OUT RustMarkerTable *tbl) {
	rz_return_if_fail(tbl);
	tbl->n_groups = 0;
	tbl->max_len = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rust_marker_specs); i++) {
		const char *s = rust_marker_specs[i].str;
		ut8 anchor = rust_marker_specs[i].anchor;
		const char *anc = strchr(s, anchor);
		rz_return_if_fail(anc);
		size_t len = strlen(s);
		tbl->markers[i].str = s;
		tbl->markers[i].len = len;
		tbl->markers[i].anchor_off = (size_t)(anc - s);
		if (len > tbl->max_len) {
			tbl->max_len = len;
		}
		if (!tbl->n_groups || tbl->groups[tbl->n_groups - 1].anchor != anchor) {
			tbl->groups[tbl->n_groups].anchor = anchor;
			tbl->groups[tbl->n_groups].start = i;
			tbl->groups[tbl->n_groups].count = 1;
			tbl->n_groups++;
		} else {
			tbl->groups[tbl->n_groups - 1].count++;
		}
	}
}

/**
 * \brief Search \p buf for any marker sharing the anchor byte \p group->anchor.
 */
static bool buf_contains_marker_group(RZ_NONNULL const ut8 *buf, size_t len,
	RZ_NONNULL const RustMarkerTable *tbl, RZ_NONNULL const RustMarkerGroup *group) {
	rz_return_val_if_fail(buf && tbl && group, false);
	const ut8 *p = buf;
	size_t rem = len;
	while (rem > 0) {
		const ut8 *hit = memchr(p, group->anchor, rem);
		if (!hit) {
			return false;
		}
		size_t pos = (size_t)(hit - buf);
		for (size_t i = group->start; i < group->start + group->count; i++) {
			const RustMarker *m = &tbl->markers[i];
			if (pos >= m->anchor_off && len - (pos - m->anchor_off) >= m->len &&
				!memcmp(hit - m->anchor_off, m->str, m->len)) {
				return true;
			}
		}
		size_t adv = (size_t)(hit - p) + 1;
		p += adv;
		rem -= adv;
	}
	return false;
}

/**
 * \brief Check whether \p buf contains any Rust runtime, stdlib, or Cargo marker string.
 */
static bool section_has_rust_marker(RZ_NONNULL const ut8 *buf, size_t len, RZ_NONNULL const RustMarkerTable *tbl) {
	rz_return_val_if_fail(buf && tbl, false);
	for (size_t i = 0; i < tbl->n_groups; i++) {
		if (buf_contains_marker_group(buf, len, tbl, &tbl->groups[i])) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Check whether \p o contains a `.rustc` (ELF/PE) or Mach-O `.__rustc` metadata section.
 */
static bool has_rustc_section(RZ_NONNULL const RzBinObject *o, bool is_macho) {
	rz_return_val_if_fail(o, false);
	if (!o->sections) {
		return false;
	}
	void **iter;
	RzBinSection *section;
	rz_pvector_foreach (o->sections, iter) {
		section = *iter;
		if (!section || section->is_segment || !section->name) {
			continue;
		}
		if (RZ_STR_EQ(section->name, ".rustc") ||
			(is_macho && rz_str_endswith(section->name, ".__rustc"))) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Match standard read-only data sections across ELF, PE, and Mach-O.
 */
static bool is_rust_scan_section(RZ_NULLABLE const RzBinSection *sec, bool is_macho) {
	if (!sec || sec->is_segment || !sec->name || !sec->size || !(sec->perm & RZ_PERM_R)) {
		return false;
	}
	if (rz_bin_section_is_rodata(sec)) {
		return true;
	}
	return is_macho && rz_str_endswith(sec->name, ".__cstring");
}

/**
 * \brief Return true if \p name is a Mach-O executable code section.
 */
static bool is_macho_code_section(RZ_NONNULL const char *name) {
	rz_return_val_if_fail(name, false);
	return rz_str_endswith(name, ".__text") ||
		rz_str_endswith(name, ".__stubs") ||
		rz_str_endswith(name, ".__stub_helper");
}

/**
 * \brief Match readable non-code sections when a binary has no standard read-only section name.
 */
static bool is_rust_fallback_section(RZ_NULLABLE const RzBinSection *sec, bool is_macho) {
	/* Skip sections that hold binary metadata, already-inspected tables, or embedded resources */
	static const char *const excluded[] = {
		".rsrc", /* PE resources (icons, manifests, embedded payloads; high FP risk) */
		".reloc", /* PE base relocation table */
		".pdata", /* PE exception/unwind directory */
		".idata", /* PE import directory (already checked via o->imports) */
		".eh_frame", /* DWARF CFI unwind tables */
		".symtab", /* ELF symbol table (already checked via o->symbols) */
		".strtab", /* ELF symbol string table (already checked via o->symbols) */
		".shstrtab", /* ELF section header string table */
	};
	if (!sec || sec->is_segment || !sec->size || !(sec->perm & RZ_PERM_R)) {
		return false;
	}
	if (is_macho ? (sec->name && is_macho_code_section(sec->name)) : (sec->perm & RZ_PERM_X)) {
		return false;
	}
	if (!sec->name) {
		return true;
	}
	if (rz_str_startswith(sec->name, ".debug")) {
		return false;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(excluded); i++) {
		if (RZ_STR_EQ(sec->name, excluded[i])) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Scan up to \p *remaining_budget bytes of \p section in \p buf for Rust marker strings.
 */
static bool scan_section_for_rust_markers(RZ_NONNULL RzBuffer *buf, ut64 buf_size, ut64 loadaddr,
	RZ_NONNULL const RzBinSection *section, RZ_NONNULL const RustMarkerTable *tbl,
	RZ_NONNULL ut8 *chunk, size_t overlap, RZ_NONNULL RZ_INOUT ut64 *remaining_budget) {
	rz_return_val_if_fail(buf && section && tbl && chunk && remaining_budget, false);
	if (section->paddr < loadaddr) {
		return false;
	}
	ut64 buf_off = section->paddr - loadaddr;
	if (buf_off >= buf_size) {
		return false;
	}
	ut64 avail = buf_size - buf_off;
	ut64 to_scan = RZ_MIN(RZ_MIN(section->size, avail), *remaining_budget);
	ut64 scanned = 0;
	size_t carry = 0;
	bool found = false;
	while (scanned < to_scan) {
		size_t want = (size_t)RZ_MIN(
			(ut64)RUST_SECTION_CHUNK_SZ, to_scan - scanned);
		st64 got = rz_buf_read_at(
			buf, buf_off + scanned, chunk + carry, want);
		if (got <= 0) {
			break;
		}
		size_t total = carry + (size_t)got;
		if (section_has_rust_marker(chunk, total, tbl)) {
			found = true;
			break;
		}
		scanned += (ut64)got;
		if (scanned < to_scan) {
			carry = RZ_MIN(total, overlap);
			memmove(chunk, chunk + total - carry, carry);
		}
	}
	*remaining_budget -= scanned;
	return found;
}

/**
 * \brief Scan read-only sections of \p binfile (falling back to readable non-code sections) for Rust markers.
 */
static bool check_rust_sections(RZ_NONNULL RzBinFile *binfile, bool is_macho) {
	rz_return_val_if_fail(binfile && binfile->o, false);
	RzBinObject *o = binfile->o;
	ut64 remaining_budget = binfile->rbin ? binfile->rbin->lang_scan_limit : RZ_BIN_LANG_SCAN_LIMIT_DEFAULT;
	if (!remaining_budget || !o->sections || rz_pvector_empty(o->sections) || !binfile->buf) {
		return false;
	}
	ut64 buf_size = rz_buf_size(binfile->buf);
	if (!buf_size || buf_size == UT64_MAX) {
		return false;
	}
	RustMarkerTable tbl;
	compile_rust_markers(&tbl);
	rz_return_val_if_fail(tbl.max_len > 1, false);
	size_t overlap = tbl.max_len - 1;
	ut8 *chunk = malloc(RUST_SECTION_CHUNK_SZ + overlap);
	if (!chunk) {
		return false;
	}
	ut64 loadaddr = o->opts.loadaddr;
	bool found = false;
	bool scanned_named = false;
	void **iter;
	RzBinSection *section;
	rz_pvector_foreach (o->sections, iter) {
		section = *iter;
		if (!is_rust_scan_section(section, is_macho)) {
			continue;
		}
		ut64 before = remaining_budget;
		if (scan_section_for_rust_markers(
			    binfile->buf, buf_size, loadaddr, section, &tbl, chunk, overlap, &remaining_budget)) {
			found = true;
			break;
		}
		if (remaining_budget < before) {
			scanned_named = true;
		}
		if (!remaining_budget) {
			break;
		}
	}
	if (found || scanned_named) {
		free(chunk);
		return found;
	}
	rz_pvector_foreach (o->sections, iter) {
		section = *iter;
		if (!is_rust_fallback_section(section, is_macho)) {
			continue;
		}
		if (scan_section_for_rust_markers(
			    binfile->buf, buf_size, loadaddr, section, &tbl, chunk, overlap, &remaining_budget)) {
			found = true;
			break;
		}
		if (!remaining_budget) {
			break;
		}
	}
	free(chunk);
	return found;
}

static inline bool check_objc(RzBinSymbol *sym) {
	return !strncmp(sym->name, "_OBJC_", 6);
}

static inline bool check_dlang(RzBinSymbol *sym) {
	return (!strncmp(sym->name, "_D", 2) && IS_DIGIT(sym->name[2])) || (!strncmp(sym->name, "__D", 3) && IS_DIGIT(sym->name[3]));
}

static inline bool check_swift(RzBinSymbol *sym) {
	return strstr(sym->name, "swift_once");
}

static inline bool check_golang(RzBinSymbol *sym) {
	return !strncmp(sym->name, "go.", 3) ||
		strstr(sym->name, "gopclntab");
}

static inline bool check_cxx(RzBinSymbol *sym) {
	if (!strncmp(sym->name, "_Z", 2)) {
		return true;
	}
	return !strncmp(sym->name, "__Z", 3);
}

static inline bool check_msvc(RzBinSymbol *sym) {
	return *sym->name == '?';
}

static inline bool check_kotlin(RzBinSymbol *sym) {
	return strstr(sym->name, "kotlin_");
}

static inline bool check_groovy(RzBinSymbol *sym) {
	return strstr(sym->name, "_groovy");
}

static inline bool check_dart(RzBinSymbol *sym) {
	return strstr(sym->name, "io_flutter_") ||
		strstr(sym->name, "_kDartVmSnapshotData") ||
		strstr(sym->name, "_kDartIsolateSnapshotData") ||
		strstr(sym->name, "_kDartSnapshotBuildId");
}

static inline bool check_pascal(RzBinSymbol *sym) {
	if (strstr(sym->name, "$_$") || strstr(sym->name, "_$$_")) {
		return true;
	}
	return rz_str_startswith(sym->name, "VMT_$") ||
		rz_str_startswith(sym->name, "RTTI_$") ||
		rz_str_startswith(sym->name, "FPC_INITIALIZEUNITS");
}

static inline bool check_nim(RzBinSymbol *sym) {
	if (!strncmp(sym->name, "NimMain", strlen("NimMain"))) {
		return true;
	}
	return rz_str_endswith(sym->name, ".nim.c");
}

static bool check_delphi_resources(const RzBinObject *o) {
	if (!o->resources) {
		return false;
	}
	void **it;
	rz_pvector_foreach (o->resources, it) {
		const RzBinResource *res = *it;
		// PACKAGEINFO is emitted by Delphi's linker; DVCLAL alone is also
		// embedded by Borland C++Builder binaries whose default ABI is cdecl.
		if (res && RZ_STR_ISNOTEMPTY(res->name) && RZ_STR_EQ(res->name, "PACKAGEINFO")) {
			return true;
		}
	}
	return false;
}

static bool check_delphi_tobject_vmt(RzBinFile *bf, const RzBinObject *o) {
	if (!bf || !bf->buf || !o->sections || !o->info) {
		return false;
	}
	const ut8 w = o->info->bits == 64 ? 8 : (o->info->bits == 32 ? 4 : 0);
	if (!w) {
		return false;
	}
	static const ut8 needle_name[8] = "\x07TObject";
	const size_t scan_limit = 64 * 1024;
	ut8 *buf = NULL;
	bool found = false;

	void **it;
	rz_pvector_foreach (o->sections, it) {
		const RzBinSection *sec = *it;
		if (!sec || sec->is_segment || RZ_STR_ISEMPTY(sec->name) || sec->size < (ut64)20 * w) {
			continue;
		}
		if (!RZ_STR_EQ(sec->name, "CODE") && !RZ_STR_EQ(sec->name, ".text")) {
			continue;
		}
		const size_t to_read = (size_t)RZ_MIN(sec->size, (ut64)scan_limit);
		if (!buf) {
			buf = malloc(scan_limit);
			if (!buf) {
				return false;
			}
		}
		st64 got = rz_buf_read_at(bf->buf, sec->paddr, buf, to_read);
		if (got < (st64)(20 * w)) {
			continue;
		}
		const size_t len = (size_t)got;
		const ut64 sec_va = sec->vaddr;
		for (size_t idx = 0; idx + sizeof(needle_name) <= len; idx++) {
			if (memcmp(buf + idx, needle_name, sizeof(needle_name)) != 0) {
				continue;
			}
			const ut64 cn_va = sec_va + idx;
			const size_t min_i2 = (size_t)8 * w;
			for (size_t i2 = min_i2; i2 + (size_t)3 * w <= len; i2 += w) {
				const ut64 ptr = w == 8 ? rz_read_at_le64(buf, i2) : (ut64)rz_read_at_le32(buf, i2);
				if (ptr != cn_va) {
					continue;
				}
				const size_t s0 = i2 - min_i2;
				const ut64 self_va = w == 8 ? rz_read_at_le64(buf, s0) : (ut64)rz_read_at_le32(buf, s0);
				const ut64 s0_va = sec_va + s0;
				if (self_va > s0_va) {
					const ut64 delta = self_va - s0_va;
					if (delta == (ut64)19 * w || delta == (ut64)22 * w || delta == (ut64)25 * w) {
						found = true;
						break;
					}
				}
			}
			if (found) {
				break;
			}
		}
		if (found) {
			break;
		}
	}
	free(buf);
	return found;
}

static bool check_delphi_pe(RzBinFile *bf, const RzBinObject *o) {
	return check_delphi_resources(o) || check_delphi_tobject_vmt(bf, o);
}

static bool check_nim_stripped_rodata(RzBinFile *binfile, RzBinObject *o) {
	if (!binfile || !binfile->buf || !o || !o->sections) {
		return false;
	}
	ut64 buf_sz = rz_buf_size(binfile->buf);
	if (buf_sz <= 16 || buf_sz == UT64_MAX) {
		return false;
	}
	static const char *const markers[] = {
		"/system/fatal.nim",
		"system/iterators.nim",
		"nimInErrorMode",
		"NimMainModule",
		"@psystem.nim.c",
	};
	const ut64 max_sec_scan = 4 * 1024 * 1024;
	const ut64 max_total_scan = 16 * 1024 * 1024;
	ut64 total_scanned = 0;
	ut32 matched_mask = 0;
	size_t hits = 0;
	void **iter;
	rz_pvector_foreach (o->sections, iter) {
		RzBinSection *sec = *iter;
		if (!sec || sec->is_segment || !sec->name || sec->paddr == UT64_MAX ||
			sec->paddr >= buf_sz || sec->size == 0 || sec->size > max_sec_scan) {
			continue;
		}
		if (!strstr(sec->name, "rodata") && !strstr(sec->name, "rdata") &&
			!strstr(sec->name, "__cstring") && !strstr(sec->name, "__const")) {
			continue;
		}
		if (total_scanned >= max_total_scan) {
			break;
		}
		ut64 to_read = RZ_MIN(sec->size, buf_sz - sec->paddr);
		to_read = RZ_MIN(to_read, max_total_scan - total_scanned);
		if (to_read <= 16) {
			continue;
		}
		ut8 *buf = malloc((size_t)to_read);
		if (!buf) {
			continue;
		}
		st64 rd = rz_buf_read_at(binfile->buf, sec->paddr, buf, (size_t)to_read);
		if (rd > 16) {
			total_scanned += (ut64)rd;
			for (size_t i = 0; i < RZ_ARRAY_SIZE(markers); i++) {
				if (matched_mask & (1U << i)) {
					continue;
				}
				size_t mlen = strlen(markers[i]);
				if (rz_mem_mem(buf, (size_t)rd, (const ut8 *)markers[i], mlen)) {
					matched_mask |= (1U << i);
					hits++;
					if (hits >= 2) {
						free(buf);
						return true;
					}
				}
			}
		}
		free(buf);
	}
	return false;
}

static inline bool check_zig(RzBinSymbol *sym) {
	return strstr(sym->name, "__zig_probe_stack") ||
		!strncmp(sym->name, "__zig_tag_name_", 15) ||
		strstr(sym->name, "start.posixCallMainAndExit") ||
		strstr(sym->name, "debug.FullPanic(");
}

static bool check_zig_stripped_rodata(RzBinFile *binfile, RzBinObject *o) {
	if (!binfile || !binfile->buf || !o || !o->sections) {
		return false;
	}
	static const char *const markers[] = {
		"reached unreachable code",
		"index out of bounds",
		"cast causes pointer to be null",
		"attempt to unwrap error",
		"switch on corrupt value",
		"incorrect alignment",
		"memcpy arguments alias",
		"integer overflow",
	};
	ut32 matched_mask = 0;
	ut32 hits = 0;
	void **iter;
	rz_pvector_foreach (o->sections, iter) {
		RzBinSection *sec = *iter;
		if (!sec || !sec->name || sec->size == 0 || sec->size > 4 * 1024 * 1024) {
			continue;
		}
		if (!strstr(sec->name, "rodata") && !strstr(sec->name, "rdata") &&
			!strstr(sec->name, "__cstring") && !strstr(sec->name, "__const")) {
			continue;
		}
		ut8 *buf = malloc(sec->size);
		if (!buf) {
			continue;
		}
		st64 rd = rz_buf_read_at(binfile->buf, sec->paddr, buf, sec->size);
		if (rd > 16) {
			for (size_t i = 0; i < RZ_ARRAY_SIZE(markers); i++) {
				if (matched_mask & (1U << i)) {
					continue;
				}
				if (rz_mem_mem(buf, (size_t)rd, (const ut8 *)markers[i], strlen(markers[i]))) {
					matched_mask |= (1U << i);
					hits++;
				}
			}
		}
		free(buf);
		if (hits >= 3) {
			return true;
		}
	}
	return hits >= 3;
}

/**
 * \brief Tries to detect which language is used in the binary based on symbols, libraries, and sections
 *
 * Currently this method can detect the language only from bins that are either ELF, PE,
 * Mach-O, Java Class and Dex. For stripped ELF, PE, and Mach-O binaries without Rust symbols,
 * it falls back to checking `.rustc`/`__rustc` sections and scanning read-only sections for
 * Rust runtime, stdlib, and Cargo markers.
 *
 * The current supported languages are: c, cxx, dart, dlang, go, groovy, java, kotlin, msvc,
 * objc, rust, swift.
 */
RZ_API RzBinLanguage rz_bin_language_detect(RZ_NONNULL RzBinFile *binfile) {
	rz_return_val_if_fail(binfile && binfile->o, RZ_BIN_LANGUAGE_UNKNOWN);
	RzBinObject *o = binfile->o;
	RzBinInfo *info = o->info;
	RzBinSymbol *sym;
	RzBinImport *imp;
	RzBinSection *section;
	void **iter;

	if (!info) {
		return RZ_BIN_LANGUAGE_UNKNOWN;
	}
	RzBinLanguage lang = rz_bin_language_to_id(info->lang);
	if (lang != RZ_BIN_LANGUAGE_UNKNOWN &&
		lang != RZ_BIN_LANGUAGE_C &&
		lang != RZ_BIN_LANGUAGE_OBJC) {
		// avoid detecting a language if was already specified.
		return lang;
	}

	bool is_macho = info->rclass ? strstr(info->rclass, "mach") : false;
	bool is_dyldc = info->bclass ? strstr(info->bclass, "dyldcache") : false;
	bool is_xnu_kernelcache = info->bclass ? strstr(info->bclass, "kernelcache") : false;
	bool is_elf = info->rclass ? strstr(info->rclass, "elf") : false;
	bool is_pe = info->rclass ? strstr(info->rclass, "pe") : false;
	bool is_class = info->rclass ? strstr(info->rclass, "class") : false;
	bool is_blocks = false;
	bool is_objc = false;
	bool is_cpp = false;
	bool has_cpp_lib = false;
	char *lib = NULL;

	if (!is_macho && !is_dyldc && !is_xnu_kernelcache && !is_elf && !is_pe && !is_class) {
		return RZ_BIN_LANGUAGE_UNKNOWN;
	}

	if (is_macho || is_elf) {
		void **vec_it;
		rz_pvector_foreach (o->imports, vec_it) {
			imp = *vec_it;
			const char *name = imp->name;
			if (!strcmp(name, "_NSConcreteGlobalBlock")) {
				is_blocks = true;
			} else if (!strncmp(name, "objc_", 5)) {
				is_objc = true;
			}
		}
	}
	void **vec_it = NULL;
	rz_pvector_foreach (o->libs, vec_it) {
		lib = *vec_it;
		if (is_macho && strstr(lib, "swift")) {
			info->lang = "swift";
			return language_apply_blocks_mask(RZ_BIN_LANGUAGE_SWIFT, is_blocks);
		} else if (strstr(lib, "stdc++") || strstr(lib, "c++")) {
			is_cpp = true;
			has_cpp_lib = true;
		} else if (strstr(lib, "msvcp")) {
			info->lang = "msvc";
			return RZ_BIN_LANGUAGE_MSVC;
		} else if (strstr(lib, "phobos")) {
			info->lang = "dlang";
			return RZ_BIN_LANGUAGE_DLANG;
		}
	}
	if (is_objc) {
		info->lang = "objc";
		return language_apply_blocks_mask(RZ_BIN_LANGUAGE_OBJC, is_blocks);
	}

	rz_pvector_foreach (o->symbols, iter) {
		sym = *iter;
		if (!sym->name) {
			continue;
		}
		if (check_rust(sym)) {
			info->lang = "rust";
			return RZ_BIN_LANGUAGE_RUST;
		} else if (check_golang(sym)) {
			info->lang = "go";
			return RZ_BIN_LANGUAGE_GO;
		} else if (check_swift(sym)) {
			info->lang = "swift";
			return language_apply_blocks_mask(RZ_BIN_LANGUAGE_SWIFT, is_blocks);
		} else if (check_cxx(sym)) {
			is_cpp = true;
		} else if (check_objc(sym)) {
			info->lang = "objc";
			return language_apply_blocks_mask(RZ_BIN_LANGUAGE_OBJC, is_blocks);
		} else if (check_dlang(sym)) {
			info->lang = "dlang";
			return RZ_BIN_LANGUAGE_DLANG;
		} else if (check_kotlin(sym)) {
			info->lang = "kotlin";
			return RZ_BIN_LANGUAGE_KOTLIN;
		} else if (check_groovy(sym)) {
			info->lang = "groovy";
			return RZ_BIN_LANGUAGE_GROOVY;
		} else if (check_msvc(sym)) {
			info->lang = "c";
			return RZ_BIN_LANGUAGE_MSVC;
		} else if (check_dart(sym)) {
			info->lang = "dart";
			return RZ_BIN_LANGUAGE_DART;
		} else if (check_pascal(sym)) {
			info->lang = "pascal";
			return RZ_BIN_LANGUAGE_PASCAL;
		} else if (check_nim(sym)) {
			info->lang = "nim";
			return RZ_BIN_LANGUAGE_NIM;
		} else if (check_zig(sym)) {
			info->lang = "zig";
			return RZ_BIN_LANGUAGE_ZIG;
		}
	}

	if (is_macho || is_elf || is_pe) {
		bool has_managed = false;
		bool has_hydrated = false;
		rz_pvector_foreach (o->sections, iter) {
			section = *iter;
			if (!section->name) {
				continue;
			}
			if ((is_macho || is_elf) &&
				(strstr(section->name, "note.go.buildid") ||
					strstr(section->name, "gopclntab") ||
					strstr(section->name, "go_export"))) {
				info->lang = "go";
				return RZ_BIN_LANGUAGE_GO;
			}
			if (!strcmp(section->name, ".fpcdata") ||
				!strcmp(section->name, ".fpc.resources")) {
				info->lang = "pascal";
				return RZ_BIN_LANGUAGE_PASCAL;
			}
			if (!section->is_segment) {
				if (!strcmp(section->name, ".managed") || !strcmp(section->name, "__managed") ||
					(is_macho && rz_str_endswith(section->name, ".__managed"))) {
					has_managed = true;
				} else if (!strcmp(section->name, "hydrated") || !strcmp(section->name, "__hydrated") ||
					(is_macho && (rz_str_endswith(section->name, ".__hydrated") || rz_str_endswith(section->name, ".hydrated")))) {
					has_hydrated = true;
				}
			}
			if (strstr(section->name, "swift5_types") ||
				strstr(section->name, "swift5_fieldmd") ||
				strstr(section->name, "swift5_proto") ||
				strstr(section->name, ".sw5tymd") ||
				strstr(section->name, ".sw5flmd") ||
				strstr(section->name, ".sw5cfty")) {
				info->lang = "swift";
				return language_apply_blocks_mask(RZ_BIN_LANGUAGE_SWIFT, is_blocks);
			}
		}
		if (has_managed && has_hydrated) {
			info->lang = "csharp";
			return RZ_BIN_LANGUAGE_CSHARP;
		}
	}
	if ((is_elf || is_pe || is_macho) &&
		(has_rustc_section(o) || (!has_cpp_lib && check_rust_sections(binfile, is_macho)))) {
		info->lang = "rust";
		return RZ_BIN_LANGUAGE_RUST;
	}
	if (is_pe && check_delphi_pe(binfile, o)) {
		info->lang = "pascal";
		return RZ_BIN_LANGUAGE_PASCAL;
	}
	if ((is_elf || is_pe || is_macho) && !is_dyldc && !is_xnu_kernelcache &&
		check_nim_stripped_rodata(binfile, o)) {
		info->lang = "nim";
		return RZ_BIN_LANGUAGE_NIM;
	}
	if ((is_elf || is_pe || is_macho) &&
		(has_rustc_section(o, is_macho) || (!has_cpp_lib && check_rust_sections(binfile, is_macho)))) {
		info->lang = "rust";
		return RZ_BIN_LANGUAGE_RUST;
	}
	if (is_cpp) {
		info->lang = "c++";
		return language_apply_blocks_mask(RZ_BIN_LANGUAGE_CXX, is_blocks);
	}
	if (check_zig_stripped_rodata(binfile, o)) {
		info->lang = "zig";
		return RZ_BIN_LANGUAGE_ZIG;
	}
	if (!info->lang) {
		info->lang = "c";
	} else if (strstr(info->lang, "java")) {
		return RZ_BIN_LANGUAGE_JAVA;
	}
	return language_apply_blocks_mask(RZ_BIN_LANGUAGE_C, is_blocks);
}

/**
 * \brief returns the language identifier based on the given lang name
 */
RZ_API RzBinLanguage rz_bin_language_to_id(const char *language) {
	if (RZ_STR_ISEMPTY(language)) {
		return RZ_BIN_LANGUAGE_UNKNOWN;
	}
	bool has_blocks = strstr(language, LANGUAGE_WITH_BLOCKS);
	if (strstr(language, "swift")) {
		return language_apply_blocks_mask(RZ_BIN_LANGUAGE_SWIFT, has_blocks);
	} else if (strstr(language, "java")) {
		return RZ_BIN_LANGUAGE_JAVA;
	} else if (strstr(language, "groovy")) {
		return RZ_BIN_LANGUAGE_GROOVY;
	} else if (strstr(language, "kotlin")) {
		return RZ_BIN_LANGUAGE_KOTLIN;
	} else if (strstr(language, "objc")) {
		return language_apply_blocks_mask(RZ_BIN_LANGUAGE_OBJC, has_blocks);
	} else if (strstr(language, "cxx") || strstr(language, "c++")) {
		return language_apply_blocks_mask(RZ_BIN_LANGUAGE_CXX, has_blocks);
	} else if (strstr(language, "dlang")) {
		return RZ_BIN_LANGUAGE_DLANG;
	} else if (strstr(language, "msvc")) {
		return RZ_BIN_LANGUAGE_MSVC;
	} else if (strstr(language, "rust")) {
		return RZ_BIN_LANGUAGE_RUST;
	} else if (strstr(language, "dart")) {
		return RZ_BIN_LANGUAGE_DART;
	} else if (!strcmp(language, "c") || !strcmp(language, "c" LANGUAGE_WITH_BLOCKS)) {
		return language_apply_blocks_mask(RZ_BIN_LANGUAGE_C, has_blocks);
	} else if (!strcmp(language, "go")) {
		return RZ_BIN_LANGUAGE_GO;
	} else if (!strcmp(language, "pascal")) {
		return RZ_BIN_LANGUAGE_PASCAL;
	} else if (!strcmp(language, "nim")) {
		return RZ_BIN_LANGUAGE_NIM;
	} else if (!strcmp(language, "zig")) {
		return RZ_BIN_LANGUAGE_ZIG;
	} else if (!strcmp(language, "csharp") || !strcmp(language, "c#")) {
		return RZ_BIN_LANGUAGE_CSHARP;
	}
	return RZ_BIN_LANGUAGE_UNKNOWN;
}

/**
 * \brief returns the language name based on the given language identifier
 */
RZ_API const char *rz_bin_language_to_string(RzBinLanguage language) {
	switch (RZ_BIN_LANGUAGE_MASK(language)) {
	case RZ_BIN_LANGUAGE_SWIFT:
		return language_apply_blocks_string(language, "swift");
	case RZ_BIN_LANGUAGE_GO:
		return "go";
	case RZ_BIN_LANGUAGE_JAVA:
		return "java";
	case RZ_BIN_LANGUAGE_KOTLIN:
		return "kotlin";
	case RZ_BIN_LANGUAGE_C:
		return language_apply_blocks_string(language, "c");
	case RZ_BIN_LANGUAGE_CXX:
		return language_apply_blocks_string(language, "c++");
	case RZ_BIN_LANGUAGE_DLANG:
		return "dlang";
	case RZ_BIN_LANGUAGE_OBJC:
		return language_apply_blocks_string(language, "objc");
	case RZ_BIN_LANGUAGE_MSVC:
		return "msvc";
	case RZ_BIN_LANGUAGE_RUST:
		return "rust";
	case RZ_BIN_LANGUAGE_GROOVY:
		return "groovy";
	case RZ_BIN_LANGUAGE_DART:
		return "dart";
	case RZ_BIN_LANGUAGE_PASCAL:
		return "pascal";
	case RZ_BIN_LANGUAGE_NIM:
		return "nim";
	case RZ_BIN_LANGUAGE_ZIG:
		return "zig";
	case RZ_BIN_LANGUAGE_CSHARP:
		return "csharp";
	default:
		return NULL;
	}
}
