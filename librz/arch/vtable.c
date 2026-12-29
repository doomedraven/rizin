// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 maijin <maijin21@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"

#define VTABLE_BUFF_SIZE  10
#define VTABLE_CHUNK_SIZE 65536

static bool vtable_read_addr_8(RzAnalysis *analysis, ut64 addr, ut64 *buf) {
	ut8 tmp[1];
	if (!analysis->iob.read_at(analysis->iob.io, addr, tmp, 1)) {
		return false;
	}
	*buf = rz_read_ble8(tmp);
	return true;
}

#define VTABLE_READ_ADDR_FUNC(fname, read_fname, sz) \
	static bool fname(RzAnalysis *analysis, ut64 addr, ut64 *buf) { \
		ut8 tmp[sz]; \
		if (!analysis->iob.read_at(analysis->iob.io, addr, tmp, sz)) { \
			return false; \
		} \
		*buf = read_fname(tmp, analysis->big_endian); \
		return true; \
	}
VTABLE_READ_ADDR_FUNC(vtable_read_addr_16, rz_read_ble16, 2)
VTABLE_READ_ADDR_FUNC(vtable_read_addr_32, rz_read_ble32, 4)
VTABLE_READ_ADDR_FUNC(vtable_read_addr_64, rz_read_ble64, 8)

static bool vtable_has_default_read_addr(const RVTableContext *context) {
	switch (context->word_size) {
	case 1:
		return context->read_addr == vtable_read_addr_8;
	case 2:
		return context->read_addr == vtable_read_addr_16;
	case 4:
		return context->read_addr == vtable_read_addr_32;
	case 8:
		return context->read_addr == vtable_read_addr_64;
	default:
		return false;
	}
}

typedef struct vtable_section_interval_t {
	ut64 from;
	ut64 to;
	bool is_text;
	bool is_rtti;
	bool is_rtti_proxy;
	bool is_got;
} VTableSectionInterval;

typedef struct vtable_section_cache_t {
	RzVector /*<VTableSectionInterval>*/ intervals;
	ut64 min_text;
	ut64 max_text;
	bool has_text;
	bool overlaps;
} VTableSectionCache;

static int vtable_section_interval_cmp(const void *a, const void *b, void *user) {
	(void)user;
	const VTableSectionInterval *ia = a;
	const VTableSectionInterval *ib = b;
	int cmp = RZ_NUM_CMP(ia->from, ib->from);
	return cmp ? cmp : RZ_NUM_CMP(ia->to, ib->to);
}

RZ_API void rz_analysis_vtable_info_free(RVTableInfo *vtable) {
	if (!vtable) {
		return;
	}
	rz_vector_clear(&vtable->methods);
	free(vtable);
}

RZ_API ut64 rz_analysis_vtable_info_get_size(RVTableContext *context, RVTableInfo *vtable) {
	ut64 entry_size = vtable->is_relative ? sizeof(ut32) : context->word_size;
	if (rz_vector_empty(&vtable->methods)) {
		return 0;
	}
	RVTableMethodInfo *last = rz_vector_index_ptr(&vtable->methods, rz_vector_len(&vtable->methods) - 1);
	if (UT64_ADD_OVFCHK(last->vtable_offset, entry_size)) {
		return UT64_MAX;
	}
	return last->vtable_offset + entry_size;
}

RZ_API bool rz_analysis_vtable_begin(RzAnalysis *analysis, RVTableContext *context) {
	context->analysis = analysis;
	context->abi = analysis->cpp_abi;
	context->word_size = (ut8)(analysis->bits / 8);
	const bool is_arm = analysis->cur->arch && rz_str_startswith(analysis->cur->arch, "arm");
	if (is_arm && context->word_size < 4) {
		context->word_size = 4;
	}
	switch (context->word_size) {
	case 1:
		context->read_addr = vtable_read_addr_8;
		break;
	case 2:
		context->read_addr = vtable_read_addr_16;
		break;
	case 4:
		context->read_addr = vtable_read_addr_32;
		break;
	case 8:
		context->read_addr = vtable_read_addr_64;
		break;
	default:
		return false;
	}
	return true;
}

static bool vtable_section_is_text(const RzBinSection *section) {
	if (!section || !section->name || !(section->perm & RZ_PERM_X)) {
		return false;
	}
	return strstr(section->name, "text") != NULL ||
		strstr(section->name, "plt") != NULL ||
		strstr(section->name, "stub") != NULL ||
		RZ_STR_EQ(section->name, ".code") ||
		RZ_STR_EQ(section->name, "CODE");
}

static bool vtable_addr_in_text_section(RVTableContext *context, ut64 curAddress) {
	// section of the curAddress
	RzBinSection *value = context->analysis->binb.get_vsect_at(context->analysis->binb.bin, curAddress);
	// If the pointed value lies in .text (or executable PLT/stub/CODE section)
	return vtable_section_is_text(value);
}

/**
 * \brief Check if a section has a standard read-only vtable section name.
 */
static bool vtable_section_is_named(const RzBinSection *section) {
	if (section->is_segment || RZ_STR_ISEMPTY(section->name)) {
		return false;
	}
	return RZ_STR_EQ(section->name, ".rodata") ||
		RZ_STR_EQ(section->name, ".rdata") ||
		RZ_STR_EQ(section->name, ".data.rel.ro") ||
		RZ_STR_EQ(section->name, ".data.rel.ro.local") ||
		rz_str_endswith(section->name, "__const");
}

/**
 * \brief Check if a section holds non-vtable binary metadata (resources, unwind, relocs, symtabs).
 */
static bool vtable_section_is_metadata(const RzBinSection *section) {
	static const char *const excluded[] = {
		".rsrc",
		".reloc",
		".idata",
		".pdata",
		".tls",
		".eh_frame",
		".eh_frame_hdr",
		".got",
		".got.plt",
		".dynamic",
		".init_array",
		".fini_array",
		".preinit_array",
		".dynsym",
		".dynstr",
		".symtab",
		".strtab",
		".shstrtab",
		".hash",
		".gnu.hash",
		".interp",
		".comment",
		".bss",
	};
	if (RZ_STR_ISEMPTY(section->name)) {
		return false;
	}
	if (rz_str_startswith(section->name, ".debug") ||
		rz_str_startswith(section->name, ".note.") ||
		rz_str_startswith(section->name, ".rela.") ||
		rz_str_startswith(section->name, ".rel.") ||
		rz_str_startswith(section->name, ".gnu.version")) {
		return true;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(excluded); i++) {
		if (RZ_STR_EQ(section->name, excluded[i])) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Return the initialized byte size of a section.
 */
static ut64 vtable_section_scan_size(const RzBinSection *section) {
	return RZ_MIN(section->vsize, section->size);
}

/**
 * \brief Return true if any scannable section matches a standard named vtable section.
 */
static bool vtable_has_named_sections(const RzPVector /*<RzBinSection *>*/ *sections, ut8 word_size) {
	void **iter;
	rz_pvector_foreach (sections, iter) {
		const RzBinSection *section = *iter;
		if (vtable_section_scan_size(section) >= word_size && vtable_section_is_named(section)) {
			return true;
		}
	}
	return false;
}

static bool vtable_section_can_contain_vtables(const RVTableContext *context, const RzBinSection *section, bool allow_fallback) {
	if (section->is_segment || vtable_section_scan_size(section) < context->word_size || vtable_section_is_metadata(section)) {
		return false;
	}
	if (vtable_section_is_named(section)) {
		return true;
	}
	if (!(section->perm & RZ_PERM_R) || (section->perm & RZ_PERM_X)) {
		return false;
	}
	// MSVC vtable detection requires incoming MOV/LEA code xrefs, so custom read-only and readable data sections are safe
	if (context->abi == RZ_ANALYSIS_CPP_ABI_MSVC) {
		return !(section->perm & RZ_PERM_W) || section->is_data;
	}
	// For non-MSVC ABIs, only fall back to custom read-only sections when no standard vtable sections exist
	return allow_fallback && !(section->perm & RZ_PERM_W);
}

static bool vtable_section_is_got(const RzBinSection *section) {
	return section && section->name &&
		(RZ_STR_EQ(section->name, ".got") || RZ_STR_EQ(section->name, ".got.plt"));
}

static bool section_can_contain_rtti(const RzBinSection *section) {
	if (!section || section->is_segment || vtable_section_is_metadata(section)) {
		return false;
	}
	if (section->is_data || vtable_section_is_named(section)) {
		return true;
	}
	return (section->perm & RZ_PERM_R) && !(section->perm & RZ_PERM_X);
}

static bool section_can_contain_rtti_proxy(const RzBinSection *section) {
	if (!section) {
		return false;
	}
	if (section_can_contain_rtti(section)) {
		return true;
	}
	if (!section->name) {
		return false;
	}
	return vtable_section_is_got(section) ||
		RZ_STR_EQ(section->name, ".rodata") ||
		RZ_STR_EQ(section->name, ".rdata");
}

static bool vtable_cache_addr_in_text(
	RZ_NULLABLE const VTableSectionCache *cache, RVTableContext *context, ut64 addr);

/**
 * \brief Check whether \p curAddress starts an MSVC ABI vtable.
 *
 * Caller must ensure the word at \p curAddress lies in a text section.
 *
 * \param context VTable analysis context
 * \param cache Initialized section interval cache
 * \param curAddress Candidate vtable start address
 * \return true if \p curAddress matches an MSVC vtable start
 */
static bool vtable_is_addr_vtable_start_msvc(
	RVTableContext *context, const VTableSectionCache *cache, ut64 curAddress) {
	RzAnalysisXRef *xref;
	RzListIter *xrefIter;

	if (!curAddress || curAddress == UT64_MAX) {
		return false;
	}
	// total xref's to curAddress
	RzList *xrefs = rz_analysis_xrefs_get_to(context->analysis, curAddress);
	if (rz_list_empty(xrefs)) {
		rz_list_free(xrefs);
		return false;
	}
	rz_list_foreach (xrefs, xrefIter, xref) {
		// section in which currenct xref lies
		if (vtable_cache_addr_in_text(cache, context, xref->from)) {
			ut8 buf[VTABLE_BUFF_SIZE];
			context->analysis->iob.read_at(context->analysis->iob.io, xref->from, buf, sizeof(buf));

			RzAnalysisOp aop = { 0 };
			rz_analysis_op_init(&aop);
			rz_analysis_op(context->analysis, &aop, xref->from, buf, sizeof(buf), RZ_ANALYSIS_OP_MASK_BASIC);

			if (aop.type == RZ_ANALYSIS_OP_TYPE_MOV || aop.type == RZ_ANALYSIS_OP_TYPE_LEA) {
				rz_list_free(xrefs);
				rz_analysis_op_fini(&aop);
				return true;
			}

			rz_analysis_op_fini(&aop);
		}
	}
	rz_list_free(xrefs);
	return false;
}

/**
 * \brief Initialize a sorted section interval cache for fast text/RTTI lookup.
 *
 * Falls back to uncached lookups when sections overlap or allocation fails.
 *
 * \param cache Cache structure to initialize
 * \param obj Current RzBinObject used to resolve section base addresses
 * \param sections Binary sections vector
 */
static void vtable_section_cache_init(
	VTableSectionCache *cache,
	RzBinObject *obj,
	const RzPVector /*<RzBinSection *>*/ *sections) {
	rz_return_if_fail(cache);
	ZERO_FILL(*cache);
	rz_vector_init(&cache->intervals, sizeof(VTableSectionInterval), NULL, NULL);
	cache->min_text = UT64_MAX;
	rz_return_if_fail(sections);
	size_t cap = rz_pvector_len(sections);
	if (!cap) {
		return;
	}
	if (!rz_vector_reserve(&cache->intervals, cap)) {
		cache->overlaps = true;
		cache->has_text = true;
		return;
	}
	void **iter;
	rz_pvector_foreach (sections, iter) {
		RzBinSection *sec = *iter;
		if (!sec || sec->is_segment || !sec->vsize) {
			continue;
		}
		bool is_text = vtable_section_is_text(sec);
		ut64 from = rz_bin_object_addr_with_base(obj, sec->vaddr);
		ut64 to = from + sec->vsize;
		if (to < from) {
			cache->overlaps = true;
			if (is_text) {
				cache->has_text = true;
			}
			continue;
		}
		bool is_rtti = section_can_contain_rtti(sec);
		if (is_text) {
			cache->has_text = true;
			if (from < cache->min_text) {
				cache->min_text = from;
			}
			if (to > cache->max_text) {
				cache->max_text = to;
			}
		}
		VTableSectionInterval interval = {
			.from = from,
			.to = to,
			.is_text = is_text,
			.is_rtti = is_rtti,
			.is_rtti_proxy = section_can_contain_rtti_proxy(sec),
			.is_got = vtable_section_is_got(sec),
		};
		rz_vector_push(&cache->intervals, &interval);
	}
	size_t count = rz_vector_len(&cache->intervals);
	if (count > 1) {
		rz_vector_sort(&cache->intervals, vtable_section_interval_cmp, false, NULL);
		for (size_t i = 1; i < count; i++) {
			const VTableSectionInterval *prev = rz_vector_index_ptr(&cache->intervals, i - 1);
			const VTableSectionInterval *curr = rz_vector_index_ptr(&cache->intervals, i);
			if (curr->from < prev->to) {
				cache->overlaps = true;
				break;
			}
		}
	}
}

static void vtable_section_cache_fini(VTableSectionCache *cache) {
	rz_vector_fini(&cache->intervals);
}

static int vtable_section_interval_addr_cmp(ut64 addr, const void *b) {
	const VTableSectionInterval *iv = b;
	return RZ_NUM_CMP(addr, iv->from);
}

/**
 * \brief Find the cached non-overlapping section interval containing \p addr.
 *
 * \param cache Initialized section cache
 * \param addr Virtual address to look up
 * \return Matching interval, or NULL if \p addr is not covered
 */
static const VTableSectionInterval *vtable_section_cache_find(
	const VTableSectionCache *cache, ut64 addr) {
	rz_return_val_if_fail(cache, NULL);
	size_t lo = 0;
	rz_vector_upper_bound(&cache->intervals, addr, lo, vtable_section_interval_addr_cmp);
	if (!lo) {
		return NULL;
	}
	const VTableSectionInterval *iv = rz_vector_index_ptr(&cache->intervals, lo - 1);
	return addr < iv->to ? iv : NULL;
}

static bool vtable_cache_addr_in_text(
	RZ_NULLABLE const VTableSectionCache *cache, RVTableContext *context, ut64 addr) {
	if (!cache || cache->overlaps) {
		return vtable_addr_in_text_section(context, addr);
	}
	if (addr < cache->min_text || addr >= cache->max_text) {
		return false;
	}
	const VTableSectionInterval *iv = vtable_section_cache_find(cache, addr);
	return iv && iv->is_text;
}

static bool vtable_cache_addr_in_rtti(
	const VTableSectionCache *cache, RVTableContext *context, ut64 addr) {
	if (!addr) {
		return true;
	}
	if (cache->overlaps) {
		RzBinBind *binb = &context->analysis->binb;
		RzBinSection *rtti_section = binb->get_vsect_at(binb->bin, addr);
		return section_can_contain_rtti(rtti_section);
	}
	const VTableSectionInterval *iv = vtable_section_cache_find(cache, addr);
	return iv && iv->is_rtti;
}

/**
 * \brief Check whether \p curAddress starts an Itanium ABI vtable using
 * cached section and chunk data.
 *
 * Caller must ensure the word at \p curAddress lies in a text section, and that when \p chunk_valid
 * is true, \p curAddress lies within \p chunk starting at \p chunk_base.
 *
 * \param context VTable analysis context
 * \param cache Initialized section interval cache
 * \param curAddress Candidate vtable start address
 * \param chunk Buffered chunk bytes, or NULL if unbuffered
 * \param chunk_base Base address of \p chunk
 * \param chunk_valid Whether \p chunk holds valid data covering \p curAddress
 * \return true if \p curAddress matches an Itanium vtable start
 */
static bool vtable_is_addr_vtable_start_itanium_cached(
	RVTableContext *context,
	const VTableSectionCache *cache,
	ut64 curAddress,
	const ut8 *chunk,
	ut64 chunk_base,
	bool chunk_valid) {
	const ut8 ws = context->word_size;
	if (curAddress < 2 * (ut64)ws || curAddress == UT64_MAX) {
		return false;
	}
	const bool be = context->analysis->big_endian;
	ut64 rtti_val;
	if (chunk_valid && (curAddress - chunk_base) >= ws) {
		rtti_val = rz_read_ble(chunk + (curAddress - chunk_base - ws), be, ws * 8);
	} else if (!context->read_addr(context->analysis, curAddress - ws, &rtti_val)) {
		return false;
	}
	if (!vtable_cache_addr_in_rtti(cache, context, rtti_val)) {
		return false;
	}
	ut64 offset_to_top;
	if (chunk_valid && (curAddress - chunk_base) >= 2 * (ut64)ws) {
		size_t top_off = (size_t)(curAddress - chunk_base - 2 * (ut64)ws);
		offset_to_top = rz_read_ble(chunk + top_off, be, ws * 8);
	} else if (!context->read_addr(context->analysis, curAddress - 2 * (ut64)ws, &offset_to_top)) {
		return false;
	}
	if ((st32)offset_to_top > 0) {
		return false;
	}
	return true;
}

/**
 * \brief Parse a vtable at \p addr, optionally using the cached section lookup table.
 *
 * \param context VTable analysis context
 * \param cache Initialized section interval cache, or NULL for uncached lookup
 * \param addr Start address of the vtable method entries
 * \return Parsed RVTableInfo, or NULL on read/allocation failure
 */
static RVTableInfo *vtable_parse_at_cached(
	RVTableContext *context, RZ_NULLABLE const VTableSectionCache *cache, ut64 addr) {
	ut64 offset_to_top;
	if (!context->read_addr(context->analysis, addr - 2 * context->word_size, &offset_to_top)) {
		return NULL;
	}

	RVTableInfo *vtable = calloc(1, sizeof(RVTableInfo));
	if (!vtable) {
		return NULL;
	}

	vtable->saddr = addr;
	if (context->word_size == 4) {
		vtable->offset_to_top = (ut64)(st64)(st32)offset_to_top;
	} else {
		vtable->offset_to_top = offset_to_top;
	}
	vtable->is_relative = false;

	rz_vector_init(&vtable->methods, sizeof(RVTableMethodInfo), NULL, NULL);

	RVTableMethodInfo meth;
	while (true) {
		ut64 val = UT64_MAX;
		if (!context->read_addr(context->analysis, addr, &val) ||
			!vtable_cache_addr_in_text(cache, context, val)) {
			// Skip NULL pure-virtual slot only if followed immediately by a valid vtable entry without an xref boundary
			if (val == 0 && !UT64_ADD_OVFCHK(addr, context->word_size)) {
				ut64 next_addr = addr + context->word_size;
				ut64 next_val = UT64_MAX;
				if (context->read_addr(context->analysis, next_addr, &next_val) &&
					vtable_cache_addr_in_text(cache, context, next_val)) {
					RzList *ll = rz_analysis_xrefs_get_to(context->analysis, next_addr);
					bool has_xref = !rz_list_empty(ll);
					rz_list_free(ll);
					if (!has_xref) {
						addr = next_addr;
						continue;
					}
				}
			}
			break;
		}
		meth.addr = val;
		meth.vtable_offset = addr - vtable->saddr;
		if (!rz_vector_push(&vtable->methods, &meth)) {
			break;
		}

		if (UT64_ADD_OVFCHK(addr, context->word_size)) {
			break;
		}
		addr += context->word_size;

		// a ref means the vtable has ended
		RzList *ll = rz_analysis_xrefs_get_to(context->analysis, addr);
		if (!rz_list_empty(ll)) {
			rz_list_free(ll);
			break;
		}
		rz_list_free(ll);
	}
	return vtable;
}

static bool vtable_read_s32(RVTableContext *context, ut64 addr, st32 *out) {
	ut8 tmp[4];
	if (!context->analysis->iob.read_at(context->analysis->iob.io, addr, tmp, sizeof(tmp))) {
		return false;
	}
	*out = (st32)(context->analysis->big_endian ? rz_read_be32(tmp) : rz_read_le32(tmp));
	return true;
}

static bool vtable_resolve_rel_rtti(
	RVTableContext *context,
	RZ_NULLABLE const VTableSectionCache *cache,
	ut64 vtable_addr,
	st32 rtti_rel,
	ut64 *out_rtti) {
	if (!rtti_rel) {
		return false;
	}
	ut64 proxy = vtable_addr + (ut64)(st64)rtti_rel;
	bool proxy_is_got = false;
	if (cache && !cache->overlaps) {
		const VTableSectionInterval *iv = vtable_section_cache_find(cache, proxy);
		if (!iv || !iv->is_rtti_proxy) {
			return false;
		}
		proxy_is_got = iv->is_got;
	} else {
		RzBinSection *sec = context->analysis->binb.get_vsect_at(context->analysis->binb.bin, proxy);
		if (!section_can_contain_rtti_proxy(sec)) {
			return false;
		}
		proxy_is_got = vtable_section_is_got(sec);
	}
	ut64 candidate = proxy;
	if (proxy_is_got) {
		if (!context->read_addr(context->analysis, proxy, &candidate)) {
			return false;
		}
		if (cache && !cache->overlaps) {
			const VTableSectionInterval *iv = vtable_section_cache_find(cache, candidate);
			if (!iv || !iv->is_rtti) {
				return false;
			}
		} else {
			RzBinSection *target_sec = context->analysis->binb.get_vsect_at(context->analysis->binb.bin, candidate);
			if (!section_can_contain_rtti(target_sec)) {
				return false;
			}
		}
	}
	// Verify candidate typeinfo has a readable printable type_name pointer at +word_size
	if (UT64_ADD_OVFCHK(candidate, context->word_size)) {
		return false;
	}
	ut64 name_ptr = 0;
	if (!context->read_addr(context->analysis, candidate + context->word_size, &name_ptr)) {
		return false;
	}
	ut64 unique_mask = 1ULL << (context->word_size * 8 - 1);
	name_ptr &= ~unique_mask;
	ut8 name_buf[8] = { 0 };
	if (!name_ptr || !context->analysis->iob.read_at(context->analysis->iob.io, name_ptr, name_buf, sizeof(name_buf))) {
		return false;
	}
	if (!IS_DIGIT(name_buf[0]) && name_buf[0] != 'N' && name_buf[0] != 'S' && name_buf[0] != 'Z') {
		return false;
	}
	if (out_rtti) {
		*out_rtti = candidate;
	}
	return true;
}

static bool vtable_is_addr_rel_vtable_start_itanium_values(
	RVTableContext *context,
	RZ_NULLABLE const VTableSectionCache *cache,
	ut64 curAddress,
	st32 off_to_top,
	st32 rtti_rel,
	st32 slot0) {
	if (off_to_top > 0 || off_to_top < -0x100000 || (off_to_top & 3) != 0) {
		return false;
	}
	if (!slot0 || !rtti_rel) {
		return false;
	}
	ut64 func0 = curAddress + (ut64)(st64)slot0;
	if (func0 == curAddress || !vtable_cache_addr_in_text(cache, context, func0)) {
		return false;
	}
	return vtable_resolve_rel_rtti(context, cache, curAddress, rtti_rel, NULL);
}

static bool vtable_is_addr_rel_vtable_start_itanium(
	RVTableContext *context,
	RZ_NULLABLE const VTableSectionCache *cache,
	ut64 curAddress) {
	if (!curAddress || curAddress == UT64_MAX || curAddress < 8 || (curAddress & 3) != 0) {
		return false;
	}
	st32 off_to_top = 0;
	st32 rtti_rel = 0;
	st32 slot0 = 0;
	if (!vtable_read_s32(context, curAddress - 8, &off_to_top) ||
		!vtable_read_s32(context, curAddress - 4, &rtti_rel) ||
		!vtable_read_s32(context, curAddress, &slot0)) {
		return false;
	}
	return vtable_is_addr_rel_vtable_start_itanium_values(
		context, cache, curAddress, off_to_top, rtti_rel, slot0);
}

static RVTableInfo *vtable_parse_rel_at(
	RVTableContext *context,
	RZ_NULLABLE const VTableSectionCache *cache,
	ut64 addr) {
	if (addr < 8) {
		return NULL;
	}
	st32 off_to_top = 0;
	if (!vtable_read_s32(context, addr - 8, &off_to_top)) {
		return NULL;
	}
	RVTableInfo *vtable = RZ_NEW0(RVTableInfo);
	if (!vtable) {
		return NULL;
	}
	vtable->saddr = addr;
	vtable->offset_to_top = (ut64)(st64)off_to_top;
	vtable->is_relative = true;
	rz_vector_init(&vtable->methods, sizeof(RVTableMethodInfo), NULL, NULL);

	ut64 cur = addr;
	while (true) {
		if (rz_interrupt_is_breaked(context->analysis->intr)) {
			break;
		}
		st32 rel = 0;
		if (!vtable_read_s32(context, cur, &rel)) {
			break;
		}
		if (rel == 0) {
			// Pure-virtual placeholder slot in relative vtables: continue only if next slot is a valid function
			// and does not start an xref target or adjacent relative vtable
			if (UT64_ADD_OVFCHK(cur, sizeof(ut32))) {
				break;
			}
			ut64 next_addr = cur + sizeof(ut32);
			st32 next_rel = 0;
			if (!vtable_read_s32(context, next_addr, &next_rel) || next_rel == 0 ||
				!vtable_cache_addr_in_text(cache, context, addr + (ut64)(st64)next_rel)) {
				break;
			}
			RzList *ll = rz_analysis_xrefs_get_to(context->analysis, next_addr);
			bool has_xref = !rz_list_empty(ll);
			rz_list_free(ll);
			if (has_xref || vtable_is_addr_rel_vtable_start_itanium(context, cache, next_addr) ||
				(!UT64_ADD_OVFCHK(next_addr, 8) && vtable_is_addr_rel_vtable_start_itanium(context, cache, next_addr + 8))) {
				break;
			}
			cur = next_addr;
			continue;
		}
		ut64 target = addr + (ut64)(st64)rel;
		if (!vtable_cache_addr_in_text(cache, context, target)) {
			break;
		}
		RVTableMethodInfo meth = {
			.addr = target,
			.vtable_offset = cur - vtable->saddr,
		};
		if (!rz_vector_push(&vtable->methods, &meth)) {
			break;
		}
		if (UT64_ADD_OVFCHK(cur, sizeof(ut32))) {
			break;
		}
		cur += sizeof(ut32);
		// Stop before an adjacent secondary relative vtable header or xref
		RzList *ll = rz_analysis_xrefs_get_to(context->analysis, cur);
		if (!rz_list_empty(ll)) {
			rz_list_free(ll);
			break;
		}
		rz_list_free(ll);
		if (!UT64_ADD_OVFCHK(cur, 8) && vtable_is_addr_rel_vtable_start_itanium(context, cache, cur + 8)) {
			break;
		}
	}
	if (rz_vector_empty(&vtable->methods)) {
		rz_analysis_vtable_info_free(vtable);
		return NULL;
	}
	return vtable;
}

RZ_API RVTableInfo *rz_analysis_vtable_parse_at(RVTableContext *context, ut64 addr) {
	return vtable_parse_at_cached(context, NULL, addr);
}

static bool vtable_list_covers_addr(RVTableContext *context, const RzList /*<RVTableInfo *>*/ *vtables, ut64 addr) {
	RzListIter *it;
	RVTableInfo *vt;
	rz_list_foreach (vtables, it, vt) {
		ut64 sz = rz_analysis_vtable_info_get_size(context, vt);
		if (addr >= vt->saddr && addr - vt->saddr < sz) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Check if \p addr has readable IO backing and compute the inclusive end of that backed range.
 */
static bool vtable_is_addr_backed(RzAnalysis *analysis, ut64 addr, ut8 word_size, ut64 *backed_end) {
	if (!analysis->iob.is_valid_offset || !analysis->iob.is_valid_offset(analysis->iob.io, addr, 0)) {
		return false;
	}
	RzIO *io = analysis->iob.io;
	if (!io || !io->va || !analysis->iob.map_get || !analysis->iob.desc_get || !analysis->iob.desc_size) {
		*backed_end = UT64_MAX;
		return true;
	}
	RzIOMap *map = analysis->iob.map_get(io, addr);
	if (!map) {
		*backed_end = UT64_MAX;
		return true;
	}
	RzIODesc *desc = analysis->iob.desc_get(io, map->fd);
	if (!desc || (desc->plugin && RZ_STR_EQ(desc->plugin->name, "null"))) {
		return false;
	}
	const ut64 fd_sz = analysis->iob.desc_size(desc);
	if ((desc->plugin && desc->plugin->isdbg) || fd_sz >= ST64_MAX) {
		*backed_end = UT64_MAX;
		return true;
	}
	const ut64 off_in_map = addr - map->itv.addr;
	if (off_in_map >= fd_sz || map->delta >= fd_sz - off_in_map) {
		return false;
	}
	const ut64 map_rem = map->itv.size ? map->itv.size - off_in_map : (UT64_MAX - off_in_map);
	const ut64 avail = RZ_MIN(fd_sz - (map->delta + off_in_map), map_rem);
	if (avail < word_size) {
		return false;
	}
	*backed_end = addr + (avail - word_size);
	return true;
}

/**
 * \brief Check whether \p nread bytes from \p start_addr lie entirely within one readable,
 *        file-backed (non-null) IO mapping or descriptor.
 *
 * Ensures unbacked BSS tails, null:// maps, or partial mappings are not falsely treated as
 * completely mapped across a buffered chunk.
 */
static bool vtable_chunk_is_mapped_and_backed(RzIOBind *iob, ut64 start_addr, size_t nread) {
	RzIO *io = iob->io;
	if (!io || !nread) {
		return false;
	}
	if (io->va) {
		if (io->p_cache || !iob->desc_get || !iob->desc_size) {
			return false;
		}
		const RzSkylineItem *part = rz_skyline_get_item(&io->map_skyline, start_addr);
		if (!part || !part->user) {
			return false;
		}
		const RzIOMap *map = part->user;
		if (!(map->perm & RZ_PERM_R)) {
			return false;
		}
		RzIODesc *desc = iob->desc_get(io, map->fd);
		if (!desc || (desc->plugin && RZ_STR_EQ(desc->plugin->name, "null"))) {
			return false;
		}
		const ut64 part_rem = part->itv.size
			? (part->itv.size - (start_addr - part->itv.addr))
			: (UT64_MAX - start_addr);
		const ut64 fd_sz = iob->desc_size(desc);
		if ((desc->plugin && desc->plugin->isdbg) || fd_sz >= ST64_MAX) {
			return part_rem >= (ut64)nread;
		}
		const ut64 off_in_map = start_addr - map->itv.addr;
		if (off_in_map >= fd_sz || map->delta >= fd_sz - off_in_map) {
			return false;
		}
		const ut64 avail = RZ_MIN(fd_sz - (map->delta + off_in_map), part_rem);
		return avail >= (ut64)nread;
	}
	if (io->desc && iob->desc_size &&
		!(io->desc->plugin && RZ_STR_EQ(io->desc->plugin->name, "null"))) {
		ut64 dsz = iob->desc_size(io->desc);
		return (ut64)nread <= dsz && start_addr <= dsz - (ut64)nread;
	}
	return false;
}
RZ_API RzList /*<RVTableInfo *>*/ *rz_analysis_vtable_search(RVTableContext *context) {
	RzAnalysis *analysis = context->analysis;
	if (!analysis) {
		return NULL;
	}

	RzList *vtables = rz_list_newf((RzListFree)rz_analysis_vtable_info_free);
	if (!vtables) {
		return NULL;
	}

	RzBinObject *obj = rz_bin_cur_object(analysis->binb.bin);
	const RzPVector *sections = obj ? analysis->binb.get_sections(obj) : NULL;
	if (!sections) {
		rz_list_free(vtables);
		return NULL;
	}

	VTableSectionCache sec_cache;
	vtable_section_cache_init(&sec_cache, obj, sections);
	if (!sec_cache.has_text) {
		vtable_section_cache_fini(&sec_cache);
		rz_list_free(vtables);
		return NULL;
	}

	const bool use_buffered = vtable_has_default_read_addr(context);
	ut8 *chunk = use_buffered ? malloc(VTABLE_CHUNK_SIZE) : NULL;
	const ut8 ws = context->word_size;
	const bool be = analysis->big_endian;
	RzIOBind *iob = &analysis->iob;

	const bool allow_fallback = !vtable_has_named_sections(sections, context->word_size);
	rz_interrupt_break_push(analysis->intr, NULL, NULL);

	void **iter;
	RzBinSection *section;
	rz_pvector_foreach (sections, iter) {
		section = *iter;
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}

		if (!vtable_section_can_contain_vtables(context, section, allow_fallback)) {
			continue;
		}

		const ut64 scan_size = vtable_section_scan_size(section);
		const ut64 sec_base = rz_bin_object_addr_with_base(obj, section->vaddr);
		if (scan_size < ws || scan_size - ws > ST32_MAX ||
			UT64_ADD_OVFCHK(sec_base, scan_size - ws)) {
			continue;
		}

		const ut64 max_off = scan_size - ws;
		ut64 off = 0;
		ut64 chunk_base = 0;
		size_t chunk_len = 0;
		bool chunk_valid = false;
		bool chunk_all_mapped = false;
		ut64 backed_end = 0;
		bool check_backing = true;

		while (off <= max_off) {
			const ut64 startAddress = sec_base + off;
			if (!chunk_valid || (startAddress - chunk_base) > chunk_len - ws) {
				if (rz_interrupt_is_breaked(analysis->intr)) {
					break;
				}
				if (!iob->is_valid_offset(iob->io, startAddress, 0)) {
					break;
				}
				if (check_backing || startAddress > backed_end) {
					if (!vtable_is_addr_backed(analysis, startAddress, ws, &backed_end)) {
						break;
					}
					check_backing = false;
				}
				chunk_valid = false;
				chunk_all_mapped = false;
				chunk_len = 0;
				if (chunk && iob->nread_at) {
					ut64 remaining = (max_off - off) + ws;
					ut64 max_nowrap = UT64_MAX - startAddress;
					if (remaining > max_nowrap) {
						remaining = max_nowrap;
					}
					size_t req_len = (size_t)RZ_MIN(
						remaining, (ut64)VTABLE_CHUNK_SIZE);
					if (req_len >= ws) {
						int nread = iob->nread_at(
							iob->io, startAddress, chunk, req_len);
						if (nread >= ws) {
							chunk_base = startAddress;
							chunk_len = (size_t)nread;
							chunk_valid = true;
							chunk_all_mapped = vtable_chunk_is_mapped_and_backed(iob, startAddress, (size_t)nread) &&
								(startAddress + ((ut64)nread - ws) <= backed_end);
						}
					}
				}
			} else if (!chunk_all_mapped) {
				if (!iob->is_valid_offset(iob->io, startAddress, 0)) {
					break;
				}
				if (check_backing || startAddress > backed_end) {
					if (!vtable_is_addr_backed(analysis, startAddress, ws, &backed_end)) {
						break;
					}
					check_backing = false;
				}
			}

			ut64 cur_val;
			if (chunk_valid) {
				size_t off_in_chunk = (size_t)(startAddress - chunk_base);
				cur_val = rz_read_ble(chunk + off_in_chunk, be, ws * 8);
			} else if (!context->read_addr(analysis, startAddress, &cur_val)) {
				off += ws;
				continue;
			}

			bool is_start = false;
			if (vtable_cache_addr_in_text(&sec_cache, context, cur_val)) {
				if (context->abi == RZ_ANALYSIS_CPP_ABI_ITANIUM) {
					is_start = vtable_is_addr_vtable_start_itanium_cached(
						context, &sec_cache, startAddress, chunk,
						chunk_base, chunk_valid);
				} else if (context->abi == RZ_ANALYSIS_CPP_ABI_MSVC) {
					is_start = vtable_is_addr_vtable_start_msvc(
						context, &sec_cache, startAddress);
				} else {
					rz_warn_if_reached();
				}
			}

			if (is_start) {
				if (rz_interrupt_is_breaked(analysis->intr)) {
					break;
				}
				RVTableInfo *vtable = vtable_parse_at_cached(
					context, &sec_cache, startAddress);
				if (vtable) {
					rz_list_append(vtables, vtable);
					ut64 size = rz_analysis_vtable_info_get_size(context, vtable);
					if (size > 0) {
						if (size > max_off - off) {
							break;
						}
						off += size;
						continue;
					}
				}
			}
			off += ws;
		}
	}

	// Fallback scan for Clang/LLVM relative C++ ABI vtables (32-bit self-relative slots in .rodata / __const)
	if (context->abi == RZ_ANALYSIS_CPP_ABI_ITANIUM && context->word_size >= 4 &&
		!rz_interrupt_is_breaked(analysis->intr)) {
		const size_t rel_hdr_len = 3 * sizeof(ut32);
		rz_pvector_foreach (sections, iter) {
			section = *iter;
			if (rz_interrupt_is_breaked(analysis->intr)) {
				break;
			}
			if (!vtable_section_can_contain_vtables(context, section, allow_fallback)) {
				continue;
			}
			const ut64 scan_size = vtable_section_scan_size(section);
			if (scan_size < rel_hdr_len) {
				continue;
			}
			const ut64 rel_sec_base = rz_bin_object_addr_with_base(obj, section->vaddr);
			const ut64 last_off = scan_size - sizeof(ut32);
			if (last_off < 8 || (last_off - 8) > ST32_MAX ||
				UT64_ADD_OVFCHK(rel_sec_base, 8) || UT64_ADD_OVFCHK(rel_sec_base, last_off) ||
				(rel_sec_base & 3) != 0) {
				continue;
			}
			ut64 off = 8;
			ut64 chunk_base = 0;
			size_t chunk_len = 0;
			bool chunk_valid = false;
			bool chunk_all_mapped = false;
			ut64 backed_end = 0;
			bool check_backing = true;
			while (off <= last_off) {
				const ut64 startAddress = rel_sec_base + off;
				const ut64 hdr_addr = startAddress - 8;
				if (!chunk_valid || hdr_addr < chunk_base || (hdr_addr - chunk_base) > chunk_len - rel_hdr_len) {
					if (rz_interrupt_is_breaked(analysis->intr)) {
						break;
					}
					if (!iob->is_valid_offset(iob->io, startAddress, 0)) {
						break;
					}
					if (check_backing || startAddress > backed_end) {
						if (!vtable_is_addr_backed(analysis, startAddress, sizeof(ut32), &backed_end)) {
							break;
						}
						check_backing = false;
					}
					chunk_valid = false;
					chunk_all_mapped = false;
					chunk_len = 0;
					if (chunk && iob->nread_at) {
						ut64 remaining = scan_size - (off - 8);
						ut64 max_nowrap = UT64_MAX - hdr_addr;
						if (remaining > max_nowrap) {
							remaining = max_nowrap;
						}
						size_t req_len = (size_t)RZ_MIN(remaining, (ut64)VTABLE_CHUNK_SIZE);
						if (req_len >= rel_hdr_len) {
							int nread = iob->nread_at(iob->io, hdr_addr, chunk, req_len);
							if (nread >= (int)rel_hdr_len) {
								chunk_base = hdr_addr;
								chunk_len = (size_t)nread;
								chunk_valid = true;
								chunk_all_mapped = vtable_chunk_is_mapped_and_backed(iob, hdr_addr, (size_t)nread) &&
									(hdr_addr + ((ut64)nread - sizeof(ut32)) <= backed_end);
							}
						}
					}
				} else if (!chunk_all_mapped) {
					if (!iob->is_valid_offset(iob->io, startAddress, 0)) {
						break;
					}
					if (check_backing || startAddress > backed_end) {
						if (!vtable_is_addr_backed(analysis, startAddress, sizeof(ut32), &backed_end)) {
							break;
						}
						check_backing = false;
					}
				}

				bool is_rel_start = false;
				if (chunk_valid) {
					size_t hdr_off = (size_t)(hdr_addr - chunk_base);
					st32 off_to_top = (st32)rz_read_ble32(chunk + hdr_off, be);
					st32 rtti_rel = (st32)rz_read_ble32(chunk + hdr_off + sizeof(ut32), be);
					st32 slot0 = (st32)rz_read_ble32(chunk + hdr_off + (2 * sizeof(ut32)), be);
					is_rel_start = vtable_is_addr_rel_vtable_start_itanium_values(
						context, &sec_cache, startAddress, off_to_top, rtti_rel, slot0);
				} else {
					is_rel_start = vtable_is_addr_rel_vtable_start_itanium(
						context, &sec_cache, startAddress);
				}

				if (is_rel_start && !vtable_list_covers_addr(context, vtables, startAddress)) {
					if (rz_interrupt_is_breaked(analysis->intr)) {
						break;
					}
					RVTableInfo *vtable = vtable_parse_rel_at(context, &sec_cache, startAddress);
					if (vtable) {
						if (!rz_list_append(vtables, vtable)) {
							rz_analysis_vtable_info_free(vtable);
							break;
						}
						ut64 size = rz_analysis_vtable_info_get_size(context, vtable);
						if (size > 0) {
							if (size > last_off - off) {
								break;
							}
							off += size;
							continue;
						}
					}
				}
				if (sizeof(ut32) > last_off - off) {
					break;
				}
				off += sizeof(ut32);
			}
		}
	}

	rz_interrupt_break_pop(analysis->intr);
	free(chunk);
	vtable_section_cache_fini(&sec_cache);

	if (rz_list_empty(vtables)) {
		// stripped binary?
		rz_list_free(vtables);
		return NULL;
	}
	return vtables;
}

RZ_API void rz_analysis_list_vtables(RzAnalysis *analysis, RzOutputMode mode, RZ_NONNULL RZ_BORROW RzCons *cons) {
	RVTableContext context;
	rz_analysis_vtable_begin(analysis, &context);

	const char *noMethodName = "No Name found";
	RVTableMethodInfo *curMethod;
	RzListIter *vtableIter;
	RVTableInfo *table;

	RzList *vtables = rz_analysis_vtable_search(&context);

	if (mode == RZ_OUTPUT_MODE_JSON) {
		PJ *pj = pj_new();
		if (!pj) {
			rz_list_free(vtables);
			return;
		}
		pj_a(pj);
		rz_list_foreach (vtables, vtableIter, table) {
			pj_o(pj);
			pj_kN(pj, "offset", table->saddr);
			pj_ka(pj, "methods");
			rz_vector_foreach (&table->methods, curMethod) {
				RzAnalysisFunction *fcn = rz_analysis_get_fcn_in(analysis, curMethod->addr, 0);
				const char *const name = fcn ? fcn->name : NULL;
				pj_o(pj);
				pj_kN(pj, "offset", curMethod->addr);
				pj_ks(pj, "name", name ? name : noMethodName);
				pj_end(pj);
			}
			pj_end(pj);
			pj_end(pj);
		}
		pj_end(pj);
		rz_cons_print(cons, pj_string(pj));
		rz_cons_print(cons, "\n");
		pj_free(pj);
	} else {
		rz_list_foreach (vtables, vtableIter, table) {
			ut64 vtableStartAddress = table->saddr;
			ut64 stride = table->is_relative ? sizeof(ut32) : context.word_size;
			rz_cons_printf(cons, "\nVtable Found at 0x%08" PFMT64x "\n", vtableStartAddress);
			rz_vector_foreach (&table->methods, curMethod) {
				RzAnalysisFunction *fcn = rz_analysis_get_fcn_in(analysis, curMethod->addr, 0);
				const char *const name = fcn ? fcn->name : NULL;
				rz_cons_printf(cons, "0x%08" PFMT64x " : %s\n", vtableStartAddress + curMethod->vtable_offset, name ? name : noMethodName);
			}
			(void)stride;
			rz_cons_printf(cons, "\n");
		}
	}
	rz_list_free(vtables);
}
