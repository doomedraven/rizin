// SPDX-FileCopyrightText: 2022-2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "core_private.h"

#define GO_MAX_STRING_SIZE             0x4000
#define GO_MAX_TABLE_SIZE              0x10000
#define GO_MAX_PCLNTAB_BUF_SIZE        (64 * 1024 * 1024)
#define GO_MAX_PCVALUE_STEPS           16384
#define GO_MAX_TOTAL_LINE_SAMPLES      2000000
#define GO_MAX_FILEPATH_SIZE           4096
#define GO_STR_MIN_BUF_CAP             256
#define GO_STR_MIN_FLAG_LEN            5
#define GO_STR_MIN_CODEPOINTS          2
#define GO_STR_UNSET_BATCH_SIZE        16
#define GO_PCLNTAB_HDR_PREFIX_SIZE     8
#define GO_PCLNTAB_HDR_MIN_SIZE        16
#define GO_PCLNTAB_MAX_NFUNC           0x100000
#define GO_PCLNTAB_FULL_BUF_MAX        (1024 * 1024)
#define GO_PCLNTAB_WIN_CAP             (256 * 1024)
#define GO_PCLNTAB_NAME_MAX            256
#define GO_PCLNTAB_FLAG_MAX            280
#define GO_MODULEDATA_SCAN_CHUNK       0x10000
#define GO_MODULEDATA_PREFIX_WORDS     24
#define GO_MODULEDATA_WORD_FUNCNAMETAB 1
#define GO_MODULEDATA_WORD_FTAB        16
#define GO_MODULEDATA_WORD_FTAB_LEN    17
#define GO_MODULEDATA_WORD_TEXT        22

#define GO_1_2  (12)
#define GO_1_16 (116)
#define GO_1_18 (118)
#define GO_1_20 (120)

#define IS_GOPCLNTAB_1_2_LE(x)  (x[0] == 0xfb && x[1] == 0xff && x[2] == 0xff && x[3] == 0xff)
#define IS_GOPCLNTAB_1_2_BE(x)  (x[3] == 0xfb && x[2] == 0xff && x[1] == 0xff && x[0] == 0xff)
#define IS_GOPCLNTAB_1_16_LE(x) (x[0] == 0xfa && x[1] == 0xff && x[2] == 0xff && x[3] == 0xff)
#define IS_GOPCLNTAB_1_16_BE(x) (x[3] == 0xfa && x[2] == 0xff && x[1] == 0xff && x[0] == 0xff)
#define IS_GOPCLNTAB_1_18_LE(x) (x[0] == 0xf0 && x[1] == 0xff && x[2] == 0xff && x[3] == 0xff)
#define IS_GOPCLNTAB_1_18_BE(x) (x[3] == 0xf0 && x[2] == 0xff && x[1] == 0xff && x[0] == 0xff)
#define IS_GOPCLNTAB_1_20_LE(x) (x[0] == 0xf1 && x[1] == 0xff && x[2] == 0xff && x[3] == 0xff)
#define IS_GOPCLNTAB_1_20_BE(x) (x[3] == 0xf1 && x[2] == 0xff && x[1] == 0xff && x[0] == 0xff)

typedef struct go_pcln_window_t {
	ut8 *buf;
	ut64 base;
	ut64 size;
	ut32 cap;
} GoPclnWindow;

typedef struct go_pc_line_table_t {
	RzIO *io;
	GoPclnWindow full_win;
	GoPclnWindow ftab_win;
	GoPclnWindow fdata_win;
	GoPclnWindow name_win;
	ut64 file_vaddr;
	ut64 vaddr;
	ut64 size;
	ut16 version;
	bool big_endian;
	ut64 file_text_start;
	ut64 text_start;
	ut64 text_size;
	st64 baddr_shift;
	// quantum is the min instruction size for the program counter.
	// i386: 1, amd64: 1, wasm: 1, s390x: 2, arm: 4, arm64: 4, mips: 4, mips: 4, ppc: 4, riscv: 4
	ut32 quantum;
	ut32 ptrsize;
	ut32 nfunctab;
	ut32 nfiletab;
	ut64 functabsize;
	// data offsets
	ut64 funcnametab;
	ut64 cutab;
	ut64 filetab;
	ut64 pctab;
	ut64 funcdata;
	ut64 functab;
} GoPcLnTab;

#define GO_BB_MAX_STACK_SLOTS     64
#define GO_BB_MAX_RECOVERED_XREFS 64
#define GO_BB_MAX_REGS            32
#define GO_BASE_ABS               (-2)

typedef enum {
	GO_BB_TRACK_NONE = 0,
	GO_BB_TRACK_X86_32,
	GO_BB_TRACK_X86_64,
	GO_BB_TRACK_ARM32,
	GO_BB_TRACK_ARM64,
	GO_BB_TRACK_RISCV64,
	GO_BB_TRACK_PPC64,
} GoBbTrackMode;

typedef enum {
	GO_VAL_NONE = 0,
	GO_VAL_PTR,
	GO_VAL_IMM,
	GO_VAL_ADRP,
	GO_VAL_LUI,
	GO_VAL_MOVW,
} GoValKind;

typedef struct go_tracked_val_t {
	GoValKind kind;
	ut64 val; ///< pointer address, ADRP page base, or string length
	ut64 xref_pc; ///< instruction address for string xref
} GoTrackedVal;

typedef struct go_stack_slot_t {
	int base_reg; ///< canonical base register id, or GO_BASE_ABS
	st64 disp;
	GoTrackedVal val;
} GoStackSlot;

typedef struct go_recovered_xref_t {
	ut64 xref_pc;
	ut64 addr;
	ut64 size;
	bool from_table;
} GoRecoveredXref;

typedef struct go_bb_str_state_t {
	GoTrackedVal regs[GO_BB_MAX_REGS];
	GoStackSlot slots[GO_BB_MAX_STACK_SLOTS];
	size_t n_slots;
	GoRecoveredXref recovered[GO_BB_MAX_RECOVERED_XREFS];
	size_t n_recovered;
} GoBbStrState;

typedef struct go_string_recover_t {
	RzCore *core;
	ut64 pc;
	ut8 *bytes;
	ut32 size;
	ut32 op_size;
	ut32 n_recovered;
	char *raw_buf;
	char *flag_buf;
	size_t buf_cap;
	GoBbTrackMode track_mode;
	GoBbStrState *bb_state;
} GoStrRecover;

typedef struct go_string_info_t {
	ut64 addr;
	ut64 size;
	ut64 xref;
} GoStrInfo;

typedef struct go_asm_pattern_t {
	const ut8 *pattern;
	const ut8 *mask;
	ut32 size;
	bool xrefs;
} GoAsmPattern;

typedef bool (*GoDecodeCb)(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size);

typedef struct go_signature_t {
	const GoAsmPattern *pasm;
	GoDecodeCb decode;
} GoSignature;

typedef struct go_signature_table_t {
	const GoSignature *sigs;
	size_t n_sigs;
} GoSignatureTable;

#define GO_SIG_TABLE_ENTRY(s) { (s), RZ_ARRAY_SIZE(s) }

typedef ut32 (*GoStrRecoverCb)(GoStrRecover *ctx);

static ut32 go_func_tab_field_size(const GoPcLnTab *pclntab) {
	if (pclntab->version >= GO_1_18) {
		return sizeof(ut32);
	}
	return pclntab->ptrsize;
}

static void pclntab_fini(GoPcLnTab *pclntab) {
	RZ_FREE(pclntab->full_win.buf);
	RZ_FREE(pclntab->ftab_win.buf);
	RZ_FREE(pclntab->fdata_win.buf);
	RZ_FREE(pclntab->name_win.buf);
}

static bool pclntab_window_fill(const GoPcLnTab *pclntab, GoPclnWindow *win, ut64 addr, size_t min_len) {
	if (UT64_ADD_OVFCHK(pclntab->vaddr, pclntab->size)) {
		return false;
	}
	ut64 end = pclntab->vaddr + pclntab->size;
	if (addr < pclntab->vaddr || addr >= end || min_len > GO_PCLNTAB_WIN_CAP) {
		return false;
	}
	if (win->buf && addr >= win->base) {
		ut64 rel = addr - win->base;
		if (rel <= win->size && min_len <= win->size - rel) {
			return true;
		}
	}
	if (!win->buf) {
		win->cap = GO_PCLNTAB_WIN_CAP;
		win->buf = malloc(win->cap);
		if (!win->buf) {
			win->cap = 0;
			return false;
		}
	}
	ut64 avail = end - addr;
	ut32 to_read = (ut32)RZ_MIN((ut64)win->cap, avail);
	if (to_read < min_len) {
		return false;
	}
	int nread = rz_io_nread_at(pclntab->io, addr, win->buf, (int)to_read);
	if (nread < (int)min_len) {
		win->size = 0;
		return false;
	}
	win->base = addr;
	win->size = (ut64)nread;
	return true;
}

static bool pclntab_read_win(const GoPcLnTab *pclntab, RZ_NULLABLE GoPclnWindow *win, ut64 addr, ut8 *out, size_t len) {
	if (pclntab->full_win.buf && addr >= pclntab->full_win.base) {
		ut64 rel = addr - pclntab->full_win.base;
		if (rel <= pclntab->full_win.size && len <= pclntab->full_win.size - rel) {
			memcpy(out, pclntab->full_win.buf + rel, len);
			return true;
		}
	}
	if (win && pclntab_window_fill(pclntab, win, addr, len)) {
		memcpy(out, win->buf + (addr - win->base), len);
		return true;
	}
	if (len > INT_MAX) {
		return false;
	}
	return rz_io_nread_at(pclntab->io, addr, out, (int)len) == (int)len;
}

static bool pclntab_read_at(const GoPcLnTab *pclntab, ut64 addr, ut8 *out, size_t len) {
	return pclntab_read_win(pclntab, NULL, addr, out, len);
}

static void pclntab_read_cstr(GoPcLnTab *pclntab, ut64 addr, char *out, size_t out_size) {
	if (!out_size) {
		return;
	}
	memset(out, 0, out_size);
	const GoPclnWindow *src_win = NULL;
	if (pclntab->full_win.buf && addr >= pclntab->full_win.base &&
		addr - pclntab->full_win.base < pclntab->full_win.size) {
		src_win = &pclntab->full_win;
	} else if (pclntab_window_fill(pclntab, &pclntab->name_win, addr, 1)) {
		src_win = &pclntab->name_win;
	}
	if (src_win) {
		ut64 rel = addr - src_win->base;
		size_t avail = (size_t)RZ_MIN((ut64)(out_size - 1), src_win->size - rel);
		const ut8 *src = src_win->buf + rel;
		if (src_win == &pclntab->full_win || avail == out_size - 1 ||
			src_win->base + src_win->size >= pclntab->vaddr + pclntab->size ||
			memchr(src, 0, avail)) {
			memcpy(out, src, avail);
			return;
		}
		// Name crossed the tail of the sliding window: refill starting at addr.
		pclntab->name_win.size = 0;
		if (pclntab_window_fill(pclntab, &pclntab->name_win, addr, 1)) {
			avail = (size_t)RZ_MIN((ut64)(out_size - 1), pclntab->name_win.size);
			memcpy(out, pclntab->name_win.buf, avail);
			return;
		}
	}
	(void)rz_io_nread_at(pclntab->io, addr, (ut8 *)out, out_size - 1);
}

static ut64 go_uintptr_width(const GoPcLnTab *pclntab, const ut8 *bytes, ut32 width) {
	if (width == sizeof(ut32)) {
		return rz_read_ble32(bytes, pclntab->big_endian);
	}
	return rz_read_ble64(bytes, pclntab->big_endian);
}

static ut64 go_uintptr(const GoPcLnTab *pclntab, const ut8 *bytes) {
	return go_uintptr_width(pclntab, bytes, pclntab->ptrsize);
}

static ut64 go_offset(const GoPcLnTab *pclntab, ut32 n_word) {
	ut32 ptrsize = pclntab->ptrsize;
	if (ptrsize != sizeof(ut32) && ptrsize != sizeof(ut64)) {
		return UT64_MAX;
	}
	ut8 bytes[sizeof(ut64)] = { 0 };
	ut64 byte_off = (ut64)GO_PCLNTAB_HDR_PREFIX_SIZE + ((ut64)n_word * ptrsize);
	if (UT64_ADD_OVFCHK(pclntab->vaddr, byte_off)) {
		return UT64_MAX;
	}
	ut64 location = pclntab->vaddr + byte_off;
	if (!pclntab_read_at(pclntab, location, bytes, ptrsize)) {
		return UT64_MAX;
	}
	return go_uintptr_width(pclntab, bytes, ptrsize);
}

static ut64 go_data(const GoPcLnTab *pclntab, ut32 n_word) {
	ut64 offset = go_offset(pclntab, n_word);
	if (offset == UT64_MAX || UT64_ADD_OVFCHK(pclntab->vaddr, offset)) {
		return UT64_MAX;
	}
	return pclntab->vaddr + offset;
}

static const char *pclntab_version_str(const GoPcLnTab *pclntab) {
	switch (pclntab->version) {
	case GO_1_2:
		return "go 1.2";
	case GO_1_16:
		return "go 1.16-1.17";
	case GO_1_18:
		return "go 1.18-1.19";
	case GO_1_20:
		return "go 1.20+";
	default:
		return "go unknown";
	}
}

#define is_addr_outside(x) ((x) <= begin || (x) >= end)
static bool is_pclntab_valid(const GoPcLnTab *pclntab) {
	if (pclntab->size <= GO_PCLNTAB_HDR_PREFIX_SIZE ||
		UT64_ADD_OVFCHK(pclntab->vaddr, pclntab->size)) {
		return false;
	}
	if (!pclntab->nfunctab || pclntab->nfunctab > GO_PCLNTAB_MAX_NFUNC) {
		return false;
	}
	ut64 begin = pclntab->vaddr + GO_PCLNTAB_HDR_PREFIX_SIZE;
	ut64 end = pclntab->vaddr + pclntab->size;

	if (pclntab->version > GO_1_2) {
		if (is_addr_outside(pclntab->funcnametab)) {
			return false;
		} else if (is_addr_outside(pclntab->cutab)) {
			return false;
		} else if (is_addr_outside(pclntab->pctab)) {
			return false;
		} else if (is_addr_outside(pclntab->funcdata)) {
			return false;
		}
	}

	if (pclntab->version >= GO_1_18 && !pclntab->text_start) {
		return false;
	}

	if (is_addr_outside(pclntab->filetab)) {
		return false;
	} else if (is_addr_outside(pclntab->functab)) {
		return false;
	} else if (pclntab->functabsize > (end - pclntab->functab)) {
		return false;
	}

	return true;
}
#undef is_addr_outside

/**
 * \brief Checks whether a Go runtime or stdlib symbol is known to never return.
 *
 * \param name Unfiltered Go symbol name from pclntab
 * \return true if the symbol terminates execution without returning to its caller
 */
static bool rz_golang_is_noreturn_symbol(const char *name) {
	if (name[0] != 'r' && name[0] != 'o' && name[0] != 's') {
		return false;
	}
	if (strstr(name, ".func") || strstr(name, ".deferwrap")) {
		return false;
	}
	if (!strncmp(name, "runtime.panic", 13)) {
		return strncmp(name + 13, "Check", 5) != 0;
	}
	if (!strncmp(name, "runtime.goPanic", 15)) {
		return true;
	}
	const char *noreturn_syms[] = {
		"runtime.gopanic",
		"runtime.throw",
		"runtime.fatalthrow",
		"runtime.fatal",
		"runtime.fatalpanic",
		"runtime.exit",
		"os.Exit",
		"syscall.Exit",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(noreturn_syms); i++) {
		size_t len = strlen(noreturn_syms[i]);
		if (!strncmp(name, noreturn_syms[i], len) &&
			(name[len] == '\0' || !strcmp(name + len, ".abi0") || !strcmp(name + len, ".abiinternal"))) {
			return true;
		}
	}
	return false;
}

static bool is_golang_non_func_symbol(const char *name) {
	return RZ_STR_EQ(name, "go:buildid") || RZ_STR_EQ(name, "go.buildid");
}

static void add_new_func_symbol(RzCore *core, const char *name, ut64 io_vaddr, ut64 file_vaddr) {
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf || !bf->o || !bf->o->symbols) {
		return;
	}
	ut64 paddr = rz_io_v2p(core->io, io_vaddr);
	RzBinSymbol *symbol = rz_bin_symbol_new(name, paddr, file_vaddr);
	if (!symbol) {
		RZ_LOG_ERROR("Failed allocate new go symbol\n");
		return;
	}

	symbol->bind = RZ_BIN_BIND_LOCAL_STR;
	symbol->type = is_golang_non_func_symbol(name) ? RZ_BIN_TYPE_OBJECT_STR : RZ_BIN_TYPE_FUNC_STR;
	if (!rz_pvector_push(bf->o->symbols, symbol)) {
		RZ_LOG_ERROR("Failed append new go symbol to symbols list\n");
		rz_bin_symbol_free(symbol);
		return;
	}

	if (RZ_STR_EQ(name, "main.main")) {
		rz_flag_set(core->flags, "main", io_vaddr, 1);
	}
	if (rz_golang_is_noreturn_symbol(name)) {
		rz_analysis_noreturn_add(core->analysis, NULL, io_vaddr);
	}
}

static char *detect_go_package_from_name(const char *string) {
	/**
	 * Ignore names that starts with:
	 * - `main.` because is related to the main package.
	 * - `type..` because is just the definition of a function linked to a defined go `typedef`
	 */
	if (rz_str_startswith(string, "main.") ||
		rz_str_startswith(string, "type:") ||
		rz_str_startswith(string, "type..")) {
		return NULL;
	}

	// remove `vendor/` because is useless.
	if (rz_str_startswith(string, "vendor/")) {
		string += strlen("vendor/");
	}

	size_t length = strlen(string);
	const char *end = NULL;

	for (size_t i = 0; i < length; i++) {
		if (string[i] == '.' && !end) {
			end = string + i;
		} else if (string[i] == '.' && end) {
			break;
		} else if (string[i] == '/') {
			end = NULL;
		} else if (string[i] == '(') {
			if (!end) {
				end = string + i;
			}
			break;
		} else if (string[i] == ':') {
			if (!end) {
				end = string + i;
			}
			break;
		} else if (string[i] == '{') {
			if (!end) {
				end = string + i;
			}
			break;
		}
	}

	if (!end) {
		// a end was not found, so we fail.
		return NULL;
	}

	size_t new_len = end - string;
	char *libname = rz_str_ndup(string, new_len);
	if (!libname) {
		RZ_LOG_ERROR("Failed to duplicate libname\n");
		return NULL;
	}

	return libname;
}

static int compare_string(const char *s1, const char *s2, void *user) {
	return strcmp(s1, s2);
}

static void add_new_library_from_name(RzCore *core, const char *name, RZ_NULLABLE RzSetS *seen_libs) {
	char *libname = detect_go_package_from_name(name);
	if (!libname) {
		return;
	}

	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf || !bf->o) {
		free(libname);
		return;
	}

	if (!bf->o->libs) {
		bf->o->libs = rz_pvector_new(free);
		if (!bf->o->libs) {
			free(libname);
			return;
		}
	}

	if (seen_libs) {
		if (rz_set_s_contains(seen_libs, libname)) {
			free(libname);
			return;
		}
	} else if (rz_pvector_find(bf->o->libs, libname, (RzPVectorComparator)compare_string, NULL)) {
		free(libname);
		return;
	}

	if (!rz_pvector_push(bf->o->libs, libname)) {
		RZ_LOG_ERROR("Failed append new go libname to libs list\n");
		free(libname);
		return;
	}
	if (seen_libs) {
		rz_set_s_add(seen_libs, libname);
	}
}

static RZ_OWN RzSetS *init_seen_libs_set(RzCore *core) {
	RzSetS *seen = rz_set_s_new(HT_STR_DUP);
	if (!seen) {
		return NULL;
	}
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (bf && bf->o && bf->o->libs) {
		void **it;
		rz_pvector_foreach (bf->o->libs, it) {
			if (*it) {
				rz_set_s_add(seen, (const char *)*it);
			}
		}
	}
	return seen;
}

static ut32 core_recover_golang_functab_entries(RzCore *core, GoPcLnTab *pclntab,
	ut64 entry_base, ut64 funcdata_base, ut64 name_base) {
	ut8 tmp8[sizeof(ut64)] = { 0 };
	char name[GO_PCLNTAB_NAME_MAX];
	char flag[GO_PCLNTAB_FLAG_MAX];
	ut32 num_syms = 0;
	ut32 field_size = go_func_tab_field_size(pclntab);
	if (field_size != sizeof(ut32) && field_size != sizeof(ut64)) {
		return 0;
	}
	ut64 entry_stride = (ut64)field_size * 2;
	RzSetS *seen_libs = init_seen_libs_set(core);

	rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS);
	for (ut32 i = 0; i < pclntab->nfunctab; ++i) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		ut64 ptr = (ut64)i * entry_stride;
		if (UT64_ADD_OVFCHK(pclntab->functab, ptr)) {
			break;
		}
		ut64 offset = pclntab->functab + ptr;

		// reads the value of the function pointer
		if (!pclntab_read_win(pclntab, &pclntab->ftab_win, offset, tmp8, field_size)) {
			RZ_LOG_ERROR("Failed to read go function address at 0x%08" PFMT64x "\n", offset);
			break;
		}
		ut64 file_func_ptr = entry_base + go_uintptr_width(pclntab, tmp8, field_size);
		ut64 io_func_ptr = file_func_ptr + pclntab->baddr_shift;

		// reads the value of the function data offset
		if (!pclntab_read_win(pclntab, &pclntab->ftab_win, offset + field_size, tmp8, field_size)) {
			RZ_LOG_ERROR("Failed to read go function data address at 0x%08" PFMT64x "\n", offset);
			break;
		}
		ut64 func_off = go_uintptr_width(pclntab, tmp8, field_size);

		if (UT64_ADD_OVFCHK(funcdata_base, func_off) ||
			UT64_ADD_OVFCHK(funcdata_base + func_off, field_size)) {
			RZ_LOG_ERROR("Invalid go function data offset at 0x%08" PFMT64x "\n", offset);
			break;
		}
		ut64 name_ptr = funcdata_base + func_off + field_size;
		// reads the location of the function name within funcnametab
		if (!pclntab_read_win(pclntab, &pclntab->fdata_win, name_ptr, tmp8, sizeof(ut32))) {
			RZ_LOG_ERROR("Failed to read go function name address at 0x%08" PFMT64x "\n", offset);
			break;
		}
		ut32 name_rel = rz_read_ble32(tmp8, pclntab->big_endian);
		if (UT64_ADD_OVFCHK(name_base, name_rel)) {
			continue;
		}
		ut64 name_off = name_base + name_rel;

		// ignore failures, we can always create a new name.
		pclntab_read_cstr(pclntab, name_off, name, sizeof(name));
		RZ_LOG_INFO("Recovered symbol at 0x%08" PFMT64x " with name '%s'\n", io_func_ptr, name);

		add_new_library_from_name(core, name, seen_libs);
		if (rz_str_utf8_ansi_cols(name) > 0) {
			// always add it before filtering the name.
			add_new_func_symbol(core, name, io_func_ptr, file_func_ptr);
			rz_name_filter(name, 0, true);
		} else {
			rz_strf(name, "fcn.pclntab.unknown.%08" PFMT64x, io_func_ptr);
			add_new_func_symbol(core, name, io_func_ptr, file_func_ptr);
		}

		rz_strf(flag, "sym.go.%s", name);
		rz_flag_set(core->flags, flag, io_func_ptr, 1);
		num_syms++;
	}
	rz_flag_space_pop(core->flags);
	rz_set_s_free(seen_libs);
	return num_syms;
}

static bool pclntab_addr_in_text(const GoPcLnTab *pclntab, ut64 addr) {
	if (!addr || addr == UT64_MAX) {
		return false;
	}
	if (pclntab->quantum && (addr % pclntab->quantum) != 0) {
		return false;
	}
	if (!pclntab->file_text_start) {
		return true;
	}
	if (pclntab->text_size && !UT64_ADD_OVFCHK(pclntab->file_text_start, pclntab->text_size)) {
		return addr >= pclntab->file_text_start &&
			addr < pclntab->file_text_start + pclntab->text_size;
	}
	return addr == pclntab->file_text_start;
}

static ut64 pclntab_word_or_reloc(RZ_NULLABLE const RzBinObject *o, ut64 file_slot_addr,
	ut64 raw_val, ut32 ptrsize) {
	if (raw_val || !o || !o->relocs) {
		return raw_val;
	}
	RzBinReloc *rel = rz_bin_reloc_storage_get_reloc_in(o->relocs, file_slot_addr, ptrsize);
	if (rel && rel->addend > 0) {
		return (ut64)rel->addend;
	}
	return 0;
}

static bool pclntab_read_moduledata_text(const RzCore *core, RZ_NULLABLE const RzBinObject *o,
	const GoPcLnTab *pclntab, ut64 mod_file_addr, ut64 *text_out) {
	ut32 ps = pclntab->ptrsize;
	ut8 raw[GO_MODULEDATA_PREFIX_WORDS * sizeof(ut64)] = { 0 };
	ut32 need = GO_MODULEDATA_PREFIX_WORDS * ps;
	ut64 mod_io_addr = mod_file_addr + pclntab->baddr_shift;
	if (rz_io_nread_at(core->io, mod_io_addr, raw, (int)need) < (int)need) {
		return false;
	}
	ut64 w0 = pclntab_word_or_reloc(o, mod_file_addr, go_uintptr(pclntab, raw), ps);
	st64 ptr_shift = 0;
	if (w0 == pclntab->file_vaddr) {
		ptr_shift = 0;
	} else if (pclntab->baddr_shift && w0 == pclntab->vaddr) {
		ptr_shift = pclntab->baddr_shift;
	} else {
		return false;
	}
	ut64 exp_funcname = pclntab->file_vaddr + (pclntab->funcnametab - pclntab->vaddr) + ptr_shift;
	ut64 exp_ftab = pclntab->file_vaddr + (pclntab->functab - pclntab->vaddr) + ptr_shift;
	ut64 w_funcname = pclntab_word_or_reloc(o, mod_file_addr + (ut64)GO_MODULEDATA_WORD_FUNCNAMETAB * ps,
		go_uintptr(pclntab, raw + (size_t)GO_MODULEDATA_WORD_FUNCNAMETAB * ps), ps);
	ut64 w_ftab = pclntab_word_or_reloc(o, mod_file_addr + (ut64)GO_MODULEDATA_WORD_FTAB * ps,
		go_uintptr(pclntab, raw + (size_t)GO_MODULEDATA_WORD_FTAB * ps), ps);
	ut64 w_ftab_len = go_uintptr(pclntab, raw + (size_t)GO_MODULEDATA_WORD_FTAB_LEN * ps);
	if (w_funcname != exp_funcname || w_ftab != exp_ftab || w_ftab_len != (ut64)pclntab->nfunctab + 1) {
		return false;
	}
	ut64 w_text = pclntab_word_or_reloc(o, mod_file_addr + (ut64)GO_MODULEDATA_WORD_TEXT * ps,
		go_uintptr(pclntab, raw + (size_t)GO_MODULEDATA_WORD_TEXT * ps), ps);
	ut64 file_text = w_text - ptr_shift;
	if (!pclntab_addr_in_text(pclntab, file_text)) {
		return false;
	}
	*text_out = file_text;
	return true;
}

static bool pclntab_section_is_moduledata_candidate(const RzBinSection *sec, ut32 min_size, bool module_only) {
	if (!sec || sec->is_segment || !sec->name || sec->vsize < min_size) {
		return false;
	}
	bool is_module = strstr(sec->name, "go.module") != NULL || strstr(sec->name, "go_module") != NULL;
	if (module_only) {
		return is_module;
	}
	if (is_module) {
		return false;
	}
	return strstr(sec->name, "data") != NULL &&
		RZ_STR_NE(sec->name, ".idata") && RZ_STR_NE(sec->name, ".edata") &&
		RZ_STR_NE(sec->name, ".pdata") && RZ_STR_NE(sec->name, ".xdata");
}

static bool pclntab_find_moduledata_text(const RzCore *core, RZ_NULLABLE RzBinObject *o,
	const GoPcLnTab *pclntab, ut64 *text_out) {
	if (!o) {
		return false;
	}
	const RzPVector /*<RzBinSymbol *>*/ *syms = rz_bin_object_get_symbols(o);
	if (syms) {
		void **it;
		rz_pvector_foreach (syms, it) {
			const RzBinSymbol *sym = *it;
			if (sym && sym->name && RZ_STR_EQ(sym->name, "runtime.firstmoduledata") &&
				pclntab_read_moduledata_text(core, o, pclntab, sym->vaddr, text_out)) {
				return true;
			}
		}
	}

	const RzPVector /*<RzBinSection *>*/ *sections = rz_bin_object_get_sections_all(o);
	if (!sections) {
		return false;
	}
	ut32 ps = pclntab->ptrsize;
	ut32 need = GO_MODULEDATA_PREFIX_WORDS * ps;
	ut8 *chunk = malloc(GO_MODULEDATA_SCAN_CHUNK + ps);
	if (!chunk) {
		return false;
	}

	bool found = false;
	for (int pass = 0; pass < 2 && !found && !rz_interrupt_is_breaked(core->intr); pass++) {
		bool module_only = (pass == 0);
		void **it;
		rz_pvector_foreach (sections, it) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			const RzBinSection *sec = *it;
			if (!pclntab_section_is_moduledata_candidate(sec, need, module_only)) {
				continue;
			}
			for (ut64 base = 0; base < sec->vsize; base += GO_MODULEDATA_SCAN_CHUNK) {
				if (rz_interrupt_is_breaked(core->intr)) {
					break;
				}
				ut64 rem = sec->vsize - base;
				ut32 read_len = (ut32)RZ_MIN(rem, (ut64)GO_MODULEDATA_SCAN_CHUNK + ps);
				int got = rz_io_nread_at(core->io, sec->vaddr + pclntab->baddr_shift + base, chunk, (int)read_len);
				if (got < (int)ps) {
					break;
				}
				ut32 limit = (ut32)RZ_MIN((ut64)GO_MODULEDATA_SCAN_CHUNK, (ut64)got - ps + 1);
				for (ut32 rel = 0; rel < limit; rel += ps) {
					ut64 word = go_uintptr(pclntab, chunk + rel);
					if (word != pclntab->file_vaddr && word != pclntab->vaddr) {
						continue;
					}
					if (pclntab_read_moduledata_text(core, o, pclntab, sec->vaddr + base + rel, text_out)) {
						found = true;
						break;
					}
				}
				if (found || (ut32)got < read_len) {
					break;
				}
			}
			if (found) {
				break;
			}
		}
	}
	free(chunk);
	return found;
}

static ut64 pclntab_resolve_text_start(const RzCore *core, const GoPcLnTab *pclntab) {
	RzBinObject *o = rz_bin_cur_object(core->bin);
	// Tier 1: pcHeader.textStart (word 2, Go 1.18-1.25), checking reloc addend if zeroed on PIE.
	ut64 hdr_text_start = go_offset(pclntab, 2);
	if (hdr_text_start == 0 && o) {
		ut64 word2_file = pclntab->file_vaddr + GO_PCLNTAB_HDR_PREFIX_SIZE + 2 * (ut64)pclntab->ptrsize;
		hdr_text_start = pclntab_word_or_reloc(o, word2_file, 0, pclntab->ptrsize);
	}
	if (pclntab_addr_in_text(pclntab, hdr_text_start)) {
		return hdr_text_start;
	}
	if (pclntab->baddr_shift && hdr_text_start &&
		pclntab_addr_in_text(pclntab, hdr_text_start - pclntab->baddr_shift)) {
		return hdr_text_start - pclntab->baddr_shift;
	}

	// Tier 2 (Go 1.26+ where pcHeader word 2 is 0): explicit runtime.text symbol.
	const RzPVector /*<RzBinSymbol *>*/ *syms = o ? rz_bin_object_get_symbols(o) : NULL;
	if (syms) {
		void **it;
		rz_pvector_foreach (syms, it) {
			const RzBinSymbol *sym = *it;
			if (sym && sym->name && RZ_STR_EQ(sym->name, "runtime.text") &&
				pclntab_addr_in_text(pclntab, sym->vaddr)) {
				return sym->vaddr;
			}
		}
	}

	// Tier 3 (stripped Go 1.26+ CGO/PIE): moduledata.text.
	ut64 mod_text = 0;
	if (pclntab_find_moduledata_text(core, o, pclntab, &mod_text)) {
		return mod_text;
	}

	// Tier 4: .text / __text section start.
	return pclntab->file_text_start;
}

static ut32 core_recover_golang_functions_go_1_18_plus(RzCore *core, GoPcLnTab *pclntab) {
	const char *go_ver = pclntab_version_str(pclntab);
	rz_core_notify_done(core, "Found %s pclntab data.", go_ver);

	ut64 nfunc = go_offset(pclntab, 0);
	ut64 nfile = go_offset(pclntab, 1);
	if (nfunc == UT64_MAX || nfunc > GO_PCLNTAB_MAX_NFUNC || nfile == UT64_MAX) {
		rz_core_notify_error(core, "Invalid %s pclntab (invalid table).", go_ver);
		return 0;
	}
	pclntab->nfunctab = (ut32)nfunc;
	pclntab->nfiletab = (ut32)nfile;
	pclntab->funcnametab = go_data(pclntab, 3);
	pclntab->cutab = go_data(pclntab, 4);
	pclntab->filetab = go_data(pclntab, 5);
	pclntab->pctab = go_data(pclntab, 6);
	pclntab->funcdata = go_data(pclntab, 7);
	pclntab->functab = go_data(pclntab, 7);
	pclntab->functabsize = ((nfunc * 2) + 1) * go_func_tab_field_size(pclntab);
	pclntab->file_text_start = pclntab_resolve_text_start(core, pclntab);
	pclntab->text_start = pclntab->file_text_start + pclntab->baddr_shift;

	if (!is_pclntab_valid(pclntab)) {
		rz_core_notify_error(core, "Invalid %s pclntab (invalid table).", go_ver);
		return 0;
	}

	return core_recover_golang_functab_entries(core, pclntab, pclntab->file_text_start, pclntab->functab, pclntab->funcnametab);
}

static ut32 core_recover_golang_functions_go_1_16(RzCore *core, GoPcLnTab *pclntab) {
	const char *go_ver = pclntab_version_str(pclntab);
	rz_core_notify_done(core, "Found %s pclntab data.", go_ver);

	ut64 nfunc = go_offset(pclntab, 0);
	ut64 nfile = go_offset(pclntab, 1);
	if (nfunc == UT64_MAX || nfunc > GO_PCLNTAB_MAX_NFUNC || nfile == UT64_MAX) {
		rz_core_notify_error(core, "Invalid %s pclntab (invalid table).", go_ver);
		return 0;
	}
	pclntab->nfunctab = (ut32)nfunc;
	pclntab->nfiletab = (ut32)nfile;
	pclntab->funcnametab = go_data(pclntab, 2);
	pclntab->cutab = go_data(pclntab, 3);
	pclntab->filetab = go_data(pclntab, 4);
	pclntab->pctab = go_data(pclntab, 5);
	pclntab->funcdata = go_data(pclntab, 6);
	pclntab->functab = go_data(pclntab, 6);
	pclntab->functabsize = ((nfunc * 2) + 1) * go_func_tab_field_size(pclntab);

	if (!is_pclntab_valid(pclntab)) {
		rz_core_notify_error(core, "Invalid %s pclntab (invalid table).", go_ver);
		return 0;
	}

	return core_recover_golang_functab_entries(core, pclntab, 0, pclntab->functab, pclntab->funcnametab);
}

// Valid for golang 1.2 -> 1.15
static ut32 core_recover_golang_functions_go_1_2(RzCore *core, GoPcLnTab *pclntab) {
	const char *go_ver = pclntab_version_str(pclntab);
	rz_core_notify_done(core, "Found %s pclntab data.", go_ver);
	ut8 tmp8[sizeof(ut64)] = { 0 };
	ut32 ptrsize = pclntab->ptrsize;
	if (ptrsize != sizeof(ut32) && ptrsize != sizeof(ut64)) {
		return 0;
	}

	if (!pclntab_read_at(pclntab, pclntab->vaddr + GO_PCLNTAB_HDR_PREFIX_SIZE, tmp8, ptrsize)) {
		return 0;
	}

	ut64 nfunc = go_uintptr_width(pclntab, tmp8, ptrsize);
	if (!nfunc || nfunc > GO_PCLNTAB_MAX_NFUNC) {
		rz_core_notify_error(core, "Invalid %s pclntab (invalid table).", go_ver);
		return 0;
	}
	pclntab->nfunctab = (ut32)nfunc;
	pclntab->functab = pclntab->vaddr + GO_PCLNTAB_HDR_PREFIX_SIZE + pclntab->ptrsize;
	pclntab->functabsize = ((nfunc * 2) + 1) * go_func_tab_field_size(pclntab);
	pclntab->funcdata = pclntab->vaddr;
	pclntab->pctab = pclntab->vaddr;

	if (UT64_ADD_OVFCHK(pclntab->functab, pclntab->functabsize) ||
		!pclntab_read_at(pclntab, pclntab->functab + pclntab->functabsize, tmp8, sizeof(ut32))) {
		RZ_LOG_ERROR("Failed to read go functab at 0x%08" PFMT64x "\n", pclntab->functab);
		return 0;
	}

	ut32 filetab_rel = rz_read_ble32(tmp8, pclntab->big_endian);
	if (UT64_ADD_OVFCHK(pclntab->vaddr, filetab_rel)) {
		return 0;
	}
	pclntab->filetab = pclntab->vaddr + filetab_rel;
	if (!pclntab_read_at(pclntab, pclntab->filetab, tmp8, sizeof(ut32))) {
		RZ_LOG_ERROR("Failed to read go filetab at 0x%08" PFMT64x "\n", pclntab->filetab);
		return 0;
	}
	pclntab->nfiletab = rz_read_ble32(tmp8, pclntab->big_endian);

	if (!is_pclntab_valid(pclntab)) {
		rz_core_notify_error(core, "Invalid %s pclntab (invalid table).", go_ver);
		return 0;
	}

	return core_recover_golang_functab_entries(core, pclntab, 0, pclntab->vaddr, pclntab->vaddr);
}

#define GO_ABI_PROLOGUE_WINDOW 24
#define GO_ABI_MAX_SAMPLES     512
#define GO_ABI_MIN_VOTES       8
#define GO_ABI_VOTE_NUM        9
#define GO_ABI_VOTE_DEN        10
#define GO_REGABI_MINOR_X64    17
#define GO_REGABI_MINOR_ARM64  18

/**
 * \brief Checks if a Go symbol is compiler boilerplate (ABI wrappers, closures, inittasks).
 */
static bool rz_golang_is_compiler_wrapper_symbol(const char *name) {
	if (RZ_STR_ISEMPTY(name)) {
		return true;
	}
	if (!strncmp(name, "sym.go.", 7)) {
		name += 7;
	}
	return strstr(name, ".abi0") ||
		strstr(name, ".abiinternal") ||
		strstr(name, ".deferwrap") ||
		strstr(name, "..inittask") ||
		!strncmp(name, "type:", 5) ||
		!strncmp(name, "go:", 3);
}

/**
 * \brief Sample a function's prologue to vote on register ABI (R14 holds g) vs stack ABI (g from TLS).
 */
static void rz_golang_vote_abi_prologue(RzIO *io, ut64 func_addr, ut32 *reg_votes, ut32 *stack_votes) {
	ut8 code[GO_ABI_PROLOGUE_WINDOW + 8] = { 0 };
	if (0 > rz_io_nread_at(io, func_addr, code, sizeof(code))) {
		return;
	}
	for (ut32 k = 0; k <= GO_ABI_PROLOGUE_WINDOW; k++) {
		// 49 3B 66 10 / 4D 3B 66 10 (CMPQ SP|R12, 16(R14)) -> Register ABI (R14 holds g)
		if ((code[k] == 0x49 || code[k] == 0x4d) && code[k + 1] == 0x3b && code[k + 2] == 0x66 && code[k + 3] == 0x10) {
			(*reg_votes)++;
			return;
		}
		// 64|65 48|4C 8B /r with SIB 0x25 (MOVQ FS|GS:[disp32], reg) -> Stack ABI (g loaded from TLS)
		if ((code[k] == 0x64 || code[k] == 0x65) && (code[k + 1] == 0x48 || code[k + 1] == 0x4c) && code[k + 2] == 0x8b &&
			(code[k + 3] & 0xc7) == 0x04 && code[k + 4] == 0x25) {
			(*stack_votes)++;
			return;
		}
	}
}

/**
 * \brief Sample an ARM64 function's prologue to vote on register ABI (x16 stack check) vs stack ABI (x1..x15 stack check).
 */
static void rz_golang_vote_abi_prologue_arm64(RzIO *io, ut64 func_addr, ut32 *reg_votes, ut32 *stack_votes) {
	ut8 code[GO_ABI_PROLOGUE_WINDOW] = { 0 };
	if (0 > rz_io_nread_at(io, func_addr, code, sizeof(code))) {
		return;
	}
	for (ut32 k = 0; k + 4 <= sizeof(code); k += 4) {
		// AArch64 instructions are always little-endian regardless of data endianness.
		ut32 insn = rz_read_le32(code + k);
		// LDR Xt, [X28, #0x10] (stackguard0 load from g):
		// Go 1.18+ ABIInternal uses scratch X16 (0xf9400b90) to preserve arg regs X0..X15;
		// Go <= 1.17 ABI0 uses X1..X15 (typically X1, 0xf9400b81).
		if ((insn & 0xffffffe0U) == 0xf9400b80U) {
			ut32 rt = insn & 0x1fU;
			if (rt == 16) {
				(*reg_votes)++;
				return;
			}
			if (rt >= 1 && rt <= 15) {
				(*stack_votes)++;
				return;
			}
		}
	}
}

typedef struct {
	RzCore *core;
	bool is_arm64;
	ut32 samples_count;
	ut32 reg_votes;
	ut32 stack_votes;
} GolangVoteCtx;

static bool rz_golang_sample_flag_for_abi(RzFlagItem *fi, void *user) {
	GolangVoteCtx *ctx = (GolangVoteCtx *)user;
	if (rz_golang_is_compiler_wrapper_symbol(fi->name)) {
		return true;
	}
	if (ctx->samples_count >= GO_ABI_MAX_SAMPLES) {
		return false;
	}
	ctx->samples_count++;
	if (ctx->is_arm64) {
		rz_golang_vote_abi_prologue_arm64(ctx->core->io, fi->offset, &ctx->reg_votes, &ctx->stack_votes);
	} else {
		rz_golang_vote_abi_prologue(ctx->core->io, fi->offset, &ctx->reg_votes, &ctx->stack_votes);
	}
	return true;
}

/**
 * \brief Check if any flag at \p addr carries a Go `.abi0` suffix.
 *
 * pclntab flags (`sym.go.*`) omit the `.abi0` suffix present on sibling
 * ELF/Mach-O symbol flags at the same address, so all flags at \p addr are checked.
 */
RZ_IPI bool rz_core_analysis_is_golang_abi0_addr(RZ_NONNULL RzCore *core, ut64 addr) {
	const RzList /*<RzFlagItem *>*/ *list = rz_flag_get_list(core->flags, addr);
	RzListIter *it;
	RzFlagItem *item;
	rz_list_foreach (list, it, item) {
		if (rz_str_endswith(item->name, ".abi0")) {
			return true;
		}
	}
	return false;
}

typedef struct {
	char *name;
	ut64 addr;
} GolangStaleFlag;

static void golang_stale_flag_free(void *ptr) {
	GolangStaleFlag *entry = ptr;
	if (!entry) {
		return;
	}
	free(entry->name);
	free(entry);
}

typedef struct {
	RzCore *core;
	const char *cc;
	const char *abi0_cc;
	const char *fcnpfx;
	RzPVector /*<GolangStaleFlag *>*/ stale_fcn_flags;
} GolangAnalyseCtx;

static bool is_auto_fcn_name(RZ_NULLABLE const char *name, RZ_NULLABLE const char *fcnpfx) {
	if (!name) {
		return false;
	}
	if (rz_str_startswith(name, "fcn.") || rz_str_startswith(name, "sub.")) {
		return true;
	}
	if (RZ_STR_ISNOTEMPTY(fcnpfx)) {
		size_t pfx_len = strlen(fcnpfx);
		if (!strncmp(name, fcnpfx, pfx_len) && name[pfx_len] == '.') {
			return true;
		}
	}
	return false;
}

static bool analyse_golang_symgo_function(RzFlagItem *fi, void *user) {
	GolangAnalyseCtx *ctx = (GolangAnalyseCtx *)user;
	RzCore *core = ctx->core;
	if (rz_interrupt_is_breaked(core->intr)) {
		return false;
	}

	if (RZ_STR_EQ(fi->name, "sym.go.go:buildid") || RZ_STR_EQ(fi->name, "sym.go.go_buildid") ||
		RZ_STR_EQ(fi->name, "sym.go.go.buildid")) {
		return true;
	}

	rz_core_analysis_fcn(core, fi->offset, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, fi->offset);
	if (fcn) {
		if (RZ_STR_ISNOTEMPTY(fi->name) && is_auto_fcn_name(fcn->name, ctx->fcnpfx)) {
			char *old_name = rz_str_dup(fcn->name);
			if (rz_analysis_function_rename(fcn, fi->name)) {
				fcn->type = RZ_ANALYSIS_FCN_TYPE_SYM;
				GolangStaleFlag *stale = old_name ? RZ_NEW0(GolangStaleFlag) : NULL;
				if (stale) {
					stale->name = old_name;
					stale->addr = fi->offset;
					if (!rz_pvector_push(&ctx->stale_fcn_flags, stale)) {
						golang_stale_flag_free(stale);
					}
				} else {
					free(old_name);
				}
			} else {
				free(old_name);
			}
		}
		const char *target_cc = (ctx->abi0_cc && rz_core_analysis_is_golang_abi0_addr(core, fi->offset))
			? ctx->abi0_cc
			: ctx->cc;
		if (target_cc && (!fcn->cc || strcmp(fcn->cc, target_cc))) {
			fcn->cc = target_cc;
			if (!fcn->has_debuginfo && rz_analysis_get_options(core->analysis)->vars) {
				rz_analysis_function_delete_all_vars(fcn);
				void **it;
				rz_pvector_foreach (fcn->bbs, it) {
					RzAnalysisBlock *bb = *it;
					if (bb && bb->size) {
						rz_meta_del(core->analysis, RZ_META_TYPE_VARTYPE, bb->addr, bb->size);
					}
				}
				rz_core_recover_vars(core, fcn, false);
			}
		}
	}
	return true;
}

static bool golang_parse_compiler_minor(const RzBinObject *o, ut32 *minor_out) {
	if (!o || !o->info || RZ_STR_ISEMPTY(o->info->compiler)) {
		return false;
	}
	const char *p = strstr(o->info->compiler, "go1.");
	if (!p) {
		return false;
	}
	p += strlen("go1.");
	if (!IS_DIGIT(*p)) {
		return false;
	}
	char *end = NULL;
	unsigned long val = strtoul(p, &end, 10);
	if (end == p || val > UT32_MAX) {
		return false;
	}
	*minor_out = (ut32)val;
	return true;
}

static bool golang_compiler_minor_version(const RzCore *core, ut32 *minor_out) {
	return golang_parse_compiler_minor(rz_bin_cur_object(core->bin), minor_out);
}

static const char *golang_detect_cc(RzCore *core, const RzSpace *symbols) {
	const char *asm_arch = rz_config_get(core->config, "asm.arch");
	ut32 asm_bits = rz_config_get_i(core->config, "asm.bits");

	if (RZ_STR_ISEMPTY(asm_arch) || asm_bits != 64) {
		return "golang";
	}
	bool is_arm64 = !strcmp(asm_arch, "arm");
	if (!is_arm64 && strcmp(asm_arch, "x86")) {
		return "golang";
	}

	// Run statistical prologue vote across sampled functions to determine active ABI
	GolangVoteCtx vote_ctx = {
		.core = core,
		.is_arm64 = is_arm64,
		.samples_count = 0,
		.reg_votes = 0,
		.stack_votes = 0
	};
	rz_flag_foreach_space_glob(core->flags, "sym.go.*", symbols, rz_golang_sample_flag_for_abi, &vote_ctx);

	ut32 total_votes = vote_ctx.reg_votes + vote_ctx.stack_votes;
	if (total_votes >= GO_ABI_MIN_VOTES && vote_ctx.stack_votes * GO_ABI_VOTE_DEN >= total_votes * GO_ABI_VOTE_NUM) {
		RZ_LOG_INFO("Golang ABI prologue vote: Stack ABI (votes: %u reg, %u stack)\n",
			vote_ctx.reg_votes, vote_ctx.stack_votes);
		return "golang_abi0";
	}

	if (total_votes >= GO_ABI_MIN_VOTES && vote_ctx.reg_votes * GO_ABI_VOTE_DEN >= total_votes * GO_ABI_VOTE_NUM) {
		RZ_LOG_INFO("Golang ABI prologue vote: Register ABI (votes: %u reg, %u stack)\n",
			vote_ctx.reg_votes, vote_ctx.stack_votes);
		return "golang";
	}

	ut32 minor = 0;
	ut32 regabi_min = is_arm64 ? GO_REGABI_MINOR_ARM64 : GO_REGABI_MINOR_X64;
	if (golang_compiler_minor_version(core, &minor) && minor < regabi_min) {
		RZ_LOG_INFO("Golang ABI compiler fallback: go1.%u -> Stack ABI\n", minor);
		return "golang_abi0";
	}
	return "golang";
}

/**
 * \brief Analyse Golang symbols matching "sym.go.*"
 * \param core RzCore Pointer
 */
static void analyse_golang_symbols(RzCore *core) {
	const RzSpace *symbols = rz_flag_space_get(core->flags, RZ_FLAGS_FS_SYMBOLS);
	if (!symbols) {
		return;
	}

	const char *detected_cc = golang_detect_cc(core, symbols);
	if (detected_cc && !rz_analysis_cc_exist(core->analysis, detected_cc)) {
		detected_cc = NULL;
	}
	if (detected_cc) {
		rz_config_set(core->config, "analysis.cc", detected_cc);
	}
	if (!rz_config_get_b(core->config, "analysis.golang.fcns")) {
		return;
	}
	rz_core_notify_begin(core, "Analyze all flags starting with sym.go. (aF @@f:sym.go.*)");
	RzStrConstPool *cpool = rz_analysis_get_const_pool(core->analysis);
	const char *abi0_cc = (detected_cc && strcmp(detected_cc, "golang_abi0") &&
				      rz_analysis_cc_exist(core->analysis, "golang_abi0"))
		? rz_str_constpool_get(cpool, "golang_abi0")
		: NULL;
	GolangAnalyseCtx actx = {
		.core = core,
		.cc = (detected_cc && cpool) ? rz_str_constpool_get(cpool, detected_cc) : NULL,
		.abi0_cc = abi0_cc,
		.fcnpfx = rz_config_get(core->config, "analysis.fcnprefix"),
	};
	rz_pvector_init(&actx.stale_fcn_flags, golang_stale_flag_free);

	bool prev_hasnext = rz_config_get_b(core->config, "analysis.hasnext");
	bool prev_calls = rz_config_get_b(core->config, "analysis.calls");
	bool prev_nopskip = rz_config_get_b(core->config, "analysis.nopskip");
	rz_config_set_b(core->config, "analysis.hasnext", false);
	rz_config_set_b(core->config, "analysis.calls", false);
	rz_config_set_b(core->config, "analysis.nopskip", false);
	rz_flag_foreach_space_glob(core->flags, "sym.go.*", symbols, analyse_golang_symgo_function, &actx);
	rz_config_set_b(core->config, "analysis.nopskip", prev_nopskip);
	rz_config_set_b(core->config, "analysis.calls", prev_calls);
	rz_config_set_b(core->config, "analysis.hasnext", prev_hasnext);

	const RzSpace *fcns_space = rz_flag_space_get(core->flags, RZ_FLAGS_FS_FUNCTIONS);
	if (fcns_space) {
		void **it;
		rz_pvector_foreach (&actx.stale_fcn_flags, it) {
			const GolangStaleFlag *stale = *it;
			RzFlagItem *old_flag = rz_flag_get(core->flags, stale->name);
			if (old_flag && old_flag->space == fcns_space && old_flag->offset == stale->addr) {
				rz_flag_unset(core->flags, old_flag);
			}
		}
	}
	rz_pvector_fini(&actx.stale_fcn_flags);
	rz_core_notify_done(core, "Analyze all flags starting with sym.go. (aF @@f:sym.go.*)");
}

#define GO_TYPES_SWISSTABLE_MINOR 24
#define GO_TYPES_MAPSPLIT_MINOR   27

typedef enum {
	GO_TYPE_OVERLAY_NONE = 0,
	GO_TYPE_OVERLAY_PRE124,
	GO_TYPE_OVERLAY_124,
	GO_TYPE_OVERLAY_127,
} GoTypeOverlay;

static GoTypeOverlay golang_detect_type_overlay(RzBinObject *o) {
	ut32 minor = 0;
	if (golang_parse_compiler_minor(o, &minor)) {
		if (minor >= GO_TYPES_MAPSPLIT_MINOR) {
			return GO_TYPE_OVERLAY_127;
		}
		return minor >= GO_TYPES_SWISSTABLE_MINOR ? GO_TYPE_OVERLAY_124 : GO_TYPE_OVERLAY_PRE124;
	}
	const RzPVector /*<RzBinSymbol *>*/ *syms = o ? rz_bin_object_get_symbols(o) : NULL;
	if (!syms) {
		return GO_TYPE_OVERLAY_NONE;
	}
	bool saw_hmap = false;
	void **it;
	rz_pvector_foreach (syms, it) {
		const RzBinSymbol *sym = *it;
		if (!sym || !sym->name) {
			continue;
		}
		if (strstr(sym->name, "internal/runtime/maps.")) {
			return GO_TYPE_OVERLAY_124;
		}
		if (rz_str_startswith(sym->name, "runtime.mapaccess")) {
			saw_hmap = true;
		}
	}
	return saw_hmap ? GO_TYPE_OVERLAY_PRE124 : GO_TYPE_OVERLAY_NONE;
}

/**
 * \brief Loads Golang runtime types into the type database without overwriting existing (DWARF/user) types.
 *
 * Loads ABI-stable base types (`types-golang-{32,64}.sdb`) and selects the
 * Go `< 1.24` (`hmap`, legacy `runtime.itab`) or Go `>= 1.24` (`maps.Map`, `abi.ITab`)
 * overlay based on compiler metadata or recovered runtime symbols.
 *
 * \param core    RzCore Pointer
 * \param ptrsize Pointer width in bytes (4 or 8)
 */
static void rz_golang_load_types(RzCore *core, ut32 ptrsize) {
	if (ptrsize != sizeof(ut32) && ptrsize != sizeof(ut64)) {
		return;
	}
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	if (!typedb) {
		return;
	}
	char *types_dir = rz_path_system(core->sys_path, RZ_SDB_TYPES);
	if (!types_dir) {
		return;
	}
	int bits = (int)(ptrsize * CHAR_BIT);
	char tmp[64];
	char *dbpath = rz_file_path_join(types_dir, rz_strf(tmp, "types-golang-%d.sdb", bits));
	if (rz_type_db_merge_sdb(typedb, dbpath)) {
		RZ_LOG_DEBUG("golang: merged base type database \"%s\"\n", dbpath);
	}
	free(dbpath);

	RzBinObject *o = rz_bin_cur_object(core->bin);
	const char *overlay_name = NULL;
	switch (golang_detect_type_overlay(o)) {
	case GO_TYPE_OVERLAY_127:
		overlay_name = rz_strf(tmp, "types-golang-127-%d.sdb", bits);
		break;
	case GO_TYPE_OVERLAY_124:
		overlay_name = rz_strf(tmp, "types-golang-124-%d.sdb", bits);
		break;
	case GO_TYPE_OVERLAY_PRE124:
		overlay_name = rz_strf(tmp, "types-golang-pre124-%d.sdb", bits);
		break;
	default:
		break;
	}
	if (overlay_name) {
		dbpath = rz_file_path_join(types_dir, overlay_name);
		if (rz_type_db_merge_sdb(typedb, dbpath)) {
			RZ_LOG_DEBUG("golang: merged versioned type database \"%s\"\n", dbpath);
		}
		free(dbpath);
	}
	free(types_dir);
}

static void golang_load_types_fallback(RzCore *core, const RzBinObject *o) {
	if (!o || !o->info || !o->info->lang || RZ_STR_NE(o->info->lang, "go")) {
		return;
	}
	ut32 bits = (ut32)rz_config_get_integer(core->config, "asm.bits");
	if (bits != 32 && bits != 64) {
		return;
	}
	rz_golang_load_types(core, bits / CHAR_BIT);
}

/**
 * \brief Sorts the recovered libraries.
 *
 * \param core RzCore Pointer
 * \return Number of recovered libraries
 */
static ut32 sort_recovered_library(RzCore *core) {
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf || !bf->o || !bf->o->libs) {
		return 0;
	}
	rz_pvector_sort(bf->o->libs, (RzPVectorComparator)compare_string, NULL);
	return rz_pvector_len(bf->o->libs);
}

static bool pclntab_offsets_valid(const GoPcLnTab *pclntab, ut32 hdr_size, ut32 base_word, ut64 nfunc, ut64 ftab_field_sz) {
	ut64 offs[5];
	for (ut32 i = 0; i < RZ_ARRAY_SIZE(offs); i++) {
		offs[i] = go_offset(pclntab, base_word + i);
		if (offs[i] < (i == 0 ? hdr_size : offs[i - 1]) || offs[i] >= pclntab->size) {
			return false;
		}
	}
	return ((nfunc * 2) + 1) * ftab_field_sz <= pclntab->size - offs[4];
}

static bool pclntab_verify_1_18_ftab_bounds(const GoPcLnTab *pclntab, ut64 pcln_off, ut64 nfunc) {
	if (!pclntab->text_size || UT64_ADD_OVFCHK(pclntab->vaddr, pcln_off)) {
		return false;
	}
	ut64 ftab = pclntab->vaddr + pcln_off;
	ut8 raw[sizeof(ut32)] = { 0 };
	if (!pclntab_read_at(pclntab, ftab, raw, sizeof(raw))) {
		return false;
	}
	ut32 first_pc = rz_read_ble32(raw, pclntab->big_endian);
	if (first_pc >= pclntab->text_size || (pclntab->quantum && (first_pc % pclntab->quantum) != 0)) {
		return false;
	}
	ut64 end_off = nfunc * 2 * sizeof(ut32);
	if (UT64_ADD_OVFCHK(ftab, end_off) || !pclntab_read_at(pclntab, ftab + end_off, raw, sizeof(raw))) {
		return false;
	}
	ut32 end_pc = rz_read_ble32(raw, pclntab->big_endian);
	return end_pc > first_pc && end_pc <= pclntab->text_size;
}

/**
 * \brief Infer Go 1.16/1.18+ pclntab version when the 4-byte magic is randomized.
 *
 * Obfuscators such as garble (>= v0.9.0) randomize the pclntab magic while
 * keeping the pcHeader fields and monotonic subtable offsets intact.
 */
static bool pclntab_infer_obfuscated_version(RzCore *core, GoPcLnTab *pclntab) {
	pclntab->big_endian = rz_config_get_bool(core->config, "cfg.bigendian");
	ut64 nfunc = go_offset(pclntab, 0);
	if (nfunc == 0 || nfunc > GO_PCLNTAB_MAX_NFUNC) {
		return false;
	}

	ut32 hdr_118 = GO_PCLNTAB_HDR_PREFIX_SIZE + 8 * pclntab->ptrsize;
	if (pclntab->size >= hdr_118 && pclntab_offsets_valid(pclntab, hdr_118, 3, nfunc, sizeof(ut32))) {
		ut64 text_start = go_offset(pclntab, 2);
		bool text_ok = text_start == 0
			? pclntab_verify_1_18_ftab_bounds(pclntab, go_offset(pclntab, 7), nfunc)
			: pclntab_addr_in_text(pclntab, text_start);
		if (text_ok) {
			pclntab->version = GO_1_20;
			return true;
		}
	}

	ut32 hdr_116 = GO_PCLNTAB_HDR_PREFIX_SIZE + 7 * pclntab->ptrsize;
	if (pclntab->size >= hdr_116 && pclntab_offsets_valid(pclntab, hdr_116, 2, nfunc, pclntab->ptrsize)) {
		pclntab->version = GO_1_16;
		return true;
	}

	return false;
}

typedef struct go_pcval_iter_t {
	const ut8 *buf;
	size_t len;
	size_t pos;
	ut64 pc;
	st64 val;
	ut32 quantum;
	ut32 steps;
	bool first;
	bool done;
} GoPcValIter;

static ut64 go_pcln_read_ft_word(RZ_NONNULL const ut8 *p, ut32 ft_sz, bool big_endian) {
	if (ft_sz == 4) {
		return rz_read_ble32(p, big_endian);
	}
	return rz_read_ble64(p, big_endian);
}

static bool go_pcln_rel_off(RZ_NONNULL const GoPcLnTab *pclntab, ut64 table_vaddr, size_t buf_len, RZ_OUT RZ_NONNULL size_t *out_off) {
	if (table_vaddr < pclntab->vaddr) {
		return false;
	}
	ut64 diff = table_vaddr - pclntab->vaddr;
	if (diff >= buf_len) {
		return false;
	}
	*out_off = (size_t)diff;
	return true;
}

static size_t go_pcln_subtable_end(size_t off, size_t buf_len, RZ_NONNULL const size_t *candidates, size_t n_candidates) {
	size_t end = buf_len;
	for (size_t i = 0; i < n_candidates; i++) {
		if (candidates[i] > off && candidates[i] < end) {
			end = candidates[i];
		}
	}
	return end;
}

static bool go_pcval_read_varint(RZ_NONNULL const ut8 *buf, size_t len, RZ_INOUT RZ_NONNULL size_t *pos, RZ_OUT RZ_NONNULL ut64 *out) {
	ut64 v = 0;
	ut32 shift = 0;
	for (ut32 n = 0; n < 10; n++) {
		if (*pos >= len) {
			return false;
		}
		ut8 b = buf[(*pos)++];
		if (n == 9 && b > 1) {
			return false;
		}
		v |= (ut64)(b & 0x7f) << shift;
		if (!(b & 0x80)) {
			*out = v;
			return true;
		}
		shift += 7;
	}
	return false;
}

/**
 * \brief Advance a Go pclntab pcvalue delta stream by one (val, pc) step.
 *
 * Follows Go's `debug/gosym.LineTable.step()`.
 */
static bool go_pcval_step(RZ_INOUT RZ_NONNULL GoPcValIter *it) {
	if (it->done || it->steps >= GO_MAX_PCVALUE_STEPS) {
		it->done = true;
		return false;
	}
	ut64 uvdelta = 0;
	if (!go_pcval_read_varint(it->buf, it->len, &it->pos, &uvdelta)) {
		it->done = true;
		return false;
	}
	if (uvdelta == 0 && !it->first) {
		it->done = true;
		return false;
	}
	it->first = false;
	if (uvdelta == UT64_MAX) {
		it->done = true;
		return false;
	}
	st64 svdelta = (uvdelta & 1) ? -(st64)((uvdelta >> 1) + 1) : (st64)(uvdelta >> 1);
	ut64 pcdelta = 0;
	if (!go_pcval_read_varint(it->buf, it->len, &it->pos, &pcdelta)) {
		it->done = true;
		return false;
	}
	if (UT64_MUL_OVFCHK(pcdelta, (ut64)it->quantum)) {
		it->done = true;
		return false;
	}
	ut64 pc_adv = pcdelta * (ut64)it->quantum;
	if (UT64_ADD_OVFCHK(it->pc, pc_adv)) {
		it->done = true;
		return false;
	}
	if ((svdelta > 0 && it->val > ST64_MAX - svdelta) ||
		(svdelta < 0 && it->val < ST64_MIN - svdelta)) {
		it->done = true;
		return false;
	}
	it->pc += pc_adv;
	it->val += svdelta;
	it->steps++;
	return true;
}

typedef struct go_pcln_tables_t {
	const GoPcLnTab *pclntab;
	const ut8 *buf;
	size_t buf_len;
	size_t cutab_off;
	size_t cutab_end;
	size_t filetab_off;
	size_t filetab_end;
	size_t pctab_off;
	size_t pctab_end;
} GoPclnTables;

/**
 * \brief Resolve a decoded `pcfile` value to a NUL-terminated source path inside \p t->buf.
 */
static const char *go_pcln_resolve_file(RZ_NONNULL const GoPclnTables *t, ut32 cu_offset, st64 file_val) {
	if (t->pclntab->version == GO_1_2) {
		if (file_val < 1 || (ut64)file_val >= t->pclntab->nfiletab) {
			return NULL;
		}
		if ((ut64)file_val >= (t->buf_len - t->filetab_off) / 4) {
			return NULL;
		}
		ut32 str_off = rz_read_ble32(t->buf + t->filetab_off + (size_t)file_val * 4, t->pclntab->big_endian);
		if (str_off == 0 || str_off >= t->buf_len) {
			return NULL;
		}
		const ut8 *str = t->buf + str_off;
		size_t max_len = RZ_MIN(t->buf_len - str_off, (size_t)GO_MAX_FILEPATH_SIZE);
		const ut8 *nul = memchr(str, '\0', max_len);
		if (!nul || nul == str) {
			return NULL;
		}
		return (const char *)str;
	}

	if (file_val < 0 || (ut64)file_val > UT32_MAX || cu_offset == UT32_MAX) {
		return NULL;
	}
	ut64 cu_idx = (ut64)cu_offset + (ut64)file_val;
	if (cu_idx >= (t->cutab_end - t->cutab_off) / 4) {
		return NULL;
	}
	ut32 fnoff = rz_read_ble32(t->buf + t->cutab_off + (size_t)cu_idx * 4, t->pclntab->big_endian);
	if (fnoff == UT32_MAX || fnoff >= t->filetab_end - t->filetab_off) {
		return NULL;
	}
	const ut8 *str = t->buf + t->filetab_off + fnoff;
	size_t max_len = RZ_MIN(t->filetab_end - (t->filetab_off + fnoff), (size_t)GO_MAX_FILEPATH_SIZE);
	const ut8 *nul = memchr(str, '\0', max_len);
	if (!nul || nul == str) {
		return NULL;
	}
	return (const char *)str;
}

/**
 * \brief Decode a single function's `pcfile` and `pcln` streams in lockstep into \p builder.
 */
static void go_pcln_decode_func_lines(
	RZ_NONNULL const GoPclnTables *t,
	RZ_NONNULL RzBinSourceLineInfoBuilder *builder,
	ut64 func_start,
	ut64 func_end,
	ut32 pcfile_off,
	ut32 pcln_off,
	ut32 cu_offset,
	RZ_INOUT RZ_NONNULL size_t *total_samples) {
	size_t pctab_len = t->pctab_end - t->pctab_off;
	if (pcfile_off == 0 || pcln_off == 0 || pcfile_off >= pctab_len || pcln_off >= pctab_len) {
		return;
	}
	if (t->pclntab->version >= GO_1_16 && cu_offset == UT32_MAX) {
		return;
	}

	GoPcValIter fi = {
		.buf = t->buf + t->pctab_off,
		.len = pctab_len,
		.pos = pcfile_off,
		.pc = func_start,
		.val = -1,
		.quantum = t->pclntab->quantum,
		.first = true,
	};
	GoPcValIter li = {
		.buf = t->buf + t->pctab_off,
		.len = pctab_len,
		.pos = pcln_off,
		.pc = func_start,
		.val = -1,
		.quantum = t->pclntab->quantum,
		.first = true,
	};

	if (!go_pcval_step(&fi) || !go_pcval_step(&li)) {
		return;
	}

	st64 cached_fval = fi.val;
	const char *cur_file = go_pcln_resolve_file(t, cu_offset, fi.val);
	const char *last_file = NULL;
	ut32 last_line = 0;
	bool have_open = false;
	ut64 cur_pc = func_start;

	while (!fi.done && !li.done && cur_pc < func_end) {
		if (*total_samples >= GO_MAX_TOTAL_LINE_SAMPLES) {
			break;
		}
		ut64 next_pc = RZ_MIN(RZ_MIN(fi.pc, li.pc), func_end);
		if (cur_pc < next_pc) {
			bool valid = cur_file && cur_file[0] && li.val > 0 && li.val <= UT32_MAX;
			if (valid) {
				ut32 line = (ut32)li.val;
				bool same_file = (cur_file == last_file) || (last_file && !strcmp(cur_file, last_file));
				if (!have_open || line != last_line || !same_file) {
					rz_bin_source_line_info_builder_push_sample(builder, cur_pc, line, 0, cur_file);
					(*total_samples)++;
					last_file = cur_file;
					last_line = line;
					have_open = true;
				}
			} else if (have_open) {
				rz_bin_source_line_info_builder_push_sample(builder, cur_pc, 0, 0, NULL);
				(*total_samples)++;
				last_file = NULL;
				last_line = 0;
				have_open = false;
			}
			cur_pc = next_pc;
			if (cur_pc >= func_end) {
				break;
			}
		}
		while (!fi.done && fi.pc <= cur_pc) {
			if (go_pcval_step(&fi) && fi.val != cached_fval) {
				cached_fval = fi.val;
				cur_file = go_pcln_resolve_file(t, cu_offset, fi.val);
			}
		}
		while (!li.done && li.pc <= cur_pc) {
			go_pcval_step(&li);
		}
	}
	if (have_open) {
		rz_bin_source_line_info_builder_push_sample(builder, cur_pc, 0, 0, NULL);
		(*total_samples)++;
	}
}

/**
 * \brief Recover source file and line info from Go pclntab into `bf->o->lines`.
 *
 * Preserves existing non-empty source line info (e.g. DWARF) without overwriting.
 *
 * \param core    RzCore instance
 * \param pclntab Parsed Go pclntab descriptor
 * \return Number of recovered source line samples (0 if skipped or none recovered)
 */
static size_t core_recover_golang_source_lines(RZ_NONNULL RzCore *core, RZ_NONNULL const GoPcLnTab *pclntab) {
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf || !bf->o) {
		return 0;
	}
	if (bf->o->lines && bf->o->lines->samples_count > 0) {
		return 0;
	}
	if (!pclntab->nfunctab || pclntab->size < 16 || pclntab->size > GO_MAX_PCLNTAB_BUF_SIZE) {
		return 0;
	}
	if (pclntab->quantum != 1 && pclntab->quantum != 2 && pclntab->quantum != 4) {
		return 0;
	}
	if (UT64_ADD_OVFCHK(pclntab->vaddr, (ut64)pclntab->size)) {
		return 0;
	}
	ut32 ft_sz = go_func_tab_field_size(pclntab);
	if (ft_sz != 4 && ft_sz != 8) {
		return 0;
	}

	ut8 *buf = RZ_NEWS0(ut8, pclntab->size);
	if (!buf) {
		return 0;
	}
	int nread = rz_io_nread_at(pclntab->io, pclntab->vaddr, buf, pclntab->size);
	if (nread <= 0) {
		free(buf);
		return 0;
	}
	size_t buf_len = RZ_MIN((size_t)nread, (size_t)pclntab->size);

	size_t functab_off = 0, funcdata_off = 0, pctab_off = 0, filetab_off = 0, cutab_off = 0;
	if (!go_pcln_rel_off(pclntab, pclntab->functab, buf_len, &functab_off) ||
		!go_pcln_rel_off(pclntab, pclntab->funcdata, buf_len, &funcdata_off) ||
		!go_pcln_rel_off(pclntab, pclntab->pctab, buf_len, &pctab_off) ||
		!go_pcln_rel_off(pclntab, pclntab->filetab, buf_len, &filetab_off)) {
		free(buf);
		return 0;
	}
	if (pclntab->version >= GO_1_16 && !go_pcln_rel_off(pclntab, pclntab->cutab, buf_len, &cutab_off)) {
		free(buf);
		return 0;
	}

	size_t functab_avail = buf_len - functab_off;
	if (functab_avail < (size_t)ft_sz * 3) {
		free(buf);
		return 0;
	}
	size_t max_funcs = (functab_avail / ft_sz - 1) / 2;
	ut32 nfuncs = (ut32)RZ_MIN((ut64)pclntab->nfunctab, (ut64)max_funcs);

	GoPclnTables tables = {
		.pclntab = pclntab,
		.buf = buf,
		.buf_len = buf_len,
		.cutab_off = cutab_off,
		.cutab_end = buf_len,
		.filetab_off = filetab_off,
		.filetab_end = buf_len,
		.pctab_off = pctab_off,
		.pctab_end = buf_len,
	};
	if (pclntab->version >= GO_1_16) {
		size_t funcnametab_off = 0;
		(void)go_pcln_rel_off(pclntab, pclntab->funcnametab, buf_len, &funcnametab_off);
		const size_t subtables[] = { funcnametab_off, cutab_off, filetab_off, pctab_off, funcdata_off };
		tables.cutab_end = go_pcln_subtable_end(cutab_off, buf_len, subtables, RZ_ARRAY_SIZE(subtables));
		tables.filetab_end = go_pcln_subtable_end(filetab_off, buf_len, subtables, RZ_ARRAY_SIZE(subtables));
		tables.pctab_end = go_pcln_subtable_end(pctab_off, buf_len, subtables, RZ_ARRAY_SIZE(subtables));
	}

	const size_t min_func_sz = (pclntab->version >= GO_1_16) ? ((size_t)ft_sz + 32) : ((size_t)ft_sz + 24);
	RzBinSourceLineInfoBuilder builder;
	rz_bin_source_line_info_builder_init(&builder);
	size_t total_samples = 0;

	for (ut32 i = 0; i < nfuncs; i++) {
		if (rz_interrupt_is_breaked(core->intr) || total_samples >= GO_MAX_TOTAL_LINE_SAMPLES) {
			break;
		}
		size_t entry_pos = functab_off + (size_t)i * 2 * ft_sz;
		ut64 raw_start = go_pcln_read_ft_word(buf + entry_pos, ft_sz, pclntab->big_endian);
		ut64 func_off = go_pcln_read_ft_word(buf + entry_pos + ft_sz, ft_sz, pclntab->big_endian);
		ut64 raw_end = go_pcln_read_ft_word(buf + entry_pos + (size_t)ft_sz * 2, ft_sz, pclntab->big_endian);

		ut64 func_start = raw_start;
		ut64 func_end = raw_end;
		if (pclntab->version >= GO_1_18) {
			if (UT64_ADD_OVFCHK(pclntab->text_start, raw_start) ||
				UT64_ADD_OVFCHK(pclntab->text_start, raw_end)) {
				continue;
			}
			func_start = pclntab->text_start + raw_start;
			func_end = pclntab->text_start + raw_end;
		}
		if (func_end <= func_start) {
			continue;
		}
		if (func_off > buf_len - funcdata_off) {
			continue;
		}
		size_t fpos = funcdata_off + (size_t)func_off;
		if (min_func_sz > buf_len - fpos) {
			continue;
		}

		ut32 pcfile_off = rz_read_ble32(buf + fpos + ft_sz + 16, pclntab->big_endian);
		ut32 pcln_off = rz_read_ble32(buf + fpos + ft_sz + 20, pclntab->big_endian);
		ut32 cu_offset = (pclntab->version >= GO_1_16)
			? rz_read_ble32(buf + fpos + ft_sz + 28, pclntab->big_endian)
			: 0;

		go_pcln_decode_func_lines(&tables, &builder, func_start, func_end, pcfile_off, pcln_off, cu_offset, &total_samples);
	}

	free(buf);

	if (rz_vector_empty(&builder.samples)) {
		rz_bin_source_line_info_builder_fini(&builder);
		return 0;
	}

	RzBinSourceLineInfo *lines = rz_bin_source_line_info_builder_build_and_fini(&builder);
	if (!lines) {
		return 0;
	}
	if (!lines->samples_count) {
		rz_bin_source_line_info_free(lines);
		return 0;
	}

	rz_bin_source_line_info_free(bf->o->lines);
	bf->o->lines = lines;
	return lines->samples_count;
}

/**
 * \brief      reads pclntab table in go binaries and recovers functions.
 * Follows the code https://github.com/golang/go/blob/master/src/debug/gosym/pclntab.go#L188
 * \param      core  The RzCore to use
 *
 * \return  Returns true when 1 or more symbols have been recovered.
 */
RZ_API bool rz_core_analysis_recover_golang_functions(RzCore *core) {
	rz_return_val_if_fail(core && core->bin && core->io, false);

	RzBinObject *o = rz_bin_cur_object(core->bin);
	const RzPVector /*<RzBinSection *>*/ *sections = o ? rz_bin_object_get_sections_all(o) : NULL;
	RzPVector /*<RzBinSymbol *>*/ *symbols_vec = o ? (RzPVector *)rz_bin_object_get_symbols(o) : NULL;
	void **iter;
	RzBinSection *section;
	ut32 num_syms = 0;
	ut64 text_size = 0;
	GoPcLnTab pclntab = { 0 };
	ut8 header[GO_PCLNTAB_HDR_PREFIX_SIZE] = { 0 };

	pclntab.baddr_shift = o ? o->baddr_shift : 0;

	rz_pvector_foreach (sections, iter) {
		section = *iter;
		if (!section || !section->name) {
			continue;
		}
		// on ELF files the pclntab sections is named .gopclntab, but on macho is __gopclntab
		if (section->vsize >= GO_PCLNTAB_HDR_MIN_SIZE && strstr(section->name, "gopclntab")) {
			pclntab.file_vaddr = section->vaddr;
			pclntab.size = section->vsize;
		} else if (!pclntab.file_text_start &&
			(RZ_STR_EQ(section->name, ".text") || strstr(section->name, "__text"))) {
			pclntab.file_text_start = section->vaddr;
			pclntab.text_size = section->vsize;
			text_size = section->vsize ? section->vsize : section->size;
		}
	}

	if (!pclntab.file_vaddr) {
		RzBinSymbol *symbol;
		rz_pvector_foreach (symbols_vec, iter) {
			symbol = *iter;
			// on PE files the pclntab sections is inside .rdata, so rizin creates a symbol for it
			if (symbol && symbol->name && symbol->size >= GO_PCLNTAB_HDR_MIN_SIZE && RZ_STR_EQ(symbol->name, "gopclntab")) {
				pclntab.file_vaddr = symbol->vaddr;
				pclntab.size = symbol->size;
				break;
			}
		}
	}

	if (!pclntab.file_vaddr) {
		rz_core_notify_done(core, "Could not find go pclntab section");
		return false;
	}
	pclntab.vaddr = pclntab.file_vaddr + pclntab.baddr_shift;
	pclntab.text_start = pclntab.file_text_start ? (pclntab.file_text_start + pclntab.baddr_shift) : 0;

	if (rz_io_nread_at(core->io, pclntab.vaddr, header, sizeof(header)) != (int)sizeof(header)) {
		RZ_LOG_ERROR("Failed to read gopclntab at address %" PFMT64x "\n", pclntab.vaddr);
		return false;
	} else if (header[4] != 0 || header[5] != 0 ||
		(header[6] != 1 && header[6] != 2 && header[6] != 4) || // pc quantum
		(header[7] != 4 && header[7] != 8)) { // pointer size
		golang_load_types_fallback(core, o);
		rz_core_notify_error(core, "Invalid go pclntab (invalid pc quantum or pointer size).");
		return false;
	}

	pclntab.io = core->io;
	pclntab.quantum = header[6];
	pclntab.ptrsize = header[7];
	ut32 orig_ptrsize = header[7];

	if (pclntab.size <= GO_PCLNTAB_FULL_BUF_MAX) {
		ut8 *buf = malloc((size_t)pclntab.size);
		if (buf) {
			int nread = rz_io_nread_at(core->io, pclntab.vaddr, buf, (int)pclntab.size);
			if (nread >= (int)GO_PCLNTAB_HDR_MIN_SIZE) {
				pclntab.full_win.buf = buf;
				pclntab.full_win.base = pclntab.vaddr;
				pclntab.full_win.size = (ut64)nread;
				pclntab.full_win.cap = (ut32)pclntab.size;
			} else {
				free(buf);
			}
		}
	}

	if (IS_GOPCLNTAB_1_20_BE(header) || IS_GOPCLNTAB_1_20_LE(header)) {
		pclntab.version = GO_1_20;
		pclntab.big_endian = IS_GOPCLNTAB_1_20_BE(header);
		num_syms = core_recover_golang_functions_go_1_18_plus(core, &pclntab);
	} else if (IS_GOPCLNTAB_1_18_BE(header) || IS_GOPCLNTAB_1_18_LE(header)) {
		pclntab.version = GO_1_18;
		pclntab.big_endian = IS_GOPCLNTAB_1_18_BE(header);
		num_syms = core_recover_golang_functions_go_1_18_plus(core, &pclntab);
	} else if (IS_GOPCLNTAB_1_16_BE(header) || IS_GOPCLNTAB_1_16_LE(header)) {
		pclntab.version = GO_1_16;
		pclntab.big_endian = IS_GOPCLNTAB_1_16_BE(header);
		num_syms = core_recover_golang_functions_go_1_16(core, &pclntab);
	} else if (IS_GOPCLNTAB_1_2_BE(header) || IS_GOPCLNTAB_1_2_LE(header)) {
		pclntab.version = GO_1_2;
		pclntab.big_endian = IS_GOPCLNTAB_1_2_BE(header);
		num_syms = core_recover_golang_functions_go_1_2(core, &pclntab);
	} else if (pclntab_infer_obfuscated_version(core, &pclntab)) {
		num_syms = (pclntab.version >= GO_1_18)
			? core_recover_golang_functions_go_1_18_plus(core, &pclntab)
			: core_recover_golang_functions_go_1_16(core, &pclntab);
	} else {
		ut32 magic = rz_read_be32(header);
		pclntab_fini(&pclntab);
		rz_core_notify_error(core, "Invalid go pclntab (unknown version: 0x%x). Please open an issue.", magic);
		return false;
	}
	pclntab_fini(&pclntab);

	if (num_syms) {
		ut32 num_libs = sort_recovered_library(core);
		size_t num_lines = core_recover_golang_source_lines(core, &pclntab);
		rz_core_notify_done(core, "Recovered %u symbols and saved them at sym.go.*", num_syms);
		rz_core_notify_done(core, "Recovered %u go packages", num_libs);
		if (num_lines > 0) {
			rz_core_notify_done(core, "Recovered %" PFMTSZu " source line samples", num_lines);
		}
		analyse_golang_symbols(core);
		rz_golang_load_types(core, orig_ptrsize);
		GoRttiHint rtti_hint = {
			.pclntab_vaddr = pclntab.vaddr,
			.funcnametab = pclntab.funcnametab,
			.functab = pclntab.functab,
			.text_start = pclntab.text_start,
			.text_size = text_size,
			.nfunctab = pclntab.nfunctab,
			.ptrsize = orig_ptrsize,
			.version = pclntab.version,
			.big_endian = pclntab.big_endian,
		};
		rz_core_analysis_recover_golang_rtti(core, &rtti_hint);
		return true;
	}

	golang_load_types_fallback(core, o);
	rz_core_notify_error(core, "Could not recover any symbol from the go pclntab.");
	return false;
}

static bool add_new_bin_string(RzCore *core, const char *string, ut64 vaddr, ut32 size) {
	RzBinString *bstr;
	RzBin *bin = core->bin;
	RzBinFile *bf = rz_bin_cur(bin);
	if (!bf || !bf->o || !bf->o->strings) {
		return false;
	}

	bstr = rz_bin_object_get_string_at(bf->o, vaddr, true);
	if (bstr && bstr->vaddr == vaddr && bstr->size == size) {
		return true;
	}

	char *dup_str = rz_str_ndup(string, size);
	if (!dup_str) {
		RZ_LOG_ERROR("Failed allocate new go string buffer\n");
		return false;
	}

	ut64 paddr = rz_io_v2p(core->io, vaddr);

	bstr = RZ_NEW0(RzBinString);
	if (!bstr) {
		RZ_LOG_ERROR("Failed allocate new go string\n");
		free(dup_str);
		return false;
	}
	bstr->paddr = paddr;
	bstr->vaddr = vaddr;
	bstr->length = bstr->size = size;
	bstr->string = dup_str;
	bstr->type = RZ_STRING_ENC_UTF8;
	if (!rz_bin_string_database_add(bf->o->strings, bstr)) {
		RZ_LOG_ERROR("Failed append new go string to strings database\n");
		rz_bin_string_free(bstr);
		return false;
	}
	return true;
}

static bool is_valid_go_utf8_string(const char *buf, size_t len) {
	size_t pos = 0;
	size_t n_codepoints = 0;
	bool has_printable = false;
	while (pos < len) {
		if (buf[pos] == '\0') {
			return false;
		}
		RzCodePoint cp = 0;
		size_t step = rz_utf8_decode((const ut8 *)buf + pos, len - pos, &cp, true);
		if (!step) {
			return false;
		}
		if (cp == '\t' || cp == '\n' || cp == '\r') {
			n_codepoints++;
			pos += step;
			continue;
		}
		if (!rz_unicode_code_point_is_printable(cp)) {
			return false;
		}
		if (cp != ' ') {
			has_printable = true;
		}
		n_codepoints++;
		pos += step;
	}
	return has_printable && n_codepoints >= GO_STR_MIN_CODEPOINTS;
}

static void unset_string_flags_at(RzFlag *flags, ut64 addr) {
	const RzSpace *strings_space = rz_flag_space_get(flags, RZ_FLAGS_FS_STRINGS);
	if (!strings_space) {
		return;
	}
	RzFlagItem *batch[GO_STR_UNSET_BATCH_SIZE];
	for (;;) {
		const RzList /*<RzFlagItem *>*/ *list = rz_flag_get_list(flags, addr);
		if (!list) {
			return;
		}
		size_t count = 0;
		RzListIter *it;
		RzFlagItem *item;
		rz_list_foreach (list, it, item) {
			if (item->space != strings_space) {
				continue;
			}
			batch[count++] = item;
			if (count == RZ_ARRAY_SIZE(batch)) {
				break;
			}
		}
		if (!count) {
			return;
		}
		bool removed_any = false;
		for (size_t i = 0; i < count; i++) {
			if (rz_flag_unset(flags, batch[i])) {
				removed_any = true;
			}
		}
		if (!removed_any || count < RZ_ARRAY_SIZE(batch)) {
			return;
		}
	}
}

static bool recover_string_at(GoStrRecover *ctx, ut64 str_addr, ut64 str_size) {
	// check that the values are acceptable.
	if (str_size < GO_STR_MIN_CODEPOINTS || str_size > GO_MAX_STRING_SIZE || str_addr < 1 || str_addr == UT64_MAX) {
		return false;
	}

	RzBinObject *obj = rz_bin_cur_object(ctx->core->bin);
	if (!obj || !rz_bin_get_section_at(obj, str_addr, true)) {
		// skip any possible string from invalid sections.
		return false;
	}

	// skip possible pointers that matches to symbols flags, because these are already handled.
	RzFlagItem *fi = rz_flag_get_by_spaces(ctx->core->flags, str_addr, RZ_FLAGS_FS_SYMBOLS, NULL);
	if (fi && !strncmp(fi->name, "sym.", 4)) {
		return false;
	}

	const size_t n_prefix = strlen("str.");
	size_t req_cap = (size_t)str_size + n_prefix + 1;
	if (req_cap > ctx->buf_cap) {
		size_t new_cap = RZ_MAX(req_cap, GO_STR_MIN_BUF_CAP);
		char *new_raw = realloc(ctx->raw_buf, new_cap);
		if (!new_raw) {
			return false;
		}
		ctx->raw_buf = new_raw;
		char *new_flag = realloc(ctx->flag_buf, new_cap);
		if (!new_flag) {
			return false;
		}
		ctx->flag_buf = new_flag;
		ctx->buf_cap = new_cap;
	}

	char *raw = ctx->raw_buf;
	int nread = rz_io_nread_at(ctx->core->io, str_addr, (ut8 *)raw, str_size);
	if (nread < 0) {
		RZ_LOG_ERROR("Failed to read string value at address %" PFMT64x "\n", str_addr);
		return false;
	}
	if (!ctx->core->io->ff && (ut64)nread != str_size) {
		return false;
	}
	raw[str_size] = 0;
	if (!is_valid_go_utf8_string(raw, (size_t)str_size)) {
		return false;
	}

	char *flag = ctx->flag_buf;
	memcpy(flag, "str.", n_prefix);
	memcpy(flag + n_prefix, raw, str_size);
	flag[str_size + n_prefix] = 0;

	// apply any filter to the new flag name
	rz_name_filter(flag + n_prefix, str_size, true);

	// verify is a valid flag.
	if (rz_str_utf8_ansi_cols(flag) < GO_STR_MIN_FLAG_LEN) {
		return false;
	}

	// add new string to string list
	if (!add_new_bin_string(ctx->core, raw, str_addr, str_size)) {
		return false;
	}

	// remove existing string flags at this address without touching other flagspaces
	unset_string_flags_at(ctx->core->flags, str_addr);

	// add string to string flag space and register bounded UTF-8 string metadata.
	rz_flag_space_push(ctx->core->flags, RZ_FLAGS_FS_STRINGS);
	rz_flag_set(ctx->core->flags, flag, str_addr, str_size);
	rz_flag_space_pop(ctx->core->flags);
	rz_meta_set_with_subtype(ctx->core->analysis, RZ_META_TYPE_STRING, RZ_STRING_ENC_UTF8, str_addr, str_size, raw);
	ctx->n_recovered++;

	return true;
}

static inline bool go_asm_pattern_match(const GoAsmPattern *pasm, const ut8 *bytes) {
	const ut8 *pat = pasm->pattern;
	const ut8 *msk = pasm->mask;
	switch (pasm->size) {
	case 3:
		return ((rz_read_le16(bytes) & rz_read_le16(msk)) == rz_read_le16(pat)) &&
			((bytes[2] & msk[2]) == pat[2]);
	case 4:
		return (rz_read_le32(bytes) & rz_read_le32(msk)) == rz_read_le32(pat);
	case 5:
		return ((rz_read_le32(bytes) & rz_read_le32(msk)) == rz_read_le32(pat)) &&
			((bytes[4] & msk[4]) == pat[4]);
	case 6:
		return ((rz_read_le32(bytes) & rz_read_le32(msk)) == rz_read_le32(pat)) &&
			((rz_read_le16(bytes + 4) & rz_read_le16(msk + 4)) == rz_read_le16(pat + 4));
	case 7:
		return ((rz_read_le32(bytes) & rz_read_le32(msk)) == rz_read_le32(pat)) &&
			((rz_read_le16(bytes + 4) & rz_read_le16(msk + 4)) == rz_read_le16(pat + 4)) &&
			((bytes[6] & msk[6]) == pat[6]);
	case 8:
		return (rz_read_le64(bytes) & rz_read_le64(msk)) == rz_read_le64(pat);
	default:
		for (ut32 j = 0; j < pasm->size; ++j) {
			if ((bytes[j] & msk[j]) != pat[j]) {
				return false;
			}
		}
		return true;
	}
}

static bool go_is_sign_match(GoStrRecover *ctx, GoStrInfo *info, const GoSignature *sigs, const size_t n_sigs) {
	ut32 nlen = 0;

	// First verify all pattern masks match before executing any expensive decode callbacks
	for (size_t i = 0; i < n_sigs; ++i) {
		const GoSignature *sig = &sigs[i];
		const ut32 psize = sig->pasm->size;
		if (nlen >= ctx->size || psize > ctx->size - nlen) {
			return false;
		}
		if (!go_asm_pattern_match(sig->pasm, ctx->bytes + nlen)) {
			return false;
		}
		nlen += psize;
	}

	// Now decode info once pattern match is confirmed across the whole signature
	memset(info, 0, sizeof(GoStrInfo));
	nlen = 0;
	for (size_t i = 0; i < n_sigs; ++i) {
		const GoSignature *sig = &sigs[i];
		const ut8 *bytes = ctx->bytes + nlen;
		ut32 size = ctx->size - nlen;

		// decode info
		if (sig->decode && !sig->decode(ctx->core, info, ctx->pc + nlen, bytes, size)) {
			return false;
		}

		// sets from where the xrefs starts.
		if (sig->pasm->xrefs) {
			info->xref = ctx->pc + nlen;
		}

		nlen += sig->pasm->size;
	}

	return true;
}

static ut32 decode_one_opcode_size(GoStrRecover *ctx) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(ctx->core->analysis, &aop, ctx->pc, ctx->bytes, ctx->size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return 0;
	}
	int size = aop.size;
	rz_analysis_op_fini(&aop);
	return size > 0 ? size : 0;
}

static void go_bb_mark_recovered(GoBbStrState *st, ut64 xref_pc, ut64 addr, ut64 size, bool from_table) {
	for (size_t i = 0; i < st->n_recovered; i++) {
		if (st->recovered[i].xref_pc == xref_pc &&
			st->recovered[i].addr == addr &&
			st->recovered[i].size == size) {
			if (from_table) {
				st->recovered[i].from_table = true;
			}
			return;
		}
	}
	if (st->n_recovered < GO_BB_MAX_RECOVERED_XREFS) {
		st->recovered[st->n_recovered++] = (GoRecoveredXref){
			.xref_pc = xref_pc,
			.addr = addr,
			.size = size,
			.from_table = from_table,
		};
	}
}

static bool go_bb_has_recovered(const GoBbStrState *st, ut64 xref_pc, ut64 addr, ut64 size) {
	for (size_t i = 0; i < st->n_recovered; i++) {
		if (st->recovered[i].xref_pc == xref_pc) {
			return true;
		}
		// Collapse ADRP/AUIPC/LIS (+4) ADD/ADDI pairs where the table placed the
		// xref on the page-load instruction and the tracker placed it on the ADD.
		if (st->recovered[i].from_table &&
			st->recovered[i].addr == addr && st->recovered[i].size == size &&
			st->recovered[i].xref_pc <= UT64_MAX - 4 &&
			st->recovered[i].xref_pc + 4 == xref_pc) {
			return true;
		}
	}
	return false;
}

static ut32 golang_recover_string_with_table(GoStrRecover *ctx, const GoSignatureTable *table, size_t n_table, ut32 fixed_op_size) {
	ut32 oplen = fixed_op_size ? fixed_op_size : (ctx->op_size ? ctx->op_size : decode_one_opcode_size(ctx));
	GoStrInfo info = { 0 };
	for (size_t i = 0; i < n_table; ++i) {
		if (go_is_sign_match(ctx, &info, table[i].sigs, table[i].n_sigs)) {
			if (recover_string_at(ctx, info.addr, info.size)) {
				rz_analysis_xrefs_set(ctx->core->analysis, info.xref, info.addr, RZ_ANALYSIS_XREF_TYPE_STRING);
				if (ctx->bb_state) {
					go_bb_mark_recovered(ctx->bb_state, info.xref, info.addr, info.size, true);
				}
			}
			break;
		}
	}
	return oplen;
}

#define go_asm_pattern_name(arch, bits, mnemonic) go_##arch##_##bits##_##mnemonic
#define go_asm_pattern_define(arch, bits, mnemonic, pattern, mask, set_xref) \
	static const GoAsmPattern go_asm_pattern_name(arch, bits, mnemonic) = { (const ut8 *)pattern, (const ut8 *)mask, (sizeof(pattern) - 1), set_xref }

static bool decode_from_table(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	if (!info->addr || info->addr == UT64_MAX) {
		return false;
	}
	ut8 tmp[16];
	int nread = rz_io_nread_at(core->io, info->addr, tmp, sizeof(tmp));
	if (nread < 0 || (!core->io->ff && (size_t)nread != sizeof(tmp))) {
		return false;
	}
	ut32 bits = rz_asm_get_bits(core->rasm);
	bool big_endian = rz_asm_is_big_endian_set(core->rasm);
	ut32 offset = bits / 8;
	info->addr = rz_read_ble(tmp, big_endian, bits);
	info->size = rz_read_ble(tmp + offset, big_endian, bits);
	return true;
}

static bool decode_val_set_size(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	info->size = aop.val;
	rz_analysis_op_fini(&aop);
	return true;
}

static bool decode_val_set_addr(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	info->addr = aop.val;
	rz_analysis_op_fini(&aop);
	return true;
}

static bool decode_val_add_addr(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	info->addr += aop.val;
	rz_analysis_op_fini(&aop);
	return true;
}

static bool decode_ptr_set_addr(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	ut64 ptr = aop.ptr;
	rz_analysis_op_fini(&aop);
	if (!ptr || ptr == UT64_MAX) {
		return false;
	}
	info->addr = ptr;
	return true;
}

static bool decode_disp_set_addr(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	ut64 disp = aop.disp;
	rz_analysis_op_fini(&aop);
	if (!disp || disp == UT64_MAX) {
		return false;
	}
	info->addr = disp;
	return true;
}
// 0x004881da      48c7401003000000       mov   qword [rax + 0x10], 3
// 0x004881e2      488d0d8d8c0100         lea   rcx, [0x004a0e76]
// 0x004881ea      4c8d05858c0100         lea   r8,  [0x004a0e76]
go_asm_pattern_define(x86, 64, lea, "\x48\x8d\x05\x00\x00\x00\x00", "\xfb\xff\xc7\x00\x00\x00\x00", true);
go_asm_pattern_define(x86, 64, mov_imm0, "\xb8\x00\x00\x00\x00", "\xfc\x00\x00\x00\x00", false);
go_asm_pattern_define(x86, 64, mov_imm1, "\x48\xc7\x00\x00\x00\x00\x00\x00", "\xff\xff\x00\x00\x00\x00\x00\x00", false);
go_asm_pattern_define(x86, 64, mov_imm2, "\x41\xb8\x00\x00\x00\x00", "\xff\xf8\x00\x00\x00\x00", false);
go_asm_pattern_define(x86, 64, mov_imm3, "\xbe\x00\x00\x00\x00", "\xfe\x00\x00\x00\x00", false);
go_asm_pattern_define(x86, 64, mov_reg0, "\x48\x89\x00\x00", "\xf8\xfd\x00\x00", false);
go_asm_pattern_define(x86, 64, mov_reg1, "\x48\x89\x00\x00\x00", "\xf8\xfd\x00\x00\x00", false);

static const GoSignature go_x64_lea_mov0_mov_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
	// mov   [esp/rsp + 0x..], reg
	{ &go_asm_pattern_name(x86, 64, mov_reg0), NULL },
	// mov   [esp/rsp + 0x..], string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm1), &decode_val_set_size },
};

static const GoSignature go_x64_lea_mov1_mov_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
	// mov   [esp/rsp + 0x..], reg
	{ &go_asm_pattern_name(x86, 64, mov_reg1), NULL },
	// mov   [esp/rsp + 0x..], string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm1), &decode_val_set_size },
};

static const GoSignature go_x64_lea_mov0_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
	// mov   r32, string_size (eax..ebx)
	{ &go_asm_pattern_name(x86, 64, mov_imm0), &decode_val_set_size },
};

static const GoSignature go_x64_lea_mov1_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
	// mov   r8d..r15d, string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm2), &decode_val_set_size },
};

static const GoSignature go_x64_lea_mov2_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
	// mov   esi/edi, string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm3), &decode_val_set_size },
};

static const GoSignature go_x64_mov0_lea_signature[] = {
	// mov   r32, string_size (eax..ebx)
	{ &go_asm_pattern_name(x86, 64, mov_imm0), &decode_val_set_size },
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
};

static const GoSignature go_x64_mov1_lea_signature[] = {
	// mov   qword [reg + disp], string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm1), &decode_val_set_size },
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
};

static const GoSignature go_x64_mov2_lea_signature[] = {
	// mov   r8d..r15d, string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm2), &decode_val_set_size },
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
};

static const GoSignature go_x64_mov3_lea_signature[] = {
	// mov   esi/edi, string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm3), &decode_val_set_size },
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
};

static const GoSignature go_x64_table0_signature[] = {
	// lea   reg, [table_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
	// mov   reg, reg
	{ &go_asm_pattern_name(x86, 64, mov_reg0), &decode_from_table },
};

static const GoSignature go_x64_table1_signature[] = {
	// lea   reg, [table_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
	// mov   reg, reg
	{ &go_asm_pattern_name(x86, 64, mov_reg1), &decode_from_table },
};

static const GoSignatureTable go_x64_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_x64_lea_mov0_mov_signature),
	GO_SIG_TABLE_ENTRY(go_x64_lea_mov1_mov_signature),
	GO_SIG_TABLE_ENTRY(go_x64_lea_mov0_signature),
	GO_SIG_TABLE_ENTRY(go_x64_lea_mov1_signature),
	GO_SIG_TABLE_ENTRY(go_x64_lea_mov2_signature),
	GO_SIG_TABLE_ENTRY(go_x64_mov0_lea_signature),
	GO_SIG_TABLE_ENTRY(go_x64_mov1_lea_signature),
	GO_SIG_TABLE_ENTRY(go_x64_mov2_lea_signature),
	GO_SIG_TABLE_ENTRY(go_x64_mov3_lea_signature),
	GO_SIG_TABLE_ENTRY(go_x64_table0_signature),
	GO_SIG_TABLE_ENTRY(go_x64_table1_signature),
};

static ut32 golang_recover_string_x64(GoStrRecover *ctx) {
	return golang_recover_string_with_table(ctx, go_x64_signatures, RZ_ARRAY_SIZE(go_x64_signatures), 0);
}

go_asm_pattern_define(x86, 32, lea, "\x8d\x00\x00\x00\x00\x00", "\xff\x00\x00\x00\x00\x00", true);
go_asm_pattern_define(x86, 32, mov_imm0, "\xc7\x00\x00\x00\x00\x00\x00", "\xff\x00\x00\x00\x00\x00\x00", false);
go_asm_pattern_define(x86, 32, mov_imm1, "\xc7\x00\x00\x00\x00\x00\x00\x00", "\xff\x00\x00\x00\x00\x00\x00\x00", false);
go_asm_pattern_define(x86, 32, mov_reg0, "\x89\x00\x00", "\xff\x00\x00", false);
go_asm_pattern_define(x86, 32, mov_reg1, "\x89\x00\x00\x00", "\xff\x00\x00\x00", false);

static const GoSignature go_x86_lea_mov0_mov_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 32, lea), &decode_disp_set_addr },
	// mov   [esp/rsp + 0x..], reg
	{ &go_asm_pattern_name(x86, 32, mov_reg0), NULL },
	// mov   [esp/rsp + 0x..], string_size
	{ &go_asm_pattern_name(x86, 32, mov_imm1), &decode_val_set_size },
};

static const GoSignature go_x86_lea_mov1_mov_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 32, lea), &decode_disp_set_addr },
	// mov   [esp/rsp + 0x..], reg
	{ &go_asm_pattern_name(x86, 32, mov_reg1), NULL },
	// mov   [esp/rsp + 0x..], string_size
	{ &go_asm_pattern_name(x86, 32, mov_imm1), &decode_val_set_size },
};

static const GoSignature go_x86_lea_mov0_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 32, lea), &decode_disp_set_addr },
	// mov   reg, string_size
	{ &go_asm_pattern_name(x86, 32, mov_imm0), &decode_val_set_size },
};

static const GoSignature go_x86_lea_mov1_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 32, lea), &decode_disp_set_addr },
	// mov   reg, string_size
	{ &go_asm_pattern_name(x86, 32, mov_imm1), &decode_val_set_size },
};

static const GoSignature go_x86_mov_lea_signature[] = {
	// mov   reg, string_size
	{ &go_asm_pattern_name(x86, 32, mov_imm0), &decode_val_set_size },
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 32, lea), &decode_disp_set_addr },
};

static const GoSignature go_x86_table_signature[] = {
	// lea   reg, [table_offset]
	{ &go_asm_pattern_name(x86, 32, lea), &decode_disp_set_addr },
	// mov   reg, reg
	{ &go_asm_pattern_name(x86, 32, mov_reg0), &decode_from_table },
};

static const GoSignatureTable go_x86_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_x86_lea_mov0_mov_signature),
	GO_SIG_TABLE_ENTRY(go_x86_lea_mov1_mov_signature),
	GO_SIG_TABLE_ENTRY(go_x86_lea_mov0_signature),
	GO_SIG_TABLE_ENTRY(go_x86_lea_mov1_signature),
	GO_SIG_TABLE_ENTRY(go_x86_mov_lea_signature),
	GO_SIG_TABLE_ENTRY(go_x86_table_signature),
};

static ut32 golang_recover_string_x86(GoStrRecover *ctx) {
	return golang_recover_string_with_table(ctx, go_x86_signatures, RZ_ARRAY_SIZE(go_x86_signatures), 0);
}

go_asm_pattern_define(arm, 64, adrp, "\x00\x00\x00\x80", "\x00\x00\x00\x8f", true);
go_asm_pattern_define(arm, 64, add, "\x00\x00\x00\x01", "\x00\x00\x00\x6f", false);
go_asm_pattern_define(arm, 64, orr, "\x00\x00\x00\x22", "\x00\x00\x80\x6f", false);
go_asm_pattern_define(arm, 64, movz, "\x00\x00\x80\x42", "\x00\x00\x80\x6f", false);
go_asm_pattern_define(arm, 64, any, "\x00\x00\x00\x00", "\x00\x00\x00\x00", false);

static const GoSignature go_arm64_adrp_add_str_orr_signature[] = {
	// adrp   reg0, base_str
	{ &go_asm_pattern_name(arm, 64, adrp), &decode_ptr_set_addr },
	// add    reg0, reg0, offset_str
	{ &go_asm_pattern_name(arm, 64, add), &decode_val_add_addr },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 64, any), NULL },
	// orr    reg1, 0, string_size
	{ &go_asm_pattern_name(arm, 64, orr), &decode_val_set_size },
};

static const GoSignature go_arm64_adrp_add_str_movz_signature[] = {
	// adrp   reg0, base_str
	{ &go_asm_pattern_name(arm, 64, adrp), &decode_ptr_set_addr },
	// add    reg0, reg0, offset_str
	{ &go_asm_pattern_name(arm, 64, add), &decode_val_add_addr },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 64, any), NULL },
	// movz   reg1, string_size
	{ &go_asm_pattern_name(arm, 64, movz), &decode_val_set_size },
};

static const GoSignature go_arm64_orr_str_adrp_add_signature[] = {
	// orr    reg1, 0, string_size
	{ &go_asm_pattern_name(arm, 64, orr), &decode_val_set_size },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 64, any), NULL },
	// adrp   reg0, base_str
	{ &go_asm_pattern_name(arm, 64, adrp), &decode_ptr_set_addr },
	// add    reg0, reg0, offset_str
	{ &go_asm_pattern_name(arm, 64, add), &decode_val_add_addr },
};

static const GoSignature go_arm64_movz_str_adrp_add_signature[] = {
	// movz   reg1, string_size
	{ &go_asm_pattern_name(arm, 64, movz), &decode_val_set_size },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 64, any), NULL },
	// adrp   reg0, base_str
	{ &go_asm_pattern_name(arm, 64, adrp), &decode_ptr_set_addr },
	// add    reg0, reg0, offset_str
	{ &go_asm_pattern_name(arm, 64, add), &decode_val_add_addr },
};

static const GoSignature go_arm64_adrp_add_orr_signature[] = {
	// adrp   reg0, base_str
	{ &go_asm_pattern_name(arm, 64, adrp), &decode_ptr_set_addr },
	// add    reg0, reg0, offset_str
	{ &go_asm_pattern_name(arm, 64, add), &decode_val_add_addr },
	// orr    reg1, 0, string_size
	{ &go_asm_pattern_name(arm, 64, orr), &decode_val_set_size },
};

static const GoSignature go_arm64_adrp_add_movz_signature[] = {
	// adrp   reg0, base_str
	{ &go_asm_pattern_name(arm, 64, adrp), &decode_ptr_set_addr },
	// add    reg0, reg0, offset_str
	{ &go_asm_pattern_name(arm, 64, add), &decode_val_add_addr },
	// movz   reg1, string_size
	{ &go_asm_pattern_name(arm, 64, movz), &decode_val_set_size },
};

static const GoSignature go_arm64_table_signature[] = {
	// adrp   reg0, base_str
	{ &go_asm_pattern_name(arm, 64, adrp), &decode_ptr_set_addr },
	// add    reg0, reg0, offset_str
	{ &go_asm_pattern_name(arm, 64, add), &decode_val_add_addr },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 64, any), &decode_from_table },
};

static const GoSignatureTable go_arm64_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_arm64_adrp_add_str_orr_signature),
	GO_SIG_TABLE_ENTRY(go_arm64_adrp_add_str_movz_signature),
	GO_SIG_TABLE_ENTRY(go_arm64_orr_str_adrp_add_signature),
	GO_SIG_TABLE_ENTRY(go_arm64_movz_str_adrp_add_signature),
	GO_SIG_TABLE_ENTRY(go_arm64_adrp_add_orr_signature),
	GO_SIG_TABLE_ENTRY(go_arm64_adrp_add_movz_signature),
	GO_SIG_TABLE_ENTRY(go_arm64_table_signature),
};

static ut32 golang_recover_string_arm64(GoStrRecover *ctx) {
	return golang_recover_string_with_table(ctx, go_arm64_signatures, RZ_ARRAY_SIZE(go_arm64_signatures), 4);
}

static bool decode_ldr_set_addr(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	ut8 tmp[4];
	ut64 addr = 0;
	bool big_endian = rz_asm_is_big_endian_set(core->rasm);

	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	addr = aop.ptr;
	rz_analysis_op_fini(&aop);
	if (!addr || addr == UT64_MAX) {
		return false;
	}

	int nread = rz_io_nread_at(core->io, addr, tmp, sizeof(tmp));
	if (nread < 0 || (!core->io->ff && (size_t)nread != sizeof(tmp))) {
		return false;
	}
	info->addr = rz_read_ble32(tmp, big_endian);
	return true;
}

go_asm_pattern_define(arm, 32, ldr, "\x00\x00\x9f\xe5", "\x00\x00\x9f\xe5", true);
go_asm_pattern_define(arm, 32, mov, "\x00\x00\xa0\xe3", "\x00\x00\xa0\xe3", false);
go_asm_pattern_define(arm, 32, any, "\x00\x00\x00\x00", "\x00\x00\x00\x00", false);

static const GoSignature go_arm32_ldr_str_mov_signature[] = {
	// ldr    reg0, string_offset
	{ &go_asm_pattern_name(arm, 32, ldr), &decode_ldr_set_addr },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 32, any), NULL },
	// mov    reg1, string_size
	{ &go_asm_pattern_name(arm, 32, mov), &decode_val_set_size },
};

static const GoSignature go_arm32_mov_str_ldr_signature[] = {
	// mov    reg1, string_size
	{ &go_asm_pattern_name(arm, 32, mov), &decode_val_set_size },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 32, any), NULL },
	// ldr    reg0, string_offset
	{ &go_asm_pattern_name(arm, 32, ldr), &decode_ldr_set_addr },
};

static const GoSignature go_arm32_ldr_mov_signature[] = {
	// ldr    reg0, string_offset
	{ &go_asm_pattern_name(arm, 32, ldr), &decode_ldr_set_addr },
	// mov    reg1, string_size
	{ &go_asm_pattern_name(arm, 32, mov), &decode_val_set_size },
};

static const GoSignature go_arm32_table_signature[] = {
	// ldr    reg0, string_offset
	{ &go_asm_pattern_name(arm, 32, ldr), &decode_ldr_set_addr },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 32, any), &decode_from_table },
};

static const GoSignatureTable go_arm32_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_arm32_ldr_str_mov_signature),
	GO_SIG_TABLE_ENTRY(go_arm32_mov_str_ldr_signature),
	GO_SIG_TABLE_ENTRY(go_arm32_ldr_mov_signature),
	GO_SIG_TABLE_ENTRY(go_arm32_table_signature),
};

static ut32 golang_recover_string_arm32(GoStrRecover *ctx) {
	return golang_recover_string_with_table(ctx, go_arm32_signatures, RZ_ARRAY_SIZE(go_arm32_signatures), 4);
}

static bool decode_lui_set_addr(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	info->addr = aop.val;
	info->addr <<= 16;
	rz_analysis_op_fini(&aop);
	return true;
}

go_asm_pattern_define(mips, 32, any, "\x00\x00\x00\x00", "\x00\x00\x00\x00", false);
go_asm_pattern_define(mipsbe, 32, addiu, "\x24\x00\x00\x00", "\xff\x00\x00\x00", false);
go_asm_pattern_define(mipsle, 32, addiu, "\x00\x00\x00\x24", "\x00\x00\x00\xff", false);
go_asm_pattern_define(mipsbe, 32, lui, "\x3c\x00\x00\x00", "\xff\x00\x00\x00", true);
go_asm_pattern_define(mipsle, 32, lui, "\x00\x00\x00\x3c", "\x00\x00\x00\xff", true);

// ---- LE ----
static const GoSignature go_mipsle32_lui_addiu_sw_addiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 32, addiu), &decode_val_add_addr },
	// sw    v0, 0x08(at)
	{ &go_asm_pattern_name(mips, 32, any), NULL },
	// addiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsle, 32, addiu), &decode_val_set_size },
};

static const GoSignature go_mipsle32_addiu_sw_lui_addiu_signature[] = {
	// addiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsle, 32, addiu), &decode_val_set_size },
	// sw    v0, 0x08(at)
	{ &go_asm_pattern_name(mips, 32, any), NULL },
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 32, addiu), &decode_val_add_addr },
};

static const GoSignature go_mipsle32_lui_addiu_addiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 32, addiu), &decode_val_add_addr },
	// addiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsle, 32, addiu), &decode_val_set_size },
};

static const GoSignature go_mipsle32_table_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 32, addiu), &decode_val_add_addr },
	// sw    v0, 0x08(at)
	{ &go_asm_pattern_name(mips, 32, any), &decode_from_table },
};

static const GoSignatureTable go_mipsle32_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_mipsle32_lui_addiu_sw_addiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsle32_addiu_sw_lui_addiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsle32_lui_addiu_addiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsle32_table_signature),
};

// ---- BE ----
static const GoSignature go_mipsbe32_lui_addiu_sw_addiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, addiu), &decode_val_add_addr },
	// sw    v0, 0x08(at)
	{ &go_asm_pattern_name(mips, 32, any), NULL },
	// addiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsbe, 32, addiu), &decode_val_set_size },
};

static const GoSignature go_mipsbe32_addiu_sw_lui_addiu_signature[] = {
	// addiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsbe, 32, addiu), &decode_val_set_size },
	// sw    v0, 0x08(at)
	{ &go_asm_pattern_name(mips, 32, any), NULL },
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, addiu), &decode_val_add_addr },
};

static const GoSignature go_mipsbe32_lui_addiu_addiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, addiu), &decode_val_add_addr },
	// addiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsbe, 32, addiu), &decode_val_set_size },
};

static const GoSignature go_mipsbe32_table_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, addiu), &decode_val_add_addr },
	// sw    v0, 0x08(at)
	{ &go_asm_pattern_name(mips, 32, any), &decode_from_table },
};

static const GoSignatureTable go_mipsbe32_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_mipsbe32_lui_addiu_sw_addiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsbe32_addiu_sw_lui_addiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsbe32_lui_addiu_addiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsbe32_table_signature),
};

static ut32 golang_recover_string_mips32(GoStrRecover *ctx) {
	if (rz_asm_is_big_endian_set(ctx->core->rasm)) {
		return golang_recover_string_with_table(ctx, go_mipsbe32_signatures, RZ_ARRAY_SIZE(go_mipsbe32_signatures), 4);
	}
	return golang_recover_string_with_table(ctx, go_mipsle32_signatures, RZ_ARRAY_SIZE(go_mipsle32_signatures), 4);
}

go_asm_pattern_define(mips, 64, any, "\x00\x00\x00\x00", "\x00\x00\x00\x00", false);
go_asm_pattern_define(mipsbe, 64, daddu, "\x00\x00\x00\x2d", "\x00\x00\x00\xff", false);
go_asm_pattern_define(mipsle, 64, daddu, "\x2d\x00\x00\x00", "\xff\x00\x00\x00", false);
go_asm_pattern_define(mipsbe, 64, daddiu, "\x64\x00\x00\x00", "\xfc\x00\x00\x00", false);
go_asm_pattern_define(mipsle, 64, daddiu, "\x00\x00\x00\x64", "\x00\x00\x00\xfc", false);
go_asm_pattern_define(mipsbe, 64, move, "\x64\x00\x00\x00", "\xff\xe0\x00\x00", false);
go_asm_pattern_define(mipsle, 64, move, "\x00\x00\x00\x64", "\x00\x00\xe0\xff", false);
go_asm_pattern_define(mipsbe, 64, lui, "\x3c\x00\x00\x00", "\xff\x00\x00\x00", true);
go_asm_pattern_define(mipsle, 64, lui, "\x00\x00\x00\x3c", "\x00\x00\x00\xff", true);

// ---- LE ----
static const GoSignature go_mipsle64_lui_daddu_daddiu_sd_daddiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsle, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 64, daddiu), &decode_val_add_addr },
	// sd    v0, 8(at)
	{ &go_asm_pattern_name(mips, 64, any), NULL },
	// daddiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsle, 64, move), &decode_val_set_size },
};

static const GoSignature go_mipsle64_daddiu_sd_lui_daddu_daddiu_signature[] = {
	// daddiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsle, 64, move), &decode_val_set_size },
	// sd    v0, 8(at)
	{ &go_asm_pattern_name(mips, 64, any), NULL },
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsle, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 64, daddiu), &decode_val_add_addr },
};

static const GoSignature go_mipsle64_lui_daddu_daddiu_daddiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsle, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 64, daddiu), &decode_val_add_addr },
	// daddiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsle, 64, move), &decode_val_set_size },
};

static const GoSignature go_mipsle64_table_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsle, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 64, daddiu), &decode_val_add_addr },
	// sd    v0, 8(at)
	{ &go_asm_pattern_name(mips, 64, any), &decode_from_table },
};

static const GoSignatureTable go_mipsle64_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_mipsle64_lui_daddu_daddiu_sd_daddiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsle64_daddiu_sd_lui_daddu_daddiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsle64_lui_daddu_daddiu_daddiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsle64_table_signature),
};

// ---- BE ----
static const GoSignature go_mipsbe64_lui_daddu_daddiu_sd_daddiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsbe, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, daddiu), &decode_val_add_addr },
	// sd    v0, 8(at)
	{ &go_asm_pattern_name(mips, 64, any), NULL },
	// daddiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsbe, 64, move), &decode_val_set_size },
};

static const GoSignature go_mipsbe64_daddiu_sd_lui_daddu_daddiu_signature[] = {
	// daddiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsbe, 64, move), &decode_val_set_size },
	// sd    v0, 8(at)
	{ &go_asm_pattern_name(mips, 64, any), NULL },
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsbe, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, daddiu), &decode_val_add_addr },
};

static const GoSignature go_mipsbe64_lui_daddu_daddiu_daddiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsbe, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, daddiu), &decode_val_add_addr },
	// daddiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsbe, 64, move), &decode_val_set_size },
};

static const GoSignature go_mipsbe64_table_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsbe, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, daddiu), &decode_val_add_addr },
	// sd    v0, 8(at)
	{ &go_asm_pattern_name(mips, 64, any), &decode_from_table },
};

static const GoSignatureTable go_mipsbe64_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_mipsbe64_lui_daddu_daddiu_sd_daddiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsbe64_daddiu_sd_lui_daddu_daddiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsbe64_lui_daddu_daddiu_daddiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsbe64_table_signature),
};

static ut32 golang_recover_string_mips64(GoStrRecover *ctx) {
	if (rz_asm_is_big_endian_set(ctx->core->rasm)) {
		return golang_recover_string_with_table(ctx, go_mipsbe64_signatures, RZ_ARRAY_SIZE(go_mipsbe64_signatures), 4);
	}
	return golang_recover_string_with_table(ctx, go_mipsle64_signatures, RZ_ARRAY_SIZE(go_mipsle64_signatures), 4);
}

go_asm_pattern_define(ppc, 64, any, "\x00\x00\x00\x00", "\x00\x00\x00\x00", false);
go_asm_pattern_define(ppcle, 64, lis, "\x00\x00\x00\x3c", "\x00\x00\x00\xfc", true);
go_asm_pattern_define(ppcbe, 64, lis, "\x3c\x00\x00\x00", "\xfc\x00\x00\x00", true);
go_asm_pattern_define(ppcle, 64, addi, "\x00\x00\x00\x38", "\x00\x00\x00\xfc", false);
go_asm_pattern_define(ppcbe, 64, addi, "\x38\x00\x00\x00", "\xfc\x00\x00\x00", false);
go_asm_pattern_define(ppcle, 64, li, "\x00\x00\x00\x38", "\x00\x00\x1f\xfc", false);
go_asm_pattern_define(ppcbe, 64, li, "\x38\x00\x00\x00", "\xfc\x1f\x00\x00", false);

// ---- LE ----
static const GoSignature go_ppcle64_lis_addi_std_li_signature[] = {
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcle, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcle, 64, addi), &decode_val_add_addr },
	// std   r3, 0x20(r1)
	{ &go_asm_pattern_name(ppc, 64, any), NULL },
	// li    r3, string_size
	{ &go_asm_pattern_name(ppcle, 64, li), &decode_val_set_size },
};

static const GoSignature go_ppcle64_li_std_lis_addi_signature[] = {
	// li    r3, string_size
	{ &go_asm_pattern_name(ppcle, 64, li), &decode_val_set_size },
	// std   r3, 0x20(r1)
	{ &go_asm_pattern_name(ppc, 64, any), NULL },
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcle, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcle, 64, addi), &decode_val_add_addr },
};

static const GoSignature go_ppcle64_lis_addi_li_signature[] = {
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcle, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcle, 64, addi), &decode_val_add_addr },
	// li    r3, string_size
	{ &go_asm_pattern_name(ppcle, 64, li), &decode_val_set_size },
};

static const GoSignature go_ppcle64_table_signature[] = {
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcle, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcle, 64, addi), &decode_val_add_addr },
	// std   r3, 0x20(r1)
	{ &go_asm_pattern_name(ppc, 64, any), &decode_from_table },
};

static const GoSignatureTable go_ppcle64_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_ppcle64_lis_addi_li_signature),
	GO_SIG_TABLE_ENTRY(go_ppcle64_lis_addi_std_li_signature),
	GO_SIG_TABLE_ENTRY(go_ppcle64_li_std_lis_addi_signature),
	GO_SIG_TABLE_ENTRY(go_ppcle64_table_signature),
};

// ---- BE ----
static const GoSignature go_ppcbe64_lis_addi_std_li_signature[] = {
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, addi), &decode_val_add_addr },
	// std   r3, 0x20(r1)
	{ &go_asm_pattern_name(ppc, 64, any), NULL },
	// li    r3, string_size
	{ &go_asm_pattern_name(ppcbe, 64, li), &decode_val_set_size },
};

static const GoSignature go_ppcbe64_li_std_lis_addi_signature[] = {
	// li    r3, string_size
	{ &go_asm_pattern_name(ppcbe, 64, li), &decode_val_set_size },
	// std   r3, 0x20(r1)
	{ &go_asm_pattern_name(ppc, 64, any), NULL },
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, addi), &decode_val_add_addr },
};

static const GoSignature go_ppcbe64_lis_addi_li_signature[] = {
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, addi), &decode_val_add_addr },
	// li    r3, string_size
	{ &go_asm_pattern_name(ppcbe, 64, li), &decode_val_set_size },
};

static const GoSignature go_ppcbe64_table_signature[] = {
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, addi), &decode_val_add_addr },
	// std   r3, 0x20(r1)
	{ &go_asm_pattern_name(ppc, 64, any), &decode_from_table },
};

static const GoSignatureTable go_ppcbe64_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_ppcbe64_lis_addi_li_signature),
	GO_SIG_TABLE_ENTRY(go_ppcbe64_lis_addi_std_li_signature),
	GO_SIG_TABLE_ENTRY(go_ppcbe64_li_std_lis_addi_signature),
	GO_SIG_TABLE_ENTRY(go_ppcbe64_table_signature),
};

static ut32 golang_recover_string_ppc64(GoStrRecover *ctx) {
	if (rz_asm_is_big_endian_set(ctx->core->rasm)) {
		return golang_recover_string_with_table(ctx, go_ppcbe64_signatures, RZ_ARRAY_SIZE(go_ppcbe64_signatures), 4);
	}
	return golang_recover_string_with_table(ctx, go_ppcle64_signatures, RZ_ARRAY_SIZE(go_ppcle64_signatures), 4);
}

static bool decode_auipc_set_addr(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	info->addr = pc + aop.val;
	rz_analysis_op_fini(&aop);
	return true;
}

go_asm_pattern_define(riscv, 64, auipc, "\x17\x00\x00\x00", "\x7f\x00\x00\x00", true);
go_asm_pattern_define(riscv, 64, addi, "\x13\x00\x00\x00", "\x7f\x00\x00\x00", false);
go_asm_pattern_define(riscv, 64, addiw, "\x1b\x00\x00\x00", "\x7f\x70\x00\x00", false);
go_asm_pattern_define(riscv, 64, li, "\x13\x00\x00\x00", "\x7f\x80\x0F\x00", false);
go_asm_pattern_define(riscv, 64, any, "\x00\x00\x00\x00", "\x00\x00\x00\x00", false);

static const GoSignature go_riscv64_auipc_add_sd_addiw_signature[] = {
	// auipc gp, high_string_offset
	{ &go_asm_pattern_name(riscv, 64, auipc), &decode_auipc_set_addr },
	// addi  gp, gp, low_string_offset
	{ &go_asm_pattern_name(riscv, 64, addi), &decode_val_add_addr },
	// sd    gp, 8(sp)
	{ &go_asm_pattern_name(riscv, 64, any), NULL },
	// addiw gp, zero, string_size
	{ &go_asm_pattern_name(riscv, 64, addiw), &decode_val_set_size },
};

static const GoSignature go_riscv64_auipc_add_sd_li_signature[] = {
	// auipc gp, high_string_offset
	{ &go_asm_pattern_name(riscv, 64, auipc), &decode_auipc_set_addr },
	// addi  gp, gp, low_string_offset
	{ &go_asm_pattern_name(riscv, 64, addi), &decode_val_add_addr },
	// sd    gp, 8(sp)
	{ &go_asm_pattern_name(riscv, 64, any), NULL },
	// li    gp, zero, string_size
	{ &go_asm_pattern_name(riscv, 64, li), &decode_val_set_size },
};

static const GoSignature go_riscv64_li_sd_auipc_add_signature[] = {
	// li    gp, zero, string_size
	{ &go_asm_pattern_name(riscv, 64, li), &decode_val_set_size },
	// sd    gp, 8(sp)
	{ &go_asm_pattern_name(riscv, 64, any), NULL },
	// auipc gp, high_string_offset
	{ &go_asm_pattern_name(riscv, 64, auipc), &decode_auipc_set_addr },
	// addi  gp, gp, low_string_offset
	{ &go_asm_pattern_name(riscv, 64, addi), &decode_val_add_addr },
};

static const GoSignature go_riscv64_addiw_sd_auipc_add_signature[] = {
	// addiw gp, zero, string_size
	{ &go_asm_pattern_name(riscv, 64, addiw), &decode_val_set_size },
	// sd    gp, 8(sp)
	{ &go_asm_pattern_name(riscv, 64, any), NULL },
	// auipc gp, high_string_offset
	{ &go_asm_pattern_name(riscv, 64, auipc), &decode_auipc_set_addr },
	// addi  gp, gp, low_string_offset
	{ &go_asm_pattern_name(riscv, 64, addi), &decode_val_add_addr },
};

static const GoSignature go_riscv64_auipc_add_addiw_signature[] = {
	// auipc gp, high_string_offset
	{ &go_asm_pattern_name(riscv, 64, auipc), &decode_auipc_set_addr },
	// addi  gp, gp, low_string_offset
	{ &go_asm_pattern_name(riscv, 64, addi), &decode_val_add_addr },
	// addiw gp, zero, string_size
	{ &go_asm_pattern_name(riscv, 64, addiw), &decode_val_set_size },
};

static const GoSignature go_riscv64_auipc_add_li_signature[] = {
	// auipc gp, high_string_offset
	{ &go_asm_pattern_name(riscv, 64, auipc), &decode_auipc_set_addr },
	// addi  gp, gp, low_string_offset
	{ &go_asm_pattern_name(riscv, 64, addi), &decode_val_add_addr },
	// li    gp, zero, string_size
	{ &go_asm_pattern_name(riscv, 64, li), &decode_val_set_size },
};

static const GoSignature go_riscv64_table_signature[] = {
	// auipc gp, high_string_offset
	{ &go_asm_pattern_name(riscv, 64, auipc), &decode_auipc_set_addr },
	// addi  gp, gp, low_string_offset
	{ &go_asm_pattern_name(riscv, 64, addi), &decode_val_add_addr },
	// sd    gp, 8(sp)
	{ &go_asm_pattern_name(riscv, 64, any), &decode_from_table },
};

static const GoSignatureTable go_riscv64_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_riscv64_auipc_add_sd_addiw_signature),
	GO_SIG_TABLE_ENTRY(go_riscv64_auipc_add_sd_li_signature),
	GO_SIG_TABLE_ENTRY(go_riscv64_li_sd_auipc_add_signature),
	GO_SIG_TABLE_ENTRY(go_riscv64_addiw_sd_auipc_add_signature),
	GO_SIG_TABLE_ENTRY(go_riscv64_auipc_add_addiw_signature),
	GO_SIG_TABLE_ENTRY(go_riscv64_auipc_add_li_signature),
	GO_SIG_TABLE_ENTRY(go_riscv64_table_signature),
};

static ut32 golang_recover_string_riscv64(GoStrRecover *ctx) {
	return golang_recover_string_with_table(ctx, go_riscv64_signatures, RZ_ARRAY_SIZE(go_riscv64_signatures), 4);
}

typedef struct go_addr_range_t {
	ut64 start;
	ut64 end;
} GoAddrRange;

static bool go_addr_in_ranges(const RzVector /*<GoAddrRange>*/ *ranges, ut64 addr) {
	const GoAddrRange *r;
	rz_vector_foreach (ranges, r) {
		if (addr >= r->start && addr < r->end) {
			return true;
		}
	}
	return false;
}

// Sometimes the data-structures has strings, but these are stored in tables where
// the first offset is always the pointer to the squashed strings and the next word
// is the size of the string
static void core_recover_golang_strings_from_data_pointers(RzCore *core, GoStrRecover *ctx) {
	rz_core_notify_begin(core, "Recovering go strings from bin maps");

	ut32 bits = rz_asm_get_bits(core->rasm);
	bool big_endian = rz_asm_is_big_endian_set(core->rasm);
	const ut32 word_size = bits / 8;
	void **iter;
	RzBinMap *map;
	ut8 *buffer = NULL;
	ut64 string_addr, string_size;
	RzVector /*<GoAddrRange>*/ sec_ranges;
	rz_vector_init(&sec_ranges, sizeof(GoAddrRange), NULL, NULL);
	ut64 min_va = UT64_MAX;
	ut64 max_va = 0;
	RzBinObject *object = rz_bin_cur_object(core->bin);
	RzPVector *map_vec = object ? rz_bin_object_get_maps(object) : NULL;
	if (!map_vec) {
		RZ_LOG_ERROR("Failed to get the RzBinMap list\n");
		goto end;
	}

	const RzPVector *sections = rz_bin_object_get_sections_all(object);
	if (sections) {
		rz_pvector_foreach (sections, iter) {
			const RzBinSection *sec = *iter;
			if (!sec || sec->is_segment || sec->vsize == 0) {
				continue;
			}
			ut64 sec_end = UT64_ADD_OVFCHK(sec->vaddr, sec->vsize) ? UT64_MAX : sec->vaddr + sec->vsize;
			GoAddrRange range = { sec->vaddr, sec_end };
			if (!rz_vector_push(&sec_ranges, &range)) {
				goto end;
			}
			if (sec->vaddr < min_va) {
				min_va = sec->vaddr;
			}
			if (sec_end > max_va) {
				max_va = sec_end;
			}
		}
	}
	if (rz_vector_empty(&sec_ranges)) {
		goto end;
	}

	buffer = malloc(GO_MAX_TABLE_SIZE);
	if (!buffer) {
		RZ_LOG_ERROR("Failed to allocate table buffer\n");
		goto end;
	}

	rz_pvector_foreach (map_vec, iter) {
		map = *iter;
		if (!rz_bin_map_is_data(map) || map->psize < (word_size * 2)) {
			continue;
		}

		ut64 current = rz_bin_object_addr_with_base(object, map->vaddr);
		if (UT64_ADD_OVFCHK(current, map->psize)) {
			continue;
		}
		ut64 end = current + map->psize;

		do {
			if (rz_interrupt_is_breaked(core->intr)) {
				goto end;
			}
			size_t length = RZ_MIN((end - current), GO_MAX_TABLE_SIZE);
			if (length < (word_size * 2)) {
				break;
			}

			int nread = rz_io_nread_at(core->io, current, buffer, (int)length);
			if (nread < (int)(word_size * 2)) {
				if (nread < 0) {
					RZ_LOG_ERROR("Failed to read map at address %" PFMT64x "\n", current);
				}
				break;
			}

			size_t scan_len = (size_t)nread - word_size;
			for (size_t i = 0; i < scan_len; i += word_size) {
				string_addr = rz_read_ble(buffer + i, big_endian, bits);
				string_size = rz_read_ble(buffer + i + word_size, big_endian, bits);
				if (string_size < 2 || string_size > GO_MAX_STRING_SIZE ||
					string_addr < min_va || string_addr >= max_va) {
					continue;
				}
				if (!go_addr_in_ranges(&sec_ranges, string_addr)) {
					continue;
				}
				if (object->baddr_shift && !rz_bin_get_section_at(object, string_addr, true)) {
					string_addr = rz_bin_object_addr_with_base(object, string_addr);
				}
				if (recover_string_at(ctx, string_addr, string_size)) {
					rz_analysis_xrefs_set(core->analysis, current + i, string_addr, RZ_ANALYSIS_XREF_TYPE_STRING);
				}
			}
			if ((size_t)nread < length) {
				break;
			}
			current += scan_len;
		} while (current < end);
	}

end:
	rz_vector_fini(&sec_ranges);
	free(buffer);
	rz_core_notify_done(core, "Recovering go strings from bin maps");
}

enum {
	GO_X86_RAX = 0,
	GO_X86_RBX,
	GO_X86_RCX,
	GO_X86_RDX,
	GO_X86_RSI,
	GO_X86_RDI,
	GO_X86_RBP,
	GO_X86_RSP,
	GO_X86_R8,
	GO_X86_R9,
	GO_X86_R10,
	GO_X86_R11,
	GO_X86_R12,
	GO_X86_R13,
	GO_X86_R14,
	GO_X86_R15,
};

// Go ABIInternal integer argument register order on amd64.
static const int go_x64_abi_arg_regs[] = {
	GO_X86_RAX,
	GO_X86_RBX,
	GO_X86_RCX,
	GO_X86_RDI,
	GO_X86_RSI,
	GO_X86_R8,
	GO_X86_R9,
	GO_X86_R10,
	GO_X86_R11,
};

// Go ABIInternal integer argument register order on arm64 (x0..x15).
static const int go_arm64_abi_arg_regs[] = {
	0, 1, 2, 3, 4, 5, 6, 7,
	8, 9, 10, 11, 12, 13, 14, 15
};

// Go ABIInternal integer argument register order on riscv64 (a0..a7, s0..s7).
static const int go_riscv64_abi_arg_regs[] = {
	10, 11, 12, 13, 14, 15, 16, 17,
	8, 9, 18, 19, 20, 21, 22, 23
};

// Go ABIInternal integer argument register order on ppc64/ppc64le (r3..r10, r14..r17).
static const int go_ppc64_abi_arg_regs[] = {
	3, 4, 5, 6, 7, 8, 9, 10,
	14, 15, 16, 17
};

typedef struct go_x86_reg_map_t {
	const char *name;
	ut8 id;
	ut8 bits;
} GoX86RegMap;

static const GoX86RegMap go_x86_reg_map[] = {
	{ "rax", GO_X86_RAX, 64 },
	{ "rbx", GO_X86_RBX, 64 },
	{ "rcx", GO_X86_RCX, 64 },
	{ "rdx", GO_X86_RDX, 64 },
	{ "rsi", GO_X86_RSI, 64 },
	{ "rdi", GO_X86_RDI, 64 },
	{ "rbp", GO_X86_RBP, 64 },
	{ "rsp", GO_X86_RSP, 64 },
	{ "r8", GO_X86_R8, 64 },
	{ "r9", GO_X86_R9, 64 },
	{ "r10", GO_X86_R10, 64 },
	{ "r11", GO_X86_R11, 64 },
	{ "r12", GO_X86_R12, 64 },
	{ "r13", GO_X86_R13, 64 },
	{ "r14", GO_X86_R14, 64 },
	{ "r15", GO_X86_R15, 64 },
	{ "eax", GO_X86_RAX, 32 },
	{ "ebx", GO_X86_RBX, 32 },
	{ "ecx", GO_X86_RCX, 32 },
	{ "edx", GO_X86_RDX, 32 },
	{ "esi", GO_X86_RSI, 32 },
	{ "edi", GO_X86_RDI, 32 },
	{ "ebp", GO_X86_RBP, 32 },
	{ "esp", GO_X86_RSP, 32 },
	{ "r8d", GO_X86_R8, 32 },
	{ "r9d", GO_X86_R9, 32 },
	{ "r10d", GO_X86_R10, 32 },
	{ "r11d", GO_X86_R11, 32 },
	{ "r12d", GO_X86_R12, 32 },
	{ "r13d", GO_X86_R13, 32 },
	{ "r14d", GO_X86_R14, 32 },
	{ "r15d", GO_X86_R15, 32 },
	{ "ax", GO_X86_RAX, 16 },
	{ "bx", GO_X86_RBX, 16 },
	{ "cx", GO_X86_RCX, 16 },
	{ "dx", GO_X86_RDX, 16 },
	{ "si", GO_X86_RSI, 16 },
	{ "di", GO_X86_RDI, 16 },
	{ "bp", GO_X86_RBP, 16 },
	{ "sp", GO_X86_RSP, 16 },
	{ "r8w", GO_X86_R8, 16 },
	{ "r9w", GO_X86_R9, 16 },
	{ "r10w", GO_X86_R10, 16 },
	{ "r11w", GO_X86_R11, 16 },
	{ "r12w", GO_X86_R12, 16 },
	{ "r13w", GO_X86_R13, 16 },
	{ "r14w", GO_X86_R14, 16 },
	{ "r15w", GO_X86_R15, 16 },
	{ "al", GO_X86_RAX, 8 },
	{ "ah", GO_X86_RAX, 8 },
	{ "bl", GO_X86_RBX, 8 },
	{ "bh", GO_X86_RBX, 8 },
	{ "cl", GO_X86_RCX, 8 },
	{ "ch", GO_X86_RCX, 8 },
	{ "dl", GO_X86_RDX, 8 },
	{ "dh", GO_X86_RDX, 8 },
	{ "sil", GO_X86_RSI, 8 },
	{ "dil", GO_X86_RDI, 8 },
	{ "bpl", GO_X86_RBP, 8 },
	{ "spl", GO_X86_RSP, 8 },
	{ "r8b", GO_X86_R8, 8 },
	{ "r9b", GO_X86_R9, 8 },
	{ "r10b", GO_X86_R10, 8 },
	{ "r11b", GO_X86_R11, 8 },
	{ "r12b", GO_X86_R12, 8 },
	{ "r13b", GO_X86_R13, 8 },
	{ "r14b", GO_X86_R14, 8 },
	{ "r15b", GO_X86_R15, 8 },
};

static int go_x86_reg_id(const char *name, ut32 *out_bits) {
	if (RZ_STR_ISEMPTY(name)) {
		return -1;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(go_x86_reg_map); i++) {
		if (name[0] == go_x86_reg_map[i].name[0] && !strcmp(name, go_x86_reg_map[i].name)) {
			if (out_bits) {
				*out_bits = go_x86_reg_map[i].bits;
			}
			return go_x86_reg_map[i].id;
		}
	}
	return -1;
}

static void go_bb_clear_all(GoBbStrState *st) {
	memset(st->regs, 0, sizeof(st->regs));
	st->n_slots = 0;
}

static void go_bb_invalidate_base_slots(GoBbStrState *st, int base_reg) {
	size_t i = 0;
	while (i < st->n_slots) {
		if (st->slots[i].base_reg == base_reg) {
			st->slots[i] = st->slots[--st->n_slots];
		} else {
			i++;
		}
	}
}

static void go_bb_invalidate_slot_range(GoBbStrState *st, int base_reg, st64 disp, ut32 width, ut32 ptrsize) {
	if (disp > ST64_MAX - (st64)width) {
		go_bb_invalidate_base_slots(st, base_reg);
		return;
	}
	st64 store_end = disp + (st64)width;
	size_t i = 0;
	while (i < st->n_slots) {
		if (st->slots[i].base_reg == base_reg) {
			st64 sdisp = st->slots[i].disp;
			bool overlaps = (sdisp > ST64_MAX - (st64)ptrsize) ||
				(sdisp < store_end && disp < sdisp + (st64)ptrsize);
			if (overlaps) {
				st->slots[i] = st->slots[--st->n_slots];
				continue;
			}
		}
		i++;
	}
}

static void go_bb_clear_reg(GoBbStrState *st, int reg_id) {
	if (reg_id >= 0 && reg_id < GO_BB_MAX_REGS) {
		st->regs[reg_id].kind = GO_VAL_NONE;
		go_bb_invalidate_base_slots(st, reg_id);
	}
}

static bool go_bb_try_recover(GoStrRecover *ctx, GoBbStrState *st, ut64 addr, ut64 size, ut64 xref_pc) {
	if (size < 2 || size > GO_MAX_STRING_SIZE || addr < 1 || addr == UT64_MAX) {
		return false;
	}
	if (go_bb_has_recovered(st, xref_pc, addr, size)) {
		return false;
	}
	if (!recover_string_at(ctx, addr, size)) {
		return false;
	}
	rz_analysis_xrefs_set(ctx->core->analysis, xref_pc, addr, RZ_ANALYSIS_XREF_TYPE_STRING);
	go_bb_mark_recovered(st, xref_pc, addr, size, false);
	return true;
}

static ssize_t go_bb_find_slot(const GoBbStrState *st, int base_reg, st64 disp) {
	for (size_t i = 0; i < st->n_slots; i++) {
		if (st->slots[i].base_reg == base_reg && st->slots[i].disp == disp) {
			return (ssize_t)i;
		}
	}
	return -1;
}

static void go_bb_remove_slot(GoBbStrState *st, size_t idx) {
	if (idx < st->n_slots) {
		st->slots[idx] = st->slots[--st->n_slots];
	}
}

static void go_bb_store_slot(GoStrRecover *ctx, GoBbStrState *st, int base_reg, st64 disp, GoTrackedVal val, ut32 ptrsize) {
	ssize_t idx = go_bb_find_slot(st, base_reg, disp);
	if (val.kind != GO_VAL_PTR && val.kind != GO_VAL_IMM) {
		if (idx >= 0) {
			go_bb_remove_slot(st, (size_t)idx);
		}
		return;
	}
	if (idx >= 0) {
		st->slots[idx].val = val;
	} else {
		if (st->n_slots >= GO_BB_MAX_STACK_SLOTS) {
			memmove(&st->slots[0], &st->slots[1], (GO_BB_MAX_STACK_SLOTS - 1) * sizeof(st->slots[0]));
			st->n_slots = GO_BB_MAX_STACK_SLOTS - 1;
		}
		idx = (ssize_t)st->n_slots;
		st->slots[st->n_slots++] = (GoStackSlot){
			.base_reg = base_reg,
			.disp = disp,
			.val = val,
		};
	}

	if (val.kind == GO_VAL_PTR) {
		if (disp <= ST64_MAX - (st64)ptrsize) {
			ssize_t len_idx = go_bb_find_slot(st, base_reg, disp + (st64)ptrsize);
			if (len_idx >= 0 && st->slots[len_idx].val.kind == GO_VAL_IMM) {
				if (go_bb_try_recover(ctx, st, val.val, st->slots[len_idx].val.val, val.xref_pc)) {
					size_t hi = (size_t)RZ_MAX(idx, len_idx);
					size_t lo = (size_t)RZ_MIN(idx, len_idx);
					go_bb_remove_slot(st, hi);
					go_bb_remove_slot(st, lo);
				}
			}
		}
	} else if (val.kind == GO_VAL_IMM) {
		if (disp >= ST64_MIN + (st64)ptrsize) {
			ssize_t ptr_idx = go_bb_find_slot(st, base_reg, disp - (st64)ptrsize);
			if (ptr_idx >= 0 && st->slots[ptr_idx].val.kind == GO_VAL_PTR) {
				GoTrackedVal pval = st->slots[ptr_idx].val;
				if (go_bb_try_recover(ctx, st, pval.val, val.val, pval.xref_pc)) {
					size_t hi = (size_t)RZ_MAX(idx, ptr_idx);
					size_t lo = (size_t)RZ_MIN(idx, ptr_idx);
					go_bb_remove_slot(st, hi);
					go_bb_remove_slot(st, lo);
				}
			}
		}
	}
}

static void go_bb_check_abi_pairs(GoStrRecover *ctx, GoBbStrState *st, const int *abi_regs, size_t n_abi_regs) {
	for (size_t i = 0; i + 1 < n_abi_regs; i++) {
		const GoTrackedVal *ptr_v = &st->regs[abi_regs[i]];
		const GoTrackedVal *len_v = &st->regs[abi_regs[i + 1]];
		if (ptr_v->kind == GO_VAL_PTR && len_v->kind == GO_VAL_IMM) {
			go_bb_try_recover(ctx, st, ptr_v->val, len_v->val, ptr_v->xref_pc);
		}
	}
}

static bool go_x86_mem_slot_base(const RzAnalysisOp *aop, const RzAnalysisValue *mem, ut32 bits, int *out_base, st64 *out_disp) {
	if (!mem || mem->type != RZ_ANALYSIS_VAL_MEM || mem->regdelta) {
		return false;
	}
	if (mem->seg && mem->seg->name &&
		!RZ_STR_EQ(mem->seg->name, "ds") && !RZ_STR_EQ(mem->seg->name, "ss")) {
		return false;
	}
	if (mem->reg && mem->reg->name) {
		if (RZ_STR_EQ(mem->reg->name, "rip")) {
			if ((ut64)aop->ptr == UT64_MAX) {
				return false;
			}
			*out_base = GO_BASE_ABS;
			*out_disp = (st64)aop->ptr;
			return true;
		}
		ut32 base_bits = 0;
		int bid = go_x86_reg_id(mem->reg->name, &base_bits);
		if (bid < 0 || base_bits != bits) {
			return false;
		}
		*out_base = bid;
		*out_disp = mem->delta;
		return true;
	}
	*out_base = GO_BASE_ABS;
	*out_disp = mem->delta;
	return true;
}

static void go_bb_step_x86(GoStrRecover *ctx, RzAnalysisFunction *func, GoBbStrState *st,
	const RzAnalysisOp *aop, ut64 pc, ut32 bits, bool check_reg_abi) {
	const ut32 ptrsize = bits / 8;
	const ut32 base_type = aop->type & RZ_ANALYSIS_OP_TYPE_MASK;

	switch (base_type) {
	case RZ_ANALYSIS_OP_TYPE_CALL:
	case RZ_ANALYSIS_OP_TYPE_UCALL:
		if (check_reg_abi) {
			go_bb_check_abi_pairs(ctx, st, go_x64_abi_arg_regs, RZ_ARRAY_SIZE(go_x64_abi_arg_regs));
		}
		go_bb_clear_all(st);
		return;
	case RZ_ANALYSIS_OP_TYPE_JMP:
	case RZ_ANALYSIS_OP_TYPE_UJMP:
		if (check_reg_abi &&
			(base_type == RZ_ANALYSIS_OP_TYPE_UJMP || aop->jump == UT64_MAX ||
				!rz_analysis_function_contains(func, aop->jump))) {
			go_bb_check_abi_pairs(ctx, st, go_x64_abi_arg_regs, RZ_ARRAY_SIZE(go_x64_abi_arg_regs));
		}
		go_bb_clear_all(st);
		return;
	case RZ_ANALYSIS_OP_TYPE_NOP:
	case RZ_ANALYSIS_OP_TYPE_CMP:
	case RZ_ANALYSIS_OP_TYPE_ACMP:
	case RZ_ANALYSIS_OP_TYPE_CJMP:
	case RZ_ANALYSIS_OP_TYPE_RET:
	case RZ_ANALYSIS_OP_TYPE_CRET:
	case RZ_ANALYSIS_OP_TYPE_TRAP:
		return;
	case RZ_ANALYSIS_OP_TYPE_PUSH:
	case RZ_ANALYSIS_OP_TYPE_UPUSH:
		go_bb_clear_reg(st, GO_X86_RSP);
		return;
	case RZ_ANALYSIS_OP_TYPE_LEA:
		if (aop->dst && aop->dst->type == RZ_ANALYSIS_VAL_REG && aop->dst->reg) {
			ut32 dst_bits = 0;
			int dst_id = go_x86_reg_id(aop->dst->reg->name, &dst_bits);
			if (dst_id >= 0) {
				go_bb_invalidate_base_slots(st, dst_id);
				bool is_pc_or_abs = aop->src[0] && aop->src[0]->type == RZ_ANALYSIS_VAL_MEM &&
					!aop->src[0]->regdelta &&
					(!aop->src[0]->reg || RZ_STR_EQ(aop->src[0]->reg->name, "rip"));
				if (dst_bits == bits && is_pc_or_abs && (ut64)aop->ptr > 0 && (ut64)aop->ptr != UT64_MAX) {
					st->regs[dst_id] = (GoTrackedVal){
						.kind = GO_VAL_PTR,
						.val = (ut64)aop->ptr,
						.xref_pc = pc,
					};
				} else {
					st->regs[dst_id].kind = GO_VAL_NONE;
				}
			}
		}
		return;
	case RZ_ANALYSIS_OP_TYPE_MOV:
		if (aop->dst && aop->dst->type == RZ_ANALYSIS_VAL_REG && aop->dst->reg) {
			ut32 dst_bits = 0;
			int dst_id = go_x86_reg_id(aop->dst->reg->name, &dst_bits);
			if (dst_id < 0) {
				return;
			}
			go_bb_invalidate_base_slots(st, dst_id);
			if (aop->src[0] && aop->src[0]->type == RZ_ANALYSIS_VAL_IMM) {
				bool full_or_zext = (dst_bits == bits) || (bits == 64 && dst_bits == 32);
				ut64 imm = (ut64)aop->src[0]->imm;
				if (full_or_zext && imm >= 2 && imm <= GO_MAX_STRING_SIZE) {
					st->regs[dst_id] = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = imm,
						.xref_pc = pc,
					};
				} else {
					st->regs[dst_id].kind = GO_VAL_NONE;
				}
			} else if (aop->src[0] && aop->src[0]->type == RZ_ANALYSIS_VAL_REG && aop->src[0]->reg) {
				ut32 src_bits = 0;
				int src_id = go_x86_reg_id(aop->src[0]->reg->name, &src_bits);
				if (src_id >= 0 && dst_bits == src_bits &&
					(dst_bits == bits || (bits == 64 && dst_bits == 32 && st->regs[src_id].kind == GO_VAL_IMM))) {
					st->regs[dst_id] = st->regs[src_id];
				} else {
					st->regs[dst_id].kind = GO_VAL_NONE;
				}
			} else {
				st->regs[dst_id].kind = GO_VAL_NONE;
			}
			return;
		}
		if (aop->dst && aop->dst->type == RZ_ANALYSIS_VAL_MEM) {
			if (aop->src[0] && aop->src[0]->type == RZ_ANALYSIS_VAL_MEM) {
				go_bb_clear_reg(st, GO_X86_RSI);
				go_bb_clear_reg(st, GO_X86_RDI);
				go_bb_clear_reg(st, GO_X86_RCX);
				return;
			}
			int base_id = -1;
			st64 disp = 0;
			if (!go_x86_mem_slot_base(aop, aop->dst, bits, &base_id, &disp)) {
				return;
			}
			if (aop->dst->memref != (int)ptrsize) {
				ut32 width = aop->dst->memref > 0 ? (ut32)aop->dst->memref : ptrsize;
				go_bb_invalidate_slot_range(st, base_id, disp, width, ptrsize);
				return;
			}
			GoTrackedVal sval = { 0 };
			if (aop->src[0] && aop->src[0]->type == RZ_ANALYSIS_VAL_IMM) {
				ut64 imm = (ut64)aop->src[0]->imm;
				if (imm >= 2 && imm <= GO_MAX_STRING_SIZE) {
					sval = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = imm,
						.xref_pc = pc,
					};
				}
			} else if (aop->src[0] && aop->src[0]->type == RZ_ANALYSIS_VAL_REG && aop->src[0]->reg) {
				ut32 src_bits = 0;
				int src_id = go_x86_reg_id(aop->src[0]->reg->name, &src_bits);
				if (src_id >= 0 && src_bits == bits) {
					sval = st->regs[src_id];
				}
			}
			go_bb_store_slot(ctx, st, base_id, disp, sval, ptrsize);
		}
		return;
	case RZ_ANALYSIS_OP_TYPE_XCHG:
		if (aop->dst && aop->dst->type == RZ_ANALYSIS_VAL_REG && aop->dst->reg) {
			go_bb_clear_reg(st, go_x86_reg_id(aop->dst->reg->name, NULL));
		}
		if (aop->src[0] && aop->src[0]->type == RZ_ANALYSIS_VAL_REG && aop->src[0]->reg) {
			go_bb_clear_reg(st, go_x86_reg_id(aop->src[0]->reg->name, NULL));
		}
		return;
	default:
		break;
	}

	if (aop->dst && aop->dst->type == RZ_ANALYSIS_VAL_REG && aop->dst->reg) {
		go_bb_clear_reg(st, go_x86_reg_id(aop->dst->reg->name, NULL));
	} else if (aop->dst && aop->dst->type == RZ_ANALYSIS_VAL_MEM) {
		int base_id = -1;
		st64 disp = 0;
		if (go_x86_mem_slot_base(aop, aop->dst, bits, &base_id, &disp)) {
			ut32 width = aop->dst->memref > 0 ? (ut32)aop->dst->memref : ptrsize;
			go_bb_invalidate_slot_range(st, base_id, disp, width, ptrsize);
		}
	} else if (aop->access) {
		RzListIter *it;
		RzAnalysisValue *val;
		rz_list_foreach (aop->access, it, val) {
			if (val->type == RZ_ANALYSIS_VAL_REG && val->reg) {
				go_bb_clear_reg(st, go_x86_reg_id(val->reg->name, NULL));
			}
		}
	}
	if (base_type == RZ_ANALYSIS_OP_TYPE_MUL || base_type == RZ_ANALYSIS_OP_TYPE_DIV ||
		base_type == RZ_ANALYSIS_OP_TYPE_CAST) {
		go_bb_clear_reg(st, GO_X86_RAX);
		go_bb_clear_reg(st, GO_X86_RDX);
	}
	if (aop->stackop != RZ_ANALYSIS_STACK_NULL) {
		go_bb_clear_reg(st, GO_X86_RSP);
		if (aop->stackop == RZ_ANALYSIS_STACK_RESET) {
			go_bb_clear_reg(st, GO_X86_RBP);
		}
	}
}

/**
 * \brief Per-basic-block register-pair and stack-slot Go string tracker for x86/x86-64.
 *
 * Recovers disp32/disp8 stack-allocated string literals in either store order
 * and separated Go ABIInternal register-pair arguments across intervening instructions.
 */
static void go_bb_track_x86(GoStrRecover *ctx, RzAnalysisFunction *func, RzAnalysisBlock *block,
	const ut8 *bb_bytes, ut32 bb_size, ut32 min_op_size, GoBbStrState *st, ut32 bits) {
	// All tracked x86 string pointers originate from LEA (opcode 0x8d).
	if (!memchr(bb_bytes, 0x8d, bb_size)) {
		return;
	}
	RzCore *core = ctx->core;
	bool check_reg_abi = (bits == 64) && !(func->cc && RZ_STR_EQ(func->cc, "golang_abi0"));
	ut32 fallback_step = RZ_MAX(min_op_size, 1);

	if (block->ninstr > 0 && block->size <= UT16_MAX &&
		block->ninstr - 1 <= block->op_pos_size) {
		for (int idx = 0; idx < block->ninstr; idx++) {
			if ((idx & 0x3ff) == 0 && rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			ut32 off = rz_analysis_block_get_op_offset(block, idx);
			if (off >= bb_size || UT64_ADD_OVFCHK(block->addr, off)) {
				break;
			}
			ut32 avail = RZ_MIN(bb_size - off, 16);
			RzAnalysisOp aop = { 0 };
			rz_analysis_op_init(&aop);
			int oplen = rz_analysis_op(core->analysis, &aop, block->addr + off,
				bb_bytes + off, (int)avail, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
			if (oplen > 0) {
				go_bb_step_x86(ctx, func, st, &aop, block->addr + off, bits, check_reg_abi);
			}
			rz_analysis_op_fini(&aop);
		}
	} else {
		ut32 ops = 0;
		for (ut32 off = 0; off < bb_size;) {
			if ((ops++ & 0x3ff) == 0 && rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			if (UT64_ADD_OVFCHK(block->addr, off)) {
				break;
			}
			ut32 avail = RZ_MIN(bb_size - off, 16);
			RzAnalysisOp aop = { 0 };
			rz_analysis_op_init(&aop);
			int oplen = rz_analysis_op(core->analysis, &aop, block->addr + off,
				bb_bytes + off, (int)avail, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
			if (oplen > 0) {
				go_bb_step_x86(ctx, func, st, &aop, block->addr + off, bits, check_reg_abi);
			}
			ut32 step = oplen > 0 ? (ut32)oplen : fallback_step;
			rz_analysis_op_fini(&aop);
			if (step > bb_size - off) {
				break;
			}
			off += step;
		}
	}
}

static inline ut64 go_sign_ext(ut64 val, ut32 bits) {
	ut64 sign_bit = 1ULL << (bits - 1);
	ut64 mask = (1ULL << bits) - 1;
	val &= mask;
	return (val & sign_bit) ? (val | ~mask) : val;
}

/**
 * \brief Per-basic-block register-pair and stack-slot Go string tracker for AArch64.
 *
 * Tracks ADRP+ADD (including xd != xn and separated instructions), MOVZ/ORR immediates,
 * register copies, STR/STUR/STP stack-slot literals, and Go ABIInternal (x0..x15) pairs.
 */
static void go_bb_track_arm64(GoStrRecover *ctx, RzAnalysisFunction *func, RzAnalysisBlock *block,
	const ut8 *bb_bytes, ut32 bb_size, GoBbStrState *st) {
	if (bb_size < 4) {
		return;
	}
	bool has_adr = false;
	for (ut32 off = 0; off <= bb_size - 4; off += 4) {
		ut32 insn = rz_read_le32(bb_bytes + off);
		if ((insn & 0x1f000000U) == 0x10000000U) {
			has_adr = true;
			break;
		}
	}
	if (!has_adr) {
		return;
	}

	RzCore *core = ctx->core;
	bool check_reg_abi = !(func->cc && RZ_STR_EQ(func->cc, "golang_abi0"));

	for (ut32 off = 0; off <= bb_size - 4; off += 4) {
		if ((off & 0xfffU) == 0 && rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		if (UT64_ADD_OVFCHK(block->addr, off)) {
			break;
		}
		ut64 pc = block->addr + off;
		ut32 insn = rz_read_le32(bb_bytes + off);

		// ADRP Xd, label
		if ((insn & 0x9f000000U) == 0x90000000U) {
			int rd = (int)(insn & 0x1fU);
			if (rd < 31) {
				ut64 imm21 = (((ut64)((insn >> 5) & 0x7ffffU)) << 2) | ((insn >> 29) & 0x3U);
				ut64 page = (pc & ~0xfffULL) + (go_sign_ext(imm21, 21) << 12);
				go_bb_invalidate_base_slots(st, rd);
				st->regs[rd] = (GoTrackedVal){
					.kind = GO_VAL_ADRP,
					.val = page,
					.xref_pc = pc,
				};
			}
			continue;
		}
		// ADR Xd, label
		if ((insn & 0x9f000000U) == 0x10000000U) {
			int rd = (int)(insn & 0x1fU);
			if (rd < 31) {
				ut64 imm21 = (((ut64)((insn >> 5) & 0x7ffffU)) << 2) | ((insn >> 29) & 0x3U);
				ut64 target = pc + go_sign_ext(imm21, 21);
				go_bb_invalidate_base_slots(st, rd);
				st->regs[rd] = (GoTrackedVal){
					.kind = GO_VAL_PTR,
					.val = target,
					.xref_pc = pc,
				};
			}
			continue;
		}
		// ADD (immediate) 64-bit: add xd|sp, xn|sp, #imm12{, lsl #12}
		if ((insn & 0xff800000U) == 0x91000000U) {
			int rd = (int)(insn & 0x1fU);
			int rn = (int)((insn >> 5) & 0x1fU);
			ut64 imm12 = (insn >> 10) & 0xfffU;
			ut32 sh = (insn >> 22) & 0x1U;
			ut64 addend = imm12 << (sh ? 12 : 0);
			GoTrackedVal base = (rn < 31) ? st->regs[rn] : (GoTrackedVal){ 0 };
			go_bb_invalidate_base_slots(st, rd);
			if (rd < 31) {
				if (base.kind == GO_VAL_ADRP) {
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_PTR,
						.val = base.val + addend,
						.xref_pc = (rd == rn) ? base.xref_pc : pc,
					};
				} else {
					st->regs[rd].kind = GO_VAL_NONE;
				}
			}
			continue;
		}
		// SUB (immediate) 64-bit: sub xd|sp, xn|sp, #imm12{, lsl #12}
		if ((insn & 0xff800000U) == 0xd1000000U) {
			int rd = (int)(insn & 0x1fU);
			go_bb_clear_reg(st, rd);
			continue;
		}
		// MOVZ Xd/Wd, #imm16{, lsl #hw*16}
		if ((insn & 0x7f800000U) == 0x52800000U) {
			ut32 sf = (insn >> 31) & 1U;
			ut32 hw = (insn >> 21) & 3U;
			ut64 imm16 = (insn >> 5) & 0xffffU;
			int rd = (int)(insn & 0x1fU);
			if (rd < 31) {
				go_bb_invalidate_base_slots(st, rd);
				if ((sf || hw < 2) && hw == 0 && imm16 >= 2 && imm16 <= GO_MAX_STRING_SIZE) {
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = imm16,
						.xref_pc = pc,
					};
				} else {
					st->regs[rd].kind = GO_VAL_NONE;
				}
			}
			continue;
		}
		// ORR (immediate): mov/orr rd, xzr/wzr, #bitmask_imm
		if ((insn & 0x7f800000U) == 0x32000000U) {
			int rd = (int)(insn & 0x1fU);
			int rn = (int)((insn >> 5) & 0x1fU);
			go_bb_invalidate_base_slots(st, rd);
			if (rd < 31) {
				st->regs[rd].kind = GO_VAL_NONE;
				if (rn == 31) {
					RzAnalysisOp aop = { 0 };
					rz_analysis_op_init(&aop);
					if (rz_analysis_op(core->analysis, &aop, pc, bb_bytes + off, 4, RZ_ANALYSIS_OP_MASK_BASIC) > 0 &&
						aop.val >= 2 && aop.val <= GO_MAX_STRING_SIZE) {
						st->regs[rd] = (GoTrackedVal){
							.kind = GO_VAL_IMM,
							.val = aop.val,
							.xref_pc = pc,
						};
					}
					rz_analysis_op_fini(&aop);
				}
			}
			continue;
		}
		// ORR (shifted register) with shift=0, N=0, imm6=0, Rn=xzr -> MOV Xd/Wd, Xm/Wm
		if ((insn & 0x7fe0ffe0U) == 0x2a0003e0U) {
			ut32 sf = (insn >> 31) & 1U;
			int rd = (int)(insn & 0x1fU);
			int rm = (int)((insn >> 16) & 0x1fU);
			if (rd < 31) {
				GoTrackedVal src = (rm < 31) ? st->regs[rm] : (GoTrackedVal){ 0 };
				go_bb_invalidate_base_slots(st, rd);
				if (sf || src.kind == GO_VAL_IMM) {
					st->regs[rd] = src;
				} else {
					st->regs[rd].kind = GO_VAL_NONE;
				}
			}
			continue;
		}
		// STR Xt, [Xn|SP, #uimm12*8] (64-bit unsigned offset)
		if ((insn & 0xffc00000U) == 0xf9000000U) {
			int rt = (int)(insn & 0x1fU);
			int rn = (int)((insn >> 5) & 0x1fU);
			st64 disp = (st64)(((insn >> 10) & 0xfffU) * 8);
			GoTrackedVal sval = (rt < 31) ? st->regs[rt] : (GoTrackedVal){ 0 };
			go_bb_store_slot(ctx, st, rn, disp, sval, 8);
			continue;
		}
		// STUR Xt, [Xn|SP, #simm9] (64-bit unscaled signed offset)
		if ((insn & 0xffe00c00U) == 0xf8000000U) {
			int rt = (int)(insn & 0x1fU);
			int rn = (int)((insn >> 5) & 0x1fU);
			st64 disp = (st64)go_sign_ext((insn >> 12) & 0x1ffU, 9);
			GoTrackedVal sval = (rt < 31) ? st->regs[rt] : (GoTrackedVal){ 0 };
			go_bb_store_slot(ctx, st, rn, disp, sval, 8);
			continue;
		}
		// STP Xt1, Xt2, [Xn|SP, #simm7*8] (64-bit signed offset, no writeback)
		if ((insn & 0xffc00000U) == 0xa9000000U) {
			int rt1 = (int)(insn & 0x1fU);
			int rn = (int)((insn >> 5) & 0x1fU);
			int rt2 = (int)((insn >> 10) & 0x1fU);
			st64 disp = (st64)go_sign_ext((insn >> 15) & 0x7fU, 7) * 8;
			GoTrackedVal v1 = (rt1 < 31) ? st->regs[rt1] : (GoTrackedVal){ 0 };
			GoTrackedVal v2 = (rt2 < 31) ? st->regs[rt2] : (GoTrackedVal){ 0 };
			go_bb_store_slot(ctx, st, rn, disp, v1, 8);
			if (disp <= ST64_MAX - 8) {
				go_bb_store_slot(ctx, st, rn, disp + 8, v2, 8);
			}
			continue;
		}
		// BL / BLR / BLRAA* / BLRAB* / BR / BRAA* / BRAB* / B (tail call)
		if ((insn & 0xfc000000U) == 0x94000000U || // BL
			(insn & 0xfffffc1fU) == 0xd63f0000U || // BLR
			(insn & 0xfefff800U) == 0xd63f0800U || // BLRAA / BLRAB / BLRAAZ / BLRABZ
			(insn & 0xfffffc1fU) == 0xd61f0000U || // BR
			(insn & 0xfefff800U) == 0xd61f0800U) { // BRAA / BRAB / BRAAZ / BRABZ
			if (check_reg_abi) {
				go_bb_check_abi_pairs(ctx, st, go_arm64_abi_arg_regs, RZ_ARRAY_SIZE(go_arm64_abi_arg_regs));
			}
			go_bb_clear_all(st);
			continue;
		}
		if ((insn & 0xfc000000U) == 0x14000000U) { // B imm26
			ut64 target = pc + (go_sign_ext(insn & 0x03ffffffU, 26) << 2);
			if (check_reg_abi && !rz_analysis_function_contains(func, target)) {
				go_bb_check_abi_pairs(ctx, st, go_arm64_abi_arg_regs, RZ_ARRAY_SIZE(go_arm64_abi_arg_regs));
			}
			go_bb_clear_all(st);
			continue;
		}
		// Branches, exceptions, system (op0 == 101x)
		if ((insn & 0x1c000000U) == 0x14000000U) {
			if ((insn & 0xfff00000U) == 0xd5300000U) { // MRS Xt, sysreg
				int rt = (int)(insn & 0x1fU);
				if (rt < 31) {
					go_bb_clear_reg(st, rt);
				}
			} else if ((insn & 0xffe0001fU) == 0xd4000001U) { // SVC
				go_bb_clear_all(st);
			}
			// B.cond, CBZ/CBNZ, TBZ/TBNZ, NOP/HINT, RET, MSR, barriers do not modify GPRs.
			continue;
		}
		// Loads and stores (op0 == x1x0)
		if ((insn & 0x0a000000U) == 0x08000000U) {
			bool is_vec = (insn & 0x04000000U) != 0;
			int rt = (int)(insn & 0x1fU);
			int rn = (int)((insn >> 5) & 0x1fU);
			if ((insn & 0x3a000000U) == 0x28000000U) {
				// Load/Store Register Pair (LDP/STP/LDNP/STNP/LDPSW)
				bool is_load = (insn & 0x00400000U) != 0;
				bool has_wb = (insn & 0x00800000U) != 0;
				int rt2 = (int)((insn >> 10) & 0x1fU);
				if (is_load && !is_vec) {
					if (rt < 31) {
						go_bb_clear_reg(st, rt);
					}
					if (rt2 < 31) {
						go_bb_clear_reg(st, rt2);
					}
				} else if (!is_load) {
					go_bb_invalidate_base_slots(st, rn);
				}
				if (has_wb) {
					go_bb_clear_reg(st, rn);
				}
			} else if ((insn & 0x3f000000U) == 0x08000000U) {
				// Load/Store Exclusive (STXR/LDXR/LDXP/STXP) & Compare-and-Swap (CAS/CASP)
				bool is_cas = (insn & 0x3fa00000U) == 0x08a00000U;
				bool is_casp = (insn & 0xbfa00000U) == 0x08200000U;
				if (is_cas || is_casp) {
					int rs = (int)((insn >> 16) & 0x1fU);
					if (rs < 31) {
						go_bb_clear_reg(st, rs);
					}
					if (is_casp && rs + 1 < 31) {
						go_bb_clear_reg(st, rs + 1);
					}
					go_bb_invalidate_base_slots(st, rn);
				} else {
					bool is_load = (insn & 0x00400000U) != 0;
					if (is_load) {
						if (rt < 31) {
							go_bb_clear_reg(st, rt);
						}
						if (insn & 0x00200000U) {
							int rt2 = (int)((insn >> 10) & 0x1fU);
							if (rt2 < 31) {
								go_bb_clear_reg(st, rt2);
							}
						}
					} else {
						int rs = (int)((insn >> 16) & 0x1fU);
						if (rs < 31) {
							go_bb_clear_reg(st, rs);
						}
						go_bb_invalidate_base_slots(st, rn);
					}
				}
			} else if ((insn & 0x3b000000U) == 0x18000000U) {
				// Load Register (literal)
				if (!is_vec && rt < 31) {
					go_bb_clear_reg(st, rt);
				}
			} else if (!is_vec && (insn & 0x3b200c00U) == 0x38200000U) {
				// LSE atomic memory operations (LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN/SWP)
				if (rt < 31) {
					go_bb_clear_reg(st, rt);
				}
				go_bb_invalidate_base_slots(st, rn);
			} else {
				// Single-register Load/Store
				ut32 opc = (insn >> 22) & 0x3U;
				bool is_store = !is_vec ? (opc == 0) : (opc == 0 || ((insn >> 30) == 0 && opc == 2));
				bool has_wb = ((insn & 0x3b200400U) == 0x38000400U);
				if (!is_store && !is_vec && rt < 31) {
					go_bb_clear_reg(st, rt);
				} else if (is_store) {
					go_bb_invalidate_base_slots(st, rn);
				}
				if (has_wb) {
					go_bb_clear_reg(st, rn);
				}
			}
			continue;
		}
		// Data Processing SIMD/FP (op0 == x111): only clear GPR on FP/SIMD-to-GPR moves/converts
		if ((insn & 0x0e000000U) == 0x0e000000U) {
			if ((insn & 0x5f20fc00U) == 0x1e200000U || (insn & 0xbf20ec00U) == 0x0e002c00U) {
				int rd = (int)(insn & 0x1fU);
				if (rd < 31) {
					go_bb_clear_reg(st, rd);
				}
			}
			continue;
		}
		// Remaining integer data processing instructions write Rd = insn & 0x1f (31 == XZR for flag-setting ops)
		{
			int rd = (int)(insn & 0x1fU);
			if (rd < 31) {
				go_bb_clear_reg(st, rd);
			}
		}
	}
}

static inline ut32 go_arm32_mod_imm(ut32 insn) {
	ut32 imm8 = insn & 0xffU;
	ut32 rot = ((insn >> 8) & 0xfU) * 2U;
	return rot ? ((imm8 >> rot) | (imm8 << (32U - rot))) : imm8;
}

/**
 * \brief Per-basic-block stack-slot Go string tracker for ARM32 (non-Thumb).
 *
 * Tracks PC-relative literal pool loads, ADR (ADD/SUB pc), MOVW+MOVT pairs,
 * MOV/MOVW immediates, register copies, and STR stack/struct slots in either order.
 */
static void go_bb_track_arm32(GoStrRecover *ctx, RzAnalysisFunction *func, RzAnalysisBlock *block,
	const ut8 *bb_bytes, ut32 bb_size, GoBbStrState *st) {
	RzCore *core = ctx->core;
	if (bb_size < 4 || rz_asm_get_bits(core->rasm) != 32) {
		return;
	}
	if (func->bits && func->bits != 32) {
		return;
	}
	int hbits = rz_analysis_hint_bits_at(core->analysis, block->addr, NULL);
	if (hbits && hbits != 32) {
		return;
	}
	bool big_endian = rz_asm_is_big_endian_set(core->rasm);

	bool has_ptr_src = false;
	for (ut32 off = 0; off <= bb_size - 4; off += 4) {
		ut32 insn = rz_read_ble32(bb_bytes + off, big_endian);
		if ((insn & 0xff7f0000U) == 0xe51f0000U || // LDR Rt, [PC, #+/-imm12]
			(insn & 0xffff0000U) == 0xe28f0000U || // ADD Rd, PC, #imm
			(insn & 0xffff0000U) == 0xe24f0000U || // SUB Rd, PC, #imm
			(insn & 0xfff00000U) == 0xe3400000U) { // MOVT Rd, #imm16
			has_ptr_src = true;
			break;
		}
	}
	if (!has_ptr_src) {
		return;
	}

	RzBinObject *obj = rz_bin_cur_object(core->bin);

	for (ut32 off = 0; off <= bb_size - 4; off += 4) {
		if ((off & 0xfffU) == 0 && rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		if (UT64_ADD_OVFCHK(block->addr, off)) {
			break;
		}
		ut64 pc = block->addr + off;
		ut32 insn = rz_read_ble32(bb_bytes + off, big_endian);
		ut32 cond = insn >> 28;

		// Unconditional instruction space (0xf): BLX imm clears state; barriers/NEON leave GPRs intact.
		if (cond == 0xfU) {
			if ((insn & 0xfe000000U) == 0xfa000000U) {
				go_bb_clear_all(st);
			}
			continue;
		}

		// Branch / Branch with Link / SVC
		if ((insn & 0x0f000000U) == 0x0b000000U || // BL
			(insn & 0x0f000000U) == 0x0f000000U || // SVC
			(insn & 0x0fffffd0U) == 0x012fff10U) { // BX / BLX Rm
			go_bb_clear_all(st);
			continue;
		}
		if ((insn & 0x0f000000U) == 0x0a000000U) { // B
			if (cond == 0xeU) {
				go_bb_clear_all(st);
			}
			continue;
		}

		// Unconditional tracked instructions (cond == AL)
		if (cond == 0xeU) {
			// LDR Rt, [PC, #+/-imm12] (literal pool load)
			if ((insn & 0xff7f0000U) == 0xe51f0000U) {
				int rt = (int)((insn >> 12) & 0xfU);
				if (rt == 15) {
					go_bb_clear_all(st);
					continue;
				}
				go_bb_invalidate_base_slots(st, rt);
				st->regs[rt].kind = GO_VAL_NONE;
				if (!UT64_ADD_OVFCHK(pc, 8)) {
					ut64 pc8 = (pc + 8) & ~3ULL;
					ut32 imm12 = insn & 0xfffU;
					bool u = (insn & 0x00800000U) != 0;
					ut64 pool_addr = UT64_MAX;
					if (u && !UT64_ADD_OVFCHK(pc8, imm12)) {
						pool_addr = pc8 + imm12;
					} else if (!u && pc8 >= imm12) {
						pool_addr = pc8 - imm12;
					}
					if (pool_addr != UT64_MAX) {
						ut8 tmp[4] = { 0 };
						int nread = rz_io_nread_at(core->io, pool_addr, tmp, sizeof(tmp));
						if (nread == (int)sizeof(tmp)) {
							ut32 val = rz_read_ble32(tmp, big_endian);
							bool in_sec = obj && val > 0 && rz_bin_get_section_at(obj, val, true);
							if (val >= 2 && val <= GO_MAX_STRING_SIZE && !in_sec) {
								st->regs[rt] = (GoTrackedVal){
									.kind = GO_VAL_IMM,
									.val = val,
									.xref_pc = pc,
								};
							} else if (in_sec) {
								st->regs[rt] = (GoTrackedVal){
									.kind = GO_VAL_PTR,
									.val = val,
									.xref_pc = pc,
								};
							}
						}
					}
				}
				continue;
			}
			// ADD/SUB Rd, PC, #mod_imm (ADR)
			if ((insn & 0xffff0000U) == 0xe28f0000U || (insn & 0xffff0000U) == 0xe24f0000U) {
				int rd = (int)((insn >> 12) & 0xfU);
				if (rd == 15) {
					go_bb_clear_all(st);
					continue;
				}
				go_bb_invalidate_base_slots(st, rd);
				st->regs[rd].kind = GO_VAL_NONE;
				if (!UT64_ADD_OVFCHK(pc, 8)) {
					ut64 pc8 = (pc + 8) & ~3ULL;
					ut32 imm = go_arm32_mod_imm(insn);
					bool is_add = (insn & 0x00800000U) != 0;
					ut64 target = is_add
						? (ut64)(ut32)(pc8 + imm)
						: (ut64)(ut32)(pc8 - imm);
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_PTR,
						.val = target,
						.xref_pc = pc,
					};
				}
				continue;
			}
			// MOV/MOVS Rd, #mod_imm
			if ((insn & 0xffef0000U) == 0xe3a00000U) {
				int rd = (int)((insn >> 12) & 0xfU);
				if (rd == 15) {
					go_bb_clear_all(st);
					continue;
				}
				ut32 imm = go_arm32_mod_imm(insn);
				go_bb_invalidate_base_slots(st, rd);
				if (imm >= 2 && imm <= GO_MAX_STRING_SIZE) {
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = imm,
						.xref_pc = pc,
					};
				} else {
					st->regs[rd].kind = GO_VAL_NONE;
				}
				continue;
			}
			// MOVW Rd, #imm16
			if ((insn & 0xfff00000U) == 0xe3000000U) {
				int rd = (int)((insn >> 12) & 0xfU);
				if (rd < 15) {
					ut32 imm16 = ((insn >> 4) & 0xf000U) | (insn & 0xfffU);
					go_bb_invalidate_base_slots(st, rd);
					st->regs[rd] = (GoTrackedVal){
						.kind = (imm16 >= 2 && imm16 <= GO_MAX_STRING_SIZE) ? GO_VAL_IMM : GO_VAL_MOVW,
						.val = imm16,
						.xref_pc = pc,
					};
				}
				continue;
			}
			// MOVT Rd, #imm16
			if ((insn & 0xfff00000U) == 0xe3400000U) {
				int rd = (int)((insn >> 12) & 0xfU);
				if (rd < 15) {
					ut32 imm16 = ((insn >> 4) & 0xf000U) | (insn & 0xfffU);
					GoTrackedVal prev = st->regs[rd];
					go_bb_invalidate_base_slots(st, rd);
					if (prev.kind == GO_VAL_IMM || prev.kind == GO_VAL_MOVW) {
						ut64 addr = ((ut64)imm16 << 16) | (prev.val & 0xffffU);
						st->regs[rd] = (GoTrackedVal){
							.kind = GO_VAL_PTR,
							.val = addr,
							.xref_pc = prev.xref_pc,
						};
					} else {
						st->regs[rd].kind = GO_VAL_NONE;
					}
				}
				continue;
			}
			// MOV/MOVS Rd, Rm (unshifted register copy)
			if ((insn & 0xffef0ff0U) == 0xe1a00000U) {
				int rd = (int)((insn >> 12) & 0xfU);
				int rm = (int)(insn & 0xfU);
				if (rd == 15) {
					go_bb_clear_all(st);
					continue;
				}
				if (rd != rm) {
					GoTrackedVal src = (rm < 15) ? st->regs[rm] : (GoTrackedVal){ 0 };
					go_bb_invalidate_base_slots(st, rd);
					st->regs[rd] = src;
				}
				continue;
			}
			// STR Rt, [Rn, #+/-imm12] (word store, immediate offset, no writeback)
			if ((insn & 0xff700000U) == 0xe5000000U) {
				int rt = (int)((insn >> 12) & 0xfU);
				int rn = (int)((insn >> 16) & 0xfU);
				bool u = (insn & 0x00800000U) != 0;
				st64 disp = u ? (st64)(insn & 0xfffU) : -(st64)(insn & 0xfffU);
				if (rn < 15) {
					GoTrackedVal sval = (rt < 15) ? st->regs[rt] : (GoTrackedVal){ 0 };
					go_bb_store_slot(ctx, st, rn, disp, sval, 4);
				}
				continue;
			}
			// NOP / hints
			if (insn == 0xe320f000U) {
				continue;
			}
		}

		// Conservative invalidation for all remaining ARM32 instructions (including conditional ops)
		if ((insn & 0x0e000000U) == 0x08000000U) {
			// LDM / STM
			int rn = (int)((insn >> 16) & 0xfU);
			bool is_load = (insn & 0x00100000U) != 0;
			bool wb = (insn & 0x00200000U) != 0;
			if (is_load) {
				ut32 reglist = insn & 0xffffU;
				if (reglist & (1U << 15)) {
					go_bb_clear_all(st);
					continue;
				}
				for (int r = 0; r < 15; r++) {
					if (reglist & (1U << r)) {
						go_bb_clear_reg(st, r);
					}
				}
			} else if (rn < 15) {
				go_bb_invalidate_base_slots(st, rn);
			}
			if (wb && rn < 15) {
				go_bb_clear_reg(st, rn);
			}
			continue;
		}
		// Media instructions (bits 27..25 == 011, bit 4 == 1): UXTB/SXTB/REV/UBFX/BFI/SDIV/UDIV
		if ((insn & 0x0e000010U) == 0x06000010U) {
			ut32 op1 = (insn >> 20) & 0x1fU;
			int rlo = (int)((insn >> 12) & 0xfU);
			if (rlo < 15) {
				go_bb_clear_reg(st, rlo);
			}
			if (op1 >= 0x10U && op1 <= 0x18U) {
				int rhi = (int)((insn >> 16) & 0xfU);
				if (rhi < 15) {
					go_bb_clear_reg(st, rhi);
				}
			}
			continue;
		}
		if ((insn & 0x0c000000U) == 0x04000000U) {
			// Single-register Load/Store (LDR/STR/LDRB/STRB, incl. writeback & reg-offset)
			int rn = (int)((insn >> 16) & 0xfU);
			int rt = (int)((insn >> 12) & 0xfU);
			bool is_load = (insn & 0x00100000U) != 0;
			bool is_reg_off = (insn & 0x02000000U) != 0;
			bool is_byte = (insn & 0x00400000U) != 0;
			bool wb = (insn & 0x01200000U) != 0x01000000U;
			if (is_load) {
				if (rt == 15) {
					go_bb_clear_all(st);
					continue;
				}
				go_bb_clear_reg(st, rt);
			} else if (rn < 15) {
				if (!is_reg_off && !wb) {
					bool u = (insn & 0x00800000U) != 0;
					st64 disp = u ? (st64)(insn & 0xfffU) : -(st64)(insn & 0xfffU);
					go_bb_invalidate_slot_range(st, rn, disp, is_byte ? 1 : 4, 4);
				} else {
					go_bb_invalidate_base_slots(st, rn);
				}
			}
			if (wb && rn < 15) {
				go_bb_clear_reg(st, rn);
			}
			continue;
		}
		if ((insn & 0x0c000000U) == 0x0c000000U) {
			// Coprocessor / VFP / NEON
			if ((insn & 0x0f100010U) == 0x0e100010U) { // MRC / VMRS
				int rt = (int)((insn >> 12) & 0xfU);
				if (rt < 15) {
					go_bb_clear_reg(st, rt);
				}
			} else if ((insn & 0x0ff00000U) == 0x0c500000U) { // MRRC
				int rt = (int)((insn >> 12) & 0xfU);
				int rt2 = (int)((insn >> 16) & 0xfU);
				if (rt < 15) {
					go_bb_clear_reg(st, rt);
				}
				if (rt2 < 15) {
					go_bb_clear_reg(st, rt2);
				}
			} else if ((insn & 0x0e000000U) == 0x0c000000U && (insn & 0x00200000U)) {
				// VLDM / VSTM with writeback
				int rn = (int)((insn >> 16) & 0xfU);
				if (rn < 15) {
					go_bb_clear_reg(st, rn);
				}
			}
			continue;
		}
		// Extra loads/stores & multiplies (bits 27..25 == 000, bits 7,4 == 1,1)
		if ((insn & 0x0e000090U) == 0x00000090U) {
			ut32 op2 = (insn >> 5) & 3U;
			if (op2 == 0) {
				// Multiply / atomic exclusive (RDHi=19..16, RDLo=15..12)
				int rhi = (int)((insn >> 16) & 0xfU);
				int rlo = (int)((insn >> 12) & 0xfU);
				if (rhi < 15) {
					go_bb_clear_reg(st, rhi);
				}
				if (rlo < 15) {
					go_bb_clear_reg(st, rlo);
				}
			} else {
				// LDRH/STRH/LDRD/STRD/LDRSB/LDRSH
				int rn = (int)((insn >> 16) & 0xfU);
				int rt = (int)((insn >> 12) & 0xfU);
				bool is_load = (insn & 0x00100000U) != 0;
				bool wb = (insn & 0x01200000U) != 0x01000000U;
				if (is_load) {
					if (rt < 15) {
						go_bb_clear_reg(st, rt);
					}
				} else if (op2 == 2) { // LDRD
					if (rt < 15) {
						go_bb_clear_reg(st, rt);
					}
					if (rt + 1 < 15) {
						go_bb_clear_reg(st, rt + 1);
					}
				} else if (rn < 15) { // STRH / STRD
					go_bb_invalidate_base_slots(st, rn);
				}
				if (wb && rn < 15) {
					go_bb_clear_reg(st, rn);
				}
			}
			continue;
		}
		// CMP / CMN / TST / TEQ do not modify GPRs
		if ((insn & 0x0d900000U) == 0x01100000U) {
			continue;
		}
		// Remaining data-processing instructions write Rd (bits 15..12)
		{
			int rd = (int)((insn >> 12) & 0xfU);
			if (rd == 15) {
				go_bb_clear_all(st);
			} else {
				go_bb_clear_reg(st, rd);
			}
		}
	}
}

static inline ut64 go_rvc_cj_imm(ut16 hw) {
	ut64 imm = (((ut64)((hw >> 12) & 1U)) << 11) |
		(((ut64)((hw >> 8) & 1U)) << 10) |
		(((ut64)((hw >> 9) & 3U)) << 8) |
		(((ut64)((hw >> 6) & 1U)) << 7) |
		(((ut64)((hw >> 7) & 1U)) << 6) |
		(((ut64)((hw >> 2) & 1U)) << 5) |
		(((ut64)((hw >> 11) & 1U)) << 4) |
		(((ut64)((hw >> 3) & 7U)) << 1);
	return go_sign_ext(imm, 12);
}

/**
 * \brief Per-basic-block register-pair and stack-slot Go string tracker for RISC-V 64.
 *
 * Tracks AUIPC+ADDI (including rd != rs1), LUI+ADDI/ADDIW, LI/ADDI/ADDIW immediates,
 * register copies, SD/C.SDSP/C.SD stack-slot literals, compressed RVC instructions,
 * and Go ABIInternal (a0..a7, s0..s7) register pairs across calls and tail-calls.
 */
static void go_bb_track_riscv64(GoStrRecover *ctx, RzAnalysisFunction *func, RzAnalysisBlock *block,
	const ut8 *bb_bytes, ut32 bb_size, GoBbStrState *st) {
	if (bb_size < 2) {
		return;
	}
	bool has_ptr_src = false;
	for (ut32 off = 0; off + 2 <= bb_size;) {
		ut16 hw = rz_read_le16(bb_bytes + off);
		if ((hw & 3U) != 3U) {
			ut32 rd = (hw >> 7) & 0x1fU;
			if ((hw & 3U) == 1U && ((hw >> 13) & 7U) == 3U && rd != 0 && rd != 2) {
				has_ptr_src = true; // C.LUI
				break;
			}
			off += 2;
		} else {
			if (off > bb_size - 4) {
				break;
			}
			ut32 insn = rz_read_le32(bb_bytes + off);
			ut32 op = insn & 0x7fU;
			if (op == 0x17U || op == 0x37U) { // AUIPC / LUI
				has_ptr_src = true;
				break;
			}
			off += 4;
		}
	}
	if (!has_ptr_src) {
		return;
	}

	RzCore *core = ctx->core;
	bool check_reg_abi = !(func->cc && RZ_STR_EQ(func->cc, "golang_abi0"));

	ut32 ops = 0;
	for (ut32 off = 0; off + 2 <= bb_size;) {
		if ((ops++ & 0x3ffU) == 0 && rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		if (UT64_ADD_OVFCHK(block->addr, off)) {
			break;
		}
		ut64 pc = block->addr + off;
		ut16 hw = rz_read_le16(bb_bytes + off);

		// 16-bit compressed RVC instruction
		if ((hw & 3U) != 3U) {
			off += 2;
			if (hw == 0U) {
				go_bb_clear_all(st);
				continue;
			}
			ut32 q = hw & 3U;
			ut32 f3 = (hw >> 13) & 7U;
			if (q == 0U) {
				if (f3 == 7U) { // C.SD rs2', uimm(rs1')
					int rs1 = 8 + (int)((hw >> 7) & 7U);
					int rs2 = 8 + (int)((hw >> 2) & 7U);
					ut64 uimm = (((ut64)((hw >> 10) & 7U)) << 3) | (((ut64)((hw >> 5) & 3U)) << 6);
					go_bb_store_slot(ctx, st, rs1, (st64)uimm, st->regs[rs2], 8);
				} else if (f3 == 6U) { // C.SW
					int rs1 = 8 + (int)((hw >> 7) & 7U);
					ut64 uimm = (((ut64)((hw >> 10) & 7U)) << 3) |
						(((ut64)((hw >> 6) & 1U)) << 2) |
						(((ut64)((hw >> 5) & 1U)) << 6);
					go_bb_invalidate_slot_range(st, rs1, (st64)uimm, 4, 8);
				} else if (f3 == 5U) { // C.FSD
					int rs1 = 8 + (int)((hw >> 7) & 7U);
					ut64 uimm = (((ut64)((hw >> 10) & 7U)) << 3) | (((ut64)((hw >> 5) & 3U)) << 6);
					go_bb_invalidate_slot_range(st, rs1, (st64)uimm, 8, 8);
				} else if (f3 == 0U || f3 == 2U || f3 == 3U) { // C.ADDI4SPN / C.LW / C.LD
					int rd = 8 + (int)((hw >> 2) & 7U);
					go_bb_clear_reg(st, rd);
				}
			} else if (q == 1U) {
				int rd = (int)((hw >> 7) & 0x1fU);
				if (f3 == 0U) { // C.NOP / C.ADDI
					if (rd != 0) {
						st64 simm = (st64)go_sign_ext((((ut64)((hw >> 12) & 1U)) << 5) | ((hw >> 2) & 0x1fU), 6);
						GoTrackedVal prev = st->regs[rd];
						go_bb_invalidate_base_slots(st, rd);
						if (prev.kind == GO_VAL_ADRP) {
							st->regs[rd] = (GoTrackedVal){
								.kind = GO_VAL_PTR,
								.val = prev.val + (ut64)simm,
								.xref_pc = prev.xref_pc,
							};
						} else if (prev.kind == GO_VAL_LUI) {
							ut64 comb = prev.val + (ut64)simm;
							if (comb >= 2 && comb <= GO_MAX_STRING_SIZE) {
								st->regs[rd] = (GoTrackedVal){ .kind = GO_VAL_IMM, .val = comb, .xref_pc = pc };
							} else if (comb > GO_MAX_STRING_SIZE) {
								st->regs[rd] = (GoTrackedVal){ .kind = GO_VAL_PTR, .val = comb, .xref_pc = prev.xref_pc };
							} else {
								st->regs[rd].kind = GO_VAL_NONE;
							}
						} else {
							st->regs[rd].kind = GO_VAL_NONE;
						}
					}
				} else if (f3 == 1U) { // C.ADDIW
					if (rd != 0) {
						st64 simm = (st64)go_sign_ext((((ut64)((hw >> 12) & 1U)) << 5) | ((hw >> 2) & 0x1fU), 6);
						GoTrackedVal prev = st->regs[rd];
						go_bb_invalidate_base_slots(st, rd);
						if (prev.kind == GO_VAL_LUI) {
							ut64 comb = go_sign_ext(prev.val + (ut64)simm, 32);
							if (comb >= 2 && comb <= GO_MAX_STRING_SIZE) {
								st->regs[rd] = (GoTrackedVal){ .kind = GO_VAL_IMM, .val = comb, .xref_pc = pc };
							} else {
								st->regs[rd].kind = GO_VAL_NONE;
							}
						} else {
							st->regs[rd].kind = GO_VAL_NONE;
						}
					}
				} else if (f3 == 2U) { // C.LI
					if (rd != 0) {
						st64 simm = (st64)go_sign_ext((((ut64)((hw >> 12) & 1U)) << 5) | ((hw >> 2) & 0x1fU), 6);
						go_bb_invalidate_base_slots(st, rd);
						if (simm >= 2 && simm <= GO_MAX_STRING_SIZE) {
							st->regs[rd] = (GoTrackedVal){ .kind = GO_VAL_IMM, .val = (ut64)simm, .xref_pc = pc };
						} else {
							st->regs[rd].kind = GO_VAL_NONE;
						}
					}
				} else if (f3 == 3U) { // C.ADDI16SP / C.LUI
					if (rd == 2) {
						go_bb_clear_reg(st, 2);
					} else if (rd != 0) {
						ut64 imm = go_sign_ext((((ut64)((hw >> 12) & 1U)) << 5) | ((hw >> 2) & 0x1fU), 6) << 12;
						go_bb_invalidate_base_slots(st, rd);
						if (imm != 0) {
							st->regs[rd] = (GoTrackedVal){ .kind = GO_VAL_LUI, .val = imm, .xref_pc = pc };
						} else {
							st->regs[rd].kind = GO_VAL_NONE;
						}
					}
				} else if (f3 == 4U) { // C.SRLI / C.SRAI / C.ANDI / C.SUB / C.XOR / C.OR / C.AND / C.SUBW / C.ADDW
					int rdp = 8 + (int)((hw >> 7) & 7U);
					go_bb_clear_reg(st, rdp);
				} else if (f3 == 5U) { // C.J
					ut64 target = pc + go_rvc_cj_imm(hw);
					if (check_reg_abi && !rz_analysis_function_contains(func, target)) {
						go_bb_check_abi_pairs(ctx, st, go_riscv64_abi_arg_regs, RZ_ARRAY_SIZE(go_riscv64_abi_arg_regs));
					}
					go_bb_clear_all(st);
				}
			} else if (q == 2U) {
				int rd = (int)((hw >> 7) & 0x1fU);
				int rs2 = (int)((hw >> 2) & 0x1fU);
				if (f3 == 7U) { // C.SDSP
					ut64 uimm = (((ut64)((hw >> 10) & 7U)) << 3) | (((ut64)((hw >> 7) & 7U)) << 6);
					GoTrackedVal sval = (rs2 != 0) ? st->regs[rs2] : (GoTrackedVal){ 0 };
					go_bb_store_slot(ctx, st, 2, (st64)uimm, sval, 8);
				} else if (f3 == 6U) { // C.SWSP
					ut64 uimm = (((ut64)((hw >> 9) & 0xfU)) << 2) | (((ut64)((hw >> 7) & 3U)) << 6);
					go_bb_invalidate_slot_range(st, 2, (st64)uimm, 4, 8);
				} else if (f3 == 5U) { // C.FSDSP
					ut64 uimm = (((ut64)((hw >> 10) & 7U)) << 3) | (((ut64)((hw >> 7) & 7U)) << 6);
					go_bb_invalidate_slot_range(st, 2, (st64)uimm, 8, 8);
				} else if (f3 == 0U || f3 == 2U || f3 == 3U) { // C.SLLI / C.LWSP / C.LDSP
					if (rd != 0) {
						go_bb_clear_reg(st, rd);
					}
				} else if (f3 == 4U) {
					bool bit12 = (hw & (1U << 12)) != 0;
					if (!bit12 && rs2 == 0 && rd != 0) { // C.JR
						if (rd != 1) {
							if (check_reg_abi) {
								go_bb_check_abi_pairs(ctx, st, go_riscv64_abi_arg_regs, RZ_ARRAY_SIZE(go_riscv64_abi_arg_regs));
							}
							go_bb_clear_all(st);
						}
					} else if (!bit12 && rs2 != 0 && rd != 0) { // C.MV
						GoTrackedVal src = st->regs[rs2];
						go_bb_invalidate_base_slots(st, rd);
						st->regs[rd] = src;
					} else if (bit12 && rs2 == 0 && rd != 0) { // C.JALR
						if (check_reg_abi) {
							go_bb_check_abi_pairs(ctx, st, go_riscv64_abi_arg_regs, RZ_ARRAY_SIZE(go_riscv64_abi_arg_regs));
						}
						go_bb_clear_all(st);
					} else if (bit12 && rs2 != 0 && rd != 0) { // C.ADD
						go_bb_clear_reg(st, rd);
					}
				}
			}
			continue;
		}

		// 32-bit standard RV64 instruction
		if (off > bb_size - 4) {
			break;
		}
		ut32 insn = rz_read_le32(bb_bytes + off);
		off += 4;

		ut32 op = insn & 0x7fU;
		int rd = (int)((insn >> 7) & 0x1fU);
		ut32 f3 = (insn >> 12) & 7U;
		int rs1 = (int)((insn >> 15) & 0x1fU);
		int rs2 = (int)((insn >> 20) & 0x1fU);

		// AUIPC rd, imm20
		if (op == 0x17U) {
			if (rd != 0) {
				ut64 base = pc + go_sign_ext(insn & 0xfffff000U, 32);
				go_bb_invalidate_base_slots(st, rd);
				st->regs[rd] = (GoTrackedVal){
					.kind = GO_VAL_ADRP,
					.val = base,
					.xref_pc = pc,
				};
			}
			continue;
		}
		// LUI rd, imm20
		if (op == 0x37U) {
			if (rd != 0) {
				ut64 upper = go_sign_ext(insn & 0xfffff000U, 32);
				go_bb_invalidate_base_slots(st, rd);
				st->regs[rd] = (GoTrackedVal){
					.kind = GO_VAL_LUI,
					.val = upper,
					.xref_pc = pc,
				};
			}
			continue;
		}
		// ADDI / ADDIW rd, rs1, simm12
		if ((op == 0x13U || op == 0x1bU) && f3 == 0U) {
			if (rd == 0) {
				continue;
			}
			st64 simm = (st64)go_sign_ext(insn >> 20, 12);
			GoTrackedVal src = (rs1 != 0) ? st->regs[rs1] : (GoTrackedVal){ 0 };
			go_bb_invalidate_base_slots(st, rd);
			if (rs1 == 0) {
				if (simm >= 2 && simm <= GO_MAX_STRING_SIZE) {
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = (ut64)simm,
						.xref_pc = pc,
					};
				} else {
					st->regs[rd].kind = GO_VAL_NONE;
				}
			} else if (op == 0x13U && simm == 0) {
				st->regs[rd] = src;
			} else if (op == 0x13U && src.kind == GO_VAL_ADRP) {
				st->regs[rd] = (GoTrackedVal){
					.kind = GO_VAL_PTR,
					.val = src.val + (ut64)simm,
					.xref_pc = (rd == rs1) ? src.xref_pc : pc,
				};
			} else if (src.kind == GO_VAL_LUI) {
				ut64 comb = src.val + (ut64)simm;
				if (op == 0x1bU) {
					comb = go_sign_ext(comb, 32);
				}
				if (comb >= 2 && comb <= GO_MAX_STRING_SIZE) {
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = comb,
						.xref_pc = pc,
					};
				} else if (op == 0x13U && comb > GO_MAX_STRING_SIZE) {
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_PTR,
						.val = comb,
						.xref_pc = (rd == rs1) ? src.xref_pc : pc,
					};
				} else {
					st->regs[rd].kind = GO_VAL_NONE;
				}
			} else {
				st->regs[rd].kind = GO_VAL_NONE;
			}
			continue;
		}
		// ORI rd, zero, imm12
		if (op == 0x13U && f3 == 6U && rs1 == 0) {
			if (rd != 0) {
				st64 simm = (st64)go_sign_ext(insn >> 20, 12);
				go_bb_invalidate_base_slots(st, rd);
				if (simm >= 2 && simm <= GO_MAX_STRING_SIZE) {
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = (ut64)simm,
						.xref_pc = pc,
					};
				} else {
					st->regs[rd].kind = GO_VAL_NONE;
				}
			}
			continue;
		}
		// OR rd, rs, zero (register copy)
		if (op == 0x33U && f3 == 6U && (insn >> 25) == 0U && (rs1 == 0 || rs2 == 0)) {
			if (rd != 0) {
				int src_reg = (rs1 != 0) ? rs1 : rs2;
				GoTrackedVal src = (src_reg != 0) ? st->regs[src_reg] : (GoTrackedVal){ 0 };
				go_bb_invalidate_base_slots(st, rd);
				st->regs[rd] = src;
			}
			continue;
		}
		// Stores (SB/SH/SW/SD and FSW/FSD)
		if (op == 0x23U || op == 0x27U) {
			st64 disp = (st64)go_sign_ext(((ut64)((insn >> 25) & 0x7fU) << 5) | ((insn >> 7) & 0x1fU), 12);
			int base = (rs1 != 0) ? rs1 : GO_BASE_ABS;
			if (op == 0x23U && f3 == 3U) { // SD
				GoTrackedVal sval = (rs2 != 0) ? st->regs[rs2] : (GoTrackedVal){ 0 };
				go_bb_store_slot(ctx, st, base, disp, sval, 8);
			} else {
				ut32 width = (f3 == 0U) ? 1U : ((f3 == 1U) ? 2U : ((f3 == 2U) ? 4U : 8U));
				go_bb_invalidate_slot_range(st, base, disp, width, 8);
			}
			continue;
		}
		// JAL rd, imm21
		if (op == 0x6fU) {
			ut64 imm21 = (((ut64)((insn >> 31) & 1U)) << 20) |
				(((ut64)((insn >> 12) & 0xffU)) << 12) |
				(((ut64)((insn >> 20) & 1U)) << 11) |
				(((ut64)((insn >> 21) & 0x3ffU)) << 1);
			ut64 target = pc + go_sign_ext(imm21, 21);
			if (check_reg_abi && (rd != 0 || !rz_analysis_function_contains(func, target))) {
				go_bb_check_abi_pairs(ctx, st, go_riscv64_abi_arg_regs, RZ_ARRAY_SIZE(go_riscv64_abi_arg_regs));
			}
			go_bb_clear_all(st);
			continue;
		}
		// JALR rd, rs1, imm12
		if (op == 0x67U && f3 == 0U) {
			if (rd == 0 && rs1 == 1 && (insn >> 20) == 0U) { // ret
				continue;
			}
			if (check_reg_abi) {
				go_bb_check_abi_pairs(ctx, st, go_riscv64_abi_arg_regs, RZ_ARRAY_SIZE(go_riscv64_abi_arg_regs));
			}
			go_bb_clear_all(st);
			continue;
		}
		// Conditional branches, FENCE, FP loads/FMAs do not write integer GPRs
		if (op == 0x63U || op == 0x0fU || op == 0x07U ||
			op == 0x43U || op == 0x47U || op == 0x4bU || op == 0x4fU) {
			continue;
		}
		// SYSTEM (ECALL / EBREAK / CSR*)
		if (op == 0x73U) {
			if (insn == 0x00000073U) { // ECALL
				go_bb_clear_all(st);
			} else if (f3 != 0U && rd != 0) { // CSR read/write
				go_bb_clear_reg(st, rd);
			}
			continue;
		}
		// OP-FP: only FCMP (0x50..0x53), FCVT.int (0x60..0x63), FMV.X/FCLASS (0x70..0x73) write integer rd
		if (op == 0x53U) {
			ut32 top5 = insn >> 27;
			if ((top5 == 0x14U || top5 == 0x18U || top5 == 0x1cU) && rd != 0) {
				go_bb_clear_reg(st, rd);
			}
			continue;
		}
		// All remaining integer ops (LOAD, OP-IMM, OP-IMM-32, OP, OP-32, AMO) write rd
		if (rd != 0) {
			go_bb_clear_reg(st, rd);
		}
	}
}

/**
 * \brief Per-basic-block register-pair and stack-slot Go string tracker for PPC64 (LE & BE).
 *
 * Tracks LIS+ADDI / LIS+ORI (including rt != ra), LI immediates, MR register copies,
 * STD stack/struct slots in either order, and Go ABIInternal (r3..r10, r14..r17) pairs.
 */
static void go_bb_track_ppc64(GoStrRecover *ctx, RzAnalysisFunction *func, RzAnalysisBlock *block,
	const ut8 *bb_bytes, ut32 bb_size, GoBbStrState *st) {
	if (bb_size < 4) {
		return;
	}
	RzCore *core = ctx->core;
	bool big_endian = rz_asm_is_big_endian_set(core->rasm);
	bool has_lis = false;
	for (ut32 off = 0; off <= bb_size - 4; off += 4) {
		ut32 insn = rz_read_ble32(bb_bytes + off, big_endian);
		ut32 op = (insn >> 26) & 0x3fU;
		if (op == 15U && ((insn >> 16) & 0x1fU) == 0U) { // LIS rt, si
			has_lis = true;
			break;
		}
	}
	if (!has_lis) {
		return;
	}

	bool check_reg_abi = !(func->cc && RZ_STR_EQ(func->cc, "golang_abi0"));

	ut32 ops = 0;
	for (ut32 off = 0; off <= bb_size - 4; off += 4) {
		if ((ops++ & 0x3ffU) == 0 && rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		if (UT64_ADD_OVFCHK(block->addr, off)) {
			break;
		}
		ut64 pc = block->addr + off;
		ut32 insn = rz_read_ble32(bb_bytes + off, big_endian);
		ut32 op = (insn >> 26) & 0x3fU;
		int rt = (int)((insn >> 21) & 0x1fU); // also RS for stores/logical
		int ra = (int)((insn >> 16) & 0x1fU);
		int rb = (int)((insn >> 11) & 0x1fU);
		ut32 imm16 = insn & 0xffffU;
		st64 simm16 = (st64)go_sign_ext(imm16, 16);

		// Power10 prefixed 8-byte instruction (primary opcode 1): skip suffix & clear state safely
		if (op == 1U) {
			go_bb_clear_all(st);
			if (bb_size - off >= 8) {
				off += 4;
			}
			continue;
		}
		// ADDIS rt, ra, si (LIS when ra == 0)
		if (op == 15U) {
			go_bb_invalidate_base_slots(st, rt);
			if (ra == 0) {
				ut64 base = ((ut64)simm16) << 16;
				st->regs[rt] = (GoTrackedVal){
					.kind = GO_VAL_ADRP,
					.val = base,
					.xref_pc = pc,
				};
			} else {
				st->regs[rt].kind = GO_VAL_NONE;
			}
			continue;
		}
		// ADDI rt, ra, si (LI when ra == 0)
		if (op == 14U) {
			GoTrackedVal src = (ra != 0) ? st->regs[ra] : (GoTrackedVal){ 0 };
			go_bb_invalidate_base_slots(st, rt);
			if (ra == 0) {
				if (simm16 >= 2 && simm16 <= GO_MAX_STRING_SIZE) {
					st->regs[rt] = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = (ut64)simm16,
						.xref_pc = pc,
					};
				} else {
					st->regs[rt].kind = GO_VAL_NONE;
				}
			} else if (src.kind == GO_VAL_ADRP) {
				st->regs[rt] = (GoTrackedVal){
					.kind = GO_VAL_PTR,
					.val = src.val + (ut64)simm16,
					.xref_pc = (rt == ra) ? src.xref_pc : pc,
				};
			} else {
				st->regs[rt].kind = GO_VAL_NONE;
			}
			continue;
		}
		// ORI ra, rs, ui (NOP when ra == 0 && rs == 0 && imm16 == 0)
		if (op == 24U) {
			if (ra == 0 && rt == 0 && imm16 == 0U) {
				continue;
			}
			GoTrackedVal src = st->regs[rt];
			go_bb_invalidate_base_slots(st, ra);
			if (src.kind == GO_VAL_ADRP && (src.val & 0xffffULL) == 0ULL) {
				st->regs[ra] = (GoTrackedVal){
					.kind = GO_VAL_PTR,
					.val = src.val | (ut64)imm16,
					.xref_pc = (ra == rt) ? src.xref_pc : pc,
				};
			} else {
				st->regs[ra].kind = GO_VAL_NONE;
			}
			continue;
		}
		// STD / STDU rs, ds(ra)
		if (op == 62U) {
			ut32 ds_op = insn & 3U;
			st64 disp = (st64)go_sign_ext(insn & 0xfffcU, 16);
			if (ds_op == 0U) { // STD
				int base = (ra != 0) ? ra : GO_BASE_ABS;
				go_bb_store_slot(ctx, st, base, disp, st->regs[rt], 8);
			} else if (ds_op == 1U) { // STDU (updates ra)
				go_bb_clear_reg(st, ra);
			} else if (ra != 0) {
				go_bb_invalidate_base_slots(st, ra);
			}
			continue;
		}
		// B / BL / BA / BLA
		if (op == 18U) {
			bool aa = (insn & 2U) != 0;
			bool lk = (insn & 1U) != 0;
			ut64 li26 = go_sign_ext(insn & 0x03fffffcU, 26);
			ut64 target = aa ? li26 : (pc + li26);
			if (check_reg_abi && (lk || !rz_analysis_function_contains(func, target))) {
				go_bb_check_abi_pairs(ctx, st, go_ppc64_abi_arg_regs, RZ_ARRAY_SIZE(go_ppc64_abi_arg_regs));
			}
			go_bb_clear_all(st);
			continue;
		}
		// BC / BCL
		if (op == 16U) {
			if (insn & 1U) { // BCL
				if (check_reg_abi) {
					go_bb_check_abi_pairs(ctx, st, go_ppc64_abi_arg_regs, RZ_ARRAY_SIZE(go_ppc64_abi_arg_regs));
				}
				go_bb_clear_all(st);
			}
			continue;
		}
		// XL-form: BCLR / BCLRL / BCCTR / BCCTRL / CR ops / ISYNC
		if (op == 19U) {
			ut32 xo = (insn >> 1) & 0x3ffU;
			bool lk = (insn & 1U) != 0;
			if ((xo == 16U && lk) || xo == 528U) { // BLRL / BCLRL / BCTR / BCTRL
				if (check_reg_abi) {
					go_bb_check_abi_pairs(ctx, st, go_ppc64_abi_arg_regs, RZ_ARRAY_SIZE(go_ppc64_abi_arg_regs));
				}
				go_bb_clear_all(st);
			}
			continue;
		}
		// SC / SCV
		if (op == 17U) {
			go_bb_clear_all(st);
			continue;
		}
		// Compares and traps do not write GPRs
		if (op == 2U || op == 3U || op == 10U || op == 11U) {
			continue;
		}
		// Other non-update stores: STW(36), STB(38), STH(44), STFS(52), STFD(54)
		if (op == 36U || op == 38U || op == 44U || op == 52U || op == 54U) {
			if (ra != 0) {
				ut32 width = (op == 38U) ? 1U : ((op == 44U) ? 2U : ((op == 54U) ? 8U : 4U));
				go_bb_invalidate_slot_range(st, ra, simm16, width, 8);
			}
			continue;
		}
		// Store-with-update: STWU(37), STBU(39), STHU(45), STFSU(53), STFDU(55)
		if (op == 37U || op == 39U || op == 45U || op == 53U || op == 55U) {
			if (ra != 0) {
				go_bb_clear_reg(st, ra);
			}
			continue;
		}
		// STMW(47)
		if (op == 47U) {
			if (ra != 0) {
				go_bb_invalidate_base_slots(st, ra);
			}
			continue;
		}
		// Extended opcodes (primary opcode 31)
		if (op == 31U) {
			ut32 xo = (insn >> 1) & 0x3ffU;
			// OR ra, rs, rb (MR ra, rs when rs == rb)
			if (xo == 444U) {
				if (rt == rb) {
					if (ra != rt) {
						GoTrackedVal src = st->regs[rt];
						go_bb_invalidate_base_slots(st, ra);
						st->regs[ra] = src;
					}
				} else {
					go_bb_clear_reg(st, ra);
				}
				continue;
			}
			// Non-GPR-modifying ops: CMP(0), TW(4), CMPL(32), TD(68), MTCRF(144), MTSPR(467), SYNC(598), EIEIO(854), DCBF(86), DCBTST(246), DCBT(278), ICBI(982)
			if (xo == 0U || xo == 4U || xo == 32U || xo == 68U ||
				xo == 144U || xo == 467U || xo == 598U || xo == 854U ||
				xo == 86U || xo == 246U || xo == 278U || xo == 982U) {
				continue;
			}
			// Indexed stores (STDX 149, STWX 151, STBX 215, STHX 407, STDCX. 214, STWCX. 150) and DCBZ (1014)
			if (xo == 149U || xo == 150U || xo == 151U || xo == 214U || xo == 215U || xo == 407U || xo == 1014U) {
				if (ra != 0) {
					go_bb_invalidate_base_slots(st, ra);
				}
				go_bb_invalidate_base_slots(st, rb);
				continue;
			}
			// Indexed store-with-update (STDUX 181, STWUX 183, STBUX 247, STHUX 439)
			if (xo == 181U || xo == 183U || xo == 247U || xo == 439U) {
				if (ra != 0) {
					go_bb_clear_reg(st, ra);
				}
				go_bb_invalidate_base_slots(st, rb);
				continue;
			}
			// Common RA-destination logical/shift/sign-extend/count ops
			if (xo == 24U || xo == 27U || xo == 28U || xo == 60U || xo == 124U ||
				xo == 284U || xo == 316U || xo == 412U || xo == 476U || xo == 508U ||
				xo == 536U || xo == 539U || xo == 792U || xo == 794U || xo == 824U ||
				xo == 826U || xo == 827U || xo == 922U || xo == 954U || xo == 986U ||
				xo == 26U || xo == 58U) {
				go_bb_clear_reg(st, ra);
				continue;
			}
			// Common RT-destination arith/load/MFSPR/ISEL ops (note XO-form ADD/SUBF/MUL/DIV/NEG use bits 1..9 or 1..10)
			if (xo == 21U || xo == 23U || xo == 87U || xo == 279U || xo == 343U || xo == 341U ||
				xo == 339U || xo == 19U || (xo & 0x1fU) == 15U || // LDX/LWZX/LBZX/LHZX/LHAX/LWAX/MFSPR/MFCR/ISEL
				(xo & 0x1ffU) == 8U || (xo & 0x1ffU) == 10U || (xo & 0x1ffU) == 40U ||
				(xo & 0x1ffU) == 104U || (xo & 0x1ffU) == 136U || (xo & 0x1ffU) == 138U ||
				(xo & 0x1ffU) == 200U || (xo & 0x1ffU) == 202U || (xo & 0x1ffU) == 232U ||
				(xo & 0x1ffU) == 233U || (xo & 0x1ffU) == 234U || (xo & 0x1ffU) == 235U ||
				(xo & 0x1ffU) == 266U || (xo & 0x1ffU) == 457U || (xo & 0x1ffU) == 459U ||
				(xo & 0x1ffU) == 489U || (xo & 0x1ffU) == 491U) {
				go_bb_clear_reg(st, rt);
				continue;
			}
			// Conservative fallback for any other primary opcode 31 instruction
			go_bb_clear_reg(st, rt);
			go_bb_clear_reg(st, ra);
			continue;
		}
		// Rotate & logical-immediate instructions write RA
		if (op == 20U || op == 21U || op == 23U || op == 25U ||
			op == 26U || op == 27U || op == 28U || op == 29U || op == 30U) {
			go_bb_clear_reg(st, ra);
			continue;
		}
		// Load-with-update writes both RT and RA
		if (op == 33U || op == 35U || op == 41U || op == 43U || (op == 58U && (insn & 3U) == 1U)) {
			go_bb_clear_reg(st, rt);
			if (ra != 0) {
				go_bb_clear_reg(st, ra);
			}
			continue;
		}
		// LMW writes RT..31
		if (op == 46U) {
			for (int r = rt; r < 32; r++) {
				go_bb_clear_reg(st, r);
			}
			continue;
		}
		// FP/VSX load-with-update writes RA
		if (op == 49U || op == 51U) {
			if (ra != 0) {
				go_bb_clear_reg(st, ra);
			}
			continue;
		}
		// Pure FP/VSX ops do not touch GPRs
		if (op == 48U || op == 50U || op == 56U || op == 57U || op == 59U || op == 60U || op == 61U || op == 63U) {
			continue;
		}
		// Remaining integer loads and arithmetic-immediate ops (7, 8, 12, 13, 32, 34, 40, 42, 58) write RT
		go_bb_clear_reg(st, rt);
	}
}

/**
 * \brief Scans basic blocks of a single function to recover Golang string references.
 *
 * \param ctx         String recovery context
 * \param func        Function to scan
 * \param recover_cb  Architecture-specific instruction matcher callback
 * \param min_op_size Minimum instruction size fallback
 * \param bb_buf      Reusable basic block byte buffer
 * \param bb_buf_cap  Capacity of \p bb_buf
 * \return false on allocation failure, true otherwise
 */
static bool resolve_golang_strings_in_fcn(GoStrRecover *ctx, RzAnalysisFunction *func, GoStrRecoverCb recover_cb,
	ut32 min_op_size, ut8 **bb_buf, ut32 *bb_buf_cap) {
	RzCore *core = ctx->core;
	void **vit;
	rz_pvector_foreach (func->bbs, vit) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		RzAnalysisBlock *block = (RzAnalysisBlock *)*vit;
		if (block->size == 0 || block->size > INT_MAX) {
			continue;
		}
		if (block->size > *bb_buf_cap) {
			ut8 *new_buf = realloc(*bb_buf, block->size);
			if (!new_buf) {
				RZ_LOG_ERROR("Failed to allocate basic block bytes buffer\n");
				return false;
			}
			*bb_buf = new_buf;
			*bb_buf_cap = (ut32)block->size;
		}
		int nread = rz_io_nread_at(core->io, block->addr, *bb_buf, (int)block->size);
		if (nread < 0) {
			RZ_LOG_ERROR("Failed to read function basic block at address %" PFMT64x "\n", block->addr);
			continue;
		}
		if (!core->io->ff && (ut64)nread != block->size) {
			continue;
		}
		ut32 bb_len = (ut32)RZ_MIN((ut64)nread, block->size);
		if (bb_len == 0) {
			continue;
		}

		GoBbStrState bb_state = { 0 };
		if (ctx->track_mode != GO_BB_TRACK_NONE) {
			ctx->bb_state = &bb_state;
		}

		if (block->ninstr > 0 && block->size <= UT16_MAX &&
			block->ninstr - 1 <= block->op_pos_size) {
			ctx->op_size = 1;
			for (int idx = 0; idx < block->ninstr; idx++) {
				ut16 i = rz_analysis_block_get_op_offset(block, idx);
				if (i >= bb_len || UT64_ADD_OVFCHK(block->addr, i)) {
					break;
				}
				ctx->pc = block->addr + i;
				ctx->bytes = *bb_buf + i;
				ctx->size = bb_len - i;
				recover_cb(ctx);
			}
		} else {
			ctx->op_size = 0;
			ut32 fallback_step = RZ_MAX(min_op_size, 1);
			for (ut32 i = 0; i < bb_len;) {
				if (UT64_ADD_OVFCHK(block->addr, i)) {
					break;
				}
				ctx->pc = block->addr + i;
				ctx->bytes = *bb_buf + i;
				ctx->size = bb_len - i;

				ut32 nlen = recover_cb(ctx);
				ut32 step = RZ_MAX(nlen, fallback_step);
				if (step > bb_len - i) {
					break;
				}
				i += step;
			}
		}

		if (ctx->track_mode == GO_BB_TRACK_X86_64) {
			go_bb_track_x86(ctx, func, block, *bb_buf, bb_len, min_op_size, &bb_state, 64);
		} else if (ctx->track_mode == GO_BB_TRACK_X86_32) {
			go_bb_track_x86(ctx, func, block, *bb_buf, bb_len, min_op_size, &bb_state, 32);
		} else if (ctx->track_mode == GO_BB_TRACK_ARM32) {
			go_bb_track_arm32(ctx, func, block, *bb_buf, bb_len, &bb_state);
		} else if (ctx->track_mode == GO_BB_TRACK_ARM64) {
			go_bb_track_arm64(ctx, func, block, *bb_buf, bb_len, &bb_state);
		} else if (ctx->track_mode == GO_BB_TRACK_RISCV64) {
			go_bb_track_riscv64(ctx, func, block, *bb_buf, bb_len, &bb_state);
		} else if (ctx->track_mode == GO_BB_TRACK_PPC64) {
			go_bb_track_ppc64(ctx, func, block, *bb_buf, bb_len, &bb_state);
		}
		ctx->bb_state = NULL;
	}
	return true;
}

static void resolve_golang_strings(RzCore *core, RzAnalysisFunction *single_fcn) {
	RzList /*<RzAnalysisFunction *>*/ *fcns = single_fcn ? NULL : rz_analysis_function_list(core->analysis);
	if (!single_fcn && !fcns) {
		return;
	}

	const char *asm_arch = rz_config_get(core->config, "asm.arch");
	ut32 asm_bits = rz_config_get_i(core->config, "asm.bits");
	GoStrRecoverCb recover_cb = NULL;
	ut8 *bb_buf = NULL;
	ut32 bb_buf_cap = 0;
	ut32 min_op_size = rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE);
	GoStrRecover ctx = { 0 };
	ctx.core = core;

	if (!single_fcn) {
		core_recover_golang_strings_from_data_pointers(core, &ctx);
		rz_core_notify_begin(core, "Analyze all instructions to recover all strings used in sym.go.*");
	}
	if (RZ_STR_ISNOTEMPTY(asm_arch)) {
		if (!strcmp(asm_arch, "x86")) {
			switch (asm_bits) {
			case 32:
				recover_cb = &golang_recover_string_x86;
				ctx.track_mode = GO_BB_TRACK_X86_32;
				break;
			case 64:
				recover_cb = &golang_recover_string_x64;
				ctx.track_mode = GO_BB_TRACK_X86_64;
				break;
			default:
				if (!single_fcn) {
					RZ_LOG_WARN("golang: string recovery for %s bits %d is not implemented.\n", asm_arch, asm_bits);
				}
				break;
			}
		} else if (!strcmp(asm_arch, "arm")) {
			switch (asm_bits) {
			case 32:
				recover_cb = &golang_recover_string_arm32;
				ctx.track_mode = GO_BB_TRACK_ARM32;
				break;
			case 64:
				recover_cb = &golang_recover_string_arm64;
				ctx.track_mode = GO_BB_TRACK_ARM64;
				break;
			default:
				if (!single_fcn) {
					RZ_LOG_WARN("golang: string recovery for %s bits %d is not implemented.\n", asm_arch, asm_bits);
				}
				break;
			}
		} else if (!strcmp(asm_arch, "mips")) {
			switch (asm_bits) {
			case 32:
				recover_cb = &golang_recover_string_mips32;
				break;
			case 64:
				recover_cb = &golang_recover_string_mips64;
				break;
			default:
				if (!single_fcn) {
					RZ_LOG_WARN("golang: string recovery for %s bits %d is not implemented.\n", asm_arch, asm_bits);
				}
				break;
			}
		} else if (!strcmp(asm_arch, "riscv")) {
			switch (asm_bits) {
			case 64:
				recover_cb = &golang_recover_string_riscv64;
				ctx.track_mode = GO_BB_TRACK_RISCV64;
				break;
			default:
				if (!single_fcn) {
					RZ_LOG_WARN("golang: string recovery for %s bits %d is not implemented.\n", asm_arch, asm_bits);
				}
				break;
			}
		} else if (!strcmp(asm_arch, "ppc")) {
			switch (asm_bits) {
			case 64:
				recover_cb = &golang_recover_string_ppc64;
				ctx.track_mode = GO_BB_TRACK_PPC64;
				break;
			default:
				if (!single_fcn) {
					RZ_LOG_WARN("golang: string recovery for %s bits %d is not implemented.\n", asm_arch, asm_bits);
				}
				break;
			}
		} else if (!strcmp(asm_arch, "sysz")) {
			// sysz uses strings that are all null terminated
			// also they are already handled by rizin.
			// example: 'larl  %r0, str.XXXX' with the correct length.
			if (!single_fcn) {
				rz_core_notify_done(core, "Analyze all instructions to recover all strings used in sym.go.*");
			}
			goto end;
		}
	}

	if (!recover_cb) {
		if (!single_fcn) {
			rz_core_notify_error(core, "Cannot resolve go strings because arch '%s:%u' is not supported.",
				asm_arch ? asm_arch : "", asm_bits);
		}
		goto end;
	}

	if (single_fcn) {
		resolve_golang_strings_in_fcn(&ctx, single_fcn, recover_cb, min_op_size, &bb_buf, &bb_buf_cap);
	} else {
		RzListIter *lit;
		RzAnalysisFunction *func;
		rz_list_foreach (fcns, lit, func) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			if (!resolve_golang_strings_in_fcn(&ctx, func, recover_cb, min_op_size, &bb_buf, &bb_buf_cap)) {
				goto end;
			}
		}
		rz_core_notify_done(core, "Analyze all instructions to recover all strings used in sym.go.*");
		rz_core_notify_done(core, "Recovered %d strings from the sym.go.* functions.", ctx.n_recovered);
	}

end:
	free(bb_buf);
	free(ctx.raw_buf);
	free(ctx.flag_buf);
}

/**
 * \brief Checks whether a function corresponds to a recovered Golang function.
 *
 * \param core RzCore pointer
 * \param fcn  Function to inspect
 * \return true if \p fcn has a `sym.go.*` name, a `golang*` calling convention,
 *         or a `sym.go.*` flag at its entry address
 */
RZ_IPI bool rz_core_analysis_is_golang_fcn(RZ_NONNULL RzCore *core, RZ_NONNULL RzAnalysisFunction *fcn) {
	rz_return_val_if_fail(core && fcn, false);
	if (fcn->name && !strncmp(fcn->name, "sym.go.", 7)) {
		return true;
	}
	if (fcn->cc && !strncmp(fcn->cc, "golang", 6)) {
		return true;
	}
	if (core->flags) {
		const RzList /*<RzFlagItem *>*/ *flags = rz_flag_get_list(core->flags, fcn->addr);
		RzListIter *it;
		RzFlagItem *item;
		rz_list_foreach (flags, it, item) {
			if (item->name && !strncmp(item->name, "sym.go.", 7)) {
				return true;
			}
		}
	}
	return false;
}

/**
 * \brief      Attempts to recover golang strings referenced in a single function
 *
 * \param      core  The RzCore struct to use
 * \param      fcn   The function to scan for golang string references
 */
RZ_API void rz_core_analysis_resolve_golang_fcn_strings(RzCore *core, RzAnalysisFunction *fcn) {
	rz_return_if_fail(core && core->analysis && core->io && fcn);
	resolve_golang_strings(core, fcn);
}

/**
 * \brief      Attempts to recover all golang string
 *
 * \param      core  The RzCore struct to use
 */
RZ_API void rz_core_analysis_resolve_golang_strings(RzCore *core) {
	rz_return_if_fail(core && core->analysis && core->io);
	resolve_golang_strings(core, NULL);
}
