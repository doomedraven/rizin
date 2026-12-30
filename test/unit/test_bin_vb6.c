// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_bin.h>
#include <rz_core.h>
#include <rz_io.h>
#include <rz_util.h>
#include "minunit.h"

/*
 * Minimal in-memory PE32 + VB6 P-code image layout (0x1000 bytes):
 *   0x000..0x1ff : DOS + NT + 2 Section headers (.text RVA 0x1000, .data RVA 0x3000)
 *   0x200..0x5ff : .text (VA 0x401000..0x4013ff)
 *   0x600..0xfff : .data (VA 0x403000..0x4039ff)
 */
#define IMG_SIZE  0x1000
#define IMG_BASE  0x00400000u
#define TEXT_OFF  0x200u
#define TEXT_SIZE 0x400u
#define TEXT_RVA  0x1000u
#define TEXT_VA   (IMG_BASE + TEXT_RVA)
#define DATA_OFF  0x600u
#define DATA_SIZE 0xa00u
#define DATA_RVA  0x3000u
#define DATA_VA   (IMG_BASE + DATA_RVA)

#define TEXT_PTR(rel) (TEXT_VA + (rel))
#define DATA_PTR(rel) (DATA_VA + (rel))

static void w16(ut8 *b, ut32 off, ut16 v) {
	rz_write_le16(b + off, v);
}

static void w32(ut8 *b, ut32 off, ut32 v) {
	rz_write_le32(b + off, v);
}

static void wstr(ut8 *b, ut32 off, const char *s) {
	memcpy(b + off, s, strlen(s) + 1);
}

/**
 * Build a minimal valid PE32 image importing MSVBVM60.DLL (`ThunRTMain`, `rtcMsgBox`).
 * Returns heap-allocated IMG_SIZE buffer and sets \p iat_rtc_msgbox to the VA of rtcMsgBox's IAT slot.
 */
static ut8 *make_base_pe32(ut32 vb_header_va, ut32 *iat_rtc_msgbox) {
	ut8 *img = calloc(1, IMG_SIZE);
	if (!img) {
		return NULL;
	}
	// DOS header
	img[0] = 'M';
	img[1] = 'Z';
	w32(img, 0x3c, 0x80);
	// NT headers at 0x80
	memcpy(img + 0x80, "PE\0\0", 4);
	w16(img, 0x84, 0x014c); // Machine = i386
	w16(img, 0x86, 2); // NumberOfSections
	w16(img, 0x94, 0xe0); // SizeOfOptionalHeader
	w16(img, 0x96, 0x0102); // Executable | 32-bit
	// Optional header at 0x98
	w16(img, 0x98, 0x010b); // PE32
	w32(img, 0x98 + 0x10, TEXT_RVA); // AddressOfEntryPoint = 0x401000
	w32(img, 0x98 + 0x1c, IMG_BASE); // ImageBase
	w32(img, 0x98 + 0x20, 0x1000); // SectionAlignment
	w32(img, 0x98 + 0x24, 0x200); // FileAlignment
	w32(img, 0x98 + 0x38, 0x4000); // SizeOfImage
	w32(img, 0x98 + 0x3c, 0x200); // SizeOfHeaders
	w16(img, 0x98 + 0x44, 2); // Subsystem = GUI
	w32(img, 0x98 + 0x5c, 16); // NumberOfRvaAndSizes
	// Import directory at DATA_RVA + 0x800
	ut32 imp_rel = 0x800;
	w32(img, 0x98 + 0x60 + 8, DATA_RVA + imp_rel); // Import Directory RVA
	w32(img, 0x98 + 0x60 + 12, 40); // Size
	// Section 0: .text
	ut32 s0 = 0x178;
	memcpy(img + s0, ".text", 5);
	w32(img, s0 + 8, 0x1000); // VirtualSize
	w32(img, s0 + 12, TEXT_RVA);
	w32(img, s0 + 16, TEXT_SIZE);
	w32(img, s0 + 20, TEXT_OFF);
	w32(img, s0 + 36, 0x60000020);
	// Section 1: .data
	ut32 s1 = s0 + 40;
	memcpy(img + s1, ".data", 5);
	w32(img, s1 + 8, 0x1000);
	w32(img, s1 + 12, DATA_RVA);
	w32(img, s1 + 16, DATA_SIZE);
	w32(img, s1 + 20, DATA_OFF);
	w32(img, s1 + 36, 0xc0000040);

	// Entry stub at .text+0: push vb_header_va; call rel32
	img[TEXT_OFF + 0] = 0x68;
	w32(img, TEXT_OFF + 1, vb_header_va);
	img[TEXT_OFF + 5] = 0xe8;
	w32(img, TEXT_OFF + 6, 0);

	// Import descriptor at DATA_OFF + 0x800
	ut32 iat_rel = 0x840;
	ut32 dll_rel = 0x860;
	ut32 fn0_rel = 0x880;
	ut32 fn1_rel = 0x8a0;
	w32(img, DATA_OFF + imp_rel + 0, DATA_RVA + iat_rel); // OriginalFirstThunk
	w32(img, DATA_OFF + imp_rel + 12, DATA_RVA + dll_rel); // Name
	w32(img, DATA_OFF + imp_rel + 16, DATA_RVA + iat_rel); // FirstThunk
	w32(img, DATA_OFF + iat_rel + 0, DATA_RVA + fn0_rel);
	w32(img, DATA_OFF + iat_rel + 4, DATA_RVA + fn1_rel);
	w32(img, DATA_OFF + iat_rel + 8, 0);
	wstr(img, DATA_OFF + dll_rel, "MSVBVM60.DLL");
	w16(img, DATA_OFF + fn0_rel, 0);
	wstr(img, DATA_OFF + fn0_rel + 2, "ThunRTMain");
	w16(img, DATA_OFF + fn1_rel, 0);
	wstr(img, DATA_OFF + fn1_rel + 2, "rtcMsgBox");
	if (iat_rtc_msgbox) {
		*iat_rtc_msgbox = DATA_PTR(iat_rel + 4);
	}
	return img;
}

static void write_pcode_proc(ut8 *img, ut32 text_rel, const ut8 *code, ut16 code_len, ut32 obj_info_va) {
	memcpy(img + TEXT_OFF + text_rel, code, code_len);
	ut32 dsc_off = TEXT_OFF + text_rel + code_len;
	w32(img, dsc_off + 0, obj_info_va);
	w16(img, dsc_off + 8, code_len);
	w16(img, dsc_off + 10, code_len);
}

static void write_cached_dllfunc_thunk(ut8 *img, ut32 text_rel, ut32 desc_va) {
	ut32 o = TEXT_OFF + text_rel;
	img[o + 0] = 0xa1;
	w32(img, o + 1, DATA_PTR(0x7f0));
	const ut8 mid[6] = { 0x0b, 0xc0, 0x74, 0x02, 0xff, 0xe0 };
	memcpy(img + o + 5, mid, sizeof(mid));
	img[o + 11] = 0x68;
	w32(img, o + 12, desc_va);
	img[o + 16] = 0xb8;
	w32(img, o + 17, TEXT_PTR(0x10));
	const ut8 tail[4] = { 0xff, 0xd0, 0xff, 0xe0 };
	memcpy(img + o + 21, tail, sizeof(tail));
}

static void write_uncached_dllfunc_thunk(ut8 *img, ut32 text_rel, ut32 desc_va) {
	ut32 o = TEXT_OFF + text_rel;
	img[o + 0] = 0x68;
	w32(img, o + 1, desc_va);
	img[o + 5] = 0xb8;
	w32(img, o + 6, TEXT_PTR(0x10));
	img[o + 10] = 0xff;
	img[o + 11] = 0xd0;
}

static void write_pcode_event_thunk(ut8 *img, ut32 text_rel, ut32 adj, ut32 proc_dsc_va) {
	ut32 o = TEXT_OFF + text_rel;
	img[o + 0] = 0xb8;
	w32(img, o + 1, adj);
	img[o + 5] = 0x66;
	img[o + 6] = 0x3d;
	img[o + 7] = 0x33;
	img[o + 8] = 0xc0;
	img[o + 9] = 0xba;
	w32(img, o + 10, proc_dsc_va);
	img[o + 14] = 0x68;
	w32(img, o + 15, TEXT_PTR(0x10));
	img[o + 19] = 0xc3;
}

static bool has_import(const RzPVector *imports, const char *lib, const char *name, ut32 *count_out) {
	ut32 count = 0;
	void **it;
	rz_pvector_foreach (imports, it) {
		const RzBinImport *imp = *it;
		if (imp->libname && imp->name && RZ_STR_EQ(imp->libname, lib) && RZ_STR_EQ(imp->name, name)) {
			count++;
		}
	}
	if (count_out) {
		*count_out = count;
	}
	return count > 0;
}

static const RzBinSymbol *find_symbol(const RzPVector *symbols, const char *name, bool imported) {
	void **it;
	rz_pvector_foreach (symbols, it) {
		const RzBinSymbol *sym = *it;
		if (sym->is_imported == imported && sym->name && RZ_STR_EQ(sym->name, name)) {
			return sym;
		}
	}
	return NULL;
}

static bool test_vb6_pcode_external_apis(void) {
	ut32 iat_rtc_msgbox = 0;
	ut8 *img = make_base_pe32(DATA_PTR(0x000), &iat_rtc_msgbox);
	mu_assert_notnull(img, "alloc image");

	// VBHeader at DATA+0x000
	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 8176);
	w32(img, DATA_OFF + 0x02c, TEXT_PTR(0x20)); // sub_main thunk
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080)); // project_info

	// ProjectInfo at DATA+0x080 (extends past +0x23c for ExternalTable)
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x300)); // object_table
	w32(img, DATA_OFF + 0x080 + 0x20, 0); // native_code = 0 (P-code)
	w32(img, DATA_OFF + 0x080 + 0x234, DATA_PTR(0x500)); // external_table
	w32(img, DATA_OFF + 0x080 + 0x238, 4); // external_count

	// ObjectTable at DATA+0x300
	w16(img, DATA_OFF + 0x300 + 0x2a, 1); // total_objects
	w32(img, DATA_OFF + 0x300 + 0x30, DATA_PTR(0x360)); // object_array
	w32(img, DATA_OFF + 0x300 + 0x40, DATA_PTR(0x480)); // project_name

	// PublicObjectDescriptor at DATA+0x360
	w32(img, DATA_OFF + 0x360 + 0x00, DATA_PTR(0x3a0)); // object_info
	w32(img, DATA_OFF + 0x360 + 0x18, DATA_PTR(0x490)); // name = "ModApi"
	w32(img, DATA_OFF + 0x360 + 0x1c, 1); // method_count
	w32(img, DATA_OFF + 0x360 + 0x28, 0x18001); // standard module

	// ObjectInfo at DATA+0x3a0
	w32(img, DATA_OFF + 0x3a0 + 0x04, DATA_PTR(0x300)); // object_table
	w32(img, DATA_OFF + 0x3a0 + 0x18, DATA_PTR(0x360)); // public_object
	w16(img, DATA_OFF + 0x3a0 + 0x20, 1); // method_count
	w32(img, DATA_OFF + 0x3a0 + 0x24, DATA_PTR(0x400)); // methods
	w16(img, DATA_OFF + 0x3a0 + 0x28, 5); // constants
	w32(img, DATA_OFF + 0x3a0 + 0x34, DATA_PTR(0x420)); // constant_pool

	// Names
	wstr(img, DATA_OFF + 0x480, "ApiTest");
	wstr(img, DATA_OFF + 0x490, "ModApi");
	wstr(img, DATA_OFF + 0x580, "kernel32.dll");
	wstr(img, DATA_OFF + 0x590, "VirtualAlloc");
	wstr(img, DATA_OFF + 0x5a0, "ws2_32.dll");
	wstr(img, DATA_OFF + 0x5b0, "urlmon.dll");
	wstr(img, DATA_OFF + 0x5c0, "URLDownloadToFileA");
	wstr(img, DATA_OFF + 0x5e0, "user32");
	wstr(img, DATA_OFF + 0x5f0, "CallWindowProcW");

	// ExternalTable at DATA+0x500 (4 entries: 3 declares + 1 non-declare type 6)
	// [0] type=7 -> CallApiStub at DATA+0x530 (kernel32.dll!VirtualAlloc)
	w32(img, DATA_OFF + 0x500 + 0, 7);
	w32(img, DATA_OFF + 0x500 + 4, DATA_PTR(0x530));
	// [1] type=7 -> CallApiStub at DATA+0x540 (ws2_32.dll ordinal 115)
	w32(img, DATA_OFF + 0x500 + 8, 7);
	w32(img, DATA_OFF + 0x500 + 12, DATA_PTR(0x540));
	// [2] type=7 -> CallApiStub at DATA+0x550 (urlmon.dll!URLDownloadToFileA, declare-only)
	w32(img, DATA_OFF + 0x500 + 16, 7);
	w32(img, DATA_OFF + 0x500 + 20, DATA_PTR(0x550));
	// [3] type=6 -> global object (ignored)
	w32(img, DATA_OFF + 0x500 + 24, 6);
	w32(img, DATA_OFF + 0x500 + 28, DATA_PTR(0x550));

	// CallApiStub descriptors
	w32(img, DATA_OFF + 0x530 + 0, DATA_PTR(0x580));
	w32(img, DATA_OFF + 0x530 + 4, DATA_PTR(0x590));
	w16(img, DATA_OFF + 0x530 + 8, 0);
	w16(img, DATA_OFF + 0x530 + 10, 4);

	w32(img, DATA_OFF + 0x540 + 0, DATA_PTR(0x5a0));
	w32(img, DATA_OFF + 0x540 + 4, 0);
	w16(img, DATA_OFF + 0x540 + 8, 115);
	w16(img, DATA_OFF + 0x540 + 10, 2); // BY_ORDINAL

	w32(img, DATA_OFF + 0x550 + 0, DATA_PTR(0x5b0));
	w32(img, DATA_OFF + 0x550 + 4, DATA_PTR(0x5c0));
	w16(img, DATA_OFF + 0x550 + 8, 0);
	w16(img, DATA_OFF + 0x550 + 10, 4);

	// Pool-only CallApiStub at DATA+0x560 (not in ExternalTable)
	w32(img, DATA_OFF + 0x560 + 0, DATA_PTR(0x5e0));
	w32(img, DATA_OFF + 0x560 + 4, DATA_PTR(0x5f0));
	w16(img, DATA_OFF + 0x560 + 8, 0);
	w16(img, DATA_OFF + 0x560 + 10, 4);

	// Thunks in .text
	ut32 thunk_valloc = TEXT_PTR(0x100);
	ut32 thunk_ws2 = TEXT_PTR(0x120);
	ut32 thunk_valloc_dup = TEXT_PTR(0x140);
	ut32 thunk_iat_msgbox = TEXT_PTR(0x160);
	ut32 thunk_pool_only = TEXT_PTR(0x170);
	write_cached_dllfunc_thunk(img, 0x100, DATA_PTR(0x530));
	write_uncached_dllfunc_thunk(img, 0x120, DATA_PTR(0x540));
	write_cached_dllfunc_thunk(img, 0x140, DATA_PTR(0x530)); // duplicate desc_va
	img[TEXT_OFF + 0x160] = 0xff;
	img[TEXT_OFF + 0x161] = 0x25;
	w32(img, TEXT_OFF + 0x162, iat_rtc_msgbox);
	write_cached_dllfunc_thunk(img, 0x170, DATA_PTR(0x560));

	// Constant pool at DATA+0x420
	w32(img, DATA_OFF + 0x420 + 0, thunk_valloc);
	w32(img, DATA_OFF + 0x420 + 4, thunk_ws2);
	w32(img, DATA_OFF + 0x420 + 8, thunk_valloc_dup);
	w32(img, DATA_OFF + 0x420 + 12, thunk_iat_msgbox);
	w32(img, DATA_OFF + 0x420 + 16, thunk_pool_only);

	// Sub Main P-code at .text+0x40: 4x ImpAdCallFPR4 (0x0a <u16 pool> <u16 args>) + ExitProc (0x14)
	const ut8 pcode[] = {
		0x0a,
		0x00,
		0x00,
		0x10,
		0x00, // pool[0] -> VirtualAlloc
		0x0a,
		0x01,
		0x00,
		0x08,
		0x00, // pool[1] -> ws2_32!Ordinal_115
		0x0a,
		0x03,
		0x00,
		0x04,
		0x00, // pool[3] -> MSVBVM60.DLL!rtcMsgBox
		0x0a,
		0x04,
		0x00,
		0x14,
		0x00, // pool[4] -> user32!CallWindowProcW
		0x14, // ExitProc
	};
	write_pcode_proc(img, 0x40, pcode, sizeof(pcode), DATA_PTR(0x3a0));
	ut32 main_dsc_va = TEXT_PTR(0x40 + sizeof(pcode));
	w32(img, DATA_OFF + 0x400, main_dsc_va);

	// Sub Main ProcCallEngine thunk at .text+0x20
	img[TEXT_OFF + 0x20] = 0xba;
	w32(img, TEXT_OFF + 0x21, main_dsc_va);
	img[TEXT_OFF + 0x25] = 0xb9;
	w32(img, TEXT_OFF + 0x26, TEXT_PTR(0x10));
	img[TEXT_OFF + 0x2a] = 0xff;
	img[TEXT_OFF + 0x2b] = 0xe1;

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = "vb6_api_test.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb6");
	mu_assert_streq(bf->o->plugin->name, "vb6", "vb6 plugin");

	// Imports include all 4 unique Declare APIs (no duplicate for thunk_valloc_dup)
	const RzPVector *imports = rz_bin_object_get_imports(bf->o);
	mu_assert_notnull(imports, "imports");
	ut32 valloc_count = 0;
	mu_assert_true(has_import(imports, "kernel32.dll", "VirtualAlloc", &valloc_count), "VirtualAlloc import");
	mu_assert_eq(valloc_count, 1, "no duplicate import for second thunk");
	mu_assert_true(has_import(imports, "ws2_32.dll", "Ordinal_115", NULL), "ordinal declare import");
	mu_assert_true(has_import(imports, "urlmon.dll", "URLDownloadToFileA", NULL), "declare-only import");
	mu_assert_true(has_import(imports, "user32", "CallWindowProcW", NULL), "pool-only declare import");

	// Symbols include thunked external APIs and IAT jump stub, but not declare-only entry
	const RzPVector *symbols = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(symbols, "symbols");
	const RzBinSymbol *s_valloc = find_symbol(symbols, "VirtualAlloc", true);
	mu_assert_notnull(s_valloc, "VirtualAlloc imported symbol");
	mu_assert_eq(s_valloc->vaddr, thunk_valloc, "VirtualAlloc thunk VA");
	mu_assert_eq(s_valloc->size, 25, "cached thunk size");
	const RzBinSymbol *s_ws2 = find_symbol(symbols, "Ordinal_115", true);
	mu_assert_notnull(s_ws2, "ws2_32 ordinal symbol");
	mu_assert_eq(s_ws2->vaddr, thunk_ws2, "uncached thunk VA");
	mu_assert_eq(s_ws2->ordinal, 115, "ordinal preserved");
	const RzBinSymbol *s_msgbox = find_symbol(symbols, "rtcMsgBox", true);
	mu_assert_notnull(s_msgbox, "msvbvm60 IAT jmp symbol");
	mu_assert_eq(s_msgbox->vaddr, thunk_iat_msgbox, "IAT jmp stub VA");
	mu_assert_null(find_symbol(symbols, "URLDownloadToFileA", true), "declare-only has no symbol");

	// Analysis resolves ImpAdCallFPR4 to CALL with exact jump targets
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_true(analysis && rz_analysis_use(analysis, "vb6"), "vb6 analysis");
	rz_bin_bind(bin, rz_analysis_get_bin_bind(analysis));
	const ut32 expected_jumps[4] = { thunk_valloc, thunk_ws2, thunk_iat_msgbox, thunk_pool_only };
	for (size_t i = 0; i < 4; i++) {
		RzAnalysisOp op;
		ut64 pc = TEXT_PTR(0x40 + (ut32)(i * 5));
		int sz = rz_analysis_op(analysis, &op, pc, pcode + i * 5, sizeof(pcode) - (int)(i * 5), RZ_ANALYSIS_OP_MASK_DISASM);
		mu_assert_eq(sz, 5, "ImpAdCallFPR4 size");
		mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_CALL, "resolved external call");
		mu_assert_eq(op.jump, expected_jumps[i], "external thunk target");
		rz_analysis_op_fini(&op);
	}

	// Structured header reports Declares count
	RzStructuredData *sd = bf->o->plugin->bin_structure(bf);
	mu_assert_notnull(sd, "bin_structure");
	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(yaml, "yaml");
	mu_assert_notnull(strstr(yaml, "Declares: 4"), "Declares field");
	free(yaml);
	rz_structured_data_free(sd);

	rz_analysis_free(analysis);
	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	free(img);
	mu_end;
}

static bool test_vb6_pcode_controls_and_events(void) {
	ut8 *img = make_base_pe32(DATA_PTR(0x000), NULL);
	mu_assert_notnull(img, "alloc image");

	// VBHeader at DATA+0x000 (sub_main = 0 -> form startup)
	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 8176);
	w32(img, DATA_OFF + 0x02c, 0); // no Sub Main
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080)); // project_info

	// ProjectInfo at DATA+0x080
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x100)); // object_table
	w32(img, DATA_OFF + 0x080 + 0x20, 0); // P-code

	// ObjectTable at DATA+0x100
	w16(img, DATA_OFF + 0x100 + 0x2a, 1); // total_objects
	w32(img, DATA_OFF + 0x100 + 0x30, DATA_PTR(0x160)); // object_array
	w32(img, DATA_OFF + 0x100 + 0x40, DATA_PTR(0x280)); // project_name

	// PublicObjectDescriptor at DATA+0x160 (Form with COM interface + OptionalObjectInfo)
	ut32 obj_info_va = DATA_PTR(0x1a0);
	w32(img, DATA_OFF + 0x160 + 0x00, obj_info_va);
	w32(img, DATA_OFF + 0x160 + 0x18, DATA_PTR(0x290)); // "Form1"
	w32(img, DATA_OFF + 0x160 + 0x1c, 4); // method_count
	w32(img, DATA_OFF + 0x160 + 0x28, 0x18083); // interface + optional

	// ObjectInfo at DATA+0x1a0 (size 0x38)
	w32(img, DATA_OFF + 0x1a0 + 0x04, DATA_PTR(0x100)); // object_table
	w32(img, DATA_OFF + 0x1a0 + 0x18, DATA_PTR(0x160)); // public_object
	w16(img, DATA_OFF + 0x1a0 + 0x20, 4); // method_count
	w32(img, DATA_OFF + 0x1a0 + 0x24, DATA_PTR(0x260)); // methods

	// OptionalObjectInfo at DATA+0x1d8 (0x1a0 + 0x38)
	ut32 opt_off = DATA_OFF + 0x1d8;
	w32(img, opt_off + 0x20, 4); // 4 controls (Form, Timer1, Custom1, bad-backptr)
	w32(img, opt_off + 0x24, DATA_PTR(0x300)); // ControlInfo[4]

	// Names
	wstr(img, DATA_OFF + 0x280, "FormApp");
	wstr(img, DATA_OFF + 0x290, "Form1");
	wstr(img, DATA_OFF + 0x2a0, "Form");
	wstr(img, DATA_OFF + 0x2b0, "Timer1");
	wstr(img, DATA_OFF + 0x2c0, "Custom1");
	wstr(img, DATA_OFF + 0x2d0, "Broken1");

	// GUIDs at DATA+0x400
	const ut8 guid_form[16] = { 0x3a, 0x4f, 0xad, 0x33, 0x99, 0x66, 0xcf, 0x11, 0xb7, 0x0c, 0x00, 0xaa, 0x00, 0x60, 0xd3, 0x93 };
	const ut8 guid_timer[16] = { 0x2a, 0x4f, 0xad, 0x33, 0x99, 0x66, 0xcf, 0x11, 0xb7, 0x0c, 0x00, 0xaa, 0x00, 0x60, 0xd3, 0x93 };
	const ut8 guid_custom[16] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00 };
	memcpy(img + DATA_OFF + 0x400, guid_form, 16);
	memcpy(img + DATA_OFF + 0x410, guid_timer, 16);
	memcpy(img + DATA_OFF + 0x420, guid_custom, 16);

	// 4 P-code procedures in .text: proc_0 (helper), proc_1 (Timer1_Timer), proc_2 (Form_Load), proc_3 (Custom1_Event2)
	const ut8 ret_op[1] = { 0x14 };
	ut32 proc_rel[4] = { 0x40, 0x80, 0xc0, 0x100 };
	ut32 dsc_va[4];
	for (int i = 0; i < 4; i++) {
		write_pcode_proc(img, proc_rel[i], ret_op, sizeof(ret_op), obj_info_va);
		dsc_va[i] = TEXT_PTR(proc_rel[i] + sizeof(ret_op));
		w32(img, DATA_OFF + 0x260 + i * 4, dsc_va[i]);
	}

	// Event thunks in .text
	write_pcode_event_thunk(img, 0x140, 0x3c, dsc_va[2]); // Form_Load -> proc_2
	write_pcode_event_thunk(img, 0x160, 0x38, dsc_va[1]); // Timer1_Timer -> proc_1
	write_pcode_event_thunk(img, 0x180, 0x34, dsc_va[3]); // Custom1_Event2 -> proc_3

	// ControlInfo[0] = Form (31 events, slot 6 = Form_Load)
	ut32 c0 = DATA_OFF + 0x300;
	w16(img, c0 + 0x00, 0x40);
	w16(img, c0 + 0x02, 31);
	w32(img, c0 + 0x08, DATA_PTR(0x400));
	w32(img, c0 + 0x18, DATA_PTR(0x500));
	w32(img, c0 + 0x20, DATA_PTR(0x2a0));
	w32(img, DATA_OFF + 0x500 + 0x04, DATA_PTR(0x300));
	w32(img, DATA_OFF + 0x500 + 0x08, obj_info_va);
	w32(img, DATA_OFF + 0x500 + 0x18 + 6 * 4, TEXT_PTR(0x140));

	// ControlInfo[1] = Timer1 (1 event, slot 0 = Timer)
	ut32 c1 = c0 + 0x28;
	w16(img, c1 + 0x00, 0x40);
	w16(img, c1 + 0x02, 1);
	w32(img, c1 + 0x08, DATA_PTR(0x410));
	w32(img, c1 + 0x18, DATA_PTR(0x5c0));
	w32(img, c1 + 0x20, DATA_PTR(0x2b0));
	w32(img, DATA_OFF + 0x5c0 + 0x04, DATA_PTR(0x328));
	w32(img, DATA_OFF + 0x5c0 + 0x08, obj_info_va);
	w32(img, DATA_OFF + 0x5c0 + 0x18 + 0, TEXT_PTR(0x160));

	// ControlInfo[2] = Custom1 (3 events, slot 2 = Custom1_Event2)
	ut32 c2 = c1 + 0x28;
	w16(img, c2 + 0x00, 0x40);
	w16(img, c2 + 0x02, 3);
	w32(img, c2 + 0x08, DATA_PTR(0x420));
	w32(img, c2 + 0x18, DATA_PTR(0x5e0));
	w32(img, c2 + 0x20, DATA_PTR(0x2c0));
	w32(img, DATA_OFF + 0x5e0 + 0x04, DATA_PTR(0x350));
	w32(img, DATA_OFF + 0x5e0 + 0x08, obj_info_va);
	w32(img, DATA_OFF + 0x5e0 + 0x18 + 2 * 4, TEXT_PTR(0x180));

	// ControlInfo[3] = Broken1 (corrupted EventTable back-pointer -> must be skipped)
	ut32 c3 = c2 + 0x28;
	w16(img, c3 + 0x00, 0x40);
	w16(img, c3 + 0x02, 1);
	w32(img, c3 + 0x08, DATA_PTR(0x410));
	w32(img, c3 + 0x18, DATA_PTR(0x610));
	w32(img, c3 + 0x20, DATA_PTR(0x2d0));
	w32(img, DATA_OFF + 0x610 + 0x04, DATA_PTR(0x999)); // wrong ctrl_va
	w32(img, DATA_OFF + 0x610 + 0x08, obj_info_va);
	w32(img, DATA_OFF + 0x610 + 0x18 + 0, TEXT_PTR(0x140));

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = "vb6_form_test.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb6 form");
	mu_assert_streq(bf->o->plugin->name, "vb6", "vb6 plugin");

	// Entry point selects Form_Load (proc_2), not proc_0
	const RzPVector *entries = rz_bin_object_get_entries(bf->o);
	mu_assert_eq(rz_pvector_len(entries), 1, "single entry");
	const RzBinAddr *entry = rz_pvector_at(entries, 0);
	mu_assert_eq(entry->vaddr, TEXT_PTR(proc_rel[2]), "entry0 is Form_Load");
	mu_assert_null(bf->o->plugin->binsym(bf, RZ_BIN_SPECIAL_SYMBOL_MAIN), "no fabricated Sub Main");

	// Renamed event symbols & preserved non-event proc_0
	const RzPVector *symbols = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(find_symbol(symbols, "Form1.Form_Load", false), "Form_Load");
	mu_assert_notnull(find_symbol(symbols, "Form1.Timer1_Timer", false), "Timer1_Timer");
	mu_assert_notnull(find_symbol(symbols, "Form1.Custom1_Event2", false), "Custom1_Event2");
	mu_assert_notnull(find_symbol(symbols, "Form1.proc_0", false), "non-event proc_0 preserved");

	// Verify Form_Initialize (slot 23) fallback when Form_Load (slot 6) is absent
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	w32(img, DATA_OFF + 0x500 + 0x18 + 6 * 4, 0);
	w32(img, DATA_OFF + 0x500 + 0x18 + 23 * 4, TEXT_PTR(0x140));
	buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb6 form_init");
	entries = rz_bin_object_get_entries(bf->o);
	entry = rz_pvector_at(entries, 0);
	mu_assert_eq(entry->vaddr, TEXT_PTR(proc_rel[2]), "entry0 falls back to Form_Initialize");
	mu_assert_notnull(find_symbol(rz_bin_object_get_symbols(bf->o), "Form1.Form_Initialize", false), "Form_Initialize");

	// Verify fallback to procedures[0] when neither Sub Main nor Form_Load/Initialize exist,
	// plus Class GUID, unknown OLB Data1, invalid event thunk bytes, and named public method.
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	w32(img, DATA_OFF + 0x500 + 0x18 + 23 * 4, 0);
	// Named method table for proc_0 ("PublicFoo")
	w32(img, DATA_OFF + 0x160 + 0x20, DATA_PTR(0x660));
	w32(img, DATA_OFF + 0x660, DATA_PTR(0x680));
	wstr(img, DATA_OFF + 0x680, "PublicFoo");
	// Switch ControlInfo[1] GUID to Class IID (slot 0 -> Initialize)
	const ut8 guid_class[16] = { 0x21, 0x3d, 0xfb, 0xfc, 0xfa, 0xa0, 0x68, 0x10, 0xa7, 0x38, 0x08, 0x00, 0x2b, 0x33, 0x71, 0xb5 };
	memcpy(img + DATA_OFF + 0x410, guid_class, 16);
	// Switch ControlInfo[2] GUID to unknown VB6.OLB Data1 (0x33ad4fff) and corrupt its event thunk
	const ut8 guid_unk_olb[16] = { 0xff, 0x4f, 0xad, 0x33, 0x99, 0x66, 0xcf, 0x11, 0xb7, 0x0c, 0x00, 0xaa, 0x00, 0x60, 0xd3, 0x93 };
	memcpy(img + DATA_OFF + 0x420, guid_unk_olb, 16);
	img[TEXT_OFF + 0x180] = 0x90; // invalid event thunk opcode
	buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb6 edge");
	entries = rz_bin_object_get_entries(bf->o);
	entry = rz_pvector_at(entries, 0);
	mu_assert_eq(entry->vaddr, TEXT_PTR(proc_rel[0]), "entry0 falls back to procedures[0]");
	symbols = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(find_symbol(symbols, "Form1.PublicFoo", false), "named method preserved");
	mu_assert_notnull(find_symbol(symbols, "Form1.Timer1_Initialize", false), "Class GUID slot 0");
	mu_assert_notnull(find_symbol(symbols, "Form1.proc_3", false), "corrupt event thunk skipped");

	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	free(img);
	mu_end;
}

static bool test_vb6_external_api_malformed(void) {
	ut8 *img = make_base_pe32(DATA_PTR(0x000), NULL);
	mu_assert_notnull(img, "alloc image");

	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 8176);
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080));
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x300));
	w32(img, DATA_OFF + 0x080 + 0x234, DATA_PTR(0x500));
	w32(img, DATA_OFF + 0x080 + 0x238, 4);

	w16(img, DATA_OFF + 0x300 + 0x2a, 1);
	w32(img, DATA_OFF + 0x300 + 0x30, DATA_PTR(0x360));
	w32(img, DATA_OFF + 0x360 + 0x00, DATA_PTR(0x3a0));
	w32(img, DATA_OFF + 0x360 + 0x1c, 1);
	w32(img, DATA_OFF + 0x360 + 0x28, 0x18001);
	w32(img, DATA_OFF + 0x3a0 + 0x04, DATA_PTR(0x300));
	w32(img, DATA_OFF + 0x3a0 + 0x18, DATA_PTR(0x360));
	w16(img, DATA_OFF + 0x3a0 + 0x20, 1);
	w32(img, DATA_OFF + 0x3a0 + 0x24, DATA_PTR(0x400));
	w16(img, DATA_OFF + 0x3a0 + 0x28, 2);
	w32(img, DATA_OFF + 0x3a0 + 0x34, DATA_PTR(0x420));

	// Bad ExternalTable stubs: bad DLL VA, control char in DLL, unterminated 256B name, bad func VA
	w32(img, DATA_OFF + 0x500 + 0, 7);
	w32(img, DATA_OFF + 0x500 + 4, DATA_PTR(0x530));
	w32(img, DATA_OFF + 0x500 + 8, 7);
	w32(img, DATA_OFF + 0x500 + 12, DATA_PTR(0x540));
	w32(img, DATA_OFF + 0x500 + 16, 7);
	w32(img, DATA_OFF + 0x500 + 20, DATA_PTR(0x550));
	w32(img, DATA_OFF + 0x500 + 24, 7);
	w32(img, DATA_OFF + 0x500 + 28, DATA_PTR(0x560));

	// [0] invalid DLL VA
	w32(img, DATA_OFF + 0x530, 0xdeadbeef);
	w32(img, DATA_OFF + 0x534, DATA_PTR(0x580));
	// [1] control char in DLL name
	img[DATA_OFF + 0x580] = 0x01;
	w32(img, DATA_OFF + 0x540, DATA_PTR(0x580));
	w32(img, DATA_OFF + 0x544, DATA_PTR(0x590));
	wstr(img, DATA_OFF + 0x590, "FuncOk");
	// [2] valid DLL, invalid func VA
	wstr(img, DATA_OFF + 0x5a0, "ok.dll");
	w32(img, DATA_OFF + 0x550, DATA_PTR(0x5a0));
	w32(img, DATA_OFF + 0x554, 0xdeadbeef);
	// [3] unterminated 256-byte DLL name
	memset(img + DATA_OFF + 0x600, 'A', 260);
	w32(img, DATA_OFF + 0x560, DATA_PTR(0x600));
	w32(img, DATA_OFF + 0x564, DATA_PTR(0x590));

	// Pool entry pointing to non-thunk code (exercises unknown callee branch in vb6_decode)
	w32(img, DATA_OFF + 0x420 + 0, TEXT_PTR(0x200));
	w32(img, DATA_OFF + 0x420 + 4, 0);
	img[TEXT_OFF + 0x200] = 0x90;

	const ut8 pcode[] = { 0x0a, 0x00, 0x00, 0x00, 0x00, 0x14 };
	write_pcode_proc(img, 0x40, pcode, sizeof(pcode), DATA_PTR(0x3a0));
	w32(img, DATA_OFF + 0x400, TEXT_PTR(0x40 + sizeof(pcode)));

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = "vb6_malformed.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb6 malformed");
	mu_assert_null(find_symbol(rz_bin_object_get_symbols(bf->o), "FuncOk", true), "malformed declares rejected");

	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_true(analysis && rz_analysis_use(analysis, "vb6"), "vb6 analysis");
	rz_bin_bind(bin, rz_analysis_get_bin_bind(analysis));
	RzAnalysisOp op;
	mu_assert_eq(rz_analysis_op(analysis, &op, TEXT_PTR(0x40), pcode, sizeof(pcode), 0), 5, "decode");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_UCALL, "unresolved call stays UCALL");
	rz_analysis_op_fini(&op);

	rz_analysis_free(analysis);
	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	free(img);
	mu_end;
}

static void write_native_event_thunk_long(ut8 *img, ut32 text_rel, ut32 adj, ut32 target_va) {
	ut32 o = TEXT_OFF + text_rel;
	ut32 thunk_va = TEXT_PTR(text_rel);
	img[o + 0] = 0x81;
	img[o + 1] = 0x6c;
	img[o + 2] = 0x24;
	img[o + 3] = 0x04;
	w32(img, o + 4, adj);
	img[o + 8] = 0xe9;
	w32(img, o + 9, target_va - (thunk_va + 13));
}

static void write_native_event_thunk_short(ut8 *img, ut32 text_rel, ut8 adj, ut32 target_va) {
	ut32 o = TEXT_OFF + text_rel;
	ut32 thunk_va = TEXT_PTR(text_rel);
	img[o + 0] = 0x83;
	img[o + 1] = 0x6c;
	img[o + 2] = 0x24;
	img[o + 3] = 0x04;
	img[o + 4] = adj;
	img[o + 5] = 0xe9;
	w32(img, o + 6, target_va - (thunk_va + 10));
}

static bool test_vb6_native_pe_metadata(void) {
	ut8 *img = make_base_pe32(DATA_PTR(0x000), NULL);
	mu_assert_notnull(img, "alloc image");

	// VBHeader at DATA+0x000 (native_code != 0 -> stays pe/x86)
	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 9782);
	ut32 sub_main_va = TEXT_PTR(0x40);
	w32(img, DATA_OFF + 0x02c, sub_main_va); // direct x86 Sub Main VA
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080)); // project_info

	// ProjectInfo at DATA+0x080 (native_code != 0)
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x300)); // object_table
	w32(img, DATA_OFF + 0x080 + 0x20, DATA_PTR(0x700)); // native_code != 0
	w32(img, DATA_OFF + 0x080 + 0x234, DATA_PTR(0x500)); // external_table
	w32(img, DATA_OFF + 0x080 + 0x238, 2); // external_count

	// ObjectTable at DATA+0x300
	w16(img, DATA_OFF + 0x300 + 0x2a, 1);
	w32(img, DATA_OFF + 0x300 + 0x30, DATA_PTR(0x360));
	w32(img, DATA_OFF + 0x300 + 0x40, DATA_PTR(0x480));

	// PublicObjectDescriptor at DATA+0x360 (Form1 with COM interface + OptionalObjectInfo)
	ut32 obj_info_va = DATA_PTR(0x3a0);
	w32(img, DATA_OFF + 0x360 + 0x00, obj_info_va);
	w32(img, DATA_OFF + 0x360 + 0x18, DATA_PTR(0x490)); // "Form1"
	w32(img, DATA_OFF + 0x360 + 0x28, 0x18083);

	// ObjectInfo at DATA+0x3a0 (size 0x38)
	w32(img, DATA_OFF + 0x3a0 + 0x04, DATA_PTR(0x300));
	w32(img, DATA_OFF + 0x3a0 + 0x18, DATA_PTR(0x360));

	// OptionalObjectInfo at DATA+0x3d8
	ut32 opt_off = DATA_OFF + 0x3d8;
	w32(img, opt_off + 0x20, 2); // Form, Timer1
	w32(img, opt_off + 0x24, DATA_PTR(0x600)); // ControlInfo[2]
	w16(img, opt_off + 0x28, 2); // method_link_count
	w32(img, opt_off + 0x30, DATA_PTR(0x460)); // method_link_table

	// Names
	wstr(img, DATA_OFF + 0x480, "NativeApp");
	wstr(img, DATA_OFF + 0x490, "Form1");
	wstr(img, DATA_OFF + 0x4a0, "Form");
	wstr(img, DATA_OFF + 0x4b0, "Timer1");
	wstr(img, DATA_OFF + 0x580, "kernel32.dll");
	wstr(img, DATA_OFF + 0x590, "LoadLibraryA");
	wstr(img, DATA_OFF + 0x5a0, "user32");
	wstr(img, DATA_OFF + 0x5b0, "CallWindowProcA");

	// ExternalTable (2 declares)
	w32(img, DATA_OFF + 0x500 + 0, 7);
	w32(img, DATA_OFF + 0x500 + 4, DATA_PTR(0x530));
	w32(img, DATA_OFF + 0x500 + 8, 7);
	w32(img, DATA_OFF + 0x500 + 12, DATA_PTR(0x540));

	w32(img, DATA_OFF + 0x530 + 0, DATA_PTR(0x580));
	w32(img, DATA_OFF + 0x530 + 4, DATA_PTR(0x590));
	w16(img, DATA_OFF + 0x530 + 10, 4);
	w32(img, DATA_OFF + 0x540 + 0, DATA_PTR(0x5a0));
	w32(img, DATA_OFF + 0x540 + 4, DATA_PTR(0x5b0));
	w16(img, DATA_OFF + 0x540 + 10, 4);

	// GUIDs at DATA+0x680
	const ut8 guid_form[16] = { 0x3a, 0x4f, 0xad, 0x33, 0x99, 0x66, 0xcf, 0x11, 0xb7, 0x0c, 0x00, 0xaa, 0x00, 0x60, 0xd3, 0x93 };
	const ut8 guid_timer[16] = { 0x2a, 0x4f, 0xad, 0x33, 0x99, 0x66, 0xcf, 0x11, 0xb7, 0x0c, 0x00, 0xaa, 0x00, 0x60, 0xd3, 0x93 };
	memcpy(img + DATA_OFF + 0x680, guid_form, 16);
	memcpy(img + DATA_OFF + 0x690, guid_timer, 16);

	// Native x86 functions & thunks in .text
	ut32 form_load_va = TEXT_PTR(0x80);
	ut32 timer_va = TEXT_PTR(0xa0);
	ut32 extra_method_va = TEXT_PTR(0xc0);
	img[TEXT_OFF + 0x40] = 0xc3; // Sub Main
	img[TEXT_OFF + 0x80] = 0xc3; // Form_Load
	img[TEXT_OFF + 0xa0] = 0xc3; // Timer1_Timer
	img[TEXT_OFF + 0xc0] = 0xc3; // method_1

	write_native_event_thunk_long(img, 0x100, 0x3b, form_load_va);
	write_native_event_thunk_short(img, 0x120, 0x3f, timer_va);
	// Method link entries: [0] -> Form_Load (duplicate, skipped), [1] -> extra_method_va
	img[TEXT_OFF + 0x140] = 0xe9;
	w32(img, TEXT_OFF + 0x141, form_load_va - (TEXT_PTR(0x140) + 5));
	img[TEXT_OFF + 0x150] = 0xe9;
	w32(img, TEXT_OFF + 0x151, extra_method_va - (TEXT_PTR(0x150) + 5));
	w32(img, DATA_OFF + 0x460 + 0, TEXT_PTR(0x140));
	w32(img, DATA_OFF + 0x460 + 4, TEXT_PTR(0x150));

	// Native DllFunctionCall thunks in .text
	ut32 thunk_loadlib = TEXT_PTR(0x180);
	ut32 thunk_cwp = TEXT_PTR(0x1a0);
	write_cached_dllfunc_thunk(img, 0x180, DATA_PTR(0x530));
	write_cached_dllfunc_thunk(img, 0x1a0, DATA_PTR(0x540));

	// ControlInfo[0] = Form (slot 6 -> Form_Load)
	ut32 c0 = DATA_OFF + 0x600;
	w16(img, c0 + 0x00, 0x40);
	w16(img, c0 + 0x02, 31);
	w32(img, c0 + 0x08, DATA_PTR(0x680));
	w32(img, c0 + 0x18, DATA_PTR(0x720));
	w32(img, c0 + 0x20, DATA_PTR(0x4a0));
	w32(img, DATA_OFF + 0x720 + 0x04, DATA_PTR(0x600));
	w32(img, DATA_OFF + 0x720 + 0x08, obj_info_va);
	w32(img, DATA_OFF + 0x720 + 0x18 + 6 * 4, TEXT_PTR(0x100));

	// ControlInfo[1] = Timer1 (slot 0 -> Timer1_Timer via short thunk)
	ut32 c1 = c0 + 0x28;
	w16(img, c1 + 0x00, 0x40);
	w16(img, c1 + 0x02, 1);
	w32(img, c1 + 0x08, DATA_PTR(0x690));
	w32(img, c1 + 0x18, DATA_PTR(0x7c0));
	w32(img, c1 + 0x20, DATA_PTR(0x4b0));
	w32(img, DATA_OFF + 0x7c0 + 0x04, DATA_PTR(0x628));
	w32(img, DATA_OFF + 0x7c0 + 0x08, obj_info_va);
	w32(img, DATA_OFF + 0x7c0 + 0x18 + 0, TEXT_PTR(0x120));

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = "vb6_native_test.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open native vb6");
	mu_assert_streq(bf->o->plugin->name, "pe", "native VB6 stays pe");
	const RzBinInfo *info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "bin info");
	mu_assert_streq(info->arch, "x86", "native VB6 stays x86");

	// main resolves to native Sub Main
	RzBinAddr *main_sym = bf->o->plugin->binsym(bf, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	mu_assert_notnull(main_sym, "native main");
	mu_assert_eq(main_sym->vaddr, sub_main_va, "native Sub Main VA");
	free(main_sym);

	// Imports include Declare Win32 APIs
	const RzPVector *imports = rz_bin_object_get_imports(bf->o);
	mu_assert_true(has_import(imports, "kernel32.dll", "LoadLibraryA", NULL), "native LoadLibraryA import");
	mu_assert_true(has_import(imports, "user32", "CallWindowProcA", NULL), "native CallWindowProcA import");

	// Symbols include native Main, event handlers, method link, and DllFunctionCall thunks
	const RzPVector *symbols = rz_bin_object_get_symbols(bf->o);
	const RzBinSymbol *s_main = find_symbol(symbols, "NativeApp.Main", false);
	mu_assert_notnull(s_main, "NativeApp.Main");
	mu_assert_eq(s_main->vaddr, sub_main_va, "NativeApp.Main VA");
	const RzBinSymbol *s_load = find_symbol(symbols, "Form1.Form_Load", false);
	mu_assert_notnull(s_load, "Form1.Form_Load");
	mu_assert_eq(s_load->vaddr, form_load_va, "Form_Load VA");
	const RzBinSymbol *s_timer = find_symbol(symbols, "Form1.Timer1_Timer", false);
	mu_assert_notnull(s_timer, "Form1.Timer1_Timer");
	mu_assert_eq(s_timer->vaddr, timer_va, "Timer1_Timer VA");
	const RzBinSymbol *s_meth = find_symbol(symbols, "Form1.method_1", false);
	mu_assert_notnull(s_meth, "Form1.method_1");
	mu_assert_eq(s_meth->vaddr, extra_method_va, "method_1 VA");
	const RzBinSymbol *s_ll = find_symbol(symbols, "LoadLibraryA", true);
	mu_assert_notnull(s_ll, "native LoadLibraryA thunk symbol");
	mu_assert_eq(s_ll->vaddr, thunk_loadlib, "LoadLibraryA thunk VA");
	const RzBinSymbol *s_cwp = find_symbol(symbols, "CallWindowProcA", true);
	mu_assert_notnull(s_cwp, "native CallWindowProcA thunk symbol");
	mu_assert_eq(s_cwp->vaddr, thunk_cwp, "CallWindowProcA thunk VA");

	// Classes expose Form1 with its native methods
	const RzPVector *classes = rz_bin_object_get_classes(bf->o);
	mu_assert_notnull(classes, "native classes");
	mu_assert_eq(rz_pvector_len(classes), 1, "Form1 class");
	const RzBinClass *klass = rz_pvector_at(classes, 0);
	mu_assert_streq(klass->name, "Form1", "Form1 class name");
	mu_assert_eq(rz_list_length(klass->methods), 3, "Form_Load + Timer1_Timer + method_1");

	// iH exposes VB6 map with Mode: native
	RzStructuredData *sd = bf->o->plugin->bin_structure(bf);
	mu_assert_notnull(sd, "bin_structure");
	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(yaml, "yaml");
	mu_assert_notnull(strstr(yaml, "Mode: \"native\""), "native mode");
	mu_assert_notnull(strstr(yaml, "Declares: 2"), "native declares");
	free(yaml);
	rz_structured_data_free(sd);

	// Form-only native app (sub_main == 0) with CNT_CODE-only .text (no MEM_EXECUTE flag)
	// still resolves main to Form_Load and locates DllFunctionCall thunks.
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	w32(img, DATA_OFF + 0x02c, 0);
	w32(img, 0x178 + 36, 0xd8000020);
	buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open native form-only");
	main_sym = bf->o->plugin->binsym(bf, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	mu_assert_notnull(main_sym, "native Form_Load main");
	mu_assert_eq(main_sym->vaddr, form_load_va, "Form_Load VA as main");
	free(main_sym);
	mu_assert_notnull(find_symbol(rz_bin_object_get_symbols(bf->o), "LoadLibraryA", true),
		"CNT_CODE-only section still resolves LoadLibraryA thunk");

	// Negative test: plain PE32 (corrupted VB5! magic) loads cleanly without VB6 metadata
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	memset(img + DATA_OFF + 0x000, 0, 4);
	buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open plain PE32");
	mu_assert_streq(bf->o->plugin->name, "pe", "plain PE32");
	mu_assert_null(find_symbol(rz_bin_object_get_symbols(bf->o), "Form1.Form_Load", false), "no VB6 symbols on plain PE");
	sd = bf->o->plugin->bin_structure(bf);
	yaml = rz_structured_data_to_yaml(sd);
	mu_assert_null(strstr(yaml, "VB6:"), "no VB6 header on plain PE");
	free(yaml);
	rz_structured_data_free(sd);

	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	free(img);
	mu_end;
}

static void write_bstr_ascii(ut8 *img, ut32 data_rel, const char *s) {
	ut32 len = (ut32)strlen(s);
	w32(img, DATA_OFF + data_rel - 4, len * 2);
	for (ut32 i = 0; i < len; i++) {
		w16(img, DATA_OFF + data_rel + i * 2, (ut8)s[i]);
	}
	w16(img, DATA_OFF + data_rel + len * 2, 0);
}

static bool has_string(const RzPVector *strings, const char *needle) {
	if (!strings) {
		return false;
	}
	void **it;
	rz_pvector_foreach (strings, it) {
		const RzBinString *s = *it;
		if (s->string && RZ_STR_EQ(s->string, needle)) {
			return true;
		}
	}
	return false;
}

static bool test_vb6_bos_aa_and_multiline_bstr(void) {
	ut8 *img = make_base_pe32(DATA_PTR(0x000), NULL);
	mu_assert_notnull(img, "alloc image");

	// VBHeader at DATA+0x000
	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 8176);
	w32(img, DATA_OFF + 0x02c, TEXT_PTR(0x20)); // sub_main thunk
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080)); // project_info

	// ProjectInfo at DATA+0x080 (P-code)
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x300));
	w32(img, DATA_OFF + 0x080 + 0x20, 0);

	// ObjectTable at DATA+0x300
	w16(img, DATA_OFF + 0x300 + 0x2a, 1);
	w32(img, DATA_OFF + 0x300 + 0x30, DATA_PTR(0x360));
	w32(img, DATA_OFF + 0x300 + 0x40, DATA_PTR(0x480));

	// PublicObjectDescriptor at DATA+0x360
	w32(img, DATA_OFF + 0x360 + 0x00, DATA_PTR(0x3a0));
	w32(img, DATA_OFF + 0x360 + 0x18, DATA_PTR(0x490));
	w32(img, DATA_OFF + 0x360 + 0x1c, 1);
	w32(img, DATA_OFF + 0x360 + 0x28, 0x18001);

	// ObjectInfo at DATA+0x3a0
	w32(img, DATA_OFF + 0x3a0 + 0x04, DATA_PTR(0x300));
	w32(img, DATA_OFF + 0x3a0 + 0x18, DATA_PTR(0x360));
	w16(img, DATA_OFF + 0x3a0 + 0x20, 1);
	w32(img, DATA_OFF + 0x3a0 + 0x24, DATA_PTR(0x400));
	w16(img, DATA_OFF + 0x3a0 + 0x28, 2); // 2 constant pool BSTRs
	w32(img, DATA_OFF + 0x3a0 + 0x34, DATA_PTR(0x420));

	wstr(img, DATA_OFF + 0x480, "BosTest");
	wstr(img, DATA_OFF + 0x490, "Module1");

	// Multi-line BSTR with \r, \n, \t (accepted) and control-char BSTR (rejected)
	write_bstr_ascii(img, 0x504, "line1\r\nline2\tcol");
	write_bstr_ascii(img, 0x544, "bad\x01str");
	w32(img, DATA_OFF + 0x420 + 0, DATA_PTR(0x504));
	w32(img, DATA_OFF + 0x420 + 4, DATA_PTR(0x544));

	// Sub Main starts with LargeBos (0x00 0x04), followed by LitStr pool[0], LargeBos, ExitProc
	const ut8 pcode[] = {
		0x00,
		0x04, // LargeBos 0x4
		0x1b,
		0x00,
		0x00, // LitStr pool[0x0]
		0x02,
		0x08, // LargeBos 0x8
		0x14, // ExitProc
	};
	ut32 proc_va = TEXT_PTR(0x40);
	ut32 proc_dsc_va = proc_va + sizeof(pcode);
	write_pcode_proc(img, 0x40, pcode, sizeof(pcode), DATA_PTR(0x3a0));
	w32(img, DATA_OFF + 0x400, proc_dsc_va);

	// Sub Main thunk at .text+0x20: `mov edx, proc_dsc_va; mov ecx, ...; jmp ...`
	img[TEXT_OFF + 0x20] = 0xba;
	w32(img, TEXT_OFF + 0x21, proc_dsc_va);
	img[TEXT_OFF + 0x25] = 0xb9;
	w32(img, TEXT_OFF + 0x26, 0);
	img[TEXT_OFF + 0x2a] = 0xe9;
	w32(img, TEXT_OFF + 0x2b, 0);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x1000", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc");
	mu_assert_eq(rz_io_fd_write_at(core->io, cf->fd, 0, img, IMG_SIZE), IMG_SIZE, "write image");
	mu_assert_true(rz_core_bin_load(core, NULL, UT64_MAX), "load vb6");

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "cur bf");
	mu_assert_streq(bf->o->plugin->name, "vb6", "vb6 plugin");

	// Multi-line BSTR preserved, control-char BSTR still rejected
	const RzPVector *strings = rz_bin_object_get_strings(bf->o);
	mu_assert_true(has_string(strings, "line1\r\nline2\tcol"), "multi-line BSTR preserved");
	mu_assert_false(has_string(strings, "bad\x01str"), "control-char BSTR rejected");

	// aa with default analysis.nopskip=true must keep full function at proc_va
	mu_assert_true(rz_analysis_get_options(core->analysis)->nopskip, "nopskip enabled by default");
	rz_core_analysis_all(core);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, proc_va);
	mu_assert_notnull(fcn, "function stays at LargeBos entry");
	mu_assert_eq(rz_analysis_function_linear_size(fcn), sizeof(pcode), "function not truncated to 2 bytes");
	mu_assert_eq(rz_analysis_function_list_size(core->analysis), 1, "function not split into separate fcn.*");

	rz_core_free(core);
	free(img);
	mu_end;
}

static bool test_vb6_dll_custom_dllmain(void) {
	ut8 *img = make_base_pe32(DATA_PTR(0x000), NULL);
	mu_assert_notnull(img, "alloc image");

	// Mark PE as DLL with custom/patched DllMain (push ebp; mov ebp, esp; xor eax, eax; ret 0xc)
	w16(img, 0x96, 0x2102); // PE_IMAGE_FILE_DLL | Executable | 32-bit
	const ut8 custom_dllmain[] = { 0x55, 0x8b, 0xec, 0x33, 0xc0, 0xc2, 0x0c, 0x00 };
	memcpy(img + TEXT_OFF + 0x00, custom_dllmain, sizeof(custom_dllmain));

	// Export directory at DATA+0x700 -> 1 export pointing to COM export stub at .text+0x10
	w32(img, 0x98 + 0x60 + 0, DATA_RVA + 0x700); // Export Directory RVA
	w32(img, 0x98 + 0x60 + 4, 40); // Size
	w32(img, DATA_OFF + 0x700 + 20, 1); // NumberOfFunctions
	w32(img, DATA_OFF + 0x700 + 28, DATA_RVA + 0x740); // AddressOfFunctions
	w32(img, DATA_OFF + 0x740, TEXT_RVA + 0x10); // Export[0] RVA

	// COM export stub at .text+0x10: pop eax; push <VBHeader>; push eax; jmp rel32
	img[TEXT_OFF + 0x10] = 0x58;
	img[TEXT_OFF + 0x11] = 0x68;
	w32(img, TEXT_OFF + 0x12, DATA_PTR(0x000));
	img[TEXT_OFF + 0x16] = 0x50;
	img[TEXT_OFF + 0x17] = 0xe9;
	w32(img, TEXT_OFF + 0x18, 0);

	// VBHeader + ProjectInfo + ObjectTable + 1 P-code procedure
	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 8176);
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080));
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x300));
	w32(img, DATA_OFF + 0x080 + 0x20, 0); // P-code
	w16(img, DATA_OFF + 0x300 + 0x2a, 1);
	w32(img, DATA_OFF + 0x300 + 0x30, DATA_PTR(0x360));
	w32(img, DATA_OFF + 0x300 + 0x40, DATA_PTR(0x480));
	w32(img, DATA_OFF + 0x360 + 0x00, DATA_PTR(0x3a0));
	w32(img, DATA_OFF + 0x360 + 0x18, DATA_PTR(0x490));
	w32(img, DATA_OFF + 0x360 + 0x1c, 1);
	w32(img, DATA_OFF + 0x360 + 0x28, 0x18003); // COM class
	w32(img, DATA_OFF + 0x3a0 + 0x04, DATA_PTR(0x300));
	w32(img, DATA_OFF + 0x3a0 + 0x18, DATA_PTR(0x360));
	w16(img, DATA_OFF + 0x3a0 + 0x20, 1);
	w32(img, DATA_OFF + 0x3a0 + 0x24, DATA_PTR(0x400));
	wstr(img, DATA_OFF + 0x480, "CustomDll");
	wstr(img, DATA_OFF + 0x490, "Class1");

	const ut8 pcode[] = { 0x13 }; // ExitProcHresult
	write_pcode_proc(img, 0x40, pcode, sizeof(pcode), DATA_PTR(0x3a0));
	w32(img, DATA_OFF + 0x400, TEXT_PTR(0x40) + sizeof(pcode));

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = "custom_dllmain.ocx";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open P-code DLL with custom DllMain");
	mu_assert_streq(bf->o->plugin->name, "vb6", "P-code DLL detected via COM export fallback");

	// Native-compiled DLL with custom DllMain also exposes VB6 metadata under pe
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	w32(img, DATA_OFF + 0x080 + 0x20, DATA_PTR(0x600)); // native_code != 0
	buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open native DLL with custom DllMain");
	mu_assert_streq(bf->o->plugin->name, "pe", "native DLL stays pe");
	RzStructuredData *sd = bf->o->plugin->bin_structure(bf);
	mu_assert_notnull(sd, "native DLL bin_structure");
	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(yaml, "yaml");
	mu_assert_notnull(strstr(yaml, "ProjectName: \"CustomDll\""), "native DLL VB6 metadata loaded");
	free(yaml);
	rz_structured_data_free(sd);

	// Negative test: non-VB6 DLL (no VB5! magic) with custom DllMain stays plain pe without VB6 metadata
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	memset(img + DATA_OFF + 0x000, 0, 4);
	buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open plain DLL");
	mu_assert_streq(bf->o->plugin->name, "pe", "plain DLL stays pe");
	sd = bf->o->plugin->bin_structure(bf);
	yaml = rz_structured_data_to_yaml(sd);
	mu_assert_null(strstr(yaml, "VB6:"), "no VB6 header on plain DLL");
	free(yaml);
	rz_structured_data_free(sd);

	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	free(img);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_vb6_pcode_external_apis);
	mu_run_test(test_vb6_pcode_controls_and_events);
	mu_run_test(test_vb6_external_api_malformed);
	mu_run_test(test_vb6_native_pe_metadata);
	mu_run_test(test_vb6_bos_aa_and_multiline_bstr);
	mu_run_test(test_vb6_dll_custom_dllmain);
	return tests_passed != tests_run;
}

mu_main(all_tests)
