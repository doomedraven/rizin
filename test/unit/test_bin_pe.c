// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_endian.h>
#include <rz_util.h>
#include "minunit.h"

#define PE_TEST_IMG_SIZE   0x800
#define PE_TEST_LFANEW     0x80
#define PE_TEST_TEXT_PADDR 0x400
#define PE_TEST_IDATA_OFF  0x600
#define PE_TEST_BASE32     0x00400000U
#define PE_TEST_BASE64     0x0000000140000000ULL

typedef struct {
	const char *name;
	ut32 vsize;
	ut32 vaddr;
	ut32 rsize;
	ut32 paddr;
	ut32 chars;
} PeTestSection;

static void write_section_header(ut8 *raw, size_t off, const PeTestSection *sec) {
	memset(raw + off, 0, 40);
	memcpy(raw + off, sec->name, RZ_MIN(strlen(sec->name), 8));
	rz_write_le32(raw + off + 8, sec->vsize);
	rz_write_le32(raw + off + 12, sec->vaddr);
	rz_write_le32(raw + off + 16, sec->rsize);
	rz_write_le32(raw + off + 20, sec->paddr);
	rz_write_le32(raw + off + 36, sec->chars);
}

static void write_import_section(ut8 *raw, size_t paddr, ut32 idata_rva, bool is_pe64) {
	const ut32 ilt_rva = idata_rva + 0x40;
	const ut32 iat_rva = idata_rva + 0x60;
	const ut32 dll_rva = idata_rva + 0x80;
	const ut32 hint_rva = idata_rva + 0xa0;

	// IMAGE_IMPORT_DESCRIPTOR[0]
	rz_write_le32(raw + paddr + 0x00, ilt_rva); // OriginalFirstThunk
	rz_write_le32(raw + paddr + 0x0c, dll_rva); // Name
	rz_write_le32(raw + paddr + 0x10, iat_rva); // FirstThunk
	// IMAGE_IMPORT_DESCRIPTOR[1] is zeroed (terminator).

	if (is_pe64) {
		rz_write_le64(raw + paddr + 0x40, hint_rva);
		rz_write_le64(raw + paddr + 0x60, hint_rva);
	} else {
		rz_write_le32(raw + paddr + 0x40, hint_rva);
		rz_write_le32(raw + paddr + 0x60, hint_rva);
	}
	memcpy(raw + paddr + 0x80, "testlib.dll", 12);
	rz_write_le16(raw + paddr + 0xa0, 0);
	memcpy(raw + paddr + 0xa2, "TestImportFunc", 15);
}

static void build_synthetic_pe(ut8 *raw, bool is_pe64, ut32 ep_rva, ut32 import_rva,
	const PeTestSection *secs, size_t nsec) {
	memset(raw, 0, PE_TEST_IMG_SIZE);
	raw[0] = 'M';
	raw[1] = 'Z';
	rz_write_le32(raw + 0x3c, PE_TEST_LFANEW);

	const size_t nt = PE_TEST_LFANEW;
	raw[nt + 0] = 'P';
	raw[nt + 1] = 'E';
	const ut16 opt_size = is_pe64 ? 0xf0 : 0xe0;
	rz_write_le16(raw + nt + 4, is_pe64 ? 0x8664 : 0x014c); // Machine
	rz_write_le16(raw + nt + 6, (ut16)nsec); // NumberOfSections
	rz_write_le16(raw + nt + 20, opt_size); // SizeOfOptionalHeader
	rz_write_le16(raw + nt + 22, is_pe64 ? 0x0022 : 0x0102); // Characteristics

	const size_t opt = nt + 24;
	rz_write_le16(raw + opt + 0x00, is_pe64 ? 0x020b : 0x010b); // Magic
	rz_write_le32(raw + opt + 0x10, ep_rva); // AddressOfEntryPoint
	if (is_pe64) {
		rz_write_le64(raw + opt + 0x18, PE_TEST_BASE64); // ImageBase
	} else {
		rz_write_le32(raw + opt + 0x1c, PE_TEST_BASE32); // ImageBase
	}
	rz_write_le32(raw + opt + 0x20, 0x1000); // SectionAlignment
	rz_write_le32(raw + opt + 0x24, 0x200); // FileAlignment
	rz_write_le32(raw + opt + 0x38, 0x30000); // SizeOfImage
	rz_write_le32(raw + opt + 0x3c, 0x400); // SizeOfHeaders
	const size_t dd_off = opt + (is_pe64 ? 0x70 : 0x60);
	rz_write_le32(raw + dd_off - 4, 16); // NumberOfRvaAndSizes
	if (import_rva) {
		rz_write_le32(raw + dd_off + 8, import_rva); // IMPORT VirtualAddress
		rz_write_le32(raw + dd_off + 12, 0x28); // IMPORT Size
	}

	const size_t shdr = opt + opt_size;
	for (size_t i = 0; i < nsec; i++) {
		write_section_header(raw, shdr + i * 40, &secs[i]);
	}
	raw[PE_TEST_TEXT_PADDR] = 0xc3; // ret
	if (import_rva) {
		write_import_section(raw, PE_TEST_IDATA_OFF, import_rva, is_pe64);
	}
}

static bool assert_single_import(const ut8 *raw, ut64 expected_ep_paddr, const char *ctx) {
	RzBuffer *buf = rz_buf_new_with_bytes(raw, PE_TEST_IMG_SIZE);
	mu_assert_notnull(buf, ctx);
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, ctx);
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "synthetic.pe";

	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, ctx);
	mu_assert_notnull(bf->o, ctx);

	const RzPVector *entries = rz_bin_object_get_entries(bf->o);
	mu_assert_notnull(entries, ctx);
	mu_assert_eq(rz_pvector_len(entries), 1, ctx);
	const RzBinAddr *ep = rz_pvector_at(entries, 0);
	mu_assert_eq(ep->paddr, expected_ep_paddr, ctx);

	const RzPVector *libs = rz_bin_object_get_libs(bf->o);
	mu_assert_notnull(libs, ctx);
	mu_assert_eq(rz_pvector_len(libs), 1, ctx);
	mu_assert_streq((const char *)rz_pvector_at(libs, 0), "testlib.dll", ctx);

	const RzPVector *imports = rz_bin_object_get_imports(bf->o);
	mu_assert_notnull(imports, ctx);
	mu_assert_eq(rz_pvector_len(imports), 1, ctx);
	const RzBinImport *imp = rz_pvector_at(imports, 0);
	mu_assert_streq(imp->name, "TestImportFunc", ctx);
	mu_assert_streq(imp->libname, "testlib.dll", ctx);

	rz_bin_free(bin);
	rz_buf_free(buf);
	return true;
}

bool test_pe32_rva_to_paddr_overlapping_vsize(void) {
	// .text has an inflated VirtualSize covering .idata; raw bounds must win.
	const PeTestSection secs[] = {
		{ ".text", 0x187e914, 0x1000, 0x200, PE_TEST_TEXT_PADDR, 0x60000020 },
		{ ".idata", 0x200, 0x22000, 0x200, PE_TEST_IDATA_OFF, 0x40000040 },
	};
	ut8 raw[PE_TEST_IMG_SIZE];
	build_synthetic_pe(raw, false, 0x1000, 0x22000, secs, RZ_ARRAY_SIZE(secs));
	mu_assert_true(assert_single_import(raw, PE_TEST_TEXT_PADDR, "pe32 overlapping vsize"),
		"pe32 overlapping vsize");
	mu_end;
}

bool test_pe32_rva_to_paddr_high_bit_vsize(void) {
	// VirtualSize >= 0x80000000 used to turn negative when stored in signed int.
	const PeTestSection secs[] = {
		{ ".text", 0x80010000U, 0x1000, 0x200, PE_TEST_TEXT_PADDR, 0x60000020 },
		{ ".idata", 0x200, 0x2000, 0x200, PE_TEST_IDATA_OFF, 0x40000040 },
	};
	ut8 raw[PE_TEST_IMG_SIZE];
	build_synthetic_pe(raw, false, 0x1000, 0x2000, secs, RZ_ARRAY_SIZE(secs));
	mu_assert_true(assert_single_import(raw, PE_TEST_TEXT_PADDR, "pe32 high-bit vsize"),
		"pe32 high-bit vsize");
	mu_end;
}

bool test_pe32_rva_to_paddr_huge_raw_size_clamped_by_vsize(void) {
	// Huge SizeOfRawData on .text must be clamped to VirtualSize so .idata is not shadowed.
	const PeTestSection secs[] = {
		{ ".text", 0x1000, 0x1000, 0x100000, PE_TEST_TEXT_PADDR, 0x60000020 },
		{ ".idata", 0x200, 0x2000, 0x200, PE_TEST_IDATA_OFF, 0x40000040 },
	};
	ut8 raw[PE_TEST_IMG_SIZE];
	build_synthetic_pe(raw, false, 0x1000, 0x2000, secs, RZ_ARRAY_SIZE(secs));
	mu_assert_true(assert_single_import(raw, PE_TEST_TEXT_PADDR, "pe32 huge raw size"),
		"pe32 huge raw size");
	mu_end;
}

bool test_pe32_rva_to_paddr_unbacked_bss_fallback_and_wrap(void) {
	// Pass 2 still maps unbacked BSS RVAs when no raw-backed section matches.
	const PeTestSection bss_secs[] = {
		{ ".text", 0x1000, 0x1000, 0x200, PE_TEST_TEXT_PADDR, 0x60000020 },
		{ ".bss", 0x1000, 0x3000, 0, PE_TEST_TEXT_PADDR, 0xc0000080 },
	};
	ut8 raw[PE_TEST_IMG_SIZE];
	build_synthetic_pe(raw, false, 0x3020, 0, bss_secs, RZ_ARRAY_SIZE(bss_secs));

	RzBuffer *buf = rz_buf_new_with_bytes(raw, PE_TEST_IMG_SIZE);
	mu_assert_notnull(buf, "bss buf");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "bss bin");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "synthetic_bss.pe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "bss open");
	mu_assert_notnull(bf->o, "bss obj");
	const RzPVector *entries = rz_bin_object_get_entries(bf->o);
	mu_assert_notnull(entries, "bss entries");
	mu_assert_eq(rz_pvector_len(entries), 1, "bss entry count");
	const RzBinAddr *ep = rz_pvector_at(entries, 0);
	mu_assert_eq(ep->paddr, PE_TEST_TEXT_PADDR + 0x20, "unbacked bss rva maps via pass 2");
	rz_bin_free(bin);
	rz_buf_free(buf);

	// Unbacked section whose paddr + off wraps ut32 must not wrap into the file.
	const PeTestSection wrap_secs[] = {
		{ ".text", 0x1000, 0x1000, 0x200, PE_TEST_TEXT_PADDR, 0x60000020 },
		{ ".wrap", 0x2000, 0x3000, 0, 0xfffff000U, 0xc0000080 },
	};
	build_synthetic_pe(raw, false, 0x4410, 0, wrap_secs, RZ_ARRAY_SIZE(wrap_secs));
	buf = rz_buf_new_with_bytes(raw, PE_TEST_IMG_SIZE);
	mu_assert_notnull(buf, "wrap buf");
	bin = rz_bin_new();
	mu_assert_notnull(bin, "wrap bin");
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "synthetic_wrap.pe";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "wrap open");
	mu_assert_notnull(bf->o, "wrap obj");
	entries = rz_bin_object_get_entries(bf->o);
	mu_assert_notnull(entries, "wrap entries");
	mu_assert_eq(rz_pvector_len(entries), 1, "wrap entry count");
	ep = rz_pvector_at(entries, 0);
	// Wrap would have yielded 0x410 (< file size); skipping it falls back to .text paddr.
	mu_assert_eq(ep->paddr, PE_TEST_TEXT_PADDR, "wrapped paddr rejected");
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

bool test_pe64_rva_to_paddr_overlapping_and_high_bit_vsize(void) {
	// Exercise Pe64_bin_pe_rva_to_paddr with both overlapping and >= 0x80000000 VirtualSize.
	const PeTestSection secs[] = {
		{ ".text", 0x80020000U, 0x1000, 0x200, PE_TEST_TEXT_PADDR, 0x60000020 },
		{ ".idata", 0x200, 0x22000, 0x200, PE_TEST_IDATA_OFF, 0x40000040 },
		{ ".bss", 0x1000, 0x25000, 0, PE_TEST_TEXT_PADDR, 0xc0000080 },
	};
	ut8 raw[PE_TEST_IMG_SIZE];
	build_synthetic_pe(raw, true, 0x1000, 0x22000, secs, RZ_ARRAY_SIZE(secs));
	mu_assert_true(assert_single_import(raw, PE_TEST_TEXT_PADDR, "pe64 overlapping + high-bit vsize"),
		"pe64 overlapping + high-bit vsize");

	// Also exercise PE64 Pass 2 fallback via unbacked .bss entrypoint.
	const PeTestSection bss_secs[] = {
		{ ".text", 0x1000, 0x1000, 0x200, PE_TEST_TEXT_PADDR, 0x60000020 },
		{ ".idata", 0x200, 0x2000, 0x200, PE_TEST_IDATA_OFF, 0x40000040 },
		{ ".bss", 0x1000, 0x3000, 0, PE_TEST_TEXT_PADDR, 0xc0000080 },
	};
	build_synthetic_pe(raw, true, 0x3020, 0x2000, bss_secs, RZ_ARRAY_SIZE(bss_secs));
	mu_assert_true(assert_single_import(raw, PE_TEST_TEXT_PADDR + 0x20, "pe64 bss fallback"),
		"pe64 bss fallback");
	mu_end;
}

bool test_pe_rva_to_paddr_normal_sections(void) {
	// Baseline non-overlapping PE32 and PE64 images remain unaffected.
	const PeTestSection secs[] = {
		{ ".text", 0x200, 0x1000, 0x200, PE_TEST_TEXT_PADDR, 0x60000020 },
		{ ".idata", 0x200, 0x2000, 0x200, PE_TEST_IDATA_OFF, 0x40000040 },
	};
	ut8 raw[PE_TEST_IMG_SIZE];
	build_synthetic_pe(raw, false, 0x1000, 0x2000, secs, RZ_ARRAY_SIZE(secs));
	mu_assert_true(assert_single_import(raw, PE_TEST_TEXT_PADDR, "normal pe32"), "normal pe32");

	build_synthetic_pe(raw, true, 0x1000, 0x2000, secs, RZ_ARRAY_SIZE(secs));
	mu_assert_true(assert_single_import(raw, PE_TEST_TEXT_PADDR, "normal pe64"), "normal pe64");
	mu_end;
}

bool test_pe32_rva_to_paddr_out_of_file_raw_bounds(void) {
	// Sections with empty span, PointerToRawData >= file size, or raw data truncated by EOF
	// must not match Pass 1 and shadow a later valid raw-backed section.
	const PeTestSection secs[] = {
		{ ".empty", 0, 0x1000, 0, 0, 0x40000040 },
		{ ".oob", 0x3000, 0x1000, 0x3000, PE_TEST_IMG_SIZE, 0x40000040 },
		{ ".text", 0x2000, 0x1000, 0x2000, PE_TEST_TEXT_PADDR, 0x60000020 },
		{ ".idata", 0x200, 0x1500, 0x200, PE_TEST_IDATA_OFF, 0x40000040 },
	};
	ut8 raw[PE_TEST_IMG_SIZE];
	build_synthetic_pe(raw, false, 0x1000, 0x1500, secs, RZ_ARRAY_SIZE(secs));
	mu_assert_true(assert_single_import(raw, PE_TEST_TEXT_PADDR, "pe32 out-of-file raw bounds"),
		"pe32 out-of-file raw bounds");
	mu_end;
}

bool all_tests(void) {
	mu_run_test(test_pe32_rva_to_paddr_overlapping_vsize);
	mu_run_test(test_pe32_rva_to_paddr_high_bit_vsize);
	mu_run_test(test_pe32_rva_to_paddr_huge_raw_size_clamped_by_vsize);
	mu_run_test(test_pe32_rva_to_paddr_unbacked_bss_fallback_and_wrap);
	mu_run_test(test_pe32_rva_to_paddr_out_of_file_raw_bounds);
	mu_run_test(test_pe64_rva_to_paddr_overlapping_and_high_bit_vsize);
	mu_run_test(test_pe_rva_to_paddr_normal_sections);
	return tests_passed != tests_run;
}

mu_main(all_tests)
