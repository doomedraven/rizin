// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_bin.h>
#include <rz_core.h>
#include <rz_analysis.h>
#include "../../librz/bin/format/pe/pemixed.h"
#include "../unit/minunit.h"

bool test_rz_bin(void) {
	RzBin *bin = rz_bin_new();
	const char *default_algos[] = { "md5", "sha1", "sha256", "crc32", "entropy" };
	bin->default_hashes = rz_list_new_from_array((const void **)default_algos, RZ_ARRAY_SIZE(default_algos));
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	RzBinFile *bf = rz_bin_open(bin, "bins/elf/ioli/crackme0x00", &opt);
	mu_assert_notnull(bf, "crackme0x00 binary could not be opened");
	mu_assert_notnull(bf->o, "bin object");

	RzBinObject *obj = rz_bin_cur_object(bin);

	RzPVector *sections = rz_bin_object_get_sections(obj);
	mu_assert_eq(rz_pvector_len(sections), 29, "rz_bin_object_get_sections");
	rz_pvector_free(sections);

	RzPVector *segments = rz_bin_object_get_segments(obj);
	mu_assert_eq(rz_pvector_len(segments), 10, "rz_bin_object_get_segments");
	rz_pvector_free(segments);

	const RzPVector *entries = rz_bin_object_get_entries(obj);
	mu_assert_eq(rz_pvector_len(entries), 1, "rz_bin_object_get_entries");
	RzBinAddr *entry = (RzBinAddr *)rz_pvector_at(entries, 0);
	mu_assert_eq(entry->vaddr, 0x8048360, "entry virtual address");
	mu_assert_eq(entry->paddr, 0x360, "entry file offset");

	const RzPVector *imports = rz_bin_object_get_imports(obj);
	mu_assert_eq(rz_pvector_len(imports), 5, "rz_bin_object_get_imports");
	const char *import_names[] = { "__libc_start_main", "printf", "scanf", "strcmp", "__gmon_start__" };
	bool has_import_names[sizeof(import_names)] = { 0 };
	RzBinImport *import;
	void **it;
	void **vec_it;
	rz_pvector_foreach (imports, vec_it) {
		import = *vec_it;
		for (int i = 0; i < RZ_ARRAY_SIZE(import_names); ++i) {
			if (!strcmp(import->name, import_names[i])) {
				has_import_names[i] = true;
				break;
			}
		}
	}
	for (int i = 0; i < RZ_ARRAY_SIZE(import_names); ++i) {
		mu_assert_true(has_import_names[i], "Import name was not found");
	}

	const RzPVector *strings = rz_bin_object_get_strings(obj);
	mu_assert_eq(rz_pvector_len(strings), 13, "rz_bin_object_get_strings");
	const char *exp_strings[] = {
		// .dynstr is mapped (SHF_ALLOC) so its strings are now reported
		"__gmon_start__",
		"libc.so.6",
		"printf",
		"strcmp",
		"scanf",
		"_IO_stdin_used",
		"__libc_start_main",
		"GLIBC_2.0",
		"IOLI Crackme Level 0x00\n",
		"Password: ",
		// "%s", // This is not automatically recognized because too short
		"250382",
		"Invalid Password!\n",
		"Password OK :)\n",
	};
	RzBinString *s;
	int i = 0;
	rz_pvector_foreach (strings, it) {
		s = *it;
		mu_assert_streq(s->string, exp_strings[i], "String not found");
		mu_assert_true(rz_bin_object_get_string_at(obj, s->vaddr, true) != NULL, "is_string (virt) should be true");
		mu_assert_false(rz_bin_object_get_string_at(obj, s->vaddr, false) != NULL, "is_string (phys) should be false");
		mu_assert_true(rz_bin_object_get_string_at(obj, s->paddr, false) != NULL, "is_string (virt) should be false");
		mu_assert_false(rz_bin_object_get_string_at(obj, s->paddr, true) != NULL, "is_string (phys) should be true");
		i++;
	}

	RzPVector *hashes = rz_bin_file_compute_hashes(bin, bf, UT64_MAX);
	mu_assert_eq(rz_pvector_len(hashes), 5, "rz_bin_file_get_hashes");
	const char *hash_names[] = { "md5", "sha1", "sha256", "crc32", "entropy" };
	const char *hash_hexes[] = { "99327411dd72a11d7198b54298648adf", "f2bf1c7758c7b1e22bdea1d7681882783b658705", "3aed9a3821134a2ab1d69cb455e5e9d80bb651a1c97af04cdba4f3bb0adaa37b", "cf8cb28a", "3.484857" };
	RzBinFileHash *hash;
	i = 0;
	void **v_it;
	rz_pvector_foreach (hashes, v_it) {
		hash = *v_it;
		mu_assert_streq(hash->type, hash_names[i], "hash name is wrong");
		mu_assert_streq(hash->hex, hash_hexes[i], "hash digest is wrong");
		i++;
	}
	rz_pvector_free(hashes);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static RzBinReloc *add_reloc(RzPVector *l, ut64 paddr, ut64 vaddr, ut64 target_vaddr) {
	RzBinReloc *reloc = RZ_NEW0(RzBinReloc);
	reloc->type = RZ_BIN_RELOC_8;
	reloc->paddr = paddr;
	reloc->vaddr = vaddr;
	reloc->target_vaddr = target_vaddr;
	rz_pvector_push(l, reloc);
	return reloc;
}

bool test_rz_bin_reloc_storage(void) {
	RzPVector *l = rz_pvector_new(free);
	RzBinReloc *r0 = add_reloc(l, 0x108, 0x1000, 0x2004);
	mu_assert_notnull(r0, "reloc");
	RzBinReloc *r1 = add_reloc(l, 0x2002, 0x1003, 0x2008);
	mu_assert_notnull(r1, "reloc");
	RzBinReloc *rz = add_reloc(l, 0x1001, 0x1004, UT64_MAX);
	mu_assert_notnull(rz, "reloc");
	RzBinReloc *r3 = add_reloc(l, 0x1003, 0x1006, 0x200c);
	mu_assert_notnull(r3, "reloc");
	RzBinRelocStorage *relocs = rz_bin_reloc_storage_new(l);

	RzBinReloc *r = rz_bin_reloc_storage_get_reloc_in(relocs, 0xfff, 1);
	mu_assert_null(r, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0xfff, 2);
	mu_assert_ptreq(r, r0, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x1000, 1);
	mu_assert_ptreq(r, r0, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x1002, 1);
	mu_assert_null(r, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x1002, 10);
	mu_assert_ptreq(r, r1, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x1003, 10);
	mu_assert_ptreq(r, r1, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x1006, 8);
	mu_assert_ptreq(r, r3, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x1007, 8);
	mu_assert_null(r, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x2004, 8);
	mu_assert_null(r, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x108, 8);
	mu_assert_null(r, "reloc in");

	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x1000);
	mu_assert_null(r, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x108);
	mu_assert_null(r, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x2003);
	mu_assert_null(r, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x2004);
	mu_assert_ptreq(r, r0, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x2005);
	mu_assert_null(r, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x2007);
	mu_assert_null(r, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x2008);
	mu_assert_ptreq(r, r1, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x2009);
	mu_assert_null(r, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x200c);
	mu_assert_ptreq(r, r3, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x200d);
	mu_assert_null(r, "reloc to");

	rz_bin_reloc_storage_free(relocs);
	mu_end;
}

typedef struct {
	RzList /*<RzBinFile>*/ *expect; /// things whose delete events are expected now
	bool failed_unexpected;
} DelTracker;

static void event_file_del_cb(RzEvent *ev, int type, void *user, void *data) {
	DelTracker *tracker = user;
	if (type != RZ_EVENT_BIN_FILE_DEL) {
		tracker->failed_unexpected = true;
		return;
	}
	RzEventBinFileDel *bev = data;
	RzListIter *it = rz_list_find_val(tracker->expect, bev->bf);
	if (!it) {
		tracker->failed_unexpected = true;
		return;
	}
	rz_list_delete(tracker->expect, it);
}

bool test_rz_bin_file_delete(void) {
	RzIO *io = rz_io_new();
	RzBin *bin = rz_bin_new();
	rz_io_bind(io, &bin->iob);

	DelTracker tracker = {
		.expect = rz_list_new(),
		.failed_unexpected = false
	};
	rz_event_hook(bin->event, RZ_EVENT_BIN_FILE_DEL, event_file_del_cb, &tracker);

	RzBinOptions opt = { 0 };
	RzBinFile *f0 = rz_bin_open(bin, "hex://42424242424242", &opt);
	mu_assert_notnull(f0, "open file");

	RzBinFile *f1 = rz_bin_open(bin, "malloc://1024", &opt);
	mu_assert_notnull(f1, "open file");
	mu_assert_ptrneq(f1, f0, "unique files");

	mu_assert_eq(rz_list_length(bin->binfiles), 2, "files count");
	mu_assert_true(rz_list_contains(bin->binfiles, f0), "f0 in list");
	mu_assert_true(rz_list_contains(bin->binfiles, f1), "f1 in list");

	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	rz_list_push(tracker.expect, f0);
	rz_bin_file_delete(bin, f0);
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	mu_assert_true(rz_list_empty(tracker.expect), "missing del event");

	mu_assert_eq(rz_list_length(bin->binfiles), 1, "files count");
	mu_assert_true(rz_list_contains(bin->binfiles, f1), "f1 in list");

	rz_bin_free(bin);
	rz_io_free(io);

	// free should not send del events for remaining files
	mu_assert_true(rz_list_empty(tracker.expect), "missing del event");
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");

	rz_list_free(tracker.expect);
	mu_end;
}

bool test_rz_bin_file_delete_all(void) {
	RzIO *io = rz_io_new();
	RzBin *bin = rz_bin_new();
	rz_io_bind(io, &bin->iob);

	DelTracker tracker = {
		.expect = rz_list_new(),
		.failed_unexpected = false
	};
	rz_event_hook(bin->event, RZ_EVENT_BIN_FILE_DEL, event_file_del_cb, &tracker);

	RzBinOptions opt = { 0 };
	RzBinFile *f0 = rz_bin_open(bin, "hex://42424242424242", &opt);
	mu_assert_notnull(f0, "open file");

	RzBinFile *f1 = rz_bin_open(bin, "malloc://1024", &opt);
	mu_assert_notnull(f1, "open file");
	mu_assert_ptrneq(f1, f0, "unique files");

	mu_assert_eq(rz_list_length(bin->binfiles), 2, "files count");
	mu_assert_true(rz_list_contains(bin->binfiles, f0), "f0 in list");
	mu_assert_true(rz_list_contains(bin->binfiles, f1), "f1 in list");

	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	rz_list_push(tracker.expect, f0);
	rz_list_push(tracker.expect, f1);
	rz_bin_file_delete_all(bin);
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	mu_assert_true(rz_list_empty(tracker.expect), "missing del event");

	mu_assert_eq(rz_list_length(bin->binfiles), 0, "files count");

	rz_bin_free(bin);
	rz_io_free(io);

	mu_assert_true(rz_list_empty(tracker.expect), "missing del event");
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");

	rz_list_free(tracker.expect);
	mu_end;
}

bool test_rz_bin_sections_mapping(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	RzBinFile *bf = rz_bin_open(bin, "bins/elf/ioli/crackme0x00", &opt);
	mu_assert_notnull(bf, "crackme0x00 binary could not be opened");
	mu_assert_notnull(bf->o, "bin object");
	mu_assert_streq(bf->file, "bins/elf/ioli/crackme0x00", "filename should be right");

	RzBinObject *o = bf->o;
	RzVector *maps = rz_bin_object_sections_mapping_list(o);
	mu_assert_eq(rz_vector_len(maps), 10, "there should be 10 maps, because 10 are the segments");

	RzBinSectionMap *map0 = rz_vector_index_ptr(maps, 0);
	mu_assert_streq(map0->segment->name, "PHDR", "first map is for PHDR");
	mu_assert_eq(rz_pvector_len(&map0->sections), 0, "no sections in PHDR");
	RzBinSectionMap *map1 = rz_vector_index_ptr(maps, 1);
	mu_assert_streq(map1->segment->name, "INTERP", "second map is for INTERP");
	mu_assert_eq(rz_pvector_len(&map1->sections), 1, "just .interp in INTERP");
	RzBinSection *sec1_0 = rz_pvector_at(&map1->sections, 0);
	mu_assert_streq(sec1_0->name, ".interp", "section is .interp");
	RzBinSectionMap *map7 = rz_vector_index_ptr(maps, 7);
	mu_assert_streq(map7->segment->name, "GNU_RELRO", "seventh map is for GNURELRO");
	mu_assert_eq(rz_pvector_len(&map7->sections), 5, "5 elements in GNURELRO");
	RzBinSection *sec7_0 = rz_pvector_at(&map7->sections, 0);
	mu_assert_streq(sec7_0->name, ".ctors", "section is .ctors");
	RzBinSection *sec7_1 = rz_pvector_at(&map7->sections, 1);
	mu_assert_streq(sec7_1->name, ".dtors", "section is .dtors");

	rz_vector_free(maps);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_p2v2p(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	RzBinFile *bf = rz_bin_open(bin, "bins/elf/ls", &opt);
	mu_assert_notnull(bf, "ls binary could not be opened");

	RzBinObject *o = bf->o;
	mu_assert_eq(rz_bin_object_p2v(o, 0x0001c0f8), 0x0001c0f8, "xstrtoumax string p2v");
	mu_assert_eq(rz_bin_object_v2p(o, 0x0001c0f8), 0x0001c0f8, "xstrtoumax string v2p");
	mu_assert_eq(rz_bin_object_p2v(o, 0x00021260), 0x00022260, "obstack_alloc_failed_handler symbol p2v");
	mu_assert_eq(rz_bin_object_v2p(o, 0x00022260), 0x00021260, "obstack_alloc_failed_handler symbol v2p");

	mu_assert_eq(rz_bin_object_v2p(o, 0xcafebabe), UT64_MAX, "non existing vaddr");
	mu_assert_eq(rz_bin_object_p2v(o, 0xcafebabe), UT64_MAX, "non existing paddr");

	RzVector *v = rz_bin_object_p2v_all(o, 0xcafebabe);
	mu_assert_eq(rz_vector_len(v), 0, "non existing paddr should have 0 elements in vector");
	rz_vector_free(v);

	v = rz_bin_object_p2v_all(o, 0x21260);
	mu_assert_eq(rz_vector_len(v), 1, "p2v_all of obstack_alloc_failed_handler paddr should have 1 element");
	mu_assert_eq(*(ut64 *)rz_vector_head(v), 0x22260, "obstack_alloc_failed_handler symbol p2v_all");
	rz_vector_free(v);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_plugin_destroy_and_sections(void) {
	static const struct {
		const char *path;
		const char *plugin;
		bool check_structure;
		bool check_fields;
	} cases[] = {
		{ "bins/pebble/pebble-app.bin", "pebble", false, false },
		{ "bins/nro/appstore.nro", "nro", false, false },
		{ "bins/fuzzed/CVE-2022-0139", "te", false, false },
		{ "bins/dol/sqrxz4-gc.dol", "dol", false, false },
		{ "bins/pef/Test1", "pef", false, false },
		{ "bins/snes/speed_test_v51.sfc", "sfc", false, false },
		{ "bins/zimg/arm32", "zimg", true, false },
		{ "bins/xbe/default.xbe", "xbe", true, false },
		{ "bins/bootimg/empty.img", "bootimg", false, false },
		{ "bins/menuet/dosbox", "menuet", false, false },
		{ "bins/nes/Pong.nes", "nes", false, false },
		{ "bins/firmware/luma3ds_boot.firm", "nin3ds", false, false },
		{ "bins/psx/HITPSX.EXE", "psxexe", false, false },
		{ "bins/spc700/bin.spc", "spc700", false, false },
		{ "bins/pe/pemixed.exe", "pe", false, true },
	};

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		rz_bin_options_init(&opt, 0, 0, 0, false);
		RzBinFile *bf = rz_bin_open(bin, cases[i].path, &opt);
		mu_assert_notnull(bf, cases[i].path);
		mu_assert_notnull(bf->o, "bin object");
		mu_assert_streq(bf->o->plugin->name, cases[i].plugin, "expected bin plugin");
		if (cases[i].check_structure && bf->o->plugin->bin_structure) {
			RzStructuredData *sd = bf->o->plugin->bin_structure(bf);
			mu_assert_notnull(sd, "bin_structure");
			rz_structured_data_free(sd);
		}
		if (cases[i].check_fields && bf->o->plugin->fields) {
			RzPVector /*<RzBinField *>*/ *fields = bf->o->plugin->fields(bf);
			mu_assert_notnull(fields, "bin fields");
			rz_pvector_free(fields);
		}
		rz_bin_file_delete(bin, bf);
	}

	// bins/fuzzed/hang_1.dms is a 4-byte "VZ\x10\x00" file shorter than
	// sizeof(TE_image_file_header): auto-detect must fall back to "any",
	// while forcing "te" must fail cleanly without a NULL bin_obj.
	rz_bin_options_init(&opt, 0, 0, 0, false);
	RzBinFile *te_any = rz_bin_open(bin, "bins/fuzzed/hang_1.dms", &opt);
	mu_assert_notnull(te_any, "hang_1.dms auto-detect");
	mu_assert_notnull(te_any->o, "hang_1.dms bin object");
	mu_assert_streq(te_any->o->plugin->name, "any", "truncated VZ falls back to any");
	rz_bin_file_delete(bin, te_any);

	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "te";
	mu_assert_null(rz_bin_open(bin, "bins/fuzzed/hang_1.dms", &opt), "forced te rejects truncated VZ");

	// Patch NRO mod_memoffset on a copy of bins/nro/appstore.nro to trigger
	// ut32 wraparound on mod0 + 8 < bufsz and verify mod0sz error-path cleanup.
	size_t nro_sz = 0;
	ut8 *nro_data = (ut8 *)rz_file_slurp("bins/nro/appstore.nro", &nro_sz);
	mu_assert_notnull(nro_data, "slurp appstore.nro");
	mu_assert_true(nro_sz >= 0x80, "appstore.nro size");
	rz_write_le32(nro_data + 0x04, 0xfffffff9U);
	RzBuffer *nbad = rz_buf_new_with_bytes(nro_data, nro_sz);
	free(nro_data);
	mu_assert_notnull(nbad, "patched nro buffer");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/nro/appstore.nro";
	RzBinFile *nbad_bf = rz_bin_open_buf(bin, nbad, &opt);
	mu_assert_notnull(nbad_bf, "open patched nro");
	mu_assert_streq(nbad_bf->o->plugin->name, "nro", "nro plugin for patched appstore.nro");

	// Slice real NRO buffer to 0 bytes to verify NRO_OFFSET_MODMEMOFF read failure cleanup.
	RzBuffer *orig_buf = nbad_bf->buf;
	RzBuffer *empty_slice = rz_buf_new_slice(nbad, 0, 0);
	mu_assert_notnull(empty_slice, "empty nro slice");
	nbad_bf->buf = empty_slice;
	mu_assert_null(nbad_bf->o->plugin->sections(nbad_bf), "nro sections NULL on empty slice");
	nbad_bf->buf = orig_buf;
	rz_buf_free(empty_slice);
	rz_bin_file_delete(bin, nbad_bf);
	rz_buf_free(nbad);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_golang_buildinfo_chunk_offset(void) {
	size_t size = 0;
	ut8 *data = (ut8 *)rz_file_slurp("bins/golang/go-re-sample-windows-amd64-go121.exe", &size);
	mu_assert_notnull(data, "failed to read go-re-sample-windows-amd64-go121.exe");
	const size_t bi_off = 0x13ce00;
	const size_t bi_len = 416;
	const size_t shifted_off = bi_off + 0x1000;
	mu_assert_true(size > shifted_off + bi_len, "binary size too small for shifted buildinfo");

	// Move Go 1.21 inline buildinfo past the 0x1000 rz_buf_fwd_scan chunk boundary
	// and plant a corrupt magic header at offset 0 of .data.
	memcpy(data + shifted_off, data + bi_off, bi_len);
	memset(data + bi_off, 0, bi_len);
	memcpy(data + bi_off, "\xff Go buildinf:\x00\x00", 16);

	RzIO *io = rz_io_new();
	char *uri = rz_str_newf("malloc://%" PFMTSZu, size);
	RzIODesc *desc = rz_io_open_nomap(io, uri, RZ_PERM_RW, 0);
	free(uri);
	mu_assert_notnull(desc, "failed to open malloc:// io desc");
	mu_assert_true(rz_io_pwrite_at(io, 0, data, (int)size), "failed to write patched binary into io");
	free(data);

	RzBin *bin = rz_bin_new();
	rz_io_bind(io, &bin->iob);
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, desc->fd, 0, 0, false);
	RzBinFile *bf = rz_bin_open_io(bin, &opt);
	mu_assert_notnull(bf, "failed to open shifted Go PE via io");
	mu_assert_notnull(bf->o, "bin object");
	mu_assert_notnull(bf->o->info, "bin info");
	mu_assert_notnull(bf->o->info->compiler, "compiler info");
	mu_assert_notnull(strstr(bf->o->info->compiler, "go1.21.3"), "expected go1.21.3 compiler past 0x1000 chunk");

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_pe_obfuscated_go_pclntab(void) {
	size_t pe_sz = 0;
	ut8 *pe_data = (ut8 *)rz_file_slurp("bins/golang/go-re-sample-windows-amd64-go121.exe", &pe_sz);
	mu_assert_notnull(pe_data, "slurp go-re-sample-windows-amd64-go121.exe");
	mu_assert_true(pe_sz > 0x000d18c8, "pe size");

	// Overwrite the 4-byte Go 1.20 pclntab magic with an obfuscated value.
	const ut64 pclntab_paddr = 0x000d18a0;
	rz_write_le32(pe_data + pclntab_paddr, 0x0520d757U);

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	RzBuffer *buf = rz_buf_new_with_bytes(pe_data, pe_sz);
	mu_assert_notnull(buf, "patched pe buffer");
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/golang/go-re-sample-windows-amd64-go121.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open patched go pe");

	const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(syms, "symbols");
	const RzBinSymbol *found = NULL;
	void **it;
	rz_pvector_foreach (syms, it) {
		const RzBinSymbol *sym = *it;
		if (sym->name && !strcmp(sym->name, "gopclntab")) {
			found = sym;
			break;
		}
	}
	mu_assert_notnull(found, "obfuscated PE gopclntab recovered");
	mu_assert_eq(found->paddr, pclntab_paddr, "gopclntab paddr");
	mu_assert_eq(found->vaddr, 0x004d2aa0, "gopclntab vaddr");
	mu_assert_eq(found->size, 439648, "gopclntab size");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	// Go 1.26+ leaves pcHeader.textStart == 0; structural fallback must verify ftab bounds.
	rz_write_le64(pe_data + pclntab_paddr + 24, 0);
	RzBuffer *zero_ts_buf = rz_buf_new_with_bytes(pe_data, pe_sz);
	mu_assert_notnull(zero_ts_buf, "zero textStart pe buffer");
	bf = rz_bin_open_buf(bin, zero_ts_buf, &opt);
	mu_assert_notnull(bf, "open zero textStart go pe");
	syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(syms, "zero textStart symbols");
	found = NULL;
	rz_pvector_foreach (syms, it) {
		const RzBinSymbol *sym = *it;
		if (sym->name && !strcmp(sym->name, "gopclntab")) {
			found = sym;
			break;
		}
	}
	mu_assert_notnull(found, "obfuscated PE gopclntab with Go 1.26 zero textStart recovered");
	mu_assert_eq(found->paddr, pclntab_paddr, "zero textStart gopclntab paddr");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(zero_ts_buf);

	// Corrupt textStart so structural fallback rejects the table.
	rz_write_le64(pe_data + pclntab_paddr + 24, 0xdeadbeefULL);
	RzBuffer *bad_buf = rz_buf_new_with_bytes(pe_data, pe_sz);
	free(pe_data);
	mu_assert_notnull(bad_buf, "corrupt pe buffer");
	bf = rz_bin_open_buf(bin, bad_buf, &opt);
	mu_assert_notnull(bf, "open corrupt go pe");
	syms = rz_bin_object_get_symbols(bf->o);
	found = NULL;
	rz_pvector_foreach (syms, it) {
		const RzBinSymbol *sym = *it;
		if (sym->name && !strcmp(sym->name, "gopclntab")) {
			found = sym;
			break;
		}
	}
	mu_assert_null(found, "corrupt textStart must not match gopclntab");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(bad_buf);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_wasm_custom_names(void) {
	// clang-format off
	// Minimal WebAssembly binary with 1 exported empty function and a "name" custom section
	// containing Module (0), Function (1), Local (2), and unknown (3) subsections.
	static const ut8 wasm_valid[] = {
		// Magic + version
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		// Type section: 1 func type () -> ()
		0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
		// Function section: 1 func referencing type 0
		0x03, 0x02, 0x01, 0x00,
		// Export section: 1 export "main" -> func 0
		0x07, 0x08, 0x01, 0x04, 'm', 'a', 'i', 'n', 0x00, 0x00,
		// Code section: 1 body (size=2, 0 locals, end=0x0b)
		0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
		// Custom "name" section (section size = 32 = 5 + 6 + 8 + 11 + 2)
		0x00, 0x20,
		0x04, 'n', 'a', 'm', 'e',
		// Subsection 0 (Module): size=4, name="mod"
		0x00, 0x04, 0x03, 'm', 'o', 'd',
		// Subsection 1 (Function): size=6, count=1, idx=0, name="fn0"
		0x01, 0x06, 0x01, 0x00, 0x03, 'f', 'n', '0',
		// Subsection 2 (Local): size=9, count=1, func_idx=0, names_count=1, idx=0, name="loc0"
		0x02, 0x09, 0x01, 0x00, 0x01, 0x00, 0x04, 'l', 'o', 'c', '0',
		// Subsection 3 (unknown type): size=0
		0x03, 0x00,
	};
	// Truncated "name" custom section: valid Module (0) followed by truncated Local (2)
	// to exercise error-path cleanup in parse_custom_name_entry().
	static const ut8 wasm_truncated[] = {
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		0x00, 0x11,
		0x04, 'n', 'a', 'm', 'e',
		0x00, 0x04, 0x03, 'm', 'o', 'd',
		0x02, 0x04, 0x01, 0x00, 0x01, 0x00,
	};
	// Truncated before subsection size for Function (1): exercises bin_wasm_custom_name_free() with func == NULL.
	static const ut8 wasm_trunc_func_size[] = {
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		0x00, 0x07,
		0x04, 'n', 'a', 'm', 'e',
		0x81, 0x00,
	};
	// Truncated before subsection size for Local (2): exercises bin_wasm_custom_name_free() with local == NULL.
	static const ut8 wasm_trunc_local_size[] = {
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		0x00, 0x07,
		0x04, 'n', 'a', 'm', 'e',
		0x82, 0x00,
	};
	// Truncated Local (2) before local_name->index: exercises bin_wasm_custom_name_local_free() with names == NULL.
	static const ut8 wasm_trunc_local_idx[] = {
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		0x00, 0x08,
		0x04, 'n', 'a', 'm', 'e',
		0x02, 0x01, 0x01,
	};
	// clang-format on

	RzIO *io = rz_io_new();
	RzBin *bin = rz_bin_new();
	rz_io_bind(io, &bin->iob);

	RzBuffer *buf = rz_buf_new_with_bytes(wasm_valid, sizeof(wasm_valid));
	mu_assert_notnull(buf, "wasm valid buffer");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "synthetic_names.wasm";

	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open synthetic wasm");
	mu_assert_notnull(bf->o, "synthetic wasm object");

	const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(syms, "wasm symbols");
	mu_assert_eq(rz_pvector_len(syms), 1, "one wasm function symbol");
	RzBinSymbol *sym = rz_pvector_at(syms, 0);
	mu_assert_streq(sym->name, "fn0", "function name resolved from custom name section");
	mu_assert_streq(sym->bind, RZ_BIN_BIND_GLOBAL_STR, "exported function is global");

	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	struct {
		const ut8 *data;
		size_t size;
		const char *name;
	} trunc_cases[] = {
		{ wasm_truncated, sizeof(wasm_truncated), "synthetic_truncated.wasm" },
		{ wasm_trunc_func_size, sizeof(wasm_trunc_func_size), "synthetic_trunc_func_size.wasm" },
		{ wasm_trunc_local_size, sizeof(wasm_trunc_local_size), "synthetic_trunc_local_size.wasm" },
		{ wasm_trunc_local_idx, sizeof(wasm_trunc_local_idx), "synthetic_trunc_local_idx.wasm" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(trunc_cases); i++) {
		RzBuffer *trunc_buf = rz_buf_new_with_bytes(trunc_cases[i].data, trunc_cases[i].size);
		mu_assert_notnull(trunc_buf, "wasm truncated buffer");
		opt.filename = trunc_cases[i].name;
		RzBinFile *trunc_bf = rz_bin_open_buf(bin, trunc_buf, &opt);
		mu_assert_notnull(trunc_bf, "open truncated wasm without crash or leak");
		rz_bin_file_delete(bin, trunc_bf);
		rz_buf_free(trunc_buf);
	}

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static bool bin_obj_has_symbol(RzBinObject *obj, const char *name) {
	const RzPVector /*<RzBinSymbol *>*/ *symbols = rz_bin_object_get_symbols(obj);
	if (!symbols) {
		return false;
	}
	void **it;
	rz_pvector_foreach (symbols, it) {
		RzBinSymbol *sym = *it;
		if (sym && sym->name && RZ_STR_EQ(sym->name, name)) {
			return true;
		}
	}
	return false;
}

bool test_rz_bin_elf_arm_attributes_bounds(void) {
	size_t orig_sz = 0;
	ut8 *orig = (ut8 *)rz_file_slurp("bins/arm/elf/mini/mini-cortex-m4.elf", &orig_sz);
	mu_assert_notnull(orig, "slurp mini-cortex-m4.elf");
	mu_assert_true(orig_sz >= 0x158, "mini-cortex-m4.elf size");

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	static const struct {
		ut64 patch_off;
		ut32 patch_val;
		const char *expected_cpu;
		const char *desc;
	} cases[] = {
		{ 0x112, 0x46U, "cortexm", "baseline valid .ARM.attributes" },
		{ 0x112, 5U, "", "subsection_size=5 avoids underflow on aeabi" },
		{ 0x112, 0xffffffffU, "", "subsection_size=UT32_MAX avoids pointer overflow" },
		{ 0x11d, 0U, "", "subsubsection_size=0 avoids infinite loop" },
		{ 0x11d, 4U, "", "subsubsection_size=4 rejected (<5)" },
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		ut8 *copy = malloc(orig_sz);
		mu_assert_notnull(copy, "alloc arm copy");
		memcpy(copy, orig, orig_sz);
		rz_write_le32(copy + cases[i].patch_off, cases[i].patch_val);

		RzBuffer *buf = rz_buf_new_with_bytes(copy, orig_sz);
		free(copy);
		mu_assert_notnull(buf, cases[i].desc);

		RzBinOptions opt;
		rz_bin_options_init(&opt, -1, 0, 0, false);
		opt.filename = "bins/arm/elf/mini/mini-cortex-m4.elf";
		RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
		mu_assert_notnull(bf, cases[i].desc);
		mu_assert_notnull(bf->o, cases[i].desc);
		const RzBinInfo *info = rz_bin_object_get_info(bf->o);
		mu_assert_notnull(info, cases[i].desc);
		mu_assert_streq(info->cpu ? info->cpu : "", cases[i].expected_cpu, cases[i].desc);

		rz_bin_file_delete(bin, bf);
		rz_buf_free(buf);
	}

	free(orig);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_elf_zero_dynamic_entsize(void) {
	size_t orig_sz = 0;
	ut8 *orig = (ut8 *)rz_file_slurp("bins/elf/ioli/crackme0x00", &orig_sz);
	mu_assert_notnull(orig, "slurp crackme0x00");
	mu_assert_true(orig_sz >= 0x1000, "crackme0x00 size");

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	// 1. Patch DT_RELENT value (offset 0xfa4) to 0: must not hang in get_relocs_entry().
	ut8 *rel_copy = malloc(orig_sz);
	mu_assert_notnull(rel_copy, "alloc crackme0x00 rel copy");
	memcpy(rel_copy, orig, orig_sz);
	rz_write_le32(rel_copy + 0xfa4, 0);
	RzBuffer *rel_buf = rz_buf_new_with_bytes(rel_copy, orig_sz);
	free(rel_copy);
	mu_assert_notnull(rel_buf, "rel_buf");

	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/elf/ioli/crackme0x00";
	RzBinFile *bf = rz_bin_open_buf(bin, rel_buf, &opt);
	mu_assert_notnull(bf, "open crackme0x00 with DT_RELENT=0");
	mu_assert_notnull(bf->o, "bin object with DT_RELENT=0");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(rel_buf);

	// 2. Patch DT_SYMENT value (offset 0xf64) to 0: must skip dynamic symbols without looping on symbol 0.
	ut8 *sym_copy = malloc(orig_sz);
	mu_assert_notnull(sym_copy, "alloc crackme0x00 sym copy");
	memcpy(sym_copy, orig, orig_sz);
	rz_write_le32(sym_copy + 0xf64, 0);
	RzBuffer *sym_buf = rz_buf_new_with_bytes(sym_copy, orig_sz);
	free(sym_copy);
	mu_assert_notnull(sym_buf, "sym_buf");

	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/elf/ioli/crackme0x00";
	bf = rz_bin_open_buf(bin, sym_buf, &opt);
	mu_assert_notnull(bf, "open crackme0x00 with DT_SYMENT=0");
	mu_assert_notnull(bf->o, "bin object with DT_SYMENT=0");
	mu_assert_true(bin_obj_has_symbol(bf->o, "main"), "section symbols still resolved when DT_SYMENT=0");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(sym_buf);

	free(orig);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_elf_gnu_debugdata_no_recursion(void) {
	size_t orig_sz = 0;
	ut8 *orig = (ut8 *)rz_file_slurp("bins/elf/fedora_32_bin_ls", &orig_sz);
	mu_assert_notnull(orig, "slurp fedora_32_bin_ls");
	mu_assert_true(orig_sz >= 0x24ee0, "fedora_32_bin_ls size");

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	// 1. Baseline: depth-1 .gnu_debugdata symbols are still extracted.
	RzBuffer *orig_buf = rz_buf_new_with_bytes(orig, orig_sz);
	mu_assert_notnull(orig_buf, "orig_buf");
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/elf/fedora_32_bin_ls";
	RzBinFile *bf = rz_bin_open_buf(bin, orig_buf, &opt);
	mu_assert_notnull(bf, "open fedora_32_bin_ls");
	mu_assert_notnull(bf->o, "bin object");
	mu_assert_true(bin_obj_has_symbol(bf->o, "x2realloc"), "depth-1 .gnu_debugdata symbol resolved");
	rz_bin_file_delete(bin, bf);

	// 2. Embed fedora_32_bin_ls (which itself has .gnu_debugdata) inside outer .gnu_debugdata.
	//    Recursion must stop at depth 1 so depth-2 symbol "x2realloc" is NOT extracted.
	RzBuffer *enc_buf = rz_buf_new_empty(0);
	mu_assert_notnull(enc_buf, "enc_buf");
	mu_assert_true(rz_lzma_enc_buf(orig_buf, enc_buf, 1 << 13, NULL), "lzma compress inner ELF");
	rz_buf_free(orig_buf);

	ut64 enc_sz = rz_buf_size(enc_buf);
	mu_assert_true(enc_sz > 0, "compressed size > 0");
	ut8 *nested = malloc(orig_sz + enc_sz);
	mu_assert_notnull(nested, "alloc nested ELF");
	memcpy(nested, orig, orig_sz);
	mu_assert_eq(rz_buf_read_at(enc_buf, 0, nested + orig_sz, enc_sz), (st64)enc_sz, "read compressed ELF");
	rz_buf_free(enc_buf);
	free(orig);

	// Point section [29] (.gnu_debugdata) sh_offset/sh_size to the appended compressed ELF.
	rz_write_le64(nested + 0x24ed0, orig_sz);
	rz_write_le64(nested + 0x24ed8, enc_sz);

	RzBuffer *nested_buf = rz_buf_new_with_bytes(nested, orig_sz + enc_sz);
	free(nested);
	mu_assert_notnull(nested_buf, "nested_buf");

	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/elf/fedora_32_bin_ls";
	bf = rz_bin_open_buf(bin, nested_buf, &opt);
	mu_assert_notnull(bf, "open nested .gnu_debugdata ELF");
	mu_assert_notnull(bf->o, "nested bin object");
	mu_assert_false(bin_obj_has_symbol(bf->o, "x2realloc"), "depth-2 .gnu_debugdata must not be parsed recursively");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(nested_buf);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_golang_buildinfo_truncated(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	// Part 1: Go 1.18+ inline buildinfo truncation cases (parse_go_build_info).
	size_t go121_sz = 0;
	ut8 *go121 = (ut8 *)rz_file_slurp("bins/golang/go-re-sample-linux-amd64-go121", &go121_sz);
	mu_assert_notnull(go121, "slurp go-re-sample-linux-amd64-go121");
	mu_assert_true(go121_sz >= 0x12f040, "go121 size");

	static const struct {
		ut64 bi_size;
		const char *expected_compiler;
		const char *desc;
	} go121_cases[] = {
		{ 16, NULL, "truncated 32-byte buildinfo header rejected" },
		{ 36, NULL, "truncated inline version string rejected without heap leak" },
		{ 44, "go1.21.3", "valid version with truncated settings omits leaked settings" },
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(go121_cases); i++) {
		size_t cut_sz = 0x12f000 + go121_cases[i].bi_size;
		ut8 *copy = malloc(cut_sz);
		mu_assert_notnull(copy, "alloc go121 copy");
		memcpy(copy, go121, cut_sz);
		// Update .go.buildinfo sh_size so the section stays valid up to the truncated EOF.
		rz_write_le64(copy + 0x3b0, go121_cases[i].bi_size);

		RzBuffer *buf = rz_buf_new_with_bytes(copy, cut_sz);
		free(copy);
		mu_assert_notnull(buf, go121_cases[i].desc);

		RzBinOptions opt;
		rz_bin_options_init(&opt, -1, 0, 0, false);
		opt.filename = "bins/golang/go-re-sample-linux-amd64-go121";
		RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
		mu_assert_notnull(bf, go121_cases[i].desc);
		mu_assert_notnull(bf->o, go121_cases[i].desc);
		const RzBinInfo *info = rz_bin_object_get_info(bf->o);
		mu_assert_notnull(info, go121_cases[i].desc);
		if (go121_cases[i].expected_compiler) {
			mu_assert_notnull(info->compiler, go121_cases[i].desc);
			mu_assert_streq(info->compiler, go121_cases[i].expected_compiler, go121_cases[i].desc);
		} else {
			mu_assert_true(RZ_STR_ISEMPTY(info->compiler), go121_cases[i].desc);
		}

		rz_bin_file_delete(bin, bf);
		rz_buf_free(buf);
	}
	free(go121);

	// Part 2: Pre-Go 1.18 table buildinfo truncation cases (go_string_from_table).
	size_t go115_sz = 0;
	ut8 *go115 = (ut8 *)rz_file_slurp("bins/golang/hello_go_strip.elf", &go115_sz);
	mu_assert_notnull(go115, "slurp hello_go_strip.elf");
	mu_assert_true(go115_sz >= 0x156000, "hello_go_strip.elf size");

	// 2a. Version string pointer near EOF with length exceeding remaining bytes.
	ut8 *copy_str = malloc(go115_sz);
	mu_assert_notnull(copy_str, "alloc go115 str copy");
	memcpy(copy_str, go115, go115_sz);
	rz_write_le64(copy_str + 0x14ece0, 0x55593cULL);
	rz_write_le64(copy_str + 0x14ece8, 0x1000ULL);
	RzBuffer *buf_str = rz_buf_new_with_bytes(copy_str, go115_sz);
	free(copy_str);
	mu_assert_notnull(buf_str, "buf_str");

	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/golang/hello_go_strip.elf";
	RzBinFile *bf = rz_bin_open_buf(bin, buf_str, &opt);
	mu_assert_notnull(bf, "open go115 truncated string");
	mu_assert_notnull(bf->o, "go115 bin object");
	const RzBinInfo *info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "go115 info");
	mu_assert_true(RZ_STR_ISEMPTY(info->compiler), "short read in go_string_from_table rejected");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf_str);

	// 2b. Table entry pointer 8 bytes before EOF (< 16 bytes for 64-bit entry).
	size_t cut_tbl_sz = 0x155940;
	ut8 *copy_tbl = malloc(cut_tbl_sz);
	mu_assert_notnull(copy_tbl, "alloc go115 tbl copy");
	memcpy(copy_tbl, go115, cut_tbl_sz);
	rz_write_le64(copy_tbl + 0x140010, 0x555938ULL);
	RzBuffer *buf_tbl = rz_buf_new_with_bytes(copy_tbl, cut_tbl_sz);
	free(copy_tbl);
	mu_assert_notnull(buf_tbl, "buf_tbl");

	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/golang/hello_go_strip.elf";
	bf = rz_bin_open_buf(bin, buf_tbl, &opt);
	mu_assert_notnull(bf, "open go115 truncated table entry");
	mu_assert_notnull(bf->o, "go115 tbl bin object");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "go115 tbl info");
	mu_assert_true(RZ_STR_ISEMPTY(info->compiler), "short table entry read in go_string_from_table rejected");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf_tbl);

	free(go115);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_pe_security_guards(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	size_t pe_sz = 0;
	ut8 *pe_base = (ut8 *)rz_file_slurp("bins/pe/normal.exe", &pe_sz);
	mu_assert_notnull(pe_base, "slurp normal.exe");
	mu_assert_true(pe_sz >= 0x160, "normal.exe size");
	const ut32 orig_lfanew = rz_read_le32(pe_base + 0x3c);
	mu_assert_eq(orig_lfanew, 0x40, "normal.exe e_lfanew");

	// 1. Unaligned e_lfanew (% 4 == 1) and near-EOF NT header via IO-backed rz_bin_open_io
	//    (exercises chunked rz_buf_fwd_scan path in PE_(bin_pe_get_actual_checksum)).
	const size_t unaligned_sz = pe_sz + 1;
	ut8 *unaligned = malloc(unaligned_sz);
	mu_assert_notnull(unaligned, "alloc unaligned PE");
	memcpy(unaligned, pe_base, orig_lfanew);
	unaligned[orig_lfanew] = 0;
	memcpy(unaligned + orig_lfanew + 1, pe_base + orig_lfanew, pe_sz - orig_lfanew);
	rz_write_le32(unaligned + 0x3c, orig_lfanew + 1);

	char uri[64];
	rz_strf(uri, "malloc://%" PFMTSZu, unaligned_sz);
	RzIODesc *desc = rz_io_open(io, uri, RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open malloc:// for unaligned PE");
	mu_assert_true(rz_io_write_at(io, 0, unaligned, unaligned_sz), "write unaligned PE");
	RzBinOptions opt;
	rz_bin_options_init(&opt, desc->fd, 0, 0, false);
	RzBinFile *bf = rz_bin_open_io(bin, &opt);
	mu_assert_notnull(bf, "open unaligned PE via rz_bin_open_io");
	mu_assert_notnull(bf->o, "unaligned PE bin object");
	mu_assert_streq(bf->o->plugin->name, "pe", "unaligned PE plugin");
	mu_assert_notnull(bf->o->info, "unaligned PE info");
	mu_assert_notnull(bf->o->info->actual_checksum, "unaligned PE actual checksum");
	rz_bin_file_delete(bin, bf);
	rz_io_desc_close(desc);

	// Truncate unaligned PE close to NT header end (size % 4 == 3)
	const size_t trunc_sz = orig_lfanew + 1 + 0xf8 + 2;
	rz_strf(uri, "malloc://%" PFMTSZu, trunc_sz);
	desc = rz_io_open(io, uri, RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open malloc:// for truncated unaligned PE");
	mu_assert_true(rz_io_write_at(io, 0, unaligned, trunc_sz), "write truncated unaligned PE");
	rz_bin_options_init(&opt, desc->fd, 0, 0, false);
	bf = rz_bin_open_io(bin, &opt);
	mu_assert_notnull(bf, "open truncated unaligned PE");
	mu_assert_notnull(bf->o, "truncated PE bin object");
	mu_assert_streq(bf->o->plugin->name, "pe", "truncated PE plugin");
	rz_bin_file_delete(bin, bf);
	rz_io_desc_close(desc);
	free(unaligned);

	// 2. PE COFF symbol table signed 32-bit int overflow (0x0e38e390 * 18 wraps to 32 in int32)
	ut8 *ovf_pe = malloc(pe_sz);
	mu_assert_notnull(ovf_pe, "alloc ovf PE");
	memcpy(ovf_pe, pe_base, pe_sz);
	rz_write_le32(ovf_pe + orig_lfanew + 12, 0x40); // PointerToSymbolTable
	rz_write_le32(ovf_pe + orig_lfanew + 16, 0x0e38e390U); // NumberOfSymbols
	RzBuffer *ovf_buf = rz_buf_new_with_bytes(ovf_pe, pe_sz);
	free(ovf_pe);
	mu_assert_notnull(ovf_buf, "ovf PE buffer");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "ovf_coff_syms.exe";
	bf = rz_bin_open_buf(bin, ovf_buf, &opt);
	mu_assert_notnull(bf, "open PE with overflowing NumberOfSymbols");
	mu_assert_notnull(bf->o, "ovf PE bin object");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(ovf_buf);

	// 3. PE COFF symbol table longname OOB read fallback ("unk_0") & short-read NUL termination
	const char strtab[] = "\x0c\x00\x00\x00longsym";
	const size_t coff_pe_sz = pe_sz + 36 + sizeof(strtab);
	ut8 *coff_pe = calloc(1, coff_pe_sz);
	mu_assert_notnull(coff_pe, "alloc coff PE");
	memcpy(coff_pe, pe_base, pe_sz);
	memcpy(coff_pe + orig_lfanew + 24 + 0xe0, ".text", 6); // name section 0 ".text"
	rz_write_le32(coff_pe + orig_lfanew + 12, (ut32)pe_sz); // PointerToSymbolTable
	rz_write_le32(coff_pe + orig_lfanew + 16, 2); // NumberOfSymbols = 2
	// Symbol 0: longname pointing past EOF -> must fall back to "unk_0"
	rz_write_le32(coff_pe + pe_sz + 4, 0xffff0000U); // string table offset OOB
	rz_write_le16(coff_pe + pe_sz + 12, 1); // secnum = 1 (.text)
	rz_write_le16(coff_pe + pe_sz + 14, 32); // symtype = 32
	// Symbol 1: longname with short read (< 128 bytes before EOF) -> "longsym"
	rz_write_le32(coff_pe + pe_sz + 18 + 4, 4); // string table offset = 4
	rz_write_le16(coff_pe + pe_sz + 18 + 12, 1); // secnum = 1 (.text)
	rz_write_le16(coff_pe + pe_sz + 18 + 14, 32); // symtype = 32
	memcpy(coff_pe + pe_sz + 36, strtab, sizeof(strtab));

	RzBuffer *coff_buf = rz_buf_new_with_bytes(coff_pe, coff_pe_sz);
	free(coff_pe);
	mu_assert_notnull(coff_buf, "coff PE buffer");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "coff_longname.exe";
	bf = rz_bin_open_buf(bin, coff_buf, &opt);
	mu_assert_notnull(bf, "open PE with COFF longname symbols");
	mu_assert_notnull(bf->o, "coff PE bin object");
	const RzPVector /*<RzBinSymbol *>*/ *syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(syms, "coff PE symbols");
	bool saw_unk0 = false;
	bool saw_longsym = false;
	void **it;
	rz_pvector_foreach (syms, it) {
		RzBinSymbol *sym = *it;
		if (sym->name && RZ_STR_EQ(sym->name, "unk_0")) {
			saw_unk0 = true;
		} else if (sym->name && RZ_STR_EQ(sym->name, "longsym")) {
			saw_longsym = true;
		}
	}
	mu_assert_true(saw_unk0, "OOB COFF longname should fall back to unk_0");
	mu_assert_true(saw_longsym, "short-read COFF longname should decode cleanly");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(coff_buf);
	free(pe_base);

	// 4. .NET #~ metadata huge rowcount (BIT_TYPEDEF, BIT_METHODDEF) and VersionStringLength
	size_t dn_sz = 0;
	ut8 *dn_base = (ut8 *)rz_file_slurp("bins/pe/dotnet20.exe", &dn_sz);
	mu_assert_notnull(dn_base, "slurp dotnet20.exe");
	mu_assert_true(dn_sz >= 0x310, "dotnet20.exe size");

	const size_t patch_offsets[] = {
		0x2f4, // BIT_TYPEDEF rowcount
		0x2f8, // BIT_METHODDEF rowcount
		0x274, // VersionStringLength
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(patch_offsets); i++) {
		ut8 *dn_bad = malloc(dn_sz);
		mu_assert_notnull(dn_bad, "alloc patched dotnet PE");
		memcpy(dn_bad, dn_base, dn_sz);
		// Clear Resource DataDirectory[2] (0x108) to avoid unrelated pe_rsrc sdb leak
		memset(dn_bad + 0x108, 0, 8);
		rz_write_le32(dn_bad + patch_offsets[i], 0x7fffffffU);
		RzBuffer *dn_buf = rz_buf_new_with_bytes(dn_bad, dn_sz);
		free(dn_bad);
		mu_assert_notnull(dn_buf, "patched dotnet buffer");
		rz_bin_options_init(&opt, -1, 0, 0, false);
		opt.filename = "bins/pe/dotnet20.exe";
		bf = rz_bin_open_buf(bin, dn_buf, &opt);
		mu_assert_notnull(bf, "open patched dotnet PE cleanly");
		rz_bin_file_delete(bin, bf);
		rz_buf_free(dn_buf);
	}
	free(dn_base);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

// bins/vb6/branch.exe is generated by src/generators/vb6_branch.py in rizin-testbins.
#define BRANCH_ENTRY_POINT  0xa8
#define BRANCH_TEXT_END     0x400
#define BRANCH_TEXT_RVA     0x1000
#define BRANCH_TEXT_OFFSET  0x200
#define BRANCH_STARTUP_SIZE 10
#define BRANCH_MAIN         0x240
#define BRANCH_MAIN_VA      0x401040
#define BRANCH_CALL         0x245
#define BRANCH_CALL_VA      0x401045
#define BRANCH_CALLEE       0x290
#define BRANCH_CALLEE_VA    0x401090
#define BRANCH_DATA_VA      0x403000
#define BRANCH_DATA_OFFSET  0x400
// Fields of the runtime structures in .data
#define BRANCH_SIGNATURE     0x400 // VBHeader.szVbMagic
#define BRANCH_PROJECT_INFO  0x430 // VBHeader.lpProjectData
#define BRANCH_NATIVE_CODE   0x4a0 // ProjectInfo.lpNativeCode
#define BRANCH_OBJECT_ARRAY  0x4f0 // ObjectTable.lpObjectArray
#define BRANCH_OBJECT_TABLE  0x584 // ObjectInfo.lpObjectTable
#define BRANCH_PUBLIC_OBJECT 0x598 // ObjectInfo.lpPublicObject
#define BRANCH_METHOD_COUNT  0x5a0 // ObjectInfo.wMethodCount
#define BRANCH_METHODS       0x5a4 // ObjectInfo.lpMethods
#define BRANCH_CONSTANTS     0x5a8 // ObjectInfo.wConstantsCount
#define BRANCH_POOL          0x5b8
#define BRANCH_METHOD_TABLE  0x5c0
#define BRANCH_RUNTIME_DLL   0x730

static bool test_rz_bin_vb6(void) {
	const char *file = "bins/vb6/branch.exe";
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = file;
	RzBuffer *buf = rz_buf_new_slurp(file);
	mu_assert_notnull(buf, "VB6 fixture");
	// A floating-point literal can contain printable bytes. A string flag
	// inside it would split the instruction when disassembling the helper.
	const ut8 literal[] = { 0xfa, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 0x14 };
	mu_assert_eq(rz_buf_write_at(buf, BRANCH_CALLEE, literal, sizeof(literal)), sizeof(literal), "write literal");
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "load P-code");
	mu_assert_streq(bf->o->plugin->name, "vb6", "P-code format");
	const RzPVector *entries = rz_bin_object_get_entries(bf->o);
	mu_assert_eq(rz_pvector_len(entries), 1, "Sub Main");
	RzBinAddr *entry = rz_pvector_at(entries, 0);
	mu_assert_eq(entry->paddr, BRANCH_MAIN, "file offset");
	mu_assert_eq(entry->vaddr, BRANCH_MAIN_VA, "virtual address");
	const RzPVector *strings = rz_bin_object_get_strings(bf->o);
	mu_assert_true(!strings || rz_pvector_empty(strings), "strings in P-code");
	rz_bin_file_delete(bin, bf);

	opt.pluginname = "pe";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "explicit PE view");
	mu_assert_streq(bf->o->plugin->name, "pe", "honor RzBinOptions.pluginname");
	rz_bin_file_delete(bin, bf);
	opt.pluginname = NULL;

	// All these images are valid PE files. Neither the runtime import nor
	// the shared VB5! signature is sufficient to switch away from x86.
	static const struct {
		ut64 offset;
		ut32 value;
		const char *reason;
	} cases[] = {
		{ BRANCH_SIGNATURE, 0, "missing signature" },
		{ BRANCH_PROJECT_INFO, 0xfffffff0, "project outside the image" },
		{ BRANCH_NATIVE_CODE, 0x401000, "native VB6 code" },
		{ BRANCH_OBJECT_ARRAY, 0x4033ff, "object table crosses section end" },
		{ BRANCH_OBJECT_TABLE, 0x403100, "wrong object table back-pointer" },
		{ BRANCH_PUBLIC_OBJECT, 0x403144, "wrong object descriptor" },
		{ BRANCH_METHOD_COUNT, 0xffff, "excessive procedure count" },
		{ BRANCH_METHODS, 0x4033fc, "truncated procedure table" },
		{ BRANCH_METHOD_TABLE, 0x401050, "overlapping procedures" },
		{ BRANCH_RUNTIME_DLL, 0, "missing runtime import" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		ut32 old = 0;
		mu_assert_true(rz_buf_read_le32_at(buf, cases[i].offset, &old), "read field");
		mu_assert_true(rz_buf_write_le32_at(buf, cases[i].offset, cases[i].value), "patch field");
		bf = rz_bin_open_buf(bin, buf, &opt);
		mu_assert_notnull(bf, "open as PE");
		mu_assert_streq(bf->o->plugin->name, "pe", cases[i].reason);
		rz_bin_file_delete(bin, bf);
		opt.pluginname = "vb6";
		mu_assert_null(rz_bin_open_buf(bin, buf, &opt), "forced VB6 must reject invalid metadata");
		opt.pluginname = NULL;
		mu_assert_true(rz_buf_write_le32_at(buf, cases[i].offset, old), "restore field");
	}
	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static RzBinFile *open_branch(RzBin *bin, RzBuffer *buf, ut64 loadaddr) {
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, loadaddr, false);
	opt.filename = "bins/vb6/branch.exe";
	return rz_bin_open_buf(bin, buf, &opt);
}

static bool test_rz_bin_vb6_startup_at_section_end(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_slurp("bins/vb6/branch.exe");
	mu_assert_notnull(buf, "VB6 fixture");
	// push <VBHeader>; call <ThunRTMain> is the last instruction of .text.
	ut8 stub[BRANCH_STARTUP_SIZE];
	ut64 start = BRANCH_TEXT_END - sizeof(stub);
	mu_assert_eq(rz_buf_read_at(buf, BRANCH_TEXT_OFFSET, stub, sizeof(stub)), sizeof(stub), "read stub");
	mu_assert_eq(rz_buf_write_at(buf, start, stub, sizeof(stub)), sizeof(stub), "move stub");
	mu_assert_true(rz_buf_write_le32_at(buf, BRANCH_ENTRY_POINT, BRANCH_TEXT_RVA + start - BRANCH_TEXT_OFFSET), "move entry point");
	RzBinFile *bf = open_branch(bin, buf, 0);
	mu_assert_notnull(bf, "load");
	mu_assert_streq(bf->o->plugin->name, "vb6", "a 10-byte stub fits");
	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static bool test_rz_bin_vb6_strings(void) {
	static const struct {
		ut16 text[4];
		const char *string;
	} cases[] = {
		{ { 'A', '\r', '\n', 'B' }, "A\r\nB" },
		{ { 'A', '\t', 'B', '\n' }, "A\tB\n" },
		{ { 'A', 0x3, '\n', 'B' }, NULL },
		{ { 'A', '\r', '\n', 0xd800 }, NULL },
	};
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_slurp("bins/vb6/branch.exe");
	mu_assert_notnull(buf, "VB6 fixture");
	// A second pool entry points at a BSTR in .data.
	ut64 bstr = 0x780;
	mu_assert_true(rz_buf_write_le16_at(buf, BRANCH_CONSTANTS, 2), "constant count");
	mu_assert_true(rz_buf_write_le32_at(buf, BRANCH_POOL + sizeof(ut32), BRANCH_DATA_VA + bstr - BRANCH_DATA_OFFSET), "pool entry");
	mu_assert_true(rz_buf_write_le32_at(buf, bstr - sizeof(ut32), sizeof(cases[0].text)), "byte count");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		ut64 offset = bstr;
		for (size_t j = 0; j < RZ_ARRAY_SIZE(cases[i].text); j++) {
			mu_assert_true(rz_buf_write_le16_offset(buf, &offset, cases[i].text[j]), "string");
		}
		RzBinFile *bf = open_branch(bin, buf, 0);
		mu_assert_notnull(bf, "load");
		mu_assert_streq(bf->o->plugin->name, "vb6", "P-code");
		const RzPVector *strings = rz_bin_object_get_strings(bf->o);
		mu_assert_eq(strings ? rz_pvector_len(strings) : 0, cases[i].string ? 1 : 0, "literals");
		if (cases[i].string) {
			RzBinString *str = rz_pvector_at(strings, 0);
			mu_assert_streq(str->string, cases[i].string, "decoded literal");
		}
		rz_bin_file_delete(bin, bf);
	}
	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static bool test_rz_bin_vb6_load_address(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *exe = rz_buf_new_slurp("bins/vb6/branch.exe");
	mu_assert_notnull(exe, "VB6 fixture");
	// rz_bin_open() slices the file at the load address, which it then adds
	// to the physical addresses of the maps.
	ut64 loadaddr = 0x1000;
	ut64 size = rz_buf_size(exe);
	RzBuffer *file = rz_buf_new_empty(loadaddr + size);
	ut8 *bytes = malloc(size);
	mu_assert_true(file && bytes && rz_buf_read_at(exe, 0, bytes, size) == size, "read fixture");
	mu_assert_eq(rz_buf_write_at(file, loadaddr, bytes, size), size, "embed fixture");
	RzBuffer *slice = rz_buf_new_slice(file, loadaddr, size);
	RzBinFile *bf = open_branch(bin, slice, loadaddr);
	mu_assert_notnull(bf, "load");
	mu_assert_streq(bf->o->plugin->name, "vb6", "P-code");
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_true(analysis && rz_analysis_use(analysis, "vb6"), "VB6 analysis");
	rz_bin_bind(bin, rz_analysis_get_bin_bind(analysis));
	RzAnalysisOp op;
	const ut8 *call = bytes + BRANCH_CALL;
	mu_assert_eq(rz_analysis_op(analysis, &op, BRANCH_CALL_VA, call, size - BRANCH_CALL, 0), 5, "ImpAdCallFPR4");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_CALL, "call through a thunk");
	mu_assert_eq(op.jump, BRANCH_CALLEE_VA, "local callee");
	rz_analysis_op_fini(&op);
	rz_analysis_free(analysis);
	free(bytes);
	rz_buf_free(slice);
	rz_buf_free(file);
	rz_buf_free(exe);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

// bins/vb6/compiled/docs/docs.dll
#define DOCS_DLL_MAIN            0x1088
#define DOCS_VB_HEADER           0x11ec
#define DOCS_UNREGISTER_SERVER   0x204c
#define DOCS_CAN_UNLOAD_NOW      0x208e
#define DOCS_EXPORT_FUNCTIONS    0x2358
#define DOCS_UNREGISTER_EXPORT   3
#define DOCS_LEDGER_METHOD_COUNT 0x167c

static bool test_rz_bin_vb6_dll(void) {
	const char *file = "bins/vb6/compiled/docs/docs.dll";
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = file;
	RzBuffer *buf = rz_buf_new_slurp(file);
	mu_assert_notnull(buf, "VB6 fixture");
	// A custom DllMain leaves the COM export stubs intact.
	mu_assert_true(rz_buf_write8_at(buf, DOCS_DLL_MAIN, 0xc3), "replace DllMain");
	// The first export has the stub of DllCanUnloadNow, which passes an
	// address without the VB5! signature: pop eax; push <.text>; push eax; jmp
	const ut8 decoy[] = { 0x58, 0x68, 0x00, 0x10, 0x00, 0x11, 0x50, 0xe9, 0x00, 0x00, 0x00, 0x00 };
	mu_assert_eq(rz_buf_write_at(buf, DOCS_UNREGISTER_SERVER, decoy, sizeof(decoy)), sizeof(decoy), "decoy stub");
	mu_assert_true(rz_buf_write_le32_at(buf, DOCS_EXPORT_FUNCTIONS, DOCS_UNREGISTER_SERVER), "first export");
	mu_assert_true(rz_buf_write_le32_at(buf, DOCS_EXPORT_FUNCTIONS + DOCS_UNREGISTER_EXPORT * sizeof(ut32), DOCS_CAN_UNLOAD_NOW), "last export");
	// Ledger's descriptor counts one method name, its ObjectInfo two methods.
	mu_assert_true(rz_buf_write_le32_at(buf, DOCS_LEDGER_METHOD_COUNT, 1), "name count");
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "load");
	mu_assert_streq(bf->o->plugin->name, "vb6", "VBHeader from a later export");
	mu_assert_true(bin_obj_has_symbol(bf->o, "Ledger.Post"), "named method");
	mu_assert_true(bin_obj_has_symbol(bf->o, "Ledger.proc_1"), "method past the name table");
	rz_bin_file_delete(bin, bf);

	mu_assert_true(rz_buf_write_le32_at(buf, DOCS_VB_HEADER, 0), "clear signature");
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open DLL as PE");
	mu_assert_streq(bf->o->plugin->name, "pe", "export stubs alone do not identify P-code");
	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static RzBinFile *open_patched_pe(RzBin *bin, const ut8 *data, size_t size, size_t offset, const ut32 *words, size_t count) {
	ut8 *copy = rz_mem_dup(data, size);
	if (!copy) {
		return NULL;
	}
	for (size_t i = 0; i < count; i++) {
		rz_write_le32(copy + offset + i * sizeof(ut32), words[i]);
	}
	RzBuffer *buf = rz_buf_new_with_bytes(copy, size);
	free(copy);
	if (!buf) {
		return NULL;
	}
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "patched.dll";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

bool test_rz_bin_pe_malformed_exports_relocs(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	size_t size = 0;
	ut8 *data = (ut8 *)rz_file_slurp("bins/pe/Lab05-01.dll", &size);
	mu_assert_notnull(data, "slurp Lab05-01.dll");
	mu_assert_eq(size, 134085, "Lab05-01.dll size");
	const size_t export_functions = 0x16750 + 20; // NumberOfFunctions, then NumberOfNames
	const size_t reloc_block = 0x1e600;
	const size_t reloc_directory = 0x1b0;

	RzBinFile *bf = open_patched_pe(bin, data, size, 0, NULL, 0);
	mu_assert_notnull(bf, "open Lab05-01.dll");
	mu_assert_notnull(bf->o->relocs, "relocs");
	const size_t relocs_count = bf->o->relocs->relocs_count;
	mu_assert_true(relocs_count > 1000, "number of relocs");
	const size_t symbols_count = rz_pvector_len(rz_bin_object_get_symbols(bf->o));
	rz_bin_file_delete(bin, bf);

	// the counts must neither wrap nor be allocated before checking them
	const ut32 counts[][2] = {
		{ UT32_MAX, 9 },
		{ 9, UT32_MAX },
		{ 0xffff, 9 },
		{ 9, 0x10000 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(counts); i++) {
		bf = open_patched_pe(bin, data, size, export_functions, counts[i], 2);
		mu_assert_notnull(bf, "open PE with too many exports");
		mu_assert_eq(rz_pvector_len(rz_bin_object_get_symbols(bf->o)), symbols_count - 9, "no exports");
		rz_bin_file_delete(bin, bf);
	}

	// an empty block, then the rest of the first block: its first 4 entries are now a header
	mu_assert_eq(rz_read_le32(data + reloc_block + 4), 0x174, "size of the first block");
	const ut32 blocks[] = { 0x1000, 8, 0x1000, 0x174 - 8 };
	bf = open_patched_pe(bin, data, size, reloc_block, blocks, RZ_ARRAY_SIZE(blocks));
	mu_assert_notnull(bf, "open PE with an empty reloc block");
	mu_assert_notnull(bf->o->relocs, "relocs after an empty block");
	mu_assert_eq(bf->o->relocs->relocs_count, relocs_count - 4, "relocs after an empty block");
	rz_bin_file_delete(bin, bf);

	// a directory without an address is not one at the offset 0
	const ut32 no_address[] = { 0, 0x1850 };
	bf = open_patched_pe(bin, data, size, reloc_directory, no_address, RZ_ARRAY_SIZE(no_address));
	mu_assert_notnull(bf, "open PE without relocs");
	mu_assert_true(!bf->o->relocs || !bf->o->relocs->relocs_count, "no relocs");
	rz_bin_file_delete(bin, bf);

	free(data);
	rz_bin_free(bin);
	mu_end;
}

bool test_bin_pe64_function_ranges(void) {
	/* 1. AMD64 PE64 with CHAININFO entries (bins/pe/cpp_sample.exe) */
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *f = rz_core_file_open(core, "bins/pe/cpp_sample.exe", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open cpp_sample.exe");
	mu_assert_true(rz_core_bin_load(core, NULL, UT64_MAX), "load cpp_sample.exe");

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "cur binfile");
	mu_assert_streq(bf->o->plugin->name, "pe64", "pe64 plugin loaded");
	bool is_vaddr = false;
	const RzVector /*<RzInterval>*/ *franges = rz_bin_file_get_function_ranges(bf, &is_vaddr);
	mu_assert_true(is_vaddr, "PE64 function ranges should be virtual addresses");
	mu_assert_notnull(franges, "function ranges vector");
	mu_assert_eq(rz_vector_len(franges), 100, "100 valid ranges (14 UNW_FLAG_CHAININFO skipped)");
	bool cached_is_vaddr = false;
	mu_assert_ptreq(rz_bin_file_get_function_ranges(bf, &cached_is_vaddr), franges, "cached function ranges pointer");
	mu_assert_true(cached_is_vaddr, "cached is_vaddr should match");
	const RzInterval *fr0 = rz_vector_index_ptr(franges, 0);
	mu_assert_notnull(fr0, "first range");
	mu_assert_eq(fr0->addr, 0x140001510ULL, "cpp_sample range 0 addr");
	mu_assert_eq(fr0->size, 0x44ULL, "cpp_sample range 0 size");
	const RzInterval *fr;
	bool found_chained = false;
	rz_vector_foreach (franges, fr) {
		if (fr->addr == 0x140001a26ULL) {
			found_chained = true;
			break;
		}
	}
	mu_assert_false(found_chained, "UNW_FLAG_CHAININFO entry skipped");
	rz_core_free(core);

	/* 2. AMD64 PE64 bound clamping & aa discovery (bins/pe/seh_x64.exe) */
	core = rz_core_new();
	f = rz_core_file_open(core, "bins/pe/seh_x64.exe", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open seh_x64.exe");
	mu_assert_true(rz_core_bin_load(core, NULL, UT64_MAX), "load seh_x64.exe");

	bf = rz_bin_cur(core->bin);
	is_vaddr = false;
	franges = rz_bin_file_get_function_ranges(bf, &is_vaddr);
	mu_assert_true(is_vaddr, "seh_x64 function ranges should be virtual addresses");
	mu_assert_eq(rz_vector_len(franges), 31, "31 valid .pdata ranges in seh_x64.exe");
	fr0 = rz_vector_index_ptr(franges, 0);
	mu_assert_eq(fr0->addr, 0x140001010ULL, "seh_x64 range 0 addr");
	mu_assert_eq(fr0->size, 0x9fULL, "seh_x64 range 0 size");

	rz_core_analysis_all(core);
	RzAnalysisFunction *entry0 = rz_analysis_get_function_at(core->analysis, 0x1400014a8ULL);
	mu_assert_notnull(entry0, "entry0 recovered");
	mu_assert_true(rz_analysis_function_max_addr(entry0) <= 0x1400014baULL, "entry0 clamped to .pdata range");
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x140001010ULL), "aa finds .pdata function");
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x140001c60ULL), "Pass 2 recovers non-range call target");
	rz_core_free(core);

	/* 3. AMD64 PE64 with io.va=false and shifted base (tests rz_bin_object_v2p) */
	core = rz_core_new();
	rz_config_set_bool(core->config, "io.va", false);
	f = rz_core_file_open(core, "bins/pe/seh_x64.exe", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open seh_x64.exe for io.va=false");
	mu_assert_true(rz_core_bin_load(core, NULL, 0x200000000ULL), "load seh_x64.exe shifted base");
	rz_core_analysis_all(core);
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x410ULL), "aa finds .pdata function at paddr 0x410");
	rz_core_free(core);

	/* 4. analysis.limits intersection */
	core = rz_core_new();
	f = rz_core_file_open(core, "bins/pe/seh_x64.exe", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open seh_x64.exe for limits");
	mu_assert_true(rz_core_bin_load(core, NULL, UT64_MAX), "load seh_x64.exe for limits");
	rz_analysis_set_limits(core->analysis, 0x140001010ULL, 0x14000104cULL);
	rz_core_analysis_all(core);
	RzAnalysisFunction *fcn0 = rz_analysis_get_function_at(core->analysis, 0x140001010ULL);
	mu_assert_notnull(fcn0, "in-limit range recovered");
	mu_assert_true(rz_analysis_function_max_addr(fcn0) <= 0x14000104cULL, "range intersected with analysis.to");
	mu_assert_null(rz_analysis_get_function_at(core->analysis, 0x1400010b0ULL), "out-of-limit range skipped");
	rz_core_free(core);

	/* 5. ARM64 PE64: packed (flag == 1) + .xdata (flag == 0) and pe64_trycatch safety */
	core = rz_core_new();
	f = rz_core_file_open(core, "bins/pe/hello_world_arm/hello_world_arm64.exe", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open hello_world_arm64.exe");
	mu_assert_true(rz_core_bin_load(core, NULL, UT64_MAX), "load hello_world_arm64.exe");

	bf = rz_bin_cur(core->bin);
	mu_assert_streq(bf->o->plugin->name, "pe64", "arm64 pe64 plugin loaded");
	const RzPVector /*<RzBinTrycatch *>*/ *tc = rz_bin_file_get_trycatch(bf);
	mu_assert_notnull(tc, "arm64 trycatch returns empty vector without crashing");
	mu_assert_eq(rz_pvector_len(tc), 0, "arm64 trycatch empty");

	is_vaddr = false;
	franges = rz_bin_file_get_function_ranges(bf, &is_vaddr);
	mu_assert_true(is_vaddr, "arm64 function ranges should be virtual addresses");
	mu_assert_notnull(franges, "arm64 function ranges vector");
	mu_assert_eq(rz_vector_len(franges), 22, "22 valid arm64 ranges (14 packed + 8 .xdata)");
	fr0 = rz_vector_index_ptr(franges, 0);
	const RzInterval *fr1 = rz_vector_index_ptr(franges, 1);
	mu_assert_eq(fr0->addr, 0x140001000ULL, "arm64 packed range 0 addr");
	mu_assert_eq(fr0->size, 0x24ULL, "arm64 packed range 0 size");
	mu_assert_eq(fr1->addr, 0x140001028ULL, "arm64 .xdata range 1 addr");
	mu_assert_eq(fr1->size, 0xb4ULL, "arm64 .xdata range 1 size");
	rz_core_analysis_all(core);
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x140001000ULL), "aa finds arm64 packed .pdata function");
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x140001028ULL), "aa finds arm64 .xdata .pdata function");
	rz_core_free(core);

	mu_end;
}

bool test_rz_bin_pyc_cache_and_destroy(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new pyc");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new pyc");
	rz_io_bind(io, &bin->iob);

	static const struct {
		const char *path;
		bool expect_strings;
	} pyc_bins[] = {
		{ "bins/pyc/py310.pyc", true },
		{ "bins/pyc/pyc314.pyc", true },
		{ "bins/pyc/py27.pyc", false },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(pyc_bins); i++) {
		RzBinOptions opt = { 0 };
		rz_bin_options_init(&opt, 0, 0, 0, false);
		RzBinFile *bf = rz_bin_open(bin, pyc_bins[i].path, &opt);
		mu_assert_notnull(bf, "open pyc testbin");
		mu_assert_notnull(bf->o, "pyc bin object");
		mu_assert_streq(bf->o->plugin->name, "pyc", "pyc plugin selected");

		const RzPVector *strs = rz_bin_object_get_strings(bf->o);
		mu_assert_notnull(strs, "pyc strings present");
		if (pyc_bins[i].expect_strings) {
			mu_assert_true(rz_pvector_len(strs) > 0, "pyc strings non-empty");
		} else {
			mu_assert_eq(rz_pvector_len(strs), 0, "py27 strings empty");
		}

		// Re-invoke plugin->strings() to verify deep-copy ownership from strings_cache
		RzPVector *cloned = bf->o->plugin->strings(bf);
		mu_assert_notnull(cloned, "pyc strings re-cloned");
		mu_assert_eq(rz_pvector_len(cloned), rz_pvector_len(strs), "cloned strings count matches");
		rz_pvector_free(cloned);

		// Verify destroy() clears bin_obj and is idempotent, and strings() handles NULL bin_obj/cache
		bf->o->plugin->destroy(bf);
		mu_assert_null(bf->o->bin_obj, "bin_obj cleared after destroy");
		mu_assert_null(bf->o->plugin->strings(bf), "strings returns NULL when bin_obj is NULL");
		bf->o->plugin->destroy(bf);

		// Re-run load_buffer() without entries() so pyc != NULL && pyc->strings_cache == NULL
		mu_assert_true(bf->o->plugin->load_buffer(bf, bf->o, bf->buf, bf->o->kv), "reload pyc without cache");
		mu_assert_null(bf->o->plugin->strings(bf), "strings returns NULL when strings_cache is NULL");
		rz_bin_file_delete(bin, bf);
	}
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

#define MOCK_FAIL_XTR_MAGIC "FAILXTR!"
#define MOCK_OK_XTR_MAGIC   "OKXTRBUF"
#define MOCK_XTR_MAGIC_LEN  (sizeof(MOCK_FAIL_XTR_MAGIC) - 1)

typedef struct {
	RzBinFile *expected_bf;
	RzBinObject *expected_old_obj;
	RzBinObject *expected_new_obj;
	RzBuffer *expected_old_buf;
	int event_count;
	int destroy_count;
	int event_count_at_destroy;
	bool failed_unexpected;
} ObjReplacedTracker;

static void event_obj_replaced_cb(RzEvent *ev, int type, void *user, void *data) {
	ObjReplacedTracker *tracker = user;
	if (type != RZ_EVENT_BIN_OBJECT_REPLACED) {
		tracker->failed_unexpected = true;
		return;
	}
	RzEventBinObjectReplaced *bev = data;
	if (!bev || bev->bf != tracker->expected_bf) {
		tracker->failed_unexpected = true;
		return;
	}
	if (tracker->expected_new_obj && bev->bf->o != tracker->expected_new_obj) {
		tracker->failed_unexpected = true;
		return;
	}
	tracker->event_count++;
}

static void mock_bin_plugin_destroy(RzBinFile *bf) {
	if (!bf || !bf->o || !bf->o->bin_obj) {
		return;
	}
	ObjReplacedTracker *tracker = bf->o->bin_obj;
	if (bf != tracker->expected_bf || bf->o != tracker->expected_old_obj ||
		(tracker->expected_old_buf && bf->buf != tracker->expected_old_buf)) {
		tracker->failed_unexpected = true;
		return;
	}
	tracker->event_count_at_destroy = tracker->event_count;
	tracker->destroy_count++;
	bf->o->bin_obj = NULL;
}

static RzBinPlugin mock_obj_replaced_plugin = {
	.name = "mock_obj_replaced",
	.desc = "Mock plugin for rz_bin_file_set_obj event test",
	.destroy = &mock_bin_plugin_destroy,
};

static RzBinPlugin mock_no_destroy_plugin = {
	.name = "mock_no_destroy",
	.desc = "Mock plugin without destroy callback",
};

static bool mock_fail_check_buffer(RzBuffer *b) {
	ut8 magic[MOCK_XTR_MAGIC_LEN] = { 0 };
	return rz_buf_read_at(b, 0, magic, sizeof(magic)) == sizeof(magic) &&
		!memcmp(magic, MOCK_FAIL_XTR_MAGIC, sizeof(magic));
}

static bool mock_fail_load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	return false;
}

static RzBinPlugin mock_fail_load_plugin = {
	.name = "mock_fail_load",
	.desc = "Mock plugin whose load_buffer fails",
	.check_buffer = &mock_fail_check_buffer,
	.load_buffer = &mock_fail_load_buffer,
};

static RzBinObject *make_empty_bin_obj(void) {
	RzBinObject *obj = RZ_NEW0(RzBinObject);
	if (!obj) {
		return NULL;
	}
	obj->info = RZ_NEW0(RzBinInfo);
	if (!obj->info) {
		free(obj);
		return NULL;
	}
	return obj;
}

bool test_rz_bin_file_set_obj_event(void) {
	RzIO *io = rz_io_new();
	RzBin *bin = rz_bin_new();
	rz_io_bind(io, &bin->iob);

	ObjReplacedTracker tracker = { 0 };
	rz_event_hook(bin->event, RZ_EVENT_BIN_OBJECT_REPLACED, event_obj_replaced_cb, &tracker);

	RzBinOptions opt = { 0 };
	RzBinFile *bf = rz_bin_open(bin, "hex://42424242424242", &opt);
	mu_assert_notnull(bf, "open file");
	mu_assert_notnull(bf->o, "initial bin object");
	mu_assert_eq(tracker.event_count, 0, "no object replaced event on initial open");
	mu_assert_false(tracker.failed_unexpected, "no unexpected event on open");

	// Re-applying the same object or updating with NULL must not emit RZ_EVENT_BIN_OBJECT_REPLACED
	mu_assert_true(rz_bin_file_set_obj(bf, bf->o), "setting same obj succeeds");
	mu_assert_true(rz_bin_file_set_obj(bf, NULL), "updating current obj succeeds");
	mu_assert_eq(tracker.event_count, 0, "no event when object is unchanged");

	// Replace initial object with obj1 (backed by mock plugin with destroy hook)
	RzBinObject *obj1 = make_empty_bin_obj();
	mu_assert_notnull(obj1, "alloc obj1");
	obj1->plugin = &mock_obj_replaced_plugin;
	obj1->bin_obj = &tracker;

	tracker.expected_bf = bf;
	tracker.expected_old_obj = bf->o;
	tracker.expected_new_obj = obj1;
	tracker.expected_old_buf = bf->buf;
	mu_assert_true(rz_bin_file_set_obj(bf, obj1), "replace initial object with obj1");
	mu_assert_ptreq(bf->o, obj1, "bf->o updated to obj1");
	mu_assert_eq(tracker.event_count, 1, "RZ_EVENT_BIN_OBJECT_REPLACED emitted once");
	mu_assert_eq(tracker.destroy_count, 0, "original any plugin has no mock destroy");
	mu_assert_false(tracker.failed_unexpected, "event matched expected bf and new obj");

	// Replace obj1 with obj2 (plugin with NULL destroy) and verify destroy precedes event
	RzBinObject *obj2 = make_empty_bin_obj();
	mu_assert_notnull(obj2, "alloc obj2");
	obj2->plugin = &mock_no_destroy_plugin;

	tracker.expected_old_obj = obj1;
	tracker.expected_new_obj = obj2;
	tracker.expected_old_buf = bf->buf;
	mu_assert_true(rz_bin_file_set_obj(bf, obj2), "replace obj1 with obj2");
	mu_assert_ptreq(bf->o, obj2, "bf->o updated to obj2");
	mu_assert_eq(tracker.event_count, 2, "RZ_EVENT_BIN_OBJECT_REPLACED emitted twice");
	mu_assert_eq(tracker.destroy_count, 1, "superseded plugin->destroy invoked once");
	mu_assert_eq(tracker.event_count_at_destroy, 1, "plugin->destroy ran before RZ_EVENT_BIN_OBJECT_REPLACED");
	mu_assert_false(tracker.failed_unexpected, "no unexpected callbacks");

	// Replace obj2 (plugin with destroy == NULL) with obj3 (plugin == NULL)
	RzBinObject *obj3 = make_empty_bin_obj();
	mu_assert_notnull(obj3, "alloc obj3");
	tracker.expected_old_obj = obj2;
	tracker.expected_new_obj = obj3;
	mu_assert_true(rz_bin_file_set_obj(bf, obj3), "replace obj2 (no destroy) with obj3");
	mu_assert_ptreq(bf->o, obj3, "bf->o updated to obj3");
	mu_assert_eq(tracker.event_count, 3, "RZ_EVENT_BIN_OBJECT_REPLACED emitted thrice");
	mu_assert_false(tracker.failed_unexpected, "no unexpected callbacks");

	// Replace obj3 (plugin == NULL) when bf->rbin->event is NULL
	RzBinObject *obj4 = make_empty_bin_obj();
	mu_assert_notnull(obj4, "alloc obj4");
	RzEvent *saved_event = bin->event;
	bin->event = NULL;
	mu_assert_true(rz_bin_file_set_obj(bf, obj4), "replace obj3 without bin->event");
	bin->event = saved_event;
	mu_assert_ptreq(bf->o, obj4, "bf->o updated to obj4");
	mu_assert_eq(tracker.event_count, 3, "no event emitted when bin->event is NULL");

	// Replace obj4 when bf->rbin is NULL
	RzBinObject *obj5 = make_empty_bin_obj();
	mu_assert_notnull(obj5, "alloc obj5");
	RzBin *saved_rbin = bf->rbin;
	bf->rbin = NULL;
	mu_assert_true(rz_bin_file_set_obj(bf, obj5), "replace obj4 without bf->rbin");
	bf->rbin = saved_rbin;
	mu_assert_ptreq(bf->o, obj5, "bf->o updated to obj5");
	mu_assert_eq(tracker.event_count, 3, "no event emitted when bf->rbin is NULL");

	// Failed rz_bin_file_set_xtr_data_as_current_obj restores bf->buf and bf->o without leaking data->buf
	mu_assert_true(rz_bin_plugin_add(bin, &mock_fail_load_plugin), "register mock_fail_load");
	RzBuffer *orig_buf = bf->buf;
	RzBinXtrData xtr_data = {
		.buf = rz_buf_new_with_bytes((const ut8 *)MOCK_FAIL_XTR_MAGIC, MOCK_XTR_MAGIC_LEN),
		.size = MOCK_XTR_MAGIC_LEN,
		.offset = 0,
	};
	mu_assert_notnull(xtr_data.buf, "alloc failing xtr buf");
	RzBinObjectLoadOptions load_opts = { 0 };
	mu_assert_false(rz_bin_file_set_xtr_data_as_current_obj(bin, bf, &load_opts, &xtr_data),
		"xtr switch fails when plugin load_buffer returns false");
	mu_assert_ptreq(bf->buf, orig_buf, "bf->buf restored on xtr object load failure");
	mu_assert_ptreq(bf->o, obj5, "bf->o unchanged on xtr object load failure");
	mu_assert_eq(tracker.event_count, 3, "no event emitted on failed xtr switch");
	rz_buf_free(xtr_data.buf);

	// Successful rz_bin_file_set_xtr_data_as_current_obj destroys old_o with old_buf intact
	obj5->plugin = &mock_obj_replaced_plugin;
	obj5->bin_obj = &tracker;
	tracker.expected_old_obj = obj5;
	tracker.expected_new_obj = NULL;
	tracker.expected_old_buf = orig_buf;
	RzBinXtrMetadata ok_meta = {
		.arch = "x86",
		.bits = 64,
		.machine = "x86_64",
		.type = "Executable file",
	};
	RzBinXtrData ok_xtr = {
		.buf = rz_buf_new_with_bytes((const ut8 *)MOCK_OK_XTR_MAGIC, sizeof(MOCK_OK_XTR_MAGIC) - 1),
		.size = sizeof(MOCK_OK_XTR_MAGIC) - 1,
		.offset = 0,
		.file_count = 2,
		.metadata = &ok_meta,
	};
	mu_assert_notnull(ok_xtr.buf, "alloc ok xtr buf");
	mu_assert_true(rz_bin_file_set_xtr_data_as_current_obj(bin, bf, &load_opts, &ok_xtr),
		"xtr switch succeeds and destroys superseded object");
	mu_assert_eq(tracker.event_count, 4, "RZ_EVENT_BIN_OBJECT_REPLACED emitted on xtr switch");
	mu_assert_eq(tracker.destroy_count, 2, "old_o plugin->destroy invoked on xtr switch");
	mu_assert_eq(tracker.event_count_at_destroy, 3, "xtr switch destroy ran before RZ_EVENT_BIN_OBJECT_REPLACED");
	mu_assert_false(tracker.failed_unexpected, "xtr switch event and destroy saw expected bf, old_o, and old_buf");
	mu_assert_ptreq(bf->buf, ok_xtr.buf, "bf->buf updated to new xtr buffer");
	rz_buf_free(ok_xtr.buf);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_elf_eh_frame_function_ranges(void) {
	/* 1. ELF64 LE with .eh_frame: recovers 4 .text FDEs and skips .plt FDE (0x4003d0..0x400410) */
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, UT64_MAX, 0, false);
	RzBinFile *bf = rz_bin_open(bin, "bins/elf/analysis/hello-linux-x86_64", &opt);
	mu_assert_notnull(bf, "open hello-linux-x86_64");
	bool is_vaddr = false;
	const RzVector *franges = rz_bin_file_get_function_ranges(bf, &is_vaddr);
	mu_assert_true(is_vaddr, "elf64 function ranges should be virtual addresses");
	mu_assert_notnull(franges, "elf64 function ranges");
	mu_assert_eq(rz_vector_len(franges), 4, "4 .text FDEs (.plt FDE skipped)");
	bool has_entry = false;
	bool has_main = false;
	bool has_plt = false;
	const RzInterval *fr;
	rz_vector_foreach (franges, fr) {
		if (fr->addr == 0x400410 && fr->size == 0x2a) {
			has_entry = true;
		} else if (fr->addr == 0x4004fc && fr->size == 0x15) {
			has_main = true;
		} else if (fr->addr == 0x4003d0) {
			has_plt = true;
		}
	}
	mu_assert_true(has_entry, "elf64 entry FDE recovered");
	mu_assert_true(has_main, "elf64 main FDE recovered");
	mu_assert_false(has_plt, "elf64 .plt FDE skipped");
	rz_bin_free(bin);
	rz_io_free(io);

	/* 2. Sectionless ELF64 (e_shnum=0): PT_GNU_EH_FRAME fallback recovers FDEs */
	bin = rz_bin_new();
	io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	rz_bin_options_init(&opt, 0, UT64_MAX, 0, false);
	bf = rz_bin_open(bin, "bins/elf/analysis/dynamic-poffset", &opt);
	mu_assert_notnull(bf, "open sectionless dynamic-poffset");
	is_vaddr = false;
	franges = rz_bin_file_get_function_ranges(bf, &is_vaddr);
	mu_assert_true(is_vaddr, "sectionless elf64 ranges should be virtual addresses");
	mu_assert_notnull(franges, "sectionless elf64 function ranges");
	mu_assert_true(rz_vector_len(franges) >= 4, "PT_GNU_EH_FRAME recovers >= 4 FDEs");
	rz_vector_foreach (franges, fr) {
		mu_assert_true(fr->size > 0, "valid sectionless FDE bounds");
	}
	rz_bin_free(bin);
	rz_io_free(io);

	/* 3. ELF32 PIE with zPLR CIE (P=0x9b indirect pcrel sdata4) + base-address rebasing */
	bin = rz_bin_new();
	io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	rz_bin_options_init(&opt, 0, 0, 0, false);
	bf = rz_bin_open(bin, "bins/elf/redpill", &opt);
	mu_assert_notnull(bf, "open elf32 redpill");
	is_vaddr = false;
	franges = rz_bin_file_get_function_ranges(bf, &is_vaddr);
	mu_assert_true(is_vaddr, "elf32 zPLR ranges should be virtual addresses");
	mu_assert_notnull(franges, "elf32 zPLR function ranges");
	size_t redpill_cnt = rz_vector_len(franges);
	mu_assert_true(redpill_cnt >= 15, "elf32 zPLR recovers FDEs");
	const RzInterval *first0 = rz_vector_index_ptr(franges, 0);
	ut64 orig_addr = first0->addr;
	ut64 orig_size = first0->size;
	bool redpill_has_plt = false;
	rz_vector_foreach (franges, fr) {
		if (fr->addr == 0xd70) {
			redpill_has_plt = true;
		}
	}
	mu_assert_false(redpill_has_plt, "elf32 .plt FDE skipped");
	rz_bin_free(bin);
	rz_io_free(io);

	bin = rz_bin_new();
	io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	rz_bin_options_init(&opt, 0, 0x500000, 0, false);
	bf = rz_bin_open(bin, "bins/elf/redpill", &opt);
	mu_assert_notnull(bf, "open rebased elf32 redpill");
	is_vaddr = false;
	franges = rz_bin_file_get_function_ranges(bf, &is_vaddr);
	mu_assert_true(is_vaddr, "rebased elf32 ranges should be virtual addresses");
	mu_assert_notnull(franges, "rebased elf32 function ranges");
	mu_assert_eq(rz_vector_len(franges), redpill_cnt, "rebased elf32 FDE count preserved");
	const RzInterval *first_rebased = rz_vector_index_ptr(franges, 0);
	mu_assert_eq(first_rebased->addr, orig_addr + 0x500000, "rebased addr shifted by baddr");
	mu_assert_eq(first_rebased->size, orig_size, "rebased size preserved");
	rz_bin_free(bin);
	rz_io_free(io);

	/* 4. Big-endian ELF64 .eh_frame (PowerPC64) */
	bin = rz_bin_new();
	io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	rz_bin_options_init(&opt, 0, UT64_MAX, 0, false);
	bf = rz_bin_open(bin, "bins/elf/ppc/emulateme-ppc64be", &opt);
	mu_assert_notnull(bf, "open emulateme-ppc64be");
	is_vaddr = false;
	franges = rz_bin_file_get_function_ranges(bf, &is_vaddr);
	mu_assert_true(is_vaddr, "ppc64be ranges should be virtual addresses");
	mu_assert_notnull(franges, "ppc64be function ranges");
	mu_assert_eq(rz_vector_len(franges), 2, "ppc64be recovers 2 FDEs");
	const RzInterval *be0 = rz_vector_index_ptr(franges, 0);
	const RzInterval *be1 = rz_vector_index_ptr(franges, 1);
	mu_assert_eq(be0->addr, 0x100494, "ppc64be FDE 0 addr");
	mu_assert_eq(be0->size, 0x130, "ppc64be FDE 0 size");
	mu_assert_eq(be1->addr, 0x1005c4, "ppc64be FDE 1 addr");
	mu_assert_eq(be1->size, 0x104, "ppc64be FDE 1 size");
	rz_bin_free(bin);
	rz_io_free(io);

	/* 5. Real multi-arch ELF testbins exercising CIE v3, zRS, aligned, absptr, sdata8, udata4/8, and sectionless ELF32 */
	const char *extra_bins[] = {
		"bins/elf/riscv_bitmanip",
		"bins/elf/riscv_bitmanip_32",
		"bins/elf/ifunc_rel64",
		"bins/elf/elf-solaris-sparc-ls",
		"bins/elf/analysis/go_stripped",
		"bins/elf/analysis/mips64r2-ld-2.28.so",
		"bins/elf/ppc/emulateme-ppc64le",
		"bins/elf/analysis/clark",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(extra_bins); i++) {
		bin = rz_bin_new();
		io = rz_io_new();
		rz_io_bind(io, &bin->iob);
		rz_bin_options_init(&opt, 0, UT64_MAX, 0, false);
		bf = rz_bin_open(bin, extra_bins[i], &opt);
		mu_assert_notnull(bf, extra_bins[i]);
		is_vaddr = false;
		franges = rz_bin_file_get_function_ranges(bf, &is_vaddr);
		mu_assert_true(is_vaddr, extra_bins[i]);
		mu_assert_notnull(franges, extra_bins[i]);
		mu_assert_true(rz_vector_len(franges) > 0, extra_bins[i]);
		rz_bin_free(bin);
		rz_io_free(io);
	}

	/* 5b. Relocatable object, core dump, and ELF without .eh_frame return NULL/empty cleanly */
	const char *skip_bins[] = {
		"bins/elf/x86_64_relocs.o",
		"bins/elf/core/core-linux-x86",
		"bins/elf/msp430.elf",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(skip_bins); i++) {
		bin = rz_bin_new();
		io = rz_io_new();
		rz_io_bind(io, &bin->iob);
		rz_bin_options_init(&opt, 0, UT64_MAX, 0, false);
		bf = rz_bin_open(bin, skip_bins[i], &opt);
		mu_assert_notnull(bf, skip_bins[i]);
		is_vaddr = true;
		franges = rz_bin_file_get_function_ranges(bf, &is_vaddr);
		mu_assert_false(is_vaddr, skip_bins[i]);
		mu_assert_true(!franges || rz_vector_empty(franges), skip_bins[i]);
		rz_bin_free(bin);
		rz_io_free(io);
	}

	/* 6. In-memory copy of hello-linux-x86_64 exercising CIE v4, textrel/datarel, udata2/sdata2/uleb/sleb, DWARF64, and unknown aug */
	size_t fsz = 0;
	char *fbuf = rz_file_slurp("bins/elf/analysis/hello-linux-x86_64", &fsz);
	mu_assert_notnull(fbuf, "slurp hello-linux-x86_64");
	mu_assert_true(fsz >= 0x608 + 0xd4, "hello-linux-x86_64 size");
	ut8 eh[0xd4] = { 0 };
	size_t p = 0;
	/* CIE v4 (zR, enc=0x22 textrel|udata2), len=16 (total 20) */
	rz_write_le32(eh + p, 16);
	p += 4;
	eh[p + 4] = 4;
	memcpy(eh + p + 5, "zR", 3);
	eh[p + 8] = 8;
	eh[p + 9] = 0;
	eh[p + 10] = 1;
	eh[p + 11] = 0x78;
	eh[p + 12] = 16;
	eh[p + 13] = 1;
	eh[p + 14] = 0x22;
	p += 16;
	/* FDE 1: textrel 0x400410 + 0x10, range 0x20 */
	rz_write_le32(eh + p, 8);
	rz_write_le32(eh + p + 4, 24);
	rz_write_le16(eh + p + 8, 0x10);
	rz_write_le16(eh + p + 10, 0x20);
	p += 12;
	/* CIE v1 (zR, enc=0x2a textrel|sdata2), len=16 */
	rz_write_le32(eh + p, 16);
	p += 4;
	eh[p + 4] = 1;
	memcpy(eh + p + 5, "zR", 3);
	eh[p + 8] = 1;
	eh[p + 9] = 0x78;
	eh[p + 10] = 16;
	eh[p + 11] = 1;
	eh[p + 12] = 0x2a;
	p += 16;
	/* FDE 2: textrel 0x400410 + 0x30, range 0x10 */
	rz_write_le32(eh + p, 8);
	rz_write_le32(eh + p + 4, 24);
	rz_write_le16(eh + p + 8, 0x30);
	rz_write_le16(eh + p + 10, 0x10);
	p += 12;
	/* CIE v1 (zR, enc=0x21 textrel|uleb128), len=16 */
	rz_write_le32(eh + p, 16);
	p += 4;
	eh[p + 4] = 1;
	memcpy(eh + p + 5, "zR", 3);
	eh[p + 8] = 1;
	eh[p + 9] = 0x78;
	eh[p + 10] = 16;
	eh[p + 11] = 1;
	eh[p + 12] = 0x21;
	p += 16;
	/* FDE 3: textrel 0x400410 + 0x40, range 0x10 */
	rz_write_le32(eh + p, 8);
	rz_write_le32(eh + p + 4, 24);
	eh[p + 8] = 0x40;
	eh[p + 9] = 0x10;
	p += 12;
	/* CIE v1 (zR, enc=0x29 textrel|sleb128), len=16 */
	rz_write_le32(eh + p, 16);
	p += 4;
	eh[p + 4] = 1;
	memcpy(eh + p + 5, "zR", 3);
	eh[p + 8] = 1;
	eh[p + 9] = 0x78;
	eh[p + 10] = 16;
	eh[p + 11] = 1;
	eh[p + 12] = 0x29;
	p += 16;
	/* FDE 4: textrel 0x400410 + 0x38, range 0x08 */
	rz_write_le32(eh + p, 8);
	rz_write_le32(eh + p + 4, 24);
	eh[p + 8] = 0x38;
	eh[p + 9] = 0x08;
	p += 12;
	/* CIE v1 (zR, enc=0x3b datarel|sdata4), len=16 */
	rz_write_le32(eh + p, 16);
	p += 4;
	eh[p + 4] = 1;
	memcpy(eh + p + 5, "zR", 3);
	eh[p + 8] = 1;
	eh[p + 9] = 0x78;
	eh[p + 10] = 16;
	eh[p + 11] = 1;
	eh[p + 12] = 0x3b;
	p += 16;
	/* FDE 5: datarel (.got=0x6008c8) + (-0x200448) = 0x400480, range 0x10 */
	rz_write_le32(eh + p, 12);
	rz_write_le32(eh + p + 4, 24);
	rz_write_le32(eh + p + 8, (ut32)(st32)-0x200448);
	rz_write_le32(eh + p + 12, 0x10);
	p += 16;
	/* DWARF64 CIE v1 with unknown aug letter 'X' */
	rz_write_le32(eh + p, UT32_MAX);
	rz_write_le64(eh + p + 4, 16);
	p += 12;
	eh[p + 4] = 1;
	memcpy(eh + p + 5, "zRX", 4);
	eh[p + 9] = 1;
	eh[p + 10] = 0x78;
	eh[p + 11] = 16;
	eh[p + 12] = 2;
	eh[p + 13] = 0x00;
	p += 16;
	memcpy(fbuf + 0x608, eh, sizeof(eh));

	bin = rz_bin_new();
	io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	char *uri = rz_str_newf("malloc://%" PFMT64u, (ut64)fsz);
	RzIODesc *desc = rz_io_open_nomap(io, uri, RZ_PERM_RW, 0);
	free(uri);
	mu_assert_notnull(desc, "open malloc:// for mutated elf64");
	mu_assert_true(rz_io_pwrite_at(io, 0, (const ut8 *)fbuf, fsz), "write mutated elf64");
	free(fbuf);
	rz_bin_options_init(&opt, desc->fd, UT64_MAX, 0, false);
	bf = rz_bin_open_io(bin, &opt);
	mu_assert_notnull(bf, "open mutated elf64");
	is_vaddr = false;
	franges = rz_bin_file_get_function_ranges(bf, &is_vaddr);
	mu_assert_true(is_vaddr, "mutated elf64 ranges should be virtual addresses");
	mu_assert_notnull(franges, "mutated elf64 function ranges");
	mu_assert_eq(rz_vector_len(franges), 5, "5 variant FDEs recovered");
	const RzInterval *v0 = rz_vector_index_ptr(franges, 0);
	const RzInterval *v4 = rz_vector_index_ptr(franges, 4);
	mu_assert_eq(v0->addr, 0x400420, "CIE v4 textrel|udata2 addr");
	mu_assert_eq(v0->size, 0x20, "CIE v4 textrel|udata2 size");
	mu_assert_eq(v4->addr, 0x400480, "datarel|sdata4 addr");
	mu_assert_eq(v4->size, 0x10, "datarel|sdata4 size");
	rz_bin_free(bin);
	rz_io_free(io);

	/* 7. Second in-memory pass on hello-linux-x86_64 covering indirect/aligned/malformed CIE/FDE edge cases */
	fbuf = rz_file_slurp("bins/elf/analysis/hello-linux-x86_64", &fsz);
	mu_assert_notnull(fbuf, "slurp hello-linux-x86_64 pass 2");
	memset(eh, 0, sizeof(eh));
	p = 0;
	/* CIE 0 (off 0): v1 zR indirect|pcrel|sdata4 (0x9b), len=16 -> ends at 20 */
	rz_write_le32(eh + p, 16);
	eh[p + 8] = 1;
	memcpy(eh + p + 9, "zR", 3);
	eh[p + 12] = 1;
	eh[p + 13] = 0x78;
	eh[p + 14] = 16;
	eh[p + 15] = 1;
	eh[p + 16] = 0x9b;
	p += 20;
	/* FDE 0 (off 20): pc_begin field at vaddr 0x400608+28=0x400624 -> points to 0x4006c4 (eh+0xbc, delta +0xa0) */
	rz_write_le32(eh + p, 12);
	rz_write_le32(eh + p + 4, 24);
	rz_write_le32(eh + p + 8, 0xa0);
	rz_write_le32(eh + p + 12, 0x10);
	p += 16;
	/* FDE 1 (off 36): bad indirect vaddr (unmapped) */
	rz_write_le32(eh + p, 12);
	rz_write_le32(eh + p + 4, 40);
	rz_write_le32(eh + p + 8, 0x10000000);
	rz_write_le32(eh + p + 12, 0x10);
	p += 16;
	/* CIE 1 (off 52): v1 zR aligned|absptr (0x50), len=13 -> ends at 69 (unaligned!) */
	rz_write_le32(eh + p, 13);
	eh[p + 8] = 1;
	memcpy(eh + p + 9, "zR", 3);
	eh[p + 12] = 1;
	eh[p + 13] = 0x78;
	eh[p + 14] = 16;
	eh[p + 15] = 1;
	eh[p + 16] = 0x50;
	p += 17;
	/* FDE 2 (off 69): pos=77 (rem=5 -> pads +3 to 80), absptr 0x400440 + range 0x10 */
	rz_write_le32(eh + p, 23);
	rz_write_le32(eh + p + 4, 21); /* 73 - 52 */
	rz_write_le64(eh + 80, 0x400440);
	rz_write_le64(eh + 88, 0x10);
	p += 27; /* off 96 */
	/* CIE 2 (off 96): bad version=2 (len=8) */
	rz_write_le32(eh + p, 8);
	eh[p + 8] = 2;
	p += 12; /* off 108 */
	/* CIE 3 (off 108): v4 with invalid addr_size=2 (len=12) */
	rz_write_le32(eh + p, 12);
	eh[p + 8] = 4;
	eh[p + 9] = 0;
	eh[p + 10] = 2;
	p += 16; /* off 124 */
	/* CIE 4 (off 124): v1 zR enc=0xff (DW_EH_PE_omit) -> FDE rejected */
	rz_write_le32(eh + p, 13);
	eh[p + 8] = 1;
	memcpy(eh + p + 9, "zR", 3);
	eh[p + 12] = 1;
	eh[p + 13] = 0x78;
	eh[p + 14] = 16;
	eh[p + 15] = 1;
	eh[p + 16] = 0xff;
	p += 17; /* off 141 */
	rz_write_le32(eh + p, 8);
	rz_write_le32(eh + p + 4, 21);
	p += 12; /* off 153 */
	/* CIE 5 (off 153): v1 zR unsupported app=0x40 -> FDE rejected */
	rz_write_le32(eh + p, 13);
	eh[p + 8] = 1;
	memcpy(eh + p + 9, "zR", 3);
	eh[p + 12] = 1;
	eh[p + 13] = 0x78;
	eh[p + 14] = 16;
	eh[p + 15] = 1;
	eh[p + 16] = 0x43;
	p += 17; /* off 170 */
	rz_write_le32(eh + p, 8);
	rz_write_le32(eh + p + 4, 21);
	p += 12; /* off 182 */
	/* Skipped CIE (off 182, len=18 -> ends at 204 = 0xcc) holding indirect pointer 0x400420 at eh+0xbc (vaddr 0x4006c4) */
	rz_write_le32(eh + p, 18);
	eh[p + 8] = 99; /* bad version, skipped */
	rz_write_le64(eh + 0xbc, 0x400420);
	p += 22; /* off 204 = 0xcc */
	/* Truncated DWARF64 header at off 0xcc (only 8 bytes remaining < 12) */
	rz_write_le32(eh + p, UT32_MAX);
	memcpy(fbuf + 0x608, eh, sizeof(eh));

	bin = rz_bin_new();
	io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	uri = rz_str_newf("malloc://%" PFMT64u, (ut64)fsz);
	desc = rz_io_open_nomap(io, uri, RZ_PERM_RW, 0);
	free(uri);
	mu_assert_notnull(desc, "open malloc:// for pass 2 elf64");
	mu_assert_true(rz_io_pwrite_at(io, 0, (const ut8 *)fbuf, fsz), "write pass 2 elf64");
	free(fbuf);
	rz_bin_options_init(&opt, desc->fd, UT64_MAX, 0, false);
	bf = rz_bin_open_io(bin, &opt);
	mu_assert_notnull(bf, "open pass 2 elf64");
	is_vaddr = false;
	franges = rz_bin_file_get_function_ranges(bf, &is_vaddr);
	mu_assert_true(is_vaddr, "pass 2 ranges should be virtual addresses");
	mu_assert_notnull(franges, "pass 2 function ranges");
	mu_assert_eq(rz_vector_len(franges), 2, "indirect + aligned FDEs recovered");
	const RzInterval *ind0 = rz_vector_index_ptr(franges, 0);
	const RzInterval *aln1 = rz_vector_index_ptr(franges, 1);
	mu_assert_eq(ind0->addr, 0x400420, "indirect FDE addr");
	mu_assert_eq(ind0->size, 0x10, "indirect FDE size");
	mu_assert_eq(aln1->addr, 0x400440, "aligned FDE addr");
	mu_assert_eq(aln1->size, 0x10, "aligned FDE size");
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_mdt_null_mbn_structure(void) {
	// Minimal ELF32 MDT file with 2 segments:
	//   seg 0: QCOM_MDT_TYPE_LAYOUT (0x07000000), p_filesz=0, p_memsz=4 (passes rz_bin_mdt_check_buffer)
	//   seg 1: QCOM_MDT_TYPE_SIGNATURE (0x02000000), p_filesz=0, p_memsz=4 (< 40B MBN header)
	// load_mbn_obj_data() leaves part->obj.mbn == NULL; rz_bin_mdt_structure() must not dereference NULL.
	ut8 raw[52 + 2 * 32] = { 0 };
	raw[0] = 0x7f;
	raw[1] = 'E';
	raw[2] = 'L';
	raw[3] = 'F';
	raw[4] = 1; // ELFCLASS32
	raw[5] = 1; // ELFDATA2LSB
	raw[6] = 1; // EV_CURRENT
	rz_write_le16(raw + 16, 2); // ET_EXEC
	rz_write_le16(raw + 18, 40); // EM_ARM
	rz_write_le32(raw + 20, 1); // EV_CURRENT
	rz_write_le32(raw + 28, 52); // e_phoff
	rz_write_le16(raw + 40, 52); // e_ehsize
	rz_write_le16(raw + 42, 32); // e_phentsize
	rz_write_le16(raw + 44, 2); // e_phnum

	ut8 *ph0 = raw + 52;
	rz_write_le32(ph0 + 0, 1); // PT_LOAD
	rz_write_le32(ph0 + 16, 0); // p_filesz = 0
	rz_write_le32(ph0 + 20, 4); // p_memsz = 4
	rz_write_le32(ph0 + 24, 0x07000000); // QCOM_MDT_TYPE_LAYOUT

	ut8 *ph1 = raw + 52 + 32;
	rz_write_le32(ph1 + 0, 1); // PT_LOAD
	rz_write_le32(ph1 + 16, 0); // p_filesz = 0
	rz_write_le32(ph1 + 20, 4); // p_memsz = 4 (< sizeof(SblHeader) -> MBN parse fails)
	rz_write_le32(ph1 + 24, 0x02000000); // QCOM_MDT_TYPE_SIGNATURE

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	rz_bin_force_plugin(bin, "mdt");
	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "mdt buf");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "synthetic_null_mbn.mdt";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open synthetic mdt");
	mu_assert_notnull(bf->o, "synthetic mdt object");
	mu_assert_streq(bf->o->plugin->name, "mdt", "loaded by mdt plugin");
	mu_assert_notnull(bf->o->plugin->bin_structure, "mdt plugin implements bin_structure");
	RzStructuredData *sd = bf->o->plugin->bin_structure(bf);
	mu_assert_notnull(sd, "mdt structure succeeds with NULL part->obj.mbn");
	rz_structured_data_free(sd);
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static bool test_rz_bin_pe_delphi_without_packageinfo(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	mu_assert_notnull(bin, "rz_bin_new");
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	size_t sz = 0;
	ut8 *raw = (ut8 *)rz_file_slurp("bins/pe/bdc1.ex", &sz);
	mu_assert_notnull(raw, "slurp bins/pe/bdc1.ex");
	mu_assert("pe header size", sz > 0x200);
	// Clear PE32 Resource DataDirectory[2] so PACKAGEINFO is absent and the TObject VMT fallback is exercised.
	ut32 pe_off = rz_read_le32(raw + 0x3c);
	mu_assert("pe_off in bounds", (size_t)pe_off + 0x88 + 8 <= sz);
	memset(raw + pe_off + 0x88, 0, 8);

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sz);
	free(raw);
	mu_assert_notnull(buf, "rz_buf_new_with_bytes");

	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/pe/bdc1.ex";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open stripped-resource Delphi PE");
	mu_assert_notnull(bf->o, "bin object");
	mu_assert_notnull(bf->o->info, "bin info");
	mu_assert_eq(bf->o->lang, RZ_BIN_LANGUAGE_PASCAL, "detect pascal via TObject VMT without PACKAGEINFO");
	mu_assert_streq(bf->o->info->lang, "pascal", "info->lang == pascal");
	mu_assert_streq(bf->o->info->default_cc, "borland", "info->default_cc == borland");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static size_t count_prefixed_symbols(const RzPVector /*<RzBinSymbol *>*/ *syms, const char *prefix) {
	size_t n = 0;
	void **it;
	rz_pvector_foreach (syms, it) {
		const RzBinSymbol *sym = *it;
		if (sym && sym->name && rz_str_startswith(sym->name, prefix)) {
			n++;
		}
	}
	return n;
}

bool test_rz_bin_pe_load_config_tables(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt;
	// 1. PE64 kernel32.dll: GuardCFFunctionTable with 5-byte stride (GuardFlags = 0x10013500)
	rz_bin_options_init(&opt, -1, 0, 0, false);
	RzBinFile *bf = rz_bin_open(bin, "bins/pe/kernel32.dll", &opt);
	mu_assert_notnull(bf, "open kernel32.dll");
	const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(syms, "kernel32 symbols");
	mu_assert_eq(count_prefixed_symbols(syms, "guardcf."), 86, "kernel32 GuardCF non-export symbols");
	RzStructuredData *sd = bf->o->plugin->bin_structure(bf);
	mu_assert_notnull(sd, "kernel32 structure");
	char *json = rz_structured_data_to_json(sd);
	mu_assert_notnull(json, "kernel32 structure json");
	mu_assert_notnull(strstr(json, "\"LOAD_CONFIG\""), "kernel32 LOAD_CONFIG key");
	mu_assert_notnull(strstr(json, "\"GuardCFFunctions\""), "kernel32 GuardCFFunctions key");
	mu_assert_notnull(strstr(json, "6442455696"), "kernel32 first GuardCF VA (0x180001290)");
	free(json);
	rz_structured_data_free(sd);
	rz_bin_file_delete(bin, bf);

	// 2. PE32 libzmq: older lc_sz=72 SafeSEH table (103 entries) without reading past Size
	rz_bin_options_init(&opt, -1, 0, 0, false);
	bf = rz_bin_open(bin, "bins/pe/libzmq-v100-mt-4_0_4.dll", &opt);
	mu_assert_notnull(bf, "open libzmq");
	mu_assert_true(bf->o->info && bf->o->info->has_canary, "libzmq has_canary");
	mu_assert_eq(count_prefixed_symbols(rz_bin_object_get_symbols(bf->o), "seh."), 103, "libzmq SafeSEH symbols");
	rz_bin_file_delete(bin, bf);

	// 3. PE32 safeseh.exe: filters bogus 0xdeadbeef, keeps valid 0x401000
	rz_bin_options_init(&opt, -1, 0, 0, false);
	bf = rz_bin_open(bin, "bins/pe/safeseh.exe", &opt);
	mu_assert_notnull(bf, "open safeseh.exe");
	mu_assert_eq(count_prefixed_symbols(rz_bin_object_get_symbols(bf->o), "seh."), 1, "safeseh valid handler count");
	rz_bin_file_delete(bin, bf);

	// 4. PE32 cfgbogus.exe: filters out-of-section RVAs (0xfff, 0x7fffffff)
	rz_bin_options_init(&opt, -1, 0, 0, false);
	bf = rz_bin_open(bin, "bins/pe/cfgbogus.exe", &opt);
	mu_assert_notnull(bf, "open cfgbogus.exe");
	size_t bogus_cf = count_prefixed_symbols(rz_bin_object_get_symbols(bf->o), "guardcf.");
	mu_assert_true(bogus_cf > 0 && bogus_cf < 6, "cfgbogus filters invalid RVAs");
	rz_bin_file_delete(bin, bf);

	// 5. PE32 dllcfgdup.dll: deduplicates repeated 0x1000 RVA
	rz_bin_options_init(&opt, -1, 0, 0, false);
	bf = rz_bin_open(bin, "bins/pe/dllcfgdup.dll", &opt);
	mu_assert_notnull(bf, "open dllcfgdup.dll");
	mu_assert_eq(count_prefixed_symbols(rz_bin_object_get_symbols(bf->o), "guardcf."), 1, "dllcfgdup deduplicated");
	rz_bin_file_delete(bin, bf);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static bool bin_has_lib(RzBinObject *o, const char *name) {
	const RzPVector *libs = rz_bin_object_get_libs(o);
	if (!libs) {
		return false;
	}
	void **it;
	rz_pvector_foreach (libs, it) {
		if (RZ_STR_EQ((const char *)*it, name)) {
			return true;
		}
	}
	return false;
}

bool test_rz_bin_pe_delay_import_truncated(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	// 1. Real multi-DLL delay-import PE (descriptors at 0x1e8c, 0x1eac, 0x1ecc; DLL strings at 0x1910..0x1930):
	//    Zero out the regular IMAGE_DIRECTORY_ENTRY_IMPORT (located past 0x1fec) in memory so
	//    PE_(bin_pe_init_imports) reaches the delay-import loop even on slices truncated at 0x1e94/0x1eac.
	size_t multi_sz = 0;
	ut8 *multi_data = (ut8 *)rz_file_slurp("bins/pe/delayimports_multilib32.exe", &multi_sz);
	mu_assert_notnull(multi_data, "slurp bins/pe/delayimports_multilib32.exe");
	mu_assert_true(multi_sz > 0x1ecc, "delayimports_multilib32.exe size covers delay table");
	ut32 pe_off = rz_read_le32(multi_data + 0x3c);
	memset(multi_data + pe_off + 24 + 96 + 8, 0, 8); // clear regular IMPORT data directory

	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/pe/delayimports_multilib32.exe";

	RzBuffer *buf = rz_buf_new_with_bytes(multi_data, multi_sz);
	mu_assert_notnull(buf, "full multi delay-import buf");
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open full multi delay-import PE");
	mu_assert_notnull(bf->o, "full multi delay-import obj");
	mu_assert_true(bin_has_lib(bf->o, "hid.dll"), "full PE includes delay-imported hid.dll");
	mu_assert_true(bin_has_lib(bf->o, "wlanapi.dll"), "full PE includes delay-imported wlanapi.dll");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	// Truncated mid-descriptor (0x1e94): short read returns -1 and discards incomplete delay-import table.
	buf = rz_buf_new_with_bytes(multi_data, 0x1e94);
	mu_assert_notnull(buf, "mid-descriptor truncated buf");
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open mid-descriptor truncated PE cleanly");
	mu_assert_notnull(bf->o, "mid-descriptor truncated obj");
	mu_assert_false(bin_has_lib(bf->o, "hid.dll"), "mid-descriptor truncation rejects incomplete delay-import table");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	// Truncated right after descriptor 1 (0x1eac): off == 0x1eac >= rz_buf_size breaks cleanly keeping hid.dll.
	buf = rz_buf_new_with_bytes(multi_data, 0x1eac);
	mu_assert_notnull(buf, "boundary truncated buf");
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open boundary truncated PE cleanly");
	mu_assert_notnull(bf->o, "boundary truncated obj");
	mu_assert_true(bin_has_lib(bf->o, "hid.dll"), "boundary truncation at 0x1eac keeps parsed descriptor 1 (hid.dll)");
	mu_assert_false(bin_has_lib(bf->o, "wlanapi.dll"), "boundary truncation at 0x1eac excludes truncated descriptor 2");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	free(multi_data);

	// 2. Single-DLL delayimports.exe truncated inside descriptor 1 (0x308) and at descriptor 2 (0x320)
	size_t pe_sz = 0;
	ut8 *pe_data = (ut8 *)rz_file_slurp("bins/pe/delayimports.exe", &pe_sz);
	mu_assert_notnull(pe_data, "slurp bins/pe/delayimports.exe");
	mu_assert_true(pe_sz > 0x320, "delayimports.exe size covers delay table at 0x300");

	const size_t trunc_sizes[] = { 0x308, 0x320 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(trunc_sizes); i++) {
		buf = rz_buf_new_with_bytes(pe_data, trunc_sizes[i]);
		mu_assert_notnull(buf, "truncated pe buffer");
		rz_bin_options_init(&opt, -1, 0, 0, false);
		opt.filename = "bins/pe/delayimports.exe";
		bf = rz_bin_open_buf(bin, buf, &opt);
		mu_assert_notnull(bf, "open truncated delay-import PE cleanly");
		rz_bin_file_delete(bin, bf);
		rz_buf_free(buf);
	}
	free(pe_data);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_pe_base_reloc_patching(void) {
	size_t pe_sz = 0;
	ut8 *orig_pe = (ut8 *)rz_file_slurp("bins/pe/cpp-msvc-x86.exe", &pe_sz);
	mu_assert_notnull(orig_pe, "slurp cpp-msvc-x86.exe");
	mu_assert_true(pe_sz >= 0x19000, "cpp-msvc-x86.exe size");

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	// 1. Write-through mode: patched overlay exposes relocated bytes while writes propagate to base buf.
	RzBuffer *wt_buf = rz_buf_new_with_bytes(orig_pe, pe_sz);
	mu_assert_notnull(wt_buf, "write-through buffer");
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0x20000000, 0, false);
	opt.filename = "bins/pe/cpp-msvc-x86.exe";
	opt.obj_opts.patch_relocs = true;
	RzBinFile *bf = rz_bin_open_buf(bin, wt_buf, &opt);
	mu_assert_notnull(bf, "open rebased pe");
	RzBinVirtualFile *patched = rz_bin_object_get_virtual_file(bf->o, "patched");
	mu_assert_notnull(patched, "patched vfile exists");

	ut32 val32 = 0;
	mu_assert_true(rz_buf_read_le32_at(wt_buf, 0x404, &val32), "read base reloc dword");
	mu_assert_eq(val32, 0x0041216c, "base buffer remains unpatched");
	mu_assert_true(rz_buf_read_le32_at(patched->buf, 0x404, &val32), "read patched reloc dword");
	mu_assert_eq(val32, 0x2001216c, "patched overlay exposes rebased dword");

	mu_assert_true(rz_buf_write_le32_at(patched->buf, 0x400, 0xdeadbeefU), "write through patched overlay");
	mu_assert_true(rz_buf_read_le32_at(wt_buf, 0x400, &val32), "read propagated write from base buf");
	mu_assert_eq(val32, 0xdeadbeefU, "WRITE_MODE_THROUGH propagates writes to underlying buffer");

	// 1b. Re-rebase via rz_bin_set_baddr(): must re-patch from unpatched base (no double-rebasing)
	// and invalidate patched vfile when returning to default ImageBase (delta == 0).
	rz_bin_set_baddr(bin, 0x30000000);
	patched = rz_bin_object_get_virtual_file(bf->o, "patched");
	mu_assert_notnull(patched, "re-rebased patched vfile exists");
	mu_assert_true(rz_buf_read_le32_at(patched->buf, 0x404, &val32), "read re-rebased dword");
	mu_assert_eq(val32, 0x3001216c, "re-rebased dword shifted from original base without double-rebasing");

	rz_bin_set_baddr(bin, UT64_MAX);
	mu_assert_null(rz_bin_object_get_virtual_file(bf->o, "patched"), "returning to default baddr clears patched vfile");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(wt_buf);

	// 2. delta == 0 does not permanently latch relocs_patched.
	RzBuffer *zero_buf = rz_buf_new_with_bytes(orig_pe, pe_sz);
	mu_assert_notnull(zero_buf, "delta=0 buffer");
	rz_bin_options_init(&opt, -1, 0x00400000, 0, false);
	opt.filename = "bins/pe/cpp-msvc-x86.exe";
	opt.obj_opts.patch_relocs = true;
	bf = rz_bin_open_buf(bin, zero_buf, &opt);
	mu_assert_notnull(bf, "open default-base pe");
	mu_assert_null(rz_bin_object_get_virtual_file(bf->o, "patched"), "no patched vfile when delta == 0");

	bf->o->baddr_shift = 0x1fc00000;
	RzPVector *vfiles = bf->o->plugin->virtual_files(bf);
	mu_assert_notnull(vfiles, "virtual_files after non-zero delta");
	mu_assert_eq(rz_pvector_len(vfiles), 1, "patched vfile created after prior delta == 0");
	RzBinVirtualFile *late_vf = rz_pvector_at(vfiles, 0);
	mu_assert_true(rz_buf_read_le32_at(late_vf->buf, 0x404, &val32), "read late-patched dword");
	mu_assert_eq(val32, 0x2001216c, "late-patched dword rebased cleanly");
	rz_pvector_free(vfiles);
	rz_bin_file_delete(bin, bf);
	rz_buf_free(zero_buf);

	// 3. HIGH, LOW, HIGHADJ (with parameter-slot consumption), cross-block/EOF HIGHADJ, and BSS/OOB bounds.
	ut8 *mut_pe = malloc(pe_sz);
	mu_assert_notnull(mut_pe, "alloc mutated pe");
	memcpy(mut_pe, orig_pe, pe_sz);

	// Seed known target bytes in .text (paddr 0x400, RVA 0x1000) and .data (paddr 0x17600, RVA 0x19000).
	rz_write_le16(mut_pe + 0x400, 0x0041); // HIGH target
	rz_write_le16(mut_pe + 0x402, 0x1234); // LOW target
	rz_write_le32(mut_pe + 0x404, 0x11223344U); // Sentinel: must not be touched by HIGHADJ param 0x3004
	rz_write_le16(mut_pe + 0x408, 0x0041); // HIGHADJ target (positive param + carry)
	rz_write_le16(mut_pe + 0x40a, 0x0041); // HIGHADJ target (negative param)
	rz_write_le16(mut_pe + 0x40c, 0x5566); // Untouched target for unsupported type / truncated HIGHADJ
	rz_write_le32(mut_pe + 0x17600, 0x00410000U); // Valid .data HIGHLOW target
	rz_write_le16(mut_pe + 0x17ffe, 0xbeef); // Last 2 bytes of .data raw size (straddled by 0x199fe)

	// Overwrite .reloc (paddr 0x18000) with 3 compact blocks totaling 52 bytes.
	ut8 *rel = mut_pe + 0x18000;
	// Block 1: page_rva = 0x1000 (.text), 8 entries (24 bytes)
	rz_write_le32(rel + 0, 0x00001000U);
	rz_write_le32(rel + 4, 24);
	rz_write_le16(rel + 8, 0x1000); // HIGH @ +0x000
	rz_write_le16(rel + 10, 0x2002); // LOW @ +0x002
	rz_write_le16(rel + 12, 0x4008); // HIGHADJ @ +0x008
	rz_write_le16(rel + 14, 0x3004); // HIGHADJ param (+0x3004; upper nibble 3 must NOT act as HIGHLOW)
	rz_write_le16(rel + 16, 0x400a); // HIGHADJ @ +0x00a
	rz_write_le16(rel + 18, 0xf000); // HIGHADJ param (-0x1000)
	rz_write_le16(rel + 20, 0x900c); // Unsupported type 9 @ +0x00c
	rz_write_le16(rel + 22, 0x400c); // Truncated HIGHADJ at end of Block 1 (must not eat Block 2)

	// Block 2: page_rva = 0x19000 (.data, raw size 0xa00, vsize 0x2000), 4 entries (16 bytes)
	rz_write_le32(rel + 24, 0x00019000U);
	rz_write_le32(rel + 28, 16);
	rz_write_le16(rel + 32, 0x3000); // Valid HIGHLOW @ 0x19000 (proves Block 1 didn't consume it)
	rz_write_le16(rel + 34, 0x3a00); // BSS OOB HIGHLOW @ 0x19a00 (would clobber paddr 0x18000)
	rz_write_le16(rel + 36, 0x39fe); // Straddling raw-end HIGHLOW @ 0x199fe (0x9fe + 4 > 0xa00)
	rz_write_le16(rel + 38, 0x0000); // ABSOLUTE padding

	// Block 3: page_rva = 0x90000000 (unmapped / past EOF), 2 entries (12 bytes)
	rz_write_le32(rel + 40, 0x90000000U);
	rz_write_le32(rel + 44, 12);
	rz_write_le16(rel + 48, 0x3000); // OOB HIGHLOW past EOF
	rz_write_le16(rel + 50, 0x4000); // Truncated HIGHADJ at end of table (i + 1 >= n)

	// Update DataDirectory[PE_IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = 52
	ut32 e_lfanew = rz_read_le32(mut_pe + 0x3c);
	rz_write_le32(mut_pe + e_lfanew + 0xa4, 52);

	RzBuffer *mut_buf = rz_buf_new_with_bytes(mut_pe, pe_sz);
	free(mut_pe);
	mu_assert_notnull(mut_buf, "mutated pe buffer");

	// Rebase from ImageBase 0x00400000 to 0x20005678 => delta = 0x1fc05678
	rz_bin_options_init(&opt, -1, 0x20005678, 0, false);
	opt.filename = "bins/pe/cpp-msvc-x86.exe";
	opt.obj_opts.patch_relocs = true;
	bf = rz_bin_open_buf(bin, mut_buf, &opt);
	mu_assert_notnull(bf, "open mutated pe");
	patched = rz_bin_object_get_virtual_file(bf->o, "patched");
	mu_assert_notnull(patched, "mutated pe patched vfile");
	mu_assert_eq(rz_buf_size(patched->buf), pe_sz, "OOB relocs do not extend patched buffer size");

	ut16 val16 = 0;
	mu_assert_true(rz_buf_read_le16_at(patched->buf, 0x400, &val16), "read HIGH");
	mu_assert_eq(val16, 0x2001, "IMAGE_REL_BASED_HIGH applied");
	mu_assert_true(rz_buf_read_le16_at(patched->buf, 0x402, &val16), "read LOW");
	mu_assert_eq(val16, 0x68ac, "IMAGE_REL_BASED_LOW applied");
	mu_assert_true(rz_buf_read_le32_at(patched->buf, 0x404, &val32), "read sentinel");
	mu_assert_eq(val32, 0x11223344U, "HIGHADJ parameter word 0x3004 not parsed as HIGHLOW entry");
	mu_assert_true(rz_buf_read_le16_at(patched->buf, 0x408, &val16), "read HIGHADJ carry");
	mu_assert_eq(val16, 0x2002, "IMAGE_REL_BASED_HIGHADJ positive param with carry");
	mu_assert_true(rz_buf_read_le16_at(patched->buf, 0x40a, &val16), "read HIGHADJ negative");
	mu_assert_eq(val16, 0x2001, "IMAGE_REL_BASED_HIGHADJ negative signed param");
	mu_assert_true(rz_buf_read_le16_at(patched->buf, 0x40c, &val16), "read untouched slot");
	mu_assert_eq(val16, 0x5566, "unsupported type and truncated HIGHADJ leave target untouched");
	mu_assert_true(rz_buf_read_le32_at(patched->buf, 0x17600, &val32), "read .data HIGHLOW");
	mu_assert_eq(val32, 0x20015678U, "Block 2 first entry still applied after Block 1 trailing HIGHADJ");
	mu_assert_true(rz_buf_read_le16_at(patched->buf, 0x17ffe, &val16), "read .data tail");
	mu_assert_eq(val16, 0xbeef, "section-straddling reloc skipped");
	mu_assert_true(rz_buf_read_le32_at(patched->buf, 0x18000, &val32), "read .reloc start");
	mu_assert_eq(val32, 0x00001000U, "BSS reloc at .data+0xa00 does not clobber .reloc");

	rz_bin_file_delete(bin, bf);
	rz_buf_free(mut_buf);

	// 3. Real ABSOLUTE-only relocation table (standard.exe) and empty BASERELOC (aslr.dll) must drop patched vfile.
	rz_bin_options_init(&opt, -1, 0x20000000, 0, false);
	opt.obj_opts.patch_relocs = true;
	bf = rz_bin_open(bin, "bins/pe/standard.exe", &opt);
	mu_assert_notnull(bf, "open standard.exe");
	mu_assert_null(rz_bin_object_get_virtual_file(bf->o, "patched"),
		"ABSOLUTE-only reloc table leaves patched vfile uncreated");
	rz_bin_file_delete(bin, bf);

	bf = rz_bin_open(bin, "bins/pe/aslr.dll", &opt);
	mu_assert_notnull(bf, "open aslr.dll");
	mu_assert_null(rz_bin_object_get_virtual_file(bf->o, "patched"),
		"empty BASERELOC directory does not parse DOS header or create patched vfile");
	rz_bin_file_delete(bin, bf);

	rz_bin_free(bin);
	rz_io_free(io);
	free(orig_pe);
	mu_end;
}

bool test_bin_java_fixture_sdb_cleanup(void) {
	RzIO *io = rz_io_new();
	RzBin *bin = rz_bin_new();
	rz_io_bind(io, &bin->iob);
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	RzBinFile *bf = rz_bin_open(bin, "bins/java/Hello.class", &opt);
	mu_assert_notnull(bf, "open bins/java/Hello.class");
	mu_assert_streq(bf->o->plugin->name, "java", "java plugin selected");
	RzBinPlugin *jplug = bf->o->plugin;
	Sdb *jsdb = jplug->get_sdb(bf);
	mu_assert_notnull(jsdb, "java get_sdb returns info namespace");
	mu_assert_ptrneq(jsdb, bf->sdb, "java get_sdb does not return bf->sdb");
	mu_assert_ptreq(jsdb, sdb_ns(bf->sdb, "info", 0), "java get_sdb returns info child namespace");
	mu_assert_null(jplug->get_sdb(NULL), "java get_sdb(NULL) returns NULL");
	RzBinObject empty_obj = { 0 };
	RzBinFile empty_bf = { .o = &empty_obj };
	mu_assert_null(jplug->get_sdb(&empty_bf), "java get_sdb(bf with NULL sdb) returns NULL");
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static RzBinFile *open_pe_slurp(RzBin *bin, const char *path) {
	RzBuffer *buf = rz_buf_new_slurp(path);
	if (!buf) {
		return NULL;
	}
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = path;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

bool test_rz_bin_pe_toolchain_info(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");

	// MSVC 14.29 (VS2019) with Rich header
	RzBinFile *bf = open_pe_slurp(bin, "bins/pe/hello_world_arm/hello_world_arm.exe");
	mu_assert_notnull(bf, "open hello_world_arm.exe");
	const RzBinInfo *info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "hello_world_arm info");
	mu_assert_streq(info->toolchain, "msvc", "VS2019 toolchain");
	mu_assert_true(info->linker_version.has_major && info->linker_version.has_minor, "VS2019 exact linker");
	mu_assert_eq(info->linker_version.major, 14, "VS2019 major");
	mu_assert_eq(info->linker_version.minor, 29, "VS2019 minor");
	rz_bin_file_delete(bin, bf);

	// Genuine VS2015 Linker 14.00 with Rich header -> exact 14.00 + msvc
	bf = open_pe_slurp(bin, "bins/pe/badlogger.exe");
	mu_assert_notnull(bf, "open badlogger.exe");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "badlogger info");
	mu_assert_streq(info->toolchain, "msvc", "VS2015 with Rich header is msvc");
	mu_assert_true(info->linker_version.has_major && info->linker_version.has_minor, "VS2015 exact minor");
	mu_assert_eq(info->linker_version.major, 14, "VS2015 major");
	mu_assert_eq(info->linker_version.minor, 0, "VS2015 minor");
	rz_bin_file_delete(bin, bf);

	// Same Linker 14.00 without Rich header (lld-link style) -> major-only 14.* and open toolchain
	size_t bad_sz = 0;
	ut8 *bad_data = (ut8 *)rz_file_slurp("bins/pe/badlogger.exe", &bad_sz);
	mu_assert_notnull(bad_data, "slurp badlogger.exe");
	const ut32 zero_rich = 0;
	bf = open_patched_pe(bin, bad_data, bad_sz, 232, &zero_rich, 1);
	mu_assert_notnull(bf, "open badlogger without Rich");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "lld-link info");
	mu_assert_null(info->toolchain, "14.00 without Rich leaves toolchain open");
	mu_assert_true(info->linker_version.has_major, "14.00 without Rich keeps major");
	mu_assert_false(info->linker_version.has_minor, "14.00 without Rich leaves minor wildcard");
	mu_assert_eq(info->linker_version.major, 14, "14.00 without Rich major=14");
	rz_bin_file_delete(bin, bf);

	// Patched 0.0 linker version with Rich header intact -> still detected as msvc without version
	const ut32 zero_linker = 0x0000010bU;
	bf = open_patched_pe(bin, bad_data, bad_sz, 272, &zero_linker, 1);
	mu_assert_notnull(bf, "open badlogger with 0.0 linker and Rich");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "0.0+Rich info");
	mu_assert_streq(info->toolchain, "msvc", "0.0 linker with Rich header is msvc");
	mu_assert_false(info->linker_version.has_major, "0.0 linker has_major=false");
	rz_bin_file_delete(bin, bf);

	// Patched major=2 with Rich header intact -> Rich header wins (msvc, not gnu)
	const ut32 ver_0221 = 0x1502010bU;
	bf = open_patched_pe(bin, bad_data, bad_sz, 272, &ver_0221, 1);
	mu_assert_notnull(bf, "open badlogger with 02.21 and Rich");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "02.21+Rich info");
	mu_assert_streq(info->toolchain, "msvc", "02.21 with Rich header is msvc");
	rz_bin_file_delete(bin, bf);

	// Non-CLR PE without Rich header: major 12 -> msvc; major 20 -> NULL
	ut8 *bad_norich = rz_mem_dup(bad_data, bad_sz);
	mu_assert_notnull(bad_norich, "dup badlogger");
	rz_write_le32(bad_norich + 232, 0);
	const ut32 ver_1200 = 0x000c010bU;
	bf = open_patched_pe(bin, bad_norich, bad_sz, 272, &ver_1200, 1);
	mu_assert_notnull(bf, "open non-CLR 12.00 without Rich");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "12.00 info");
	mu_assert_streq(info->toolchain, "msvc", "non-CLR 12.00 without Rich is msvc");
	rz_bin_file_delete(bin, bf);

	const ut32 ver_2000 = 0x0014010bU;
	bf = open_patched_pe(bin, bad_norich, bad_sz, 272, &ver_2000, 1);
	free(bad_norich);
	free(bad_data);
	mu_assert_notnull(bf, "open non-CLR 20.00 without Rich");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "20.00 info");
	mu_assert_null(info->toolchain, "non-CLR 20.00 without Rich is NULL");
	rz_bin_file_delete(bin, bf);

	// GNU ld 02.21 without Rich header
	bf = open_pe_slurp(bin, "bins/pe/base.exe");
	mu_assert_notnull(bf, "open base.exe");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "base info");
	mu_assert_streq(info->toolchain, "gnu", "GNU ld toolchain");
	mu_assert_true(info->linker_version.has_major && info->linker_version.has_minor, "GNU ld exact linker");
	mu_assert_eq(info->linker_version.major, 2, "GNU ld major");
	mu_assert_eq(info->linker_version.minor, 21, "GNU ld minor");
	rz_bin_file_delete(bin, bf);

	// Linker 02.25 without GNU-specific sections stays open (avoids Borland/Delphi mislabeling)
	size_t base_sz = 0;
	ut8 *base_data = (ut8 *)rz_file_slurp("bins/pe/base.exe", &base_sz);
	mu_assert_notnull(base_data, "slurp base.exe");
	const ut32 ver_0225 = 0x1902010bU;
	bf = open_patched_pe(bin, base_data, base_sz, 152, &ver_0225, 1);
	free(base_data);
	mu_assert_notnull(bf, "open base.exe patched to 02.25");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "base 02.25 info");
	mu_assert_null(info->toolchain, "02.25 without GNU sections leaves toolchain NULL");
	mu_assert_eq(info->linker_version.major, 2, "base 02.25 major");
	mu_assert_eq(info->linker_version.minor, 25, "base 02.25 minor");
	rz_bin_file_delete(bin, bf);

	// Linker 02.25 WITH GNU .CRT section is still detected as gnu
	size_t hws_sz = 0;
	ut8 *hws_data = (ut8 *)rz_file_slurp("bins/pe/hello_world_stripped.exe", &hws_sz);
	mu_assert_notnull(hws_data, "slurp hello_world_stripped.exe");
	bf = open_patched_pe(bin, hws_data, hws_sz, 152, &ver_0225, 1);
	free(hws_data);
	mu_assert_notnull(bf, "open hello_world_stripped.exe patched to 02.25");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "gnu 02.25 info");
	mu_assert_streq(info->toolchain, "gnu", "02.25 with .CRT section is gnu");
	mu_assert_eq(info->linker_version.major, 2, "gnu 02.25 major");
	mu_assert_eq(info->linker_version.minor, 25, "gnu 02.25 minor");
	rz_bin_file_delete(bin, bf);

	// Linker 02.25 WITH GNU .eh_frame section (a2.exe) is also detected as gnu
	size_t a2_sz = 0;
	ut8 *a2_data = (ut8 *)rz_file_slurp("bins/pe/a2.exe", &a2_sz);
	mu_assert_notnull(a2_data, "slurp a2.exe");
	bf = open_patched_pe(bin, a2_data, a2_sz, 152, &ver_0225, 1);
	free(a2_data);
	mu_assert_notnull(bf, "open a2.exe patched to 02.25");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "a2 02.25 info");
	mu_assert_streq(info->toolchain, "gnu", "02.25 with .eh_frame section is gnu");
	rz_bin_file_delete(bin, bf);

	// Borland/Delphi 02.25 with CODE/DATA sections must NOT be tagged gnu
	bf = open_pe_slurp(bin, "bins/pe/bdc1.ex");
	mu_assert_notnull(bf, "open bdc1.ex");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "bdc1 info");
	mu_assert_null(info->toolchain, "Borland/Delphi CODE/DATA 02.25 is not gnu");
	mu_assert_eq(info->linker_version.major, 2, "bdc1 major");
	mu_assert_eq(info->linker_version.minor, 25, "bdc1 minor");
	rz_bin_file_delete(bin, bf);

	// Borland/Delphi 02.25 with DATA (without CODE) must NOT be tagged gnu
	bf = open_pe_slurp(bin, "bins/pe/imports_1210.exe");
	mu_assert_notnull(bf, "open imports_1210.exe");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "imports_1210 info");
	mu_assert_null(info->toolchain, "Borland/Delphi DATA-only 02.25 is not gnu");
	rz_bin_file_delete(bin, bf);

	// Borland/Delphi 02.25 with .itext/.didata sections must NOT be tagged gnu
	bf = open_pe_slurp(bin, "bins/pe/keygen.exe");
	mu_assert_notnull(bf, "open keygen.exe");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "keygen info");
	mu_assert_null(info->toolchain, "Borland/Delphi .itext 02.25 is not gnu");
	mu_assert_eq(info->linker_version.major, 2, "keygen major");
	mu_assert_eq(info->linker_version.minor, 25, "keygen minor");
	rz_bin_file_delete(bin, bf);

	// Pure CLR .NET assemblies (major 8..19 without Rich header) must NOT be tagged msvc
	bf = open_pe_slurp(bin, "bins/pe/dotnet20.exe");
	mu_assert_notnull(bf, "open dotnet20.exe");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "dotnet20 info");
	mu_assert_null(info->toolchain, "pure .NET 08.00 without Rich is not msvc");
	mu_assert_eq(info->linker_version.major, 8, "dotnet20 major");
	mu_assert_eq(info->linker_version.minor, 0, "dotnet20 minor");
	rz_bin_file_delete(bin, bf);

	bf = open_pe_slurp(bin, "bins/pe/ch22.exe");
	mu_assert_notnull(bf, "open ch22.exe");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "ch22 info");
	mu_assert_null(info->toolchain, "pure .NET 11.00 without Rich is not msvc");
	mu_assert_eq(info->linker_version.major, 11, "ch22 major");
	mu_assert_eq(info->linker_version.minor, 0, "ch22 minor");
	rz_bin_file_delete(bin, bf);

	// Mixed-mode CLR assembly with Rich header keeps msvc toolchain
	bf = open_pe_slurp(bin, "bins/pe/pemixed.exe");
	mu_assert_notnull(bf, "open pemixed.exe");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "pemixed info");
	mu_assert_streq(info->toolchain, "msvc", "mixed-mode CLR with Rich header is msvc");
	mu_assert_eq(info->linker_version.major, 14, "pemixed major");
	mu_assert_eq(info->linker_version.minor, 14, "pemixed minor");
	rz_bin_file_delete(bin, bf);

	// PE64 GNU ld 02.32
	bf = open_pe_slurp(bin, "bins/pe/hex_search.exe");
	mu_assert_notnull(bf, "open hex_search.exe");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "hex_search info");
	mu_assert_streq(info->toolchain, "gnu", "PE64 GNU ld toolchain");
	mu_assert_eq(info->linker_version.major, 2, "PE64 GNU ld major");
	mu_assert_eq(info->linker_version.minor, 32, "PE64 GNU ld minor");
	rz_bin_file_delete(bin, bf);

	// PE with 0.0 linker version and no Rich header -> unknown; 0.1 records version with NULL toolchain
	bf = open_pe_slurp(bin, "bins/pe/normal.exe");
	mu_assert_notnull(bf, "open normal.exe");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "normal info");
	mu_assert_null(info->toolchain, "0.0 linker toolchain is NULL");
	mu_assert_false(info->linker_version.has_major, "0.0 linker has_major=false");
	rz_bin_file_delete(bin, bf);

	size_t norm_sz = 0;
	ut8 *norm_data = (ut8 *)rz_file_slurp("bins/pe/normal.exe", &norm_sz);
	mu_assert_notnull(norm_data, "slurp normal.exe");
	const ut32 ver_0001 = 0x0100010bU;
	bf = open_patched_pe(bin, norm_data, norm_sz, 88, &ver_0001, 1);
	free(norm_data);
	mu_assert_notnull(bf, "open normal.exe with 00.01 linker");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "normal 00.01 info");
	mu_assert_null(info->toolchain, "00.01 linker toolchain is NULL");
	mu_assert_true(info->linker_version.has_major && info->linker_version.has_minor, "00.01 records version");
	mu_assert_eq(info->linker_version.major, 0, "00.01 major");
	mu_assert_eq(info->linker_version.minor, 1, "00.01 minor");
	rz_bin_file_delete(bin, bf);

	// Legacy Android ELF without .note.android.ident detected via /system/bin/linker PT_INTERP
	bf = open_pe_slurp(bin, "bins/abi_bins/elf/platforms/arm-linux-androideabi-echo");
	mu_assert_notnull(bf, "open arm-linux-androideabi-echo");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "android elf info");
	mu_assert_streq(info->os, "android", "Android ELF detected via PT_INTERP");
	rz_bin_file_delete(bin, bf);

	// Modern Android ELF64 with /system/bin/bootstrap/linker64 PT_INTERP
	size_t elf64_sz = 0;
	ut8 *elf64_data = (ut8 *)rz_file_slurp("bins/elf/analysis/custom_ldscript", &elf64_sz);
	mu_assert_notnull(elf64_data, "slurp custom_ldscript");
	const size_t intrp_off = 512;
	const size_t intrp_len = 43;
	const char *bootstrap_linkers[] = {
		"/system/bin/bootstrap/linker",
		"/system/bin/bootstrap/linker64",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bootstrap_linkers); i++) {
		ut8 *copy = rz_mem_dup(elf64_data, elf64_sz);
		mu_assert_notnull(copy, "dup elf64");
		memset(copy + intrp_off, 0, intrp_len);
		memcpy(copy + intrp_off, bootstrap_linkers[i], strlen(bootstrap_linkers[i]));
		RzBuffer *ebuf = rz_buf_new_with_bytes(copy, elf64_sz);
		free(copy);
		mu_assert_notnull(ebuf, "bootstrap elf64 buffer");
		RzBinOptions eopt;
		rz_bin_options_init(&eopt, -1, 0, 0, false);
		eopt.filename = "bootstrap.elf";
		bf = rz_bin_open_buf(bin, ebuf, &eopt);
		rz_buf_free(ebuf);
		mu_assert_notnull(bf, "open bootstrap android elf64");
		info = rz_bin_object_get_info(bf->o);
		mu_assert_notnull(info, "bootstrap android elf64 info");
		mu_assert_streq(info->os, "android", "Android ELF64 detected via bootstrap PT_INTERP");
		rz_bin_file_delete(bin, bf);
	}
	free(elf64_data);

	// Standard Linux ARM ELF stays linux
	bf = open_pe_slurp(bin, "bins/abi_bins/elf/platforms/arm-linux-gnueabi-echo");
	mu_assert_notnull(bf, "open arm-linux-gnueabi-echo");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "linux arm elf info");
	mu_assert_streq(info->os, "linux", "Linux ARM ELF stays linux");
	rz_bin_file_delete(bin, bf);

	rz_bin_free(bin);
	mu_end;
}

bool test_rz_bin_file_find_by_arch_bits(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	RzBinFile *bf_elf = rz_bin_open(bin, "bins/elf/ioli/crackme0x00", &opt);
	mu_assert_notnull(bf_elf, "open crackme0x00");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	RzBinFile *bf_pe = rz_bin_open(bin, "bins/pe/seh_x64.exe", &opt);
	mu_assert_notnull(bf_pe, "open seh_x64.exe");

	// Non-matching arch/bits must return NULL, not the last binfile in bin->binfiles.
	mu_assert_null(rz_bin_file_find_by_arch_bits(bin, "mips", 32, NULL, NULL), "missing arch returns NULL");
	mu_assert_null(rz_bin_file_find_by_arch_bits(bin, "x86", 64, NULL, "nonexistent"), "missing filename returns NULL");
	mu_assert_false(rz_bin_select(bin, "mips", 32, NULL, NULL), "rz_bin_select rejects missing arch");
	mu_assert_false(rz_bin_use_arch(bin, "mips", 32, NULL, NULL), "rz_bin_use_arch rejects missing arch on non-xtr");

	// Matching arch/bits must return the matching binfile, even when not last.
	mu_assert_ptreq(rz_bin_file_find_by_arch_bits(bin, "x86", 32, NULL, NULL), bf_elf, "match first binfile (x86/32)");
	mu_assert_ptreq(rz_bin_file_find_by_arch_bits(bin, "x86", 64, NULL, NULL), bf_pe, "match second binfile (x86/64)");

	// When multiple binfiles share the same arch/bits (e.g. ar:// members), prefer bin->cur.
	rz_bin_options_init(&opt, -1, 0, 0, false);
	RzBinFile *bf_pe2 = rz_bin_open(bin, "bins/pe/cpp_sample.exe", &opt);
	mu_assert_notnull(bf_pe2, "open cpp_sample.exe");
	mu_assert_true(rz_bin_set_cur_binfile(bin, bf_pe2), "set cur to second x86/64 binfile");
	mu_assert_ptreq(rz_bin_file_find_by_arch_bits(bin, "x86", 64, NULL, NULL), bf_pe2, "prefer cur when arch/bits matches");
	mu_assert_true(rz_bin_set_cur_binfile(bin, bf_pe), "set cur back to first x86/64 binfile");
	mu_assert_ptreq(rz_bin_file_find_by_arch_bits(bin, "x86", 64, NULL, NULL), bf_pe, "prefer cur after switching back");

	rz_bin_free(bin);
	rz_io_free(io);

	// Fat Mach-O (xtr): non-matching arch returns NULL; matching slice loads and stays findable.
	RzBin *bin_fat = rz_bin_new();
	mu_assert_notnull(bin_fat, "rz_bin_new fat");
	bin_fat->use_xtr = true;
	RzIO *io_fat = rz_io_new();
	mu_assert_notnull(io_fat, "rz_io_new fat");
	rz_io_bind(io_fat, &bin_fat->iob);

	rz_bin_options_init(&opt, -1, 0, 0, false);
	RzBinFile *bf_fat = rz_bin_open(bin_fat, "bins/mach0/fatmach0-3true", &opt);
	mu_assert_notnull(bf_fat, "open fatmach0-3true");
	mu_assert_null(rz_bin_file_find_by_arch_bits(bin_fat, "mips", 32, NULL, NULL), "fat missing arch returns NULL");
	mu_assert_false(rz_bin_select(bin_fat, "mips", 32, NULL, NULL), "fat rz_bin_select rejects missing arch");
	mu_assert_ptreq(rz_bin_file_find_by_arch_bits(bin_fat, "x86", 64, NULL, NULL), bf_fat, "fat load x86/64 slice");
	mu_assert_ptreq(rz_bin_file_find_by_arch_bits(bin_fat, "x86", 64, NULL, NULL), bf_fat, "fat already-loaded x86/64 slice");
	mu_assert_true(rz_bin_use_arch(bin_fat, "mips", 32, NULL, NULL), "fat rz_bin_use_arch falls back to default slice");

	rz_bin_free(bin_fat);
	rz_io_free(io_fat);
	mu_end;
}

bool test_rz_bin_pe64_exceptions_large_vsize(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	size_t size = 0;
	ut8 *data = (ut8 *)rz_file_slurp("bins/pe/seh_x64.exe", &size);
	mu_assert_notnull(data, "slurp seh_x64.exe");
	mu_assert_eq(size, 10240, "seh_x64.exe size");

	const size_t pdata_vsize_off = 0x270; // .pdata VirtualSize (vaddr 0x4000)

	RzBinFile *bf = open_patched_pe(bin, data, size, 0, NULL, 0);
	mu_assert_notnull(bf, "open seh_x64.exe");
	RzPVector *tcs = rz_bin_file_get_trycatch(bf);
	mu_assert_notnull(tcs, "baseline trycatch");
	const size_t expected_count = rz_pvector_len(tcs);
	mu_assert_eq(expected_count, 7, "baseline seh_x64 trycatch count");
	rz_bin_file_delete(bin, bf);

	// VirtualSize values >= 0x80000000 (including 0xffffc000 which wraps 0x4000 + vsize in 32-bit,
	// and 0xffffffff which aligns to 0x100000000ULL and truncates to 0 as int) must still match.
	const ut32 large_vsizes[] = { 0x80000000u, 0xffffc000u, 0xffffffffu };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(large_vsizes); i++) {
		bf = open_patched_pe(bin, data, size, pdata_vsize_off, &large_vsizes[i], 1);
		mu_assert_notnull(bf, "open seh_x64 with large .pdata VirtualSize");
		tcs = rz_bin_file_get_trycatch(bf);
		mu_assert_notnull(tcs, "trycatch with large .pdata VirtualSize");
		mu_assert_eq(rz_pvector_len(tcs), expected_count, "all trycatch scopes recovered with large .pdata VirtualSize");
		rz_bin_file_delete(bin, bf);
	}

	// Swap section headers [1] (.rdata) and [3] (.pdata) so enlarging .rdata VirtualSize
	// does not shadow .pdata, exercising large-vsize lookup on the UNWIND_INFO section as well.
	ut8 *swapped = rz_mem_dup(data, size);
	mu_assert_notnull(swapped, "dup seh_x64");
	ut8 tmp_shdr[40];
	memcpy(tmp_shdr, swapped + 0x218, sizeof(tmp_shdr));
	memcpy(swapped + 0x218, swapped + 0x268, sizeof(tmp_shdr));
	memcpy(swapped + 0x268, tmp_shdr, sizeof(tmp_shdr));
	const ut32 max_vsize = 0xffffffffu;
	bf = open_patched_pe(bin, swapped, size, pdata_vsize_off, &max_vsize, 1);
	free(swapped);
	mu_assert_notnull(bf, "open seh_x64 with large .rdata VirtualSize");
	tcs = rz_bin_file_get_trycatch(bf);
	mu_assert_notnull(tcs, "trycatch with large .rdata VirtualSize");
	mu_assert_eq(rz_pvector_len(tcs), expected_count, "all trycatch scopes recovered with large .rdata VirtualSize");
	rz_bin_file_delete(bin, bf);

	free(data);
	rz_bin_free(bin);
	mu_end;
}

bool test_rz_bin_te_section_stripped_delta_underflow(void) {
	ut8 te_data[40 + 2 * 40] = { 0 };
	te_data[0] = 'V';
	te_data[1] = 'Z';
	rz_write_le16(te_data + 2, 0x014c); // I386
	te_data[4] = 2; // NumberOfSections
	te_data[5] = 0x0b; // EFI_BOOT_SERVICE_DRIVER
	rz_write_le16(te_data + 6, 0x0108); // StrippedSize (delta = 0x108 - 0x28 = 0xe0)
	rz_write_le32(te_data + 8, 0x01e0); // AddressOfEntryPoint
	rz_write_le32(te_data + 12, 0x01e0); // BaseOfCode

	// Section 0: VirtualAddress and PointerToRawData below delta must clamp to 0
	memcpy(te_data + 40, ".bad", 4);
	rz_write_le32(te_data + 48, 0x10); // VirtualSize
	rz_write_le32(te_data + 52, 0x20); // VirtualAddress < delta
	rz_write_le32(te_data + 56, 0x10); // SizeOfRawData
	rz_write_le32(te_data + 60, 0x10); // PointerToRawData < delta
	rz_write_le32(te_data + 76, 0x60000020); // Characteristics

	// Section 1: VirtualAddress and PointerToRawData >= delta subtract delta normally
	memcpy(te_data + 80, ".text", 5);
	rz_write_le32(te_data + 88, 0x10); // VirtualSize
	rz_write_le32(te_data + 92, 0x01e0); // VirtualAddress
	rz_write_le32(te_data + 96, 0x10); // SizeOfRawData
	rz_write_le32(te_data + 100, 0x0130); // PointerToRawData
	rz_write_le32(te_data + 116, 0x60000020); // Characteristics

	RzBuffer *buf = rz_buf_new_with_bytes(te_data, sizeof(te_data));
	mu_assert_notnull(buf, "te buffer");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "te_underflow.efi";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open te buffer");
	mu_assert_notnull(bf->o, "te bin object");
	mu_assert_streq(bf->o->plugin->name, "te", "te plugin selected");

	RzPVector /*<RzBinSection *>*/ *secs = bf->o->plugin->sections(bf);
	mu_assert_notnull(secs, "te sections");
	mu_assert_eq(rz_pvector_len(secs), 2, "two sections");
	RzBinSection *s0 = rz_pvector_at(secs, 0);
	RzBinSection *s1 = rz_pvector_at(secs, 1);
	mu_assert_streq(s0->name, ".bad", "first section name");
	mu_assert_eq(s0->vaddr, 0, "underflowing vaddr clamped to 0");
	mu_assert_eq(s0->paddr, 0, "underflowing paddr clamped to 0");
	mu_assert_streq(s1->name, ".text", "second section name");
	mu_assert_eq(s1->vaddr, 0x100, "valid vaddr minus delta");
	mu_assert_eq(s1->paddr, 0x50, "valid paddr minus delta");

	rz_pvector_free(secs);
	rz_bin_file_delete(bin, bf);
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

static bool test_rz_bin_pe_delphi_literals_loadaddr_and_baddr(void) {
	size_t sz = 0;
	ut8 *raw = (ut8 *)rz_file_slurp("bins/pe/bdc1.ex", &sz);
	mu_assert_notnull(raw, "slurp bins/pe/bdc1.ex");

	const ut64 loadaddr = 0x1000;
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	mu_assert_notnull(bin, "rz_bin_new");
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sz);
	free(raw);
	mu_assert_notnull(buf, "rz_buf_new_with_bytes");

	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0x10400000, loadaddr, false);
	opt.sz = sz;
	opt.filename = "bins/pe/bdc1.ex";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open rebased Delphi PE with loadaddr");
	mu_assert_eq(bf->o->lang, RZ_BIN_LANGUAGE_PASCAL, "detected pascal");

	const RzPVector *strings = rz_bin_object_get_strings(bf->o);
	mu_assert_notnull(strings, "strings vector");
	bool found = false;
	void **it;
	rz_pvector_foreach (strings, it) {
		const RzBinString *s = *it;
		if (s && s->string && RZ_STR_EQ(s->string, "mmmm d, yyyy")) {
			mu_assert_eq(s->paddr, 0x0000c34c + loadaddr, "delphi literal paddr includes loadaddr once");
			mu_assert_eq(s->vaddr, 0x0040cf4c, "delphi literal unshifted vaddr");
			mu_assert_eq(rz_bin_object_get_vaddr(bf->o, s->paddr, s->vaddr), 0x1040cf4c, "delphi literal shifted VA");
			found = true;
			break;
		}
	}
	mu_assert_true(found, "recovered Delphi literal string under loadaddr and shifted baddr");

	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_pemixed_extract(void) {
	size_t size = 0;
	ut8 *data = (ut8 *)rz_file_slurp("bins/pe/pemixed.exe", &size);
	mu_assert_notnull(data, "slurp pemixed.exe");
	mu_assert_true(size > 0x100, "pemixed.exe size");

	const ut32 e_lfanew = rz_read_le32(data + PE_DOS_HEADER_LFANEW_OFFSET);
	const ut64 com_off = (ut64)e_lfanew + 4 + PE_IMAGE_SIZEOF_FILE_HEADER +
		PE_IMAGE_OPTIONAL_HEADER_DIRECTORIES_OFFSET +
		PE_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR * PE_IMAGE_SIZEOF_DATA_DIRECTORY;

	struct rz_bin_pemixed_obj_t *mixed = rz_bin_pemixed_from_bytes_new(data, size);
	mu_assert_notnull(mixed, "pemixed parsed");

	RzBuffer *dos = rz_bin_pemixed_extract(mixed, SUB_BIN_DOS);
	mu_assert_notnull(dos, "dos sub-bin");
	mu_assert_eq(rz_buf_size(dos), (ut64)e_lfanew, "dos buffer size matches nt_header_offset");
	ut8 mz[2] = { 0 };
	mu_assert_eq(rz_buf_read_at(dos, 0, mz, sizeof(mz)), 2, "read MZ");
	mu_assert_true(mz[0] == 'M' && mz[1] == 'Z', "dos buffer starts with MZ");

	RzBuffer *net = rz_bin_pemixed_extract(mixed, SUB_BIN_NET);
	mu_assert_notnull(net, "net sub-bin");
	mu_assert_eq(rz_buf_size(net), (ut64)size, "net buffer size");
	ut32 com_va = 0;
	ut32 com_sz = 0;
	mu_assert_true(rz_buf_read_le32_at(net, com_off, &com_va), "read net COM va");
	mu_assert_true(rz_buf_read_le32_at(net, com_off + 4, &com_sz), "read net COM size");
	mu_assert_true(com_va != 0 && com_sz != 0, "net buffer retains COM directory");

	RzBuffer *native = rz_bin_pemixed_extract(mixed, SUB_BIN_NATIVE);
	mu_assert_notnull(native, "native sub-bin");
	mu_assert_eq(rz_buf_size(native), (ut64)size, "native buffer size");
	mu_assert_true(rz_buf_read_le32_at(native, com_off, &com_va), "read native COM va");
	mu_assert_true(rz_buf_read_le32_at(native, com_off + 4, &com_sz), "read native COM size");
	mu_assert_eq(com_va, 0, "native buffer clears COM va");
	mu_assert_eq(com_sz, 0, "native buffer clears COM size");

	mu_assert_null(rz_bin_pemixed_extract(mixed, 99), "invalid sub-bin returns NULL");

	rz_bin_pemixed_free(mixed);
	free(data);
	mu_end;
}

static size_t encode_uvarint(ut64 val, ut8 *out) {
	size_t n = 0;
	while (val >= 0x80) {
		out[n++] = (ut8)((val & 0x7f) | 0x80);
		val >>= 7;
	}
	out[n++] = (ut8)val;
	return n;
}

bool test_rz_bin_golang_buildinfo_large_and_elf_fallback(void) {
	// Part 1: ELF fallback when .go.buildinfo is renamed to a generic *data* section.
	size_t elf_sz = 0;
	ut8 *elf = (ut8 *)rz_file_slurp("bins/golang/go-re-sample-linux-amd64-go121", &elf_sz);
	if (!elf) {
		mu_fail("slurp go-re-sample-linux-amd64-go121");
		return false;
	}
	const char *orig_sec = ".go.buildinfo";
	const char *renamed_sec = ".data.customx";
	const size_t orig_len = strlen(orig_sec);
	bool renamed = false;
	for (size_t i = 0; i + orig_len + 1 <= elf_sz; i++) {
		if (!memcmp(elf + i, orig_sec, orig_len + 1)) {
			memcpy(elf + i, renamed_sec, strlen(renamed_sec));
			renamed = true;
		}
	}
	mu_assert_true(renamed, "renamed .go.buildinfo section name in shstrtab");

	RzBin *bin = rz_bin_new();
	RzBuffer *buf = rz_buf_new_with_bytes(elf, elf_sz);
	free(elf);
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "go-elf-renamed-buildinfo";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open patched ELF");
	mu_assert_true(bf->o && bf->o->info && bf->o->info->compiler, "ELF fallback recovered compiler");
	mu_assert_notnull(strstr(bf->o->info->compiler, "go1.21"), "ELF fallback recovered go1.21");
	mu_assert_streq(bf->o->info->lang, "go", "ELF fallback set lang=go");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	// Part 2: Go 1.18+ buildinfo settings exceeding legacy 4 KiB (0x1000) buffer.
	size_t pe_sz = 0;
	ut8 *pe = (ut8 *)rz_file_slurp("bins/golang/go-re-sample-windows-amd64-go121.exe", &pe_sz);
	if (!pe) {
		rz_bin_free(bin);
		mu_fail("slurp go-re-sample-windows-amd64-go121.exe");
		return false;
	}
	const size_t bi_off = 0x13ce00;
	mu_assert_true(pe_sz > bi_off + 0x2000, "PE size sufficient for >4 KiB buildinfo");

	static const ut8 mod_start[16] = {
		0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02,
		0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6
	};
	static const ut8 mod_end[16] = {
		0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72,
		0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2
	};
	const char *ver = "go1.27.5";
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	rz_strbuf_append(&sb, "path\tmod/large\n");
	for (int i = 0; i < 160; i++) {
		rz_strbuf_appendf(&sb, "dep\texample.com/dep%03d\tv1.0.0\n", i);
	}
	rz_strbuf_append(&sb, "build\t-tags=tail_marker_5k\n");
	const char *body = rz_strbuf_get(&sb);
	size_t body_len = rz_strbuf_length(&sb);
	mu_assert_true(body_len > 0x1000, "settings payload exceeds 4 KiB");

	size_t p = bi_off;
	memset(pe + p, 0, 32);
	memcpy(pe + p, "\xff Go buildinf:", 14);
	pe[p + 14] = 8;
	pe[p + 15] = 2; // inline Go 1.18+ format
	p += 32;
	p += encode_uvarint(strlen(ver), pe + p);
	memcpy(pe + p, ver, strlen(ver));
	p += strlen(ver);
	p += encode_uvarint(16 + body_len + 16, pe + p);
	memcpy(pe + p, mod_start, 16);
	p += 16;
	memcpy(pe + p, body, body_len);
	p += body_len;
	memcpy(pe + p, mod_end, 16);
	rz_strbuf_fini(&sb);

	buf = rz_buf_new_with_bytes(pe, pe_sz);
	free(pe);
	opt.filename = "go-pe-large-buildinfo";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open PE with >4 KiB buildinfo");
	mu_assert_true(bf->o && bf->o->info && bf->o->info->compiler, "large buildinfo recovered");
	mu_assert_notnull(strstr(bf->o->info->compiler, "go1.27.5"), "large buildinfo version");
	mu_assert_notnull(strstr(bf->o->info->compiler, "mod/large"), "large buildinfo head preserved");
	mu_assert_notnull(strstr(bf->o->info->compiler, "tail_marker_5k"), "large buildinfo tail past 4 KiB preserved");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	// Part 3: Negative test — non-Go ELF must not be misclassified as Go.
	size_t c_sz = 0;
	ut8 *c_elf = (ut8 *)rz_file_slurp("bins/elf/analysis/pie", &c_sz);
	if (!c_elf) {
		rz_bin_free(bin);
		mu_fail("slurp non-Go ELF");
		return false;
	}
	buf = rz_buf_new_with_bytes(c_elf, c_sz);
	free(c_elf);
	opt.filename = "non-go-pie";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open non-Go ELF");
	mu_assert_true(!bf->o->info->lang || strcmp(bf->o->info->lang, "go") != 0, "non-Go ELF not misclassified");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	rz_bin_free(bin);
	mu_end;
}

bool test_rz_bin_te_stripped_delta_and_main_paddr(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");

	// 1. StrippedSize < sizeof(TE_image_file_header) (0x10 < 0x28): delta clamps to 0;
	// short buffer (< 372 bytes at entry) yields main == 0 without OOB read.
	ut8 te_small[40 + 40] = { 0 };
	te_small[0] = 'V';
	te_small[1] = 'Z';
	rz_write_le16(te_small + 2, 0x014c); // I386
	te_small[4] = 1; // NumberOfSections
	te_small[5] = 0x0b; // EFI_BOOT_SERVICE_DRIVER
	rz_write_le16(te_small + 6, 0x10); // StrippedSize < sizeof(TE_image_file_header)
	rz_write_le32(te_small + 8, 0x100); // AddressOfEntryPoint
	rz_write_le32(te_small + 12, 0x100); // BaseOfCode
	memcpy(te_small + 40, ".text", 5);
	rz_write_le32(te_small + 48, 0x20); // VirtualSize
	rz_write_le32(te_small + 52, 0x100); // VirtualAddress
	rz_write_le32(te_small + 56, 0x20); // SizeOfRawData
	rz_write_le32(te_small + 60, 0x50); // PointerToRawData
	rz_write_le32(te_small + 76, 0x60000020); // Characteristics

	RzBuffer *buf = rz_buf_new_with_bytes(te_small, sizeof(te_small));
	mu_assert_notnull(buf, "te_small buffer");
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "te_small_stripped.efi";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open te_small");
	RzPVector /*<RzBinAddr *>*/ *entries = bf->o->plugin->entries(bf);
	mu_assert_notnull(entries, "te_small entries");
	mu_assert_eq(rz_pvector_len(entries), 1, "one entry");
	RzBinAddr *ep = rz_pvector_at(entries, 0);
	mu_assert_eq(ep->vaddr, 0x100, "delta clamped to 0 preserves entry vaddr");
	mu_assert_eq(ep->paddr, 0x50, "delta clamped to 0 preserves entry paddr");
	rz_pvector_free(entries);

	RzBinAddr *main_sym = bf->o->plugin->binsym(bf, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	mu_assert_notnull(main_sym, "te_small main_sym");
	mu_assert_eq(main_sym->vaddr, 0, "short entry buffer returns 0 for main");
	free(main_sym);
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	// 2. AddressOfEntryPoint < stripped delta: entry vaddr clamps to 0 and falls back to ImageBase.
	ut8 te_ep_under[40 + 40] = { 0 };
	te_ep_under[0] = 'V';
	te_ep_under[1] = 'Z';
	rz_write_le16(te_ep_under + 2, 0x014c);
	te_ep_under[4] = 1;
	te_ep_under[5] = 0x0b;
	rz_write_le16(te_ep_under + 6, 0x0108); // delta = 0xe0
	rz_write_le32(te_ep_under + 8, 0x20); // AddressOfEntryPoint < delta
	rz_write_le32(te_ep_under + 12, 0x100);
	rz_write_le64(te_ep_under + 16, 0x400000); // ImageBase fallback
	memcpy(te_ep_under + 40, ".text", 5);
	rz_write_le32(te_ep_under + 48, 0x20);
	rz_write_le32(te_ep_under + 52, 0x01e0);
	rz_write_le32(te_ep_under + 56, 0x20);
	rz_write_le32(te_ep_under + 60, 0x0130);
	rz_write_le32(te_ep_under + 76, 0x60000020);

	buf = rz_buf_new_with_bytes(te_ep_under, sizeof(te_ep_under));
	mu_assert_notnull(buf, "te_ep_under buffer");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "te_ep_underflow.efi";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open te_ep_under");
	entries = bf->o->plugin->entries(bf);
	mu_assert_notnull(entries, "te_ep_under entries");
	mu_assert_eq(rz_pvector_len(entries), 1, "one entry");
	ep = rz_pvector_at(entries, 0);
	mu_assert_eq(ep->vaddr, 0x400000, "underflowing entry falls back to ImageBase");
	rz_pvector_free(entries);
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	// 3. Full entry buffer (>= 372 bytes): verify main detection both without and with CALL rel32 at +367.
	ut8 te_full[40 + 40 + 560] = { 0 };
	te_full[0] = 'V';
	te_full[1] = 'Z';
	rz_write_le16(te_full + 2, 0x014c);
	te_full[4] = 1;
	te_full[5] = 0x0b;
	rz_write_le16(te_full + 6, 40); // delta = 0
	rz_write_le32(te_full + 8, 0x1000); // AddressOfEntryPoint
	rz_write_le32(te_full + 12, 0x1000);
	memcpy(te_full + 40, ".text", 5);
	rz_write_le32(te_full + 48, 560);
	rz_write_le32(te_full + 52, 0x1000);
	rz_write_le32(te_full + 56, 560);
	rz_write_le32(te_full + 60, 80); // code starts immediately after headers
	rz_write_le32(te_full + 76, 0x60000020);

	buf = rz_buf_new_with_bytes(te_full, sizeof(te_full));
	mu_assert_notnull(buf, "te_full_nocall buffer");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "te_full_nocall.efi";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open te_full_nocall");
	main_sym = bf->o->plugin->binsym(bf, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	mu_assert_notnull(main_sym, "te_full_nocall main_sym");
	mu_assert_eq(main_sym->vaddr, 0, "no CALL opcode at +367 returns 0");
	free(main_sym);
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	te_full[80 + 367] = 0xe8;
	rz_write_le32(te_full + 80 + 368, 0x10);
	buf = rz_buf_new_with_bytes(te_full, sizeof(te_full));
	mu_assert_notnull(buf, "te_full_call buffer");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "te_full_call.efi";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open te_full_call");
	main_sym = bf->o->plugin->binsym(bf, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	mu_assert_notnull(main_sym, "te_full_call main_sym");
	mu_assert_eq(main_sym->vaddr, 0x1000 + 367 + 5 + 0x10, "CALL rel32 at +367 resolves main");
	free(main_sym);
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	rz_bin_free(bin);
	mu_end;
}

typedef struct {
	size_t offset;
	ut32 value;
} PeWordPatch;

static RzBinFile *open_patched_pe_words(RzBin *bin, const ut8 *data, size_t size,
	const PeWordPatch *patches, size_t count, const char *filename) {
	ut8 *copy = rz_mem_dup(data, size);
	if (!copy) {
		return NULL;
	}
	for (size_t i = 0; i < count; i++) {
		rz_write_le32(copy + patches[i].offset, patches[i].value);
	}
	RzBuffer *buf = rz_buf_new_with_bytes(copy, size);
	free(copy);
	if (!buf) {
		return NULL;
	}
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = filename;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

static bool assert_pe_imports_and_ep(RzBinFile *bf, size_t exp_libs, size_t exp_imports,
	ut64 exp_ep_paddr, const char *ctx) {
	mu_assert_notnull(bf, ctx);
	mu_assert_notnull(bf->o, ctx);
	const RzPVector /*<RzBinAddr *>*/ *entries = rz_bin_object_get_entries(bf->o);
	mu_assert_notnull(entries, ctx);
	mu_assert_eq(rz_pvector_len(entries), 1, ctx);
	const RzBinAddr *ep = rz_pvector_at(entries, 0);
	mu_assert_eq(ep->paddr, exp_ep_paddr, ctx);

	const RzPVector /*<char *>*/ *libs = rz_bin_object_get_libs(bf->o);
	mu_assert_notnull(libs, ctx);
	mu_assert_eq(rz_pvector_len(libs), exp_libs, ctx);

	const RzPVector /*<RzBinImport *>*/ *imports = rz_bin_object_get_imports(bf->o);
	mu_assert_notnull(imports, ctx);
	mu_assert_eq(rz_pvector_len(imports), exp_imports, ctx);
	return true;
}

bool test_rz_bin_pe_rva_to_paddr_raw_bounds(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");

	// Part 1: PE32 (bins/pe/a.exe)
	// Sections: [0]@0x178 .text (va=0x1000, pa=0x400), [1]@0x1a0 .data,
	//           [2]@0x1c8 .rdata, [3]@0x1f0 .bss (va=0x4000, rs=0), [4]@0x218 .idata (va=0x5000).
	size_t pe32_sz = 0;
	ut8 *pe32 = (ut8 *)rz_file_slurp("bins/pe/a.exe", &pe32_sz);
	mu_assert_notnull(pe32, "slurp a.exe");
	mu_assert_eq(pe32_sz, 0x1600, "a.exe size");

	RzBinFile *bf = open_patched_pe_words(bin, pe32, pe32_sz, NULL, 0, "bins/pe/a.exe");
	mu_assert_notnull(bf, "open baseline a.exe");
	mu_assert_notnull(bf->o, "baseline a.exe obj");
	const size_t pe32_libs = rz_pvector_len(rz_bin_object_get_libs(bf->o));
	const size_t pe32_imports = rz_pvector_len(rz_bin_object_get_imports(bf->o));
	mu_assert_true(pe32_libs > 0, "a.exe has libs");
	mu_assert_true(pe32_imports > 0, "a.exe has imports");
	const ut64 pe32_ep = ((const RzBinAddr *)rz_pvector_at(rz_bin_object_get_entries(bf->o), 0))->paddr;
	mu_assert_eq(pe32_ep, 0x680, "a.exe baseline ep paddr");
	rz_bin_file_delete(bin, bf);

	// 1a. Inflated .text VirtualSize overlapping .idata must not shadow raw-backed .idata.
	const PeWordPatch pe32_overlap[] = {
		{ 0x178 + 8, 0x187e914U }, // .text VirtualSize
	};
	bf = open_patched_pe_words(bin, pe32, pe32_sz, pe32_overlap, RZ_ARRAY_SIZE(pe32_overlap), "a_overlap.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe32_libs, pe32_imports, pe32_ep, "pe32 overlapping vsize"),
		"pe32 overlapping vsize");
	rz_bin_file_delete(bin, bf);

	// 1b. High-bit VirtualSize (>= 0x80000000) must not truncate/sign-extend via signed int.
	const PeWordPatch pe32_high_vsize[] = {
		{ 0x178 + 8, 0x80010000U }, // .text VirtualSize
	};
	bf = open_patched_pe_words(bin, pe32, pe32_sz, pe32_high_vsize, RZ_ARRAY_SIZE(pe32_high_vsize), "a_high_vsize.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe32_libs, pe32_imports, pe32_ep, "pe32 high-bit vsize"),
		"pe32 high-bit vsize");
	rz_bin_file_delete(bin, bf);

	// 1c. Huge SizeOfRawData clamped by VirtualSize (paddr + off < bin->size for .idata).
	const PeWordPatch pe32_huge_raw[] = {
		{ 0x1a0 + 8, 0x1000 }, // .data VirtualSize
		{ 0x1a0 + 12, 0x4000 }, // .data VirtualAddress
		{ 0x1a0 + 16, 0x100000 }, // .data SizeOfRawData
		{ 0x1a0 + 20, 0x400 }, // .data PointerToRawData
	};
	bf = open_patched_pe_words(bin, pe32, pe32_sz, pe32_huge_raw, RZ_ARRAY_SIZE(pe32_huge_raw), "a_huge_raw.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe32_libs, pe32_imports, pe32_ep, "pe32 huge raw size"),
		"pe32 huge raw size");
	rz_bin_file_delete(bin, bf);

	// 1d. Empty span, PointerToRawData >= file size, and EOF-truncated raw data must not shadow .idata.
	const PeWordPatch pe32_oob_raw[] = {
		{ 0x1a0 + 8, 0 }, // [1] empty VirtualSize
		{ 0x1a0 + 12, 0x5000 }, // [1] VirtualAddress
		{ 0x1a0 + 16, 0 }, // [1] empty SizeOfRawData
		{ 0x1a0 + 20, 0 }, // [1] PointerToRawData
		{ 0x1c8 + 8, 0x1000 }, // [2] VirtualSize
		{ 0x1c8 + 12, 0x5000 }, // [2] VirtualAddress
		{ 0x1c8 + 16, 0x1000 }, // [2] SizeOfRawData
		{ 0x1c8 + 20, (ut32)pe32_sz }, // [2] PointerToRawData == EOF
		{ 0x1f0 + 8, 0x2000 }, // [3] VirtualSize
		{ 0x1f0 + 12, 0x4800 }, // [3] VirtualAddress
		{ 0x1f0 + 16, 0x2000 }, // [3] SizeOfRawData
		{ 0x1f0 + 20, (ut32)(pe32_sz - 0x200) }, // [3] truncated before 0x5000
	};
	bf = open_patched_pe_words(bin, pe32, pe32_sz, pe32_oob_raw, RZ_ARRAY_SIZE(pe32_oob_raw), "a_oob_raw.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe32_libs, pe32_imports, pe32_ep, "pe32 out-of-file raw bounds"),
		"pe32 out-of-file raw bounds");
	rz_bin_file_delete(bin, bf);

	// 1e. Unbacked .bss RVA still resolves via Pass 2 fallback.
	const PeWordPatch pe32_bss[] = {
		{ 0xa8, 0x4020 }, // AddressOfEntryPoint inside .bss (va=0x4000, rs=0)
		{ 0x1f0 + 20, 0x400 }, // .bss PointerToRawData
	};
	bf = open_patched_pe_words(bin, pe32, pe32_sz, pe32_bss, RZ_ARRAY_SIZE(pe32_bss), "a_bss.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe32_libs, pe32_imports, 0x420, "pe32 bss fallback"),
		"pe32 bss fallback");
	rz_bin_file_delete(bin, bf);

	// 1f. paddr + off exceeding UT32_MAX must not wrap into [0, bin->size) on PE32.
	const PeWordPatch pe32_nowrap[] = {
		{ 0xa8, 0x7410 }, // AddressOfEntryPoint (off = 0x1410 -> 0x100000410, not wrapped 0x410)
		{ 0x1f0 + 8, 0x2000 }, // .bss VirtualSize
		{ 0x1f0 + 12, 0x6000 }, // .bss VirtualAddress
		{ 0x1f0 + 16, 0 }, // .bss SizeOfRawData
		{ 0x1f0 + 20, 0xfffff000U }, // .bss PointerToRawData
	};
	bf = open_patched_pe_words(bin, pe32, pe32_sz, pe32_nowrap, RZ_ARRAY_SIZE(pe32_nowrap), "a_nowrap.exe");
	// 0x100000410 >= bin->size, so compute_entrypoint falls back to .text paddr (0x400).
	mu_assert_true(assert_pe_imports_and_ep(bf, pe32_libs, pe32_imports, 0x400, "pe32 >4GiB paddr no wrap"),
		"pe32 >4GiB paddr no wrap");
	// 1g. Empty section (vsize == 0, SizeOfRawData == 0, unaligned PointerToRawData -> size > 0
	// after FileAlignment fixup) must not shadow raw-backed .idata.
	const PeWordPatch pe32_empty_unaligned[] = {
		{ 0x1a0 + 8, 0 }, // [1] empty VirtualSize
		{ 0x1a0 + 12, 0x5000 }, // [1] VirtualAddress == .idata
		{ 0x1a0 + 16, 0 }, // [1] empty SizeOfRawData
		{ 0x1a0 + 20, 0x5f0 }, // [1] unaligned PointerToRawData -> paddr=0x400, size=0x1f0
	};
	bf = open_patched_pe_words(bin, pe32, pe32_sz, pe32_empty_unaligned, RZ_ARRAY_SIZE(pe32_empty_unaligned), "a_empty_unaligned.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe32_libs, pe32_imports, pe32_ep, "pe32 empty unaligned section"),
		"pe32 empty unaligned section");
	rz_bin_file_delete(bin, bf);
	free(pe32);

	// Part 2: PE64 (bins/pe/seh_x64.exe)
	// Sections: [0]@0x1f0 .text (va=0x1000, pa=0x400), [1]@0x218 .rdata (va=0x2000, imports at 0x289c),
	//           [2]@0x240 .data (va=0x3000).
	size_t pe64_sz = 0;
	ut8 *pe64 = (ut8 *)rz_file_slurp("bins/pe/seh_x64.exe", &pe64_sz);
	mu_assert_notnull(pe64, "slurp seh_x64.exe");
	mu_assert_eq(pe64_sz, 0x2800, "seh_x64.exe size");

	bf = open_patched_pe_words(bin, pe64, pe64_sz, NULL, 0, "bins/pe/seh_x64.exe");
	mu_assert_notnull(bf, "open baseline seh_x64.exe");
	mu_assert_notnull(bf->o, "baseline seh_x64.exe obj");
	const size_t pe64_libs = rz_pvector_len(rz_bin_object_get_libs(bf->o));
	const size_t pe64_imports = rz_pvector_len(rz_bin_object_get_imports(bf->o));
	mu_assert_true(pe64_libs > 0, "seh_x64.exe has libs");
	mu_assert_true(pe64_imports > 0, "seh_x64.exe has imports");
	const ut64 pe64_ep = ((const RzBinAddr *)rz_pvector_at(rz_bin_object_get_entries(bf->o), 0))->paddr;
	mu_assert_eq(pe64_ep, 0x8a8, "seh_x64.exe baseline ep paddr");
	rz_bin_file_delete(bin, bf);

	// 2a. Overlapping high-bit VirtualSize on PE64.
	const PeWordPatch pe64_overlap[] = {
		{ 0x1f0 + 8, 0x80020000U }, // .text VirtualSize
	};
	bf = open_patched_pe_words(bin, pe64, pe64_sz, pe64_overlap, RZ_ARRAY_SIZE(pe64_overlap), "seh64_overlap.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe64_libs, pe64_imports, pe64_ep, "pe64 overlapping + high-bit vsize"),
		"pe64 overlapping + high-bit vsize");
	rz_bin_file_delete(bin, bf);

	// 2b. Huge SizeOfRawData clamped by VirtualSize on PE64 (0x289c - 0x1000 = 0x189c < 0x2800 - 0x400).
	const PeWordPatch pe64_huge_raw[] = {
		{ 0x1f0 + 16, 0x100000 }, // .text SizeOfRawData
	};
	bf = open_patched_pe_words(bin, pe64, pe64_sz, pe64_huge_raw, RZ_ARRAY_SIZE(pe64_huge_raw), "seh64_huge_raw.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe64_libs, pe64_imports, pe64_ep, "pe64 huge raw size"),
		"pe64 huge raw size");
	rz_bin_file_delete(bin, bf);

	// 2c. PE64 Pass 2 unbacked BSS fallback.
	const PeWordPatch pe64_bss[] = {
		{ 0x110, 0x3020 }, // AddressOfEntryPoint inside .data (va=0x3000)
		{ 0x240 + 16, 0 }, // .data SizeOfRawData = 0
		{ 0x240 + 20, 0x400 }, // .data PointerToRawData
	};
	bf = open_patched_pe_words(bin, pe64, pe64_sz, pe64_bss, RZ_ARRAY_SIZE(pe64_bss), "seh64_bss.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe64_libs, pe64_imports, 0x420, "pe64 bss fallback"),
		"pe64 bss fallback");
	rz_bin_file_delete(bin, bf);
	free(pe64);

	rz_bin_free(bin);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_rz_bin);
	mu_run_test(test_rz_bin_reloc_storage);
	mu_run_test(test_rz_bin_file_delete);
	mu_run_test(test_rz_bin_file_delete_all);
	mu_run_test(test_rz_bin_wasm_custom_names);
	mu_run_test(test_rz_bin_sections_mapping);
	mu_run_test(test_rz_bin_p2v2p);
	mu_run_test(test_rz_bin_plugin_destroy_and_sections);
	mu_run_test(test_rz_bin_golang_buildinfo_chunk_offset);
	mu_run_test(test_rz_bin_pe_obfuscated_go_pclntab);
	mu_run_test(test_rz_bin_elf_arm_attributes_bounds);
	mu_run_test(test_rz_bin_elf_zero_dynamic_entsize);
	mu_run_test(test_rz_bin_elf_gnu_debugdata_no_recursion);
	mu_run_test(test_rz_bin_golang_buildinfo_truncated);
	mu_run_test(test_rz_bin_pe_security_guards);
	mu_run_test(test_rz_bin_pe_malformed_exports_relocs);
	mu_run_test(test_bin_pe64_function_ranges);
	mu_run_test(test_rz_bin_pyc_cache_and_destroy);
	mu_run_test(test_rz_bin_file_set_obj_event);
	mu_run_test(test_rz_bin_elf_eh_frame_function_ranges);
	mu_run_test(test_rz_bin_mdt_null_mbn_structure);
	mu_run_test(test_rz_bin_pe_delphi_without_packageinfo);
	mu_run_test(test_rz_bin_pe_load_config_tables);
	mu_run_test(test_rz_bin_pe_delay_import_truncated);
	mu_run_test(test_rz_bin_pe_base_reloc_patching);
	mu_run_test(test_bin_java_fixture_sdb_cleanup);
	mu_run_test(test_rz_bin_pe_toolchain_info);
	mu_run_test(test_rz_bin_file_find_by_arch_bits);
	mu_run_test(test_rz_bin_pe64_exceptions_large_vsize);
	mu_run_test(test_rz_bin_te_section_stripped_delta_underflow);
	mu_run_test(test_rz_bin_pe_delphi_literals_loadaddr_and_baddr);
	mu_run_test(test_rz_bin_pemixed_extract);
	mu_run_test(test_rz_bin_vb6);
	mu_run_test(test_rz_bin_vb6_startup_at_section_end);
	mu_run_test(test_rz_bin_vb6_strings);
	mu_run_test(test_rz_bin_vb6_load_address);
	mu_run_test(test_rz_bin_vb6_dll);
	mu_run_test(test_rz_bin_golang_buildinfo_large_and_elf_fallback);
	mu_run_test(test_rz_bin_te_stripped_delta_and_main_paddr);
	mu_run_test(test_rz_bin_pe_rva_to_paddr_raw_bounds);
	return tests_passed != tests_run;
}

mu_main(all_tests)
