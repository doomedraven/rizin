// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "../../librz/bin/format/pe/pemixed.h"
#include "minunit.h"

static bool g_xtr_a_called = false;
static bool g_xtr_b_called = false;
static bool g_seen_foreign_obj = false;
static int g_fail_called = 0;
static int g_freed_count = 0;

static void dummy_free_xtr(void *xtr_obj) {
	if (xtr_obj) {
		g_freed_count++;
		free(xtr_obj);
	}
}

static void dummy_destroy(RzBin *bin) {
	if (bin && bin->cur && bin->cur->xtr_obj) {
		dummy_free_xtr(bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
}

static bool buf_starts_with(RzBuffer *b, const char *magic, size_t len) {
	ut8 tmp[8];
	if (!b || len > sizeof(tmp) || rz_buf_size(b) < len) {
		return false;
	}
	return rz_buf_read_at(b, 0, tmp, len) == (st64)len && !memcmp(tmp, magic, len);
}

static RzList /*<RzBinXtrData *>*/ *make_single_entry(RzBuffer *b) {
	RzList *list = rz_list_newf(rz_bin_xtrdata_free);
	if (!list) {
		return NULL;
	}
	RzBuffer *slice = rz_buf_new_slice(b, 0, rz_buf_size(b));
	if (!slice) {
		rz_list_free(list);
		return NULL;
	}
	RzBinXtrMetadata *meta = RZ_NEW0(RzBinXtrMetadata);
	if (!meta) {
		rz_buf_free(slice);
		rz_list_free(list);
		return NULL;
	}
	RzBinXtrData *data = rz_bin_xtrdata_new(slice, 0, rz_buf_size(b), 1, meta);
	rz_buf_free(slice);
	if (!data) {
		free(meta);
		rz_list_free(list);
		return NULL;
	}
	rz_list_append(list, data);
	return list;
}

static bool check_dual(RzBuffer *b) {
	return buf_starts_with(b, "DUAL", 4);
}

static RzList /*<RzBinXtrData *>*/ *extract_dual_a(RzBin *bin, RzBuffer *b) {
	g_xtr_a_called = true;
	if (!bin->cur || bin->cur->xtr_obj != NULL) {
		g_seen_foreign_obj = true;
		return NULL;
	}
	ut32 *tag = RZ_NEW0(ut32);
	*tag = 0xaaaa1111;
	bin->cur->xtr_obj = tag;
	return make_single_entry(b);
}

static RzList /*<RzBinXtrData *>*/ *extract_dual_b(RzBin *bin, RzBuffer *b) {
	g_xtr_b_called = true;
	if (!bin->cur || bin->cur->xtr_obj != NULL) {
		g_seen_foreign_obj = true;
		return NULL;
	}
	ut32 *tag = RZ_NEW0(ut32);
	*tag = 0xbbbb2222;
	bin->cur->xtr_obj = tag;
	return make_single_entry(b);
}

static bool check_fail_null(RzBuffer *b) {
	return buf_starts_with(b, "FAIL", 4);
}

static RzList /*<RzBinXtrData *>*/ *extract_fail_null(RzBin *bin, RzBuffer *b) {
	(void)bin;
	(void)b;
	g_fail_called++;
	return NULL;
}

static bool check_fail_empty(RzBuffer *b) {
	return buf_starts_with(b, "EMPT", 4);
}

static RzList /*<RzBinXtrData *>*/ *extract_fail_empty(RzBin *bin, RzBuffer *b) {
	(void)bin;
	(void)b;
	g_fail_called++;
	return rz_list_newf(rz_bin_xtrdata_free);
}

static bool test_xtr_open_buf_stops_after_first_match(void) {
	g_xtr_a_called = false;
	g_xtr_b_called = false;
	g_seen_foreign_obj = false;
	g_freed_count = 0;

	RzBinXtrPlugin xtr_a = {
		.name = "xtr.test_dual_a",
		.desc = "test dual a",
		.license = "LGPL3",
		.check_buffer = check_dual,
		.extractall_from_buffer = extract_dual_a,
		.destroy = dummy_destroy,
		.free_xtr = dummy_free_xtr,
	};
	RzBinXtrPlugin xtr_b = {
		.name = "xtr.test_dual_b",
		.desc = "test dual b",
		.license = "LGPL3",
		.check_buffer = check_dual,
		.extractall_from_buffer = extract_dual_b,
		.destroy = dummy_destroy,
		.free_xtr = dummy_free_xtr,
	};

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	bin->use_xtr = true;
	mu_assert_true(rz_bin_xtr_plugin_add(bin, &xtr_a), "add xtr_a");
	mu_assert_true(rz_bin_xtr_plugin_add(bin, &xtr_b), "add xtr_b");

	RzBuffer *buf = rz_buf_new_with_bytes((const ut8 *)"DUAL_PAYLOAD", 12);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "dual.bin";

	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open dual.bin");
	mu_assert_eq((int)g_xtr_a_called + (int)g_xtr_b_called, 1, "only one xtr plugin runs");
	mu_assert_false(g_seen_foreign_obj, "no foreign xtr_obj observed");
	mu_assert_notnull(bf->xtr_data, "xtr_data populated");
	mu_assert_eq(rz_list_length(bf->xtr_data), 1, "one extracted entry");
	mu_assert_eq(rz_list_length(bin->binfiles), 1, "single binfile created");

	rz_buf_free(buf);
	rz_bin_free(bin);
	mu_assert_eq(g_freed_count, 1, "xtr_obj freed on rz_bin_free");
	mu_end;
}

static bool test_xtr_open_buf_preserves_prev_cur_and_falls_back(void) {
	g_xtr_a_called = false;
	g_seen_foreign_obj = false;
	g_fail_called = 0;
	g_freed_count = 0;

	RzBinXtrPlugin xtr_dual = {
		.name = "xtr.test_dual_single",
		.desc = "test dual",
		.license = "LGPL3",
		.check_buffer = check_dual,
		.extractall_from_buffer = extract_dual_a,
		.destroy = dummy_destroy,
		.free_xtr = dummy_free_xtr,
	};
	RzBinXtrPlugin xtr_null = {
		.name = "xtr.test_fail_null",
		.desc = "test fail null",
		.license = "LGPL3",
		.check_buffer = check_fail_null,
		.extractall_from_buffer = extract_fail_null,
	};
	RzBinXtrPlugin xtr_empty = {
		.name = "xtr.test_fail_empty",
		.desc = "test fail empty",
		.license = "LGPL3",
		.check_buffer = check_fail_empty,
		.extractall_from_buffer = extract_fail_empty,
	};

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	bin->use_xtr = true;
	mu_assert_true(rz_bin_xtr_plugin_add(bin, &xtr_dual), "add xtr_dual");
	mu_assert_true(rz_bin_xtr_plugin_add(bin, &xtr_null), "add xtr_null");
	mu_assert_true(rz_bin_xtr_plugin_add(bin, &xtr_empty), "add xtr_empty");

	// Open an initial plain file so bin->cur is already non-NULL
	RzBuffer *plain = rz_buf_new_with_bytes((const ut8 *)"PLAIN", 5);
	RzBinOptions opt_plain;
	rz_bin_options_init(&opt_plain, -1, 0, 0, false);
	opt_plain.filename = "plain.bin";
	opt_plain.pluginname = "any";
	RzBinFile *prev_bf = rz_bin_open_buf(bin, plain, &opt_plain);
	mu_assert_notnull(prev_bf, "open plain.bin");
	mu_assert_null(prev_bf->xtr_obj, "plain.bin xtr_obj starts NULL");
	mu_assert_ptreq(bin->cur, prev_bf, "bin->cur is plain.bin");

	// Failed xtr (NULL) must fall back to regular loader without leaving an empty binfile
	RzBuffer *fail_buf = rz_buf_new_with_bytes((const ut8 *)"FAIL_DATA", 9);
	RzBinOptions opt_fail;
	rz_bin_options_init(&opt_fail, -1, 0, 0, false);
	opt_fail.filename = "fail.bin";
	RzBinFile *fail_bf = rz_bin_open_buf(bin, fail_buf, &opt_fail);
	mu_assert_notnull(fail_bf, "fail.bin falls back to regular loader");
	mu_assert_notnull(fail_bf->o, "fail.bin has loaded object");
	mu_assert_eq(rz_list_length(bin->binfiles), 2, "no orphan empty binfile on NULL xtr");

	// Failed xtr (empty list) must also fall back cleanly
	RzBuffer *empty_buf = rz_buf_new_with_bytes((const ut8 *)"EMPT_DATA", 9);
	RzBinOptions opt_empty;
	rz_bin_options_init(&opt_empty, -1, 0, 0, false);
	opt_empty.filename = "empty.bin";
	RzBinFile *empty_bf = rz_bin_open_buf(bin, empty_buf, &opt_empty);
	mu_assert_notnull(empty_bf, "empty.bin falls back to regular loader");
	mu_assert_notnull(empty_bf->o, "empty.bin has loaded object");
	mu_assert_eq(g_fail_called, 2, "both failing xtr plugins were invoked");
	mu_assert_eq(rz_list_length(bin->binfiles), 3, "no orphan empty binfile on empty xtr");

	// Successful xtr while another bin->cur is active must not write into prev_bf->xtr_obj
	rz_bin_set_cur_binfile(bin, prev_bf);
	RzBuffer *dual_buf = rz_buf_new_with_bytes((const ut8 *)"DUAL_SECOND", 11);
	RzBinOptions opt_dual;
	rz_bin_options_init(&opt_dual, -1, 0, 0, false);
	opt_dual.filename = "dual2.bin";
	RzBinFile *dual_bf = rz_bin_open_buf(bin, dual_buf, &opt_dual);
	mu_assert_notnull(dual_bf, "open dual2.bin");
	mu_assert_null(prev_bf->xtr_obj, "previous non-xtr binfile xtr_obj untouched");
	mu_assert_notnull(dual_bf->xtr_obj, "new xtr binfile received xtr_obj");
	mu_assert_ptreq(bin->cur, dual_bf, "bin->cur updated to dual2.bin");
	mu_assert_eq(rz_list_length(bin->binfiles), 4, "four binfiles total");

	rz_buf_free(plain);
	rz_buf_free(fail_buf);
	rz_buf_free(empty_buf);
	rz_buf_free(dual_buf);
	rz_bin_free(bin);
	mu_assert_eq(g_freed_count, 1, "dual2 xtr_obj freed on rz_bin_free");
	mu_end;
}


static const ut8 mock_xtr_magic[8] = { 'M', 'X', 'T', 'R', 0x01, 0x02, 0x03, 0x04 };

static bool mock_check_buffer(RzBuffer *b) {
	ut8 hdr[sizeof(mock_xtr_magic)] = { 0 };
	return rz_buf_read_at(b, 0, hdr, sizeof(hdr)) == (st64)sizeof(hdr) &&
		!memcmp(hdr, mock_xtr_magic, sizeof(hdr));
}

static bool mock_load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	(void)bf;
	(void)obj;
	(void)buf;
	(void)sdb;
	return true;
}

static RzBinInfo *mock_info(RzBinFile *bf) {
	(void)bf;
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (!ret) {
		return NULL;
	}
	ret->arch = rz_str_dup("arm");
	ret->machine = rz_str_dup("armv7");
	ret->type = rz_str_dup("EXEC");
	ret->bits = 32;
	ret->big_endian = true;
	return ret;
}

static RzBinPlugin mock_bin_plugin = {
	.name = "mock_xtr_inner",
	.desc = "Mock inner bin plugin for xtr metadata preservation tests",
	.license = "LGPL-3.0-only",
	.check_buffer = &mock_check_buffer,
	.load_buffer = &mock_load_buffer,
	.info = &mock_info,
};

static bool test_xtr_set_obj_null_and_empty_metadata(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	mu_assert_true(rz_bin_plugin_add(bin, &mock_bin_plugin), "add mock plugin");

	RzBuffer *buf = rz_buf_new_with_bytes(mock_xtr_magic, sizeof(mock_xtr_magic));
	mu_assert_notnull(buf, "mock buffer");

	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "mock_xtr.bin";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open mock buffer");

	RzBinObjectLoadOptions obj_opts = { 0 };

	// 1. NULL data->metadata must not crash and must preserve inner plugin info.
	RzBinXtrData *xtr_null = rz_bin_xtrdata_new(buf, 0, sizeof(mock_xtr_magic), 1, NULL);
	mu_assert_notnull(xtr_null, "xtrdata with NULL metadata");
	mu_assert_true(rz_bin_file_set_xtr_data_as_current_obj(bin, bf, &obj_opts, xtr_null), "set xtr NULL metadata");
	mu_assert_notnull(bf->o->info, "o->info present");
	mu_assert_streq(bf->o->info->arch, "arm", "NULL metadata preserves arch");
	mu_assert_streq(bf->o->info->machine, "armv7", "NULL metadata preserves machine");
	mu_assert_streq(bf->o->info->type, "EXEC", "NULL metadata preserves type");
	mu_assert_eq(bf->o->info->bits, 32, "NULL metadata preserves bits");
	mu_assert_true(bf->o->info->big_endian, "NULL metadata preserves big_endian");
	rz_bin_xtrdata_free(xtr_null);

	// 2. Empty strings and bits == 0 must not wipe inner plugin info.
	RzBinXtrMetadata *meta_empty = RZ_NEW0(RzBinXtrMetadata);
	mu_assert_notnull(meta_empty, "empty metadata");
	meta_empty->arch = rz_str_dup("");
	meta_empty->machine = rz_str_dup("");
	meta_empty->type = rz_str_dup("");
	meta_empty->bits = 0;
	meta_empty->big_endian = false;
	RzBinXtrData *xtr_empty = rz_bin_xtrdata_new(buf, 0, sizeof(mock_xtr_magic), 1, meta_empty);
	mu_assert_notnull(xtr_empty, "xtrdata with empty metadata");
	mu_assert_true(rz_bin_file_set_xtr_data_as_current_obj(bin, bf, &obj_opts, xtr_empty), "set xtr empty metadata");
	mu_assert_streq(bf->o->info->arch, "arm", "empty metadata preserves arch");
	mu_assert_streq(bf->o->info->machine, "armv7", "empty metadata preserves machine");
	mu_assert_streq(bf->o->info->type, "EXEC", "empty metadata preserves type");
	mu_assert_eq(bf->o->info->bits, 32, "empty metadata preserves bits");
	mu_assert_true(bf->o->info->big_endian, "empty metadata preserves big_endian");
	rz_bin_xtrdata_free(xtr_empty);

	// 3. Partial metadata overwrites only non-empty fields and preserves the rest.
	RzBinXtrMetadata *meta_partial = RZ_NEW0(RzBinXtrMetadata);
	mu_assert_notnull(meta_partial, "partial metadata");
	meta_partial->arch = rz_str_dup("x86");
	meta_partial->bits = 0;
	meta_partial->big_endian = false;
	RzBinXtrData *xtr_partial = rz_bin_xtrdata_new(buf, 0, sizeof(mock_xtr_magic), 1, meta_partial);
	mu_assert_notnull(xtr_partial, "xtrdata with partial metadata");
	mu_assert_true(rz_bin_file_set_xtr_data_as_current_obj(bin, bf, &obj_opts, xtr_partial), "set xtr partial metadata");
	mu_assert_streq(bf->o->info->arch, "x86", "partial metadata updates arch");
	mu_assert_streq(bf->o->info->machine, "armv7", "partial metadata preserves machine");
	mu_assert_streq(bf->o->info->type, "EXEC", "partial metadata preserves type");
	mu_assert_eq(bf->o->info->bits, 32, "partial metadata preserves bits");
	mu_assert_true(bf->o->info->big_endian, "partial metadata preserves big_endian");
	rz_bin_xtrdata_free(xtr_partial);

	// 4. Full metadata overwrites all fields including bits and big_endian.
	RzBinXtrMetadata *meta_full = RZ_NEW0(RzBinXtrMetadata);
	mu_assert_notnull(meta_full, "full metadata");
	meta_full->arch = rz_str_dup("x86");
	meta_full->machine = rz_str_dup("amd64");
	meta_full->type = rz_str_dup("DYLIB");
	meta_full->bits = 64;
	meta_full->big_endian = false;
	RzBinXtrData *xtr_full = rz_bin_xtrdata_new(buf, 0, sizeof(mock_xtr_magic), 2, meta_full);
	mu_assert_notnull(xtr_full, "xtrdata with full metadata");
	mu_assert_true(rz_bin_file_set_xtr_data_as_current_obj(bin, bf, &obj_opts, xtr_full), "set xtr full metadata");
	mu_assert_streq(bf->o->info->arch, "x86", "full metadata updates arch");
	mu_assert_streq(bf->o->info->machine, "amd64", "full metadata updates machine");
	mu_assert_streq(bf->o->info->type, "DYLIB", "full metadata updates type");
	mu_assert_eq(bf->o->info->bits, 64, "full metadata updates bits");
	mu_assert_false(bf->o->info->big_endian, "full metadata updates big_endian");
	mu_assert_eq(bf->narch, 2, "narch updated from file_count");
	rz_bin_xtrdata_free(xtr_full);

	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	rz_bin_plugin_del(bin, &mock_bin_plugin);
	rz_bin_free(bin);
	mu_end;
}

static bool test_pemixed_invalid_inputs(void) {
	const ut8 invalid[16] = { 'N', 'O', 'T', 'P', 'E', 0 };
	mu_assert_null(rz_bin_pemixed_from_bytes_new(invalid, sizeof(invalid)), "invalid PE returns NULL");
	rz_bin_pemixed_free(NULL);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_xtr_open_buf_stops_after_first_match);
	mu_run_test(test_xtr_open_buf_preserves_prev_cur_and_falls_back);
	mu_run_test(test_xtr_set_obj_null_and_empty_metadata);
	mu_run_test(test_pemixed_invalid_inputs);
	return tests_passed != tests_run;
}

mu_main(all_tests)
